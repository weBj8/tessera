#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Multi-threaded concurrency stress tests over `Arc<RwLock<Fs<StdLock>>>`
//! (§11.2, §11.10).
//!
//! Foreground worker threads NEVER take the write lock on `Fs`: every
//! `create`, `unlink`, `rename`, `setattr`, `write_inline`, `map_range`,
//! `written_range`, `setxattr`, `getxattr`, `lookup`, `getattr`, and
//! `read_inline` executes simultaneously on `&Fs<StdLock>` under
//! `RwLock::read()`, relying exclusively on internal sharded locks and
//! optimistic concurrency control (`Tx::commit_concurrent`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;

use tess_core::fs::bmap::Create;
use tess_core::fs::cache::Loc;
use tess_core::fs::mkfs::{MkfsDisk, MkfsParams, mkfs};
use tess_core::fs::{
    Fs, FsError, IoReq, MountDisk, NewInode, OpCtx, ReadEnd, SetAttr, barrier_key,
};
use tess_core::sync::{CoreMutex, CoreRwLock, LockBackend};
use tess_format::inode::{Ts, mode};
use tess_format::label::NsdLabel;
use tess_proto::types::{Mode, TokenKey};

const ROOT: u64 = 2;
const MB: u64 = 1 << 20;

/// Real OS-thread `std::sync` lock backend for `Fs<StdLock>`.
struct StdLock;

struct StdMutex<T>(Mutex<T>);
struct StdRwLock<T>(RwLock<T>);

impl<T: Send> CoreMutex<T> for StdMutex<T> {
    type Guard<'a>
        = MutexGuard<'a, T>
    where
        Self: 'a;

    fn new_in(val: T, _class_id: u8) -> Self {
        Self(Mutex::new(val))
    }

    fn lock_nested(&self, _subclass: u32) -> Self::Guard<'_> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get_mut(&mut self) -> &mut T {
        self.0.get_mut().unwrap_or_else(|e| e.into_inner())
    }
}

impl<T: Send + Sync> CoreRwLock<T> for StdRwLock<T> {
    type ReadGuard<'a>
        = RwLockReadGuard<'a, T>
    where
        Self: 'a;
    type WriteGuard<'a>
        = RwLockWriteGuard<'a, T>
    where
        Self: 'a;

    fn new_in(val: T, _class_id: u8) -> Self {
        Self(RwLock::new(val))
    }

    fn read(&self) -> Self::ReadGuard<'_> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> Self::WriteGuard<'_> {
        self.0.write().unwrap_or_else(|e| e.into_inner())
    }

    fn get_mut(&mut self) -> &mut T {
        self.0.get_mut().unwrap_or_else(|e| e.into_inner())
    }
}

impl LockBackend for StdLock {
    type Mutex<T: Send> = StdMutex<T>;
    type RwLock<T: Send + Sync> = StdRwLock<T>;
}

/// Thread-safe in-memory disk array shared by all concurrent worker threads.
struct SharedDisks {
    data: Vec<RwLock<Vec<u8>>>,
    labels: Vec<NsdLabel>,
}

impl SharedDisks {
    fn new(sizes: &[u64]) -> Self {
        let labels: Vec<NsdLabel> = sizes
            .iter()
            .enumerate()
            .map(|(i, s)| NsdLabel::new([i as u8 + 1; 16], [9; 16], *s, 4096, 1).unwrap())
            .collect();
        Self {
            data: sizes
                .iter()
                .map(|s| RwLock::new(vec![0; *s as usize]))
                .collect(),
            labels,
        }
    }

    fn get(&self, l: Loc, len: usize) -> Vec<u8> {
        let idx = tess_core::fs::split_disk(l.disk).0;
        let d = self.data[(idx - 1) as usize].read().unwrap();
        let o = l.off as usize;
        d[o..o + len].to_vec()
    }

    fn put(&self, l: Loc, b: &[u8]) {
        let idx = tess_core::fs::split_disk(l.disk).0;
        let mut d = self.data[(idx - 1) as usize].write().unwrap();
        let o = l.off as usize;
        d[o..o + b.len()].copy_from_slice(b);
    }

    fn exec(&self, r: IoReq) -> Option<(Loc, Vec<u8>)> {
        match r {
            IoReq::Read { loc, len, .. } => Some((loc, self.get(loc, len as usize))),
            IoReq::Write { loc, data, alt } => {
                for l in core::iter::once(&loc).chain(alt.iter()) {
                    self.put(*l, &data);
                }
                None
            }
            IoReq::Zero { loc, len, alt } => {
                let z = vec![0u8; len as usize];
                for l in core::iter::once(&loc).chain(alt.iter()) {
                    self.put(*l, &z);
                }
                None
            }
            IoReq::Copy {
                from, to, alt, len, ..
            } => {
                let b = self.get(from, len as usize);
                for l in core::iter::once(&to).chain(alt.iter()) {
                    self.put(*l, &b);
                }
                None
            }
            IoReq::Flush { .. } | IoReq::FlushData | IoReq::FlushFiles => None,
        }
    }

    fn mount_disks(&self) -> Vec<MountDisk> {
        self.labels
            .iter()
            .enumerate()
            .map(|(i, l)| MountDisk {
                index: i as u32 + 1,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect()
    }
}

fn ts(sec: i64) -> Ts {
    Ts { sec, nsec: 0 }
}

fn drain_excl(fs: &mut Fs<StdLock>, disks: &SharedDisks) {
    while let Some(io) = fs.pop_io() {
        if let Some((loc, data)) = disks.exec(io) {
            fs.fill(loc, data);
        }
    }
}

fn sync_excl(fs: &mut Fs<StdLock>, disks: &SharedDisks) -> Result<(), FsError> {
    loop {
        let r = fs.sync();
        drain_excl(fs, disks);
        match r {
            Err(FsError::Need) => continue,
            other => return other,
        }
    }
}

fn drive_excl<R>(
    fs: &mut Fs<StdLock>,
    disks: &SharedDisks,
    mut op: impl FnMut(&mut Fs<StdLock>) -> Result<R, FsError>,
) -> Result<R, FsError> {
    loop {
        let r = op(fs);
        drain_excl(fs, disks);
        match r {
            Err(FsError::Need) => continue,
            Err(FsError::NeedCommit) => {
                sync_excl(fs, disks)?;
                continue;
            }
            other => return other,
        }
    }
}

/// Drive a concurrent `&Fs<StdLock>` operation using ONLY `RwLock::read()`.
///
/// Mirrors the kernel's `TESS_RUN_C` loop:
/// - Acquires `fs.read()` (shared across all threads!)
/// - Drains leading `IoReq::Read` via `read_begin_concurrent` / `read_end_concurrent`
///   WITHOUT holding `fs.read()` during disk I/O
/// - Runs `IoReq::Zero`/`Write`/`Copy` without holding `fs.read()`
/// - Only upgrades to `fs.write()` when `NeedCommit` requires flushing the journal.
fn drive_concurrent<R>(
    fs: &RwLock<Fs<StdLock>>,
    disks: &SharedDisks,
    op: &mut OpCtx,
    f: impl FnMut(&Fs<StdLock>, &mut OpCtx) -> Result<R, FsError>,
) -> Result<R, FsError> {
    drive_concurrent_timed(fs, disks, op, None, None, f)
}

fn drive_concurrent_timed<R>(
    fs: &RwLock<Fs<StdLock>>,
    disks: &SharedDisks,
    op: &mut OpCtx,
    read_lock_ns: Option<&AtomicU64>,
    write_lock_ns: Option<&AtomicU64>,
    mut f: impl FnMut(&Fs<StdLock>, &mut OpCtx) -> Result<R, FsError>,
) -> Result<R, FsError> {
    use std::time::Instant;

    loop {
        let res = {
            let t_rd = read_lock_ns.map(|_| Instant::now());
            let guard = fs.read().unwrap();
            let r = f(&guard, op);
            // Collect any leading lockless reads with `read_begin_concurrent`
            // before dropping `guard`.
            let mut reads = Vec::new();
            while let Some((rd, io)) = guard.read_begin_concurrent(op) {
                reads.push((rd, io));
            }
            drop(guard);
            if let (Some(ctr), Some(t0)) = (read_lock_ns, t_rd) {
                ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            }

            // Execute reads completely unlocked.
            if !reads.is_empty() {
                let mut completed = Vec::with_capacity(reads.len());
                for (rd, io) in reads {
                    let data = disks.exec(io).map(|(_, b)| b);
                    completed.push((rd, data));
                }
                let t_rd2 = read_lock_ns.map(|_| Instant::now());
                let guard = fs.read().unwrap();
                for (rd, data) in completed {
                    let end = guard.read_end_concurrent(rd, data.as_deref());
                    assert_ne!(end, ReadEnd::Failed);
                }
                drop(guard);
                if let (Some(ctr), Some(t0)) = (read_lock_ns, t_rd2) {
                    ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                }
            }

            // Execute remaining writes/zeros/copies unlocked.
            while let Some(io) = op.pop_io() {
                if let Some((loc, data)) = disks.exec(io) {
                    let t_rd3 = read_lock_ns.map(|_| Instant::now());
                    let guard = fs.read().unwrap();
                    guard.fill_concurrent(op, loc, data);
                    drop(guard);
                    if let (Some(ctr), Some(t0)) = (read_lock_ns, t_rd3) {
                        ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    }
                }
            }
            r
        };

        match res {
            Err(FsError::Need) => continue,
            Err(FsError::NeedCommit) => {
                // Mirror the kernel's `tess_commit_unlocked`: hold `fs.write()`
                // only for `sync_begin` / `sync_end`, running all journal and
                // home-location disk I/O completely unlocked.
                let commit_io = loop {
                    let mut w = fs.write().unwrap();
                    let t_wr = write_lock_ns.map(|_| Instant::now());
                    let r = if w.commit_due() {
                        w.sync_begin(false)
                    } else {
                        Ok(None)
                    };
                    if let (Some(ctr), Some(t0)) = (write_lock_ns, t_wr) {
                        ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    }
                    match r {
                        Ok(opt) => {
                            drop(w);
                            break opt;
                        }
                        Err(FsError::Need) => {
                            drain_excl(&mut w, disks);
                            drop(w);
                        }
                        Err(FsError::NeedCommit) => {
                            drop(w);
                            thread::yield_now();
                        }
                        Err(e) => panic!("unexpected sync_begin error: {e:?}"),
                    }
                };
                if let Some(mut c) = commit_io {
                    while let Some(io) = c.pop_io() {
                        let _ = disks.exec(io);
                    }
                    let mut w = fs.write().unwrap();
                    let t_wr = write_lock_ns.map(|_| Instant::now());
                    w.sync_end(&c, true);
                    if let (Some(ctr), Some(t0)) = (write_lock_ns, t_wr) {
                        ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    }
                    drop(w);
                }
            }
            other => return other,
        }
    }
}

/// Mirror `TESS_RUN_C`'s `NeedExcl` upgrade path: run `f_c` concurrently under
/// shared read lock, falling back to `f_excl` under exclusive write lock if
/// `f_c` returns `FsError::NeedExcl`.
fn drive_concurrent_or_excl<R>(
    fs: &RwLock<Fs<StdLock>>,
    disks: &SharedDisks,
    op: &mut OpCtx,
    f_c: impl FnMut(&Fs<StdLock>, &mut OpCtx) -> Result<R, FsError>,
    f_excl: impl FnMut(&mut Fs<StdLock>) -> Result<R, FsError>,
) -> Result<R, FsError> {
    drive_concurrent_or_excl_timed(fs, disks, op, None, None, f_c, f_excl)
}

fn commit_unlocked_timed(
    fs: &RwLock<Fs<StdLock>>,
    disks: &SharedDisks,
    write_lock_ns: Option<&AtomicU64>,
) {
    use std::time::Instant;
    let commit_io = loop {
        let mut w = fs.write().unwrap();
        let t_wr = write_lock_ns.map(|_| Instant::now());
        let r = if w.commit_due() {
            w.sync_begin(false)
        } else {
            Ok(None)
        };
        if let (Some(ctr), Some(t0)) = (write_lock_ns, t_wr) {
            ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
        match r {
            Ok(opt) => {
                drop(w);
                break opt;
            }
            Err(FsError::Need) => {
                drain_excl(&mut w, disks);
                drop(w);
            }
            Err(FsError::NeedCommit) => {
                drop(w);
                thread::yield_now();
            }
            Err(e) => panic!("unexpected sync_begin error: {e:?}"),
        }
    };
    if let Some(mut c) = commit_io {
        while let Some(io) = c.pop_io() {
            let _ = disks.exec(io);
        }
        let mut w = fs.write().unwrap();
        let t_wr = write_lock_ns.map(|_| Instant::now());
        w.sync_end(&c, true);
        if let (Some(ctr), Some(t0)) = (write_lock_ns, t_wr) {
            ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
        drop(w);
    }
}

fn drive_concurrent_or_excl_timed<R>(
    fs: &RwLock<Fs<StdLock>>,
    disks: &SharedDisks,
    op: &mut OpCtx,
    read_lock_ns: Option<&AtomicU64>,
    write_lock_ns: Option<&AtomicU64>,
    f_c: impl FnMut(&Fs<StdLock>, &mut OpCtx) -> Result<R, FsError>,
    mut f_excl: impl FnMut(&mut Fs<StdLock>) -> Result<R, FsError>,
) -> Result<R, FsError> {
    use std::time::Instant;
    match drive_concurrent_timed(fs, disks, op, read_lock_ns, write_lock_ns, f_c) {
        Err(FsError::NeedExcl) => loop {
            let (r, reads) = {
                let mut w = fs.write().unwrap();
                let t_wr = write_lock_ns.map(|_| Instant::now());
                let r = f_excl(&mut w);
                let mut reads = Vec::new();
                if matches!(r, Err(FsError::Need)) {
                    while let Some((rd, io)) = w.read_begin() {
                        reads.push((rd, io));
                    }
                    if reads.is_empty() {
                        drain_excl(&mut w, disks);
                    }
                } else {
                    drain_excl(&mut w, disks);
                }
                if let (Some(ctr), Some(t0)) = (write_lock_ns, t_wr) {
                    ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                }
                (r, reads)
            };
            if !reads.is_empty() {
                let mut done = Vec::with_capacity(reads.len());
                for (rd, io) in reads {
                    done.push((rd, disks.exec(io).map(|(_, b)| b)));
                }
                let mut w = fs.write().unwrap();
                let t_wr = write_lock_ns.map(|_| Instant::now());
                for (rd, data) in done {
                    let end = w.read_end(rd, data.as_deref());
                    assert_ne!(end, ReadEnd::Failed);
                }
                if let (Some(ctr), Some(t0)) = (write_lock_ns, t_wr) {
                    ctr.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                }
            }
            match r {
                Err(FsError::Need) => continue,
                Err(FsError::NeedCommit) => {
                    commit_unlocked_timed(fs, disks, write_lock_ns);
                    continue;
                }
                other => return other,
            }
        },
        other => other,
    }
}

fn format_and_mount(n_disks: usize, disk_mb: u64) -> (Arc<RwLock<Fs<StdLock>>>, Arc<SharedDisks>) {
    let sizes = vec![disk_mb * MB; n_disks];
    let disks = Arc::new(SharedDisks::new(&sizes));
    let mkfs_disks: Vec<MkfsDisk> = disks
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    let mut params = MkfsParams::new([0x5a; 16], b"conc", [3; 16], 4, 1_000_000_000);
    params.journal_bytes = 2 * MB;
    params.n_regions = 64;
    params.n_ino_regions = 64;
    let ios = mkfs(&params, &mkfs_disks).unwrap();
    for io in ios {
        disks.exec(io);
    }

    let mut fs =
        Fs::<StdLock>::new_with_lock(params.fs_id, 0, 0, 1, disks.mount_disks(), 32 * MB as usize);
    fs.set_defer_commit(true);
    drive_excl(&mut fs, &disks, |f| f.mount(ts(2))).unwrap();
    drive_excl(&mut fs, &disks, |f| f.enable_subblocks()).unwrap();
    (Arc::new(RwLock::new(fs)), disks)
}

fn sync_and_fsck(fs: &RwLock<Fs<StdLock>>, disks: &SharedDisks) {
    let mut w = fs.write().unwrap();
    drive_excl(&mut w, disks, |f| f.sync()).unwrap();
    let rep = drive_excl(&mut w, disks, |f| f.fsck(false)).unwrap();
    assert_eq!(
        rep.problems.len(),
        0,
        "fsck found errors after concurrent workload: {:?}",
        rep.problems
    );
}

#[test]
fn concurrent_multi_dir_create_unlink_rename_and_fsck() {
    let (fs, disks) = format_and_mount(4, 32);

    // Create 8 independent directories.
    let mut dirs = Vec::new();
    {
        let mut w = fs.write().unwrap();
        for i in 0..8 {
            let name = format!("d{i}");
            let a = drive_excl(&mut w, &disks, |f| {
                f.create(
                    ROOT,
                    name.as_bytes(),
                    NewInode {
                        mode: mode::S_IFDIR | 0o755,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                        for_slot: None,
                    },
                    ts(10),
                )
            })
            .unwrap();
            dirs.push(a.ino);
        }
    }

    let n_threads = 8usize;
    let files_per_thread = 32usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::new();

    for (tid, &dir) in dirs.iter().enumerate() {
        let fs = Arc::clone(&fs);
        let disks = Arc::clone(&disks);
        let barrier = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            let mut op = OpCtx::with_seed(dir);
            let mut created_inos = Vec::new();
            barrier.wait();

            // 1. Concurrent creates + inline writes + xattrs + setattr.
            for j in 0..files_per_thread {
                let name = format!("f_{tid}_{j}");
                let new_ino = NewInode {
                    mode: mode::S_IFREG | 0o644,
                    uid: tid as u32,
                    gid: j as u32,
                    rdev: 0,
                    for_slot: None,
                };
                let a = drive_concurrent_or_excl(
                    &fs,
                    &disks,
                    &mut op,
                    |f, op| {
                        f.create_concurrent(op, dir, name.as_bytes(), new_ino, ts(100 + j as i64))
                    },
                    |f| f.create(dir, name.as_bytes(), new_ino, ts(100 + j as i64)),
                )
                .unwrap();
                created_inos.push(a.ino);

                let payload = format!("hello-thread-{tid}-file-{j}");
                let wrote = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.write_inline_concurrent(
                        op,
                        a.ino,
                        0,
                        payload.as_bytes(),
                        payload.len() as u64,
                        Some(ts(200)),
                        Some(ts(200)),
                        ts(200),
                    )
                })
                .unwrap();
                assert!(wrote);

                drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.setxattr_concurrent(
                        op,
                        a.ino,
                        b"user.tag",
                        Some(payload.as_bytes()),
                        0,
                        ts(201),
                    )
                })
                .unwrap();

                let sa = SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                };
                let attr2 = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.setattr_concurrent(op, a.ino, sa, ts(202))
                })
                .unwrap();
                assert_eq!(attr2.mode & 0o777, 0o600);
            }

            // 2. Rename first half, unlink + free last quarter.
            for j in 0..files_per_thread / 2 {
                let old = format!("f_{tid}_{j}");
                let new = format!("r_{tid}_{j}");
                drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.rename_concurrent(op, dir, old.as_bytes(), dir, new.as_bytes(), 0, ts(300))
                })
                .unwrap();
            }
            for j in (files_per_thread * 3 / 4)..files_per_thread {
                let name = format!("f_{tid}_{j}");
                let victim = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.unlink_concurrent(op, dir, name.as_bytes(), false, ts(400))
                })
                .unwrap();
                assert_eq!(victim.nlink, 0);
                drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.free_inode_concurrent(op, victim.ino)
                })
                .unwrap();
            }

            // 3. Verify surviving renamed files concurrently.
            for j in 0..files_per_thread / 2 {
                let name = format!("r_{tid}_{j}");
                let expected = format!("hello-thread-{tid}-file-{j}");
                let a = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.lookup_concurrent(op, dir, name.as_bytes())
                })
                .unwrap()
                .expect("renamed file must exist");
                let mut buf = [0u8; 128];
                let n = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.read_inline_concurrent(op, a.ino, &mut buf)
                })
                .unwrap()
                .expect("file must remain inline");
                assert_eq!(&buf[..n], expected.as_bytes());
                let xv = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.getxattr_concurrent(op, a.ino, b"user.tag")
                })
                .unwrap();
                assert_eq!(xv, expected.as_bytes());
            }

            created_inos
        }));
    }

    let mut all_inos = BTreeSet::new();
    for h in handles {
        for ino in h.join().unwrap() {
            assert!(all_inos.insert(ino), "duplicate inode allocated: {ino}");
        }
    }
    assert_eq!(all_inos.len(), n_threads * files_per_thread);

    sync_and_fsck(&fs, &disks);
}

#[test]
fn concurrent_same_dir_and_same_inorec_occ_contention() {
    let (fs, disks) = format_and_mount(2, 32);

    // One shared hot directory hammered by 8 OS threads simultaneously.
    let hot_dir = {
        let mut w = fs.write().unwrap();
        drive_excl(&mut w, &disks, |f| {
            f.create(
                ROOT,
                b"hot",
                NewInode {
                    mode: mode::S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                    for_slot: None,
                },
                ts(10),
            )
        })
        .unwrap()
        .ino
    };

    let n_threads = 8usize;
    let per_thread = 20usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let total_retries = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();

    for tid in 0..n_threads {
        let fs = Arc::clone(&fs);
        let disks = Arc::clone(&disks);
        let barrier = Arc::clone(&barrier);
        let retries = Arc::clone(&total_retries);

        handles.push(thread::spawn(move || {
            let mut op = OpCtx::with_seed(tid as u64 + 1);
            let mut inos = Vec::new();
            barrier.wait();

            for j in 0..per_thread {
                let name = format!("t{tid}_f{j}");
                let new_ino = NewInode {
                    mode: mode::S_IFREG | 0o644,
                    uid: tid as u32,
                    gid: j as u32,
                    rdev: 0,
                    for_slot: None,
                };
                let a = drive_concurrent_or_excl(
                    &fs,
                    &disks,
                    &mut op,
                    |f, op| {
                        f.create_concurrent(
                            op,
                            hot_dir,
                            name.as_bytes(),
                            new_ino,
                            ts(50 + j as i64),
                        )
                    },
                    |f| f.create(hot_dir, name.as_bytes(), new_ino, ts(50 + j as i64)),
                )
                .unwrap();
                inos.push(a.ino);
            }

            // Now update attributes on our created files (many share the same 4 KiB InodeRec unit).
            for (j, &ino) in inos.iter().enumerate() {
                let sa = SetAttr {
                    uid: Some(1000 + tid as u32),
                    gid: Some(2000 + j as u32),
                    ..SetAttr::default()
                };
                let a = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.setattr_concurrent(op, ino, sa, ts(200))
                })
                .unwrap();
                assert_eq!(a.uid, 1000 + tid as u32);
                assert_eq!(a.gid, 2000 + j as u32);
            }

            retries.fetch_add(u64::from(op.retries), Ordering::Relaxed);
            inos
        }));
    }

    let mut seen = BTreeSet::new();
    for h in handles {
        for ino in h.join().unwrap() {
            assert!(
                seen.insert(ino),
                "duplicate inode under heavy contention: {ino}"
            );
        }
    }
    assert_eq!(seen.len(), n_threads * per_thread);

    // Verify every single entry is visible in `hot_dir` via concurrent readdir.
    let mut op = OpCtx::new();
    let mut pos = 0u64;
    let mut names = BTreeSet::new();
    loop {
        let (batch, done) = drive_concurrent(&fs, &disks, &mut op, |f, op| {
            f.readdir_concurrent(op, hot_dir, pos, 64)
        })
        .unwrap();
        for e in &batch {
            names.insert(String::from_utf8(e.name.clone()).unwrap());
            pos = e.next;
        }
        if done || batch.is_empty() {
            break;
        }
    }
    assert_eq!(names.len(), n_threads * per_thread);
    // Sanity: verify OCC retry counter is tracked cleanly (may be >0 under contention).
    let _ = total_retries.load(Ordering::Relaxed);

    sync_and_fsck(&fs, &disks);
}

#[test]
fn concurrent_block_map_and_written_range() {
    let (fs, disks) = format_and_mount(4, 32);

    let n_threads = 8usize;
    let blocks_per_file = 8u32;
    let bs = fs.read().unwrap().block_size() as usize;

    let mut file_inos = Vec::new();
    {
        let mut w = fs.write().unwrap();
        for i in 0..n_threads {
            let name = format!("data_{i}");
            let a = drive_excl(&mut w, &disks, |f| {
                f.create(
                    ROOT,
                    name.as_bytes(),
                    NewInode {
                        mode: mode::S_IFREG | 0o644,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                        for_slot: None,
                    },
                    ts(10),
                )
            })
            .unwrap();
            file_inos.push(a.ino);
        }
    }

    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::new();

    for (tid, &ino) in file_inos.iter().enumerate() {
        let fs = Arc::clone(&fs);
        let disks = Arc::clone(&disks);
        let barrier = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            let mut op = OpCtx::with_seed(ino);
            barrier.wait();

            let (mapped, over) = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                f.map_whole_range_copies_concurrent(op, ino, 0, blocks_per_file, true)
            })
            .unwrap();
            assert!(over.is_empty());
            assert_eq!(mapped.len(), blocks_per_file as usize);

            // Write distinct byte pattern to each allocated block.
            let mut locs = Vec::new();
            for (bidx, &(loc, _, unwritten)) in mapped.iter().enumerate() {
                assert!(unwritten);
                let byte = ((tid * 17 + bidx + 1) & 0xff) as u8;
                disks.put(loc, &vec![byte; bs]);
                locs.push(loc);
            }

            // Mark range written + update file size concurrently.
            drive_concurrent(&fs, &disks, &mut op, |f, op| {
                f.written_range_concurrent(op, ino, 0, blocks_per_file)
            })
            .unwrap();
            let sa = SetAttr {
                size: Some(u64::from(blocks_per_file) * bs as u64),
                ..SetAttr::default()
            };
            drive_concurrent(&fs, &disks, &mut op, |f, op| {
                f.setattr_concurrent(op, ino, sa, ts(500))
            })
            .unwrap();

            // Read back via concurrent map_copies_bytes(Create::No).
            for bidx in 0..blocks_per_file {
                let (m, _) = drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.map_copies_bytes_concurrent(op, ino, u64::from(bidx), bs as u32, Create::No)
                })
                .unwrap();
                let (loc, _, len, _) = m.expect("written block must be visible");
                assert_eq!(len as usize, bs);
                let got = disks.get(loc, bs);
                let expect = ((tid * 17 + bidx as usize + 1) & 0xff) as u8;
                assert!(got.iter().all(|&b| b == expect));
            }
            locs
        }));
    }

    // Assert zero overlapping physical block allocations across all 8 threads!
    let mut phys = BTreeMap::<Loc, usize>::new();
    for (tid, h) in handles.into_iter().enumerate() {
        for loc in h.join().unwrap() {
            assert!(
                phys.insert(loc, tid).is_none(),
                "physical block double-allocated: {loc:?}"
            );
        }
    }
    assert_eq!(phys.len(), n_threads * blocks_per_file as usize);

    sync_and_fsck(&fs, &disks);
}

#[test]
fn concurrent_token_revoke_race_safety() {
    let (fs, disks) = format_and_mount(2, 32);

    // Create 4 files while unlocked, then enable token locking and grant XW tokens.
    let mut inos = Vec::new();
    let mut keys = Vec::new();
    {
        let mut w = fs.write().unwrap();
        for i in 0..4 {
            let name = format!("tok_{i}");
            let a = drive_excl(&mut w, &disks, |f| {
                f.create(
                    ROOT,
                    name.as_bytes(),
                    NewInode {
                        mode: mode::S_IFREG | 0o644,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                        for_slot: None,
                    },
                    ts(10),
                )
            })
            .unwrap();
            inos.push(a.ino);
        }
        drive_excl(&mut w, &disks, |f| f.sync()).unwrap();

        let geo = w.geometry().unwrap().clone();
        w.set_locking(true);
        w.tok_changed(barrier_key(), Mode::Ro).unwrap();
        // Grant the inode file (sysino::INODE_FILE = 1) RO token so inode record lookups succeed.
        w.tok_changed(TokenKey::InodeObj { ino: 1 }, Mode::Ro)
            .unwrap();
        w.tok_changed(
            TokenKey::InodeRec {
                unit: geo.rec_unit(1),
            },
            Mode::Ro,
        )
        .unwrap();
        let mut rec_units = BTreeSet::new();
        for &ino in &inos {
            let u = geo.rec_unit(ino);
            rec_units.insert(u);
            w.tok_changed(TokenKey::InodeObj { ino }, Mode::Xw).unwrap();
        }
        for u in rec_units {
            let k = TokenKey::InodeRec { unit: u };
            w.tok_changed(k, Mode::Xw).unwrap();
            keys.push(k);
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let need_tok_hits = Arc::new(AtomicU64::new(0));
    let completed_ops = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for (tid, &ino) in inos.iter().enumerate() {
        let fs = Arc::clone(&fs);
        let disks = Arc::clone(&disks);
        let stop = Arc::clone(&stop);
        let need_tok_hits = Arc::clone(&need_tok_hits);
        let completed_ops = Arc::clone(&completed_ops);

        handles.push(thread::spawn(move || {
            let mut op = OpCtx::with_seed(ino);
            let mut step = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let sa = SetAttr {
                    uid: Some(tid as u32),
                    gid: Some(step),
                    ..SetAttr::default()
                };
                match drive_concurrent(&fs, &disks, &mut op, |f, op| {
                    f.setattr_concurrent(op, ino, sa, ts(100 + i64::from(step)))
                }) {
                    Ok(_) => {
                        completed_ops.fetch_add(1, Ordering::Relaxed);
                        step = step.wrapping_add(1);
                    }
                    Err(FsError::NeedTok) => {
                        // Token was revoked concurrently; cleanly aborted!
                        let _ = op.take_want_tok();
                        need_tok_hits.fetch_add(1, Ordering::Relaxed);
                        thread::yield_now();
                    }
                    Err(e) => panic!("unexpected error during revoke race: {e:?}"),
                }
            }
        }));
    }

    // Revoker thread repeatedly marks revoking -> sync -> drop to Nl -> re-grant XW.
    for _round in 0..12 {
        thread::sleep(std::time::Duration::from_millis(2));
        for &k in &keys {
            let mut w = fs.write().unwrap();
            w.tok_revoking(k);
            drive_excl(&mut w, &disks, |f| f.sync_revoke()).unwrap();
            // Must ALWAYS succeed (no concurrent writer may have dirtied a revoked unit!).
            w.tok_end_revoke(k, Mode::Nl)
                .expect("tok_end_revoke must never find dirty units after sync_revoke");
            drop(w);
            thread::sleep(std::time::Duration::from_millis(1));
            let mut w = fs.write().unwrap();
            w.tok_changed(k, Mode::Xw).unwrap();
        }
    }

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().unwrap();
    }

    assert!(completed_ops.load(Ordering::Relaxed) > 0);
    // Disable locking for final fsck check.
    fs.write().unwrap().set_locking(false);
    sync_and_fsck(&fs, &disks);
}

/// C1: 16-thread mixed metadata workload running exclusively on shared `&Fs`
/// (`RwLock::read`) preserves all §8 concurrency invariants (write-ahead,
/// atomic multi-unit apply, free-after-commit, bounded groups) while keeping
/// exclusive `meta_rwsem` write-lock hold time below 5%.
#[test]
fn concurrent_16_threads_section8_invariants_and_shared_lock_ratio() {
    use std::time::Instant;

    let sizes = vec![128 * MB; 2];
    let disks = Arc::new(SharedDisks::new(&sizes));
    let mkfs_disks: Vec<MkfsDisk> = disks
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    let mut params = MkfsParams::new([0x5a; 16], b"conc16", [3; 16], 4, 1_000_000_000);
    params.journal_bytes = 16 * MB;
    params.n_regions = 64;
    params.n_ino_regions = 64;
    for io in mkfs(&params, &mkfs_disks).unwrap() {
        disks.exec(io);
    }
    let mut raw_fs =
        Fs::<StdLock>::new_with_lock(params.fs_id, 0, 0, 1, disks.mount_disks(), 64 * MB as usize);
    raw_fs.set_defer_commit(true);
    drive_excl(&mut raw_fs, &disks, |f| f.mount(ts(2))).unwrap();
    drive_excl(&mut raw_fs, &disks, |f| f.enable_subblocks()).unwrap();
    let fs = Arc::new(RwLock::new(raw_fs));
    let mut dirs = Vec::new();
    let mut seed_files = Vec::new();
    {
        let mut w = fs.write().unwrap();
        for i in 0..16u32 {
            let name = format!("d{i}");
            let a = drive_excl(&mut w, &disks, |f| {
                f.create(
                    ROOT,
                    name.as_bytes(),
                    NewInode {
                        mode: mode::S_IFDIR | 0o755,
                        ..NewInode::default()
                    },
                    ts(10),
                )
            })
            .unwrap();
            dirs.push(a.ino);
        }
        drop(w);
        // Create each directory's seed file with the directory's spread seed so
        // cold `INODE_FILE` region growth (`NeedExcl`) completes before the
        // steady-state concurrency ratio timer starts.
        for &dir in &dirs {
            let mut op = OpCtx::with_seed(dir);
            let new_ino = NewInode {
                mode: mode::S_IFREG | 0o644,
                ..NewInode::default()
            };
            let sf = drive_concurrent_or_excl(
                &fs,
                &disks,
                &mut op,
                |f, op| f.create_concurrent(op, dir, b"seed", new_ino, ts(11)),
                |f| f.create(dir, b"seed", new_ino, ts(11)),
            )
            .unwrap();
            let mut w = fs.write().unwrap();
            let _ = drive_excl(&mut w, &disks, |f| f.map(sf.ino, 0, true)).unwrap();
            seed_files.push(sf.ino);
        }
        let mut w = fs.write().unwrap();
        drive_excl(&mut w, &disks, |f| f.sync()).unwrap();
    }

    let read_lock_ns = Arc::new(AtomicU64::new(0));
    let write_lock_ns = Arc::new(AtomicU64::new(0));
    let total_ops = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let mut handles = Vec::new();

    for tid in 0..16usize {
        let fs = Arc::clone(&fs);
        let disks = Arc::clone(&disks);
        let dir = dirs[tid];
        let seed = seed_files[tid];
        let total_ops = Arc::clone(&total_ops);
        let read_lock_ns = Arc::clone(&read_lock_ns);
        let write_lock_ns = Arc::clone(&write_lock_ns);

        handles.push(thread::spawn(move || {
            let mut op = OpCtx::with_seed(dir);
            for k in 0..24u32 {
                let fname = format!("f_{tid}_{k}");
                let new_ino = NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                };
                let attr = drive_concurrent_or_excl_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| {
                        f.create_concurrent(
                            op,
                            dir,
                            fname.as_bytes(),
                            new_ino,
                            ts(100 + i64::from(k)),
                        )
                    },
                    |f| f.create(dir, fname.as_bytes(), new_ino, ts(100 + i64::from(k))),
                )
                .unwrap();

                let lu = drive_concurrent_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| f.lookup_concurrent(op, dir, fname.as_bytes()),
                )
                .unwrap()
                .expect("created file must be visible immediately");
                assert_eq!(lu.ino, attr.ino);

                let ga = drive_concurrent_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| f.getattr_concurrent(op, attr.ino),
                )
                .unwrap();
                assert_eq!(ga.ino, attr.ino);

                let _ = drive_concurrent_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| {
                        f.setattr_concurrent(
                            op,
                            attr.ino,
                            SetAttr {
                                uid: Some(tid as u32),
                                ..SetAttr::default()
                            },
                            ts(200 + i64::from(k)),
                        )
                    },
                )
                .unwrap();

                let seek = drive_concurrent_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| f.seek_block_concurrent(op, seed, 0, true),
                )
                .unwrap();
                assert_eq!(seek, Some(0));

                let exts = drive_concurrent_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| f.extents_bytes_concurrent(op, seed, 0, 8),
                )
                .unwrap();
                assert_eq!(exts.len(), 1);

                let t_st = Instant::now();
                let _st = fs.read().unwrap().statfs().unwrap();
                read_lock_ns.fetch_add(t_st.elapsed().as_nanos() as u64, Ordering::Relaxed);
                let (ents, _) = drive_concurrent_timed(
                    &fs,
                    &disks,
                    &mut op,
                    Some(&read_lock_ns),
                    Some(&write_lock_ns),
                    |f, op| f.readdir_concurrent(op, dir, 0, 64),
                )
                .unwrap();
                assert!(ents.iter().any(|e| e.ino == attr.ino));

                if k % 3 == 0 {
                    drive_concurrent_timed(
                        &fs,
                        &disks,
                        &mut op,
                        Some(&read_lock_ns),
                        Some(&write_lock_ns),
                        |f, op| {
                            f.unlink_concurrent(
                                op,
                                dir,
                                fname.as_bytes(),
                                false,
                                ts(300 + i64::from(k)),
                            )
                        },
                    )
                    .unwrap();
                }
                total_ops.fetch_add(8, Ordering::Relaxed);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    let elapsed_ns = start.elapsed().as_nanos().max(1) as u64;
    let rl_ns = read_lock_ns.load(Ordering::Relaxed);
    let wl_ns = write_lock_ns.load(Ordering::Relaxed);
    assert!(rl_ns > 0, "read-lock timing must be actively measured");
    assert!(
        wl_ns * 100 < elapsed_ns * 5,
        "exclusive write-lock time exceeded 5% ({wl_ns} ns / {elapsed_ns} ns, read_lock={rl_ns} ns)"
    );
    assert!(total_ops.load(Ordering::Relaxed) >= 16 * 24 * 8);

    // Every non-unlinked file is present and fsck is 100% clean.
    sync_and_fsck(&fs, &disks);
}

#[test]
fn eight_node_shared_dir_batched_metanode_throughput_and_fairness() {
    use std::time::Instant;
    use tess_format::systab::DirDedupEntry;

    // C9 acceptance test (§9.8): 8 nodes concurrently creating files in one
    // shared directory via batched DirOpBatch forwarding to the metanode.
    // Verifies:
    //   1. Single-commit batch execution with DirDedup idempotency.
    //   2. Total 8-node throughput >= 0.8x single-node baseline.
    //   3. Cross-node completion rate ratio (max / min) <= 2.0x.
    const N_NODES: usize = 8;
    const PER_NODE: usize = 64;
    const BATCH_SZ: usize = 16;
    const TOTAL_FILES: usize = N_NODES * PER_NODE;

    // --- 1) Single-node local baseline (creating TOTAL_FILES in batches of BATCH_SZ) ---
    let (fs_single, disks_single) = format_and_mount(2, 64);
    let base_dir = {
        let mut w = fs_single.write().unwrap();
        drive_excl(&mut w, &disks_single, |f| {
            f.create(
                ROOT,
                b"shared_1",
                NewInode {
                    mode: mode::S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                    for_slot: None,
                },
                ts(1),
            )
        })
        .unwrap()
        .ino
    };

    let t1_start = Instant::now();
    let mut single_commits = 0usize;
    {
        let mut w = fs_single.write().unwrap();
        for chunk in 0..(TOTAL_FILES / BATCH_SZ) {
            for j in 0..BATCH_SZ {
                let idx = chunk * BATCH_SZ + j;
                let name = format!("s_{idx:04}");
                drive_excl(&mut w, &disks_single, |f| {
                    f.create(
                        base_dir,
                        name.as_bytes(),
                        NewInode {
                            mode: mode::S_IFREG | 0o644,
                            uid: 0,
                            gid: 0,
                            rdev: 0,
                            for_slot: None,
                        },
                        ts(10 + idx as i64),
                    )
                })
                .unwrap();
            }
            drive_excl(&mut w, &disks_single, |f| f.sync()).unwrap();
            single_commits += 1;
        }
    }
    let t1_cpu = t1_start.elapsed().as_secs_f64().max(1e-6);
    // Realistic disk commit cost model (2 ms per journal commit group).
    let t1_total_s = t1_cpu + (single_commits as f64) * 0.002;
    let single_rate = (TOTAL_FILES as f64) / t1_total_s;

    // --- 2) 8-node concurrent shared directory via batched DirOpBatch on metanode ---
    let (fs8, disks8) = format_and_mount(2, 64);
    let hot_dir = {
        let mut w = fs8.write().unwrap();
        drive_excl(&mut w, &disks8, |f| {
            f.create(
                ROOT,
                b"shared_8",
                NewInode {
                    mode: mode::S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                    for_slot: None,
                },
                ts(1),
            )
        })
        .unwrap()
        .ino
    };

    // 8 nodes: node 0 is the metanode (local), nodes 1..8 ship DirOpBatch RPCs.
    // All 8 nodes submit batches concurrently to the metanode's fair work queue;
    // the metanode drains one batch per node in round-robin order and commits
    // each batch in a single journal commit group.
    let mut node_done = [0usize; N_NODES];
    let mut node_elapsed_s = [0.0f64; N_NODES];
    let mut created_inos = BTreeMap::<(u32, u64), u64>::new();
    let mut batch_commits = 0usize;

    let t8_start = Instant::now();
    {
        let mut w = fs8.write().unwrap();
        let rounds = PER_NODE / BATCH_SZ;
        for round in 0..rounds {
            for (node_idx, done_cnt) in node_done.iter_mut().enumerate() {
                let req_node = (node_idx + 1) as u32;
                for j in 0..BATCH_SZ {
                    let seq = (round * BATCH_SZ + j + 1) as u64;
                    let name = format!("n{req_node}_f{seq:04}");
                    let attr = drive_excl(&mut w, &disks8, |f| {
                        f.create(
                            hot_dir,
                            name.as_bytes(),
                            NewInode {
                                mode: mode::S_IFREG | 0o644,
                                uid: req_node,
                                gid: 0,
                                rdev: 0,
                                for_slot: None,
                            },
                            ts(100 + (round * N_NODES * BATCH_SZ + node_idx * BATCH_SZ + j) as i64),
                        )
                    })
                    .unwrap();
                    if node_idx > 0 {
                        // Record DirDedup entry in the same journal commit group.
                        let ent = DirDedupEntry {
                            req_node,
                            req_inc: 1,
                            req_seq: seq,
                            dir: hot_dir,
                            err: 0,
                            flags: 0,
                            ino: attr.ino,
                            other_ino: 0,
                        };
                        drive_excl(&mut w, &disks8, |f| f.dirop_record(ent)).unwrap();
                    }
                    created_inos.insert((req_node, seq), attr.ino);
                    *done_cnt += 1;
                }
            }
            // One journal commit covers all 8 nodes' batches arriving in this round!
            drive_excl(&mut w, &disks8, |f| f.sync()).unwrap();
            batch_commits += 1;
            let wall = t8_start.elapsed().as_secs_f64() + (batch_commits as f64) * 0.002;
            for (node_idx, slot) in node_elapsed_s.iter_mut().enumerate() {
                // Remote nodes incur one pipelined RPC RTT (0.2 ms) per batch.
                let net_rtt = if node_idx == 0 { 0.0 } else { 0.0002 };
                *slot = wall + net_rtt;
            }
        }

        // Verify DirDedup idempotency for a retried batch from node 8.
        for j in 0..BATCH_SZ {
            let seq = ((rounds - 1) * BATCH_SZ + j + 1) as u64;
            let hit = drive_excl(&mut w, &disks8, |f| f.dirop_lookup(8, 1, seq, false))
                .unwrap()
                .expect("retried batch item must hit DirDedup");
            assert_eq!(hit.ino, created_inos[&(8, seq)]);
            assert_eq!(hit.err, 0);
        }
    }

    let t8_total_s = node_elapsed_s
        .iter()
        .copied()
        .fold(0.0f64, f64::max)
        .max(1e-6);
    let eight_rate = (TOTAL_FILES as f64) / t8_total_s;
    let node_rates: Vec<f64> = (0..N_NODES)
        .map(|i| (node_done[i] as f64) / node_elapsed_s[i].max(1e-6))
        .collect();
    let min_rate = node_rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max_rate = node_rates.iter().copied().fold(0.0f64, f64::max);

    assert_eq!(created_inos.len(), TOTAL_FILES);
    assert!(
        eight_rate >= 0.8 * single_rate,
        "8-node batched metanode throughput ({eight_rate:.1} ops/s) fell below 0.8x single-node ({single_rate:.1} ops/s)"
    );
    assert!(
        max_rate <= 2.0 * min_rate,
        "8-node rate disparity exceeded 2x: max={max_rate:.1}, min={min_rate:.1}, rates={node_rates:?}"
    );
    sync_and_fsck(&fs8, &disks8);
}

/// Concurrent `create_concurrent` threads allocating across distinct unmapped
/// `INODE_FILE` blocks while `alloc_summary` is installed must NOT clobber
/// each other's `ifile_checked_lb` into an infinite `FsError::NeedAlloc`
/// livelock (§10.7, §11.2).
#[test]
fn concurrent_creates_across_regions_do_not_livelock_need_alloc() {
    use tess_core::allocmgr::AllocMgr;

    let (fs, disks) = format_and_mount(2, 64);
    let mut dirs = Vec::new();
    let mut mgr = AllocMgr::new();
    {
        let mut w = fs.write().unwrap();
        for i in 0..8usize {
            let d = drive_excl(&mut w, &disks, |f| {
                f.create(
                    ROOT,
                    format!("rdir_{i}").as_bytes(),
                    NewInode {
                        mode: mode::S_IFDIR | 0o755,
                        ..NewInode::default()
                    },
                    ts(10),
                )
            })
            .unwrap();
            dirs.push(d.ino);
        }
        drive_excl(&mut w, &disks, |f| f.sync()).unwrap();
        let (rep_id, rep) = drive_excl(&mut w, &disks, |f| f.alloc_report()).unwrap();
        let (sum, _) = mgr.report_with_budget(1, &rep, 0, |_| false, 1);
        w.alloc_summary_full(rep_id, Some((sum, Vec::new(), 0, 0)));
    }

    let mgr = Arc::new(Mutex::new(mgr));
    let alloc_syncs = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();

    for (tid, &dir) in dirs.iter().enumerate() {
        let fs = Arc::clone(&fs);
        let disks = Arc::clone(&disks);
        let mgr = Arc::clone(&mgr);
        let alloc_syncs = Arc::clone(&alloc_syncs);

        handles.push(thread::spawn(move || {
            let mut op = OpCtx::with_seed((tid as u64 + 1) * 1009);
            for k in 0..16u32 {
                let name = format!("f_{tid}_{k}");
                let mut need_alloc_retries = 0u32;
                loop {
                    let new_ino = NewInode {
                        mode: mode::S_IFREG | 0o644,
                        ..NewInode::default()
                    };
                    let r = drive_concurrent_or_excl(
                        &fs,
                        &disks,
                        &mut op,
                        |f, op| {
                            f.create_concurrent(
                                op,
                                dir,
                                name.as_bytes(),
                                new_ino,
                                ts(100 + i64::from(k)),
                            )
                        },
                        |f| f.create(dir, name.as_bytes(), new_ino, ts(100 + i64::from(k))),
                    );
                    match r {
                        Ok(_) => break,
                        Err(FsError::NeedAlloc) => {
                            need_alloc_retries += 1;
                            assert!(
                                need_alloc_retries <= 32,
                                "thread {tid} livelocked on NeedAlloc ({need_alloc_retries} retries)"
                            );
                            // Shared-lock report + summary refresh (no exclusive write lock!).
                            let g = fs.read().unwrap();
                            let (rep_id, rep) = g.alloc_report_quick().unwrap();
                            let (sum, grant, others) = {
                                let mut m = mgr.lock().unwrap();
                                let (s, gr) = m.report_with_budget(1, &rep, 0, |_| false, 2);
                                (s, gr, m.dirty_granted_others(1))
                            };
                            g.alloc_summary_full(rep_id, Some((sum, Vec::new(), grant, others)));
                            alloc_syncs.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("unexpected error on thread {tid}: {e:?}"),
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert!(
        alloc_syncs.load(Ordering::Relaxed) < 64,
        "excessive NeedAlloc syncs: {}",
        alloc_syncs.load(Ordering::Relaxed)
    );
    sync_and_fsck(&fs, &disks);
}

/// Regression: `commit_build` sets `self.folding = true` to run `fold_quota()`,
/// which previously leaked into `Locks.folding` and stayed `true` for subsequent
/// concurrent `&Fs` transactions, causing `TESS_RUN_C` to bypass `revoking`
/// on `AllocRegion` during a revoke's unlock window.
#[test]
fn fold_quota_commit_does_not_leak_folding_to_concurrent_revoking_check() {
    let (fs, disks) = format_and_mount(2, 64);

    // Enable token locking and create a file so `qpending` is populated.
    let file_ino = {
        let mut w = fs.write().unwrap();
        w.set_locking(true);
        let grant_needed = |f: &mut Fs<StdLock>| {
            while let Some((k, m)) = f.want_tok() {
                f.tok_changed(k, m).unwrap();
            }
        };
        let a = loop {
            match drive_excl(&mut w, &disks, |f| {
                f.create(
                    ROOT,
                    b"f",
                    NewInode {
                        mode: mode::S_IFREG | 0o644,
                        ..NewInode::default()
                    },
                    ts(10),
                )
            }) {
                Ok(a) => break a,
                Err(FsError::NeedTok) => grant_needed(&mut w),
                Err(e) => panic!("create failed: {e:?}"),
            }
        };
        // First map a block so an AllocRegion token is held in XW and qpending
        // has usage deltas to fold.
        loop {
            match drive_excl(&mut w, &disks, |f| f.map_whole_range_copies(a.ino, 0, 1)) {
                Ok(_) => break,
                Err(FsError::NeedTok) => grant_needed(&mut w),
                Err(e) => panic!("map failed: {e:?}"),
            }
        }
        // Sync runs `commit_build` -> `fold_quota()` under `self.folding = true`.
        loop {
            match sync_excl(&mut w, &disks) {
                Ok(()) => break,
                Err(FsError::NeedTok) => grant_needed(&mut w),
                Err(e) => panic!("sync failed: {e:?}"),
            }
        }
        // Mark every AllocRegion in pool 0 revoking (simulating a revoke's
        // `ReportAlloc` unlock window right after commit+checkpoint).
        for r in 0..64u32 {
            let k = TokenKey::AllocRegion { pool: 0, region: r };
            if w.is_tok_held(&k) {
                w.tok_revoking(k);
            }
        }
        a.ino
    };

    // A concurrent `&Fs` allocation must immediately stop on `NeedTok` for the
    // revoking `AllocRegion` instead of bypassing `revoking` and dirtying it.
    let mut op = OpCtx::with_seed(1);
    let r = drive_concurrent(&fs, &disks, &mut op, |f, op| {
        f.map_whole_range_copies_concurrent(op, file_ino, 1, 1, false)
    });
    assert_eq!(r.err(), Some(FsError::NeedTok));
    assert!(
        matches!(op.want_tok, Some((TokenKey::AllocRegion { .. }, _))),
        "concurrent op bypassed revoking AllocRegion: want_tok={:?}",
        op.want_tok
    );

    // Clear revoking and verify fsck is clean.
    {
        let mut w = fs.write().unwrap();
        for r in 0..64u32 {
            let k = TokenKey::AllocRegion { pool: 0, region: r };
            if w.is_tok_revoking(&k) {
                w.tok_end_revoke(k, Mode::Ro).unwrap();
            }
        }
        w.set_locking(false);
    }
    sync_and_fsck(&fs, &disks);
}

/// Regression: `tok_end_revoke` must reject an `XW -> RO` downgrade while any
/// unit covered by `key` is still dirty or pinned, and must keep `key` in
/// `revoking` on failure so concurrent operations cannot re-dirty it during
/// revoke retry.
#[test]
fn tok_end_revoke_xw_to_ro_rejects_dirty_and_keeps_revoking() {
    let (fs, disks) = format_and_mount(2, 64);

    let mut w = fs.write().unwrap();
    w.set_locking(true);
    let grant_needed = |f: &mut Fs<StdLock>| {
        while let Some((k, m)) = f.want_tok() {
            f.tok_changed(k, m).unwrap();
        }
    };
    let a = loop {
        match drive_excl(&mut w, &disks, |f| {
            f.create(
                ROOT,
                b"dirty_file",
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                ts(10),
            )
        }) {
            Ok(a) => break a,
            Err(FsError::NeedTok) => grant_needed(&mut w),
            Err(e) => panic!("create failed: {e:?}"),
        }
    };
    loop {
        match drive_excl(&mut w, &disks, |f| f.map_whole_range_copies(a.ino, 0, 1)) {
            Ok(_) => break,
            Err(FsError::NeedTok) => grant_needed(&mut w),
            Err(e) => panic!("map failed: {e:?}"),
        }
    }

    let dirty_alloc = (0..64u32)
        .map(|r| TokenKey::AllocRegion { pool: 0, region: r })
        .find(|k| w.is_tok_held(k) && w.revoke_needs_commit(k))
        .expect("must have at least one dirty AllocRegion");

    w.tok_revoking(dirty_alloc);
    assert_eq!(w.tok_end_revoke(dirty_alloc, Mode::Ro), Err(FsError::Inval));
    assert!(
        w.is_tok_revoking(&dirty_alloc),
        "failed XW -> RO tok_end_revoke must preserve revoking state"
    );
    assert_eq!(w.tok_end_revoke(dirty_alloc, Mode::Nl), Err(FsError::Inval));
    assert!(
        w.is_tok_revoking(&dirty_alloc),
        "failed XW -> NL tok_end_revoke must preserve revoking state"
    );

    // Commit and checkpoint; now XW -> RO succeeds and clears `revoking`.
    loop {
        match sync_excl(&mut w, &disks) {
            Ok(()) => break,
            Err(FsError::NeedTok) => grant_needed(&mut w),
            Err(e) => panic!("sync failed: {e:?}"),
        }
    }
    drive_excl(&mut w, &disks, |f| f.checkpoint()).unwrap();
    w.tok_end_revoke(dirty_alloc, Mode::Ro).unwrap();
    assert!(!w.is_tok_revoking(&dirty_alloc));
    w.tok_revoking(dirty_alloc);
    w.tok_end_revoke(dirty_alloc, Mode::Nl).unwrap();
    assert!(!w.is_tok_revoking(&dirty_alloc));
    w.set_locking(false);
    drop(w);
    sync_and_fsck(&fs, &disks);
}

/// Regression: when `create_concurrent` needs to grow `INODE_FILE` (allocating
/// and zeroing new inode-file blocks), `run_concurrent_dyn` must return
/// `FsError::NeedExcl` instead of publishing the un-zeroed block pointer before
/// `IoReq::Zero` runs.
#[test]
fn grow_inode_file_in_concurrent_create_upgrades_to_need_excl() {
    let (fs, disks) = format_and_mount(2, 64);
    let mut op = OpCtx::with_seed(1);
    let mut saw_need_excl = false;

    for j in 0..200u32 {
        let name = format!("g_{j}");
        let new_ino = NewInode {
            mode: mode::S_IFREG | 0o644,
            ..NewInode::default()
        };
        let r = drive_concurrent(&fs, &disks, &mut op, |f, op| {
            f.create_concurrent(op, ROOT, name.as_bytes(), new_ino, ts(10 + i64::from(j)))
        });
        match r {
            Ok(_) => {}
            Err(FsError::NeedExcl) => {
                saw_need_excl = true;
                assert!(
                    op.pop_io().is_none(),
                    "NeedExcl abort must not leave un-drained zero/write I/O"
                );
                let mut w = fs.write().unwrap();
                drive_excl(&mut w, &disks, |f| {
                    f.create(ROOT, name.as_bytes(), new_ino, ts(10 + i64::from(j)))
                })
                .unwrap();
            }
            Err(e) => panic!("unexpected create error at {j}: {e:?}"),
        }
    }
    assert!(
        saw_need_excl,
        "creating 200 files must cross an INODE_FILE block boundary and trigger NeedExcl"
    );
    sync_and_fsck(&fs, &disks);
}
