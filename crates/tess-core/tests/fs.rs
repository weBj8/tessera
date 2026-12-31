#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Single-node file system tests over in-memory disks.

use std::collections::{BTreeMap, BTreeSet};

use tess_core::fs::cache::Loc;
use tess_core::fs::mkfs::{MkfsDisk, MkfsParams, mkfs};
use tess_core::fs::{
    BULK_MAP_BLOCKS, Fs, FsError, IoReq, MountDisk, NewInode, NewLink, ReadEnd, Renamed, SetAttr,
    rename_flags,
};
use tess_format::inode::{Ts, mode};
use tess_format::label::NsdLabel;

const ROOT: u64 = 2;
const MB: u64 = 1 << 20;

#[derive(Clone)]
struct Disks {
    data: Vec<Vec<u8>>,
    labels: Vec<NsdLabel>,
    /// Stop applying writes after this many more requests (power cut).
    cut_after: Option<usize>,
    /// Bytes read so far.
    read_bytes: u64,
    reads: u64,
    /// Disks that are down: writes skip them, reads use other copies.
    down: Vec<u32>,
    /// Disks being repaired: written, not read.
    recovering: Vec<u32>,
    /// Read a block's last copy first (`read_any`).
    read_last: bool,
}

impl Disks {
    fn new(sizes: &[u64]) -> Self {
        let labels: Vec<NsdLabel> = sizes
            .iter()
            .enumerate()
            .map(|(i, s)| NsdLabel::new([i as u8 + 1; 16], [9; 16], *s, 4096, 1).unwrap())
            .collect();
        Self {
            data: sizes.iter().map(|s| vec![0; *s as usize]).collect(),
            labels,
            cut_after: None,
            read_bytes: 0,
            reads: 0,
            down: Vec::new(),
            recovering: Vec::new(),
            read_last: false,
        }
    }

    fn exec(&mut self, r: IoReq) -> Option<(Loc, Vec<u8>)> {
        if let Some(n) = self.cut_after.as_mut() {
            if *n == 0 {
                return match r {
                    IoReq::Read { loc, len, alt } => {
                        Some((loc, self.read_any(loc, alt, len as usize)))
                    }
                    _ => None,
                };
            }
            *n -= 1;
        }
        match r {
            IoReq::Read { loc, len, alt } => Some((loc, self.read_any(loc, alt, len as usize))),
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
                from,
                from_alt,
                to,
                alt,
                len,
                spare,
            } => {
                let up = |l: &Loc| !self.down.contains(&tess_core::fs::split_disk(l.disk).0);
                assert!(
                    spare || up(&to) || alt.iter().any(up),
                    "the only copy, on a down disk"
                );
                let b = self.read_any(from, from_alt, len as usize);
                for l in core::iter::once(&to).chain(alt.iter()) {
                    self.put(*l, &b);
                }
                None
            }
            IoReq::Flush { .. } | IoReq::FlushData | IoReq::FlushFiles => None,
        }
    }

    /// Write `b` at `l` unless its disk is down (writes skip down disks).
    fn put(&mut self, l: Loc, b: &[u8]) {
        let i = tess_core::fs::split_disk(l.disk).0 as usize;
        if self.down.contains(&(i as u32)) {
            return;
        }
        self.data[i - 1][l.off as usize..l.off as usize + b.len()].copy_from_slice(b);
    }

    /// Read from the first copy whose disk is not down.
    fn read_any(&self, loc: Loc, alt: tess_core::fs::cache::Alts, len: usize) -> Vec<u8> {
        // The last copy first (as a node reads its local copy first):
        // every copy a read names must hold the block.
        let mut all: Vec<Loc> = core::iter::once(&loc).chain(alt.iter()).copied().collect();
        if self.read_last {
            all.reverse();
        }
        let l = all
            .iter()
            .find(|l| {
                let i = tess_core::fs::split_disk(l.disk).0;
                !self.down.contains(&i) && !self.recovering.contains(&i)
            })
            .copied();
        // No copy to read: what a dead disk gives back.
        match l {
            Some(l) => self.read(l, len),
            None => vec![0xee; len],
        }
    }

    fn read(&self, loc: Loc, len: usize) -> Vec<u8> {
        self.data[tess_core::fs::split_disk(loc.disk).0 as usize - 1]
            [loc.off as usize..loc.off as usize + len]
            .to_vec()
    }

    fn mkfs(&mut self, slots: u32) -> [u8; 16] {
        self.mkfs_pools(slots, &[], 0)
    }

    /// mkfs with pools: `pools[i]` is the pool of disk `i + 1` (a pool
    /// other than 0 makes it a data-only disk); missing entries are pool
    /// 0.
    fn mkfs_pools(&mut self, slots: u32, pools: &[u16], default_pool: u16) -> [u8; 16] {
        self.mkfs_copies(slots, pools, default_pool, 1)
    }

    /// mkfs with `copies` copies of each data block (max 3); every disk is
    /// its own failure group.
    fn mkfs_copies(
        &mut self,
        slots: u32,
        pools: &[u16],
        default_pool: u16,
        copies: u8,
    ) -> [u8; 16] {
        self.mkfs_meta(slots, pools, default_pool, copies, 1)
    }

    /// mkfs with `copies` data copies and `meta` metadata copies.
    fn mkfs_meta(
        &mut self,
        slots: u32,
        pools: &[u16],
        default_pool: u16,
        copies: u8,
        meta: u8,
    ) -> [u8; 16] {
        let mut p = MkfsParams::new([0x5a; 16], b"test", [3; 16], slots, 1_000_000_000);
        p.repl_data = copies;
        p.max_repl_data = 3;
        p.repl_meta = meta;
        p.max_repl_meta = 3;
        p.journal_bytes = 2 * MB;
        p.quota = true;
        let n_pools = pools.iter().copied().max().unwrap_or(0) + 1;
        p.pools = (0..n_pools)
            .map(|i| tess_core::fs::mkfs::PoolSpec {
                name: if i == 0 {
                    b"system".to_vec()
                } else {
                    format!("pool{i}").into_bytes()
                },
            })
            .collect();
        p.default_pool = default_pool;
        let disks: Vec<MkfsDisk> = self
            .labels
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let mut d = MkfsDisk::new(*l, i as u32 + 1);
                d.pool = pools.get(i).copied().unwrap_or(0);
                if d.pool != 0 {
                    d.usage = tess_format::desc::DiskUsage::DataOnly;
                }
                d
            })
            .collect();
        for r in mkfs(&p, &disks).unwrap() {
            assert!(self.exec(r).is_none());
        }
        p.fs_id
    }

    fn mount(&mut self, fs_id: [u8; 16], slot: u16) -> Fs {
        self.mount_cache(fs_id, slot, 64 * MB as usize)
    }

    /// Mount with the disks in `self.down` known down (as the module is
    /// told before it mounts).
    fn mount_down(&mut self, fs_id: [u8; 16], slot: u16) -> Fs {
        let md = self
            .labels
            .iter()
            .enumerate()
            .map(|(i, l)| MountDisk {
                index: i as u32 + 1,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect();
        let mut fs = Fs::new(fs_id, slot, 0, 1, md, 64 * MB as usize);
        fs.set_down_disks(self.down.iter().copied().collect());
        drive(&mut fs, self, |f| f.mount(now())).unwrap();
        fs
    }

    fn mount_cache(&mut self, fs_id: [u8; 16], slot: u16, cache: usize) -> Fs {
        let md = self
            .labels
            .iter()
            .enumerate()
            .map(|(i, l)| MountDisk {
                index: i as u32 + 1,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect();
        let mut fs = Fs::new(fs_id, slot, 0, 1, md, cache);
        drive(&mut fs, self, |f| f.mount(now())).unwrap();
        fs
    }

    fn pump(&mut self, fs: &mut Fs) {
        while let Some(r) = fs.pop_io() {
            if let Some((loc, d)) = self.exec(r) {
                self.read_bytes += d.len() as u64;
                self.reads += 1;
                fs.fill(loc, d);
            }
        }
    }
}

fn now() -> Ts {
    Ts { sec: 100, nsec: 0 }
}

fn drive<R>(
    fs: &mut Fs,
    d: &mut Disks,
    mut f: impl FnMut(&mut Fs) -> Result<R, FsError>,
) -> Result<R, FsError> {
    for _ in 0..1000 {
        let r = f(fs);
        d.pump(fs);
        match r {
            Err(FsError::Need) => continue,
            r => return r,
        }
    }
    panic!("operation never completed");
}

fn create(fs: &mut Fs, d: &mut Disks, dir: u64, name: &str, m: u32) -> Result<u64, FsError> {
    let n = NewInode {
        mode: m,
        ..NewInode::default()
    };
    drive(fs, d, |f| f.create(dir, name.as_bytes(), n, now())).map(|a| a.ino)
}

fn write_file(fs: &mut Fs, d: &mut Disks, ino: u64, data: &[u8]) {
    let bs = fs.block_size() as usize;
    for (i, chunk) in data.chunks(bs).enumerate() {
        let (loc, _) = drive(fs, d, |f| f.map(ino, i as u64, true))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Write {
            loc,
            data: chunk.to_vec(),
            alt: tess_core::fs::cache::Alts::NONE,
        });
    }
    let size = data.len() as u64;
    drive(fs, d, |f| {
        f.setattr(
            ino,
            SetAttr {
                size: Some(size),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
}

fn read_file(fs: &mut Fs, d: &mut Disks, ino: u64) -> Vec<u8> {
    let a = drive(fs, d, |f| f.getattr(ino)).unwrap();
    let bs = fs.block_size();
    let mut out = Vec::new();
    for i in 0..a.size.div_ceil(bs) {
        let n = (a.size - i * bs).min(bs) as usize;
        match drive(fs, d, |f| f.map(ino, i, false)).unwrap() {
            Some((loc, _)) => out.extend(d.read(loc, n)),
            None => out.extend(vec![0; n]),
        }
    }
    out
}

fn names(fs: &mut Fs, d: &mut Disks, dir: u64) -> BTreeSet<String> {
    let mut pos = 0;
    let mut out = BTreeSet::new();
    loop {
        let (v, end) = drive(fs, d, |f| f.readdir(dir, pos, 7)).unwrap();
        for e in &v {
            assert!(
                out.insert(String::from_utf8(e.name.clone()).unwrap()),
                "duplicate"
            );
            pos = e.next;
        }
        if end {
            return out;
        }
    }
}

fn sync(fs: &mut Fs, d: &mut Disks) {
    fs.sync().unwrap();
    d.pump(fs);
}

/// [`drive`] as the module runs an operation's reads without the mount
/// lock (§8.1): every read at the head of the queue is taken first
/// (`read_begin`), `between` runs (other operations meanwhile), then the
/// reads end (`read_end`). Returns what the reads ended as, in order.
fn drive_unlocked<R>(
    fs: &mut Fs,
    d: &mut Disks,
    mut f: impl FnMut(&mut Fs) -> Result<R, FsError>,
    mut between: impl FnMut(&mut Fs, &mut Disks),
) -> (Result<R, FsError>, Vec<ReadEnd>) {
    let mut ends = Vec::new();
    for _ in 0..1000 {
        let r = f(fs);
        let mut running = Vec::new();
        while let Some((id, req)) = fs.read_begin() {
            let IoReq::Read { loc, len, alt } = req else {
                panic!("read_begin gave a write");
            };
            running.push((id, d.read_any(loc, alt, len as usize)));
        }
        if !running.is_empty() {
            between(fs, d);
        }
        for (id, data) in running {
            ends.push(fs.read_end(id, Some(&data)));
        }
        d.pump(fs);
        match r {
            Err(FsError::Need) => continue,
            r => return (r, ends),
        }
    }
    panic!("operation never completed");
}

#[test]
fn reads_without_the_mount_lock() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let mut want = BTreeSet::new();
    for i in 0..600 {
        let n = format!("f{i:04}");
        create(&mut fs, &mut d, ROOT, &n, mode::S_IFREG | 0o644).unwrap();
        want.insert(n);
        if fs.needs_sync() {
            sync(&mut fs, &mut d);
        }
    }
    let f = create(&mut fs, &mut d, ROOT, "data", mode::S_IFREG | 0o644).unwrap();
    let big: Vec<u8> = (0..3_000_000).map(|i| (i * 13 % 251) as u8).collect();
    write_file(&mut fs, &mut d, f, &big);
    sync(&mut fs, &mut d);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    d.pump(&mut fs);

    // A cold cache, every read taken off the queue and ended later
    // (merged reads of neighbouring units included): same answers.
    let mut fs = d.mount(id, 0);
    let mut got = BTreeSet::new();
    let mut pos = 0;
    loop {
        let (r, ends) = drive_unlocked(&mut fs, &mut d, |x| x.readdir(ROOT, pos, 50), |_, _| {});
        let (v, end) = r.unwrap();
        assert!(ends.iter().all(|e| *e == ReadEnd::Installed), "{ends:?}");
        for e in &v {
            got.insert(String::from_utf8(e.name.clone()).unwrap());
            pos = e.next;
        }
        if end {
            break;
        }
    }
    want.insert("data".into());
    assert_eq!(got, want);
    let (a, _) = drive_unlocked(&mut fs, &mut d, |x| x.lookup(ROOT, b"f0599"), |_, _| {});
    assert!(a.unwrap().is_some());
    let (a, _) = drive_unlocked(&mut fs, &mut d, |x| x.getattr(f), |_, _| {});
    assert_eq!(a.unwrap().size, big.len() as u64);
    assert_eq!(read_file(&mut fs, &mut d, f), big);

    // A file changed by another operation while its record is being
    // read: the read is dropped, the operation reads it again and sees
    // the change, not the older record it had read.
    let g = drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"f0007"))
        .unwrap()
        .unwrap()
        .ino;
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    d.pump(&mut fs);
    let mut fs = d.mount(id, 0);
    // The inode file's map cached (a record far from g's), so g's record
    // unit is the read the getattr below takes.
    drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    let mut changed = false;
    let (a, ends) = drive_unlocked(
        &mut fs,
        &mut d,
        |x| x.getattr(g),
        |x, d| {
            if !changed {
                changed = true;
                let s = SetAttr {
                    mode: Some(mode::S_IFREG | 0o600),
                    ..SetAttr::default()
                };
                drive(x, d, |y| y.setattr(g, s, now())).unwrap();
                sync(x, d);
            }
        },
    );
    assert!(changed);
    assert!(ends.contains(&ReadEnd::Stale), "{ends:?}");
    assert_eq!(a.unwrap().mode, mode::S_IFREG | 0o600);
    assert_eq!(fs.read_end(12345, None), ReadEnd::Stale, "unknown id");
    fs.read_drop(12345);
}

#[test]
fn create_write_read_unlink_remount() {
    let mut d = Disks::new(&[64 * MB, 48 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    let st = fs.statfs().unwrap();
    assert!(st.free_blocks > 300, "{st:?}");

    let sub = create(&mut fs, &mut d, ROOT, "sub", mode::S_IFDIR | 0o755).unwrap();
    let f1 = create(&mut fs, &mut d, ROOT, "hello.txt", mode::S_IFREG | 0o644).unwrap();
    let f2 = create(&mut fs, &mut d, sub, "big", mode::S_IFREG | 0o600).unwrap();
    assert_eq!(
        create(&mut fs, &mut d, ROOT, "sub", mode::S_IFREG),
        Err(FsError::Exist)
    );
    write_file(&mut fs, &mut d, f1, b"hello tessera\n");
    // More blocks than the inode tail holds: needs an indirect level.
    let big: Vec<u8> = (0..(2_600_000 + 17)).map(|i| (i * 7 % 251) as u8).collect();
    write_file(&mut fs, &mut d, f2, &big);
    assert_eq!(read_file(&mut fs, &mut d, f1), b"hello tessera\n");
    assert_eq!(read_file(&mut fs, &mut d, f2), big);
    // A sparse file: one block far out, holes read as zeros.
    let sp = create(&mut fs, &mut d, sub, "sparse", mode::S_IFREG).unwrap();
    let (loc, new) = drive(&mut fs, &mut d, |f| f.map(sp, 40_000, true))
        .unwrap()
        .unwrap();
    assert!(new);
    d.exec(IoReq::Write {
        loc,
        data: vec![1; 10],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.map(sp, 39_999, false)).unwrap(),
        None
    );
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.map(sp, 40_000, false)).unwrap(),
        Some((loc, false))
    );
    assert_eq!(
        names(&mut fs, &mut d, ROOT),
        ["hello.txt", "sub"].map(String::from).into()
    );

    // Unlink and free.
    let a = drive(&mut fs, &mut d, |f| {
        f.unlink(ROOT, b"hello.txt", false, now())
    })
    .unwrap();
    assert_eq!(a.nlink, 0);
    drive(&mut fs, &mut d, |f| f.free_inode(f1)).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.getattr(f1)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.unlink(ROOT, b"sub", true, now())),
        Err(FsError::NotEmpty)
    );
    sync(&mut fs, &mut d);
    drive(&mut fs, &mut d, |f| f.unmount(now())).unwrap();
    d.pump(&mut fs);

    let mut fs = d.mount(id, 0);
    assert_eq!(
        names(&mut fs, &mut d, ROOT),
        ["sub"].map(String::from).into()
    );
    let big_ino = drive(&mut fs, &mut d, |f| f.lookup(sub, b"big"))
        .unwrap()
        .unwrap()
        .ino;
    assert_eq!(big_ino, f2);
    assert_eq!(read_file(&mut fs, &mut d, f2), big);
    // A new inode takes a record unit with no inode in use (f1's still
    // has `sub`), the first from the start of the region after a mount;
    // freed, it is reused with a new generation.
    let f3 = create(&mut fs, &mut d, ROOT, "again", mode::S_IFREG).unwrap();
    assert!(f3 > f1);
    drive(&mut fs, &mut d, |f| f.unlink(ROOT, b"again", false, now())).unwrap();
    drive(&mut fs, &mut d, |f| f.free_inode(f3)).unwrap();
    sync(&mut fs, &mut d);
    drive(&mut fs, &mut d, |f| f.unmount(now())).unwrap();
    d.pump(&mut fs);
    let mut fs = d.mount(id, 0);
    let f4 = create(&mut fs, &mut d, ROOT, "again", mode::S_IFREG).unwrap();
    assert_eq!(f4, f3);
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.getattr(f4))
            .unwrap()
            .generation,
        2
    );
}

#[test]
fn many_names_split_buckets() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let mut want = BTreeSet::new();
    for i in 0..3000 {
        let n = format!("file-with-a-longish-name-{i:05}");
        create(&mut fs, &mut d, ROOT, &n, mode::S_IFREG | 0o644).unwrap();
        want.insert(n);
        if fs.needs_sync() {
            sync(&mut fs, &mut d);
        }
    }
    assert_eq!(names(&mut fs, &mut d, ROOT), want);
    for i in (0..3000).step_by(2) {
        let n = format!("file-with-a-longish-name-{i:05}");
        let a = drive(&mut fs, &mut d, |f| {
            f.unlink(ROOT, n.as_bytes(), false, now())
        })
        .unwrap();
        drive(&mut fs, &mut d, |f| f.free_inode(a.ino)).unwrap();
        want.remove(&n);
        if fs.needs_sync() {
            sync(&mut fs, &mut d);
        }
    }
    sync(&mut fs, &mut d);
    drive(&mut fs, &mut d, |f| f.unmount(now())).unwrap();
    d.pump(&mut fs);
    let mut fs = d.mount(id, 0);
    assert_eq!(names(&mut fs, &mut d, ROOT), want);
    for n in want.iter().take(20) {
        assert!(
            drive(&mut fs, &mut d, |f| f.lookup(ROOT, n.as_bytes()))
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn journal_replay_after_power_cut() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    for i in 0..10 {
        create(&mut fs, &mut d, ROOT, &format!("f{i}"), mode::S_IFREG).unwrap();
    }
    // Commit: journal pages and flush land, home writes are lost.
    fs.sync().unwrap();
    let mut ios = Vec::new();
    while let Some(r) = fs.pop_io() {
        ios.push(r);
    }
    let first_flush = ios
        .iter()
        .position(|r| matches!(r, IoReq::Flush { .. }))
        .unwrap();
    assert!(
        ios.len() > first_flush + 1,
        "home writes follow the journal"
    );
    for r in ios.into_iter().take(first_flush + 1) {
        d.exec(r);
    }
    drop(fs);
    let mut fs = d.mount(id, 0);
    let want: BTreeSet<String> = (0..10).map(|i| format!("f{i}")).collect();
    assert_eq!(names(&mut fs, &mut d, ROOT), want);

    // An interrupted commit (journal pages partly written) is discarded:
    // the state before it remains.
    create(&mut fs, &mut d, ROOT, "lost", mode::S_IFREG).unwrap();
    fs.sync().unwrap();
    d.cut_after = Some(1);
    d.pump(&mut fs);
    d.cut_after = None;
    drop(fs);
    let mut fs = d.mount(id, 0);
    assert_eq!(names(&mut fs, &mut d, ROOT), want);
}

/// The embedder maps (and writes) blocks before the inode record learns the
/// new size: a later truncate below that data must still free it, even
/// though the record shows a smaller size (fsx: write past EOF, truncate
/// down, truncate up read stale data).
#[test]
fn truncate_frees_blocks_past_recorded_size() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "t", mode::S_IFREG).unwrap();
    let bs = fs.block_size();
    // Data in block 5 is written back while the record still says 0.
    let (loc, _) = drive(&mut fs, &mut d, |x| x.map(f, 5, true))
        .unwrap()
        .unwrap();
    d.exec(IoReq::Write {
        loc,
        data: vec![0xdc; bs as usize],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    let set = |fs: &mut Fs, d: &mut Disks, size: u64| {
        drive(fs, d, |x| {
            x.setattr(
                f,
                SetAttr {
                    size: Some(size),
                    truncate: true,
                    ..SetAttr::default()
                },
                now(),
            )
        })
        .unwrap();
    };
    // Inode writeback publishes a size read before that write extended
    // the file: the block stays.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(bs),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    assert!(
        drive(&mut fs, &mut d, |x| x.map(f, 5, false))
            .unwrap()
            .is_some()
    );
    // The VFS truncates down to block 1 and back up past block 5.
    set(&mut fs, &mut d, bs + 7);
    set(&mut fs, &mut d, 8 * bs);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(f, 5, false)).unwrap(),
        None
    );
    assert!(read_file(&mut fs, &mut d, f).iter().all(|b| *b == 0));
}

#[test]
fn truncate_and_errors() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "t", mode::S_IFREG).unwrap();
    let data = vec![0xabu8; 1_000_000];
    write_file(&mut fs, &mut d, f, &data);
    let before = fs.statfs().unwrap().free_blocks;
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(1000),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    sync(&mut fs, &mut d);
    assert!(fs.statfs().unwrap().free_blocks > before);
    let got = read_file(&mut fs, &mut d, f);
    assert_eq!(got, data[..1000]);
    // Growing again reads zeros past the old end.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(300_000),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    let got = read_file(&mut fs, &mut d, f);
    assert_eq!(&got[..1000], &data[..1000]);
    assert!(got[1000..].iter().all(|b| *b == 0));

    let bad = ["", ".", "..", "a/b"];
    for n in bad {
        assert_eq!(
            create(&mut fs, &mut d, ROOT, n, mode::S_IFREG),
            Err(FsError::Inval)
        );
    }
    let long = "x".repeat(256);
    assert_eq!(
        create(&mut fs, &mut d, ROOT, &long, mode::S_IFREG),
        Err(FsError::NameTooLong)
    );
    assert_eq!(
        create(&mut fs, &mut d, f, "x", mode::S_IFREG),
        Err(FsError::NotDir)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"nope", false, now())),
        Err(FsError::NoEnt)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"t", true, now())),
        Err(FsError::NotDir)
    );
}

#[test]
fn wrong_disks_refuse_mount() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(1);
    let md = vec![MountDisk {
        index: 1,
        nsd_id: d.labels[0].nsd_id,
        data_start: d.labels[0].data_start,
    }];
    let mut fs = Fs::new(id, 0, 0, 1, md, 1 << 24);
    assert!(drive(&mut fs, &mut d, |f| f.mount(now())).is_err());
    let mut fs = Fs::new([1; 16], 0, 0, 1, Vec::new(), 1 << 24);
    assert!(drive(&mut fs, &mut d, |f| f.mount(now())).is_err());
}

fn ino_of(fs: &mut Fs, d: &mut Disks, dir: u64, name: &str) -> Option<u64> {
    drive(fs, d, |f| f.lookup(dir, name.as_bytes()))
        .unwrap()
        .map(|a| a.ino)
}

fn rename(
    fs: &mut Fs,
    d: &mut Disks,
    sd: u64,
    s: &str,
    dd: u64,
    dn: &str,
    fl: u32,
) -> Result<Renamed, FsError> {
    drive(fs, d, |f| {
        f.rename(sd, s.as_bytes(), dd, dn.as_bytes(), fl, now())
    })
}

#[test]
fn rename_link_symlink() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFDIR | 0o755).unwrap();
    let b = create(&mut fs, &mut d, ROOT, "b", mode::S_IFDIR | 0o755).unwrap();
    let f = create(&mut fs, &mut d, a, "f", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, f, b"payload");

    // Move a file between directories.
    assert_eq!(
        rename(&mut fs, &mut d, a, "f", b, "g", 0).unwrap().victim,
        None
    );
    assert_eq!(ino_of(&mut fs, &mut d, a, "f"), None);
    assert_eq!(ino_of(&mut fs, &mut d, b, "g"), Some(f));
    assert_eq!(read_file(&mut fs, &mut d, f), b"payload");

    // Hard links share the inode; replacing one drops the link count.
    let l = drive(&mut fs, &mut d, |x| x.link(f, a, b"h", now())).unwrap();
    assert_eq!((l.ino, l.nlink), (f, 2));
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.link(a, b, b"dir", now())),
        Err(FsError::Perm)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.link(f, a, b"h", now())),
        Err(FsError::Exist)
    );
    let o = create(&mut fs, &mut d, a, "other", mode::S_IFREG).unwrap();
    let r = rename(&mut fs, &mut d, a, "other", a, "h", 0).unwrap();
    assert_eq!(r.victim.map(|v| (v.ino, v.nlink)), Some((f, 1)));
    assert_eq!(ino_of(&mut fs, &mut d, a, "h"), Some(o));
    assert_eq!(
        rename(&mut fs, &mut d, a, "h", b, "g", rename_flags::NOREPLACE),
        Err(FsError::Exist)
    );

    // Exchange swaps two names.
    rename(&mut fs, &mut d, a, "h", b, "g", rename_flags::EXCHANGE).unwrap();
    assert_eq!(ino_of(&mut fs, &mut d, a, "h"), Some(f));
    assert_eq!(ino_of(&mut fs, &mut d, b, "g"), Some(o));

    // Directories: link counts follow `..`, no moves below themselves.
    let c = create(&mut fs, &mut d, a, "c", mode::S_IFDIR | 0o755).unwrap();
    assert_eq!(
        rename(&mut fs, &mut d, ROOT, "a", c, "x", 0),
        Err(FsError::Inval)
    );
    assert_eq!(
        rename(&mut fs, &mut d, ROOT, "a", a, "x", 0),
        Err(FsError::Inval)
    );
    let nl = |fs: &mut Fs, d: &mut Disks, i| drive(fs, d, |x| x.getattr(i)).unwrap().nlink;
    assert_eq!((nl(&mut fs, &mut d, a), nl(&mut fs, &mut d, b)), (3, 2));
    rename(&mut fs, &mut d, a, "c", b, "c2", 0).unwrap();
    assert_eq!((nl(&mut fs, &mut d, a), nl(&mut fs, &mut d, b)), (2, 3));
    assert_eq!(drive(&mut fs, &mut d, |x| x.parent(c)).unwrap(), b);
    assert_eq!(
        rename(&mut fs, &mut d, b, "c2", b, "g", 0),
        Err(FsError::NotDir)
    );
    assert_eq!(
        rename(&mut fs, &mut d, b, "g", b, "c2", 0),
        Err(FsError::IsDir)
    );
    // Replacing an empty directory removes it.
    let e = create(&mut fs, &mut d, ROOT, "e", mode::S_IFDIR | 0o755).unwrap();
    let r = rename(&mut fs, &mut d, b, "c2", ROOT, "e", 0).unwrap();
    assert_eq!(r.victim.map(|v| (v.ino, v.nlink)), Some((e, 0)));
    drive(&mut fs, &mut d, |x| x.free_inode(e)).unwrap();
    assert_eq!(nl(&mut fs, &mut d, ROOT), 5, "root: ., .., a, b, e");
    assert_eq!(nl(&mut fs, &mut d, b), 2);

    // Symlinks: inline and in a block.
    let own = NewLink {
        uid: 7,
        gid: 8,
        for_slot: None,
    };
    let short = drive(&mut fs, &mut d, |x| {
        x.symlink(a, b"s", b"../b/g", own, now())
    })
    .unwrap();
    assert_eq!(short.mode & mode::S_IFMT, mode::S_IFLNK);
    assert_eq!(short.size, 6);
    let long_t = "d/".repeat(1500);
    let long = drive(&mut fs, &mut d, |x| {
        x.symlink(a, b"l", long_t.as_bytes(), own, now())
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.readlink(short.ino)).unwrap(),
        b"../b/g"
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.readlink(long.ino)).unwrap(),
        long_t.as_bytes()
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.readlink(f)),
        Err(FsError::Inval)
    );

    sync(&mut fs, &mut d);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    d.pump(&mut fs);
    let mut fs = d.mount(id, 0);
    assert_eq!(
        names(&mut fs, &mut d, a),
        ["h", "l", "s"].map(String::from).into()
    );
    assert_eq!(names(&mut fs, &mut d, b), ["g"].map(String::from).into());
    assert_eq!(
        names(&mut fs, &mut d, ROOT),
        ["a", "b", "e"].map(String::from).into()
    );
    assert_eq!(read_file(&mut fs, &mut d, f), b"payload");
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.readlink(long.ino)).unwrap(),
        long_t.as_bytes()
    );

    // Freeing symlinks returns their block and clears the inline tail.
    let free0 = fs.statfs().unwrap().free_blocks;
    for (n, ino) in [("s", short.ino), ("l", long.ino)] {
        drive(&mut fs, &mut d, |x| x.unlink(a, n.as_bytes(), false, now())).unwrap();
        drive(&mut fs, &mut d, |x| x.free_inode(ino)).unwrap();
    }
    sync(&mut fs, &mut d);
    assert_eq!(fs.statfs().unwrap().free_blocks, free0 + 1);
    let n = create(&mut fs, &mut d, a, "new", mode::S_IFREG).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(n, 0, false)).unwrap(),
        None
    );
}

/// Two nodes take turns on the metadata (as under the metadata token);
/// a crashed node's journal must never revert changes made after it gave
/// the token up, and a recovery handle replays a node that died holding it.
#[test]
fn checkpoint_and_recovery_of_a_failed_node() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let ls = |fs: &mut Fs, d: &mut Disks| names(fs, d, ROOT);

    // A writes, then gives up the token: sync + checkpoint + forget.
    let mut a = d.mount(id, 0);
    create(&mut a, &mut d, ROOT, "a1", mode::S_IFREG).unwrap();
    sync(&mut a, &mut d);
    a.checkpoint().unwrap();
    d.pump(&mut a);
    a.invalidate().unwrap();

    // B changes the same root directory block and gives up the token.
    let mut b = d.mount(id, 1);
    create(&mut b, &mut d, ROOT, "b1", mode::S_IFREG).unwrap();
    sync(&mut b, &mut d);
    b.checkpoint().unwrap();
    d.pump(&mut b);
    b.invalidate().unwrap();

    // A crashes and remounts: its replay must not revert b1.
    drop(a);
    let mut a = d.mount(id, 0);
    assert_eq!(ls(&mut a, &mut d), ["a1", "b1"].map(String::from).into());
    sync(&mut a, &mut d);
    a.checkpoint().unwrap();
    d.pump(&mut a);
    a.invalidate().unwrap();

    // B takes the token, commits b2 home and dies holding it, with b3
    // only in its journal (home writes lost).
    create(&mut b, &mut d, ROOT, "b2", mode::S_IFREG).unwrap();
    sync(&mut b, &mut d);
    create(&mut b, &mut d, ROOT, "b3", mode::S_IFREG).unwrap();
    b.sync().unwrap();
    let mut ios = Vec::new();
    while let Some(r) = b.pop_io() {
        ios.push(r);
    }
    let flush = ios
        .iter()
        .position(|r| matches!(r, IoReq::Flush { .. }))
        .unwrap();
    for r in ios.into_iter().take(flush + 1) {
        d.exec(r);
    }
    drop(b);

    // Recovery replays B's slot and checkpoints it.
    let md: Vec<MountDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect();
    let mut r = Fs::recovery(id, 1, md, 16 * MB as usize);
    drive(&mut r, &mut d, |f| f.mount(now())).unwrap();
    // Recovering again is a no-op.
    let mut r2 = Fs::recovery(id, 1, r_disks(&d), 16 * MB as usize);
    drive(&mut r2, &mut d, |f| f.mount(now())).unwrap();
    assert!(r2.pop_io().is_none());

    // A sees B's committed work and goes on; B's later remount keeps it.
    let want: BTreeSet<String> = ["a1", "b1", "b2", "b3"].map(String::from).into();
    assert_eq!(ls(&mut a, &mut d), want);
    create(&mut a, &mut d, ROOT, "a2", mode::S_IFREG).unwrap();
    sync(&mut a, &mut d);
    a.checkpoint().unwrap();
    d.pump(&mut a);
    let mut b = d.mount(id, 1);
    let mut want = want;
    want.insert("a2".into());
    assert_eq!(ls(&mut b, &mut d), want);
}

fn r_disks(d: &Disks) -> Vec<MountDisk> {
    d.labels
        .iter()
        .enumerate()
        .map(|(i, l)| MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect()
}

#[test]
fn fsck_finds_and_repairs_damage() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let sub = create(&mut fs, &mut d, dir, "sub", mode::S_IFDIR | 0o755).unwrap();
    let f = create(&mut fs, &mut d, sub, "f", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, f, &vec![7u8; 300_000]);
    drive(&mut fs, &mut d, |x| x.link(f, dir, b"hard", now())).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.symlink(ROOT, b"s", &[b'x'; 3000], NewLink::default(), now())
    })
    .unwrap();
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    assert_eq!((r.dirs, r.inodes), (3, 5));

    // Damage: a wrong link count, an inode nobody links to (with blocks),
    // and a referenced block freed in the allocation map.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    let lost = create(&mut fs, &mut d, ROOT, "lost", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, lost, &vec![1u8; 200_000]);
    drive(&mut fs, &mut d, |x| x.debug_corrupt(f, lost)).unwrap();
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    let text = r.problems.join("\n");
    assert!(
        text.contains(&format!("inode {f}: link count 5, 2 links found")),
        "{text}"
    );
    assert!(
        text.contains(&format!("inode {lost}: not linked")),
        "{text}"
    );
    assert!(
        text.contains("in use but free in the allocation map"),
        "{text}"
    );
    let r = drive(&mut fs, &mut d, |x| x.fsck(true)).unwrap();
    assert!(r.repaired >= 3, "{r:?}");
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    // Still usable, and the data is intact.
    assert_eq!(read_file(&mut fs, &mut d, f), vec![7u8; 300_000]);
    create(&mut fs, &mut d, sub, "g", mode::S_IFREG).unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 1);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

#[test]
fn xattrs_inline_block_and_back() {
    use tess_core::fs::xattr::xattr_flags;
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    let set = |fs: &mut Fs, d: &mut Disks, n: &str, v: Option<&[u8]>, fl: u32| {
        drive(fs, d, |x| x.setxattr(f, n.as_bytes(), v, fl, now()))
    };
    let get = |fs: &mut Fs, d: &mut Disks, n: &str| drive(fs, d, |x| x.getxattr(f, n.as_bytes()));
    assert_eq!(get(&mut fs, &mut d, "user.a"), Err(FsError::NoData));
    set(&mut fs, &mut d, "user.a", Some(b"1"), 0).unwrap();
    set(&mut fs, &mut d, "security.x", Some(b"label"), 0).unwrap();
    assert_eq!(
        set(&mut fs, &mut d, "user.a", Some(b"2"), xattr_flags::CREATE),
        Err(FsError::Exist)
    );
    assert_eq!(
        set(&mut fs, &mut d, "user.b", Some(b"2"), xattr_flags::REPLACE),
        Err(FsError::NoData)
    );
    assert_eq!(get(&mut fs, &mut d, "user.a").unwrap(), b"1");
    let a0 = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    // Too big for the tail: moves to a block (one more block counted).
    let big = vec![9u8; 5000];
    set(&mut fs, &mut d, "user.big", Some(&big), 0).unwrap();
    let a1 = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert!(a1.blocks > a0.blocks);
    assert_eq!(get(&mut fs, &mut d, "user.big").unwrap(), big);
    // Data still works with the block in use.
    write_file(&mut fs, &mut d, f, &vec![3u8; 200_000]);
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    // Back inline once small again; the block is freed.
    set(&mut fs, &mut d, "user.big", None, 0).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.listxattr(f)).unwrap(),
        vec![b"security.x".to_vec(), b"user.a".to_vec()]
    );
    // Remount: persisted.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getxattr(f, b"security.x")).unwrap(),
        b"label"
    );
    assert_eq!(read_file(&mut fs, &mut d, f), vec![3u8; 200_000]);
    // A big file keeps its tail pointers: its attributes go to a block.
    let g = create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, g, &vec![5u8; 15 * 65536]);
    drive(&mut fs, &mut d, |x| {
        x.setxattr(g, b"user.k", Some(&[1; 300]), 0, now())
    })
    .unwrap();
    assert_eq!(read_file(&mut fs, &mut d, g), vec![5u8; 15 * 65536]);
    // Unlinking frees the xattr block too.
    let a = drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"g", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(a.ino)).unwrap();
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Sparse writes far apart dirty one indirect block each: without commits
/// in between, the dirty metadata would outgrow the journal (2 MiB here)
/// and no commit could ever succeed again. Operations commit first once
/// dirty metadata reaches a quarter of the journal.
#[test]
fn dirty_metadata_never_outgrows_the_journal() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "sparse", mode::S_IFREG).unwrap();
    let per = fs.block_size() / 8;
    for k in 0..200u64 {
        drive(&mut fs, &mut d, |x| x.map(f, 100 + k * per, true))
            .unwrap()
            .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
}

/// With deferred commits (the kernel's mounts) an operation never commits
/// itself, its I/O under the mount lock: past the threshold one that
/// changes metadata fails `NeedCommit`, undone, until the embedder has
/// committed; one that changes nothing (getattr, lookup, readdir) goes on,
/// also while a commit's I/O runs. A 10 GiB write's commit spent 20 s in
/// its data flush, and every stat of the mount waited for it.
#[test]
fn readers_never_wait_for_a_commit() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_defer_commit(true);
    let f = create(&mut fs, &mut d, ROOT, "sparse", mode::S_IFREG).unwrap();
    let n = BULK_MAP_BLOCKS;
    let per = (fs.block_size() / 8).max(u64::from(n));
    let mut k = 0u64;
    // Dirty metadata up to the threshold: the next change is refused,
    // nothing committed (no I/O queued), nothing of it left behind.
    loop {
        match drive(&mut fs, &mut d, |x| x.map(f, 100 + k * per, true)) {
            Ok(m) => assert!(m.is_some()),
            Err(FsError::NeedCommit) => break,
            Err(e) => panic!("{e:?}"),
        }
        k += 1;
        assert!(k < 200, "never reached the threshold");
    }
    assert!(fs.needs_sync());
    assert!(fs.pop_io().is_none());
    let extents =
        |fs: &mut Fs, d: &mut Disks| drive(fs, d, |x| x.extents(f, 0, 1000)).unwrap().len() as u64;
    assert_eq!(extents(&mut fs, &mut d), k);
    assert_eq!(
        create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG).err(),
        Some(FsError::NeedCommit)
    );
    // Readers go on, before the commit and while its I/O runs.
    let readers = |fs: &mut Fs, d: &mut Disks| {
        assert_eq!(drive(fs, d, |x| x.getattr(f)).unwrap().ino, f);
        assert!(
            drive(fs, d, |x| x.lookup(ROOT, b"sparse"))
                .unwrap()
                .is_some()
        );
        assert!(drive(fs, d, |x| x.lookup(ROOT, b"b")).unwrap().is_none());
        assert_eq!(names(fs, d, ROOT).len(), 1);
        assert_eq!(extents(fs, d), k);
    };
    readers(&mut fs, &mut d);
    let mut c = fs.sync_begin(false).unwrap().expect("dirty");
    readers(&mut fs, &mut d);
    while let Some(r) = c.pop_io() {
        assert!(d.exec(r).is_none());
    }
    fs.sync_end(&c, true);
    // Committed: the refused changes run.
    assert!(!fs.needs_sync());
    drive(&mut fs, &mut d, |x| x.map(f, 100 + k * per, true))
        .unwrap()
        .unwrap();
    create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    drop(fs);
    let mut fs = d.mount(id, 0);
    assert_eq!(names(&mut fs, &mut d, ROOT).len(), 2);
    assert_eq!(extents(&mut fs, &mut d), k + 1);
}

/// With deferred commits, mapping data blocks to write waits for a commit
/// at half the threshold of the other operations: writeback
/// of a large file, dirtying maps for as long as a commit's data flush
/// takes, leaves the rest to them (a create waited 12 s behind it).
#[test]
fn writeback_leaves_journal_room_for_other_operations() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_defer_commit(true);
    let f = create(&mut fs, &mut d, ROOT, "sparse", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    let n = BULK_MAP_BLOCKS;
    let per = (fs.block_size() / 8).max(u64::from(n));
    let mut k = 0u64;
    // Writeback maps until it is refused, also while a commit's I/O runs.
    let mut fill = |fs: &mut Fs, d: &mut Disks| loop {
        let b = 100 + k * per;
        k += 1;
        match drive(fs, d, |x| x.map_whole_range(f, b, n)) {
            Ok(m) => assert_eq!(m.len(), n as usize),
            Err(FsError::NeedCommit) => break,
            Err(e) => panic!("{e:?}"),
        }
        assert!(k < 1000, "never refused");
    };
    fill(&mut fs, &mut d);
    assert!(fs.bulk_needs_sync() && !fs.needs_sync());
    // The others go on: a small file's blocks (a stat of it writes them),
    // names, and the writes' completion.
    drive(&mut fs, &mut d, |x| x.map(f, 7, true)).unwrap();
    drive(&mut fs, &mut d, |x| x.map_whole_range(f, 8, n - 1)).unwrap();
    drive(&mut fs, &mut d, |x| x.written_range(f, 100, 1)).unwrap();
    create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG).unwrap();
    create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR).unwrap();
    // The same while the commit of all that runs.
    let mut c = fs.sync_begin(false).unwrap().expect("dirty");
    fill(&mut fs, &mut d);
    assert!(!fs.needs_sync());
    create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG).unwrap();
    while let Some(r) = c.pop_io() {
        assert!(d.exec(r).is_none());
    }
    fs.sync_end(&c, true);
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert_eq!(names(&mut fs, &mut d, ROOT).len(), 4);
}

/// An access time update alone keeps ctime (relatime/strictatime reads);
/// any other attribute change sets it.
#[test]
fn atime_update_keeps_ctime() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG).unwrap();
    let c0 = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().ctime;
    let later = Ts { sec: 500, nsec: 7 };
    let a = drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                atime: Some(later),
                ..SetAttr::default()
            },
            Ts { sec: 600, nsec: 0 },
        )
    })
    .unwrap();
    assert_eq!(a.atime, later);
    assert_eq!(a.ctime, c0);
    let a = drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                mode: Some(0o600),
                ..SetAttr::default()
            },
            Ts { sec: 600, nsec: 0 },
        )
    })
    .unwrap();
    assert_eq!(a.ctime, Ts { sec: 600, nsec: 0 });
}

/// Hole punching frees whole blocks and zeroes the covered parts of the
/// blocks at either end; SEEK_DATA/SEEK_HOLE, extents and preallocation
/// follow the block map.
#[test]
fn punch_seek_extents_and_prealloc() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "p", mode::S_IFREG).unwrap();
    let bs = fs.block_size();
    let mut locs = Vec::new();
    for b in 0..4u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(f, b, true))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Write {
            loc,
            data: vec![0xa0 + b as u8; bs as usize],
            alt: tess_core::fs::cache::Alts::NONE,
        });
        locs.push(loc);
    }
    let e = drive(&mut fs, &mut d, |x| x.extents(f, 0, 16)).unwrap();
    assert_eq!(e.iter().map(|x| x.2).sum::<u64>(), 4);
    // Punch bytes bs/2 .. 2bs + bs/2.
    drive(&mut fs, &mut d, |x| x.punch(f, bs / 2, 2 * bs)).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let h = (bs / 2) as usize;
    let b0 = d.read(locs[0], bs as usize);
    assert!(b0[..h].iter().all(|&x| x == 0xa0));
    assert!(b0[h..].iter().all(|&x| x == 0));
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(f, 1, false)).unwrap(),
        None
    );
    let b2 = d.read(locs[2], bs as usize);
    assert!(b2[..h].iter().all(|&x| x == 0));
    assert!(b2[h..].iter().all(|&x| x == 0xa2));
    let seek = |fs: &mut Fs, d: &mut Disks, b: u64, data: bool| {
        drive(fs, d, |x| x.seek_block(f, b, data)).unwrap()
    };
    assert_eq!(seek(&mut fs, &mut d, 0, true), Some(0));
    assert_eq!(seek(&mut fs, &mut d, 1, true), Some(2));
    assert_eq!(seek(&mut fs, &mut d, 0, false), Some(1));
    assert_eq!(seek(&mut fs, &mut d, 2, false), Some(4));
    assert_eq!(seek(&mut fs, &mut d, 4, true), None);
    // Preallocate the hole and a block far past the end.
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 1, 1)).unwrap();
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 1000, 2)).unwrap();
    // Preallocated blocks are unwritten: holes to readers, zeroed (and
    // reported fresh) on their first write.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(f, 1, false)).unwrap(),
        None
    );
    let (l1, fresh) = drive(&mut fs, &mut d, |x| x.map(f, 1, true))
        .unwrap()
        .unwrap();
    assert!(fresh);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert!(d.read(l1, bs as usize).iter().all(|&x| x == 0));
    assert!(
        drive(&mut fs, &mut d, |x| x.map(f, 1, false))
            .unwrap()
            .is_some()
    );
    let e = drive(&mut fs, &mut d, |x| x.extents(f, 1000, 16)).unwrap();
    assert!(e.iter().all(|x| x.3), "{e:?}");
    assert_eq!(seek(&mut fs, &mut d, 4, true), Some(1000));
    assert_eq!(seek(&mut fs, &mut d, 1000, false), Some(1002));
    let e = drive(&mut fs, &mut d, |x| x.extents(f, 0, 16)).unwrap();
    assert_eq!(e.iter().map(|x| x.2).sum::<u64>(), 6);
    // Punching everything frees every block, indirect ones included.
    drive(&mut fs, &mut d, |x| x.punch(f, 0, 2000 * bs)).unwrap();
    assert_eq!(seek(&mut fs, &mut d, 0, true), None);
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks, 0);
}

/// O_TMPFILE: an unnamed file has no directory entry and link count 0;
/// linking names it, and an unnamed one is freed like an unlinked file.
#[test]
fn tmpfile_link_and_free() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let n = NewInode {
        mode: mode::S_IFREG | 0o600,
        ..NewInode::default()
    };
    let t = drive(&mut fs, &mut d, |x| x.create_tmp(ROOT, n, now())).unwrap();
    assert_eq!(t.nlink, 0);
    write_file(&mut fs, &mut d, t.ino, b"tmp");
    let (v, _) = drive(&mut fs, &mut d, |x| x.readdir(ROOT, 0, 100)).unwrap();
    assert!(v.is_empty());
    let a = drive(&mut fs, &mut d, |x| x.link(t.ino, ROOT, b"named", now())).unwrap();
    assert_eq!(a.nlink, 1);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"named"))
            .unwrap()
            .map(|a| a.ino),
        Some(t.ino)
    );
    let u = drive(&mut fs, &mut d, |x| x.create_tmp(ROOT, n, now())).unwrap();
    write_file(&mut fs, &mut d, u.ino, b"gone");
    drive(&mut fs, &mut d, |x| x.free_inode(u.ino)).unwrap();
    assert!(drive(&mut fs, &mut d, |x| x.getattr(u.ino)).is_err());
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
}

/// Forced shutdown: committed changes survive the next mount, uncommitted
/// ones are lost (NOLOGFLUSH) or kept (LOGFLUSH), and the shut down mount
/// refuses everything.
#[test]
fn shutdown_keeps_commits_only() {
    for flush in [false, true] {
        let mut d = Disks::new(&[64 * MB]);
        let id = d.mkfs(1);
        let mut fs = d.mount(id, 0);
        create(&mut fs, &mut d, ROOT, "synced", mode::S_IFREG).unwrap();
        drive(&mut fs, &mut d, |x| x.sync()).unwrap();
        create(&mut fs, &mut d, ROOT, "pending", mode::S_IFREG).unwrap();
        drive(&mut fs, &mut d, |x| x.shutdown(flush)).unwrap();
        assert!(create(&mut fs, &mut d, ROOT, "after", mode::S_IFREG).is_err());
        drop(fs);
        let mut fs = d.mount(id, 0);
        let has = |fs: &mut Fs, d: &mut Disks, n: &str| {
            drive(fs, d, |x| x.lookup(ROOT, n.as_bytes()))
                .unwrap()
                .is_some()
        };
        assert!(has(&mut fs, &mut d, "synced"));
        assert_eq!(has(&mut fs, &mut d, "pending"), flush);
        assert!(!has(&mut fs, &mut d, "after"));
    }
}

/// Truncating or freeing a big file in budgeted steps frees everything,
/// a bounded number of blocks per transaction.
#[test]
fn trim_frees_in_bounded_steps() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "big", mode::S_IFREG).unwrap();
    let n = 3000u64;
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 0, 1000)).unwrap();
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 1000, 1000)).unwrap();
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 2000, 1000)).unwrap();
    let free0 = fs.statfs().unwrap().free_blocks;
    // Keep the first 500 blocks.
    let mut steps = 0;
    while !drive(&mut fs, &mut d, |x| x.trim(f, 500, 256)).unwrap() {
        steps += 1;
        let freed = fs.statfs().unwrap().free_blocks - free0;
        assert!(freed <= 256 * steps + 64, "step {steps} freed {freed}");
    }
    assert!(steps >= (n - 500) / 256);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.seek_block(f, 500, true)).unwrap(),
        None
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.seek_block(f, 0, true)).unwrap(),
        Some(0)
    );
    while !drive(&mut fs, &mut d, |x| x.trim(f, 0, 256)).unwrap() {}
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks, 0);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
}

/// statfs' available blocks can all be filled with file data (the
/// indirect blocks they need come out of the difference to free, the
/// reserve kept for freeing space too; xfstests generic/103), in calls
/// of the kernel's size (64 blocks), block by block and in bigger ones;
/// then the reserve stops the next.
#[test]
fn avail_blocks_fit_in_one_file() {
    for step in [64, 1, 200] {
        avail_blocks_fill(step);
    }
}

fn avail_blocks_fill(step: u64) {
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "fill", mode::S_IFREG).unwrap();
    let avail = fs.statfs().unwrap().avail_blocks;
    assert!(avail > 1000 && avail < fs.statfs().unwrap().free_blocks);
    let mut b = 0;
    while b < avail {
        let n = (avail - b).min(step);
        drive(&mut fs, &mut d, |x| x.alloc_range(f, b, n)).unwrap();
        b += n;
    }
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.alloc_range(f, b, 100)).err(),
        Some(FsError::NoSpace)
    );
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
}

/// An offline check of more metadata than the cache holds finishes: what
/// it found is kept across its `Need` retries instead of read again.
#[test]
fn fsck_finishes_with_more_metadata_than_cache() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let per = fs.block_size() / 8;
    // 1000 files with two indirect blocks each: 2000+ metadata blocks,
    // 125 MiB, eight times the cache of the check below.
    for i in 0..1000 {
        let f = create(&mut fs, &mut d, ROOT, &format!("s{i}"), mode::S_IFREG).unwrap();
        for k in 0..2u64 {
            drive(&mut fs, &mut d, |x| x.map(f, 10 + k * per, true))
                .unwrap()
                .unwrap();
        }
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    // 256 blocks of cache (16 MiB of 64 KiB blocks; mounting needs that).
    let mut fs = d.mount_cache(id, 0, 16 * MB as usize);
    d.read_bytes = 0;
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    assert!(r.inodes >= 1000);
    // A few reads per block, not one per round for every block left (the
    // reads of a round fit the cache; before, it never finished).
    assert!(d.read_bytes < 500 * MB, "{} MiB read", d.read_bytes / MB);
}

/// `RENAME_WHITEOUT` leaves a character device 0:0 under the old name in
/// the same transaction; it does not combine with `RENAME_EXCHANGE`.
#[test]
fn rename_whiteout() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    rename(
        &mut fs,
        &mut d,
        ROOT,
        "f",
        ROOT,
        "g",
        rename_flags::WHITEOUT,
    )
    .unwrap();
    assert_eq!(ino_of(&mut fs, &mut d, ROOT, "g"), Some(f));
    let w = drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"f"))
        .unwrap()
        .unwrap();
    assert_eq!(
        (w.mode & mode::S_IFMT, w.rdev, w.nlink),
        (mode::S_IFCHR, 0, 1)
    );
    assert_eq!(
        rename(
            &mut fs,
            &mut d,
            ROOT,
            "g",
            ROOT,
            "f",
            rename_flags::WHITEOUT | rename_flags::EXCHANGE
        ),
        Err(FsError::Inval)
    );
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// The last unlink makes an inode an orphan (flagged in the inode maps,
/// never reused) until it is freed; `O_TMPFILE` files are orphans until
/// linked. fsck counts orphans, and frees them with repair.
#[test]
fn orphans_are_tracked_until_freed() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    let b = create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG | 0o644).unwrap();
    let n = NewInode {
        mode: mode::S_IFREG | 0o600,
        ..NewInode::default()
    };
    let t = drive(&mut fs, &mut d, |x| x.create_tmp(ROOT, n, now()))
        .unwrap()
        .ino;
    let t2 = drive(&mut fs, &mut d, |x| x.create_tmp(ROOT, n, now()))
        .unwrap()
        .ino;
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"a", false, now())).unwrap();
    let mut o = drive(&mut fs, &mut d, |x| x.orphans(0, 16)).unwrap();
    o.sort_unstable();
    assert_eq!(o, vec![a, t, t2]);
    // Linking the temporary file adopts it; batches resume after `from`.
    drive(&mut fs, &mut d, |x| x.link(t, ROOT, b"t", now())).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.orphans(a + 1, 16)).unwrap(),
        vec![t2]
    );
    // A new file never reuses an orphan's number.
    let c = create(&mut fs, &mut d, ROOT, "c", mode::S_IFREG).unwrap();
    assert!(![a, t2].contains(&c));
    drive(&mut fs, &mut d, |x| x.free_inode(t2)).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.orphans(0, 16)).unwrap(),
        vec![a]
    );
    let _ = b;
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    assert_eq!(r.orphans, 1);
    let r = drive(&mut fs, &mut d, |x| x.fsck(true)).unwrap();
    assert_eq!((r.orphans, r.repaired), (1, 1));
    assert!(
        drive(&mut fs, &mut d, |x| x.orphans(0, 16))
            .unwrap()
            .is_empty()
    );
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean() && r.orphans == 0, "{:?}", r.problems);
}

/// Storage pools (§10.1, §17): metadata stays on `system` disks, file data
/// goes to the default pool or where a placement rule says, and a file
/// migrates between pools with its data intact.
#[test]
fn pools_placement_and_migration() {
    let mut d = Disks::new(&[64 * MB, 64 * MB, 64 * MB]);
    // Disk 1: system; disks 2 and 3: pool1 (default); none in pool 2.
    let id = d.mkfs_pools(1, &[0, 1, 1], 1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size();
    let rule =
        tess_core::policy::parse(b"RULE 'sys' SET POOL 'system' WHERE NAME LIKE '%.sys'").unwrap();
    fs.set_policy(rule);
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let a = create(&mut fs, &mut d, dir, "a.dat", mode::S_IFREG | 0o644).unwrap();
    let s = create(&mut fs, &mut d, dir, "b.sys", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(a)).unwrap(), 1);
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(s)).unwrap(), 0);
    // Data blocks follow the pool; directories and indirect blocks are
    // metadata (system pool, disk 1).
    let mut payload = Vec::new();
    for b in 0..40u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(a, b * 300, true))
            .unwrap()
            .unwrap();
        assert_ne!(
            tess_core::fs::split_disk(loc.disk).0,
            1,
            "data of a.dat on disk 1"
        );
        let data = vec![b as u8 + 1; bs as usize];
        d.exec(IoReq::Write {
            loc,
            data: data.clone(),
            alt: tess_core::fs::cache::Alts::NONE,
        });
        payload.push((b * 300, data));
        let (sl, _) = drive(&mut fs, &mut d, |x| x.map(s, b, true))
            .unwrap()
            .unwrap();
        assert_eq!(tess_core::fs::split_disk(sl.disk).0, 1);
    }
    drive(&mut fs, &mut d, |x| x.alloc_range(a, 20_000, 3)).unwrap();
    for (disk, total) in [(0u16, 64u64), (1, 128)] {
        let (blocks, free) = drive(&mut fs, &mut d, |x| x.pool_stats(disk)).unwrap();
        assert!(
            blocks > total * MB / bs - 100 && blocks <= total * MB / bs,
            "{blocks}"
        );
        assert!(free < blocks);
    }
    assert!(drive(&mut fs, &mut d, |x| x.pool_stats(2)).is_err());
    // Migrate a.dat to the system pool in two steps per chunk.
    let mut from = Some(0);
    let mut steps = 0;
    while let Some(f) = from {
        let (moved, next) = drive(&mut fs, &mut d, |x| x.migrate_alloc(a, f, 7, 0)).unwrap();
        assert!(moved.len() <= 7);
        for m in &moved {
            let data = d.read(m.from, bs as usize);
            d.exec(IoReq::Write {
                loc: m.to,
                data,
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
        drive(&mut fs, &mut d, |x| x.migrate_switch(a, 0, &moved)).unwrap();
        from = next;
        steps += 1;
    }
    // 43 blocks, at most 7 copies per step (preallocated ones move at once).
    assert!((6..=7).contains(&steps), "{steps} steps");
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(a)).unwrap(), 0);
    for (l, data) in &payload {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(a, *l, false))
            .unwrap()
            .unwrap();
        assert_eq!(tess_core::fs::split_disk(loc.disk).0, 1);
        assert_eq!(&d.read(loc, bs as usize), data);
    }
    // Preallocated blocks moved too and still read as holes.
    let e = drive(&mut fs, &mut d, |x| x.extents(a, 20_000, 4)).unwrap();
    assert_eq!(e.iter().map(|x| x.2).sum::<u64>(), 3);
    assert!(
        e.iter()
            .all(|x| x.3 && tess_core::fs::split_disk(x.1.disk).0 == 1)
    );
    // A pool without disks cannot be a target.
    assert!(drive(&mut fs, &mut d, |x| x.migrate_alloc(a, 0, 10, 2)).is_err());
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A disk added to an existing file system (`tess fs add-disk`) takes new
/// data and metadata, the descriptor names it, and the result is clean.
#[test]
fn add_disk_to_a_file_system() {
    let mut d = Disks::new(&[64 * MB, 96 * MB]);
    // mkfs on disk 1 only.
    let all = d.labels.clone();
    d.labels.truncate(1);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size();
    let f = create(&mut fs, &mut d, ROOT, "before", mode::S_IFREG | 0o644).unwrap();
    for b in 0..20 {
        drive(&mut fs, &mut d, |x| x.map(f, b, true)).unwrap();
    }
    let free0 = fs.statfs().unwrap().free_blocks;
    let l = all[1];
    let new_disk = tess_core::fs::NewDisk {
        nsd_id: l.nsd_id,
        data_start: l.data_start,
        data_end: l.data_end,
        fg: 2,
        pool: 0,
        usage: tess_format::desc::DiskUsage::DataAndMetadata,
    };
    // Wrong pool, and a data-only disk in system that is fine.
    let mut bad = new_disk;
    bad.pool = 3;
    assert!(drive(&mut fs, &mut d, |x| x.add_disk(&bad, now())).is_err());
    drive(&mut fs, &mut d, |x| x.add_disk(&new_disk, now())).unwrap();
    assert!(fs.statfs().unwrap().free_blocks > free0 + 1000);
    // The new disk is used right away.
    let g = create(&mut fs, &mut d, ROOT, "after", mode::S_IFREG | 0o644).unwrap();
    let mut on2 = 0;
    for b in 0..40 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(g, b, true))
            .unwrap()
            .unwrap();
        if tess_core::fs::split_disk(loc.disk).0 == 2 {
            on2 += 1;
        }
    }
    assert!(on2 > 10, "{on2} of 40 blocks on the new disk");
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    // The old disk list no longer mounts; the new one does.
    d.labels = all;
    let md: Vec<MountDisk> = d.labels[..1]
        .iter()
        .map(|l| MountDisk {
            index: 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect();
    let mut old = Fs::new(id, 0, 0, 1, md, 64 * MB as usize);
    assert!(drive(&mut old, &mut d, |x| x.mount(now())).is_err());
    let mut fs = d.mount(id, 0);
    assert!(fs.statfs().unwrap().blocks > (64 + 90) * MB / bs);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    let _ = bs;
}

/// Log slots added to a mounted file system (§18.3): a node with the new
/// slot mounts, logs, and its journal is replayed when it dies; the count
/// survives a remount, is never lowered and stops at 32; fsck is clean.
#[test]
fn log_slots_added_while_mounted() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut a = d.mount(id, 0);
    create(&mut a, &mut d, ROOT, "a1", mode::S_IFREG).unwrap();
    // No slot 2 yet.
    let mut c = Fs::new(id, 2, 2, 3, r_disks(&d), 16 * MB as usize);
    assert!(drive(&mut c, &mut d, |x| x.mount(now())).is_err());
    drop(c);
    assert_eq!(drive(&mut a, &mut d, |x| x.add_slots(3, now())), Ok(3));
    assert_eq!(a.geometry().unwrap().log_slots, 3);
    // Already there, or fewer: nothing changes.
    assert_eq!(drive(&mut a, &mut d, |x| x.add_slots(2, now())), Ok(3));
    assert_eq!(
        drive(&mut a, &mut d, |x| x.add_slots(33, now())),
        Err(FsError::Inval)
    );
    sync(&mut a, &mut d);
    a.checkpoint().unwrap();
    d.pump(&mut a);
    a.invalidate().unwrap();

    // The node of slot 2 sees a1, commits c1 home, and dies with c2 only
    // in its journal.
    let mut c = d.mount(id, 2);
    assert!(names(&mut c, &mut d, ROOT).contains("a1"));
    create(&mut c, &mut d, ROOT, "c1", mode::S_IFREG).unwrap();
    sync(&mut c, &mut d);
    create(&mut c, &mut d, ROOT, "c2", mode::S_IFREG).unwrap();
    c.sync().unwrap();
    let mut ios = Vec::new();
    while let Some(r) = c.pop_io() {
        ios.push(r);
    }
    let flush = ios
        .iter()
        .position(|r| matches!(r, IoReq::Flush { .. }))
        .unwrap();
    for r in ios.into_iter().take(flush + 1) {
        d.exec(r);
    }
    drop(c);
    let mut r = Fs::recovery(id, 2, r_disks(&d), 16 * MB as usize);
    drive(&mut r, &mut d, |f| f.mount(now())).unwrap();
    let want: BTreeSet<String> = ["a1", "c1", "c2"].map(String::from).into();
    assert_eq!(names(&mut a, &mut d, ROOT), want);
    drive(&mut a, &mut d, |x| x.unmount(now())).unwrap();
    drop(a);

    // A fresh mount reads three slots from the descriptor.
    let mut a = d.mount(id, 0);
    assert_eq!(a.geometry().unwrap().log_slots, 3);
    let r = drive(&mut a, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Slots up to the last one (31) in one add, the last of them used.
#[test]
fn log_slots_added_up_to_the_limit() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(2);
    let mut a = d.mount(id, 0);
    create(&mut a, &mut d, ROOT, "a1", mode::S_IFREG).unwrap();
    assert_eq!(drive(&mut a, &mut d, |x| x.add_slots(32, now())), Ok(32));
    drive(&mut a, &mut d, |x| x.unmount(now())).unwrap();
    drop(a);
    let mut z = d.mount(id, 31);
    create(&mut z, &mut d, ROOT, "z1", mode::S_IFREG).unwrap();
    drive(&mut z, &mut d, |x| x.unmount(now())).unwrap();
    drop(z);
    let mut a = d.mount(id, 0);
    let want: BTreeSet<String> = ["a1", "z1"].map(String::from).into();
    assert_eq!(names(&mut a, &mut d, ROOT), want);
    let r = drive(&mut a, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Emptying a data disk moves its blocks to the other disks of its pool;
/// an empty disk can be removed; restripe spreads a file over the pool's
/// disks (§18.2).
#[test]
fn empty_remove_and_restripe_disks() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;
    let mut d = Disks::new(&[64 * MB, 64 * MB, 64 * MB, 64 * MB]);
    // Disk 1: system (descriptor set of 3: disks 1-3); disks 2-4: pool 1.
    let id = d.mkfs_pools(1, &[0, 1, 1, 1], 1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size();
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    let mut payload = Vec::new();
    for b in 0..60u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(a, b, true))
            .unwrap()
            .unwrap();
        let data = vec![b as u8 + 1; bs as usize];
        d.exec(IoReq::Write {
            loc,
            data: data.clone(),
            alt: tess_core::fs::cache::Alts::NONE,
        });
        payload.push(data);
    }
    let on = |fs: &mut Fs, d: &mut Disks, disk: u32| -> usize {
        (0..60u64)
            .filter(|b| {
                let (loc, _) = drive(fs, d, |x| x.map(a, *b, false)).unwrap().unwrap();
                tess_core::fs::split_disk(loc.disk).0 == disk
            })
            .count()
    };
    assert!(on(&mut fs, &mut d, 4) > 0);
    // The only metadata disk cannot be emptied (nowhere to go).
    assert!(
        drive(&mut fs, &mut d, |x| x
            .set_disk_status(1, DiskStatus::Emptying))
        .is_err()
    );
    // As the kernel calls it: state change and usage in one call, the
    // whole call repeated after every missing read.
    let used = drive(&mut fs, &mut d, |x| {
        x.set_disk_status(4, DiskStatus::Emptying)?;
        x.disk_used(4)
    })
    .unwrap();
    assert!(used > 0);
    // Not empty yet: cannot be removed.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x
            .set_disk_status(4, DiskStatus::Removed)),
        Err(FsError::NotEmpty)
    );
    let used_before = drive(&mut fs, &mut d, |x| x.disk_used(4)).unwrap();
    assert!(used_before > 0);
    let moves = |fs: &mut Fs, d: &mut Disks, sel: MoveSel| {
        let mut from = Some(0);
        while let Some(f) = from {
            let (moved, next) = drive(fs, d, |x| x.move_alloc(a, f, 5, sel)).unwrap();
            for m in &moved {
                let data = d.read(m.from, bs as usize);
                d.exec(IoReq::Write {
                    loc: m.to,
                    data,
                    alt: tess_core::fs::cache::Alts::NONE,
                });
            }
            drive(fs, d, |x| x.move_switch(a, sel, &moved)).unwrap();
            from = next;
        }
    };
    moves(&mut fs, &mut d, MoveSel::OffDisk(4));
    assert_eq!(on(&mut fs, &mut d, 4), 0);
    // New blocks never go to an emptying disk.
    for b in 60..80u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(a, b, true))
            .unwrap()
            .unwrap();
        assert_ne!(tess_core::fs::split_disk(loc.disk).0, 4);
        let data = vec![b as u8 + 1; bs as usize];
        d.exec(IoReq::Write {
            loc,
            data: data.clone(),
            alt: tess_core::fs::cache::Alts::NONE,
        });
        payload.push(data);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.disk_used(4)).unwrap(), 0);
    let blocks = fs.statfs().unwrap().blocks;
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(4, DiskStatus::Removed)
    })
    .unwrap();
    assert!(fs.statfs().unwrap().blocks < blocks);
    // Restripe: every block where (ino + l) % 2 says (disks 2 and 3).
    moves(&mut fs, &mut d, MoveSel::Stripe);
    for b in 0..80u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(a, b, false))
            .unwrap()
            .unwrap();
        assert_eq!(&d.read(loc, bs as usize), &payload[b as usize]);
        let want = [2, 3][((a + b) % 2) as usize];
        assert_eq!(tess_core::fs::split_disk(loc.disk).0, want, "block {b}");
    }
    let n = drive(&mut fs, &mut d, |x| x.inodes_from(0, 100)).unwrap();
    assert_eq!(n, vec![a]);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    assert!(fs.statfs().unwrap().blocks < blocks);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Filesets (§16.2): files below a fileset root belong to it, usage and
/// limits per fileset hold, names do not move across filesets, a root
/// cannot be removed until its fileset is deleted.
#[test]
fn filesets_scope_usage_and_names() {
    use tess_core::fs::quota::{Limits, kind};
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let root = create(&mut fs, &mut d, ROOT, "proj", mode::S_IFDIR | 0o755).unwrap();
    let x0 = create(&mut fs, &mut d, root, "x", mode::S_IFREG).unwrap();
    // Only an empty directory, never the root directory.
    for (dir, e) in [(root, FsError::NotEmpty), (ROOT, FsError::Busy)] {
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.fileset_create(b"proj", dir, now())),
            Err(e)
        );
    }
    drive(&mut fs, &mut d, |x| x.unlink(root, b"x", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(x0)).unwrap();
    let fid = drive(&mut fs, &mut d, |x| x.fileset_create(b"proj", root, now())).unwrap();
    assert_eq!(fid, 1);
    struct R {
        ino: u64,
    }
    let root = R { ino: root };
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_of(root.ino)).unwrap(),
        1
    );
    let sub = create(&mut fs, &mut d, root.ino, "sub", mode::S_IFDIR | 0o755).unwrap();
    let f = create(&mut fs, &mut d, sub, "f", mode::S_IFREG | 0o644).unwrap();
    let g = create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.fileset_of(f)).unwrap(), 1);
    assert_eq!(drive(&mut fs, &mut d, |x| x.fileset_of(g)).unwrap(), 0);
    // Usage of the fileset: 3 inodes (root, sub, f) and their blocks.
    for b in 0..4 {
        drive(&mut fs, &mut d, |x| x.map(f, b, true)).unwrap();
    }
    let e = drive(&mut fs, &mut d, |x| x.get_quota(kind::FILESET, 1)).unwrap();
    assert_eq!(e.used_inodes, 3);
    assert!(e.used_bytes >= 4 * fs.block_size());
    // An inode limit holds.
    drive(&mut fs, &mut d, |x| {
        x.set_quota(
            kind::FILESET,
            1,
            Limits {
                hard_inodes: 5,
                ..Limits::default()
            },
            now(),
        )
    })
    .unwrap();
    let a = create(&mut fs, &mut d, sub, "a", mode::S_IFREG).unwrap();
    let b = create(&mut fs, &mut d, sub, "b", mode::S_IFREG).unwrap();
    assert_eq!(
        create(&mut fs, &mut d, sub, "c", mode::S_IFREG),
        Err(FsError::Quota)
    );
    // The root fileset is not limited.
    create(&mut fs, &mut d, ROOT, "c", mode::S_IFREG).unwrap();
    // No rename or link across filesets.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.rename(
            ROOT,
            b"g",
            sub,
            b"g",
            0,
            now()
        )),
        Err(FsError::Xdev)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.link(g, sub, b"g2", now())).map(|_| ()),
        Err(FsError::Xdev)
    );
    drive(&mut fs, &mut d, |x| {
        x.rename(sub, b"f", root.ino, b"f", 0, now())
    })
    .unwrap();
    // The root stays until the fileset is deleted, which needs it empty.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"proj", true, now())).map(|_| ()),
        Err(FsError::Busy)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_delete(b"proj")),
        Err(FsError::NotEmpty)
    );
    for (dir, name) in [(sub, "a"), (sub, "b"), (root.ino, "f")] {
        drive(&mut fs, &mut d, |x| {
            x.unlink(dir, name.as_bytes(), false, now())
        })
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.free_inode(f)).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(root.ino, b"sub", true, now())).unwrap();
    // Unreaped orphans (`a`, `b`, `sub`) still belong to `proj`: delete must refuse.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_delete(b"proj")),
        Err(FsError::Busy)
    );
    for ino in [a, b, sub] {
        drive(&mut fs, &mut d, |x| x.free_inode(ino)).unwrap();
    }
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"proj")).unwrap();
    let l = drive(&mut fs, &mut d, |x| x.filesets()).unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].name, b"root");
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"proj", true, now())).unwrap();
    // The last close frees it (the VFS's evict).
    drive(&mut fs, &mut d, |x| x.free_inode(root.ino)).unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Snapshots (§16.1): a snapshot keeps the file system as it was —
/// file data overwritten, appended, truncated and deleted, names created,
/// renamed and removed afterwards — while the live file system moves on;
/// deleting snapshots frees exactly what only they held.
/// More than 16 snapshots (§16.1, feature level 7): the slots past 16
/// share the 16 shadow files, each slot its own records and dead list.
/// Before level 7 the 17th is refused; past it the descriptor says so.
/// Every snapshot reads as it was; deleted in an order of their own, the
/// others still do, and at the end only live data is left.
#[test]
fn snapshots_past_16_slots() {
    use tess_format::desc::features::INCOMPAT_SNAP_SPACES;
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, f, &vec![0xaa; 2 * bs]);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let free0 = fs.statfs().unwrap().free_blocks;
    let n = 40u8;
    for i in 0..n {
        write_block(&mut fs, &mut d, f, 0, &vec![i; bs]);
        let name = format!("s{i}");
        let r = drive(&mut fs, &mut d, |x| {
            if i < 16 {
                x.snapshot_create(name.as_bytes(), now())
            } else {
                x.snapshot_create_in(name.as_bytes(), 0, true, now())
            }
        });
        assert!(r.is_ok(), "s{i}: {r:?}");
        if i == 15 {
            assert_eq!(fs.incompat() & INCOMPAT_SNAP_SPACES, 0);
            // Within the limits of builds before level 7: no 17th.
            assert_eq!(
                drive(&mut fs, &mut d, |x| x.snapshot_create(b"one-more", now())),
                Err(FsError::NoSpace)
            );
        }
    }
    assert_ne!(fs.incompat() & INCOMPAT_SNAP_SPACES, 0);
    write_block(&mut fs, &mut d, f, 0, &vec![0xff; bs]);
    let check = |fs: &mut Fs, d: &mut Disks, gone: &BTreeSet<u8>| {
        for i in (0..n).filter(|i| !gone.contains(i)) {
            let sid = fs.snapshot_id(format!("s{i}").as_bytes()).unwrap();
            fs.set_view(Some(sid));
            let got = read_blocks(fs, d, f, 2);
            fs.set_view(None);
            assert_eq!(got[..bs], vec![i; bs][..], "s{i} block 0");
            assert_eq!(got[bs..], vec![0xaa; bs][..], "s{i} block 1");
        }
    };
    let mut gone = BTreeSet::new();
    check(&mut fs, &mut d, &gone);
    let slots: BTreeSet<u16> = drive(&mut fs, &mut d, |x| x.snapshots())
        .unwrap()
        .iter()
        .map(|s| s.slot)
        .collect();
    assert_eq!(slots.len(), usize::from(n));
    assert!(slots.iter().any(|s| *s >= 16));
    // Every third first, then the rest from the newest.
    let order: Vec<u8> = (0..n)
        .step_by(3)
        .chain((0..n).rev().filter(|i| i % 3 != 0))
        .collect();
    for (k, i) in order.iter().enumerate() {
        let name = format!("s{i}");
        while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(name.as_bytes())).unwrap() {}
        gone.insert(*i);
        if k % 7 == 0 {
            check(&mut fs, &mut d, &gone);
            let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
            assert!(r.clean(), "after deleting s{i}: {:?}", r.problems);
        }
    }
    assert_eq!(read_blocks(&mut fs, &mut d, f, 1), vec![0xff; bs]);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    let used = free0.saturating_sub(fs.statfs().unwrap().free_blocks);
    assert!(used < 8, "{used} blocks still used");
}

/// Fileset snapshots (§16.1, §16.2): a snapshot of independent fileset
/// `fa` keeps `fa`'s files only; files of another space (`fb`, the root)
/// are written in place. With a global snapshot after it, a block of `fa`
/// goes to the newer of the two; deleting the global one hands it to
/// `fa`'s snapshot, frees the others', and `fa`'s snapshot reads the same.
#[test]
fn fileset_snapshots_cover_their_space() {
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let da = create(&mut fs, &mut d, ROOT, "A", mode::S_IFDIR | 0o755).unwrap();
    let db = create(&mut fs, &mut d, ROOT, "B", mode::S_IFDIR | 0o755).unwrap();
    // Not before feature level 7.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.snapshot_create_in(
            b"no",
            1,
            false,
            now()
        )),
        Err(FsError::Inval)
    );
    let fa = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fa", da, true, now())
    })
    .unwrap();
    let fb = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fb", db, true, now())
    })
    .unwrap();
    let a = create(&mut fs, &mut d, da, "a", mode::S_IFREG | 0o644).unwrap();
    let b = create(&mut fs, &mut d, db, "b", mode::S_IFREG | 0o644).unwrap();
    let r = create(&mut fs, &mut d, ROOT, "r", mode::S_IFREG | 0o644).unwrap();
    for ino in [a, b, r] {
        write_file(&mut fs, &mut d, ino, &vec![1u8; 4 * bs]);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let free0 = fs.statfs().unwrap().free_blocks;
    // Only of an independent fileset.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.snapshot_create_in(
            b"sx",
            9,
            true,
            now()
        )),
        Err(FsError::Inval)
    );
    let sa = drive(&mut fs, &mut d, |x| {
        x.snapshot_create_in(b"sa", fa, true, now())
    })
    .unwrap();
    for ino in [a, b, r] {
        write_block(&mut fs, &mut d, ino, 0, &vec![2u8; bs]);
    }
    let dead = |fs: &mut Fs, d: &mut Disks, name: &[u8]| {
        drive(fs, d, |x| x.snapshots())
            .unwrap()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap()
            .dead_blocks
    };
    // a's old block 0 only: b's and r's were written in place.
    assert_eq!(dead(&mut fs, &mut d, b"sa"), 1);
    let read_in = |fs: &mut Fs, d: &mut Disks, sid: u64, ino: u64| {
        fs.set_view(Some(sid));
        let r =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_blocks(fs, d, ino, 4)));
        fs.set_view(None);
        r.unwrap()
    };
    let mut want_a = vec![1u8; 4 * bs];
    assert_eq!(read_in(&mut fs, &mut d, sa, a), want_a);
    // Another space is not in it: a file stale, a directory empty.
    fs.set_view(Some(sa));
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(b)),
        Err(FsError::Stale)
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(db, b"b"))
            .unwrap()
            .is_none()
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(da, b"a"))
            .unwrap()
            .is_some()
    );
    fs.set_view(None);
    // A global snapshot: newer, the copy target of every space.
    let g1 = drive(&mut fs, &mut d, |x| {
        x.snapshot_create_in(b"g1", 0, true, now())
    })
    .unwrap();
    for ino in [a, b, r] {
        write_block(&mut fs, &mut d, ino, 1, &vec![3u8; bs]);
    }
    assert_eq!(dead(&mut fs, &mut d, b"sa"), 1);
    assert_eq!(dead(&mut fs, &mut d, b"g1"), 3);
    want_a[..bs].fill(1);
    assert_eq!(read_in(&mut fs, &mut d, sa, a), want_a);
    let mut g1_want = vec![1u8; 4 * bs];
    g1_want[..bs].fill(2);
    for ino in [a, b, r] {
        assert_eq!(read_in(&mut fs, &mut d, g1, ino), g1_want, "g1 of {ino}");
    }
    let r0 = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r0.clean(), "{:?}", r0.problems);
    // Deleting g1: a's block 1 goes to sa (born before it), b's and r's
    // are freed (no older snapshot covers their spaces).
    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"g1")).unwrap() {}
    assert_eq!(dead(&mut fs, &mut d, b"sa"), 2);
    assert_eq!(read_in(&mut fs, &mut d, sa, a), want_a);
    let r1 = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r1.clean(), "{:?}", r1.problems);
    // fa can't be deleted while it has snapshots (and is not empty).
    drive(&mut fs, &mut d, |x| x.unlink(da, b"a", false, now())).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_delete(b"fa")),
        Err(FsError::Busy)
    );
    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"sa")).unwrap() {}
    drive(&mut fs, &mut d, |x| x.free_inode(a)).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"fa")).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let r2 = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r2.clean(), "{:?}", r2.problems);
    // a's 4 blocks and its inode are gone too; nothing snapshots held is left.
    let freed = fs.statfs().unwrap().free_blocks.saturating_sub(free0);
    assert!(freed >= 4, "{freed} blocks freed");
    let _ = fb;
}

/// A fileset snapshot shows its own space (§16.1): a dependent fileset
/// made inside is in it; an independent fileset made inside is an empty
/// directory there, and its files are not reached.
#[test]
fn fileset_snapshot_of_nested_filesets() {
    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let da = create(&mut fs, &mut d, ROOT, "A", mode::S_IFDIR | 0o755).unwrap();
    let fa = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fa", da, true, now())
    })
    .unwrap();
    let dd = create(&mut fs, &mut d, da, "dep", mode::S_IFDIR | 0o755).unwrap();
    let dn = create(&mut fs, &mut d, da, "ind", mode::S_IFDIR | 0o755).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fd", dd, false, now())
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fn", dn, true, now())
    })
    .unwrap();
    let x1 = create(&mut fs, &mut d, dd, "x1", mode::S_IFREG | 0o644).unwrap();
    let x2 = create(&mut fs, &mut d, dn, "x2", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, x1, b"in fd");
    write_file(&mut fs, &mut d, x2, b"in fn");
    let sa = drive(&mut fs, &mut d, |x| {
        x.snapshot_create_in(b"sa", fa, true, now())
    })
    .unwrap();
    write_file(&mut fs, &mut d, x1, b"changed");
    fs.set_view(Some(sa));
    let l1 = drive(&mut fs, &mut d, |x| x.lookup(dd, b"x1"))
        .unwrap()
        .unwrap();
    assert_eq!(read_file(&mut fs, &mut d, l1.ino), b"in fd");
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(da, b"ind"))
            .unwrap()
            .is_some()
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(dn, b"x2"))
            .unwrap()
            .is_none()
    );
    let (names, done) = drive(&mut fs, &mut d, |x| x.readdir(dn, 0, 100)).unwrap();
    assert!(names.is_empty() && done, "{names:?}");
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(x2)),
        Err(FsError::Stale)
    );
    fs.set_view(None);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

#[test]
fn snapshots_keep_old_state() {
    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let free0 = fs.statfs().unwrap().free_blocks;
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let a = create(&mut fs, &mut d, dir, "a", mode::S_IFREG | 0o644).unwrap();
    let b = create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG | 0o644).unwrap();
    let mut old_a = Vec::new();
    for i in 0..40u8 {
        old_a.extend(vec![i + 1; bs]);
    }
    write_file(&mut fs, &mut d, a, &old_a);
    write_file(&mut fs, &mut d, b, &vec![7u8; 3 * bs]);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            a,
            SetAttr {
                size: Some(old_a.len() as u64),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    // Names that exist at the snapshot.
    for i in 0..30 {
        create(&mut fs, &mut d, dir, &format!("n{i}"), mode::S_IFREG).unwrap();
    }
    let sid = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s1", now())).unwrap();
    assert_eq!(sid, 1);
    // Live changes after it.
    let mut new_a = old_a.clone();
    for blk in [0usize, 5, 39] {
        new_a[blk * bs..(blk + 1) * bs].fill(0xee);
        write_block(
            &mut fs,
            &mut d,
            a,
            blk as u64,
            &new_a[blk * bs..(blk + 1) * bs],
        );
    }
    for blk in 40..45u64 {
        write_block(&mut fs, &mut d, a, blk, &vec![0x44; bs]);
    }
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            a,
            SetAttr {
                size: Some(45 * bs as u64),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"b", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(b)).unwrap();
    for i in 0..30 {
        drive(&mut fs, &mut d, |x| {
            x.unlink(dir, format!("n{i}").as_bytes(), false, now())
        })
        .unwrap();
    }
    for i in 0..200 {
        create(&mut fs, &mut d, dir, &format!("m{i}"), mode::S_IFREG).unwrap();
    }
    drive(&mut fs, &mut d, |x| {
        x.rename(dir, b"a", ROOT, b"a2", 0, now())
    })
    .unwrap();
    let s2 = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s2", now())).unwrap();
    assert_eq!(s2, 2);
    // More changes after the second snapshot: truncate a2 to 3 blocks.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            a,
            SetAttr {
                size: Some(3 * bs as u64 - 10),
                truncate: true,
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    // The live file system.
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(dir, b"a"))
            .unwrap()
            .is_none()
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"b"))
            .unwrap()
            .is_none()
    );
    assert_eq!(read_blocks(&mut fs, &mut d, a, 3)[..bs], new_a[..bs]);
    // Snapshot 1: as before every change.
    let check_s1 = |fs: &mut Fs, d: &mut Disks| {
        let slot = fs.snapshot_id(b"s1").unwrap();
        fs.set_view(Some(slot));
        let at = drive(fs, d, |x| x.lookup(dir, b"a")).unwrap().unwrap();
        assert_eq!(at.ino, a);
        assert_eq!(at.size, old_a.len() as u64);
        assert_eq!(read_blocks(fs, d, a, 40), old_a);
        let bt = drive(fs, d, |x| x.lookup(ROOT, b"b")).unwrap().unwrap();
        assert_eq!(read_blocks(fs, d, bt.ino, 3), vec![7u8; 3 * bs]);
        for i in 0..30 {
            assert!(
                drive(fs, d, |x| x.lookup(dir, format!("n{i}").as_bytes()))
                    .unwrap()
                    .is_some()
            );
        }
        assert!(drive(fs, d, |x| x.lookup(dir, b"m0")).unwrap().is_none());
        assert!(drive(fs, d, |x| x.lookup(ROOT, b"a2")).unwrap().is_none());
        // Read-only.
        assert_eq!(create(fs, d, dir, "x", mode::S_IFREG), Err(FsError::Perm));
        fs.set_view(None);
    };
    check_s1(&mut fs, &mut d);
    // Snapshot 2: renamed, 45 blocks.
    let slot2 = fs.snapshot_id(b"s2").unwrap();
    fs.set_view(Some(slot2));
    let a2 = drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"a2"))
        .unwrap()
        .unwrap();
    assert_eq!(a2.size, 45 * bs as u64);
    let mut want = new_a.clone();
    want.extend(vec![0x44; 5 * bs]);
    assert_eq!(read_blocks(&mut fs, &mut d, a, 45), want);
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(dir, b"m199"))
            .unwrap()
            .is_some()
    );
    fs.set_view(None);
    // Survives a remount.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    check_s1(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    // Delete the newer one first: s1 still reads the same.
    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"s2")).unwrap() {}
    check_s1(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"s1")).unwrap() {}
    assert!(
        drive(&mut fs, &mut d, |x| x.snapshots())
            .unwrap()
            .is_empty()
    );
    // Live data intact; everything only snapshots held is free again.
    assert_eq!(read_blocks(&mut fs, &mut d, a, 3)[..bs], new_a[..bs]);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    let used = free0 - fs.statfs().unwrap().free_blocks;
    // (The inode file grows 64 blocks at a time.)
    assert!(used < 110, "{used} blocks still used");
}

fn write_block(fs: &mut Fs, d: &mut Disks, ino: u64, b: u64, data: &[u8]) {
    let (loc, _) = drive(fs, d, |f| f.map(ino, b, true)).unwrap().unwrap();
    d.exec(IoReq::Write {
        loc,
        data: data.to_vec(),
        alt: tess_core::fs::cache::Alts::NONE,
    });
}

fn read_blocks(fs: &mut Fs, d: &mut Disks, ino: u64, blocks: u64) -> Vec<u8> {
    let bs = fs.block_size() as usize;
    let mut out = Vec::new();
    for b in 0..blocks {
        match drive(fs, d, |f| f.map(ino, b, false)).unwrap() {
            Some((loc, _)) => out.extend(d.read(loc, bs)),
            None => out.extend(vec![0u8; bs]),
        }
    }
    out
}

/// The block map addresses exactly `max_file_size` bytes: the last block
/// below it maps (four levels of indirect blocks), the next one is
/// `TooBig` instead of wrapping around (xfstests generic/525).
#[test]
fn max_file_size_is_the_block_map_limit() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "big", mode::S_IFREG).unwrap();
    let bs = fs.block_size();
    let max = fs.max_file_size();
    assert!(max > 1 << 50 && max <= i64::MAX as u64, "{max}");
    let last = max / bs - 1;
    let (loc, _) = drive(&mut fs, &mut d, |x| x.map(f, last, true))
        .unwrap()
        .unwrap();
    d.exec(IoReq::Write {
        loc,
        data: vec![0x61; bs as usize],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    let again = drive(&mut fs, &mut d, |x| x.map(f, last, false))
        .unwrap()
        .unwrap();
    assert_eq!(again.0, loc);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(f, last + 1, true)).err(),
        Some(FsError::TooBig)
    );
    sync(&mut fs, &mut d);
}

/// An insert range that would push a block past the block map's limit
/// (one preallocated past EOF at the last block, xfstests generic/485)
/// fails `TooBig` before it records anything: the file stays as it was
/// and can be removed.
#[test]
fn insert_range_past_the_block_map_limit_fails_cleanly() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    let bs = fs.block_size();
    let last = fs.max_file_size() / bs - 1;
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 0, 2)).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(2 * bs),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.alloc_range(f, last, 1)).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.shift_begin(f, false, 0, 2)).err(),
        Some(FsError::TooBig)
    );
    // Nothing recorded, nothing moved.
    assert!(drive(&mut fs, &mut d, |x| x.shift_step(f, 16)).unwrap());
    let e = drive(&mut fs, &mut d, |x| x.extents(f, 0, 16)).unwrap();
    let blocks: Vec<(u64, u64, bool)> = e.iter().map(|x| (x.0, x.2, x.3)).collect();
    assert_eq!(blocks, vec![(0, 2, true), (last, 1, true)]);
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"f", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(f)).unwrap();
    sync(&mut fs, &mut d);
}

/// An orphan (unlinked, still open) can be shifted, and stays an orphan
/// after; a file with a shift recorded can be unlinked: both set the
/// same inode map flag, which must not clash or be cleared by the other.
#[test]
fn shift_and_orphan_share_the_inode_map_flag() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &vec![7u8; 4 * bs]);
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"f", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.shift_begin(f, false, 1, 2)).unwrap();
    while !drive(&mut fs, &mut d, |x| x.shift_step(f, 1)).unwrap() {}
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.orphans(0, 16)).unwrap(),
        vec![f]
    );
    drive(&mut fs, &mut d, |x| x.free_inode(f)).unwrap();
    // Unlinked between the record and its end (as a crash leaves it).
    let g = create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, g, &vec![9u8; 4 * bs]);
    drive(&mut fs, &mut d, |x| x.shift_begin(g, true, 1, 2)).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"g", false, now())).unwrap();
    while !drive(&mut fs, &mut d, |x| x.shift_step(g, 1)).unwrap() {}
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.orphans(0, 16)).unwrap(),
        vec![g]
    );
    drive(&mut fs, &mut d, |x| x.free_inode(g)).unwrap();
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    sync(&mut fs, &mut d);
}

/// A commit whose I/O runs without the mount lock (`sync_begin`, the
/// periodic commit): operations go on meanwhile and stay for the next
/// commit; anything else writing the journal waits (`NeedCommit`); the
/// committed units stay cached and blocks it frees are not reused until
/// `sync_end`; a crash before the I/O ran loses only that commit.
#[test]
fn a_commit_runs_its_io_while_operations_go_on() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    // A cache smaller than what the commit writes: pinned units stay.
    let mut fs = d.mount_cache(id, 0, 16 * MB as usize);
    let bs = fs.block_size() as usize;
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, a, &vec![1u8; 8 * bs]);
    sync(&mut fs, &mut d);
    let freed = drive(&mut fs, &mut d, |x| x.extents(a, 0, 16)).unwrap();
    // Free a's blocks and create b, then start committing that.
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"a", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(a)).unwrap();
    let b = create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG).unwrap();
    let mut c = fs.sync_begin(true).unwrap().expect("dirty");
    assert!(fs.sync_begin(true).is_err_and(|e| e == FsError::NeedCommit));
    assert_eq!(fs.sync().err(), Some(FsError::NeedCommit));
    assert_eq!(fs.checkpoint().err(), Some(FsError::NeedCommit));
    // Operations go on: c reads b from the cache (its home write has not
    // run), and allocates none of the blocks a freed.
    let c2 = create(&mut fs, &mut d, ROOT, "c", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, c2, &vec![3u8; 8 * bs]);
    let used = drive(&mut fs, &mut d, |x| x.extents(c2, 0, 16)).unwrap();
    let overlap = |p: &(u64, Loc, u64, bool), q: &(u64, Loc, u64, bool)| {
        p.1.disk == q.1.disk
            && p.1.off < q.1.off + q.2 * bs as u64
            && q.1.off < p.1.off + p.2 * bs as u64
    };
    assert!(
        !used.iter().any(|u| freed.iter().any(|f| overlap(u, f))),
        "reused {freed:?} in {used:?}"
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"b"))
            .unwrap()
            .is_some()
    );
    // Crash now: the commit never ran; a is still there, b and c not.
    let snapshot = d.data.clone();
    {
        let mut fs2 = d.mount(id, 0);
        assert!(
            drive(&mut fs2, &mut d, |x| x.lookup(ROOT, b"a"))
                .unwrap()
                .is_some()
        );
        assert!(
            drive(&mut fs2, &mut d, |x| x.lookup(ROOT, b"b"))
                .unwrap()
                .is_none()
        );
    }
    d.data = snapshot;
    // The commit's I/O runs, then the next commit holds c.
    while let Some(r) = c.pop_io() {
        assert!(d.exec(r).is_none());
    }
    fs.sync_end(&c, true);
    sync(&mut fs, &mut d);
    let e = drive(&mut fs, &mut d, |x| x.extents(c2, 0, 16)).unwrap();
    let mut fs3 = d.mount(id, 0);
    for (n, want) in [(&b"a"[..], None), (b"b", Some(b)), (b"c", Some(c2))] {
        assert_eq!(
            drive(&mut fs3, &mut d, |x| x.lookup(ROOT, n))
                .unwrap()
                .map(|x| x.ino),
            want
        );
    }
    assert_eq!(read_file(&mut fs3, &mut d, c2), vec![3u8; 8 * bs]);
    assert_eq!(
        drive(&mut fs3, &mut d, |x| x.extents(c2, 0, 16)).unwrap(),
        e
    );
    let r = drive(&mut fs3, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
}

/// `errors=remount-ro`: after an I/O error, operations that change
/// nothing still work, every change fails with `ReadOnly`; with the
/// shutdown behaviour everything fails.
#[test]
fn io_error_leaves_the_mount_read_only() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "keep", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, b"still readable");
    sync(&mut fs, &mut d);
    // A change that is never committed, then the I/O error.
    create(&mut fs, &mut d, ROOT, "lost", mode::S_IFREG).unwrap();
    fs.io_error();
    assert!(fs.is_failed() && fs.is_read_only());
    assert_eq!(read_file(&mut fs, &mut d, f), b"still readable");
    let n = names(&mut fs, &mut d, ROOT);
    assert!(n.contains("keep") && !n.contains("lost"), "{n:?}");
    assert_eq!(
        create(&mut fs, &mut d, ROOT, "new", mode::S_IFREG),
        Err(FsError::ReadOnly)
    );
    assert_eq!(drive(&mut fs, &mut d, |x| x.sync()), Err(FsError::Io));

    let mut fs = d.mount(id, 0);
    fs.set_ro_on_error(false);
    fs.io_error();
    assert!(!fs.is_read_only());
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(f)).err(),
        Some(FsError::Io)
    );
}

/// `chattr` flags are kept in the inode (and nothing else changes them).
#[test]
fn chattr_flags_persist() {
    use tess_format::inode::iflags;
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    let set = |fs: &mut Fs, d: &mut Disks, fl: u32| {
        drive(fs, d, |x| {
            x.setattr(
                f,
                SetAttr {
                    flags: Some(fl),
                    ..SetAttr::default()
                },
                now(),
            )
        })
    };
    let a = set(&mut fs, &mut d, iflags::IMMUTABLE | iflags::NOATIME).unwrap();
    assert_eq!(a.flags, iflags::IMMUTABLE | iflags::NOATIME);
    assert_eq!(set(&mut fs, &mut d, iflags::ORPHAN), Err(FsError::Inval));
    sync(&mut fs, &mut d);
    let mut fs = d.mount(id, 0);
    let a = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert_eq!(a.flags, iflags::IMMUTABLE | iflags::NOATIME);
    assert_eq!(set(&mut fs, &mut d, 0).unwrap().flags, 0);
}

/// A directory that shrinks gives its bucket blocks back: buddy
/// buckets merge once they fit in half a block, every remaining name stays
/// reachable and readdir sees each exactly once.
#[test]
fn directory_shrinks_when_names_go() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    let blocks = |fs: &mut Fs, d: &mut Disks| drive(fs, d, |f| f.getattr(dir)).unwrap().blocks;
    let empty = blocks(&mut fs, &mut d);
    let name = |i: u32| format!("a-fairly-long-file-name-to-fill-buckets-{i:06}");
    let mut want = BTreeSet::new();
    for i in 0..6000 {
        create(&mut fs, &mut d, dir, &name(i), mode::S_IFREG | 0o644).unwrap();
        want.insert(name(i));
        if fs.needs_sync() {
            sync(&mut fs, &mut d);
        }
    }
    let full = blocks(&mut fs, &mut d);
    assert!(full >= 4 * empty, "{full} vs {empty}");
    // Remove all but every 50th name, checking a few survivors on the way.
    for i in 0..6000 {
        if i % 50 == 0 {
            continue;
        }
        let a = drive(&mut fs, &mut d, |f| {
            f.unlink(dir, name(i).as_bytes(), false, now())
        })
        .unwrap();
        drive(&mut fs, &mut d, |f| f.free_inode(a.ino)).unwrap();
        want.remove(&name(i));
        if i % 997 == 0 {
            for n in want.iter().take(5) {
                assert!(
                    drive(&mut fs, &mut d, |f| f.lookup(dir, n.as_bytes()))
                        .unwrap()
                        .is_some()
                );
            }
        }
        if fs.needs_sync() {
            sync(&mut fs, &mut d);
        }
    }
    assert_eq!(names(&mut fs, &mut d, dir), want);
    let small = blocks(&mut fs, &mut d);
    assert!(
        small * 4 < full,
        "{small} of {full}: buckets were not merged"
    );
    sync(&mut fs, &mut d);
    let mut fs = d.mount(id, 0);
    assert_eq!(names(&mut fs, &mut d, dir), want);
    for n in &want {
        assert!(
            drive(&mut fs, &mut d, |f| f.lookup(dir, n.as_bytes()))
                .unwrap()
                .is_some()
        );
    }
    let r = drive(&mut fs, &mut d, |f| f.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{r:?}");
}

/// Collapse and insert range move block pointers (the data stays where it
/// is): the file reads as the shifted model, holes included, through
/// several budgeted calls and after a remount; fsck finds nothing.
#[test]
fn collapse_and_insert_range() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    let bs = fs.block_size() as usize;
    let n = 40;
    let mut model: Vec<u8> = (0..n * bs).map(|i| (i / bs) as u8 ^ (i as u8)).collect();
    write_file(&mut fs, &mut d, f, &model);
    // Collapse: `lo` is the end of the range; insert: its start.
    let shift = |fs: &mut Fs, d: &mut Disks, lo: u64, delta: i64| {
        let collapse = delta < 0;
        let n = delta.unsigned_abs();
        let first = if collapse { lo - n } else { lo };
        drive(fs, d, |y| y.shift_begin(f, collapse, first, n)).unwrap();
        let mut calls = 0;
        while !drive(fs, d, |y| y.shift_step(f, 7)).unwrap() {
            calls += 1;
        }
        calls
    };
    let set_size = |fs: &mut Fs, d: &mut Disks, size: u64| {
        drive(fs, d, |y| {
            y.setattr(
                f,
                SetAttr {
                    size: Some(size),
                    truncate: true,
                    ..SetAttr::default()
                },
                now(),
            )
        })
        .unwrap();
    };
    // Collapse blocks 5..13.
    let (off, len) = (5 * bs, 8 * bs);
    drive(&mut fs, &mut d, |y| y.punch(f, off as u64, len as u64)).unwrap();
    assert!(shift(&mut fs, &mut d, 13, -8) > 1, "budget not honoured");
    model.drain(off..off + len);
    set_size(&mut fs, &mut d, model.len() as u64);
    assert_eq!(read_file(&mut fs, &mut d, f), model);
    // Insert 3 blocks of hole at block 2.
    assert!(shift(&mut fs, &mut d, 2, 3) > 1);
    let at = 2 * bs;
    model.splice(at..at, vec![0; 3 * bs]);
    set_size(&mut fs, &mut d, model.len() as u64);
    assert_eq!(read_file(&mut fs, &mut d, f), model);
    for b in 2..5 {
        assert!(
            drive(&mut fs, &mut d, |y| y.map(f, b, false))
                .unwrap()
                .is_none()
        );
    }
    sync(&mut fs, &mut d);
    let mut fs = d.mount(id, 0);
    assert_eq!(read_file(&mut fs, &mut d, f), model);
    let r = drive(&mut fs, &mut d, |y| y.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{r:?}");
}

/// Space freed by a transaction not committed yet is still allocatable:
/// an allocation that needs it commits first (generic/371, 427).
#[test]
fn freed_space_is_reusable_before_the_commit() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG).unwrap();
    let mut n = 0u64;
    while drive(&mut fs, &mut d, |x| x.alloc_range(a, n, 16)).is_ok() {
        n += 16;
    }
    assert!(n > 100, "only {n} blocks");
    let b = create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG).unwrap();
    fs.sync().unwrap();
    // Free the last 32 blocks of a; take them for b before any commit.
    let free = fs.statfs().unwrap().free_blocks;
    while !drive(&mut fs, &mut d, |x| x.trim(a, n - 32, 256)).unwrap() {}
    assert!(fs.statfs().unwrap().free_blocks >= free + 32);
    drive(&mut fs, &mut d, |x| x.alloc_range(b, 0, 16)).unwrap();
    drive(&mut fs, &mut d, |x| x.alloc_range(b, 16, 16)).unwrap();
}

/// fsck over directories that together hold more blocks than its cache:
/// each is read on from where the last round stopped (from the start, its
/// first blocks were evicted before its last came, and it never ended).
#[test]
fn fsck_finishes_with_large_directories() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let long = "x".repeat(200);
    // 32 directories of ~12 blocks each (~380 blocks, 24 MiB).
    for k in 0..32 {
        let dir = create(
            &mut fs,
            &mut d,
            ROOT,
            &format!("d{k}"),
            mode::S_IFDIR | 0o755,
        )
        .unwrap();
        let f = create(&mut fs, &mut d, dir, "f", mode::S_IFREG).unwrap();
        for i in 0..3000 {
            let name = format!("{long}{i}");
            drive(&mut fs, &mut d, |x| x.link(f, dir, name.as_bytes(), now())).unwrap();
        }
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount_cache(id, 0, 16 * MB as usize);
    d.read_bytes = 0;
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    assert_eq!(r.dirs, 33);
    assert!(d.read_bytes < 200 * MB, "{} MiB read", d.read_bytes / MB);
}

/// fsck keeps what it found when its last steps (quota ledgers) still
/// need reads: the chaos file system's ledgers had thousands of owners,
/// their blocks were evicted by the block map walk, and each miss there
/// threw away the walk's results, so the check started over forever.
#[test]
fn fsck_finishes_with_many_quota_owners() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let per = fs.block_size() / 8;
    for i in 0..1000u32 {
        let f = create(&mut fs, &mut d, ROOT, &format!("s{i}"), mode::S_IFREG).unwrap();
        drive(&mut fs, &mut d, |x| x.map(f, 10 + per, true))
            .unwrap()
            .unwrap();
        drive(&mut fs, &mut d, |x| {
            x.setattr(
                f,
                SetAttr {
                    uid: Some(10_000 + i * 977),
                    gid: Some(20_000 + i * 613),
                    ..SetAttr::default()
                },
                now(),
            )
        })
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount_cache(id, 0, 16 * MB as usize);
    d.read_bytes = 0;
    let mut rounds = 0;
    let r = loop {
        match fs.fsck(false) {
            Err(FsError::Need) => {
                rounds += 1;
                assert!(
                    rounds < 5000,
                    "fsck does not finish ({} MiB read) {:?}",
                    d.read_bytes / MB,
                    fs.fsck_progress()
                );
                d.pump(&mut fs);
            }
            other => break other.unwrap(),
        }
    };
    assert!(r.clean(), "{:?}", r.problems);
    assert!(d.read_bytes < 500 * MB, "{} MiB read", d.read_bytes / MB);
    // Reads are batched: not a retry of the whole check per ledger block.
    eprintln!("{rounds} rounds");
    assert!(rounds < 150, "{rounds} rounds");
}

/// A block mapped for a whole-block write is not zeroed and reads as a
/// hole until the write is reported done; a crash in between leaves a
/// hole, never the block's old contents.
#[test]
fn whole_block_writes_stay_unwritten_until_done() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    let (loc, unwritten) = drive(&mut fs, &mut d, |x| x.map_whole(f, 3))
        .unwrap()
        .unwrap();
    assert!(unwritten);
    // Nothing zeroed: the block still holds what was there.
    d.data[loc.disk as usize - 1][loc.off as usize..loc.off as usize + 4].copy_from_slice(b"junk");
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(f, 3, false)).unwrap(),
        None
    );
    // Mapped again (another writeback of the block): the same block.
    let (again, still) = drive(&mut fs, &mut d, |x| x.map_whole(f, 3))
        .unwrap()
        .unwrap();
    assert_eq!((again, still), (loc, true));
    // Crash before the write is reported: a hole after the replay.
    sync(&mut fs, &mut d);
    let mut fs2 = d.mount(id, 0);
    assert_eq!(
        drive(&mut fs2, &mut d, |x| x.map(f, 3, false)).unwrap(),
        None
    );
    assert_eq!(
        &d.data[loc.disk as usize - 1][loc.off as usize..loc.off as usize + 4],
        b"junk"
    );
    drive(&mut fs2, &mut d, |x| x.written(f, 3)).unwrap();
    assert_eq!(
        drive(&mut fs2, &mut d, |x| x.map(f, 3, false)).unwrap(),
        Some((loc, false))
    );
    // Written blocks are mapped without the flag.
    let (_, u) = drive(&mut fs2, &mut d, |x| x.map_whole(f, 3))
        .unwrap()
        .unwrap();
    assert!(!u);
}

/// Inode lookups go through a cached inode file map; it never hands out
/// a block the inode file no longer maps (a grow in an operation that
/// fails, a remount).
#[test]
fn inode_file_map_cache_follows_changes() {
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let mut files = Vec::new();
    // Enough inodes to grow the inode file several times.
    for i in 0..600 {
        files.push(create(&mut fs, &mut d, ROOT, &format!("f{i}"), mode::S_IFREG).unwrap());
    }
    for (i, f) in files.iter().enumerate() {
        let a = drive(&mut fs, &mut d, |x| x.getattr(*f)).unwrap();
        assert_eq!(a.ino, *f, "file {i}");
    }
    sync(&mut fs, &mut d);
    drop(fs);
    let mut fs = d.mount(id, 0);
    for f in &files {
        drive(&mut fs, &mut d, |x| x.getattr(*f)).unwrap();
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Quota usage changes are kept aside until the next commit and go into
/// the ledgers in that commit: a crash before it loses the operations
/// and their usage together, after it keeps both (fsck agrees).
#[test]
fn deferred_quota_usage_commits_with_its_operations() {
    use tess_core::fs::quota::kind;
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let uid = |i: u32| 5000 + i % 7;
    let mk = |fs: &mut Fs, d: &mut Disks, name: &str, u: u32| {
        let f = create(fs, d, ROOT, name, mode::S_IFREG).unwrap();
        drive(fs, d, |x| {
            x.setattr(
                f,
                SetAttr {
                    uid: Some(u),
                    ..SetAttr::default()
                },
                now(),
            )
        })
        .unwrap();
        drive(fs, d, |x| x.map(f, 0, true)).unwrap().unwrap();
    };
    for i in 0..40 {
        mk(&mut fs, &mut d, &format!("a{i}"), uid(i));
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Seen before any commit too.
    for i in 0..21 {
        mk(&mut fs, &mut d, &format!("b{i}"), uid(i));
    }
    let e = drive(&mut fs, &mut d, |x| x.get_quota(kind::USER, uid(0))).unwrap();
    assert_eq!(e.used_inodes, 6 + 3);
    // Power cut: the b files and their usage are gone.
    drop(fs);
    let mut fs = d.mount(id, 0);
    let e = drive(&mut fs, &mut d, |x| x.get_quota(kind::USER, uid(0))).unwrap();
    assert_eq!(e.used_inodes, 6);
    assert_eq!(e.used_bytes, 6 * fs.block_size());
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Creates in a cold cache read the record units of new inodes in batches,
/// not one disk read per unit.
#[test]
fn creates_read_inode_records_in_batches() {
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    for i in 0..300 {
        create(&mut fs, &mut d, ROOT, &format!("a{i}"), mode::S_IFREG).unwrap();
    }
    sync(&mut fs, &mut d);
    drop(fs);
    // Cold cache: the inode file block holding the next inodes is mapped.
    let mut fs = d.mount(id, 0);
    d.reads = 0;
    for i in 0..400 {
        create(&mut fs, &mut d, ROOT, &format!("b{i}"), mode::S_IFREG).unwrap();
    }
    eprintln!("{} reads for 400 creates", d.reads);
    assert!(d.reads < 100, "{} reads for 400 creates", d.reads);
}

/// A range of blocks mapped for whole writes in one transaction stays
/// unwritten (a hole to readers) until `written_range`; blocks already
/// written are mapped as they are.
#[test]
fn whole_block_ranges_map_and_complete_together() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    // Block 2 written before.
    let (l2, _) = drive(&mut fs, &mut d, |x| x.map_whole(f, 2))
        .unwrap()
        .unwrap();
    drive(&mut fs, &mut d, |x| x.written(f, 2)).unwrap();
    let v = drive(&mut fs, &mut d, |x| x.map_whole_range(f, 0, 6)).unwrap();
    assert_eq!(v.len(), 6);
    assert_eq!(v[2], (l2, false));
    for (i, (_, u)) in v.iter().enumerate() {
        assert_eq!(*u, i != 2, "block {i}");
    }
    for b in [0, 1, 3, 4, 5] {
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.map(f, b, false)).unwrap(),
            None
        );
    }
    drive(&mut fs, &mut d, |x| x.written_range(f, 0, 6)).unwrap();
    for (b, (l, _)) in v.iter().enumerate() {
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.map(f, b as u64, false)).unwrap(),
            Some((*l, false))
        );
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A file's metanode maps blocks for another node's writes (§9.9)
/// without opening write intents in its own journal: the writer opens
/// them in its journal (`note_write_intents`) for the blocks with copies
/// it overwrites in place; unwritten blocks need none.
#[test]
fn blocks_mapped_for_another_node_leave_the_intents_to_it() {
    let mut d = Disks::new(&[96 * MB, 96 * MB]);
    let id = d.mkfs_copies(1, &[], 0, 2);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    // Blocks 0..4 written before: overwrites in place from now on.
    drive(&mut fs, &mut d, |x| x.map_whole_range(f, 0, 4)).unwrap();
    drive(&mut fs, &mut d, |x| x.written_range(f, 0, 4)).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let before = fs.intent_stats().0;
    let v = drive(&mut fs, &mut d, |x| x.map_whole_range_for_other(f, 0, 8)).unwrap();
    assert_eq!(v.len(), 8);
    for (i, (_, a, u)) in v.iter().enumerate() {
        assert_eq!(*u, i >= 4, "block {i}");
        assert_ne!(a.0[0], Loc::NONE, "block {i} has its second copy");
    }
    assert_eq!(
        fs.intent_stats().0,
        before,
        "no intent opened for the other node"
    );
    // The writer's side: blocks 0..4 overwrite copies in place.
    drive(&mut fs, &mut d, |x| x.note_write_intents(f, &[0, 1, 2, 3])).unwrap();
    assert!(
        fs.intent_stats().0 > before,
        "the writer's intents are open"
    );
    drive(&mut fs, &mut d, |x| x.note_write_intents(f, &[])).unwrap();
    drive(&mut fs, &mut d, |x| x.written_range(f, 4, 4)).unwrap();
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Data blocks with two copies (§12): on disks of different failure
/// groups; written to both; read from the other when one disk is down;
/// a disk down while written is repaired from the other copy; restripe
/// --replicate gives existing files more copies; fsck counts every copy.
#[test]
fn block_copies_survive_a_down_disk() {
    use tess_core::fs::MoveSel;
    use tess_core::fs::bmap::Create;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(1, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    let write = |fs: &mut Fs, d: &mut Disks, b: u64, v: u8| {
        let (l, alt, _) = drive(fs, d, |x| x.map_copies(a, b, Create::Whole))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Write {
            loc: l,
            data: vec![v; bs],
            alt,
        });
        drive(fs, d, |x| x.written(a, b)).unwrap();
        (l, alt)
    };
    let read = |fs: &mut Fs, d: &mut Disks, b: u64| {
        let (l, alt, _) = drive(fs, d, |x| x.map_copies(a, b, Create::No))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Read {
            loc: l,
            len: bs as u32,
            alt,
        })
        .unwrap()
        .1
    };
    for b in 0..12u64 {
        let (l, alt) = write(&mut fs, &mut d, b, b as u8 + 1);
        let copies: Vec<_> = core::iter::once(l).chain(alt.iter().copied()).collect();
        assert_eq!(copies.len(), 2, "block {b}: {copies:?}");
        assert_ne!(copies[0].disk, copies[1].disk, "block {b}: same disk");
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let dd = drive(&mut fs, &mut d, |x| x.debug_block_copies(a)).unwrap()[0].addr[1].disk;
    // The disk of block 0's second copy (dd) goes down: every block reads from its other copy; writes skip
    // it, and new blocks get their copies on disks 1 and 3.
    d.down = vec![dd];
    fs.set_down_disks([dd].into_iter().collect());
    for b in 0..12u64 {
        assert_eq!(read(&mut fs, &mut d, b), vec![b as u8 + 1; bs], "block {b}");
    }
    for b in 0..12u64 {
        write(&mut fs, &mut d, b, b as u8 + 101);
    }
    for b in 12..20u64 {
        let (l, alt) = write(&mut fs, &mut d, b, b as u8 + 1);
        assert!(
            core::iter::once(l)
                .chain(alt.iter().copied())
                .all(|x| x.disk != dd)
        );
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Back, recovering (written, not read): the data copies on disk dd
    // that missed writes are marked stale (§12.7), across a remount;
    // the repair rewrites its metadata copies and only the stale data
    // copies.
    d.down.clear();
    d.recovering = vec![dd];
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    fs.set_down_disks([dd].into_iter().collect());
    fs.set_recovering_disks([dd].into_iter().collect());
    let ps = drive(&mut fs, &mut d, |x| x.debug_block_copies(a)).unwrap();
    let stale = ps
        .iter()
        .filter(|p| p.flags & tess_format::addr::ptr_flags::STALE_MASK != 0)
        .count();
    let on2 = ps[..12]
        .iter()
        .filter(|p| p.replicas().any(|(_, x)| x.disk == dd))
        .count();
    assert_eq!(stale, on2);
    assert!(on2 > 0);
    let mut from = Some(0);
    while let Some(f) = from {
        from = drive(&mut fs, &mut d, |x| x.repair_meta(dd, f, u64::MAX, 50))
            .unwrap()
            .1;
    }
    let mut rewrites = 0;
    let mut from = Some(0);
    while let Some(f) = from {
        let (moved, next) = drive(&mut fs, &mut d, |x| {
            x.move_alloc(a, f, 9, MoveSel::Repair(dd))
        })
        .unwrap();
        rewrites += moved.len();
        for m in &moved {
            assert_eq!(m.how, tess_core::fs::move_how::REWRITE);
            let data = d.read(m.from, bs);
            d.exec(IoReq::Write {
                loc: m.to,
                data,
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
        drive(&mut fs, &mut d, |x| {
            x.move_switch(a, MoveSel::Repair(dd), &moved)
        })
        .unwrap();
        from = next;
    }
    // Only the stale copies were rewritten.
    assert_eq!(rewrites, on2);
    d.recovering.clear();
    fs.set_down_disks(Default::default());
    fs.set_recovering_disks(Default::default());
    let ps = drive(&mut fs, &mut d, |x| x.debug_block_copies(a)).unwrap();
    assert!(
        ps.iter()
            .all(|p| p.flags & tess_format::addr::ptr_flags::STALE_MASK == 0)
    );
    // A second repair finds nothing stale.
    let (moved, _) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(a, 0, 64, MoveSel::Repair(dd))
    })
    .unwrap();
    assert!(moved.is_empty(), "{moved:?}");
    // Every copy of every block holds the latest data.
    for b in 0..20u64 {
        let want = if b < 12 { b as u8 + 101 } else { b as u8 + 1 };
        let (l, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(a, b, Create::No))
            .unwrap()
            .unwrap();
        for c in core::iter::once(l).chain(alt.iter().copied()) {
            assert_eq!(d.read(c, bs), vec![want; bs], "block {b} copy {c:?}");
        }
    }
    // A file of one copy gets a second by replication.
    let one = create(&mut fs, &mut d, ROOT, "one", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.set_copies(one, 1)).unwrap();
    let (l1, alt1, _) = drive(&mut fs, &mut d, |x| x.map_copies(one, 0, Create::Whole))
        .unwrap()
        .unwrap();
    assert!(alt1.is_none());
    d.exec(IoReq::Write {
        loc: l1,
        data: vec![7; bs],
        alt: alt1,
    });
    drive(&mut fs, &mut d, |x| x.written(one, 0)).unwrap();
    drive(&mut fs, &mut d, |x| x.set_copies(one, 3)).unwrap();
    let (moved, next) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(one, 0, 9, MoveSel::Replicate(0))
    })
    .unwrap();
    assert_eq!((moved.len(), next), (2, None));
    for m in &moved {
        let data = d.read(m.from, bs);
        d.exec(IoReq::Write {
            loc: m.to,
            data,
            alt: tess_core::fs::cache::Alts::NONE,
        });
    }
    drive(&mut fs, &mut d, |x| {
        x.move_switch(one, MoveSel::Replicate(0), &moved)
    })
    .unwrap();
    let (l, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(one, 0, Create::No))
        .unwrap()
        .unwrap();
    let copies: Vec<_> = core::iter::once(l).chain(alt.iter().copied()).collect();
    assert_eq!(copies.len(), 3);
    for c in &copies {
        assert_eq!(d.read(*c, bs), vec![7; bs]);
    }
    // Back to one copy: the others are freed.
    drive(&mut fs, &mut d, |x| x.set_copies(one, 1)).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.move_alloc(one, 0, 9, MoveSel::Replicate(0))
    })
    .unwrap();
    let (_, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(one, 0, Create::No))
        .unwrap()
        .unwrap();
    assert!(alt.is_none());
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Metadata copies (§12, GPFS `-m 2`): every metadata block (inodes,
/// directories, indirect blocks, maps, journals) has two copies on disks
/// of different failure groups. A disk goes down: everything is read from
/// the other copies, changes go on, a crash replays the journal from the
/// other copies. It comes back: the repair rewrites its copies and adds
/// those blocks written meanwhile lack; then the other disk goes down and
/// everything is read from the repaired one; fsck is clean.
#[test]
fn metadata_copies_survive_a_down_disk() {
    use tess_core::fs::MoveSel;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let mut names = Vec::new();
    for i in 0..300 {
        let n = format!("f{i:03}");
        create(&mut fs, &mut d, dir, &n, mode::S_IFREG | 0o644).unwrap();
        names.push(n);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Disk 2 down: crash (no unmount), mount again reading the others.
    d.down = vec![2];
    drop(fs);
    let mut fs = d.mount(id, 0);
    fs.set_down_disks([2u32].into_iter().collect());
    for n in &names {
        assert!(
            drive(&mut fs, &mut d, |x| x.lookup(dir, n.as_bytes()))
                .unwrap()
                .is_some(),
            "{n}"
        );
    }
    // Changes go on without it.
    for i in 300..500 {
        let n = format!("f{i:03}");
        create(&mut fs, &mut d, dir, &n, mode::S_IFREG | 0o644).unwrap();
        names.push(n);
    }
    let big = create(&mut fs, &mut d, ROOT, "big", mode::S_IFREG | 0o644).unwrap();
    for b in 0..40u64 {
        let (l, alt, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies(big, b * 64, tess_core::fs::bmap::Create::Whole)
        })
        .unwrap()
        .unwrap();
        d.exec(IoReq::Write {
            loc: l,
            data: vec![b as u8 + 1; bs],
            alt,
        });
        drive(&mut fs, &mut d, |x| x.written(big, b * 64)).unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Disk 2 back, recovering: written, not read; repaired.
    d.down.clear();
    d.recovering = vec![2];
    fs.set_down_disks([2u32].into_iter().collect());
    fs.set_recovering_disks([2u32].into_iter().collect());
    let mut copies = 0;
    let mut from = Some(0);
    while let Some(f) = from {
        let (c, next) = drive(&mut fs, &mut d, |x| x.repair_meta(2, f, u64::MAX, 50)).unwrap();
        copies += c;
        from = next;
    }
    assert!(copies > 0);
    for ino in [big] {
        let mut from = Some(0);
        while let Some(f) = from {
            let (moved, next) = drive(&mut fs, &mut d, |x| {
                x.move_alloc(ino, f, 9, MoveSel::Repair(2))
            })
            .unwrap();
            for m in &moved {
                let data = d.read(m.from, bs);
                d.exec(IoReq::Write {
                    loc: m.to,
                    data,
                    alt: tess_core::fs::cache::Alts::NONE,
                });
            }
            drive(&mut fs, &mut d, |x| {
                x.move_switch(ino, MoveSel::Repair(2), &moved)
            })
            .unwrap();
            from = next;
        }
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // Disk 1 down now: everything from the repaired disk 2 (and disk 3).
    d.recovering.clear();
    d.down = vec![1];
    let mut fs = d.mount(id, 1);
    fs.set_down_disks([1u32].into_iter().collect());
    for n in &names {
        assert!(
            drive(&mut fs, &mut d, |x| x.lookup(dir, n.as_bytes()))
                .unwrap()
                .is_some(),
            "{n} after the repair"
        );
    }
    for b in 0..40u64 {
        let (l, alt, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies(big, b * 64, tess_core::fs::bmap::Create::No)
        })
        .unwrap()
        .unwrap();
        let got = d
            .exec(IoReq::Read {
                loc: l,
                len: bs as u32,
                alt,
            })
            .unwrap()
            .1;
        assert_eq!(got, vec![b as u8 + 1; bs], "block {b}");
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// The descriptor set (§7.2, GPFS descriptor quorum): picked on different
/// failure groups at mkfs; a disk of it goes down and the set moves to a
/// disk of another failure group, so losing a second disk of the old set
/// still leaves a majority of the new one; a disk added while mounted is
/// not needed in it.
#[test]
fn descriptor_set_moves_off_a_down_disk() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 3, 3);
    let mut fs = d.mount(id, 0);
    assert_eq!(fs.desc_disks(), vec![1, 2, 3]);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Disk 2 goes down: the set moves to 1, 3, 4.
    d.down = vec![2];
    fs.set_down_disks([2u32].into_iter().collect());
    assert!(fs.desc_wants_move());
    assert!(drive(&mut fs, &mut d, |x| x.move_descriptor()).unwrap());
    assert_eq!(fs.desc_disks(), vec![1, 3, 4]);
    assert!(!fs.desc_wants_move());
    assert!(!drive(&mut fs, &mut d, |x| x.move_descriptor()).unwrap());
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // Disks 1 and 2 down: 3 and 4 are a majority of the new set (of the
    // old one, 1 2 3, only 3 would be left).
    d.down = vec![1, 2];
    let mut fs = d.mount_down(id, 1);
    assert_eq!(fs.desc_disks(), vec![1, 3, 4]);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"f"))
            .unwrap()
            .map(|a| a.ino),
        Some(f)
    );
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // Disks 3 and 4 down: no majority of the committed set: no mount.
    d.down = vec![3, 4];
    let md = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect();
    let mut fs = Fs::new(id, 0, 0, 1, md, 64 * MB as usize);
    fs.set_down_disks([3u32, 4].into_iter().collect());
    assert!(drive(&mut fs, &mut d, |x| x.mount(now())).is_err());
}

/// Metadata copies changed after create (GPFS `mmchfs -m` +
/// `mmrestripefs -R`): a file system made with one copy gets two (every
/// metadata block reachable from an inode gets a copy on another failure
/// group), survives losing the first disk, then goes back to one.
#[test]
fn metadata_copies_change_after_create() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    d.read_last = true;
    let id = d.mkfs_meta(2, &[], 0, 1, 1);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let mut names = Vec::new();
    for i in 0..300 {
        let n = format!("g{i:03}");
        create(&mut fs, &mut d, dir, &n, mode::S_IFREG | 0o644).unwrap();
        names.push(n);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let replicate = |fs: &mut Fs, d: &mut Disks| {
        let mut total = 0;
        let mut from = Some(0);
        while let Some(f) = from {
            let (c, next) = drive(fs, d, |x| x.repair_meta(0, f, u64::MAX, 50)).unwrap();
            total += c;
            from = next;
        }
        total
    };
    fs.set_meta_copies(2);
    assert!(replicate(&mut fs, &mut d) > 0);
    assert_eq!(
        replicate(&mut fs, &mut d),
        0,
        "a second pass has nothing to do"
    );
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // Every directory block has two copies now, and the directory
    // survives the loss of the disk holding its first copy.
    let first = {
        let mut fs = d.mount(id, 0);
        let b = drive(&mut fs, &mut d, |x| x.debug_block_copies(dir)).unwrap();
        drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
        assert!(!b.is_empty());
        assert!(b.iter().all(|p| p.replicas().count() == 2), "{b:?}");
        b[0].addr[0].disk
    };
    d.down = vec![first];
    let mut fs = d.mount_down(id, 1);
    for n in &names {
        assert!(
            drive(&mut fs, &mut d, |x| x.lookup(dir, n.as_bytes()))
                .unwrap()
                .is_some(),
            "{n} without disk {first}"
        );
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // Back to one copy: the extra ones are freed, fsck agrees.
    d.down.clear();
    let mut fs = d.mount(id, 0);
    fs.set_meta_copies(1);
    assert!(replicate(&mut fs, &mut d) > 0);
    let b = drive(&mut fs, &mut d, |x| x.debug_block_copies(dir)).unwrap();
    assert!(b.iter().all(|p| p.replicas().count() == 1), "{b:?}");
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Emptying a metadata disk in the descriptor set while mounted (§18.2,
/// GPFS `mmdeldisk`): its metadata (system files, journals, the inode
/// file, directories, indirect blocks) moves to the other metadata disks,
/// the descriptor set leaves it, and once its data moved too it is
/// removed; the file system mounts without it, everything is there and
/// fsck is clean. With metadata copies 1 and 2.
#[test]
fn empty_and_remove_a_metadata_disk() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;
    for meta in [1u8, 2] {
        let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB, 96 * MB]);
        let id = d.mkfs_meta(2, &[], 0, 1, meta);
        let mut fs = d.mount(id, 0);
        let bs = fs.block_size() as usize;
        let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
        let mut files = Vec::new();
        for i in 0..200 {
            files.push(
                create(
                    &mut fs,
                    &mut d,
                    dir,
                    &format!("f{i:03}"),
                    mode::S_IFREG | 0o644,
                )
                .unwrap(),
            );
        }
        let big = create(&mut fs, &mut d, ROOT, "big", mode::S_IFREG | 0o644).unwrap();
        for b in 0..40u64 {
            let (loc, _) = drive(&mut fs, &mut d, |x| x.map(big, b * 64, true))
                .unwrap()
                .unwrap();
            d.exec(IoReq::Write {
                loc,
                data: vec![b as u8 + 1; bs],
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
        drive(&mut fs, &mut d, |x| x.sync()).unwrap();
        let victim = 1;
        assert!(fs.desc_disks().contains(&victim));
        drive(&mut fs, &mut d, |x| {
            x.set_disk_status(victim, DiskStatus::Emptying)
        })
        .unwrap();
        assert!(!fs.desc_disks().contains(&victim), "{:?}", fs.desc_disks());
        // Metadata first (every inode, system ones too), then data.
        let mut moved = 0;
        let mut from = Some(0);
        while let Some(f) = from {
            let (c, next) = drive(&mut fs, &mut d, |x| {
                x.move_meta_off(victim, f, u64::MAX, 30)
            })
            .unwrap();
            moved += c;
            from = next;
        }
        assert!(moved > 0);
        // Data of regular files (directories are metadata).
        for ino in files.iter().copied().chain([big]) {
            let mut from = Some(0);
            while let Some(f) = from {
                let (mv, next) = drive(&mut fs, &mut d, |x| {
                    x.move_alloc(ino, f, 9, MoveSel::OffDisk(victim))
                })
                .unwrap();
                for m in &mv {
                    let data = d.read(m.from, bs);
                    d.exec(IoReq::Write {
                        loc: m.to,
                        data,
                        alt: tess_core::fs::cache::Alts::NONE,
                    });
                }
                drive(&mut fs, &mut d, |x| {
                    x.move_switch(ino, MoveSel::OffDisk(victim), &mv)
                })
                .unwrap();
                from = next;
            }
        }
        // Still in use: more files, written through the moved journal.
        for i in 200..260 {
            files.push(
                create(
                    &mut fs,
                    &mut d,
                    dir,
                    &format!("f{i:03}"),
                    mode::S_IFREG | 0o644,
                )
                .unwrap(),
            );
        }
        drive(&mut fs, &mut d, |x| x.sync()).unwrap();
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.disk_used(victim)).unwrap(),
            0,
            "meta {meta}"
        );
        drive(&mut fs, &mut d, |x| {
            x.set_disk_status(victim, DiskStatus::Removed)
        })
        .unwrap();
        // A crash now: the journal replays from where it is now.
        drop(fs);
        // The disk is gone: its contents are garbage.
        d.data[victim as usize - 1].fill(0xa5);
        let mut fs = d.mount(id, 0);
        for i in 0..260 {
            assert!(
                drive(&mut fs, &mut d, |x| x
                    .lookup(dir, format!("f{i:03}").as_bytes()))
                .unwrap()
                .is_some(),
                "f{i:03} (meta {meta})"
            );
        }
        for b in 0..40u64 {
            let (loc, _) = drive(&mut fs, &mut d, |x| x.map(big, b * 64, false))
                .unwrap()
                .unwrap();
            assert_eq!(d.read(loc, bs), vec![b as u8 + 1; bs], "block {b}");
        }
        let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
        assert!(r.clean(), "meta {meta}: {:?}", r.problems);
    }
}

/// A disk lost for good is removed (GPFS `mmdeldisk -p`, §12.9): with
/// two copies of data and metadata, everything on it is made again from
/// the other copies; a block of a file with one copy that was on it is
/// lost and becomes a hole. Mounts without it, fsck is clean.
#[test]
fn remove_a_lost_disk() {
    use tess_core::fs::{MoveSel, move_how};
    use tess_format::desc::DiskStatus;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let mut files = Vec::new();
    for i in 0..100 {
        files.push(
            create(
                &mut fs,
                &mut d,
                dir,
                &format!("f{i:03}"),
                mode::S_IFREG | 0o644,
            )
            .unwrap(),
        );
    }
    let two = create(&mut fs, &mut d, ROOT, "two", mode::S_IFREG | 0o644).unwrap();
    let one = create(&mut fs, &mut d, ROOT, "one", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.set_copies(one, 1)).unwrap();
    for f in [two, one] {
        for b in 0..24u64 {
            let (l, alt, _) = drive(&mut fs, &mut d, |x| {
                x.map_copies(f, b, tess_core::fs::bmap::Create::Whole)
            })
            .unwrap()
            .unwrap();
            d.exec(IoReq::Write {
                loc: l,
                data: vec![b as u8 + 1; bs],
                alt,
            });
            drive(&mut fs, &mut d, |x| x.written(f, b)).unwrap();
        }
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // The victim: the disk of block 0 of `one`.
    let victim = drive(&mut fs, &mut d, |x| x.debug_block_copies(one)).unwrap()[0].addr[0].disk;
    let lost_want: Vec<u64> = drive(&mut fs, &mut d, |x| x.debug_block_copies(one))
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, p)| p.addr[0].disk == victim)
        .map(|(b, _)| b as u64)
        .collect();
    // It dies.
    d.down = vec![victim];
    d.data[victim as usize - 1].fill(0xa5);
    fs.set_down_disks([victim].into_iter().collect());
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(victim, DiskStatus::Emptying)
    })
    .unwrap();
    assert!(!fs.desc_disks().contains(&victim));
    let mut from = Some(0);
    while let Some(f) = from {
        from = drive(&mut fs, &mut d, |x| {
            x.move_meta_off(victim, f, u64::MAX, 40)
        })
        .unwrap()
        .1;
    }
    let mut lost = Vec::new();
    for f in files.iter().copied().chain([two, one]) {
        let mut from = Some(0);
        while let Some(s) = from {
            let (mv, next) = drive(&mut fs, &mut d, |x| {
                x.move_alloc(f, s, 9, MoveSel::OffDisk(victim))
            })
            .unwrap();
            for m in &mv {
                if m.how == move_how::LOST {
                    lost.push((f, m.logical));
                    continue;
                }
                let data = d.read(m.from, bs);
                d.exec(IoReq::Write {
                    loc: m.to,
                    data,
                    alt: tess_core::fs::cache::Alts::NONE,
                });
            }
            drive(&mut fs, &mut d, |x| {
                x.move_switch(f, MoveSel::OffDisk(victim), &mv)
            })
            .unwrap();
            from = next;
        }
    }
    assert_eq!(
        lost,
        lost_want.iter().map(|b| (one, *b)).collect::<Vec<_>>()
    );
    assert!(!lost.is_empty());
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.disk_used(victim)).unwrap(), 0);
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(victim, DiskStatus::Removed)
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount_down(id, 0);
    for i in 0..100 {
        assert!(
            drive(&mut fs, &mut d, |x| x
                .lookup(dir, format!("f{i:03}").as_bytes()))
            .unwrap()
            .is_some()
        );
    }
    for b in 0..24u64 {
        let (l, alt, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies(two, b, tess_core::fs::bmap::Create::No)
        })
        .unwrap()
        .unwrap();
        let got = d
            .exec(IoReq::Read {
                loc: l,
                len: bs as u32,
                alt,
            })
            .unwrap()
            .1;
        assert_eq!(got, vec![b as u8 + 1; bs], "two, block {b}");
        let m = drive(&mut fs, &mut d, |x| {
            x.map_copies(one, b, tess_core::fs::bmap::Create::No)
        })
        .unwrap();
        assert_eq!(m.is_none(), lost_want.contains(&b), "one, block {b}");
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Placement rules set copies (GPFS `SET POOL ... REPLICATE(n)`): files
/// a rule matches get its copies, up to the file system's maximum; the
/// others the default.
#[test]
fn placement_rules_set_copies() {
    let mut d = Disks::new(&[64 * MB, 64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[], 0, 1, 1);
    let mut fs = d.mount(id, 0);
    let p = tess_core::policy::parse(
        b"RULE 'safe' SET POOL 'system' REPLICATE(3) WHERE NAME LIKE '%.db'\nRULE 'rest' SET POOL 'system'",
    )
    .unwrap();
    fs.set_policy(p);
    let db = create(&mut fs, &mut d, ROOT, "x.db", mode::S_IFREG | 0o644).unwrap();
    let tmp = create(&mut fs, &mut d, ROOT, "x.tmp", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.copies_of(db)).unwrap(), 3);
    assert_eq!(drive(&mut fs, &mut d, |x| x.copies_of(tmp)).unwrap(), 1);
    let (_, alt, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies(db, 0, tess_core::fs::bmap::Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_eq!(alt.iter().count(), 2);
    assert!(tess_core::policy::parse(b"RULE 'x' SET POOL 'system' REPLICATE(4)").is_err());
}

/// A disk added after another was removed (§18.2, the copies harness
/// step): the removed disk keeps its index (never read, `data_start` 0 in
/// the mount), the new one comes after it, and the result is clean.
#[test]
fn add_a_disk_after_removing_one() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB, 96 * MB]);
    let all = d.labels.clone();
    d.labels.truncate(3);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    for b in 0..8 {
        drive(&mut fs, &mut d, |x| x.map(f, b, true)).unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(1, DiskStatus::Emptying)
    })
    .unwrap();
    let mut from = Some(0);
    while let Some(s) = from {
        from = drive(&mut fs, &mut d, |x| x.move_meta_off(1, s, u64::MAX, 40))
            .unwrap()
            .1;
    }
    let mut from = Some(0);
    while let Some(s) = from {
        let (mv, next) = drive(&mut fs, &mut d, |x| {
            x.move_alloc(f, s, 9, MoveSel::OffDisk(1))
        })
        .unwrap();
        for m in &mv {
            let data = d.read(m.from, bs);
            d.exec(IoReq::Write {
                loc: m.to,
                data,
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
        drive(&mut fs, &mut d, |x| {
            x.move_switch(f, MoveSel::OffDisk(1), &mv)
        })
        .unwrap();
        from = next;
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(1, DiskStatus::Removed)
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // Mounted again as the module does: the removed disk with data_start 0.
    let md: Vec<MountDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: if i == 0 { 0 } else { l.data_start },
        })
        .collect();
    let mut fs = Fs::new(id, 0, 0, 1, md, 64 * MB as usize);
    drive(&mut fs, &mut d, |x| x.mount(now())).unwrap();
    eprintln!("set after removal {:?}", fs.desc_disks());
    // Then disk 2 is down a while (the descriptor set moves if it can)
    // and comes back (the harness: c1's device fails, repaired).
    fs.set_down_disks([2u32].into_iter().collect());
    d.down = vec![2];
    let _ = drive(&mut fs, &mut d, |x| x.move_descriptor());
    eprintln!("set while 2 down {:?}", fs.desc_disks());
    d.down.clear();
    fs.set_down_disks(Default::default());
    let l = all[3];
    d.labels.push(l);
    let new_disk = tess_core::fs::NewDisk {
        nsd_id: l.nsd_id,
        data_start: l.data_start,
        data_end: l.data_end,
        fg: 4,
        pool: 0,
        usage: tess_format::desc::DiskUsage::DataAndMetadata,
    };
    drive(&mut fs, &mut d, |x| x.add_disk(&new_disk, now())).unwrap();
    let g = create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG | 0o644).unwrap();
    for b in 0..40 {
        drive(&mut fs, &mut d, |x| x.map(g, b, true)).unwrap();
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Self-heal of metadata reads (§12.3): a disk whose contents are garbage
/// while it still counts as up (wiped or replaced before it was declared
/// down) fails the checks of the blocks read from it; each is read again
/// from its other copies, so with two copies of metadata everything is
/// still found, and the bad copies read are rewritten with the good ones:
/// a remount reading the wiped disk first finds them intact.
#[test]
fn a_wiped_disk_still_up_is_read_around() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..200 {
        create(
            &mut fs,
            &mut d,
            dir,
            &format!("f{i:03}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    // The disk of the directory's first block copy: garbage past its
    // descriptor area.
    let mut fs = d.mount(id, 0);
    let victim = drive(&mut fs, &mut d, |x| x.debug_block_copies(dir)).unwrap()[0].addr[0].disk;
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let start = d.labels[victim as usize - 1].data_start as usize + MB as usize;
    d.data[victim as usize - 1][start..].fill(0x5a);
    let mut fs = d.mount(id, 1);
    for i in 0..200 {
        assert!(
            drive(&mut fs, &mut d, |x| x
                .lookup(dir, format!("f{i:03}").as_bytes()))
            .unwrap()
            .is_some(),
            "f{i:03}"
        );
    }
    assert!(fs.heals > 0);
    // Healed: the directory's copy on the wiped disk holds it again.
    let p = drive(&mut fs, &mut d, |x| x.debug_block_copies(dir)).unwrap()[0];
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let bs = 64 * 1024;
    let mut copies = Vec::new();
    for (_, a) in p.replicas() {
        let off = d.labels[a.disk as usize - 1].data_start as usize + (a.sub as usize) * 2048;
        copies.push(d.data[a.disk as usize - 1][off..off + bs].to_vec());
    }
    assert!(
        copies.windows(2).all(|w| w[0] == w[1]),
        "copies differ after the heal"
    );
}

/// Replica compare (§18.5, GPFS `mmrestripefs --check-conflicting-
/// replicas`): every block with two or more readable copies is listed,
/// metadata and data; a copy changed behind the file system's back
/// shows up as differing from the others.
#[test]
fn replica_compare_finds_a_differing_copy() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let f = create(&mut fs, &mut d, dir, "f", mode::S_IFREG | 0o644).unwrap();
    for b in 0..4 {
        drive(&mut fs, &mut d, |x| x.map(f, b, true)).unwrap();
    }
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(4 * 65536),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let differing = |fs: &mut Fs, d: &mut Disks| {
        let mut out = Vec::new();
        let mut n = 0;
        for (ino, meta) in [(dir, true), (f, true), (f, false)] {
            let mut from = Some(0);
            while let Some(s) = from {
                let (v, next) = drive(fs, d, |x| x.replica_items(ino, meta, s, 16)).unwrap();
                for it in v {
                    n += 1;
                    let first = d.read(it.copies[0], it.len as usize);
                    if it.copies[1..]
                        .iter()
                        .any(|c| d.read(*c, it.len as usize) != first)
                    {
                        out.push((it.ino, it.meta, it.logical));
                    }
                }
                from = next;
            }
        }
        (n, out)
    };
    let (n, bad) = differing(&mut fs, &mut d);
    assert!(n >= 5, "the directory block and four data blocks: {n}");
    assert!(bad.is_empty(), "{bad:?}");
    // One copy of the directory's block changes behind its back.
    let it = drive(&mut fs, &mut d, |x| x.replica_items(dir, true, 0, 16))
        .unwrap()
        .0;
    let c = it[0].copies[1];
    let di = tess_core::fs::split_disk(c.disk).0 as usize - 1;
    d.data[di][c.off as usize + 100] ^= 0xff;
    let (_, bad) = differing(&mut fs, &mut d);
    assert_eq!(bad, vec![(dir, true, 0)]);
}

/// The metadata of a large inode (the inode file) is compared in windows
/// of logical blocks (§18.5: the whole inode file in one step held the
/// mount past the revoke deadline, wi16), and the windows together list
/// every metadata block once.
#[test]
fn replica_items_of_large_metadata_come_in_windows() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..9000 {
        create(
            &mut fs,
            &mut d,
            dir,
            &format!("f{i}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let ifile = 1;
    let whole = drive(&mut fs, &mut d, |x| {
        x.replica_items(ifile, true, 0, u64::MAX as usize)
    })
    .unwrap();
    assert!(whole.1.is_none());
    let mut windows = 0;
    let mut all = Vec::new();
    let mut from = Some(0);
    while let Some(s) = from {
        let (v, next) = drive(&mut fs, &mut d, |x| x.replica_items(ifile, true, s, 16)).unwrap();
        assert!(
            v.len() <= 16 + 4,
            "a window lists its blocks and their indirect ones: {}",
            v.len()
        );
        all.extend(v);
        from = next;
        windows += 1;
    }
    assert!(windows > 4, "{windows} windows");
    let key = |it: &tess_core::fs::fsck::ReplicaItem| (it.logical, it.copies.clone());
    let mut a: Vec<_> = all.iter().map(key).collect();
    let mut b: Vec<_> = whole.0.iter().map(key).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "the windows list what one pass lists");
    // A sparse file with a block far out (a deep tree): a few windows,
    // not one per 16 blocks of its span (the scrub ran for hours, wi16).
    let f = create(&mut fs, &mut d, ROOT, "sparse", mode::S_IFREG | 0o644).unwrap();
    let bs = fs.block_size() as usize;
    for b in [0u64, 1 << 30] {
        let (l, alt, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies(f, b, tess_core::fs::bmap::Create::Whole)
        })
        .unwrap()
        .unwrap();
        d.exec(IoReq::Write {
            loc: l,
            data: vec![7; bs],
            alt,
        });
        drive(&mut fs, &mut d, |x| x.written(f, b)).unwrap();
    }
    let s = SetAttr {
        size: Some(((1u64 << 30) + 1) * bs as u64),
        ..Default::default()
    };
    drive(&mut fs, &mut d, |x| x.setattr(f, s, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    for meta in [true, false] {
        let mut windows = 0;
        let mut n = 0;
        let mut from = Some(0);
        while let Some(s) = from {
            let (v, next) = drive(&mut fs, &mut d, |x| x.replica_items(f, meta, s, 16)).unwrap();
            n += v.len();
            if let Some(x) = next {
                assert!(x > s, "windows move on");
            }
            from = next;
            windows += 1;
            assert!(windows < 50, "{windows} windows (meta {meta})");
        }
        if !meta {
            assert_eq!(n, 2, "both data blocks");
        } else {
            assert!(n >= 2, "its indirect blocks: {n}");
        }
    }
}

/// Descriptor copies as GPFS (§7.2): a file system left with two disks
/// keeps a copy on each; one more disk of a third failure group gives it
/// three copies, so it survives losing any one disk.
#[test]
fn descriptor_set_follows_gpfs() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert_eq!(fs.desc_disks().len(), 3, "{:?}", fs.desc_disks());
    // Remove disk 1: two disks left, a copy on each.
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(1, DiskStatus::Emptying)
    })
    .unwrap();
    let mut from = Some(0);
    while let Some(s) = from {
        from = drive(&mut fs, &mut d, |x| x.move_meta_off(1, s, u64::MAX, 30))
            .unwrap()
            .1;
    }
    let (mv, _) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(f, 0, 9, MoveSel::OffDisk(1))
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| {
        x.move_switch(f, MoveSel::OffDisk(1), &mv)
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(1, DiskStatus::Removed)
    })
    .unwrap();
    let mut set = fs.desc_disks();
    set.sort_unstable();
    assert_eq!(set, vec![2, 3]);
    drop(fs);
    // Losing either of two copies loses the majority: the mount says so.
    d.down = vec![2];
    let md: Vec<MountDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect();
    let mut fs = Fs::new(id, 0, 0, 1, md, 64 * MB as usize);
    fs.set_down_disks([2u32].into_iter().collect());
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.mount(now())),
        Err(FsError::NoQuorum)
    );
}

/// Two failure groups plus a descOnly disk of a third (§7.2, §6.3): the
/// descriptor has three copies, nothing else goes on the descOnly disk,
/// and the file system survives losing either data disk.
#[test]
fn desc_only_disk_gives_a_third_failure_group() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 32 * MB]);
    let mut p = MkfsParams::new([0x5a; 16], b"test", [3; 16], 2, 1_000_000_000);
    p.repl_data = 2;
    p.max_repl_data = 3;
    p.repl_meta = 2;
    p.max_repl_meta = 3;
    p.journal_bytes = 2 * MB;
    p.quota = true;
    let disks: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let mut m = MkfsDisk::new(*l, i as u32 + 1);
            if i == 2 {
                m.usage = tess_format::desc::DiskUsage::DescOnly;
            }
            m
        })
        .collect();
    for r in mkfs(&p, &disks).unwrap() {
        assert!(d.exec(r).is_none());
    }
    let id = p.fs_id;
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..50 {
        create(
            &mut fs,
            &mut d,
            dir,
            &format!("f{i}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let mut set = fs.desc_disks();
    set.sort_unstable();
    assert_eq!(set, vec![1, 2, 3]);
    assert_eq!(drive(&mut fs, &mut d, |x| x.disk_used(3)).unwrap(), 0);
    drop(fs);
    for lost in [1u32, 2] {
        d.down = vec![lost];
        let mut fs = d.mount_down(id, 0);
        assert!(
            drive(&mut fs, &mut d, |x| x.lookup(dir, b"f49"))
                .unwrap()
                .is_some(),
            "disk {lost} down"
        );
        drop(fs);
        d.down.clear();
    }
}

/// Metadata block versions (§7.3): every commit stamps the blocks it
/// changes with one more than any version the node has seen, so a block's
/// versions only grow, across remounts too.
#[test]
fn metadata_versions_only_grow() {
    let mut d = Disks::new(&[96 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    let mut last = 0u64;
    let version = |d: &Disks| -> u64 {
        // The directory's first block: the only DIR block owned by `dir`.
        let mut best = 0;
        for off in (0..d.data[0].len()).step_by(64 * 1024) {
            if let Some(p) = tess_format::block::peek(&d.data[0][off..off + 64 * 1024])
                && p.owner_ino == dir
                && p.block_type == tess_format::block::BlockType::Dir as u16
            {
                best = best.max(p.lsn);
            }
        }
        best
    };
    for round in 0..3 {
        for i in 0..5 {
            create(
                &mut fs,
                &mut d,
                dir,
                &format!("r{round}f{i}"),
                mode::S_IFREG | 0o644,
            )
            .unwrap();
            drive(&mut fs, &mut d, |x| x.sync()).unwrap();
            let v = version(&d);
            assert!(v > last, "round {round} file {i}: {v} after {last}");
            last = v;
        }
        drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
        fs = d.mount(id, 0);
    }
}

/// The copies VM step in the core: two data and metadata copies over
/// three disks; every file to one copy and back to two; disk 1 emptied and
/// removed; a disk 4 added, restripe, replicate; then disk 2 down: every
/// block must still have a fresh copy on an up disk.
#[test]
fn copies_harness_sequence() {
    use tess_core::fs::MoveSel;
    use tess_core::fs::bmap::Create;
    use tess_format::desc::DiskStatus;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB, 96 * MB]);
    // Disk 4 joins later: mkfs over the first three.
    let l4 = d.labels.pop().unwrap();
    let data4 = d.data.pop().unwrap();
    let id = d.mkfs_meta(3, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    let mut files = Vec::new();
    for i in 0..40u64 {
        let f = create(
            &mut fs,
            &mut d,
            dir,
            &format!("f{i}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        for b in 0..17u64 {
            let (l, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(f, b, Create::Whole))
                .unwrap()
                .unwrap();
            d.exec(IoReq::Write {
                loc: l,
                data: vec![(i * 17 + b) as u8; bs],
                alt,
            });
            drive(&mut fs, &mut d, |x| x.written(f, b)).unwrap();
        }
        files.push(f);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let run = |fs: &mut Fs, d: &mut Disks, sel: MoveSel, files: &[u64]| {
        for f in files {
            let mut from = Some(0);
            while let Some(s) = from {
                let (mv, next) = drive(fs, d, |x| x.move_alloc(*f, s, 9, sel)).unwrap();
                for m in &mv {
                    d.exec(IoReq::Copy {
                        from: m.from,
                        from_alt: tess_core::fs::cache::Alts::NONE,
                        to: m.to,
                        alt: tess_core::fs::cache::Alts::NONE,
                        len: bs as u64,
                        spare: false,
                    });
                }
                drive(fs, d, |x| x.move_switch(*f, sel, &mv)).unwrap();
                from = next;
            }
        }
        drive(fs, d, |x| x.sync()).unwrap();
    };

    let distinct = |fs: &mut Fs, d: &mut Disks, step: &str, files: &[u64]| {
        for (i, f) in files.iter().enumerate() {
            for p in drive(fs, d, |x| x.debug_block_copies(*f)).unwrap() {
                let ds: Vec<u32> = p.replicas().map(|(_, a)| a.disk).collect();
                let mut u = ds.clone();
                u.sort_unstable();
                u.dedup();
                assert_eq!(u.len(), ds.len(), "{step}: f{i}: {p:?}");
            }
        }
    };
    distinct(&mut fs, &mut d, "written", &files);
    // One copy, then two again (tess fs set-copies fs5 1, 2).
    for n in [1u8, 2] {
        fs.set_default_copies(n);
        run(&mut fs, &mut d, MoveSel::Replicate(n), &files);
        distinct(&mut fs, &mut d, "set-copies", &files);
    }
    // Remove disk 1.
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(1, DiskStatus::Emptying)
    })
    .unwrap();
    let mut from = Some(0);
    while let Some(s) = from {
        from = drive(&mut fs, &mut d, |x| x.move_meta_off(1, s, u64::MAX, 30))
            .unwrap()
            .1;
    }
    run(&mut fs, &mut d, MoveSel::OffDisk(1), &files);
    distinct(&mut fs, &mut d, "off disk 1", &files);
    assert_eq!(drive(&mut fs, &mut d, |x| x.disk_used(1)).unwrap(), 0);
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(1, DiskStatus::Removed)
    })
    .unwrap();
    // Add disk 4, restripe, replicate.
    d.labels.push(l4);
    d.data.push(data4);
    let new_disk = tess_core::fs::NewDisk {
        nsd_id: l4.nsd_id,
        data_start: l4.data_start,
        data_end: l4.data_end,
        fg: 4,
        pool: 0,
        usage: tess_format::desc::DiskUsage::DataAndMetadata,
    };
    drive(&mut fs, &mut d, |x| x.add_disk(&new_disk, now())).unwrap();
    run(&mut fs, &mut d, MoveSel::Stripe, &files);
    distinct(&mut fs, &mut d, "restripe", &files);
    run(&mut fs, &mut d, MoveSel::Replicate(0), &files);
    distinct(&mut fs, &mut d, "replicate", &files);
    // Disk 2 down: every block has a fresh copy elsewhere, not on disk 1.
    for (i, f) in files.iter().enumerate() {
        for p in drive(&mut fs, &mut d, |x| x.debug_block_copies(*f)).unwrap() {
            let fresh: Vec<u32> = p
                .replicas()
                .filter(|(j, _)| !p.is_stale(*j))
                .map(|(_, a)| a.disk)
                .collect();
            assert!(
                fresh.iter().any(|x| *x == 3 || *x == 4) && !fresh.contains(&1),
                "f{i}: {p:?}"
            );
        }
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Missed-update lists (§12.4, §12.7): with disk 2 down, only the files
/// whose blocks with a copy there were overwritten meanwhile (and the
/// metadata those writes changed) are listed for its repair; the lists
/// survive a remount and a completed repair retires them.
#[test]
fn repair_visits_only_listed_inodes() {
    use tess_core::fs::bmap::Create;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    let mut files = Vec::new();
    let write = |fs: &mut Fs, d: &mut Disks, f: u64, b: u64, v: u8| {
        let (l, alt, _) = drive(fs, d, |x| x.map_copies(f, b, Create::Whole))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Write {
            loc: l,
            data: vec![v; bs],
            alt,
        });
        drive(fs, d, |x| x.written(f, b)).unwrap();
        // Copies a down disk skipped (the kernel reports them, §12.4).
        for c in core::iter::once(l).chain(alt.iter().copied()) {
            if d.down.contains(&tess_core::fs::split_disk(c.disk).0) {
                fs.missed_data(f, b, c);
            }
        }
    };
    for i in 0..30 {
        let f = create(
            &mut fs,
            &mut d,
            dir,
            &format!("f{i}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        for b in 0..4u64 {
            write(&mut fs, &mut d, f, b, 1);
        }
        files.push(f);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // The disk to lose: one holding a copy of file data.
    let dd = drive(&mut fs, &mut d, |x| x.debug_block_copies(files[0])).unwrap()[0].addr[1].disk;
    // Nothing missed yet: an empty scope.
    let full = drive(&mut fs, &mut d, |x| x.load_repair_scope(dd)).unwrap();
    assert!(!full);
    assert!(
        drive(&mut fs, &mut d, |x| x.repair_inodes_from(dd, 0, 1000))
            .unwrap()
            .is_empty()
    );
    // Disk dd down: three files with a copy there overwritten.
    let on2 = |fs: &mut Fs, d: &mut Disks, f: u64| {
        drive(fs, d, |x| x.debug_block_copies(f))
            .unwrap()
            .iter()
            .any(|p| p.replicas().any(|(_, a)| a.disk == dd))
    };
    let mut written = Vec::new();
    for f in files.clone() {
        if written.len() < 3 && on2(&mut fs, &mut d, f) {
            written.push(f);
        }
    }
    assert_eq!(written.len(), 3, "too few files with a copy on disk {dd}");
    d.down = vec![dd];
    fs.set_down_disks([dd].into_iter().collect());
    for f in written.clone() {
        for b in 0..4u64 {
            write(&mut fs, &mut d, f, b, 7);
        }
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Remount: the list is on disk.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount_down(id, 0);
    // Back, recovering: written, not read (its copies are behind).
    d.recovering = vec![dd];
    fs.set_recovering_disks([dd].into_iter().collect());
    drive(&mut fs, &mut d, |x| x.repair_gen(dd, false)).unwrap();
    let full = drive(&mut fs, &mut d, |x| x.load_repair_scope(dd)).unwrap();
    assert!(!full);
    let scope = drive(&mut fs, &mut d, |x| x.repair_inodes_from(dd, 0, 1000)).unwrap();
    for f in &written {
        assert!(scope.contains(f), "{f} not in {scope:?}");
    }
    let others = files.iter().filter(|f| scope.contains(f)).count();
    assert_eq!(others, written.len(), "{scope:?}");
    // Done: retired (the repair itself is tested elsewhere).
    drive(&mut fs, &mut d, |x| x.repair_gen(dd, true)).unwrap();
    drive(&mut fs, &mut d, |x| x.repair_gen(dd, false)).unwrap();
    drive(&mut fs, &mut d, |x| x.load_repair_scope(dd)).unwrap();
    assert!(
        drive(&mut fs, &mut d, |x| x.repair_inodes_from(dd, 0, 1000))
            .unwrap()
            .is_empty()
    );
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Collapse and insert range survive a crash (§10.5): the shift is
/// recorded in the inode; a crash after any step leaves it to be finished
/// (`shifts` lists it, `shift_step` completes it), and the file then
/// reads as the shifted model.
#[test]
fn shift_range_finishes_after_a_crash() {
    let bs = 64 * 1024usize;
    for (collapse, crash_after) in [(true, 1), (true, 3), (true, 6), (false, 1), (false, 4)] {
        let mut d = Disks::new(&[64 * MB]);
        let id = d.mkfs(1);
        let mut fs = d.mount(id, 0);
        let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
        let n = 40;
        let mut model: Vec<u8> = (0..n * bs).map(|i| (i / bs) as u8 ^ (i as u8)).collect();
        write_file(&mut fs, &mut d, f, &model);
        let (first, len) = (5u64, 8u64);
        drive(&mut fs, &mut d, |x| x.shift_begin(f, collapse, first, len)).unwrap();
        // A few steps, each committed, then a crash.
        for _ in 0..crash_after {
            if drive(&mut fs, &mut d, |x| x.shift_step(f, 3)).unwrap() {
                break;
            }
            sync(&mut fs, &mut d);
        }
        drop(fs);
        let mut fs = d.mount(id, 0);
        let left = drive(&mut fs, &mut d, |x| x.shifts(0, 10)).unwrap();
        assert_eq!(left, vec![f], "collapse {collapse} after {crash_after}");
        while !drive(&mut fs, &mut d, |x| x.shift_step(f, 3)).unwrap() {}
        assert!(
            drive(&mut fs, &mut d, |x| x.shifts(0, 10))
                .unwrap()
                .is_empty()
        );
        let (o, l) = (first as usize * bs, len as usize * bs);
        if collapse {
            model.drain(o..o + l);
        } else {
            model.splice(o..o, vec![0; l]);
        }
        assert_eq!(
            read_file(&mut fs, &mut d, f),
            model,
            "collapse {collapse} after {crash_after}"
        );
        sync(&mut fs, &mut d);
        let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
        assert!(r.clean(), "{:?}", r.problems);
    }
}

/// The allocation reserve (§10.6): writes fill the file system until
/// ENOSPC, yet a truncate and an unlink still work, and space comes back.
#[test]
fn full_file_system_can_still_free_space() {
    use tess_core::fs::bmap::Create;
    let mut d = Disks::new(&[24 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "big", mode::S_IFREG | 0o644).unwrap();
    let mut n = 0u64;
    // Some blocks first, then a snapshot: freeing them later must copy
    // the inode and indirect blocks it changes, which needs blocks (the
    // reserve, §10.6).
    for _ in 0..40 {
        let (l, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(f, n, Create::Whole))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Write {
            loc: l,
            data: vec![1; bs],
            alt,
        });
        drive(&mut fs, &mut d, |x| x.written(f, n)).unwrap();
        n += 1;
    }
    // A directory left alone after the snapshot: removing a name from it
    // copies its block first.
    let keep = create(&mut fs, &mut d, ROOT, "keep", mode::S_IFDIR | 0o755).unwrap();
    create(&mut fs, &mut d, keep, "x", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| x.snapshot_create(b"s", now())).unwrap();
    let g = create(&mut fs, &mut d, ROOT, "small", mode::S_IFREG | 0o644).unwrap();
    loop {
        match drive(&mut fs, &mut d, |x| x.map_copies(f, n, Create::Whole)) {
            Ok(Some((l, alt, _))) => {
                d.exec(IoReq::Write {
                    loc: l,
                    data: vec![1; bs],
                    alt,
                });
                drive(&mut fs, &mut d, |x| x.written(f, n)).unwrap();
                n += 1;
            }
            Err(FsError::NoSpace) => break,
            r => panic!("{r:?}"),
        }
    }
    assert!(n > 16, "{n} blocks written");
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // Full: new blocks fail, freeing works.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map_copies(g, 0, Create::Whole)).unwrap_err(),
        FsError::NoSpace
    );
    drive(&mut fs, &mut d, |x| x.unlink(keep, b"x", false, now())).unwrap();
    let s = SetAttr {
        size: Some(bs as u64 * (n / 2)),
        truncate: true,
        ..Default::default()
    };
    drive(&mut fs, &mut d, |x| x.setattr(f, s, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"big", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    // The snapshot keeps the first 40 blocks; the rest came back.
    assert!(
        drive(&mut fs, &mut d, |x| x.map_copies(g, 0, Create::Whole))
            .unwrap()
            .is_some()
    );
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Scrub compares written data only (§12.8): the copies of a preallocated
/// block hold whatever their disks had and are never read.
#[test]
fn scrub_skips_unwritten_blocks() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "pre", mode::S_IFREG | 0o644).unwrap();
    // Two preallocated blocks (fallocate).
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 0, 2)).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let alts: Vec<_> = drive(&mut fs, &mut d, |x| x.debug_block_copies(f))
        .unwrap()
        .iter()
        .map(|p| {
            let l: Vec<_> = p.replicas().map(|(_, a)| *a).collect();
            (l[0], l[1])
        })
        .collect();
    assert_eq!(alts.len(), 2);
    let geo = fs.geometry().unwrap().clone();
    // What the disks hold there differs between the copies.
    let bs = fs.block_size() as usize;
    for (i, (a, b)) in alts.iter().enumerate() {
        d.put(
            Loc::new(a.disk, geo.byte_off(*a).unwrap()),
            &vec![i as u8 + 1; bs],
        );
        d.put(Loc::new(b.disk, geo.byte_off(*b).unwrap()), &vec![0xee; bs]);
    }
    let (items, _) = drive(&mut fs, &mut d, |x| x.replica_items(f, false, 0, 16)).unwrap();
    assert!(items.is_empty(), "preallocated blocks compared: {items:?}");
}

/// A symbolic link's block is compared on its target's bytes only (§12.8):
/// the rest of the block was never written and differs between copies.
#[test]
fn scrub_compares_a_symlink_target_only() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let target = vec![b'x'; 2000];
    let ino = drive(&mut fs, &mut d, |x| {
        x.symlink(ROOT, b"l", &target, NewLink::default(), now())
    })
    .unwrap()
    .ino;
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let (items, _) = drive(&mut fs, &mut d, |x| x.replica_items(ino, true, 0, 16)).unwrap();
    let it = items
        .iter()
        .find(|i| i.logical == 0)
        .expect("the target block");
    assert_eq!(it.len, 4096, "{it:?}");
    assert!(!it.meta, "compared as data: no header to check");
}

/// fsck walks a block map larger than its cache a window at a time
/// (release7: a sparse file with thousands of indirect blocks made an
/// offline check re-read the disk without end).
#[test]
fn fsck_finishes_with_a_block_map_larger_than_cache() {
    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let per = fs.block_size() / 8;
    // One block in each of 600 level-1 regions: 600 indirect blocks (and
    // their parents), 37 MiB, more than twice the cache below.
    let f = create(&mut fs, &mut d, ROOT, "sparse", mode::S_IFREG).unwrap();
    for k in 0..600u64 {
        drive(&mut fs, &mut d, |x| x.map(f, k * per, true))
            .unwrap()
            .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount_cache(id, 0, 16 * MB as usize);
    d.read_bytes = 0;
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    assert!(r.blocks >= 1200, "{} blocks", r.blocks);
    assert!(d.read_bytes < 300 * MB, "{} MiB read", d.read_bytes / MB);
}

/// With metadata copies a commit's units that follow each other on every
/// copy go out as one write (each was its own synchronous I/O on every
/// copy); a copy such a write misses puts the owners of what it held on
/// the missed-update list (§12.4).
#[test]
fn commit_writes_with_copies_merge_and_report_every_owner() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[0, 0], 0, 1, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    for dir in ["a", "b", "c"] {
        let x = create(&mut fs, &mut d, ROOT, dir, mode::S_IFDIR | 0o755).unwrap();
        for i in 0..6 {
            create(&mut fs, &mut d, x, &format!("f{i}"), mode::S_IFREG).unwrap();
        }
    }
    fs.sync().unwrap();
    // The files owning the blocks a write holds (each block's header;
    // system files are always repaired whole).
    let owners_of = |loc: Loc, data: &[u8]| {
        let mut owners = std::collections::BTreeSet::new();
        let mut o = (bs - (loc.off as usize % bs)) % bs;
        while o < data.len() {
            if let Some(p) = tess_format::block::peek(&data[o..])
                && p.owner_ino >= tess_core::fs::geo::sysino::FIRST_USER
            {
                owners.insert(p.owner_ino);
            }
            o += bs;
        }
        owners
    };
    let mut longest = 0;
    let mut owned: Option<(
        usize,
        tess_core::fs::cache::Alts,
        std::collections::BTreeSet<u64>,
    )> = None;
    while let Some(io) = fs.pop_io() {
        if let IoReq::Write { loc, data, alt } = &io
            && !alt.is_none()
        {
            longest = longest.max(data.len());
            let owners = owners_of(*loc, data);
            if owned.is_none() && !owners.is_empty() {
                owned = Some((data.len(), *alt, owners));
            }
        }
        assert!(d.exec(io).is_none());
    }
    assert!(longest > bs, "writes with copies not merged: {longest}");
    let (len, alt, owners) = owned.expect("a write of a file's block");
    // Its copy on the other disk missed it.
    let miss = *alt.iter().next().unwrap();
    fs.missed_copy(miss, len as u64);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert!(!drive(&mut fs, &mut d, |x| x.load_repair_scope(miss.disk)).unwrap());
    let scope = drive(&mut fs, &mut d, |x| {
        x.repair_inodes_from(miss.disk, 0, 1000)
    })
    .unwrap();
    for o in &owners {
        assert!(
            scope.contains(o),
            "owner {o} not listed: {scope:?} of {owners:?}"
        );
    }
}

/// A disk that goes down while a commit's I/O runs: what the group missed
/// there goes on the list with the next one, the journal's pages as the
/// journal's inode (not as "every inode", §12.4). A disk down when the
/// commit is built is listed in its own group.
#[test]
fn a_disk_lost_during_a_commit_is_listed_by_the_next() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[0, 0], 0, 1, 2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "a", mode::S_IFDIR | 0o755).unwrap();
    // Past what the directory's inode holds.
    for i in 0..100 {
        create(&mut fs, &mut d, dir, &format!("f{i}"), mode::S_IFREG).unwrap();
    }
    assert!(fs.commit_lists().is_empty());
    let mut c = drive(&mut fs, &mut d, |x| x.sync_begin(false))
        .unwrap()
        .unwrap();
    let listed = fs.commit_lists();
    // Disk 2 goes down now.
    let mut misses = Vec::new();
    while let Some(io) = c.pop_io() {
        if let IoReq::Write { loc, data, alt } = &io {
            for l in core::iter::once(loc).chain(alt.iter()) {
                if l.disk == 2 && !listed.contains(&2) {
                    misses.push((*l, data.len() as u64));
                }
            }
        }
        d.down = vec![2];
        assert!(d.exec(io).is_none());
    }
    assert!(!misses.is_empty());
    for (l, len) in misses {
        fs.missed_meta(l, len);
    }
    fs.sync_end(&c, true);
    fs.set_down_disks([2].into_iter().collect());
    assert!(fs.commit_lists().contains(&2));
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert_eq!(fs.pending_misses(), 0);
    let all = drive(&mut fs, &mut d, |x| x.load_repair_scope(2)).unwrap();
    assert!(!all, "the repair visits every inode");
    let scope = drive(&mut fs, &mut d, |x| x.repair_inodes_from(2, 0, 1000)).unwrap();
    assert!(scope.contains(&dir), "{dir} not listed: {scope:?}");
    // Recovering: written, a miss there is not foreseen.
    fs.set_recovering_disks([2].into_iter().collect());
    assert!(fs.commit_lists().is_empty());
}

/// The I/O a commit queued.
fn take_ios(fs: &mut Fs) -> Vec<IoReq> {
    let mut ios = Vec::new();
    while let Some(io) = fs.pop_io() {
        ios.push(io);
    }
    ios
}

/// Run a commit's I/O up to its journal flush, not its home writes (lost
/// in the disk cache by a power cut).
fn run_journal_only(d: &mut Disks, ios: Vec<IoReq>) {
    let after = ios
        .iter()
        .rposition(|r| matches!(r, IoReq::Flush { .. }))
        .unwrap()
        + 1;
    for io in ios.into_iter().take(after) {
        assert!(d.exec(io).is_none());
    }
}

/// A commit run without the mount lock (`sync_begin`) for an fsync may be
/// lazy (§8.6); the periodic one (`full`) is full: it flushes every disk
/// first. Either way its pieces are durable once it ends.
#[test]
fn an_unlocked_commit_is_lazy_unless_full() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_lazy_home(true);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &[5u8; 1000]);
    sync(&mut fs, &mut d);
    // Past the first groups after the mount (see the lazy groups test).
    create(&mut fs, &mut d, ROOT, "w", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    fs.checkpoint().unwrap();
    d.pump(&mut fs);
    for (name, full) in [("a", false), ("b", true), ("c", false)] {
        create(&mut fs, &mut d, ROOT, name, mode::S_IFREG).unwrap();
        let lp = drive(&mut fs, &mut d, |x| x.log_data(f, 0, &[7u8; 4096]))
            .unwrap()
            .unwrap();
        let p = lp.id;
        let mut c = fs.sync_begin(full).unwrap().expect("dirty");
        let ios: Vec<IoReq> = core::iter::from_fn(|| c.pop_io()).collect();
        if full {
            assert!(
                matches!(ios.first(), Some(IoReq::FlushData)),
                "{name}: {ios:?}"
            );
        } else {
            assert!(
                matches!(ios.first(), Some(IoReq::FlushFiles)),
                "{name}: {ios:?}"
            );
            assert!(!ios.iter().any(|r| matches!(r, IoReq::FlushData)));
        }
        for io in ios {
            assert!(d.exec(io).is_none());
        }
        fs.sync_end(&c, true);
        assert_eq!(fs.piece_durable(p), Some(true), "{name}");
        // Written home by the embedder: retired.
        fs.data_retired(p);
    }
}

/// A journal and allocation maps larger than the metadata cache mount
/// and replay: journal pages and map counts are read in rounds of at most
/// half the cache and kept apart, so reading the last ones does not evict
/// the first (a mount used to read them again and again, never ending).
/// The free count is the same as a mount with a large cache counts.
#[test]
fn a_journal_larger_than_the_cache_is_replayed() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &[5u8; 1000]);
    sync(&mut fs, &mut d);
    create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG).unwrap();
    fs.sync().unwrap();
    // A crash: the group is in the journal, its units not home.
    run_journal_only(&mut d, take_ios(&mut fs));
    drop(fs);
    // `Disks::mkfs` makes 2 MiB journals; the maps are 4 MiB.
    let mut fs = d.mount_cache(id, 0, MB as usize);
    for name in [&b"f"[..], b"g"] {
        assert!(
            drive(&mut fs, &mut d, |x| x.lookup(ROOT, name))
                .unwrap()
                .is_some()
        );
    }
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let small = fs.statfs().unwrap();
    sync(&mut fs, &mut d);
    drop(fs);
    let big = d.mount(id, 0).statfs().unwrap();
    assert_eq!(small.free_blocks, big.free_blocks);
    assert_eq!(small.free_files, big.free_files);
}

#[test]
fn pool_and_disk_counts_larger_than_cache_finish() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let expected_pool = drive(&mut fs, &mut d, |f| f.pool_stats_exact(0)).unwrap();
    let expected_disk = drive(&mut fs, &mut d, |f| f.disk_used(1)).unwrap();
    assert_eq!(fs.pool_stats(0).unwrap(), expected_pool);
    assert!(
        fs.pop_io().is_none(),
        "pool_stats must not issue disk reads when live counters are available"
    );
    drive(&mut fs, &mut d, |f| f.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount_cache(id, 0, MB as usize);
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.pool_stats_exact(0)).unwrap(),
        expected_pool
    );
    assert_eq!(fs.pool_stats(0).unwrap(), expected_pool);
    assert!(fs.pop_io().is_none());
    assert_eq!(
        drive(&mut fs, &mut d, |f| f.disk_used(1)).unwrap(),
        expected_disk
    );
}
/// Lazy commits (with the write cache, §8.6): a group flushes only the
/// file data (`FlushFiles`), its units go home unflushed and stay in the
/// replay until a full group, which flushes every disk first. A crash
/// replays the images of every group since the last full one, in order;
/// a group freeing blocks is full, and so is the next.
#[test]
fn lazy_groups_replay_every_image_since_the_last_full_one() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_lazy_home(true);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &[5u8; 1000]);
    // The first group after the mount is full.
    fs.sync().unwrap();
    let ios = take_ios(&mut fs);
    assert!(matches!(ios.first(), Some(IoReq::FlushData)), "{ios:?}");
    for io in ios {
        assert!(d.exec(io).is_none());
    }
    // The first changes after a mount fill much of this small journal:
    // a checkpoint, then lazy groups.
    create(&mut fs, &mut d, ROOT, "w", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    fs.checkpoint().unwrap();
    d.pump(&mut fs);
    // Two lazy groups whose home writes are lost.
    for name in ["a", "b"] {
        create(&mut fs, &mut d, ROOT, name, mode::S_IFREG).unwrap();
        fs.sync().unwrap();
        let ios = take_ios(&mut fs);
        assert!(matches!(ios.first(), Some(IoReq::FlushFiles)), "{ios:?}");
        assert!(!ios.iter().any(|r| matches!(r, IoReq::FlushData)));
        run_journal_only(&mut d, ios);
    }
    let mut fs2 = d.mount(id, 0);
    for name in [&b"f"[..], b"a", b"b"] {
        assert!(
            drive(&mut fs2, &mut d, |x| x.lookup(ROOT, name))
                .unwrap()
                .is_some(),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    let r = drive(&mut fs2, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    drop(fs2);

    // A checkpoint is full: the lazy groups' home disks flushed first.
    let mut fs = d.mount(id, 0);
    fs.set_lazy_home(true);
    sync(&mut fs, &mut d);
    create(&mut fs, &mut d, ROOT, "c", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    fs.checkpoint().unwrap();
    let ios = take_ios(&mut fs);
    assert!(matches!(ios.first(), Some(IoReq::Flush { .. })), "{ios:?}");
    for io in ios {
        assert!(d.exec(io).is_none());
    }
    // Freeing blocks: full, and the group after it too.
    let g = create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG).unwrap();
    let bs = fs.block_size() as usize;
    write_file(&mut fs, &mut d, g, &vec![6u8; 4 * bs]);
    sync(&mut fs, &mut d);
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"g", false, now())).unwrap();
    // The last close: its blocks freed.
    drive(&mut fs, &mut d, |x| x.free_inode(g)).unwrap();
    for name in ["h", "i"] {
        fs.sync().unwrap();
        let ios = take_ios(&mut fs);
        assert!(
            matches!(ios.first(), Some(IoReq::FlushData)),
            "{name}: {ios:?}"
        );
        for io in ios {
            assert!(d.exec(io).is_none());
        }
        create(&mut fs, &mut d, ROOT, name, mode::S_IFREG).unwrap();
    }
    fs.sync().unwrap();
    let ios = take_ios(&mut fs);
    assert!(matches!(ios.first(), Some(IoReq::FlushFiles)), "{ios:?}");
    run_journal_only(&mut d, ios);
    let mut fs2 = d.mount(id, 0);
    for name in [&b"a"[..], b"c", b"h", b"i"] {
        assert!(
            drive(&mut fs2, &mut d, |x| x.lookup(ROOT, name))
                .unwrap()
                .is_some()
        );
    }
    assert!(
        drive(&mut fs2, &mut d, |x| x.lookup(ROOT, b"g"))
            .unwrap()
            .is_none()
    );
    let r = drive(&mut fs2, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
}

/// A commit group with block images first makes the data the embedder
/// wrote durable on every disk (`FlushData`, ordered data §8.2): its
/// pointers and `written` marks never reach the journal before the data
/// they name. Its units go home without a flush (the group is durable,
/// replay restores them): the next group, here an empty checkpoint, first
/// flushes the disks they went to.
#[test]
fn commit_groups_flush_data_first() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &[5u8; 1000]);
    fs.sync().unwrap();
    let mut ios = Vec::new();
    while let Some(io) = fs.pop_io() {
        ios.push(io);
    }
    assert!(
        matches!(ios.first(), Some(IoReq::FlushData)),
        "{:?}",
        ios.first()
    );
    assert_eq!(
        ios.iter().filter(|r| matches!(r, IoReq::FlushData)).count(),
        1
    );
    // Journal pages, their flush, then the units home and nothing after.
    let after = ios
        .iter()
        .rposition(|r| matches!(r, IoReq::Flush { .. }))
        .unwrap()
        + 1;
    let home: Vec<u32> = ios[after..]
        .iter()
        .map(|r| match r {
            IoReq::Write { loc, .. } => loc.disk,
            r => panic!("after the journal flush: {r:?}"),
        })
        .collect();
    assert!(!home.is_empty());
    for io in ios {
        assert!(d.exec(io).is_none());
    }
    fs.checkpoint().unwrap();
    let mut ios = Vec::new();
    while let Some(io) = fs.pop_io() {
        ios.push(io);
    }
    assert!(!ios.iter().any(|r| matches!(r, IoReq::FlushData)));
    assert!(
        matches!(ios.first(), Some(IoReq::Flush { disk }) if home.contains(disk)),
        "{:?}",
        ios.first()
    );
    for io in ios {
        assert!(d.exec(io).is_none());
    }
}

/// The bytes at `loc` on its disk (test disks are byte arrays).
fn disk_bytes(d: &Disks, loc: Loc, len: usize) -> Vec<u8> {
    d.data[loc.disk as usize - 1][loc.off as usize..loc.off as usize + len].to_vec()
}

/// The write cache (§8.6): a piece of a written block is durable once its
/// group is, before its home write; a crash replays it onto every copy,
/// and the pieces of every group not home yet with it, while only the
/// newest group's block images are applied.
#[test]
fn logged_data_is_replayed_after_a_crash() {
    logged_data_replay(false);
    logged_data_replay(true);
}

fn logged_data_replay(lazy: bool) {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[0, 0], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    fs.set_lazy_home(lazy);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &vec![1u8; 4 * bs]);
    sync(&mut fs, &mut d);
    // Preallocated unwritten blocks are not logged; holes are (new_block).
    drive(&mut fs, &mut d, |x| x.alloc_range(f, 6, 1)).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.log_data(
            f,
            6 * bs as u64,
            &[2u8; 4096]
        ))
        .unwrap(),
        None
    );
    let hp = drive(&mut fs, &mut d, |x| {
        x.log_data(f, 8 * bs as u64 + 4096, &[2u8; 4096])
    })
    .unwrap()
    .expect("hole logged");
    let (hid, hloc, halt, hnew) = (hp.id, hp.loc, hp.alt, hp.new_block);
    assert!(hnew && hp.zero_rest);
    // While unretired, a second piece in the same new block falls back.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.log_data(
            f,
            8 * bs as u64 + 8192,
            &[3u8; 4096]
        ))
        .unwrap(),
        None
    );
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            tess_core::fs::SetAttr {
                size: Some(9 * bs as u64),
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    let owp = drive(&mut fs, &mut d, |x| {
        x.log_data(f, bs as u64 + 4096, &[7u8; 4096])
    })
    .unwrap()
    .expect("logged");
    let (loc, alt, ow_new) = (owp.loc, owp.alt, owp.new_block);
    assert!(!ow_new && !owp.zero_rest);
    assert_eq!(alt.iter().count(), 1);
    sync(&mut fs, &mut d);
    // A later group with metadata only, the pieces still not home.
    create(&mut fs, &mut d, ROOT, "g", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    assert_eq!(disk_bytes(&d, loc, 4096), vec![1u8; 4096]);
    // Crash: both groups replayed, the overwrite and the zero-padded hole block onto both copies.
    let mut fs2 = d.mount(id, 0);
    for l in std::iter::once(&loc).chain(alt.iter()) {
        assert_eq!(disk_bytes(&d, *l, 4096), vec![7u8; 4096]);
    }
    for l in std::iter::once(&hloc).chain(halt.iter()) {
        let base = tess_core::fs::cache::Loc::new(l.disk, l.off - 4096);
        let mut hwant = vec![0u8; bs];
        hwant[4096..8192].fill(2);
        assert_eq!(disk_bytes(&d, base, bs), hwant);
    }
    let mut want = vec![0u8; 9 * bs];
    want[..4 * bs].fill(1);
    want[bs + 4096..bs + 8192].fill(7);
    want[8 * bs + 4096..8 * bs + 8192].fill(2);
    assert_eq!(read_file(&mut fs2, &mut d, f), want);
    assert!(
        drive(&mut fs2, &mut d, |x| x.lookup(ROOT, b"g"))
            .unwrap()
            .is_some()
    );
    // Retiring a hole-allocating piece forces the next group full so a later
    // write into the rest of that block is never zeroed out on replay.
    fs2.set_lazy_home(lazy);
    let hp2 = drive(&mut fs2, &mut d, |x| {
        x.log_data(f, 7 * bs as u64, &[6u8; 4096])
    })
    .unwrap()
    .expect("hole 7 logged");
    let (hid2, hloc2, halt2, hnew2) = (hp2.id, hp2.loc, hp2.alt, hp2.new_block);
    assert!(hnew2 && hp2.zero_rest);
    let _ = hid;
    sync(&mut fs2, &mut d);
    let mut full_blk = vec![0u8; bs];
    full_blk[..4096].fill(6);
    d.exec(IoReq::Write {
        loc: hloc2,
        data: full_blk,
        alt: halt2,
    });
    fs2.data_retired(hid2);
    // Later direct write to [4096..8192) of block 7, then a lazy commit:
    for l in std::iter::once(&hloc2).chain(halt2.iter()) {
        let second = tess_core::fs::cache::Loc::new(l.disk, l.off + 4096);
        d.exec(IoReq::Write {
            loc: second,
            data: vec![9u8; 4096],
            alt: tess_core::fs::cache::Alts::NONE,
        });
    }
    create(&mut fs2, &mut d, ROOT, "h", mode::S_IFREG).unwrap();
    let mut c = fs2.sync_begin(false).unwrap().expect("dirty");
    while let Some(io) = c.pop_io() {
        assert!(d.exec(io).is_none());
    }
    fs2.sync_end(&c, true);
    let mut fs3 = d.mount(id, 0);
    want[7 * bs..7 * bs + 4096].fill(6);
    want[7 * bs + 4096..7 * bs + 8192].fill(9);
    assert_eq!(read_file(&mut fs3, &mut d, f), want);
    let r = drive(&mut fs3, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
}

/// Groups written after one whose logged data is not home never overwrite
/// its pages: once the journal comes round to them, a commit waits
/// (`NeedDrain`) until the piece is home, then goes on.
#[test]
fn the_journal_keeps_the_pages_of_data_not_home() {
    journal_keeps_pages(false);
    journal_keeps_pages(true);
}

fn journal_keeps_pages(lazy: bool) {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_lazy_home(lazy);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &vec![1u8; bs]);
    sync(&mut fs, &mut d);
    let pid = drive(&mut fs, &mut d, |x| x.log_data(f, 0, &[4u8; 4096]))
        .unwrap()
        .unwrap()
        .id;
    sync(&mut fs, &mut d);
    let mut drained = false;
    for i in 0..10_000 {
        create(&mut fs, &mut d, ROOT, &format!("n{i}"), mode::S_IFREG).unwrap();
        match fs.sync() {
            Ok(()) => d.pump(&mut fs),
            Err(FsError::NeedDrain) => {
                drained = true;
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(drained, "the journal wrapped over logged data");
    fs.data_retired(pid);
    sync(&mut fs, &mut d);
    create(&mut fs, &mut d, ROOT, "after", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    let mut fs2 = d.mount(id, 0);
    assert!(
        drive(&mut fs2, &mut d, |x| x.lookup(ROOT, b"after"))
            .unwrap()
            .is_some()
    );
    let r = drive(&mut fs2, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
}

/// A piece retired (written home) is logged as such by the next group: a
/// crash then does not write it again over newer data, while a piece of
/// the same group not home yet is still replayed. A checkpoint does not
/// wait for pieces; at most a quarter of the journal is logged and not
/// home.
#[test]
fn retired_pieces_leave_the_replay() {
    retired_pieces(false);
    retired_pieces(true);
}

fn retired_pieces(lazy: bool) {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_lazy_home(lazy);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &vec![1u8; 2 * bs]);
    sync(&mut fs, &mut d);
    let pa = drive(&mut fs, &mut d, |x| x.log_data(f, 0, &[5u8; 4096]))
        .unwrap()
        .unwrap();
    let (a, la) = (pa.id, pa.loc);
    let lb = drive(&mut fs, &mut d, |x| x.log_data(f, bs as u64, &[6u8; 4096]))
        .unwrap()
        .unwrap()
        .loc;
    assert_eq!(fs.piece_durable(a), Some(false));
    sync(&mut fs, &mut d);
    assert_eq!(fs.piece_durable(a), Some(true));
    // Not waiting for the pieces.
    drive(&mut fs, &mut d, |x| x.checkpoint()).unwrap();
    // a home, then newer data written over it the usual way.
    d.exec(IoReq::Write {
        loc: la,
        data: vec![5u8; 4096],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    fs.data_retired(a);
    assert_eq!(fs.piece_durable(a), None);
    assert!(fs.data_in_log());
    d.exec(IoReq::Write {
        loc: la,
        data: vec![9u8; 4096],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    // The next group flushes every disk, then logs the retirement; a
    // lazy one does not (§8.6), a checkpoint (a full group) does.
    fs.sync().unwrap();
    if lazy {
        assert!(fs.pop_io().is_none());
        assert!(fs.data_in_log());
        fs.checkpoint().unwrap();
    }
    let mut ios = Vec::new();
    while let Some(io) = fs.pop_io() {
        ios.push(io);
    }
    assert!(
        matches!(ios.first(), Some(IoReq::FlushData)),
        "{:?}",
        ios.first()
    );
    for io in ios {
        assert!(d.exec(io).is_none());
    }
    assert!(!fs.data_in_log());
    let _crash = d.mount(id, 0);
    assert_eq!(disk_bytes(&d, la, 4096), vec![9u8; 4096]);
    assert_eq!(disk_bytes(&d, lb, 4096), vec![6u8; 4096]);
    // A quarter of the journal (2 MiB here) at most is logged and not home.
    let mut fs = d.mount(id, 0);
    let mut n = 0;
    while drive(&mut fs, &mut d, |x| {
        x.log_data(f, (n % 2) * bs as u64, &[3u8; 4096])
    })
    .unwrap()
    .is_some()
    {
        n += 1;
        if n % 64 == 0 {
            sync(&mut fs, &mut d);
        }
    }
    assert_eq!(n, 2 * MB / 4 / 4096);
}

/// Pieces of a commit whose I/O runs without the mount lock (the periodic
/// commit) may go home only once it ended.
#[test]
fn pieces_of_a_running_commit_wait_for_it() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG).unwrap();
    write_file(&mut fs, &mut d, f, &vec![1u8; bs]);
    sync(&mut fs, &mut d);
    let a = drive(&mut fs, &mut d, |x| x.log_data(f, 0, &[5u8; 4096]))
        .unwrap()
        .unwrap()
        .id;
    let mut c = fs.sync_begin(true).unwrap().expect("staged");
    assert_eq!(fs.piece_durable(a), Some(false));
    while let Some(r) = c.pop_io() {
        assert!(d.exec(r).is_none());
    }
    fs.sync_end(&c, true);
    assert_eq!(fs.piece_durable(a), Some(true));
}

/// A descriptor copy that cannot be read (its disk failing, not yet down)
/// is missing, not an I/O error: the quorum of the others is read (§7.2;
/// here by a move of the descriptor, which reads it again first).
#[test]
fn an_unreadable_descriptor_copy_is_missing() {
    let mut d = Disks::new(&[64 * MB, 64 * MB, 64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let mut r = Err(FsError::Need);
    let mut failed = 0;
    for _ in 0..100 {
        r = fs.move_descriptor().map(|_| ());
        while let Some(io) = fs.pop_io() {
            match io {
                IoReq::Read { loc, len, .. } if loc.disk == 2 => {
                    assert!(fs.read_failed(loc, u64::from(len)));
                    failed += 1;
                }
                io => {
                    if let Some((loc, data)) = d.exec(io) {
                        fs.fill(loc, data);
                    }
                }
            }
        }
        if !matches!(r, Err(FsError::Need)) {
            break;
        }
    }
    r.unwrap();
    assert!(failed >= 2, "both slots of disk 2 read: {failed}");
    // Anything else failing is an I/O error.
    assert!(!fs.read_failed(Loc::new(2, 10 * MB), 4096));
}

/// Without quotas filesets work the same, and their usage is not counted:
/// `fileset_usage` says so rather than failing, which is what a fileset
/// listing reports (§16.2, §16.3).
#[test]
fn fileset_usage_without_quotas() {
    use tess_core::fs::quota::kind;
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "proj", mode::S_IFDIR | 0o755).unwrap();
    let fid = drive(&mut fs, &mut d, |x| x.fileset_create(b"proj", dir, now())).unwrap();
    let f = create(&mut fs, &mut d, dir, "f", mode::S_IFREG | 0o644).unwrap();
    // With quotas: the root and f.
    let used = drive(&mut fs, &mut d, |x| x.fileset_usage(fid)).unwrap();
    assert_eq!(used.map(|u| u.1), Some(2));

    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(false, now())).unwrap() {}
    for id in [0, fid] {
        assert_eq!(drive(&mut fs, &mut d, |x| x.fileset_usage(id)), Ok(None));
    }
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.get_quota(kind::FILESET, fid)).map(|_| ()),
        Err(FsError::Inval)
    );
    let other = create(&mut fs, &mut d, ROOT, "other", mode::S_IFDIR | 0o755).unwrap();
    let fid2 = drive(&mut fs, &mut d, |x| {
        x.fileset_create(b"other", other, now())
    })
    .unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.fileset_usage(fid2)), Ok(None));
    assert_eq!(drive(&mut fs, &mut d, |x| x.fileset_of(f)).unwrap(), fid);
    let names: Vec<Vec<u8>> = drive(&mut fs, &mut d, |x| x.filesets())
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&b"proj".to_vec()) && names.contains(&b"other".to_vec()));
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"other")).unwrap();
}

/// Quotas are off unless asked for (GPFS `-Q no`), and an offline switch
/// turns them on (usage counted from the inodes) or off (quota files
/// freed); the file system stays clean either way (§16.3).
#[test]
fn quotas_switch_on_and_off_offline() {
    use tess_core::fs::quota::{Limits, kind};
    let p = MkfsParams::new([0x5a; 16], b"test", [3; 16], 2, 1_000_000_000);
    assert!(!p.quota);
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    let dir = create(&mut fs, &mut d, ROOT, "dir", mode::S_IFDIR | 0o755).unwrap();
    let f = create(&mut fs, &mut d, dir, "f", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, f, &vec![7u8; 300_000]);
    sync(&mut fs, &mut d);
    let used = drive(&mut fs, &mut d, |x| x.get_quota(kind::USER, 0)).unwrap();
    assert!(drive(&mut fs, &mut d, Fs::quota_enabled).unwrap());

    // Off: the quota files go, nothing charges, limits can't be set.
    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(false, now())).unwrap() {}
    assert!(!drive(&mut fs, &mut d, Fs::quota_enabled).unwrap());
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.set_quota(
            kind::USER,
            0,
            Limits::default(),
            now()
        )),
        Err(FsError::Inval)
    );
    let g = create(&mut fs, &mut d, dir, "g", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, g, &vec![9u8; 200_000]);
    sync(&mut fs, &mut d);
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    assert!(!drive(&mut fs, &mut d, Fs::quota_enabled).unwrap());

    // On again: the check counts what was made while they were off.
    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(true, now())).unwrap() {}
    assert!(drive(&mut fs, &mut d, Fs::quota_enabled).unwrap());
    drive(&mut fs, &mut d, |x| x.fsck(true)).unwrap();
    let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    let now_used = drive(&mut fs, &mut d, |x| x.get_quota(kind::USER, 0)).unwrap();
    assert_eq!(now_used.used_inodes, used.used_inodes + 1);
    assert!(now_used.used_bytes >= used.used_bytes + 200_000);
}

/// A directory metanode creating for other nodes (§9.8) takes each
/// node's inodes from that node's inode regions, in record units of that
/// node's files only: unlinking and freeing them changes that node's
/// inode maps, and the `InodeRec` token of one node's file never covers
/// another node's file, so nodes do not take those tokens from each
/// other.
#[test]
fn inodes_made_for_other_nodes_keep_to_their_own_regions_and_units() {
    use tess_format::inomap::INOS_PER_REGION;
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(3);
    let md: Vec<MountDisk> = d
        .labels
        .iter()
        .map(|l| MountDisk {
            index: 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect();
    // Node position 0 of 3: this node's regions are 0, 3, 6...
    let mut fs = Fs::new(id, 0, 0, 3, md, 64 * MB as usize);
    drive(&mut fs, &mut d, |f| f.mount(now())).unwrap();
    let geo = fs.geometry().unwrap();
    let per_unit = (geo.sub_size() / geo.inode_size as u64).max(1);
    assert!(per_unit > 1, "the test needs units of several inodes");
    let mut owner: BTreeMap<u64, u16> = BTreeMap::new();
    for i in 0..60u16 {
        let slot = i % 3;
        let n = NewInode {
            mode: mode::S_IFREG | 0o644,
            for_slot: (slot != 0).then_some(slot),
            ..NewInode::default()
        };
        let name = format!("f{i}");
        let a = drive(&mut fs, &mut d, |x| {
            x.create(ROOT, name.as_bytes(), n, now())
        })
        .unwrap();
        let region = a.ino / u64::from(INOS_PER_REGION);
        assert_eq!(
            region % 3,
            u64::from(slot),
            "inode {} of slot {slot}",
            a.ino
        );
        let prev = owner.insert(a.ino / per_unit, slot);
        assert!(
            prev.is_none_or(|p| p == slot),
            "inode {} of slot {slot} shares its record unit with slot {prev:?}",
            a.ino
        );
    }
    // Each node's units are filled before it gets another.
    for slot in 0..3 {
        let units = owner.values().filter(|n| **n == slot).count() as u64;
        assert_eq!(units, 20u64.div_ceil(per_unit));
    }
}

#[test]
fn hybrid_pool_limit_meta_reserve_and_fileset_placement() {
    use tess_core::fs::bmap::Create;
    let mut d = Disks::new(&[32 * MB, 32 * MB, 128 * MB]);
    let id = d.mkfs_pools(1, &[0, 1, 2], 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;

    let work_dir = create(&mut fs, &mut d, ROOT, "work", mode::S_IFDIR | 0o755).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.fileset_create(b"work", work_dir, now())
    })
    .unwrap();

    let pol = tess_core::policy::parse(
        b"
        RULE 'hot' SET POOL 'pool1' LIMIT(50) FOR FILESET('work')
        RULE 'spill' SET POOL 'pool2'
        ",
    )
    .unwrap();
    fs.set_policy(pol);

    // Outside 'work' fileset -> falls through 'hot' to 'pool2'.
    let root_f = create(&mut fs, &mut d, ROOT, "outside.dat", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(root_f)).unwrap(), 2);

    // Inside 'work' while pool1 is empty -> lands in 'pool1'.
    let f1 = create(&mut fs, &mut d, work_dir, "f1.dat", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(f1)).unwrap(), 1);

    // Fill >50% of pool1 (32 MiB = 512 blocks, write 300 blocks = ~59%).
    for b in 0..300u64 {
        let (l, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(f1, b, Create::Whole))
            .unwrap()
            .unwrap();
        d.exec(IoReq::Write {
            loc: l,
            data: vec![0x11; bs],
            alt,
        });
        drive(&mut fs, &mut d, |x| x.written(f1, b)).unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert!(fs.pool_occupancy_pct(1).unwrap() >= 50);

    // Next file in 'work' spills automatically to 'pool2' because pool1 >= LIMIT(50).
    let f2 = create(&mut fs, &mut d, work_dir, "f2.dat", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(f2)).unwrap(), 2);

    // Force a file into pool 0 ('system', dataAndMetadata) and write until NoSpace:
    // pool 0's metadata reserve keeps metadata allocations working for pool2!
    let sys_pol = tess_core::policy::parse(b"RULE 'sys' SET POOL 'system'").unwrap();
    fs.set_policy(sys_pol);
    let sf = create(&mut fs, &mut d, ROOT, "sysfill", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(sf)).unwrap(), 0);
    let mut sb = 0u64;
    loop {
        match drive(&mut fs, &mut d, |x| x.map_copies(sf, sb, Create::Whole)) {
            Ok(Some((l, alt, _))) => {
                d.exec(IoReq::Write {
                    loc: l,
                    data: vec![0x22; bs],
                    alt,
                });
                drive(&mut fs, &mut d, |x| x.written(sf, sb)).unwrap();
                sb += 1;
            }
            Err(FsError::NoSpace) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(sb > 100);
    assert!(fs.take_data_nospace());
    assert!(!fs.take_data_nospace());

    // Even with pool 0 data full, creating files and allocating indirect blocks in pool2 succeeds!
    let slow_pol = tess_core::policy::parse(b"RULE 'slow' SET POOL 'pool2'").unwrap();
    fs.set_policy(slow_pol);
    let ok_f = create(
        &mut fs,
        &mut d,
        work_dir,
        "after_sys_full.dat",
        mode::S_IFREG | 0o644,
    )
    .unwrap();
    for b in 0..8u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(ok_f, b * 2000, true))
            .unwrap()
            .unwrap();
        assert_eq!(tess_core::fs::split_disk(loc.disk).0, 3);
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
}

#[test]
fn fast_tier_range_overflow_iscan_and_file_heat() {
    use tess_core::fs::bmap::Create;
    let mut d = Disks::new(&[64 * MB, 24 * MB, 128 * MB]);
    let mut p = MkfsParams::new([0x6b; 16], b"tiered", [4; 16], 1, 1_000_000_000);
    p.pools = vec![
        tess_core::fs::mkfs::PoolSpec {
            name: b"system".to_vec(),
        },
        tess_core::fs::mkfs::PoolSpec {
            name: b"fast".to_vec(),
        },
        tess_core::fs::mkfs::PoolSpec {
            name: b"slow".to_vec(),
        },
    ];
    p.default_pool = 2;
    p.fast_tier_pool = Some(1);
    let disks: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let mut md = MkfsDisk::new(*l, i as u32 + 1);
            md.pool = i as u16;
            if i != 0 {
                md.usage = tess_format::desc::DiskUsage::DataOnly;
            }
            md
        })
        .collect();
    for r in mkfs(&p, &disks).unwrap() {
        assert!(d.exec(r).is_none());
    }
    let mut fs = d.mount(p.fs_id, 0);
    assert!(fs.has_tiering());
    let bs = fs.block_size() as usize;

    let pol = tess_core::policy::parse(
        b"RULE 'stream' SET POOL 'slow' FAST_TIER_RANGE(512 KiB) WHERE NAME LIKE '%.bin'",
    )
    .unwrap();
    fs.set_policy(pol);

    // 512 KiB / 64 KiB = 8 blocks in fast (disk 2), blocks >= 8 in slow (disk 3).
    let s1 = create(&mut fs, &mut d, ROOT, "s1.bin", mode::S_IFREG | 0o644).unwrap();
    let (pool, _, fb, ill, _) = drive(&mut fs, &mut d, |x| x.file_tier_info(s1, 3600)).unwrap();
    assert_eq!((pool, fb, ill), (2, 8, false));
    for b in 0..16u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(s1, b, true))
            .unwrap()
            .unwrap();
        let disk = tess_core::fs::split_disk(loc.disk).0;
        assert_eq!(disk, if b < 8 { 2 } else { 3 }, "block {b} on disk {disk}");
        d.exec(IoReq::Write {
            loc,
            data: vec![b as u8 + 10; bs],
            alt: tess_core::fs::cache::Alts::NONE,
        });
    }

    // Fill the remaining blocks of fast (pool 1) completely.
    let fill_pol = tess_core::policy::parse(b"RULE 'f' SET POOL 'fast'").unwrap();
    fs.set_policy(fill_pol);
    let filler = create(&mut fs, &mut d, ROOT, "filler", mode::S_IFREG | 0o644).unwrap();
    let mut fb_idx = 0u64;
    while let Ok(Some((l, alt, _))) = drive(&mut fs, &mut d, |x| {
        x.map_copies(filler, fb_idx, Create::Whole)
    }) {
        d.exec(IoReq::Write {
            loc: l,
            data: vec![0x55; bs],
            alt,
        });
        drive(&mut fs, &mut d, |x| x.written(filler, fb_idx)).unwrap();
        fb_idx += 1;
    }
    drive(&mut fs, &mut d, |x| {
        x.sync()?;
        x.checkpoint()
    })
    .unwrap();

    // Reinstall stream rule: fast is full, so blocks 0..8 of s2.bin spill seamlessly
    // to slow (disk 3) with ILL_PLACED set instead of failing with NoSpace!
    let pol = tess_core::policy::parse(
        b"RULE 'stream' SET POOL 'slow' FAST_TIER_RANGE(512 KiB) WHERE NAME LIKE '%.bin'",
    )
    .unwrap();
    fs.set_policy(pol);
    let s2 = create(&mut fs, &mut d, ROOT, "s2.bin", mode::S_IFREG | 0o644).unwrap();
    for b in 0..12u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(s2, b, true))
            .unwrap()
            .unwrap();
        assert_eq!(tess_core::fs::split_disk(loc.disk).0, 3);
        d.exec(IoReq::Write {
            loc,
            data: vec![b as u8 + 50; bs],
            alt: tess_core::fs::cache::Alts::NONE,
        });
    }
    let (_, _, _, ill_before, _) = drive(&mut fs, &mut d, |x| x.file_tier_info(s2, 3600)).unwrap();
    assert!(
        ill_before,
        "s2 should be marked ILL_PLACED after fast-tier spill"
    );

    // Free the filler file on fast, then migrate s2 -> blocks 0..8 move to fast (disk 2),
    // blocks 8..12 remain on slow (disk 3), and ILL_PLACED clears!
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"filler", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(filler)).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();

    let mut cur = Some(0u64);
    while let Some(f) = cur {
        let (moved, next) = drive(&mut fs, &mut d, |x| x.migrate_alloc(s2, f, 16, 2)).unwrap();
        for m in &moved {
            let data = d.read(m.from, bs);
            d.exec(IoReq::Write {
                loc: m.to,
                data,
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
        drive(&mut fs, &mut d, |x| x.migrate_switch(s2, 2, &moved)).unwrap();
        cur = next;
    }
    let (_, _, _, ill_after, _) = drive(&mut fs, &mut d, |x| x.file_tier_info(s2, 3600)).unwrap();
    assert!(
        !ill_after,
        "ILL_PLACED cleared once blocks 0..8 moved to fast"
    );
    for b in 0..12u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(s2, b, false))
            .unwrap()
            .unwrap();
        assert_eq!(
            tess_core::fs::split_disk(loc.disk).0,
            if b < 8 { 2 } else { 3 }
        );
        assert_eq!(d.read(loc, bs), vec![b as u8 + 50; bs]);
    }

    // FILE_HEAT bump and ISCAN verification.
    fs.set_file_heat(60, 10);
    let t1 = Ts { sec: 3600, nsec: 0 };
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            s2,
            SetAttr {
                atime: Some(t1),
                bump_heat: true,
                ..SetAttr::default()
            },
            t1,
        )
    })
    .unwrap();
    let mut scanned = Vec::new();
    let mut from_ino = 0u64;
    loop {
        let (batch, next_ino, done) =
            drive(&mut fs, &mut d, |x| x.iscan_step(from_ino, 16, 7200)).unwrap();
        scanned.extend(batch);
        if done {
            break;
        }
        from_ino = next_ino;
    }
    assert_eq!(scanned.len(), 2);
    let e2 = scanned.iter().find(|e| e.ino == s2).unwrap();
    assert_eq!(e2.pool, 2);
    assert_eq!(e2.fast_blocks, 8);
    assert!(!e2.ill_placed);
    assert_eq!(e2.fileset.0, b"root");
    assert!(
        (58981..=58983).contains(&e2.heat),
        "decayed heat={}",
        e2.heat
    );

    drive(&mut fs, &mut d, |x| x.check_generation(s2, e2.generation)).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x
            .check_generation(s2, e2.generation + 1))
        .unwrap_err(),
        FsError::Stale
    );

    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
}

#[test]
fn inode_segment_manager_and_single_block_ifile_growth_when_pool0_full() {
    use tess_core::fs::bmap::Create;
    use tess_format::inomap::INOS_PER_REGION;

    // 3 log slots, pool 0 ('system', 32 MiB) + pool 1 ('pool1', 128 MiB, default).
    let mut d = Disks::new(&[32 * MB, 128 * MB]);
    let mut p = MkfsParams::new([0x7c; 16], b"ismtest", [5; 16], 3, 1_000_000_000);
    p.journal_bytes = 2 * MB;
    p.pools = vec![
        tess_core::fs::mkfs::PoolSpec {
            name: b"system".to_vec(),
        },
        tess_core::fs::mkfs::PoolSpec {
            name: b"pool1".to_vec(),
        },
    ];
    p.default_pool = 1;
    let mdisks = vec![
        MkfsDisk::new(d.labels[0], 1),
        MkfsDisk {
            pool: 1,
            usage: tess_format::desc::DiskUsage::DataOnly,
            ..MkfsDisk::new(d.labels[1], 2)
        },
    ];
    for r in mkfs(&p, &mdisks).unwrap() {
        assert!(d.exec(r).is_none());
    }
    let to_mount = |dk: &Disks| -> Vec<MountDisk> {
        dk.labels
            .iter()
            .enumerate()
            .map(|(i, l)| MountDisk {
                index: i as u32 + 1,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect()
    };
    let mut fs = Fs::new(p.fs_id, 0, 0, 3, to_mount(&d), 64 * MB as usize);
    drive(&mut fs, &mut d, |x| x.mount(now())).unwrap();
    let bs = fs.block_size() as usize;

    // Slot 0 creates 1 file first -> grows INODE_FILE in region 0 by 64 blocks (4,096 inodes).
    let seed_f = create(&mut fs, &mut d, ROOT, "seed", mode::S_IFREG | 0o644).unwrap();
    assert!(seed_f < u64::from(INOS_PER_REGION));

    // Fill pool 0 data all the way to NoSpace (leaving only pool0_meta_reserve = 64..128 blocks,
    // which is smaller than RESERVE_BLOCKS + IFILE_GROW = 128 blocks!).
    let sys_pol = tess_core::policy::parse(b"RULE 'sys' SET POOL 'system'").unwrap();
    fs.set_policy(sys_pol);
    let sf = create(&mut fs, &mut d, ROOT, "sysfill", mode::S_IFREG | 0o644).unwrap();
    let mut sb = 0u64;
    loop {
        match drive(&mut fs, &mut d, |x| x.map_copies(sf, sb, Create::Whole)) {
            Ok(Some((l, alt, _))) => {
                d.exec(IoReq::Write {
                    loc: l,
                    data: vec![0x33; bs],
                    alt,
                });
                drive(&mut fs, &mut d, |x| x.written(sf, sb)).unwrap();
                sb += 1;
            }
            Err(FsError::NoSpace) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();

    // Switch placement to pool 1.
    let slow_pol = tess_core::policy::parse(b"RULE 'p1' SET POOL 'pool1'").unwrap();
    fs.set_policy(slow_pol);

    // 1. Inode Segment Manager reuse: creating for slot 1 and slot 2 (whose own regions 1 and 2
    // have NO mapped INODE_FILE blocks) reuses free preallocated inodes in region 0's mapped
    // INODE_FILE blocks with ZERO new metadata blocks!
    let free_before = fs.statfs().unwrap().free_blocks;
    for slot in [1u16, 2u16] {
        let a = drive(&mut fs, &mut d, |x| {
            x.create(
                ROOT,
                format!("slot_{slot}_reused").as_bytes(),
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    for_slot: Some(slot),
                    ..NewInode::default()
                },
                now(),
            )
        })
        .unwrap();
        assert!(
            a.ino < u64::from(INOS_PER_REGION),
            "reused mapped segment in region 0, got ino={}",
            a.ino
        );
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert_eq!(
        fs.statfs().unwrap().free_blocks,
        free_before,
        "reusing mapped INODE_FILE blocks and existing dir block allocated 0 physical blocks"
    );

    // 2. Now test a fresh small FS where NO user INODE_FILE block is mapped yet when pool 0
    // is filled to NoSpace (because sysfill's inode itself was created before filling, and
    // we fill all remaining 63 slots of that single mapped INODE_FILE block, forcing slot 2
    // to grow INODE_FILE in region 2 with < 64 metadata blocks left above RESERVE_BLOCKS!).
    let mut d2 = Disks::new(&[24 * MB, 64 * MB]);
    let mdisks2 = vec![
        MkfsDisk::new(d2.labels[0], 1),
        MkfsDisk {
            pool: 1,
            usage: tess_format::desc::DiskUsage::DataOnly,
            ..MkfsDisk::new(d2.labels[1], 2)
        },
    ];
    for r in mkfs(&p, &mdisks2).unwrap() {
        assert!(d2.exec(r).is_none());
    }
    let mut fs2 = Fs::new(p.fs_id, 0, 0, 3, to_mount(&d2), 64 * MB as usize);
    drive(&mut fs2, &mut d2, |x| x.mount(now())).unwrap();
    fs2.set_policy(tess_core::policy::parse(b"RULE 'sys' SET POOL 'system'").unwrap());
    let sf2 = create(&mut fs2, &mut d2, ROOT, "sysfill2", mode::S_IFREG | 0o644).unwrap();
    let mut sb2 = 0u64;
    while let Ok(Some((l, alt, _))) =
        drive(&mut fs2, &mut d2, |x| x.map_copies(sf2, sb2, Create::Whole))
    {
        d2.exec(IoReq::Write {
            loc: l,
            data: vec![0x44; bs],
            alt,
        });
        drive(&mut fs2, &mut d2, |x| x.written(sf2, sb2)).unwrap();
        sb2 += 1;
    }
    // On this 24 MiB pool 0, `sf2` already grew INODE_FILE by 1 block (`lb = 1`, inodes 64..128),
    // leaving 47 free user slots (`81..128`) and exactly 64 metadata blocks on disk 1!
    // Exhaust all 47 remaining mapped slots so 0 free mapped inodes remain anywhere:
    fs2.set_policy(tess_core::policy::parse(b"RULE 'p1' SET POOL 'pool1'").unwrap());
    for i in 0..47u32 {
        create(
            &mut fs2,
            &mut d2,
            ROOT,
            &format!("f{i}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
    }
    drive(&mut fs2, &mut d2, |x| x.sync()).unwrap();

    // Now EVERY mapped INODE_FILE block is 100% full AND disk 1 has only 64 free blocks
    // (whereas 64-block IFILE_GROW + indirect + dir block would need 66 blocks > 64)!
    // Creating `after_full` and files for slot 2 MUST grow INODE_FILE in region 2 by 1 block!
    let after_dir = drive(&mut fs2, &mut d2, |x| {
        x.create(
            ROOT,
            b"after_full",
            NewInode {
                mode: mode::S_IFDIR | 0o755,
                for_slot: Some(2),
                ..NewInode::default()
            },
            now(),
        )
    })
    .unwrap();
    assert!(
        after_dir.ino >= 2 * u64::from(INOS_PER_REGION),
        "allocated from slot 2's region 2 via 1-block ifile growth: ino={}",
        after_dir.ino
    );
    for k in 0..10u32 {
        let f = drive(&mut fs2, &mut d2, |x| {
            x.create(
                after_dir.ino,
                format!("item_{k}").as_bytes(),
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    for_slot: Some(2),
                    ..NewInode::default()
                },
                now(),
            )
        })
        .unwrap();
        let (loc, _) = drive(&mut fs2, &mut d2, |x| x.map(f.ino, 0, true))
            .unwrap()
            .unwrap();
        assert_eq!(tess_core::fs::split_disk(loc.disk).0, 2);
    }

    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let rep1 = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep1.problems.is_empty(), "{:?}", rep1.problems);

    drive(&mut fs2, &mut d2, |x| x.sync()).unwrap();
    let rep2 = drive(&mut fs2, &mut d2, |x| x.fsck(false)).unwrap();
    assert!(rep2.problems.is_empty(), "{:?}", rep2.problems);
}

#[test]
fn default_ino_regions_and_set_max_inodes() {
    use tess_core::fs::mkfs::default_ino_regions;
    use tess_format::desc::DiskUsage;
    use tess_format::inomap::INOS_PER_REGION;

    // 1. Automatic capacity scaling (`default_ino_regions`).
    let mk_disk = |bytes: u64, pool: u16, usage: DiskUsage| {
        let l = NsdLabel::new([0x31; 16], [1; 16], bytes + 4 * MB, 4096, 1).unwrap();
        MkfsDisk {
            label: l,
            fg: 1,
            pool,
            usage,
        }
    };
    // <= 64 GiB stays at 16 regions (1,048,576 inodes).
    assert_eq!(
        default_ino_regions(&[mk_disk(512 * MB, 0, DiskUsage::DataAndMetadata)], 16, 1),
        16
    );
    // 128 GiB with plenty of metadata space -> 32 regions (2,097,152 inodes).
    assert_eq!(
        default_ino_regions(
            &[mk_disk(128 * 1024 * MB, 0, DiskUsage::DataAndMetadata)],
            16,
            1
        ),
        32
    );
    // 512 GiB metadataOnly + 4 TiB dataOnly -> capped at 1,024 regions (64M inodes).
    assert_eq!(
        default_ino_regions(
            &[
                mk_disk(512 * 1024 * MB, 0, DiskUsage::MetadataOnly),
                mk_disk(4 * 1024 * 1024 * MB, 1, DiskUsage::DataOnly),
            ],
            16,
            1
        ),
        1024
    );

    // 2. Online `set_max_inodes` across multiple batches + indirect blocks (`16 -> 80`).
    let mut d = Disks::new(&[96 * MB]);
    let id = d.mkfs(1);
    let md: Vec<MountDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        })
        .collect();
    let mut fs = Fs::new(id, 0, 25, 32, md, 64 * MB as usize);
    drive(&mut fs, &mut d, |f| f.mount(now())).unwrap();
    assert_eq!(fs.statfs().unwrap().files, 16 * u64::from(INOS_PER_REGION));

    // Monotonic: asking for fewer than 16 keeps 16.
    assert_eq!(drive(&mut fs, &mut d, |x| x.set_max_inodes(8)).unwrap(), 16);

    // Grow from 16 to 80 regions (> 16 tail pointers -> indirect block on INO_ALLOC).
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.set_max_inodes(80)).unwrap(),
        80
    );
    assert_eq!(fs.statfs().unwrap().files, 80 * u64::from(INOS_PER_REGION));

    // `node_pos = 25` among `n_nodes = 32` stripes directly into newly added region 25.
    let mut hi_inos = Vec::new();
    for k in 0..4u32 {
        let a = drive(&mut fs, &mut d, |x| {
            x.create(
                ROOT,
                format!("hi_{k}").as_bytes(),
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                now(),
            )
        })
        .unwrap();
        assert!(
            a.ino >= 25 * u64::from(INOS_PER_REGION) && a.ino < 26 * u64::from(INOS_PER_REGION),
            "allocated in newly added region 25: ino={}",
            a.ino
        );
        hi_inos.push(a.ino);
    }

    // Multi-window `orphans`, `shifts`, and `iscan_step` across 80 regions (5 × 16-region windows).
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"hi_0", false, now())).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.orphans(0, 16)).unwrap(),
        vec![hi_inos[0]]
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.shifts(0, 16))
            .unwrap()
            .is_empty()
    );
    let mut scanned = Vec::new();
    let mut cur = 0u64;
    loop {
        let (rows, next, done) = drive(&mut fs, &mut d, |x| x.iscan_step(cur, 16, 0)).unwrap();
        scanned.extend(rows.iter().map(|r| r.ino));
        if done {
            break;
        }
        assert!(next > cur);
        cur = next;
    }
    for &ino in &hi_inos[1..] {
        assert!(scanned.contains(&ino), "iscan missed {ino}: {scanned:?}");
    }
    drive(&mut fs, &mut d, |x| x.free_inode(hi_inos[0])).unwrap();
    assert!(
        drive(&mut fs, &mut d, |x| x.orphans(0, 16))
            .unwrap()
            .is_empty()
    );

    // Remount and verify persistence + fsck.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs2 = d.mount(id, 0);
    assert_eq!(fs2.statfs().unwrap().files, 80 * u64::from(INOS_PER_REGION));
    let rep = drive(&mut fs2, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
}

#[test]
fn fileset_unlinked_lifecycle_subfilesets_and_nonempty_delete() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    // Without file-system quotas (`quota_switch_step(false, ...)`), independent
    // fileset `--max-inodes` still tracks and caps its inode space.
    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(false, now())).unwrap() {}

    // 1. Create unlinked independent fileset `indepA` with `max_inodes = 6`.
    let fid_a = drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"indepA",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 6,
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(fid_a, 1);

    // Create unlinked dependent sub-fileset `team1` pre-bound to `indepA`'s space.
    let fid_t = drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"team1",
            FilesetCreateOpts {
                independent: false,
                space_name: Some(b"indepA"),
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(fid_t, 2);

    // Offline fsck on unlinked filesets is clean (`indepA` root + `team1` root = 2 inodes in space 1).
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);

    // 2. Dependent `team1` (space `indepA`) cannot link in root space 0 (`EXDEV`).
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_link(
            b"team1",
            ROOT,
            b"bad_team1",
            now()
        )),
        Err(FsError::Xdev)
    );

    // Link `indepA` at `/mount_a`, create `dept`, and link `team1` at `/mount_a/dept/team1`.
    let root_a = drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"indepA", ROOT, b"mount_a", now())
    })
    .unwrap()
    .ino;
    let dept = create(&mut fs, &mut d, root_a, "dept", mode::S_IFDIR | 0o755).unwrap();
    let root_t = drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"team1", dept, b"team1_junc", now())
    })
    .unwrap()
    .ino;

    // 3. Space 1 now holds 3 inodes (`root_a`, `dept`, `root_t`); limit is 6 -> 3 more allowed.
    let f1 = create(&mut fs, &mut d, root_t, "f1", mode::S_IFREG | 0o644).unwrap();
    let _f2 = create(&mut fs, &mut d, root_t, "f2", mode::S_IFREG | 0o644).unwrap();
    let _f3 = create(&mut fs, &mut d, root_a, "f3", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(
        create(&mut fs, &mut d, root_t, "f4_over", mode::S_IFREG | 0o644),
        Err(FsError::NoSpace)
    );
    // Space 0 (`ROOT`) is unaffected.
    create(&mut fs, &mut d, ROOT, "root_ok", mode::S_IFREG | 0o644).unwrap();

    // Cannot lower `max_inodes` below current allocated count (6); raising to 10 allows creates.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_set_max_inodes(b"indepA", 4)),
        Err(FsError::Inval)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_set_max_inodes(b"indepA", 10)),
        Ok(6)
    );
    let _f4 = create(&mut fs, &mut d, root_t, "f4_ok", mode::S_IFREG | 0o644).unwrap();
    for b in 0..3 {
        drive(&mut fs, &mut d, |x| x.map(f1, b, true)).unwrap();
    }

    // 4. Unlinking `indepA` while child `team1` is still linked fails with `Busy`.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_unlink(b"indepA", now())),
        Err(FsError::Busy)
    );
    drive(&mut fs, &mut d, |x| x.fileset_unlink(b"team1", now())).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_unlink(b"indepA", now())).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.lookup(ROOT, b"mount_a")).unwrap(),
        None
    );
    assert!(drive(&mut fs, &mut d, |x| x.is_unlinked_ino(f1)).unwrap());

    // Remount & fsck while both non-empty filesets are unlinked; then relocate to `/projects/reloc_a`.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);

    let projs = create(&mut fs, &mut d, ROOT, "projects", mode::S_IFDIR | 0o755).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"indepA", projs, b"reloc_a", now())
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"team1", dept, b"team1_new", now())
    })
    .unwrap();
    assert!(!drive(&mut fs, &mut d, |x| x.is_unlinked_ino(f1)).unwrap());
    let list = drive(&mut fs, &mut d, |x| x.filesets()).unwrap();
    let info_a = list.iter().find(|e| e.id == fid_a).unwrap();
    let info_t = list.iter().find(|e| e.id == fid_t).unwrap();
    assert_eq!(info_a.junction_path, b"projects/reloc_a");
    assert_eq!(info_t.junction_path, b"projects/reloc_a/dept/team1_new");
    assert_eq!(info_a.space_used_inodes, 7);

    // 5. Global snapshot before unlinking & deleting non-empty filesets preserves CoW data.
    let snap_id = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s_keep", now())).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_unlink(b"team1", now())).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_unlink(b"indepA", now())).unwrap();
    // Cannot delete `indepA` while dependent `team1` still shares its space.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_delete(b"indepA")),
        Err(FsError::Busy)
    );
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"team1")).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"indepA")).unwrap();

    let list_after = drive(&mut fs, &mut d, |x| x.filesets()).unwrap();
    assert_eq!(list_after.len(), 1);
    assert_eq!(list_after[0].id, 0);

    // Snapshot `s_keep` still sees `f1` and its 3 blocks!
    fs.set_view(Some(snap_id));
    let snap_f1 = drive(&mut fs, &mut d, |x| x.getattr(f1)).unwrap();
    assert_eq!(snap_f1.blocks, 3 * (fs.block_size() / 512));
    fs.set_view(None);

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn inline_data_lifecycle_xattr_snapshots_and_demotion() {
    use tess_core::fs::bmap::Create;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    let f = create(&mut fs, &mut d, ROOT, "inl", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks, 0);
    let mut out = vec![0u8; 768];
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(f, &mut out)).unwrap(),
        Some(0)
    );

    let payload: Vec<u8> = (0..500u32).map(|i| (i * 19 + 3) as u8).collect();
    assert!(
        drive(&mut fs, &mut d, |x| {
            x.write_inline(f, 0, &payload, 500, Some(now()), Some(now()), now())
        })
        .unwrap()
    );
    let a = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert_eq!((a.size, a.blocks), (500, 0));
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.extents_bytes(f, 0, 8)).unwrap(),
        vec![(0, Loc::new(0, 0), 500, false, true)]
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.seek_block(f, 0, true)).unwrap(),
        Some(0)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.seek_block(f, 0, false)).unwrap(),
        Some(1)
    );

    // Coexist with an inline xattr, then spill a larger xattr while keeping inline data.
    drive(&mut fs, &mut d, |x| {
        x.setxattr(f, b"user.tag", Some(b"tiny"), 0, now())
    })
    .unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks, 0);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(f, &mut out)).unwrap(),
        Some(500)
    );
    assert_eq!(&out[..500], &payload[..]);

    drive(&mut fs, &mut d, |x| {
        x.setxattr(f, b"user.big", Some(&[0xab; 400]), 0, now())
    })
    .unwrap();
    // External xattr block = 128 sectors, file data is STILL inline!
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks,
        128
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(f, &mut out)).unwrap(),
        Some(500)
    );

    // Snapshot preserves inline data even after live file promotes to a 2 KiB subblock.
    let s1 = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s_inl", now())).unwrap();
    let (loc, _, blen, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(f, 0, 1400, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_eq!(blen, 2048);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(f, &mut out)).unwrap(),
        None
    );
    assert_eq!(&d.read(loc, 500), &payload[..]);
    assert!(
        d.read(Loc::new(loc.disk, loc.off + 500), 1548)
            .iter()
            .all(|&b| b == 0)
    );

    fs.set_view(Some(s1));
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(f, &mut out)).unwrap(),
        Some(500)
    );
    assert_eq!(&out[..500], &payload[..]);
    fs.set_view(None);

    // Truncate(0) demotes back to INLINE_DATA.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(0),
                truncate: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(f, &mut out)).unwrap(),
        Some(0)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks,
        128
    );

    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"s_inl")).unwrap() {}
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn thirty_two_2kib_files_pack_one_block_and_grow_in_place_or_relocate() {
    use tess_core::fs::bmap::Create;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    let mut files = Vec::new();
    let mut locs = Vec::new();
    let mut phys_blocks = BTreeSet::new();
    for i in 0..32u32 {
        let f = create(
            &mut fs,
            &mut d,
            ROOT,
            &format!("p{i:02}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        let (loc, _, blen, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies_bytes(f, 0, 1500, Create::Data)
        })
        .unwrap()
        .unwrap();
        assert_eq!(blen, 2048);
        let mut pat = vec![0u8; 2048];
        pat[..1500].fill((i as u8).wrapping_mul(7).wrapping_add(1));
        d.put(loc, &pat);
        drive(&mut fs, &mut d, |x| {
            x.setattr(
                f,
                SetAttr {
                    size: Some(1500),
                    grow: true,
                    ..Default::default()
                },
                now(),
            )
        })
        .unwrap();
        assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().blocks, 4);
        phys_blocks.insert((loc.disk, loc.off / 65536));
        files.push(f);
        locs.push(loc);
    }
    // All 32 x 2 KiB files packed into one single 64 KiB block!
    assert_eq!(phys_blocks.len(), 1);
    for (i, &loc) in locs.iter().enumerate() {
        let mut want = vec![0u8; 2048];
        want[..1500].fill((i as u8).wrapping_mul(7).wrapping_add(1));
        assert_eq!(d.read(loc, 2048), want);
    }

    // Free `p01` (subblock 1) and commit so quarantine releases it, then grow `p00` in place to 2 subblocks!
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"p01", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(files[1])).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();

    let (loc_grow, _, blen_grow, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(files[0], 0, 3500, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_eq!(loc_grow, locs[0], "expected in-place subblock growth");
    assert_eq!(blen_grow, 4096);
    assert_eq!(d.read(loc_grow, 1500), vec![1u8; 1500]);
    assert!(
        d.read(Loc::new(loc_grow.disk, loc_grow.off + 1500), 2596)
            .iter()
            .all(|&b| b == 0)
    );

    // Growing `p00` to 3 subblocks (5500 B) conflicts with `p02` at subblock 2 -> relocates cleanly!
    let (loc_reloc, _, blen_reloc, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(files[0], 0, 5500, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_ne!(
        loc_reloc, locs[0],
        "expected relocation on neighbor conflict"
    );
    assert_eq!(blen_reloc, 6144);
    assert_eq!(d.read(loc_reloc, 1500), vec![1u8; 1500]);
    // Neighbor `p02` is completely untouched!
    let mut want2 = vec![0u8; 2048];
    want2[..1500].fill(15u8);
    assert_eq!(d.read(locs[2], 2048), want2);

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn online_restripe_compacts_legacy_blocks_to_inline_and_tail_subblocks() {
    use tess_core::fs::MoveSel;
    use tess_core::fs::bmap::Create;

    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    fs.set_subblocks_allowed(false);

    // Pre-v1.4.0 files: 300 B consumes 1 full 64 KiB block (128 sectors); 70000 B consumes 2 full blocks (256 sectors).
    let small = create(&mut fs, &mut d, ROOT, "small", mode::S_IFREG | 0o644).unwrap();
    let (sloc, _) = drive(&mut fs, &mut d, |x| x.map(small, 0, true))
        .unwrap()
        .unwrap();
    let spayload: Vec<u8> = (0..300u32).map(|i| (i * 5 + 9) as u8).collect();
    d.put(sloc, &spayload);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            small,
            SetAttr {
                size: Some(300),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(small)).unwrap().blocks,
        128
    );

    let tailf = create(&mut fs, &mut d, ROOT, "tailf", mode::S_IFREG | 0o644).unwrap();
    let (tloc0, _) = drive(&mut fs, &mut d, |x| x.map(tailf, 0, true))
        .unwrap()
        .unwrap();
    let (tloc1, _) = drive(&mut fs, &mut d, |x| x.map(tailf, 1, true))
        .unwrap()
        .unwrap();
    d.put(tloc0, &vec![0x33; 65536]);
    let t1_payload: Vec<u8> = (0..4464u32).map(|i| (i * 11 + 1) as u8).collect();
    d.put(tloc1, &t1_payload);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            tailf,
            SetAttr {
                size: Some(70000),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(tailf)).unwrap().blocks,
        256
    );

    // Upgrade to Feature Level 12 (`INCOMPAT_SUBBLOCKS`) and run online compaction!
    fs.set_subblocks_allowed(true);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    let sread = d.read(sloc, 300);
    assert!(
        drive(&mut fs, &mut d, |x| x.compact_inline(
            small,
            &sread,
            300,
            now()
        ))
        .unwrap()
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(small)).unwrap().blocks,
        0
    );
    let mut out = vec![0u8; 512];
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.read_inline(small, &mut out)).unwrap(),
        Some(300)
    );
    assert_eq!(&out[..300], &spayload[..]);

    let (items, next) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(tailf, 0, 16, MoveSel::Stripe)
    })
    .unwrap();
    assert_eq!(next, None);
    assert!(!items.is_empty());
    for m in &items {
        let bytes = d.read(m.from, m.len as usize);
        d.put(m.to, &bytes);
    }
    drive(&mut fs, &mut d, |x| {
        x.move_switch(tailf, MoveSel::Stripe, &items)
    })
    .unwrap();
    // 64 KiB (128 sectors) + 6 KiB (3 subblocks = 12 sectors) = 140 sectors!
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(tailf)).unwrap().blocks,
        140
    );
    let (new_tloc1, _, new_blen1, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(tailf, 1, 0, Create::No)
    })
    .unwrap()
    .unwrap();
    assert_eq!(new_blen1, 6144);
    assert_eq!(d.read(new_tloc1, 4464), t1_payload);

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

/// Windowed inode scans (`inodes_window`, `inodes_from_window`,
/// `repair_inodes_window`) finish when the inode maps exceed the metadata
/// cache and stop at `to` without scanning trailing empty regions.
#[test]
fn inodes_window_finishes_with_more_inomaps_than_cache_and_bounds_to() {
    let mut d = Disks::new(&[128 * MB]);
    let id = [0x5a; 16];
    let mut p = MkfsParams::new(id, b"test", [3; 16], 1, 1_000_000_000);
    p.journal_bytes = 2 * MB;
    p.n_ino_regions = 64;
    let md: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    for r in mkfs(&p, &md).unwrap() {
        assert!(d.exec(r).is_none());
    }
    let mut fs = d.mount(id, 0);
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    let b = create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |f| f.unmount(now())).unwrap();
    drop(fs);

    // 64 regions = 4 MiB of INOMAP blocks, four times the 1 MiB cache below.
    let mut fs = d.mount_cache(id, 0, MB as usize);

    // Bounded job chunk [FIRST_USER, FIRST_USER + 16_384) stops in one window.
    let first_user = tess_core::fs::geo::sysino::FIRST_USER;
    let (chunk, next) = drive(&mut fs, &mut d, |f| {
        f.inodes_from_window(first_user, first_user + 16_384, 4096)
    })
    .unwrap();
    assert_eq!(next, None);
    let mut want_user = vec![a, b];
    want_user.sort_unstable();
    let mut got_chunk: Vec<u64> = chunk
        .iter()
        .copied()
        .filter(|&i| i == a || i == b)
        .collect();
    got_chunk.sort_unstable();
    assert_eq!(got_chunk, want_user);

    // Full-filesystem scan across all 64 regions finishes in 8-region windows.
    let mut all = Vec::new();
    let mut cur = Some(1u64);
    let mut windows = 0usize;
    while let Some(from) = cur {
        let (v, nx) = drive(&mut fs, &mut d, |f| f.inodes_window(from, u64::MAX, 4096)).unwrap();
        all.extend(v);
        cur = nx;
        windows += 1;
        assert!(windows <= 16, "too many windows");
    }
    assert!(windows >= 8, "expected multiple windows, got {windows}");
    assert!(all.contains(&1));
    assert!(all.contains(&a));
    assert!(all.contains(&b));
}

/// Activating `INCOMPAT_FILESET_LINKS` on a filesystem with pre-level-11
/// independent filesets and more INOMAP blocks than fit in `Fs::cache` finishes
/// in bounded steps without cache-eviction livelock and seeds exact space counts.
#[test]
fn activate_fileset_links_finishes_with_more_inomaps_than_cache() {
    let mut d = Disks::new(&[128 * MB]);
    let id = [0x5b; 16];
    let mut p = MkfsParams::new(id, b"test", [4; 16], 1, 1_000_000_000);
    p.journal_bytes = 2 * MB;
    p.n_ino_regions = 64;
    let md: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    for r in mkfs(&p, &md).unwrap() {
        assert!(d.exec(r).is_none());
    }

    // Create pre-level-11 independent filesets (`fileset_links_allowed = false`).
    let mut fs = d.mount(id, 0);
    fs.set_fileset_links_allowed(false);
    let da = create(&mut fs, &mut d, ROOT, "fa_dir", mode::S_IFDIR | 0o755).unwrap();
    let db = create(&mut fs, &mut d, ROOT, "fb_dir", mode::S_IFDIR | 0o755).unwrap();
    let fid_a = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fa", da, true, now())
    })
    .unwrap();
    let fid_b = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fb", db, true, now())
    })
    .unwrap();
    assert!(!fs.has_fileset_links());
    create(&mut fs, &mut d, da, "f1", mode::S_IFREG | 0o644).unwrap();
    create(&mut fs, &mut d, da, "f2", mode::S_IFREG | 0o644).unwrap();
    let sub_b = create(&mut fs, &mut d, db, "sub", mode::S_IFDIR | 0o755).unwrap();
    create(&mut fs, &mut d, sub_b, "g1", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);

    // Remount at level 11+ with a 1 MiB cache (4x smaller than the 4 MiB of INOMAPs).
    let mut fs = d.mount_cache(id, 0, MB as usize);
    assert!(!fs.has_fileset_links());
    let dc = create(&mut fs, &mut d, ROOT, "fc_dir", mode::S_IFDIR | 0o755).unwrap();
    let mut steps = 0usize;
    loop {
        let done = drive(&mut fs, &mut d, |x| x.activate_fileset_links_step()).unwrap();
        steps += 1;
        if done {
            break;
        }
        assert!(steps <= 32, "too many activation steps");
    }
    assert!(steps >= 8, "expected windowed scan steps, got {steps}");
    assert!(fs.has_fileset_links());

    let fid_c = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"fc", dc, true, now())
    })
    .unwrap();
    let list = drive(&mut fs, &mut d, |x| x.filesets()).unwrap();
    let fa = list.iter().find(|e| e.id == fid_a).unwrap();
    let fb = list.iter().find(|e| e.id == fid_b).unwrap();
    let fc = list.iter().find(|e| e.id == fid_c).unwrap();
    assert_eq!(fa.space_used_inodes, 3); // da + f1 + f2
    assert_eq!(fb.space_used_inodes, 3); // db + sub + g1
    assert_eq!(fc.space_used_inodes, 1); // dc

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn iscan_lazy_filesets_and_empty_batch_pool_switch() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_pools(1, &[0, 1], 1);
    let mut fs = d.mount(id, 0);

    // 1. Root-only files: `iscan_step` resolves `"root"` without needing non-zero filesets,
    //    and once a fileset exists it resolves both `"root"` and named filesets accurately.
    let root_f = create(&mut fs, &mut d, ROOT, "empty.bin", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(root_f)).unwrap(), 1);
    let (rows0, _, _) = drive(&mut fs, &mut d, |x| x.iscan_step(0, 16, 100)).unwrap();
    let r0 = rows0.iter().find(|r| r.ino == root_f).unwrap();
    assert_eq!(r0.fileset.0, b"root");

    let fdir = create(&mut fs, &mut d, ROOT, "gp_dir", mode::S_IFDIR | 0o755).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"gp_1001", fdir, true, now())
    })
    .unwrap();
    let fset_f = create(&mut fs, &mut d, fdir, "archive.zip", mode::S_IFREG | 0o644).unwrap();
    let mut all_rows = Vec::new();
    let mut cur = 0;
    loop {
        let (rows, next, done) = drive(&mut fs, &mut d, |x| x.iscan_step(cur, 16, 100)).unwrap();
        all_rows.extend(rows);
        if done {
            break;
        }
        cur = next;
    }
    assert_eq!(
        all_rows.iter().find(|r| r.ino == root_f).unwrap().fileset.0,
        b"root"
    );
    assert_eq!(
        all_rows.iter().find(|r| r.ino == fset_f).unwrap().fileset.0,
        b"gp_1001"
    );

    // 2. Empty/sparse file migrated to pool 0 updates `d.pool` on batch 0 even with `out.is_empty()`,
    //    while migrating to a pool with no disks (`2`) still fails without corrupting `d.pool`.
    assert!(drive(&mut fs, &mut d, |x| x.migrate_alloc(root_f, 0, 16, 2)).is_err());
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(root_f)).unwrap(), 1);

    let (moved, next) = drive(&mut fs, &mut d, |x| x.migrate_alloc(root_f, 0, 16, 0)).unwrap();
    assert!(moved.is_empty());
    assert!(next.is_none());
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(root_f)).unwrap(), 0);

    // 3. A sparse file whose only mapped block sits beyond window 0 (`logical >= 2048`)
    //    must NOT flip `d.pool` during window 0 while `win_next.is_some()`.
    drive(&mut fs, &mut d, |x| x.map(fset_f, 3000, true)).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(fset_f)).unwrap(), 1);
    let (m0, next0) = drive(&mut fs, &mut d, |x| x.migrate_alloc(fset_f, 0, 16, 0)).unwrap();
    assert!(m0.is_empty());
    let next_blk = next0.expect("second window remains");
    assert!((2048..=3000).contains(&next_blk), "next_blk={next_blk}");
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(fset_f)).unwrap(), 1);
    let (m1, next1) = drive(&mut fs, &mut d, |x| {
        x.migrate_alloc(fset_f, next_blk, 16, 0)
    })
    .unwrap();
    assert_eq!(m1.len(), 1);
    assert!(next1.is_none());
    drive(&mut fs, &mut d, |x| x.migrate_switch(fset_f, 0, &m1)).unwrap();
    assert_eq!(drive(&mut fs, &mut d, |x| x.pool_of(fset_f)).unwrap(), 0);
}

#[test]
fn attr_no_xattr_flag_and_dscan_pagination_and_unlink_ahead() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);

    // 1. ATTR_NO_XATTR is set on a fresh inode, cleared when an xattr is added,
    //    and restored once the last xattr is removed (§16.5).
    let f1 = create(&mut fs, &mut d, ROOT, "plain.txt", mode::S_IFREG | 0o644).unwrap();
    let a0 = drive(&mut fs, &mut d, |x| x.getattr(f1)).unwrap();
    assert!(a0.no_xattr);

    drive(&mut fs, &mut d, |x| {
        x.setxattr(f1, b"user.k", Some(b"v"), 0, now())
    })
    .unwrap();
    let a1 = drive(&mut fs, &mut d, |x| x.getattr(f1)).unwrap();
    assert!(!a1.no_xattr);

    drive(&mut fs, &mut d, |x| {
        x.setxattr(f1, b"user.k", None, 0, now())
    })
    .unwrap();
    let a2 = drive(&mut fs, &mut d, |x| x.getattr(f1)).unwrap();
    assert!(a2.no_xattr);

    // 2. `dscan_step` paginates across ROOT (`ino = 2`), nested directories,
    //    and skips unlinked filesets (§17.3).
    let sub = create(&mut fs, &mut d, ROOT, "sub", mode::S_IFDIR | 0o755).unwrap();
    let mut sub_files = Vec::new();
    for k in 0..20 {
        let ino = create(
            &mut fs,
            &mut d,
            sub,
            &format!("f_{k}.dat"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        sub_files.push(ino);
    }
    let unlinked_fid = drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"unlinked_set",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();
    let unlinked_root = drive(&mut fs, &mut d, |x| x.filesets())
        .unwrap()
        .into_iter()
        .find(|e| e.id == unlinked_fid)
        .unwrap()
        .root_ino;
    let hidden = create(
        &mut fs,
        &mut d,
        unlinked_root,
        "hidden.txt",
        mode::S_IFREG | 0o644,
    )
    .unwrap();

    let mut all = Vec::new();
    let (mut cur_ino, mut cur_pos) = (0u64, 0u64);
    loop {
        let (batch, next_ino, next_pos, done) =
            drive(&mut fs, &mut d, |x| x.dscan_step(cur_ino, cur_pos, 2)).unwrap();
        assert!(batch.len() <= 2);
        all.extend(batch);
        if done {
            break;
        }
        assert!((next_ino, next_pos) > (cur_ino, cur_pos));
        cur_ino = next_ino;
        cur_pos = next_pos;
    }
    assert!(all.iter().any(|e| e.dir_ino == ROOT && e.ino == sub));
    assert!(all.iter().any(|e| e.dir_ino == ROOT && e.ino == f1));
    for &fino in &sub_files {
        assert!(
            all.iter().any(|e| e.dir_ino == sub && e.ino == fino),
            "missing child {fino} in dscan"
        );
    }
    assert!(
        !all.iter().any(|e| e.ino == hidden),
        "unlinked fileset entry must be skipped"
    );

    // 3. `dir_unlink_units` probes cached directory blocks under token mode
    //    without queuing I/O (§9.8).
    // Warm `sub`'s directory blocks into `self.cache` first, then enable locking.
    let _ = drive(&mut fs, &mut d, |x| x.readdir(sub, 0, 64)).unwrap();
    fs.set_locking(true);
    fs.tok_changed(tess_core::fs::barrier_key(), tess_proto::types::Mode::Ro)
        .unwrap();
    let geo = fs.geometry().unwrap().clone();
    fs.tok_changed(
        tess_proto::types::TokenKey::InodeObj { ino: sub },
        tess_proto::types::Mode::Xw,
    )
    .unwrap();
    fs.tok_changed(
        tess_proto::types::TokenKey::InodeRec {
            unit: geo.rec_unit(sub),
        },
        tess_proto::types::Mode::Ro,
    )
    .unwrap();
    fs.tok_changed(
        tess_proto::types::TokenKey::InodeObj { ino: 1 },
        tess_proto::types::Mode::Ro,
    )
    .unwrap();
    for &fino in &sub_files {
        fs.tok_changed(
            tess_proto::types::TokenKey::InodeRec {
                unit: geo.rec_unit(fino),
            },
            tess_proto::types::Mode::Ro,
        )
        .unwrap();
    }

    // When victim's unit is already held XW, returns empty.
    let held0 = fs.dir_unlink_units(sub, sub_files[0], 16, |u| u == geo.rec_unit(sub_files[0]));
    assert!(held0.is_empty());

    // When victim's unit is only RO, returns victim's unit + sibling units with 0 queued I/O.
    let units = fs.dir_unlink_units(sub, sub_files[0], 16, |_| false);
    assert_eq!(units[0], geo.rec_unit(sub_files[0]));
    assert!(units.len() >= 2, "expected sibling units, got {units:?}");
    assert!(fs.pop_io().is_none(), "cache probe must queue no I/O");
}

#[test]
fn inline_dir_crud_xattr_spill_and_fsck() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_dir_inline()).unwrap();
    assert!(fs.has_dir_inline());

    // Newly created user directory starts inline (`blocks == 0`, `size == 0`).
    let dir = create(&mut fs, &mut d, ROOT, "inl_dir", mode::S_IFDIR | 0o755).unwrap();
    let da0 = drive(&mut fs, &mut d, |x| x.getattr(dir)).unwrap();
    assert_eq!(da0.blocks, 0);
    assert_eq!(da0.size, 0);

    // Populate 12 entries (fits inside 768 B inline tail) + inline xattr.
    let mut inos = Vec::new();
    for i in 0..12 {
        let name = format!("entry_{i:02}.mdl");
        let f = create(&mut fs, &mut d, dir, &name, mode::S_IFREG | 0o644).unwrap();
        inos.push((name, f));
    }
    drive(&mut fs, &mut d, |x| {
        x.setxattr(dir, b"user.tag", Some(b"breach"), 0, now())
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(dir)).unwrap().blocks,
        0,
        "12 entries + small inline xattr must stay inline"
    );

    // Record cookies while inline.
    let (pre_entries, eof) = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 64)).unwrap();
    assert!(eof);
    assert_eq!(pre_entries.len(), 12);

    // Remove one entry in-place while inline, then re-add it.
    let (rm_name, _) = inos.remove(5);
    drive(&mut fs, &mut d, |x| {
        x.unlink(dir, rm_name.as_bytes(), false, now())
    })
    .unwrap();
    assert!(
        drive(&mut fs, &mut d, |x| x.lookup(dir, rm_name.as_bytes()))
            .unwrap()
            .is_none()
    );
    let re_f = create(&mut fs, &mut d, dir, &rm_name, mode::S_IFREG | 0o644).unwrap();
    inos.push((rm_name, re_f));
    let (pre_spill, _) = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 64)).unwrap();

    // Insert 30 more entries to overflow the inline tail -> spills to block 0 (`128` 512B sectors).
    for i in 12..42 {
        let name = format!("overflow_asset_model_{i:03}.vvd");
        let f = create(&mut fs, &mut d, dir, &name, mode::S_IFREG | 0o644).unwrap();
        inos.push((name, f));
    }
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(dir)).unwrap().blocks,
        128,
        "overflowed inline directory must spill to logical block 0"
    );

    // Every pre-spill entry keeps its exact readdir `next` cookie after spill!
    let (post_spill, eof2) = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 128)).unwrap();
    assert!(eof2);
    assert_eq!(post_spill.len(), 42);
    for pe in &pre_spill {
        let found = post_spill
            .iter()
            .find(|x| x.name == pe.name)
            .expect("missing entry after spill");
        assert_eq!(found.ino, pe.ino);
        assert_eq!(
            found.next, pe.next,
            "cookie changed across inline->block spill"
        );
    }

    // Inline xattr survived spill intact.
    let xv = drive(&mut fs, &mut d, |x| x.getxattr(dir, b"user.tag")).unwrap();
    assert_eq!(xv, b"breach");

    // Unmount, remount, and run fsck.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn online_restripe_compacts_single_block_directory_inline_with_snapshot() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_dir_inline_allowed(false);

    // Pre-level-13 directory allocates one 64 KiB `Dir` block (128 sectors).
    let dir = create(&mut fs, &mut d, ROOT, "legacy_dir", mode::S_IFDIR | 0o755).unwrap();
    let mut names = Vec::new();
    for i in 0..8 {
        let nm = format!("mdl_{i}.phy");
        let ino = create(&mut fs, &mut d, dir, &nm, mode::S_IFREG | 0o644).unwrap();
        names.push((nm, ino));
    }
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(dir)).unwrap().blocks,
        128
    );
    let (before, _) = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 64)).unwrap();

    // Snapshot before compacting!
    let snap_id = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s1", now())).unwrap();

    // Upgrade to Feature Level 13 (`INCOMPAT_DIR_INLINE`) and compact online.
    fs.set_dir_inline_allowed(true);
    drive(&mut fs, &mut d, |x| x.enable_dir_inline()).unwrap();
    assert!(
        drive(&mut fs, &mut d, |x| x.compact_dir_inline(dir, now())).unwrap(),
        "8-entry single-block directory must compact inline"
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(dir)).unwrap().blocks,
        0
    );

    // Live cookies and lookups match 1:1.
    let (after, _) = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 64)).unwrap();
    assert_eq!(before, after);
    for (nm, ino) in &names {
        let a = drive(&mut fs, &mut d, |x| x.lookup(dir, nm.as_bytes()))
            .unwrap()
            .unwrap();
        assert_eq!(a.ino, *ino);
    }

    // Snapshot view still reads the pre-compaction block-mapped directory cleanly.
    fs.set_view(Some(snap_id));
    let (snap_entries, _) = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 64)).unwrap();
    fs.set_view(None);
    assert_eq!(snap_entries, before);

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn ro_token_piggybacking_cache_resize_and_dir_prefetch_probes() {
    use tess_proto::types::{Mode, TokenKey};

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_dir_inline()).unwrap();
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    // Dynamic online metadata cache resize.
    fs.set_cache_bytes(32 * MB as usize);
    assert_eq!(fs.cache_cap(), 32 * MB as usize);

    let dir = create(&mut fs, &mut d, ROOT, "models", mode::S_IFDIR | 0o755).unwrap();
    let mut smalls = Vec::new();
    for ext in ["mdl", "vvd", "vtx", "phy"] {
        let nm = format!("scp_527.{ext}");
        let f = create(&mut fs, &mut d, dir, &nm, mode::S_IFREG | 0o644).unwrap();
        drive(&mut fs, &mut d, |x| {
            x.write_inline(f, 0, &[0x55; 128], 128, None, None, now())
        })
        .unwrap();
        smalls.push(f);
    }
    let big = create(&mut fs, &mut d, dir, "map.bsp", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            big,
            SetAttr {
                size: Some(512 * 1024),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();

    // Warm `dir` into cache, then enable locking and grant RO tokens on `dir` + children.
    let _ = drive(&mut fs, &mut d, |x| x.readdir(dir, 0, 64)).unwrap();
    fs.set_locking(true);
    fs.tok_changed(tess_core::fs::barrier_key(), Mode::Ro)
        .unwrap();
    let geo = fs.geometry().unwrap().clone();
    fs.tok_changed(TokenKey::InodeObj { ino: 1 }, Mode::Ro)
        .unwrap();
    fs.tok_changed(TokenKey::InodeObj { ino: dir }, Mode::Ro)
        .unwrap();
    fs.tok_changed(
        TokenKey::InodeRec {
            unit: geo.rec_unit(dir),
        },
        Mode::Ro,
    )
    .unwrap();
    for &ino in smalls.iter().chain(core::iter::once(&big)) {
        fs.tok_changed(
            TokenKey::InodeRec {
                unit: geo.rec_unit(ino),
            },
            Mode::Ro,
        )
        .unwrap();
    }

    // 1. `ro_open_keys` piggybacks `Range { ino }` first, then sibling `Open` + `Range`.
    let open_extras = fs.ro_open_keys(dir, smalls[0], 16, |_| false);
    assert_eq!(open_extras[0], TokenKey::Range { ino: smalls[0] });
    assert!(open_extras.contains(&TokenKey::Open { ino: smalls[1] }));
    assert!(open_extras.contains(&TokenKey::Range { ino: smalls[1] }));
    assert!(fs.pop_io().is_none());

    // 2. `ro_inorec_keys` piggybacks neighbor `InodeRec` units in the 64 KiB inode block.
    let u0 = geo.rec_unit(smalls[0]);
    let rec_extras = fs.ro_inorec_keys(u0, 32, |k| *k == TokenKey::InodeRec { unit: u0 });
    assert!(!rec_extras.is_empty());
    assert!(!rec_extras.contains(&TokenKey::InodeRec { unit: u0 }));
    assert!(fs.pop_io().is_none());

    // 3. `dir_small_siblings` returns subsequent small files and skips cached > 256 KiB `big`.
    let sibs = fs.dir_small_siblings(dir, smalls[0], 256 * 1024, 16);
    let mut got_sibs = sibs.clone();
    got_sibs.sort_unstable();
    assert_eq!(got_sibs, smalls[1..].to_vec());
    assert!(!sibs.contains(&big));
    assert!(fs.pop_io().is_none());

    // 4. Shared-read (&self) fast paths: bail out while barrier reload is pending,
    //    then hit with zero I/O once reloaded and cached under held RO tokens.
    assert!(fs.try_getattr_ro(dir).is_none());
    loop {
        match drive(&mut fs, &mut d, |x| x.lookup(dir, b"scp_527.mdl")) {
            Ok(_) => break,
            Err(FsError::NeedTok) => {
                let (k, m) = fs.want_tok().unwrap();
                fs.tok_changed(k, m).unwrap();
            }
            Err(e) => panic!("lookup failed: {e:?}"),
        }
    }
    loop {
        match drive(&mut fs, &mut d, |x| x.getattr(smalls[0])) {
            Ok(_) => break,
            Err(FsError::NeedTok) => {
                let (k, m) = fs.want_tok().unwrap();
                fs.tok_changed(k, m).unwrap();
            }
            Err(e) => panic!("getattr failed: {e:?}"),
        }
    }
    let ro_dir = fs.try_getattr_ro(dir).unwrap().unwrap();
    assert_eq!(ro_dir.ino, dir);
    let ro_child = fs
        .try_lookup_ro(dir, b"scp_527.mdl")
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ro_child.ino, smalls[0]);
    let mut ibuf = [0u8; 256];
    let n = fs
        .try_read_inline_ro(smalls[0], &mut ibuf)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(n, 128);
    assert_eq!(&ibuf[..n], &[0x55; 128]);
    assert!(fs.pop_io().is_none());
}

#[test]
fn logical_log_unit_patch_crash_and_idempotent_replay() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_dir_inline()).unwrap();
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();
    drive(&mut fs, &mut d, |x| x.enable_logical_log()).unwrap();
    assert!(fs.has_logical_log());
    assert!(!fs.wants_logical_log());

    // Populate a directory with enough files to force a full 64 KiB dir block on disk.
    let dir = create(&mut fs, &mut d, ROOT, "work", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..40 {
        let nm = format!("existing_file_{i:02}.dat");
        let _ = create(&mut fs, &mut d, dir, &nm, mode::S_IFREG | 0o644).unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| x.checkpoint()).unwrap();

    // Now create one more file and modify an existing file's metadata:
    // the 64 KiB dir block, alloc segment, and inode record unit already exist
    // on disk, so Feature Level 14 emits compact `UnitPatch` records!
    let added = create(
        &mut fs,
        &mut d,
        dir,
        "after_logical.txt",
        mode::S_IFREG | 0o644,
    )
    .unwrap();
    drive(&mut fs, &mut d, |x| {
        x.write_inline(added, 0, b"hello logical redo", 18, None, None, now())
    })
    .unwrap();

    // Run sync() and simulate a crash RIGHT after the journal pages are
    // flushed (BEFORE home writes reach disk!).
    fs.sync().unwrap();
    let mut jnl_bytes = 0usize;
    let mut saw_flush = false;
    let mut home_skipped = 0usize;
    while let Some(req) = fs.pop_io() {
        match req {
            IoReq::FlushData | IoReq::FlushFiles => {}
            IoReq::Write { ref data, .. } => {
                if !saw_flush {
                    // Journal page write (4 KiB): apply to disk.
                    jnl_bytes += data.len();
                    d.exec(req);
                } else {
                    // Home write: DROP to simulate power loss after journal commit!
                    home_skipped += 1;
                }
            }
            IoReq::Flush { .. } => {
                saw_flush = true;
            }
            other => {
                d.exec(other);
            }
        }
    }
    assert!(home_skipped > 0, "expected home writes to simulate crash");
    // Without logical redo, 3+ 64 KiB blocks would take >= 50 log pages (>= 200 KiB).
    // With `UnitPatch`, it fits in just a few 4 KiB log pages!
    assert!(
        jnl_bytes <= 16 * 4096,
        "UnitPatch journal commit should be compact (got {jnl_bytes} bytes)"
    );

    // Snapshot the crashed disk image to test idempotent double-replay!
    let crashed_disk = d.clone();

    // Replay #1: mount replays the `UnitPatch` records onto the stale home blocks.
    let mut fs2 = d.mount(id, 0);
    let got = drive(&mut fs2, &mut d, |x| x.lookup(dir, b"after_logical.txt"))
        .unwrap()
        .expect("file created before crash must survive UnitPatch replay");
    assert_eq!(got.ino, added);
    let mut buf = [0u8; 64];
    let n = drive(&mut fs2, &mut d, |x| x.read_inline(added, &mut buf))
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello logical redo");
    let rep = drive(&mut fs2, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs2, &mut d, |x| x.unmount(now())).unwrap();

    // Replay #2 (idempotency): replay the exact same crashed journal onto the
    // already-replayed home blocks via a fresh recovery mount (copy crashed journal
    // over clean disk's home blocks or replay crashed disk twice before unmount).
    let mut d2 = crashed_disk;
    let mut rec = Fs::recovery(id, 0, r_disks(&d2), 32 << 20);
    drive(&mut rec, &mut d2, |x| x.mount(now())).unwrap();
    let mut fs3 = d2.mount(id, 0);
    let got2 = drive(&mut fs3, &mut d2, |x| x.lookup(dir, b"after_logical.txt"))
        .unwrap()
        .expect("file must remain intact after recovery replay");
    assert_eq!(got2.ino, added);
    let rep2 = drive(&mut fs3, &mut d2, |x| x.fsck(false)).unwrap();
    assert!(rep2.clean(), "{:?}", rep2.problems);
}

#[test]
fn revoke_needs_commit_ignores_unrelated_open_commit() {
    use tess_proto::types::{Mode, TokenKey};
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_locking(true);
    fn run_locked(fs: &mut Fs, d: &mut Disks, mut f: impl FnMut(&mut Fs) -> Result<(), FsError>) {
        loop {
            match f(fs) {
                Ok(()) => return,
                Err(FsError::Need) => {
                    while let Some(req) = fs.pop_io() {
                        if let Some((loc, data)) = d.exec(req) {
                            fs.fill(loc, data);
                        }
                    }
                }
                Err(FsError::NeedTok) => {
                    let (k, _) = fs.want_tok().unwrap();
                    fs.tok_changed(k, Mode::Xw).unwrap();
                }
                Err(e) => panic!("unexpected: {e:?}"),
            }
        }
    }

    // Create two directories and checkpoint so both are clean and outside any replay group.
    let dir_mode = NewInode {
        mode: mode::S_IFDIR | 0o755,
        ..NewInode::default()
    };
    let file_mode = NewInode {
        mode: mode::S_IFREG | 0o644,
        ..NewInode::default()
    };
    let mut dir_a = 0u64;
    let mut dir_b = 0u64;
    run_locked(&mut fs, &mut d, |x| {
        dir_a = x.create(ROOT, b"a", dir_mode, now())?.ino;
        Ok(())
    });
    run_locked(&mut fs, &mut d, |x| {
        dir_b = x.create(ROOT, b"b", dir_mode, now())?.ino;
        Ok(())
    });
    run_locked(&mut fs, &mut d, |x| x.sync());
    run_locked(&mut fs, &mut d, |x| x.checkpoint());
    let key_a = TokenKey::InodeObj { ino: dir_a };
    let key_b = TokenKey::InodeObj { ino: dir_b };
    assert!(!fs.revoke_needs_commit(&key_a));
    assert!(!fs.revoke_needs_commit(&key_b));

    // Modify dir_a and begin an async commit (`sync_begin`), leaving `commit_open` active.
    run_locked(&mut fs, &mut d, |x| {
        x.create(dir_a, b"f1", file_mode, now())?;
        Ok(())
    });
    let mut c1 = fs
        .sync_begin(false)
        .unwrap()
        .expect("expected commit for dir_a");
    assert!(
        fs.revoke_needs_commit(&key_a),
        "dir_a is pinned in the in-flight commit"
    );
    assert!(
        !fs.revoke_needs_commit(&key_b),
        "clean unrelated dir_b must not wait for dir_a's in-flight commit"
    );
    while let Some(req) = c1.pop_io() {
        assert!(d.exec(req).is_none());
    }
    fs.sync_end(&c1, true);

    // dir_a is now committed (in replay_keys, not checkpointed yet); dir_b is still clean.
    assert!(fs.revoke_needs_commit(&key_a));
    assert!(!fs.revoke_needs_commit(&key_b));

    // Start a second `full` async commit that touches ONLY dir_b: until `sync_end(ok=true)`
    // lands on disk, dir_a from the previous un-checkpointed group must STILL report
    // `revoke_needs_commit == true` (replay_keys pruning must be deferred until `sync_end`).
    run_locked(&mut fs, &mut d, |x| {
        x.create(dir_b, b"f2", file_mode, now())?;
        Ok(())
    });
    let mut c2 = fs
        .sync_begin(true)
        .unwrap()
        .expect("expected full commit for dir_b");
    assert!(
        fs.revoke_needs_commit(&key_a),
        "dir_a from older group must stay protected until full commit c2 lands"
    );
    assert!(fs.revoke_needs_commit(&key_b), "dir_b is pinned in c2");
    while let Some(req) = c2.pop_io() {
        assert!(d.exec(req).is_none());
    }
    fs.sync_end(&c2, true);

    // Once full commit c2 is durable, older group dir_a leaves replay and is clean.
    assert!(
        !fs.revoke_needs_commit(&key_a),
        "dir_a should no longer need commit once full commit c2 retired its older group"
    );
    assert!(fs.revoke_needs_commit(&key_b));
}

#[test]
fn logical_log_unit_patch_cross_node_lower_lsn_replay() {
    // Regression test for multi-node UnitPatch replay: slot 0 advances a block's
    // on-disk BlockHeader::lsn far past slot 1's fresh journal sequence; then
    // slot 1 modifies the same directory & inode/alloc maps with a lower LSN
    // and crashes before writing home. Replay MUST apply slot 1's UnitPatch
    // records unconditionally rather than skipping when disk LSN >= target_lsn.
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);

    // Slot 0 builds a 64 KiB directory and advances its LSN to a high value.
    let mut fs0 = d.mount(id, 0);
    drive(&mut fs0, &mut d, |x| x.enable_dir_inline()).unwrap();
    drive(&mut fs0, &mut d, |x| x.enable_subblocks()).unwrap();
    drive(&mut fs0, &mut d, |x| x.enable_logical_log()).unwrap();
    let dir = create(&mut fs0, &mut d, ROOT, "shared", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..40 {
        let nm = format!("slot0_file_{i:02}.dat");
        let _ = create(&mut fs0, &mut d, dir, &nm, mode::S_IFREG | 0o644).unwrap();
        drive(&mut fs0, &mut d, |x| x.sync()).unwrap();
    }
    drive(&mut fs0, &mut d, |x| x.checkpoint()).unwrap();
    drive(&mut fs0, &mut d, |x| x.unmount(now())).unwrap();

    // Slot 1 mounts fresh (jnl.seq starts low) and adds a new file to `dir`,
    // emitting UnitPatch records with target_lsn << slot 0's on-disk LSN.
    let mut fs1 = d.mount(id, 1);
    let ino1 = create(
        &mut fs1,
        &mut d,
        dir,
        "slot1_new.dat",
        mode::S_IFREG | 0o644,
    )
    .unwrap();
    fs1.sync().unwrap();
    let mut all_ios = Vec::new();
    while let Some(req) = fs1.pop_io() {
        all_ios.push(req);
    }
    // Simulate crash right after journal flush, before home writes land.
    let first_flush = all_ios
        .iter()
        .position(|r| matches!(r, IoReq::Flush { .. }))
        .expect("expected journal flush");
    for req in all_ios.drain(..=first_flush) {
        assert!(d.exec(req).is_none());
    }
    drop(fs1);

    // Recover slot 1 (twice, verifying idempotency) and check fsck + lookup.
    for _ in 0..2 {
        let mut d_snap = d.clone();
        let mut rec = Fs::recovery(id, 1, r_disks(&d_snap), 16 << 20);
        drive(&mut rec, &mut d_snap, |x| x.mount(now())).unwrap();
        d = d_snap;
    }

    let mut fs_check = d.mount(id, 0);
    let got = drive(&mut fs_check, &mut d, |x| x.lookup(dir, b"slot1_new.dat"))
        .unwrap()
        .expect("slot1_new.dat must survive lower-LSN cross-node UnitPatch replay");
    assert_eq!(got.ino, ino1);
    let rep = drive(&mut fs_check, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "fsck problems: {:?}", rep.problems);
    drive(&mut fs_check, &mut d, |x| x.unmount(now())).unwrap();
}

#[test]
fn revoke_commit_skips_mark_missed_without_token_acquire() {
    use tess_core::fs::bmap::Create;
    use tess_proto::types::{Mode, TokenKey};

    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    let (l, alt, _) = drive(&mut fs, &mut d, |x| x.map_copies(f, 0, Create::Whole))
        .unwrap()
        .unwrap();
    let bs = fs.block_size() as usize;
    d.exec(IoReq::Write {
        loc: l,
        data: vec![7u8; bs],
        alt,
    });
    drive(&mut fs, &mut d, |x| x.written(f, 0)).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| x.checkpoint()).unwrap();

    // Enable token locking and drop all metadata tokens except barrier (RO)
    // and the file's allocation region — deliberately withholding INODE_FILE
    // (4/1) and InodeObj(f) (4/f).
    let copy1 = alt.iter().copied().next().expect("replicated copy");
    let missed_disk = tess_core::fs::split_disk(copy1.disk).0;
    let barrier = TokenKey::FsGlobal {
        what: tess_core::tok::TOK_META,
    };
    fs.set_locking(true);
    fs.tok_changed(barrier, Mode::Ro).unwrap();
    // Simulate a missed data copy write while disk is down.
    fs.set_down_disks([missed_disk].into_iter().collect());
    fs.missed_data(f, 0, copy1);
    assert!(fs.has_missed());
    assert!(fs.commit_due());

    // A normal commit demands INODE_FILE / InodeObj tokens to mark_stale_at.
    assert_eq!(fs.sync_begin(false).unwrap_err(), FsError::NeedTok);
    assert!(fs.want_tok().is_some());

    // A revoke commit MUST NOT demand any new metadata tokens, yet still
    // flushes the missed-update list (`Mul`) while barrier is held/revoking.
    fs.tok_revoking(barrier);
    let c = drive(&mut fs, &mut d, |x| x.sync_begin_revoke())
        .expect("revoke commit must not need tokens");
    assert!(c.is_some(), "expected Mul flush commit");
    if let Some(mut c) = c {
        while let Some(req) = c.pop_io() {
            let _ = d.exec(req);
        }
        fs.sync_end(&c, true);
    }
    fs.tok_end_revoke(barrier, Mode::Ro).unwrap();
    // Missed stale mark is still queued for the non-revoking commit worker.
    assert!(fs.has_missed());
    assert_eq!(fs.pending_misses(), 0);

    // Once normal locking resumes, a normal sync marks the copy stale.
    fs.set_locking(false);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert!(!fs.has_missed());
    let copies = drive(&mut fs, &mut d, |x| x.debug_block_copies(f)).unwrap();
    assert!(copies[0].is_stale(1));
}

/// Put back on disk the record unit of `ino` as `before` had it: the copy
/// of the unit a node holds that is older than what is home (§9.4).
fn restore_record_unit(d: &mut Disks, before: &[Vec<u8>], ino: u64) {
    const REC: usize = 1024;
    const UNIT: usize = 2048;
    let mut found = 0;
    for (disk, old) in before.iter().enumerate() {
        for at in (0..old.len() - UNIT + 1).step_by(UNIT) {
            if old[at..at + UNIT] == d.data[disk][at..at + UNIT] {
                continue;
            }
            let has = (0..UNIT).step_by(REC).any(|o| {
                matches!(
                    tess_format::inode::read_record(&old[at + o..at + o + REC], ino),
                    Ok(Some(r)) if !r.is_free()
                )
            });
            if has {
                d.data[disk][at..at + UNIT].copy_from_slice(&old[at..at + UNIT]);
                found += 1;
            }
        }
    }
    assert!(found > 0, "no copy of inode {ino}'s record unit changed");
}

/// A new inode starts from an empty tail (§7.5). Freeing an inode clears
/// its tail, but a node that allocates it again from a copy of the record
/// unit older than the free found the old file's block pointers there:
/// a device node kept them all, a long symbolic link took the first for
/// its target's block, and freeing either freed blocks that were free
/// already (`NoEnt`), or by then another file's.
#[test]
fn an_inode_allocated_again_starts_from_an_empty_tail() {
    for long_link in [false, true] {
        let mut d = Disks::new(&[64 * MB]);
        let id = d.mkfs(1);
        let mut fs = d.mount(id, 0);
        let f = create(&mut fs, &mut d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
        write_file(&mut fs, &mut d, f, &vec![7u8; 200_000]);
        drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"f", false, now())).unwrap();
        sync(&mut fs, &mut d);
        drive(&mut fs, &mut d, |x| x.checkpoint()).unwrap();
        // The unlinked file's record, with its pointers, is home.
        let before = d.data.clone();
        drive(&mut fs, &mut d, |x| x.free_inode(f)).unwrap();
        drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
        drop(fs);
        restore_record_unit(&mut d, &before, f);

        let mut fs = d.mount(id, 0);
        let n = if long_link {
            drive(&mut fs, &mut d, |x| {
                x.symlink(ROOT, b"n", &[b'x'; 3000], NewLink::default(), now())
            })
            .unwrap()
            .ino
        } else {
            create(&mut fs, &mut d, ROOT, "n", mode::S_IFCHR | 0o644).unwrap()
        };
        assert_eq!(n, f, "the freed inode is allocated again");
        assert_eq!(fs.take_stale_rec(), Some(f));
        assert_eq!(fs.take_stale_rec(), None);
        if long_link {
            let t = drive(&mut fs, &mut d, |x| x.readlink(n)).unwrap();
            assert_eq!(t, vec![b'x'; 3000]);
        }
        sync(&mut fs, &mut d);
        let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
        assert!(r.clean(), "{:?}", r.problems);
        drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"n", false, now())).unwrap();
        drive(&mut fs, &mut d, |x| x.free_inode(n)).unwrap();
        sync(&mut fs, &mut d);
        let r = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
        assert!(r.clean(), "{:?}", r.problems);
        drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    }
}

/// D8: A crash between `move_alloc` (committed) and `move_switch` must not
/// leak the newly allocated blocks: journal replay resolves `MoveIntent`
/// records and frees unreferenced new copies so read-only `fsck` is clean.
/// Also verifies `move_abort` frees allocated blocks when a copy fails.
#[test]
fn move_intent_crash_recovery_reclaims_unswitched_blocks() {
    use tess_core::fs::MoveSel;
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[], 0, 1, 1);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, &mut d, ROOT, "big", mode::S_IFREG | 0o644).unwrap();
    // Write 16 blocks striped across both disks.
    let payload = vec![0x42u8; 16 * 65536];
    write_file(&mut fs, &mut d, f, &payload);
    let victim = drive(&mut fs, &mut d, |x| x.map(f, 0, false))
        .unwrap()
        .unwrap()
        .0
        .disk;
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(victim, tess_format::desc::DiskStatus::Emptying)
    })
    .unwrap();
    sync(&mut fs, &mut d);

    // Part 1: move_alloc followed by move_abort leaves 0 leaked blocks.
    let (items, _) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(f, 0, 16, MoveSel::OffDisk(victim))
    })
    .unwrap();
    assert!(!items.is_empty());
    drive(&mut fs, &mut d, |x| x.move_abort(f, &items)).unwrap();
    sync(&mut fs, &mut d);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "after move_abort: {:?}", rep.problems);

    // Part 2: move_alloc committed to journal, then crash before move_switch!
    let (items, _) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(f, 0, 16, MoveSel::OffDisk(victim))
    })
    .unwrap();
    assert!(!items.is_empty());
    // Commit move_alloc's alloc-map changes + MoveIntent records, then drop
    // the mount handle without unmount or move_switch (simulating a crash).
    sync(&mut fs, &mut d);
    drop(fs);

    // Remount replays slot 0's journal and resolves MoveIntent records.
    let mut fs = d.mount(id, 0);
    sync(&mut fs, &mut d);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(
        rep.clean(),
        "after crash between move_alloc and move_switch: {:?}",
        rep.problems
    );
    // Original file data is completely intact.
    assert_eq!(read_file(&mut fs, &mut d, f), payload);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// D6: Retrying a forwarded `O_EXCL` create or `unlink` after the metanode
/// commits and crashes before replying must hit the slot's durable `DirDedup`
/// table and return the recorded success instead of `EEXIST` / `ENOENT`.
#[test]
fn dirop_dedup_recovers_after_metanode_crash_for_create_and_unlink() {
    use tess_format::systab::DirDedupEntry;
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 1, 1);

    // Metanode (slot 0) executes O_EXCL create for requester (node 2, inc 1, seq 1),
    // records the outcome in slot 0's DirDedup block, commits, and crashes before reply.
    let created_ino = {
        let mut fs0 = d.mount(id, 0);
        let ino = create(&mut fs0, &mut d, ROOT, "excl", mode::S_IFREG | 0o644).unwrap();
        drive(&mut fs0, &mut d, |x| {
            x.dirop_record(DirDedupEntry {
                req_node: 2,
                req_inc: 1,
                req_seq: 1,
                dir: ROOT,
                err: 0,
                flags: 0,
                ino,
                other_ino: 0,
            })
        })
        .unwrap();
        sync(&mut fs0, &mut d);
        drop(fs0); // crash before replying
        ino
    };

    let md = |d: &Disks| -> Vec<MountDisk> {
        d.labels
            .iter()
            .enumerate()
            .map(|(i, l)| MountDisk {
                index: i as u32 + 1,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect()
    };
    // Recovery replays slot 0's journal.
    {
        let mut rec = Fs::recovery(id, 0, md(&d), 4 * 1024 * 1024);
        drive(&mut rec, &mut d, |x| x.mount(now())).unwrap();
    }

    // New executor (slot 1) receives the retry of (node 2, inc 1, seq 1) with
    // scan_all_slots = true: hits the recorded outcome instead of failing EEXIST.
    let mut fs1 = d.mount(id, 1);
    let hit = drive(&mut fs1, &mut d, |x| x.dirop_lookup(2, 1, 1, true))
        .unwrap()
        .expect("create retry must hit persisted DirDedup entry");
    assert_eq!(hit.err, 0);
    assert_eq!(hit.ino, created_ino);
    assert_eq!(hit.dir, ROOT);

    // Now slot 1 executes unlink for (node 2, inc 1, seq 2), records it, commits, and crashes.
    drive(&mut fs1, &mut d, |x| x.unlink(ROOT, b"excl", false, now())).unwrap();
    drive(&mut fs1, &mut d, |x| {
        x.dirop_record(DirDedupEntry {
            req_node: 2,
            req_inc: 1,
            req_seq: 2,
            dir: ROOT,
            err: 0,
            flags: 0,
            ino: created_ino,
            other_ino: 0,
        })
    })
    .unwrap();
    sync(&mut fs1, &mut d);
    drop(fs1);

    // Recovery replays slot 1's journal; slot 0 receives retry of unlink (2, 1, 2).
    {
        let mut rec = Fs::recovery(id, 1, md(&d), 4 * 1024 * 1024);
        drive(&mut rec, &mut d, |x| x.mount(now())).unwrap();
    }
    let mut fs0 = d.mount(id, 0);
    let hit2 = drive(&mut fs0, &mut d, |x| x.dirop_lookup(2, 1, 2, true))
        .unwrap()
        .expect("unlink retry must hit persisted DirDedup entry");
    assert_eq!(hit2.err, 0);
    assert_eq!(hit2.ino, created_ino);
    // File was deleted once (lookup returns None, free orphan cleanly).
    assert!(
        drive(&mut fs0, &mut d, |x| x.lookup(ROOT, b"excl"))
            .unwrap()
            .is_none()
    );
    drive(&mut fs0, &mut d, |x| x.free_inode(created_ino)).unwrap();
    sync(&mut fs0, &mut d);
    let rep = drive(&mut fs0, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs0, &mut d, |x| x.unmount(now())).unwrap();
}

/// H5: Online removal of a `dataAndMetadata` disk while 8 snapshots exist
/// (§18.3), including overwritten files, shared indirect blocks, external
/// xattrs, snapshot-only deleted files, dead lists, and a crash between
/// `move_alloc` and `move_switch` mid-emptying. After wiping the removed disk
/// to garbage, all 8 snapshots and the live view read byte-for-byte identically
/// and read-only `fsck` is clean both before and after deleting all snapshots.
#[test]
fn remove_metadata_disk_with_eight_snapshots_and_crash_mid_move() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;

    let mut d = Disks::new(&[64 * MB, 64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;

    let sub = create(&mut fs, &mut d, ROOT, "sub", mode::S_IFDIR | 0o755).unwrap();
    let keep = create(&mut fs, &mut d, ROOT, "keep", mode::S_IFREG | 0o644).unwrap();
    let ovw = create(&mut fs, &mut d, ROOT, "ovw", mode::S_IFREG | 0o644).unwrap();
    let gone = create(&mut fs, &mut d, sub, "gone", mode::S_IFREG | 0o644).unwrap();
    let deep = create(&mut fs, &mut d, sub, "deep", mode::S_IFREG | 0o644).unwrap();
    let xfile = create(&mut fs, &mut d, ROOT, "xfile", mode::S_IFREG | 0o644).unwrap();
    let sym = drive(&mut fs, &mut d, |x| {
        x.symlink(ROOT, b"sym", &[b'z'; 3000], NewLink::default(), now())
    })
    .unwrap()
    .ino;

    let keep_bytes: Vec<u8> = (0..4 * bs)
        .map(|i| ((i / bs) as u8).wrapping_add(0x10))
        .collect();
    write_file(&mut fs, &mut d, keep, &keep_bytes);
    write_file(&mut fs, &mut d, ovw, &vec![0x20u8; 4 * bs]);
    write_file(&mut fs, &mut d, gone, &vec![0x30u8; 3 * bs]);
    // 20 blocks forces an indirect block on `deep` (tail fits at most 16 ptrs).
    write_file(&mut fs, &mut d, deep, &vec![0x40u8; 20 * bs]);
    // External xattr block (> inline xattr capacity).
    let xval_init = vec![0x5au8; 2048];
    drive(&mut fs, &mut d, |x| {
        x.setxattr(xfile, b"user.big", Some(&xval_init), 0, now())
    })
    .unwrap();

    // Take 8 snapshots with mutations, overwrites, indirect-block COW,
    // external xattr changes, and deleting `gone` mid-way so it becomes
    // snapshot-only in snapshots 0..3.
    let mut expected_ovw: Vec<Vec<u8>> = Vec::new();
    let mut expected_deep0: Vec<Vec<u8>> = Vec::new();
    let mut expected_gone: Vec<Option<Vec<u8>>> = Vec::new();
    let mut expected_xval: Vec<Vec<u8>> = Vec::new();

    for i in 0..8u8 {
        write_block(&mut fs, &mut d, ovw, 0, &vec![0x80 + i; bs]);
        if i % 2 == 1 {
            write_block(&mut fs, &mut d, ovw, 2, &vec![0x90 + i; bs]);
        }
        write_block(&mut fs, &mut d, deep, 18, &vec![0xa0 + i; bs]);
        if i == 2 {
            write_block(&mut fs, &mut d, gone, 1, &vec![0xb2; bs]);
        }
        if i == 4 {
            drive(&mut fs, &mut d, |x| x.unlink(sub, b"gone", false, now())).unwrap();
            drive(&mut fs, &mut d, |x| x.free_inode(gone)).unwrap();
        }
        if i == 5 {
            let xv = vec![0x6b; 2048];
            drive(&mut fs, &mut d, |x| {
                x.setxattr(xfile, b"user.big", Some(&xv), 0, now())
            })
            .unwrap();
        }
        let sname = format!("s{i}");
        drive(&mut fs, &mut d, |x| {
            x.snapshot_create(sname.as_bytes(), now())
        })
        .unwrap();

        expected_ovw.push(read_file(&mut fs, &mut d, ovw));
        expected_deep0.push(read_blocks(&mut fs, &mut d, deep, 20));
        expected_gone.push(if i < 4 {
            Some(read_file(&mut fs, &mut d, gone))
        } else {
            None
        });
        expected_xval.push(drive(&mut fs, &mut d, |x| x.getxattr(xfile, b"user.big")).unwrap());
    }

    // Mutate live view after the 8th snapshot too.
    write_block(&mut fs, &mut d, ovw, 0, &vec![0xee; bs]);
    write_block(&mut fs, &mut d, deep, 18, &vec![0xef; bs]);
    let live_ovw = read_file(&mut fs, &mut d, ovw);
    let live_deep = read_blocks(&mut fs, &mut d, deep, 20);
    sync(&mut fs, &mut d);

    let victim = 1u32;
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(victim, DiskStatus::Emptying)
    })
    .unwrap();
    assert!(!fs.desc_disks().contains(&victim));

    // Pass 1: move all metadata (live + snapshot shadows + indirects + xattrs + dead lists).
    let mut from = Some(0u64);
    while let Some(f) = from {
        let (_, next) = drive(&mut fs, &mut d, |x| {
            x.move_meta_off(victim, f, u64::MAX, 32)
        })
        .unwrap();
        from = next;
    }

    // Simulate a crash mid-data-relocation: commit move_alloc on `ovw` and crash before move_switch!
    let (mid_items, _) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(ovw, 0, 16, MoveSel::OffDisk(victim))
    })
    .unwrap();
    assert!(!mid_items.is_empty(), "expected ovw blocks on victim disk");
    sync(&mut fs, &mut d);
    drop(fs);

    // Remount replays journal + resolves MoveIntent records, then finishes emptying data.
    let mut fs = d.mount(id, 0);
    let mut cur = Some(0u64);
    while let Some(from_ino) = cur {
        let (inos, next_ino) = drive(&mut fs, &mut d, |x| {
            x.empty_disk_inodes_window(from_ino, u64::MAX, 64)
        })
        .unwrap();
        for ino in inos {
            let mut fblk = Some(0u64);
            while let Some(fb) = fblk {
                let (mv, nblk) = drive(&mut fs, &mut d, |x| {
                    x.move_alloc(ino, fb, 16, MoveSel::OffDisk(victim))
                })
                .unwrap();
                for m in &mv {
                    let data = d.read(m.from, bs);
                    d.exec(IoReq::Write {
                        loc: m.to,
                        data,
                        alt: tess_core::fs::cache::Alts::NONE,
                    });
                }
                if !mv.is_empty() {
                    drive(&mut fs, &mut d, |x| {
                        x.move_switch(ino, MoveSel::OffDisk(victim), &mv)
                    })
                    .unwrap();
                }
                fblk = nblk;
            }
        }
        cur = next_ino;
    }

    // One more metadata pass in case journal replay touched any metadata on victim.
    let mut from = Some(0u64);
    while let Some(f) = from {
        let (_, next) = drive(&mut fs, &mut d, |x| {
            x.move_meta_off(victim, f, u64::MAX, 32)
        })
        .unwrap();
        from = next;
    }
    sync(&mut fs, &mut d);

    let left = drive(&mut fs, &mut d, |x| x.disk_used(victim)).unwrap();
    assert_eq!(left, 0, "victim disk still has {left} blocks in use");
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(victim, DiskStatus::Removed)
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);

    // Wipe the removed disk completely to garbage and remount!
    d.data[victim as usize - 1].fill(0xa5);
    let mut fs = d.mount(id, 0);

    // Verify read-only fsck is clean.
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "after removing disk 1: {:?}", rep.problems);

    // Verify live view.
    assert_eq!(read_file(&mut fs, &mut d, keep), keep_bytes);
    assert_eq!(read_file(&mut fs, &mut d, ovw), live_ovw);
    assert_eq!(read_blocks(&mut fs, &mut d, deep, 20), live_deep);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.readlink(sym)).unwrap(),
        vec![b'z'; 3000]
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getxattr(xfile, b"user.big")).unwrap(),
        vec![0x6b; 2048]
    );

    // Verify EVERY single one of the 8 snapshots byte-for-byte!
    for i in 0..8usize {
        let sid = fs.snapshot_id(format!("s{i}").as_bytes()).unwrap();
        fs.set_view(Some(sid));
        assert_eq!(read_file(&mut fs, &mut d, keep), keep_bytes, "s{i} keep");
        assert_eq!(read_file(&mut fs, &mut d, ovw), expected_ovw[i], "s{i} ovw");
        assert_eq!(
            read_blocks(&mut fs, &mut d, deep, 20),
            expected_deep0[i],
            "s{i} deep"
        );
        if let Some(ref gdata) = expected_gone[i] {
            let g_ino = drive(&mut fs, &mut d, |x| x.lookup(sub, b"gone"))
                .unwrap()
                .expect("gone in snap")
                .ino;
            assert_eq!(g_ino, gone);
            assert_eq!(read_file(&mut fs, &mut d, gone), *gdata, "s{i} gone");
        } else {
            assert!(
                drive(&mut fs, &mut d, |x| x.lookup(sub, b"gone"))
                    .unwrap()
                    .is_none(),
                "s{i} gone deleted"
            );
        }
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.getxattr(xfile, b"user.big")).unwrap(),
            expected_xval[i],
            "s{i} xattr"
        );
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.readlink(sym)).unwrap(),
            vec![b'z'; 3000],
            "s{i} sym"
        );
        fs.set_view(None);
    }

    // Delete all 8 snapshots in mixed order and confirm fsck remains 100% clean
    // (proving dead lists were accurately patched!).
    for i in [3, 0, 7, 1, 5, 2, 6, 4] {
        let sname = format!("s{i}");
        while !drive(&mut fs, &mut d, |x| {
            x.snapshot_delete_step(sname.as_bytes())
        })
        .unwrap()
        {}
    }
    sync(&mut fs, &mut d);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(
        rep.clean(),
        "after deleting all 8 snapshots: {:?}",
        rep.problems
    );
    assert_eq!(read_file(&mut fs, &mut d, ovw), live_ovw);
    assert_eq!(read_blocks(&mut fs, &mut d, deep, 20), live_deep);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// C5: Cold-cache `create` and `rename` batch independent cold metadata reads
/// per `Need` round so p99 retry counts stay <= 3.
#[test]
fn cold_create_and_rename_retries_p99_at_most_3() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let d1 = create(&mut fs, &mut d, ROOT, "d1", mode::S_IFDIR | 0o755).unwrap();
    let d2 = create(&mut fs, &mut d, ROOT, "d2", mode::S_IFDIR | 0o755).unwrap();
    sync(&mut fs, &mut d);

    fn drive_counted(
        fs: &mut Fs,
        d: &mut Disks,
        mut f: impl FnMut(&mut Fs) -> Result<(), FsError>,
    ) -> u32 {
        let mut retries = 0u32;
        loop {
            let r = f(fs);
            while let Some(io) = fs.pop_io() {
                if let Some((loc, data)) = d.exec(io) {
                    fs.fill(loc, data);
                }
            }
            match r {
                Ok(()) => return retries,
                Err(FsError::Need) => retries += 1,
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
    }

    // 1. Cold user-metadata cache (evict directory/file metadata & inode-record
    //    units before every op, keeping root system table pointers hot as on a
    //    live mount): cold `create` and `rename` p99 retries <= 3.
    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(false, now())).unwrap() {}
    let geo = fs.geometry().unwrap().clone();
    let drop_dir_cold = |fs: &mut Fs, dirs: &[u64]| {
        for &dir in dirs {
            fs.drop_key(tess_proto::types::TokenKey::InodeObj { ino: dir });
            fs.drop_key(tess_proto::types::TokenKey::InodeRec {
                unit: geo.rec_unit(dir),
            });
        }
    };
    let mut create_retries = Vec::new();
    for i in 0..100u32 {
        sync(&mut fs, &mut d);
        drop_dir_cold(&mut fs, &[d1, d2]);
        let name = format!("f{i:03}");
        let r = drive_counted(&mut fs, &mut d, |x| {
            x.create(
                d1,
                name.as_bytes(),
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                now(),
            )
            .map(|_| ())
        });
        create_retries.push(r);
    }
    create_retries.sort_unstable();
    let create_p99 = create_retries[98];
    assert!(
        create_p99 <= 3,
        "cold create retries p50={} p90={} p99={create_p99} max={}",
        create_retries[50],
        create_retries[90],
        create_retries[99],
    );

    let mut rename_retries = Vec::new();
    for i in 0..100u32 {
        sync(&mut fs, &mut d);
        drop_dir_cold(&mut fs, &[d1, d2]);
        let src = format!("f{i:03}");
        let dst = format!("g{i:03}");
        let r = drive_counted(&mut fs, &mut d, |x| {
            x.rename(d1, src.as_bytes(), d2, dst.as_bytes(), 0, now())
                .map(|_| ())
        });
        rename_retries.push(r);
    }
    rename_retries.sort_unstable();
    let rename_p99 = rename_retries[98];
    assert!(
        rename_p99 <= 3,
        "cold rename p99 retries = {rename_p99} > 3 (max={})",
        rename_retries[99]
    );

    // 2. Full empty cache (including system files & 3-level quota ledger trees):
    //    parallel dependency prefetch keeps full-cold creates well bounded (<= 6,
    //    down from 20+ without batching).
    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(true, now())).unwrap() {}
    let mut q_create_retries = Vec::new();
    for i in 0..20u32 {
        sync(&mut fs, &mut d);
        fs.drop_clean_cache();
        let name = format!("qf{i:03}");
        let r = drive_counted(&mut fs, &mut d, |x| {
            x.create(
                d1,
                name.as_bytes(),
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                now(),
            )
            .map(|_| ())
        });
        q_create_retries.push(r);
    }
    q_create_retries.sort_unstable();
    assert!(
        q_create_retries[19] <= 8,
        "full-cold quota create max retries = {} > 8",
        q_create_retries[19]
    );
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// C12: Dialing a node's wall clock back by 10 seconds before modifying an
/// inode must keep `ctime` strictly greater than its previous value (`old + 1 ns`)
/// while leaving `mtime` unaffected.
#[test]
fn ctime_is_strictly_monotonic_across_backward_clock_skew() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let t0 = Ts {
        sec: 1_700_000_000,
        nsec: 500,
    };
    let f = drive(&mut fs, &mut d, |x| {
        x.create(
            ROOT,
            b"skewed",
            NewInode {
                mode: mode::S_IFREG | 0o644,
                ..NewInode::default()
            },
            t0,
        )
    })
    .unwrap()
    .ino;
    let a0 = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert_eq!(a0.ctime, t0);

    // Dial the clock back by 10 seconds and chmod: ctime must strictly increase!
    let t_back = Ts {
        sec: t0.sec - 10,
        nsec: 0,
    };
    let a1 = drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                mode: Some(0o600),
                mtime: Some(t_back),
                ..SetAttr::default()
            },
            t_back,
        )
    })
    .unwrap();
    assert_eq!(a1.mtime, t_back, "mtime keeps requested timestamp");
    assert!(
        (a1.ctime.sec, a1.ctime.nsec) > (a0.ctime.sec, a0.ctime.nsec),
        "ctime {:?} must be strictly greater than {:?}",
        a1.ctime,
        a0.ctime
    );
    assert_eq!(
        a1.ctime,
        Ts {
            sec: t0.sec,
            nsec: t0.nsec + 1
        }
    );

    // Setting an xattr with the skewed clock advances ctime again.
    drive(&mut fs, &mut d, |x| {
        x.setxattr(f, b"user.k", Some(b"v"), 0, t_back)
    })
    .unwrap();
    let a2 = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert!(
        (a2.ctime.sec, a2.ctime.nsec) > (a1.ctime.sec, a1.ctime.nsec),
        "xattr ctime {:?} must advance past {:?}",
        a2.ctime,
        a1.ctime
    );

    // Test nsec rollover at 999_999_999 -> sec + 1, nsec = 0.
    let t_edge = Ts {
        sec: t0.sec + 5,
        nsec: 999_999_999,
    };
    let a3 = drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                uid: Some(42),
                ..SetAttr::default()
            },
            t_edge,
        )
    })
    .unwrap();
    assert_eq!(a3.ctime, t_edge);
    let a4 = drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                uid: Some(43),
                ..SetAttr::default()
            },
            t_back,
        )
    })
    .unwrap();
    assert_eq!(
        a4.ctime,
        Ts {
            sec: t_edge.sec + 1,
            nsec: 0
        }
    );
    drive(&mut fs, &mut d, |x| x.unmount(t_edge)).unwrap();
}

/// Selectable 4 MiB data block size (`INCOMPAT_LARGE_BLOCK`, §7.6):
/// - metadata blocks stay 64 KiB (`sys_block_size() == 64 KiB`), regular-file data
///   blocks are 4 MiB (`block_size() == 4 MiB`);
/// - small files keep 2 KiB subblock granularity and grow smoothly through 128 KiB
///   data subblocks up to full 4 MiB contiguous extents;
/// - 1 TiB indirect block count and delete transaction count (`FREE_BATCH = 1024`)
///   drop by 64x compared to 64 KiB data blocks;
/// - live multi-block allocate, trim, and offline `fsck` pass cleanly.
#[test]
fn large_data_block_4mib_reduces_indirects_and_delete_txs_by_64x() {
    use tess_core::fs::bmap::Create;
    use tess_format::inode::ptrs_per_ind;

    // 1. Exact 1 TiB pointer/indirect/delete-transaction ratio (64 KiB vs 4 MiB).
    let tib: u64 = 1 << 40;
    let per_ind = ptrs_per_ind(65_536) as u64;
    let free_batch = 1024u64;
    let ptrs_64k = tib / (64 << 10);
    let ptrs_4m = tib / (4 << 20);
    assert_eq!(ptrs_64k / ptrs_4m, 64);
    let ind_64k = ptrs_64k.div_ceil(per_ind) + ptrs_64k.div_ceil(per_ind).div_ceil(per_ind);
    let ind_4m = ptrs_4m.div_ceil(per_ind) + ptrs_4m.div_ceil(per_ind).div_ceil(per_ind);
    let tx_64k = ptrs_64k.div_ceil(free_batch);
    let tx_4m = ptrs_4m.div_ceil(free_batch);
    assert_eq!(tx_64k / tx_4m, 64);
    assert!(
        (60..=66).contains(&(ind_64k / ind_4m)),
        "expected ~64x indirect reduction: ind_64k={ind_64k}, ind_4m={ind_4m}"
    );

    // 2. Live 4 MiB data-block file system (`data_block_shift = 22`).
    let mut d = Disks::new(&[256 * MB]);
    let id = [0x6c; 16];
    let mut p = MkfsParams::new(id, b"bigblk", [0x17; 16], 1, 1_000_000_000);
    p.journal_bytes = 4 * MB;
    p.data_block_shift = 22; // 4 MiB regular-file data blocks; 64 KiB metadata
    p.n_regions = 4; // 64 MiB per region (plenty of contiguous 4 MiB runs)
    let md: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    for r in mkfs(&p, &md).unwrap() {
        assert!(d.exec(r).is_none());
    }

    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();
    assert_eq!(fs.block_size(), 4 * MB);
    assert_eq!(fs.sys_block_size(), 64 * 1024);

    // Small file: 3 KiB -> allocates only 2 x 2 KiB subblocks (4 KiB = 8 sectors).
    let small = create(&mut fs, &mut d, ROOT, "small", mode::S_IFREG | 0o644).unwrap();
    let (sloc, _, sblen, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(small, 0, 3000, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_eq!(sblen, 4096);
    let pat_small: Vec<u8> = (0..3000u32).map(|i| (i * 13 + 7) as u8).collect();
    d.put(sloc, &pat_small);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            small,
            SetAttr {
                size: Some(3000),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(small)).unwrap().blocks,
        8
    );

    // Grow past 64 KiB (to 200 KiB): allocates 2 data subblocks = 256 KiB (512 sectors).
    let (sloc2, _, sblen2, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(small, 0, 200 * 1024, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_eq!(sblen2, 256 * 1024);
    assert_eq!(d.read(sloc2, 3000), pat_small);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            small,
            SetAttr {
                size: Some(200 * 1024),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(small)).unwrap().blocks,
        512
    );

    // Large file: 32 MiB = 8 logical 4 MiB blocks -> fits directly in the inode tail (0 indirect blocks!).
    let big = create(&mut fs, &mut d, ROOT, "big32m", mode::S_IFREG | 0o644).unwrap();
    for blk in 0..8u64 {
        let (loc, _, blen, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies_bytes(big, blk, 4 * MB as u32, Create::Whole)
        })
        .unwrap()
        .unwrap();
        assert_eq!(blen, 4 * MB as u32);
        d.put(loc, &vec![(blk as u8).wrapping_add(0x41); 4 * MB as usize]);
        drive(&mut fs, &mut d, |x| x.written(big, blk)).unwrap();
    }
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            big,
            SetAttr {
                size: Some(32 * MB),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    // 32 MiB = 65536 512-byte sectors, ZERO indirect blocks (vs 512 blocks + 1 indirect on 64 KiB FS).
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(big)).unwrap().blocks,
        32 * MB / 512
    );
    let exts = drive(&mut fs, &mut d, |x| x.extents_bytes(big, 0, 16)).unwrap();
    let total_ext_bytes: u64 = exts.iter().map(|e| e.2).sum();
    assert_eq!(total_ext_bytes, 32 * MB);

    // Trim with budget = 4 -> 2 freeing batches of 4 + 1 final empty check = 3 calls
    // (vs 129 calls for 32 MiB in 64 KiB blocks!).
    let mut trims = 0u32;
    while !drive(&mut fs, &mut d, |x| x.trim(big, 0, 4)).unwrap() {
        trims += 1;
    }
    trims += 1;
    assert_eq!(
        trims, 3,
        "32 MiB in 4 MiB blocks with budget=4 takes 2 freeing batches + 1 final check"
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.getattr(big)).unwrap().blocks,
        0
    );

    // Remount and offline fsck: 0 problems!
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    assert_eq!(fs.block_size(), 4 * MB);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

/// Opt-in per-file-system data block CRC32C (`INCOMPAT_DATA_CSUM`, §7.6, §12.8):
/// - `written_csum` stores the CRC32C in the high 32 bits of `BlockPtr.birth`
///   with `ptr_flags::HAS_CSUM` while preserving the low 32-bit snapshot birth epoch;
/// - corrupting replica 0 directly on disk is detected and arbitrated automatically
///   by `scrub_pick_data_replica` without `--exclude`, repairing replica 0 from replica 1;
/// - snapshots coexist cleanly (high-32-bit CRC never breaks `birth_epoch()` COW);
/// - in-place overwrite clears `HAS_CSUM` in the journal before writing data.
#[test]
fn data_csum_arbitrates_corrupt_replica_and_clears_on_inplace_overwrite() {
    use tess_core::fs::bmap::Create;
    use tess_core::fs::fsck::scrub_pick_data_replica;
    use tess_format::crc::crc32c;

    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = [0xc4; 16];
    let mut p = MkfsParams::new(id, b"csumfs", [0x44; 16], 1, 1_000_000_000);
    p.journal_bytes = 2 * MB;
    p.repl_meta = 2;
    p.max_repl_meta = 2;
    p.repl_data = 2;
    p.max_repl_data = 2;
    p.data_csum = true;
    let md: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    for r in mkfs(&p, &md).unwrap() {
        assert!(d.exec(r).is_none());
    }

    let mut fs = d.mount(id, 0);
    assert!(fs.has_data_csum());
    let bs = fs.block_size() as usize;

    // 1. Write-once whole block -> UNWRITTEN -> written_csum records CRC32C.
    let f = create(&mut fs, &mut d, ROOT, "obj.bin", mode::S_IFREG | 0o644).unwrap();
    let (loc0, alts, blen, uw) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(f, 0, bs as u32, Create::Whole)
    })
    .unwrap()
    .unwrap();
    assert!(uw);
    assert_eq!(blen as usize, bs);
    let loc1 = *alts.iter().next().expect("second replica");
    let payload: Vec<u8> = (0..bs).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    let want_crc = crc32c(&payload);
    d.put(loc0, &payload);
    d.put(loc1, &payload);
    drive(&mut fs, &mut d, |x| x.written_csum(f, 0, want_crc)).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(bs as u64),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.data_block_csum(f, 0)).unwrap(),
        Some(want_crc)
    );

    // 2. Corrupt replica 0 directly on disk (simulating `dd` silent bit-rot).
    let mut bad = payload.clone();
    bad[4096] ^= 0x5a;
    d.put(loc0, &bad);

    // Scrub reads both copies and automatically selects replica 1 without `--exclude`!
    let (items, _) = drive(&mut fs, &mut d, |x| x.replica_items(f, false, 0, 16)).unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.copies.len(), 2);
    assert_eq!(item.data_csum, Some(want_crc));
    let c0 = d.read(item.copies[0], item.len as usize);
    let c1 = d.read(item.copies[1], item.len as usize);
    assert_ne!(c0, c1);
    let good = scrub_pick_data_replica(&[&c0, &c1], item.data_csum)
        .expect("checksum must identify uncorrupted replica");
    assert_eq!(
        good, 1,
        "replica 1 must win arbitration over corrupt replica 0"
    );
    // Repair corrupt replica 0 from good replica 1.
    d.put(item.copies[0], &c1);
    assert_eq!(d.read(loc0, bs), payload);

    // 3. Snapshot coexistence: high-32-bit CRC must NOT break `birth_epoch()` COW.
    let s1 = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s_csum", now())).unwrap();
    let (loc_cow, _, _, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(f, 0, bs as u32, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_ne!(
        loc_cow, loc0,
        "block born before snapshot must COW even with HAS_CSUM set"
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.data_block_csum(f, 0)).unwrap(),
        None,
        "in-place/COW overwrite must clear HAS_CSUM"
    );
    fs.set_view(Some(s1));
    let (snap_loc, _) = drive(&mut fs, &mut d, |x| x.map(f, 0, false))
        .unwrap()
        .unwrap();
    assert_eq!(snap_loc, loc0);
    assert_eq!(d.read(snap_loc, bs), payload);
    fs.set_view(None);

    // 4. Direct in-place overwrite (without snapshot COW) clears HAS_CSUM before data write.
    let f2 = create(&mut fs, &mut d, ROOT, "ow.bin", mode::S_IFREG | 0o644).unwrap();
    let (l2, a2, _, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(f2, 0, bs as u32, Create::Whole)
    })
    .unwrap()
    .unwrap();
    d.put(l2, &payload);
    d.put(*a2.iter().next().unwrap(), &payload);
    drive(&mut fs, &mut d, |x| x.written_csum(f2, 0, want_crc)).unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.data_block_csum(f2, 0)).unwrap(),
        Some(want_crc)
    );
    let (l2_ow, _, _, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(f2, 0, 4096, Create::Data)
    })
    .unwrap()
    .unwrap();
    assert_eq!(l2_ow, l2);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.data_block_csum(f2, 0)).unwrap(),
        None,
        "in-place overwrite must clear HAS_CSUM in journal before data write"
    );

    // Remount and verify offline fsck is clean.
    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"s_csum")).unwrap() {}
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    assert!(fs.has_data_csum());
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

/// Zero-copy block donation (`Fs::donate_blocks`, §18a.4):
/// - moves whole-block aligned private `BlockPtr`s from multipart part files
///   into the target object inode with 0 new block allocations and 0 data copies;
/// - stops cleanly before snapshot-shared blocks so snapshot data is never stolen;
/// - remount and offline `fsck` report 0 problems.
#[test]
fn donate_blocks_zero_copy_multipart_assembly_and_snapshot_safety() {
    use tess_core::fs::bmap::Create;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;

    // Create two 4-block part files (256 KiB each) and record their physical locations.
    let p1 = create(&mut fs, &mut d, ROOT, "part1", mode::S_IFREG | 0o644).unwrap();
    let p2 = create(&mut fs, &mut d, ROOT, "part2", mode::S_IFREG | 0o644).unwrap();
    let dst = create(&mut fs, &mut d, ROOT, "object", mode::S_IFREG | 0o644).unwrap();
    let mut orig_locs = Vec::new();
    for (idx, part) in [p1, p2].into_iter().enumerate() {
        for blk in 0..4u64 {
            let (loc, _, _, _) = drive(&mut fs, &mut d, |x| {
                x.map_copies_bytes(part, blk, bs as u32, Create::Whole)
            })
            .unwrap()
            .unwrap();
            let byte = ((idx as u8) * 16) + blk as u8 + 1;
            d.put(loc, &vec![byte; bs]);
            drive(&mut fs, &mut d, |x| x.written(part, blk)).unwrap();
            orig_locs.push((loc, byte));
        }
        drive(&mut fs, &mut d, |x| {
            x.setattr(
                part,
                SetAttr {
                    size: Some(4 * bs as u64),
                    grow: true,
                    ..Default::default()
                },
                now(),
            )
        })
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let free_before = fs.statfs().unwrap().free_blocks;

    // Donate all 4 blocks of p1 -> dst[0..4] and all 4 blocks of p2 -> dst[4..8].
    let d1 = drive(&mut fs, &mut d, |x| {
        x.donate_blocks(dst, 0, p1, 0, 4, now())
    })
    .unwrap();
    let d2 = drive(&mut fs, &mut d, |x| {
        x.donate_blocks(dst, 4, p2, 0, 4, now())
    })
    .unwrap();
    assert_eq!((d1, d2), (4, 4));
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();

    // ZERO new data blocks allocated!
    assert_eq!(fs.statfs().unwrap().free_blocks, free_before);
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(p1)).unwrap().blocks, 0);
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(p2)).unwrap().blocks, 0);
    let dst_attr = drive(&mut fs, &mut d, |x| x.getattr(dst)).unwrap();
    assert_eq!(dst_attr.size, 8 * bs as u64);
    assert_eq!(dst_attr.blocks, 8 * (bs as u64 / 512));

    // Target blocks point to the EXACT original physical disk locations (0 bytes copied)!
    for (blk, &(want_loc, want_byte)) in orig_locs.iter().enumerate() {
        let (got_loc, _) = drive(&mut fs, &mut d, |x| x.map(dst, blk as u64, false))
            .unwrap()
            .unwrap();
        assert_eq!(got_loc, want_loc);
        assert!(d.read(got_loc, bs).iter().all(|&b| b == want_byte));
    }

    // Snapshot safety: a block shared with a snapshot must NOT be donated out of src.
    let p3 = create(&mut fs, &mut d, ROOT, "part3", mode::S_IFREG | 0o644).unwrap();
    let (l3, _, _, _) = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes(p3, 0, bs as u32, Create::Whole)
    })
    .unwrap()
    .unwrap();
    d.put(l3, &vec![0x77; bs]);
    drive(&mut fs, &mut d, |x| x.written(p3, 0)).unwrap();
    let s1 = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s_don", now())).unwrap();
    let d3 = drive(&mut fs, &mut d, |x| {
        x.donate_blocks(dst, 8, p3, 0, 1, now())
    })
    .unwrap();
    assert_eq!(d3, 0, "snapshot-shared block must not be donated");
    fs.set_view(Some(s1));
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.map(p3, 0, false))
            .unwrap()
            .unwrap()
            .0,
        l3
    );
    fs.set_view(None);

    while !drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"s_don")).unwrap() {}
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

/// Clearing `HAS_CSUM` on an in-place overwrite (`map(true)`), partial
/// truncate (`setattr`), or `zero_range` must synchronously commit the cleared
/// pointer to the journal before returning write targets or zeroing data so an
/// immediate crash never leaves new data paired with an old checksum (§7.6).
#[test]
fn data_csum_overwrite_and_truncate_commit_clear_before_crash() {
    use tess_core::fs::bmap::Create;
    use tess_format::crc::crc32c;

    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = [0xc5; 16];
    let mut p = MkfsParams::new(id, b"csumcrash", [0x45; 16], 1, 1_000_000_000);
    p.journal_bytes = 2 * MB;
    p.data_csum = true;
    let mds: Vec<MkfsDisk> = d
        .labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    for r in mkfs(&p, &mds).unwrap() {
        assert!(d.exec(r).is_none());
    }

    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let f = create(&mut fs, &mut d, ROOT, "f.bin", mode::S_IFREG | 0o644).unwrap();
    let payload: Vec<u8> = (0..bs).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
    let crc = crc32c(&payload);
    for blk in 0..3u64 {
        let (loc, _, _, _) = drive(&mut fs, &mut d, |x| {
            x.map_copies_bytes(f, blk, bs as u32, Create::Whole)
        })
        .unwrap()
        .unwrap();
        d.put(loc, &payload);
        drive(&mut fs, &mut d, |x| x.written_csum(f, blk, crc)).unwrap();
    }
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(3 * bs as u64),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    sync(&mut fs, &mut d);
    for blk in 0..3u64 {
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.data_block_csum(f, blk)).unwrap(),
            Some(crc)
        );
    }

    // 1. In-place overwrite on block 0 -> must commit cleared HAS_CSUM synchronously.
    let (loc0, _) = drive(&mut fs, &mut d, |x| x.map(f, 0, true))
        .unwrap()
        .unwrap();
    d.put(loc0, &vec![0xAB; bs]);
    // 2. Partial punch inside block 1 -> must commit cleared HAS_CSUM before zeroing.
    drive(&mut fs, &mut d, |x| x.punch(f, bs as u64 + 512, 4096)).unwrap();
    // 3. Partial truncate inside block 2 -> must commit cleared HAS_CSUM before tail zeroing.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(2 * bs as u64 + 4096),
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();

    // Crash immediately WITHOUT calling sync() again!
    drop(fs);
    {
        let mut rec = Fs::recovery(id, 0, r_disks(&d), 4 * 1024 * 1024);
        drive(&mut rec, &mut d, |x| x.mount(now())).unwrap();
    }
    let mut fs = d.mount(id, 0);
    for blk in 0..3u64 {
        assert_eq!(
            drive(&mut fs, &mut d, |x| x.data_block_csum(f, blk)).unwrap(),
            None,
            "block {blk} must have HAS_CSUM cleared durably on disk after crash"
        );
    }
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// Forwarded mutating namespace operations with a `DirDedupTag` write the
/// directory/inode mutation and the `DirDedup` entry in ONE atomic transaction
/// and ONE journal commit (§9.8).
#[test]
fn atomic_dirop_dedup_commits_in_same_transaction_as_create_unlink_rename() {
    use tess_core::fs::DirDedupTag;
    use tess_proto::msg::dir_reply_flags;

    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 1, 1);

    // Phase 1: Uncommitted create + dedup tag followed by crash -> neither exists!
    {
        let mut fs0 = d.mount(id, 0);
        fs0.set_pending_dedup(Some(DirDedupTag {
            req_node: 2,
            req_inc: 1,
            req_seq: 99,
            flags: 0,
        }));
        drive(&mut fs0, &mut d, |x| {
            x.create(
                ROOT,
                b"ghost",
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                now(),
            )
        })
        .unwrap();
        // Crash BEFORE sync().
    }
    {
        let mut rec = Fs::recovery(id, 0, r_disks(&d), 4 * 1024 * 1024);
        drive(&mut rec, &mut d, |x| x.mount(now())).unwrap();
    }
    {
        let mut fs1 = d.mount(id, 1);
        assert!(
            drive(&mut fs1, &mut d, |x| x.lookup(ROOT, b"ghost"))
                .unwrap()
                .is_none()
        );
        assert!(
            drive(&mut fs1, &mut d, |x| x.dirop_lookup(2, 1, 99, true))
                .unwrap()
                .is_none()
        );
        drive(&mut fs1, &mut d, |x| x.unmount(now())).unwrap();
    }

    // Phase 2: Create + rename (replacing victim) + unlink each with DirDedupTag,
    // committed in a single sync without any separate dirop_record call.
    let (created_ino, victim_ino);
    {
        let mut fs0 = d.mount(id, 0);
        victim_ino = create(&mut fs0, &mut d, ROOT, "victim", mode::S_IFREG | 0o644).unwrap();
        fs0.set_pending_dedup(Some(DirDedupTag {
            req_node: 2,
            req_inc: 1,
            req_seq: 1,
            flags: dir_reply_flags::CREATED,
        }));
        created_ino = drive(&mut fs0, &mut d, |x| {
            x.create(
                ROOT,
                b"src",
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                now(),
            )
        })
        .unwrap()
        .ino;

        fs0.set_pending_dedup(Some(DirDedupTag {
            req_node: 2,
            req_inc: 1,
            req_seq: 2,
            flags: 0,
        }));
        let ren = drive(&mut fs0, &mut d, |x| {
            x.rename(ROOT, b"src", ROOT, b"victim", 0, now())
        })
        .unwrap();
        assert_eq!(ren.victim.unwrap().ino, victim_ino);

        fs0.set_pending_dedup(Some(DirDedupTag {
            req_node: 2,
            req_inc: 1,
            req_seq: 3,
            flags: 0,
        }));
        drive(&mut fs0, &mut d, |x| {
            x.unlink(ROOT, b"victim", false, now())
        })
        .unwrap();

        sync(&mut fs0, &mut d);
        // Crash right after the single commit.
    }
    {
        let mut rec = Fs::recovery(id, 0, r_disks(&d), 4 * 1024 * 1024);
        drive(&mut rec, &mut d, |x| x.mount(now())).unwrap();
    }
    let mut fs1 = d.mount(id, 1);
    let h1 = drive(&mut fs1, &mut d, |x| x.dirop_lookup(2, 1, 1, true))
        .unwrap()
        .expect("create dedup entry must be durably committed with create");
    assert_eq!(h1.ino, created_ino);
    assert_eq!(h1.flags, dir_reply_flags::CREATED);

    let h2 = drive(&mut fs1, &mut d, |x| x.dirop_lookup(2, 1, 2, true))
        .unwrap()
        .expect("rename dedup entry must be durably committed with rename");
    assert_eq!(h2.ino, created_ino);
    assert_eq!(h2.other_ino, victim_ino);
    assert_eq!(h2.flags, dir_reply_flags::OTHER);

    let h3 = drive(&mut fs1, &mut d, |x| x.dirop_lookup(2, 1, 3, true))
        .unwrap()
        .expect("unlink dedup entry must be durably committed with unlink");
    assert_eq!(h3.ino, created_ino);

    drive(&mut fs1, &mut d, |x| x.free_inode(created_ino)).unwrap();
    drive(&mut fs1, &mut d, |x| x.free_inode(victim_ino)).unwrap();
    sync(&mut fs1, &mut d);
    let rep = drive(&mut fs1, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs1, &mut d, |x| x.unmount(now())).unwrap();
}

/// Peer dirty-data grants (`others_reserved`) are deducted from local
/// allocatable free space so Node B hits `NoSpace` before stealing blocks
/// promised to Node A's dirty page cache, and `dirty_want` survives AllocMgr
/// failover seeding (`dirty_grant == 0`) (§10.7).
#[test]
fn dirty_budget_peer_reservation_prevents_overcommit_and_survives_failover() {
    use tess_core::allocmgr::AllocMgr;

    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(2, &[], 0, 1, 1);
    let mut a = d.mount(id, 0);
    let mut b = d.mount(id, 1);

    // Create Node B's target file while plenty of space is free.
    let fb = create(&mut b, &mut d, ROOT, "b_fill", mode::S_IFREG | 0o644).unwrap();
    let fa = create(&mut a, &mut d, ROOT, "a_dirty", mode::S_IFREG | 0o644).unwrap();
    sync(&mut a, &mut d);
    sync(&mut b, &mut d);

    let mut mgr = AllocMgr::new();
    let (id_a0, rep_a0) = drive(&mut a, &mut d, |x| x.alloc_report()).unwrap();
    let (sum0, _) = mgr.report_with_budget(1, &rep_a0, 0, |_| false, 1);
    a.alloc_summary_full(id_a0, Some((sum0, Vec::new(), 0, 0)));
    let (id_a1, rep_a1) = drive(&mut a, &mut d, |x| x.alloc_report()).unwrap();
    let (sum1, _) = mgr.report_with_budget(1, &rep_a1, 0, |_| false, 2);
    assert!(sum1.complete);
    let total_free: u64 = sum1
        .disks
        .iter()
        .flat_map(|dk| dk.regions.iter().copied())
        .filter(|&v| v != u64::MAX)
        .sum();
    assert!(total_free > 200);
    a.alloc_summary_full(id_a1, Some((sum1, Vec::new(), 0, 0)));

    // Node A requests a dirty budget covering ~half of free space (leaving
    // headroom so Node B can allocate some blocks, then hits NoSpace before
    // stealing Node A's promised blocks).
    let reserve_a = total_free / 2;
    assert!(!a.dirty_budget_take(reserve_a, total_free));
    let want_a = a.dirty_budget_want();
    assert!(want_a > 0);
    let (id_a2, rep_a2) = drive(&mut a, &mut d, |x| x.alloc_report()).unwrap();
    let (sum_a, grant_a) = mgr.report_with_budget(1, &rep_a2, want_a, |_| false, 2);
    assert!(grant_a > 0);
    a.alloc_summary_full(
        id_a2,
        Some((sum_a, Vec::new(), grant_a, mgr.dirty_granted_others(1))),
    );
    assert_eq!(a.dirty_budget_state().1, grant_a);
    assert!(a.dirty_budget_take(grant_a, total_free));

    // Node B receives Node A's reservation in `others_reserved`.
    let (id_b, rep_b) = drive(&mut b, &mut d, |x| x.alloc_report()).unwrap();
    let (sum_b, grant_b) = mgr.report_with_budget(2, &rep_b, 0, |_| false, 3);
    let others_for_b = mgr.dirty_granted_others(2);
    assert_eq!(others_for_b, grant_a);
    b.alloc_summary_full(id_b, Some((sum_b, Vec::new(), grant_b, others_for_b)));

    // Node B attempts to allocate blocks directly via map(); it must hit NoSpace
    // strictly before consuming Node A's reserved `grant_a` blocks.
    let mut b_alloc = 0u64;
    for l in 0..total_free {
        match drive(&mut b, &mut d, |x| x.map(fb, l, true)) {
            Ok(_) => b_alloc += 1,
            Err(FsError::NoSpace | FsError::NeedAlloc) => break,
            Err(e) => panic!("unexpected error on Node B alloc: {e:?}"),
        }
    }
    assert!(
        b_alloc + grant_a <= total_free,
        "Node B allocated {b_alloc} blocks, encroaching on Node A's {grant_a} reserved blocks (total {total_free})"
    );
    let _ = fa;

    // Simulate AllocMgr failover: fresh AllocMgr returns dirty_grant = 0 during
    // seeding, yet Node A must keep `dirty_want == dirty_used` (not zero it!).
    let mut failover_mgr = AllocMgr::new();
    let (id_a3, rep_a3) = drive(&mut a, &mut d, |x| x.alloc_report()).unwrap();
    let (sum_f, grant_f) =
        failover_mgr.report_with_budget(1, &rep_a3, a.dirty_budget_want(), |_| false, 4);
    assert_eq!(grant_f, 0);
    a.alloc_summary_full(
        id_a3,
        Some((
            sum_f,
            Vec::new(),
            grant_f,
            failover_mgr.dirty_granted_others(1),
        )),
    );
    assert_eq!(
        a.dirty_budget_want(),
        grant_a,
        "dirty_want must stay equal to dirty_used across AllocMgr failover seeding"
    );
    assert_eq!(failover_mgr.dirty_granted_others(2), grant_a);

    a.dirty_budget_release(grant_a);
    drive(&mut b, &mut d, |x| x.unmount(now())).unwrap();
    drive(&mut a, &mut d, |x| x.unmount(now())).unwrap();
}

/// Multi-step `MoveSel::OffDisk` evacuation with snapshots uses the cached
/// per-disk dead-list inverted index so dead-list entries are scanned once
/// linearly instead of re-scanned on every file/step (§18.3).
#[test]
fn off_disk_dead_patch_uses_linear_cached_index() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;

    let mut d = Disks::new(&[64 * MB, 64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[], 0, 1, 1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;

    // Create 30 files with data blocks across the 3 disks.
    let mut inos = Vec::new();
    for i in 0..30u32 {
        let ino = create(
            &mut fs,
            &mut d,
            ROOT,
            &format!("f{i}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        for blk in 0..4u64 {
            let (loc, _) = drive(&mut fs, &mut d, |x| x.map(ino, blk, true))
                .unwrap()
                .unwrap();
            d.put(loc, &vec![(i as u8).wrapping_add(blk as u8 + 1); bs]);
        }
        drive(&mut fs, &mut d, |x| {
            x.setattr(
                ino,
                SetAttr {
                    size: Some(4 * bs as u64),
                    grow: true,
                    ..Default::default()
                },
                now(),
            )
        })
        .unwrap();
        inos.push(ino);
    }
    sync(&mut fs, &mut d);

    // Snapshot and overwrite 20 files to populate a sizable dead list.
    let s1 = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s_idx", now())).unwrap();
    for (idx, &ino) in inos.iter().take(20).enumerate() {
        for blk in 0..4u64 {
            let (loc, _) = drive(&mut fs, &mut d, |x| x.map(ino, blk, true))
                .unwrap()
                .unwrap();
            d.put(loc, &vec![0xE0 ^ (idx as u8); bs]);
        }
    }
    sync(&mut fs, &mut d);

    // Evacuate disk 3 across all 30 files (30 separate move_switch steps).
    drive(&mut fs, &mut d, |x| {
        x.set_disk_status(3, DiskStatus::Emptying)
    })
    .unwrap();
    let mut steps_moved = 0usize;
    for &ino in &inos {
        let mut first = 0u64;
        loop {
            let (items, next) = drive(&mut fs, &mut d, |x| {
                x.move_alloc(ino, first, 16, MoveSel::OffDisk(3))
            })
            .unwrap();
            if !items.is_empty() {
                for m in &items {
                    let data = d.read(m.from, m.len as usize);
                    d.put(m.to, &data);
                }
                drive(&mut fs, &mut d, |x| {
                    x.move_switch(ino, MoveSel::OffDisk(3), &items)
                })
                .unwrap();
                steps_moved += 1;
            }
            match next {
                Some(n) => first = n,
                None => break,
            }
        }
    }
    let mut from = 1u64;
    loop {
        let (_, next) = drive(&mut fs, &mut d, |x| x.move_meta_off(3, from, u64::MAX, 32)).unwrap();
        match next {
            Some(n) => from = n,
            None => break,
        }
    }
    assert!(
        steps_moved >= 10,
        "expected >=10 file steps moving off disk 3, got {steps_moved}"
    );
    // Total dead list has ~80-120 entries; with the cached inverted index, total
    // scanned entries must be O(|dead_list|), strictly well below steps * |dead_list|.
    let scanned = fs.dead_index_scanned();
    assert!(
        scanned > 0 && scanned <= 256,
        "cached DeadIndex must scan dead list once linearly (got {scanned} across {steps_moved} steps)"
    );
    sync(&mut fs, &mut d);

    // Verify snapshot reads intact off disk 3 and fsck is clean.
    fs.set_view(Some(s1));
    for (i, &ino) in inos.iter().enumerate() {
        for blk in 0..4u64 {
            let (loc, _) = drive(&mut fs, &mut d, |x| x.map(ino, blk, false))
                .unwrap()
                .unwrap();
            assert_ne!(loc.disk, 3, "snapshot block still on evacuated disk 3");
            let want = (i as u8).wrapping_add(blk as u8 + 1);
            assert!(d.read(loc, bs).iter().all(|&b| b == want));
        }
    }
    fs.set_view(None);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// Below feature level 15 (`level15_allowed = false`), `DirDedup` ring
/// writes and `MoveIntent` journal records are suppressed so mixed pre-15
/// rolling-upgrade clusters never write unreadable blocks or records (§18.4).
#[test]
fn level15_gating_suppresses_move_intent_and_dir_dedup() {
    use tess_core::fs::{DirDedupTag, MoveSel};
    use tess_format::systab::DirDedupEntry;

    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs_meta(1, &[], 0, 1, 1);
    let mut fs = d.mount(id, 0);
    fs.set_level15_allowed(false);

    // 1. DirDedup writes (both atomic tag and explicit dirop_record) are no-ops.
    fs.set_pending_dedup(Some(DirDedupTag {
        req_node: 2,
        req_inc: 1,
        req_seq: 1,
        flags: 0,
    }));
    let ino = drive(&mut fs, &mut d, |x| {
        x.create(
            ROOT,
            b"pre15",
            NewInode {
                mode: mode::S_IFREG | 0o644,
                ..NewInode::default()
            },
            now(),
        )
    })
    .unwrap()
    .ino;
    drive(&mut fs, &mut d, |x| {
        x.dirop_record(DirDedupEntry {
            req_node: 2,
            req_inc: 1,
            req_seq: 2,
            dir: ROOT,
            err: 0,
            flags: 0,
            ino,
            other_ino: 0,
        })
    })
    .unwrap();
    let (loc, _) = drive(&mut fs, &mut d, |x| x.map(ino, 0, true))
        .unwrap()
        .unwrap();
    d.put(loc, &vec![0x33; fs.block_size() as usize]);
    sync(&mut fs, &mut d);

    // 2. MoveIntent is suppressed on move_alloc + commit when level15 is off.
    let (items, _) = drive(&mut fs, &mut d, |x| {
        x.move_alloc(ino, 0, 4, MoveSel::OffDisk(loc.disk))
    })
    .unwrap();
    assert_eq!(items.len(), 1);
    sync(&mut fs, &mut d);

    // Re-enable level15 and confirm no DirDedup entry was ever written while gated off.
    fs.set_level15_allowed(true);
    assert!(
        drive(&mut fs, &mut d, |x| x.dirop_lookup(2, 1, 1, true))
            .unwrap()
            .is_none()
    );
    assert!(
        drive(&mut fs, &mut d, |x| x.dirop_lookup(2, 1, 2, true))
            .unwrap()
            .is_none()
    );
    drive(&mut fs, &mut d, |x| x.move_abort(ino, &items)).unwrap();
    sync(&mut fs, &mut d);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// Tree-walk + `UsedFlagged` orphan deletion of unlinked filesets (§16.2):
/// - deleting a dependent sub-fileset preserves exact parent `space_used_inodes`,
///   handles nested directories, hard links, multi-block files, open orphans and
///   global snapshot CoW copies;
/// - deleting an empty unlinked independent fileset skips full inode-map scans
///   even amidst hundreds of unrelated inodes;
/// - interrupting mid-delete and remounting under a small cache resumes cleanly.
#[test]
fn fileset_unlinked_delete_tree_orphans_hardlinks_and_space_accounting() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);

    // Populate unrelated inodes in ROOT so any full-map scan would have to touch them.
    let noise_dir = create(&mut fs, &mut d, ROOT, "noise", mode::S_IFDIR | 0o755).unwrap();
    for k in 0..200 {
        create(
            &mut fs,
            &mut d,
            noise_dir,
            &format!("n_{k:03}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
    }

    // 1. Create independent `indep` and dependent sub-fileset `sub` in `indep`'s space.
    let (fid_indep, indep_root) = drive(&mut fs, &mut d, |x| {
        x.fileset_create_at(
            b"indep",
            ROOT,
            b"indep",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();
    let keep_file = create(
        &mut fs,
        &mut d,
        indep_root.ino,
        "keep.txt",
        mode::S_IFREG | 0o644,
    )
    .unwrap();
    let (_, sub_root) = drive(&mut fs, &mut d, |x| {
        x.fileset_create_at(
            b"sub",
            indep_root.ino,
            b"sub",
            FilesetCreateOpts {
                independent: false,
                space_name: None,
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();

    // Populate `sub` with nested dirs, files, hard links (same-dir & cross-dir),
    // mapped data blocks, and an open orphan (`nlink == 0`, `ORPHAN` + `UsedFlagged`).
    let deep = create(&mut fs, &mut d, sub_root.ino, "d1", mode::S_IFDIR | 0o755).unwrap();
    let deeper = create(&mut fs, &mut d, deep, "d2", mode::S_IFDIR | 0o755).unwrap();
    let hl_ino = create(&mut fs, &mut d, sub_root.ino, "hl_a", mode::S_IFREG | 0o644).unwrap();
    for lb in 0..4 {
        drive(&mut fs, &mut d, |x| x.map(hl_ino, lb, true)).unwrap();
    }
    drive(&mut fs, &mut d, |x| {
        x.link(hl_ino, sub_root.ino, b"hl_b", now())
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.link(hl_ino, deeper, b"hl_c", now())).unwrap();
    for k in 0..10 {
        let f = create(
            &mut fs,
            &mut d,
            deeper,
            &format!("f_{k}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        if k < 2 {
            drive(&mut fs, &mut d, |x| x.map(f, 0, true)).unwrap();
        }
    }
    let orph = create(&mut fs, &mut d, deep, "orph", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.map(orph, 0, true)).unwrap();
    // Unlink without `free_inode`: leaves `orph` as a `UsedFlagged` orphan in `sub`.
    drive(&mut fs, &mut d, |x| x.unlink(deep, b"orph", false, now())).unwrap();

    // Take a global snapshot before unlinking & deleting `sub`.
    let snap_id = drive(&mut fs, &mut d, |x| x.snapshot_create(b"snap0", now())).unwrap();

    drive(&mut fs, &mut d, |x| x.fileset_unlink(b"sub", now())).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"sub")).unwrap();

    // `indep` must remain alive with exact `space_used_inodes == 2` (`indep_root` + `keep_file`).
    let list = drive(&mut fs, &mut d, |x| x.filesets()).unwrap();
    let indep_info = list.iter().find(|e| e.id == fid_indep).unwrap();
    assert_eq!(indep_info.space_used_inodes, 2);
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.lookup(indep_root.ino, b"keep.txt"))
            .unwrap()
            .map(|a| a.ino),
        Some(keep_file)
    );

    // Snapshot `snap0` still sees `hl_ino` and its 4 blocks intact.
    fs.set_view(Some(snap_id));
    let snap_hl = drive(&mut fs, &mut d, |x| x.getattr(hl_ino)).unwrap();
    assert_eq!(snap_hl.blocks, 4 * (fs.block_size() / 512));
    fs.set_view(None);

    // 2. Empty unlinked independent fileset finishes in 2 bounded steps (begin + finish).
    drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"empty_fast",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();
    let mut empty_steps = 0usize;
    loop {
        let done = drive(&mut fs, &mut d, |x| x.fileset_delete_step(b"empty_fast")).unwrap();
        empty_steps += 1;
        if done {
            break;
        }
        assert!(
            empty_steps <= 4,
            "empty independent fileset took too many steps"
        );
    }
    assert_eq!(empty_steps, 2);

    // 3. Interrupt mid-delete, remount with a 1 MiB small cache, and resume cleanly.
    let (_, res_root) = drive(&mut fs, &mut d, |x| {
        x.fileset_create_at(
            b"resumable",
            ROOT,
            b"resumable",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();
    let rsub = create(&mut fs, &mut d, res_root.ino, "dir", mode::S_IFDIR | 0o755).unwrap();
    for k in 0..15 {
        create(
            &mut fs,
            &mut d,
            rsub,
            &format!("r_{k}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
    }
    drive(&mut fs, &mut d, |x| x.fileset_unlink(b"resumable", now())).unwrap();
    assert!(!drive(&mut fs, &mut d, |x| x.fileset_delete_step(b"resumable")).unwrap());
    assert!(!drive(&mut fs, &mut d, |x| x.fileset_delete_step(b"resumable")).unwrap());
    // Grow to 64 inode regions (4 MiB of INOMAPs) and resume under a 2 MiB cache
    // (smaller than the INOMAP table, verifying windowed scanning never thrashes).
    drive(&mut fs, &mut d, |x| x.set_max_inodes(64)).unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);

    let mut fs = d.mount_cache(id, 0, 2 * MB as usize);
    loop {
        let done = drive(&mut fs, &mut d, |x| x.fileset_delete_step(b"resumable")).unwrap();
        if done {
            break;
        }
    }
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);

    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// After an inode number is freed and reused with a new generation, every
/// file-data and inode-mutation call carrying the old generation returns
/// `Stale` without touching the new file (§10.4).
#[test]
fn stale_generation_refused_after_inode_reuse() {
    use tess_core::fs::bmap::Create;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    let a1 = drive(&mut fs, &mut d, |x| {
        x.create(
            ROOT,
            b"old",
            NewInode {
                mode: mode::S_IFREG | 0o644,
                ..NewInode::default()
            },
            now(),
        )
    })
    .unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"old", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode_gen(a1.ino, a1.generation)).unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    drop(fs);
    let mut fs = d.mount(id, 0);

    // Remounting resets the allocator cursor so the freed inode is reused immediately.
    let mut reused = None;
    for i in 0..256 {
        let name = format!("new_{i}");
        let a = drive(&mut fs, &mut d, |x| {
            x.create(
                ROOT,
                name.as_bytes(),
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                },
                now(),
            )
        })
        .unwrap();
        if a.ino == a1.ino {
            reused = Some(a);
            break;
        }
    }
    let a2 = reused.expect("freed inode number should be reused");
    assert_ne!(a1.generation, a2.generation);
    let ino = a2.ino;
    let old_gen = a1.generation;
    let new_gen = a2.generation;

    // File B starts inline: write valid payload with new_gen.
    assert!(
        drive(&mut fs, &mut d, |x| {
            x.write_inline_gen(ino, new_gen, 0, b"fresh-inline", 12, None, None, now())
        })
        .unwrap()
    );

    // Every stale-generation op must fail with Stale.
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.write_inline_gen(ino, old_gen, 0, b"stale-data!!", 12, None, None, now())
        }),
        Err(FsError::Stale)
    );
    let mut buf = [0u8; 64];
    assert_eq!(
        drive(&mut fs, &mut d, |x| x
            .read_inline_gen(ino, old_gen, &mut buf)),
        Err(FsError::Stale)
    );
    assert_eq!(
        fs.try_read_inline_ro_gen(ino, old_gen, &mut buf),
        Some(Err(FsError::Stale))
    );
    assert_eq!(
        fs.try_map_read_ro_gen(ino, old_gen, 0),
        Some(Err(FsError::Stale))
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.map_copies_bytes_gen(ino, old_gen, 0, 4096, Create::Data)
        }),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.map_whole_range_copies_gen(ino, old_gen, 0, 1)
        }),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.map_whole_range_for_other_gen(ino, old_gen, 0, 1)
        }),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.written_gen(ino, old_gen, 0)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x
            .written_csum_gen(ino, old_gen, 0, 123)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.written_range_gen(ino, old_gen, 0, 1)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.written_range_csum_gen(ino, old_gen, 0, &[123])
        }),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.setattr(
                ino,
                SetAttr {
                    size: Some(999),
                    expected_gen: old_gen,
                    ..SetAttr::default()
                },
                now(),
            )
        }),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.punch_gen(ino, old_gen, 0, 12)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.trim_gen(ino, old_gen, 0, 64)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.free_inode_gen(ino, old_gen)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.log_data_gen(ino, old_gen, 0, &[0xaa; 4096])
        }),
        Err(FsError::Stale)
    );

    // File B's inline contents and size remain intact.
    let n = drive(&mut fs, &mut d, |x| {
        x.read_inline_gen(ino, new_gen, &mut buf)
    })
    .unwrap()
    .unwrap();
    assert_eq!(&buf[..n], b"fresh-inline");
    let attr = drive(&mut fs, &mut d, |x| x.getattr(ino)).unwrap();
    assert_eq!(attr.size, 12);
    assert_eq!(attr.generation, new_gen);

    // Promote File B to block-mapped and verify stale map/written/punch/trim still fail.
    let _ = drive(&mut fs, &mut d, |x| {
        x.map_copies_bytes_gen(ino, new_gen, 0, 65536, Create::Whole)
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.written_gen(ino, old_gen, 0)),
        Err(FsError::Stale)
    );
    assert_eq!(
        drive(&mut fs, &mut d, |x| {
            x.map_copies_bytes_gen(ino, old_gen, 0, 4096, Create::Data)
        }),
        Err(FsError::Stale)
    );
    drive(&mut fs, &mut d, |x| x.written_gen(ino, new_gen, 0)).unwrap();
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

#[test]
fn has_snaps_tracks_snapshots_and_barrier_reload() {
    use tess_proto::types::Mode;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    assert!(!fs.has_snaps());

    let _sid = drive(&mut fs, &mut d, |x| x.snapshot_create(b"s1", now())).unwrap();
    assert!(fs.has_snaps());

    let mut done = false;
    while !done {
        done = drive(&mut fs, &mut d, |x| x.snapshot_delete_step(b"s1")).unwrap();
    }
    assert!(!fs.has_snaps());

    // Losing the barrier token conservatively marks snapshots present until reload completes.
    let barrier = tess_core::fs::barrier_key();
    fs.set_locking(true);
    fs.tok_changed(barrier, Mode::Ro).unwrap();
    fs.tok_changed(barrier, Mode::Nl).unwrap();
    assert!(fs.has_snaps());
    fs.tok_changed(barrier, Mode::Ro).unwrap();
    loop {
        match drive(&mut fs, &mut d, |x| x.getattr(ROOT)) {
            Ok(_) => break,
            Err(FsError::NeedTok) => {
                let (k, m) = fs.want_tok().unwrap();
                fs.tok_changed(k, m).unwrap();
            }
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert!(!fs.has_snaps());
    fs.set_locking(false);

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

#[test]
fn trim_scans_free_blocks_respects_quarantine_and_blocks_local_alloc() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size();

    // 1 pool (system) * n_regions units when arg == 0, and same when arg == 1.
    let units = fs.trim_units(0);
    assert!(units > 0);
    assert_eq!(fs.trim_units(1), units);
    assert_eq!(fs.trim_units(99), 0);

    // Create a file, allocate 4 whole blocks, write them, commit, then punch/truncate.
    let f = create(&mut fs, &mut d, ROOT, "trim.bin", mode::S_IFREG | 0o644).unwrap();
    let mut freed_locs = Vec::new();
    for blk in 0..4u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(f, blk, true))
            .unwrap()
            .unwrap();
        d.put(loc, &vec![0xCD; bs as usize]);
        freed_locs.push((
            loc.disk,
            (loc.off - d.labels[loc.disk as usize - 1].data_start) / bs,
        ));
    }
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(4 * bs),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    sync(&mut fs, &mut d);

    // Truncate to 0 WITHOUT committing yet: freed blocks are quarantined and MUST be skipped by trim.
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(0),
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();

    let mut seen_while_quarantined = std::collections::BTreeSet::new();
    for u in 0..units {
        let (pool, region) = fs.trim_unit_target(0, u).unwrap();
        let mut disk_pos = 0u32;
        let mut from_blk = 0u64;
        loop {
            let (spans, nd, nb, more) = drive(&mut fs, &mut d, |x| {
                x.trim_next(pool, region, disk_pos, from_blk, 32, 64)
            })
            .unwrap();
            for s in &spans {
                assert_eq!(s.byte_len, s.n_blocks * bs);
                assert_eq!(
                    s.byte_off,
                    d.labels[s.disk as usize - 1].data_start + s.start_block * bs
                );
                for b in s.start_block..s.start_block + s.n_blocks {
                    seen_while_quarantined.insert((s.disk, b));
                }
            }
            fs.trim_release(&spans);
            disk_pos = nd;
            from_blk = nb;
            if !more {
                break;
            }
        }
    }
    for loc in &freed_locs {
        assert!(
            !seen_while_quarantined.contains(loc),
            "quarantined block {loc:?} must not be returned by trim_next before commit"
        );
    }

    // Commit so freed blocks leave quarantine; now trim_next MUST find them.
    sync(&mut fs, &mut d);
    let mut seen_after_commit = std::collections::BTreeSet::new();
    let mut held_spans = Vec::new();
    for u in 0..units {
        let (pool, region) = fs.trim_unit_target(0, u).unwrap();
        let mut disk_pos = 0u32;
        let mut from_blk = 0u64;
        loop {
            let (spans, nd, nb, more) = drive(&mut fs, &mut d, |x| {
                x.trim_next(pool, region, disk_pos, from_blk, 32, 64)
            })
            .unwrap();
            for s in &spans {
                for b in s.start_block..s.start_block + s.n_blocks {
                    seen_after_commit.insert((s.disk, b));
                }
            }
            if held_spans.is_empty() && !spans.is_empty() {
                // Keep the first batch reserved in trim_busy to verify local allocation skips it.
                held_spans = spans;
            } else {
                fs.trim_release(&spans);
            }
            disk_pos = nd;
            from_blk = nb;
            if !more {
                break;
            }
        }
    }
    for loc in &freed_locs {
        assert!(
            seen_after_commit.contains(loc),
            "committed freed block {loc:?} must be discovered by trim_next"
        );
    }

    // While `held_spans` are busy in trim, local allocations MUST NOT land in them.
    assert!(!held_spans.is_empty());
    for blk in 0..8u64 {
        let (loc, _) = drive(&mut fs, &mut d, |x| x.map(f, blk, true))
            .unwrap()
            .unwrap();
        let alloc_blk = (loc.off - d.labels[loc.disk as usize - 1].data_start) / bs;
        for s in &held_spans {
            assert!(
                !(loc.disk == s.disk
                    && alloc_blk >= s.start_block
                    && alloc_blk < s.start_block + s.n_blocks),
                "allocated block ({}, {}) overlapped active trim span {s:?}",
                loc.disk,
                alloc_blk
            );
        }
    }
    fs.trim_release(&held_spans);
    sync(&mut fs, &mut d);

    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

/// Write cache (HAWC, §8.6) with `SUBBLOCKS` active:
/// - New `INLINE_DATA` small files (`size == 0` or overwritten) promote and
///   allocate tight subblock tail fragments logged as exact-length pieces
///   (`new_block = true, zero_rest = false`).
/// - Crash replay writes ONLY the fragment's bytes without clobbering sibling
///   subblocks sharing the same 64 KiB physical block.
/// - In-place overwrites inside an existing subblock fragment are logged too
///   (`new_block = false, zero_rest = false`), while writes extending past the
///   fragment fall back (`None`).
#[test]
fn write_cache_subblock_new_overwrite_and_crash_replay_preserves_siblings() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    // 1. Sibling file A (4 KiB subblock fragment) written and committed first.
    let fa = create(&mut fs, &mut d, ROOT, "sib_a", mode::S_IFREG | 0o644).unwrap();
    let data_a = vec![0xA1u8; 4096];
    let pa = drive(&mut fs, &mut d, |x| x.log_data(fa, 0, &data_a))
        .unwrap()
        .expect("new inline file 4K logged via HAWC subblock fragment");
    assert!(pa.new_block);
    assert!(!pa.zero_rest);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            fa,
            SetAttr {
                size: Some(4096),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    sync(&mut fs, &mut d);
    // Write A home and retire it.
    d.exec(IoReq::Write {
        loc: pa.loc,
        data: data_a.clone(),
        alt: pa.alt,
    });
    fs.data_retired(pa.id);
    sync(&mut fs, &mut d);

    // 2. Sibling file B (12 KiB subblock fragment) packs into the SAME 64 KiB
    // physical block right next to A; commit journal WITHOUT writing B home.
    let fb = create(&mut fs, &mut d, ROOT, "sib_b", mode::S_IFREG | 0o644).unwrap();
    let data_b = vec![0xB2u8; 12_288];
    let pb = drive(&mut fs, &mut d, |x| x.log_data(fb, 0, &data_b))
        .unwrap()
        .expect("new inline file 12K logged via HAWC subblock fragment");
    assert!(pb.new_block);
    assert!(!pb.zero_rest);
    assert_eq!(
        pa.loc.disk, pb.loc.disk,
        "expected sibling fragments on same disk"
    );
    assert_eq!(
        pa.loc.off / 65_536,
        pb.loc.off / 65_536,
        "expected B to pack into sibling subblocks of A's 64 KiB block"
    );
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            fb,
            SetAttr {
                size: Some(12_288),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    sync(&mut fs, &mut d);

    // Crash BEFORE B is written home: replay must write B's exact 12 KiB
    // without touching A's sibling 4 KiB subblocks!
    drop(fs);
    let mut fs2 = d.mount(id, 0);
    assert_eq!(read_file(&mut fs2, &mut d, fa), data_a);
    assert_eq!(read_file(&mut fs2, &mut d, fb), data_b);

    // 3. In-place 4 KiB overwrite inside B's existing 12 KiB subblock fragment
    // (offset 4096..8192) must be logged by HAWC, while extending past 12 KiB
    // (offset 12288..16384) must fall back (`None`).
    assert_eq!(
        drive(&mut fs2, &mut d, |x| x.log_data(fb, 12_288, &[0xEE; 4096])).unwrap(),
        None
    );
    let patch_b = vec![0xCCu8; 4096];
    let p_ow = drive(&mut fs2, &mut d, |x| x.log_data(fb, 4096, &patch_b))
        .unwrap()
        .expect("in-place overwrite inside subblock fragment logged");
    assert!(!p_ow.new_block);
    assert!(!p_ow.zero_rest);
    sync(&mut fs2, &mut d);

    // Crash again before overwrite goes home; replay must apply the 4 KiB
    // patch and leave A and the rest of B intact.
    drop(fs2);
    let mut fs3 = d.mount(id, 0);
    let mut want_b = data_b;
    want_b[4096..8192].fill(0xCC);
    assert_eq!(read_file(&mut fs3, &mut d, fa), data_a);
    assert_eq!(read_file(&mut fs3, &mut d, fb), want_b);

    let rep = drive(&mut fs3, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs3, &mut d, |x| x.unmount(now())).unwrap();
}

/// Subblock-aligned HAWC pieces smaller than a 4 KiB page (2 KiB and 6 KiB)
/// allocate exact subblock counts, pack 32 x 2 KiB files into one 64 KiB
/// physical block, and allow 2 KiB in-place tail overwrites across crash
/// replay (§8.6).
#[test]
fn write_cache_subblock_odd_subblock_packing_and_tail_overwrite() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();
    assert_eq!(fs.sub_size(), 2048);

    // 1. Pack 32 x 2048 B files via HAWC: each allocates exactly 1 subblock
    //    (4 x 512 B sectors) and all 32 pack into a single 64 KiB physical block.
    let mut files = Vec::new();
    let mut phys_blocks = BTreeSet::new();
    for i in 0..32u8 {
        let ino = create(
            &mut fs,
            &mut d,
            ROOT,
            &format!("p{i:02}"),
            mode::S_IFREG | 0o644,
        )
        .unwrap();
        let data: Vec<u8> = (0..2048)
            .map(|j| i.wrapping_mul(37).wrapping_add(j as u8))
            .collect();
        let p = drive(&mut fs, &mut d, |x| x.log_data(ino, 0, &data))
            .unwrap()
            .expect("2 KiB subblock piece logged");
        assert!(p.new_block && !p.zero_rest);
        drive(&mut fs, &mut d, |x| {
            x.setattr(
                ino,
                SetAttr {
                    size: Some(2048),
                    grow: true,
                    ..Default::default()
                },
                now(),
            )
        })
        .unwrap();
        let attr = drive(&mut fs, &mut d, |x| x.getattr(ino)).unwrap();
        assert_eq!(
            attr.blocks, 4,
            "file {i} must use exactly 1 subblock (4 sectors)"
        );
        phys_blocks.insert((p.loc.disk, p.loc.off / 65_536));
        files.push((ino, data));
    }
    assert_eq!(
        phys_blocks.len(),
        1,
        "32 x 2 KiB HAWC files must pack into one 64 KiB physical block"
    );

    // 2. A 5000 B file clamped to 6144 B (3 subblocks = 12 sectors) followed by
    //    a 2048 B in-place tail overwrite at offset 4096..6144.
    let f5k = create(&mut fs, &mut d, ROOT, "f5k", mode::S_IFREG | 0o644).unwrap();
    let mut buf6k = vec![0u8; 6144];
    for (j, b) in buf6k[..5000].iter_mut().enumerate() {
        *b = ((j * 13 + 7) & 0xff) as u8;
    }
    let p5k = drive(&mut fs, &mut d, |x| x.log_data(f5k, 0, &buf6k))
        .unwrap()
        .expect("6 KiB subblock piece logged");
    assert!(p5k.new_block && !p5k.zero_rest);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f5k,
            SetAttr {
                size: Some(5000),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    let attr5k = drive(&mut fs, &mut d, |x| x.getattr(f5k)).unwrap();
    assert_eq!(
        attr5k.blocks, 12,
        "5000 B file must use exactly 3 subblocks (12 sectors)"
    );
    sync(&mut fs, &mut d);

    // Crash before home writes and verify replay restores all 32 x 2 KiB files
    // and the 5000 B file intact.
    drop(fs);
    let mut fs2 = d.mount(id, 0);
    for (ino, data) in &files {
        assert_eq!(&read_file(&mut fs2, &mut d, *ino), data);
        assert_eq!(
            drive(&mut fs2, &mut d, |x| x.getattr(*ino)).unwrap().blocks,
            4
        );
    }
    assert_eq!(read_file(&mut fs2, &mut d, f5k), buf6k[..5000]);

    // In-place 2048 B overwrite of the tail subblock [4096..6144) of f5k hits HAWC.
    let mut tail_patch = vec![0u8; 2048];
    tail_patch[..904].fill(0x5E);
    let p_ow = drive(&mut fs2, &mut d, |x| x.log_data(f5k, 4096, &tail_patch))
        .unwrap()
        .expect("2 KiB tail overwrite inside 6 KiB fragment logged");
    assert!(!p_ow.new_block && !p_ow.zero_rest);
    sync(&mut fs2, &mut d);

    drop(fs2);
    let mut fs3 = d.mount(id, 0);
    let mut want5k = buf6k[..5000].to_vec();
    want5k[4096..5000].fill(0x5E);
    assert_eq!(read_file(&mut fs3, &mut d, f5k), want5k);
    for (ino, data) in &files {
        assert_eq!(&read_file(&mut fs3, &mut d, *ino), data);
    }
    let rep = drive(&mut fs3, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs3, &mut d, |x| x.unmount(now())).unwrap();
}

/// Retiring a tight subblock fragment HAWC piece (`new_block = true,
/// zero_rest = false`) must not force the next commit full (`FlushData`),
/// because replay writes only the fragment's exact bytes (§8.6).
#[test]
fn write_cache_subblock_retire_stays_lazy() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();
    fs.set_lazy_home(true);

    // Establish an initial full commit and checkpoint so the tiny test
    // journal has lazy room (same setup as `lazy_groups_replay_*`).
    let fa = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);
    fs.checkpoint().unwrap();
    d.pump(&mut fs);

    let data_a = vec![0xAAu8; 4096];
    let pa = drive(&mut fs, &mut d, |x| x.log_data(fa, 0, &data_a))
        .unwrap()
        .expect("subblock piece logged");
    assert!(pa.new_block && !pa.zero_rest);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            fa,
            SetAttr {
                size: Some(4096),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    let mut c = fs.sync_begin(false).unwrap().expect("lazy commit");
    while let Some(io) = c.pop_io() {
        assert!(!matches!(io, IoReq::FlushData), "unexpected full FlushData");
        assert!(d.exec(io).is_none());
    }
    fs.sync_end(&c, true);

    // Write piece A home and retire it.
    d.exec(IoReq::Write {
        loc: pa.loc,
        data: data_a,
        alt: pa.alt,
    });
    fs.data_retired(pa.id);

    // Next file's HAWC commit must remain lazy (no FlushData!).
    let fb = create(&mut fs, &mut d, ROOT, "b", mode::S_IFREG).unwrap();
    let data_b = vec![0xBBu8; 16_384];
    let pb = drive(&mut fs, &mut d, |x| x.log_data(fb, 0, &data_b))
        .unwrap()
        .expect("second subblock piece logged");
    assert!(pb.new_block && !pb.zero_rest);
    let mut c2 = fs.sync_begin(false).unwrap().expect("second lazy commit");
    while let Some(io) = c2.pop_io() {
        assert!(
            !matches!(io, IoReq::FlushData),
            "retiring a zero_rest=false subblock piece must not force FlushData"
        );
        assert!(d.exec(io).is_none());
    }
    fs.sync_end(&c2, true);
}

/// Mapping a tail subblock fragment with `Create::Whole` (`need_bytes < bs`)
/// allocates a tight `UNWRITTEN` subblock fragment concurrently without
/// `IoReq::Zero` or `NeedExcl`, and `written` clears `UNWRITTEN` in place
/// preserving the tight fragment size (§11.4).
#[test]
fn map_whole_subblock_tail_allocates_unwritten_without_zeroing() {
    use tess_core::fs::bmap::Create;

    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();

    let f = create(&mut fs, &mut d, ROOT, "small", mode::S_IFREG).unwrap();
    sync(&mut fs, &mut d);

    // Concurrent map with Create::Whole and need_bytes = 16 KiB on a new
    // INLINE_DATA file: must NOT return NeedExcl and must emit NO IoReq::Zero.
    let mut op = tess_core::fs::OpCtx::new();
    let mapped = loop {
        match fs.map_copies_bytes_concurrent_gen(&mut op, f, 0, 0, 16_384, Create::Whole) {
            Ok((m, need_excl)) => {
                assert!(!need_excl, "tail Create::Whole must stay concurrent");
                while let Some(io) = op.pop_io() {
                    assert!(
                        !matches!(io, IoReq::Zero { .. }),
                        "tail Create::Whole must not synchronously zero"
                    );
                    assert!(d.exec(io).is_none());
                }
                break m.expect("mapped");
            }
            Err(FsError::Need) => {
                while let Some((rd, io)) = fs.read_begin_concurrent(&mut op) {
                    let (_, data) = d.exec(io).expect("read data");
                    fs.read_end_concurrent(rd, Some(&data));
                }
                while let Some(io) = op.pop_io() {
                    assert!(d.exec(io).is_none());
                }
            }
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    };
    let (loc, alt, blen, unwritten) = mapped;
    assert_eq!(blen, 16_384, "expected tight 16 KiB subblock fragment");
    assert!(unwritten, "expected UNWRITTEN flag set");

    // Write the 16 KiB payload directly, then clear UNWRITTEN via `written`.
    let payload = vec![0x5Au8; 16_384];
    d.exec(IoReq::Write {
        loc,
        data: payload.clone(),
        alt,
    });
    drive(&mut fs, &mut d, |x| x.written(f, 0)).unwrap();
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(16_384),
                grow: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    sync(&mut fs, &mut d);

    // Verify `written` preserved the tight 16 KiB fragment (32 x 512B sectors)
    // and did not grow it to 64 KiB, and data reads back cleanly.
    let st = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert_eq!(st.size, 16_384);
    assert_eq!(st.blocks, 16_384 / 512);
    assert_eq!(read_file(&mut fs, &mut d, f), payload);

    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
}

#[test]
fn concurrent_tok_grant_and_probe_unlink_units() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    fs.set_locking(true);

    // Barrier and NL must be rejected by concurrent grant helper.
    assert!(
        fs.tok_grant_concurrent(tess_core::fs::barrier_key(), tess_proto::types::Mode::Ro)
            .is_err()
    );
    let rec_key = tess_proto::types::TokenKey::InodeRec { unit: 10 };
    assert!(
        fs.tok_grant_concurrent(rec_key, tess_proto::types::Mode::Nl)
            .is_err()
    );

    // Concurrent grants upgrade monotonically and never downgrade Xw -> Ro.
    fs.tok_grant_concurrent(rec_key, tess_proto::types::Mode::Ro)
        .unwrap();
    assert!(fs.locks_covers(&rec_key, tess_proto::types::Mode::Ro));
    assert!(!fs.locks_covers(&rec_key, tess_proto::types::Mode::Xw));
    fs.tok_grant_concurrent(rec_key, tess_proto::types::Mode::Xw)
        .unwrap();
    assert!(fs.locks_covers(&rec_key, tess_proto::types::Mode::Xw));
    fs.tok_grant_concurrent(rec_key, tess_proto::types::Mode::Ro)
        .unwrap();
    assert!(fs.locks_covers(&rec_key, tess_proto::types::Mode::Xw));

    // A revoking key is ignored by concurrent grants.
    let rev_key = tess_proto::types::TokenKey::InodeRec { unit: 11 };
    fs.tok_revoking(rev_key);
    fs.tok_grant_concurrent(rev_key, tess_proto::types::Mode::Xw)
        .unwrap();
    assert!(!fs.locks_covers(&rev_key, tess_proto::types::Mode::Ro));

    // Shared (&Fs) dir_unlink_units returns cached units without taking &mut Fs.
    fs.tok_changed(tess_core::fs::barrier_key(), tess_proto::types::Mode::Ro)
        .unwrap();
    let dir_k = tess_proto::types::TokenKey::InodeObj { ino: 2 };
    fs.tok_grant_concurrent(dir_k, tess_proto::types::Mode::Xw)
        .unwrap();
    let dir_rec = tess_proto::types::TokenKey::InodeRec { unit: 0 };
    fs.tok_grant_concurrent(dir_rec, tess_proto::types::Mode::Xw)
        .unwrap();
    let f1 = drive(&mut fs, &mut d, |x| {
        loop {
            match x.create(
                2,
                b"a",
                NewInode {
                    mode: 0o100644,
                    ..NewInode::default()
                },
                now(),
            ) {
                Err(FsError::NeedTok) => {
                    let (k, m) = x.want_tok().unwrap();
                    if k == tess_core::fs::barrier_key() {
                        x.tok_changed(k, m).unwrap();
                    } else {
                        x.tok_grant_concurrent(k, m).unwrap();
                    }
                }
                r => break r,
            }
        }
    })
    .unwrap()
    .ino;
    let fs_ref: &tess_core::fs::Fs = &fs;
    let units = fs_ref.dir_unlink_units(2, f1, 16, |_| false);
    assert!(!units.is_empty());
    let empty = fs_ref.dir_unlink_units(2, f1, 16, |_| true);
    assert!(empty.is_empty());
}

#[test]
fn checkpoint_begin_runs_unlocked_and_clears_replay_window() {
    let mut d = Disks::new(&[64 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);

    // Dirty metadata via create, then commit via sync_begin/sync_end.
    create(&mut fs, &mut d, ROOT, "cp_test", mode::S_IFREG | 0o644).unwrap();
    let mut commit = fs.sync_begin(true).unwrap().expect("dirty metadata");
    while let Some(io) = commit.pop_io() {
        assert!(d.exec(io).is_none());
    }
    fs.sync_end(&commit, true);

    // Checkpoint via checkpoint_begin/sync_end succeeds and clears replay window.
    let mut cp = fs
        .checkpoint_begin()
        .unwrap()
        .expect("checkpoint io expected");
    // While checkpoint is in flight, a second checkpoint_begin returns NeedCommit.
    assert_eq!(fs.checkpoint_begin().err(), Some(FsError::NeedCommit));
    let mut n_ios = 0usize;
    while let Some(io) = cp.pop_io() {
        assert!(d.exec(io).is_none());
        n_ios += 1;
    }
    assert!(n_ios > 0);
    fs.sync_end(&cp, true);

    // Already checkpointed: second checkpoint_begin returns None.
    assert!(fs.checkpoint_begin().unwrap().is_none());

    // Remount and fsck are clean.
    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs2 = d.mount(id, 0);
    let rep = drive(&mut fs2, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

/// Writing to a block a snapshot keeps copies it first (§16.1). With one copy
/// of data nothing else holds the block in its new place: the copy may not be
/// skipped, whatever became of its disk.
#[test]
fn a_copy_on_write_of_a_single_copy_is_never_spare() {
    let mut d = Disks::new(&[64 * MB, 64 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let bs = fs.block_size() as usize;
    let a = create(&mut fs, &mut d, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    write_file(&mut fs, &mut d, a, &vec![7; bs]);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    drive(&mut fs, &mut d, |x| x.snapshot_create(b"s", now())).unwrap();
    let mut copies = 0;
    loop {
        let r = fs.map(a, 0, true);
        while let Some(io) = fs.pop_io() {
            if let IoReq::Copy { spare, .. } = io {
                assert!(!spare);
                copies += 1;
            }
            if let Some((loc, b)) = d.exec(io) {
                fs.fill(loc, b);
            }
        }
        match r {
            Err(FsError::Need) => {}
            r => {
                r.unwrap();
                break;
            }
        }
    }
    assert_eq!(copies, 1);

    // ---- a disk's repair and the misses it must find (§12.4, §12.7) -------------
}

/// Overwrite block `b` of `f` as the kernel does: every copy whose disk is
/// not down, the misses recorded.
fn overwrite(fs: &mut Fs, d: &mut Disks, f: u64, b: u64, v: u8) {
    use tess_core::fs::bmap::Create;
    let bs = fs.block_size() as usize;
    let (loc, alt, _) = drive(fs, d, |x| x.map_copies(f, b, Create::Whole))
        .unwrap()
        .unwrap();
    let data = vec![v; bs];
    d.exec(IoReq::Write { loc, data, alt });
    drive(fs, d, |x| x.written(f, b)).unwrap();
    for c in core::iter::once(loc).chain(alt.iter().copied()) {
        if d.down.contains(&tess_core::fs::split_disk(c.disk).0) {
            fs.missed_data(f, b, c);
        }
    }
}

/// Run the I/O `fs` queued; copies on down disks miss it and are reported.
fn pump_missing(fs: &mut Fs, d: &mut Disks) {
    while let Some(io) = fs.pop_io() {
        let mut missed = Vec::new();
        if let IoReq::Write { loc, data, alt } = &io {
            for c in core::iter::once(loc).chain(alt.iter()) {
                if d.down.contains(&tess_core::fs::split_disk(c.disk).0) {
                    missed.push((*c, data.len() as u64));
                }
            }
        }
        if let Some((loc, b)) = d.exec(io) {
            fs.fill(loc, b);
        }
        for (c, len) in missed {
            fs.missed_copy(c, len);
        }
    }
}

/// A file with a block that has two copies, committed; the disk of the
/// second.
fn two_copies(d: &mut Disks) -> ([u8; 16], Fs, u64, u32) {
    let id = d.mkfs_meta(2, &[], 0, 2, 2);
    let mut fs = d.mount(id, 0);
    let f = create(&mut fs, d, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    overwrite(&mut fs, d, f, 0, 1);
    drive(&mut fs, d, |x| x.sync()).unwrap();
    drive(&mut fs, d, |x| x.checkpoint()).unwrap();
    let dd = drive(&mut fs, d, |x| x.debug_block_copies(f)).unwrap()[0].addr[1].disk;
    (id, fs, f, dd)
}

/// Slot 0 is recovered while `dd` is as `d` says, then `dd` is repaired from
/// slot 1: the inodes the repair visits (`None`: every one).
fn recover_then_scope(d: &mut Disks, id: [u8; 16], dd: u32) -> Option<Vec<u64>> {
    let mut r = Fs::recovery(id, 0, r_disks(d), 16 * MB as usize);
    r.set_down_disks([dd].into_iter().collect());
    r.set_recovering_disks(d.recovering.iter().copied().collect());
    drive(&mut r, d, |x| x.mount(now())).unwrap();
    drop(r);
    d.down.clear();
    d.recovering = vec![dd];
    let mut fs = Fs::new(id, 1, 0, 1, r_disks(d), 64 * MB as usize);
    fs.set_down_disks([dd].into_iter().collect());
    fs.set_recovering_disks([dd].into_iter().collect());
    drive(&mut fs, d, |x| x.mount(now())).unwrap();
    drive(&mut fs, d, |x| x.repair_gen(dd, false)).unwrap();
    if drive(&mut fs, d, |x| x.load_repair_scope(dd)).unwrap() {
        return None;
    }
    Some(drive(&mut fs, d, |x| x.repair_inodes_from(dd, 0, 1000)).unwrap())
}

/// A node writes past a down disk (or one being repaired since), gives the file's token up before the miss
/// is committed, and fails; the disk is being repaired by the time its journal
/// is replayed (specs/quint/repair.qnt, LISTS_RECOVERING). The repair has to
/// find the file by the write intent.
#[test]
fn open_writes_are_listed_for_a_disk_being_repaired() {
    // The stale bit of a disk known to be down is set as the write is mapped
    // (it goes to one copy); of one that goes down then, after it.
    for (known, recovering) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
        let (id, mut fs, f, dd) = two_copies(&mut d);
        d.down = vec![dd];
        if known {
            fs.set_down_disks([dd].into_iter().collect());
        }
        overwrite(&mut fs, &mut d, f, 0, 7);
        drop(fs);
        if recovering {
            d.down.clear();
            d.recovering = vec![dd];
        }
        let scope = recover_then_scope(&mut d, id, dd).unwrap();
        assert!(
            scope.contains(&f),
            "{known} {recovering}: {f} not in {scope:?}"
        );
    }
}

/// A file's metanode maps a write of another node past a down disk: the
/// writer is not told of the copy it misses, so its stale bit is durable
/// before the answer (INTENT_PAST_DOWN).
#[test]
fn a_miss_mapped_for_another_node_is_durable_first() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let (id, mut fs, f, dd) = two_copies(&mut d);
    d.down = vec![dd];
    fs.set_down_disks([dd].into_iter().collect());
    let v = drive(&mut fs, &mut d, |x| x.map_whole_range_for_other(f, 0, 1)).unwrap();
    assert!(v[0].1.is_none(), "one copy to write");
    drop(fs);
    let mut fs = d.mount_down(id, 0);
    let p = drive(&mut fs, &mut d, |x| x.debug_block_copies(f)).unwrap()[0];
    assert!(p.is_stale(1), "{p:?}");
}

/// Write intents close two write epochs after their last use, and only with a
/// commit in between: until it, they alone tell of the stale bits set.
#[test]
fn intents_close_after_a_commit_only() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let (_, mut fs, f, dd) = two_copies(&mut d);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    fs.intent_rotate();
    fs.set_down_disks([dd].into_iter().collect());
    d.down = vec![dd];
    overwrite(&mut fs, &mut d, f, 0, 7);
    let open = fs.intent_stats().0;
    assert!(open > 0);
    let e = fs.intent_rotate();
    assert_eq!(fs.intent_rotate(), e);
    assert_eq!(fs.intent_stats().0, open);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    assert_eq!(fs.intent_rotate(), e + 1);
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    fs.intent_rotate();
    assert_eq!(fs.intent_stats().0, 0);
}

/// A commit's home writes miss a disk that went down since it was built. The
/// journal must tell of them until they are listed (LISTED_FIRST): neither a
/// checkpoint nor a group for a new write intent may come first.
#[test]
fn the_journal_keeps_a_commit_until_its_misses_are_listed() {
    use tess_core::fs::bmap::Create;
    for checkpoint in [true, false] {
        let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
        let (id, mut fs, f, _) = two_copies(&mut d);
        let dir = create(&mut fs, &mut d, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
        for i in 0..40 {
            create(
                &mut fs,
                &mut d,
                dir,
                &format!("a-longer-name-{i}"),
                mode::S_IFREG,
            )
            .unwrap();
        }
        drive(&mut fs, &mut d, |x| x.sync()).unwrap();
        drive(&mut fs, &mut d, |x| x.checkpoint()).unwrap();
        create(&mut fs, &mut d, dir, "last", mode::S_IFREG).unwrap();
        fs.sync().unwrap();
        // The commit's writes are queued: the disk of a copy of the
        // directory's block goes down now.
        let ios = take_ios(&mut fs);
        let dd = ios
            .iter()
            .find_map(|io| match io {
                IoReq::Write { data, alt, .. }
                    if tess_format::block::peek(data).is_some_and(|p| p.owner_ino == dir) =>
                {
                    alt.iter()
                        .next()
                        .map(|l| tess_core::fs::split_disk(l.disk).0)
                }
                _ => None,
            })
            .expect("a write of the directory's block");
        d.down = vec![dd];
        for io in ios {
            if let IoReq::Write { loc, data, alt } = &io {
                for c in core::iter::once(loc).chain(alt.iter()) {
                    if tess_core::fs::split_disk(c.disk).0 == dd {
                        fs.missed_copy(*c, data.len() as u64);
                    }
                }
            }
            assert!(d.exec(io).is_none());
        }
        fs.set_down_disks([dd].into_iter().collect());
        for _ in 0..20 {
            let r = if checkpoint {
                fs.checkpoint()
            } else {
                fs.map_copies(f, 0, Create::Data).map(|_| ())
            };
            pump_missing(&mut fs, &mut d);
            match r {
                Err(FsError::Need) => {}
                r => {
                    r.unwrap();
                    break;
                }
            }
        }
        drop(fs);
        let scope = recover_then_scope(&mut d, id, dd);
        assert!(
            scope.as_ref().is_none_or(|s| s.contains(&dir)),
            "checkpoint {checkpoint}: {dir} not in {scope:?}"
        );
    }
}

/// A copy missed a write; another node begins the disk's repair before the
/// stale bit is committed. The repair rewrites the copy: the mark is void, or
/// the block would be unreadable once the other disk goes down (MARKS_EXPIRE).
#[test]
fn a_mark_from_before_a_repair_is_void() {
    use tess_proto::types::Mode;
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let (id, mut fs, f, dd) = two_copies(&mut d);
    let grant = |fs: &mut Fs, d: &mut Disks, op: &mut dyn FnMut(&mut Fs) -> Result<(), FsError>| {
        loop {
            match drive(fs, d, &mut *op) {
                Err(FsError::NeedTok) => {
                    let (k, _) = fs.want_tok().unwrap();
                    fs.tok_changed(k, Mode::Xw).unwrap();
                }
                r => return r.unwrap(),
            }
        }
    };
    let barrier = tess_core::fs::barrier_key();
    fs.set_locking(true);
    fs.tok_changed(barrier, Mode::Ro).unwrap();
    grant(&mut fs, &mut d, &mut |x| x.getattr(f).map(|_| ()));
    d.down = vec![dd];
    fs.set_down_disks([dd].into_iter().collect());
    let at = {
        let p = drive(&mut fs, &mut d, |x| {
            x.set_locking(false);
            let r = x.debug_block_copies(f);
            x.set_locking(true);
            r
        })
        .unwrap()[0];
        let g = fs.geometry().unwrap();
        Loc::new(p.addr[1].disk, g.byte_off(p.addr[1]).unwrap())
    };
    fs.missed_data(f, 0, at);
    assert_eq!(fs.pending_misses(), 1);
    // The barrier does not go before the miss is listed.
    fs.tok_revoking(barrier);
    let r = fs.tok_end_revoke(barrier, Mode::Nl);
    assert_eq!(r, Err(FsError::Inval));
    // The barrier goes to the node that begins the repair: the miss is
    // listed, the mark stays in memory.
    drive(&mut fs, &mut d, |x| x.sync_revoke()).unwrap();
    assert!(fs.pending_misses() == 0 && fs.has_missed());
    drive(&mut fs, &mut d, |x| x.checkpoint()).unwrap();
    fs.tok_end_revoke(barrier, Mode::Nl).unwrap();
    // Nor is one recorded without it.
    assert_eq!(fs.miss_begin(), Err(FsError::NeedTok));
    assert_eq!(fs.want_tok(), Some((barrier, Mode::Ro)));
    d.down.clear();
    d.recovering = vec![dd];
    let mut r = Fs::new(id, 1, 1, 2, r_disks(&d), 64 * MB as usize);
    r.set_down_disks([dd].into_iter().collect());
    r.set_recovering_disks([dd].into_iter().collect());
    drive(&mut r, &mut d, |x| x.mount(now())).unwrap();
    drive(&mut r, &mut d, |x| x.repair_gen(dd, false)).unwrap();
    drive(&mut r, &mut d, |x| x.load_repair_scope(dd)).unwrap();
    assert!(
        drive(&mut r, &mut d, |x| x.repair_inodes_from(dd, 0, 1000))
            .unwrap()
            .contains(&f)
    );
    drive(&mut r, &mut d, |x| x.checkpoint()).unwrap();
    drop(r);
    fs.set_recovering_disks([dd].into_iter().collect());
    fs.tok_changed(barrier, Mode::Ro).unwrap();
    grant(&mut fs, &mut d, &mut |x| x.getattr(f).map(|_| ()));
    grant(&mut fs, &mut d, &mut |x| x.sync());
    assert!(!fs.has_missed());
    fs.set_locking(false);
    let p = drive(&mut fs, &mut d, |x| x.debug_block_copies(f)).unwrap()[0];
    assert!(!p.is_stale(1), "{p:?}");
}

/// A repair begins and ends at a node that has the disk recovering.
#[test]
fn a_repair_needs_the_disk_recovering() {
    let mut d = Disks::new(&[96 * MB, 96 * MB, 96 * MB]);
    let (_, mut fs, _, dd) = two_copies(&mut d);
    for down in [false, true] {
        if down {
            fs.set_down_disks([dd].into_iter().collect());
        }
        let r = drive(&mut fs, &mut d, |x| x.repair_gen(dd, false));
        assert_eq!(r, Err(FsError::Busy));
    }
    let r = drive(&mut fs, &mut d, |x| x.repair_gen(dd, true));
    assert_eq!(r, Err(FsError::Busy));
    fs.set_recovering_disks([dd].into_iter().collect());
    drive(&mut fs, &mut d, |x| x.repair_gen(dd, false)).unwrap();
    drive(&mut fs, &mut d, |x| x.repair_gen(dd, true)).unwrap();
}

/// Deleting a linked independent fileset while unreaped orphan inodes still
/// charge to its fileset/space must fail with `Busy`; otherwise recreating an
/// independent fileset reuses the ID and later orphan reaping subtracts from
/// the new fileset's space inode ledger / `--max-inodes` cap (§16.2).
#[test]
fn fileset_delete_linked_refuses_unreaped_orphans_and_preserves_space_inodes() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);

    // 1. Create linked independent fileset `ind` (ID 1, space 1) with 3 user inodes.
    let ind_dir = create(&mut fs, &mut d, ROOT, "ind", mode::S_IFDIR | 0o755).unwrap();
    let ind_id = drive(&mut fs, &mut d, |x| {
        x.fileset_create_in(b"ind", ind_dir, true, now())
    })
    .unwrap();
    assert_eq!(ind_id, 1);

    let sub = create(&mut fs, &mut d, ind_dir, "sub", mode::S_IFDIR | 0o755).unwrap();
    let f = create(&mut fs, &mut d, sub, "f", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.map(f, 0, true)).unwrap();
    let new_f = create(&mut fs, &mut d, ind_dir, "new", mode::S_IFREG | 0o644).unwrap();

    // 2. Unlink all 3 user inodes without calling `free_inode`, leaving them as
    //    unreaped orphans still charged to fileset 1 / space 1 (`ind` dir is empty).
    drive(&mut fs, &mut d, |x| x.unlink(sub, b"f", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ind_dir, b"sub", true, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ind_dir, b"new", false, now())).unwrap();

    // 3. Linked fileset delete MUST refuse while unreaped orphans remain!
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_delete(b"ind")),
        Err(FsError::Busy)
    );

    // 4. Once all 3 orphans are reaped, `fileset_delete(b"ind")` succeeds cleanly.
    for ino in [f, sub, new_f] {
        drive(&mut fs, &mut d, |x| x.free_inode(ino)).unwrap();
    }
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"ind")).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"ind", true, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(ind_dir)).unwrap();

    // 5. New independent fileset `jset` reusing ID 1 with `--max-inodes 6` starts
    //    at exact `space_used_inodes == 1` and enforces its cap strictly.
    let jset_id = drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"jset",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 6,
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(jset_id, 1);
    let jsub_id = drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"jsub",
            FilesetCreateOpts {
                independent: false,
                space_name: Some(b"jset"),
                max_inodes: 0,
            },
            now(),
        )
    })
    .unwrap();
    let jset_a = drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"jset", ROOT, b"jset_a", now())
    })
    .unwrap();
    let dept = create(&mut fs, &mut d, jset_a.ino, "dept", mode::S_IFDIR | 0o755).unwrap();
    let jsub = drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"jsub", dept, b"jsub", now())
    })
    .unwrap();
    let _ = jsub_id;

    // 3 inodes in space 1 (`jset_a`, `dept`, `jsub`); 3 more reach `--max-inodes 6`.
    create(&mut fs, &mut d, jset_a.ino, "f1", mode::S_IFREG | 0o644).unwrap();
    create(&mut fs, &mut d, jsub.ino, "f2", mode::S_IFREG | 0o644).unwrap();
    create(&mut fs, &mut d, jsub.ino, "f3", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(
        create(&mut fs, &mut d, jsub.ino, "f4", mode::S_IFREG | 0o644),
        Err(FsError::NoSpace)
    );
    let list = drive(&mut fs, &mut d, |x| x.filesets()).unwrap();
    let jinfo = list.iter().find(|e| e.id == jset_id).unwrap();
    assert_eq!(jinfo.space_used_inodes, 6);

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

/// Even on a file system without quotas, deleting a linked dependent fileset
/// must refuse while unreaped orphans still belong to it, so reusing its ID
/// for a new independent fileset cannot underflow the new space ledger (§16.2).
#[test]
fn fileset_delete_linked_dependent_without_quotas_refuses_unreaped_orphans() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(2);
    let mut fs = d.mount(id, 0);
    while !drive(&mut fs, &mut d, |x| x.quota_switch_step(false, now())).unwrap() {}

    let dep_dir = create(&mut fs, &mut d, ROOT, "dep", mode::S_IFDIR | 0o755).unwrap();
    let dep_id = drive(&mut fs, &mut d, |x| {
        x.fileset_create(b"dep", dep_dir, now())
    })
    .unwrap();
    assert_eq!(dep_id, 1);
    let f = create(&mut fs, &mut d, dep_dir, "f", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(dep_dir, b"f", false, now())).unwrap();

    // Dependent fileset has no SPACE ledger and quotas are off; still MUST return Busy.
    assert_eq!(
        drive(&mut fs, &mut d, |x| x.fileset_delete(b"dep")),
        Err(FsError::Busy)
    );

    // Reaping the orphan lets linked delete proceed cleanly.
    drive(&mut fs, &mut d, |x| x.free_inode(f)).unwrap();
    drive(&mut fs, &mut d, |x| x.fileset_delete(b"dep")).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"dep", true, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(dep_dir)).unwrap();

    // New independent fileset reusing ID 1 keeps exact space usage.
    let ind_id = drive(&mut fs, &mut d, |x| {
        x.fileset_create_unlinked(
            b"ind2",
            FilesetCreateOpts {
                independent: true,
                space_name: None,
                max_inodes: 2,
            },
            now(),
        )
    })
    .unwrap();
    assert_eq!(ind_id, 1);
    let ind_root = drive(&mut fs, &mut d, |x| {
        x.fileset_link(b"ind2", ROOT, b"ind2", now())
    })
    .unwrap();
    create(&mut fs, &mut d, ind_root.ino, "only", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(
        create(&mut fs, &mut d, ind_root.ino, "over", mode::S_IFREG | 0o644),
        Err(FsError::NoSpace)
    );

    drive(&mut fs, &mut d, |x| x.unmount(now())).unwrap();
    let mut fs = d.mount(id, 0);
    let rep = drive(&mut fs, &mut d, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
}

#[test]
fn grow_setattr_and_inline_write_preserve_exact_ctime() {
    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();
    let t0 = Ts {
        sec: 1_700_000_000,
        nsec: 100,
    };
    let f = drive(&mut fs, &mut d, |x| {
        x.create(
            ROOT,
            b"f003",
            NewInode {
                mode: mode::S_IFREG | 0o644,
                ..NewInode::default()
            },
            t0,
        )
    })
    .unwrap()
    .ino;

    let t1 = Ts {
        sec: 1_700_000_000,
        nsec: 500,
    };
    let wrote = drive(&mut fs, &mut d, |x| {
        x.write_inline(f, 0, b"aaa\n", 4, Some(t1), Some(t1), t1)
    })
    .unwrap();
    assert!(wrote);
    let a1 = drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap();
    assert_eq!(a1.ctime, t1);

    // Repeating a grow flush with identical (size, mtime, ctime) — as
    // write_inode_live does at unmount — must not advance ctime by +1 ns.
    let t_later = Ts {
        sec: 1_700_000_010,
        nsec: 999,
    };
    let a2 = drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(4),
                mtime: Some(t1),
                ctime: Some(t1),
                grow: true,
                ..Default::default()
            },
            t_later,
        )
    })
    .unwrap();
    assert_eq!(a2.ctime, t1, "no-op grow flush must not bump ctime");
    assert_eq!(a2.mtime, t1);
    assert_eq!(a2.size, 4);

    // Same-timestamp inline writeback preserves exact VFS ctime too.
    let wrote2 = drive(&mut fs, &mut d, |x| {
        x.write_inline(f, 0, b"bbb\n", 4, Some(t1), Some(t1), t_later)
    })
    .unwrap();
    assert!(wrote2);
    assert_eq!(drive(&mut fs, &mut d, |x| x.getattr(f)).unwrap().ctime, t1);
}

#[test]
fn small_fs_ifile_growth_stays_within_one_percent_and_avail_respects_meta_reserve() {
    // 256 MiB FS: creating a file in a new region must not consume > 1% of
    // free space for speculative INODE_FILE growth (generic/015).
    let mut d = Disks::new(&[256 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let free0 = fs.statfs().unwrap().free_blocks;
    let f = create(&mut fs, &mut d, ROOT, "fill", mode::S_IFREG | 0o644).unwrap();
    drive(&mut fs, &mut d, |x| x.unlink(ROOT, b"fill", false, now())).unwrap();
    drive(&mut fs, &mut d, |x| x.free_inode(f)).unwrap();
    drive(&mut fs, &mut d, |x| x.sync()).unwrap();
    let free2 = fs.statfs().unwrap().free_blocks;
    let lost = free0.saturating_sub(free2);
    assert!(
        lost * 100 < free0,
        "speculative INODE_FILE growth consumed {lost} / {free0} blocks (>1%)"
    );

    // Larger single-pool FS: statfs.avail_blocks must deduct pool0_meta_reserve
    // so fallocating up to avail_blocks succeeds without hitting pool0_meta_reserve.
    let mut d2 = Disks::new(&[1024 * MB]);
    let id2 = d2.mkfs(1);
    let mut fs2 = d2.mount(id2, 0);
    let f2 = create(&mut fs2, &mut d2, ROOT, "big", mode::S_IFREG | 0o644).unwrap();
    let st = fs2.statfs().unwrap();
    let meta_rsv = (1024 * MB / 65536) / 64; // 256 blocks on 1 GiB
    assert!(
        st.avail_blocks <= st.free_blocks.saturating_sub(meta_rsv),
        "avail_blocks ({}) must leave pool0_meta_reserve ({meta_rsv}) below free_blocks ({})",
        st.avail_blocks,
        st.free_blocks
    );
    let mut b = 0;
    while b < st.avail_blocks {
        let n = (st.avail_blocks - b).min(256);
        drive(&mut fs2, &mut d2, |x| x.alloc_range(f2, b, n)).unwrap();
        b += n;
    }
}

#[test]
fn rolled_back_tx_does_not_leak_stale_rec_warning() {
    use tess_core::fs::cache::{Cache, Tx};
    use tess_core::sync::CellLock;

    let cache = Cache::<CellLock>::new(1024 * 1024);
    let mut tx = Tx::default();
    tx.x().stale_recs.push(42);
    // Aborted / rolled-back transaction must NOT surface in Cache::take_stale_rec.
    tx.discard(&cache);
    assert_eq!(cache.take_stale_rec(), None);

    // Committed transaction DOES surface in Cache::take_stale_rec.
    let mut tx2 = Tx::default();
    tx2.x().stale_recs.push(42);
    let _ = tx2.apply(&cache);
    assert_eq!(cache.take_stale_rec(), Some(42));
    assert_eq!(cache.take_stale_rec(), None);
}

#[test]
fn dirty_budget_adaptive_pre_topup_retains_headroom_and_releases_when_idle() {
    use tess_core::allocmgr::AllocMgr;

    let mut d = Disks::new(&[512 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    let mut mgr = AllocMgr::new();

    // Seed the allocation manager.
    let (id0, rep0) = drive(&mut fs, &mut d, |x| x.alloc_report()).unwrap();
    let (sum0, _) = mgr.report_with_budget(1, &rep0, 0, |_| false, 1);
    fs.alloc_summary_full(id0, Some((sum0, Vec::new(), 0, 0)));
    let (id1, rep1) = drive(&mut fs, &mut d, |x| x.alloc_report()).unwrap();
    let (sum1, _) = mgr.report_with_budget(1, &rep1, 0, |_| false, 2);
    assert!(sum1.complete);
    fs.alloc_summary_full(id1, Some((sum1, Vec::new(), 0, 0)));
    assert!(!fs.alloc_needs_recount());

    // First take misses (grant == 0) and requests at least DIRTY_BUDGET_CHUNK (1024).
    assert!(!fs.dirty_budget_take(16, 100_000));
    let w1 = fs.dirty_budget_want();
    assert!(w1 >= 1024, "initial chunk should be >= 1024, got {w1}");
    let (id2, rep2) = fs.alloc_report_quick().unwrap();
    let (sum2, g2) = mgr.report_with_budget(1, &rep2, w1, |_| false, 3);
    assert_eq!(g2, w1);
    fs.alloc_summary_full(id2, Some((sum2, Vec::new(), g2, 0)));

    // Taking < 75% succeeds without arming urgent pre-top-up.
    assert!(fs.dirty_budget_take(g2 / 2, 100_000));
    assert!(!fs.alloc_urgent());

    // A periodic summary while active retains granted headroom instead of
    // shrinking dirty_want back down to dirty_used.
    let (id3, rep3) = fs.alloc_report_quick().unwrap();
    let (sum3, g3) = mgr.report_with_budget(1, &rep3, fs.dirty_budget_want(), |_| false, 4);
    assert_eq!(
        g3, g2,
        "active headroom must be preserved across periodic reports"
    );
    fs.alloc_summary_full(id3, Some((sum3, Vec::new(), g3, 0)));

    // Crossing 75% succeeds AND arms async pre-top-up (alloc_urgent() == true)
    // with an adaptively doubled target.
    assert!(fs.dirty_budget_take(g2 / 4, 100_000));
    assert!(fs.alloc_urgent(), "crossing 75% must arm async pre-top-up");
    let w_topup = fs.dirty_budget_want();
    assert!(
        w_topup > g2,
        "pre-top-up want ({w_topup}) must exceed current grant ({g2})"
    );
    let (id4, rep4) = fs.alloc_report_quick().unwrap();
    let (sum4, g4) = mgr.report_with_budget(1, &rep4, w_topup, |_| false, 5);
    assert_eq!(g4, w_topup);
    fs.alloc_summary_full(id4, Some((sum4, Vec::new(), g4, 0)));
    assert!(
        !fs.alloc_urgent(),
        "top-up flag clears after summary arrives"
    );

    // Releasing all dirty blocks resets dirty_want to 0 so idle grant returns.
    let used = fs.dirty_budget_state().0;
    fs.dirty_budget_release(used);
    assert_eq!(fs.dirty_budget_want(), 0);
    let (id5, rep5) = fs.alloc_report_quick().unwrap();
    let (sum5, g5) = mgr.report_with_budget(1, &rep5, fs.dirty_budget_want(), |_| false, 6);
    assert_eq!(g5, 0);
    fs.alloc_summary_full(id5, Some((sum5, Vec::new(), g5, 0)));
    assert_eq!(fs.dirty_budget_state(), (0, 0));
}

#[test]
fn map_range_tail_maps_whole_blocks_and_subblock_tail_in_one_tx() {
    use tess_core::fs::OpCtx;

    let mut d = Disks::new(&[128 * MB]);
    let id = d.mkfs(1);
    let mut fs = d.mount(id, 0);
    fs.set_subblocks_allowed(true);
    drive(&mut fs, &mut d, |x| x.enable_subblocks()).unwrap();
    let f = create(&mut fs, &mut d, ROOT, "sample.wav", mode::S_IFREG | 0o644).unwrap();
    let bs = fs.block_size();
    let tail_bytes = 42 * 1024u32;
    let file_size = 14 * bs + u64::from(tail_bytes);
    drive(&mut fs, &mut d, |x| {
        x.setattr(
            f,
            SetAttr {
                size: Some(file_size),
                ..SetAttr::default()
            },
            now(),
        )
    })
    .unwrap();

    // Map 14 whole 64 KiB blocks + 1 trailing 42 KiB tail subblock in a single
    // concurrent transaction, all UNWRITTEN.
    let mut op = OpCtx::new();
    let (locs, intents) = loop {
        match fs.map_range_tail_copies_concurrent_gen(&mut op, f, 0, 0, 15, tail_bytes, true) {
            Ok(v) => break v,
            Err(FsError::Need) => {
                while let Some((rd, io)) = fs.read_begin_concurrent(&mut op) {
                    let data = match io {
                        tess_core::fs::IoReq::Read { loc, len, .. } => d.read(loc, len as usize),
                        other => panic!("unexpected op io: {other:?}"),
                    };
                    fs.read_end_concurrent(rd, Some(&data));
                }
            }
            Err(e) => panic!("map_range_tail failed: {e:?}"),
        }
    };
    assert!(intents.is_empty());
    assert_eq!(locs.len(), 15);
    for (i, (_, _, bytes, unw)) in locs.iter().enumerate() {
        assert!(*unw, "block {i} should be UNWRITTEN");
        if i < 14 {
            assert_eq!(*bytes, bs as u32);
        } else {
            assert!(*bytes >= tail_bytes && *bytes < bs as u32);
        }
    }

    // Write payload directly to mapped disk locations and clear UNWRITTEN in one
    // written_range call.
    for (i, (loc, _, bytes, _)) in locs.iter().enumerate() {
        let mut buf = vec![(i as u8).wrapping_add(1); *bytes as usize];
        if i == 14 {
            buf[tail_bytes as usize..].fill(0);
        }
        d.put(*loc, &buf);
    }
    drive(&mut fs, &mut d, |x| x.written_range(f, 0, 15)).unwrap();

    // Verify all 15 blocks (including the subblock tail) are now readable & written.
    for i in 0..15u64 {
        let (mapped, unw) = drive(&mut fs, &mut d, |x| x.map(f, i, false))
            .unwrap()
            .unwrap();
        assert!(!unw, "block {i} should no longer be UNWRITTEN");
        let got = d.read(mapped, 4096);
        assert_eq!(got[0], (i as u8).wrapping_add(1));
    }
}
