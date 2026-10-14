//! File system entry points (§10.2): mount preparation, the mounted
//! [`Fs`] handle, its I/O queue and the VFS operations.
//!
//! Every operation returns 0, [`TESS_NEED_IO`] or a negated errno. On
//! `TESS_NEED_IO` the caller drains [`tess_fs_pop_io`], performs each
//! request in order (passing read results to [`tess_fs_fill`]) and calls
//! the operation again with the same arguments. All entry points must be
//! called with the caller's per-mount lock held.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use tess_core::fs::cache::Loc;
use tess_core::fs::mkfs::{MkfsDisk as CoreMkfsDisk, MkfsParams, mkfs};
use tess_core::fs::{Attr, Fs, FsError, IoReq, MountDisk, NewInode, NewLink, SetAttr};
use tess_format::inode::Ts;
use tess_format::label::NsdLabel;
use tess_proto::ctl::{Mkfs, MountPrepare};
use tess_proto::wire::Wire;

use crate::{TESS_EINVAL, key, mode, mode_c, node, slice, tess_node};
use tess_core::tok::{Pin, Revoke, TokClient};

/// Bytes of one NSD label copy.
pub const TESS_LABEL_SIZE: usize = 512;
const _: () = assert!(TESS_LABEL_SIZE == tess_format::label::LABEL_SIZE);

/// Byte offsets of the two label copies on an NSD of `size` bytes.
///
/// # Safety
/// `out` must be writable for 2 values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_label_offsets(size: u64, out: *mut u64) -> i32 {
    let Ok(o) = tess_format::label::label_offsets(size) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: `out` is writable for 2 values.
    unsafe { core::ptr::copy_nonoverlapping(o.as_ptr(), out, 2) };
    0
}

/// Operation needs I/O: run the queue and retry.
pub const TESS_NEED_IO: i32 = 1;
/// A metadata token is missing: take it from [`tess_fs_want_tok`],
/// acquire it, and retry.
pub const TESS_NEED_TOK: i32 = 3;

pub const TESS_IO_READ: u32 = 1;
pub const TESS_IO_WRITE: u32 = 2;
pub const TESS_IO_ZERO: u32 = 3;
pub const TESS_IO_FLUSH: u32 = 4;

/// Metadata cache size per mount.
const CACHE_BYTES: usize = 64 << 20;
/// Cache of a recovery handle (journal pages and the blocks it needs).
const RECOVERY_CACHE_BYTES: usize = 256 << 20;

/// Opaque mounted file system.
#[allow(non_camel_case_types)]
pub struct tess_fs {
    /// Created by the first `tess_fs_mount`, once every disk's label was
    /// verified.
    fs: Option<Fs>,
    prep: MountPrepare,
    /// `data_start` per disk (index − 1), from its verified label.
    data_start: Vec<Option<u64>>,
    /// Set for a handle that formats instead of mounting.
    mkfs: Option<MkfsJob>,
    /// This node's tokens of the file system (§8.2).
    tok: TokClient,
    held: Vec<u8>,
    /// Replays a failed node's log slot instead of mounting.
    recovery: bool,
    /// Check metadata tokens (applied when the core handle is created).
    locking: bool,
}

struct MkfsJob {
    req: Mkfs,
    /// Labels per disk (index − 1), read by the C side.
    labels: Vec<Option<NsdLabel>>,
    /// Writes left to perform.
    ios: VecDeque<IoReq>,
    started: bool,
}

impl tess_fs {
    fn fs(&mut self) -> Result<&mut Fs, FsError> {
        self.fs.as_mut().ok_or(FsError::Stale)
    }
}

/// One I/O request. `data` (writes) stays valid until the next call on the
/// same handle.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_io {
    pub kind: u32,
    pub disk: u32,
    pub off: u64,
    pub len: u64,
    pub data: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(non_camel_case_types)]
pub struct tess_ts {
    pub sec: i64,
    pub nsec: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(non_camel_case_types)]
pub struct tess_attr {
    pub ino: u64,
    pub generation: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: tess_ts,
    pub mtime: tess_ts,
    pub ctime: tess_ts,
    pub btime: tess_ts,
}

pub const TESS_SET_MODE: u32 = 1;
pub const TESS_SET_UID: u32 = 2;
pub const TESS_SET_GID: u32 = 4;
pub const TESS_SET_SIZE: u32 = 8;
pub const TESS_SET_ATIME: u32 = 16;
pub const TESS_SET_MTIME: u32 = 32;
pub const TESS_SET_CTIME: u32 = 64;

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_setattr {
    /// `TESS_SET_*` bits.
    pub valid: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: tess_ts,
    pub mtime: tess_ts,
    pub ctime: tess_ts,
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_dirent {
    pub ino: u64,
    /// Position after this entry.
    pub next: u64,
    pub ftype: u8,
    pub name_len: u16,
    pub name: [u8; 256],
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_statfs {
    pub block_size: u64,
    pub blocks: u64,
    pub free_blocks: u64,
    pub files: u64,
}

fn errno(e: FsError) -> i32 {
    match e {
        FsError::Need => TESS_NEED_IO,
        FsError::NeedTok => TESS_NEED_TOK,
        FsError::NoEnt => -2,
        FsError::Io => -5,
        FsError::Exist => -17,
        FsError::NotDir => -20,
        FsError::IsDir => -21,
        FsError::Inval => TESS_EINVAL,
        FsError::TooBig => -27,
        FsError::NoSpace => -28,
        FsError::NameTooLong => -36,
        FsError::NotEmpty => -39,
        FsError::Stale => -116,
        FsError::Corrupt => -117,
        FsError::Perm => -1,
        FsError::TooManyLinks => -31,
    }
}

fn ts(t: tess_ts) -> Ts {
    Ts {
        sec: t.sec,
        nsec: t.nsec,
    }
}

fn cts(t: Ts) -> tess_ts {
    tess_ts {
        sec: t.sec,
        nsec: t.nsec,
    }
}

fn cattr(a: &Attr) -> tess_attr {
    tess_attr {
        ino: a.ino,
        generation: a.generation,
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        rdev: a.rdev,
        size: a.size,
        blocks: a.blocks,
        atime: cts(a.atime),
        mtime: cts(a.mtime),
        ctime: cts(a.ctime),
        btime: cts(a.btime),
    }
}

/// # Safety
/// `f` must be a live handle from [`tess_fs_open`].
unsafe fn fs<'a>(f: *mut tess_fs) -> Option<&'a mut tess_fs> {
    // SAFETY: caller contract.
    unsafe { f.as_mut() }
}

/// Write `a` to `out` if non-null.
///
/// # Safety
/// `out` must be null or writable.
unsafe fn put<T>(out: *mut T, v: T) {
    // SAFETY: caller contract.
    if let Some(o) = unsafe { out.as_mut() } {
        *o = v;
    }
}

fn result<T>(r: Result<T, FsError>, f: impl FnOnce(T)) -> i32 {
    match r {
        Ok(v) => {
            f(v);
            0
        }
        Err(e) => errno(e),
    }
}

/// Register a Wire-encoded [`MountPrepare`] (`MOUNT_PREPARE`), replacing
/// an earlier one with the same file system name.
///
/// # Safety
/// `n` must be live; `blob` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_mount_prepare(
    n: *mut tess_node,
    blob: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), b) = (unsafe { n.as_mut() }, unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let Ok(p) = MountPrepare::from_slice(b) else {
        return TESS_EINVAL;
    };
    n.prepared.retain(|x| x.fs_name != p.fs_name);
    n.prepared.push(p);
    0
}

/// Create the handle for mounting the prepared file system `name`; NULL if
/// it was not prepared.
///
/// # Safety
/// `n` must be live; `name` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_open(
    n: *mut tess_node,
    name: *const u8,
    len: usize,
) -> *mut tess_fs {
    // SAFETY: caller contract.
    let (Some(n), name) = (unsafe { n.as_mut() }, unsafe { slice(name, len) }) else {
        return core::ptr::null_mut();
    };
    let Some(p) = n.prepared.iter().find(|p| p.fs_name.0 == name).cloned() else {
        return core::ptr::null_mut();
    };
    let n = p.disks.len();
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        prep: p,
        data_start: alloc::vec![None; n],
        mkfs: None,
        tok: TokClient::new(),
        held: Vec::new(),
        recovery: false,
        locking: false,
    }))
}

/// Whether `node_id` owns a log slot of the prepared file system `fs_id`
/// (a node without one has no journal to replay).
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_has_slot(
    n: *const tess_node,
    fs_id: *const u8,
    node_id: u32,
) -> bool {
    // SAFETY: caller contract.
    let (Some(n), Some(id)) = (unsafe { n.as_ref() }, unsafe { crate::id16(fs_id) }) else {
        return false;
    };
    n.prepared
        .iter()
        .find(|p| p.fs_id == id)
        .is_some_and(|p| p.slot_nodes.contains(&node_id))
}

/// Create a handle that replays the log slot of failed node `failed` in
/// the prepared file system `fs_id` (§13.2): open and verify its disks
/// like a mount, then drive [`tess_fs_mount`] to completion. NULL if the
/// file system is not prepared or `failed` owns no log slot.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_open_recovery(
    n: *mut tess_node,
    fs_id: *const u8,
    failed: u32,
) -> *mut tess_fs {
    // SAFETY: caller contract.
    let (Some(n), Some(id)) = (unsafe { n.as_mut() }, unsafe { crate::id16(fs_id) }) else {
        return core::ptr::null_mut();
    };
    let Some(mut p) = n.prepared.iter().find(|p| p.fs_id == id).cloned() else {
        return core::ptr::null_mut();
    };
    let Some(slot) = p.slot_nodes.iter().position(|x| *x == failed) else {
        return core::ptr::null_mut();
    };
    p.slot = slot as u16;
    let nd = p.disks.len();
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        prep: p,
        data_start: alloc::vec![None; nd],
        mkfs: None,
        tok: TokClient::new(),
        held: Vec::new(),
        recovery: true,
        locking: false,
    }))
}

/// Create a handle that formats a new file system from a Wire-encoded
/// [`Mkfs`]. Open its disks like a mount, then call [`tess_fs_mkfs`].
///
/// # Safety
/// `blob` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_open_mkfs(blob: *const u8, len: usize) -> *mut tess_fs {
    // SAFETY: caller contract.
    let Ok(req) = Mkfs::from_slice(unsafe { slice(blob, len) }) else {
        return core::ptr::null_mut();
    };
    let n = req.disks.len();
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        prep: req.prepare(),
        data_start: alloc::vec![None; n],
        mkfs: Some(MkfsJob {
            req,
            labels: alloc::vec![None; n],
            ios: VecDeque::new(),
            started: false,
        }),
        tok: TokClient::new(),
        held: Vec::new(),
        recovery: false,
        locking: false,
    }))
}

/// Queue the writes formatting the file system. Every disk's label must
/// have been passed to [`tess_fs_disk_label`]. Returns `TESS_NEED_IO`
/// while writes are queued; 0 once they were all handed out.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_mkfs(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(job) = (unsafe { fs(f) }).and_then(|f| f.mkfs.as_mut()) else {
        return TESS_EINVAL;
    };
    if job.started {
        return if job.ios.is_empty() { 0 } else { TESS_NEED_IO };
    }
    let mut disks = Vec::new();
    for (d, l) in job.req.disks.iter().zip(&job.labels) {
        let Some(l) = l else { return TESS_EINVAL };
        disks.push(CoreMkfsDisk {
            label: *l,
            fg: d.fg,
        });
    }
    let r = &job.req;
    let mut p = MkfsParams::new(r.fs_id, &r.fs_name.0, r.hash_salt, r.log_slots, r.now_ns);
    p.journal_bytes = r.journal_bytes;
    match mkfs(&p, &disks) {
        Ok(ios) => {
            job.ios = ios.into();
            job.started = true;
            TESS_NEED_IO
        }
        Err(e) => errno(e),
    }
}

/// Verify the two label copies read from disk `index` (`LABEL_SIZE` bytes
/// each, §6.1): the label must name this disk's NSD, file system and disk
/// index.
///
/// # Safety
/// `f` must be live; `a` and `b` readable for `LABEL_SIZE` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_label(
    f: *mut tess_fs,
    index: u32,
    a: *const u8,
    b: *const u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let n = tess_format::label::LABEL_SIZE;
    // SAFETY: caller contract.
    let (a, b) = unsafe { (slice(a, n), slice(b, n)) };
    let Ok((l, _)) = NsdLabel::choose(a, b) else {
        return errno(FsError::Corrupt);
    };
    let Some(d) = f.prep.disks.iter().find(|d| d.index == index) else {
        return TESS_EINVAL;
    };
    if let Some(job) = f.mkfs.as_mut() {
        // Formatting: the NSD must belong to the cluster and be free.
        if l.nsd_id != d.nsd_id || l.cluster_id != job.req.cluster_id || l.fs_id != [0; 16] {
            return errno(FsError::Inval);
        }
        return match job.labels.get_mut(index as usize - 1) {
            Some(s) => {
                *s = Some(l);
                0
            }
            None => TESS_EINVAL,
        };
    }
    if l.nsd_id != d.nsd_id || l.fs_id != f.prep.fs_id || l.disk_index != index {
        return errno(FsError::Inval);
    }
    match f.data_start.get_mut(index as usize - 1) {
        Some(s) => {
            *s = Some(l.data_start);
            0
        }
        None => TESS_EINVAL,
    }
}

/// # Safety
/// `f` must come from [`tess_fs_open`] and is invalid afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_free(f: *mut tess_fs) {
    if !f.is_null() {
        // SAFETY: created by `Box::into_raw` in `tess_fs_open`.
        drop(unsafe { Box::from_raw(f) });
    }
}

/// Number of disks of the file system.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_n_disks(f: *mut tess_fs) -> u32 {
    // SAFETY: caller contract.
    unsafe { fs(f) }.map_or(0, |f| f.prep.disks.len() as u32)
}

/// Local device path of disk `index` (1-based) into `buf` (not
/// NUL-terminated); returns its length, 0 if the disk is not local, or a
/// negative errno.
///
/// # Safety
/// `f` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_path(
    f: *mut tess_fs,
    index: u32,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = f.prep.disks.iter().find(|d| d.index == index) else {
        return TESS_EINVAL;
    };
    let p = &d.dev.0;
    if p.len() > cap || buf.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: `buf` is writable for `cap >= p.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), buf, p.len()) };
    p.len() as i32
}

/// The NSD id of disk `index` into `out[16]`.
///
/// # Safety
/// `f` must be live; `out` writable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_nsd(f: *mut tess_fs, index: u32, out: *mut u8) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = f.prep.disks.iter().find(|d| d.index == index) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: `out` is writable for 16 bytes.
    unsafe { core::ptr::copy_nonoverlapping(d.nsd_id.as_ptr(), out, 16) };
    0
}

/// Pop the next I/O request; false when the queue is empty.
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_pop_io(f: *mut tess_fs, out: *mut tess_io) -> bool {
    // SAFETY: caller contract.
    let (Some(f), Some(out)) = (unsafe { fs(f) }, unsafe { out.as_mut() }) else {
        return false;
    };
    let next = match f.mkfs.as_mut() {
        Some(j) => j.ios.pop_front(),
        None => f.fs.as_mut().and_then(Fs::pop_io),
    };
    let Some(r) = next else {
        return false;
    };
    let mut io = tess_io {
        kind: 0,
        disk: 0,
        off: 0,
        len: 0,
        data: core::ptr::null(),
    };
    match r {
        IoReq::Read { loc, len } => {
            io.kind = TESS_IO_READ;
            (io.disk, io.off, io.len) = (loc.disk, loc.off, u64::from(len));
        }
        IoReq::Write { loc, data } => {
            io.kind = TESS_IO_WRITE;
            (io.disk, io.off, io.len) = (loc.disk, loc.off, data.len() as u64);
            f.held = data;
            io.data = f.held.as_ptr();
        }
        IoReq::Zero { loc, len } => {
            io.kind = TESS_IO_ZERO;
            (io.disk, io.off, io.len) = (loc.disk, loc.off, len);
        }
        IoReq::Flush { disk } => {
            io.kind = TESS_IO_FLUSH;
            io.disk = disk;
        }
    }
    *out = io;
    true
}

/// Result of a `TESS_IO_READ`.
///
/// # Safety
/// `f` must be live; `data` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fill(
    f: *mut tess_fs,
    disk: u32,
    off: u64,
    data: *const u8,
    len: usize,
) {
    // SAFETY: caller contract.
    if let Some(f) = unsafe { fs(f) } {
        // SAFETY: caller contract.
        let b = unsafe { slice(data, len) };
        let mut v = Vec::new();
        let Some(x) = f.fs.as_mut() else { return };
        // Reads only come from mounts; mkfs never reads.
        if v.try_reserve_exact(b.len()).is_err() {
            x.io_error();
            return;
        }
        v.extend_from_slice(b);
        x.fill(Loc::new(disk, off), v);
    }
}

/// An I/O request failed; the file system refuses further changes.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_io_error(f: *mut tess_fs) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else { return };
    if let Some(j) = f.mkfs.as_mut() {
        // Abandon the format; the disks keep their free labels because
        // labels are written last.
        j.ios.clear();
    }
    if let Some(x) = f.fs.as_mut() {
        x.io_error();
    }
}

/// Advance the mount.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_mount(f: *mut tess_fs, now: tess_ts) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if f.mkfs.is_some() {
        return TESS_EINVAL;
    }
    if f.fs.is_none() {
        let mut disks = Vec::new();
        for (d, s) in f.prep.disks.iter().zip(&f.data_start) {
            let Some(s) = s else {
                // Every disk's label must be verified first.
                return TESS_EINVAL;
            };
            disks.push(MountDisk {
                index: d.index,
                nsd_id: d.nsd_id,
                data_start: *s,
            });
        }
        let p = &f.prep;
        f.fs = Some(if f.recovery {
            Fs::recovery(p.fs_id, p.slot, disks, RECOVERY_CACHE_BYTES)
        } else {
            Fs::new(p.fs_id, p.slot, p.node_pos, p.n_nodes, disks, CACHE_BYTES)
        });
        if let Some(x) = f.fs.as_mut() {
            x.set_locking(f.locking);
        }
    }
    result(f.fs().and_then(|x| x.mount(ts(now))), |_| ())
}

/// File system block size (valid after mount).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_block_size(f: *mut tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, Fs::block_size)
}

/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getattr(f: *mut tess_fs, ino: u64, out: *mut tess_attr) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(f.fs().and_then(|x| x.getattr(ino)), |a| unsafe {
        put(out, cattr(&a))
    })
}

/// `-ENOENT` if `name` does not exist.
///
/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_lookup(
    f: *mut tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| x.lookup(dir, name)) {
        Ok(Some(a)) => {
            // SAFETY: caller contract.
            unsafe { put(out, cattr(&a)) };
            0
        }
        Ok(None) => errno(FsError::NoEnt),
        Err(e) => errno(e),
    }
}

/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_create(
    f: *mut tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    let n = NewInode {
        mode,
        uid,
        gid,
        rdev,
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.create(dir, name, n, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Remove `name`; `out` receives the victim's attributes (with the new link
/// count).
///
/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_unlink(
    f: *mut tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    rmdir: bool,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.unlink(dir, name, rmdir, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// [`tess_fs_rename`] replaced an existing inode (distinct from
/// [`TESS_NEED_IO`]).
pub const TESS_RENAME_REPLACED: i32 = 2;

/// Rename (`flags`: `RENAME_NOREPLACE`/`RENAME_EXCHANGE`). If an inode
/// was replaced, `victim` receives its attributes with the new link count
/// and the return value is [`TESS_RENAME_REPLACED`]; else 0.
///
/// # Safety
/// `f` must be live; names readable for their lengths; `victim` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_rename(
    f: *mut tess_fs,
    sdir: u64,
    sname: *const u8,
    slen: usize,
    ddir: u64,
    dname: *const u8,
    dlen: usize,
    flags: u32,
    now: tess_ts,
    victim: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), sn, dn) = (unsafe { fs(f) }, unsafe { slice(sname, slen) }, unsafe {
        slice(dname, dlen)
    }) else {
        return TESS_EINVAL;
    };
    match f
        .fs()
        .and_then(|x| x.rename(sdir, sn, ddir, dn, flags, ts(now)))
    {
        Ok(r) => match r.victim {
            Some(a) => {
                // SAFETY: caller contract.
                unsafe { put(victim, cattr(&a)) };
                TESS_RENAME_REPLACED
            }
            None => 0,
        },
        Err(e) => errno(e),
    }
}

/// Link inode `ino` as `name` in `dir`; `out` receives its attributes.
///
/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_link(
    f: *mut tess_fs,
    ino: u64,
    dir: u64,
    name: *const u8,
    len: usize,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.link(ino, dir, name, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Create a symbolic link `name` in `dir` to `target`.
///
/// # Safety
/// `f` must be live; `name`/`target` readable for their lengths; `out`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_symlink(
    f: *mut tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    target: *const u8,
    tlen: usize,
    uid: u32,
    gid: u32,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name, target) = (unsafe { fs(f) }, unsafe { slice(name, len) }, unsafe {
        slice(target, tlen)
    }) else {
        return TESS_EINVAL;
    };
    let o = NewLink { uid, gid };
    // SAFETY: caller contract.
    result(
        f.fs()
            .and_then(|x| x.symlink(dir, name, target, o, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Target of symlink `ino` into `buf` (not NUL-terminated); its length
/// goes to `*out_len`.
///
/// # Safety
/// `f` must be live; `buf` writable for `cap` bytes; `out_len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_readlink(
    f: *mut tess_fs,
    ino: u64,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| x.readlink(ino)) {
        Ok(t) if t.len() <= cap && !buf.is_null() => {
            // SAFETY: `buf` is writable for `cap >= t.len()` bytes;
            // `out_len` per caller contract.
            unsafe {
                core::ptr::copy_nonoverlapping(t.as_ptr(), buf, t.len());
                put(out_len, t.len());
            }
            0
        }
        Ok(_) => errno(FsError::NameTooLong),
        Err(e) => errno(e),
    }
}

/// Free an inode whose link count is 0 (from `evict_inode`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_free_inode(f: *mut tess_fs, ino: u64) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.free_inode(ino)), |_| ())
}

/// # Safety
/// `f` must be live; `s` readable; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_setattr(
    f: *mut tess_fs,
    ino: u64,
    s: *const tess_setattr,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(s)) = (unsafe { fs(f) }, unsafe { s.as_ref() }) else {
        return TESS_EINVAL;
    };
    let on = |bit: u32| s.valid & bit != 0;
    let sa = SetAttr {
        mode: on(TESS_SET_MODE).then_some(s.mode),
        uid: on(TESS_SET_UID).then_some(s.uid),
        gid: on(TESS_SET_GID).then_some(s.gid),
        size: on(TESS_SET_SIZE).then_some(s.size),
        atime: on(TESS_SET_ATIME).then(|| ts(s.atime)),
        mtime: on(TESS_SET_MTIME).then(|| ts(s.mtime)),
        ctime: on(TESS_SET_CTIME).then(|| ts(s.ctime)),
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.setattr(ino, sa, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Map logical block `logical` of a regular file. Returns 0 with
/// `*disk == 0` for a hole (without `create`). With `create` a hole is
/// allocated and `*fresh` set; the queued zeroing must run before data is
/// written.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map(
    f: *mut tess_fs,
    ino: u64,
    logical: u64,
    create: bool,
    disk: *mut u32,
    off: *mut u64,
    fresh: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.map(ino, logical, create)), |m| {
        let (l, n) = m.unwrap_or((Loc::new(0, 0), false));
        // SAFETY: caller contract.
        unsafe {
            put(disk, l.disk);
            put(off, l.off);
            put(fresh, n);
        }
    })
}

/// The entry at or after position `pos`; `-ENOENT` at the end.
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_readdir(
    f: *mut tess_fs,
    dir: u64,
    pos: u64,
    out: *mut tess_dirent,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(out)) = (unsafe { fs(f) }, unsafe { out.as_mut() }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| x.readdir(dir, pos, 1)) {
        Ok((v, _)) => match v.first() {
            Some(e) => {
                out.ino = e.ino;
                out.next = e.next;
                out.ftype = e.ftype;
                out.name_len = e.name.len() as u16;
                if let Some(d) = out.name.get_mut(..e.name.len()) {
                    d.copy_from_slice(&e.name);
                }
                0
            }
            None => errno(FsError::NoEnt),
        },
        Err(e) => errno(e),
    }
}

/// Parent of directory `dir`.
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_parent(f: *mut tess_fs, dir: u64, out: *mut u64) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(f.fs().and_then(|x| x.parent(dir)), |p| unsafe {
        put(out, p)
    })
}

/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_statfs(f: *mut tess_fs, out: *mut tess_statfs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.statfs()), |s| {
        let v = tess_statfs {
            block_size: s.block_size,
            blocks: s.blocks,
            free_blocks: s.free_blocks,
            files: s.files,
        };
        // SAFETY: caller contract.
        unsafe { put(out, v) }
    })
}

/// Whether enough metadata is dirty that it should be committed now.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_needs_sync(f: *mut tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs(f) }
        .and_then(|f| f.fs.as_ref())
        .is_some_and(Fs::needs_sync)
}

/// Commit dirty metadata (journal, then home locations).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sync(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.sync()), |_| ())
}

/// Clean unmount.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_unmount(f: *mut tess_fs, now: tess_ts) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.unmount(ts(now))), |_| ())
}

// ---- tokens -------------------------------------------------------------

/// [`tess_fs_tok_pin`] results.
pub const TESS_TOK_PINNED: i32 = 0;
pub const TESS_TOK_ACQUIRE: i32 = 1;
pub const TESS_TOK_REVOKING: i32 = 2;

/// Pin token `(key_type, ino)` in at least `mode` for a local operation,
/// or say what to do instead (`TESS_TOK_*`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_pin(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    want: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let (Some(k), Some(m)) = (key(key_type, ino), mode(want)) else {
        return TESS_EINVAL;
    };
    match f.tok.pin(&k, m) {
        Pin::Pinned => TESS_TOK_PINNED,
        Pin::Acquire => TESS_TOK_ACQUIRE,
        Pin::Revoking => TESS_TOK_REVOKING,
    }
}

/// Release a pin taken by [`tess_fs_tok_pin`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_unpin(f: *mut tess_fs, key_type: u32, ino: u64) {
    // SAFETY: caller contract.
    if let (Some(f), Some(k)) = (unsafe { fs(f) }, key(key_type, ino)) {
        f.tok.unpin(&k);
    }
}

/// Mode currently held (`TESS_MODE_*`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_mode(f: *mut tess_fs, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { fs(f) }, key(key_type, ino)) {
        (Some(f), Some(k)) => mode_c(f.tok.mode(&k)),
        _ => 0,
    }
}

/// Check metadata tokens in every operation (shared mounts, §8.1.1).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_locking(f: *mut tess_fs, on: bool) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else { return };
    f.locking = on;
    if let Some(x) = f.fs.as_mut() {
        x.set_locking(on);
    }
}

/// The token the last operation needs ([`TESS_NEED_TOK`]); false if none.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_want_tok(
    f: *mut tess_fs,
    key_type: *mut u32,
    ino: *mut u64,
    want: *mut u32,
) -> bool {
    // SAFETY: caller contract.
    let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) else {
        return false;
    };
    let Some((k, m)) = x.want_tok() else {
        return false;
    };
    let Some((kt, id)) = crate::key_c(&k) else {
        return false;
    };
    // SAFETY: caller contract.
    unsafe {
        put(key_type, kt);
        put(ino, id);
        put(want, mode_c(m));
    }
    true
}

/// A core operation finished (not `TESS_NEED_TOK`/`TESS_NEED_IO`): the
/// metadata tokens it waited for may be revoked without grace.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_used(f: *mut tess_fs) {
    // SAFETY: caller contract.
    if let Some(f) = unsafe { fs(f) } {
        f.tok.used(|k| !k.is_range());
    }
}

/// Answer a new token server's `TokReport` with the tokens this mount
/// holds (§13.3).
///
/// # Safety
/// `f` and `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_report(
    f: *mut tess_fs,
    n: *mut tess_node,
    from: u32,
    xid: u64,
) {
    // SAFETY: caller contract.
    let (Some(f), Some(n)) = (unsafe { fs(f) }, unsafe { node(n) }) else {
        return;
    };
    n.svc.tok_report_reply(from, xid, f.tok.report());
}

/// Answer a `TokReport` for a file system not mounted here (nothing held).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_report_none(n: *mut tess_node, from: u32, xid: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.tok_report_reply(from, xid, Vec::new());
    }
}

/// Whether `key_type` is a metadata token (not a file range token).
#[unsafe(no_mangle)]
pub extern "C" fn tess_key_is_meta(key_type: u32) -> bool {
    key_type != crate::TESS_KEY_RANGE
}

/// A grant arrived (`TESS_ACT_TOK_DONE`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_granted(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    got: u32,
    seq: u64,
) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else { return };
    if let (Some(k), Some(m)) = (key(key_type, ino), mode(got)) {
        f.tok.granted(k, m, seq);
        if !k.is_range()
            && let Some(x) = f.fs.as_mut()
        {
            let _ = x.tok_changed(k, f.tok.mode(&k));
        }
    }
}

/// Start a revoke. Returns -1 to wait and retry (local users pin the
/// token, or it was granted moments ago and `force` is false), else the
/// held mode (`TESS_MODE_*`): the caller makes the covered state durable or
/// invalid, then calls [`tess_fs_tok_end_revoke`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_begin_revoke(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    force: bool,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(k)) = (unsafe { fs(f) }, key(key_type, ino)) else {
        return TESS_EINVAL;
    };
    match f.tok.begin_revoke(&k, force) {
        Revoke::Wait => -1,
        Revoke::Proceed { held } => mode_c(held) as i32,
    }
}

/// Finish a revoke keeping `kept`; writes the grant seq to answer with.
///
/// # Safety
/// `f` must be live; `seq` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_end_revoke(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    kept: u32,
    seq: *mut u64,
) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else { return };
    if let (Some(k), Some(m)) = (key(key_type, ino), mode(kept)) {
        if !k.is_range()
            && let Some(x) = f.fs.as_mut()
            && x.tok_changed(k, m).is_err()
        {
            // Dirty units under a token given up (the sync failed): the
            // cache can no longer be trusted.
            x.io_error();
            let _ = x.invalidate();
        }
        let r = f.tok.end_revoke(0, k, m);
        // SAFETY: caller contract.
        unsafe { put(seq, r.seq) };
    }
}

/// Make replay of this node's journal a no-op (after a sync), before the
/// metadata token is given up.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_checkpoint(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(Fs::checkpoint), |_| ())
}

/// The node was expelled (§13.7): the mount fails every further
/// operation, and its tokens are forgotten without being given back (the
/// token server already recovered them).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_expel(f: *mut tess_fs) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else { return };
    if let Some(x) = f.fs.as_mut() {
        x.io_error();
        x.toks_lost();
    }
    let _ = f.tok.take_all();
}

/// Drop all clean cached metadata after losing the metadata token.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_invalidate(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(Fs::invalidate), |_| ())
}

/// Give every token back to the token server (unmount). Needs both the
/// mount's and the node's lock.
///
/// # Safety
/// `f` and `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_release_all(f: *mut tess_fs, n: *mut tess_node) {
    // SAFETY: caller contract.
    let (Some(f), Some(n)) = (unsafe { fs(f) }, unsafe { node(n) }) else {
        return;
    };
    let r = f.tok.take_all();
    let ts = n
        .prepared
        .iter()
        .find(|p| p.fs_id == f.prep.fs_id)
        .map_or(f.prep.token_server, |p| p.token_server);
    n.svc.tok_relinquish(ts, f.prep.fs_id, r);
}

/// Token server and file system id of the mount (`fs_id` writable for 16
/// bytes).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_ids(f: *mut tess_fs, fs_id: *mut u8) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return 0;
    };
    if !fs_id.is_null() {
        // SAFETY: writable for 16 bytes.
        unsafe { core::ptr::copy_nonoverlapping(f.prep.fs_id.as_ptr(), fs_id, 16) };
    }
    f.prep.token_server
}

/// NSD server of disk `index` (0 if local).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_server(f: *mut tess_fs, index: u32) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return 0;
    };
    f.prep
        .disks
        .iter()
        .find(|d| d.index == index)
        .map_or(0, |d| if d.dev.0.is_empty() { d.server } else { 0 })
}
