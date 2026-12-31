//! File system entry points (§11.2): mount preparation, the mounted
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
use tess_core::fs::{
    Attr, Fs as RawFs, FsError, IoReq, MountDisk, NewInode, NewLink, OpCtx, OpRead, ReadEnd,
    SetAttr,
};
use tess_format::inode::Ts;
use tess_format::label::NsdLabel;
use tess_proto::ctl::{Mkfs, MountPrepare};
use tess_proto::types::{Mode, Range64, TokenKey};
use tess_proto::wire::Wire;

type Fs = RawFs<crate::sync::KernelLock>;

use crate::{TESS_EINVAL, key, mode, mode_c, node, slice, tess_node};
use tess_core::tok::{Pin, RECLAIM_BATCH, ReclaimNext, ReclaimPass, Revoke, TokClient};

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
/// A disk added while mounted must be opened first (`tess_fs_n_disks`
/// grew; then `tess_fs_disk_join`), then retry.
pub const TESS_NEED_DISK: i32 = 4;
/// The periodic commit's I/O is running without the mount lock
/// ([`tess_fs_sync_begin`]): wait until it ended, then retry.
pub const TESS_NEED_COMMIT: i32 = 5;
/// Data the write cache logged must be written home first (§8.6): wait
/// for a piece to be retired ([`tess_fs_data_retired`]), then retry.
pub const TESS_NEED_DRAIN: i32 = 6;
/// Pool space is low and the allocation manager summary should be refreshed
/// before reclaiming regions or returning `ENOSPC` (§10.7): send an
/// `AllocReport` and retry.
pub const TESS_NEED_ALLOC: i32 = 7;
/// Concurrent shared-read (`&Fs`) fast path missed cache or token: fall back
/// to the exclusive `TESS_RUN_RD` path (§11.2).
pub const TESS_RO_MISS: i32 = 8;
/// Concurrent `&Fs` operation cannot run right now (geometry reload, degraded
/// disk missed-update tracking, or replicated write-intent needed): fall back
/// to the exclusive mount-lock path once (§11.2).
pub const TESS_NEED_EXCL: i32 = 9;
/// Number of independent local token cache buckets per mount (§11.2).
pub const TESS_LOCAL_TOK_BUCKETS: usize = 64;
const _: () = assert!(TESS_LOCAL_TOK_BUCKETS == tess_core::tok::NUM_LOCAL_TOK_BUCKETS);
/// Disk states (`MountDisk.state`).
/// `tess_fs_map` modes: look up only; allocate a hole (zeroed); allocate
/// for a write of the whole block (unwritten until `tess_fs_written`).
pub const TESS_MAP_READ: u32 = 0;
pub const TESS_MAP_WRITE: u32 = 1;
pub const TESS_MAP_WHOLE: u32 = 2;
/// Largest inline payload stored in a regular file's inode record (768 B for
/// 1024-byte inodes, up to 1792 B for 2048-byte inodes, §7.5).
pub const TESS_INLINE_MAX: usize = 1792;
pub const TESS_DISK_UP: u32 = 0;
pub const TESS_DISK_DOWN: u32 = 1;
pub const TESS_DISK_RECOVERING: u32 = 2;
pub const TESS_DISK_REMOVED: u32 = 3;
/// Most mirror members of a disk.
pub const TESS_MAX_MIRRORS: u32 = 1;
const _: () = assert!(
    TESS_DISK_UP == tess_proto::ctl::disk_state::UP as u32
        && TESS_DISK_DOWN == tess_proto::ctl::disk_state::DOWN as u32
        && TESS_DISK_RECOVERING == tess_proto::ctl::disk_state::RECOVERING as u32
        && TESS_DISK_REMOVED == tess_proto::ctl::disk_state::REMOVED as u32
        && TESS_MAX_MIRRORS == tess_proto::ctl::MAX_MIRRORS as u32
);

pub const TESS_IO_READ: u32 = 1;
pub const TESS_IO_WRITE: u32 = 2;
pub const TESS_IO_ZERO: u32 = 3;
pub const TESS_IO_FLUSH: u32 = 4;
pub const TESS_IO_COPY: u32 = 5;
/// Flush every disk with writes no flush covers yet ([`IoReq::FlushData`]).
pub const TESS_IO_FLUSH_DATA: u32 = 6;
/// Flush every disk with file data writes no flush covers yet, not the
/// units written home nor the write cache's pieces ([`IoReq::FlushFiles`]).
pub const TESS_IO_FLUSH_FILES: u32 = 7;

/// [`tess_fs_read_end`]: the read was installed in the cache.
pub const TESS_READ_INSTALLED: i32 = 0;
/// [`tess_fs_read_end`]: a unit it read changed while it ran; dropped.
pub const TESS_READ_STALE: i32 = 1;
/// [`tess_fs_read_end`]: it failed and that is an I/O error.
pub const TESS_READ_FAILED: i32 = 2;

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
    cache_bytes: usize,
    prep: MountPrepare,
    /// `data_start` per disk (index − 1), from its verified label.
    data_start: Vec<Option<u64>>,
    /// Smallest `data_end` of the verified labels of each disk's members.
    data_end: Vec<u64>,
    /// Set for a handle that formats instead of mounting.
    mkfs: Option<MkfsJob>,
    /// This node's tokens of the file system (§9.3), heap-allocated outside
    /// `tess_fs` so `tok_rwsem`-guarded token-only entry points never form
    /// `&tess_fs` or `&mut tess_fs` concurrently with `meta_rwsem` holders.
    tok: *mut TokClient,
    held: Vec<u8>,
    /// Replays a failed node's log slot instead of mounting.
    recovery: bool,
    /// Check metadata tokens (applied when the core handle is created).
    locking: bool,
    defer_commit: bool,
    /// `errors=shutdown` instead of the default `errors=remount-ro`.
    errors_shutdown: bool,
    /// Report of the last [`tess_fs_fsck`].
    report: Option<tess_core::fs::fsck::Report>,
    /// Encoded reply of the last request ([`tess_fs_take_reply`]).
    reply: Vec<u8>,
    /// Set for a handle that adds its last disk.
    add: Option<AddJob>,
    /// A recovery handle: files whose range token the failed node held in
    /// XW (this node's token server table, §12.4a).
    recover_files: alloc::collections::BTreeSet<u64>,
    /// POSIX locks this mount holds (node 0 = this node), reported to a
    /// new lock home (§11.9).
    plocks: tess_core::plock::HeldLocks,
    /// Opaque pointer to the kernel mount's `meta_rwsem` for lockdep assertions
    /// in `fs_mut` / `fs_shared` (null in user-space tests and before mount setup).
    lock_ctx: *const core::ffi::c_void,
}

#[cfg(target_os = "none")]
unsafe extern "C" {
    fn tess_kabi_assert_meta_write(rwsem: *const core::ffi::c_void);
    fn tess_kabi_assert_meta_read(rwsem: *const core::ffi::c_void);
}

struct AddJob {
    req: tess_proto::ctl::AddDisk,
    /// Labels of the new disk's members.
    labels: Vec<Option<NsdLabel>>,
    started: bool,
    /// The mount's disks before the add, back if it fails (empty: an add
    /// to an unmounted file system, whose handle goes with it).
    prev: Vec<tess_proto::ctl::MountDisk>,
}

struct MkfsJob {
    req: Mkfs,
    /// Labels per disk (index − 1), read by the C side.
    labels: Vec<Option<NsdLabel>>,
    /// Writes left to perform.
    ios: VecDeque<IoReq>,
    started: bool,
}

impl Drop for tess_fs {
    fn drop(&mut self) {
        if !self.tok.is_null() {
            // SAFETY: `tok` came from `Box::into_raw` at `tess_fs` creation and
            // `Drop` runs exclusively once after unmount.
            drop(unsafe { Box::from_raw(self.tok) });
            self.tok = core::ptr::null_mut();
        }
    }
}

fn new_tok_ptr() -> *mut TokClient {
    Box::into_raw(Box::new(TokClient::new()))
}

impl tess_fs {
    fn fs(&mut self) -> Result<&mut Fs, FsError> {
        self.fs.as_mut().ok_or(FsError::Stale)
    }

    /// Borrow the separately allocated token table immutably.
    ///
    /// # Safety
    /// Caller must hold shared or exclusive token-table access (`tok_rwsem`).
    #[inline]
    unsafe fn tok_ref(&self) -> &TokClient {
        // SAFETY: `tok` is non-null until `Drop`; caller holds token-table lock.
        unsafe { &*self.tok }
    }

    /// Borrow the separately allocated token table mutably.
    ///
    /// # Safety
    /// Caller must hold exclusive token-table access (`tok_rwsem` write).
    #[inline]
    unsafe fn tok_mut(&mut self) -> &mut TokClient {
        // SAFETY: `tok` is non-null until `Drop`; caller holds exclusive token-table lock.
        unsafe { &mut *self.tok }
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
    /// Source of a `TESS_IO_COPY`.
    pub src_disk: u32,
    pub src_off: u64,
    /// The other copies of `disk`/`off` (§12; disk 0: none): written
    /// too, read if the first cannot be.
    pub alt: [tess_copy; 2],
    /// The other copies of the source of a `TESS_IO_COPY`.
    pub src_alt: [tess_copy; 2],
    /// A `TESS_IO_COPY` whose block has a good copy without this one: it may
    /// be missed.
    pub spare: u8,
}

/// One copy of a block (§12): disk 0 for none.
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(non_camel_case_types)]
pub struct tess_copy {
    pub disk: u32,
    pub off: u64,
}

/// Where a block or subblock fragment of file data is: its first copy and the others.
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(non_camel_case_types)]
pub struct tess_loc {
    pub disk: u32,
    /// Mapped byte length (`ptr.nsub * sub_size`, 0 for a hole).
    pub len: u32,
    pub off: u64,
    pub alt: [tess_copy; 2],
    /// The file block (`ino` 0: none): a copy a write misses is reported
    /// for it (`tess_fs_missed_data`).
    pub ino: u64,
    pub logical: u64,
}

fn copies(a: &tess_core::fs::cache::Alts) -> [tess_copy; 2] {
    let mut c = [tess_copy::default(); 2];
    for (x, l) in c.iter_mut().zip(a.0.iter()) {
        *x = tess_copy {
            disk: l.disk,
            off: l.off,
        };
    }
    c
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
    /// `TESS_IFL_*` bits (`chattr`).
    pub flags: u32,
}

/// `chattr` flags in `tess_attr.flags` / `tess_setattr.flags`.
pub const TESS_IFL_IMMUTABLE: u32 = 1 << 2;
pub const TESS_IFL_APPEND: u32 = 1 << 3;
pub const TESS_IFL_NODUMP: u32 = 1 << 4;
pub const TESS_IFL_NOATIME: u32 = 1 << 13;
pub const TESS_IFL_SYNC: u32 = 1 << 14;
/// Transient `tess_attr.flags` bit: inode has no xattrs (`cache_no_acl`, §16.5).
pub const TESS_IFL_NO_XATTR: u32 = 1 << 31;
const _: () = {
    use tess_format::inode::iflags;
    assert!(TESS_IFL_IMMUTABLE == iflags::IMMUTABLE);
    assert!(TESS_IFL_APPEND == iflags::APPEND);
    assert!(TESS_IFL_NODUMP == iflags::NODUMP);
    assert!(TESS_IFL_NOATIME == iflags::NOATIME);
    assert!(TESS_IFL_SYNC == iflags::SYNC);
    assert!(TESS_IFL_NO_XATTR & iflags::ALL == 0);
};

pub const TESS_SET_MODE: u32 = 1;
pub const TESS_SET_UID: u32 = 2;
pub const TESS_SET_GID: u32 = 4;
pub const TESS_SET_SIZE: u32 = 8;
pub const TESS_SET_ATIME: u32 = 16;
pub const TESS_SET_MTIME: u32 = 32;
pub const TESS_SET_CTIME: u32 = 64;
/// With `TESS_SET_SIZE`: a truncate, not an inode writeback (see
/// `SetAttr::truncate`).
pub const TESS_SET_TRUNC: u32 = 128;
/// Set the `chattr` flags (`tess_setattr.flags`).
pub const TESS_SET_FLAGS: u32 = 256;
/// Size and times only grow (inode writeback of part of a file's bytes,
/// §9.2).
pub const TESS_SET_GROW: u32 = 512;
/// Record one uncached read in `FILE_HEAT` (§17.4).
pub const TESS_SET_HEAT: u32 = 1024;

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
    /// With `TESS_SET_FLAGS`: every `TESS_IFL_*` bit.
    pub flags: u32,
    /// When non-zero, fail with `-ESTALE` if the inode's generation differs (§10.4).
    pub expected_gen: u32,
}

/// One mapped extent of a file (fiemap): `len` bytes from logical
/// block `logical`, contiguous on disk `disk` from byte `off` (or inline in
/// the inode record tail when `inline_data` is non-zero).
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_extent {
    pub logical: u64,
    pub off: u64,
    pub len: u64,
    pub disk: u32,
    /// Preallocated, never written (reads see zeroes).
    pub unwritten: bool,
    /// Stored inline in the inode record tail (§7.5).
    pub inline_data: u8,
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
    /// Free blocks usable for file data (`f_bavail`).
    pub avail_blocks: u64,
    pub files: u64,
    /// Inodes not in use (`f_ffree`).
    pub free_files: u64,
}

fn errno(e: FsError) -> i32 {
    match e {
        FsError::Need => TESS_NEED_IO,
        FsError::NeedTok => TESS_NEED_TOK,
        FsError::NeedDisk => TESS_NEED_DISK,
        FsError::NeedCommit => TESS_NEED_COMMIT,
        FsError::NeedDrain => TESS_NEED_DRAIN,
        FsError::NeedAlloc => TESS_NEED_ALLOC,
        FsError::NeedExcl => TESS_NEED_EXCL,
        FsError::NoData => -61,
        FsError::Quota => -122,
        FsError::Xdev => -18,
        FsError::Busy => -16,
        FsError::ReadOnly => -30,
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
        // ENODEV: "descriptor quorum lost" (§7.2).
        FsError::NoQuorum => -19,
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

/// Inode numbers of snapshot files (§16.1): `snapshot id << 40 | ino`
/// (ids below 2^22, user inodes below 2^40). An id names one snapshot
/// forever (slots are reused), so a cached inode of a deleted snapshot
/// goes stale.
pub const TESS_SNAP_SHIFT: u32 = 40;

fn split_view(ino: u64) -> (u64, Option<u64>) {
    match ino >> TESS_SNAP_SHIFT {
        0 => (ino, None),
        id => (ino & ((1 << TESS_SNAP_SHIFT) - 1), Some(id)),
    }
}

fn join_view(ino: u64, view: Option<u64>) -> u64 {
    match view {
        Some(id) => id << TESS_SNAP_SHIFT | ino,
        None => ino,
    }
}

/// Run `g` on the core with the view of the inode number `ino` (live or a
/// snapshot), passing the core's inode number.
fn viewed<R>(
    f: &mut tess_fs,
    ino: u64,
    g: impl FnOnce(&mut Fs, u64) -> Result<R, tess_core::fs::FsError>,
) -> Result<R, tess_core::fs::FsError> {
    let (real, id) = split_view(ino);
    let x = f.fs()?;
    x.set_view(id);
    let r = g(x, real);
    x.set_view(None);
    r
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
        flags: a.flags | if a.no_xattr { TESS_IFL_NO_XATTR } else { 0 },
    }
}

/// Lockless / immutable handle borrow (`&tess_fs`): never forms `&mut tess_fs`,
/// safe under concurrent or lockless callers reading immutable/atomic fields
/// or external-lock-protected state (§11.2).
///
/// # Safety
/// `f` must be null or a live handle from [`tess_fs_open`].
#[inline]
unsafe fn fs_ref<'a>(f: *const tess_fs) -> Option<&'a tess_fs> {
    // SAFETY: caller contract.
    unsafe { f.as_ref() }
}

/// Shared-locked handle borrow (`&tess_fs`): requires `meta_rwsem` read (or
/// write) lock; asserts lockdep in kernel builds.
///
/// # Safety
/// `f` must be null or a live handle with `meta_rwsem` held for read or write.
#[inline]
unsafe fn fs_shared<'a>(f: *const tess_fs) -> Option<&'a tess_fs> {
    // SAFETY: caller contract.
    let tf = unsafe { f.as_ref() }?;
    #[cfg(target_os = "none")]
    if !tf.lock_ctx.is_null() {
        // SAFETY: `lock_ctx` points to the live `meta_rwsem` while mounted.
        unsafe { tess_kabi_assert_meta_read(tf.lock_ctx) };
    }
    Some(tf)
}

/// Exclusive-locked handle borrow (`&mut tess_fs`): requires `meta_rwsem` write
/// lock; asserts `lockdep_assert_held_write` in kernel builds.
///
/// # Safety
/// `f` must be null or a live handle with exclusive `meta_rwsem` write lock.
#[inline]
unsafe fn fs_mut<'a>(f: *mut tess_fs) -> Option<&'a mut tess_fs> {
    // SAFETY: caller contract.
    let tf = unsafe { f.as_mut() }?;
    #[cfg(target_os = "none")]
    if !tf.lock_ctx.is_null() {
        // SAFETY: `lock_ctx` points to the live `meta_rwsem` while mounted.
        unsafe { tess_kabi_assert_meta_write(tf.lock_ctx) };
    }
    Some(tf)
}

/// Borrow the separately allocated token table (`&mut TokClient`) via raw
/// pointer projection without forming `&tess_fs` or `&mut tess_fs` (§11.2).
///
/// # Safety
/// `f` must be null or a live handle with exclusive token-table access
/// (`tok_rwsem` write / `tess_tok_all_lock`).
#[inline]
unsafe fn tok_mut_raw<'a>(f: *mut tess_fs) -> Option<&'a mut TokClient> {
    if f.is_null() {
        return None;
    }
    // SAFETY: `f` is live and `tok` pointer is immutable from creation until `Drop`.
    let ptr = unsafe { core::ptr::addr_of!((*f).tok).read() };
    // SAFETY: caller holds exclusive token-table lock; separate heap allocation.
    unsafe { ptr.as_mut() }
}

/// Borrow the separately allocated token table (`&TokClient`) via raw pointer
/// projection without forming `&tess_fs` (§11.2).
///
/// # Safety
/// `f` must be null or a live handle with token-table access (`tok_rwsem`).
#[inline]
unsafe fn tok_ref_raw<'a>(f: *const tess_fs) -> Option<&'a TokClient> {
    if f.is_null() {
        return None;
    }
    // SAFETY: `f` is live and `tok` pointer is immutable from creation until `Drop`.
    let ptr = unsafe { core::ptr::addr_of!((*f).tok).read() };
    // SAFETY: caller holds token-table lock; separate heap allocation.
    unsafe { ptr.as_ref() }
}

/// Backwards-compatible alias for [`fs_mut`] on exclusive entry points.
///
/// # Safety
/// `f` must be a live handle from [`tess_fs_open`] under exclusive mount lock.
#[inline]
unsafe fn fs<'a>(f: *mut tess_fs) -> Option<&'a mut tess_fs> {
    // SAFETY: caller contract.
    unsafe { fs_mut(f) }
}

/// Bind or clear the kernel mount's `meta_rwsem` pointer used for lockdep
/// assertions in [`fs_mut`] and [`fs_shared`].
///
/// # Safety
/// `f` must be live; `rwsem` must be null or outlive the binding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_lock_ctx(f: *mut tess_fs, rwsem: *const core::ffi::c_void) {
    // SAFETY: called during single-threaded mount init and teardown.
    if let Some(tf) = unsafe { f.as_mut() } {
        tf.lock_ctx = rwsem;
    }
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
    // From a configuration older than the view installed: its roles are over
    // (§15.2).
    if p.epoch < n.svc.node().epoch() {
        return crate::TESS_ESTALE;
    }
    n.prepared.retain(|x| x.fs_name != p.fs_name);
    n.prepared.push(p);
    if n.svc.node().local().is_some() {
        crate::sync_roles(n, &[]);
    }
    0
}

/// A new [`MountPrepare`] (Wire-encoded) arrived: if it is for this mount's
/// file system, install its policy (§17.2) and take its disks. Returns
/// 1 if disks were added, `TESS_PREP_MEMBERS` set if copies changed.
///
/// # Safety
/// `f` must be live; `blob` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_prepare_changed(
    f: *mut tess_fs,
    blob: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), b) = (unsafe { fs(f) }, unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let Ok(p) = MountPrepare::from_slice(b) else {
        return TESS_EINVAL;
    };
    if p.fs_id != f.prep.fs_id {
        return 0;
    }
    // Disks added while mounted (§18.2): the C glue opens them, then
    // `tess_fs_disk_join`.
    let mut grown = i32::from(extend_disks(f, &p));
    // Copies added to or dropped from disks (`tess fs set-copies`): the C
    // glue adds new members (`tess_disks_members`); dropped ones are no
    // longer in the prepare, so their state reads as down.
    if p.n_disks() == f.prep.n_disks() && p.disks != f.prep.disks {
        // A copy keeps its place: members are only appended or dropped, and a
        // removed disk may lose its NSD id once deleted from configuration.
        let same = f.prep.disks.iter().all(|d| {
            p.disks
                .iter()
                .filter(|e| e.index == d.index && e.member == d.member)
                .all(|e| e.nsd_id == d.nsd_id || e.state == tess_proto::ctl::disk_state::REMOVED)
        });
        if same {
            f.prep.disks = p.disks.clone();
            grown |= TESS_PREP_MEMBERS;
        }
    }
    f.prep.data_copies = p.data_copies;
    f.prep.meta_copies = p.meta_copies;
    f.prep.read_first = p.read_first;
    f.prep.write_cache = p.write_cache;
    f.prep.dir_ship = p.dir_ship;
    f.prep.attr_probe = p.attr_probe;
    f.prep.file_ship = p.file_ship;
    f.prep.tiering = p.tiering;
    f.prep.fileset_links = p.fileset_links;
    f.prep.subblocks = p.subblocks;
    f.prep.dir_inline = p.dir_inline;
    f.prep.logical_log = p.logical_log;
    f.prep.level15 = p.level15;
    f.prep.file_heat_period_mins = p.file_heat_period_mins;
    f.prep.file_heat_loss_pct = p.file_heat_loss_pct;
    if let Some(x) = f.fs.as_mut() {
        x.set_tiering_allowed(p.tiering);
        x.set_fileset_links_allowed(p.fileset_links);
        x.set_subblocks_allowed(p.subblocks);
        x.set_dir_inline_allowed(p.dir_inline);
        x.set_logical_log_allowed(p.logical_log);
        x.set_level15_allowed(p.level15);
        x.set_file_heat(p.file_heat_period_mins, p.file_heat_loss_pct);
    }
    // Slot owners and manager roles (§9.7, §14.1): a node given a slot since
    // is recovered, and its files' inodes are made, as the owner of that slot.
    f.prep.token_server = p.token_server;
    f.prep.token_managers = p.token_managers.clone();
    f.prep.slot_nodes = p.slot_nodes.clone();
    push_down(f);
    if p.policy == f.prep.policy {
        return grown;
    }
    let Ok(pol) = tess_core::policy::parse(&p.policy.0) else {
        return TESS_EINVAL;
    };
    f.prep.policy = p.policy;
    if let Some(x) = f.fs.as_mut() {
        x.set_policy(pol);
    }
    grown
}

/// Whether reads go to the first copy that is up rather than a local
/// copy first (`readReplicaPolicy=first`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_first(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.is_some_and(|f| f.prep.read_first)
}

/// Tell the core which disks have no member that is up (§6.4): nothing
/// new is allocated on them, so a block's copies go to disks that take
/// writes now.
fn push_down(f: &mut tess_fs) {
    use tess_proto::ctl::disk_state;
    let mut down = alloc::collections::BTreeSet::new();
    let mut rec = alloc::collections::BTreeSet::new();
    for i in 1..=f.prep.n_disks() {
        if !f.prep.members(i).any(|d| d.state == disk_state::UP) {
            down.insert(i);
            if f.prep.members(i).any(|d| d.state == disk_state::RECOVERING) {
                rec.insert(i);
            }
        }
    }
    let (n, m) = (f.prep.data_copies, f.prep.meta_copies);
    // Mounted file systems use lazy commit groups (§8.6).
    let lazy = !f.recovery;
    if let Some(x) = f.fs.as_mut() {
        x.set_lazy_home(lazy);
        x.set_down_disks(down);
        x.set_recovering_disks(rec);
        x.set_default_copies(n);
        x.set_meta_copies(m);
    }
}

/// `tess_fs_prepare_changed`: members of disks changed.
pub const TESS_PREP_MEMBERS: i32 = 2;

/// Take the disks of `p` past those of the handle (the same disks, one or
/// more appended); false if there are none (or `p` is not an extension).
fn extend_disks(f: &mut tess_fs, p: &MountPrepare) -> bool {
    let (old, new) = (f.prep.n_disks(), p.n_disks());
    if new <= old {
        return false;
    }
    let same = f.prep.disks.iter().all(|d| {
        p.disks
            .iter()
            .any(|e| e.index == d.index && e.member == d.member && e.nsd_id == d.nsd_id)
    });
    if !same {
        return false;
    }
    f.prep.disks = p.disks.clone();
    f.data_start.resize(new as usize, None);
    f.data_end.resize(new as usize, u64::MAX);
    true
}

/// Start adding a disk to the file system this handle mounts (§18.2):
/// take the disks of the request's prepare (the new disk last) and the
/// add job, so the new disk's label is checked as one being added. Then
/// the C glue opens the disk, runs [`tess_fs_add_disk`] under the
/// barrier and ends with [`tess_fs_add_end`].
///
/// # Safety
/// `f` must be live; `blob` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_add_begin(f: *mut tess_fs, blob: *const u8, len: usize) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    let Ok(req) = tess_proto::ctl::AddDisk::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    if f.fs.is_none() || f.add.is_some() || req.prepare.fs_id != f.prep.fs_id {
        return TESS_EINVAL;
    }
    let n = req.prepare.n_disks();
    let prev = f.prep.disks.clone();
    // EXDEV: the mount's disks differ from the request's (it was made
    // from another configuration than the one mounted).
    if n != f.prep.n_disks() + 1 || !extend_disks(f, &req.prepare.clone()) {
        return -18;
    }
    let members = f.prep.members(n).count();
    f.add = Some(AddJob {
        req,
        labels: alloc::vec![None; members],
        started: false,
        prev,
    });
    0
}

/// End the add begun by [`tess_fs_add_begin`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_add_end(f: *mut tess_fs) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return;
    };
    let Some(job) = f.add.take() else {
        return;
    };
    // Failed before the disk joined the file system (the core keeps its
    // old geometry then): the mount's disks are those before the add. Kept
    // with the new disk, they differed from the configuration from then
    // on, and every later add here failed (EXDEV), also of the disk
    // another node added at that index.
    let joined =
        f.fs.as_ref()
            .is_some_and(|x| x.n_mount_disks() >= f.prep.n_disks() as usize);
    if !joined && !job.prev.is_empty() {
        let n = job.prev.last().map_or(0, |d| d.index) as usize;
        f.prep.disks = job.prev;
        f.data_start.truncate(n);
        f.data_end.truncate(n);
    }
}

/// Disk `index`, added while mounted by another node, is open here (its
/// members' labels checked; `data_start` from them): it joins the mount.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_join(f: *mut tess_fs, index: u32, data_start: u64) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = f
        .prep
        .disks
        .iter()
        .find(|d| d.index == index && d.member == 0)
    else {
        return TESS_EINVAL;
    };
    let md = MountDisk {
        index,
        nsd_id: d.nsd_id,
        data_start,
    };
    if let Some(s) = f.data_start.get_mut(index as usize - 1) {
        *s = Some(data_start);
    }
    match f.fs.as_mut() {
        Some(x) if x.n_mount_disks() + 1 == index as usize => {
            x.disk_joined(md);
            0
        }
        Some(x) if x.n_mount_disks() >= index as usize => 0,
        _ => TESS_EINVAL,
    }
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
    let n = p.n_disks() as usize;
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        cache_bytes: CACHE_BYTES,
        prep: p,
        data_start: alloc::vec![None; n],
        data_end: alloc::vec![u64::MAX; n],
        mkfs: None,
        tok: new_tok_ptr(),
        plocks: tess_core::plock::HeldLocks::new(),
        lock_ctx: core::ptr::null(),
        held: Vec::new(),
        recovery: false,
        locking: false,
        defer_commit: false,
        errors_shutdown: false,
        report: None,
        reply: Vec::new(),
        add: None,
        recover_files: alloc::collections::BTreeSet::new(),
    }))
}

/// A disk of a prepared file system and its server, used by journal
/// recovery to wait for reachable NSD servers to confirm view drain (§14.4).
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_fs_server {
    pub node: u32,
    /// 1 if `node` is a member of the current view, 0 if unreachable.
    pub reachable: u8,
    pub nsd_id: [u8; 16],
}

/// Fill `out[..cap]` with the non-`Down` disks of the prepared file system
/// `fs_id`, server by server, returning how many there are, also if not all
/// fit. Also writes `*local_node` (if non-null) and `*epoch_out` (if
/// non-null).
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes; `out` writable for `cap`
/// entries when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_fs_nsd_servers(
    n: *const tess_node,
    fs_id: *const u8,
    out: *mut tess_fs_server,
    cap: usize,
    local_node: *mut u32,
    epoch_out: *mut u64,
) -> u32 {
    // SAFETY: caller contract.
    let (Some(n), Some(id)) = (unsafe { n.as_ref() }, unsafe { crate::id16(fs_id) }) else {
        return 0;
    };
    // SAFETY: caller contract: `local_node` writable when non-null.
    if let Some(loc) = unsafe { local_node.as_mut() } {
        *loc = n.svc.node().local().unwrap_or(0);
    }
    // SAFETY: caller contract: `epoch_out` writable when non-null.
    if let Some(ep) = unsafe { epoch_out.as_mut() } {
        *ep = n.svc.node().epoch();
    }
    let Some(p) = n.prepared.iter().find(|p| p.fs_id == id) else {
        return 0;
    };
    if out.is_null() || cap == 0 {
        return 0;
    }
    let mut disks: Vec<_> = p
        .disks
        .iter()
        .filter(|d| {
            d.state != tess_proto::ctl::disk_state::DOWN
                && d.state != tess_proto::ctl::disk_state::REMOVED
        })
        .collect();
    disks.sort_unstable_by_key(|d| d.server);
    for (i, d) in disks.iter().take(cap).enumerate() {
        let reachable = u8::from(n.svc.node().is_member(d.server));
        // SAFETY: `i < cap`, caller guarantees `out` writable for `cap`.
        unsafe {
            *out.add(i) = tess_fs_server {
                node: d.server,
                reachable,
                nsd_id: d.nsd_id,
            };
        }
    }
    disks.len() as u32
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
/// the prepared file system `fs_id` (§8.4): open and verify its disks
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
    let n_disks = p.n_disks() as usize;
    // Files whose copies its writes may have left different (§12.4a):
    // those whose range token it held in XW across all token manager shards
    // (nobody gets them until the recovery is done). A file it gave up had
    // its writes finished first.
    let recover_files = n.svc.recover_xw_files(&id, failed);
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        cache_bytes: RECOVERY_CACHE_BYTES,
        prep: p,
        data_start: alloc::vec![None; n_disks],
        data_end: alloc::vec![u64::MAX; n_disks],
        mkfs: None,
        tok: new_tok_ptr(),
        plocks: tess_core::plock::HeldLocks::new(),
        lock_ctx: core::ptr::null(),
        held: Vec::new(),
        recovery: true,
        locking: false,
        defer_commit: false,
        errors_shutdown: false,
        report: None,
        reply: Vec::new(),
        add: None,
        recover_files,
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
    let prep = req.prepare();
    let n = prep.n_disks() as usize;
    let members = req.disks.len();
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        cache_bytes: CACHE_BYTES,
        prep,
        data_start: alloc::vec![None; n],
        data_end: alloc::vec![u64::MAX; n],
        mkfs: Some(MkfsJob {
            req,
            labels: alloc::vec![None; members],
            ios: VecDeque::new(),
            started: false,
        }),
        tok: new_tok_ptr(),
        plocks: tess_core::plock::HeldLocks::new(),
        lock_ctx: core::ptr::null(),
        held: Vec::new(),
        recovery: false,
        locking: false,
        defer_commit: false,
        errors_shutdown: false,
        report: None,
        reply: Vec::new(),
        add: None,
        recover_files: alloc::collections::BTreeSet::new(),
    }))
}

/// Create the handle that adds the last disk of a Wire-encoded
/// [`AddDisk`](tess_proto::ctl::AddDisk). Open its disks like a mount,
/// mount, then call [`tess_fs_add_disk`] and unmount.
///
/// # Safety
/// `blob` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_open_add_disk(blob: *const u8, len: usize) -> *mut tess_fs {
    // SAFETY: caller contract.
    let Ok(req) = tess_proto::ctl::AddDisk::from_slice(unsafe { slice(blob, len) }) else {
        return core::ptr::null_mut();
    };
    let prep = req.prepare.clone();
    let n = prep.n_disks() as usize;
    let members = prep.members(n as u32).count();
    Box::into_raw(Box::new(tess_fs {
        fs: None,
        cache_bytes: CACHE_BYTES,
        prep,
        data_start: alloc::vec![None; n],
        data_end: alloc::vec![u64::MAX; n],
        mkfs: None,
        tok: new_tok_ptr(),
        plocks: tess_core::plock::HeldLocks::new(),
        lock_ctx: core::ptr::null(),
        held: Vec::new(),
        recovery: false,
        locking: false,
        defer_commit: false,
        errors_shutdown: false,
        report: None,
        reply: Vec::new(),
        recover_files: alloc::collections::BTreeSet::new(),
        // A handle of its own, freed if the add fails: nothing to restore.
        add: Some(AddJob {
            req,
            labels: alloc::vec![None; members],
            started: false,
            prev: Vec::new(),
        }),
    }))
}

/// Add the new disk (after [`tess_fs_mount`]): extend the file system,
/// then queue the new disk's labels. Retry while it returns
/// `TESS_NEED_*`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_add_disk(f: *mut tess_fs, now: tess_ts) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(job) = f.add.as_ref() else {
        return TESS_EINVAL;
    };
    if job.started {
        return 0;
    }
    let index = f.prep.n_disks();
    // ENOKEY: the new disk's label was not read (not opened).
    let Some(Some(first)) = job.labels.first().copied() else {
        return -126;
    };
    let Ok(usage) = tess_format::desc::DiskUsage::from_u8(job.req.usage) else {
        return TESS_EINVAL;
    };
    let new_disk = tess_core::fs::NewDisk {
        nsd_id: first.nsd_id,
        data_start: first.data_start,
        data_end: f
            .data_end
            .get(index as usize - 1)
            .copied()
            .unwrap_or(first.data_end),
        fg: job.req.fg,
        pool: job.req.pool,
        usage,
    };
    let fs_id = f.prep.fs_id;
    let labels = job.labels.clone();
    let r = match f.fs.as_mut() {
        Some(x) => x.add_disk(&new_disk, ts(now)),
        None => return TESS_EINVAL,
    };
    if let Err(e) = r {
        #[cfg(target_os = "none")]
        if !matches!(
            e,
            FsError::Need
                | FsError::NeedTok
                | FsError::NeedDisk
                | FsError::NeedCommit
                | FsError::NeedDrain
        ) {
            let why = f.fs.as_mut().map_or("", |x| x.take_why());
            crate::kernel::klog(&alloc::format!(
                "tessera: add disk {index}: {e:?} {why} (mount disks {}, desc set {:?})",
                f.fs.as_ref().map_or(0, |x| x.n_mount_disks()),
                f.fs.as_ref().map(|x| x.desc_disks()),
            ));
        }
        return errno(e);
    }
    // Labels last, after the descriptor naming the disk.
    let mut ios = Vec::new();
    ios.push(IoReq::Flush { disk: index });
    for (m, l) in labels.iter().enumerate() {
        let Some(mut l) = *l else { return TESS_EINVAL };
        l.fs_id = fs_id;
        l.disk_index = index;
        l.label_gen += 1;
        let Ok(bytes) = l.encode_label() else {
            return TESS_EINVAL;
        };
        let Ok(offs) = tess_format::label::label_offsets(l.size_bytes) else {
            return TESS_EINVAL;
        };
        for off in offs {
            ios.push(IoReq::Write {
                loc: tess_core::fs::cache::Loc::new(
                    tess_core::fs::member_disk(index, m as u32),
                    off,
                ),
                data: <[u8]>::to_vec(&bytes),
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
    }
    ios.push(IoReq::Flush { disk: index });
    if let Some(x) = f.fs.as_mut() {
        x.queue_io(ios);
    }
    if let Some(j) = f.add.as_mut() {
        j.started = true;
    }
    TESS_NEED_IO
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
    let mut disks: Vec<CoreMkfsDisk> = Vec::new();
    let cap = job.req.max_disk_bytes;
    for (d, l) in job.req.disks.iter().zip(&job.labels) {
        let Some(l) = l else { return TESS_EINVAL };
        // The data area used ends `cap` bytes in (`--size`).
        let mut l = *l;
        if cap != 0 {
            l.data_end = l.data_end.min(l.data_start.saturating_add(cap));
        }
        let l = &l;
        if d.disk.member != 0 {
            return TESS_EINVAL;
        }
        let mut m = CoreMkfsDisk::new(*l, d.fg);
        m.pool = d.pool;
        let Ok(u) = tess_format::desc::DiskUsage::from_u8(d.usage) else {
            return TESS_EINVAL;
        };
        m.usage = u;
        disks.push(m);
    }
    let r = &job.req;
    let mut p = MkfsParams::new(r.fs_id, &r.fs_name.0, r.hash_salt, r.log_slots, r.now_ns);
    p.journal_bytes = r.journal_bytes;
    // Block copies in the block map (§12).
    p.repl_meta = r.meta_copies.max(1);
    p.max_repl_meta = r.max_meta_copies.max(p.repl_meta);
    p.repl_data = r.data_copies.max(1);
    p.max_repl_data = r.max_data_copies.max(p.repl_data);
    p.log_copies = r.log_copies;
    if r.inode_size != 0 {
        p.inode_size = r.inode_size;
    }
    if r.data_block_shift != 0 {
        p.data_block_shift = r.data_block_shift;
    }
    p.n_ino_regions = if r.n_ino_regions == 0 {
        tess_core::fs::mkfs::default_ino_regions(&disks, p.block_shift, p.repl_meta)
    } else {
        r.n_ino_regions
    };
    p.pools = r
        .pools
        .iter()
        .map(|n| tess_core::fs::mkfs::PoolSpec { name: n.0.clone() })
        .collect();
    p.default_pool = r.default_pool;
    p.fast_tier_pool = r.fast_tier_pool;
    p.quota = r.quota;
    p.data_csum = r.data_csum;
    match mkfs(&p, &disks) {
        Ok(ios) => {
            job.ios = ios.into();
            job.started = true;
            TESS_NEED_IO
        }
        Err(e) => errno(e),
    }
}

/// Verify the two label copies read from member `member` of disk `index`
/// (`LABEL_SIZE` bytes each, §6.1): the label must name this NSD, file
/// system and disk index.
///
/// # Safety
/// `f` must be live; `a` and `b` readable for `LABEL_SIZE` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_label(
    f: *mut tess_fs,
    index: u32,
    member: u32,
    a: *const u8,
    b: *const u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_mut(f) }) else {
        return TESS_EINVAL;
    };
    let n = tess_format::label::LABEL_SIZE;
    // SAFETY: caller contract.
    let (a, b) = unsafe { (slice(a, n), slice(b, n)) };
    let Ok((l, _)) = NsdLabel::choose(a, b) else {
        return errno(FsError::Corrupt);
    };
    let Some(pos) = f
        .prep
        .disks
        .iter()
        .position(|d| d.index == index && u32::from(d.member) == member)
    else {
        return TESS_EINVAL;
    };
    let Some(d) = f.prep.disks.get(pos) else {
        return TESS_EINVAL;
    };
    if let Some(job) = f.add.as_mut()
        && index == f.prep.n_disks()
    {
        // The disk being added: free, or labelled for this very disk by
        // an interrupted add.
        let free = l.fs_id == [0; 16];
        let ours = l.fs_id == f.prep.fs_id && l.disk_index == index;
        if l.nsd_id != d.nsd_id || l.cluster_id != job.req.cluster_id || !(free || ours) {
            return errno(FsError::Inval);
        }
        if let Some(s) = job.labels.get_mut(member as usize) {
            *s = Some(l);
        }
        if let Some(e) = f.data_end.get_mut(index as usize - 1) {
            *e = (*e).min(l.data_end);
        }
        return match f.data_start.get_mut(index as usize - 1) {
            Some(Some(s)) if *s != l.data_start => errno(FsError::Corrupt),
            Some(s) => {
                *s = Some(l.data_start);
                0
            }
            None => TESS_EINVAL,
        };
    }
    if let Some(job) = f.mkfs.as_mut() {
        // Formatting: the NSD must belong to the cluster and be free
        // (or, with `force`, belong to a file system no longer configured).
        if l.nsd_id != d.nsd_id
            || l.cluster_id != job.req.cluster_id
            || (l.fs_id != [0; 16] && !job.req.force)
        {
            return errno(FsError::Inval);
        }
        return match job.labels.get_mut(pos) {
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
    if let Some(e) = f.data_end.get_mut(index as usize - 1) {
        *e = (*e).min(l.data_end);
    }
    match f.data_start.get_mut(index as usize - 1) {
        Some(Some(s)) if *s != l.data_start => errno(FsError::Corrupt),
        Some(s) => {
            *s = Some(l.data_start);
            0
        }
        None => TESS_EINVAL,
    }
}

/// Check the two label copies of an NSD opened after the mount (a mirror
/// member that comes back): it must name `nsd_id`, file system `fs_id`
/// and disk `index`. Writes its `data_start`.
///
/// # Safety
/// `a`, `b` readable for `LABEL_SIZE`; ids for 16 bytes; `data_start`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_label_verify(
    a: *const u8,
    b: *const u8,
    nsd_id: *const u8,
    fs_id: *const u8,
    index: u32,
    data_start: *mut u64,
) -> i32 {
    let n = tess_format::label::LABEL_SIZE;
    // SAFETY: caller contract.
    let (a, b) = unsafe { (slice(a, n), slice(b, n)) };
    // SAFETY: caller contract.
    let (Some(nsd), Some(fs)) = (unsafe { crate::id16(nsd_id) }, unsafe {
        crate::id16(fs_id)
    }) else {
        return TESS_EINVAL;
    };
    match NsdLabel::choose(a, b) {
        Ok((l, _)) if l.nsd_id == nsd && l.fs_id == fs && l.disk_index == index => {
            // SAFETY: caller contract.
            unsafe { put(data_start, l.data_start) };
            0
        }
        Ok(_) => errno(FsError::Inval),
        Err(_) => errno(FsError::Corrupt),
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
pub unsafe extern "C" fn tess_fs_n_disks(f: *const tess_fs) -> u32 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.map_or(0, |f| f.prep.n_disks())
}

/// Number of mirror copies (members) of disk `index`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_n_members(f: *const tess_fs, index: u32) -> u32 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.map_or(0, |f| f.prep.members(index).count() as u32)
}

/// Local device path of disk `index` (1-based) into `buf` (not
/// NUL-terminated); returns its length, 0 if the disk is not local, or a
/// negative errno.
///
/// # Safety
/// `f` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_path(
    f: *const tess_fs,
    index: u32,
    member: u32,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = member_of(&f.prep, index, member) else {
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
pub unsafe extern "C" fn tess_fs_disk_nsd(
    f: *const tess_fs,
    index: u32,
    member: u32,
    out: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = member_of(&f.prep, index, member) else {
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
    *out = to_io(r, &mut f.held);
    true
}

/// `r` as the C side sees it; a write's bytes are kept in `held` until
/// the next one.
fn to_io(r: IoReq, held: &mut Vec<u8>) -> tess_io {
    let mut io = tess_io {
        kind: 0,
        disk: 0,
        off: 0,
        len: 0,
        data: core::ptr::null(),
        src_disk: 0,
        src_off: 0,
        alt: [tess_copy::default(); 2],
        src_alt: [tess_copy::default(); 2],
        spare: 0,
    };
    match r {
        IoReq::Read { loc, len, alt } => {
            io.kind = TESS_IO_READ;
            (io.disk, io.off, io.len) = (loc.disk, loc.off, u64::from(len));
            io.alt = copies(&alt);
        }
        IoReq::Write { loc, data, alt } => {
            io.kind = TESS_IO_WRITE;
            (io.disk, io.off, io.len) = (loc.disk, loc.off, data.len() as u64);
            io.alt = copies(&alt);
            *held = data;
            io.data = held.as_ptr();
        }
        IoReq::Zero { loc, len, alt } => {
            io.kind = TESS_IO_ZERO;
            (io.disk, io.off, io.len) = (loc.disk, loc.off, len);
            io.alt = copies(&alt);
        }
        IoReq::Flush { disk } => {
            io.kind = TESS_IO_FLUSH;
            io.disk = disk;
        }
        IoReq::FlushData => io.kind = TESS_IO_FLUSH_DATA,
        IoReq::FlushFiles => io.kind = TESS_IO_FLUSH_FILES,
        IoReq::Copy {
            from,
            from_alt,
            to,
            alt,
            len,
            spare,
        } => {
            // `off`/`disk` are the destination, the source in `src_*`.
            io.kind = TESS_IO_COPY;
            (io.disk, io.off, io.len) = (to.disk, to.off, len);
            (io.src_disk, io.src_off) = (from.disk, from.off);
            io.alt = copies(&alt);
            io.src_alt = copies(&from_alt);
            io.spare = u8::from(spare);
        }
    }
    io
}

/// The I/O of a commit run without the mount lock
/// ([`tess_fs_sync_begin`]). Opaque.
#[allow(non_camel_case_types)]
pub struct tess_commit {
    c: tess_core::fs::CommitIo,
    /// The disks whose misses its own group lists (none for a checkpoint).
    lists: alloc::collections::BTreeSet<u32>,
    held: Vec<u8>,
    held_batch: Vec<Vec<u8>>,
}

/// Whether commit `c` itself lists the copies it misses on `disk` (it was down
/// when `c` was built): nothing to record then.
///
/// # Safety
/// As [`tess_commit_pop_io`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_commit_lists(c: *const tess_commit, disk: u32) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { c.as_ref() }.is_some_and(|c| c.lists.contains(&disk)))
}

/// Commit every dirty metadata unit, the I/O to be run by the caller
/// without the mount lock (§9.5): `*out` is the commit (NULL: nothing to
/// commit). `full`: the periodic commit's group (flushes every disk first,
/// logs the retirements), else an fsync's, which may be lazy (§8.6). Until [`tess_fs_sync_end`] other operations go on, and any
/// that writes the journal returns [`TESS_NEED_COMMIT`].
///
/// # Safety
/// `f` must be live; `out` writable. Called with the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sync_begin(
    f: *mut tess_fs,
    full: bool,
    out: *mut *mut tess_commit,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(out)) = (unsafe { fs(f) }, unsafe { out.as_mut() }) else {
        return TESS_EINVAL;
    };
    *out = core::ptr::null_mut();
    let r = f
        .fs()
        .and_then(|x| Ok((x.sync_begin(full)?, x.commit_lists())));
    result(r, |(c, lists)| {
        if let Some(c) = c {
            *out = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_commit {
                c,
                lists,
                held: Vec::new(),
                held_batch: Vec::new(),
            }));
        }
    })
}

/// [`tess_fs_sync_begin`] for a token revoke: skips `mark_missed` so
/// revoking one metadata token never acquires unrelated metadata tokens.
///
/// # Safety
/// `f` must be live; `out` writable. Called with the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sync_begin_revoke(
    f: *mut tess_fs,
    out: *mut *mut tess_commit,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(out)) = (unsafe { fs(f) }, unsafe { out.as_mut() }) else {
        return TESS_EINVAL;
    };
    *out = core::ptr::null_mut();
    let r = f
        .fs()
        .and_then(|x| Ok((x.sync_begin_revoke()?, x.commit_lists())));
    result(r, |(c, lists)| {
        if let Some(c) = c {
            *out = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_commit {
                c,
                lists,
                held: Vec::new(),
                held_batch: Vec::new(),
            }));
        }
    })
}

/// Build a journal checkpoint whose disk I/O runs without the mount lock,
/// finished by [`tess_fs_sync_end`] (§9.5). `*out` is NULL when already
/// checkpointed.
///
/// # Safety
/// `f` must be live; `out` writable. Called with the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_checkpoint_begin(
    f: *mut tess_fs,
    out: *mut *mut tess_commit,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(out)) = (unsafe { fs(f) }, unsafe { out.as_mut() }) else {
        return TESS_EINVAL;
    };
    *out = core::ptr::null_mut();
    result(f.fs().and_then(Fs::checkpoint_begin), |c| {
        if let Some(c) = c {
            *out = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_commit {
                c,
                lists: alloc::collections::BTreeSet::new(),
                held: Vec::new(),
                held_batch: Vec::new(),
            }));
        }
    })
}

/// The next I/O of commit `c`, in order (journal pages, a flush, the
/// units home, a flush); false when there is none. A write's data stays
/// valid until the next call.
///
/// # Safety
/// `c` must come from [`tess_fs_sync_begin`] and not be ended; `out`
/// writable. Needs no mount lock (`c` is the caller's alone).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_commit_pop_io(c: *mut tess_commit, out: *mut tess_io) -> bool {
    // SAFETY: caller contract.
    let (Some(c), Some(out)) = (unsafe { c.as_mut() }, unsafe { out.as_mut() }) else {
        return false;
    };
    let Some(r) = c.c.pop_io() else {
        return false;
    };
    *out = to_io(r, &mut c.held);
    true
}

/// Pop up to `max` consecutive write I/Os (each already coalesced up to
/// `MERGE_MAX`) before any flush barrier so the embedder can submit them in
/// parallel (`tess_rw_many`, §8.1). Buffers stay valid until the next call or
/// [`tess_fs_sync_end`]. Returns 0 when the next queued item is not a write.
///
/// # Safety
/// `c` must come from [`tess_fs_sync_begin`] or [`tess_fs_checkpoint_begin`]
/// and not be ended; `out` writable for `max` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_commit_pop_writes(
    c: *mut tess_commit,
    out: *mut tess_io,
    max: u32,
) -> u32 {
    // SAFETY: caller contract.
    let Some(c) = (unsafe { c.as_mut() }) else {
        return 0;
    };
    if out.is_null() || max == 0 {
        return 0;
    }
    c.held_batch.clear();
    let mut n = 0usize;
    while n < max as usize && c.c.peek_is_write() {
        let Some(r) = c.c.pop_io() else {
            break;
        };
        let mut buf = Vec::new();
        let io = to_io(r, &mut buf);
        c.held_batch.push(buf);
        // SAFETY: `n < max` and `out` is writable for `max` entries.
        unsafe { *out.add(n) = io };
        n += 1;
    }
    n as u32
}

/// End commit `c`: its I/O is durable (`ok`), or failed (the file system
/// then accepts no changes, as after a failed sync). Frees `c`.
///
/// # Safety
/// `f` must be live, `c` from [`tess_fs_sync_begin`] on it, not ended.
/// Called with the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sync_end(f: *mut tess_fs, c: *mut tess_commit, ok: bool) {
    if c.is_null() {
        return;
    }
    // SAFETY: `c` came from Box::into_raw in tess_fs_sync_begin.
    let c = unsafe { alloc::boxed::Box::from_raw(c) };
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.sync_end(&c.c, ok);
    }
}

/// A `TESS_IO_READ` failed on every copy: whether that is fine
/// (`Fs::read_failed`: a descriptor copy is missing, quorum decides) or an
/// I/O error.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_failed(
    f: *mut tess_fs,
    disk: u32,
    off: u64,
    len: u64,
) -> bool {
    // SAFETY: caller contract.
    unsafe { fs(f) }
        .and_then(|f| f.fs.as_mut())
        .is_some_and(|x| x.read_failed(Loc::new(disk, off), len))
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

/// Take the read at the head of the queue to run without the mount lock
/// (`Fs::read_begin`, §8.1): false when the next I/O is not a read. Its
/// result goes to [`tess_fs_read_end`] with `*id`, under the mount lock.
///
/// # Safety
/// `f` must be live; `out` and `id` writable. Called with the mount lock
/// held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_begin(
    f: *mut tess_fs,
    out: *mut tess_io,
    id: *mut u64,
) -> bool {
    // SAFETY: caller contract.
    let (Some(f), Some(out), Some(id)) = (unsafe { fs(f) }, unsafe { out.as_mut() }, unsafe {
        id.as_mut()
    }) else {
        return false;
    };
    let Some((i, r)) = f.fs.as_mut().and_then(Fs::read_begin) else {
        return false;
    };
    *id = i;
    *out = to_io(r, &mut f.held);
    true
}

/// The read `id` of [`tess_fs_read_begin`] ended: `data` (`len` bytes)
/// was read, or it failed on every copy (`data` null). Returns
/// [`TESS_READ_INSTALLED`] (only then may its bytes rewrite a bad copy),
/// [`TESS_READ_STALE`] or [`TESS_READ_FAILED`] (the caller reports an I/O
/// error).
///
/// # Safety
/// `f` must be live; `data` null or readable for `len` bytes. Called with
/// the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_end(
    f: *mut tess_fs,
    id: u64,
    data: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) else {
        return TESS_READ_STALE;
    };
    // SAFETY: caller contract.
    let b = (!data.is_null()).then(|| unsafe { slice(data, len) });
    match x.read_end(id, b) {
        ReadEnd::Installed => TESS_READ_INSTALLED,
        ReadEnd::Stale => TESS_READ_STALE,
        ReadEnd::Failed => TESS_READ_FAILED,
    }
}

/// The read `id` of [`tess_fs_read_begin`] was not run (no memory for
/// its buffer): forgotten, nothing installed.
///
/// # Safety
/// `f` must be live. Called with the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_drop(f: *mut tess_fs, id: u64) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.read_drop(id);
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
        // A handle adding a disk mounts the file system without it.
        let skip = if f.add.is_some() { f.prep.n_disks() } else { 0 };
        for (d, s) in f
            .prep
            .disks
            .iter()
            .filter(|d| d.member == 0 && d.index != skip)
            .zip(&f.data_start)
        {
            // A removed disk is never read (§18.2). A disk that is down
            // (every member) is not opened: its block copies are read
            // elsewhere (§12); its data area starts where every NSD
            // label puts it, so its copies' locations stay right.
            let removed = d.state == tess_proto::ctl::disk_state::REMOVED;
            let down = f
                .prep
                .members(d.index)
                .all(|m| m.state == tess_proto::ctl::disk_state::DOWN);
            let Some(s) = s
                .or(removed.then_some(0))
                .or(down.then_some(tess_format::label::DATA_ALIGN))
            else {
                // A label of every disk must be verified first.
                return TESS_EINVAL;
            };
            disks.push(MountDisk {
                index: d.index,
                nsd_id: d.nsd_id,
                data_start: s,
            });
        }
        open_core(f, disks);
        push_down(f);
    }
    result(f.fs().and_then(|x| x.mount(ts(now))), |_| ())
}

/// Create the core handle of `f` over `disks`. Out of line: `Fs` is built
/// on the stack (kernel frame limit in `tess_fs_mount`).
#[inline(never)]
fn open_core(f: &mut tess_fs, disks: Vec<MountDisk>) {
    let p = &f.prep;
    f.fs = Some(if f.recovery {
        Fs::recovery_with_lock(p.fs_id, p.slot, disks, RECOVERY_CACHE_BYTES)
    } else {
        Fs::new_with_lock(
            p.fs_id,
            p.slot,
            p.node_pos,
            p.n_nodes,
            disks,
            f.cache_bytes.max(16 << 20),
        )
    });
    if let Some(x) = f.fs.as_mut() {
        x.set_locking(f.locking);
        x.set_defer_commit(f.defer_commit);
        x.set_ro_on_error(!f.errors_shutdown);
        // tesserad validated the rules; a policy that fails to parse
        // here places nothing.
        install_prep_policy(x, &p.policy.0);
        x.set_tiering_allowed(p.tiering);
        x.set_fileset_links_allowed(p.fileset_links);
        x.set_subblocks_allowed(p.subblocks);
        x.set_dir_inline_allowed(p.dir_inline);
        x.set_logical_log_allowed(p.logical_log);
        x.set_level15_allowed(p.level15);
        x.set_file_heat(p.file_heat_period_mins, p.file_heat_loss_pct);
        x.set_recover_files(core::mem::take(&mut f.recover_files));
    }
}

/// Set the metadata cache capacity (bytes) of `f`, resizing online if already
/// mounted (§11.10).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_cache_bytes(f: *mut tess_fs, bytes: usize) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_mut(f) }) else {
        return;
    };
    let cap = bytes.max(16 << 20);
    f.cache_bytes = cap;
    if !f.recovery
        && let Some(x) = f.fs.as_mut()
    {
        x.set_cache_bytes(cap);
    }
}

#[inline(never)]
fn install_prep_policy(x: &mut Fs, src: &[u8]) {
    x.set_policy(tess_core::policy::parse(src).unwrap_or_default());
}

/// File system regular-file data block size (valid after mount).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_block_size(f: *const tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, Fs::block_size)
}

/// File system system/metadata block size (`64 KiB`, valid after mount; unit
/// of `AllocMap` and `pool_stats` block counts).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sys_block_size(f: *const tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, Fs::sys_block_size)
}

/// File system subblock size (`2 KiB` by default, valid after mount).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sub_size(f: *const tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, Fs::sub_size)
}

/// Conservative lockless check of whether any snapshot may exist on `f`
/// (`1` if snapshots exist or mount state is uncertain, `0` if none exist;
/// §11.6, §16.1).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_has_snaps(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_ref(f) }
            .and_then(|f| f.fs.as_ref())
            .is_none_or(Fs::has_snaps),
    )
}

/// Whether per-file-system data block CRC32C (`INCOMPAT_DATA_CSUM`, §7.6) is enabled.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_has_data_csum(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_ref(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(Fs::has_data_csum),
    )
}

/// Largest file size of the mounted file system (`s_maxbytes`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_max_file_size(f: *const tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, Fs::max_file_size)
}

/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getattr(f: *mut tess_fs, ino: u64, out: *mut tess_attr) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let view = split_view(ino).1;
    result(viewed(f, ino, |x, i| x.getattr(i)), |a| {
        let mut c = cattr(&a);
        c.ino = join_view(c.ino, view);
        // SAFETY: caller contract.
        unsafe { put(out, c) }
    })
}

/// [`tess_fs_getattr`] of an inode about to be changed (not a snapshot's):
/// its record unit is taken in XW at once.
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getattr_for_change(
    f: *mut tess_fs,
    ino: u64,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.getattr_for_change(ino)), |a| {
        // SAFETY: caller contract.
        unsafe { put(out, cattr(&a)) }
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
    let view = split_view(dir).1;
    match viewed(f, dir, |x, d| x.lookup(d, name)).map(|o| {
        o.map(|mut a| {
            a.ino = join_view(a.ino, view);
            a
        })
    }) {
        Ok(Some(a)) => {
            // SAFETY: caller contract.
            unsafe { put(out, cattr(&a)) };
            0
        }
        Ok(None) => errno(FsError::NoEnt),
        Err(e) => errno(e),
    }
}

/// [`tess_fs_lookup`] of the inode number alone (into `*out`), from the
/// directory's blocks: no token on the inode's record. `-ENOENT` if `name`
/// does not exist.
///
/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_lookup_ino(
    f: *mut tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    out: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    let view = split_view(dir).1;
    match viewed(f, dir, |x, d| x.lookup_ino(d, name)) {
        Ok(Some(ino)) => {
            // SAFETY: caller contract.
            unsafe { put(out, join_view(ino, view)) };
            0
        }
        Ok(None) => errno(FsError::NoEnt),
        Err(e) => errno(e),
    }
}

/// Log slot of node `node` (0: none, this node's files).
fn slot_of(f: &tess_fs, node: u32) -> Option<u16> {
    if node == 0 {
        return None;
    }
    let i = f.prep.slot_nodes.iter().position(|x| *x == node)?;
    u16::try_from(i).ok()
}

/// Create `name` in `dir`. `for_node`: 0, or the node a directory
/// metanode creates it for (§9.8): its inode comes from that node's
/// Pending forwarded `DirOp` idempotency tag (§9.8) passed alongside a
/// mutating namespace call so its `DirDedup` entry commits atomically in the
/// same transaction as the directory/inode change.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct tess_dirop_tag {
    pub req_node: u32,
    pub req_inc: u32,
    pub req_seq: u64,
    pub flags: u32,
}

unsafe fn dedup_from_ptr(p: *const tess_dirop_tag) -> Option<tess_core::fs::DirDedupTag> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `p` is readable when non-null.
    let t = unsafe { &*p };
    if t.req_node == 0 || t.req_seq == 0 {
        return None;
    }
    Some(tess_core::fs::DirDedupTag {
        req_node: t.req_node,
        req_inc: t.req_inc,
        req_seq: t.req_seq,
        flags: t.flags,
    })
}

/// Create `name` in `dir`; `for_node` (0 for this node) places the new inode
/// in a record unit of that node's files.
///
/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable; `dedup` NULL or readable.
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
    for_node: u32,
    now: tess_ts,
    dedup: *const tess_dirop_tag,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    let for_slot = slot_of(f, for_node);
    let n = NewInode {
        mode,
        uid,
        gid,
        rdev,
        for_slot,
    };
    // SAFETY: caller contract.
    let tag = unsafe { dedup_from_ptr(dedup) };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| {
            x.set_pending_dedup(tag);
            let r = x.create(dir, name, n, ts(now));
            x.set_pending_dedup(None);
            r
        }),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Create an unnamed regular file with link count 0 (`O_TMPFILE`).
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_create_tmp(
    f: *mut tess_fs,
    dir: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let n = NewInode {
        mode,
        uid,
        gid,
        rdev: 0,
        for_slot: None,
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.create_tmp(dir, n, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Remove `name`; `out` receives the victim's attributes (with the new link
/// count).
///
/// # Safety
/// `f` must be live; `name` readable for `len`; `out` writable; `dedup` NULL or readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_unlink(
    f: *mut tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    rmdir: bool,
    now: tess_ts,
    dedup: *const tess_dirop_tag,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    let tag = unsafe { dedup_from_ptr(dedup) };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| {
            x.set_pending_dedup(tag);
            let r = x.unlink(dir, name, rmdir, ts(now));
            x.set_pending_dedup(None);
            r
        }),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// [`tess_fs_rename`] replaced an existing inode (distinct from
/// [`TESS_NEED_IO`]).
pub const TESS_RENAME_REPLACED: i32 = 2;

/// Rename (`flags`: `RENAME_NOREPLACE`/`RENAME_EXCHANGE`/`RENAME_WHITEOUT`). If an inode
/// was replaced, `victim` receives its attributes with the new link count
/// and the return value is [`TESS_RENAME_REPLACED`]; else 0.
///
/// # Safety
/// `f` must be live; names readable for their lengths; `victim` writable; `dedup` NULL or readable.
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
    dedup: *const tess_dirop_tag,
    victim: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), sn, dn) = (unsafe { fs(f) }, unsafe { slice(sname, slen) }, unsafe {
        slice(dname, dlen)
    }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    let tag = unsafe { dedup_from_ptr(dedup) };
    match f.fs().and_then(|x| {
        x.set_pending_dedup(tag);
        let r = x.rename(sdir, sn, ddir, dn, flags, ts(now));
        x.set_pending_dedup(None);
        r
    }) {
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
/// `f` must be live; `name` readable for `len`; `out` writable; `dedup` NULL or readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_link(
    f: *mut tess_fs,
    ino: u64,
    dir: u64,
    name: *const u8,
    len: usize,
    now: tess_ts,
    dedup: *const tess_dirop_tag,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    let tag = unsafe { dedup_from_ptr(dedup) };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| {
            x.set_pending_dedup(tag);
            let r = x.link(ino, dir, name, ts(now));
            x.set_pending_dedup(None);
            r
        }),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Create a symbolic link `name` in `dir` to `target`; `for_node` as
/// for [`tess_fs_create`].
///
/// # Safety
/// `f` must be live; `name`/`target` readable for their lengths; `out`
/// writable; `dedup` NULL or readable.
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
    for_node: u32,
    now: tess_ts,
    dedup: *const tess_dirop_tag,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name, target) = (unsafe { fs(f) }, unsafe { slice(name, len) }, unsafe {
        slice(target, tlen)
    }) else {
        return TESS_EINVAL;
    };
    let o = NewLink {
        uid,
        gid,
        for_slot: slot_of(f, for_node),
    };
    // SAFETY: caller contract.
    let tag = unsafe { dedup_from_ptr(dedup) };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| {
            x.set_pending_dedup(tag);
            let r = x.symlink(dir, name, target, o, ts(now));
            x.set_pending_dedup(None);
            r
        }),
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
    match viewed(f, ino, |x, i| x.readlink(i)) {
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
pub unsafe extern "C" fn tess_fs_free_inode(f: *mut tess_fs, ino: u64, expected_gen: u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.free_inode_gen(ino, expected_gen)),
        |_| (),
    )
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
        truncate: on(TESS_SET_TRUNC),
        grow: on(TESS_SET_GROW),
        flags: on(TESS_SET_FLAGS).then_some(s.flags & !TESS_IFL_NO_XATTR),
        bump_heat: on(TESS_SET_HEAT),
        expected_gen: s.expected_gen,
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.setattr(ino, sa, ts(now))),
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// The write cache threshold (§8.6, `tess fs set-write-cache`): the most
/// bytes of a block an fsync logs instead of writing them home; 0: off.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_write_cache(f: *const tess_fs) -> u32 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.map_or(0, |f| f.prep.write_cache)
}

/// Whether namespace operations ship to a directory's metanode (§9.8):
/// the cluster's committed feature level is 3 or more.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dir_ship(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.is_some_and(|f| f.prep.dir_ship)
}

/// Whether a `stat` of a file another node writes asks that node for
/// its size and times (DIR `ATTR`, §9.2): the cluster's committed
/// feature level is 4 or more.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_attr_probe(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.is_some_and(|f| f.prep.attr_probe)
}

/// Whether a node writing a file another node holds the inode-object
/// token of asks it to map the blocks (`FMAP`, §9.9) instead of taking
/// the token (cluster feature level 5).
///
/// # Safety
/// `f` must be live or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_file_ship(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }.is_some_and(|f| f.prep.file_ship)
}

/// Log `len` bytes at `data`, of file `ino` at byte `pos` inside one
/// block (whole subblocks), in the next commit group (`Fs::log_data`,
/// §8.6). `*id` 0: not logged (write it the usual way). Else the data is
/// durable once the next `tess_fs_sync` returns; the caller writes it to
/// `*loc` (every copy; the whole block zero-padded around `data` when
/// `*zero_rest` is non-zero) after that, then calls `tess_fs_data_retired`.
/// `*new_block` is non-zero when a new block or subblock fragment was
/// allocated into a hole.
///
/// # Safety
/// `f` must be live; `data` readable for `len` bytes; outputs writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_fs_log_data(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    pos: u64,
    data: *const u8,
    len: usize,
    loc: *mut tess_loc,
    id: *mut u64,
    new_block: *mut u8,
    zero_rest: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if data.is_null() || split_view(ino).1.is_some() {
        return TESS_EINVAL;
    }
    // SAFETY: `data` is readable for `len` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let r = f.fs().and_then(|x| {
        let bs = x.block_size();
        x.log_data_gen(ino, expected_gen, pos, bytes)
            .map(|m| (m, bs))
    });
    result(r, |(m, bs)| {
        let (n, l, a, nb, zr) = match m {
            Some(p) => (p.id, p.loc, p.alt, p.new_block, p.zero_rest),
            None => (
                0,
                Loc::new(0, 0),
                tess_core::fs::cache::Alts::NONE,
                false,
                false,
            ),
        };
        // SAFETY: caller contract.
        unsafe {
            put(id, n);
            put(new_block, u8::from(nb));
            put(zero_rest, u8::from(zr));
            put(
                loc,
                tess_loc {
                    disk: l.disk,
                    len: if n != 0 { bs as u32 } else { 0 },
                    off: l.off,
                    alt: copies(&a),
                    ino,
                    logical: pos / bs,
                },
            );
        }
    })
}

/// Whether piece `id` (`tess_fs_log_data`) may be written home now
/// (`Fs::piece_durable`, §8.6): 1 its group is durable, 0 not yet, -EIO
/// the mount failed (the replay writes it).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_piece_durable(f: *const tess_fs, id: u64) -> i32 {
    // SAFETY: caller contract.
    let Some(x) = unsafe { fs_ref(f) }.and_then(|f| f.fs.as_ref()) else {
        return -5;
    };
    match x.piece_durable(id) {
        Some(true) => 1,
        Some(false) if !x.is_failed() => 0,
        _ => -5,
    }
}

/// Pieces are home but their retirement is not logged yet
/// (`Fs::data_in_log`, §8.6): a range token's revoke commits.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_data_in_log(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .is_some_and(Fs::data_in_log)
}

/// The piece `id` `tess_fs_log_data` logged is written home (§8.6).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_data_retired(f: *mut tess_fs, id: u64) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.data_retired(id);
    }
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
    create: u32,
    loc: *mut tess_loc,
    fresh: *mut bool,
) -> i32 {
    let mut fr = 0u8;
    // SAFETY: caller contract.
    let r = unsafe { tess_fs_map_bytes(f, ino, 0, logical, 0, create, loc, &raw mut fr) };
    if r == 0 {
        // SAFETY: caller contract.
        unsafe { put(fresh, fr != 0) };
    }
    r
}

/// Map logical block `logical` of a regular file needing `need_bytes` bytes
/// (`0`: a full block). Returns 0 with `loc->disk == 0` for a hole (without
/// `create`); otherwise `loc->len` holds the mapped fragment or block byte
/// length (`ptr.nsub * sub_size`).
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_bytes(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    logical: u64,
    need_bytes: u32,
    create: u32,
    loc: *mut tess_loc,
    fresh: *mut u8,
) -> i32 {
    use tess_core::fs::bmap::Create;
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if create != TESS_MAP_READ && split_view(ino).1.is_some() {
        return -30; // EROFS
    }
    let how = match create {
        TESS_MAP_READ => Create::No,
        TESS_MAP_WHOLE => Create::Whole,
        _ => Create::Data,
    };
    let r = viewed(f, ino, |x, i| {
        let nb = if need_bytes == 0 {
            x.block_size() as u32
        } else {
            need_bytes
        };
        x.map_copies_bytes_gen(i, expected_gen, logical, nb, how)
    });
    result(r, |m| {
        let (l, a, blen, n) =
            m.unwrap_or((Loc::new(0, 0), tess_core::fs::cache::Alts::NONE, 0, false));
        // SAFETY: caller contract.
        unsafe {
            put(
                loc,
                tess_loc {
                    disk: l.disk,
                    len: blen,
                    off: l.off,
                    alt: copies(&a),
                    ino,
                    logical,
                },
            );
            put(fresh, u8::from(n));
        }
    })
}

/// Map logical blocks `first..first + n` of `ino` for whole-block writes
/// in one transaction (`Fs::map_whole_range`): each block's disk, offset
/// and whether it is unwritten (then `tess_fs_written_range` must follow
/// its write). At most `TESS_MAP_RANGE_MAX` blocks.
///
/// # Safety
/// `f` must be live; `disk`, `off` and `unwritten` must hold `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_range(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    loc: *mut tess_loc,
    unwritten: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if n == 0 || n as usize > TESS_MAP_RANGE_MAX || split_view(ino).1.is_some() {
        return TESS_EINVAL;
    }
    result(
        f.fs().and_then(|x| {
            let bs = x.block_size() as u32;
            x.map_whole_range_copies_gen(ino, expected_gen, first, n)
                .map(|v| (v, bs))
        }),
        |(v, bs)| {
            for (i, (l, a, u)) in v.iter().enumerate() {
                // SAFETY: caller contract (n entries, v has n).
                unsafe {
                    put(
                        loc.add(i),
                        tess_loc {
                            disk: l.disk,
                            len: bs,
                            off: l.off,
                            alt: copies(a),
                            ino,
                            logical: first + i as u64,
                        },
                    );
                    put(unwritten.add(i), *u);
                }
            }
        },
    )
}

/// Map `first..first + n` whole blocks with an optional trailing tail subblock
/// (`tail_bytes > 0` for `first + n - 1`, §11.4), exclusive fallback.
///
/// # Safety
/// `f` must be live; `loc` and `unwritten` must hold `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_range_tail(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    tail_bytes: u32,
    loc: *mut tess_loc,
    unwritten: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if n == 0 || n as usize > TESS_MAP_RANGE_MAX || split_view(ino).1.is_some() {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.map_range_tail_copies_gen(ino, expected_gen, first, n, tail_bytes)),
        |v| {
            for (i, (l, a, bytes, u)) in v.iter().enumerate() {
                // SAFETY: caller contract (`n` entries, `v` has `n`).
                unsafe {
                    put(
                        loc.add(i),
                        tess_loc {
                            disk: l.disk,
                            len: *bytes,
                            off: l.off,
                            alt: copies(a),
                            ino,
                            logical: first + i as u64,
                        },
                    );
                    put(unwritten.add(i), *u);
                }
            }
        },
    )
}

/// `tess_fs_map_range` for another node's writeback (§9.9): the file's
/// metanode maps the blocks an `FMAP` asks for without journaling their
/// write intents, which the writer journals itself
/// (`tess_fs_note_write_intents`). `loc[i].ino` and `.logical` are set.
///
/// # Safety
/// As `tess_fs_map_range`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_range_for_other(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    loc: *mut tess_loc,
    unwritten: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if n == 0 || n as usize > TESS_MAP_RANGE_MAX || split_view(ino).1.is_some() {
        return TESS_EINVAL;
    }
    result(
        f.fs().and_then(|x| {
            let bs = x.block_size() as u32;
            x.map_whole_range_for_other_gen(ino, expected_gen, first, n)
                .map(|v| (v, bs))
        }),
        |(v, bs)| {
            for (i, (l, a, u)) in v.iter().enumerate() {
                // SAFETY: caller contract (n entries, v has n).
                unsafe {
                    put(
                        loc.add(i),
                        tess_loc {
                            disk: l.disk,
                            len: bs,
                            off: l.off,
                            alt: copies(a),
                            ino,
                            logical: first + i as u64,
                        },
                    );
                    put(unwritten.add(i), *u);
                }
            }
        },
    )
}

/// Journal the write intents of logical blocks `first..first + n` of
/// `ino` that another node (the file's metanode) mapped by an `FMAP`, as
/// `tess_fs_map_range` would have: those not `unwritten` with another
/// copy (`loc[i].alt[0].disk` nonzero), overwritten in place.
///
/// # Safety
/// `f` must be live; `loc` and `unwritten` readable for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_note_write_intents(
    f: *mut tess_fs,
    ino: u64,
    first: u64,
    n: u32,
    loc: *const tess_loc,
    unwritten: *const bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if n as usize > TESS_MAP_RANGE_MAX || (n > 0 && (loc.is_null() || unwritten.is_null())) {
        return TESS_EINVAL;
    }
    let mut blocks = alloc::vec::Vec::new();
    if blocks.try_reserve_exact(n as usize).is_err() {
        return -12; // ENOMEM
    }
    for i in 0..n as usize {
        // SAFETY: i < n, caller contract.
        let (l, u) = unsafe { (&*loc.add(i), *unwritten.add(i)) };
        if !u && l.alt[0].disk != 0 {
            blocks.push(first + i as u64);
        }
    }
    result(
        f.fs().and_then(|x| x.note_write_intents(ino, &blocks)),
        |()| {},
    )
}

/// Most blocks of one `tess_fs_map_range`.
pub const TESS_MAP_RANGE_MAX: usize = 256;
const _: () = assert!(TESS_MAP_RANGE_MAX == tess_core::fs::BULK_MAP_BLOCKS as usize);

/// The writes of blocks mapped by `tess_fs_map_range` are done
/// (`Fs::written_range`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_range(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs()
            .and_then(|x| x.written_range_gen(ino, expected_gen, first, n)),
        |()| {},
    )
}

/// The write of a whole block mapped with `TESS_MAP_WHOLE` is done
/// (`Fs::written`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    logical: u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs()
            .and_then(|x| x.written_gen(ino, expected_gen, logical)),
        |()| {},
    )
}

/// [`tess_fs_written`] recording CRC32C `csum` when `INCOMPAT_DATA_CSUM` is set (§7.6).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_csum(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    logical: u64,
    csum: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs()
            .and_then(|x| x.written_csum_gen(ino, expected_gen, logical, csum)),
        |()| {},
    )
}

/// [`tess_fs_written_range`] recording per-block CRC32Cs when `INCOMPAT_DATA_CSUM` is set (§7.6).
///
/// # Safety
/// `f` must be live; `csums` readable for `n` entries when `n > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_range_csum(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    csums: *const u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if n == 0 {
        return 0;
    }
    if csums.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(csums, n as usize) };
    result(
        f.fs()
            .and_then(|x| x.written_range_csum_gen(ino, expected_gen, first, slice)),
        |()| {},
    )
}

/// Atomically move up to `count` whole-block aligned private `BlockPtr`s
/// from `src_ino` (`src_first..`) into holes of `dst_ino` (`dst_first..`)
/// (`Fs::donate_blocks`, §18a.4). Writes the number of blocks donated into `*donated`.
///
/// # Safety
/// `f` must be live; `donated` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_donate_blocks(
    f: *mut tess_fs,
    dst_ino: u64,
    dst_first: u64,
    src_ino: u64,
    src_first: u64,
    count: u64,
    now: tess_ts,
    donated: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs()
            .and_then(|x| x.donate_blocks(dst_ino, dst_first, src_ino, src_first, count, ts(now))),
        |n| {
            // SAFETY: caller contract.
            unsafe { put(donated, n) };
        },
    )
}

/// Preallocate logical blocks `first..first + count` (`fallocate`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_range(
    f: *mut tess_fs,
    ino: u64,
    first: u64,
    count: u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.alloc_range(ino, first, count)),
        |_| (),
    )
}

/// One block or fragment of a pool migration / restripe: copy `len` bytes from
/// `from` to `to`, then switch.
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
pub struct tess_migrate {
    pub logical: u64,
    pub from_off: u64,
    pub to_off: u64,
    pub from_disk: u32,
    pub to_disk: u32,
    pub len: u32,
    /// Copy slot of the block and what the switch does (`MoveItem`).
    pub slot: u8,
    pub how: u8,
}

/// `JobStep.kind` values, also the move kinds of [`tess_fs_move_alloc`].
pub const TESS_JOB_RESTRIPE: u32 = 0;
pub const TESS_JOB_EMPTY_DISK: u32 = 1;
pub const TESS_JOB_MIGRATE: u32 = 2;
const _: () = assert!(
    TESS_JOB_RESTRIPE == tess_proto::ctl::job_kind::RESTRIPE as u32
        && TESS_JOB_EMPTY_DISK == tess_proto::ctl::job_kind::EMPTY_DISK as u32
        && TESS_JOB_MIGRATE == tess_proto::ctl::job_kind::MIGRATE as u32
);

/// Replication (§12.1): `arg` 0: each file's own copies (`tess fs
/// restripe --replicate`); else every file gets `arg` copies first.
pub const TESS_JOB_REPLICATE: u32 = 3;
/// `TESS_JOB_REPAIR` argument bit: rewrite every copy on the disk, not
/// only the stale ones (a node failed while it was down).
pub const TESS_REPAIR_ALL: u32 = 1 << 31;
const _: () = assert!(TESS_REPAIR_ALL == tess_proto::ctl::REPAIR_ALL);
/// Rewrite the copies on disk `arg` from the others (§12.7).
pub const TESS_JOB_REPAIR: u32 = 4;
/// Give every metadata block the metadata copies (§12).
pub const TESS_JOB_REPLICATE_META: u32 = 5;
/// Reclaim free 64 KiB blocks via `NsdDiscard` across allocation regions
/// (`tess fs trim`, §18.2).
pub const TESS_JOB_TRIM: u32 = 7;
const _: () = assert!(
    TESS_JOB_REPLICATE_META == tess_proto::ctl::job_kind::REPLICATE_META as u32
        && TESS_JOB_TRIM == tess_proto::ctl::job_kind::TRIM as u32
);
const _: () = assert!(
    TESS_JOB_REPLICATE == tess_proto::ctl::job_kind::REPLICATE as u32
        && TESS_JOB_REPAIR == tess_proto::ctl::job_kind::REPAIR as u32
);

fn move_sel(kind: u32, arg: u32) -> Option<tess_core::fs::MoveSel> {
    use tess_core::fs::MoveSel;
    match kind {
        TESS_JOB_RESTRIPE => Some(MoveSel::Stripe),
        TESS_JOB_EMPTY_DISK => Some(MoveSel::OffDisk(arg)),
        TESS_JOB_MIGRATE => u16::try_from(arg).ok().map(MoveSel::Pool),
        TESS_JOB_REPLICATE => u8::try_from(arg).ok().map(MoveSel::Replicate),
        // Every copy on the disk of each inode visited: the listed ones
        // (§12.7) may have missed writes not marked stale (a failed
        // node's write intents, §12.4a).
        TESS_JOB_REPAIR => Some(MoveSel::RepairAll(arg & !TESS_REPAIR_ALL)),
        // Metadata only: no data moves.
        TESS_JOB_REPLICATE_META => None,
        _ => None,
    }
}

/// The copy at `disk`/`off` of the zero or copy write `tess_fs_pop_io`
/// gave last was skipped (its disk is down) or failed on a recovering
/// disk: marked stale before the next commit (§12.7).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_missed_copy(f: *mut tess_fs, disk: u32, off: u64, len: u64) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.missed_copy(Loc::new(disk, off), len);
    }
}

/// The copy at `disk`/`off` of `len` bytes of metadata missed their write: the
/// owners of what it held go on the missed-update list with the next commit
/// (§12.4).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_missed_meta(f: *mut tess_fs, disk: u32, off: u64, len: u64) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.missed_meta(Loc::new(disk, off), len);
    }
}

/// Hold the barrier (§12.4) for the misses recorded next, in the same hold of
/// the mount lock.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_miss_begin(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.miss_begin()), |()| {})
}

/// A data write to block `logical` of `ino` missed its copy at
/// `disk`/`off` (§12.7): marked stale before the next commit. The last look
/// at the disk's state and this are one hold of the mount lock, after
/// `tess_fs_miss_begin`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_missed_data(
    f: *mut tess_fs,
    ino: u64,
    logical: u64,
    disk: u32,
    off: u64,
) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.missed_data(ino, logical, Loc::new(disk, off));
    }
}

/// Whether missed-copy data writes are queued to be marked stale in
/// their inode block maps (1 yes, 0 no).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_has_missed(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_ref(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(Fs::has_missed),
    )
}

/// Whether the descriptor set should move off a disk that is down
/// (`Fs::desc_wants_move`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_desc_wants_move(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return false;
    };
    !f.recovery && f.mkfs.is_none() && f.fs.as_ref().is_some_and(|x| x.desc_wants_move())
}

/// Move the descriptor set off the disks that are down (§7.2,
/// `Fs::move_descriptor`): takes the barrier token in `XW`. `*moved`:
/// whether this call moved it.
///
/// # Safety
/// `f` must be live; `moved` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_move_descriptor(f: *mut tess_fs, moved: *mut bool) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.move_descriptor()), |m| {
        // SAFETY: caller contract.
        unsafe { put(moved, m) }
    })
}

/// `tess_migrate.how` of a block lost with a removed disk (no copy).
pub const TESS_MOVE_LOST: u8 = 3;
const _: () = assert!(TESS_MOVE_LOST == tess_core::fs::move_how::LOST);

/// `tess_fs_repair_meta` disk bit: move every metadata copy off the
/// disk instead (`Fs::move_meta_off`, emptying it).
pub const TESS_META_OFF: u32 = 1 << 30;

/// Repair metadata copies on disk `disk` of inodes `from..to`, at most
/// `max` (`Fs::repair_meta`; with `TESS_META_OFF`, move them off it):
/// `*copies` made, `*next` where to continue, `*more` whether to. Takes
/// the barrier token in `XW`.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_repair_meta(
    f: *mut tess_fs,
    disk: u32,
    from: u64,
    to: u64,
    max: u32,
    copies: *mut u64,
    next: *mut u64,
    more: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let empty = disk & TESS_META_OFF != 0;
    let disk = disk & !TESS_META_OFF;
    result(
        f.fs().and_then(|x| {
            if empty {
                x.move_meta_off(disk, from, to, max as usize)
            } else {
                x.repair_meta(disk, from, to, max as usize)
            }
        }),
        |(c, nx)| {
            // SAFETY: caller contract.
            unsafe {
                put(copies, c);
                put(next, nx.unwrap_or(0));
                put(more, nx.is_some());
            }
        },
    )
}

/// Write intents of a mount or recovery (§12.4a): `out[0]` open now,
/// `[1]` intent groups written, `[2]` intents a replay found, `[3]` blocks
/// whose copies it made agree, `[4]` 1 if some could not be resolved.
///
/// # Safety
/// `f` must be live; `out` writable for 5 values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_intent_stats(f: *mut tess_fs, out: *mut u64) {
    // SAFETY: caller contract.
    let Some(Ok(x)) = (unsafe { fs(f) }).map(|f| f.fs()) else {
        return;
    };
    if out.is_null() {
        return;
    }
    let (a, b, c, d, e) = x.intent_stats();
    for (i, v) in [a, b, c, d, u64::from(e)].iter().enumerate() {
        // SAFETY: caller contract: 5 values.
        unsafe { out.add(i).write(*v) };
    }
}

/// The data writes of every write epoch before the current one are done
/// (§12.4a): close the write intents last used then. Returns the new
/// epoch (0: none, nothing changed).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_intent_rotate(f: *mut tess_fs) -> u32 {
    // SAFETY: caller contract.
    match unsafe { fs(f) }.map(|f| f.fs()) {
        Some(Ok(x)) => x.intent_rotate(),
        _ => 0,
    }
}

/// Load the inodes the repair job of `arg` (a disk, `TESS_REPAIR_ALL`)
/// visits (§12.7, from the missed-update lists); `*full`: every inode.
/// Takes the barrier in `XW`.
///
/// # Safety
/// `f` must be live; `full` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_load_repair_scope(
    f: *mut tess_fs,
    arg: u32,
    full: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let disk = arg & !TESS_REPAIR_ALL;
    let r = f.fs().and_then(|x| {
        if arg & TESS_REPAIR_ALL != 0 {
            x.repair_every_inode(disk).map(|()| true)
        } else {
            x.load_repair_scope(disk)
        }
    });
    // SAFETY: caller contract.
    result(r, |v| unsafe { put(full, v) })
}

/// [`tess_fs_inodes_from`] for a repair of `disk`: only the inodes it
/// visits (its loaded scope).
///
/// # Safety
/// As [`tess_fs_inodes_from`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_repair_inodes_from(
    f: *mut tess_fs,
    disk: u32,
    from: u64,
    to: u64,
    out: *mut u64,
    max: u32,
    n: *mut u32,
    next: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.repair_inodes_window(disk, from, to, max as usize)),
        |(v, nx)| {
            for (i, ino) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe { out.add(i).write(*ino) };
            }
            // SAFETY: caller contract.
            unsafe {
                put(n, v.len() as u32);
                put(next, nx.unwrap_or(u64::MAX));
            }
        },
    )
}

/// Copies of each new data block of `ino` (`Fs::set_copies`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_copies(f: *mut tess_fs, ino: u64, n: u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Ok(n) = u8::try_from(n) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.set_copies(ino, n)), |()| {})
}

/// Copies of each new data block of `ino` into `*n`.
///
/// # Safety
/// `f` must be live; `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_copies_of(f: *mut tess_fs, ino: u64, n: *mut u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.copies_of(ino)), |c| {
        // SAFETY: caller contract.
        unsafe { put(n, u32::from(c)) }
    })
}

/// Moving data blocks step 1 ([`Fs::move_alloc`](tess_core::fs::Fs);
/// `kind`/`arg` as `JobStep`): up to `max` blocks from `first` into `out`
/// (`*n` of them to copy), `*next` where to continue, `*more` whether to.
///
/// # Safety
/// `f` must be live; `out` writable for `max` entries; `n`, `next` and
/// `more` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_move_alloc(
    f: *mut tess_fs,
    ino: u64,
    first: u64,
    kind: u32,
    arg: u32,
    out: *mut tess_migrate,
    max: u32,
    n: *mut u32,
    next: *mut u64,
    more: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(sel) = move_sel(kind, arg) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.move_alloc(ino, first, max as usize, sel)),
        |(v, nx)| {
            for (i, m) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe {
                    out.add(i).write(tess_migrate {
                        logical: m.logical,
                        from_off: m.from.off,
                        to_off: m.to.off,
                        from_disk: m.from.disk,
                        to_disk: m.to.disk,
                        len: m.len,
                        slot: m.slot,
                        how: m.how,
                    })
                };
            }
            // SAFETY: caller contract.
            unsafe {
                put(n, v.len() as u32);
                put(next, nx.unwrap_or(0));
                put(more, nx.is_some());
            }
        },
    )
}

/// Moving data blocks step 2: switch the `n` copied blocks in `moved`.
///
/// # Safety
/// `f` must be live; `moved` readable for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_move_switch(
    f: *mut tess_fs,
    ino: u64,
    kind: u32,
    arg: u32,
    moved: *const tess_migrate,
    n: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(sel) = move_sel(kind, arg) else {
        return TESS_EINVAL;
    };
    let mut v = Vec::new();
    for i in 0..n as usize {
        // SAFETY: caller contract.
        let m = unsafe { moved.add(i).read() };
        v.push(tess_core::fs::MoveItem {
            logical: m.logical,
            slot: m.slot,
            how: m.how,
            len: m.len,
            from: Loc::new(m.from_disk, m.from_off),
            to: Loc::new(m.to_disk, m.to_off),
        });
    }
    result(f.fs().and_then(|x| x.move_switch(ino, sel, &v)), |_| ())
}

/// Recorded outcome of an exactly-once forwarded `DirOp` (§9.8).
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_dirop_dedup {
    pub req_node: u32,
    pub req_inc: u32,
    pub req_seq: u64,
    pub dir: u64,
    pub err: u32,
    pub flags: u32,
    pub ino: u64,
    pub other_ino: u64,
}

/// Record a forwarded mutating `DirOp` outcome in this slot's durable
/// idempotency ring (§9.8).
///
/// # Safety
/// `f` must be live with exclusive `meta_rwsem`; `ent` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dirop_record(
    f: *mut tess_fs,
    ent: *const tess_dirop_dedup,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if ent.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let e = unsafe { &*ent };
    let entry = tess_format::systab::DirDedupEntry {
        req_node: e.req_node,
        req_inc: e.req_inc,
        req_seq: e.req_seq,
        dir: e.dir,
        err: e.err,
        flags: e.flags,
        ino: e.ino,
        other_ino: e.other_ino,
    };
    result(f.fs().and_then(|x| x.dirop_record(entry)), |_| ())
}

/// Look up `(req_node, req_inc, req_seq)` in this slot's (and, when
/// `scan_all != 0`, every slot's) durable `DirOp` idempotency ring (§9.8).
/// Writes `*found = 1` and fills `out` on hit, or `*found = 0` on miss;
/// returns `0`, `TESS_NEED_*`, or a negated errno.
///
/// # Safety
/// `f` must be live with exclusive `meta_rwsem`; `found` and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dirop_lookup(
    f: *mut tess_fs,
    req_node: u32,
    req_inc: u32,
    req_seq: u64,
    scan_all: u8,
    found: *mut u8,
    out: *mut tess_dirop_dedup,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if found.is_null() || out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.dirop_lookup(req_node, req_inc, req_seq, scan_all != 0)),
        |hit| match hit {
            Some(e) => {
                // SAFETY: caller contract.
                unsafe {
                    out.write(tess_dirop_dedup {
                        req_node: e.req_node,
                        req_inc: e.req_inc,
                        req_seq: e.req_seq,
                        dir: e.dir,
                        err: e.err,
                        flags: e.flags,
                        ino: e.ino,
                        other_ino: e.other_ino,
                    });
                    found.write(1);
                }
            }
            None => {
                // SAFETY: caller contract.
                unsafe { found.write(0) };
            }
        },
    )
}

/// Abort a relocation batch whose copy failed before [`tess_fs_move_switch`]:
/// frees unreferenced newly allocated copies and clears their move intents (§7.9).
///
/// # Safety
/// `f` must be live; `moved` readable for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_move_abort(
    f: *mut tess_fs,
    ino: u64,
    moved: *const tess_migrate,
    n: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let mut v = Vec::new();
    for i in 0..n as usize {
        // SAFETY: caller contract.
        let m = unsafe { moved.add(i).read() };
        v.push(tess_core::fs::MoveItem {
            logical: m.logical,
            slot: m.slot,
            how: m.how,
            len: m.len,
            from: Loc::new(m.from_disk, m.from_off),
            to: Loc::new(m.to_disk, m.to_off),
        });
    }
    result(f.fs().and_then(|x| x.move_abort(ino, &v)), |_| ())
}

/// Allocated user inodes plus snapshot-only user inodes in `from..to`, at
/// most `max`, into `out` (for `TESS_JOB_EMPTY_DISK`, §18.3).
///
/// # Safety
/// `f` must be live; `out` writable for `max` entries; `n`, `next` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_empty_inodes_from(
    f: *mut tess_fs,
    from: u64,
    to: u64,
    out: *mut u64,
    max: u32,
    n: *mut u32,
    next: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if max > 0 && out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.empty_disk_inodes_window(from, to, max as usize)),
        |(v, nx)| {
            for (i, ino) in v.iter().enumerate() {
                // SAFETY: `v.len() <= max` and `out` is writable for `max`.
                unsafe { out.add(i).write(*ino) };
            }
            // SAFETY: caller contract.
            unsafe {
                put(n, v.len() as u32);
                put(next, nx.unwrap_or(u64::MAX));
            }
        },
    )
}

/// Allocated user inodes in `from..to`, at most `max`, into `out`
/// (windowed to at most 16 inode regions per call). `*next` is where the
/// next call starts, `u64::MAX` when `to` or the end of the map is reached.
///
/// # Safety
/// `f` must be live; `out` writable for `max` entries; `n`, `next` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_inodes_from(
    f: *mut tess_fs,
    from: u64,
    to: u64,
    out: *mut u64,
    max: u32,
    n: *mut u32,
    next: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.inodes_from_window(from, to, max as usize)),
        |(v, nx)| {
            for (i, ino) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe { out.add(i).write(*ino) };
            }
            // SAFETY: caller contract.
            unsafe {
                put(n, v.len() as u32);
                put(next, nx.unwrap_or(u64::MAX));
            }
        },
    )
}

/// [`tess_fs_inodes_from`] with the system files (inode 1 up).
///
/// # Safety
/// As [`tess_fs_inodes_from`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_inodes_any_from(
    f: *mut tess_fs,
    from: u64,
    to: u64,
    out: *mut u64,
    max: u32,
    n: *mut u32,
    next: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs().and_then(|x| x.inodes_window(from, to, max as usize)),
        |(v, nx)| {
            for (i, ino) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe { out.add(i).write(*ino) };
            }
            // SAFETY: caller contract.
            unsafe {
                put(n, v.len() as u32);
                put(next, nx.unwrap_or(u64::MAX));
            }
        },
    )
}

/// A block whose copies a replica compare reads (`Fs::replica_items`).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Default)]
pub struct tess_replica_item {
    pub ino: u64,
    /// Logical block; `u64::MAX` for metadata other than leaves.
    pub logical: u64,
    pub len: u64,
    /// Copies in `c` (2 or 3).
    pub n: u32,
    pub meta: bool,
    /// Stored data CRC32C when `has_csum != 0` (§7.6).
    pub csum: u32,
    pub has_csum: u8,
    pub c: [tess_copy; 3],
}

/// Blocks of `ino` to compare across their copies (§18.5): with `meta`
/// its metadata blocks (needs the barrier: `TESS_NEED_TOK` until held),
/// else up to `max` data blocks from logical block `from`. At most `cap`
/// go to `out`; `*n` is how many there are (more than `cap`: call again
/// with room). `*next` is where the next data call starts, `u64::MAX`
/// when done.
///
/// # Safety
/// `f` must be live; `out` writable for `cap` items; `n`, `next`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_replica_items(
    f: *mut tess_fs,
    ino: u64,
    meta: bool,
    from: u64,
    max: u32,
    out: *mut tess_replica_item,
    cap: u32,
    n: *mut u32,
    next: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() && cap > 0 {
        return TESS_EINVAL;
    }
    result(
        f.fs()
            .and_then(|x| x.replica_items(ino, meta, from, max as usize)),
        |(v, nx)| {
            for (i, it) in v.iter().take(cap as usize).enumerate() {
                let mut c = [tess_copy::default(); 3];
                for (s, l) in c.iter_mut().zip(it.copies.iter()) {
                    *s = tess_copy {
                        disk: l.disk,
                        off: l.off,
                    };
                }
                // SAFETY: caller contract: `i < cap`.
                unsafe {
                    out.add(i).write(tess_replica_item {
                        ino: it.ino,
                        logical: it.logical,
                        len: it.len,
                        n: it.copies.len().min(3) as u32,
                        meta: it.meta,
                        csum: it.data_csum.unwrap_or(0),
                        has_csum: u8::from(it.data_csum.is_some()),
                        c,
                    })
                };
            }
            // SAFETY: caller contract.
            unsafe {
                put(n, v.len() as u32);
                put(next, nx.unwrap_or(u64::MAX));
            }
        },
    )
}

/// The version of metadata block `buf` (`len` bytes; `BlockHeader::lsn`,
/// §7.3), 0 for a block without a header (inode file blocks).
///
/// # Safety
/// `buf` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_block_version(buf: *const u8, len: usize) -> u64 {
    if buf.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let b = unsafe { slice(buf, len) };
    tess_format::block::peek(b).map_or(0, |p| p.lsn)
}

/// A traced metadata block read or write (§7.3, debugging).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Default)]
pub struct tess_meta_event {
    /// 1 read, 2 write (commit), 3 read of an older version than this
    /// node saw, 4 written by a journal replay.
    pub what: u8,
    pub block_type: u16,
    pub disk: u32,
    pub off: u64,
    pub owner: u64,
    pub logical: u64,
    pub base: u64,
    pub lsn: u64,
}

/// Turn metadata tracing of mount `f` on or off.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_meta_trace(f: *mut tess_fs, on: bool) {
    // SAFETY: caller contract.
    if let Some(f) = unsafe { fs(f) }
        && let Ok(x) = f.fs()
    {
        x.set_meta_trace(on);
    }
}

/// Up to `cap` traced metadata events into `out`; returns how many.
///
/// # Safety
/// `f` must be live; `out` writable for `cap` events.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_take_meta_events(
    f: *mut tess_fs,
    out: *mut tess_meta_event,
    cap: u32,
) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return 0;
    };
    if out.is_null() {
        return 0;
    }
    let Ok(x) = f.fs() else {
        return 0;
    };
    let v = x.take_meta_events(cap as usize);
    for (i, e) in v.iter().enumerate() {
        // SAFETY: caller contract: `i < cap`.
        unsafe {
            out.add(i).write(tess_meta_event {
                what: e.what as u8,
                block_type: e.block_type,
                disk: e.loc.disk,
                off: e.loc.off,
                owner: e.owner,
                logical: e.logical,
                base: e.base,
                lsn: e.lsn,
            })
        };
    }
    v.len() as u32
}

/// Whether `buf` (`len` bytes, one block) is a sealed metadata block whose
/// checksum does not match: a copy that is corrupt for sure. Blocks
/// without a block header (inode file blocks) say false.
///
/// # Safety
/// `buf` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_block_bad_crc(buf: *const u8, len: usize) -> bool {
    if buf.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let b = unsafe { slice(buf, len) };
    let Ok(h) = <tess_format::block::BlockHeader as tess_format::codec::Fixed>::from_bytes(b)
    else {
        return false;
    };
    tess_format::crc::crc32c_skip(b, tess_format::block::BlockHeader::CRC_OFFSET) != h.crc32c
}

/// One contiguous free-block span returned by [`tess_fs_trim_next`] (§18.2).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Clone, Copy)]
pub struct tess_trim_span {
    pub disk: u32,
    pub start_block: u64,
    pub n_blocks: u64,
    pub byte_off: u64,
    pub byte_len: u64,
}

/// Number of `(pool, region)` units covered by a `TESS_JOB_TRIM` job (§18.2).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_trim_units(f: *const tess_fs, arg: u32) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, |x| x.trim_units(arg))
}

/// Map a 0-based `TESS_JOB_TRIM` unit index to `(pool, region)` (§18.2).
/// Returns 1 if `unit` is in range, 0 otherwise.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_trim_unit_target(
    f: *const tess_fs,
    arg: u32,
    unit: u64,
    pool_out: *mut u16,
    region_out: *mut u32,
) -> u8 {
    // SAFETY: caller contract.
    let Some((pool, region)) = unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .and_then(|x| x.trim_unit_target(arg, unit))
    else {
        return 0;
    };
    // SAFETY: caller contract.
    unsafe {
        put(pool_out, pool);
        put(region_out, region);
    }
    1
}

/// Gather up to `cap` contiguous free-block spans (at most `max_blocks`
/// 64 KiB blocks total) in `(pool, region)` starting at `(disk_pos, from_block)`
/// and mark them busy against local allocations until [`tess_fs_trim_release`]
/// (§18.2).
///
/// # Safety
/// `f` must be live (exclusive mount lock); `out` writable for `cap` entries;
/// scalar outputs writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_fs_trim_next(
    f: *mut tess_fs,
    pool: u16,
    region: u32,
    disk_pos: u32,
    from_block: u64,
    out: *mut tess_trim_span,
    cap: u32,
    max_blocks: u64,
    n_out: *mut u32,
    next_disk: *mut u32,
    next_block: *mut u64,
    more: *mut u8,
) -> i32 {
    if out.is_null() || cap == 0 || max_blocks == 0 {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) else {
        return TESS_EINVAL;
    };
    match x.trim_next(pool, region, disk_pos, from_block, cap as usize, max_blocks) {
        Ok((spans, nd, nb, m)) => {
            let n = spans.len().min(cap as usize);
            // SAFETY: caller buffer holds `cap` entries.
            unsafe {
                for (i, s) in spans.iter().take(n).enumerate() {
                    out.add(i).write(tess_trim_span {
                        disk: s.disk,
                        start_block: s.start_block,
                        n_blocks: s.n_blocks,
                        byte_off: s.byte_off,
                        byte_len: s.byte_len,
                    });
                }
                put(n_out, n as u32);
                put(next_disk, nd);
                put(next_block, nb);
                put(more, u8::from(m));
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Release trim spans previously reserved by [`tess_fs_trim_next`] (§18.2).
///
/// # Safety
/// `f` must be live; `spans` readable for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_trim_release(
    f: *const tess_fs,
    spans: *const tess_trim_span,
    n: u32,
) {
    if spans.is_null() || n == 0 {
        return;
    }
    // SAFETY: caller contract.
    let Some(x) = unsafe { fs_ref(f) }.and_then(|f| f.fs.as_ref()) else {
        return;
    };
    // SAFETY: caller contract.
    let raw = unsafe { core::slice::from_raw_parts(spans, n as usize) };
    let converted: Vec<tess_core::fs::TrimSpan> = raw
        .iter()
        .map(|s| tess_core::fs::TrimSpan {
            disk: s.disk,
            start_block: s.start_block,
            n_blocks: s.n_blocks,
            byte_off: s.byte_off,
            byte_len: s.byte_len,
        })
        .collect();
    x.trim_release(&converted);
}

/// One past the largest inode number of the file system.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_max_ino(f: *const tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
        .and_then(|f| f.fs.as_ref())
        .and_then(Fs::geometry)
        .map_or(0, |g| g.max_ino())
}

/// Set the state of disk `index` (a `DiskStatus`); `*used` gets the
/// blocks still in use on it.
///
/// # Safety
/// `f` must be live; `used` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_disk_status(
    f: *mut tess_fs,
    index: u32,
    status: u32,
    used: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if let Ok(s @ (tess_proto::ctl::DISK_REPAIR_BEGIN | tess_proto::ctl::DISK_REPAIR_END)) =
        u8::try_from(status)
    {
        let done = s == tess_proto::ctl::DISK_REPAIR_END;
        // SAFETY: caller contract.
        return result(
            f.fs().and_then(|x| x.repair_gen(index, done)),
            |()| unsafe { put(used, 0) },
        );
    }
    let Ok(st) = u8::try_from(status)
        .map_err(|_| ())
        .and_then(|s| tess_format::desc::DiskStatus::from_u8(s).map_err(|_| ()))
    else {
        return TESS_EINVAL;
    };
    let r = f.fs().and_then(|x| {
        x.set_disk_status(index, st)?;
        x.disk_used(index)
    });
    // SAFETY: caller contract.
    result(r, |u| unsafe { put(used, u) })
}

/// Storage pool of file `ino`.
///
/// # Safety
/// `f` must be live; `pool` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_pool_of(f: *mut tess_fs, ino: u64, pool: *mut u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(f.fs().and_then(|x| x.pool_of(ino)), |p| unsafe {
        put(pool, u32::from(p))
    })
}

/// Whether `FILE_HEAT` tracking is active on this mount (§17.4).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_heat_enabled(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_ref(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(|x| x.has_tiering() && x.file_heat_period_mins() > 0),
    )
}

/// Whether `MOUNT_PREPARE` enabled tiering features on a rw mount whose
/// descriptor does not yet carry `INCOMPAT_TIERING`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_wants_tiering(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    u8::from(!f.recovery && f.mkfs.is_none() && f.fs.as_ref().is_some_and(Fs::wants_tiering))
}

/// Enable `INCOMPAT_TIERING` on the mounted file system under the barrier.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_enable_tiering(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(Fs::enable_tiering), |()| {})
}

/// Whether `MOUNT_PREPARE` enabled subblock fragments and inline data on a rw
/// mount whose descriptor does not yet carry `INCOMPAT_SUBBLOCKS`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_wants_subblocks(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    u8::from(!f.recovery && f.mkfs.is_none() && f.fs.as_ref().is_some_and(Fs::wants_subblocks))
}

/// Enable `INCOMPAT_SUBBLOCKS` on the mounted file system under the barrier.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_enable_subblocks(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(Fs::enable_subblocks), |()| {})
}

/// Whether `MOUNT_PREPARE` enabled inline directories on a rw mount whose
/// descriptor does not yet carry `INCOMPAT_DIR_INLINE` (§18.4).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_wants_dir_inline(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    u8::from(!f.recovery && f.mkfs.is_none() && f.fs.as_ref().is_some_and(Fs::wants_dir_inline))
}

/// Enable `INCOMPAT_DIR_INLINE` on the mounted file system under the barrier.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_enable_dir_inline(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(Fs::enable_dir_inline), |()| {})
}

/// Whether `MOUNT_PREPARE` enabled physiological logical redo logging on a rw
/// mount whose descriptor does not yet carry `INCOMPAT_LOGICAL_LOG` (§8.1, §18.4).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_wants_logical_log(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    u8::from(!f.recovery && f.mkfs.is_none() && f.fs.as_ref().is_some_and(Fs::wants_logical_log))
}

/// Enable `INCOMPAT_LOGICAL_LOG` on the mounted file system under the barrier.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_enable_logical_log(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(Fs::enable_logical_log), |()| {})
}

/// Read inline bytes of `ino` (live or snapshot view) into `buf[..cap]`: sets
/// `*is_inline` to `1` and `*out_len` to the bytes copied if `INLINE_DATA` is
/// set, or `*is_inline` to `0` if `ino` is block-mapped (§7.5).
///
/// # Safety
/// `f` must be live; `buf` writable for `cap` bytes (may be null if `cap == 0`);
/// `out_len` and `is_inline` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_inline(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
    is_inline: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if cap > 0 && buf.is_null() {
        return TESS_EINVAL;
    }
    let dst = if cap == 0 {
        &mut [][..]
    } else {
        // SAFETY: `buf` is non-null and writable for `cap` bytes per caller contract.
        unsafe { core::slice::from_raw_parts_mut(buf, cap) }
    };
    result(
        viewed(f, ino, |x, i| x.read_inline_gen(i, expected_gen, dst)),
        |opt| {
            // SAFETY: caller contract.
            unsafe {
                put(is_inline, u8::from(opt.is_some()));
                put(out_len, opt.unwrap_or(0));
            }
        },
    )
}

/// Write `data[..len]` at `off` into an `INLINE_DATA` regular file if
/// `new_size.max(off + len)` fits in its inode record tail (§7.5). Sets
/// `*did_inline` to `1` when written inline, or `0` when block mapping is
/// needed instead.
///
/// # Safety
/// `f` must be live; `data` readable for `len` bytes (may be null if `len == 0`);
/// `did_inline` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_write_inline(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    off: u64,
    data: *const u8,
    len: usize,
    new_size: u64,
    mtime: tess_ts,
    ctime: tess_ts,
    now: tess_ts,
    did_inline: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if split_view(ino).1.is_some() {
        return -30; // EROFS
    }
    if len > 0 && data.is_null() {
        return TESS_EINVAL;
    }
    let src = if len == 0 {
        &[][..]
    } else {
        // SAFETY: `data` is non-null and readable for `len` bytes per caller contract.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    let mt = (mtime.sec != 0 || mtime.nsec != 0).then(|| ts(mtime));
    let ct = (ctime.sec != 0 || ctime.nsec != 0).then(|| ts(ctime));
    result(
        f.fs().and_then(|x| {
            x.write_inline_gen(ino, expected_gen, off, src, new_size, mt, ct, ts(now))
        }),
        // SAFETY: caller contract.
        |ok| unsafe { put(did_inline, u8::from(ok)) },
    )
}

/// Compact a small block-mapped regular file into `INLINE_DATA` (`restripe` /
/// `migrate`, §7.5, §10.2). Sets `*compacted` to `1` if compacted.
///
/// # Safety
/// `f` must be live; `data` readable for `size` bytes (may be null if `size == 0`);
/// `compacted` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_compact_inline(
    f: *mut tess_fs,
    ino: u64,
    data: *const u8,
    size: u64,
    now: tess_ts,
    compacted: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if split_view(ino).1.is_some() {
        return -30; // EROFS
    }
    let Ok(sz) = usize::try_from(size) else {
        return TESS_EINVAL;
    };
    if sz > 0 && data.is_null() {
        return TESS_EINVAL;
    }
    let src = if sz == 0 {
        &[][..]
    } else {
        // SAFETY: `data` is non-null and readable for `sz` bytes per caller contract.
        unsafe { core::slice::from_raw_parts(data, sz) }
    };
    result(
        f.fs()
            .and_then(|x| x.compact_inline(ino, src, size, ts(now))),
        // SAFETY: caller contract.
        |ok| unsafe { put(compacted, u8::from(ok)) },
    )
}

/// Compact a single-block (`depth = 0`) user directory into `INLINE_DATA`
/// (`restripe`, §7.5, §7.8, §18.2). Sets `*compacted` to `1` if compacted.
///
/// # Safety
/// `f` must be live; `compacted` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_compact_dir_inline(
    f: *mut tess_fs,
    dir: u64,
    now: tess_ts,
    compacted: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if split_view(dir).1.is_some() {
        return -30; // EROFS
    }
    result(
        f.fs().and_then(|x| x.compact_dir_inline(dir, ts(now))),
        // SAFETY: caller contract.
        |ok| unsafe { put(compacted, u8::from(ok)) },
    )
}

/// Pool, data copies, `fast_tier_blocks`, `ILL_PLACED` flag, and decayed
/// `FILE_HEAT` of `ino` (§17.2, §17.4).
///
/// # Safety
/// `f` must be live; output pointers writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_file_tier_info(
    f: *mut tess_fs,
    ino: u64,
    now_sec: i64,
    pool: *mut u32,
    copies: *mut u32,
    fast_blocks: *mut u32,
    ill_placed: *mut u8,
    heat: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.file_tier_info(ino, now_sec)),
        // SAFETY: caller contract.
        |(p, c, fb, ill, h)| unsafe {
            put(pool, u32::from(p));
            put(copies, u32::from(c));
            put(fast_blocks, fb);
            put(ill_placed, u8::from(ill));
            put(heat, h);
        },
    )
}

/// Set `fast_tier_blocks` on regular file `ino` (§17.2).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_fast_range(
    f: *mut tess_fs,
    ino: u64,
    fast_blocks: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.set_fast_range(ino, fast_blocks)),
        |()| {},
    )
}

/// Verify `(ino, generation)` is a live regular file and return its `tess_attr`.
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_check_generation(
    f: *mut tess_fs,
    ino: u64,
    generation: u32,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.check_generation(ino, generation)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Blocks and free blocks of pool `pool` (block size units).
///
/// # Safety
/// `f` must be live; `blocks` and `free` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_pool_stats(
    f: *mut tess_fs,
    pool: u32,
    blocks: *mut u64,
    free: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Ok(pool) = u16::try_from(pool) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.pool_stats(pool)), |(b, fr)| {
        // SAFETY: caller contract.
        unsafe {
            put(blocks, b);
            put(free, fr);
        }
    })
}

/// Up to `max` orphan inode numbers at or after `from` into `out`, their
/// number in `*n`.
///
/// # Safety
/// `f` must be live; `out` writable for `max` entries, `n` writable.
/// Bounded 16-region window of [`Fs::orphans`]: writes up to `max` orphan
/// inode numbers at or after `from` into `out`, their count into `*n`, the
/// resume cursor into `*next`, and `1` into `*done` when the end of the inode
/// maps is reached.
///
/// # Safety
/// `f` must be live; `out` writable for `max` entries, `next`, `done`, `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_orphans(
    f: *mut tess_fs,
    from: u64,
    next: *mut u64,
    done: *mut u8,
    out: *mut u64,
    max: u32,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs().and_then(|x| x.orphans_step(from, max as usize)),
        |(v, nxt, fin)| {
            for (i, ino) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe { out.add(i).write(*ino) };
            }
            // SAFETY: caller contract.
            unsafe {
                put(next, nxt);
                put(done, u8::from(fin));
                put(n, v.len() as u32);
            };
        },
    )
}

/// Free at most `budget` blocks of a regular file at or past logical
/// block `from`; `*done` tells whether none are left.
///
/// # Safety
/// `f` must be live; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_trim(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    from: u64,
    budget: u64,
    done: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(
        f.fs()
            .and_then(|x| x.trim_gen(ino, expected_gen, from, budget)),
        |d| unsafe { put(done, d) },
    )
}

/// Concurrent [`tess_fs_trim`] running on `&Fs` with caller-local `op` (§10.4, §11.2).
/// Writes `1` to `*done` when no blocks remain at or past `from`, `0` otherwise.
///
/// # Safety
/// `f` live under shared or exclusive `meta_rwsem`; `op` live and owned by caller; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_trim_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    from: u64,
    budget: u64,
    done: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    // SAFETY: caller contract.
    result(
        x.trim_concurrent_gen(&mut op.op, ino, expected_gen, from, budget),
        |d| unsafe { put(done, u8::from(d)) },
    )
}

/// Punch a hole over bytes `off..off + len`; dirty cached data of the
/// range must have been written back.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_punch(
    f: *mut tess_fs,
    ino: u64,
    expected_gen: u32,
    off: u64,
    len: u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs()
            .and_then(|x| x.punch_gen(ino, expected_gen, off, len)),
        |_| (),
    )
}

/// Start a collapse (`collapse`) or insert of `n` blocks at logical
/// block `first` of `ino` (`Fs::shift_begin`, §10.5).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_shift_begin(
    f: *mut tess_fs,
    ino: u64,
    collapse: bool,
    first: u64,
    n: u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.shift_begin(ino, collapse, first, n)),
        |()| (),
    )
}

/// One step (at most `budget` blocks) of the shift recorded in `ino`
/// (`Fs::shift_step`); `*done` once it is complete.
///
/// # Safety
/// `f` must be live; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_shift_step(
    f: *mut tess_fs,
    ino: u64,
    budget: u32,
    done: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.shift_step(ino, budget as usize)),
        |d| unsafe { put(done, d) },
    )
}

/// Bounded 16-region window of [`Fs::shifts`]: writes up to `max` unfinished
/// shift inodes into `out`, count into `*n`, resume cursor into `*next`, and
/// `1` into `*done` when finished.
///
/// # Safety
/// `f` must be live; `out` writable for `max`; `next`, `done`, `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_shifts(
    f: *mut tess_fs,
    from: u64,
    next: *mut u64,
    done: *mut u8,
    out: *mut u64,
    max: u32,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    result(
        f.fs().and_then(|x| x.shifts_step(from, max as usize)),
        |(v, nxt, fin)| {
            for (i, ino) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe { out.add(i).write(*ino) };
            }
            // SAFETY: caller contract.
            unsafe {
                put(next, nxt);
                put(done, u8::from(fin));
                put(n, v.len() as u32);
            };
        },
    )
}

/// The first mapped block (`data`) or hole at or after logical block
/// `from`, in `*out`; `-ENXIO` if no data follows.
///
/// # Safety
/// `f` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_seek_block(
    f: *mut tess_fs,
    ino: u64,
    from: u64,
    data: bool,
    out: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match viewed(f, ino, |x, i| x.seek_block(i, from, data)) {
        Ok(None) => -6,
        r => result(r, |b| {
            // SAFETY: caller contract.
            unsafe { put(out, b.unwrap_or(0)) }
        }),
    }
}

/// Up to `max` mapped extents from logical block `from` into `out`, their
/// number in `*n` (0: none left).
///
/// # Safety
/// `f` must be live; `out` writable for `max` entries, `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_extents(
    f: *mut tess_fs,
    ino: u64,
    from: u64,
    out: *mut tess_extent,
    max: u32,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    match viewed(f, ino, |x, i| x.extents_bytes(i, from, max as usize)) {
        Ok(v) => {
            for (i, (l, loc, len, uw, inl)) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe {
                    out.add(i).write(tess_extent {
                        logical: *l,
                        off: loc.off,
                        len: *len,
                        disk: loc.disk,
                        unwritten: *uw,
                        inline_data: u8::from(*inl),
                    });
                }
            }
            // SAFETY: caller contract.
            unsafe { put(n, v.len() as u32) };
            0
        }
        Err(e) => result(Err::<(), _>(e), |_| ()),
    }
}

/// Up to `cap` entries at or after position `pos` into `out`, their count
/// into `*n`; `-ENOENT` at the end (no entry).
///
/// # Safety
/// `f` must be live; `out` writable for `cap` entries, `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_readdir(
    f: *mut tess_fs,
    dir: u64,
    pos: u64,
    out: *mut tess_dirent,
    cap: u32,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if out.is_null() || n.is_null() || cap == 0 {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract: `cap` writable entries.
    let out = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let view = split_view(dir).1;
    match viewed(f, dir, |x, d| x.readdir(d, pos, cap as usize)) {
        Ok((v, _)) if v.is_empty() => errno(FsError::NoEnt),
        Ok((v, _)) => {
            for (o, e) in out.iter_mut().zip(&v) {
                o.ino = join_view(e.ino, view);
                o.next = e.next;
                o.ftype = e.ftype;
                o.name_len = e.name.len() as u16;
                if let Some(d) = o.name.get_mut(..e.name.len()) {
                    d.copy_from_slice(&e.name);
                }
            }
            // SAFETY: caller contract.
            unsafe { put(n, v.len().min(out.len()) as u32) };
            0
        }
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
    let view = split_view(dir).1;
    result(
        viewed(f, dir, |x, d| x.parent(d)).map(|p| join_view(p, view)),
        // SAFETY: caller contract.
        |p| unsafe { put(out, p) },
    )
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
            avail_blocks: s.avail_blocks,
            files: s.files,
            free_files: s.free_files,
        };
        // SAFETY: caller contract.
        unsafe { put(out, v) }
    })
}

/// The next report to the allocation manager (§10.7), Wire-encoded
/// [`tess_proto::msg::AllocReport`] into `out[..cap]`; its id in `id`.
/// Returns the length, or a negated errno (`TESS_NEED_IO`: call again
/// after the I/O, under the same rules as other core calls).
///
/// # Safety
/// `f` must be live; `out` writable for `cap` bytes; `id` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_report(
    f: *mut tess_fs,
    out: *mut u8,
    cap: usize,
    id: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let x = match f.fs() {
        Ok(x) => x,
        Err(e) => return errno(e),
    };
    let (rid, rep) = match x.alloc_report() {
        Ok(v) => v,
        Err(e) => return errno(e),
    };
    let dirty_want = x.dirty_budget_want();
    let v = match tess_proto::wire::Wire::to_vec(&rep).and_then(|mut v| {
        if dirty_want > 0 {
            let ext = tess_proto::catalog::dirty_budget_value(dirty_want);
            tess_proto::catalog::push_ext(&mut v, tess_proto::catalog::EXT_DIRTY_BUDGET, &ext)?;
        }
        Ok(v)
    }) {
        Ok(v) if v.len() <= cap && !out.is_null() && i32::try_from(v.len()).is_ok() => v,
        _ => {
            x.alloc_summary(rid, None);
            return TESS_EINVAL;
        }
    };
    // SAFETY: `out` is writable for `cap >= v.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len()) };
    // SAFETY: caller contract.
    unsafe { put(id, rid) };
    v.len() as i32
}

/// [`tess_fs_alloc_report`] without recounting maps from disk (for low-space
/// `TESS_NEED_ALLOC`, `syncfs`, and region revokes, §10.7).
///
/// # Safety
/// `f` must be live; `out` writable for `cap` bytes; `id` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_report_quick(
    f: *mut tess_fs,
    out: *mut u8,
    cap: usize,
    id: *mut u64,
) -> i32 {
    // SAFETY: caller holds `meta_rwsem` (read or write); `alloc_report_quick`
    // uses interior locking on `AllocState::mgr`.
    let Some(f) = (unsafe { fs_shared(f) }) else {
        return TESS_EINVAL;
    };
    let Some(x) = f.fs.as_ref() else {
        return errno(FsError::Stale);
    };
    let (rid, rep) = match x.alloc_report_quick() {
        Ok(v) => v,
        Err(e) => return errno(e),
    };
    let dirty_want = x.dirty_budget_want();
    let v = match tess_proto::wire::Wire::to_vec(&rep).and_then(|mut v| {
        if dirty_want > 0 {
            let ext = tess_proto::catalog::dirty_budget_value(dirty_want);
            tess_proto::catalog::push_ext(&mut v, tess_proto::catalog::EXT_DIRTY_BUDGET, &ext)?;
        }
        Ok(v)
    }) {
        Ok(v) if v.len() <= cap && !out.is_null() && i32::try_from(v.len()).is_ok() => v,
        _ => {
            x.alloc_summary(rid, None);
            return TESS_EINVAL;
        }
    };
    // SAFETY: `out` is writable for `cap >= v.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out, v.len()) };
    // SAFETY: caller contract.
    unsafe { put(id, rid) };
    v.len() as i32
}

/// The allocation manager's answer to report `id`: the Wire-encoded
/// [`tess_proto::msg::AllocSummary`] (and optional TLV extensions) in
/// `data[..len]`, or `data` null (the report was not delivered).
///
/// # Safety
/// `f` must be live; `data` null or readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_summary(
    f: *mut tess_fs,
    id: u64,
    data: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: caller holds `meta_rwsem` (read or write); `alloc_summary_full`
    // uses interior locking on `AllocState::mgr`.
    let Some(f) = (unsafe { fs_shared(f) }) else {
        return TESS_EINVAL;
    };
    let Some(x) = f.fs.as_ref() else {
        return errno(FsError::Stale);
    };
    let sum = if data.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let b = unsafe { core::slice::from_raw_parts(data, len) };
        tess_proto::catalog::decode_alloc_summary_full(b).ok()
    };
    x.alloc_summary_full(id, sum);
    0
}

/// Try to draw `logical_blocks` of unreserved buffered-write space from this
/// node's cluster dirty-data budget (§10.6). Returns 1 if covered by the
/// current grant, 0 if a top-up `AllocReport` or immediate preallocation is
/// needed. Safe under shared `meta_rwsem` read lock.
///
/// # Safety
/// `f` must be live with `meta_rwsem` held for read or write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dirty_take(
    f: *const tess_fs,
    logical_blocks: u64,
    max_ram_blocks: u64,
) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_shared(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(|x| x.dirty_budget_take(logical_blocks, max_ram_blocks)),
    )
}

/// Release `logical_blocks` of unreserved buffered-write space back to this
/// node's dirty-data budget after writeback, truncate or eviction (§10.6).
/// Safe under shared `meta_rwsem` read lock.
///
/// # Safety
/// `f` must be live with `meta_rwsem` held for read or write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dirty_release(f: *const tess_fs, logical_blocks: u64) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs_shared(f) }.and_then(|f| f.fs.as_ref()) {
        x.dirty_budget_release(logical_blocks);
    }
}

/// Physical blocks currently accounted to this node's unreserved buffered-write
/// dirty-data budget (§10.6). Safe under shared `meta_rwsem` read lock.
///
/// # Safety
/// `f` must be live with `meta_rwsem` held for read or write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dirty_used(f: *const tess_fs) -> u64 {
    // SAFETY: caller contract.
    unsafe { fs_shared(f) }
        .and_then(|f| f.fs.as_ref())
        .map_or(0, |x| x.dirty_budget_state().0)
}

/// Whether the next `AllocReport` requires a full disk map recount under
/// exclusive `meta_rwsem` (false during steady-state reporting, §10.7).
/// Safe under shared `meta_rwsem` read lock.
///
/// # Safety
/// `f` must be live with `meta_rwsem` held for read or write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_needs_recount(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_shared(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(Fs::alloc_needs_recount),
    )
}

/// Whether another allocation report should be sent at once (a seed the
/// manager waits for, or more changes than one report carries).
/// Safe under shared `meta_rwsem` read lock.
///
/// # Safety
/// `f` must be live with `meta_rwsem` held for read or write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_report_due(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    u8::from(
        unsafe { fs_shared(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(|x| x.alloc_report_due()),
    )
}

/// Whether background `alloc_work` should wake early to publish a batch of
/// local allocations or frees (§10.7).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_urgent(f: *mut tess_fs) -> u8 {
    // SAFETY: caller contract (shared read-only inspection).
    u8::from(
        unsafe { fs_const(f) }
            .and_then(|f| f.fs.as_ref())
            .is_some_and(|x| x.alloc_urgent()),
    )
}

/// Whether `f` holds unreported segment or inode changes for `(key_type, ino)`
/// that must be flushed before `XW` on that region token is given up (§10.7).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_alloc_region_dirty(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
) -> u8 {
    let Some(k) = key(key_type, ino) else {
        return 0;
    };
    // SAFETY: caller contract.
    let f = unsafe { fs(f) };
    u8::from(
        f.and_then(|f| f.fs().ok())
            .is_some_and(|x| x.alloc_has_region_changes(&k)),
    )
}

/// Whether enough metadata is dirty that it should be committed now.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_needs_sync(f: *const tess_fs) -> bool {
    // SAFETY: caller contract.
    unsafe { fs_ref(f) }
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

/// [`tess_fs_sync`] for a token revoke: skips `mark_missed` so revoking
/// one metadata token never acquires unrelated metadata tokens.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_sync_revoke(f: *mut tess_fs) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.sync_revoke()), |_| ())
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
    let (Some(k), Some(m)) = (key(key_type, ino), mode(want)) else {
        return TESS_EINVAL;
    };
    if key_is_meta(key_type) {
        // SAFETY: metadata token updates `Fs` under exclusive `meta_rwsem`.
        let Some(f) = (unsafe { fs_mut(f) }) else {
            return TESS_EINVAL;
        };
        // SAFETY: caller holds exclusive token-table access.
        let tok = unsafe { &mut *f.tok };
        return match tok.pin(&k, m) {
            Pin::Pinned => {
                // The core checks metadata tokens against its own table: make
                // sure it lists what is pinned.
                if let Some(x) = f.fs.as_mut() {
                    let _ = x.tok_changed(k, tok.mode(&k));
                }
                TESS_TOK_PINNED
            }
            Pin::Acquire => TESS_TOK_ACQUIRE,
            Pin::Revoking => TESS_TOK_REVOKING,
        };
    }
    // SAFETY: non-meta token touches only the separately allocated token table.
    let Some(tok) = (unsafe { tok_mut_raw(f) }) else {
        return TESS_EINVAL;
    };
    match tok.pin(&k, m) {
        Pin::Pinned => TESS_TOK_PINNED,
        Pin::Acquire => TESS_TOK_ACQUIRE,
        Pin::Revoking => TESS_TOK_REVOKING,
    }
}

/// [`tess_fs_tok_pin`] of the bytes `[start, end)` of file `ino`'s range
/// token (§9.2): a revoke of bytes overlapping them waits for
/// [`tess_fs_tok_unpin_range`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_pin_range(
    f: *mut tess_fs,
    ino: u64,
    want: u32,
    start: u64,
    end: u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(tok), Some(m)) = (unsafe { tok_mut_raw(f) }, mode(want)) else {
        return TESS_EINVAL;
    };
    if start >= end {
        return TESS_EINVAL;
    }
    match tok.pin_range(&TokenKey::Range { ino }, m, Range64 { start, end }) {
        Pin::Pinned => TESS_TOK_PINNED,
        Pin::Acquire => TESS_TOK_ACQUIRE,
        Pin::Revoking => TESS_TOK_REVOKING,
    }
}

/// Release a pin taken by [`tess_fs_tok_pin_range`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_unpin_range(
    f: *mut tess_fs,
    ino: u64,
    m: u32,
    start: u64,
    end: u64,
) {
    // SAFETY: caller contract.
    if let (Some(tok), Some(m)) = (unsafe { tok_mut_raw(f) }, mode(m)) {
        tok.unpin_range(&TokenKey::Range { ino }, m, Range64 { start, end });
    }
}

/// Whether this node holds the bytes `[start, end)` of file `ino` in a
/// mode covering `want` (§9.2).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_holds_range(
    f: *const tess_fs,
    ino: u64,
    want: u32,
    start: u64,
    end: u64,
) -> bool {
    // SAFETY: caller contract.
    let (Some(tok), Some(m)) = (unsafe { tok_ref_raw(f) }, mode(want)) else {
        return false;
    };
    tess_core::tok::covers_range(
        &tok.ranges(&TokenKey::Range { ino }),
        Range64 { start, end },
        m,
    )
}

/// Release a pin taken by [`tess_fs_tok_pin`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_unpin(f: *mut tess_fs, key_type: u32, ino: u64) {
    // SAFETY: caller contract.
    if let (Some(tok), Some(k)) = (unsafe { tok_mut_raw(f) }, key(key_type, ino)) {
        tok.unpin(&k);
    }
}

/// Mode currently held (`TESS_MODE_*`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_mode(f: *const tess_fs, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { tok_ref_raw(f) }, key(key_type, ino)) {
        (Some(tok), Some(k)) => mode_c(tok.mode(&k)),
        _ => 0,
    }
}

/// Check metadata tokens in every operation (shared mounts, §9.1).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_locking(f: *mut tess_fs, on: bool) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_mut(f) }) else {
        return;
    };
    f.locking = on;
    if let Some(x) = f.fs.as_mut() {
        x.set_locking(on);
    }
}

/// `errors=` mount option: `shutdown` true fails every operation
/// after an I/O error; false (the default, `remount-ro`) keeps serving
/// those that change nothing.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_errors(f: *mut tess_fs, shutdown: u8) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_mut(f) }) else {
        return;
    };
    f.errors_shutdown = shutdown != 0;
    if let Some(x) = f.fs.as_mut() {
        x.set_ro_on_error(!f.errors_shutdown);
    }
}

/// Whether the mount failed (an I/O error, a shutdown): 0 no, 1 failed and
/// read-only (`errors=remount-ro`), 2 failed entirely.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_failed(f: *const tess_fs) -> u8 {
    // SAFETY: caller contract.
    match unsafe { fs_ref(f) }.and_then(|f| f.fs.as_ref()) {
        Some(x) if x.is_read_only() => 1,
        Some(x) if x.is_failed() => 2,
        _ => 0,
    }
}

/// Whether to start a commit now, its I/O without the mount lock
/// ([`tess_fs_sync_begin`]): dirty metadata is half way to the threshold
/// where operations commit themselves (under the lock).
///
/// # Safety
/// `f` must be live. Called with the mount lock held.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_commit_due(f: *mut tess_fs) -> bool {
    // SAFETY: caller contract (shared read-only inspection).
    unsafe { fs_const(f) }
        .and_then(|f| f.fs.as_ref())
        .is_some_and(|x| x.commit_due())
}

/// Operations that would change metadata past the commit threshold return
/// [`TESS_NEED_COMMIT`] instead of committing themselves (their I/O under
/// the mount lock): the caller commits with [`tess_fs_sync_begin`], its
/// I/O without the lock, and calls again. Operations that change nothing
/// never wait for a commit.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_defer_commit(f: *mut tess_fs, on: bool) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_mut(f) }) else {
        return;
    };
    f.defer_commit = on;
    if let Some(x) = f.fs.as_mut() {
        x.set_defer_commit(on);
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
    if let Some(tok) = unsafe { tok_mut_raw(f) } {
        tok.used(|k| !k.is_range() && !k.is_held_by_users());
    }
}

/// Answer a new token server's `TokReport` with the tokens this mount
/// holds (§15.2).
///
/// # Safety
/// `f` and `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_report(
    f: *mut tess_fs,
    n: *mut tess_node,
    from: u32,
    xid: u64,
    cursor: u64,
) {
    // SAFETY: caller contract.
    let (Some(f), Some(n)) = (unsafe { fs(f) }, unsafe { node(n) }) else {
        return;
    };
    let (mask, min_seq) = n.svc.take_report_mask(from, xid);
    // SAFETY: caller holds `tess_tok_all_lock`.
    let (page, next) = unsafe { f.tok_mut() }.report_page_for(from, mask, min_seq, cursor);
    // POSIX locks of the requested partitions with the first page.
    let plocks = if cursor == 0 {
        f.plocks.report(mask, min_seq)
    } else {
        Vec::new()
    };
    // A withdrawn mount, or one that has not come to its journal: what is in
    // that is another node's to replay, unless a token was granted since.
    // SAFETY: caller holds `tess_tok_all_lock`.
    let unreplayed =
        unsafe { f.tok_mut() }.holds_none() && f.fs.as_ref().is_none_or(|x| x.journal_idle());
    let failed =
        f.fs.as_ref()
            .is_some_and(|x| x.is_failed() || x.is_read_only());
    n.svc
        .tok_report_reply(from, xid, page, next, plocks, unreplayed, failed);
}

/// A POSIX lock, or a request for one (§11.9): bytes `start..=end` of `ino`,
/// `kind` 0 unlock, 1 read, 2 write, for lock owner `owner` (unique on this
/// node) of process `pid`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct tess_plock {
    pub ino: u64,
    pub owner: u64,
    pub start: u64,
    pub end: u64,
    pub pid: u32,
    pub kind: u32,
}

impl tess_plock {
    pub(crate) fn lock(&self) -> Option<tess_proto::msg::Plock> {
        let kind = u8::try_from(self.kind).ok()?;
        (self.start <= self.end && kind <= tess_proto::msg::plock::WRITE).then_some(
            tess_proto::msg::Plock {
                ino: self.ino,
                owner: self.owner,
                pid: self.pid,
                start: self.start,
                end: self.end,
                kind,
            },
        )
    }
}

/// The tries of one POSIX lock request, zero before the first.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct tess_plock_tries {
    /// How long the home has not said anything of use.
    pub silent_ms: u32,
    /// One of them may have been granted, or may still be.
    pub lost: u8,
}

/// Ask once more, after the pause.
pub const TESS_PLOCK_AGAIN: u32 = 0;
/// Another lock is in the way.
pub const TESS_PLOCK_CONFLICT: u32 = 1;
/// The home cannot be asked: [`tess_fs_plock_gave_up`].
pub const TESS_PLOCK_GIVE_UP: u32 = 2;

/// Ask the home.
pub const TESS_PLOCK_ASK: u32 = 0;
/// An unlock, done on this node: [`tess_fs_plock_gave_up`] notes it.
pub const TESS_PLOCK_NOTE: u32 = 1;
/// The mount takes no such request any more.
pub const TESS_PLOCK_REFUSE: u32 = 2;

/// Whether a POSIX lock request starts (`TESS_PLOCK_ASK`, ...) on a mount in
/// the state given (`tess_core::plock::Standing`). `test`: `F_GETLK`.
#[unsafe(no_mangle)]
pub extern "C" fn tess_plock_start(
    node_expelled: u8,
    stopped: u8,
    withdrawn: u8,
    test: u8,
    kind: u32,
) -> u32 {
    use tess_core::plock::{Standing, Start};
    let Ok(kind) = u8::try_from(kind) else {
        return TESS_PLOCK_REFUSE;
    };
    let s = Standing::of(node_expelled != 0, stopped != 0, withdrawn != 0);
    match s.start(stopped != 0, test != 0, kind) {
        Start::Ask => TESS_PLOCK_ASK,
        Start::Note => TESS_PLOCK_NOTE,
        Start::Refuse => TESS_PLOCK_REFUSE,
    }
}

/// Before the home is told of what this mount holds: one that stopped holds
/// nothing any more. 0: there is nothing to tell, the locks go with the node.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_plock_settles(
    f: *mut tess_fs,
    node_expelled: u8,
    stopped: u8,
    withdrawn: u8,
) -> u8 {
    use tess_core::plock::Standing;
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_mut(f) }) else {
        return 0;
    };
    match Standing::of(node_expelled != 0, stopped != 0, withdrawn != 0) {
        Standing::Holds => 1,
        Standing::Releases => {
            f.plocks.release_all();
            1
        }
        Standing::Gone => 0,
    }
}

/// What to do (`TESS_PLOCK_*`) after a try for a POSIX lock ended with `err`,
/// or was granted by a home that does not count (0: [`tess_fs_plock_held`]
/// said so). `wait`: for a lock in the way to go; `took_ms`: since the try
/// before ended; `limit_ms`: how long to go on without a home.
///
/// # Safety
/// `t` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_plock_failed(
    t: *mut tess_plock_tries,
    err: i32,
    wait: u8,
    took_ms: u32,
    limit_ms: u32,
) -> u32 {
    use tess_core::plock::{Heard, Next, Tries};
    // SAFETY: caller contract.
    let Some(t) = (unsafe { t.as_mut() }) else {
        return TESS_PLOCK_GIVE_UP;
    };
    let h = match err {
        0 => Heard::Granted,
        crate::TESS_EBUSY => Heard::Busy,
        crate::TESS_ERECOVERING => Heard::Refused,
        // Behind the home's view, or the connection broke meanwhile.
        crate::TESS_EAGAIN | crate::TESS_ETIMEDOUT => Heard::Lost,
        _ => Heard::Failed,
    };
    let mut x = Tries {
        lost: t.lost != 0,
        silent_ms: t.silent_ms,
    };
    let next = x.failed(h, wait != 0, took_ms, limit_ms);
    t.lost = u8::from(x.lost);
    t.silent_ms = x.silent_ms;
    match next {
        Next::Again => TESS_PLOCK_AGAIN,
        Next::Conflict => TESS_PLOCK_CONFLICT,
        Next::Done | Next::GiveUp => TESS_PLOCK_GIVE_UP,
    }
}

/// Whether a signal may end the tries for a POSIX lock of `kind`; `dying`: one
/// that ends the process.
///
/// # Safety
/// `t` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_plock_may_stop(
    t: *const tess_plock_tries,
    kind: u32,
    dying: u8,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(t), Ok(kind)) = (unsafe { t.as_ref() }, u8::try_from(kind)) else {
        return 1;
    };
    let t = tess_core::plock::Tries {
        lost: t.lost != 0,
        silent_ms: t.silent_ms,
    };
    u8::from(t.may_stop(kind, dying != 0))
}

/// A POSIX lock request of this mount was granted (or a lock cleared):
/// keep it for reports to a new lock home (§11.9). `view`: what
/// [`crate::svc::tess_node_plock`] put there. 0: a new home does not know of
/// it, the request has to be made again ([`tess_plock_failed`]).
///
/// # Safety
/// `f` must be live, `l` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_plock_held(
    f: *mut tess_fs,
    view: u64,
    l: *const tess_plock,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(f), Some(l)) = (unsafe { fs_mut(f) }, unsafe { l.as_ref() }) else {
        return 1;
    };
    let Some(l) = l.lock() else { return 1 };
    u8::from(f.plocks.answered(view, &l))
}

/// The caller stops asking for `l` with no answer that counts. 1: the home has
/// to be told what this mount holds ([`tess_fs_plock_next_unsure`]).
///
/// # Safety
/// `f` must be live, `l` and `t` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_plock_gave_up(
    f: *mut tess_fs,
    l: *const tess_plock,
    t: *const tess_plock_tries,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(f), Some(l), Some(t)) = (unsafe { (fs_mut(f), l.as_ref(), t.as_ref()) }) else {
        return 0;
    };
    let Some(l) = l.lock() else { return 0 };
    u8::from(f.plocks.gave_up(&l, t.lost != 0))
}

/// The next inode and lock owner whose locks the home has to be told of, after
/// `*ino`, `*owner` unless `first`. 0: there is none.
///
/// # Safety
/// `f` must be live, `ino` and `owner` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_plock_next_unsure(
    f: *mut tess_fs,
    first: u8,
    ino: *mut u64,
    owner: *mut u64,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(f), Some(ino), Some(owner)) = (unsafe { (fs(f), ino.as_mut(), owner.as_mut()) })
    else {
        return 0;
    };
    let after = (first == 0).then_some((*ino, *owner));
    let Some(k) = f.plocks.next_unsure(after) else {
        return 0;
    };
    (*ino, *owner) = k;
    1
}

/// The request that tells the home of a lock `owner` has or has not on `ino`.
/// 0: it knows of all.
///
/// # Safety
/// `f` must be live, `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_plock_to_settle(
    f: *mut tess_fs,
    ino: u64,
    owner: u64,
    out: *mut tess_plock,
) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return 0;
    };
    let Some(l) = f.plocks.to_settle(ino, owner) else {
        return 0;
    };
    // SAFETY: caller contract.
    unsafe {
        out.write(tess_plock {
            ino: l.ino,
            owner: l.owner,
            start: l.start,
            end: l.end,
            pid: l.pid,
            kind: u32::from(l.kind),
        });
    }
    1
}

/// Answer a `TokReport` for a file system not mounted here (nothing held).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_report_none(n: *mut tess_node, from: u32, xid: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        let _ = n.svc.take_report_mask(from, xid);
        n.svc
            .tok_report_reply(from, xid, Vec::new(), None, Vec::new(), true, false);
    }
}

/// Whether `key_type` is a metadata token (not a file range or lock
/// token).
#[unsafe(no_mangle)]
pub extern "C" fn tess_key_is_meta(key_type: u32) -> u8 {
    // Not `bool`: LLVM lowered the bool version of this test to a bit
    // shift whose result had stray high bits in `al`, which C (`test al,
    // al`) took as true for file range keys, so revokes skipped writeback.
    u8::from(key_is_meta(key_type))
}

/// Whether `key_type` is a metadata token (Rust callers).
pub(crate) fn key_is_meta(key_type: u32) -> bool {
    !matches!(
        key_type,
        crate::TESS_KEY_RANGE | crate::TESS_KEY_FLOCK | crate::TESS_KEY_OPEN
    )
}

/// Grant sequence of a held token (the `seq` of a revoke reply that keeps
/// it).
///
/// # Safety
/// `f` must be live; `seq` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_seq(
    f: *const tess_fs,
    key_type: u32,
    ino: u64,
    seq: *mut u64,
) {
    // SAFETY: caller contract.
    if let (Some(tok), Some(k)) = (unsafe { tok_ref_raw(f) }, key(key_type, ino)) {
        // SAFETY: caller contract.
        unsafe { put(seq, tok.seq(&k)) };
    }
}

/// A revoke of the key at `ticket` was answered keeping what is held (a
/// pinned lock or open token): grants of the key up to the ticket still
/// on their way are refused ([`tess_core::tok::TokClient::answered`]).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_answered(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    ticket: u64,
) {
    // SAFETY: caller contract.
    if let (Some(tok), Some(k)) = (unsafe { tok_mut_raw(f) }, key(key_type, ino)) {
        tok.answered(k, ticket);
    }
}

/// Release a pin taken by [`tess_fs_tok_pin`] in `mode`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_unpin_mode(f: *mut tess_fs, key_type: u32, ino: u64, m: u32) {
    // SAFETY: caller contract.
    if let (Some(tok), Some(k), Some(m)) = (unsafe { tok_mut_raw(f) }, key(key_type, ino), mode(m))
    {
        tok.unpin_mode(&k, m);
    }
}

/// Pins of a token taken in `XW`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_xpins(f: *const tess_fs, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { tok_ref_raw(f) }, key(key_type, ino)) {
        (Some(tok), Some(k)) => tok.xpins(&k),
        _ => 0,
    }
}

/// Lower a pinned token kept in `m` by a revoke reply.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_lower(f: *mut tess_fs, key_type: u32, ino: u64, m: u32) {
    // SAFETY: caller contract.
    if let (Some(tok), Some(k), Some(m)) = (unsafe { tok_mut_raw(f) }, key(key_type, ino), mode(m))
    {
        tok.lower(&k, m);
    }
}

/// Local pins of a token (a held `flock` pins its token).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_pins(f: *mut tess_fs, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { tok_ref_raw(f) }, key(key_type, ino)) {
        (Some(tok), Some(k)) => tok.pins(&k),
        _ => 0,
    }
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
    now_ms: u64,
) {
    let (Some(k), Some(m)) = (key(key_type, ino), mode(got)) else {
        return;
    };
    if key_is_meta(key_type) {
        // SAFETY: metadata token updates `Fs` under exclusive `meta_rwsem`.
        let Some(f) = (unsafe { fs_mut(f) }) else {
            return;
        };
        // SAFETY: caller holds exclusive token-table access.
        let tok = unsafe { &mut *f.tok };
        tok.granted_at(k, m, seq, now_ms);
        if let Some(x) = f.fs.as_mut()
            && !x.is_tok_revoking(&k)
        {
            let _ = x.tok_changed(k, tok.mode(&k));
        }
        return;
    }
    // SAFETY: non-meta token touches only the separately allocated token table.
    if let Some(tok) = unsafe { tok_mut_raw(f) } {
        tok.granted_at(k, m, seq, now_ms);
    }
}

/// [`tess_fs_tok_granted`] of the bytes `[start, end)` of file `ino`'s
/// range token (§9.2). Returns whether it adds bytes the node did not
/// hold, their span in `*new_start`, `*new_end`: pages cached there may be
/// older than another node's writes.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_fs_tok_granted_range(
    f: *mut tess_fs,
    ino: u64,
    got: u32,
    start: u64,
    end: u64,
    seq: u64,
    now_ms: u64,
    new_start: *mut u64,
    new_end: *mut u64,
) -> bool {
    // SAFETY: caller contract.
    let (Some(tok), Some(m)) = (unsafe { tok_mut_raw(f) }, mode(got)) else {
        return false;
    };
    match tok.granted_range_at(
        TokenKey::Range { ino },
        m,
        Range64 { start, end },
        seq,
        now_ms,
    ) {
        Some(r) => {
            // SAFETY: caller contract.
            unsafe {
                put(new_start, r.start);
                put(new_end, r.end);
            }
            true
        }
        None => false,
    }
}

/// A token granted along with another (`tess_node_tok_extras`): cached
/// like any grant, without the post-grant grace.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_fs_tok_granted_extra(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    got: u32,
    seq: u64,
    new_start: *mut u64,
    new_end: *mut u64,
) {
    // SAFETY: caller contract.
    unsafe {
        put(new_start, 0);
        put(new_end, 0);
    }
    let (Some(k), Some(m)) = (key(key_type, ino), mode(got)) else {
        return;
    };
    if key_is_meta(key_type) {
        // SAFETY: metadata token updates `Fs` under exclusive `meta_rwsem`.
        let Some(f) = (unsafe { fs_mut(f) }) else {
            return;
        };
        // SAFETY: caller holds exclusive token-table access.
        let tok = unsafe { &mut *f.tok };
        if let Some(r) = tok.granted_extra(k, m, seq) {
            // SAFETY: caller contract.
            unsafe {
                put(new_start, r.start);
                put(new_end, r.end);
            }
        }
        if let Some(x) = f.fs.as_mut()
            && !x.is_tok_revoking(&k)
        {
            let _ = x.tok_changed(k, tok.mode(&k));
        }
        return;
    }
    // SAFETY: non-meta token touches only the separately allocated token table.
    if let Some(tok) = unsafe { tok_mut_raw(f) }
        && let Some(r) = tok.granted_extra(k, m, seq)
    {
        // SAFETY: caller contract.
        unsafe {
            put(new_start, r.start);
            put(new_end, r.end);
        }
    }
}

/// The keys creates of new inodes in this node's inode regions will
/// likely ask for next (`n` at most): for the free inodes after the last
/// one allocated, their record units and, with `files`, their open,
/// object and range tokens, in XW, skipping those cached (see
/// `Fs::next_inode_keys`). Returns how many.
///
/// # Safety
/// `f` live; the three arrays writable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_prefetch(
    f: *const tess_fs,
    target_unit: u64,
    key_type: *mut u32,
    key_ino: *mut u64,
    mode_out: *mut u32,
    n: u32,
    files: bool,
) -> u32 {
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_ref() else { return 0 };
    let mut c = 0usize;
    // Up to four keys per inode (record unit, open, object, range).
    let inodes = if files {
        (n as usize).div_ceil(3)
    } else {
        n as usize
    };
    let near = (target_unit != 0).then_some(target_unit);
    for k in x.next_inode_keys_near(inodes, files, near) {
        if c == n as usize {
            break;
        }
        if x.locks_covers(&k, tess_proto::types::Mode::Xw) {
            continue;
        }
        let Some((t, i)) = crate::key_c(&k) else {
            continue;
        };
        // SAFETY: c < n.
        unsafe {
            *key_type.add(c) = t;
            *key_ino.add(c) = i;
            *mode_out.add(c) = crate::TESS_MODE_XW;
        }
        c += 1;
    }
    c as u32
}

/// Read-token piggybacking candidates (`TESS_MODE_RO`) when fetching
/// `TESS_KEY_INOREC` (`unit`) in `RO` (§9.3). Returns how many.
///
/// # Safety
/// `f` live under shared or exclusive `meta_rwsem`; the three arrays writable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_prefetch_ro_inorec(
    f: *const tess_fs,
    unit: u64,
    key_type: *mut u32,
    key_ino: *mut u64,
    mode_out: *mut u32,
    n: u32,
) -> u32 {
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_ref() else {
        return 0;
    };
    let keys = x.ro_inorec_keys(unit, n as usize, |k| {
        x.locks_covers(k, tess_proto::types::Mode::Ro)
    });
    let mut c = 0usize;
    for k in keys {
        if c == n as usize {
            break;
        }
        let Some((t, i)) = crate::key_c(&k) else {
            continue;
        };
        // SAFETY: c < n.
        unsafe {
            *key_type.add(c) = t;
            *key_ino.add(c) = i;
            *mode_out.add(c) = crate::TESS_MODE_RO;
        }
        c += 1;
    }
    c as u32
}

/// Read-token piggybacking candidates (`TESS_MODE_RO`) when opening regular
/// file `ino` in parent `dir` read-only (§9.3): `Range { ino }` plus sibling
/// regular files' `Open` and `Range` keys. Returns how many.
///
/// # Safety
/// `f` live under shared or exclusive `meta_rwsem`; the three arrays writable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_prefetch_ro_open(
    f: *const tess_fs,
    dir: u64,
    ino: u64,
    key_type: *mut u32,
    key_ino: *mut u64,
    mode_out: *mut u32,
    n: u32,
) -> u32 {
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_ref() else {
        return 0;
    };
    let keys = x.ro_open_keys(dir, ino, n as usize, |_| false);
    let mut c = 0usize;
    for k in keys {
        if c == n as usize {
            break;
        }
        let Some((t, i)) = crate::key_c(&k) else {
            continue;
        };
        // SAFETY: c < n.
        unsafe {
            *key_type.add(c) = t;
            *key_ino.add(c) = i;
            *mode_out.add(c) = crate::TESS_MODE_RO;
        }
        c += 1;
    }
    c as u32
}

/// Representative child inode numbers in `dir` whose `InodeRec` subblock is not
/// yet cached (`DirPrefetch`, §11.5; at most `n`). Returns how many.
///
/// # Safety
/// `f` live under shared or exclusive `meta_rwsem`; `out` writable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dir_uncached_inos(
    f: *const tess_fs,
    dir: u64,
    out: *mut u64,
    n: u32,
) -> u32 {
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_ref() else {
        return 0;
    };
    let inos = x.dir_uncached_inos(dir, n as usize);
    for (i, &ino) in inos.iter().enumerate() {
        // SAFETY: `inos.len() <= n`.
        unsafe { *out.add(i) = ino };
    }
    inos.len() as u32
}

/// Up to `n` sibling regular-file inode numbers after `after_ino` in `dir`'s
/// cached entries for small-file sibling readahead (`DirPrefetch`, §11.5).
///
/// # Safety
/// `f` live under shared or exclusive `meta_rwsem`; `out` writable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dir_small_siblings(
    f: *const tess_fs,
    dir: u64,
    after_ino: u64,
    max_bytes: u64,
    out: *mut u64,
    n: u32,
) -> u32 {
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_ref() else {
        return 0;
    };
    let inos = x.dir_small_siblings(dir, after_ino, max_bytes, n as usize);
    for (i, &ino) in inos.iter().enumerate() {
        // SAFETY: `inos.len() <= n`.
        unsafe { *out.add(i) = ino };
    }
    inos.len() as u32
}

/// The keys a node uses on the files a directory's metanode creates for
/// it (§9.8), guessed for `ino` and the inodes after it: the metanode
/// takes them in order from this node's inode regions, so the next
/// shipped creates likely return `ino + 1`, `ino + 2`, ... Their open,
/// object and range keys in XW (at most `n`), skipping those held here;
/// extras are granted only where free, so a wrong guess costs nothing.
/// Prefetch candidate `Open`/`InodeObj`/`Range` keys for sequential newly
/// created inodes starting at `ino`; caller filters already-held keys per
/// token bucket without acquiring the global token write lock (§9.5).
///
/// # Safety
/// `f` live; the three arrays writable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_prefetch_shipped(
    f: *const tess_fs,
    ino: u64,
    key_type: *mut u32,
    key_ino: *mut u64,
    mode_out: *mut u32,
    n: u32,
) -> u32 {
    // SAFETY: caller contract.
    if unsafe { fs_ref(f) }.is_none() {
        return 0;
    }
    let mut c = 0usize;
    'inodes: for i in ino..ino.saturating_add(u64::from(n)) {
        for k in [
            TokenKey::Open { ino: i },
            TokenKey::InodeObj { ino: i },
            TokenKey::Range { ino: i },
        ] {
            if c == n as usize {
                break 'inodes;
            }
            let Some((t, x)) = crate::key_c(&k) else {
                continue;
            };
            // SAFETY: c < n.
            unsafe {
                *key_type.add(c) = t;
                *key_ino.add(c) = x;
                *mode_out.add(c) = crate::TESS_MODE_XW;
            }
            c += 1;
        }
    }
    c as u32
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
    now_ms: u64,
) -> i32 {
    let Some(k) = key(key_type, ino) else {
        return TESS_EINVAL;
    };
    if key_is_meta(key_type) {
        // SAFETY: metadata revoke updates `Fs` under exclusive `meta_rwsem`.
        let Some(f) = (unsafe { fs_mut(f) }) else {
            return TESS_EINVAL;
        };
        // SAFETY: caller holds exclusive token-table access.
        let tok = unsafe { &mut *f.tok };
        return match tok.begin_revoke_at(&k, force, now_ms) {
            Revoke::Wait => -1,
            Revoke::Proceed { held } => {
                if held != Mode::Nl
                    && let Some(x) = f.fs.as_mut()
                {
                    x.tok_revoking(k);
                }
                mode_c(held) as i32
            }
        };
    }
    // SAFETY: non-meta revoke touches only the separately allocated token table.
    let Some(tok) = (unsafe { tok_mut_raw(f) }) else {
        return TESS_EINVAL;
    };
    match tok.begin_revoke_at(&k, force, now_ms) {
        Revoke::Wait => -1,
        Revoke::Proceed { held } => mode_c(held) as i32,
    }
}

/// [`tess_fs_tok_begin_revoke`] of the bytes `[start, end)` of file
/// `ino`'s range token (§9.2): only pins overlapping them hold it up.
/// Returns the strongest mode held over them, or -1 (wait).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_begin_revoke_range(
    f: *mut tess_fs,
    ino: u64,
    start: u64,
    end: u64,
    force: bool,
    now_ms: u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(tok) = (unsafe { tok_mut_raw(f) }) else {
        return TESS_EINVAL;
    };
    match tok.begin_revoke_range_at(
        &TokenKey::Range { ino },
        Range64 { start, end },
        force,
        now_ms,
    ) {
        Revoke::Wait => -1,
        Revoke::Proceed { held } => mode_c(held) as i32,
    }
}

/// [`tess_fs_tok_end_revoke`] of the bytes `[start, end)` of file `ino`'s
/// range token: they are given up down to `kept`, the rest is kept.
///
/// # Safety
/// `f` must be live; `seq` writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_fs_tok_end_revoke_range(
    f: *mut tess_fs,
    ino: u64,
    start: u64,
    end: u64,
    kept: u32,
    idle: bool,
    ticket: u64,
    seq: *mut u64,
) {
    // SAFETY: caller contract.
    let Some(tok) = (unsafe { tok_mut_raw(f) }) else {
        return;
    };
    let Some(m) = mode(kept) else { return };
    let k = TokenKey::Range { ino };
    let mut r = tok.end_revoke_range(ticket, k, m, Range64 { start, end });
    if idle && r.seq == 0 && m == Mode::Nl {
        r.seq = tess_core::tok::NOTHING_HELD;
    }
    tok.answered(k, ticket);
    // SAFETY: caller contract.
    unsafe { put(seq, r.seq) };
}

/// Log the tokens that hold up revokes on this mount (pinned, revoking,
/// fresh), for a hang's diagnosis: at most 64.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_dump(f: *const tess_fs) {
    // SAFETY: caller contract.
    let Some(tok) = (unsafe { tok_ref_raw(f) }) else {
        return;
    };
    let v = tok.busy(64);
    crate::log(&alloc::format!("tessera: {} busy tokens:", v.len()));
    for (k, m, pins, xpins, rev, fresh, until) in v {
        let (t, i) = crate::key_c(&k).unwrap_or((0, 0));
        crate::log(&alloc::format!(
            "tessera:   key {t}/{i} mode {} pins {pins} xpins {xpins} revoking {rev} fresh {fresh} hold_until {until}",
            mode_c(m)
        ));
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
    idle: bool,
    ticket: u64,
    seq: *mut u64,
) {
    let (Some(k), Some(m)) = (key(key_type, ino), mode(kept)) else {
        return;
    };
    if key_is_meta(key_type) {
        // SAFETY: metadata revoke updates `Fs` under exclusive `meta_rwsem`.
        let Some(f) = (unsafe { fs_mut(f) }) else {
            return;
        };
        if let Some(x) = f.fs.as_mut()
            && x.tok_end_revoke(k, m).is_err()
        {
            // Dirty units under a token given up (the sync failed): the
            // cache can no longer be trusted.
            x.io_error();
            let _ = x.invalidate();
        }
        // SAFETY: caller holds exclusive token-table access.
        let r = unsafe { f.tok_mut() }.end_revoke_idle(ticket, k, m, idle);
        // SAFETY: caller contract.
        unsafe { put(seq, r.seq) };
        return;
    }
    // SAFETY: non-meta revoke touches only the separately allocated token table.
    if let Some(tok) = unsafe { tok_mut_raw(f) } {
        let r = tok.end_revoke_idle(ticket, k, m, idle);
        // SAFETY: caller contract.
        unsafe { put(seq, r.seq) };
    }
}

/// Whether giving up metadata token `key_type`/`ino`, held in XW, must
/// first commit and checkpoint (`Fs::revoke_needs_commit`, §9.3): true
/// unless no unit it covers is dirty and none is in this node's replay.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_revoke_needs_commit(
    f: *const tess_fs,
    key_type: u32,
    ino: u64,
) -> bool {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return true;
    };
    match (key(key_type, ino), f.fs.as_ref()) {
        (Some(k), Some(x)) => x.revoke_needs_commit(&k),
        _ => true,
    }
}

/// Whether a read asked for under metadata token `key_type`/`ino` has
/// not ended (`Fs::tok_reads_pending`, §9.4): 1 while one is queued or
/// runs without the mount lock, and the token is not given up. The caller
/// runs the queue (`tess_fs_pop_io`) and waits for the running reads.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_reads_pending(
    f: *const tess_fs,
    key_type: u32,
    ino: u64,
) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    match (key(key_type, ino), f.fs.as_ref()) {
        (Some(k), Some(x)) => u8::from(x.tok_reads_pending(&k)),
        _ => 0,
    }
}

/// An inode that was allocated from a record that was not free with an
/// empty tail (`Fs::take_stale_rec`, §7.5; the allocation made it so),
/// for the kernel log: 0 when there is none.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_take_stale_rec(f: *mut tess_fs) -> u64 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return 0;
    };
    f.fs.as_mut().and_then(|x| x.take_stale_rec()).unwrap_or(0)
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

/// [`tess_fs_checkpoint`] for giving up metadata token `key_type`/`ino`
/// alone (`Fs::checkpoint_key`): units of other keys may be dirty. `*done`
/// is false when the key is not settled (commit first, then
/// [`tess_fs_checkpoint`]).
///
/// # Safety
/// `f` must be live; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_checkpoint_key(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    done: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(k) = key(key_type, ino) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.checkpoint_key(&k)), |v| {
        // SAFETY: caller contract.
        unsafe { *done = v }
    })
}

/// The node was expelled (§15.5): the mount fails every further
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
    // SAFETY: caller holds `tess_tok_all_lock`.
    let _ = unsafe { f.tok_mut() }.take_all();
}

/// Withdraw after an I/O error (§15.5): forget every token without
/// giving it back (the token server keeps them until another node
/// replayed this node's journal) and drop the cached metadata. The mount
/// stays failed (read-only or shut down).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_withdraw(f: *mut tess_fs) {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else { return };
    if let Some(x) = f.fs.as_mut() {
        x.withdraw();
    }
    f.plocks.withdraw();
    // SAFETY: caller holds `tess_tok_all_lock`.
    let _ = unsafe { f.tok_mut() }.take_all();
}

/// Forced shutdown: `flush` commits dirty metadata first, else it is
/// dropped; the journal is checkpointed (I/O queued: the caller drains
/// it). Every later operation fails.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_shutdown(f: *mut tess_fs, flush: bool) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let Some(x) = f.fs.as_mut() else {
        return TESS_EINVAL;
    };
    result(x.shutdown(flush), |_| ())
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
    // SAFETY: caller contract (`tess_sb_free` after unregister + attach_all).
    let (Some(tok), Some(n)) = (unsafe { tok_mut_raw(f) }, unsafe { node(n) }) else {
        return;
    };
    // SAFETY: `f` is live and `prep.fs_id` is immutable from creation until `Drop`.
    let fs_id = unsafe { core::ptr::addr_of!((*f).prep.fs_id).read() };
    let r = tok.take_all();
    n.svc.tok_relinquish(0, fs_id, r);
}

/// A directory metanode unlinked inode `ino` for the node that frees it:
/// its record unit's token goes back with the next shed
/// (`Fs::give_back`, §9.8). Needs the mount's lock.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_give_back(f: *mut tess_fs, ino: u64) {
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs(f) }.and_then(|f| f.fs.as_mut()) {
        x.give_back(ino);
    }
}

/// Give back the tokens of inode record units this node freed every
/// record of, those that need no commit first (`Fs::shed_ready`, §9.8).
/// Needs both the mount's and the node's lock. Returns how many went;
/// `wait` gets how many more go after a commit and checkpoint. Writes up to
/// `max_rec` relinquished `InodeRec` units into `rec_units` and sets `*n_rec`
/// to the total count of `InodeRec` units shed (or `u32::MAX` if any non-`InodeRec`
/// key was shed so C falls back to global generation bumps).
///
/// # Safety
/// `f` and `n` must be live; output pointers writable for their stated capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_shed(
    f: *mut tess_fs,
    n: *mut tess_node,
    wait: *mut u32,
    rec_units: *mut u64,
    max_rec: u32,
    n_rec: *mut u32,
) -> u32 {
    // SAFETY: caller contract.
    let (Some(f), Some(n)) = (unsafe { fs_mut(f) }, unsafe { node(n) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_mut() else {
        return 0;
    };
    // SAFETY: caller holds `tess_tok_all_lock`.
    let tok = unsafe { &mut *f.tok };
    let (go, left) = x.shed_ready(|k| tok.can_shed(k, false));
    // SAFETY: caller contract.
    unsafe { put(wait, u32::try_from(left).unwrap_or(u32::MAX)) };
    let keys: Vec<_> = go
        .into_iter()
        .filter_map(|k| tok.shed(&k, false).map(|seq| (k, seq)))
        .collect();
    let mut rec_cnt = 0u32;
    let mut other = false;
    for (k, _) in &keys {
        match *k {
            TokenKey::InodeRec { unit } => {
                if !rec_units.is_null() && rec_cnt < max_rec {
                    // SAFETY: caller guarantees `rec_units` holds `max_rec` u64s.
                    unsafe { *rec_units.add(rec_cnt as usize) = unit };
                }
                rec_cnt = rec_cnt.saturating_add(1);
            }
            _ => other = true,
        }
    }
    // SAFETY: caller contract.
    unsafe { put(n_rec, if other { u32::MAX } else { rec_cnt }) };
    let went = u32::try_from(keys.len()).unwrap_or(u32::MAX);
    if !keys.is_empty() {
        n.svc.tok_relinquish(0, f.prep.fs_id, keys);
    }
    went
}

/// Number of cached tokens currently held on this mount.
/// Needs all token bucket locks (`tess_tok_all_lock`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_cached(f: *const tess_fs) -> u32 {
    // SAFETY: caller contract.
    let Some(tok) = (unsafe { tok_ref_raw(f) }) else {
        return 0;
    };
    u32::try_from(tok.cached()).unwrap_or(u32::MAX)
}

/// Record user inodes recently evicted by Linux VFS as preferred token reclaim
/// candidates (§9.5). `cached`: 1 for those of which an inode with pages is
/// cached, looked up under the lock. Needs `tess_tok_all_lock`.
///
/// # Safety
/// `f` must be live; `inos` and `cached` readable for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_note_evicted(
    f: *mut tess_fs,
    inos: *const u64,
    cached: *const u8,
    n: u32,
) {
    // SAFETY: caller contract.
    let Some(tok) = (unsafe { tok_mut_raw(f) }) else {
        return;
    };
    if inos.is_null() || cached.is_null() || n == 0 {
        return;
    }
    // SAFETY: caller contract.
    let (inos, cached) = unsafe {
        (
            core::slice::from_raw_parts(inos, n as usize),
            core::slice::from_raw_parts(cached, n as usize),
        )
    };
    for (&ino, &cached) in inos.iter().zip(cached) {
        tok.note_evicted_inode(ino, cached != 0);
    }
}

/// Keys `tess_fs_tok_reclaim` relinquishes at most in one call.
pub const TESS_RECLAIM_BATCH: u32 = 128;
const _: () = assert!(TESS_RECLAIM_BATCH as usize == RECLAIM_BATCH);

/// `tess_fs_tok_reclaim`: call again.
pub const TESS_RECLAIM_AGAIN: u32 = 0;
/// `tess_fs_tok_reclaim`: commit and checkpoint, then call again.
pub const TESS_RECLAIM_COMMIT: u32 = 1;
/// `tess_fs_tok_reclaim`: nothing more for now.
pub const TESS_RECLAIM_PAUSE: u32 = 2;

/// Token reclaim goes on now, not after its pause: the cap changed (§9.5).
/// Needs `tess_tok_all_lock`.
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_reclaim_reset(f: *mut tess_fs) {
    // SAFETY: caller contract.
    if let Some(tok) = unsafe { tok_mut_raw(f) } {
        tok.pace.reset();
    }
}

/// Voluntarily relinquish up to `max_drop` unpinned, non-revoking user-scope
/// tokens to keep the token cache within `max_tokens` (§9.5). Prefers tokens of
/// VFS-evicted inodes first (including their `Range`/`Open`/`Flock` keys), then
/// oldest-LRU metadata keys.
///
/// Metadata keys with dirty or pinned cache units are skipped; `*next` asks
/// for a commit and checkpoint when that may let them go. Reclaimed
/// non-evicted `InodeObj` / `Xattr` inodes are written to `obj_inos` /
/// `xattr_inos` so C can invalidate dircache / ACL caches.
///
/// One call relinquishes `TESS_RECLAIM_BATCH` keys at most and looks at a
/// bounded number of tokens for them. `*next` says what to do then, while
/// over the target: call again (`TESS_RECLAIM_AGAIN`), commit and checkpoint
/// first (`TESS_RECLAIM_COMMIT`), or leave it for `*pause_ms` but for
/// evicted inodes' tokens (`TESS_RECLAIM_PAUSE`). `now_ms`: monotonic.
///
/// Needs the mount lock, all token bucket locks, and the node lock.
///
/// # Safety
/// `f` and `n` must be live; output pointers writable for their stated capacities.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_fs_tok_reclaim(
    f: *mut tess_fs,
    n: *mut tess_node,
    max_drop: u32,
    now_ms: u64,
    idle: u8,
    next: *mut u32,
    pause_ms: *mut u32,
    rec_units: *mut u64,
    max_rec: u32,
    n_rec: *mut u32,
    obj_inos: *mut u64,
    max_obj: u32,
    n_obj: *mut u32,
    xattr_inos: *mut u64,
    max_xattr: u32,
    n_xattr: *mut u32,
) -> u32 {
    // SAFETY: caller contract.
    let (Some(f), Some(n)) = (unsafe { fs_mut(f) }, unsafe { node(n) }) else {
        return 0;
    };
    let Some(x) = f.fs.as_mut() else {
        return 0;
    };
    let inos_per_unit = x
        .geometry()
        .map_or(2, |g| (g.sub_size() / (g.inode_size.max(1) as u64)).max(1));
    let idle = idle != 0;
    // SAFETY: caller holds `tess_tok_all_lock`.
    let tok = unsafe { &mut *f.tok };
    let cached = tok.cached();
    let wanted = (max_drop as usize).min(RECLAIM_BATCH);
    let scan = tok.pace.scan(now_ms);
    let picks = tok.pick_reclaim(wanted, scan, idle, inos_per_unit);
    let mut keys = Vec::new();
    let mut waiting = 0u32;
    let mut rec_cnt = 0u32;
    let mut obj_cnt = 0u32;
    let mut xattr_cnt = 0u32;

    for (k, from_evicted) in picks.keys {
        let is_meta = matches!(
            k,
            TokenKey::InodeObj { .. }
                | TokenKey::InodeRec { .. }
                | TokenKey::DirBlock { .. }
                | TokenKey::DirName { .. }
                | TokenKey::Xattr { .. }
        );
        if is_meta {
            if !x.drop_key(k) {
                waiting = waiting.saturating_add(1);
                continue;
            }
            let Some(seq) = tok.shed_any(&k, idle, false) else {
                continue;
            };
            match k {
                TokenKey::InodeRec { unit } => {
                    if !rec_units.is_null() && rec_cnt < max_rec {
                        // SAFETY: caller guarantees `rec_units` holds `max_rec` u64s.
                        unsafe { *rec_units.add(rec_cnt as usize) = unit };
                    }
                    rec_cnt = rec_cnt.saturating_add(1);
                }
                TokenKey::InodeObj { ino } => {
                    if !obj_inos.is_null() && obj_cnt < max_obj {
                        // SAFETY: caller guarantees `obj_inos` holds `max_obj` u64s.
                        unsafe { *obj_inos.add(obj_cnt as usize) = ino };
                    }
                    obj_cnt = obj_cnt.saturating_add(1);
                }
                TokenKey::Xattr { ino }
                    if !from_evicted && !xattr_inos.is_null() && xattr_cnt < max_xattr =>
                {
                    // SAFETY: caller guarantees `xattr_inos` holds `max_xattr` u64s.
                    unsafe { *xattr_inos.add(xattr_cnt as usize) = ino };
                    xattr_cnt += 1;
                }
                _ => {}
            }
            keys.push((k, seq));
        } else if from_evicted && let Some(seq) = tok.shed_any(&k, idle, true) {
            keys.push((k, seq));
        }
    }

    let (step, pause) = match tok.pace.after(
        now_ms,
        ReclaimPass {
            cached,
            wanted,
            went: keys.len(),
            waiting: waiting as usize,
            turned: picks.turned,
        },
    ) {
        ReclaimNext::Again => (TESS_RECLAIM_AGAIN, 0),
        ReclaimNext::Commit => (TESS_RECLAIM_COMMIT, 0),
        ReclaimNext::Pause(ms) => (TESS_RECLAIM_PAUSE, u32::try_from(ms).unwrap_or(u32::MAX)),
    };
    // SAFETY: caller contract.
    unsafe {
        put(next, step);
        put(pause_ms, pause);
        put(n_rec, rec_cnt);
        put(n_obj, obj_cnt);
        put(n_xattr, xattr_cnt);
    }
    let went = u32::try_from(keys.len()).unwrap_or(u32::MAX);
    if !keys.is_empty() {
        n.svc.tok_relinquish(0, f.prep.fs_id, keys);
    }
    went
}

/// Before its unlink ships to the directory's metanode, the node using
/// inode `ino` gives up the inode's record unit (§9.8): the metanode
/// takes it to change the link count and finds it free, where it revoked
/// it from here, a round trip per unlink. Only as a revoke to `Nl` would
/// give it up without a commit first ([`Fs::drop_key`]), unpinned, and,
/// held `Ro`, with no request of the mount on its way (`idle`). Needs both
/// the mount's and the node's lock. Returns the unit given up (its
/// `TESS_KEY_INOREC` id), or `u64::MAX`.
///
/// # Safety
/// `f` and `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_give_rec(
    f: *mut tess_fs,
    n: *mut tess_node,
    ino: u64,
    idle: bool,
) -> u64 {
    // SAFETY: caller contract.
    let (Some(f), Some(n)) = (unsafe { fs_mut(f) }, unsafe { node(n) }) else {
        return u64::MAX;
    };
    let Some(x) = f.fs.as_mut() else {
        return u64::MAX;
    };
    let (ino, view) = split_view(ino);
    let Some(g) = x.geometry() else {
        return u64::MAX;
    };
    let unit = g.rec_unit(ino);
    let k = TokenKey::InodeRec { unit };
    // SAFETY: caller holds `tess_tok_all_lock`.
    let tok = unsafe { &mut *f.tok };
    if view.is_some() || !tok.can_shed(&k, idle) || !x.drop_key(k) {
        return u64::MAX;
    }
    let Some(seq) = tok.shed(&k, idle) else {
        return u64::MAX;
    };
    n.svc.tok_relinquish(0, f.prep.fs_id, alloc::vec![(k, seq)]);
    unit
}

/// Token server and file system id of the mount (`fs_id` writable for 16
/// bytes).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_ids(f: *const tess_fs, fs_id: *mut u8) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    if !fs_id.is_null() {
        // SAFETY: writable for 16 bytes.
        unsafe { core::ptr::copy_nonoverlapping(f.prep.fs_id.as_ptr(), fs_id, 16) };
    }
    f.prep.token_server
}

/// NSD server of member `member` of disk `index` (0 if local).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_disk_server(f: *const tess_fs, index: u32, member: u32) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    member_of(&f.prep, index, member).map_or(0, |d| if d.dev.0.is_empty() { d.server } else { 0 })
}

/// Data area `[start, end)` of disk `index` shared by its verified
/// members.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_data_range(
    f: *const tess_fs,
    index: u32,
    start: *mut u64,
    end: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return TESS_EINVAL;
    };
    let i = (index as usize).wrapping_sub(1);
    match (f.data_start.get(i).copied().flatten(), f.data_end.get(i)) {
        (Some(s), Some(e)) if *e != u64::MAX && *e > s => {
            // SAFETY: caller contract.
            unsafe {
                put(start, s);
                put(end, *e);
            }
            0
        }
        _ => TESS_EINVAL,
    }
}

/// State of member `member` of disk `index` from the handle's own
/// prepare request (`disk_state`).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_member_state(f: *const tess_fs, index: u32, member: u32) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return u32::from(tess_proto::ctl::disk_state::DOWN);
    };
    member_of(&f.prep, index, member).map_or(u32::from(tess_proto::ctl::disk_state::DOWN), |d| {
        u32::from(d.state)
    })
}

/// I/O disk number selecting member `member` of disk `index` only.
#[unsafe(no_mangle)]
pub extern "C" fn tess_member_disk(index: u32, member: u32) -> u32 {
    tess_core::fs::member_disk(index, member)
}

/// Split an I/O disk number: returns the disk index, `*member` is the
/// selected member or -1 for all.
///
/// # Safety
/// `member` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_split_disk(disk: u32, member: *mut i32) -> u32 {
    let (i, m) = tess_core::fs::split_disk(disk);
    // SAFETY: caller contract.
    unsafe { put(member, m.map_or(-1, |m| m as i32)) };
    i
}

/// Longest file system name.
pub const TESS_MAX_FS_NAME: usize = 64;

/// Whether the handle's file system is named `name`.
///
/// # Safety
/// `f` must be live; `name` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_name_is(f: *const tess_fs, name: *const u8, len: usize) -> bool {
    // SAFETY: caller contract.
    let (Some(f), n) = (unsafe { fs_ref(f) }, unsafe { slice(name, len) }) else {
        return false;
    };
    f.prep.fs_name.0 == n
}

/// Number of log slots other than this handle's that are in use (an
/// offline check refuses to run then), or a negative errno /
/// `TESS_NEED_IO`.
///
/// # Safety
/// `f` must be live; `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dirty_slots(f: *mut tess_fs, n: *mut u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(f.fs().and_then(Fs::dirty_slots), |v| unsafe {
        put(n, v.len() as u32)
    })
}

/// Run the consistency check (§18.5); the report is kept for
/// [`tess_fs_fsck_report`].
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fsck(f: *mut tess_fs, repair: bool) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| x.fsck(repair)) {
        Ok(r) => {
            f.report = Some(r);
            0
        }
        Err(e) => errno(e),
    }
}

/// Encode the last check's report (`FsckReport`) into `out`; returns its
/// length or a negative errno.
///
/// # Safety
/// `f` must be live; `out` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fsck_report(f: *const tess_fs, out: *mut u8, cap: usize) -> i32 {
    // SAFETY: caller contract.
    let Some(r) = (unsafe { fs_ref(f) }).and_then(|f| f.report.as_ref()) else {
        return TESS_EINVAL;
    };
    let rep = tess_proto::ctl::FsckReport {
        inodes: r.inodes,
        dirs: r.dirs,
        blocks: r.blocks,
        repaired: r.repaired,
        n_problems: r.problems.len() as u64,
        problems: r
            .problems
            .iter()
            .take(tess_proto::ctl::MAX_FSCK_LINES)
            .map(|p| tess_proto::wire::Bytes(p.as_bytes().to_vec()))
            .collect(),
        orphans: r.orphans,
    };
    let Ok(b) = rep.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: `out` is writable for `cap >= b.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// Name and repair flag of a Wire-encoded `Fsck` request.
///
/// # Safety
/// `blob` readable for `len`; outputs writable (`name` for `cap`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fsck_parse(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
    repair: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::Fsck::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &r.fs_name.0;
    if n.len() > cap || name.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
        put(repair, r.repair);
    }
    0
}

/// Name and slot count of a Wire-encoded `AddSlots` request.
///
/// # Safety
/// `blob` readable for `len`; outputs writable (`name` for `cap`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_add_slots_parse(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
    target: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::AddSlots::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &r.fs_name.0;
    if n.len() > cap || name.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
        put(target, r.target);
    }
    0
}

/// Grow the file system to `target` log slots (§18.3), through its mount
/// or a handle of its own (after [`tess_fs_mount`]); the count on disk
/// goes to `*n`. Retry while it returns `TESS_NEED_*`.
///
/// # Safety
/// `f` must be live; `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_add_slots(
    f: *mut tess_fs,
    target: u32,
    now: tess_ts,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| x.add_slots(target, ts(now))) {
        Ok(c) => {
            // SAFETY: caller contract.
            unsafe { put(n, c) };
            0
        }
        Err(e) => errno(e),
    }
}

/// Name and target region count of a Wire-encoded `SetMaxInodes` request.
///
/// # Safety
/// `blob` readable for `len`; outputs writable (`name` for `cap`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_set_max_inodes_parse(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
    target_regions: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::SetMaxInodes::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &r.fs_name.0;
    if n.len() > cap || name.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
        put(target_regions, r.target_regions);
    }
    0
}

/// Bounded step of raising the file system to at least `target_regions` inode
/// allocation map regions (§18.3, GPFS `mmchfs --inode-limit`). `*cursor`
/// starts at 0 and advances across calls; `*done` is set to 1 once finished
/// and `*n` receives the resulting `n_ino_regions`. Retry each step while it
/// returns `TESS_NEED_*`.
///
/// # Safety
/// `f` must be live; `cursor`, `n` and `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_set_max_inodes(
    f: *mut tess_fs,
    target_regions: u32,
    cursor: *mut u32,
    n: *mut u32,
    done: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if cursor.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let mut cur = unsafe { *cursor };
    match f
        .fs()
        .and_then(|x| x.set_max_inodes_step(target_regions, &mut cur))
    {
        Ok((c, fin)) => {
            // SAFETY: caller contract.
            unsafe {
                put(cursor, cur);
                put(n, c);
                put(done, u8::from(fin));
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Value of extended attribute `name` of `ino` into `buf`; its length goes
/// to `*len` (also when `buf` is NULL or too small: then -ERANGE, or 0 for
/// a NULL `buf`, which asks for the size).
///
/// # Safety
/// `f` must be live; `name` readable for `nlen`; `buf` writable for
/// `cap` unless NULL; `len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getxattr(
    f: *mut tess_fs,
    ino: u64,
    name: *const u8,
    nlen: usize,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), n) = (unsafe { fs(f) }, unsafe { slice(name, nlen) }) else {
        return TESS_EINVAL;
    };
    match viewed(f, ino, |x, i| x.getxattr(i, n)) {
        Ok(v) => {
            // SAFETY: caller contract.
            unsafe { put(len, v.len()) };
            if buf.is_null() {
                0
            } else if v.len() > cap {
                -34
            } else {
                // SAFETY: `buf` writable for `cap >= v.len()` bytes.
                unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), buf, v.len()) };
                0
            }
        }
        Err(e) => errno(e),
    }
}

/// Names of the extended attributes of `ino`, each followed by a NUL,
/// into `buf` (as `listxattr(2)`); total length in `*len`, -ERANGE if it
/// does not fit (0 with a NULL `buf`).
///
/// # Safety
/// `f` must be live; `buf` writable for `cap` unless NULL; `len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_listxattr(
    f: *mut tess_fs,
    ino: u64,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match viewed(f, ino, |x, i| x.listxattr(i)) {
        Ok(names) => {
            let total: usize = names.iter().map(|n| n.len() + 1).sum();
            // SAFETY: caller contract.
            unsafe { put(len, total) };
            if buf.is_null() {
                return 0;
            }
            if total > cap {
                return -34;
            }
            let mut p = buf;
            for n in &names {
                // SAFETY: the names fit in `cap` bytes (checked above).
                unsafe {
                    core::ptr::copy_nonoverlapping(n.as_ptr(), p, n.len());
                    p = p.add(n.len());
                    *p = 0;
                    p = p.add(1);
                }
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Set (`has_value`) or remove extended attribute `name` of `ino`
/// (`flags`: `XATTR_CREATE`/`XATTR_REPLACE`).
///
/// # Safety
/// `f` must be live; `name`/`value` readable for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_setxattr(
    f: *mut tess_fs,
    ino: u64,
    name: *const u8,
    nlen: usize,
    value: *const u8,
    vlen: usize,
    has_value: bool,
    flags: u32,
    now: tess_ts,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), n, v) = (unsafe { fs(f) }, unsafe { slice(name, nlen) }, unsafe {
        slice(value, vlen)
    }) else {
        return TESS_EINVAL;
    };
    let v = has_value.then_some(v);
    match f.fs().and_then(|x| x.setxattr(ino, n, v, flags, ts(now))) {
        Ok(()) => 0,
        // Too large for the attribute block.
        Err(FsError::NoSpace) => -7,
        Err(e) => errno(e),
    }
}

/// Mode (`TESS_MODE_*`) this node holds the record unit of inode `ino`
/// in (whether reading the inode here takes the token from another node),
/// and that unit's `TESS_KEY_INOREC` id into `unit`.
///
/// # Safety
/// `f` must be live; `unit` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_rec_key(f: *const tess_fs, ino: u64, unit: *mut u64) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(g) = f.fs.as_ref().and_then(|x| x.geometry()) else {
        return 0;
    };
    let u = g.rec_unit(split_view(ino).0);
    // SAFETY: caller contract.
    unsafe { put(unit, u) };
    // SAFETY: caller holds token-table access.
    mode_c(unsafe { f.tok_ref() }.mode(&TokenKey::InodeRec { unit: u }))
}

/// Bitmask of usable (non-revoking, `>= RO`) `statCache` tokens for live
/// `ino` (§11.2), writing `ino`'s `InodeRec` unit id to `*unit`:
/// - bit 0 (`1`): `InodeRec{unit}` is usable in `RO`.
/// - bit 1 (`2`): `Range{ino}` `[0, u64::MAX)` is usable in `RO`.
///
/// # Safety
/// `f` must be live; `unit` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_stat_usable(
    f: *const tess_fs,
    ino: u64,
    unit: *mut u64,
) -> u8 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let Some(g) = f.fs.as_ref().and_then(|x| x.geometry()) else {
        return 0;
    };
    let (raw_ino, snap) = split_view(ino);
    let u = g.rec_unit(raw_ino);
    // SAFETY: caller contract.
    unsafe { put(unit, u) };
    if snap.is_some() {
        return 0;
    }
    let mut bits = 0u8;
    // SAFETY: caller holds token-table access.
    let tok = unsafe { f.tok_ref() };
    if tok.usable(&TokenKey::InodeRec { unit: u }, Mode::Ro) {
        bits |= 1;
    }
    if tok.usable_range(&TokenKey::Range { ino: raw_ino }, Mode::Ro, Range64::FULL) {
        bits |= 2;
    }
    bits
}

/// Distinct `TESS_KEY_INOREC` unit ids (up to `cap`, starting with
/// `victim_ino`'s unit) of entries in `dir`'s cached blocks not yet held in
/// `XW` here (§9.8); 0 when `victim_ino`'s unit is already held in `XW`.
///
/// # Safety
/// `f` must be live; `out_units` writable for `cap` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dir_unlink_ahead(
    f: *const tess_fs,
    dir: u64,
    victim_ino: u64,
    out_units: *mut u64,
    cap: u32,
) -> u32 {
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    if out_units.is_null() || cap == 0 {
        return 0;
    }
    let Some(x) = f.fs.as_ref() else {
        return 0;
    };
    let units = x.dir_unlink_units(dir, victim_ino, cap as usize, |u| {
        x.locks_covers(&TokenKey::InodeRec { unit: u }, Mode::Xw)
    });
    for (i, &u) in units.iter().enumerate() {
        // SAFETY: `units.len() <= cap as usize`.
        unsafe { out_units.add(i).write(u) };
    }
    units.len() as u32
}

/// Inodes whose records share record unit `unit` (the `TESS_KEY_INOREC`
/// id): `[*first, *first + *n)`.
///
/// # Safety
/// `f` must be live; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_unit_inodes(
    f: *const tess_fs,
    unit: u64,
    first: *mut u64,
    n: *mut u64,
) {
    // SAFETY: caller contract.
    let Some(g) = (unsafe { fs_ref(f) })
        .and_then(|f| f.fs.as_ref())
        .and_then(|x| x.geometry())
    else {
        return;
    };
    let per = (g.sub_size() / g.inode_size as u64).max(1);
    // SAFETY: caller contract.
    unsafe {
        put(first, unit.saturating_mul(per));
        put(n, per);
    }
}

/// File system name of a Wire-encoded `Quota` request into `name`.
///
/// # Safety
/// `blob` readable for `len`; `name` writable for `cap`; `name_len`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_quota_fs_name(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(q) = tess_proto::ctl::Quota::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &q.fs_name.0;
    if n.len() > cap || name.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract; `name` writable for `cap >= n.len()`.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
    }
    0
}

/// Run a Wire-encoded `Quota` request; the encoded `QuotaReply` is kept
/// for [`tess_fs_take_reply`].
///
/// # Safety
/// `f` must be live; `blob` readable for `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_quota(
    f: *mut tess_fs,
    blob: *const u8,
    len: usize,
    now: tess_ts,
) -> i32 {
    use tess_core::fs::quota::{Limits, QuotaEntry};
    use tess_proto::ctl::{QuotaLimits, QuotaReply, QuotaUsage};
    // SAFETY: caller contract.
    let (Some(f), b) = (unsafe { fs(f) }, unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let Ok(q) = tess_proto::ctl::Quota::from_slice(b) else {
        return TESS_EINVAL;
    };
    let w = |e: QuotaEntry| QuotaUsage {
        kind: e.kind,
        id: e.id,
        used_bytes: e.used_bytes,
        used_inodes: e.used_inodes,
        limits: QuotaLimits {
            hard_bytes: e.limits.hard_bytes,
            soft_bytes: e.limits.soft_bytes,
            hard_inodes: e.limits.hard_inodes,
            soft_inodes: e.limits.soft_inodes,
        },
        grace_until_ns: e.grace_until_ns,
    };
    let r = f.fs().and_then(|x| match q.op {
        0 => {
            let l = Limits {
                hard_bytes: q.limits.hard_bytes,
                soft_bytes: q.limits.soft_bytes,
                hard_inodes: q.limits.hard_inodes,
                soft_inodes: q.limits.soft_inodes,
            };
            x.set_quota(q.kind, q.id, l, ts(now))?;
            Ok(alloc::vec![w(x.get_quota(q.kind, q.id)?)])
        }
        1 => Ok(alloc::vec![w(x.get_quota(q.kind, q.id)?)]),
        2 => Ok(x.report_quota(q.kind)?.into_iter().map(w).collect()),
        _ => Err(FsError::Inval),
    });
    match r {
        Ok(entries) => match (QuotaReply { entries }).to_vec() {
            Ok(v) => {
                f.reply = v;
                0
            }
            Err(_) => TESS_EINVAL,
        },
        Err(e) => errno(e),
    }
}

/// Length of the reply kept by the last request ([`tess_fs_quota`]);
/// copies it into `out` when it fits in `cap` bytes.
///
/// # Safety
/// `f` must be live; `out` writable for `cap` unless NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_take_reply(f: *mut tess_fs, out: *mut u8, cap: usize) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    let n = f.reply.len();
    if !out.is_null() && n <= cap {
        // SAFETY: `out` writable for `cap >= n` bytes.
        unsafe { core::ptr::copy_nonoverlapping(f.reply.as_ptr(), out, n) };
    }
    i32::try_from(n).unwrap_or(TESS_EINVAL)
}

/// Compute the used byte extents of disk `index` (pairs of LE u64
/// offset, length) into the reply buffer ([`tess_fs_take_reply`]).
///
/// # Safety
/// `f` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_used_extents(f: *mut tess_fs, index: u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| x.used_extents(index)) {
        Ok(v) => {
            f.reply.clear();
            for (o, l) in v {
                f.reply.extend_from_slice(&o.to_le_bytes());
                f.reply.extend_from_slice(&l.to_le_bytes());
            }
            0
        }
        Err(e) => errno(e),
    }
}

fn member_of(p: &MountPrepare, index: u32, member: u32) -> Option<&tess_proto::ctl::MountDisk> {
    p.member(index, u8::try_from(member).ok()?)
}

/// Current state (`disk_state`, from the latest `MOUNT_PREPARE`) of NSD
/// `nsd_id` in file system `fs_id`; [`TESS_STATE_UNKNOWN`] if unknown.
///
/// # Safety
/// `n` must be live; ids readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_nsd_state(
    n: *const tess_node,
    fs_id: *const u8,
    nsd_id: *const u8,
) -> u32 {
    // SAFETY: caller contract.
    let (Some(n), Some(f), Some(d)) = (
        unsafe { n.as_ref() },
        unsafe { crate::id16(fs_id) },
        unsafe { crate::id16(nsd_id) },
    ) else {
        return TESS_STATE_UNKNOWN;
    };
    n.prepared
        .iter()
        .find(|p| p.fs_id == f)
        .and_then(|p| p.disks.iter().find(|x| x.nsd_id == d))
        .map_or(TESS_STATE_UNKNOWN, |x| u32::from(x.state))
}

/// Whether NSD `nsd_id` is down (§6.4) in some prepared file system.
///
/// # Safety
/// `n` must be live; `nsd_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_nsd_down(n: *const tess_node, nsd_id: *const u8) -> u8 {
    // SAFETY: caller contract.
    let (Some(n), Some(d)) = (unsafe { n.as_ref() }, unsafe { crate::id16(nsd_id) }) else {
        return 0;
    };
    u8::from(n.prepared.iter().any(|p| {
        p.disks
            .iter()
            .any(|x| x.nsd_id == d && x.state == tess_proto::ctl::disk_state::DOWN)
    }))
}

/// [`tess_node_nsd_state`] of an NSD in no prepared file system.
pub const TESS_STATE_UNKNOWN: u32 = 255;

/// `POOL` request fields for the kernel.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_pool_req {
    pub op: u32,
    pub pool: u32,
    pub ino: u64,
    pub generation: u32,
    pub fast_blocks: u32,
    pub set_fast: u8,
}

/// `PoolReq.op`: the file's pool.
pub const TESS_POOL_GET: u32 = 0;
/// `PoolReq.op`: move the file to `pool`.
pub const TESS_POOL_MIGRATE: u32 = 1;
/// `PoolReq.op`: space of `pool`.
pub const TESS_POOL_STAT: u32 = 2;
/// `PoolReq.op`: `pool` copies of each data block.
pub const TESS_POOL_COPIES: u32 = 3;
/// `PoolReq.op`: set `fast_blocks` and move blocks to their tiers.
pub const TESS_POOL_FAST_RANGE: u32 = 4;
/// `PoolReq.op`: move `(ino, generation)` to `pool` (and optional `fast_blocks`).
pub const TESS_POOL_MIGRATE_INO: u32 = 5;
/// Longest path of a `POOL` request.
pub const TESS_MAX_POOL_PATH: usize = 4096;
const _: () = assert!(
    TESS_POOL_GET == tess_proto::ctl::pool_op::GET as u32
        && TESS_POOL_MIGRATE == tess_proto::ctl::pool_op::MIGRATE as u32
        && TESS_POOL_STAT == tess_proto::ctl::pool_op::STAT as u32
        && TESS_POOL_COPIES == tess_proto::ctl::pool_op::COPIES as u32
        && TESS_POOL_FAST_RANGE == tess_proto::ctl::pool_op::FAST_RANGE as u32
        && TESS_POOL_MIGRATE_INO == tess_proto::ctl::pool_op::MIGRATE_INO as u32
        && TESS_MAX_POOL_PATH == tess_proto::ctl::MAX_POOL_PATH
);

/// Decode a `POOL` request: its path (NUL-terminated) into `path`.
///
/// # Safety
/// `blob` readable for `len` bytes, `path` writable for `cap`, `q`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_pool_parse(
    blob: *const u8,
    len: usize,
    path: *mut u8,
    cap: usize,
    q: *mut tess_pool_req,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::PoolReq::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let p = &r.path.0;
    if p.len() >= cap || path.is_null() || q.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract; `p.len() < cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(p.as_ptr(), path, p.len());
        path.add(p.len()).write(0);
        q.write(tess_pool_req {
            op: u32::from(r.op),
            pool: u32::from(r.pool),
            ino: r.ino,
            generation: r.generation,
            fast_blocks: r.fast_blocks,
            set_fast: u8::from(r.set_fast),
        });
    }
    0
}

/// Encode a `POOL` reply into `out`; returns its length.
///
/// # Safety
/// `out` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_pool_reply(
    pool: u32,
    block_size: u64,
    blocks: u64,
    free: u64,
    moved: u64,
    copies: u32,
    fast_blocks: u32,
    ill_placed: u8,
    heat: u32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let r = tess_proto::ctl::PoolReply {
        pool: pool as u16,
        block_size,
        blocks,
        free,
        moved,
        copies: copies as u8,
        fast_blocks,
        ill_placed: ill_placed != 0,
        heat,
    };
    let Ok(b) = r.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// An `ISCAN` batch reply being built (§17.3).
#[allow(non_camel_case_types)]
pub struct tess_iscan {
    entries: Vec<tess_proto::ctl::IscanEntry>,
    borrowed: alloc::collections::BTreeSet<TokenKey>,
    next_ino: u64,
    max: usize,
    done: bool,
}

fn note_scan_want(f: &mut tess_fs, borrowed: &mut alloc::collections::BTreeSet<TokenKey>) {
    let Some(x) = f.fs.as_ref() else { return };
    let Some((k, Mode::Ro)) = x.peek_want_tok() else {
        return;
    };
    let track = match k {
        TokenKey::InodeObj { ino } => ino == 2 || ino >= 512,
        TokenKey::InodeRec { .. } | TokenKey::InoRegion { .. } => true,
        _ => false,
    };
    if track && !x.is_tok_held(&k) && borrowed.len() < 1024 {
        borrowed.insert(k);
    }
}

fn shed_scan_borrowed(
    f: &mut tess_fs,
    n: &mut tess_node,
    borrowed: &mut alloc::collections::BTreeSet<TokenKey>,
    idle: bool,
) {
    if borrowed.is_empty() {
        return;
    }
    let Some(x) = f.fs.as_mut() else {
        borrowed.clear();
        return;
    };
    // SAFETY: caller holds `tess_tok_all_lock`.
    let tok = unsafe { &mut *f.tok };
    let mut keys = Vec::new();
    for k in core::mem::take(borrowed) {
        if tok.mode(&k) == Mode::Ro
            && tok.can_shed(&k, idle)
            && !x.tok_reads_pending(&k)
            && x.tok_changed(k, Mode::Nl).is_ok()
            && let Some(seq) = tok.shed(&k, idle)
        {
            keys.push((k, seq));
        }
    }
    if !keys.is_empty() {
        n.svc.tok_relinquish(0, f.prep.fs_id, keys);
    }
}

/// Decode an `ISCAN` request: NUL-terminated path into `path`, cursor into
/// `*from_ino` and `*max`.
///
/// # Safety
/// `blob` readable for `len`; `path` writable for `cap`; `from_ino` and `max` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_iscan_parse(
    blob: *const u8,
    len: usize,
    path: *mut u8,
    cap: usize,
    from_ino: *mut u64,
    max: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::IscanReq::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let p = &r.path.0;
    if p.len() >= cap || path.is_null() || from_ino.is_null() || max.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract; `p.len() < cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(p.as_ptr(), path, p.len());
        path.add(p.len()).write(0);
        from_ino.write(r.from_ino);
        max.write(r.max);
    }
    0
}

/// Start an `ISCAN` batch builder capped at 256 entries so the encoded
/// Netlink attribute always fits inside `TESS_STATUS_MAX` (64 KiB).
#[unsafe(no_mangle)]
pub extern "C" fn tess_iscan_new(from_ino: u64, max: u32) -> *mut tess_iscan {
    let cap = (max as usize).clamp(1, 256);
    Box::into_raw(Box::new(tess_iscan {
        entries: Vec::with_capacity(cap.min(64)),
        borrowed: alloc::collections::BTreeSet::new(),
        next_ino: from_ino,
        max: cap,
        done: false,
    }))
}

/// Whether `it` has reached the end of the inode file or collected `max` entries.
///
/// # Safety
/// `it` from [`tess_iscan_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_iscan_full(it: *const tess_iscan) -> u8 {
    // SAFETY: caller contract.
    let Some(it) = (unsafe { it.as_ref() }) else {
        return 1;
    };
    u8::from(it.done || it.entries.len() >= it.max)
}

/// Advance `it` by one bounded step (at most 16 inodes).
///
/// # Safety
/// `f` must be live; `it` from [`tess_iscan_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_iscan_step(
    f: *mut tess_fs,
    it: *mut tess_iscan,
    now_sec: i64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(it)) = (unsafe { fs(f) }, unsafe { it.as_mut() }) else {
        return TESS_EINVAL;
    };
    let rem = it.max.saturating_sub(it.entries.len());
    if it.done || rem == 0 {
        return 0;
    }
    let next = it.next_ino;
    let r = f
        .fs()
        .and_then(|x| x.iscan_step(next, rem.min(16), now_sec));
    if matches!(r, Err(FsError::NeedTok)) {
        note_scan_want(f, &mut it.borrowed);
    }
    result(r, |(batch, next_ino, done)| {
        it.entries.extend(batch);
        it.next_ino = next_ino;
        it.done = done;
    })
}

/// Relinquish read-only tokens newly acquired by `it` (§17.3); needs both the
/// mount's and the node's lock.
///
/// # Safety
/// `f` and `n` must be live; `it` from [`tess_iscan_new`] or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_iscan_shed(
    f: *mut tess_fs,
    n: *mut tess_node,
    it: *mut tess_iscan,
    idle: u8,
) {
    // SAFETY: caller contract.
    let (Some(f), Some(n), Some(it)) =
        (unsafe { fs(f) }, unsafe { node(n) }, unsafe { it.as_mut() })
    else {
        return;
    };
    shed_scan_borrowed(f, n, &mut it.borrowed, idle != 0);
}

/// Free an `ISCAN` builder without encoding a reply.
///
/// # Safety
/// `it` from [`tess_iscan_new`] or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_iscan_free(it: *mut tess_iscan) {
    if !it.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(it) });
    }
}

/// Encode an `ISCAN` reply into `out` and free `it`; returns the byte length.
///
/// # Safety
/// `it` from [`tess_iscan_new`] (consumed); `out` writable for `cap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_iscan_finish(it: *mut tess_iscan, out: *mut u8, cap: usize) -> i32 {
    if it.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let it = unsafe { Box::from_raw(it) };
    let r = tess_proto::ctl::IscanReply {
        entries: it.entries,
        next_ino: it.next_ino,
        done: it.done,
    };
    let Ok(b) = r.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// A `DSCAN` batch reply being built (§17.3).
#[allow(non_camel_case_types)]
pub struct tess_dscan {
    entries: Vec<tess_proto::ctl::DscanEntry>,
    borrowed: alloc::collections::BTreeSet<TokenKey>,
    next_ino: u64,
    next_pos: u64,
    max: usize,
    done: bool,
}

/// Decode a `DSCAN` request: NUL-terminated path into `path`, cursor into
/// `*from_ino`, `*from_pos` and `*max`.
///
/// # Safety
/// `blob` readable for `len`; `path` writable for `cap`; cursor pointers writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dscan_parse(
    blob: *const u8,
    len: usize,
    path: *mut u8,
    cap: usize,
    from_ino: *mut u64,
    from_pos: *mut u64,
    max: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::DscanReq::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let p = &r.path.0;
    if p.len() >= cap || path.is_null() || from_ino.is_null() || from_pos.is_null() || max.is_null()
    {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract; `p.len() < cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(p.as_ptr(), path, p.len());
        path.add(p.len()).write(0);
        from_ino.write(r.from_ino);
        from_pos.write(r.from_pos);
        max.write(r.max);
    }
    0
}

/// Start a `DSCAN` batch builder capped at 128 entries so even 255-byte names
/// fit inside `TESS_STATUS_MAX` (64 KiB).
#[unsafe(no_mangle)]
pub extern "C" fn tess_dscan_new(from_ino: u64, from_pos: u64, max: u32) -> *mut tess_dscan {
    let cap = (max as usize).clamp(1, 128);
    Box::into_raw(Box::new(tess_dscan {
        entries: Vec::with_capacity(cap.min(64)),
        borrowed: alloc::collections::BTreeSet::new(),
        next_ino: from_ino,
        next_pos: from_pos,
        max: cap,
        done: false,
    }))
}

/// Whether `it` has reached the end of the directory scan or collected `max` entries.
///
/// # Safety
/// `it` from [`tess_dscan_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dscan_full(it: *const tess_dscan) -> u8 {
    // SAFETY: caller contract.
    let Some(it) = (unsafe { it.as_ref() }) else {
        return 1;
    };
    u8::from(it.done || it.entries.len() >= it.max)
}

/// Advance `it` by one bounded step.
///
/// # Safety
/// `f` must be live; `it` from [`tess_dscan_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dscan_step(f: *mut tess_fs, it: *mut tess_dscan) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(it)) = (unsafe { fs(f) }, unsafe { it.as_mut() }) else {
        return TESS_EINVAL;
    };
    let rem = it.max.saturating_sub(it.entries.len());
    if it.done || rem == 0 {
        return 0;
    }
    let (ino, pos) = (it.next_ino, it.next_pos);
    let r = f.fs().and_then(|x| x.dscan_step(ino, pos, rem.min(64)));
    if matches!(r, Err(FsError::NeedTok)) {
        note_scan_want(f, &mut it.borrowed);
    }
    result(r, |(batch, next_ino, next_pos, done)| {
        it.entries.extend(batch);
        it.next_ino = next_ino;
        it.next_pos = next_pos;
        it.done = done;
    })
}

/// Relinquish read-only tokens newly acquired by `it` (§17.3); needs both the
/// mount's and the node's lock.
///
/// # Safety
/// `f` and `n` must be live; `it` from [`tess_dscan_new`] or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_dscan_shed(
    f: *mut tess_fs,
    n: *mut tess_node,
    it: *mut tess_dscan,
    idle: u8,
) {
    // SAFETY: caller contract.
    let (Some(f), Some(n), Some(it)) =
        (unsafe { fs(f) }, unsafe { node(n) }, unsafe { it.as_mut() })
    else {
        return;
    };
    shed_scan_borrowed(f, n, &mut it.borrowed, idle != 0);
}

/// Free a `DSCAN` builder without encoding a reply.
///
/// # Safety
/// `it` from [`tess_dscan_new`] or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dscan_free(it: *mut tess_dscan) {
    if !it.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(it) });
    }
}

/// Encode a `DSCAN` reply into `out` and free `it`; returns the byte length.
///
/// # Safety
/// `it` from [`tess_dscan_new`] (consumed); `out` writable for `cap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dscan_finish(it: *mut tess_dscan, out: *mut u8, cap: usize) -> i32 {
    if it.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let it = unsafe { Box::from_raw(it) };
    let r = tess_proto::ctl::DscanReply {
        entries: it.entries,
        next_ino: it.next_ino,
        next_pos: it.next_pos,
        done: it.done,
    };
    let Ok(b) = r.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// Decode a `Scrub` request: the file system name goes to `name` (`cap`
/// bytes, not NUL-terminated, length in `*name_len`).
///
/// # Safety
/// `blob` readable for `len`; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_scrub_parse(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
    req: *mut tess_scrub_req,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::Scrub::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &r.fs_name.0;
    // SAFETY: caller contract.
    let Some(q) = (unsafe { req.as_mut() }) else {
        return TESS_EINVAL;
    };
    if n.len() > cap || name.is_null() || r.exclude.len() > q.exclude.len() {
        return TESS_EINVAL;
    }
    q.repair = r.repair;
    q.n_exclude = r.exclude.len() as u32;
    for (s, d) in q.exclude.iter_mut().zip(r.exclude.iter()) {
        *s = *d;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
    }
    0
}

/// A `SCRUB` request for the C side (§12.8).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Default)]
pub struct tess_scrub_req {
    pub repair: bool,
    pub n_exclude: u32,
    /// Disks whose data copies are never the reference of a repair.
    pub exclude: [u32; 16],
}

/// Scrub counters (bytes), for the C side.
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Default)]
pub struct tess_scrub_stats {
    pub scanned: u64,
    pub read_errors: u64,
    pub mismatches: u64,
    pub repaired: u64,
}

/// Encode a `ScrubDone` reply; returns its length.
///
/// # Safety
/// `st` readable; `out` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_scrub_done(
    st: *const tess_scrub_stats,
    out: *mut u8,
    cap: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(st) = (unsafe { st.as_ref() }) else {
        return TESS_EINVAL;
    };
    let r = tess_proto::ctl::ScrubDone {
        scanned: st.scanned,
        read_errors: st.read_errors,
        mismatches: st.mismatches,
        repaired: st.repaired,
    };
    let Ok(b) = r.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// C-side counters of a mount (mirrors `struct tess_mount_counters`,
/// read out as plain values).
#[repr(C)]
#[allow(non_camel_case_types)]
#[derive(Default, Clone, Copy)]
pub struct tess_counters {
    pub read_ops: u64,
    pub read_bytes: u64,
    pub write_ops: u64,
    pub write_bytes: u64,
    pub io_errors: u64,
    pub io_ns: u64,
    pub tok_acquires: u64,
    pub tok_acquire_ns: u64,
    pub tok_revokes: u64,
    pub barrier_xw: u64,
    pub prefetch_ios: u64,
    pub prefetch_ranges: u64,
    pub op_retries: [u64; 6],
    pub flags: u32,
}

/// A `METRICS` reply being built.
#[allow(non_camel_case_types)]
pub struct tess_metrics {
    m: tess_proto::ctl::Metrics,
}

/// Start a `METRICS` reply. NULL on allocation failure (never in
/// practice: allocation aborts).
#[unsafe(no_mangle)]
pub extern "C" fn tess_metrics_new(
    epoch: u64,
    lease_left_ns: u64,
    rpc_calls: u64,
    rpc_errors: u64,
) -> *mut tess_metrics {
    Box::into_raw(Box::new(tess_metrics {
        m: tess_proto::ctl::Metrics {
            epoch,
            lease_left_ns,
            rpc_calls,
            rpc_errors,
            mounts: Vec::new(),
            failing: Vec::new(),
            unresponsive: Vec::new(),
            unresponsive_fs: Vec::new(),
            nospace_fs: Vec::new(),
        },
    }))
}

/// Add the holders that missed a revoke deadline (`Services::unresponsive`).
/// Called with the node locked.
///
/// # Safety
/// `m` from [`tess_metrics_new`]; `n` live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_metrics_node(m: *mut tess_metrics, n: *const crate::tess_node) {
    // SAFETY: caller contract.
    let (Some(m), Some(n)) = (unsafe { m.as_mut() }, unsafe { n.as_ref() }) else {
        return;
    };
    m.m.unresponsive = n.svc.unresponsive();
    m.m.unresponsive_fs = n.svc.unresponsive_fs();
}

/// Add NSD `id` (16 bytes) to the failing NSDs.
///
/// # Safety
/// `m` from [`tess_metrics_new`]; `id` 16 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_metrics_failing(m: *mut tess_metrics, id: *const u8) {
    // SAFETY: caller contract.
    let (Some(m), Some(id)) = (
        unsafe { m.as_mut() },
        unsafe { slice(id, 16) }.first_chunk::<16>(),
    ) else {
        return;
    };
    if m.m.failing.len() < 64 && !m.m.failing.contains(id) {
        m.m.failing.push(*id);
    }
}

/// Add mount `f` with its C counters `c`; called with the mount locked.
///
/// # Safety
/// `m` from [`tess_metrics_new`]; `f` live; `c` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_metrics_add(
    m: *mut tess_metrics,
    f: *mut tess_fs,
    c: *const tess_counters,
) {
    // SAFETY: caller contract.
    let (Some(m), Some(f), Some(c)) = (unsafe { m.as_mut() }, unsafe { fs(f) }, unsafe {
        c.as_ref()
    }) else {
        return;
    };
    // SAFETY: caller holds `tess_tok_all_lock`.
    let tokens = unsafe { f.tok_ref() }.cached() as u64;
    let name = f.prep.fs_name.clone();
    let Some(x) = f.fs.as_mut() else { return };
    let (cache, dirty) = x.cache_bytes();
    let st = x.statfs().unwrap_or_default();
    if x.take_data_nospace() && m.m.nospace_fs.len() < 64 {
        m.m.nospace_fs.push(name.clone());
    }
    m.m.mounts.push(tess_proto::ctl::MountMetrics {
        fs_name: name,
        read_ops: c.read_ops,
        read_bytes: c.read_bytes,
        write_ops: c.write_ops,
        write_bytes: c.write_bytes,
        io_errors: c.io_errors,
        io_ns: c.io_ns,
        token_acquires: c.tok_acquires,
        token_acquire_ns: c.tok_acquire_ns,
        token_revokes: c.tok_revokes,
        barrier_xw: c.barrier_xw,
        prefetch_ios: c.prefetch_ios,
        prefetch_ranges: c.prefetch_ranges,
        tokens_cached: tokens,
        cache_bytes: cache,
        cache_dirty_bytes: dirty,
        journal_commits: x.commits,
        journal_bytes: x.commit_bytes,
        free_blocks: st.free_blocks,
        blocks: st.blocks,
        block_size: st.block_size,
        op_retries: c.op_retries.to_vec(),
        flags: c.flags,
    });
}

/// Encode the reply into `out` and free the builder; returns the length
/// (negative errno if `cap` is too small).
///
/// # Safety
/// `m` from [`tess_metrics_new`] (consumed); `out` writable for `cap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_metrics_finish(
    m: *mut tess_metrics,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if m.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract: `m` came from `Box::into_raw`.
    let m = unsafe { Box::from_raw(m) };
    let Ok(b) = m.m.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// Decode a `JobStep` request (name as for [`tess_scrub_parse`]).
///
/// # Safety
/// `blob` readable for `len`; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_job_step_parse(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
    q: *mut tess_job_req,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::JobStep::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &r.fs_name.0;
    if n.len() > cap
        || name.is_null()
        || q.is_null()
        || (move_sel(u32::from(r.kind), r.arg).is_none()
            && u32::from(r.kind) != TESS_JOB_REPLICATE_META
            && u32::from(r.kind) != TESS_JOB_TRIM)
    {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
        q.write(tess_job_req {
            kind: u32::from(r.kind),
            arg: r.arg,
            from_ino: r.from_ino,
            to_ino: r.to_ino,
        });
    }
    0
}

/// A job chunk request, for the C side.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_job_req {
    pub kind: u32,
    pub arg: u32,
    pub from_ino: u64,
    pub to_ino: u64,
}

/// Encode a `JobStepDone` reply; returns its length.
///
/// # Safety
/// `out` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_job_step_done(
    inodes: u64,
    moved: u64,
    max_ino: u64,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let r = tess_proto::ctl::JobStepDone {
        inodes,
        moved,
        max_ino,
    };
    // SAFETY: caller contract.
    unsafe { encode_out(&r, out, cap) }
}

/// Decode a `DiskState` request (name as for [`tess_scrub_parse`]).
///
/// # Safety
/// `blob` readable for `len`; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_disk_state_parse(
    blob: *const u8,
    len: usize,
    name: *mut u8,
    cap: usize,
    name_len: *mut usize,
    index: *mut u32,
    status: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::DiskState::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let n = &r.fs_name.0;
    if n.len() > cap || name.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        put(name_len, n.len());
        put(index, r.index);
        put(status, u32::from(r.status));
    }
    0
}

/// Encode a `DiskStateDone` reply; returns its length.
///
/// # Safety
/// `out` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_disk_state_done(used: u64, out: *mut u8, cap: usize) -> i32 {
    let r = tess_proto::ctl::DiskStateDone { used_blocks: used };
    // SAFETY: caller contract.
    unsafe { encode_out(&r, out, cap) }
}

/// Encode `v` into `out` (`cap` bytes); returns its length.
///
/// # Safety
/// `out` writable for `cap` bytes.
unsafe fn encode_out(v: &impl Wire, out: *mut u8, cap: usize) -> i32 {
    let Ok(b) = v.to_vec() else {
        return TESS_EINVAL;
    };
    if b.len() > cap || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    b.len() as i32
}

/// `FilesetReq.op` values.
pub const TESS_FSET_CREATE: u32 = 0;
pub const TESS_FSET_DELETE: u32 = 1;
pub const TESS_FSET_LIST: u32 = 2;
pub const TESS_FSET_OF: u32 = 3;
pub const TESS_FSET_LINK: u32 = 4;
pub const TESS_FSET_UNLINK: u32 = 5;
pub const TESS_FSET_SET_MAX_INODES: u32 = 6;
pub const TESS_FSET_CREATE_UNLINKED: u32 = 7;
pub const TESS_FSET_CREATE_AT: u32 = 8;
const _: () = assert!(
    TESS_FSET_CREATE == tess_proto::ctl::fileset_op::CREATE as u32
        && TESS_FSET_DELETE == tess_proto::ctl::fileset_op::DELETE as u32
        && TESS_FSET_LIST == tess_proto::ctl::fileset_op::LIST as u32
        && TESS_FSET_OF == tess_proto::ctl::fileset_op::OF as u32
        && TESS_FSET_LINK == tess_proto::ctl::fileset_op::LINK as u32
        && TESS_FSET_UNLINK == tess_proto::ctl::fileset_op::UNLINK as u32
        && TESS_FSET_SET_MAX_INODES == tess_proto::ctl::fileset_op::SET_MAX_INODES as u32
        && TESS_FSET_CREATE_UNLINKED == tess_proto::ctl::fileset_op::CREATE_UNLINKED as u32
        && TESS_FSET_CREATE_AT == tess_proto::ctl::fileset_op::CREATE_AT as u32
);

/// Decoded `FilesetReq` parameters (without the path).
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_fileset_req {
    pub op: u32,
    pub independent: u8,
    pub force: u8,
    pub max_inodes: u64,
    pub name_len: usize,
    pub space_len: usize,
    pub name: [u8; 64],
    pub space: [u8; 64],
}

/// Decode a `FilesetReq`: the path (NUL-terminated) into `path` (`cap`
/// bytes) and the remaining parameters into `req`.
///
/// # Safety
/// `blob` readable for `len`; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fileset_parse(
    blob: *const u8,
    len: usize,
    path: *mut u8,
    cap: usize,
    req: *mut tess_fileset_req,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::FilesetReq::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let p = &r.path.0;
    if p.len() >= cap || path.is_null() || req.is_null() {
        return TESS_EINVAL;
    }
    let mut out = tess_fileset_req {
        op: u32::from(r.op),
        independent: u8::from(r.independent),
        force: u8::from(r.force),
        max_inodes: r.max_inodes,
        name_len: r.name.0.len(),
        space_len: r.space.0.len(),
        name: [0; 64],
        space: [0; 64],
    };
    if let Some(dst) = out.name.get_mut(..r.name.0.len()) {
        dst.copy_from_slice(&r.name.0);
    }
    if let Some(dst) = out.space.get_mut(..r.space.0.len()) {
        dst.copy_from_slice(&r.space.0);
    }
    // SAFETY: caller contract; `p.len() < cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(p.as_ptr(), path, p.len());
        path.add(p.len()).write(0);
        req.write(out);
    }
    0
}

/// Run a fileset operation on mount `f` (`ino`: target directory / mount /
/// parent directory inode; `leaf[..leaf_len]`: junction entry name for
/// `CREATE_AT` and `LINK`) and encode the reply into `out` (`*n` bytes).
///
/// # Safety
/// `f` live; `req` valid; `leaf` readable for `leaf_len` when `leaf_len > 0`;
/// `out` writable for `cap`; `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fileset(
    f: *mut tess_fs,
    req: *const tess_fileset_req,
    ino: u64,
    leaf: *const u8,
    leaf_len: usize,
    now: tess_ts,
    out: *mut u8,
    cap: usize,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(q)) = (unsafe { fs(f) }, unsafe { req.as_ref() }) else {
        return TESS_EINVAL;
    };
    let Some(name) = q.name.get(..q.name_len) else {
        return TESS_EINVAL;
    };
    let Some(space) = q.space.get(..q.space_len) else {
        return TESS_EINVAL;
    };
    let leaf_s = if leaf_len == 0 {
        &[][..]
    } else {
        // SAFETY: caller contract.
        unsafe { slice(leaf, leaf_len) }
    };
    let opts = tess_core::fs::fileset::FilesetCreateOpts {
        independent: q.independent != 0,
        space_name: (!space.is_empty()).then_some(space),
        max_inodes: q.max_inodes,
    };
    let r = f.fs().and_then(|x| {
        let ids: Vec<u32> = match q.op {
            TESS_FSET_CREATE => match x
                .filesets()?
                .iter()
                .find(|e| e.name == name && e.root_ino == ino)
            {
                Some(e) => alloc::vec![e.id],
                None => alloc::vec![x.fileset_create_with(name, ino, opts, ts(now))?],
            },
            TESS_FSET_CREATE_UNLINKED => {
                match x.filesets()?.iter().find(|e| e.name == name && e.unlinked) {
                    Some(e) => alloc::vec![e.id],
                    None => alloc::vec![x.fileset_create_unlinked(name, opts, ts(now))?],
                }
            }
            TESS_FSET_CREATE_AT => match x
                .filesets()?
                .iter()
                .find(|e| e.name == name && !e.unlinked && e.junction_dir == ino)
            {
                Some(e) => alloc::vec![e.id],
                None => alloc::vec![x.fileset_create_at(name, ino, leaf_s, opts, ts(now))?.0],
            },
            TESS_FSET_LINK => match x
                .filesets()?
                .iter()
                .find(|e| e.name == name && !e.unlinked && e.junction_dir == ino)
            {
                Some(e) => alloc::vec![e.id],
                None => {
                    x.fileset_link(name, ino, leaf_s, ts(now))?;
                    x.filesets()?
                        .into_iter()
                        .filter(|e| e.name == name)
                        .map(|e| e.id)
                        .collect()
                }
            },
            TESS_FSET_UNLINK => {
                if let Some(e) = x.filesets()?.iter().find(|e| e.name == name) {
                    let id = e.id;
                    if !e.unlinked {
                        x.fileset_unlink(name, ts(now))?;
                    }
                    alloc::vec![id]
                } else {
                    return Err(tess_core::fs::FsError::NoEnt);
                }
            }
            TESS_FSET_SET_MAX_INODES => {
                x.fileset_set_max_inodes(name, q.max_inodes)?;
                x.filesets()?
                    .into_iter()
                    .filter(|e| e.name == name)
                    .map(|e| e.id)
                    .collect()
            }
            TESS_FSET_DELETE => {
                if x.filesets()?.iter().any(|e| e.name == name) {
                    x.fileset_delete(name)?;
                }
                Vec::new()
            }
            TESS_FSET_LIST => x.filesets()?.iter().map(|e| e.id).collect(),
            TESS_FSET_OF => alloc::vec![x.fileset_of(ino)?],
            _ => return Err(tess_core::fs::FsError::Inval),
        };
        let all = x.filesets()?;
        let mut v = Vec::new();
        for e in all.iter().filter(|e| ids.contains(&e.id)) {
            let used = x.fileset_usage(e.id)?;
            v.push(tess_proto::ctl::FilesetInfo {
                id: e.id,
                name: tess_proto::wire::Bytes(e.name.clone()),
                root_ino: e.root_ino,
                parent: e.parent,
                created_ns: e.created_ns,
                used_bytes: used.map_or(0, |u| u.0),
                used_inodes: used.map_or(0, |u| u.1),
                independent: e.independent,
                counted: used.is_some(),
                unlinked: e.unlinked,
                deleting: e.deleting,
                inode_space: e.inode_space,
                max_inodes: e.max_inodes,
                space_used_inodes: e.space_used_inodes,
                junction_path: tess_proto::wire::Bytes(e.junction_path.clone()),
            });
        }
        Ok(tess_proto::ctl::FilesetReply { filesets: v })
    });
    match r {
        Ok(rep) => {
            // SAFETY: caller contract.
            let len = unsafe { encode_out(&rep, out, cap) };
            if len < 0 {
                return len;
            }
            // SAFETY: caller contract.
            unsafe { put(n, len as u32) };
            0
        }
        Err(e) => errno(e),
    }
}

/// Resolve `(fset_id, pdir, root_ino)` of a linked fileset before `UNLINK`.
///
/// # Safety
/// `f` live; `name` readable for `name_len`; output pointers writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fileset_unlink_target(
    f: *mut tess_fs,
    name: *const u8,
    name_len: usize,
    fset_id: *mut u32,
    pdir: *mut u64,
    root_ino: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, name_len) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| x.fileset_unlink_target(name)),
        |(id, pd, ri)| {
            // SAFETY: caller contract.
            unsafe {
                put(fset_id, id);
                put(pdir, pd);
                put(root_ino, ri);
            }
        },
    )
}

/// One bounded step of deleting fileset `name`: sets `*done = 1` once gone.
///
/// # Safety
/// `f` live; `name` readable for `name_len`; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fileset_delete_step(
    f: *mut tess_fs,
    name: *const u8,
    name_len: usize,
    done: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, name_len) }) else {
        return TESS_EINVAL;
    };
    result(
        f.fs().and_then(|x| match x.fileset_delete_step(name) {
            Ok(d) => Ok(d),
            Err(tess_core::fs::FsError::NoEnt) => Ok(true),
            Err(e) => Err(e),
        }),
        |d| {
            // SAFETY: caller contract.
            unsafe { put(done, u8::from(d)) }
        },
    )
}

/// One bounded step of activating `INCOMPAT_FILESET_LINKS` before `req`: sets
/// `*done = 1` once active or when `req` does not need it.
///
/// # Safety
/// `f` live; `req` readable; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_fileset_activate_step(
    f: *mut tess_fs,
    req: *const tess_fileset_req,
    done: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), Some(q)) = (unsafe { fs(f) }, unsafe { req.as_ref() }) else {
        return TESS_EINVAL;
    };
    let Some(space) = q.space.get(..q.space_len) else {
        return TESS_EINVAL;
    };
    let opts = tess_core::fs::fileset::FilesetCreateOpts {
        independent: q.independent != 0,
        space_name: (!space.is_empty()).then_some(space),
        max_inodes: q.max_inodes,
    };
    let always = matches!(
        q.op,
        TESS_FSET_CREATE_UNLINKED
            | TESS_FSET_CREATE_AT
            | TESS_FSET_LINK
            | TESS_FSET_UNLINK
            | TESS_FSET_SET_MAX_INODES
    );
    let can_need = always || q.op == TESS_FSET_CREATE;
    result(
        f.fs().and_then(|x| {
            if !can_need || !x.fileset_needs_links(always, opts) {
                return Ok(true);
            }
            x.activate_fileset_links_step()
        }),
        |d| {
            // SAFETY: caller contract.
            unsafe { put(done, u8::from(d)) }
        },
    )
}

/// Whether `ino` belongs to an unlinked (or deleting) fileset (`*unlinked = 0|1`).
///
/// # Safety
/// `f` live; `unlinked` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_is_unlinked_ino(
    f: *mut tess_fs,
    ino: u64,
    unlinked: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    result(f.fs().and_then(|x| x.is_unlinked_ino(ino)), |b| {
        // SAFETY: caller contract.
        unsafe { put(unlinked, u8::from(b)) };
    })
}

/// The other nodes that own a log slot of `f`, each once: how many there are;
/// the first `cap` of them in `out`.
///
/// # Safety
/// `f` live; `out` writable for `cap` `u32`s when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_peer_nodes(f: *const tess_fs, out: *mut u32, cap: u32) -> u32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs_ref(f) }) else {
        return 0;
    };
    let slots = &f.prep.slot_nodes;
    let mut cnt = 0u32;
    for (i, &nid) in slots.iter().enumerate() {
        let seen = slots.iter().take(i).any(|n| *n == nid);
        if nid == 0 || nid == f.prep.local || seen {
            continue;
        }
        if cnt < cap && !out.is_null() {
            // SAFETY: `cnt < cap`.
            unsafe { *out.add(cnt as usize) = nid };
        }
        cnt += 1;
    }
    cnt
}

/// `SnapReq.op` values.
pub const TESS_SNAP_CREATE: u32 = 0;
pub const TESS_SNAP_DELETE: u32 = 1;
pub const TESS_SNAP_LIST: u32 = 2;
const _: () = assert!(
    TESS_SNAP_CREATE == tess_proto::ctl::snap_op::CREATE as u32
        && TESS_SNAP_DELETE == tess_proto::ctl::snap_op::DELETE as u32
        && TESS_SNAP_LIST == tess_proto::ctl::snap_op::LIST as u32
);

/// Decode a `SnapReq` (as [`tess_fileset_parse`]).
///
/// # Safety
/// `blob` readable for `len`; outputs writable (`name` 64 bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_snap_parse(
    blob: *const u8,
    len: usize,
    path: *mut u8,
    cap: usize,
    name: *mut u8,
    name_len: *mut usize,
    op: *mut u32,
    fset: *mut u8,
    fset_len: *mut usize,
    ext: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let Ok(r) = tess_proto::ctl::SnapReq::from_slice(unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let p = &r.path.0;
    if p.len() >= cap || path.is_null() || name.is_null() || fset.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract; `p.len() < cap`, names are at most 64.
    unsafe {
        core::ptr::copy_nonoverlapping(p.as_ptr(), path, p.len());
        path.add(p.len()).write(0);
        core::ptr::copy_nonoverlapping(r.name.0.as_ptr(), name, r.name.0.len());
        put(name_len, r.name.0.len());
        put(op, u32::from(r.op));
        core::ptr::copy_nonoverlapping(r.fileset.0.as_ptr(), fset, r.fileset.0.len());
        put(fset_len, r.fileset.0.len());
        put(ext, u8::from(r.ext));
    }
    0
}

/// The inode space of fileset `name` (§16.2): 0 for none (the whole file
/// system), `NoEnt` for no such fileset.
fn space_named(x: &mut Fs, name: &[u8]) -> Result<u32, tess_core::fs::FsError> {
    if name.is_empty() {
        return Ok(0);
    }
    x.filesets()?
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.id)
        .ok_or(tess_core::fs::FsError::NoEnt)
}

/// The root directory of inode space `space`: the root directory, or the
/// independent fileset's.
fn space_root(x: &mut Fs, space: u32) -> Result<u64, tess_core::fs::FsError> {
    if space == 0 {
        return Ok(tess_core::fs::geo::sysino::ROOT);
    }
    x.filesets()?
        .iter()
        .find(|e| e.id == space && e.independent)
        .map(|e| e.root_ino)
        .ok_or(tess_core::fs::FsError::NoEnt)
}

/// Create snapshot `name` (barrier token in `XW`) of the whole file
/// system or of independent fileset `fset` (`fset_len` 0: none); `ext`:
/// feature level 7 allows fileset snapshots, more than 16 and ids from
/// 2^15 on (§18.4). `*id` its id.
///
/// # Safety
/// `f` live; `name` readable for `len`, `fset` for `fset_len`; `id`
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_snapshot_create(
    f: *mut tess_fs,
    name: *const u8,
    len: usize,
    fset: *const u8,
    fset_len: usize,
    ext: u8,
    now: tess_ts,
    id: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name, fset) = (unsafe { fs(f) }, unsafe { slice(name, len) }, unsafe {
        slice(fset, fset_len)
    }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| {
            let space = space_named(x, fset)?;
            x.snapshot_create_in(name, space, ext != 0, ts(now))
        }),
        |i| unsafe { put(id, i) },
    )
}

/// Whether directory `dir` holds a `.snapshots` (§16.1): the root
/// directory (space 0) and the root of an independent fileset (its
/// space, `*space`); `-ENOENT` for any other.
///
/// # Safety
/// `f` live; `space` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_snapdir_space(f: *mut tess_fs, dir: u64, space: *mut u32) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if dir == tess_core::fs::geo::sysino::ROOT {
        // SAFETY: caller contract.
        unsafe { put(space, 0) };
        return 0;
    }
    let r = f.fs().and_then(|x| {
        Ok(x.filesets()?
            .iter()
            .find(|e| e.root_ino == dir && e.independent)
            .map(|e| e.id))
    });
    match r {
        Ok(Some(s)) => {
            // SAFETY: caller contract.
            unsafe { put(space, s) };
            0
        }
        Ok(None) => -2,
        Err(e) => errno(e),
    }
}

/// One step of deleting snapshot `name`; `*done` once it is gone.
///
/// # Safety
/// `f` live; `name` readable for `len`; `done` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_snapshot_delete_step(
    f: *mut tess_fs,
    name: *const u8,
    len: usize,
    done: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    // SAFETY: caller contract.
    result(
        f.fs().and_then(|x| x.snapshot_delete_step(name)),
        |d| unsafe { put(done, d) },
    )
}

/// Inode number of the root of snapshot `name` of inode space `space`
/// (`.snapshots/NAME` in the space's root directory), or `-ENOENT`.
///
/// # Safety
/// `f` live; `name` readable for `len`; `ino` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_snapshot_root(
    f: *mut tess_fs,
    space: u32,
    name: *const u8,
    len: usize,
    ino: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(f), name) = (unsafe { fs(f) }, unsafe { slice(name, len) }) else {
        return TESS_EINVAL;
    };
    if let Err(e) = f.fs().and_then(Fs::refresh) {
        return errno(e);
    }
    let id = f.fs.as_ref().and_then(Fs::geometry).and_then(|g| {
        g.snaps
            .iter()
            .find(|s| {
                s.name == name
                    && s.space == space
                    && s.state == tess_format::systab::snap_state::VALID
            })
            .map(|s| s.id)
    });
    let Some(id) = id else {
        return -2;
    };
    match f.fs().and_then(|x| space_root(x, space)) {
        // SAFETY: caller contract.
        Ok(root) => unsafe {
            put(ino, join_view(root, Some(id)));
            0
        },
        Err(e) => errno(e),
    }
}

/// The `i`-th valid snapshot of inode space `space`: its name (64
/// bytes) and root inode number; `-ENOENT` past the last.
///
/// # Safety
/// `f` live; `name` writable for 64 bytes; `len`, `ino` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_snapshot_at(
    f: *mut tess_fs,
    space: u32,
    i: u32,
    name: *mut u8,
    len: *mut usize,
    ino: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    if let Err(e) = f.fs().and_then(Fs::refresh) {
        return errno(e);
    }
    let Some(g) = f.fs.as_ref().and_then(Fs::geometry) else {
        return -2;
    };
    let Some(s) = g
        .snaps
        .iter()
        .filter(|s| s.state == tess_format::systab::snap_state::VALID && s.space == space)
        .nth(i as usize)
        .cloned()
    else {
        return -2;
    };
    if name.is_null() || s.name.len() > 64 {
        return TESS_EINVAL;
    }
    let root = match f.fs().and_then(|x| space_root(x, space)) {
        Ok(r) => r,
        Err(e) => return errno(e),
    };
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(s.name.as_ptr(), name, s.name.len());
        put(len, s.name.len());
        put(ino, join_view(root, Some(s.id)));
    }
    0
}

/// Encode the snapshot list into `out`; `*n` its length.
///
/// # Safety
/// `f` live; `out` writable for `cap`; `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_snapshot_list(
    f: *mut tess_fs,
    out: *mut u8,
    cap: usize,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(f) = (unsafe { fs(f) }) else {
        return TESS_EINVAL;
    };
    match f.fs().and_then(|x| Ok((x.snapshots()?, x.filesets()?))) {
        Ok((v, sets)) => {
            let rep = tess_proto::ctl::SnapReply {
                snaps: v
                    .into_iter()
                    .map(|s| tess_proto::ctl::SnapInfo {
                        id: s.id,
                        name: tess_proto::wire::Bytes(s.name),
                        created_ns: s.created_ns,
                        deleting: s.deleting,
                        dead_blocks: s.dead_blocks,
                        fileset: tess_proto::wire::Bytes(
                            sets.iter()
                                .find(|e| s.space != 0 && e.id == s.space)
                                .map(|e| e.name.clone())
                                .unwrap_or_default(),
                        ),
                    })
                    .collect(),
            };
            // SAFETY: caller contract.
            let len = unsafe { encode_out(&rep, out, cap) };
            if len < 0 {
                return len;
            }
            // SAFETY: caller contract.
            unsafe { put(n, len as u32) };
            0
        }
        Err(e) => errno(e),
    }
}

// ---- sharded local token buckets & shared-read fast paths (§11.2) ----------

/// Opaque detached bucket of a mount's local token cache (§11.2).
#[allow(non_camel_case_types)]
pub struct tess_tok_bucket {
    inner: Box<tess_core::tok::LocalTokBucket>,
}

pub(crate) unsafe fn tb<'a>(
    b: *mut tess_tok_bucket,
) -> Option<&'a mut tess_core::tok::LocalTokBucket> {
    if b.is_null() {
        return None;
    }
    // SAFETY: caller owns exclusive lock on this bucket.
    Some(&mut unsafe { &mut *b }.inner)
}

unsafe fn fs_const<'a>(f: *const tess_fs) -> Option<&'a tess_fs> {
    if f.is_null() {
        return None;
    }
    // SAFETY: caller holds shared read lock on the mount.
    Some(unsafe { &*f })
}

/// Bucket index (`0..TESS_LOCAL_TOK_BUCKETS`) for `(key_type, ino)`, or `-EINVAL`.
#[unsafe(no_mangle)]
pub extern "C" fn tess_fs_tok_bucket_of(key_type: u32, ino: u64) -> i32 {
    match key(key_type, ino) {
        Some(k) => tess_core::tok::local_tok_bucket(&k) as i32,
        None => TESS_EINVAL,
    }
}

/// Detach local token bucket `idx` (`0..64`) from `f` for independent locking.
///
/// # Safety
/// `f` must be live; caller holds exclusive control over `f`'s token table.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_take_bucket(
    f: *mut tess_fs,
    idx: u32,
) -> *mut tess_tok_bucket {
    // SAFETY: caller holds `tok_rwsem` write lock; separate heap allocation.
    let Some(tok) = (unsafe { tok_mut_raw(f) }) else {
        return core::ptr::null_mut();
    };
    match tok.take_bucket(idx as usize) {
        Some(inner) => Box::into_raw(Box::new(tess_tok_bucket { inner })),
        None => core::ptr::null_mut(),
    }
}

/// Re-attach a previously detached local token bucket `b` into `f`.
///
/// # Safety
/// `f` must be live; `b` must have been returned by [`tess_fs_tok_take_bucket`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_tok_put_bucket(
    f: *mut tess_fs,
    idx: u32,
    b: *mut tess_tok_bucket,
) {
    if b.is_null() {
        return;
    }
    // SAFETY: `b` was created via `Box::into_raw` in `tess_fs_tok_take_bucket`.
    let boxed = unsafe { Box::from_raw(b) };
    // SAFETY: caller holds `tok_rwsem` write lock; separate heap allocation.
    if let Some(tok) = unsafe { tok_mut_raw(f) } {
        tok.put_bucket(idx as usize, boxed.inner);
    }
}

/// Pin `(key_type, ino)` in `want` on its detached bucket (no mount lock).
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_pin(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    want: u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(want)) else {
        return TESS_EINVAL;
    };
    match b.pin(&k, m) {
        Pin::Pinned => TESS_TOK_PINNED,
        Pin::Acquire => TESS_TOK_ACQUIRE,
        Pin::Revoking => TESS_TOK_REVOKING,
    }
}

/// Pin range `[start, end)` of file `ino` on its detached bucket (no mount lock).
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_pin_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    want: u32,
    start: u64,
    end: u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(b), Some(m)) = (unsafe { tb(b) }, mode(want)) else {
        return TESS_EINVAL;
    };
    if start >= end {
        return TESS_EINVAL;
    }
    match b.pin_range(&TokenKey::Range { ino }, m, Range64 { start, end }) {
        Pin::Pinned => TESS_TOK_PINNED,
        Pin::Acquire => TESS_TOK_ACQUIRE,
        Pin::Revoking => TESS_TOK_REVOKING,
    }
}

/// Release a pin on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_unpin(b: *mut tess_tok_bucket, key_type: u32, ino: u64) {
    // SAFETY: caller contract.
    if let (Some(b), Some(k)) = (unsafe { tb(b) }, key(key_type, ino)) {
        b.unpin(&k);
    }
}

/// Release a pin taken in `m` on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_unpin_mode(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    m: u32,
) {
    // SAFETY: caller contract.
    if let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(m)) {
        b.unpin_mode(&k, m);
    }
}

/// Release a range pin on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_unpin_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    m: u32,
    start: u64,
    end: u64,
) {
    // SAFETY: caller contract.
    if let (Some(b), Some(m)) = (unsafe { tb(b) }, mode(m)) {
        b.unpin_range(&TokenKey::Range { ino }, m, Range64 { start, end });
    }
}

/// Whether `[start, end)` of file `ino` is held in `want` on its detached bucket.
///
/// # Safety
/// `b` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_holds_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    want: u32,
    start: u64,
    end: u64,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(b), Some(m)) = (unsafe { tb(b) }, mode(want)) else {
        return 0;
    };
    u8::from(b.holds_range(&TokenKey::Range { ino }, m, Range64 { start, end }))
}

/// Held mode (`TESS_MODE_*`) on a detached bucket.
///
/// # Safety
/// `b` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_mode(b: *mut tess_tok_bucket, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { tb(b) }, key(key_type, ino)) {
        (Some(b), Some(k)) => mode_c(b.mode(&k)),
        _ => 0,
    }
}

/// Whether `(key_type, ino)` is usable in `want` right now on a detached bucket.
///
/// # Safety
/// `b` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_usable(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    want: u32,
) -> u8 {
    // SAFETY: caller contract.
    match (unsafe { tb(b) }, key(key_type, ino), mode(want)) {
        (Some(b), Some(k), Some(m)) => u8::from(b.usable(&k, m)),
        _ => 0,
    }
}

/// Whether range `[start, end)` of `ino` is usable in `want` right now.
///
/// # Safety
/// `b` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_usable_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    want: u32,
    start: u64,
    end: u64,
) -> u8 {
    // SAFETY: caller contract.
    match (unsafe { tb(b) }, mode(want)) {
        (Some(b), Some(m)) => {
            u8::from(b.usable_range(&TokenKey::Range { ino }, m, Range64 { start, end }))
        }
        _ => 0,
    }
}

/// Mark a token used (clears post-grant grace) on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_touch(b: *mut tess_tok_bucket, key_type: u32, ino: u64) {
    // SAFETY: caller contract.
    if let (Some(b), Some(k)) = (unsafe { tb(b) }, key(key_type, ino)) {
        b.touch(&k);
    }
}

/// Pin count on a detached bucket.
///
/// # Safety
/// `b` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_pins(b: *mut tess_tok_bucket, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { tb(b) }, key(key_type, ino)) {
        (Some(b), Some(k)) => b.pins(&k),
        _ => 0,
    }
}

/// XW pin count on a detached bucket.
///
/// # Safety
/// `b` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_xpins(b: *mut tess_tok_bucket, key_type: u32, ino: u64) -> u32 {
    // SAFETY: caller contract.
    match (unsafe { tb(b) }, key(key_type, ino)) {
        (Some(b), Some(k)) => b.xpins(&k),
        _ => 0,
    }
}

/// Grant sequence of a held token on a detached bucket.
///
/// # Safety
/// `b` must be live and locked; `seq` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_seq(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    seq: *mut u64,
) {
    // SAFETY: caller contract.
    if let (Some(b), Some(k)) = (unsafe { tb(b) }, key(key_type, ino)) {
        // SAFETY: caller contract.
        unsafe { put(seq, b.seq(&k)) };
    }
}

/// Lower held mode on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_lower(b: *mut tess_tok_bucket, key_type: u32, ino: u64, m: u32) {
    // SAFETY: caller contract.
    if let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(m)) {
        b.lower(&k, m);
    }
}

/// Record answered revoke ticket on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_answered(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    ticket: u64,
) {
    // SAFETY: caller contract.
    if let (Some(b), Some(k)) = (unsafe { tb(b) }, key(key_type, ino)) {
        b.answered(k, ticket);
    }
}

/// Install a non-range token grant on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_granted(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    got: u32,
    seq: u64,
    now_ms: u64,
) -> u32 {
    // SAFETY: caller contract.
    let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(got)) else {
        return 0;
    };
    b.granted_at(k, m, seq, now_ms);
    mode_c(b.mode(&k))
}

/// Install a range token grant on a detached bucket. Returns 1 if new bytes were added.
///
/// # Safety
/// `b` must be live and locked exclusively; `new_start`/`new_end` writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tb_granted_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    got: u32,
    start: u64,
    end: u64,
    seq: u64,
    now_ms: u64,
    new_start: *mut u64,
    new_end: *mut u64,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(b), Some(m)) = (unsafe { tb(b) }, mode(got)) else {
        return 0;
    };
    match b.granted_range_at(
        TokenKey::Range { ino },
        m,
        Range64 { start, end },
        seq,
        now_ms,
    ) {
        Some(r) => {
            // SAFETY: caller contract.
            unsafe {
                put(new_start, r.start);
                put(new_end, r.end);
            }
            1
        }
        None => 0,
    }
}

/// Install a prefetched extra token grant on a detached bucket. Returns current held mode.
///
/// # Safety
/// `b` must be live and locked exclusively; `new_start`/`new_end` writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tb_granted_extra(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    got: u32,
    seq: u64,
    new_start: *mut u64,
    new_end: *mut u64,
) -> u32 {
    // SAFETY: caller contract.
    unsafe {
        put(new_start, 0);
        put(new_end, 0);
    }
    // SAFETY: caller contract.
    let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(got)) else {
        return 0;
    };
    if let Some(r) = b.granted_extra(k, m, seq) {
        // SAFETY: caller contract.
        unsafe {
            put(new_start, r.start);
            put(new_end, r.end);
        }
    }
    mode_c(b.mode(&k))
}

/// Begin revoking a non-range key on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_begin_revoke(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    force: u8,
    now_ms: u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(b), Some(k)) = (unsafe { tb(b) }, key(key_type, ino)) else {
        return TESS_EINVAL;
    };
    match b.begin_revoke_at(&k, force != 0, now_ms) {
        Revoke::Proceed { held } => mode_c(held) as i32,
        Revoke::Wait => -11, // -EAGAIN
    }
}

/// Begin revoking range `[start, end)` of `ino` on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_begin_revoke_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    start: u64,
    end: u64,
    force: u8,
    now_ms: u64,
) -> i32 {
    // SAFETY: caller contract.
    let Some(b) = (unsafe { tb(b) }) else {
        return TESS_EINVAL;
    };
    if start >= end {
        return TESS_EINVAL;
    }
    match b.begin_revoke_range_at(
        &TokenKey::Range { ino },
        Range64 { start, end },
        force != 0,
        now_ms,
    ) {
        Revoke::Proceed { held } => mode_c(held) as i32,
        Revoke::Wait => -11, // -EAGAIN
    }
}

/// Finish revoking a non-range key on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively; `seq` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_end_revoke(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    kept: u32,
    idle: u8,
    ticket: u64,
    seq: *mut u64,
) {
    // SAFETY: caller contract.
    let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(kept)) else {
        return;
    };
    let r = b.end_revoke_idle(ticket, k, m, idle != 0);
    // SAFETY: caller contract.
    unsafe { put(seq, r.seq) };
}

/// Finish revoking range `[start, end)` of `ino` on a detached bucket.
///
/// # Safety
/// `b` must be live and locked exclusively; `seq` writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tb_end_revoke_range(
    b: *mut tess_tok_bucket,
    ino: u64,
    start: u64,
    end: u64,
    kept: u32,
    idle: u8,
    ticket: u64,
    seq: *mut u64,
) {
    // SAFETY: caller contract.
    let (Some(b), Some(m)) = (unsafe { tb(b) }, mode(kept)) else {
        return;
    };
    let r = b.end_revoke_range_idle(
        ticket,
        TokenKey::Range { ino },
        m,
        Range64 { start, end },
        idle != 0,
    );
    // SAFETY: caller contract.
    unsafe { put(seq, r.seq) };
}

/// Concurrent non-barrier metadata token grant/pin on `&Fs` (§11.2).
/// Callable under shared `meta_rwsem` for `m != TESS_MODE_NL` and non-barrier keys.
///
/// # Safety
/// `f` must be live and read- or write-locked (`meta_rwsem`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_meta_tok_grant_c(
    f: *const tess_fs,
    key_type: u32,
    ino: u64,
    m: u32,
) -> i32 {
    if !key_is_meta(key_type) {
        return 0;
    }
    // SAFETY: caller holds shared or exclusive `meta_rwsem`.
    let (Some(f), Some(k), Some(m)) = (unsafe { fs_ref(f) }, key(key_type, ino), mode(m)) else {
        return TESS_EINVAL;
    };
    let Some(x) = f.fs.as_ref() else {
        return 0;
    };
    match x.tok_grant_concurrent(k, m) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// Synchronize a metadata token grant/mode into `Fs`'s metadata lock table.
///
/// # Safety
/// `f` must be live and write-locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_meta_tok_changed(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    m: u32,
) -> i32 {
    if !key_is_meta(key_type) {
        return 0;
    }
    // SAFETY: caller contract.
    let (Some(f), Some(k), Some(m)) = (unsafe { fs(f) }, key(key_type, ino), mode(m)) else {
        return TESS_EINVAL;
    };
    let Some(x) = f.fs.as_mut() else {
        return 0;
    };
    if m != Mode::Nl && x.is_tok_revoking(&k) {
        return 0;
    }
    match x.tok_changed(k, m) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// Mark a metadata token as revoking in `Fs` (before dropping the mount lock).
///
/// # Safety
/// `f` must be live and write-locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_meta_tok_revoking(f: *mut tess_fs, key_type: u32, ino: u64) {
    if !key_is_meta(key_type) {
        return;
    }
    // SAFETY: caller contract.
    if let (Some(f), Some(k)) = (unsafe { fs(f) }, key(key_type, ino))
        && let Some(x) = f.fs.as_mut()
    {
        x.tok_revoking(k);
    }
}

/// Finish revoking a metadata token in `Fs` (drops cached units when `kept == NL`).
///
/// # Safety
/// `f` must be live and write-locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_meta_tok_end_revoke(
    f: *mut tess_fs,
    key_type: u32,
    ino: u64,
    kept: u32,
) -> i32 {
    if !key_is_meta(key_type) {
        return 0;
    }
    // SAFETY: caller contract.
    let (Some(f), Some(k), Some(m)) = (unsafe { fs(f) }, key(key_type, ino), mode(kept)) else {
        return TESS_EINVAL;
    };
    let Some(x) = f.fs.as_mut() else {
        return 0;
    };
    match x.tok_end_revoke(k, m) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// Compute the inode record unit number of `ino` under a shared read lock.
/// Returns 1 on success, 0 if geometry is unavailable.
///
/// # Safety
/// `f` must be live (shared read lock sufficient); `unit` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_rec_unit_of(f: *const tess_fs, ino: u64, unit: *mut u64) -> u8 {
    // SAFETY: caller contract.
    let Some(geo) = (unsafe { fs_const(f) })
        .and_then(|f| f.fs.as_ref())
        .and_then(Fs::geometry)
    else {
        return 0;
    };
    // SAFETY: caller contract.
    unsafe { put(unit, geo.rec_unit(ino)) };
    1
}

/// Concurrent shared-read (`&Fs`) fast path for `getattr` (§11.2).
/// Returns 0 on hit, [`TESS_RO_MISS`] on cache/token miss, or negated errno.
///
/// # Safety
/// `f` must be live under a shared read lock; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getattr_ro(
    f: *const tess_fs,
    ino: u64,
    out: *mut tess_attr,
) -> i32 {
    if split_view(ino).1.is_some() {
        return TESS_RO_MISS;
    }
    // SAFETY: caller contract.
    let Some(x) = (unsafe { fs_const(f) }).and_then(|f| f.fs.as_ref()) else {
        return TESS_RO_MISS;
    };
    match x.try_getattr_ro(ino) {
        Some(Ok(a)) => {
            // SAFETY: caller contract.
            unsafe { put(out, cattr(&a)) };
            0
        }
        Some(Err(e)) => errno(e),
        None => TESS_RO_MISS,
    }
}

/// Concurrent shared-read (`&Fs`) fast path for `lookup` (§11.2).
/// Returns 0 on hit, `-ENOENT` on cached negative hit, [`TESS_RO_MISS`] on miss.
///
/// # Safety
/// `f` must be live under a shared read lock; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_lookup_ro(
    f: *const tess_fs,
    dir: u64,
    name: *const u8,
    len: usize,
    out: *mut tess_attr,
) -> i32 {
    if split_view(dir).1.is_some() {
        return TESS_RO_MISS;
    }
    // SAFETY: caller contract.
    let (Some(x), name) = (unsafe { fs_const(f) }.and_then(|f| f.fs.as_ref()), unsafe {
        slice(name, len)
    }) else {
        return TESS_RO_MISS;
    };
    match x.try_lookup_ro(dir, name) {
        Some(Ok(Some(a))) => {
            // SAFETY: caller contract.
            unsafe { put(out, cattr(&a)) };
            0
        }
        Some(Ok(None)) => errno(FsError::NoEnt),
        Some(Err(e)) => errno(e),
        None => TESS_RO_MISS,
    }
}

/// Concurrent shared-read (`&Fs`) fast path for `read_inline` (§11.2).
///
/// # Safety
/// `f` must be live under a shared read lock; `out` writable for `cap`; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_inline_ro(
    f: *const tess_fs,
    ino: u64,
    expected_gen: u32,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    is_inline: *mut u8,
) -> i32 {
    if split_view(ino).1.is_some() || out.is_null() {
        return TESS_RO_MISS;
    }
    // SAFETY: caller contract.
    let Some(x) = (unsafe { fs_const(f) }).and_then(|f| f.fs.as_ref()) else {
        return TESS_RO_MISS;
    };
    // SAFETY: caller guarantees `out` is writable for `cap` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, cap) };
    match x.try_read_inline_ro_gen(ino, expected_gen, dst) {
        Some(Ok(Some(n))) => {
            // SAFETY: caller contract.
            unsafe {
                put(out_len, n);
                put(is_inline, 1);
            }
            0
        }
        Some(Ok(None)) => {
            // SAFETY: caller contract.
            unsafe {
                put(out_len, 0);
                put(is_inline, 0);
            }
            0
        }
        Some(Err(e)) => errno(e),
        None => TESS_RO_MISS,
    }
}

/// Concurrent shared-read (`&Fs`) fast path for read-only block mapping (§11.2).
///
/// # Safety
/// `f` must be live under a shared read lock; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_read_ro(
    f: *const tess_fs,
    ino: u64,
    expected_gen: u32,
    logical: u64,
    out: *mut tess_loc,
) -> i32 {
    if split_view(ino).1.is_some() {
        return TESS_RO_MISS;
    }
    // SAFETY: caller contract.
    let Some(x) = (unsafe { fs_const(f) }).and_then(|f| f.fs.as_ref()) else {
        return TESS_RO_MISS;
    };
    match x.try_map_read_ro_gen(ino, expected_gen, logical) {
        Some(Ok(Some((l, a, bytes)))) => {
            // SAFETY: caller contract.
            unsafe {
                put(
                    out,
                    tess_loc {
                        disk: l.disk,
                        len: bytes,
                        off: l.off,
                        alt: copies(&a),
                        ino,
                        logical,
                    },
                );
            }
            0
        }
        Some(Ok(None)) => {
            // SAFETY: caller contract.
            unsafe { put(out, tess_loc::default()) };
            0
        }
        Some(Err(e)) => errno(e),
        None => TESS_RO_MISS,
    }
}

// ---- concurrent (&Fs) operation context and foreground writes/reads (§11.2) ----

/// Opaque caller-local operation context for concurrent `&Fs` execution (§11.2).
#[allow(non_camel_case_types)]
pub struct tess_op {
    op: OpCtx,
    held: Vec<u8>,
}

/// Opaque handle for an in-flight lockless read started by [`tess_op_read_begin`].
#[allow(non_camel_case_types)]
pub struct tess_op_read {
    r: OpRead,
}

#[inline]
unsafe fn op_mut<'a>(p: *mut tess_op) -> Option<&'a mut tess_op> {
    if p.is_null() {
        None
    } else {
        // SAFETY: caller guarantees `p` is a live, exclusively owned `tess_op`.
        Some(unsafe { &mut *p })
    }
}

#[inline]
unsafe fn concurrent_fs<'a>(f: *const tess_fs) -> Result<(&'a tess_fs, &'a Fs), i32> {
    // SAFETY: caller holds `meta_rwsem` read (or write) lock; `f` is live.
    let Some(tf) = (unsafe { fs_shared(f) }) else {
        return Err(TESS_EINVAL);
    };
    let Some(x) = tf.fs.as_ref() else {
        return Err(TESS_NEED_EXCL);
    };
    if !x.can_run_concurrent() {
        return Err(TESS_NEED_EXCL);
    }
    Ok((tf, x))
}

/// Allocate a caller-local operation context for concurrent `&Fs` calls (§11.2).
/// `seed` spreads concurrent allocations across regions (e.g. target dir/inode).
#[unsafe(no_mangle)]
pub extern "C" fn tess_op_new(seed: u64) -> *mut tess_op {
    Box::into_raw(Box::new(tess_op {
        op: OpCtx::with_seed(seed),
        held: Vec::new(),
    }))
}

/// Free a [`tess_op`] allocated by [`tess_op_new`].
///
/// # Safety
/// `op` must be NULL or a live pointer returned by [`tess_op_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_free(op: *mut tess_op) {
    if !op.is_null() {
        // SAFETY: `op` came from `Box::into_raw` in `tess_op_new`.
        drop(unsafe { Box::from_raw(op) });
    }
}

/// Attach (or clear when `tag` is NULL) a forwarded `DirOp` idempotency tag on
/// `op` so concurrent mutating namespace calls write the `DirDedup` entry in
/// the same transaction (§9.8).
///
/// # Safety
/// `op` must be live; `tag` NULL or readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_set_dedup(op: *mut tess_op, tag: *const tess_dirop_tag) {
    if op.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe { (*op).op.dedup = dedup_from_ptr(tag) };
}

/// Whether `op` has any queued reads or I/O requests pending (returns 1 or 0).
///
/// # Safety
/// `op` must be NULL or a live pointer returned by [`tess_op_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_has_io(op: *const tess_op) -> u8 {
    if op.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees `op` is a live `tess_op`.
    u8::from(unsafe { &*op }.op.has_io())
}

/// Pop the next I/O request queued on `op`. Returns 1 if an I/O was written to
/// `*out`, or 0 when `op`'s queue is empty.
///
/// # Safety
/// `op` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_pop_io(op: *mut tess_op, out: *mut tess_io) -> u8 {
    // SAFETY: caller contract.
    let (Some(op), Some(out)) = (unsafe { op_mut(op) }, unsafe { out.as_mut() }) else {
        return 0;
    };
    let Some(io) = op.op.pop_io() else {
        return 0;
    };
    *out = to_io(io, &mut op.held);
    1
}

/// File block `(ino, logical)` owning the last popped I/O on `op`, if any.
/// Returns 1 if set, 0 otherwise.
///
/// # Safety
/// `op` must be live; `ino` and `logical` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_io_owner(
    op: *mut tess_op,
    ino: *mut u64,
    logical: *mut u64,
) -> u8 {
    // SAFETY: caller contract.
    let Some(op) = (unsafe { op_mut(op) }) else {
        return 0;
    };
    let Some((i, l)) = op.op.cur_io_owner() else {
        return 0;
    };
    // SAFETY: caller contract.
    unsafe {
        put(ino, i);
        put(logical, l);
    }
    1
}

/// Take the metadata token `(key_type, ino, want)` that `op` stopped on.
/// Returns 1 if a token was waiting, 0 otherwise.
///
/// # Safety
/// `op` must be live; output pointers writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_want_tok(
    op: *mut tess_op,
    key_type: *mut u32,
    ino: *mut u64,
    want: *mut u32,
) -> u8 {
    // SAFETY: caller contract.
    let Some(op) = (unsafe { op_mut(op) }) else {
        return 0;
    };
    let Some((k, m)) = op.op.take_want_tok() else {
        return 0;
    };
    let Some((kt, id)) = crate::key_c(&k) else {
        return 0;
    };
    // SAFETY: caller contract.
    unsafe {
        put(key_type, kt);
        put(ino, id);
        put(want, mode_c(m));
    }
    1
}

/// Begin an unlocked read from the head of `op`'s I/O queue under shared
/// `meta_rwsem` read lock (§8.1, §11.2). Returns 1 if a read was taken and
/// `*rd_out` set, or 0 when the next queued item is not a read (or queue empty).
///
/// # Safety
/// `f` must be live under shared read lock; `op` live; `out` and `rd_out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_read_begin(
    f: *const tess_fs,
    op: *mut tess_op,
    out: *mut tess_io,
    rd_out: *mut *mut tess_op_read,
) -> u8 {
    // SAFETY: caller contract.
    let (Some(x), Some(op), Some(out), Some(rd_out)) = (
        unsafe { fs_const(f) }.and_then(|tf| tf.fs.as_ref()),
        unsafe { op_mut(op) },
        unsafe { out.as_mut() },
        unsafe { rd_out.as_mut() },
    ) else {
        return 0;
    };
    let Some((r, io)) = x.read_begin_concurrent(&mut op.op) else {
        return 0;
    };
    *out = to_io(io, &mut op.held);
    *rd_out = Box::into_raw(Box::new(tess_op_read { r }));
    1
}

/// Abort an in-flight read returned by [`tess_op_read_begin`] and free `rd`.
///
/// # Safety
/// `f` must be live under shared read lock; `rd` must come from [`tess_op_read_begin`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_read_drop(f: *const tess_fs, rd: *mut tess_op_read) {
    if rd.is_null() {
        return;
    }
    // SAFETY: `rd` came from `Box::into_raw` in `tess_op_read_begin`.
    let rd = unsafe { Box::from_raw(rd) };
    // SAFETY: caller contract.
    if let Some(x) = unsafe { fs_const(f) }.and_then(|tf| tf.fs.as_ref()) {
        x.read_drop_concurrent(rd.r);
    }
}

/// Complete an in-flight read returned by [`tess_op_read_begin`] and free `rd`.
/// Returns [`TESS_READ_INSTALLED`], [`TESS_READ_STALE`], or [`TESS_READ_FAILED`].
///
/// # Safety
/// `f` must be live under shared read lock; `rd` from [`tess_op_read_begin`];
/// `data` null or readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_op_read_end(
    f: *const tess_fs,
    rd: *mut tess_op_read,
    data: *const u8,
    len: usize,
) -> i32 {
    if rd.is_null() {
        return TESS_READ_STALE;
    }
    // SAFETY: `rd` came from `Box::into_raw` in `tess_op_read_begin`.
    let rd = unsafe { Box::from_raw(rd) };
    // SAFETY: caller contract.
    let Some(x) = unsafe { fs_const(f) }.and_then(|tf| tf.fs.as_ref()) else {
        return TESS_READ_STALE;
    };
    // SAFETY: caller contract.
    let b = (!data.is_null()).then(|| unsafe { slice(data, len) });
    match x.read_end_concurrent(rd.r, b) {
        ReadEnd::Installed => TESS_READ_INSTALLED,
        ReadEnd::Stale => TESS_READ_STALE,
        ReadEnd::Failed => TESS_READ_FAILED,
    }
}

/// Concurrent `&Fs` `getattr` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getattr_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    result(x.getattr_concurrent(&mut op.op, raw), |a| {
        let mut c = cattr(&a);
        c.ino = join_view(c.ino, view);
        // SAFETY: caller contract.
        unsafe { put(out, c) };
    })
}

/// Concurrent [`tess_fs_getattr_for_change`] running on `&Fs` with caller-local
/// `op` (§10.4, §11.2).
///
/// # Safety
/// `f` live under shared or exclusive `meta_rwsem`; `op` live and owned by caller; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getattr_for_change_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(x.getattr_for_change_concurrent(&mut op.op, ino), |a| {
        // SAFETY: caller contract.
        unsafe { put(out, cattr(&a)) };
    })
}

/// Concurrent `&Fs` `lookup` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_lookup_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    name: *const u8,
    len: usize,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), name) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, len) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(dir);
    op.op.view = view;
    match x.lookup_concurrent(&mut op.op, raw, name) {
        Ok(Some(mut a)) => {
            a.ino = join_view(a.ino, view);
            // SAFETY: caller contract.
            unsafe { put(out, cattr(&a)) };
            0
        }
        Ok(None) => errno(FsError::NoEnt),
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `lookup_ino` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_lookup_ino_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    name: *const u8,
    len: usize,
    out: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), name) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, len) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(dir);
    op.op.view = view;
    match x.lookup_ino_concurrent(&mut op.op, raw, name) {
        Ok(Some(ino)) => {
            // SAFETY: caller contract.
            unsafe { put(out, join_view(ino, view)) };
            0
        }
        Ok(None) => errno(FsError::NoEnt),
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `readdir` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `out` writable for `cap`; `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_readdir_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    pos: u64,
    out: *mut tess_dirent,
    cap: u32,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    if out.is_null() || n.is_null() || cap == 0 {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract (`cap` writable entries).
    let out = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let (raw, view) = split_view(dir);
    op.op.view = view;
    match x.readdir_concurrent(&mut op.op, raw, pos, cap as usize) {
        Ok((v, _)) if v.is_empty() => errno(FsError::NoEnt),
        Ok((v, _)) => {
            for (o, e) in out.iter_mut().zip(&v) {
                o.ino = join_view(e.ino, view);
                o.next = e.next;
                o.ftype = e.ftype;
                o.name_len = e.name.len() as u16;
                if let Some(d) = o.name.get_mut(..e.name.len()) {
                    d.copy_from_slice(&e.name);
                }
            }
            // SAFETY: caller contract.
            unsafe { put(n, v.len().min(out.len()) as u32) };
            0
        }
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `parent` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_parent_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    out: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(dir);
    op.op.view = view;
    result(x.parent_concurrent(&mut op.op, raw), |p| {
        // SAFETY: caller contract.
        unsafe { put(out, join_view(p, view)) };
    })
}

/// Concurrent `&Fs` `read_inline` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `buf` writable for `cap`; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_read_inline_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
    is_inline: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    if cap > 0 && buf.is_null() {
        return TESS_EINVAL;
    }
    let dst = if cap == 0 {
        &mut [][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts_mut(buf, cap) }
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    result(
        x.read_inline_concurrent_gen(&mut op.op, raw, expected_gen, dst),
        |opt| {
            // SAFETY: caller contract.
            unsafe {
                put(is_inline, u8::from(opt.is_some()));
                put(out_len, opt.unwrap_or(0));
            }
        },
    )
}

/// Concurrent `&Fs` `write_inline` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `data` readable for `len`; `did_inline` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_write_inline_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    off: u64,
    data: *const u8,
    len: usize,
    new_size: u64,
    mtime: tess_ts,
    ctime: tess_ts,
    now: tess_ts,
    did_inline: *mut u8,
) -> i32 {
    if split_view(ino).1.is_some() {
        return -30; // EROFS
    }
    if len > 0 && data.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let src = if len == 0 {
        &[][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    let mt = (mtime.sec != 0 || mtime.nsec != 0).then(|| ts(mtime));
    let ct = (ctime.sec != 0 || ctime.nsec != 0).then(|| ts(ctime));
    op.op.view = None;
    result(
        x.write_inline_concurrent_gen(
            &mut op.op,
            ino,
            expected_gen,
            off,
            src,
            new_size,
            mt,
            ct,
            ts(now),
        ),
        // SAFETY: caller contract.
        |ok| unsafe { put(did_inline, u8::from(ok)) },
    )
}

/// Concurrent `&Fs` `create` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_create_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    name: *const u8,
    len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    for_node: u32,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((tf, x), Some(op), name) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, len) },
    ) else {
        return TESS_EINVAL;
    };
    let n = NewInode {
        mode,
        uid,
        gid,
        rdev,
        for_slot: slot_of(tf, for_node),
    };
    op.op.view = None;
    result(
        x.create_concurrent(&mut op.op, dir, name, n, ts(now)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Concurrent `&Fs` `create_tmp` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_create_tmp_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let n = NewInode {
        mode,
        uid,
        gid,
        rdev: 0,
        for_slot: None,
    };
    op.op.view = None;
    result(
        x.create_tmp_concurrent(&mut op.op, dir, n, ts(now)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Concurrent `&Fs` `unlink` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_unlink_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    name: *const u8,
    len: usize,
    rmdir: bool,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), name) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, len) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.unlink_concurrent(&mut op.op, dir, name, rmdir, ts(now)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Concurrent `&Fs` `rename` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; names readable; `victim` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_rename_c(
    f: *const tess_fs,
    op: *mut tess_op,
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
    let ((_, x), Some(op), sn, dn) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(sname, slen) },
        unsafe { slice(dname, dlen) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    match x.rename_concurrent(&mut op.op, sdir, sn, ddir, dn, flags, ts(now)) {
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

/// Concurrent `&Fs` `link` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name` readable for `len`; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_link_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    dir: u64,
    name: *const u8,
    len: usize,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), name) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, len) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.link_concurrent(&mut op.op, ino, dir, name, ts(now)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Concurrent `&Fs` `symlink` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name`/`target` readable; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_symlink_c(
    f: *const tess_fs,
    op: *mut tess_op,
    dir: u64,
    name: *const u8,
    len: usize,
    target: *const u8,
    tlen: usize,
    uid: u32,
    gid: u32,
    for_node: u32,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((tf, x), Some(op), name, target) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, len) },
        unsafe { slice(target, tlen) },
    ) else {
        return TESS_EINVAL;
    };
    let o = NewLink {
        uid,
        gid,
        for_slot: slot_of(tf, for_node),
    };
    op.op.view = None;
    result(
        x.symlink_concurrent(&mut op.op, dir, name, target, o, ts(now)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Concurrent `&Fs` `readlink` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `buf` writable for `cap`; `out_len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_readlink_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    match x.readlink_concurrent(&mut op.op, raw) {
        Ok(t) if t.len() <= cap && !buf.is_null() => {
            // SAFETY: caller contract.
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

/// Concurrent `&Fs` `free_inode` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_free_inode_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.free_inode_concurrent_gen(&mut op.op, ino, expected_gen),
        |_| (),
    )
}

/// Concurrent `&Fs` `setattr` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `s` readable; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_setattr_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    s: *const tess_setattr,
    now: tess_ts,
    out: *mut tess_attr,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), Some(s)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { s.as_ref() },
    ) else {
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
        truncate: on(TESS_SET_TRUNC),
        grow: on(TESS_SET_GROW),
        flags: on(TESS_SET_FLAGS).then_some(s.flags & !TESS_IFL_NO_XATTR),
        bump_heat: on(TESS_SET_HEAT),
        expected_gen: s.expected_gen,
    };
    op.op.view = None;
    result(
        x.setattr_concurrent(&mut op.op, ino, sa, ts(now)),
        // SAFETY: caller contract.
        |a| unsafe { put(out, cattr(&a)) },
    )
}

/// Concurrent `&Fs` `map_bytes` (§11.2). Returns [`TESS_NEED_EXCL`] if an
/// in-place overwrite of a replicated block requires journaling a write intent.
///
/// # Safety
/// `f` live under shared read lock; `op` live; `loc` and `fresh` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_bytes_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    logical: u64,
    need_bytes: u32,
    create: u32,
    loc: *mut tess_loc,
    fresh: *mut u8,
) -> i32 {
    use tess_core::fs::bmap::Create;
    if create != TESS_MAP_READ && split_view(ino).1.is_some() {
        return -30; // EROFS
    }
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let how = match create {
        TESS_MAP_READ => Create::No,
        TESS_MAP_WHOLE => Create::Whole,
        _ => Create::Data,
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    let nb = if need_bytes == 0 {
        x.block_size() as u32
    } else {
        need_bytes
    };
    match x.map_copies_bytes_concurrent_gen(&mut op.op, raw, expected_gen, logical, nb, how) {
        Ok((_, true)) => TESS_NEED_EXCL,
        Ok((m, false)) => {
            let (l, a, blen, n) =
                m.unwrap_or((Loc::new(0, 0), tess_core::fs::cache::Alts::NONE, 0, false));
            // SAFETY: caller contract.
            unsafe {
                put(
                    loc,
                    tess_loc {
                        disk: l.disk,
                        len: blen,
                        off: l.off,
                        alt: copies(&a),
                        ino,
                        logical,
                    },
                );
                put(fresh, u8::from(n));
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `map_range` (§11.2). Returns [`TESS_NEED_EXCL`] if any
/// overwritten replicated block requires journaling a write intent.
///
/// # Safety
/// `f` live under shared read lock; `op` live; `loc` and `unwritten` writable for `n`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_range_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    loc: *mut tess_loc,
    unwritten: *mut bool,
) -> i32 {
    if n == 0 || n as usize > TESS_MAP_RANGE_MAX || split_view(ino).1.is_some() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    let bs = x.block_size() as u32;
    match x.map_whole_range_copies_concurrent_gen(&mut op.op, ino, expected_gen, first, n, true) {
        Ok((_, over)) if !over.is_empty() => TESS_NEED_EXCL,
        Ok((v, _)) => {
            for (i, (l, a, u)) in v.iter().enumerate() {
                // SAFETY: caller contract (`n` entries).
                unsafe {
                    put(
                        loc.add(i),
                        tess_loc {
                            disk: l.disk,
                            len: bs,
                            off: l.off,
                            alt: copies(a),
                            ino,
                            logical: first + i as u64,
                        },
                    );
                    put(unwritten.add(i), *u);
                }
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `map_range_tail` (§11.2, §11.4).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `loc` and `unwritten` writable for `n`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_map_range_tail_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    tail_bytes: u32,
    loc: *mut tess_loc,
    unwritten: *mut bool,
) -> i32 {
    if n == 0 || n as usize > TESS_MAP_RANGE_MAX || split_view(ino).1.is_some() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    match x.map_range_tail_copies_concurrent_gen(
        &mut op.op,
        ino,
        expected_gen,
        first,
        n,
        tail_bytes,
        true,
    ) {
        Ok((_, over)) if !over.is_empty() => TESS_NEED_EXCL,
        Ok((v, _)) => {
            for (i, (l, a, bytes, u)) in v.iter().enumerate() {
                // SAFETY: caller contract (`n` entries).
                unsafe {
                    put(
                        loc.add(i),
                        tess_loc {
                            disk: l.disk,
                            len: *bytes,
                            off: l.off,
                            alt: copies(a),
                            ino,
                            logical: first + i as u64,
                        },
                    );
                    put(unwritten.add(i), *u);
                }
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `written` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    logical: u64,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.written_concurrent_gen(&mut op.op, ino, expected_gen, logical),
        |_| (),
    )
}

/// Concurrent `&Fs` `written_range` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_range_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.written_range_concurrent_gen(&mut op.op, ino, expected_gen, first, n),
        |_| (),
    )
}

/// Concurrent `&Fs` `written_csum` (§7.6, §11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_csum_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    logical: u64,
    csum: u32,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.written_csum_concurrent_gen(&mut op.op, ino, expected_gen, logical, csum),
        |_| (),
    )
}

/// Concurrent `&Fs` `written_range_csum` (§7.6, §11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `csums` readable for `n` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_written_range_csum_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    expected_gen: u32,
    first: u64,
    n: u32,
    csums: *const u32,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    if n == 0 {
        return 0;
    }
    if csums.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(csums, n as usize) };
    op.op.view = None;
    result(
        x.written_range_csum_concurrent_gen(&mut op.op, ino, expected_gen, first, slice),
        |_| (),
    )
}

/// Concurrent `&Fs` `data_block_csum` (§7.6, §11.2): writes `*has_csum` (`0`/`1`) and `*csum`.
///
/// # Safety
/// `f` live under shared read lock; `op` live; `csum` and `has_csum` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_data_block_csum_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    logical: u64,
    csum: *mut u32,
    has_csum: *mut u8,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    result(
        x.data_block_csum_concurrent(&mut op.op, ino, logical),
        |v| {
            // SAFETY: caller contract.
            unsafe {
                put(csum, v.unwrap_or(0));
                put(has_csum, u8::from(v.is_some()));
            }
        },
    )
}

/// Concurrent `&Fs` `getxattr` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name` readable; `buf`/`len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_getxattr_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    name: *const u8,
    nlen: usize,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), n) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, nlen) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    match x.getxattr_concurrent(&mut op.op, raw, n) {
        Ok(v) => {
            // SAFETY: caller contract.
            unsafe { put(len, v.len()) };
            if buf.is_null() {
                0
            } else if v.len() > cap {
                -34
            } else {
                // SAFETY: caller contract.
                unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), buf, v.len()) };
                0
            }
        }
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `listxattr` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `buf`/`len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_listxattr_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    match x.listxattr_concurrent(&mut op.op, raw) {
        Ok(names) => {
            let total: usize = names.iter().map(|n| n.len() + 1).sum();
            // SAFETY: caller contract.
            unsafe { put(len, total) };
            if buf.is_null() {
                return 0;
            }
            if total > cap {
                return -34;
            }
            let mut p = buf;
            for n in &names {
                // SAFETY: fits in `cap`.
                unsafe {
                    core::ptr::copy_nonoverlapping(n.as_ptr(), p, n.len());
                    p = p.add(n.len());
                    *p = 0;
                    p = p.add(1);
                }
            }
            0
        }
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `setxattr` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `name`/`value` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_setxattr_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    name: *const u8,
    nlen: usize,
    value: *const u8,
    vlen: usize,
    has_value: bool,
    flags: u32,
    now: tess_ts,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op), n, v) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
        unsafe { slice(name, nlen) },
        unsafe { slice(value, vlen) },
    ) else {
        return TESS_EINVAL;
    };
    op.op.view = None;
    let v = has_value.then_some(v);
    match x.setxattr_concurrent(&mut op.op, ino, n, v, flags, ts(now)) {
        Ok(()) => 0,
        Err(FsError::NoSpace) => -7,
        Err(e) => errno(e),
    }
}

/// Concurrent `&Fs` `seek_block` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_seek_block_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    from: u64,
    data: u8,
    out: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    let (raw, view) = split_view(ino);
    op.op.view = view;
    match x.seek_block_concurrent(&mut op.op, raw, from, data != 0) {
        Ok(None) => -6,
        r => result(r, |b| {
            // SAFETY: caller contract.
            unsafe { put(out, b.unwrap_or(0)) }
        }),
    }
}

/// Concurrent `&Fs` `extents_bytes` (§11.2).
///
/// # Safety
/// `f` live under shared read lock; `op` live; `out` writable for `max` entries, `n` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fs_extents_c(
    f: *const tess_fs,
    op: *mut tess_op,
    ino: u64,
    from: u64,
    out: *mut tess_extent,
    max: u32,
    n: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let ((_, x), Some(op)) = (
        match unsafe { concurrent_fs(f) } {
            Ok(v) => v,
            Err(e) => return e,
        },
        unsafe { op_mut(op) },
    ) else {
        return TESS_EINVAL;
    };
    if out.is_null() {
        return TESS_EINVAL;
    }
    let (raw, view) = split_view(ino);
    op.op.view = view;
    match x.extents_bytes_concurrent(&mut op.op, raw, from, max as usize) {
        Ok(v) => {
            for (i, (l, loc, len, uw, inl)) in v.iter().enumerate() {
                // SAFETY: caller contract: `i < max`.
                unsafe {
                    out.add(i).write(tess_extent {
                        logical: *l,
                        off: loc.off,
                        len: *len,
                        disk: loc.disk,
                        unwritten: *uw,
                        inline_data: u8::from(*inl),
                    });
                }
            }
            // SAFETY: caller contract.
            unsafe { put(n, v.len() as u32) };
            0
        }
        Err(e) => result(Err::<(), _>(e), |_| ()),
    }
}

/// Starting index among `n_remote` online remote `up` replicas for `(ino, block)` (§12.5, C11).
#[unsafe(no_mangle)]
pub extern "C" fn tess_read_replica_start(ino: u64, block: u64, n_remote: u32) -> u32 {
    tess_core::fs::remote_replica_start(ino, block, n_remote as usize) as u32
}

#[cfg(all(test, not(target_os = "none")))]
mod ffi_aliasing_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tess_proto::ctl::MountPrepare;
    use tess_proto::wire::Bytes;

    /// Concurrent callers invoking lockless `*const tess_fs` (`fs_ref`) FFI
    /// entries on the same handle must share `&tess_fs` without forming `&mut`
    /// (sound under Rust aliasing rules / Miri).
    #[test]
    fn concurrent_const_ffi_entries_are_aliasing_safe() {
        let prep = MountPrepare {
            fs_id: [0x42; 16],
            fs_name: Bytes(b"fs_alias"[..].to_vec()),
            local: 1,
            node_pos: 0,
            n_nodes: 1,
            slot: 0,
            token_server: 1,
            token_managers: alloc::vec![1],
            disks: Vec::new(),
            slot_nodes: alloc::vec![1],
            policy: Bytes::default(),
            data_copies: 1,
            meta_copies: 1,
            read_first: true,
            write_cache: 0,
            dir_ship: true,
            attr_probe: true,
            file_ship: false,
            tiering: false,
            fileset_links: false,
            subblocks: false,
            dir_inline: false,
            logical_log: false,
            level15: true,
            epoch: 1,
            file_heat_period_mins: 0,
            file_heat_loss_pct: 10,
        };
        let handle = Box::into_raw(Box::new(tess_fs {
            fs: None,
            cache_bytes: 64 << 20,
            prep,
            data_start: Vec::new(),
            data_end: Vec::new(),
            mkfs: None,
            tok: new_tok_ptr(),
            plocks: tess_core::plock::HeldLocks::new(),
            lock_ctx: core::ptr::null(),
            held: Vec::new(),
            recovery: false,
            locking: false,
            defer_commit: false,
            errors_shutdown: false,
            report: None,
            reply: Vec::new(),
            add: None,
            recover_files: alloc::collections::BTreeSet::new(),
        }));
        let ptr_val = handle as usize;
        let threads: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(move || {
                    let p = ptr_val as *const tess_fs;
                    for _ in 0..500 {
                        // SAFETY: `p` is live for the duration of the join.
                        unsafe {
                            assert_eq!(tess_fs_n_disks(p), 0);
                            assert!(tess_fs_read_first(p));
                            assert!(tess_fs_dir_ship(p));
                            assert_eq!(tess_fs_block_size(p), 0);
                            assert!(tess_fs_name_is(p, b"fs_alias".as_ptr(), 8));
                            let mut id = [0u8; 16];
                            assert_eq!(tess_fs_ids(p, id.as_mut_ptr()), 1);
                            assert_eq!(id, [0x42; 16]);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        // SAFETY: all reader threads joined.
        unsafe { tess_fs_free(handle) };
    }

    /// `tess_fs_dirop_lookup` must return `0` (never `TESS_NEED_IO = 1`) on
    /// both hit (`*found == 1`) and miss (`*found == 0`), so `TESS_RUN` in
    /// the kernel never confuses a hit with a `TESS_NEED_IO` retry (§9.8).
    #[test]
    fn dirop_lookup_ffi_return_does_not_collide_with_need_io() {
        use crate::sync::KernelLock;
        use tess_core::fs::{Fs, IoReq, MountDisk};
        use tess_format::label::NsdLabel;
        use tess_format::systab::DirDedupEntry;

        const MB: usize = 1024 * 1024;
        let mut disk = alloc::vec![0u8; 64 * MB];
        let mut fs_id = [0u8; 16];
        fs_id[0] = 0x77;
        let nsd_id = [1u8; 16];
        let label =
            NsdLabel::new(nsd_id, [2u8; 16], disk.len() as u64, 4096, 1_000_000_000).unwrap();
        let md = MountDisk {
            index: 1,
            nsd_id,
            data_start: label.data_start,
        };
        let mut params = MkfsParams::new(fs_id, b"fs_dedup", [3u8; 16], 2, 1_000_000_000);
        params.journal_bytes = 4 * MB as u64;
        params.repl_meta = 1;
        params.max_repl_meta = 1;
        params.repl_data = 1;
        params.max_repl_data = 1;
        let ios = mkfs(&params, &[CoreMkfsDisk::new(label, 1)]).unwrap();
        for io in ios {
            if let IoReq::Write { loc, data, .. } = io {
                let s = loc.off as usize;
                disk.get_mut(s..s + data.len())
                    .unwrap()
                    .copy_from_slice(&data);
            } else if let IoReq::Zero { loc, len, .. } = io {
                let s = loc.off as usize;
                disk.get_mut(s..s + len as usize).unwrap().fill(0);
            }
        }
        let mut core_fs = Fs::<KernelLock>::new_with_lock(fs_id, 0, 0, 1, alloc::vec![md], 4 * MB);
        let pump = |f: &mut Fs<KernelLock>, d: &mut [u8]| {
            while let Some(io) = f.pop_io() {
                match io {
                    IoReq::Read { loc, len, .. } => {
                        let s = loc.off as usize;
                        f.fill(loc, d.get(s..s + len as usize).unwrap().to_vec());
                    }
                    IoReq::Write { loc, data, .. } => {
                        let s = loc.off as usize;
                        d.get_mut(s..s + data.len()).unwrap().copy_from_slice(&data);
                    }
                    IoReq::Zero { loc, len, .. } => {
                        let s = loc.off as usize;
                        d.get_mut(s..s + len as usize).unwrap().fill(0);
                    }
                    IoReq::Copy { from, to, len, .. } => {
                        let buf = d
                            .get(from.off as usize..from.off as usize + len as usize)
                            .unwrap()
                            .to_vec();
                        d.get_mut(to.off as usize..to.off as usize + buf.len())
                            .unwrap()
                            .copy_from_slice(&buf);
                    }
                    IoReq::Flush { .. } | IoReq::FlushData | IoReq::FlushFiles => {}
                }
            }
        };
        while matches!(
            core_fs.mount(tess_format::inode::Ts { sec: 2, nsec: 0 }),
            Err(tess_core::fs::FsError::Need)
        ) {
            pump(&mut core_fs, &mut disk);
        }
        pump(&mut core_fs, &mut disk);

        let ent = DirDedupEntry {
            req_node: 2,
            req_inc: 3,
            req_seq: 99,
            dir: 1,
            err: 0,
            flags: 1,
            ino: 1234,
            other_ino: 0,
        };
        while matches!(core_fs.dirop_record(ent), Err(tess_core::fs::FsError::Need)) {
            pump(&mut core_fs, &mut disk);
        }
        pump(&mut core_fs, &mut disk);

        let prep = MountPrepare {
            fs_id,
            fs_name: Bytes(b"fs_dedup"[..].to_vec()),
            local: 1,
            node_pos: 0,
            n_nodes: 1,
            slot: 0,
            token_server: 1,
            token_managers: alloc::vec![1],
            disks: Vec::new(),
            slot_nodes: alloc::vec![1],
            policy: Bytes::default(),
            data_copies: 1,
            meta_copies: 1,
            read_first: true,
            write_cache: 0,
            dir_ship: true,
            attr_probe: true,
            file_ship: false,
            tiering: false,
            fileset_links: false,
            subblocks: false,
            dir_inline: false,
            logical_log: false,
            level15: true,
            epoch: 1,
            file_heat_period_mins: 0,
            file_heat_loss_pct: 10,
        };
        let handle = Box::into_raw(Box::new(tess_fs {
            fs: Some(core_fs),
            cache_bytes: 4 * MB,
            prep,
            data_start: Vec::new(),
            data_end: Vec::new(),
            mkfs: None,
            tok: new_tok_ptr(),
            plocks: tess_core::plock::HeldLocks::new(),
            lock_ctx: core::ptr::null(),
            held: Vec::new(),
            recovery: false,
            locking: false,
            defer_commit: false,
            errors_shutdown: false,
            report: None,
            reply: Vec::new(),
            add: None,
            recover_files: alloc::collections::BTreeSet::new(),
        }));
        let mut found = 99u8;
        let mut out = core::mem::MaybeUninit::<tess_dirop_dedup>::zeroed();
        // SAFETY: `handle` is live; `found` and `out` are valid pointers.
        let rc = unsafe { tess_fs_dirop_lookup(handle, 2, 3, 99, 0, &mut found, out.as_mut_ptr()) };
        assert_eq!(rc, 0, "hit must return 0 (never TESS_NEED_IO)");
        assert_ne!(rc, TESS_NEED_IO);
        assert_eq!(found, 1);
        // SAFETY: initialized on hit.
        let got = unsafe { out.assume_init_ref() };
        assert_eq!(got.ino, 1234);

        let mut found_miss = 99u8;
        // SAFETY: `handle` is live; `found_miss` and `out` are valid pointers.
        let rc_miss = unsafe {
            tess_fs_dirop_lookup(handle, 2, 3, 100, 0, &mut found_miss, out.as_mut_ptr())
        };
        assert_eq!(rc_miss, 0);
        assert_eq!(found_miss, 0);

        // SAFETY: test cleanup.
        unsafe { tess_fs_free(handle) };
    }
}
