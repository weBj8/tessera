//! Single-node file system logic (§7, §10, §8.4, §11.2).
//!
//! [`Fs`] implements the namespace and block-mapping operations of a mounted
//! file system on top of the sharded metadata [`cache`]. It never performs
//! I/O itself: operations either complete, or fail with [`FsError::Need`]
//! after queueing the reads they are missing (in the caller's [`OpCtx`] for
//! concurrent `&Fs` operations, or in [`Fs::pop_io`] for exclusive paths);
//! the embedder then performs the I/O, feeds read results back with
//! [`Fs::fill`] and retries.
//!
//! Every operation runs in a private [`cache::Tx`] overlay; a `Need` or
//! optimistic concurrency conflict discards it cleanly, so a retried
//! operation starts from unchanged state.

pub mod alloc;
pub mod bmap;
pub mod cache;
mod commit_miss;
pub mod dir;
pub mod fileset;
pub mod fsck;
pub mod geo;
pub mod jnl;
mod missed;
pub mod mkfs;
pub mod names;
pub mod opctx;
mod ops;
pub mod quota;
mod room;
pub mod snap;
pub mod xattr;

use ::alloc::collections::{BTreeMap, BTreeSet};
use ::alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use tess_proto::types::{Mode, TokenKey};

use tess_format::FormatError;
use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::{self, BlockHeader, BlockTrailer, BlockType, Expect};
use tess_format::inode::{self, DiskInode};

use crate::sync::{CellLock, CoreMutex, LockBackend, lock_class};

pub use alloc::TrimSpan;
pub use names::{MAX_LINKS, MAX_SYMLINK, NewLink, Renamed, rename_flags};
pub use opctx::{DirDedupTag, OpCtx, OpRead};
pub use ops::{
    Attr, BULK_MAP_BLOCKS, ByteExtent, CommitIo, DirEntryOut, Fs, IoReq, LoggedPiece, MountDisk,
    MoveItem, MoveSel, NewDisk, NewInode, ReadEnd, SetAttr, StatFs, barrier_key, move_how,
};

use alloc::AllocState;
use bmap::Create;
use cache::{Alts, Cache, Loc, Tx};
use geo::{Geometry, sysino};

/// Bits of an I/O request's disk number above the logical disk index:
/// `0` addresses the logical disk (every mirror copy, §12), `m + 1`
/// only member `m` of its mirror group (labels are per member).
pub const MEMBER_SHIFT: u32 = 24;

/// Split an I/O disk number into logical index and member selector.
pub fn split_disk(disk: u32) -> (u32, Option<u32>) {
    let index = disk & ((1 << MEMBER_SHIFT) - 1);
    match disk >> MEMBER_SHIFT {
        0 => (index, None),
        m => (index, Some(m - 1)),
    }
}

/// The I/O disk number of member `member` of logical disk `index`.
pub fn member_disk(index: u32, member: u32) -> u32 {
    index | ((member + 1) << MEMBER_SHIFT)
}

/// Errors of file system operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// Metadata must be read first: run the queued I/O and retry.
    Need,
    NoEnt,
    Exist,
    NotDir,
    IsDir,
    NotEmpty,
    NoSpace,
    NameTooLong,
    /// File too large for the block map.
    TooBig,
    Inval,
    /// An I/O error was reported; the file system no longer accepts changes.
    Io,
    /// On-disk metadata failed verification.
    Corrupt,
    /// No majority of the descriptor set could be read (§7.2): the file
    /// system can't be used until enough of its disks are back.
    NoQuorum,
    /// Not mounted, or the operation does not apply in the current state.
    Stale,
    /// Operation not permitted on this kind of inode (e.g. `link` of a
    /// directory).
    Perm,
    /// Link count limit reached.
    TooManyLinks,
    /// No such extended attribute.
    NoData,
    /// A quota limit would be exceeded (`EDQUOT`).
    Quota,
    /// A token must be acquired first ([`Fs::want_tok`]); then retry.
    NeedTok,
    /// The file system has a disk this mount cannot reach yet (added
    /// while mounted, §18.2): open it ([`Fs::disk_joined`]), then retry.
    NeedDisk,
    /// A commit's I/O is still running without the mount lock
    /// ([`Fs::sync_begin`]): wait until the embedder ends it
    /// ([`Fs::sync_end`]), then retry. Nothing else may write the journal
    /// meanwhile.
    NeedCommit,
    /// File data logged by the write cache (§8.6) holds journal space a
    /// commit needs, or must be home before a checkpoint: wait until the
    /// embedder writes some of it home ([`Fs::data_retired`]), then retry.
    NeedDrain,
    /// Pool space is low and the allocation manager summary (and peer `XW`
    /// region list) should be refreshed before reclaiming regions or
    /// returning `NoSpace` (§10.7): send an `AllocReport` and retry.
    NeedAlloc,
    /// Concurrent `&Fs` operation requires exclusive `&mut Fs` execution (for
    /// example committing a cleared data checksum synchronously before data
    /// overwrites, §7.6, §11.2).
    NeedExcl,
    /// Across filesets (`EXDEV`, §16.2).
    Xdev,
    /// In use: a fileset's junction (`EBUSY`).
    Busy,
    /// The mount went read-only after an I/O error (`EROFS`).
    ReadOnly,
}

impl From<FormatError> for FsError {
    fn from(e: FormatError) -> Self {
        match e {
            FormatError::NotFound => Self::NoEnt,
            FormatError::Exists => Self::Exist,
            FormatError::NoQuorum => Self::NoQuorum,
            _ => Self::Corrupt,
        }
    }
}

impl core::fmt::Display for FsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

/// One hash bucket of [`Locks`] (§11.2).
#[derive(Debug, Default)]
pub(crate) struct LocksBucket {
    /// Held mode and monotonic continuous-hold generation (bumped on each
    /// `Nl -> Ro/Xw` grant so in-flight lockless reads detect `Ro -> Nl -> Ro`).
    held: BTreeMap<TokenKey, (Mode, u64)>,
    revoking: BTreeSet<TokenKey>,
}

impl LocksBucket {
    #[inline]
    pub(crate) fn covers_at(&self, key: &TokenKey, mode: Mode, folding: bool) -> bool {
        (folding || !self.revoking.contains(key))
            && self
                .held
                .get(key)
                .is_some_and(|(h, _)| crate::tok::covers(*h, mode))
    }
}

/// Metadata tokens as the core sees them (§9.1), sharded across 64
/// mutex-protected hash buckets matching the local token cache (§11.2).
pub struct Locks<L: LockBackend = CellLock> {
    enabled: AtomicBool,
    next_grant_gen: core::sync::atomic::AtomicU64,
    buckets: Vec<L::Mutex<LocksBucket>>,
    /// The key the last exclusive-path operation stopped on.
    want: L::Mutex<Option<(TokenKey, Mode)>>,
}

impl<L: LockBackend> Default for Locks<L> {
    fn default() -> Self {
        let mut buckets = Vec::with_capacity(crate::tok::NUM_LOCAL_TOK_BUCKETS);
        for _ in 0..crate::tok::NUM_LOCAL_TOK_BUCKETS {
            buckets.push(L::Mutex::new_in(
                LocksBucket::default(),
                lock_class::LOCKS_BUCKET,
            ));
        }
        Self {
            enabled: AtomicBool::new(false),
            next_grant_gen: core::sync::atomic::AtomicU64::new(1),
            buckets,
            want: L::Mutex::new_in(None, lock_class::LOCKS_BUCKET),
        }
    }
}

impl<L: LockBackend> Locks<L> {
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Release);
    }

    #[inline]
    pub(crate) fn bucket_lock(&self, idx: usize) -> Option<&L::Mutex<LocksBucket>> {
        self.buckets.get(idx)
    }

    #[inline]
    fn bucket_of(&self, key: &TokenKey) -> Option<&L::Mutex<LocksBucket>> {
        self.buckets.get(crate::tok::local_tok_bucket(key))
    }

    pub fn set_want(&self, key: TokenKey, mode: Mode) {
        *self.want.lock() = Some((key, mode));
    }

    pub fn take_want(&self) -> Option<(TokenKey, Mode)> {
        self.want.lock().take()
    }

    pub fn clear_want(&self) {
        *self.want.lock() = None;
    }

    pub fn get_held(&self, key: &TokenKey) -> Option<Mode> {
        self.bucket_of(key)?.lock().held.get(key).map(|(m, _)| *m)
    }

    /// Monotonic continuous-hold generation of `key` (`None` when not held).
    /// Preserved across `Ro <-> Xw` transitions and strictly increased on every
    /// fresh `Nl -> Ro/Xw` grant (§9.4, §11.2).
    pub fn grant_gen(&self, key: &TokenKey) -> Option<u64> {
        self.bucket_of(key)?.lock().held.get(key).map(|(_, g)| *g)
    }

    pub fn contains_held(&self, key: &TokenKey) -> bool {
        self.bucket_of(key)
            .is_some_and(|m| m.lock().held.contains_key(key))
    }

    pub fn insert_held(&self, key: TokenKey, mode: Mode) {
        if let Some(m) = self.bucket_of(&key) {
            let mut b = m.lock();
            if let Some(e) = b.held.get_mut(&key) {
                e.0 = mode;
            } else {
                let g = self.next_grant_gen.fetch_add(1, Ordering::Relaxed);
                b.held.insert(key, (mode, g));
            }
        }
    }

    /// Record a concurrent non-downgrading grant/pin on `key`, skipping if
    /// `key` is revoking (checked atomically under its bucket lock, §11.2).
    pub fn insert_held_max(&self, key: TokenKey, mode: Mode) {
        if let Some(m) = self.bucket_of(&key) {
            let mut b = m.lock();
            if b.revoking.contains(&key) {
                return;
            }
            if let Some(e) = b.held.get_mut(&key) {
                if mode > e.0 {
                    e.0 = mode;
                }
            } else {
                let g = self.next_grant_gen.fetch_add(1, Ordering::Relaxed);
                b.held.insert(key, (mode, g));
            }
        }
    }

    pub fn remove_held(&self, key: &TokenKey) {
        if let Some(m) = self.bucket_of(key) {
            m.lock().held.remove(key);
        }
    }

    pub fn insert_revoking(&self, key: TokenKey) {
        if let Some(m) = self.bucket_of(&key) {
            m.lock().revoking.insert(key);
        }
    }

    pub fn remove_revoking(&self, key: &TokenKey) {
        if let Some(m) = self.bucket_of(key) {
            m.lock().revoking.remove(key);
        }
    }

    pub fn contains_revoking(&self, key: &TokenKey) -> bool {
        self.bucket_of(key)
            .is_some_and(|m| m.lock().revoking.contains(key))
    }

    pub fn clear(&self) {
        for m in &self.buckets {
            let mut b = m.lock();
            b.held.clear();
            b.revoking.clear();
        }
        *self.want.lock() = None;
    }

    pub fn covers(&self, key: &TokenKey, mode: Mode) -> bool {
        self.covers_at(key, mode, false)
    }

    pub fn covers_at(&self, key: &TokenKey, mode: Mode, folding: bool) -> bool {
        self.bucket_of(key)
            .is_some_and(|m| m.lock().covers_at(key, mode, folding))
    }
}

/// Per-operation context: geometry, shared sharded cache/allocator/locks,
/// optional caller-local [`OpCtx`] and the transaction being built.
pub(crate) struct Ctx<'a, L: LockBackend = CellLock> {
    pub geo: &'a Geometry,
    pub cache: &'a Cache<L>,
    pub alloc: &'a AllocState<L>,
    pub locks: &'a Locks<L>,
    /// Caller-local queue/token-miss state on concurrent `&Fs` paths (`None` on legacy `&mut Fs`).
    pub op: Option<&'a mut OpCtx>,
    /// Commit-time internal folding (`mark_missed`, `fold_quota`, `miss_commit`)
    /// on `&mut Fs` may still use a revoking token before it is given up; always
    /// `false` on concurrent `&Fs` operations.
    pub folding: bool,
    /// This mount's log slot (its quota ledgers, §16.3).
    pub slot: u16,
    /// Snapshot slot this operation reads (§16.1): inode records resolve
    /// through the snapshot shadow files; nothing may change.
    pub view: Option<u16>,
    /// Snapshot work of this operation, done at its end (§16.1): records
    /// as they were before their first change, and blocks released to the
    /// newest snapshot. Deferred so that it never nests in a block map
    /// walk (kernel stack).
    pub snap_recs: Vec<(u64, Vec<u8>)>,
    /// Blocks shared with a snapshot this operation dropped: `(addr, nsub,
    /// birth, copy target, space)` (§16.1).
    pub snap_dead: Vec<(DiskAddr, u16, u64, u64, u32)>,
    pub tx: ::alloc::boxed::Box<Tx>,
    /// This operation changed an inode file pointer: what it maps is not
    /// committed, so it does not go into the cache's inode file map.
    pub ifile_changed: bool,
    /// A repair window of one inode's metadata blocks (§18.2): the
    /// leaves from this logical block on, at most this many blocks.
    pub repair_win: Option<(u64, u32)>,
    /// Where the window ended (`None`: the inode is done).
    pub repair_next: Option<u64>,
    /// Whether `INCOMPAT_FILESET_LINKS` is active on the descriptor (§16.2).
    pub has_fileset_links: bool,
    /// Whether `INCOMPAT_SUBBLOCKS` is active on the descriptor (§7.5, §10.2).
    pub has_subblocks: bool,
    /// Whether `INCOMPAT_DIR_INLINE` is active on the descriptor (§7.5, §7.8).
    pub has_dir_inline: bool,
    /// Per-operation freeing flag (unlink/truncate/punch may use reserve, §10.6).
    pub freeing: bool,
    /// Set when a non-freeing data allocation in this op hit `NoSpace` (§17.3).
    pub data_nospace: bool,
    /// Per-operation allocation region spread seed (0 = sequential preference).
    pub alloc_seed: u64,
    /// Optional cached snapshot dead-list inverted index for `OffDisk`
    /// evacuation steps (§18.3; exclusive `&mut Fs` runs only).
    pub(crate) dead_index: Option<&'a mut Option<snap::DeadIndex>>,
}

/// Whether the blocks owned by `ino` can change after mkfs. The other
/// system files (disk and pool tables, alloc maps, journals) keep their
/// mappings; their contents have their own keys.
fn mutable_ino(ino: u64) -> bool {
    ino >= sysino::FIRST_USER
        || (sysino::SNAP_BASE..sysino::SNAP_BASE + u64::from(geo::SHADOW_FILES)).contains(&ino)
        || matches!(
            ino,
            sysino::ROOT
                | sysino::INODE_FILE
                | sysino::FSETTAB
                | sysino::QUOTA_USER
                | sysino::QUOTA_GROUP
                | sysino::QUOTA_FILESET
        )
}

/// Saved transaction and allocator state inside [`Ctx`], allowing a
/// speculative sub-operation (such as inode-file preallocation) to roll back
/// cleanly on `NoSpace` without leaving partial indirect blocks.
pub(crate) struct Savepoint {
    tx: ::alloc::boxed::Box<cache::Tx>,
    cursor: Option<alloc::Cursor>,
    segs_len: usize,
    ifile_changed: bool,
    data_nospace: bool,
}

impl<L: LockBackend> Ctx<'_, L> {
    #[inline(never)]
    pub(crate) fn savepoint(&self) -> Savepoint {
        let segs_len = match &self.op {
            Some(op) => op.segs_added.len(),
            None => self.alloc.segs_added_len(),
        };
        // Concurrent operations defer all stripe allocation hints into
        // `tx.x.alloc_hints`, so only exclusive `&mut Fs` paths need a full
        // `AllocState::cursor()` snapshot.
        let cursor = self.op.is_none().then(|| self.alloc.cursor());
        Savepoint {
            tx: self.tx.clone(),
            cursor,
            segs_len,
            ifile_changed: self.ifile_changed,
            data_nospace: self.data_nospace,
        }
    }

    #[inline(never)]
    pub(crate) fn rollback(&mut self, sp: Savepoint) {
        self.tx.rollback_to(*sp.tx, self.cache);
        if let Some(cursor) = sp.cursor {
            self.alloc.restore(cursor);
        }
        if let Some(op) = self.op.as_deref_mut() {
            while op.segs_added.len() > sp.segs_len {
                if let Some(k) = op.segs_added.pop() {
                    self.alloc.remove_seg(&k);
                }
            }
        } else {
            self.alloc.rollback_segs_added(sp.segs_len);
        }
        self.ifile_changed = sp.ifile_changed;
        self.data_nospace = sp.data_nospace;
    }

    /// Record a token miss in the caller's `OpCtx` (concurrent) or `Locks::want` (exclusive).
    #[inline]
    fn record_want_tok(&mut self, key: TokenKey, mode: Mode) {
        if let Some(op) = self.op.as_deref_mut() {
            op.want_tok = Some((key, mode));
        } else {
            self.locks.set_want(key, mode);
        }
    }

    /// Require `key` in `mode` (or stronger) for this operation; tag `loc`
    /// with it so losing the key drops the unit.
    pub fn lock(&mut self, key: Option<TokenKey>, mode: Mode, loc: Loc) -> Result<(), FsError> {
        let Some(key) = key else { return Ok(()) };
        if !self.locks.is_enabled() {
            return Ok(());
        }
        let ok = self.locks.covers_at(&key, mode, self.folding);
        if !ok {
            self.record_want_tok(key, mode);
            return Err(FsError::NeedTok);
        }
        self.tx.note_key(key, mode);
        if self.op.is_some() {
            // Defer tagging: `snapshot_unit` verifies existing tag under its
            // bucket lock (0 extra locks on hit) and tags immediately on miss.
            self.tx.note_tag(loc, key);
        } else {
            self.cache.tag(loc, key);
        }
        Ok(())
    }

    /// Require `key` in `mode` without reading anything under it.
    pub fn need(&mut self, key: TokenKey, mode: Mode) -> Result<(), FsError> {
        if !self.locks.is_enabled() {
            return Ok(());
        }
        if self.locks.covers_at(&key, mode, self.folding) {
            self.tx.note_key(key, mode);
            return Ok(());
        }
        self.record_want_tok(key, mode);
        Err(FsError::NeedTok)
    }

    /// Queue a prefetch/miss read into `OpCtx` (concurrent) or `Cache::wanted` (exclusive).
    pub(crate) fn want_read(
        &mut self,
        loc: Loc,
        len: usize,
        key: Option<TokenKey>,
    ) -> Result<(), FsError> {
        let n = u32::try_from(len).map_err(|_| FsError::Inval)?;
        let key = key.or_else(|| self.tx.tag_of(loc));
        if let Some(op) = self.op.as_deref_mut() {
            if !self.cache.contains(loc) {
                if let Some(k) = key {
                    self.cache.tag(loc, k);
                }
                op.want_read(loc, n, key);
            }
            Ok(())
        } else {
            self.cache.want_key(loc, len, key)
        }
    }

    /// Key of the inode record unit holding `ino`.
    pub fn rec_key(&self, ino: u64) -> Option<TokenKey> {
        Some(TokenKey::InodeRec {
            unit: self.geo.rec_unit(ino),
        })
    }

    /// Key covering a metadata block.
    pub fn block_key(&self, exp: &Expect) -> Option<TokenKey> {
        match exp.block_type {
            BlockType::Alloc => {
                let pool =
                    u16::try_from(exp.owner_ino.checked_sub(geo::sysino::ALLOC_MAP)?).ok()?;
                Some(TokenKey::AllocRegion {
                    pool,
                    region: self.geo.seg_region(pool, exp.logical).unwrap_or(u32::MAX),
                })
            }
            BlockType::InoAlloc => Some(TokenKey::InoRegion {
                region: u32::try_from(exp.logical).unwrap_or(u32::MAX),
            }),
            BlockType::Quota => quota::quota_key(exp.owner_ino, exp.logical),
            BlockType::JnlTab => Some(TokenKey::FsGlobal {
                what: crate::tok::TOK_JNLTAB,
            }),
            BlockType::FsetTab => Some(TokenKey::FsGlobal {
                what: crate::tok::TOK_FSETTAB,
            }),
            BlockType::Ind | BlockType::Dir | BlockType::Xattr if mutable_ino(exp.owner_ino) => {
                Some(TokenKey::InodeObj { ino: exp.owner_ino })
            }
            _ => None,
        }
    }

    pub fn read(&mut self, loc: Loc, len: usize) -> Result<&[u8], FsError> {
        self.tx
            .read_in(self.cache, self.op.as_deref_mut(), loc, len)
    }

    pub fn write(&mut self, loc: Loc, len: usize, kind: BlockType) -> Result<&mut [u8], FsError> {
        self.tx
            .write_in(self.cache, self.op.as_deref_mut(), loc, len, kind as u16)
    }

    pub fn loc(&self, a: DiskAddr) -> Result<Loc, FsError> {
        Ok(Loc::new(a.disk, self.geo.byte_off(a)?))
    }

    pub fn expect(&self, t: BlockType, owner: u64, owner_gen: u32, logical: u64) -> Expect {
        Expect {
            block_type: t,
            fs_id_lo: self.geo.fs_id_lo,
            owner_ino: owner,
            owner_gen,
            logical,
        }
    }

    /// Verify the metadata block at `loc` (already locked): its CRC once
    /// after it is read from disk, its header every time.
    pub fn verify(
        &mut self,
        loc: Loc,
        exp: &Expect,
    ) -> Result<(BlockHeader, BlockTrailer), FsError> {
        let bs = self.geo.block_size();
        let src = self.tx.src(loc);
        let (b, trusted) = self
            .tx
            .read_in_verified(self.cache, self.op.as_deref_mut(), loc, bs)?;
        if trusted {
            return Ok(block::open_trusted(b, exp)?);
        }
        let checked = (|| {
            let r = block::open(b, exp)?;
            let pl = b.get(block::payload_range(bs)?).ok_or(FsError::Corrupt)?;
            match exp.block_type {
                BlockType::Dir => tess_format::dir::DirBlockRef::check(pl)?,
                BlockType::Alloc => tess_format::region::SegmentRef::check(pl)?,
                _ => {}
            }
            Ok::<_, FsError>(r)
        })();
        match checked {
            Ok(r) => {
                self.cache.set_verified(src);
                self.tx.mark_verified(src);
                if self.cache.has_retry() {
                    self.cache.healed(src, bs, &|d| self.alloc.is_down(d));
                }
                Ok(r)
            }
            Err(e) => Err(self.bad_copy(src, bs, e)),
        }
    }

    /// The unit at `loc` failed its check with `e`: retry another copy if available.
    pub fn bad_copy(&mut self, loc: Loc, len: usize, e: FsError) -> FsError {
        if self.tx.has(loc) || e == FsError::Need {
            return e;
        }
        let retried = if let Some(op) = self.op.as_deref_mut() {
            self.cache
                .retry_copy_in(op, loc, len, |d| self.alloc.is_down(d))
        } else {
            self.cache.retry_copy(loc, len, |d| self.alloc.is_down(d))
        };
        if retried { FsError::Need } else { e }
    }

    /// The cache unit of metadata block `p` (its first copy), with its
    /// other copies recorded for reads and writes (§12).
    pub fn unit(&mut self, p: &BlockPtr) -> Result<Loc, FsError> {
        let (loc, alt) = self.locs(p)?;
        let alt = self.readable(alt);
        if !alt.is_none() || self.cache.has_alts() {
            if self.op.is_some() {
                self.tx.note_alts(loc, alt);
            }
            self.cache.set_alts(loc, alt);
        }
        Ok(loc)
    }

    fn readable(&self, alt: Alts) -> Alts {
        if self.tx.copy.is_empty() {
            return alt;
        }
        let mut out = Alts::NONE;
        let mut k = 0;
        for l in alt.iter() {
            let fresh = self.tx.copy.iter().any(|c| {
                core::iter::once(&c.to)
                    .chain(c.alt.iter())
                    .any(|t| t.disk == l.disk && l.off >= t.off && l.off < t.off + c.len)
            });
            if !fresh && let Some(s) = out.0.get_mut(k) {
                *s = *l;
                k += 1;
            }
        }
        out
    }

    /// The cache unit at byte `at` of metadata block `p` (a subblock unit).
    pub fn sub_unit(&mut self, p: &BlockPtr, at: u64) -> Result<Loc, FsError> {
        let (loc, alt) = self.locs(p)?;
        let l = Loc::new(loc.disk, loc.off + at);
        let alt = self.readable(alt.shifted(at));
        if !alt.is_none() || self.cache.has_alts() {
            if self.op.is_some() {
                self.tx.note_alts(l, alt);
            }
            self.cache.set_alts(l, alt);
        }
        Ok(l)
    }

    /// Payload of a verified metadata block.
    pub fn block(&mut self, a: &BlockPtr, exp: &Expect) -> Result<&[u8], FsError> {
        let loc = self.unit(a)?;
        self.lock(self.block_key(exp), Mode::Ro, loc)?;
        let bs = self.geo.block_size();
        self.verify(loc, exp)?;
        let b = self.read(loc, bs)?;
        let r = block::payload_range(bs)?;
        b.get(r).ok_or(FsError::Corrupt)
    }

    /// Modify the payload of a verified metadata block and reseal it.
    pub fn block_mut<R>(
        &mut self,
        a: &BlockPtr,
        exp: &Expect,
        f: impl FnOnce(&mut [u8]) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        self.block_mut_hdr(a, exp, |_, pl| f(pl))
    }

    /// Like [`Self::block_mut`], with access to the header (e.g. `level`).
    pub fn block_mut_hdr<R>(
        &mut self,
        a: &BlockPtr,
        exp: &Expect,
        f: impl FnOnce(&mut BlockHeader, &mut [u8]) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        if self.view.is_some() {
            return Err(FsError::Perm);
        }
        let loc = self.unit(a)?;
        self.lock(self.block_key(exp), Mode::Xw, loc)?;
        let bs = self.geo.block_size();
        let (mut hdr, trailer) = self.verify(loc, exp)?;
        let b = self.write(loc, bs, exp.block_type)?;
        let r = f(
            &mut hdr,
            b.get_mut(block::payload_range(bs)?)
                .ok_or(FsError::Corrupt)?,
        )?;
        block::put_header(b, &hdr, &trailer)?;
        self.tx.unsealed(loc);
        Ok(r)
    }

    /// Header level and payload of a verified metadata block.
    pub fn block_level(&mut self, a: &BlockPtr, exp: &Expect) -> Result<(u8, &[u8]), FsError> {
        let loc = self.unit(a)?;
        self.lock(self.block_key(exp), Mode::Ro, loc)?;
        let bs = self.geo.block_size();
        let (hdr, _) = self.verify(loc, exp)?;
        let b = self.read(loc, bs)?;
        let r = block::payload_range(bs)?;
        Ok((hdr.level, b.get(r).ok_or(FsError::Corrupt)?))
    }

    /// Create a fresh metadata block at `a` (not read from disk), let `f`
    /// fill the zeroed payload, and seal it.
    pub fn new_block(
        &mut self,
        a: &BlockPtr,
        exp: &Expect,
        level: u8,
        f: impl FnOnce(&mut [u8]) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        if self.view.is_some() {
            return Err(FsError::Perm);
        }
        let loc = self.unit(a)?;
        self.lock(self.block_key(exp), Mode::Xw, loc)?;
        let bs = self.geo.block_size();
        let mut hdr = BlockHeader::new(
            exp.block_type,
            exp.fs_id_lo,
            exp.owner_ino,
            exp.owner_gen,
            exp.logical,
        );
        hdr.level = level;
        let b = self.tx.create(loc, bs, exp.block_type as u16);
        f(b.get_mut(block::payload_range(bs)?)
            .ok_or(FsError::Corrupt)?)?;
        block::put_header(b, &hdr, &BlockTrailer::default())?;
        self.tx.unsealed(loc);
        Ok(())
    }

    /// The inode record of `ino` lives at byte `.1` of the subblock unit `.0`.
    pub fn inode_loc(&mut self, ino: u64) -> Result<(Loc, usize), FsError> {
        let isz = self.geo.inode_size as u64;
        if ino == 0 || ino >= self.geo.max_ino() {
            return Err(FsError::Stale);
        }
        let ipb = self.geo.inodes_per_block();
        let lb = ino / ipb;
        let block = if ino < ipb {
            self.tx
                .ifile_root()
                .or_else(|| self.cache.ifile_root())
                .unwrap_or(self.geo.ifile_root)
        } else if let Some(a) = self.cache.ifile_get(lb) {
            self.need(
                TokenKey::InodeObj {
                    ino: sysino::INODE_FILE,
                },
                Mode::Ro,
            )?;
            a
        } else {
            let a = self
                .bmap(sysino::INODE_FILE, lb, Create::No)?
                .ok_or(FsError::Stale)?
                .ptr;
            if !self.ifile_changed && self.view.is_none() {
                self.cache.ifile_insert(lb, a);
            }
            a
        };
        let byte = (ino % ipb) * isz;
        let sub = self.geo.sub_size();
        let (base, alt) = self.locs(&block)?;
        let at = byte / sub * sub;
        let loc = Loc::new(base.disk, base.off + at);
        let alt = self.readable(alt.shifted(at));
        if self.op.is_some() {
            self.tx.note_alts(loc, alt);
        }
        self.cache.set_alts(loc, alt);
        Ok((loc, (byte % sub) as usize))
    }

    /// The record of `ino` (as the snapshot being viewed sees it, §16.1).
    pub fn rec(&mut self, ino: u64) -> Result<&[u8], FsError> {
        if let Some(v) = self.view
            && snap::snapped(ino)
        {
            return self.view_rec(v, ino);
        }
        self.live_rec(ino)
    }

    /// The live record of `ino`.
    pub(crate) fn live_rec(&mut self, ino: u64) -> Result<&[u8], FsError> {
        let (loc, off) = self.inode_loc(ino)?;
        self.lock(self.rec_key(ino), Mode::Ro, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        if self.locks.is_enabled() && ino >= sysino::FIRST_USER && !self.cache.contains(loc) {
            ops::prefetch_recs(self, ino)?;
        }
        self.read(loc, sub)?
            .get(off..off + isz)
            .ok_or(FsError::Corrupt)
    }

    /// Take `ino`'s record unit in XW before reading a record about to change.
    pub(crate) fn rec_for_change(&mut self, ino: u64) -> Result<(), FsError> {
        if self.view.is_some() {
            return Ok(());
        }
        let (loc, _) = self.inode_loc(ino)?;
        self.lock(self.rec_key(ino), Mode::Xw, loc)
    }

    pub fn rec_mut(&mut self, ino: u64) -> Result<&mut [u8], FsError> {
        if self.view.is_some() {
            return Err(FsError::Perm);
        }
        if snap::snapped(ino) && self.geo.snap_any() {
            self.cow_record(ino)?;
        }
        let (loc, off) = self.inode_loc(ino)?;
        self.lock(self.rec_key(ino), Mode::Xw, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        self.write(loc, sub, BlockType::Inode)?
            .get_mut(off..off + isz)
            .ok_or(FsError::Corrupt)
    }

    /// Mutable borrow of `ino`'s live record without triggering snapshot
    /// record CoW (for transparent physical block relocation off a victim
    /// disk, §18.3).
    pub(crate) fn rec_mut_nocow(&mut self, ino: u64) -> Result<&mut [u8], FsError> {
        if self.view.is_some() {
            return Err(FsError::Perm);
        }
        let (loc, off) = self.inode_loc(ino)?;
        self.lock(self.rec_key(ino), Mode::Xw, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        self.write(loc, sub, BlockType::Inode)?
            .get_mut(off..off + isz)
            .ok_or(FsError::Corrupt)
    }

    /// Update `ino`'s live fixed header without snapshot record CoW (§18.3).
    pub(crate) fn put_inode_nocow(&mut self, ino: u64, d: &DiskInode) -> Result<(), FsError> {
        let rec = self.rec_mut_nocow(ino)?;
        inode::write_record(rec, ino, d)?;
        Ok(())
    }

    /// Update tail pointer `i` of `ino`'s live record without snapshot record CoW (§18.3).
    pub(crate) fn set_tail_ptr_nocow(
        &mut self,
        ino: u64,
        xattr_len: u16,
        i: usize,
        p: &BlockPtr,
    ) -> Result<(), FsError> {
        if ino == sysino::INODE_FILE {
            self.ifile_changed = true;
            self.cache.ifile_clear();
        }
        let rec = self.rec_mut_nocow(ino)?;
        inode::set_tail_ptr(rec, xattr_len, i, p)?;
        inode::reseal_record(rec)?;
        Ok(())
    }

    /// The inode `ino`; `Stale` if it is not allocated.
    pub fn inode(&mut self, ino: u64) -> Result<DiskInode, FsError> {
        let rec = self.rec(ino)?;
        match inode::read_record(rec, ino) {
            Ok(Some(d)) if !d.is_free() => {
                if self.cache.has_retry() && self.view.is_none() {
                    let (loc, _) = self.inode_loc(ino)?;
                    let sub = self.geo.sub_size() as usize;
                    self.cache.healed(loc, sub, &|d| self.alloc.is_down(d));
                }
                Ok(d)
            }
            Ok(_) => Err(FsError::Stale),
            Err(e) => {
                let e = FsError::from(e);
                if self.view.is_some() {
                    return Err(e);
                }
                let (loc, _) = self.inode_loc(ino)?;
                let sub = self.geo.sub_size() as usize;
                Err(self.bad_copy(loc, sub, e))
            }
        }
    }

    /// Like [`Ctx::inode`], failing with [`FsError::Stale`] if `expected_gen`
    /// is non-zero and differs from the inode's generation (§10.4).
    pub fn inode_gen(&mut self, ino: u64, expected_gen: u32) -> Result<DiskInode, FsError> {
        let d = self.inode(ino)?;
        if !crate::reuse::is_current(expected_gen, d.generation) {
            return Err(FsError::Stale);
        }
        Ok(d)
    }

    #[inline(never)]
    fn old_inode_quota(&mut self, ino: u64) -> Result<Option<(u64, [u32; 3])>, FsError> {
        Ok(inode::read_record(self.rec(ino)?, ino)
            .ok()
            .flatten()
            .filter(|o| !o.is_free())
            .map(|o| (o.nsub, [o.uid, o.gid, o.fileset])))
    }

    /// Write the record of `ino`, updating user/group/fileset quota usage.
    pub fn put_inode(&mut self, ino: u64, d: &DiskInode) -> Result<(), FsError> {
        if ino >= sysino::FIRST_USER {
            let old = self.old_inode_quota(ino)?;
            self.account(old, d)?;
        }
        let rec = self.rec_mut(ino)?;
        inode::write_record(rec, ino, d)?;
        Ok(())
    }

    #[inline(never)]
    fn account(&mut self, old: Option<(u64, [u32; 3])>, new: &DiskInode) -> Result<(), FsError> {
        let sub = self.geo.sub_size();
        let bytes = |nsub: u64| i64::try_from(nsub.saturating_mul(sub)).unwrap_or(i64::MAX);
        let now = new.ctime;
        let new = (!new.is_free()).then_some((new.nsub, [new.uid, new.gid, new.fileset]));
        match (old, new) {
            (None, None) => Ok(()),
            (None, Some((nn, nw))) => {
                self.charge(nw, bytes(nn), 1, now, true)?;
                let sp = self.geo.space_of_fileset(nw[2]);
                if sp != 0 {
                    self.charge_space(sp, 1, true)?;
                }
                Ok(())
            }
            (Some((on, ow)), None) => {
                self.charge(ow, -bytes(on), -1, now, false)?;
                let sp = self.geo.space_of_fileset(ow[2]);
                if sp != 0 {
                    self.charge_space(sp, -1, false)?;
                }
                Ok(())
            }
            (Some((on, ow)), Some((nn, nw))) if ow == nw => {
                let delta = bytes(nn) - bytes(on);
                self.charge(nw, delta, 0, now, delta > 0)
            }
            (Some((on, ow)), Some((nn, nw))) => {
                self.charge(ow, -bytes(on), -1, now, false)?;
                self.charge(nw, bytes(nn), 1, now, true)?;
                let (so, sn) = (
                    self.geo.space_of_fileset(ow[2]),
                    self.geo.space_of_fileset(nw[2]),
                );
                if so != sn {
                    if so != 0 {
                        self.charge_space(so, -1, false)?;
                    }
                    if sn != 0 {
                        self.charge_space(sn, 1, true)?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Write a block pointer into the inode tail.
    pub fn set_tail_ptr(&mut self, ino: u64, i: usize, p: &BlockPtr) -> Result<(), FsError> {
        if ino == sysino::INODE_FILE {
            self.ifile_changed = true;
            self.cache.ifile_clear();
        }
        let d = self.inode(ino)?;
        let rec = self.rec_mut(ino)?;
        inode::set_tail_ptr(rec, d.xattr_len, i, p)?;
        inode::reseal_record(rec)?;
        Ok(())
    }

    /// Queue zeroing of data block or fragment `logical` of `ino`.
    pub fn zero_data(&mut self, ino: u64, logical: u64, p: &BlockPtr) -> Result<(), FsError> {
        let (loc, alt) = self.locs(p)?;
        let len = u64::from(p.nsub) * self.geo.sub_size();
        self.tx.zero.push((loc, alt, len));
        self.tx.x().owners.push((loc, ino, logical));
        Ok(())
    }

    /// Mark copy `i` of data block `logical` of `ino` stale if another copy is fresh.
    pub fn mark_stale_at(&mut self, ino: u64, logical: u64, at: Loc) -> Result<(), FsError> {
        let Some(m) = self.bmap(ino, logical, Create::No)? else {
            return Ok(());
        };
        let p = m.ptr;
        let len = u64::from(p.nsub) * self.geo.sub_size();
        let mut slot = None;
        for (i, a) in p.replicas() {
            if a.disk == at.disk
                && self.geo.byte_off(*a)? <= at.off
                && at.off < self.geo.byte_off(*a)? + len
            {
                slot = Some(i);
            }
        }
        let Some(i) = slot else {
            return Ok(());
        };
        if p.is_stale(i) || !p.replicas().any(|(j, _)| j != i && !p.is_stale(j)) {
            return Ok(());
        }
        self.remap(ino, logical, |q| {
            let mut n = *q;
            n.flags |= 1 << i;
            Ok(n)
        })?;
        Ok(())
    }

    /// Location of a block's first copy and its other copies (§12).
    pub fn locs(&self, p: &BlockPtr) -> Result<(Loc, Alts), FsError> {
        ptr_locs(self.geo, &fresh_copies(p))
    }

    /// Copies of `p` on disks that are down now.
    pub fn copies_on_down(&self, p: &BlockPtr) -> u16 {
        let mut m = 0;
        for (i, a) in p.replicas() {
            if self.alloc.is_down_not_recovering(a.disk) {
                m |= 1 << i;
            }
        }
        m
    }
}

/// Pick the starting index among `n_remote` online remote `up` replicas for a
/// read of `(ino, block)` (§12.5, C11) using SplitMix64 mixing so readers with
/// no local replica distribute load evenly across all NSD servers.
#[inline]
pub fn remote_replica_start(ino: u64, block: u64, n_remote: usize) -> usize {
    if n_remote <= 1 {
        return 0;
    }
    let mut z = ino
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(block.wrapping_mul(0xbf58_476d_1ce4_e5b9));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    (z as usize) % n_remote
}

/// Monotonic `ctime` update (§11.2, C12): returns `max(now, old + 1 ns)` so
/// cross-node wall-clock skew never causes an inode's `ctime` to move backward
/// or stay equal across distinct metadata changes.
#[inline]
pub(crate) fn mono_ctime(
    old: tess_format::inode::Ts,
    now: tess_format::inode::Ts,
) -> tess_format::inode::Ts {
    let next = if old.nsec >= 999_999_999 {
        tess_format::inode::Ts {
            sec: old.sec.saturating_add(1),
            nsec: 0,
        }
    } else {
        tess_format::inode::Ts {
            sec: old.sec,
            nsec: old.nsec + 1,
        }
    };
    if (now.sec, now.nsec) > (next.sec, next.nsec) {
        now
    } else {
        next
    }
}

/// `p` without its stale copies, with the first fresh one first.
pub fn fresh_copies(p: &BlockPtr) -> BlockPtr {
    use tess_format::addr::ptr_flags::STALE_MASK;
    if p.flags & STALE_MASK == 0 {
        return *p;
    }
    let mut q = *p;
    let mut k = 0;
    q.addr = [DiskAddr::NULL; tess_format::MAX_REPL];
    for (i, a) in p.replicas() {
        if !p.is_stale(i)
            && let Some(s) = q.addr.get_mut(k)
        {
            *s = *a;
            k += 1;
        }
    }
    if k == 0 {
        return *p;
    }
    q
}

/// Location of block `p`'s first copy and its other copies (§12).
pub fn ptr_locs(geo: &Geometry, p: &BlockPtr) -> Result<(Loc, Alts), FsError> {
    let mut first = None;
    let mut alt = Alts::NONE;
    let mut k = 0;
    for (_, a) in p.replicas() {
        let l = Loc::new(a.disk, geo.byte_off(*a)?);
        if first.is_none() {
            first = Some(l);
        } else if let Some(s) = alt.0.get_mut(k) {
            *s = l;
            k += 1;
        }
    }
    Ok((first.ok_or(FsError::Corrupt)?, alt))
}

/// A pointer to `nsub` subblocks with copies `a` (the first is read first).
pub(crate) fn copies_sub_ptr(geo: &Geometry, a: &[DiskAddr], nsub: u16) -> BlockPtr {
    let mut p = BlockPtr::NULL;
    for (s, x) in p.addr.iter_mut().zip(a) {
        *s = *x;
    }
    p.nsub = nsub;
    p.birth = geo.snap_epoch;
    p
}

/// A pointer to a full block with copies `a` (the first is read first).
pub(crate) fn copies_ptr(geo: &Geometry, a: &[DiskAddr]) -> BlockPtr {
    copies_sub_ptr(geo, a, geo.subs_per_block() as u16)
}

/// File type for directory entries from a mode.
pub fn ftype_of(mode: u32) -> u8 {
    use tess_format::dir::ftype;
    use tess_format::inode::mode as m;
    match mode & m::S_IFMT {
        m::S_IFREG => ftype::REG,
        m::S_IFDIR => ftype::DIR,
        m::S_IFLNK => ftype::LNK,
        m::S_IFCHR => ftype::CHR,
        m::S_IFBLK => ftype::BLK,
        m::S_IFIFO => ftype::FIFO,
        m::S_IFSOCK => ftype::SOCK,
        _ => ftype::UNKNOWN,
    }
}

/// Collect block pointers stored in an indirect block payload.
pub(crate) fn ind_ptrs(payload: &[u8], n: usize) -> Result<Vec<BlockPtr>, FsError> {
    use tess_format::Fixed;
    let mut v = Vec::new();
    v.try_reserve(n).map_err(|_| FsError::NoSpace)?;
    for i in 0..n {
        let off = i * BlockPtr::SIZE;
        v.push(BlockPtr::from_bytes(
            payload
                .get(off..off + BlockPtr::SIZE)
                .ok_or(FsError::Corrupt)?,
        )?);
    }
    Ok(v)
}

#[cfg(test)]
mod read_spread_tests {
    use super::remote_replica_start;

    /// C11: With 3 remote replicas and no local copy, `(ino, block)` hash
    /// spreading distributes reads across all 3 servers within 20% (in fact
    /// within a few percent).
    #[test]
    fn remote_replica_read_spread_within_20_percent() {
        let mut counts = [0u64; 3];
        for ino in 100..120u64 {
            for blk in 0..500u64 {
                let idx = remote_replica_start(ino, blk, 3);
                if let Some(c) = counts.get_mut(idx) {
                    *c += 1;
                }
            }
        }
        let min = counts.iter().copied().min().unwrap_or(0);
        let max = counts.iter().copied().max().unwrap_or(0);
        assert!(min > 0);
        assert!(
            max * 100 <= min * 120,
            "3-replica remote read spread exceeded 20%: {counts:?}"
        );
    }
}
