//! Single-node file system logic (§7, §10, §8.4).
//!
//! [`Fs`] implements the namespace and block-mapping operations of a mounted
//! file system on top of the metadata [`cache`]. It never performs I/O
//! itself: operations either complete, or fail with [`FsError::Need`] after
//! queueing the reads they are missing; the embedder then drains
//! [`Fs::pop_io`], performs the I/O, feeds read results back with
//! [`Fs::fill`] and retries. Writes (journal pages, checkpoints, zeroing of
//! new blocks) are queued the same way and must be executed in order.
//!
//! Every operation runs in a [`cache::Tx`]; a `Need` discards it, so a
//! retried operation starts from unchanged state.

pub mod alloc;
pub mod bmap;
pub mod cache;
pub mod dir;
pub mod fileset;
pub mod fsck;
pub mod geo;
pub mod jnl;
mod missed;
pub mod mkfs;
pub mod names;
mod ops;
pub mod quota;
pub mod snap;
pub mod xattr;

use ::alloc::collections::{BTreeMap, BTreeSet};
use ::alloc::vec::Vec;

use tess_proto::types::{Mode, TokenKey};

use tess_format::FormatError;
use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::{self, BlockHeader, BlockTrailer, BlockType, Expect};
use tess_format::inode::{self, DiskInode};

pub use names::{MAX_LINKS, MAX_SYMLINK, NewLink, Renamed, rename_flags};
pub use ops::{
    Attr, BULK_MAP_BLOCKS, ByteExtent, CommitIo, DirEntryOut, Fs, IoReq, MountDisk, MoveItem,
    MoveSel, NewDisk, NewInode, ReadEnd, SetAttr, StatFs, barrier_key, move_how,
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
struct LocksBucket {
    held: BTreeMap<TokenKey, Mode>,
    revoking: BTreeSet<TokenKey>,
}

/// Metadata tokens as the core sees them (§9.1), sharded across 64 hash
/// buckets matching the local token cache (§11.2). Every cached metadata
/// unit is covered by one key; an operation may read a unit only while
/// the node holds the key in `Ro` or `Xw`, and change it only in `Xw`.
/// Losing a key drops the units it covers from the cache; giving up `Xw`
/// first makes every change durable (the embedder syncs and checkpoints).
#[derive(Debug)]
pub(crate) struct Locks {
    pub enabled: bool,
    buckets: Vec<LocksBucket>,
    /// Internal commit folding (`mark_missed`, `fold_quota`, `miss_commit`)
    /// runs before a revoking key is given up and still uses `held`.
    pub folding: bool,
    /// The key the last operation stopped on.
    pub want: Option<(TokenKey, Mode)>,
}

impl Default for Locks {
    fn default() -> Self {
        let mut buckets = Vec::with_capacity(crate::tok::NUM_LOCAL_TOK_BUCKETS);
        for _ in 0..crate::tok::NUM_LOCAL_TOK_BUCKETS {
            buckets.push(LocksBucket::default());
        }
        Self {
            enabled: false,
            buckets,
            folding: false,
            want: None,
        }
    }
}

impl Locks {
    #[inline]
    fn bucket(&self, key: &TokenKey) -> Option<&LocksBucket> {
        self.buckets.get(crate::tok::local_tok_bucket(key))
    }

    #[inline]
    fn bucket_mut(&mut self, key: &TokenKey) -> Option<&mut LocksBucket> {
        self.buckets.get_mut(crate::tok::local_tok_bucket(key))
    }

    pub fn get_held(&self, key: &TokenKey) -> Option<Mode> {
        self.bucket(key).and_then(|b| b.held.get(key).copied())
    }

    pub fn contains_held(&self, key: &TokenKey) -> bool {
        self.bucket(key).is_some_and(|b| b.held.contains_key(key))
    }

    pub fn insert_held(&mut self, key: TokenKey, mode: Mode) {
        if let Some(b) = self.bucket_mut(&key) {
            b.held.insert(key, mode);
        }
    }

    pub fn remove_held(&mut self, key: &TokenKey) {
        if let Some(b) = self.bucket_mut(key) {
            b.held.remove(key);
        }
    }

    pub fn insert_revoking(&mut self, key: TokenKey) {
        if let Some(b) = self.bucket_mut(&key) {
            b.revoking.insert(key);
        }
    }

    pub fn remove_revoking(&mut self, key: &TokenKey) {
        if let Some(b) = self.bucket_mut(key) {
            b.revoking.remove(key);
        }
    }

    pub fn contains_revoking(&self, key: &TokenKey) -> bool {
        self.bucket(key).is_some_and(|b| b.revoking.contains(key))
    }

    pub fn clear(&mut self) {
        for b in &mut self.buckets {
            b.held.clear();
            b.revoking.clear();
        }
        self.want = None;
    }

    pub fn covers(&self, key: &TokenKey, mode: Mode) -> bool {
        self.covers_at(key, mode, self.folding)
    }

    pub fn covers_at(&self, key: &TokenKey, mode: Mode, folding: bool) -> bool {
        let Some(b) = self.bucket(key) else {
            return false;
        };
        (folding || !b.revoking.contains(key))
            && b.held
                .get(key)
                .is_some_and(|h| crate::tok::covers(*h, mode))
    }
}

/// Per-operation context: geometry, cache and the transaction being built.
pub(crate) struct Ctx<'a> {
    pub geo: &'a Geometry,
    pub cache: &'a mut Cache,
    pub alloc: &'a mut AllocState,
    pub locks: &'a mut Locks,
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
    cursor: alloc::Cursor,
    segs_len: usize,
    ifile_changed: bool,
    data_nospace: bool,
}

impl Ctx<'_> {
    #[inline(never)]
    pub(crate) fn savepoint(&self) -> Savepoint {
        Savepoint {
            tx: self.tx.clone(),
            cursor: self.alloc.cursor(),
            segs_len: self.alloc.segs_added.len(),
            ifile_changed: self.ifile_changed,
            data_nospace: self.alloc.data_nospace,
        }
    }

    #[inline(never)]
    pub(crate) fn rollback(&mut self, sp: Savepoint) {
        self.tx.rollback_to(*sp.tx, self.cache);
        self.alloc.restore(sp.cursor);
        while self.alloc.segs_added.len() > sp.segs_len {
            if let Some(k) = self.alloc.segs_added.pop() {
                self.alloc.segs.remove(&k);
            }
        }
        self.ifile_changed = sp.ifile_changed;
        self.alloc.data_nospace = sp.data_nospace;
    }

    /// Require `key` in `mode` (or stronger) for this operation; tag `loc`
    /// with it so losing the key drops the unit.
    pub fn lock(&mut self, key: Option<TokenKey>, mode: Mode, loc: Loc) -> Result<(), FsError> {
        let Some(key) = key else { return Ok(()) };
        if !self.locks.enabled {
            return Ok(());
        }
        let ok = self.locks.covers(&key, mode);
        if !ok {
            self.locks.want = Some((key, mode));
            return Err(FsError::NeedTok);
        }
        self.cache.tag(loc, key);
        Ok(())
    }

    /// Require `key` in `mode` without reading anything under it.
    pub fn need(&mut self, key: TokenKey, mode: Mode) -> Result<(), FsError> {
        if !self.locks.enabled {
            return Ok(());
        }
        if self.locks.covers(&key, mode) {
            return Ok(());
        }
        self.locks.want = Some((key, mode));
        Err(FsError::NeedTok)
    }

    /// Key of the inode record unit holding `ino`. Every record has one,
    /// even those that never change: a unit holds several records, and a
    /// unit read without its key would stay cached when another node
    /// changes a neighbour record.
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
        self.tx.read(self.cache, loc, len)
    }

    pub fn write(&mut self, loc: Loc, len: usize, kind: BlockType) -> Result<&mut [u8], FsError> {
        self.tx.write(self.cache, loc, len, kind as u16)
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
        if self.tx.has(loc) || self.cache.verified(self.tx.src(loc)) {
            return Ok(block::open_trusted(self.read(loc, bs)?, exp)?);
        }
        let b = self.read(loc, bs)?;
        let checked = (|| {
            let r = block::open(b, exp)?;
            // Contents checked once per read from disk, like the CRC.
            let pl = b.get(block::payload_range(bs)?).ok_or(FsError::Corrupt)?;
            match exp.block_type {
                BlockType::Dir => tess_format::dir::DirBlockRef::check(pl)?,
                BlockType::Alloc => tess_format::region::SegmentRef::check(pl)?,
                _ => {}
            }
            Ok::<_, FsError>(r)
        })();
        let src = self.tx.src(loc);
        match checked {
            Ok(r) => {
                self.cache.set_verified(src);
                if !self.cache.retry.is_empty() {
                    let down = &self.alloc.down;
                    self.cache.healed(src, bs, &|d| down.contains(&d));
                }
                Ok(r)
            }
            Err(e) => Err(self.bad_copy(src, bs, e)),
        }
    }

    /// The unit at `loc` failed its check with `e`: if it has another copy
    /// not tried yet, read that one (self-heal, §12.7; a copy may be
    /// garbage: a disk wiped, or replaced, before it was declared down)
    /// and return `Need`; else `e`.
    pub fn bad_copy(&mut self, loc: Loc, len: usize, e: FsError) -> FsError {
        if self.tx.has(loc) || e == FsError::Need {
            return e;
        }
        let down = &self.alloc.down;
        if self.cache.retry_copy(loc, len, |d| down.contains(&d)) {
            FsError::Need
        } else {
            e
        }
    }

    /// The cache unit of metadata block `p` (its first copy), with its
    /// other copies recorded for reads and writes (§12).
    pub fn unit(&mut self, p: &BlockPtr) -> Result<Loc, FsError> {
        let (loc, alt) = self.locs(p)?;
        let alt = self.readable(alt);
        self.cache.set_alts(loc, alt);
        Ok(loc)
    }

    /// `alt` without the copies this transaction is making (a metadata
    /// copy added by a repair, §12.7): they hold nothing until it applies
    /// and its copy I/O ran, so a read must not go there. The full copies
    /// are set at apply (`Tx::rebase`). A read queued by a transaction
    /// that then aborts (`Need`) used to keep them and could read garbage
    /// (EUCLEAN in `tess fs set-copies --meta` on the VMs).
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

    /// The cache unit at byte `at` of metadata block `p` (a subblock
    /// unit: inode records, shadow records), with its other copies.
    pub fn sub_unit(&mut self, p: &BlockPtr, at: u64) -> Result<Loc, FsError> {
        let (loc, alt) = self.locs(p)?;
        let l = Loc::new(loc.disk, loc.off + at);
        let alt = self.readable(alt.shifted(at));
        self.cache.set_alts(l, alt);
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

    /// The inode record of `ino` lives at byte `.1` of the subblock unit
    /// `.0`. Inode records are cached and journaled per subblock so every
    /// unit has a [`DiskAddr`].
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
                .or(self.cache.ifile_root)
                .unwrap_or(self.geo.ifile_root)
        } else if let Some(a) = self.cache.ifile.get(&lb).copied() {
            // Mapped under the token, which is still held.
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
                self.cache.ifile.insert(lb, a);
            }
            a
        };
        let byte = (ino % ipb) * isz;
        let sub = self.geo.sub_size();
        let (base, alt) = self.locs(&block)?;
        let at = byte / sub * sub;
        let loc = Loc::new(base.disk, base.off + at);
        // The record's subblock unit has the inode file block's copies
        // (not one this transaction is making).
        let alt = self.readable(alt.shifted(at));
        self.cache.set_alts(loc, alt);
        Ok((loc, (byte % sub) as usize))
    }

    /// The record of `ino` (as the snapshot being viewed sees it, §16.1).
    pub fn rec(&mut self, ino: u64) -> Result<&[u8], FsError> {
        // System files (the inode file, shadow files) are always live.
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
        if self.locks.enabled && ino >= sysino::FIRST_USER && !self.cache.contains(loc) {
            ops::prefetch_recs(self, ino)?;
        }
        self.read(loc, sub)?
            .get(off..off + isz)
            .ok_or(FsError::Corrupt)
    }

    /// Take `ino`'s record unit in XW before reading a record the
    /// operation is about to change: reading first would ask for RO, then
    /// for XW, two token round trips (and two revokes of another holder)
    /// where one does.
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
        // The newest snapshot keeps the record as it was (§16.1).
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

    /// The inode `ino`; `Stale` if it is not allocated.
    pub fn inode(&mut self, ino: u64) -> Result<DiskInode, FsError> {
        let rec = self.rec(ino)?;
        match inode::read_record(rec, ino) {
            Ok(Some(d)) if !d.is_free() => {
                if !self.cache.retry.is_empty() && self.view.is_none() {
                    let (loc, _) = self.inode_loc(ino)?;
                    let sub = self.geo.sub_size() as usize;
                    let down = &self.alloc.down;
                    self.cache.healed(loc, sub, &|d| down.contains(&d));
                }
                Ok(d)
            }
            Ok(_) => Err(FsError::Stale),
            // A record that fails its checksum: another copy of its
            // inode file block may hold it (self-heal, §12.7).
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

    /// Quota-relevant fields of `ino`'s current record (`nsub`, `[uid, gid, fileset]`),
    /// kept out of [`Self::put_inode`]'s frame so `DiskInode` is not live during quota accounting.
    #[inline(never)]
    fn old_inode_quota(&mut self, ino: u64) -> Result<Option<(u64, [u32; 3])>, FsError> {
        Ok(inode::read_record(self.rec(ino)?, ino)
            .ok()
            .flatten()
            .filter(|o| !o.is_free())
            .map(|o| (o.nsub, [o.uid, o.gid, o.fileset])))
    }

    /// Write the record of `ino`. For user inodes, quota usage follows
    /// the change (§16.3): allocated space (`nsub`), the inode itself, and
    /// both on a change of owner.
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
            self.cache.ifile.clear();
        }
        let d = self.inode(ino)?;
        let rec = self.rec_mut(ino)?;
        inode::set_tail_ptr(rec, d.xattr_len, i, p)?;
        inode::reseal_record(rec)?;
        Ok(())
    }

    /// Queue zeroing of data block or fragment `logical` of `ino` (pointer
    /// `p`, every fresh copy) before it is used.
    pub fn zero_data(&mut self, ino: u64, logical: u64, p: &BlockPtr) -> Result<(), FsError> {
        let (loc, alt) = self.locs(p)?;
        let len = u64::from(p.nsub) * self.geo.sub_size();
        self.tx.zero.push((loc, alt, len));
        self.tx.x().owners.push((loc, ino, logical));
        Ok(())
    }

    /// Copy `i` of data block `logical` of `ino`, at `at`, missed a write
    /// (its disk went down while the write was made): marked stale if
    /// another copy is fresh (§12.7). Nothing if the block moved since.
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
    /// Stale copies (they missed writes while their disk was down,
    /// §12.7) are left out: never read, and written only by the repair.
    pub fn locs(&self, p: &BlockPtr) -> Result<(Loc, Alts), FsError> {
        ptr_locs(self.geo, &fresh_copies(p))
    }

    /// Copies of `p` on disks that are down now: they will miss the
    /// writes about to be made (bit `i`: copy `i`).
    pub fn copies_on_down(&self, p: &BlockPtr) -> u16 {
        let mut m = 0;
        for (i, a) in p.replicas() {
            // A recovering disk takes writes (its repair runs meanwhile).
            if self.alloc.down.contains(&a.disk) && !self.alloc.recovering.contains(&a.disk) {
                m |= 1 << i;
            }
        }
        m
    }
}

/// `p` without its stale copies, with the first fresh one first. A
/// block whose copies are all stale keeps them (nothing better to read).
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

/// A single-replica pointer to a full block.
pub(crate) fn full_ptr(geo: &Geometry, a: DiskAddr) -> BlockPtr {
    copies_ptr(geo, &[a])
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
