//! Metadata block cache and transactions.
//!
//! The core never performs I/O. Every metadata *unit* (a whole metadata
//! block, or one inode record) is addressed by a [`Loc`] and read through
//! the [`Cache`]. A miss records the read and fails the operation with
//! [`FsError::Need`]; the embedder performs the queued reads, feeds the
//! bytes back with [`Cache::fill`] and re-runs the operation from the
//! start. Operations therefore never block and never run with
//! half-applied state: all changes go into a [`Tx`] overlay that is only
//! merged into the cache (as dirty units) when the operation succeeds.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

use alloc::vec;
use alloc::vec::Vec;
use tess_proto::types::TokenKey;

use super::FsError;

/// Units being read without the mount lock (§8.1, [`Cache::rd_begin`]).
#[derive(Debug, Default)]
struct RdState {
    /// How many reads of each unit are running, and when it last changed
    /// while they ran (`seq` time). A read that ends after a change of
    /// its unit is not installed: what it read may be older.
    units: BTreeMap<Loc, (u32, u64)>,
    /// Clock: every read start and every change counts one.
    seq: u64,
    /// When every running read last became stale (the cache dropped).
    all: u64,
}

/// Absolute location of a unit: disk index and byte offset on the NSD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Loc {
    pub disk: u32,
    pub off: u64,
}

impl Loc {
    /// No location (disk 0).
    pub const NONE: Self = Self { disk: 0, off: 0 };

    pub fn new(disk: u32, off: u64) -> Self {
        Self { disk, off }
    }

    pub fn is_none(&self) -> bool {
        self.disk == 0
    }
}

/// The other copies of a location (§12): up to two, [`Loc::NONE`] for
/// none. A block's copies are on disks of different failure groups, each
/// at its own offset; a unit inside a block has the same offset within
/// each copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Alts(pub [Loc; 2]);

impl Default for Loc {
    fn default() -> Self {
        Self::NONE
    }
}

impl Alts {
    pub const NONE: Self = Self([Loc::NONE; 2]);

    pub fn is_none(&self) -> bool {
        self.0.iter().all(Loc::is_none)
    }

    /// The copies that exist.
    pub fn iter(&self) -> impl Iterator<Item = &Loc> {
        self.0.iter().filter(|l| !l.is_none())
    }

    /// The same copies `delta` bytes further on.
    pub fn shifted(&self, delta: u64) -> Self {
        let mut a = *self;
        for l in a.0.iter_mut().filter(|l| !l.is_none()) {
            l.off += delta;
        }
        a
    }
}

#[derive(Debug)]
struct Unit {
    data: Vec<u8>,
    dirty: bool,
    /// A metadata block whose CRC was checked since it was read (or that
    /// was written here): later opens skip the CRC.
    verified: bool,
    /// Block type for journal images (`BlockType as u16`).
    kind: u16,
    /// A metadata block changed since its CRC was computed: sealed by
    /// [`Cache::seal_dirty`] before it is written (a block changed by many
    /// operations between two commits is checksummed once, not per
    /// operation).
    unsealed: bool,
}

/// A metadata block read or written (tracing, `Cache::trace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaEvent {
    pub what: MetaOp,
    pub loc: Loc,
    pub block_type: u16,
    pub owner: u64,
    pub logical: u64,
    /// Version read, or written over (`Write`).
    pub base: u64,
    /// Version written; for `StaleRead` the newest this node saw.
    pub lsn: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MetaOp {
    Read = 1,
    Write = 2,
    /// A read returned an older version than this node saw before.
    StaleRead = 3,
    /// Journal replay wrote this version.
    Replay = 4,
    /// A metadata token changed: `block_type` its kind (3 inode record,
    /// 4 inode object, 1 the barrier), `owner` its inode, `logical` the
    /// mode now held and `base` the one held before (`Mode`: 0 none, 1
    /// RO, 2 XW).
    Token = 5,
    /// A clean (or uncached) unit was modified: `base` the version it had.
    Dirty = 6,
}

/// A dirty unit handed to the journal writer.
pub struct Dirty<'a> {
    pub loc: Loc,
    /// Its other copies (a metadata block with copies, §12).
    pub alt: Alts,
    pub kind: u16,
    pub data: &'a [u8],
}

/// A change of this node's quota usage not yet in its ledger record
/// (§16.3): ledger block `lb` at `addr`, record `i`.
#[derive(Clone, Copy, Debug)]
pub struct QDelta {
    pub lb: u64,
    pub addr: tess_format::addr::BlockPtr,
    pub i: usize,
    pub bytes: i64,
    pub inodes: i64,
}

/// Spare unit buffers kept by a [`Cache`].
const SPARE_BUFS: usize = 32;
/// Smaller buffers are not worth keeping.
const SPARE_MIN: usize = 512;

pub struct Cache {
    /// Inode file block → disk address, as mapped while this node held
    /// the inode file's token (`InodeObj { ino: INODE_FILE }`); every
    /// inode lookup walked the inode file's block map (a fifth of a
    /// create's CPU time). Forgotten when that token goes, when the cache
    /// is dropped, and when this node changes an inode file pointer.
    pub ifile: BTreeMap<u64, tess_format::addr::BlockPtr>,
    /// Block 0 of the inode file with copies added or freed by a metadata
    /// repair, until the descriptor names them (`Fs::desc_names_changed`).
    pub ifile_root: Option<tess_format::addr::BlockPtr>,
    /// Buffers of dropped units, reused for transaction copies: a fresh
    /// 64 KiB allocation is zeroed pages from the kernel (a sixth of a
    /// create's CPU time went to allocating them).
    spare: Vec<Vec<u8>>,
    /// Quota usage changes of applied operations, by `(kind, id)`, not
    /// yet in this node's ledger records: an operation changing a ledger
    /// record copied its whole block (three per create). Folded into the
    /// ledgers by `Fs::sync` in the commit that carries the operations,
    /// so a crash keeps both or neither. Part of the dirty state.
    pub qpending: BTreeMap<(u8, u32), QDelta>,
    units: BTreeMap<Loc, Unit>,
    /// The other copies of units of metadata blocks with copies (§12),
    /// set whenever the block is reached through its pointer: reads may
    /// go to any copy, writes go to every copy. Empty without metadata
    /// copies.
    alts: BTreeMap<Loc, Alts>,
    /// Units read again copy by copy after one failed its check (§12.7,
    /// self-heal): the copies, and how many were tried. The read of a
    /// unit here goes to copy `tried - 1` (0: `loc` itself) alone.
    pub retry: BTreeMap<Loc, (u8, Alts)>,
    /// Copies found bad and rewritten from the good one read after them
    /// (§12.3 self-heal): queued by the embedder after the operation.
    pub heal: Vec<(Loc, Vec<u8>)>,
    /// Reads requested by failed operations: loc → length.
    wanted: BTreeMap<Loc, u32>,
    /// Reads running without the mount lock ([`Cache::rd_begin`]).
    /// Boxed: the cache is part of `Fs`, built on the kernel stack.
    rd: alloc::boxed::Box<RdState>,
    /// Version clock of metadata blocks (`BlockHeader::lsn`, §7.9): the
    /// highest version read or written here. A commit stamps every block
    /// it changes with one more, so versions only grow, across nodes too
    /// (a block is read before it is changed: a Lamport clock).
    pub vclock: u64,
    /// Debugging (`Fs::set_trace`): metadata block reads and writes are
    /// recorded in `events` for the embedder to log, and a read of an
    /// older version than this node saw of the same block is reported.
    pub trace: bool,
    pub events: Vec<MetaEvent>,
    seen: BTreeMap<Loc, (tess_format::block::Peek, u64)>,
    /// Clean units in load order, for eviction.
    fifo: VecDeque<Loc>,
    /// Units of a commit whose home writes are still running
    /// ([`super::ops::Fs::sync_begin`]): clean, but kept like dirty ones
    /// (evicted or dropped, they would be read back older from home).
    pinned: BTreeSet<Loc>,
    /// Locations of dirty units currently in [`Self::units`], so commits and
    /// revoke checks scan `O(N_dirty)` instead of all cached units.
    dirty_locs: BTreeSet<Loc>,
    bytes: usize,
    dirty_bytes: usize,
    cap: usize,
    /// Token covering each unit read under one (§9.1), and the reverse.
    loc_key: BTreeMap<Loc, TokenKey>,
    tags: BTreeMap<TokenKey, BTreeSet<Loc>>,
}

impl Cache {
    pub fn new(cap: usize) -> Self {
        Self {
            ifile: BTreeMap::new(),
            spare: Vec::new(),
            qpending: BTreeMap::new(),
            loc_key: BTreeMap::new(),
            tags: BTreeMap::new(),
            ifile_root: None,
            units: BTreeMap::new(),
            alts: BTreeMap::new(),
            retry: BTreeMap::new(),
            heal: Vec::new(),
            vclock: 0,
            trace: false,
            events: Vec::new(),
            seen: BTreeMap::new(),
            wanted: BTreeMap::new(),
            rd: alloc::boxed::Box::default(),
            fifo: VecDeque::new(),
            pinned: BTreeSet::new(),
            dirty_locs: BTreeSet::new(),
            bytes: 0,
            dirty_bytes: 0,
            cap,
        }
    }

    /// The cached bytes of `loc`, or queue a read of `len` bytes.
    pub fn get(&mut self, loc: Loc, len: usize) -> Result<&[u8], FsError> {
        if !self.units.contains_key(&loc) {
            self.want(loc, len)?;
            return Err(FsError::Need);
        }
        match self.units.get(&loc) {
            Some(u) if u.data.len() == len => Ok(&u.data),
            _ => Err(FsError::Corrupt),
        }
    }

    /// The unit at `loc` has other copies `alt` (or none).
    pub fn set_alts(&mut self, loc: Loc, alt: Alts) {
        if alt.is_none() {
            if !self.alts.is_empty() {
                self.alts.remove(&loc);
            }
        } else {
            self.alts.insert(loc, alt);
        }
    }

    /// The other copies of the unit at `loc`.
    /// The block at `first` (`len` bytes) has the other copies `alt` now:
    /// every cached unit inside it (inode records, shadow records) takes
    /// them, so its writes go to the new copies too.
    pub fn rebase_alts(&mut self, first: Loc, len: u64, alt: Alts) {
        let end = Loc::new(first.disk, first.off + len);
        let keys: Vec<Loc> = self
            .units
            .range(first..end)
            .map(|(k, _)| *k)
            .chain(self.alts.range(first..end).map(|(k, _)| *k))
            .collect();
        for k in keys {
            self.set_alts(k, alt.shifted(k.off - first.off));
        }
        self.set_alts(first, alt);
    }

    pub fn alts_of(&self, loc: Loc) -> Alts {
        if self.alts.is_empty() {
            return Alts::NONE;
        }
        self.alts.get(&loc).copied().unwrap_or(Alts::NONE)
    }

    /// Record that `loc` is covered by token `key`.
    pub fn tag(&mut self, loc: Loc, key: TokenKey) {
        if let Some(old) = self.loc_key.insert(loc, key) {
            if old == key {
                return;
            }
            self.untag_key(old, loc);
        }
        self.tags.entry(key).or_default().insert(loc);
    }

    fn untag_key(&mut self, key: TokenKey, loc: Loc) {
        if let Some(set) = self.tags.get_mut(&key) {
            set.remove(&loc);
            if set.is_empty() {
                self.tags.remove(&key);
            }
        }
    }

    fn untag(&mut self, loc: Loc) {
        if let Some(k) = self.loc_key.remove(&loc) {
            self.untag_key(k, loc);
        }
    }

    /// The token `key` was lost: drop the units it covers. `Inval` (and
    /// nothing dropped) if one of them is dirty: changes must be made
    /// durable before a token is given up.
    pub fn drop_key(&mut self, key: &TokenKey) -> Result<(), FsError> {
        if *key
            == (TokenKey::InodeObj {
                ino: crate::fs::geo::sysino::INODE_FILE,
            })
        {
            self.ifile.clear();
        }
        let Some(locs) = self.tags.get(key) else {
            return Ok(());
        };
        if locs
            .iter()
            .any(|l| self.pinned.contains(l) || self.units.get(l).is_some_and(|u| u.dirty))
        {
            return Err(FsError::Inval);
        }
        let locs = self.tags.remove(key).unwrap_or_default();
        for l in locs {
            // Tagged before it is read: it may be read right now, and
            // another node may change it once the key is gone.
            self.rd_changed(l);
            self.loc_key.remove(&l);
            if let Some(u) = self.units.remove(&l) {
                self.bytes -= u.data.len();
                self.recycle(u.data);
            }
        }
        Ok(())
    }

    /// The token covering unit `loc`, if it was read under one.
    pub fn key_of(&self, loc: Loc) -> Option<TokenKey> {
        self.loc_key.get(&loc).copied()
    }

    /// Whether giving up `key` must commit first: a unit it covers is
    /// dirty or pinned (its commit's I/O runs on), a dirty unit has no
    /// token (it may be one of them), or quota usage waits to be folded.
    pub fn key_unsettled(&self, key: &TokenKey) -> bool {
        self.any_unsettled() || self.key_busy(key)
    }

    /// The part of [`Cache::key_unsettled`] no key changes: quota usage
    /// waits to be folded, or a dirty unit has no token. The latter walks
    /// every unit; one asking about many keys asks this once.
    pub fn any_unsettled(&self) -> bool {
        !self.qpending.is_empty() || self.any_dirty_untagged()
    }

    /// A dirty unit no token covers.
    pub fn any_dirty_untagged(&self) -> bool {
        self.dirty_bytes > 0
            && self
                .dirty_locs
                .iter()
                .any(|l| !self.loc_key.contains_key(l))
    }

    /// The part of [`Cache::key_unsettled`] about `key` itself: a unit it
    /// covers is dirty or pinned.
    pub fn key_busy(&self, key: &TokenKey) -> bool {
        self.tags.get(key).is_some_and(|locs| {
            locs.iter()
                .any(|l| self.pinned.contains(l) || self.units.get(l).is_some_and(|u| u.dirty))
        })
    }

    pub fn contains(&self, loc: Loc) -> bool {
        self.units.contains_key(&loc)
    }

    /// The block at `old` (`len` bytes) is found at `new` from now on (its
    /// first copy changed: the copy at `old` left it, §18.2): every cached
    /// unit inside it moves there, with its state and token.
    pub fn rekey(&mut self, old: Loc, new: Loc, len: u64) {
        let end = Loc::new(old.disk, old.off + len);
        self.rd_changed_range(old, len);
        self.rd_changed_range(new, len);
        let moved = |l: Loc| Loc::new(new.disk, new.off + (l.off - old.off));
        let keys: Vec<Loc> = self.units.range(old..end).map(|(k, _)| *k).collect();
        for k in keys {
            if let Some(u) = self.units.remove(&k)
                && let Some(x) = self.units.insert(moved(k), u)
            {
                self.bytes -= x.data.len();
            }
            if let Some(t) = self.loc_key.get(&k).copied() {
                self.untag(k);
                self.tag(moved(k), t);
            }
            for f in self.fifo.iter_mut().filter(|f| **f == k) {
                *f = moved(k);
            }
            if self.pinned.remove(&k) {
                self.pinned.insert(moved(k));
            }
            if self.dirty_locs.remove(&k) {
                self.dirty_locs.insert(moved(k));
            }
        }
        let alts: Vec<Loc> = self.alts.range(old..end).map(|(k, _)| *k).collect();
        for k in alts {
            self.alts.remove(&k);
        }
        let wanted: Vec<Loc> = self.wanted.range(old..end).map(|(k, _)| *k).collect();
        for k in wanted {
            self.wanted.remove(&k);
        }
    }

    /// Whether the cached block at `loc` passed its CRC check.
    pub fn verified(&self, loc: Loc) -> bool {
        self.units.get(&loc).is_some_and(|u| u.verified)
    }

    pub fn set_verified(&mut self, loc: Loc) {
        if let Some(u) = self.units.get_mut(&loc) {
            u.verified = true;
        }
    }

    /// Queue a read without failing (prefetch).
    pub fn want(&mut self, loc: Loc, len: usize) -> Result<(), FsError> {
        let len = u32::try_from(len).map_err(|_| FsError::Inval)?;
        if !self.units.contains_key(&loc) {
            self.wanted.insert(loc, len);
        }
        Ok(())
    }

    /// Bytes of reads asked for and not queued yet.
    pub fn wanted_bytes(&self) -> usize {
        self.wanted.values().map(|l| *l as usize).sum()
    }

    /// The cache's capacity in bytes.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Reads to perform, in disk order.
    pub fn take_wanted(&mut self) -> BTreeMap<Loc, u32> {
        core::mem::take(&mut self.wanted)
    }

    /// Reads of units `locs` start without the mount lock (§8.1): until
    /// [`Cache::rd_end`], a change of one of them (written here, dropped
    /// with its token, freed, moved, or the cache dropped) makes what was
    /// read of it stale. Returns the read's start time.
    pub fn rd_begin(&mut self, locs: &[Loc]) -> u64 {
        self.rd.seq += 1;
        for l in locs {
            self.rd.units.entry(*l).or_insert((0, 0)).0 += 1;
        }
        self.rd.seq
    }

    /// A read of `loc` begun at `start` ended: whether what it read is
    /// still current (nothing changed `loc` since it began).
    pub fn rd_end(&mut self, loc: Loc, start: u64) -> bool {
        let Some(e) = self.rd.units.get_mut(&loc) else {
            return false;
        };
        let current = e.1 < start && self.rd.all < start;
        e.0 -= 1;
        if e.0 == 0 {
            self.rd.units.remove(&loc);
        }
        current
    }

    /// Units being read without the mount lock.
    pub fn rd_running(&self) -> usize {
        self.rd.units.len()
    }

    fn rd_changed(&mut self, loc: Loc) {
        if let Some(e) = self.rd.units.get_mut(&loc) {
            self.rd.seq += 1;
            e.1 = self.rd.seq;
        }
    }

    fn rd_changed_range(&mut self, at: Loc, len: u64) {
        if self.rd.units.is_empty() {
            return;
        }
        self.rd.seq += 1;
        let t = self.rd.seq;
        for (_, e) in self
            .rd
            .units
            .range_mut(at..Loc::new(at.disk, at.off.saturating_add(len)))
        {
            e.1 = t;
        }
    }

    fn rd_changed_all(&mut self) {
        if !self.rd.units.is_empty() {
            self.rd.seq += 1;
            self.rd.all = self.rd.seq;
        }
    }

    /// Install bytes read from disk. Ignored if the unit is already cached
    /// (a dirty copy is newer than the disk).
    pub fn fill(&mut self, loc: Loc, data: Vec<u8>) {
        if self.units.contains_key(&loc) {
            return;
        }
        if let Some(p) = tess_format::block::peek(&data) {
            self.vclock = self.vclock.max(p.lsn);
            if self.trace {
                self.note(MetaOp::Read, loc, &p, p.lsn, p.lsn);
            }
        }
        self.bytes += data.len();
        self.units.insert(
            loc,
            Unit {
                data,
                dirty: false,
                verified: false,
                kind: 0,
                unsealed: false,
            },
        );
        self.fifo.push_back(loc);
        self.evict();
    }

    fn evict(&mut self) {
        while self.bytes > self.cap {
            let Some(loc) = self.fifo.pop_front() else {
                return;
            };
            if self.units.get(&loc).is_some_and(|u| !u.dirty)
                && !self.pinned.contains(&loc)
                && let Some(u) = self.units.remove(&loc)
            {
                self.bytes -= u.data.len();
                self.recycle(u.data);
                self.untag(loc);
                if !self.alts.is_empty() {
                    self.alts.remove(&loc);
                }
            }
        }
    }

    /// Store a modified unit as dirty.
    fn put_dirty(&mut self, loc: Loc, data: Vec<u8>, kind: u16, unsealed: bool) {
        self.rd_changed(loc);
        let len = data.len();
        let was = self.units.get(&loc).is_some_and(|u| u.dirty && u.unsealed);
        if self.trace && !self.units.get(&loc).is_some_and(|u| u.dirty) {
            let base = self
                .units
                .get(&loc)
                .and_then(|u| tess_format::block::peek(&u.data))
                .map_or(0, |p| p.lsn);
            if let Some(p) = tess_format::block::peek(&data) {
                self.push_event(MetaEvent {
                    what: MetaOp::Dirty,
                    loc,
                    block_type: p.block_type,
                    owner: p.owner_ino,
                    logical: p.logical,
                    base,
                    lsn: 0,
                });
            }
        }
        let old = self.units.insert(
            loc,
            Unit {
                data,
                dirty: true,
                verified: true,
                kind,
                unsealed: unsealed || was,
            },
        );
        if let Some(u) = old {
            self.bytes -= u.data.len();
            if u.dirty {
                self.dirty_bytes -= u.data.len();
            }
            self.recycle(u.data);
        }
        self.bytes += len;
        self.dirty_bytes += len;
        self.dirty_locs.insert(loc);
    }

    /// Keep a dropped unit's buffer for [`Cache::copy_of`]. When the
    /// spares are full the smallest one gives way to a larger buffer: a
    /// fresh block-sized buffer is a large page allocation, zeroed.
    fn recycle(&mut self, v: Vec<u8>) {
        if v.capacity() < SPARE_MIN {
            return;
        }
        if self.spare.len() < SPARE_BUFS {
            self.spare.push(v);
            return;
        }
        let small = self
            .spare
            .iter()
            .enumerate()
            .min_by_key(|(_, b)| b.capacity())
            .map(|(i, b)| (i, b.capacity()));
        if let Some((i, cap)) = small
            && cap < v.capacity()
            && let Some(slot) = self.spare.get_mut(i)
        {
            *slot = v;
        }
    }

    /// A copy of the cached unit at `loc` (`len` bytes), in a reused
    /// buffer when there is one that fits: the smallest of at least `len`
    /// bytes and at most twice that. (A small unit taking a block-sized
    /// spare would keep it in the cache while its own small buffer, too
    /// small to keep, is dropped: every block-sized copy would then be a
    /// fresh allocation.)
    pub fn copy_of(&mut self, loc: Loc, len: usize) -> Result<Vec<u8>, FsError> {
        let i = self
            .spare
            .iter()
            .enumerate()
            .filter(|(_, v)| v.capacity() >= len && v.capacity() / 2 <= len)
            .min_by_key(|(_, v)| v.capacity())
            .map(|(i, _)| i);
        let mut v = match i {
            Some(i) => self.spare.swap_remove(i),
            None => Vec::new(),
        };
        v.clear();
        match self.get(loc, len) {
            Ok(src) => {
                v.extend_from_slice(src);
                Ok(v)
            }
            Err(e) => {
                self.recycle(v);
                Err(e)
            }
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn dirty_bytes(&self) -> usize {
        self.dirty_bytes
    }

    pub fn set_cap(&mut self, cap: usize) {
        self.cap = cap;
        self.evict();
    }

    pub fn dirty(&self) -> impl Iterator<Item = Dirty<'_>> {
        self.dirty_locs.iter().filter_map(|l| {
            let u = self.units.get(l)?;
            u.dirty.then(|| Dirty {
                loc: *l,
                alt: self.alts_of(*l),
                kind: u.kind,
                data: &u.data,
            })
        })
    }

    /// Compute the CRC of every dirty metadata block changed since it was
    /// last sealed; before the dirty units are written (journal commit).
    pub fn seal_dirty(&mut self) {
        // One version for the whole commit, above every version seen.
        let v = self.vclock + 1;
        let mut stamped = false;
        let mut ev = Vec::new();
        for &l in &self.dirty_locs {
            if let Some(u) = self.units.get_mut(&l)
                && u.dirty
                && u.unsealed
            {
                let p = tess_format::block::peek(&u.data);
                // Only fails for a unit too short to be a block, which
                // `put_header` already refused.
                if p.is_some() && tess_format::block::set_lsn(&mut u.data, v).is_ok() {
                    stamped = true;
                }
                let _ = tess_format::block::reseal(&mut u.data);
                u.unsealed = false;
                if let (true, Some(p)) = (self.trace, p) {
                    ev.push((l, p));
                }
            }
        }
        if stamped {
            self.vclock = v;
        }
        for (l, p) in ev {
            self.note(MetaOp::Write, l, &p, p.lsn, v);
        }
    }

    /// Turn tracing on or off (off forgets what was seen).
    pub fn set_trace(&mut self, on: bool) {
        self.trace = on;
        if !on {
            self.events.clear();
            self.seen.clear();
        }
    }

    /// Record a traced event; reads of an older version than seen before
    /// are reported as `StaleRead`.
    pub fn note(
        &mut self,
        what: MetaOp,
        loc: Loc,
        p: &tess_format::block::Peek,
        base: u64,
        lsn: u64,
    ) {
        let mut what = what;
        let mut lsn = lsn;
        match self.seen.get(&loc) {
            Some((q, newest)) if q.same_block(p) && what == MetaOp::Read && *newest > p.lsn => {
                what = MetaOp::StaleRead;
                lsn = *newest;
            }
            _ => {}
        }
        let newest = match self.seen.get(&loc) {
            Some((q, n)) if q.same_block(p) => (*n).max(lsn),
            _ => lsn,
        };
        if self.seen.len() >= 1 << 20 {
            self.seen.clear();
        }
        self.seen.insert(loc, (*p, newest));
        self.push_event(MetaEvent {
            what,
            loc,
            block_type: p.block_type,
            owner: p.owner_ino,
            logical: p.logical,
            base,
            lsn,
        });
    }

    /// Queue a traced event (dropped past 64k events not taken).
    pub fn push_event(&mut self, e: MetaEvent) {
        if self.events.len() < 1 << 16 {
            self.events.push(e);
        }
    }

    /// After the dirty units reached their home locations.
    pub fn mark_all_clean(&mut self) {
        for l in core::mem::take(&mut self.dirty_locs) {
            if let Some(u) = self.units.get_mut(&l)
                && u.dirty
            {
                u.dirty = false;
                self.fifo.push_back(l);
            }
        }
        self.dirty_bytes = 0;
        self.evict();
    }

    /// [`Cache::mark_all_clean`] for a commit whose home writes run on:
    /// the units are pinned until [`Cache::unpin`].
    pub fn mark_all_clean_pinned(&mut self) {
        for l in core::mem::take(&mut self.dirty_locs) {
            if let Some(u) = self.units.get_mut(&l)
                && u.dirty
            {
                u.dirty = false;
                self.pinned.insert(l);
            }
        }
        self.dirty_bytes = 0;
    }

    /// The pinned units are home: evictable again.
    pub fn unpin(&mut self) {
        for l in core::mem::take(&mut self.pinned) {
            if self.units.get(&l).is_some_and(|u| !u.dirty) {
                self.fifo.push_back(l);
            }
        }
        self.evict();
    }

    /// Drop a clean unit (e.g. journal pages after the mount scan).
    /// Remove the clean unit at `loc` and return its bytes (a reader that
    /// keeps them itself: they are not evicted under it).
    pub fn take(&mut self, loc: Loc) -> Option<Vec<u8>> {
        self.rd_changed(loc);
        if !self.units.get(&loc).is_some_and(|u| !u.dirty) || self.pinned.contains(&loc) {
            return None;
        }
        let u = self.units.remove(&loc)?;
        self.bytes -= u.data.len();
        self.untag(loc);
        if !self.alts.is_empty() {
            self.alts.remove(&loc);
        }
        Some(u.data)
    }

    pub fn forget(&mut self, loc: Loc) {
        self.rd_changed(loc);
        if self.units.get(&loc).is_some_and(|u| !u.dirty)
            && !self.pinned.contains(&loc)
            && let Some(u) = self.units.remove(&loc)
        {
            self.bytes -= u.data.len();
            self.untag(loc);
        }
    }

    /// Drop clean units inside `[off, off + len)` of `disk` (a freed block
    /// that may be reused with a different unit layout).
    /// The unit at `loc` (`len` bytes) failed its check (a copy holds
    /// garbage: wiped, or a write it missed): read it again from its next
    /// copy not in `skip` (disks that are down). False when every copy
    /// was tried (it is corrupt).
    pub fn retry_copy(&mut self, loc: Loc, len: usize, skip: impl Fn(u32) -> bool) -> bool {
        let (mut tried, alt) = self
            .retry
            .get(&loc)
            .copied()
            .unwrap_or((0, self.alts_of(loc)));
        if alt.is_none() {
            return false;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        loop {
            tried += 1;
            let Some(c) = copies.get(usize::from(tried) - 1) else {
                self.retry.remove(&loc);
                return false;
            };
            if !skip(c.disk) {
                break;
            }
        }
        self.retry.insert(loc, (tried, alt));
        self.forget(loc);
        let _ = self.want(loc, len);
        true
    }

    /// The cached units (their data and block type) starting in
    /// `[at, at + len)`, themselves or one of their copies: what one write
    /// of that range held, to name the owners of a metadata write that
    /// missed a copy there.
    pub fn units_with_copy_in(&self, at: Loc, len: u64) -> Vec<(&[u8], u16)> {
        let end = Loc::new(at.disk, at.off + len);
        let mut out: Vec<(&[u8], u16)> = self
            .units
            .range(at..end)
            .map(|(_, u)| (u.data.as_slice(), u.kind))
            .collect();
        if out.is_empty() {
            let inside = |l: &Loc| l.disk == at.disk && l.off >= at.off && l.off < end.off;
            out = self
                .alts
                .iter()
                .filter(|(_, a)| a.iter().any(inside))
                .filter_map(|(loc, _)| self.units.get(loc))
                .map(|u| (u.data.as_slice(), u.kind))
                .collect();
        }
        out
    }

    /// The unit at `loc` (`len` bytes) passed its check after copies
    /// before it failed theirs ([`Cache::retry_copy`]): those copies, on
    /// disks not in `skip`, are rewritten with it (§12.3).
    #[inline(never)]
    pub fn healed(&mut self, loc: Loc, len: usize, skip: &dyn Fn(u32) -> bool) {
        let Some((tried, alt)) = self.retry.remove(&loc) else {
            return;
        };
        let Some(good) = self.units.get(&loc).map(|u| u.data.clone()) else {
            return;
        };
        if good.len() != len {
            return;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        for c in copies.iter().take(usize::from(tried).saturating_sub(1)) {
            if !skip(c.disk) {
                self.heal.push((*c, good.clone()));
            }
        }
    }

    /// The copy the next read of `loc` goes to, if it is being read copy
    /// by copy ([`Cache::retry_copy`]).
    pub fn retry_source(&self, loc: Loc) -> Option<Loc> {
        let (tried, alt) = self.retry.get(&loc)?;
        core::iter::once(loc)
            .chain(alt.iter().copied())
            .nth(usize::from(*tried).checked_sub(1)?)
    }

    pub fn forget_range(&mut self, disk: u32, off: u64, len: u64) {
        self.rd_changed_range(Loc::new(disk, off), len);
        let keys: Vec<Loc> = self
            .units
            .range(Loc::new(disk, off)..Loc::new(disk, off + len))
            .filter(|(_, u)| !u.dirty)
            .map(|(l, _)| *l)
            .collect();
        for l in keys {
            self.forget(l);
        }
    }

    /// Drop every clean unit; dirty ones are kept.
    /// Forget everything, dirty units too (forced shutdown: they are lost,
    /// journal replay restores the last commit).
    pub fn drop_all(&mut self) {
        self.rd_changed_all();
        self.ifile.clear();
        self.qpending.clear();
        self.units.clear();
        self.alts.clear();
        self.bytes = 0;
        self.dirty_bytes = 0;
        self.fifo.clear();
        self.wanted.clear();
        self.pinned.clear();
        self.dirty_locs.clear();
    }

    pub fn drop_clean(&mut self) {
        self.rd_changed_all();
        self.ifile.clear();
        let mut bytes = 0;
        let pinned = &self.pinned;
        self.units.retain(|l, u| {
            let keep = u.dirty || pinned.contains(l);
            if keep {
                bytes += u.data.len();
            }
            keep
        });
        self.bytes = bytes;
        self.fifo.clear();
        self.wanted.clear();
        let units = &self.units;
        self.alts.retain(|l, _| units.contains_key(l));
        // Rebuild the key index from the surviving (dirty) units; plain
        // loops keep the monomorphized names short enough for objtool.
        let old = core::mem::take(&mut self.loc_key);
        self.tags.clear();
        for (l, k) in old {
            if self.units.contains_key(&l) {
                self.loc_key.insert(l, k);
                self.tags.entry(k).or_default().insert(l);
            }
        }
    }
}

/// A data copy of a transaction: `len` bytes from `from` (or one of its
/// copies) to `to` and its copies.
#[derive(Debug, Clone, Copy)]
pub struct Copy {
    pub from: Loc,
    pub from_alt: Alts,
    pub to: Loc,
    pub alt: Alts,
    pub len: u64,
}

/// A subblock range freed by a transaction on `(disk, block)`: `mask` marks the
/// freed subblocks (`u32::MAX` for a whole block), and `whole` is true when
/// freeing those bits transitioned the physical block to completely free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreedSpan {
    pub disk: u32,
    pub block: u64,
    pub mask: u32,
    pub whole: bool,
}

/// Side effects of a committed transaction.
pub struct Effects {
    pub zero: Vec<(Loc, Alts, u64)>,
    pub copy: Vec<Copy>,
    pub data: Vec<(Loc, Alts, Vec<u8>)>,
    pub freed: Vec<FreedSpan>,
    pub allocated: u64,
    pub allocated_disks: Vec<u32>,
    pub owners: Vec<(Loc, u64, u64)>,
    pub short: Vec<u64>,
    /// Free full blocks of the alloc map segments changed `((disk, seg),
    /// free)`, used inodes of the inode regions changed, inodes allocated
    /// minus freed (§10.7).
    pub seg_free: Vec<((u32, u32), u32)>,
    pub ino_used: Vec<(u32, u32)>,
    pub ino_delta: i64,
}

/// Changes made by one operation, merged into the cache on success.
#[derive(Clone, Default)]
pub struct Tx {
    w: BTreeMap<Loc, (Vec<u8>, u16)>,
    /// Metadata blocks of `w` whose CRC is computed in [`Tx::apply`].
    unsealed: BTreeSet<Loc>,
    /// Ranges to zero on disk before the next data or metadata write
    /// (newly allocated blocks that are not written as a whole unit).
    /// At every copy of the block (`Alts`, §12).
    pub zero: Vec<(Loc, Alts, u64)>,
    /// Data copies (copy-on-write of a block shared with a snapshot,
    /// §16.1), done before the caller writes into the target.
    pub copy: Vec<Copy>,
    /// Data written outside the journal before the transaction commits
    /// (ordered data, e.g. long symlink targets), after the zeroing.
    pub data: Vec<(Loc, Alts, Vec<u8>)>,
    /// Subblock spans freed by this transaction.
    pub freed: Vec<FreedSpan>,
    /// Blocks allocated by this transaction.
    pub allocated: u64,
    /// Quota usage changes, merged into [`Cache::qpending`] on apply.
    pub qdelta: Vec<((u8, u32), QDelta)>,
    /// Rarely used parts, boxed: the transaction lives on the stack of
    /// every operation (kernel frame limit).
    x: Option<alloc::boxed::Box<TxExtra>>,
}

/// The rarely used parts of a [`Tx`].
#[derive(Clone, Default)]
pub struct TxExtra {
    /// Metadata blocks moved by this transaction (`old`, `new`, length):
    /// their units are read from `old` until [`Tx::apply`] moves them in
    /// the cache (`Cache::rekey`), so an aborted transaction leaves the
    /// cache as it was.
    moves: Vec<(Loc, Loc, u64)>,
    /// Other copies of blocks whose copies this transaction changed, set
    /// in the cache at apply (`Cache::rebase_alts`).
    pub rebase: Vec<(Loc, u64, Alts)>,
    /// Block 0 of the inode file, if this transaction moved it or changed
    /// its copies (until the descriptor names it).
    pub ifile_root: Option<tess_format::addr::BlockPtr>,
    /// The file data block `(ino, logical)` of a `zero` or `copy` write,
    /// by its first location: a copy the write misses (its disk went down
    /// meanwhile) is marked stale (`Fs::missed`, §12.7).
    pub owners: Vec<(Loc, u64, u64)>,
    /// Inodes given data blocks with fewer copies than asked, or whose
    /// copies on down disks went stale (§12.4): on the missed-update list
    /// of every down disk.
    pub short: Vec<u64>,
    /// See [`Effects::seg_free`].
    pub seg_free: Vec<((u32, u32), u32)>,
    pub ino_used: Vec<(u32, u32)>,
    pub ino_delta: i64,
    pub allocated_disks: Vec<u32>,
}

impl Tx {
    /// The rarely used parts, made on first use.
    pub fn x(&mut self) -> &mut TxExtra {
        self.x.get_or_insert_with(Default::default)
    }

    /// Block 0 of the inode file as this transaction left it.
    pub fn ifile_root(&self) -> Option<tess_format::addr::BlockPtr> {
        self.x.as_ref().and_then(|x| x.ifile_root)
    }

    /// Count blocks allocated by this transaction on disks matching `f`.
    pub fn allocated_on_disks(&self, mut f: impl FnMut(u32) -> bool) -> u64 {
        self.x.as_ref().map_or(0, |x| {
            x.allocated_disks.iter().filter(|&&d| f(d)).count() as u64
        })
    }

    /// Where the unit at `loc` is read from: a block this transaction
    /// moved is still cached (or on disk) at its old place.
    pub fn src(&self, loc: Loc) -> Loc {
        let Some(x) = self.x.as_ref() else {
            return loc;
        };
        for (old, new, len) in &x.moves {
            if loc.disk == new.disk && loc.off >= new.off && loc.off < new.off + len {
                return Loc::new(old.disk, old.off + (loc.off - new.off));
            }
        }
        loc
    }

    /// The metadata block at `old` (`len` bytes) is at `new` from now on:
    /// its units written by this transaction move, the others are read
    /// from `old` until the transaction applies.
    pub fn rekey(&mut self, old: Loc, new: Loc, len: u64) {
        let old = self.src(old);
        self.x().moves.push((old, new, len));
        let end = Loc::new(old.disk, old.off + len);
        let moved = |l: Loc| Loc::new(new.disk, new.off + (l.off - old.off));
        let keys: Vec<Loc> = self.w.range(old..end).map(|(k, _)| *k).collect();
        for k in keys {
            if let Some(v) = self.w.remove(&k) {
                self.w.insert(moved(k), v);
            }
            if self.unsealed.remove(&k) {
                self.unsealed.insert(moved(k));
            }
        }
    }

    pub fn read<'a>(
        &'a self,
        cache: &'a mut Cache,
        loc: Loc,
        len: usize,
    ) -> Result<&'a [u8], FsError> {
        if let Some((d, _)) = self.w.get(&loc) {
            return if d.len() == len {
                Ok(d)
            } else {
                Err(FsError::Corrupt)
            };
        }
        cache.get(self.src(loc), len)
    }

    /// Writable copy of a unit (copy-on-write from the cache).
    pub fn write(
        &mut self,
        cache: &mut Cache,
        loc: Loc,
        len: usize,
        kind: u16,
    ) -> Result<&mut [u8], FsError> {
        let e = match self.w.entry(loc) {
            alloc::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            alloc::collections::btree_map::Entry::Vacant(v) => {
                let from = self.x.as_ref().map_or(loc, |x| {
                    x.moves
                        .iter()
                        .find(|(_, n, l)| {
                            loc.disk == n.disk && loc.off >= n.off && loc.off < n.off + l
                        })
                        .map_or(loc, |(o, n, _)| Loc::new(o.disk, o.off + (loc.off - n.off)))
                });
                v.insert((cache.copy_of(from, len)?, kind))
            }
        };
        if e.0.len() == len {
            Ok(&mut e.0)
        } else {
            Err(FsError::Corrupt)
        }
    }

    /// Whether this transaction wrote `loc`.
    pub fn has(&self, loc: Loc) -> bool {
        self.w.contains_key(&loc)
    }

    /// The metadata block at `loc` (in `w`) gets its CRC at apply.
    pub fn unsealed(&mut self, loc: Loc) {
        self.unsealed.insert(loc);
    }

    /// A fresh zero-filled unit that does not need to be read first.
    pub fn create(&mut self, loc: Loc, len: usize, kind: u16) -> &mut [u8] {
        let e = self.w.entry(loc).or_insert_with(|| (Vec::new(), kind));
        e.0 = vec![0; len];
        e.1 = kind;
        &mut e.0
    }

    pub fn is_empty(&self) -> bool {
        self.w.is_empty() && self.zero.is_empty() && self.data.is_empty() && self.freed.is_empty()
    }

    /// Drop an aborted transaction: its unit copies go back to the
    /// cache's spare buffers. An operation run again after a token or a
    /// read it needed copies the same units again, and a fresh 64 KiB
    /// buffer is an allocation per unit.
    #[inline(never)]
    pub fn discard(&mut self, cache: &mut Cache) {
        for (_, (data, _)) in core::mem::take(&mut self.w) {
            cache.recycle(data);
        }
    }

    /// Restore this transaction to `saved`, recycling any unit buffers
    /// allocated after `saved` was taken.
    #[inline(never)]
    pub fn rollback_to(&mut self, saved: Self, cache: &mut Cache) {
        let old_w = core::mem::take(&mut self.w);
        *self = saved;
        for (loc, (data, _)) in old_w {
            if !self.w.contains_key(&loc) {
                cache.recycle(data);
            }
        }
    }

    /// Merge into the cache; returns the side effects to apply.
    pub fn apply(self, cache: &mut Cache) -> Effects {
        let x = self.x.map(|b| *b).unwrap_or_default();
        for (old, new, len) in &x.moves {
            cache.rekey(*old, *new, *len);
        }
        for (loc, (data, kind)) in self.w {
            let unsealed = self.unsealed.contains(&loc);
            cache.put_dirty(loc, data, kind, unsealed);
        }
        for (l, len, alt) in &x.rebase {
            cache.rebase_alts(*l, *len, *alt);
        }
        if let Some(p) = x.ifile_root {
            cache.ifile_root = Some(p);
        }
        for (key, d) in self.qdelta {
            let e = cache.qpending.entry(key).or_insert(QDelta {
                bytes: 0,
                inodes: 0,
                ..d
            });
            e.bytes = e.bytes.wrapping_add(d.bytes);
            e.inodes = e.inodes.wrapping_add(d.inodes);
        }
        Effects {
            zero: self.zero,
            copy: self.copy,
            data: self.data,
            owners: x.owners,
            short: x.short,
            seg_free: x.seg_free,
            ino_used: x.ino_used,
            ino_delta: x.ino_delta,
            freed: self.freed,
            allocated: self.allocated,
            allocated_disks: x.allocated_disks,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn miss_fill_and_overlay() {
        let mut c = Cache::new(1 << 20);
        let l = Loc::new(1, 4096);
        assert_eq!(c.get(l, 8).err(), Some(FsError::Need));
        let w = c.take_wanted();
        assert_eq!(w.get(&l), Some(&8));
        c.fill(l, vec![1; 8]);
        let mut tx = Tx::default();
        tx.write(&mut c, l, 8, 2).unwrap()[0] = 9;
        assert_eq!(tx.read(&mut c, l, 8).unwrap()[0], 9);
        assert_eq!(c.get(l, 8).unwrap()[0], 1, "cache untouched before apply");
        tx.apply(&mut c);
        assert_eq!(c.get(l, 8).unwrap()[0], 9);
        assert_eq!(c.dirty_bytes(), 8);
        assert_eq!(c.dirty().count(), 1);
        c.mark_all_clean();
        assert_eq!(c.dirty_bytes(), 0);
    }

    #[test]
    fn units_with_copy_in_a_range() {
        let mut c = Cache::new(1 << 20);
        let a = Loc::new(1, 0);
        let b = Loc::new(1, 16);
        c.fill(a, vec![1; 16]);
        c.fill(b, vec![2; 16]);
        c.fill(Loc::new(1, 32), vec![3; 16]);
        c.set_alts(a, Alts([Loc::new(2, 64), Loc::NONE]));
        c.set_alts(b, Alts([Loc::new(2, 80), Loc::NONE]));
        let got = |c: &Cache, at: Loc, len: u64| -> Vec<u8> {
            c.units_with_copy_in(at, len)
                .iter()
                .map(|(d, _)| d[0])
                .collect()
        };
        // One write of both units, through either copy.
        assert_eq!(got(&c, a, 32), vec![1, 2]);
        assert_eq!(got(&c, Loc::new(2, 64), 32), vec![1, 2]);
        assert_eq!(got(&c, Loc::new(2, 80), 16), vec![2]);
        assert!(got(&c, Loc::new(2, 96), 16).is_empty());
    }

    #[test]
    fn eviction_keeps_dirty() {
        let mut c = Cache::new(16);
        let mut tx = Tx::default();
        tx.create(Loc::new(1, 0), 16, 2);
        tx.apply(&mut c);
        for i in 1..4 {
            c.fill(Loc::new(1, i * 16), vec![0; 16]);
        }
        assert!(c.contains(Loc::new(1, 0)));
        assert!(!c.contains(Loc::new(1, 16)));
    }

    /// A read run without the mount lock is current only if nothing
    /// changed its unit while it ran (§8.1).
    #[test]
    fn a_read_overtaken_by_a_change_is_stale() {
        let x = Loc::new(1, 0);
        let y = Loc::new(1, 16);

        // Nothing happened: current. Another unit changing doesn't count.
        let mut c = Cache::new(1 << 20);
        let t = c.rd_begin(&[x]);
        let mut tx = Tx::default();
        tx.create(y, 16, 2);
        tx.apply(&mut c);
        assert!(c.rd_end(x, t));
        assert_eq!(c.rd_running(), 0);

        // Written here, committed and evicted while the read ran: what it
        // read is older than what the disk will hold.
        let mut c = Cache::new(16);
        let t = c.rd_begin(&[x]);
        let mut tx = Tx::default();
        tx.create(x, 16, 2);
        tx.apply(&mut c);
        c.mark_all_clean();
        c.fill(y, vec![0; 16]);
        assert!(!c.contains(x), "evicted");
        assert!(!c.rd_end(x, t));

        // Its token lost (tagged before the read): another node may
        // change it.
        let mut c = Cache::new(1 << 20);
        let key = TokenKey::InodeObj { ino: 9 };
        c.tag(x, key);
        let t = c.rd_begin(&[x]);
        c.drop_key(&key).unwrap();
        assert!(!c.rd_end(x, t));

        // Freed (a range), moved, or the whole cache dropped.
        let mut c = Cache::new(1 << 20);
        let t = c.rd_begin(&[x, y]);
        c.forget_range(1, 8, 16);
        assert!(c.rd_end(x, t), "not in the range");
        assert!(!c.rd_end(y, t), "in the range");
        let t = c.rd_begin(&[x]);
        c.forget_range(1, 8, 16);
        assert!(c.rd_end(x, t));
        let t = c.rd_begin(&[x]);
        c.rekey(Loc::new(1, 0), Loc::new(2, 0), 16);
        assert!(!c.rd_end(x, t));
        let t = c.rd_begin(&[x]);
        c.drop_clean();
        assert!(!c.rd_end(x, t));

        // Two reads of one unit: only the one begun before the change is
        // stale.
        let mut c = Cache::new(1 << 20);
        let t1 = c.rd_begin(&[x]);
        c.forget(x);
        let t2 = c.rd_begin(&[x]);
        assert!(c.rd_end(x, t2));
        assert!(!c.rd_end(x, t1));
        assert_eq!(c.rd_running(), 0);
    }

    #[test]
    fn dirty_index_tracks_put_rekey_and_clean() {
        let mut c = Cache::new(1 << 20);
        let a = Loc::new(1, 0);
        let b = Loc::new(1, 64);
        let b_moved = Loc::new(2, 64);
        c.fill(a, vec![0; 16]);
        assert_eq!(c.dirty().count(), 0);
        assert!(!c.any_dirty_untagged());

        let mut tx = Tx::default();
        tx.create(b, 16, 2);
        tx.apply(&mut c);
        assert_eq!(c.dirty().map(|d| d.loc).collect::<Vec<_>>(), vec![b]);
        assert!(c.any_dirty_untagged());

        c.tag(b, TokenKey::InodeObj { ino: 7 });
        assert!(!c.any_dirty_untagged());

        c.rekey(Loc::new(1, 64), Loc::new(2, 64), 16);
        assert_eq!(c.dirty().map(|d| d.loc).collect::<Vec<_>>(), vec![b_moved]);

        c.mark_all_clean_pinned();
        assert_eq!(c.dirty().count(), 0);
        assert!(!c.any_dirty_untagged());
        c.unpin();

        let mut tx2 = Tx::default();
        tx2.create(a, 16, 2);
        tx2.apply(&mut c);
        assert_eq!(c.dirty().count(), 1);
        c.mark_all_clean();
        assert_eq!(c.dirty().count(), 0);

        let mut tx3 = Tx::default();
        tx3.create(a, 16, 2);
        tx3.apply(&mut c);
        c.drop_all();
        assert_eq!(c.dirty().count(), 0);
    }
}
