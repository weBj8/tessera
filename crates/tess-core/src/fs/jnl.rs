//! Journal writer, mount-time scan and replay (§8, §7.9).
//!
//! Each sync writes one commit group: `TxBegin`, one `BlockImage` per dirty
//! metadata unit, `TxEnd`, in log pages whose last page carries `COMMIT`.
//! Once the pages are durable the units are written to their home
//! locations, so at most the newest group is ever needed for replay; every
//! page records the first LSN of its group as `tail_lsn`.
//!
//! Replay reads the whole journal, finds the newest valid page (highest
//! `(wrap, seq)`), walks back to its `tail_lsn` and re-applies the images of
//! every complete group from there. Images are physical, so replay is
//! idempotent.
//!
//! Every group also lists the node's open write intents (§12.4a): ranges
//! of file blocks with copies that its data writes may have in flight.
//!
//! The write cache (§8.6) logs the data of small synchronous writes in a
//! group as `DataImage` records; the embedder writes them home once the
//! group is durable and retires them, and the next group logs a
//! `DataRetired` record for each. Until a group's pieces are all home,
//! every page names that group's first LSN as `tail_lsn` and the writer
//! does not overwrite its pages: replay writes the pieces of every
//! complete group from there that no complete group retired, and the
//! block images of the newest group only.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::jnl::{
    LogPageHeader, LogRecord, MAX_FRAG, PageWriter, REC_HDR, page_flags, parse_page, rec_flags,
};
use tess_format::{LOG_PAGE_SIZE, Writer};

use super::cache::{Alts, Cache, Dirty, Loc};
use super::geo::Geometry;
use super::{FsError, IoReq};

/// Journal geometry and write position of this node's log slot.
#[derive(Debug, Clone)]
pub struct Journal {
    pub slot: u16,
    /// Blocks of the journal file in logical order, every copy (§12:
    /// a journal on a file system with metadata copies has them too).
    blocks: Vec<BlockPtr>,
    pages_per_block: u64,
    /// Next page index to write.
    head: u64,
    /// LSN seq of the next record.
    seq: u64,
    wrap: u32,
    /// The newest group on disk is an empty checkpoint group: replay of
    /// this journal is a no-op.
    checkpointed: bool,
    /// Disks (every copy's) the newest group wrote its units home to,
    /// not flushed yet: the next group flushes them first (§8.1; replay
    /// applies the newest group only).
    home_disks: Vec<u32>,
    /// Open write intents (§12.4a): `(ino, range)` to the epoch they were
    /// last used in.
    intents: BTreeMap<(u64, u64), u32>,
    /// An intent opened since the last group: the next data write must
    /// wait for a group listing it.
    intents_new: bool,
    /// Current write epoch (the embedder counts the data writes in flight
    /// of each).
    epoch: u32,
    /// Write intents of the newest group found by a replaying scan:
    /// `(ino, first block, count)`.
    pub found: Vec<(u64, u64, u32)>,
    /// Open relocation intents (§7.9): `(ino, logical, new_addr) -> nsub`
    /// allocated by `move_alloc` and not yet switched by `move_switch`.
    move_intents: BTreeMap<(u64, u64, DiskAddr), u16>,
    /// Move intents of the newest group found by a replaying scan:
    /// `(ino, logical, new_addr, nsub)`.
    pub found_moves: Vec<(u64, u64, DiskAddr, u16)>,
    /// Pages a scan read so far, by index, taken out of the cache: a
    /// journal larger than the cache is read in rounds (§8.4).
    loaded: BTreeMap<u64, Vec<u8>>,
    /// Pieces of file data the next group logs (the write cache, §8.6).
    staged: Vec<Piece>,
    /// Groups with logged pieces not home yet, oldest first.
    open: VecDeque<OpenGroup>,
    /// Pieces retired since the last group: it flushes every disk first,
    /// so that their home writes are durable, then logs their retirement
    /// (a replay skips them) and its tail moves past those groups all of
    /// whose pieces are home.
    retired: Vec<u64>,
    /// Groups of a commit whose I/O runs on (`Fs::sync_begin`): their
    /// pieces are not durable until it ends.
    undurable: u64,
    /// The files whose logged data a replaying scan writes home, by the
    /// location written (copies missed on a down disk are theirs).
    pub replay_owners: BTreeMap<Loc, u64>,
    /// Commits may leave the home writes of their units unflushed (with
    /// the write cache, §8.6): a replay applies the images of every group
    /// from `images_from` on.
    lazy: bool,
    /// The newest group written after a flush of every disk (`TxBegin`
    /// LSN, first page): the images of the groups before it are durable
    /// home. `None`: unknown (the next group flushes every disk).
    images_from: Option<(u64, u64)>,
    /// The last group freed blocks: the next one flushes every disk too
    /// (a replay must not write an image over a block reused since).
    freed: bool,
    /// A lazy group did not fit: the next one flushes every disk.
    force_full: bool,
    /// Unretired pieces allocated into holes (`id -> (ino, logical, zero_rest)`):
    /// blocks concurrent second pieces on `(ino, logical)`, and retiring a
    /// `zero_rest` (`PIECE_NEW_BLOCK`) piece forces the next group full so its
    /// retirement is logged before any later write to the rest of the block can
    /// omit it.
    new_blocks: BTreeMap<u64, (u64, u64, bool)>,
    /// Physiological logical redo (`UnitPatch`) enabled (`INCOMPAT_LOGICAL_LOG`, §8.1).
    logical_log: bool,
    /// Feature level 15+ `MoveIntent` journal records enabled (§7.9, §18.4).
    move_intents_enabled: bool,
}

/// High bit of `LogRecord::DataImage::logical`: the piece allocated a new
/// block, so replay zeroes the rest of the block around it (§8.6).
pub const PIECE_NEW_BLOCK: u64 = 1 << 63;

/// File data of a small synchronous write, logged by a commit group
/// before the embedder writes it home (the write cache, §8.6).
#[derive(Debug, Clone)]
pub struct Piece {
    pub id: u64,
    pub loc: Loc,
    pub alt: Alts,
    pub ino: u64,
    pub logical: u64,
    pub data: Vec<u8>,
    /// True when this piece allocated a new block or subblock fragment into a
    /// hole (blocks concurrent second pieces on `(ino, logical)` and forces a
    /// full commit upon retirement).
    pub new_block: bool,
    /// True when a full 64 KiB block was allocated and home write / replay
    /// must zero-pad the rest of the block around `data` (`PIECE_NEW_BLOCK`).
    pub zero_rest: bool,
}

/// A commit group whose logged pieces are not all home.
#[derive(Debug, Clone)]
struct OpenGroup {
    /// LSN of its `TxBegin`: the tail every page names until it closes.
    lsn: u64,
    /// Its first page: the writer stops short of it.
    first_page: u64,
    ids: BTreeSet<u64>,
    bytes: usize,
    /// Its commit's I/O is done (`Journal::hold`, `Journal::release`).
    durable: bool,
}

/// Blocks per write intent (§12.4a): 16 MiB of 64 KiB blocks. Random
/// writes over a large file keep an intent of this size used every epoch
/// (with 4 MiB ones, a sixth of them closed and were opened again every
/// epoch, a log page and two flushes each on two copies); a recovery
/// makes at most this much of a file agree per intent.
pub const INTENT_BLOCKS: u64 = 256;
/// Intents a group lists one by one; past that it lists inode 0.
pub const MAX_INTENTS: usize = 1024;

/// A record reassembled from page fragments.
struct Rec {
    kind: u8,
    lsn: u64,
    body: Vec<u8>,
}

impl Journal {
    /// The journal file's blocks moved (a disk was emptied, §18.2): the
    /// same pages, copied, at new places.
    pub fn set_blocks(&mut self, blocks: Vec<BlockPtr>) {
        if blocks.len() == self.blocks.len() {
            self.blocks = blocks;
        }
    }

    pub fn new(slot: u16, blocks: Vec<BlockPtr>, geo: &Geometry) -> Self {
        Self {
            slot,
            blocks,
            pages_per_block: (geo.block_size() / LOG_PAGE_SIZE) as u64,
            head: 0,
            seq: 1,
            wrap: 0,
            checkpointed: false,
            home_disks: Vec::new(),
            intents: BTreeMap::new(),
            intents_new: false,
            epoch: 1,
            found: Vec::new(),
            move_intents: BTreeMap::new(),
            found_moves: Vec::new(),
            loaded: BTreeMap::new(),
            staged: Vec::new(),
            open: VecDeque::new(),
            retired: Vec::new(),
            undurable: 0,
            replay_owners: BTreeMap::new(),
            lazy: false,
            images_from: None,
            freed: false,
            force_full: false,
            new_blocks: BTreeMap::new(),
            logical_log: false,
            move_intents_enabled: true,
        }
    }

    /// Enable or disable `MoveIntent` journal records (feature level 15+, §7.9, §18.4).
    pub fn set_move_intents_enabled(&mut self, on: bool) {
        self.move_intents_enabled = on;
    }

    /// Register an open relocation copy allocated by `move_alloc` (§7.9).
    pub fn add_move_intent(&mut self, ino: u64, logical: u64, addr: DiskAddr, nsub: u16) {
        if nsub > 0 {
            self.move_intents.insert((ino, logical, addr), nsub);
            self.checkpointed = false;
        }
    }

    /// Clear a relocation copy switched by `move_switch` or freed by `move_abort` (§7.9).
    pub fn clear_move_intent(&mut self, ino: u64, logical: u64, addr: DiskAddr) {
        if self.move_intents.remove(&(ino, logical, addr)).is_some() {
            self.checkpointed = false;
        }
    }

    /// Enable or disable physiological logical redo (`UnitPatch`, §8.1).
    pub fn set_logical_log(&mut self, on: bool) {
        self.logical_log = on;
    }

    /// Whether physiological logical redo (`UnitPatch`) is enabled.
    pub fn logical_log(&self) -> bool {
        self.logical_log
    }

    /// Let commits leave their units' home writes unflushed (§8.6).
    pub fn set_lazy(&mut self, on: bool) {
        self.lazy = on;
    }

    /// Pieces are retired and their retirement is not logged yet (§8.6):
    /// until a group logs it, a replay would write them home again over
    /// what another node may write there next.
    pub fn retired_unlogged(&self) -> bool {
        !self.retired.is_empty()
    }

    /// Where piece `id` is: `Some(true)` logged by a group that is
    /// durable (the embedder may write it home), `Some(false)` staged or
    /// in a group whose I/O runs on, `None` retired or unknown.
    pub fn piece_durable(&self, id: u64) -> Option<bool> {
        if self.staged.iter().any(|p| p.id == id) {
            return Some(false);
        }
        self.open
            .iter()
            .find(|g| g.ids.contains(&id))
            .map(|g| g.durable)
    }

    /// The group the last commit built has its I/O run by the embedder
    /// (`Fs::sync_begin`): its pieces wait for [`Journal::release`].
    pub fn hold(&mut self, committed_lsn: u64) {
        if let Some(g) = self.open.back_mut()
            && g.lsn == committed_lsn
        {
            g.durable = false;
            self.undurable = committed_lsn;
        }
    }

    /// That commit's I/O is done.
    pub fn release(&mut self) {
        if core::mem::take(&mut self.undurable) != 0 {
            for g in self.open.iter_mut() {
                g.durable = true;
            }
        }
    }

    /// Log `p` in the next group (§8.6).
    pub fn stage(&mut self, p: Piece) {
        if p.new_block {
            self.new_blocks
                .insert(p.id, (p.ino, p.logical, p.zero_rest));
        }
        self.staged.push(p);
    }

    /// Whether `(ino, logical)` has an unretired hole-allocating piece.
    pub fn has_new_block(&self, ino: u64, logical: u64) -> bool {
        self.new_blocks
            .values()
            .any(|&(i, b, _)| i == ino && b == logical)
    }

    /// Bytes of file data staged or logged and not home yet.
    pub fn data_bytes(&self) -> usize {
        self.staged.iter().map(|p| p.data.len()).sum::<usize>()
            + self.open.iter().map(|g| g.bytes).sum::<usize>()
    }

    /// Pieces staged for the next group.
    pub fn has_staged(&self) -> bool {
        !self.staged.is_empty()
    }

    /// Piece `id` is written home (on every copy that is not down): the
    /// next full group (one that flushes every disk first) logs its
    /// retirement, and its tail moves past the groups all of whose pieces
    /// are home.
    pub fn retire(&mut self, id: u64) {
        if let Some((_, _, zero_rest)) = self.new_blocks.remove(&id)
            && zero_rest
        {
            self.force_full = true;
        }
        for g in self.open.iter_mut() {
            if g.ids.remove(&id) {
                self.retired.push(id);
                break;
            }
        }
    }

    /// A data write to block `logical` of `ino`, which has copies, is
    /// about to be made (§12.4a). Returns whether its intent is new: the
    /// write must wait for [`Journal::intent_group`].
    pub fn note_write(&mut self, ino: u64, logical: u64) -> bool {
        let e = self.epoch;
        match self.intents.insert((ino, logical / INTENT_BLOCKS), e) {
            Some(_) => false,
            None => {
                self.intents_new = true;
                true
            }
        }
    }

    /// Whether an intent was opened since the last group.
    pub fn intents_pending(&self) -> bool {
        self.intents_new
    }

    /// A group listing the open intents (a checkpoint group: it carries
    /// no images), written before data writes under a new intent.
    pub fn intent_group(&mut self, geo: &Geometry) -> Result<Vec<IoReq>, FsError> {
        let was = self.checkpointed;
        let (out, lazy) = self.commit_as(geo, core::iter::empty(), false, false)?;
        // No images: a full one applies nothing (an earlier group's home
        // writes were flushed before its pages); a lazy one what the
        // groups before it apply.
        self.checkpointed = !lazy || was;
        Ok(out)
    }

    /// The current write epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The writes of every epoch before the current one are done (the
    /// embedder counted them): close the intents last used then and start
    /// a new epoch. Returns the new epoch.
    pub fn intent_rotate(&mut self) -> u32 {
        let e = self.epoch;
        self.intents.retain(|_, last| *last >= e);
        self.epoch = e.wrapping_add(1);
        self.epoch
    }

    /// Open intents (tests, statistics).
    pub fn open_intents(&self) -> usize {
        self.intents.len()
    }

    /// Write an empty commit group after the last one, so that replaying
    /// this journal applies nothing. Needed before other nodes may change
    /// the metadata this node logged (metadata token given up, §8.4):
    /// replaying an older group would revert their changes. Returns no I/O
    /// if the journal is already checkpointed. Logged file data not home
    /// stays in the replay (§8.6): nobody else writes its blocks before it
    /// is home and its retirement logged.
    pub fn checkpoint(&mut self, geo: &Geometry) -> Result<Vec<IoReq>, FsError> {
        if self.checkpointed && self.retired.is_empty() && self.staged.is_empty() {
            return Ok(Vec::new());
        }
        let (out, _) = self.commit_as(geo, core::iter::empty(), true, false)?;
        self.checkpointed = true;
        Ok(out)
    }

    /// LSN of the oldest group whose images a replay of this journal
    /// applies (the newest full group), `None` when a replay applies
    /// nothing (checkpointed) — `Some(0)` when unknown (after a scan,
    /// before the first full group).
    pub fn replay_from(&self) -> Option<u64> {
        if self.checkpointed {
            return None;
        }
        Some(self.images_from.map_or(0, |(lsn, _)| lsn))
    }

    /// LSN seq the next record will get.
    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    pub fn n_pages(&self) -> u64 {
        self.blocks.len() as u64 * self.pages_per_block
    }

    pub fn bytes(&self) -> u64 {
        self.n_pages() * LOG_PAGE_SIZE as u64
    }

    /// Whether `at` is in a copy of one of its blocks.
    pub fn has_copy_at(&self, geo: &Geometry, at: Loc) -> bool {
        let bs = geo.block_size() as u64;
        let inside = |l: &Loc| l.disk == at.disk && l.off <= at.off && at.off < l.off + bs;
        self.blocks.iter().any(|b| {
            super::ptr_locs(geo, b).is_ok_and(|(l, alt)| inside(&l) || alt.iter().any(inside))
        })
    }

    /// Page `i`'s location and its other copies.
    fn page_locs(&self, geo: &Geometry, i: u64) -> Result<(Loc, Alts), FsError> {
        let b = self
            .blocks
            .get((i / self.pages_per_block) as usize)
            .ok_or(FsError::Corrupt)?;
        let (l, alt) = super::ptr_locs(geo, b)?;
        let at = (i % self.pages_per_block) * LOG_PAGE_SIZE as u64;
        Ok((Loc::new(l.disk, l.off + at), alt.shifted(at)))
    }

    /// Read every page into `loaded`. Returns `Need` until all are there.
    /// Pages read are taken out of the cache at once, and a round asks for
    /// at most half of the cache: pages read never evict those still
    /// wanted (a journal larger than the cache).
    fn load<L: crate::sync::LockBackend>(
        &mut self,
        geo: &Geometry,
        cache: &mut Cache<L>,
    ) -> Result<(), FsError> {
        let budget = (cache.cap() / 2).max(LOG_PAGE_SIZE);
        let mut asked = 0;
        let mut need = false;
        for i in 0..self.n_pages() {
            if self.loaded.contains_key(&i) {
                continue;
            }
            let (loc, alt) = self.page_locs(geo, i)?;
            if let Some(page) = cache.take(loc) {
                if page.len() != LOG_PAGE_SIZE {
                    return Err(FsError::Corrupt);
                }
                self.loaded.insert(i, page);
                continue;
            }
            need = true;
            if asked + LOG_PAGE_SIZE <= budget {
                cache.set_alts(loc, alt);
                cache.want(loc, LOG_PAGE_SIZE)?;
                asked += LOG_PAGE_SIZE;
            }
        }
        if need { Err(FsError::Need) } else { Ok(()) }
    }

    /// Page `i` as loaded by a scan.
    fn page(&self, i: u64) -> Result<&[u8], FsError> {
        self.loaded
            .get(&i)
            .map(Vec::as_slice)
            .ok_or(FsError::Corrupt)
    }

    /// Scan the journal: position the writer after the newest page and
    /// return the I/O replaying every complete group not yet known to be
    /// applied (only if `replay`). Journal pages are not left in the cache.
    pub fn scan<L: crate::sync::LockBackend>(
        &mut self,
        geo: &Geometry,
        cache: &mut Cache<L>,
        replay: bool,
    ) -> Result<Vec<IoReq>, FsError> {
        match self.load(geo, cache) {
            Err(FsError::Need) => return Err(FsError::Need),
            Err(e) => {
                self.loaded.clear();
                return Err(e);
            }
            Ok(()) => {}
        }
        let r = self.scan_loaded(geo, cache, replay);
        if !matches!(r, Err(FsError::Need)) {
            self.loaded.clear();
        }
        r
    }

    fn scan_loaded<L: crate::sync::LockBackend>(
        &mut self,
        geo: &Geometry,
        cache: &mut Cache<L>,
        replay: bool,
    ) -> Result<Vec<IoReq>, FsError> {
        self.staged.clear();
        self.open.clear();
        self.retired.clear();
        self.undurable = 0;
        self.replay_owners.clear();
        self.images_from = None;
        self.freed = false;
        self.force_full = false;
        self.new_blocks.clear();
        let n = self.n_pages();
        let mut hdrs: Vec<Option<LogPageHeader>> = Vec::new();
        for i in 0..n {
            hdrs.push(parse_page(self.page(i)?, self.slot).ok().map(|(h, _)| h));
        }
        let newest = hdrs
            .iter()
            .enumerate()
            .filter_map(|(i, h)| h.map(|h| (i as u64, h)))
            .max_by_key(|(_, h)| (h.wrap, h.seq));
        let mut out = Vec::new();
        if let Some((ni, nh)) = newest {
            // Walk back from the newest page to the start of its group.
            let mut first = ni;
            let mut cur = nh;
            for _ in 1..n {
                if cur.seq <= nh.tail_lsn {
                    break;
                }
                let prev = (first + n - 1) % n;
                match hdrs.get(prev as usize).copied().flatten() {
                    Some(h) if (h.wrap, h.seq) <= (cur.wrap, cur.seq) && h.seq >= nh.tail_lsn => {
                        first = prev;
                        cur = h;
                    }
                    _ => break,
                }
            }
            let recs = self.reassemble(first, ni)?;
            let last_lsn = recs.iter().map(|r| r.lsn).max().unwrap_or(nh.seq);
            // The newest group's write intents (§12.4a) and move intents (§7.9).
            self.found.clear();
            self.found_moves.clear();
            if replay {
                // Every group lists the intents first, after `TxBegin`: a
                // torn group's list is complete once another record (an
                // image, `TxEnd`) follows it.
                let mut ended = false;
                for r in recs.iter().filter(|r| r.lsn >= nh.tail_lsn) {
                    if r.kind != tess_format::jnl::kind::WRITE_INTENT
                        && r.kind != tess_format::jnl::kind::MOVE_INTENT
                        && r.kind != tess_format::jnl::kind::TX_BEGIN
                    {
                        ended = true;
                    }
                    if r.kind == tess_format::jnl::kind::WRITE_INTENT
                        && let Ok(LogRecord::WriteIntent { ino, first, count }) =
                            LogRecord::decode(r.kind, &r.body)
                    {
                        self.found.push((ino, first, count));
                    }
                    if r.kind == tess_format::jnl::kind::MOVE_INTENT
                        && let Ok(LogRecord::MoveIntent {
                            ino,
                            logical,
                            addr,
                            nsub,
                        }) = LogRecord::decode(r.kind, &r.body)
                    {
                        self.found_moves.push((ino, logical, addr, nsub));
                    }
                }
                // A group torn inside its intent list: the one before it
                // (not read) had intents too. Every file, then.
                if !ended {
                    self.found.push((0, 0, 0));
                }
            }
            // Images past the tail (counting those a replay skips too errs
            // on the side of a checkpoint).
            self.checkpointed = !recs.iter().any(|r| {
                r.lsn >= nh.tail_lsn
                    && matches!(
                        r.kind,
                        tess_format::jnl::kind::BLOCK_IMAGE
                            | tess_format::jnl::kind::BLOCK_IMAGE_COPIES
                            | tess_format::jnl::kind::UNIT_PATCH
                    )
            });
            if replay {
                (out, self.replay_owners) = Self::replay(geo, cache, &recs, nh.tail_lsn)?;
                // Versions written by the replay count as seen (§7.3).
                for r in &out {
                    if let IoReq::Write { loc, data, .. } = r
                        && let Some(p) = tess_format::block::peek(data)
                    {
                        cache.bump_vclock(p.lsn);
                        if cache.is_tracing() {
                            cache.note(super::cache::MetaOp::Replay, *loc, &p, p.lsn, p.lsn);
                        }
                    }
                }
            }
            self.head = (ni + 1) % n;
            self.wrap = if self.head == 0 { nh.wrap + 1 } else { nh.wrap };
            self.seq = last_lsn.max(nh.seq) + 1;
        }
        Ok(out)
    }

    fn reassemble(&self, first: u64, last: u64) -> Result<Vec<Rec>, FsError> {
        let n = self.n_pages();
        let mut recs = Vec::new();
        let mut partial: Option<Rec> = None;
        let mut i = first;
        loop {
            let (_, frags) = parse_page(self.page(i)?, self.slot)?;
            for f in frags {
                let f = f?;
                let mut r = match partial.take() {
                    Some(p) if p.lsn == f.lsn_seq && p.kind == f.kind => p,
                    _ => Rec {
                        kind: f.kind,
                        lsn: f.lsn_seq,
                        body: Vec::new(),
                    },
                };
                r.body.extend_from_slice(f.body);
                if f.flags & rec_flags::LAST != 0 {
                    recs.push(r);
                } else {
                    partial = Some(r);
                }
            }
            if i == last {
                return Ok(recs);
            }
            i = (i + 1) % n;
        }
    }

    /// I/O re-applying what the journal holds from `tail`: logged data pieces,
    /// full physical block images, and physiological `UnitPatch` deltas (§8.1,
    /// §8.6). Returns `Err(FsError::Need)` if home units must be read first to
    /// apply a `UnitPatch`.
    #[inline(never)]
    #[allow(clippy::type_complexity)]
    fn replay<L: crate::sync::LockBackend>(
        geo: &Geometry,
        cache: &mut Cache<L>,
        recs: &[Rec],
        tail: u64,
    ) -> Result<(Vec<IoReq>, BTreeMap<Loc, u64>), FsError> {
        enum ReplayEntry {
            Full {
                loc: Loc,
                alt: Alts,
                data: Vec<u8>,
            },
            Patch {
                loc: Loc,
                alt: Alts,
                unit_len: usize,
                target_lsn: u64,
                spans: Vec<u8>,
            },
        }

        // Pieces logged by complete groups and not retired, in order.
        let mut pieces: Vec<(u64, IoReq, Loc, u64)> = Vec::new();
        // Complete groups' metadata entries, by their `TxBegin` LSN.
        let mut images: Vec<(u64, Vec<ReplayEntry>)> = Vec::new();
        let mut from = u64::MAX;
        let mut group: Option<(Vec<(u64, IoReq, Loc, u64)>, Vec<u64>, Vec<ReplayEntry>)> = None;
        let mut glsn = 0u64;
        let mut gfrom: Option<u64> = None;
        let mut count = 0u32;
        let loc_of =
            |a: DiskAddr| -> Result<Loc, FsError> { Ok(Loc::new(a.disk, geo.byte_off(a)?)) };
        let alts_of = |alt: &[DiskAddr; 2]| -> Result<Alts, FsError> {
            let mut a = Alts::NONE;
            for (s, x) in a.0.iter_mut().zip(alt.iter()) {
                if !x.is_null() {
                    *s = loc_of(*x)?;
                }
            }
            Ok(a)
        };
        for r in recs.iter().filter(|r| r.lsn >= tail) {
            match (LogRecord::decode(r.kind, &r.body)?, group.as_mut()) {
                (LogRecord::TxBegin, _) => {
                    group = Some((Vec::new(), Vec::new(), Vec::new()));
                    count = 1;
                    glsn = r.lsn;
                    gfrom = None;
                }
                (LogRecord::ImagesFrom { lsn }, Some(_)) => {
                    gfrom = Some(lsn);
                    count += 1;
                }
                (LogRecord::BlockImage { addr, image, .. }, Some(g)) => {
                    g.2.push(ReplayEntry::Full {
                        loc: loc_of(addr)?,
                        alt: Alts::NONE,
                        data: image.to_vec(),
                    });
                    count += 1;
                }
                (
                    LogRecord::BlockImageCopies {
                        addr, alt, image, ..
                    },
                    Some(g),
                ) => {
                    g.2.push(ReplayEntry::Full {
                        loc: loc_of(addr)?,
                        alt: alts_of(&alt)?,
                        data: image.to_vec(),
                    });
                    count += 1;
                }
                (
                    LogRecord::UnitPatch {
                        addr,
                        alt,
                        unit_len,
                        target_lsn,
                        spans,
                        ..
                    },
                    Some(g),
                ) => {
                    g.2.push(ReplayEntry::Patch {
                        loc: loc_of(addr)?,
                        alt: alts_of(&alt)?,
                        unit_len: unit_len as usize,
                        target_lsn,
                        spans: spans.to_vec(),
                    });
                    count += 1;
                }
                (
                    LogRecord::DataImage {
                        id,
                        addr,
                        alt,
                        ino,
                        logical,
                        data,
                    },
                    Some(g),
                ) => {
                    let (loc, w) = if logical & PIECE_NEW_BLOCK != 0 {
                        let bs = geo.block_size();
                        let off = (geo.byte_off(addr)? % bs as u64) as usize;
                        let end = off.checked_add(data.len()).ok_or(FsError::Corrupt)?;
                        if end > bs {
                            return Err(FsError::Corrupt);
                        }
                        let base = Loc::new(addr.disk, geo.byte_off(addr)? - off as u64);
                        let mut balt = Alts::NONE;
                        for (s, x) in balt.0.iter_mut().zip(alt.iter()) {
                            if !x.is_null() {
                                let xoff = geo.byte_off(*x)?;
                                if (xoff % bs as u64) as usize != off {
                                    return Err(FsError::Corrupt);
                                }
                                *s = Loc::new(x.disk, xoff - off as u64);
                            }
                        }
                        let mut full = alloc::vec![0u8; bs];
                        full.get_mut(off..end)
                            .ok_or(FsError::Corrupt)?
                            .copy_from_slice(data);
                        (
                            base,
                            IoReq::Write {
                                loc: base,
                                data: full,
                                alt: balt,
                            },
                        )
                    } else {
                        let loc = loc_of(addr)?;
                        (
                            loc,
                            IoReq::Write {
                                loc,
                                data: data.to_vec(),
                                alt: alts_of(&alt)?,
                            },
                        )
                    };
                    g.0.push((id, w, loc, ino));
                    count += 1;
                }
                (LogRecord::DataRetired { id }, Some(g)) => {
                    g.1.push(id);
                    count += 1;
                }
                (LogRecord::WriteIntent { .. } | LogRecord::MoveIntent { .. }, Some(_)) => {
                    count += 1
                }
                (LogRecord::TxEnd { n_records }, Some(_)) => {
                    if let Some((logged, retired, imgs)) = group.take()
                        && n_records == count
                    {
                        pieces.extend(logged);
                        pieces.retain(|(id, ..)| !retired.contains(id));
                        from = gfrom.unwrap_or(glsn).min(glsn);
                        images.retain(|(l, _)| *l >= from);
                        images.push((glsn, imgs));
                    }
                }
                _ => return Err(FsError::Corrupt),
            }
        }
        // Phase A: queue disk reads for any `UnitPatch` whose base home unit
        // is neither produced by an earlier `Full` image nor cached yet.
        let mut have_full: BTreeSet<Loc> = BTreeSet::new();
        let mut need_home = false;
        for (l, ents) in &images {
            if *l < from {
                continue;
            }
            for e in ents {
                match e {
                    ReplayEntry::Full { loc, .. } => {
                        have_full.insert(*loc);
                    }
                    ReplayEntry::Patch {
                        loc, alt, unit_len, ..
                    } => {
                        if !have_full.contains(loc) && !cache.contains(*loc) {
                            cache.set_alts(*loc, *alt);
                            cache.want(*loc, *unit_len)?;
                            need_home = true;
                        }
                    }
                }
            }
        }
        if need_home {
            return Err(FsError::Need);
        }
        // Phase B: apply full images and physiological patches in strict group
        // order, checking BlockHeader::lsn >= target_lsn for idempotency.
        let mut out = Vec::new();
        let mut owners = BTreeMap::new();
        for (_, w, loc, ino) in pieces {
            out.push(w);
            owners.insert(loc, ino);
        }
        let mut working: BTreeMap<Loc, (Vec<u8>, Alts)> = BTreeMap::new();
        let mut order: Vec<Loc> = Vec::new();
        let mut read_locs: Vec<Loc> = Vec::new();
        for (l, ents) in images {
            if l < from {
                continue;
            }
            for e in ents {
                match e {
                    ReplayEntry::Full { loc, alt, data } => {
                        if !working.contains_key(&loc) {
                            order.push(loc);
                        }
                        working.insert(loc, (data, alt));
                    }
                    ReplayEntry::Patch {
                        loc,
                        alt,
                        unit_len,
                        target_lsn,
                        spans,
                    } => {
                        if let alloc::collections::btree_map::Entry::Vacant(e) = working.entry(loc)
                        {
                            let base = cache.get(loc, unit_len)?.to_vec();
                            read_locs.push(loc);
                            order.push(loc);
                            e.insert((base, alt));
                        }
                        if let Some((buf, walt)) = working.get_mut(&loc) {
                            if walt.is_none() && !alt.is_none() {
                                *walt = alt;
                            }
                            if buf.len() != unit_len {
                                return Err(FsError::Corrupt);
                            }
                            // Apply byte-overwrite spans unconditionally in
                            // group order. `BlockHeader::lsn` is per-node (not
                            // cluster-global), so another node's earlier write
                            // before token transfer can have a higher LSN than
                            // this slot's `target_lsn`. Because the crashed
                            // node held the XW token for every unit in its
                            // un-checkpointed replay window, disk holds some
                            // state `S_m` (0 <= m <= k) of this window; pure
                            // overwrite patches `P_1..P_k` applied in order
                            // always converge to exact `S_k` (idempotently).
                            tess_format::jnl::apply_unit_patch_spans(buf, &spans)?;
                            if target_lsn != 0 {
                                let _ = tess_format::block::set_lsn(buf, target_lsn);
                                let _ = tess_format::block::reseal(buf);
                            }
                        }
                    }
                }
            }
        }
        for loc in read_locs {
            cache.forget(loc);
        }
        for loc in order {
            if let Some((data, alt)) = working.remove(&loc) {
                out.push(IoReq::Write { loc, data, alt });
            }
        }
        if !out.is_empty() {
            push_flushes(&mut out);
        }
        Ok((out, owners))
    }

    /// Write one commit group holding every dirty unit, then checkpoint the
    /// units home. Returns the I/O to perform in order.
    pub fn commit<'a>(
        &mut self,
        geo: &Geometry,
        dirty: impl Iterator<Item = Dirty<'a>>,
    ) -> Result<Vec<IoReq>, FsError> {
        Ok(self.commit_as(geo, dirty, true, false)?.0)
    }

    /// [`Journal::commit`], lazy if it may be (`full` false): with lazy
    /// commits on, the group does not flush the home writes of the groups
    /// before it, and names the oldest group whose images a replay applies
    /// (§8.6). A full group flushes every disk first and logs the
    /// retirements; one that `frees` blocks is full, and so is the next.
    /// Returns the I/O and whether the group is lazy.
    pub fn commit_as<'a>(
        &mut self,
        geo: &Geometry,
        mut dirty: impl Iterator<Item = Dirty<'a>>,
        full: bool,
        frees: bool,
    ) -> Result<(Vec<IoReq>, bool), FsError> {
        let lazy =
            self.lazy && !full && !frees && !self.freed && !self.force_full && self.lazy_room();
        let from = if lazy { self.images_from } else { None };
        if !lazy {
            // Their pieces are home and the data flush below makes them
            // durable: the group's tail moves past them.
            while self.open.front().is_some_and(|g| g.ids.is_empty()) {
                self.open.pop_front();
            }
        }
        let r = self.build(geo, &mut dirty, from, frees);
        if lazy && matches!(r, Err(FsError::NeedDrain | FsError::NoSpace)) {
            // The lazy groups hold the pages: the next one is full.
            self.force_full = true;
        }
        Ok((r?, lazy))
    }

    /// Whether the groups a lazy group keeps in the replay leave room: at
    /// most a quarter of the journal (a commit holds at most a quarter of
    /// images, the pieces another quarter), and not too many retirements.
    fn lazy_room(&self) -> bool {
        let Some((_, fp)) = self.images_from else {
            return false;
        };
        let n = self.n_pages();
        let back = |p: u64| (self.head + n - p) % n;
        let oldest = self
            .open
            .front()
            .map_or(back(fp), |g| back(g.first_page).max(back(fp)));
        oldest * 4 <= n && self.retired.len() < 4096
    }

    /// Build one group: lazy when `from` names the oldest group whose
    /// images it keeps in the replay.
    #[inline(never)]
    fn build<'a>(
        &mut self,
        geo: &Geometry,
        dirty: &mut dyn Iterator<Item = Dirty<'a>>,
        from: Option<(u64, u64)>,
        frees: bool,
    ) -> Result<Vec<IoReq>, FsError> {
        let tail = self.seq;
        let first_page = self.head;
        let mut b = Pages::new(tail, self, from)?;
        let mut lsn = tail;
        let mut home = Vec::new();
        let mut body = Vec::new();
        b.record(&LogRecord::TxBegin, lsn, &mut body)?;
        lsn += 1;
        if let Some((l, _)) = from {
            b.record(&LogRecord::ImagesFrom { lsn: l }, lsn, &mut body)?;
            lsn += 1;
        }
        // Every group lists the open write intents (§12.4a).
        if self.intents.len() > MAX_INTENTS {
            let r = LogRecord::WriteIntent {
                ino: 0,
                first: 0,
                count: 0,
            };
            b.record(&r, lsn, &mut body)?;
            lsn += 1;
        } else {
            for &(ino, range) in self.intents.keys() {
                let r = LogRecord::WriteIntent {
                    ino,
                    first: range * INTENT_BLOCKS,
                    count: INTENT_BLOCKS as u32,
                };
                b.record(&r, lsn, &mut body)?;
                lsn += 1;
            }
        }
        // Every group lists open relocation intents (§7.9): newly allocated
        // copies not yet switched by `move_switch` (feature level 15+).
        if self.move_intents_enabled {
            for (&(ino, logical, addr), &nsub) in &self.move_intents {
                let r = LogRecord::MoveIntent {
                    ino,
                    logical,
                    addr,
                    nsub,
                };
                b.record(&r, lsn, &mut body)?;
                lsn += 1;
            }
        }
        // Pieces home since the last full group: a replay skips them
        // (§8.6). A lazy group does not flush them: not yet.
        if from.is_none() {
            for id in &self.retired {
                b.record(&LogRecord::DataRetired { id: *id }, lsn, &mut body)?;
                lsn += 1;
            }
        }
        // Logged file data (§8.6): home once the group is durable.
        for p in &self.staged {
            let mut alt = [DiskAddr::NULL; 2];
            for (s, l) in alt.iter_mut().zip(p.alt.iter()) {
                *s = geo.addr_of(l.disk, l.off)?;
            }
            let r = LogRecord::DataImage {
                id: p.id,
                addr: geo.addr_of(p.loc.disk, p.loc.off)?,
                alt,
                ino: p.ino,
                logical: if p.zero_rest {
                    p.logical | PIECE_NEW_BLOCK
                } else {
                    p.logical
                },
                data: &p.data,
            };
            b.record(&r, lsn, &mut body)?;
            lsn += 1;
        }
        let mut span_buf: Vec<u8> = Vec::new();
        for u in dirty {
            let addr = geo.addr_of(u.loc.disk, u.loc.off)?;
            let mut alt = [DiskAddr::NULL; 2];
            for (s, l) in alt.iter_mut().zip(u.alt.iter()) {
                *s = geo.addr_of(l.disk, l.off)?;
            }
            let patched = if self.logical_log
                && let Some(base) = u.base
                && u.data.len() > 256
            {
                let max_spans = (u.data.len() / 2).saturating_sub(64);
                if max_spans > 0 {
                    if span_buf.len() < max_spans {
                        span_buf.resize(max_spans, 0);
                    }
                    if let Some(slen) = tess_format::jnl::encode_unit_patch_spans(
                        base,
                        u.data,
                        span_buf.get_mut(..max_spans).unwrap_or(&mut []),
                    ) {
                        let target_lsn = tess_format::block::peek(u.data).map_or(0, |p| p.lsn);
                        let r = LogRecord::UnitPatch {
                            addr,
                            alt,
                            block_type: u.kind,
                            unit_len: u32::try_from(u.data.len()).map_err(|_| FsError::Inval)?,
                            target_lsn,
                            spans: span_buf.get(..slen).unwrap_or(&[]),
                        };
                        b.record(&r, lsn, &mut body)?;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if !patched {
                if u.alt.is_none() {
                    let r = LogRecord::BlockImage {
                        addr,
                        block_type: u.kind,
                        image: u.data,
                    };
                    b.record(&r, lsn, &mut body)?;
                } else {
                    let r = LogRecord::BlockImageCopies {
                        addr,
                        alt,
                        block_type: u.kind,
                        image: u.data,
                    };
                    b.record(&r, lsn, &mut body)?;
                }
            }
            home.push(IoReq::Write {
                loc: u.loc,
                data: u.data.to_vec(),
                alt: u.alt,
            });
            lsn += 1;
        }
        let n_records = u32::try_from(lsn - tail).map_err(|_| FsError::NoSpace)?;
        b.record(&LogRecord::TxEnd { n_records }, lsn, &mut body)?;
        b.seal(page_flags::COMMIT, false)?;
        self.head = b.head;
        self.wrap = b.wrap;
        self.seq = lsn + 1;
        self.checkpointed = false;
        self.intents_new = false;
        if !self.staged.is_empty() {
            let pieces = core::mem::take(&mut self.staged);
            // Inserted one by one: collecting sorts with a stack buffer
            // past the kernel's frame limit.
            let mut ids = BTreeSet::new();
            for p in &pieces {
                ids.insert(p.id);
            }
            self.open.push_back(OpenGroup {
                lsn: tail,
                first_page,
                bytes: pieces.iter().map(|p| p.data.len()).sum(),
                ids,
                durable: true,
            });
        }
        let mut out = Vec::new();
        if from.is_some() {
            // Lazy: the file data its pointers and `written` marks name is
            // durable before it is (§8.2); the units of the groups before
            // it stay in the replay, unflushed.
            if !home.is_empty() {
                out.push(IoReq::FlushFiles);
            }
            let mut d = core::mem::take(&mut self.home_disks);
            d.extend(written_disks(&home));
            self.home_disks = dedup(d);
        } else {
            // The data its pointers and `written` marks name, the units
            // of the groups before it home and the logged pieces written
            // home since the last full group are durable before the group
            // is (§8.2, §8.6): the data flush covers every disk; without
            // one (no images, nothing retired) the home disks of those
            // groups are flushed.
            let prev = core::mem::take(&mut self.home_disks);
            let retired = !core::mem::take(&mut self.retired).is_empty();
            if !home.is_empty() || retired {
                out.push(IoReq::FlushData);
            } else {
                out.extend(prev.into_iter().map(|disk| IoReq::Flush { disk }));
            }
            self.home_disks = written_disks(&home);
            self.images_from = Some((tail, first_page));
            self.force_full = false;
        }
        self.freed = frees;
        for (i, data) in b.pages {
            let (loc, alt) = self.page_locs(geo, i)?;
            out.push(IoReq::Write { loc, data, alt });
        }
        push_flushes(&mut out);
        // Sort home writes by `(disk, off)` so `merge_writes` coalesces
        // adjacent dirty units (e.g. neighbouring 2 KiB `InodeRec` units in
        // one 64 KiB inode-file block) across the 64 sharded cache buckets.
        home.sort_unstable_by_key(|r| match r {
            IoReq::Write { loc, .. } => (loc.disk, loc.off),
            _ => (u32::MAX, u64::MAX),
        });
        // Home without a flush: the group is durable, replay restores
        // them; the next full group flushes them first.
        out.append(&mut home);
        Ok(out)
    }

    /// Pages a commit of `bytes` of images needs, with slack for headers.
    pub fn pages_for(bytes: usize, units: usize) -> u64 {
        let per = MAX_FRAG - REC_HDR - 8;
        ((bytes + units * 64 + 128).div_ceil(per) + units + 2) as u64
    }

    /// Fresh journal content for mkfs: one zeroed range per block.
    pub fn zero_ranges(&self, geo: &Geometry) -> Result<Vec<IoReq>, FsError> {
        let mut v = Vec::new();
        for b in &self.blocks {
            let (loc, alt) = super::ptr_locs(geo, b)?;
            v.push(IoReq::Zero {
                loc,
                len: geo.block_size() as u64,
                alt,
            });
        }
        Ok(v)
    }
}

/// Builds the log pages of one commit group. Pages are heap buffers; the
/// current one is `pages.last()` (positioned at `pos`).
struct Pages {
    tail: u64,
    /// The `tail_lsn` its pages name: the oldest group with logged data
    /// not home (§8.6), else this one.
    log_tail: u64,
    /// Pages it may use: those up to the oldest such group's first page.
    limit: u64,
    page_lsn: Option<u64>,
    pages: Vec<(u64, Vec<u8>)>,
    pos: (usize, u16),
    head: u64,
    wrap: u32,
    n_pages: u64,
    slot: u16,
}

impl Pages {
    /// `from`: a lazy group's oldest group in the replay (§8.6), whose
    /// pages it keeps too.
    fn new(tail: u64, j: &Journal, from: Option<(u64, u64)>) -> Result<Self, FsError> {
        let n = j.n_pages();
        let oldest = match (j.open.front().map(|g| (g.lsn, g.first_page)), from) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (a, b) => a.or(b),
        };
        let (log_tail, limit) = match oldest {
            Some((lsn, fp)) => (lsn, (fp + n - j.head) % n),
            None => (tail, n - 1),
        };
        let mut p = Self {
            tail,
            log_tail,
            limit,
            page_lsn: None,
            pages: Vec::new(),
            pos: (0, 0),
            head: j.head,
            wrap: j.wrap,
            n_pages: j.n_pages(),
            slot: j.slot,
        };
        p.open()?;
        Ok(p)
    }

    /// Start a fresh page at `head`.
    fn open(&mut self) -> Result<(), FsError> {
        if self.head >= self.n_pages {
            self.head = 0;
            self.wrap += 1;
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(LOG_PAGE_SIZE)
            .map_err(|_| FsError::NoSpace)?;
        buf.resize(LOG_PAGE_SIZE, 0);
        PageWriter::new(&mut buf)?;
        self.pages.push((self.head, buf));
        self.head += 1;
        self.pos = (0, 0);
        if self.pages.len() as u64 > self.limit {
            // Logged data not home holds the pages it needs: wait for it.
            return Err(if self.limit < self.n_pages - 1 {
                FsError::NeedDrain
            } else {
                FsError::NoSpace
            });
        }
        Ok(())
    }

    fn writer(&mut self) -> Result<PageWriter<'_>, FsError> {
        let (used, n) = self.pos;
        let buf = &mut self.pages.last_mut().ok_or(FsError::Corrupt)?.1;
        Ok(PageWriter::resume(buf, used, n)?)
    }

    /// Seal the current page with `flags`; with `more`, open the next.
    fn seal(&mut self, flags: u16, more: bool) -> Result<(), FsError> {
        let seq = self.page_lsn.take().unwrap_or(self.tail);
        let (slot, wrap, tail) = (self.slot, self.wrap, self.log_tail);
        self.writer()?.finish(slot, seq, wrap, flags, tail)?;
        if more { self.open() } else { Ok(()) }
    }

    fn record(&mut self, r: &LogRecord<'_>, lsn: u64, body: &mut Vec<u8>) -> Result<(), FsError> {
        body.clear();
        body.resize(r.body_len(), 0);
        r.encode(&mut Writer::new(body))?;
        let tx = (self.tail & 0xffff_ffff) as u32;
        let mut rest: &[u8] = body;
        loop {
            let room = (self.writer()?.free() & !7).saturating_sub(REC_HDR);
            // Avoid tiny fragments: start a new page instead.
            if room == 0 || (room < rest.len() && room < 64) {
                self.seal(0, true)?;
                continue;
            }
            let (chunk, more) = rest.split_at(rest.len().min(room));
            let flags = if more.is_empty() {
                rec_flags::LAST
            } else {
                rec_flags::CONT
            };
            self.page_lsn.get_or_insert(lsn);
            let mut w = self.writer()?;
            w.push(r.kind(), flags, tx, lsn, chunk)?;
            self.pos = w.position();
            rest = more;
            if rest.is_empty() {
                return Ok(());
            }
        }
    }
}

fn dedup(mut v: Vec<u32>) -> Vec<u32> {
    v.sort_unstable();
    v.dedup();
    v
}

/// Append a flush of every disk written by `out` since its last flush.
fn push_flushes(out: &mut Vec<IoReq>) {
    let since = out
        .iter()
        .rposition(|r| matches!(r, IoReq::Flush { .. }))
        .map_or(0, |i| i + 1);
    let disks = written_disks(out.get(since..).unwrap_or(&[]));
    for d in disks {
        out.push(IoReq::Flush { disk: d });
    }
}

/// The disks `ios` write to, every copy's (§12), each once.
fn written_disks(ios: &[IoReq]) -> Vec<u32> {
    let disks: Vec<u32> = ios
        .iter()
        .flat_map(|r| {
            let (loc, alt) = match r {
                IoReq::Write { loc, alt, .. } | IoReq::Zero { loc, alt, .. } => (Some(*loc), *alt),
                _ => (None, Alts::NONE),
            };
            loc.into_iter()
                .chain(alt.0)
                .filter(|l| !l.is_none())
                .map(|l| l.disk)
        })
        .collect();
    dedup(disks)
}
