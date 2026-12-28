//! Tokens (§9): the token server table, the client token cache with local
//! pins, and the requester-driven acquire flow of §9.3.
//!
//! Supported so far: whole-object `RO`/`XW` tokens on any generic key
//! (`Range` keys are always granted as `[0, ∞)`). Everything here is a pure
//! state machine; message transport is the caller's.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use tess_proto::catalog::Body;
use tess_proto::msg::{
    TokAcquire, TokGrant, TokRelinquish, TokReq, TokResult, TokRevoke, TokRevokeReply,
};
use tess_proto::types::{Epochs, Mode, NodeId, PartMask, Range64, TessErr, TokenKey};

/// `FsGlobal` *barrier* key (§16.1, §18.2): every metadata operation of a
/// shared mount holds it in `Ro` while it runs; a node that takes it in
/// `Xw` has every other node quiesced, its journal checkpointed and its
/// metadata cache dropped, and may change the file system's geometry (disk
/// table, disk states). Nodes re-read the geometry when they get it back.
pub const TOK_META: u16 = 1;
/// `FsGlobal` key of the journal table block (log slot states).
pub const TOK_JNLTAB: u16 = 2;
/// `FsGlobal` key of the fileset table (§16.2).
pub const TOK_FSETTAB: u16 = 3;

/// Rounds of `Busy` → revoke → re-acquire before an acquire gives up. A
/// round repeats when a holder's reply is stale (its grant was still in
/// flight), which resolves within a few round trips.
pub const MAX_ROUNDS: u32 = 10_000;
/// Revoke deadline sent to holders.
pub const REVOKE_DEADLINE_MS: u32 = 30_000;

/// Generic-mode compatibility (§9.2): `RO` is shared, `XW` exclusive.
pub fn compatible(a: Mode, b: Mode) -> bool {
    matches!((a, b), (Mode::Nl, _) | (_, Mode::Nl) | (Mode::Ro, Mode::Ro))
}

/// Whether holding `held` satisfies a need for `want`.
pub fn covers(held: Mode, want: Mode) -> bool {
    match want {
        Mode::Nl => true,
        Mode::Ro => matches!(held, Mode::Ro | Mode::Xw),
        _ => held == want,
    }
}

/// The mode a holder may keep when a requester wants `want`.
pub fn keep_for(want: Mode) -> Mode {
    if want == Mode::Ro { Mode::Ro } else { Mode::Nl }
}

fn supported(mode: Mode) -> bool {
    matches!(mode, Mode::Ro | Mode::Xw)
}

// ---- byte ranges (§9.2) ---------------------------------------------------

/// Whether two ranges (`[start, end)`) share a byte.
pub fn overlaps(a: Range64, b: Range64) -> bool {
    a.start < b.end && b.start < a.end
}

/// The modes held over parts of a range key's byte space, by range:
/// sorted, disjoint, adjacent ones of one mode merged.
pub type Segs = Vec<(Range64, Mode)>;

fn normalize(segs: &mut Segs) {
    segs.retain(|(r, m)| r.start < r.end && *m != Mode::Nl);
    segs.sort_unstable_by_key(|(r, _)| r.start);
    let mut out: Segs = Vec::with_capacity(segs.len());
    for (r, m) in segs.drain(..) {
        match out.last_mut() {
            Some((l, lm)) if *lm == m && l.end == r.start => l.end = r.end,
            _ => out.push((r, m)),
        }
    }
    *segs = out;
}

/// `segs` with `r` granted in `mode`: parts of it held in `Xw` stay so
/// when `mode` is `Ro` (a grant never lowers a held mode).
pub fn grant_range(segs: &mut Segs, r: Range64, mode: Mode) {
    let mut out: Segs = Vec::with_capacity(segs.len() + 2);
    let mut kept_xw: Vec<Range64> = Vec::new();
    for &(s, m) in segs.iter() {
        if !overlaps(s, r) {
            out.push((s, m));
            continue;
        }
        if s.start < r.start {
            out.push((
                Range64 {
                    start: s.start,
                    end: r.start,
                },
                m,
            ));
        }
        if r.end < s.end {
            out.push((
                Range64 {
                    start: r.end,
                    end: s.end,
                },
                m,
            ));
        }
        if mode == Mode::Ro && m == Mode::Xw {
            kept_xw.push(Range64 {
                start: s.start.max(r.start),
                end: s.end.min(r.end),
            });
        }
    }
    kept_xw.sort_unstable_by_key(|k| k.start);
    let mut at = r.start;
    for k in &kept_xw {
        if at < k.start {
            out.push((
                Range64 {
                    start: at,
                    end: k.start,
                },
                mode,
            ));
        }
        out.push((*k, Mode::Xw));
        at = at.max(k.end);
    }
    if at < r.end {
        out.push((
            Range64 {
                start: at,
                end: r.end,
            },
            mode,
        ));
    }
    *segs = out;
    normalize(segs);
}

/// `segs` after giving up `r` down to `kept` (`Nl`: dropped, `Ro`: held
/// `Xw` lowered to `Ro`); nothing is added.
pub fn lower_range(segs: &mut Segs, r: Range64, kept: Mode) {
    let mut out: Segs = Vec::with_capacity(segs.len() + 2);
    for &(s, m) in segs.iter() {
        if !overlaps(s, r) {
            out.push((s, m));
            continue;
        }
        if s.start < r.start {
            out.push((
                Range64 {
                    start: s.start,
                    end: r.start,
                },
                m,
            ));
        }
        if r.end < s.end {
            out.push((
                Range64 {
                    start: r.end,
                    end: s.end,
                },
                m,
            ));
        }
        let lowered = if kept == Mode::Ro && m != Mode::Nl {
            Mode::Ro
        } else {
            Mode::Nl
        };
        out.push((
            Range64 {
                start: s.start.max(r.start),
                end: s.end.min(r.end),
            },
            lowered,
        ));
    }
    *segs = out;
    normalize(segs);
}

/// Whether `segs` hold all of `r` in modes covering `want`.
pub fn covers_range(segs: &Segs, r: Range64, want: Mode) -> bool {
    let mut at = r.start;
    for (s, m) in segs {
        if s.end <= at {
            continue;
        }
        if s.start > at || !covers(*m, want) {
            return false;
        }
        at = s.end;
        if at >= r.end {
            return true;
        }
    }
    at >= r.end
}

/// The span of the bytes of `r` that `segs` do not hold (`None`: all
/// held).
pub fn new_span(segs: &Segs, r: Range64) -> Option<Range64> {
    let mut lo = None;
    let mut hi = r.start;
    let mut at = r.start;
    let mut gap = |s: u64, e: u64| {
        if s < e {
            lo.get_or_insert(s);
            hi = e;
        }
    };
    for (s, _) in segs.iter().filter(|(s, _)| overlaps(*s, r)) {
        gap(at, s.start.max(r.start));
        at = at.max(s.end);
    }
    gap(at, r.end);
    lo.map(|start| Range64 { start, end: hi })
}

/// The strongest mode `segs` hold over any part of `r`.
pub fn mode_in(segs: &Segs, r: Range64) -> Mode {
    segs.iter()
        .filter(|(s, _)| overlaps(*s, r))
        .map(|(_, m)| *m)
        .max()
        .unwrap_or(Mode::Nl)
}

// ---- server -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holder {
    node: NodeId,
    mode: Mode,
    /// Grant sequence number this holder got (every range of a node's
    /// holding of a key has its latest).
    seq: u64,
    /// The bytes held (range keys, §9.2); [`Range64::FULL`] for others. A
    /// node holds a range key as several entries, one per range and mode.
    range: Range64,
}

#[derive(Debug, Default)]
struct KeyState {
    holders: Vec<Holder>,
    /// A node whose request was answered `Busy` and is revoking the
    /// holders: requests of other nodes in a mode conflicting with it are
    /// turned away meanwhile (`Recovering`: retry shortly), or holders
    /// that just gave the key up took it straight back before the
    /// requester's retry and it went round again (creates on three nodes
    /// passed the inode file's object token around thousands of times; a
    /// metanode creating in a directory took its record back from a
    /// reader revalidating it ten rounds in a row, 0.6 s). Bounded by
    /// `budget` denials, so a requester that never comes back does not
    /// keep others out.
    waiter: Option<Waiter>,
}

#[derive(Debug, Clone, Copy)]
struct Waiter {
    node: NodeId,
    /// The mode it asks for: requests compatible with it go on.
    mode: Mode,
    budget: u32,
    /// The bytes it revokes (range keys): requests for others go on.
    range: Range64,
    /// Its requests answered `Busy` in this turn: a holder asking again
    /// (it gave the key up) is granted in the first round only.
    rounds: u32,
}

impl KeyState {
    /// `node`'s holding of a range key, as ranges.
    fn segs_of(&self, node: NodeId) -> Segs {
        let mut s: Segs = self
            .holders
            .iter()
            .filter(|h| h.node == node)
            .map(|h| (h.range, h.mode))
            .collect();
        normalize(&mut s);
        s
    }

    /// Replace `node`'s holding of a range key with `segs` at `seq`.
    fn set_segs(&mut self, node: NodeId, segs: &Segs, seq: u64) {
        self.holders.retain(|h| h.node != node);
        for (r, m) in segs {
            self.holders.push(Holder {
                node,
                mode: *m,
                seq,
                range: *r,
            });
        }
    }
}

/// `TokRevokeReply::seq` of a holder that has nothing of the key and no
/// request for any token in flight: grants made before the revoke round
/// that it never got (their request timed out) can be forgotten.
pub const NOTHING_HELD: u64 = u64::MAX;

/// Requests of others a [`Waiter`] turns away at most.
const WAITER_BUDGET: u32 = 64;

/// Shard index for file-system-wide and FSM-owned keys (`FsGlobal`,
/// `AllocRegion`, `InoRegion`, `Quota`).
pub const FSM_SHARD: usize = 64;
/// Total intra-node token server shards: 64 HRW partitions + 1 FSM shard (§9.7).
pub const NUM_TOK_SHARDS: usize = 65;

/// Intra-node token server shard (`0..64` partition or `64` FSM) owning `k`.
#[inline]
pub fn shard_of_key(k: &TokenKey) -> usize {
    match tess_proto::types::key_partition(k) {
        Some(p) => (p as usize) & 63,
        None => FSM_SHARD,
    }
}

/// Whether `mask` covers shard `idx` (`0..64` partition or `64` FSM).
#[inline]
pub fn mask_has_shard(mask: PartMask, idx: usize) -> bool {
    if idx < 64 {
        (mask.parts >> idx) & 1 != 0
    } else {
        mask.fsm
    }
}

/// Single-shard mask for shard `idx`.
#[inline]
pub fn shard_mask(idx: usize) -> PartMask {
    if idx < 64 {
        PartMask {
            parts: 1u64 << idx,
            fsm: false,
        }
    } else {
        PartMask {
            parts: 0,
            fsm: true,
        }
    }
}

/// Per-shard rebuild state (§15.2).
#[derive(Debug, Default, Clone)]
pub struct ShardRebuild {
    pub min_seq: u64,
    pub pending: alloc::collections::BTreeSet<NodeId>,
    pub blind: alloc::collections::BTreeSet<NodeId>,
    /// Nodes that went into recovery since they reported, if they did: their
    /// locks here are of before.
    pub stale: alloc::collections::BTreeSet<NodeId>,
}

/// One independent token server shard (`0..64` partition or `64` FSM, §9.7).
/// In the kernel module each shard is owned by its own per-shard mutex so
/// concurrent acquires, relinquishes and POSIX locks on different partitions
/// run in parallel across cores without sharing a node-wide lock.
#[derive(Debug)]
pub struct TokShard {
    pub id: u8,
    fss: BTreeMap<[u8; 16], BTreeMap<TokenKey, KeyState>>,
    /// Whether this shard serves `fs`; absent means served (standalone tests).
    served: BTreeMap<[u8; 16], bool>,
    /// Epoch-anchored monotonic grant sequence counter per file system (§9.3).
    seqs: BTreeMap<[u8; 16], u64>,
    /// Failed or withdrawn nodes whose journal is being recovered (§15.1).
    recovering: BTreeMap<[u8; 16], alloc::collections::BTreeSet<NodeId>>,
    /// Those of `recovering` this node itself saw restart, holding tokens
    /// here, and the FSM has not asked about since: what it says of them may
    /// be of a failure before (§15.2).
    restarted: BTreeMap<[u8; 16], alloc::collections::BTreeSet<NodeId>>,
    /// Active rebuild for this shard (§15.2).
    rebuilding: BTreeMap<[u8; 16], ShardRebuild>,
    /// Minimum membership epoch accepted by `acquire_from` for this shard.
    part_epoch: BTreeMap<[u8; 16], u64>,
    /// The view this shard was last told to serve `fs` in.
    views: BTreeMap<[u8; 16], u64>,
    /// Partition-local POSIX byte-range lock tables (§11.9).
    plocks: BTreeMap<[u8; 16], crate::plock::PlockTable>,
    /// The lock requests handled last.
    plock_order: BTreeMap<[u8; 16], crate::plock::PlockOrder>,
}

impl TokShard {
    pub fn new(id: u8) -> Self {
        Self {
            id,
            fss: BTreeMap::new(),
            served: BTreeMap::new(),
            seqs: BTreeMap::new(),
            recovering: BTreeMap::new(),
            restarted: BTreeMap::new(),
            rebuilding: BTreeMap::new(),
            part_epoch: BTreeMap::new(),
            views: BTreeMap::new(),
            plocks: BTreeMap::new(),
            plock_order: BTreeMap::new(),
        }
    }

    pub fn is_served(&self, fs: &[u8; 16]) -> bool {
        self.served.get(fs).copied().unwrap_or(true)
    }

    /// The rebuild of this shard's table, if it is not finished (tests).
    pub fn rebuild_of(&self, fs: &[u8; 16]) -> Option<&ShardRebuild> {
        self.rebuilding.get(fs)
    }

    /// Whether this shard serves `fs` and is at view `epoch`. A shard answers
    /// only nodes at its own view (§15.1): the sender may have failed in a
    /// later one, or the shard may be another node's.
    pub fn serves_at(&self, fs: &[u8; 16], epoch: u64) -> bool {
        self.served.get(fs) == Some(&true) && self.views.get(fs) == Some(&epoch)
    }

    /// Set or test a POSIX lock for `from` (§11.9); returns the lock in its
    /// way. `Recovering` while the table waits for reports, which may name
    /// others, or `from` is under recovery; and to a request to set one that is
    /// older than another handled for its owner (`xid`).
    pub fn plock_op(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        xid: u64,
        test_only: bool,
        lock: &tess_proto::msg::Plock,
    ) -> Result<Option<(NodeId, tess_proto::msg::Plock)>, TessErr> {
        if self.rebuilding.contains_key(&fs) || self.is_recovering(&fs, from) {
            return Err(TessErr::Recovering);
        }
        if test_only {
            return Ok(self.plock_table(fs).test(from, lock));
        }
        let order = self.plock_order.entry(fs).or_default();
        if !order.is_new(from, lock, xid) {
            return Err(TessErr::Recovering);
        }
        order.handled(from, lock, xid);
        Ok(self.plock_table(fs).set(from, lock).err())
    }

    pub fn plock_table(&mut self, fs: [u8; 16]) -> &mut crate::plock::PlockTable {
        self.plocks.entry(fs).or_default()
    }

    pub fn plock_table_ref(&self, fs: &[u8; 16]) -> Option<&crate::plock::PlockTable> {
        self.plocks.get(fs)
    }

    pub fn begin_rebuild(&mut self, fs: [u8; 16], members: &[NodeId]) {
        self.fss.remove(&fs);
        self.recovering.remove(&fs);
        self.restarted.remove(&fs);
        self.part_epoch.remove(&fs);
        self.plocks.remove(&fs);
        self.served.insert(fs, true);
        let mut pending = alloc::collections::BTreeSet::new();
        for &m in members {
            pending.insert(m);
        }
        self.rebuilding.insert(
            fs,
            ShardRebuild {
                min_seq: 0,
                pending,
                ..ShardRebuild::default()
            },
        );
    }

    /// Update whether this shard is served for `fs` at `epoch`; returns true
    /// if the shard was newly gained and entered rebuild.
    pub fn update_served(
        &mut self,
        fs: [u8; 16],
        now_served: bool,
        epoch: u64,
        members: &[NodeId],
    ) -> bool {
        let was_served = self.served.get(&fs).copied().unwrap_or(false);
        if !now_served {
            self.fss.remove(&fs);
            self.part_epoch.remove(&fs);
            self.rebuilding.remove(&fs);
            // Whom it kept out is not known any more when it is gained again.
            self.recovering.remove(&fs);
            self.restarted.remove(&fs);
            self.plocks.remove(&fs);
            self.plock_order.remove(&fs);
            self.served.insert(fs, false);
            return false;
        }
        self.served.insert(fs, true);
        self.views.insert(fs, epoch);
        let floor = epoch_seq_floor(epoch);
        if floor > 0 {
            let last = self.seqs.entry(fs).or_default();
            if *last < floor {
                *last = floor;
            }
        }
        if !was_served {
            // Marked while another node served it: that says nothing here.
            self.recovering.remove(&fs);
            if epoch > 0 {
                self.part_epoch.insert(fs, epoch);
            }
            let rb = self.rebuilding.entry(fs).or_default();
            rb.min_seq = rb.min_seq.max(floor);
            for &m in members {
                rb.pending.insert(m);
            }
            self.finish_rebuild(fs);
            return true;
        }
        false
    }

    pub fn forget_fs(&mut self, fs: &[u8; 16]) {
        self.fss.remove(fs);
        self.served.remove(fs);
        self.part_epoch.remove(fs);
        self.views.remove(fs);
        self.recovering.remove(fs);
        self.restarted.remove(fs);
        self.rebuilding.remove(fs);
        self.plocks.remove(fs);
        self.plock_order.remove(fs);
    }

    fn finish_rebuild(&mut self, fs: [u8; 16]) {
        if self
            .rebuilding
            .get(&fs)
            .is_some_and(|r| r.pending.is_empty() && r.blind.is_empty())
        {
            self.rebuilding.remove(&fs);
        }
    }

    pub fn report_part(
        &mut self,
        fs: [u8; 16],
        node: NodeId,
        tokens: &[tess_proto::msg::HeldToken],
    ) -> bool {
        if !self
            .rebuilding
            .get(&fs)
            .is_some_and(|rb| rb.pending.contains(&node))
        {
            return false;
        }
        if !self.is_served(&fs) {
            return false;
        }
        let me = usize::from(self.id);
        let keys = self.fss.entry(fs).or_default();
        let last = self.seqs.entry(fs).or_default();
        for t in tokens
            .iter()
            .filter(|t| supported(t.mode) && shard_of_key(&t.key) == me)
        {
            let st = keys.entry(t.key).or_default();
            *last = (*last).max(t.seq);
            if t.key.is_range() {
                for r in &t.ranges {
                    st.holders.push(Holder {
                        node,
                        mode: t.mode,
                        seq: t.seq,
                        range: *r,
                    });
                }
                continue;
            }
            st.holders.retain(|h| h.node != node);
            st.holders.push(Holder {
                node,
                mode: t.mode,
                seq: t.seq,
                range: Range64::FULL,
            });
        }
        true
    }

    pub fn report_done(&mut self, fs: [u8; 16], node: NodeId) {
        if let Some(rb) = self.rebuilding.get_mut(&fs) {
            rb.pending.remove(&node);
        }
        self.finish_rebuild(fs);
    }

    pub fn rebuild_lost(&mut self, fs: &[u8; 16], node: NodeId) -> bool {
        let Some(rb) = self.rebuilding.get_mut(fs) else {
            return false;
        };
        if rb.pending.remove(&node) || !rb.blind.contains(&node) {
            rb.blind.insert(node);
            return true;
        }
        false
    }

    /// Handle one key request belonging to this shard (§9.3).
    pub fn acquire_key(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        a: &TokAcquire,
        idx: usize,
        r: &TokReq,
        repliers: Option<&[NodeId]>,
    ) -> TokResult {
        if !self.is_served(&fs) {
            return TokResult::Denied {
                key: r.key,
                err: tess_proto::msg::TokErr::StaleEpoch,
            };
        }
        if let Some(&min_ep) = self.part_epoch.get(&fs)
            && min_ep != 0
            && a.epochs.mem != 0
            && a.epochs.mem < min_ep
        {
            return TokResult::Denied {
                key: r.key,
                err: tess_proto::msg::TokErr::StaleEpoch,
            };
        }
        // From a view this shard has not come to: a holder may have failed
        // and come back in it, and would say it holds nothing (§15.1).
        let behind = self.views.get(&fs).is_some_and(|v| a.epochs.mem > *v);
        if behind || self.rebuilding.contains_key(&fs) {
            return TokResult::Denied {
                key: r.key,
                err: tess_proto::msg::TokErr::Recovering,
            };
        }
        let rec = self.recovering.get(&fs).cloned().unwrap_or_default();
        let keys = self.fss.entry(fs).or_default();
        let st = keys.entry(r.key).or_default();
        if let Some(nodes) = repliers {
            for (rep, n) in a.revoke_replies.iter().zip(nodes) {
                if rep.key != r.key || *n == from || rec.contains(n) {
                    continue;
                }
                let Some(i) = st.holders.iter().position(|h| h.node == *n) else {
                    continue;
                };
                let hseq = st.holders.get(i).map_or(0, |h| h.seq);
                if hseq != rep.seq && hseq > rep.ticket {
                    continue;
                }
                if r.key.is_range() {
                    let mut segs = st.segs_of(*n);
                    let mut seq = hseq;
                    if rep.seq != NOTHING_HELD && rep.seq != 0 && rep.kept_mode != Mode::Nl {
                        seq = rep.seq;
                    }
                    lower_range(&mut segs, r.desired, rep.kept_mode);
                    st.set_segs(*n, &segs, seq);
                } else if rep.kept_mode == Mode::Nl {
                    st.holders.remove(i);
                } else if let Some(h) = st.holders.get_mut(i) {
                    h.mode = rep.kept_mode;
                    if rep.seq != NOTHING_HELD && rep.seq != 0 {
                        h.seq = rep.seq;
                    }
                }
            }
        } else {
            let mut asked: Vec<(NodeId, u64)> = Vec::new();
            for h in &st.holders {
                if h.node != from
                    && !rec.contains(&h.node)
                    && overlaps(h.range, r.required)
                    && !compatible(h.mode, r.mode)
                    && !asked.iter().any(|(n, _)| *n == h.node)
                {
                    asked.push((h.node, h.seq));
                }
            }
            for rep in a.revoke_replies.iter().filter(|x| x.key == r.key) {
                let node = match asked.iter().find(|(_, s)| *s == rep.seq) {
                    Some((n, _)) => Some(*n),
                    None => {
                        let mut c = asked.iter().filter(|(_, s)| *s <= rep.ticket);
                        match (c.next(), c.next()) {
                            (Some((n, _)), None) => Some(*n),
                            _ => None,
                        }
                    }
                };
                let Some(n) = node else { continue };
                asked.retain(|(x, _)| *x != n);
                let Some(i) = st.holders.iter().position(|h| h.node == n) else {
                    continue;
                };
                if r.key.is_range() {
                    let mut segs = st.segs_of(n);
                    let mut seq = st.holders.get(i).map_or(0, |h| h.seq);
                    if rep.seq != NOTHING_HELD && rep.seq != 0 && rep.kept_mode != Mode::Nl {
                        seq = rep.seq;
                    }
                    lower_range(&mut segs, r.desired, rep.kept_mode);
                    st.set_segs(n, &segs, seq);
                } else if rep.kept_mode == Mode::Nl {
                    st.holders.remove(i);
                } else if let Some(h) = st.holders.get_mut(i) {
                    h.mode = rep.kept_mode;
                    if rep.seq != NOTHING_HELD && rep.seq != 0 {
                        h.seq = rep.seq;
                    }
                }
            }
        }
        if !supported(r.mode) {
            return TokResult::Denied {
                key: r.key,
                err: tess_proto::msg::TokErr::NoMem,
            };
        }
        let mut conflicting: Vec<NodeId> = Vec::new();
        for h in &st.holders {
            if h.node != from
                && overlaps(h.range, r.required)
                && !compatible(h.mode, r.mode)
                && !conflicting.contains(&h.node)
            {
                conflicting.push(h.node);
            }
        }
        let held_by_failed = |n: &NodeId| rec.contains(n);
        if conflicting.iter().any(held_by_failed) || held_by_failed(&from) {
            return TokResult::Denied {
                key: r.key,
                err: tess_proto::msg::TokErr::Recovering,
            };
        }
        let holds = if r.key.is_range() {
            covers_range(&st.segs_of(from), r.required, r.mode)
        } else {
            st.holders
                .iter()
                .any(|h| h.node == from && covers(h.mode, r.mode))
        };
        if let Some(w) = st.waiter.as_mut()
            && w.node != from
            && !compatible(w.mode, r.mode)
            && !(holds && w.rounds <= 1)
            && overlaps(w.range, r.required)
        {
            if w.budget > 0 {
                w.budget -= 1;
                return TokResult::Denied {
                    key: r.key,
                    err: tess_proto::msg::TokErr::Recovering,
                };
            }
            st.waiter = None;
        }
        if conflicting.is_empty() {
            if st.waiter.is_some_and(|w| w.node == from) {
                st.waiter = None;
            }
            let last = self.seqs.entry(fs).or_default();
            *last += 1;
            let seq = *last;
            if r.key.is_range() {
                let (mut lo, mut hi) = (
                    r.desired.start.min(r.required.start),
                    r.desired.end.max(r.required.end),
                );
                for h in &st.holders {
                    if h.node == from || compatible(h.mode, r.mode) {
                        continue;
                    }
                    if h.range.end <= r.required.start {
                        lo = lo.max(h.range.end);
                    } else if h.range.start >= r.required.end {
                        hi = hi.min(h.range.start);
                    }
                }
                let range = Range64 { start: lo, end: hi };
                let mut segs = st.segs_of(from);
                grant_range(&mut segs, range, r.mode);
                st.set_segs(from, &segs, seq);
                return TokResult::Granted {
                    key: r.key,
                    mode: r.mode,
                    range,
                    seq,
                    data: None,
                };
            }
            let mode = match st.holders.iter().find(|h| h.node == from) {
                Some(h) if covers(h.mode, r.mode) => h.mode,
                _ => r.mode,
            };
            st.holders.retain(|h| h.node != from);
            st.holders.push(Holder {
                node: from,
                mode,
                seq,
                range: Range64::FULL,
            });
            TokResult::Granted {
                key: r.key,
                mode,
                range: Range64::FULL,
                seq,
                data: None,
            }
        } else {
            let ticket = self.seqs.get(&fs).copied().unwrap_or(0);
            let ships = a.flags & tess_proto::msg::acq_flags::SHIP != 0 && conflicting.len() == 1;
            if let Some(w) = st.waiter.as_mut()
                && w.node == from
            {
                w.rounds = w.rounds.saturating_add(1);
            } else if idx == 0
                && r.mode != Mode::Nl
                && st.waiter.is_none()
                && !r.key.is_held_by_users()
                && !ships
            {
                st.waiter = Some(Waiter {
                    node: from,
                    mode: r.mode,
                    budget: WAITER_BUDGET,
                    range: r.desired,
                    rounds: 1,
                });
            }
            TokResult::Busy {
                key: r.key,
                holders: conflicting,
                revoke_ticket: ticket,
            }
        }
    }

    /// Handle a single-shard `TokAcquire` (§9.3, §9.7): every key in `a` must
    /// belong to this shard.
    pub fn acquire_from(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        a: &TokAcquire,
        repliers: Option<&[NodeId]>,
    ) -> TokGrant {
        let repliers = repliers.filter(|r| r.len() == a.revoke_replies.len());
        let mut results = Vec::with_capacity(a.keys.len());
        for (idx, r) in a.keys.iter().enumerate() {
            results.push(self.acquire_key(fs, from, a, idx, r, repliers));
        }
        TokGrant {
            req_id: a.req_id,
            results,
        }
    }

    /// Handle a single-key relinquish on this shard: `from` gives back its
    /// grant `seq` (`None`: a build that does not name it). A later grant,
    /// of another request of `from`, stays (§9.3).
    pub fn relinquish_key(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        k: &TokenKey,
        m: Mode,
        range: Range64,
        seq: Option<u64>,
    ) {
        let Some(keys) = self.fss.get_mut(&fs) else {
            return;
        };
        if let Some(st) = keys.get_mut(k) {
            if seq.is_some_and(|s| st.holders.iter().any(|h| h.node == from && h.seq > s)) {
                return;
            }
            if k.is_range() {
                let mut segs = st.segs_of(from);
                let seq = st
                    .holders
                    .iter()
                    .find(|h| h.node == from)
                    .map_or(0, |h| h.seq);
                lower_range(&mut segs, range, m);
                st.set_segs(from, &segs, seq);
            } else if m == Mode::Nl {
                st.holders.retain(|h| h.node != from);
            } else if let Some(h) = st.holders.iter_mut().find(|h| h.node == from) {
                h.mode = m;
            }
            if st.waiter.is_some_and(|w| w.node == from) {
                st.waiter = None;
            }
            if st.holders.is_empty() && st.waiter.is_none() {
                keys.remove(k);
            }
        }
    }

    /// `seqs`: the grants given back, one per key (`EXT_GIVEN_SEQS`).
    pub fn relinquish(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        r: &TokRelinquish,
        seqs: Option<&[u64]>,
    ) {
        for (i, (k, m, range)) in r.keys.iter().enumerate() {
            let seq = seqs.and_then(|s| s.get(i)).copied();
            self.relinquish_key(fs, from, k, *m, *range, seq);
        }
    }

    pub fn holds_any(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.fss.get(fs).is_some_and(|keys| {
            keys.values()
                .any(|st| st.holders.iter().any(|h| h.node == node))
        })
    }

    pub fn freeze_recovery(&mut self, fs: [u8; 16], node: NodeId) -> bool {
        if let Some(rb) = self.rebuilding.get_mut(&fs) {
            rb.stale.insert(node);
        }
        self.recovering.entry(fs).or_default().insert(node)
    }

    pub fn is_recovering(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.recovering.get(fs).is_some_and(|s| s.contains(&node))
    }

    /// `node` restarted: what it holds here waits for its journal. In
    /// recovery already, it got nothing since, and the replay under way does.
    fn saw_restart(&mut self, node: NodeId) {
        self.forget_plock_order(node);
        let mut fss: Vec<[u8; 16]> = Vec::new();
        for fs in self.fss.keys().chain(self.plocks.keys()) {
            if !self.is_recovering(fs, node)
                && (self.holds_any(fs, node)
                    || self.plocks.get(fs).is_some_and(|t| t.has_node(node)))
            {
                fss.push(*fs);
            }
        }
        for fs in fss {
            self.freeze_recovery(fs, node);
            self.restarted.entry(fs).or_default().insert(node);
        }
    }

    fn forget_plock_order(&mut self, node: NodeId) {
        for o in self.plock_order.values_mut() {
            o.forget(node);
        }
    }

    fn forget_restart(&mut self, fs: &[u8; 16], node: NodeId) {
        if let Some(s) = self.restarted.get_mut(fs) {
            s.remove(&node);
            if s.is_empty() {
                self.restarted.remove(fs);
            }
        }
    }

    fn awaits_question(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.restarted.get(fs).is_some_and(|s| s.contains(&node))
    }

    /// The FSM says that `node` was recovered: not from a restart seen here
    /// that it has not asked about.
    fn told_recovered(&mut self, fs: [u8; 16], node: NodeId) {
        if !self.awaits_question(&fs, node) {
            self.release(fs, node);
        }
    }

    /// The FSM does not recover `node`, a member or not. It may not know of a
    /// restart seen here.
    fn not_recovering(&mut self, fs: [u8; 16], node: NodeId, member: bool) {
        if self.awaits_question(&fs, node) {
            return;
        }
        if member {
            self.let_in(fs, node);
        } else {
            self.release(fs, node);
        }
    }

    /// `node` is recovered, if this shard waits for that. If not, what it
    /// holds here it was granted since, and keeps.
    pub fn release(&mut self, fs: [u8; 16], node: NodeId) {
        let blind = |r: &ShardRebuild| r.blind.contains(&node);
        if self.is_recovering(&fs, node) || self.rebuilding.get(&fs).is_some_and(blind) {
            self.recovered(fs, node);
        }
    }

    /// Member `node` needs no recovery: it was let in before this rebuild,
    /// and keeps what it reports for it.
    pub fn let_in(&mut self, fs: [u8; 16], node: NodeId) {
        let Some(rb) = self.rebuilding.get_mut(&fs) else {
            self.release(fs, node);
            return;
        };
        rb.blind.remove(&node);
        if rb.stale.remove(&node)
            && let Some(pt) = self.plocks.get_mut(&fs)
        {
            pt.drop_node(node);
        }
        if let Some(r) = self.recovering.get_mut(&fs) {
            r.remove(&node);
        }
        self.forget_restart(&fs, node);
        self.finish_rebuild(fs);
    }

    /// `node` begins its report: one from before, when it may have failed
    /// since, does not count any more.
    pub fn report_anew(&mut self, fs: [u8; 16], node: NodeId) {
        let Some(rb) = self.rebuilding.get_mut(&fs) else {
            return;
        };
        if !rb.pending.contains(&node) {
            return;
        }
        rb.stale.remove(&node);
        if let Some(pt) = self.plocks.get_mut(&fs) {
            pt.drop_node(node);
        }
        if let Some(keys) = self.fss.get_mut(&fs) {
            keys.retain(|_, st| {
                st.holders.retain(|h| h.node != node);
                !st.holders.is_empty() || st.waiter.is_some()
            });
        }
    }

    /// `node` is under recovery: nothing is granted before it is done if
    /// this shard is being rebuilt, and nothing it holds otherwise.
    pub fn mark_blind(&mut self, fs: [u8; 16], node: NodeId) {
        if let Some(rb) = self.rebuilding.get_mut(&fs) {
            rb.blind.insert(node);
        }
        self.freeze_recovery(fs, node);
    }

    pub fn recovered(&mut self, fs: [u8; 16], node: NodeId) {
        self.forget_restart(&fs, node);
        if let Some(rb) = self.rebuilding.get_mut(&fs) {
            rb.blind.remove(&node);
            self.finish_rebuild(fs);
        }
        if let Some(s) = self.recovering.get_mut(&fs) {
            s.remove(&node);
            if s.is_empty() {
                self.recovering.remove(&fs);
            }
        }
        if let Some(keys) = self.fss.get_mut(&fs) {
            keys.retain(|_, st| {
                st.holders.retain(|h| h.node != node);
                if st.waiter.is_some_and(|w| w.node == node) {
                    st.waiter = None;
                }
                !st.holders.is_empty() || st.waiter.is_some()
            });
        }
        // Not the order of its lock requests: of a mount that withdrew some may
        // still arrive (§11.9).
        if let Some(pt) = self.plocks.get_mut(&fs) {
            pt.drop_node(node);
        }
    }

    /// The mount of `fs` on `node` withdrew: no lock request of `node` up to
    /// `xid` counts any more.
    fn void_plocks(&mut self, fs: [u8; 16], node: NodeId, xid: u64) {
        self.plock_order.entry(fs).or_default().void(node, xid);
    }

    pub fn holder_ranges(
        &self,
        fs: &[u8; 16],
        key: &TokenKey,
    ) -> Vec<(NodeId, Range64, Mode, u64)> {
        self.fss
            .get(fs)
            .and_then(|k| k.get(key))
            .map(|st| {
                st.holders
                    .iter()
                    .map(|h| (h.node, h.range, h.mode, h.seq))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Token server coordinator over 64 HRW partition shards + 1 FSM shard (§9.7).
#[derive(Debug)]
pub struct TokServer {
    shards: Vec<Option<alloc::boxed::Box<TokShard>>>,
}

impl Default for TokServer {
    fn default() -> Self {
        Self::new()
    }
}

/// Bit shift of the membership epoch in epoch-anchored grant sequence numbers (§9.7).
pub const TOK_EPOCH_SHIFT: u32 = 40;

/// Grant sequence floor for membership/role `epoch`: `(epoch << 40)`.
#[inline]
pub fn epoch_seq_floor(epoch: u64) -> u64 {
    (epoch & 0x00ff_ffff) << TOK_EPOCH_SHIFT
}

/// State of a token table rebuild (§15.2).
#[derive(Debug, Default, Clone)]
pub struct Rebuild {
    /// Partitions / FSM keys currently rebuilding.
    pub mask: PartMask,
    /// Grant sequence floor (`epoch << 40`) of this rebuild: clients reporting
    /// for `mask` reject late pre-migration grants `<= min_seq`.
    pub min_seq: u64,
    /// Members that have not reported yet.
    pub pending: alloc::collections::BTreeSet<NodeId>,
    /// Failed nodes whose tokens nobody can report: rebuilding partitions
    /// wait until their journals are replayed.
    pub blind: alloc::collections::BTreeSet<NodeId>,
}

impl TokServer {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(NUM_TOK_SHARDS);
        for i in 0..NUM_TOK_SHARDS {
            shards.push(Some(alloc::boxed::Box::new(TokShard::new(i as u8))));
        }
        Self { shards }
    }

    /// Detach shard `idx` for independent per-shard locking in the kernel module.
    pub fn take_shard(&mut self, idx: usize) -> Option<alloc::boxed::Box<TokShard>> {
        self.shards.get_mut(idx)?.take()
    }

    /// Re-attach shard `idx` before multi-shard control operations.
    pub fn put_shard(&mut self, idx: usize, shard: alloc::boxed::Box<TokShard>) {
        if let Some(slot) = self.shards.get_mut(idx) {
            *slot = Some(shard);
        }
    }

    /// The shard `key` belongs to (tests).
    pub fn shard_for(&self, key: &TokenKey) -> Option<&TokShard> {
        self.shard(shard_of_key(key))
    }

    #[inline]
    fn shard(&self, idx: usize) -> Option<&TokShard> {
        self.shards.get(idx).and_then(|s| s.as_deref())
    }

    #[inline]
    fn shard_mut(&mut self, idx: usize) -> Option<&mut TokShard> {
        self.shards.get_mut(idx).and_then(|s| s.as_deref_mut())
    }

    fn all_shards(&self) -> impl Iterator<Item = &TokShard> {
        self.shards.iter().filter_map(|s| s.as_deref())
    }

    fn all_shards_mut(&mut self) -> impl Iterator<Item = &mut TokShard> {
        self.shards.iter_mut().filter_map(|s| s.as_deref_mut())
    }

    /// Start serving all of `fs` with a table rebuilt from the reports of
    /// `members` (§15.2). Drops any state from an earlier term.
    pub fn begin_rebuild(&mut self, fs: [u8; 16], members: impl IntoIterator<Item = NodeId>) {
        let m: Vec<NodeId> = members.into_iter().collect();
        for s in self.all_shards_mut() {
            s.begin_rebuild(fs, &m);
        }
    }

    /// Incrementally update the partition subset served on this node for
    /// `fs` at membership/role `epoch` (§9.7, §15.2).
    pub fn update_parts(
        &mut self,
        fs: [u8; 16],
        new_mask: PartMask,
        epoch: u64,
        members: &[NodeId],
    ) -> PartMask {
        if new_mask.is_empty() {
            for s in self.all_shards_mut() {
                s.forget_fs(&fs);
                s.served.insert(fs, false);
            }
            return PartMask::NONE;
        }
        let mut gained = PartMask::NONE;
        for (i, slot) in self.shards.iter_mut().enumerate() {
            let Some(s) = slot.as_deref_mut() else {
                continue;
            };
            let want = mask_has_shard(new_mask, i);
            if s.update_served(fs, want, epoch, members) {
                gained = gained.union(shard_mask(i));
            }
        }
        gained
    }

    /// Partition subset currently served for `fs`.
    pub fn served_mask(&self, fs: &[u8; 16]) -> PartMask {
        let mut mask = PartMask::NONE;
        for (i, slot) in self.shards.iter().enumerate() {
            if let Some(s) = slot.as_deref()
                && s.served.get(fs).copied().unwrap_or(false)
            {
                mask = mask.union(shard_mask(i));
            }
        }
        mask
    }

    /// Stop serving `fs` (all partitions moved elsewhere).
    pub fn forget_fs(&mut self, fs: &[u8; 16]) {
        for s in self.all_shards_mut() {
            s.forget_fs(fs);
        }
    }

    pub fn rebuild(&self, fs: &[u8; 16]) -> Option<Rebuild> {
        let mut mask = PartMask::NONE;
        let mut min_seq = 0u64;
        let mut pending = alloc::collections::BTreeSet::new();
        let mut blind = alloc::collections::BTreeSet::new();
        for (i, slot) in self.shards.iter().enumerate() {
            if let Some(s) = slot.as_deref()
                && let Some(rb) = s.rebuilding.get(fs)
            {
                mask = mask.union(shard_mask(i));
                min_seq = min_seq.max(rb.min_seq);
                for &n in &rb.pending {
                    pending.insert(n);
                }
                for &n in &rb.blind {
                    blind.insert(n);
                }
            }
        }
        if mask.is_empty() {
            None
        } else {
            Some(Rebuild {
                mask,
                min_seq,
                pending,
                blind,
            })
        }
    }

    /// Install the tokens `node` reports holding in `fs` (its last page).
    pub fn report(&mut self, fs: [u8; 16], node: NodeId, tokens: &[tess_proto::msg::HeldToken]) {
        if !self.report_part(fs, node, tokens) {
            return;
        }
        for s in self.all_shards_mut() {
            s.report_done(fs, node);
        }
    }

    /// Install a page of `node`'s report (more follow). Returns whether
    /// its report was awaited.
    pub fn report_part(
        &mut self,
        fs: [u8; 16],
        node: NodeId,
        tokens: &[tess_proto::msg::HeldToken],
    ) -> bool {
        let mut awaited = false;
        for s in self.all_shards_mut() {
            if s.report_part(fs, node, tokens) {
                awaited = true;
            }
        }
        awaited
    }

    /// A member that had to report failed: its tokens are unknown until
    /// its journal is replayed. Returns whether it was pending.
    pub fn rebuild_lost(&mut self, fs: &[u8; 16], node: NodeId) -> bool {
        let mut any = false;
        for s in self.all_shards_mut() {
            if s.rebuild_lost(fs, node) {
                any = true;
            }
        }
        any
    }

    /// File systems waiting for reports, with `(mask, min_seq, pending)`.
    pub fn reports_pending(&self) -> Vec<([u8; 16], PartMask, u64, Vec<NodeId>)> {
        let mut fss = alloc::collections::BTreeSet::new();
        for s in self.all_shards() {
            for (&fs, rb) in &s.rebuilding {
                if !rb.pending.is_empty() {
                    fss.insert(fs);
                }
            }
        }
        let mut out = Vec::new();
        for fs in fss {
            if let Some(rb) = self.rebuild(&fs)
                && !rb.pending.is_empty()
            {
                out.push((
                    fs,
                    rb.mask,
                    rb.min_seq,
                    rb.pending.iter().copied().collect(),
                ));
            }
        }
        out
    }

    /// Tokens `node` holds in `fs` according to this table (tests).
    pub fn held_by(&self, fs: &[u8; 16], node: NodeId) -> Vec<(TokenKey, Mode)> {
        let mut out = Vec::new();
        for s in self.all_shards() {
            if let Some(keys) = s.fss.get(fs) {
                for (k, st) in keys {
                    if let Some(m) = st
                        .holders
                        .iter()
                        .filter(|h| h.node == node)
                        .map(|h| h.mode)
                        .max()
                    {
                        out.push((*k, m));
                    }
                }
            }
        }
        out
    }

    /// Handle `TokAcquire` from `from` (§9.3).
    pub fn acquire(&mut self, fs: [u8; 16], from: NodeId, a: &TokAcquire) -> TokGrant {
        self.acquire_from(fs, from, a, None)
    }

    /// [`TokServer::acquire`] knowing the node each revoke reply comes
    /// from (`repliers`, one per `a.revoke_replies`; `EXT_REPLIERS`).
    pub fn acquire_from(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        a: &TokAcquire,
        repliers: Option<&[NodeId]>,
    ) -> TokGrant {
        let repliers = repliers.filter(|r| r.len() == a.revoke_replies.len());
        let mut results = Vec::with_capacity(a.keys.len());
        for (idx, r) in a.keys.iter().enumerate() {
            let sid = shard_of_key(&r.key);
            if let Some(shard) = self.shard_mut(sid) {
                results.push(shard.acquire_key(fs, from, a, idx, r, repliers));
            } else {
                results.push(TokResult::Denied {
                    key: r.key,
                    err: tess_proto::msg::TokErr::StaleEpoch,
                });
            }
        }
        TokGrant {
            req_id: a.req_id,
            results,
        }
    }

    /// Handle `TokRelinquish`: `from` gives up the listed tokens, `seqs`
    /// their grants, one per key (`EXT_GIVEN_SEQS`).
    pub fn relinquish(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        r: &TokRelinquish,
        seqs: Option<&[u64]>,
    ) {
        for (i, (k, m, range)) in r.keys.iter().enumerate() {
            let sid = shard_of_key(k);
            if let Some(shard) = self.shard_mut(sid) {
                let seq = seqs.and_then(|s| s.get(i)).copied();
                shard.relinquish_key(fs, from, k, *m, *range, seq);
            }
        }
    }

    /// `node` failed: hold its tokens until its journal of every file
    /// system it holds tokens of is recovered. Returns those file systems.
    pub fn begin_recovery(&mut self, node: NodeId) -> Vec<[u8; 16]> {
        let mut fss = alloc::collections::BTreeSet::new();
        for s in self.all_shards() {
            for (fs, keys) in &s.fss {
                let already = s.recovering.get(fs).is_some_and(|r| r.contains(&node));
                if !already
                    && keys
                        .values()
                        .any(|st| st.holders.iter().any(|h| h.node == node))
                {
                    fss.insert(*fs);
                }
            }
        }
        let mut out = Vec::with_capacity(fss.len());
        for fs in fss {
            for s in self.all_shards_mut() {
                s.freeze_recovery(fs, node);
            }
            out.push(fs);
        }
        out
    }

    /// `node` withdrew its mount of `fs` after an I/O error (§15.5).
    pub fn withdraw(&mut self, fs: [u8; 16], node: NodeId) -> bool {
        if !self.holds_any(&fs, node) || self.is_recovering(&fs, node) {
            return false;
        }
        self.freeze_recovery(fs, node);
        true
    }

    /// Whether `node` holds any token in `fs` on any shard.
    pub fn holds_any(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.all_shards().any(|s| s.holds_any(fs, node))
    }

    /// Put `node` into recovery in `fs` across all shards (§15.1, §15.5).
    pub fn freeze_recovery(&mut self, fs: [u8; 16], node: NodeId) -> bool {
        let mut any = false;
        for s in self.all_shards_mut() {
            if s.freeze_recovery(fs, node) {
                any = true;
            }
        }
        any
    }

    /// State of every file system served here (status).
    pub fn status(&self) -> Vec<tess_proto::ctl::TsStatus> {
        let mut fss = alloc::collections::BTreeSet::new();
        for s in self.all_shards() {
            for k in s
                .fss
                .keys()
                .chain(s.served.keys())
                .chain(s.rebuilding.keys())
                .chain(s.recovering.keys())
            {
                fss.insert(*k);
            }
        }
        let mut out = Vec::new();
        for fs in fss {
            let rb = self.rebuild(&fs);
            let mut mask = PartMask::NONE;
            let mut has_served = false;
            for (i, slot) in self.shards.iter().enumerate() {
                if let Some(s) = slot.as_deref()
                    && let Some(&v) = s.served.get(&fs)
                {
                    has_served = true;
                    if v {
                        mask = mask.union(shard_mask(i));
                    }
                }
            }
            if !has_served {
                mask = PartMask::ALL;
            }
            let mut rec = alloc::collections::BTreeSet::new();
            for s in self.all_shards() {
                if let Some(r) = s.recovering.get(&fs) {
                    for &n in r {
                        rec.insert(n);
                    }
                }
            }
            let mut st = tess_proto::ctl::TsStatus {
                fs_id: fs,
                rebuilding: rb.is_some(),
                pending: Vec::new(),
                blind: Vec::new(),
                recovering: Vec::new(),
                partitions: mask.parts,
                fsm: mask.fsm,
            };
            if let Some(r) = rb {
                for n in r.pending {
                    st.pending.push(n);
                }
                for n in r.blind {
                    st.blind.push(n);
                }
            }
            for n in rec {
                st.recovering.push(n);
            }
            out.push(st);
        }
        out
    }

    pub fn is_recovering(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.all_shards().any(|s| s.is_recovering(fs, node))
    }

    /// Nodes whose tokens in `fs` wait for the replay of their journal.
    pub fn recovering_nodes(&self, fs: &[u8; 16]) -> Vec<NodeId> {
        let mut nodes = alloc::collections::BTreeSet::new();
        for s in self.all_shards() {
            if let Some(r) = s.recovering.get(fs) {
                nodes.extend(r);
            }
            if let Some(rb) = s.rebuilding.get(fs) {
                nodes.extend(&rb.blind);
            }
        }
        nodes.into_iter().collect()
    }

    /// [`TokShard::release`] on every shard.
    pub fn release(&mut self, fs: [u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.release(fs, node);
        }
    }

    /// [`TokShard::let_in`] on every shard.
    pub fn let_in(&mut self, fs: [u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.let_in(fs, node);
        }
    }

    /// [`TokShard::saw_restart`] on every shard.
    pub fn saw_restart(&mut self, node: NodeId) {
        for s in self.all_shards_mut() {
            s.saw_restart(node);
        }
    }

    /// The FSM of `fs` knows of the last restart of `node`: it asks about it.
    pub fn restart_known(&mut self, fs: &[u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.forget_restart(fs, node);
        }
    }

    /// The view has `node` in another life now, or not at all: so does every
    /// FSM in it.
    pub fn view_knows(&mut self, node: NodeId) {
        for s in self.all_shards_mut() {
            s.restarted.retain(|_, r| {
                r.remove(&node);
                !r.is_empty()
            });
            s.forget_plock_order(node);
        }
    }

    /// No lock request of `node` in `fs` up to `xid` counts any more, on every
    /// shard: the mount that sent them withdrew.
    pub fn void_plocks(&mut self, fs: [u8; 16], node: NodeId, xid: u64) {
        for s in self.all_shards_mut() {
            s.void_plocks(fs, node, xid);
        }
    }

    /// [`TokShard::told_recovered`] on every shard.
    pub fn told_recovered(&mut self, fs: [u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.told_recovered(fs, node);
        }
    }

    /// [`TokShard::not_recovering`] on every shard.
    pub fn not_recovering(&mut self, fs: [u8; 16], node: NodeId, member: bool) {
        for s in self.all_shards_mut() {
            s.not_recovering(fs, node, member);
        }
    }

    /// [`TokShard::report_anew`] on every shard.
    pub fn report_anew(&mut self, fs: [u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.report_anew(fs, node);
        }
    }

    /// [`TokShard::mark_blind`] on every shard.
    pub fn mark_blind(&mut self, fs: [u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.mark_blind(fs, node);
        }
    }

    /// The node is at view `epoch`: so is every shard it serves.
    pub fn set_view(&mut self, epoch: u64) {
        for s in self.all_shards_mut() {
            s.views.values_mut().for_each(|v| *v = epoch);
        }
    }

    /// [`TokShard::mark_blind`] on the shards of `mask`; one that is not a
    /// `member` is not waited for to report either.
    pub fn mark_blind_in(&mut self, fs: [u8; 16], mask: PartMask, node: NodeId, member: bool) {
        for (i, slot) in self.shards.iter_mut().enumerate() {
            if let Some(s) = slot.as_deref_mut()
                && mask_has_shard(mask, i)
            {
                if !member {
                    s.rebuild_lost(&fs, node);
                }
                s.mark_blind(fs, node);
            }
        }
    }

    /// Shards of `fs` whose rebuild waits for the report of `node`.
    pub fn awaiting(&self, fs: &[u8; 16], node: NodeId) -> PartMask {
        let mut mask = PartMask::NONE;
        for (i, slot) in self.shards.iter().enumerate() {
            let rb = slot.as_deref().and_then(|s| s.rebuilding.get(fs));
            if rb.is_some_and(|r| r.pending.contains(&node)) {
                mask = mask.union(shard_mask(i));
            }
        }
        mask
    }

    /// Whether reports for a table being rebuilt here are still awaited.
    pub fn awaits_reports(&self, fs: &[u8; 16]) -> bool {
        self.all_shards()
            .any(|s| s.rebuilding.get(fs).is_some_and(|r| !r.pending.is_empty()))
    }

    /// Whether the file system manager's own table awaits reports.
    pub fn fsm_awaits_reports(&self, fs: &[u8; 16]) -> bool {
        self.shard(FSM_SHARD)
            .and_then(|s| s.rebuilding.get(fs))
            .is_some_and(|r| !r.pending.is_empty())
    }

    /// Shards still waiting for reports ask all `members` (again); with
    /// `untold`, also those that only wait for a recovery.
    pub fn await_all(&mut self, fs: &[u8; 16], members: &[NodeId], untold: bool) {
        for s in self.all_shards_mut() {
            if let Some(rb) = s.rebuilding.get_mut(fs)
                && (untold || !rb.pending.is_empty())
            {
                rb.pending.extend(members);
            }
        }
    }

    /// The journal of `node` in `fs` was replayed: forget its tokens there.
    pub fn recovered(&mut self, fs: [u8; 16], node: NodeId) {
        for s in self.all_shards_mut() {
            s.recovered(fs, node);
        }
    }

    /// Holders of `key` (for status and tests).
    pub fn holders(&self, fs: &[u8; 16], key: &TokenKey) -> Vec<(NodeId, Mode)> {
        self.shard(shard_of_key(key))
            .and_then(|s| s.fss.get(fs))
            .and_then(|k| k.get(key))
            .map(|st| st.holders.iter().map(|h| (h.node, h.mode)).collect())
            .unwrap_or_default()
    }

    /// `(pool, region)` pairs of `AllocRegion` tokens in `fs` currently held
    /// in `XW` by any node other than `except` (§10.7).
    pub fn other_xw_alloc_regions(&self, fs: &[u8; 16], except: NodeId) -> Vec<(u16, u32)> {
        let Some(keys) = self.shard(FSM_SHARD).and_then(|s| s.fss.get(fs)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (k, st) in keys {
            if let TokenKey::AllocRegion { pool, region } = *k
                && st
                    .holders
                    .iter()
                    .any(|h| h.node != except && h.mode == Mode::Xw)
            {
                out.push((pool, region));
            }
        }
        out
    }

    /// The node whose request is revoking the holders of `key`, the mode it
    /// asks for, the denials left and its rounds so far.
    pub fn waiting(&self, fs: &[u8; 16], key: &TokenKey) -> Option<(NodeId, Mode, u32, u32)> {
        self.shards
            .iter()
            .flatten()
            .find_map(|sh| sh.fss.get(fs)?.get(key)?.waiter)
            .map(|w| (w.node, w.mode, w.budget, w.rounds))
    }

    /// Holders of `key` with their bytes and grant seqs (for tests).
    pub fn holder_ranges(
        &self,
        fs: &[u8; 16],
        key: &TokenKey,
    ) -> Vec<(NodeId, Range64, Mode, u64)> {
        self.shard(shard_of_key(key))
            .map(|s| s.holder_ranges(fs, key))
            .unwrap_or_default()
    }

    /// POSIX lock set/test on the shard owning `lock.ino` (§9.7, §11.9).
    pub fn plock_op(
        &mut self,
        fs: [u8; 16],
        from: NodeId,
        xid: u64,
        test_only: bool,
        lock: &tess_proto::msg::Plock,
    ) -> Result<Option<(NodeId, tess_proto::msg::Plock)>, TessErr> {
        let sid = shard_of_key(&TokenKey::Flock { ino: lock.ino });
        let shard = self.shard_mut(sid).ok_or(TessErr::Recovering)?;
        shard.plock_op(fs, from, xid, test_only, lock)
    }

    /// Reinstall one reported POSIX lock into its owning shard (§15.2).
    pub fn plock_apply(&mut self, fs: [u8; 16], node: NodeId, lock: &tess_proto::msg::Plock) {
        let sid = shard_of_key(&TokenKey::Flock { ino: lock.ino });
        if let Some(shard) = self.shard_mut(sid) {
            shard.plock_table(fs).apply(node, lock);
        }
    }

    /// Whether `node` holds any POSIX lock in `fs` across shards.
    pub fn plock_holds_any(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.all_shards().any(|s| {
            s.plock_table_ref(fs)
                .is_some_and(|t| !t.of_node(node).is_empty())
        })
    }

    /// All POSIX locks of `node` in `fs` across shards (tests).
    pub fn plocks_of_node(&self, fs: &[u8; 16], node: NodeId) -> Vec<tess_proto::msg::Plock> {
        let mut out = Vec::new();
        for s in self.all_shards() {
            if let Some(t) = s.plock_table_ref(fs) {
                for l in t.of_node(node) {
                    out.push(l);
                }
            }
        }
        out
    }

    /// Whether no POSIX locks are held in `fs` across shards (tests).
    pub fn plocks_empty(&self, fs: &[u8; 16]) -> bool {
        self.all_shards()
            .all(|s| s.plock_table_ref(fs).is_none_or(|t| t.is_empty()))
    }
}

// ---- client -------------------------------------------------------------

#[derive(Debug, Clone)]
struct Held {
    /// For a range key, the strongest mode of `segs`.
    mode: Mode,
    seq: u64,
    /// Local users that must finish before a revoke proceeds (§9.4).
    pins: u32,
    /// Pins that need `Xw` (taken with [`TokClient::pin`] in `Xw`): a
    /// pinned token held in `Xw` with none of them may be lowered to `Ro`.
    xpins: u32,
    revoking: bool,
    /// Granted and not used yet: a revoke waits a moment so the requester
    /// that asked for it gets to use it once (anti-livelock).
    fresh: bool,
    /// A contended token (taken from or shared with another node) is kept
    /// until then (ms on the caller's clock) before a revoke proceeds, so
    /// a node working in a directory others work in too does a batch of
    /// operations per handoff, not one (a handoff costs a commit and a
    /// checkpoint).
    hold_until_ms: u64,
    /// Pinned since a revoke last found the token held ([`HOLD_IDLE_MS`]).
    used: bool,
    /// When a revoke waiting on the hold last saw the token used (ms;
    /// the grant at first).
    used_ms: u64,
    /// Revoked to a lower mode once (contended).
    revoked: bool,
    /// Range keys (§9.2): the bytes held, the pins by range, and the
    /// range a revoke in progress gives up (pins elsewhere go on).
    segs: Segs,
    rpins: Vec<(Range64, Mode)>,
    revoking_range: Range64,
    /// Monotonic per-bucket LRU tick updated on grant, pin and touch (§9.5).
    lru_tick: u64,
}

impl Held {
    fn new() -> Self {
        Self {
            mode: Mode::Nl,
            seq: 0,
            pins: 0,
            xpins: 0,
            revoking: false,
            fresh: false,
            hold_until_ms: 0,
            used: false,
            used_ms: 0,
            revoked: false,
            segs: Vec::new(),
            rpins: Vec::new(),
            revoking_range: Range64 { start: 0, end: 0 },
            lru_tick: 0,
        }
    }
}

/// How long a contended token is kept after it is granted (ms): a batch
/// of operations per handoff. The kernel forces a revoke after 100 ms.
pub const HOLD_MS: u64 = crate::timing::TimingPolicy::DEFAULT.hold_ms as u64;

/// A held contended inode record unit not used for this long (ms) goes at
/// once: a node that took a shared directory's record for one lookup kept
/// every other node's create in it waiting the whole [`HOLD_MS`]. Only
/// record units: a file's range or object token sits unpinned between a
/// writer's 1 MiB writes for longer than this, and releasing it there
/// handed a shared file's ranges back and forth mid-batch.
pub const HOLD_IDLE_MS: u64 = crate::timing::TimingPolicy::DEFAULT.hold_idle_ms as u64;

/// Keys kept [`HOLD_MS`] when contended: those of user files and
/// directories (a shared directory, a shared file) and inode records. Not
/// the system files' (the inode file grows under its object token, and
/// every node needs it a moment; holding it made nodes creating in their
/// own directories wait for each other), nor allocation and inode maps,
/// journals or quota ledgers, which each node has its own of.
fn held_on_contention(key: &TokenKey) -> bool {
    match *key {
        TokenKey::InodeObj { ino } | TokenKey::Range { ino } => {
            ino >= crate::fs::geo::sysino::FIRST_USER
        }
        TokenKey::InodeRec { .. } => true,
        _ => false,
    }
}

/// Result of [`TokClient::pin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    Pinned,
    /// Not held in a sufficient mode: acquire it.
    Acquire,
    /// A revoke is in progress: wait and retry.
    Revoking,
}

/// Result of [`TokClient::begin_revoke`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoke {
    /// Proceed: make the state covered by the token durable/invalid.
    Proceed { held: Mode },
    /// Local users still pin the token, or it was just granted: retry.
    Wait,
}

/// Number of independent hash buckets in a mount's local token cache (§11.2).
pub const NUM_LOCAL_TOK_BUCKETS: usize = 64;

/// Local token cache bucket index (`0..64`) for `key` (§11.2).
#[inline]
pub fn local_tok_bucket(key: &TokenKey) -> usize {
    let (tag, a, b): (u64, u64, u64) = match *key {
        TokenKey::FsGlobal { what } => (1, u64::from(what), 0),
        TokenKey::AllocRegion { pool, region } => (2, u64::from(pool), u64::from(region)),
        TokenKey::InodeRec { unit } => (3, unit, 0),
        TokenKey::InodeObj { ino } => (4, ino, 0),
        TokenKey::Range { ino } => (5, ino, 0),
        TokenKey::InoRegion { region } => (6, u64::from(region), 0),
        TokenKey::Quota { kind, id } => (7, u64::from(kind), u64::from(id)),
        TokenKey::Flock { ino } => (8, ino, 0),
        TokenKey::Open { ino } => (9, ino, 0),
        TokenKey::Inode { ino } => (10, ino, 0),
        TokenKey::Metanode { ino } => (11, ino, 0),
        TokenKey::DirBlock { dir, bucket } => (12, dir, bucket),
        TokenKey::DirName { dir, hash } => (13, dir, hash),
        TokenKey::Xattr { ino } => (14, ino, 0),
    };
    let mut h = tag.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ a.wrapping_mul(0xbf58_476d_1ce4_e5b9)
        ^ b.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    (h as usize) & (NUM_LOCAL_TOK_BUCKETS - 1)
}

/// Given-up grants remembered by [`TokClient`] across all buckets.
#[cfg_attr(not(test), allow(dead_code))]
const GIVEN_UP_KEEP: usize = 16384;
/// Given-up grants remembered per [`LocalTokBucket`] (generous headroom for hash spread).
const GIVEN_UP_KEEP_PER_BUCKET: usize = 512;

/// Maximum evicted-inode token candidates buffered per [`LocalTokBucket`] (§9.5).
const EVICTED_KEEP_PER_BUCKET: usize = 4096;

/// Whether `key` is a user-scope token eligible for LRU / shrinker reclamation (§9.5).
/// System files, global barriers, allocator regions and quota ledgers are pinned
/// in cache (they are few and hot).
pub fn is_reclaimable_key(key: &TokenKey, inos_per_unit: u64) -> bool {
    let first = crate::fs::geo::sysino::FIRST_USER;
    match *key {
        TokenKey::InodeObj { ino }
        | TokenKey::Range { ino }
        | TokenKey::Open { ino }
        | TokenKey::Flock { ino }
        | TokenKey::Xattr { ino }
        | TokenKey::Metanode { ino }
        | TokenKey::Inode { ino } => ino >= first,
        TokenKey::DirBlock { dir, .. } | TokenKey::DirName { dir, .. } => dir >= first,
        TokenKey::InodeRec { unit } => unit.saturating_mul(inos_per_unit.max(1)) >= first,
        TokenKey::FsGlobal { .. }
        | TokenKey::AllocRegion { .. }
        | TokenKey::InoRegion { .. }
        | TokenKey::Quota { .. } => false,
    }
}

/// One hash bucket of a mount's local token cache (§11.2).
///
/// Each bucket can be detached from [`TokClient`] and locked independently by
/// the embedder so token pins, grants, and revokes on distinct keys run in
/// parallel without contending on a mount-wide lock.
#[derive(Debug, Default)]
pub struct LocalTokBucket {
    toks: BTreeMap<TokenKey, Held>,
    /// Number of entries in [`Self::toks`] with `mode != Mode::Nl`.
    cached_count: usize,
    /// Keys whose `fresh` is set.
    fresh: alloc::collections::BTreeSet<TokenKey>,
    /// Grants given up (revoked to `Nl` and forgotten): `(seq, stamp)`.
    given_up: BTreeMap<TokenKey, (u64, u64)>,
    /// `given_up` by stamp of the last give-up (oldest first).
    given_up_order: BTreeMap<u64, TokenKey>,
    given_up_stamp: u64,
    /// Per-partition and FSM grant sequence floors (`epoch << 40`).
    min_seq_part: Vec<u64>,
    min_seq_fsm: u64,
    /// Monotonic LRU clock for this bucket (§9.5).
    lru_clock: u64,
    /// Keys whose VFS inode was evicted (preferred reclaim candidates, §9.5).
    evicted: alloc::collections::VecDeque<TokenKey>,
    evicted_set: alloc::collections::BTreeSet<TokenKey>,
    /// The last key [`Self::sample_lru`] looked at: the next call goes on
    /// after it (§9.5).
    clock: Option<TokenKey>,
    /// [`Self::sample_lru`] passed the last key since the turn began.
    clock_wrapped: bool,
}

impl LocalTokBucket {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mode(&self, key: &TokenKey) -> Mode {
        self.toks.get(key).map_or(Mode::Nl, |h| h.mode)
    }

    /// Usable for `mode` right now (held and not being revoked).
    pub fn usable(&self, key: &TokenKey, mode: Mode) -> bool {
        self.toks
            .get(key)
            .is_some_and(|h| !h.revoking && covers(h.mode, mode))
    }

    /// Whether bytes `r` of range key `key` are held in `mode` and not being
    /// revoked right now.
    pub fn usable_range(&self, key: &TokenKey, mode: Mode, r: Range64) -> bool {
        self.toks.get(key).is_some_and(|h| {
            !(h.revoking && overlaps(h.revoking_range, r)) && covers_range(&h.segs, r, mode)
        })
    }

    /// Mark the token used (clears the post-grant grace and updates LRU).
    pub fn touch(&mut self, key: &TokenKey) {
        if let Some(h) = self.toks.get_mut(key) {
            self.lru_clock = self.lru_clock.wrapping_add(1);
            h.lru_tick = self.lru_clock;
            h.fresh = false;
            h.used = true;
            self.fresh.remove(key);
            self.evicted_set.remove(key);
        }
    }

    pub fn pin(&mut self, key: &TokenKey, mode: Mode) -> Pin {
        if key.is_range() {
            return self.pin_range(key, mode, Range64::FULL);
        }
        match self.toks.get_mut(key) {
            Some(h) if h.revoking => Pin::Revoking,
            Some(h) if covers(h.mode, mode) => {
                self.lru_clock = self.lru_clock.wrapping_add(1);
                h.lru_tick = self.lru_clock;
                h.pins += 1;
                h.used = true;
                if mode == Mode::Xw {
                    h.xpins += 1;
                }
                if h.fresh {
                    h.fresh = false;
                    self.fresh.remove(key);
                }
                self.evicted_set.remove(key);
                Pin::Pinned
            }
            _ => Pin::Acquire,
        }
    }

    pub fn unpin(&mut self, key: &TokenKey) {
        if key.is_range() {
            let mode = self
                .toks
                .get(key)
                .and_then(|h| h.rpins.iter().find(|(r, _)| *r == Range64::FULL))
                .map_or(Mode::Ro, |p| p.1);
            return self.unpin_range(key, mode, Range64::FULL);
        }
        if let Some(h) = self.toks.get_mut(key) {
            h.pins = h.pins.saturating_sub(1);
        }
    }

    /// Release a pin taken in `mode`.
    pub fn unpin_mode(&mut self, key: &TokenKey, mode: Mode) {
        if key.is_range() {
            return self.unpin_range(key, mode, Range64::FULL);
        }
        if let Some(h) = self.toks.get_mut(key) {
            h.pins = h.pins.saturating_sub(1);
            if mode == Mode::Xw {
                h.xpins = h.xpins.saturating_sub(1);
            }
        }
    }

    /// Pin the bytes `r` of range key `key` in `mode` (§9.2).
    pub fn pin_range(&mut self, key: &TokenKey, mode: Mode, r: Range64) -> Pin {
        let Some(h) = self.toks.get_mut(key) else {
            return Pin::Acquire;
        };
        if h.revoking && overlaps(h.revoking_range, r) {
            return Pin::Revoking;
        }
        if !covers_range(&h.segs, r, mode) {
            return Pin::Acquire;
        }
        self.lru_clock = self.lru_clock.wrapping_add(1);
        h.lru_tick = self.lru_clock;
        h.rpins.push((r, mode));
        h.pins += 1;
        h.used = true;
        if mode == Mode::Xw {
            h.xpins += 1;
        }
        if h.fresh {
            h.fresh = false;
            self.fresh.remove(key);
        }
        self.evicted_set.remove(key);
        Pin::Pinned
    }

    /// Release a pin [`LocalTokBucket::pin_range`] took.
    pub fn unpin_range(&mut self, key: &TokenKey, mode: Mode, r: Range64) {
        if let Some(h) = self.toks.get_mut(key)
            && let Some(i) = h.rpins.iter().position(|p| *p == (r, mode))
        {
            h.rpins.swap_remove(i);
            h.pins = h.pins.saturating_sub(1);
            if mode == Mode::Xw {
                h.xpins = h.xpins.saturating_sub(1);
            }
        }
    }

    /// Whether bytes `r` of range key `key` are held in a mode covering `want`.
    pub fn holds_range(&self, key: &TokenKey, want: Mode, r: Range64) -> bool {
        self.toks
            .get(key)
            .is_some_and(|h| covers_range(&h.segs, r, want))
    }

    /// The bytes of range key `key` held, and in which modes.
    pub fn ranges(&self, key: &TokenKey) -> Segs {
        self.toks.get(key).map_or_else(Vec::new, |h| h.segs.clone())
    }

    /// Pins of `key` that need `Xw`.
    pub fn xpins(&self, key: &TokenKey) -> u32 {
        self.toks.get(key).map_or(0, |h| h.xpins)
    }

    /// Lower the held mode of a pinned token whose holder answers a revoke keeping `mode`.
    pub fn lower(&mut self, key: &TokenKey, mode: Mode) {
        if let Some(h) = self.toks.get_mut(key)
            && !covers(mode, h.mode)
        {
            let was = h.mode != Mode::Nl;
            h.mode = mode;
            if was && mode == Mode::Nl {
                self.cached_count -= 1;
            }
        }
    }

    /// Grant sequence of the held mode of `key` (0 if not held).
    pub fn seq(&self, key: &TokenKey) -> u64 {
        self.toks.get(key).map_or(0, |h| h.seq)
    }

    /// Tokens cached in this bucket (held in a mode other than `Nl`).
    pub fn cached(&self) -> usize {
        self.cached_count
    }

    pub fn pins(&self, key: &TokenKey) -> u32 {
        self.toks.get(key).map_or(0, |h| h.pins)
    }

    fn min_seq_of(&self, key: &TokenKey) -> u64 {
        match tess_proto::types::key_partition(key) {
            Some(p) => self.min_seq_part.get(p as usize).copied().unwrap_or(0),
            None => self.min_seq_fsm,
        }
    }

    fn give_up(&mut self, key: TokenKey, seq: u64) {
        self.given_up_stamp += 1;
        let stamp = self.given_up_stamp;
        let seq = match self.given_up.get(&key) {
            Some(&(g, old)) => {
                self.given_up_order.remove(&old);
                g.max(seq)
            }
            None => seq,
        };
        self.given_up.insert(key, (seq, stamp));
        self.given_up_order.insert(stamp, key);
        while self.given_up.len() > GIVEN_UP_KEEP_PER_BUCKET {
            let Some((_, k)) = self.given_up_order.pop_first() else {
                break;
            };
            self.given_up.remove(&k);
        }
    }

    fn forget_given_up(&mut self, key: &TokenKey) {
        if let Some((_, stamp)) = self.given_up.remove(key) {
            self.given_up_order.remove(&stamp);
        }
    }

    pub fn granted_at(&mut self, key: TokenKey, mode: Mode, seq: u64, now_ms: u64) {
        self.granted_range_at(key, mode, Range64::FULL, seq, now_ms);
    }

    pub fn granted_range_at(
        &mut self,
        key: TokenKey,
        mode: Mode,
        range: Range64,
        seq: u64,
        now_ms: u64,
    ) -> Option<Range64> {
        let mut added = None;
        let floor = self.min_seq_of(&key);
        if floor != 0 && seq <= floor {
            return None;
        }
        let contended = held_on_contention(&key)
            && (self.given_up.contains_key(&key) || self.toks.get(&key).is_some_and(|h| h.revoked));
        if let Some(&(g, _)) = self.given_up.get(&key) {
            if seq <= g {
                return None;
            }
            self.forget_given_up(&key);
        }
        let e = self.toks.entry(key).or_insert_with(Held::new);
        let apply = if key.is_range() {
            seq >= e.seq
        } else {
            seq > e.seq || (seq == e.seq && !covers(e.mode, mode))
        };
        if apply {
            let was = e.mode != Mode::Nl;
            if key.is_range() {
                added = new_span(&e.segs, range);
                grant_range(&mut e.segs, range, mode);
                e.mode = mode_in(&e.segs, Range64::FULL);
            } else {
                e.mode = mode;
            }
            let now = e.mode != Mode::Nl;
            if !was && now {
                self.cached_count += 1;
            } else if was && !now {
                self.cached_count -= 1;
            }
            e.seq = seq;
            self.lru_clock = self.lru_clock.wrapping_add(1);
            e.lru_tick = self.lru_clock;
            e.fresh = true;
            self.fresh.insert(key);
            self.evicted_set.remove(&key);
            if contended && now_ms != 0 {
                e.hold_until_ms = now_ms + HOLD_MS;
                e.used = false;
                e.used_ms = now_ms;
            }
        }
        added
    }

    pub fn granted_extra(&mut self, key: TokenKey, mode: Mode, seq: u64) -> Option<Range64> {
        let added = self.granted_range_at(key, mode, Range64::FULL, seq, 0);
        self.fresh.remove(&key);
        if let Some(h) = self.toks.get_mut(&key) {
            h.fresh = false;
        }
        added
    }

    pub fn used(&mut self, f: &dyn Fn(&TokenKey) -> bool) {
        let mut used = Vec::new();
        for k in &self.fresh {
            if f(k) {
                used.push(*k);
            }
        }
        for k in used {
            self.fresh.remove(&k);
            if let Some(h) = self.toks.get_mut(&k) {
                h.fresh = false;
                h.used = true;
            }
        }
    }

    pub fn begin_revoke_at(&mut self, key: &TokenKey, force: bool, now_ms: u64) -> Revoke {
        self.begin_revoke_range_at(key, Range64::FULL, force, now_ms)
    }

    pub fn begin_revoke_range_at(
        &mut self,
        key: &TokenKey,
        r: Range64,
        force: bool,
        now_ms: u64,
    ) -> Revoke {
        let idle_goes = matches!(key, TokenKey::InodeRec { .. });
        let holding = match self.toks.get_mut(key) {
            Some(h) if now_ms != 0 && h.hold_until_ms > now_ms => {
                if !idle_goes {
                    true
                } else {
                    if h.used {
                        h.used = false;
                        h.used_ms = now_ms;
                    }
                    now_ms.saturating_sub(h.used_ms) < HOLD_IDLE_MS
                }
            }
            _ => false,
        };
        if key.is_range() {
            return match self.toks.get_mut(key) {
                None => Revoke::Proceed { held: Mode::Nl },
                Some(h)
                    if h.revoking
                        || h.rpins.iter().any(|(p, _)| overlaps(*p, r))
                        || (!force && (h.fresh || holding)) =>
                {
                    Revoke::Wait
                }
                Some(h) => {
                    h.revoking = true;
                    h.revoking_range = r;
                    Revoke::Proceed {
                        held: mode_in(&h.segs, r),
                    }
                }
            };
        }
        match self.toks.get_mut(key) {
            None => Revoke::Proceed { held: Mode::Nl },
            Some(h) if h.revoking || h.pins > 0 || (!force && (h.fresh || holding)) => Revoke::Wait,
            Some(h) => {
                h.revoking = true;
                Revoke::Proceed { held: h.mode }
            }
        }
    }

    pub fn answered(&mut self, key: TokenKey, ticket: u64) {
        if ticket == 0 || ticket == NOTHING_HELD {
            return;
        }
        let g = self.given_up.get(&key).map_or(0, |e| e.0);
        if ticket > g {
            self.give_up(key, ticket);
        }
    }

    pub fn end_revoke_idle(
        &mut self,
        ticket: u64,
        key: TokenKey,
        kept: Mode,
        idle: bool,
    ) -> TokRevokeReply {
        let mut r = self.end_revoke_range(ticket, key, kept, Range64::FULL);
        if idle && r.seq == 0 && kept == Mode::Nl {
            r.seq = NOTHING_HELD;
        }
        self.answered(key, ticket);
        r
    }

    pub fn end_revoke_range_idle(
        &mut self,
        ticket: u64,
        key: TokenKey,
        kept: Mode,
        r: Range64,
        idle: bool,
    ) -> TokRevokeReply {
        let mut rep = self.end_revoke_range(ticket, key, kept, r);
        if idle && rep.seq == 0 && kept == Mode::Nl {
            rep.seq = NOTHING_HELD;
        }
        self.answered(key, ticket);
        rep
    }

    pub fn end_revoke_range(
        &mut self,
        ticket: u64,
        key: TokenKey,
        kept: Mode,
        r: Range64,
    ) -> TokRevokeReply {
        if key.is_range() {
            let (seq, left) = match self.toks.get_mut(&key) {
                Some(h) => {
                    h.revoking = false;
                    h.revoking_range = Range64 { start: 0, end: 0 };
                    let before = h.mode;
                    lower_range(&mut h.segs, r, kept);
                    h.mode = mode_in(&h.segs, Range64::FULL);
                    if h.mode != before {
                        h.revoked = true;
                        if before != Mode::Nl && h.mode == Mode::Nl {
                            self.cached_count -= 1;
                        }
                    }
                    h.hold_until_ms = 0;
                    let s = h.seq;
                    let left: Vec<Range64> = h.segs.iter().map(|(x, _)| *x).collect();
                    if h.segs.is_empty() && h.pins == 0 {
                        self.toks.remove(&key);
                        self.fresh.remove(&key);
                        self.give_up(key, s);
                    }
                    (s, left)
                }
                None => (0, Vec::new()),
            };
            return TokRevokeReply {
                ticket,
                key,
                kept_mode: kept,
                kept: left,
                seq,
                data: None,
            };
        }
        let seq = match self.toks.get_mut(&key) {
            Some(h) => {
                h.revoking = false;
                if !covers(kept, h.mode) {
                    let was = h.mode != Mode::Nl;
                    h.mode = kept;
                    h.revoked = true;
                    if was && kept == Mode::Nl {
                        self.cached_count -= 1;
                    }
                }
                h.hold_until_ms = 0;
                let s = h.seq;
                if h.mode == Mode::Nl && h.pins == 0 {
                    self.toks.remove(&key);
                    self.fresh.remove(&key);
                    self.give_up(key, s);
                }
                s
            }
            None => 0,
        };
        TokRevokeReply {
            ticket,
            key,
            kept_mode: kept,
            kept: if kept == Mode::Nl {
                Vec::new()
            } else {
                vec![Range64::FULL]
            },
            seq,
            data: None,
        }
    }

    pub fn can_shed(&self, key: &TokenKey, idle: bool) -> bool {
        self.can_shed_any(key, idle, false)
    }

    /// Whether `key` can be voluntarily relinquished right now; when `allow_range`
    /// is true (only for evicted inodes whose page cache is already gone), also
    /// permits relinquishing unpinned `Range` keys (§9.5).
    pub fn can_shed_any(&self, key: &TokenKey, idle: bool, allow_range: bool) -> bool {
        if key.is_range() {
            if !allow_range {
                return false;
            }
            return self.toks.get(key).is_some_and(|h| {
                h.pins == 0
                    && h.rpins.is_empty()
                    && !h.revoking
                    && !h.segs.is_empty()
                    && (idle || h.segs.iter().all(|(_, m)| *m == Mode::Xw))
            });
        }
        self.toks.get(key).is_some_and(|h| {
            h.pins == 0 && !h.revoking && (h.mode == Mode::Xw || (idle && h.mode == Mode::Ro))
        })
    }

    /// Give `key` back unasked, if it can go: the grant given back, for the
    /// relinquish to name.
    pub fn shed(&mut self, key: &TokenKey, idle: bool) -> Option<u64> {
        self.shed_any(key, idle, false)
    }

    pub fn shed_any(&mut self, key: &TokenKey, idle: bool, allow_range: bool) -> Option<u64> {
        if !self.can_shed_any(key, idle, allow_range) {
            return None;
        }
        let seq = match self.toks.remove(key) {
            Some(h) => {
                if h.mode != Mode::Nl {
                    self.cached_count -= 1;
                }
                h.seq
            }
            None => 0,
        };
        self.fresh.remove(key);
        self.evicted_set.remove(key);
        self.give_up(*key, seq);
        Some(seq)
    }

    /// Record a held key of a VFS-evicted inode as a preferred reclaim candidate (§9.5).
    pub fn note_evicted_key(&mut self, key: TokenKey) {
        if !self.toks.contains_key(&key) {
            return;
        }
        if self.evicted_set.insert(key) {
            if self.evicted.len() >= EVICTED_KEEP_PER_BUCKET
                && let Some(old) = self.evicted.pop_front()
            {
                self.evicted_set.remove(&old);
            }
            self.evicted.push_back(key);
        }
    }

    /// Whether `key` is held and recorded as an evicted inode's.
    pub fn is_evicted_key(&self, key: &TokenKey) -> bool {
        self.toks.contains_key(key) && self.evicted_set.contains(key)
    }

    /// Drain up to `limit` reclaimable keys from this bucket's evicted-inode queue.
    pub fn pop_evicted(&mut self, limit: usize, idle: bool, out: &mut Vec<(TokenKey, bool)>) {
        let mut popped = 0;
        while popped < limit {
            let Some(k) = self.evicted.pop_front() else {
                break;
            };
            if !self.evicted_set.remove(&k) {
                continue;
            }
            if self.can_shed_any(&k, idle, true) {
                out.push((k, true));
                popped += 1;
            }
        }
    }

    /// Look at the next `scan` tokens of this bucket at most, going on where
    /// the last call stopped and around the end, and collect the up to `limit`
    /// least recently used unpinned, non-revoking user metadata keys among
    /// them (`(lru_tick, key)`). It stops at [`RECLAIM_SAMPLE`] such keys for
    /// each of the `limit`, so that where they lie close together a turn takes
    /// that share of them. The cost is bounded by `scan`, not by the tokens
    /// held: the caller holds locks every operation of the mount needs (§9.5).
    /// Returns how many it looked at. Uses a bounded max-heap to avoid
    /// sorting algorithms with large kernel stack frames.
    #[inline(never)]
    pub fn sample_lru(
        &mut self,
        limit: usize,
        scan: usize,
        idle: bool,
        inos_per_unit: u64,
        out: &mut Vec<(u64, TokenKey)>,
    ) -> usize {
        use core::ops::Bound::{Excluded, Unbounded};

        let scan = scan.min(self.toks.len());
        if limit == 0 || scan == 0 {
            return 0;
        }
        let from = self.clock;
        let after = self
            .toks
            .range((from.map_or(Unbounded, Excluded), Unbounded));
        let around = from.map(|c| self.toks.range(..=c));
        let mut heap: alloc::collections::BinaryHeap<(u64, TokenKey)> =
            alloc::collections::BinaryHeap::with_capacity(limit.min(scan) + 1);
        let most = limit.saturating_mul(RECLAIM_SAMPLE);
        let (mut looked, mut fit) = (0, 0);
        let mut last = from;
        for (&k, h) in after.chain(around.into_iter().flatten()).take(scan) {
            looked += 1;
            last = Some(k);
            if k.is_range()
                || h.pins != 0
                || h.revoking
                || !is_reclaimable_key(&k, inos_per_unit)
                || !(h.mode == Mode::Xw || (idle && h.mode == Mode::Ro))
            {
                continue;
            }
            if heap.len() < limit {
                heap.push((h.lru_tick, k));
            } else if let Some(&(max_t, _)) = heap.peek()
                && h.lru_tick < max_t
            {
                heap.pop();
                heap.push((h.lru_tick, k));
            }
            fit += 1;
            if fit >= most {
                break;
            }
        }
        out.extend(heap);
        let end = self.toks.last_key_value().map(|(&k, _)| k);
        self.clock_wrapped |= last <= from || last == end;
        self.clock = last;
        looked
    }

    /// Whether [`Self::sample_lru`] has been past this bucket's last key since
    /// the turn began (or there is nothing to look at).
    fn clock_done(&self) -> bool {
        self.clock_wrapped || self.toks.is_empty()
    }

    fn new_server(&mut self) {
        self.given_up.clear();
        self.given_up_order.clear();
    }

    fn new_server_mask(&mut self, mask: PartMask) {
        if mask == PartMask::ALL {
            self.new_server();
            return;
        }
        if mask.is_empty() {
            return;
        }
        let mut drop_keys = Vec::new();
        for k in self.given_up.keys() {
            if mask.contains_key(k) {
                drop_keys.push(*k);
            }
        }
        for k in drop_keys {
            self.forget_given_up(&k);
        }
    }

    fn new_server_mask_seq(&mut self, mask: PartMask, min_seq: u64) {
        if min_seq == 0 {
            self.new_server_mask(mask);
            return;
        }
        if mask.is_empty() {
            return;
        }
        if self.min_seq_part.len() < 64 {
            self.min_seq_part.resize(64, 0);
        }
        for p in 0..64usize {
            if (mask.parts >> p) & 1 != 0
                && let Some(slot) = self.min_seq_part.get_mut(p)
            {
                *slot = (*slot).max(min_seq);
            }
        }
        if mask.fsm {
            self.min_seq_fsm = self.min_seq_fsm.max(min_seq);
        }
        let mut drop_keys = Vec::new();
        for (k, &(g, _)) in &self.given_up {
            if mask.contains_key(k) && g <= min_seq {
                drop_keys.push(*k);
            }
        }
        for k in drop_keys {
            self.forget_given_up(&k);
        }
    }

    fn append_report(&self, mask: PartMask, out: &mut Vec<tess_proto::msg::HeldToken>) {
        for (k, h) in self
            .toks
            .iter()
            .filter(|(k, h)| h.mode != Mode::Nl && mask.contains_key(k))
        {
            if !k.is_range() {
                out.push(tess_proto::msg::HeldToken {
                    key: *k,
                    mode: h.mode,
                    ranges: vec![Range64::FULL],
                    seq: h.seq,
                });
                continue;
            }
            for m in [Mode::Ro, Mode::Xw] {
                let ranges: Vec<Range64> = h
                    .segs
                    .iter()
                    .filter(|(_, x)| *x == m)
                    .map(|(r, _)| *r)
                    .collect();
                if !ranges.is_empty() {
                    out.push(tess_proto::msg::HeldToken {
                        key: *k,
                        mode: m,
                        ranges,
                        seq: h.seq,
                    });
                }
            }
        }
    }

    fn append_busy(&self, max: usize, out: &mut Vec<(TokenKey, Mode, u32, u32, bool, bool, u64)>) {
        for (k, h) in &self.toks {
            if out.len() >= max {
                return;
            }
            if h.pins > 0 || h.revoking || h.fresh {
                out.push((
                    *k,
                    h.mode,
                    h.pins,
                    h.xpins,
                    h.revoking,
                    h.fresh,
                    h.hold_until_ms,
                ));
            }
        }
    }

    fn take_all_into(&mut self, out: &mut Vec<(TokenKey, u64)>) {
        self.cached_count = 0;
        for (k, h) in core::mem::take(&mut self.toks) {
            out.push((k, h.seq));
        }
        self.fresh.clear();
        self.evicted.clear();
        self.evicted_set.clear();
    }
}

/// What [`TokClient::pick_reclaim`] found.
#[derive(Debug, Default)]
pub struct ReclaimPicks {
    /// Keys to relinquish, and whether each is an evicted inode's.
    pub keys: Vec<(TokenKey, bool)>,
    /// Tokens looked at for the least recently used ones.
    pub scanned: usize,
    /// Every bucket has been looked at to its end since this was last set.
    pub turned: bool,
}

/// Keys a reclaim pass relinquishes at most, and tokens it looks at for them:
/// what it does under the mount lock takes well under a millisecond (§9.5).
pub const RECLAIM_BATCH: usize = 128;
pub const RECLAIM_SCAN: usize = 2048;
/// Keys a pass chooses each one it relinquishes from, by last use.
pub const RECLAIM_SAMPLE: usize = 4;
/// The pause after a turn that found next to nothing to relinquish, doubled
/// for each such turn in a row (ms).
pub const RECLAIM_PAUSE_MIN_MS: u64 = 1_000;
pub const RECLAIM_PAUSE_MAX_MS: u64 = 64_000;

/// One pass of token reclaim, as [`ReclaimPace::after`] judges it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReclaimPass {
    /// Tokens cached before the pass.
    pub cached: usize,
    /// Keys it was to relinquish, and did.
    pub wanted: usize,
    pub went: usize,
    /// Keys with changes a commit and checkpoint would let go.
    pub waiting: usize,
    /// [`ReclaimPicks::turned`].
    pub turned: bool,
}

/// What token reclaim does after a pass, while over its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimNext {
    /// Another pass, once whoever waits for the locks had them.
    Again,
    /// Commit and checkpoint, then another pass.
    Commit,
    /// Nothing more for this long (ms), but for evicted inodes' tokens.
    Pause(u64),
}

/// Paces token reclaim (§9.5). A file's range and open tokens stay for as long
/// as its inode is cached, so with more inodes cached than the cap has room
/// for, no pass reaches the target: a turn through the tokens that freed next
/// to nothing is followed by a pause instead of the next turn.
#[derive(Debug, Default)]
pub struct ReclaimPace {
    went: usize,
    waiting: usize,
    committed: bool,
    pause_ms: u64,
    until_ms: u64,
}

impl ReclaimPace {
    /// Tokens the next pass may look at: none during a pause.
    pub fn scan(&self, now_ms: u64) -> usize {
        if now_ms < self.until_ms {
            0
        } else {
            RECLAIM_SCAN
        }
    }

    /// End the pause: the cap changed.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn after(&mut self, now_ms: u64, p: ReclaimPass) -> ReclaimNext {
        if now_ms < self.until_ms {
            return if p.went > 0 && p.went >= p.wanted {
                ReclaimNext::Again
            } else {
                ReclaimNext::Pause(self.until_ms - now_ms)
            };
        }
        self.went = self.went.saturating_add(p.went);
        self.waiting = self.waiting.saturating_add(p.waiting);
        if !p.turned {
            return ReclaimNext::Again;
        }
        // Worth another turn: it freed 1/64 of what is cached.
        let enough = self.went > 0 && self.went.saturating_mul(64) >= p.cached;
        let waiting = self.waiting > 0;
        self.went = 0;
        self.waiting = 0;
        if enough {
            self.committed = false;
            self.pause_ms = 0;
            return ReclaimNext::Again;
        }
        if waiting && !self.committed {
            self.committed = true;
            return ReclaimNext::Commit;
        }
        self.committed = false;
        self.pause_ms = (self.pause_ms * 2).clamp(RECLAIM_PAUSE_MIN_MS, RECLAIM_PAUSE_MAX_MS);
        self.until_ms = now_ms.saturating_add(self.pause_ms);
        ReclaimNext::Pause(self.pause_ms)
    }
}

/// One file system's token cache on a node, sharded across 64 independent
/// [`LocalTokBucket`] instances (§11.2).
#[derive(Debug)]
pub struct TokClient {
    buckets: Vec<Option<alloc::boxed::Box<LocalTokBucket>>>,
    /// Per-requester report snapshots being sent in pages, with the
    /// partitions and sequence floor asked about ([`TokClient::report_page_for`]).
    report_snaps: BTreeMap<NodeId, (PartMask, u64, Vec<tess_proto::msg::HeldToken>)>,
    /// Round-robin bucket cursor for LRU token reclamation (§9.5).
    reclaim_rotor: usize,
    /// When reclamation goes on (§9.5).
    pub pace: ReclaimPace,
}

impl Default for TokClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Tokens per report page (about 50 bytes each; a message body is at most
/// 1 MiB).
pub const REPORT_PAGE: usize = 8192;

impl TokClient {
    pub fn new() -> Self {
        let mut buckets = Vec::with_capacity(NUM_LOCAL_TOK_BUCKETS);
        for _ in 0..NUM_LOCAL_TOK_BUCKETS {
            buckets.push(Some(alloc::boxed::Box::new(LocalTokBucket::new())));
        }
        Self {
            buckets,
            report_snaps: BTreeMap::new(),
            reclaim_rotor: 0,
            pace: ReclaimPace::default(),
        }
    }

    /// Detach bucket `idx` (`0..64`) for lock-independent single-bucket access (§11.2).
    pub fn take_bucket(&mut self, idx: usize) -> Option<alloc::boxed::Box<LocalTokBucket>> {
        self.buckets.get_mut(idx).and_then(Option::take)
    }

    /// Re-attach a previously detached bucket `idx`.
    pub fn put_bucket(&mut self, idx: usize, b: alloc::boxed::Box<LocalTokBucket>) {
        if let Some(slot) = self.buckets.get_mut(idx) {
            *slot = Some(b);
        }
    }

    #[inline]
    fn bucket(&self, key: &TokenKey) -> Option<&LocalTokBucket> {
        self.buckets
            .get(local_tok_bucket(key))
            .and_then(|o| o.as_deref())
    }

    #[inline]
    fn bucket_mut(&mut self, key: &TokenKey) -> Option<&mut LocalTokBucket> {
        self.buckets
            .get_mut(local_tok_bucket(key))
            .and_then(|o| o.as_deref_mut())
    }

    pub fn mode(&self, key: &TokenKey) -> Mode {
        self.bucket(key).map_or(Mode::Nl, |b| b.mode(key))
    }

    /// Usable for `mode` right now (held and not being revoked).
    pub fn usable(&self, key: &TokenKey, mode: Mode) -> bool {
        self.bucket(key).is_some_and(|b| b.usable(key, mode))
    }

    /// Whether bytes `r` of range key `key` are held in `mode` and not being
    /// revoked right now.
    pub fn usable_range(&self, key: &TokenKey, mode: Mode, r: Range64) -> bool {
        self.bucket(key)
            .is_some_and(|b| b.usable_range(key, mode, r))
    }

    /// Mark the token used (clears the post-grant grace).
    pub fn touch(&mut self, key: &TokenKey) {
        if let Some(b) = self.bucket_mut(key) {
            b.touch(key);
        }
    }

    pub fn pin(&mut self, key: &TokenKey, mode: Mode) -> Pin {
        self.bucket_mut(key)
            .map_or(Pin::Acquire, |b| b.pin(key, mode))
    }

    pub fn unpin(&mut self, key: &TokenKey) {
        if let Some(b) = self.bucket_mut(key) {
            b.unpin(key);
        }
    }

    /// Release a pin taken in `mode`.
    pub fn unpin_mode(&mut self, key: &TokenKey, mode: Mode) {
        if let Some(b) = self.bucket_mut(key) {
            b.unpin_mode(key, mode);
        }
    }

    /// Pin the bytes `r` of range key `key` in `mode` (§9.2): a revoke of
    /// bytes overlapping them waits until [`TokClient::unpin_range`].
    pub fn pin_range(&mut self, key: &TokenKey, mode: Mode, r: Range64) -> Pin {
        self.bucket_mut(key)
            .map_or(Pin::Acquire, |b| b.pin_range(key, mode, r))
    }

    /// Release a pin [`TokClient::pin_range`] took.
    pub fn unpin_range(&mut self, key: &TokenKey, mode: Mode, r: Range64) {
        if let Some(b) = self.bucket_mut(key) {
            b.unpin_range(key, mode, r);
        }
    }

    /// The bytes of range key `key` held, and in which modes.
    pub fn ranges(&self, key: &TokenKey) -> Segs {
        self.bucket(key).map_or_else(Vec::new, |b| b.ranges(key))
    }

    /// Pins of `key` that need `Xw`.
    pub fn xpins(&self, key: &TokenKey) -> u32 {
        self.bucket(key).map_or(0, |b| b.xpins(key))
    }

    /// Lower the held mode of a pinned token whose holder answers a
    /// revoke keeping `mode` (the reply tells the server).
    pub fn lower(&mut self, key: &TokenKey, mode: Mode) {
        if let Some(b) = self.bucket_mut(key) {
            b.lower(key, mode);
        }
    }

    /// The last grant of `key` given up (0: none remembered): grants up to
    /// it are refused.
    pub fn given_up(&self, key: &TokenKey) -> u64 {
        self.bucket(key)
            .and_then(|b| b.given_up.get(key))
            .map_or(0, |(seq, _)| *seq)
    }

    /// Whether a revoke of `key` is under way.
    pub fn revoking(&self, key: &TokenKey) -> bool {
        self.bucket(key)
            .and_then(|b| b.toks.get(key))
            .is_some_and(|h| h.revoking)
    }

    /// Grant sequence of the held mode of `key` (0 if not held).
    pub fn seq(&self, key: &TokenKey) -> u64 {
        self.bucket(key).map_or(0, |b| b.seq(key))
    }

    /// Tokens cached (held in a mode other than `Nl`).
    pub fn cached(&self) -> usize {
        self.buckets.iter().flatten().map(|b| b.cached()).sum()
    }

    pub fn pins(&self, key: &TokenKey) -> u32 {
        self.bucket(key).map_or(0, |b| b.pins(key))
    }

    /// A grant arrived. Grants never lower a held mode.
    pub fn granted(&mut self, key: TokenKey, mode: Mode, seq: u64) {
        self.granted_at(key, mode, seq, 0);
    }

    /// [`TokClient::granted`] at `now_ms` (non-zero): a token this node had
    /// to give up before (or lower) is kept [`HOLD_MS`] before a revoke.
    pub fn granted_at(&mut self, key: TokenKey, mode: Mode, seq: u64, now_ms: u64) {
        self.granted_range_at(key, mode, Range64::FULL, seq, now_ms);
    }

    /// [`TokClient::granted_at`] of the bytes `range` of a range key (all
    /// of a key of another kind): parts held in `Xw` stay so. Returns the
    /// span of the bytes it adds to what was held (range keys): pages
    /// cached there may be older than another node's writes.
    pub fn granted_range_at(
        &mut self,
        key: TokenKey,
        mode: Mode,
        range: Range64,
        seq: u64,
        now_ms: u64,
    ) -> Option<Range64> {
        self.bucket_mut(&key)
            .and_then(|b| b.granted_range_at(key, mode, range, seq, now_ms))
    }

    /// A token granted unasked, along with another (prefetch): installed
    /// like [`TokClient::granted`] but without the post-grant grace (no
    /// operation of this node is waiting for it).
    pub fn granted_extra(&mut self, key: TokenKey, mode: Mode, seq: u64) -> Option<Range64> {
        self.bucket_mut(&key)
            .and_then(|b| b.granted_extra(key, mode, seq))
    }

    /// An operation that waited for tokens has used them: end the
    /// post-grant grace of every token `f` selects.
    pub fn used(&mut self, f: impl Fn(&TokenKey) -> bool) {
        for b in self.buckets.iter_mut().flatten() {
            b.used(&f);
        }
    }

    /// Start handling a revoke of `key`. `force` skips the post-grant grace.
    pub fn begin_revoke(&mut self, key: &TokenKey, force: bool) -> Revoke {
        self.begin_revoke_at(key, force, 0)
    }

    /// [`TokClient::begin_revoke`] at `now_ms`.
    pub fn begin_revoke_at(&mut self, key: &TokenKey, force: bool, now_ms: u64) -> Revoke {
        self.begin_revoke_range_at(key, Range64::FULL, force, now_ms)
    }

    /// [`TokClient::begin_revoke_at`] of the bytes `r` of a range key (§9.2).
    pub fn begin_revoke_range_at(
        &mut self,
        key: &TokenKey,
        r: Range64,
        force: bool,
        now_ms: u64,
    ) -> Revoke {
        self.bucket_mut(key)
            .map_or(Revoke::Proceed { held: Mode::Nl }, |b| {
                b.begin_revoke_range_at(key, r, force, now_ms)
            })
    }

    /// Tokens that hold up a revoke now, for diagnosis, at most `max`.
    pub fn busy(&self, max: usize) -> Vec<(TokenKey, Mode, u32, u32, bool, bool, u64)> {
        let mut out = Vec::new();
        for b in self.buckets.iter().flatten() {
            b.append_busy(max, &mut out);
            if out.len() >= max {
                break;
            }
        }
        out
    }

    /// A new token server rebuilds its table from this node's report:
    /// its seqs are not comparable with the old server's.
    pub fn new_server(&mut self) {
        for b in self.buckets.iter_mut().flatten() {
            b.new_server();
        }
    }

    /// Scoped [`TokClient::new_server`] for only the partitions in `mask` (§15.2).
    pub fn new_server_mask(&mut self, mask: PartMask) {
        if mask == PartMask::ALL {
            self.new_server();
            return;
        }
        if mask.is_empty() {
            return;
        }
        for b in self.buckets.iter_mut().flatten() {
            b.new_server_mask(mask);
        }
    }

    /// Scoped [`TokClient::new_server_mask`] recording the new shard's sequence floor `min_seq`.
    pub fn new_server_mask_seq(&mut self, mask: PartMask, min_seq: u64) {
        if min_seq == 0 {
            self.new_server_mask(mask);
            return;
        }
        if mask.is_empty() {
            return;
        }
        for b in self.buckets.iter_mut().flatten() {
            b.new_server_mask_seq(mask, min_seq);
        }
    }

    /// Finish a revoke keeping `kept`; returns the reply for the server.
    pub fn end_revoke_idle(
        &mut self,
        ticket: u64,
        key: TokenKey,
        kept: Mode,
        idle: bool,
    ) -> TokRevokeReply {
        self.bucket_mut(&key).map_or_else(
            || TokRevokeReply {
                ticket,
                key,
                kept_mode: kept,
                kept: Vec::new(),
                seq: if idle && kept == Mode::Nl {
                    NOTHING_HELD
                } else {
                    0
                },
                data: None,
            },
            |b| b.end_revoke_idle(ticket, key, kept, idle),
        )
    }

    /// A revoke of `key` at `ticket` was answered with what this node holds.
    pub fn answered(&mut self, key: TokenKey, ticket: u64) {
        if let Some(b) = self.bucket_mut(&key) {
            b.answered(key, ticket);
        }
    }

    /// Finish a revoke keeping `kept`; returns the reply for the server.
    pub fn end_revoke(&mut self, ticket: u64, key: TokenKey, kept: Mode) -> TokRevokeReply {
        self.end_revoke_range(ticket, key, kept, Range64::FULL)
    }

    /// [`TokClient::end_revoke`] of the bytes `r` of a range key.
    pub fn end_revoke_range(
        &mut self,
        ticket: u64,
        key: TokenKey,
        kept: Mode,
        r: Range64,
    ) -> TokRevokeReply {
        self.bucket_mut(&key).map_or_else(
            || TokRevokeReply {
                ticket,
                key,
                kept_mode: kept,
                kept: Vec::new(),
                seq: 0,
                data: None,
            },
            |b| b.end_revoke_range(ticket, key, kept, r),
        )
    }

    pub fn report_page(&mut self, cursor: u64) -> (Vec<tess_proto::msg::HeldToken>, Option<u64>) {
        self.report_page_for(0, PartMask::ALL, 0, cursor)
    }

    /// Scoped [`TokClient::report_page`] for requester `from` covering `mask`
    /// with sequence floor `min_seq` (§9.7, §15.2). A later page of a snapshot
    /// that is gone, or was taken for another question (requests can overtake
    /// each other), has the requester start over: page 0 comes next.
    pub fn report_page_for(
        &mut self,
        from: NodeId,
        mask: PartMask,
        min_seq: u64,
        cursor: u64,
    ) -> (Vec<tess_proto::msg::HeldToken>, Option<u64>) {
        if cursor == 0 {
            self.new_server_mask_seq(mask, min_seq);
            let snap = self.report_for(mask);
            self.report_snaps.insert(from, (mask, min_seq, snap));
        }
        let Some((_, _, snap)) = self
            .report_snaps
            .get(&from)
            .filter(|(m, s, _)| *m == mask && *s == min_seq)
        else {
            return (Vec::new(), Some(0));
        };
        let start = (cursor as usize).min(snap.len());
        let end = (start + REPORT_PAGE).min(snap.len());
        let page = snap.get(start..end).unwrap_or_default().to_vec();
        if end < snap.len() {
            (page, Some(end as u64))
        } else {
            self.report_snaps.remove(&from);
            (page, None)
        }
    }

    pub fn report(&self) -> Vec<tess_proto::msg::HeldToken> {
        self.report_for(PartMask::ALL)
    }

    /// Whether it holds no token at all.
    pub fn holds_none(&self) -> bool {
        self.buckets
            .iter()
            .flatten()
            .all(|b| b.toks.values().all(|h| h.mode == Mode::Nl))
    }

    /// Held tokens matching `mask` (§9.7, §15.2).
    pub fn report_for(&self, mask: PartMask) -> Vec<tess_proto::msg::HeldToken> {
        if mask.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for b in self.buckets.iter().flatten() {
            b.append_report(mask, &mut out);
        }
        out
    }

    pub fn can_shed(&self, key: &TokenKey, idle: bool) -> bool {
        self.bucket(key).is_some_and(|b| b.can_shed(key, idle))
    }

    pub fn can_shed_any(&self, key: &TokenKey, idle: bool, allow_range: bool) -> bool {
        self.bucket(key)
            .is_some_and(|b| b.can_shed_any(key, idle, allow_range))
    }

    pub fn shed(&mut self, key: &TokenKey, idle: bool) -> Option<u64> {
        self.bucket_mut(key).and_then(|b| b.shed(key, idle))
    }

    pub fn shed_any(&mut self, key: &TokenKey, idle: bool, allow_range: bool) -> Option<u64> {
        self.bucket_mut(key)
            .and_then(|b| b.shed_any(key, idle, allow_range))
    }

    /// Record a VFS-evicted user inode's held keys as preferred reclaim candidates (§9.5).
    /// `cached`: an inode of the number is cached by now, whose dirty pages the
    /// tokens may cover: nothing is recorded. One cached later pins its tokens
    /// before it has pages, which takes them off the record.
    pub fn note_evicted_inode(&mut self, ino: u64, cached: bool) {
        if cached || ino < crate::fs::geo::sysino::FIRST_USER {
            return;
        }
        let keys = [
            TokenKey::InodeObj { ino },
            TokenKey::Range { ino },
            TokenKey::Open { ino },
            TokenKey::Flock { ino },
            TokenKey::Xattr { ino },
            TokenKey::Metanode { ino },
        ];
        for k in keys {
            if let Some(b) = self.bucket_mut(&k) {
                b.note_evicted_key(k);
            }
        }
    }

    /// [`LocalTokBucket::is_evicted_key`].
    pub fn is_evicted_key(&self, key: &TokenKey) -> bool {
        self.bucket(key).is_some_and(|b| b.is_evicted_key(key))
    }

    /// Select up to `max_pick` unpinned, non-revoking user-scope keys to
    /// relinquish (§9.5): evicted-inode candidates first (`from_evicted = true`),
    /// then the least recently used metadata keys among the next `max_scan`
    /// tokens (`from_evicted = false`; 0: evicted inodes' only). Every token is
    /// looked at once per turn, however many calls that takes.
    #[inline(never)]
    pub fn pick_reclaim(
        &mut self,
        max_pick: usize,
        max_scan: usize,
        idle: bool,
        inos_per_unit: u64,
    ) -> ReclaimPicks {
        let n_b = self.buckets.len();
        if max_pick == 0 || n_b == 0 {
            return ReclaimPicks::default();
        }
        let mut scanned = 0;
        let mut out = Vec::with_capacity(max_pick.min(1024));
        let start = self.reclaim_rotor % n_b;
        for step in 0..n_b {
            if out.len() >= max_pick {
                break;
            }
            let idx = (start + step) % n_b;
            let rem = max_pick - out.len();
            if let Some(Some(b)) = self.buckets.get_mut(idx) {
                b.pop_evicted(rem, idle, &mut out);
            }
        }
        if out.len() < max_pick && max_scan > 0 {
            let need = max_pick - out.len();
            let per_bucket = need.div_ceil(n_b).max(2);
            let scan = max_scan.div_ceil(n_b);
            let mut lru: Vec<(u64, TokenKey)> = Vec::new();
            for step in 0..n_b {
                let idx = (start + step) % n_b;
                if let Some(Some(b)) = self.buckets.get_mut(idx) {
                    scanned += b.sample_lru(per_bucket, scan, idle, inos_per_unit, &mut lru);
                }
            }
            let mut seen = alloc::collections::BTreeSet::new();
            for &(k, _) in &out {
                seen.insert(k);
            }
            let mut picked = 0usize;
            for (_, k) in lru {
                if picked >= need {
                    break;
                }
                if seen.insert(k) {
                    out.push((k, false));
                    picked += 1;
                }
            }
        }
        self.reclaim_rotor = (start + 1) % n_b;
        let turned = scanned > 0 && self.buckets.iter().flatten().all(|b| b.clock_done());
        if turned {
            for b in self.buckets.iter_mut().flatten() {
                b.clock_wrapped = false;
            }
        }
        ReclaimPicks {
            keys: out,
            scanned,
            turned,
        }
    }

    /// Give every token back: the keys, each with the grant given back.
    pub fn take_all(&mut self) -> Vec<(TokenKey, u64)> {
        let mut keys = Vec::new();
        for b in self.buckets.iter_mut().flatten() {
            b.take_all_into(&mut keys);
        }
        keys
    }
}

/// The `TokRelinquish` of tokens given back whole, and the grants it names
/// (`EXT_GIVEN_SEQS`).
pub fn relinquish_of(given: Vec<(TokenKey, u64)>) -> (TokRelinquish, Vec<u64>) {
    let mut keys = Vec::with_capacity(given.len());
    let mut seqs = Vec::with_capacity(given.len());
    for (k, seq) in given {
        keys.push((k, Mode::Nl, Range64::FULL));
        seqs.push(seq);
    }
    (TokRelinquish { keys }, seqs)
}

// ---- requester-driven acquire (§9.3) ---------------------------------

/// One message to send for an [`Acquire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rpc {
    pub dst: NodeId,
    pub body: Body,
    /// A `TokAcquire`'s: the node each of its revoke replies comes from
    /// (sent as `EXT_REPLIERS`, see [`TokServer::acquire_from`]).
    pub repliers: Vec<NodeId>,
}

/// Next step of an [`Acquire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send these; feed every reply to [`Acquire::reply`] (by index).
    Send(Vec<Rpc>),
    Granted {
        mode: Mode,
        seq: u64,
        /// The bytes granted (range keys); [`Range64::FULL`] for others.
        range: Range64,
    },
    /// One other node holds the key in a conflicting mode and the acquire
    /// may ship its operation there ([`Acquire::with_ship`]): nothing was
    /// revoked, the operation goes to that node (§9.8).
    Ship(NodeId),
    Failed(TessErr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Acquire,
    Revoke,
}

/// The acquire flow of one key: `TokAcquire` to the server; on `Busy`
/// `TokRevoke` to every conflicting holder in parallel; `TokAcquire` again
/// with their replies.
#[derive(Debug)]
pub struct Acquire {
    key: TokenKey,
    mode: Mode,
    /// The bytes needed and wanted (range keys, §9.2): holders in a
    /// conflicting mode give up `desired`, the grant covers `required`
    /// and as much of `desired` as nobody else holds.
    required: Range64,
    desired: Range64,
    server: NodeId,
    local: NodeId,
    epochs: Epochs,
    req_id: u64,
    phase: Phase,
    rounds: u32,
    ticket: u64,
    /// Replies of the current round, by index; `None` until received.
    replies: Vec<Option<(TessErr, Option<Body>)>>,
    collected: Vec<TokRevokeReply>,
    /// The node each of `collected` comes from.
    collected_from: Vec<NodeId>,
    /// The holders the current revoke round asks, by reply index.
    asked: Vec<NodeId>,
    /// Keys asked for along with `key` in the first request, granted only
    /// if nobody holds them in a conflicting mode (never revoked for):
    /// the tokens the requester will likely need next, in one round trip.
    extras: Vec<(TokenKey, Mode)>,
    /// Extras the server granted: `(key, mode, seq)`. The requester must
    /// install them (the server counts them held), whatever the result
    /// of `key`.
    pub granted_extra: Vec<(TokenKey, Mode, u64)>,
    /// Stop at a first `Busy` naming one other holder ([`Step::Ship`]).
    ship: bool,
}

impl Acquire {
    /// The view of the requester changed: what it asks from now on, and the
    /// revokes it reports, are of that view (§15.2).
    pub fn set_epochs(&mut self, epochs: Epochs) {
        self.epochs = epochs;
    }

    pub fn new(
        key: TokenKey,
        mode: Mode,
        server: NodeId,
        local: NodeId,
        epochs: Epochs,
        req_id: u64,
    ) -> Self {
        Self {
            key,
            mode,
            required: Range64::FULL,
            desired: Range64::FULL,
            server,
            local,
            epochs,
            req_id,
            phase: Phase::Acquire,
            rounds: 0,
            ticket: 0,
            replies: Vec::new(),
            collected: Vec::new(),
            collected_from: Vec::new(),
            asked: Vec::new(),
            extras: Vec::new(),
            granted_extra: Vec::new(),
            ship: false,
        }
    }

    /// A directory's key for an operation that may run on the directory's
    /// metanode instead (§9.8): a first `Busy` naming one other node ends
    /// the acquire with [`Step::Ship`] instead of revoking.
    #[must_use]
    pub fn with_ship(mut self) -> Self {
        self.ship = true;
        self
    }

    /// A range key's bytes: `required` at least, `desired` (containing
    /// it) if nobody else holds it in a conflicting mode.
    #[must_use]
    pub fn with_range(mut self, required: Range64, desired: Range64) -> Self {
        self.required = required;
        self.desired = Range64 {
            start: desired.start.min(required.start),
            end: desired.end.max(required.end),
        };
        self
    }

    /// Ask for `extras` in the first request too (see [`Acquire::extras`]).
    #[must_use]
    pub fn with_extras(mut self, extras: Vec<(TokenKey, Mode)>) -> Self {
        self.extras = extras;
        self.extras.retain(|(k, _)| *k != self.key);
        self.extras.truncate(tess_proto::msg::MAX_ACQUIRE_KEYS - 1);
        self
    }

    pub fn key(&self) -> TokenKey {
        self.key
    }

    pub fn server(&self) -> NodeId {
        self.server
    }

    fn acquire_rpc(&mut self) -> Step {
        let replies = core::mem::take(&mut self.collected);
        let repliers = core::mem::take(&mut self.collected_from);
        let mut keys = vec![TokReq {
            key: self.key,
            mode: self.mode,
            required: self.required,
            desired: self.desired,
        }];
        // The first request only: a retry after revokes is about `key`.
        keys.extend(
            core::mem::take(&mut self.extras)
                .into_iter()
                .map(|(key, mode)| TokReq {
                    key,
                    mode,
                    required: Range64::FULL,
                    desired: Range64::FULL,
                }),
        );
        // Only the first request may end in a ship (`step`).
        let flags = if self.ship && self.rounds == 0 {
            tess_proto::msg::acq_flags::SHIP
        } else {
            0
        };
        let body = Body::TokAcquire(TokAcquire {
            req_id: self.req_id,
            epochs: self.epochs,
            flags,
            keys,
            revoke_replies: replies,
        });
        self.phase = Phase::Acquire;
        self.replies = vec![None];
        Step::Send(vec![Rpc {
            dst: self.server,
            body,
            repliers,
        }])
    }

    pub fn start(&mut self) -> Step {
        self.acquire_rpc()
    }

    /// Reply `i` of the current round. Returns the next step once every
    /// reply of the round is in.
    pub fn reply(&mut self, i: usize, status: TessErr, body: Option<Body>) -> Option<Step> {
        if let Some(slot) = self.replies.get_mut(i) {
            *slot = Some((status, body));
        }
        if self.replies.iter().any(Option::is_none) {
            return None;
        }
        let replies = core::mem::take(&mut self.replies);
        Some(match self.phase {
            Phase::Acquire => self.on_grant(replies),
            Phase::Revoke => self.on_revoked(replies),
        })
    }

    fn on_grant(&mut self, mut replies: Vec<Option<(TessErr, Option<Body>)>>) -> Step {
        let Some(Some((status, body))) = replies.pop() else {
            return Step::Failed(TessErr::Proto);
        };
        if status != TessErr::Ok {
            return Step::Failed(status);
        }
        let Some(Body::TokAcquireReply(g)) = body else {
            return Step::Failed(TessErr::Proto);
        };
        let mut mine = None;
        for r in g.results {
            if r.key() == self.key {
                mine.get_or_insert(r);
            } else if let TokResult::Granted { key, mode, seq, .. } = r {
                // Busy or denied extras are simply not had.
                self.granted_extra.push((key, mode, seq));
            }
        }
        match mine {
            Some(TokResult::Granted {
                mode, seq, range, ..
            }) if covers(mode, self.mode) => Step::Granted { mode, seq, range },
            Some(TokResult::Busy { holders, .. })
                if self.ship
                    && self.rounds == 0
                    && matches!(holders.as_slice(), [h] if *h != self.local) =>
            {
                Step::Ship(holders.first().copied().unwrap_or_default())
            }
            Some(TokResult::Busy {
                holders,
                revoke_ticket,
                ..
            }) => {
                self.rounds += 1;
                if self.rounds > MAX_ROUNDS {
                    return Step::Failed(TessErr::Busy);
                }
                self.ticket = revoke_ticket;
                self.phase = Phase::Revoke;
                self.replies = vec![None; holders.len()];
                self.asked.clone_from(&holders);
                let want = keep_for(self.mode);
                Step::Send(
                    holders
                        .into_iter()
                        .map(|h| Rpc {
                            dst: h,
                            body: Body::TokRevoke(TokRevoke {
                                ticket: revoke_ticket,
                                key: self.key,
                                want_mode: want,
                                // A range key's holders give up the bytes
                                // wanted (§9.2); `FULL` for other keys.
                                range: self.desired,
                                requester: self.local,
                                deadline_ms: REVOKE_DEADLINE_MS,
                            }),
                            repliers: Vec::new(),
                        })
                        .collect(),
                )
            }
            // A holder failed and is being recovered (§15.1): try again
            // later.
            Some(TokResult::Denied {
                err: tess_proto::msg::TokErr::Recovering,
                ..
            }) => Step::Failed(TessErr::Recovering),
            Some(TokResult::Denied { .. }) => Step::Failed(TessErr::Denied),
            _ => Step::Failed(TessErr::Proto),
        }
    }

    fn on_revoked(&mut self, replies: Vec<Option<(TessErr, Option<Body>)>>) -> Step {
        let mut unreachable = false;
        let mut refused = false;
        let mut recovering = false;
        let asked = core::mem::take(&mut self.asked);
        for (i, r) in replies.into_iter().enumerate() {
            let Some(r) = r else { continue };
            let from = asked.get(i).copied().unwrap_or(0);
            match r {
                // A lock (`Flock`) holder keeps its lock while it is held:
                // the requester waits or fails (`EWOULDBLOCK`).
                (TessErr::Ok, Some(Body::TokRevokeReply(rep)))
                    if rep.key == self.key
                        && self.key.is_held_by_users()
                        && !compatible(rep.kept_mode, self.mode) =>
                {
                    refused = true;
                    self.collected.push(rep);
                    self.collected_from.push(from);
                }
                // The holder is down: it keeps its tokens until it is
                // declared failed and recovered (§15.1); retry later
                // instead of spinning.
                (TessErr::Shutdown | TessErr::StaleEpoch, _) => unreachable = true,
                // Expelled or withdrawn: so does this one until its journal
                // is replayed (§14.5, §15.5).
                (TessErr::Recovering, _) => recovering = true,
                (TessErr::Ok, Some(Body::TokRevokeReply(rep))) if rep.key == self.key => {
                    self.collected.push(rep);
                    self.collected_from.push(from);
                }
                // A failed revoke leaves the holder in the table: the next
                // acquire answers `Busy` again and the round repeats.
                _ => {}
            }
        }
        if unreachable {
            return Step::Failed(TessErr::Shutdown);
        }
        if recovering {
            return Step::Failed(TessErr::Recovering);
        }
        if refused {
            return Step::Failed(TessErr::Busy);
        }
        self.acquire_rpc()
    }
}

trait ResultKey {
    fn key(&self) -> TokenKey;
}

impl ResultKey for TokResult {
    fn key(&self) -> TokenKey {
        match self {
            TokResult::Granted { key, .. }
            | TokResult::Busy { key, .. }
            | TokResult::Denied { key, .. } => *key,
        }
    }
}

/// Pure metadata-token revoke orchestration state machine (§9.4, C3).
///
/// Decides every step of a metadata revoke — barrier missed-copy drain,
/// in-flight commit wait, fast per-key checkpoint vs. unlocked commit vs.
/// full revoke sync, allocation-region count sync, pending-read drain,
/// `end_revoke` retry fallback, and cache/dentry invalidation flags — while
/// leaving the C kernel glue (`kernel/vfs/tok.c`) to execute only blocking
/// waits and I/O calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaRevokeStage {
    Start,
    AfterDrainMissed,
    AfterBegin,
    AfterWaitCommit,
    AfterFastCheckpoint,
    AfterCommitUnlocked,
    AfterUnlockedCheckpoint,
    AfterFullSync,
    AfterReportAlloc,
    AfterWaitReads,
    AfterEndRevoke,
    AfterRetryWaitCommit,
    AfterRetryForceSync,
    Done,
}

/// Snapshot of runtime observations passed into [`MetaRevokeSm::next`].
#[derive(Debug, Clone, Copy)]
pub struct MetaRevokeInput {
    pub held: Mode,
    pub expelled: bool,
    pub withdrawn: bool,
    pub has_missed: bool,
    pub needs_commit: bool,
    pub committing_other: bool,
    pub checkpoint_done: bool,
    pub alloc_dirty: bool,
    pub last_err: i32,
}

impl Default for MetaRevokeInput {
    fn default() -> Self {
        Self {
            held: Mode::Nl,
            expelled: false,
            withdrawn: false,
            has_missed: false,
            needs_commit: false,
            committing_other: false,
            checkpoint_done: false,
            alloc_dirty: false,
            last_err: 0,
        }
    }
}

/// Concrete step the kernel C glue executes for [`MetaRevokeSm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaRevokeStep {
    /// Flush queued missed-copy marks on the barrier while it is still `RO`.
    DrainMissed,
    /// Acquire `meta_rwsem`, wait for pins/hold window, and mark key revoking.
    BeginRevoke,
    /// Drop `meta_rwsem`, wait for the in-flight commit to finish, and re-lock.
    WaitInflightCommit,
    /// Attempt fast per-key checkpoint (`Fs::checkpoint_key`).
    CheckpointKey,
    /// Run unlocked revoke commit (`tess_commit_revoke_unlocked`).
    CommitUnlocked,
    /// Fall back to full revoke sync + full checkpoint.
    SyncAndCheckpoint,
    /// Drop `meta_rwsem`, sync allocation-region counts to the AllocMgr, re-lock.
    ReportAlloc,
    /// Drain queued and in-flight metadata reads covering the revoked key.
    WaitReads,
    /// Drop cached units for the key (`Fs::tok_end_revoke`).
    EndRevoke,
    /// Retry path: drop `meta_rwsem`, wait for in-flight commit, and re-lock.
    RetryWaitCommit,
    /// Retry path: force full revoke sync + checkpoint and re-run `EndRevoke`.
    RetryForceSyncAndEnd,
    /// Finish the revoke, reporting final `keep` mode and invalidation flags.
    Finish {
        keep: Mode,
        bump_meta_gen: bool,
        bump_rec_gen: bool,
        bump_obj_gen: bool,
        forget_dir: bool,
        forget_acls: bool,
    },
}

/// Stateful driver for metadata token revocations (§9.4).
#[derive(Debug, Clone, Copy)]
pub struct MetaRevokeSm {
    pub stage: MetaRevokeStage,
    pub is_barrier: bool,
    pub is_alloc: bool,
    pub is_inorec: bool,
    pub is_inoobj: bool,
    pub want_mode: Mode,
    pub held: Mode,
    pub keep: Mode,
    pub err: i32,
    pub need_commit: bool,
}

impl MetaRevokeSm {
    pub const fn new(
        is_barrier: bool,
        is_alloc: bool,
        is_inorec: bool,
        is_inoobj: bool,
        want_mode: Mode,
    ) -> Self {
        Self {
            stage: MetaRevokeStage::Start,
            is_barrier,
            is_alloc,
            is_inorec,
            is_inoobj,
            want_mode,
            held: Mode::Nl,
            keep: Mode::Nl,
            err: 0,
            need_commit: false,
        }
    }

    /// Advance the metadata revoke state machine and return the next action.
    pub fn next(&mut self, inp: MetaRevokeInput) -> MetaRevokeStep {
        match self.stage {
            MetaRevokeStage::Start => {
                if self.is_barrier && !inp.expelled && inp.has_missed {
                    self.stage = MetaRevokeStage::AfterDrainMissed;
                    return MetaRevokeStep::DrainMissed;
                }
                self.stage = MetaRevokeStage::AfterBegin;
                MetaRevokeStep::BeginRevoke
            }
            MetaRevokeStage::AfterDrainMissed => {
                self.stage = MetaRevokeStage::AfterBegin;
                MetaRevokeStep::BeginRevoke
            }
            MetaRevokeStage::AfterBegin => {
                self.held = inp.held;
                self.keep = crate::revoke::kept(inp.held, self.want_mode);
                let must_commit = (self.held == Mode::Xw && (self.is_barrier || inp.needs_commit))
                    || (self.is_barrier && self.held != Mode::Nl);
                self.need_commit = must_commit;
                if must_commit {
                    if !self.is_barrier && inp.committing_other && !inp.expelled {
                        self.stage = MetaRevokeStage::AfterWaitCommit;
                        return MetaRevokeStep::WaitInflightCommit;
                    }
                    return self.route_after_commit_wait(inp);
                }
                self.route_after_commit(inp)
            }
            MetaRevokeStage::AfterWaitCommit => {
                if inp.expelled {
                    self.err = -5; // -EIO
                    return self.route_after_commit(inp);
                }
                if !self.is_barrier && inp.committing_other {
                    return MetaRevokeStep::WaitInflightCommit;
                }
                self.need_commit = self.is_barrier || inp.needs_commit;
                self.route_after_commit_wait(inp)
            }
            MetaRevokeStage::AfterFastCheckpoint => {
                if inp.last_err != 0 {
                    self.err = inp.last_err;
                    return self.route_after_commit(inp);
                }
                if inp.checkpoint_done {
                    return self.route_after_commit(inp);
                }
                self.stage = MetaRevokeStage::AfterCommitUnlocked;
                MetaRevokeStep::CommitUnlocked
            }
            MetaRevokeStage::AfterCommitUnlocked => {
                if inp.last_err != 0 {
                    self.err = inp.last_err;
                    return self.route_after_commit(inp);
                }
                if !self.is_barrier {
                    self.stage = MetaRevokeStage::AfterUnlockedCheckpoint;
                    return MetaRevokeStep::CheckpointKey;
                }
                self.stage = MetaRevokeStage::AfterFullSync;
                MetaRevokeStep::SyncAndCheckpoint
            }
            MetaRevokeStage::AfterUnlockedCheckpoint => {
                if inp.last_err != 0 {
                    self.err = inp.last_err;
                    return self.route_after_commit(inp);
                }
                if inp.checkpoint_done {
                    return self.route_after_commit(inp);
                }
                self.stage = MetaRevokeStage::AfterFullSync;
                MetaRevokeStep::SyncAndCheckpoint
            }
            MetaRevokeStage::AfterFullSync => {
                if inp.last_err != 0 {
                    self.err = inp.last_err;
                }
                self.route_after_commit(inp)
            }
            MetaRevokeStage::AfterReportAlloc => self.route_wait_reads(),
            MetaRevokeStage::AfterWaitReads => {
                if self.err == 0 && inp.last_err != 0 {
                    self.err = inp.last_err;
                }
                self.stage = MetaRevokeStage::AfterEndRevoke;
                MetaRevokeStep::EndRevoke
            }
            MetaRevokeStage::AfterEndRevoke => {
                if inp.last_err != 0 && !inp.expelled && !inp.withdrawn {
                    if inp.committing_other {
                        self.stage = MetaRevokeStage::AfterRetryWaitCommit;
                        return MetaRevokeStep::RetryWaitCommit;
                    }
                    self.stage = MetaRevokeStage::AfterRetryForceSync;
                    return MetaRevokeStep::RetryForceSyncAndEnd;
                }
                self.finish()
            }
            MetaRevokeStage::AfterRetryWaitCommit => {
                if inp.expelled {
                    return self.finish();
                }
                if inp.committing_other {
                    return MetaRevokeStep::RetryWaitCommit;
                }
                self.stage = MetaRevokeStage::AfterRetryForceSync;
                MetaRevokeStep::RetryForceSyncAndEnd
            }
            MetaRevokeStage::AfterRetryForceSync | MetaRevokeStage::Done => self.finish(),
        }
    }

    fn route_after_commit_wait(&mut self, inp: MetaRevokeInput) -> MetaRevokeStep {
        if self.err != 0 || !self.need_commit {
            return self.route_after_commit(inp);
        }
        if !self.is_barrier && !inp.committing_other {
            self.stage = MetaRevokeStage::AfterFastCheckpoint;
            return MetaRevokeStep::CheckpointKey;
        }
        self.stage = MetaRevokeStage::AfterCommitUnlocked;
        MetaRevokeStep::CommitUnlocked
    }

    fn route_after_commit(&mut self, inp: MetaRevokeInput) -> MetaRevokeStep {
        if self.err == 0
            && self.held == Mode::Xw
            && self.keep != Mode::Xw
            && self.is_alloc
            && inp.alloc_dirty
        {
            self.stage = MetaRevokeStage::AfterReportAlloc;
            return MetaRevokeStep::ReportAlloc;
        }
        self.route_wait_reads()
    }

    fn route_wait_reads(&mut self) -> MetaRevokeStep {
        if self.keep == Mode::Nl && self.held != Mode::Nl {
            self.stage = MetaRevokeStage::AfterWaitReads;
            return MetaRevokeStep::WaitReads;
        }
        self.stage = MetaRevokeStage::AfterEndRevoke;
        MetaRevokeStep::EndRevoke
    }

    fn finish(&mut self) -> MetaRevokeStep {
        self.stage = MetaRevokeStage::Done;
        let dropped = self.keep == Mode::Nl && self.held != Mode::Nl;
        MetaRevokeStep::Finish {
            keep: self.keep,
            bump_meta_gen: self.is_barrier && dropped,
            bump_rec_gen: self.is_inorec && dropped,
            bump_obj_gen: self.is_inoobj && dropped,
            forget_dir: self.is_inoobj && dropped,
            forget_acls: (self.is_inoobj || self.is_inorec) && dropped,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    const FS: [u8; 16] = [1; 16];
    const META: TokenKey = TokenKey::FsGlobal { what: 1 };

    /// Run an acquire for `node` against `ts`, revoking through `clients`.
    fn acquire(
        ts: &mut TokServer,
        clients: &mut BTreeMap<NodeId, TokClient>,
        node: NodeId,
        mode: Mode,
    ) -> Mode {
        let mut op = Acquire::new(META, mode, 1, node, Epochs { mem: 1, role: 0 }, 7);
        let mut step = op.start();
        loop {
            match step {
                Step::Granted { mode, seq, .. } => {
                    clients.entry(node).or_default().granted(META, mode, seq);
                    return mode;
                }
                Step::Failed(e) => panic!("{e:?}"),
                Step::Ship(h) => panic!("shipped to {h}"),
                Step::Send(rpcs) => {
                    let mut next = None;
                    for (i, r) in rpcs.into_iter().enumerate() {
                        let rep = match r.body {
                            Body::TokAcquire(a) => Body::TokAcquireReply(ts.acquire(FS, node, &a)),
                            Body::TokRevoke(rv) => {
                                let c = clients.entry(r.dst).or_default();
                                assert!(matches!(
                                    c.begin_revoke(&rv.key, true),
                                    Revoke::Proceed { .. }
                                ));
                                Body::TokRevokeReply(c.end_revoke(rv.ticket, rv.key, rv.want_mode))
                            }
                            other => panic!("{other:?}"),
                        };
                        next = op.reply(i, TessErr::Ok, Some(rep)).or(next);
                    }
                    step = next.unwrap();
                }
            }
        }
    }

    const FILE: TokenKey = TokenKey::Range { ino: 100 };
    const MB: u64 = 1 << 20;

    fn rg(start: u64, end: u64) -> Range64 {
        Range64 { start, end }
    }

    /// [`acquire`] of bytes of [`FILE`]; returns the bytes granted.
    fn acquire_range(
        ts: &mut TokServer,
        clients: &mut BTreeMap<NodeId, TokClient>,
        node: NodeId,
        mode: Mode,
        required: Range64,
        desired: Range64,
    ) -> Range64 {
        let mut op = Acquire::new(FILE, mode, 1, node, Epochs { mem: 1, role: 0 }, 7)
            .with_range(required, desired);
        let mut step = op.start();
        loop {
            match step {
                Step::Granted { mode, seq, range } => {
                    clients
                        .entry(node)
                        .or_default()
                        .granted_range_at(FILE, mode, range, seq, 0);
                    return range;
                }
                Step::Failed(e) => panic!("{e:?}"),
                Step::Ship(h) => panic!("shipped to {h}"),
                Step::Send(rpcs) => {
                    let mut next = None;
                    for (i, r) in rpcs.into_iter().enumerate() {
                        let rep = match r.body {
                            Body::TokAcquire(a) => Body::TokAcquireReply(ts.acquire(FS, node, &a)),
                            Body::TokRevoke(rv) => {
                                let c = clients.entry(r.dst).or_default();
                                assert!(matches!(
                                    c.begin_revoke_range_at(&rv.key, rv.range, true, 0),
                                    Revoke::Proceed { .. }
                                ));
                                Body::TokRevokeReply(c.end_revoke_range(
                                    rv.ticket,
                                    rv.key,
                                    rv.want_mode,
                                    rv.range,
                                ))
                            }
                            other => panic!("{other:?}"),
                        };
                        next = op.reply(i, TessErr::Ok, Some(rep)).or(next);
                    }
                    step = next.unwrap();
                }
            }
        }
    }

    #[test]
    fn range_sets() {
        let mut s: Segs = Vec::new();
        grant_range(&mut s, rg(0, 100), Mode::Ro);
        grant_range(&mut s, rg(40, 60), Mode::Xw);
        assert_eq!(
            s,
            vec![
                (rg(0, 40), Mode::Ro),
                (rg(40, 60), Mode::Xw),
                (rg(60, 100), Mode::Ro)
            ]
        );
        // Ro over held Xw keeps it Xw.
        grant_range(&mut s, rg(30, 70), Mode::Ro);
        assert_eq!(mode_in(&s, rg(45, 46)), Mode::Xw);
        assert!(covers_range(&s, rg(0, 100), Mode::Ro));
        assert!(!covers_range(&s, rg(0, 101), Mode::Ro));
        assert!(covers_range(&s, rg(40, 60), Mode::Xw));
        assert!(!covers_range(&s, rg(39, 60), Mode::Xw));
        lower_range(&mut s, rg(50, 200), Mode::Ro);
        assert_eq!(
            s,
            vec![
                (rg(0, 40), Mode::Ro),
                (rg(40, 50), Mode::Xw),
                (rg(50, 100), Mode::Ro)
            ]
        );
        lower_range(&mut s, rg(10, 45), Mode::Nl);
        assert_eq!(
            s,
            vec![
                (rg(0, 10), Mode::Ro),
                (rg(45, 50), Mode::Xw),
                (rg(50, 100), Mode::Ro)
            ]
        );
        // Nothing is added by a lowering.
        lower_range(&mut s, rg(200, 300), Mode::Ro);
        assert_eq!(s.len(), 3);
        // The span of what a grant adds.
        assert_eq!(new_span(&s, rg(0, 10)), None);
        assert_eq!(new_span(&s, rg(5, 20)), Some(rg(10, 20)));
        assert_eq!(new_span(&s, rg(5, 200)), Some(rg(10, 200)));
        assert_eq!(new_span(&Vec::new(), rg(7, 9)), Some(rg(7, 9)));
    }

    /// Writers of one file's disjoint ranges hold their own bytes (GPFS
    /// byte-range tokens, §9.2): the first gets the whole file, a second
    /// takes what it wants from where it writes on, the first keeps the
    /// rest; readers share, and conflict only where they overlap.
    #[test]
    fn byte_ranges_split_between_writers() {
        let mut ts = TokServer::new();
        let mut c = BTreeMap::new();
        let full = Range64::FULL;
        let all = |s: u64| rg(s, u64::MAX);
        assert_eq!(
            acquire_range(&mut ts, &mut c, 1, Mode::Xw, rg(0, MB), all(0)),
            full
        );
        assert_eq!(
            acquire_range(
                &mut ts,
                &mut c,
                2,
                Mode::Xw,
                rg(64 * MB, 65 * MB),
                all(64 * MB)
            ),
            all(64 * MB)
        );
        assert_eq!(c[&1].ranges(&FILE), vec![(rg(0, 64 * MB), Mode::Xw)]);
        assert_eq!(
            acquire_range(
                &mut ts,
                &mut c,
                3,
                Mode::Xw,
                rg(128 * MB, 129 * MB),
                all(128 * MB)
            ),
            all(128 * MB)
        );
        assert_eq!(c[&1].ranges(&FILE), vec![(rg(0, 64 * MB), Mode::Xw)]);
        assert_eq!(c[&2].ranges(&FILE), vec![(rg(64 * MB, 128 * MB), Mode::Xw)]);
        agree(&ts, &c, &[1, 2, 3]);
        // Each writes on in its own range without asking again.
        assert_eq!(
            c.get_mut(&1)
                .unwrap()
                .pin_range(&FILE, Mode::Xw, rg(MB, 2 * MB)),
            Pin::Pinned
        );
        assert_eq!(
            c.get_mut(&2)
                .unwrap()
                .pin_range(&FILE, Mode::Xw, rg(100 * MB, 101 * MB)),
            Pin::Pinned
        );
        assert_eq!(
            c.get_mut(&3)
                .unwrap()
                .pin_range(&FILE, Mode::Xw, rg(64 * MB, 65 * MB)),
            Pin::Acquire
        );
        // A pinned range holds up a revoke of it, not of others.
        let c2 = c.get_mut(&2).unwrap();
        assert_eq!(
            c2.begin_revoke_range_at(&FILE, rg(100 * MB, 110 * MB), true, 0),
            Revoke::Wait
        );
        assert!(matches!(
            c2.begin_revoke_range_at(&FILE, rg(64 * MB, 65 * MB), true, 0),
            Revoke::Proceed { held: Mode::Xw }
        ));
        let rep = c2.end_revoke_range(0, FILE, Mode::Ro, rg(64 * MB, 65 * MB));
        // Lowered to Ro where asked, Xw kept on the rest.
        assert_eq!(rep.kept, vec![rg(64 * MB, 65 * MB), rg(65 * MB, 128 * MB)]);
        assert_eq!(c2.ranges(&FILE)[0], (rg(64 * MB, 65 * MB), Mode::Ro));
        c2.unpin_range(&FILE, Mode::Xw, rg(100 * MB, 101 * MB));
        // A reader of part of node 1's range: node 1 is lowered there.
        let g = acquire_range(
            &mut ts,
            &mut c,
            3,
            Mode::Ro,
            rg(10 * MB, 11 * MB),
            rg(10 * MB, 20 * MB),
        );
        assert_eq!(g, rg(10 * MB, 20 * MB));
        // The writer keeps Ro there (a reader asked).
        assert_eq!(
            c[&1].ranges(&FILE),
            vec![
                (rg(0, 10 * MB), Mode::Xw),
                (rg(10 * MB, 20 * MB), Mode::Ro),
                (rg(20 * MB, 64 * MB), Mode::Xw)
            ]
        );
        // Readers share.
        let g = acquire_range(
            &mut ts,
            &mut c,
            1,
            Mode::Ro,
            rg(12 * MB, 13 * MB),
            rg(12 * MB, 14 * MB),
        );
        assert_eq!(g, rg(12 * MB, 14 * MB));
        let mut h = ts.holders(&FS, &FILE);
        h.sort();
        assert!(h.contains(&(3, Mode::Ro)) && h.contains(&(1, Mode::Ro)));
        // The server's table and the clients agree (node 2 was lowered
        // by hand above).
        agree(&ts, &c, &[1, 3]);
    }

    fn agree(ts: &TokServer, c: &BTreeMap<NodeId, TokClient>, nodes: &[NodeId]) {
        for &n in nodes {
            let mut want: Segs = ts
                .holder_ranges(&FS, &FILE)
                .into_iter()
                .filter(|(node, _, _, _)| *node == n)
                .map(|(_, range, mode, _)| (range, mode))
                .collect();
            normalize(&mut want);
            assert_eq!(c[&n].ranges(&FILE), want, "node {n}");
        }
    }

    #[test]
    fn shared_readers_exclusive_writer() {
        let mut ts = TokServer::new();
        let mut c = BTreeMap::new();
        assert_eq!(acquire(&mut ts, &mut c, 1, Mode::Ro), Mode::Ro);
        assert_eq!(acquire(&mut ts, &mut c, 2, Mode::Ro), Mode::Ro);
        assert_eq!(ts.holders(&FS, &META).len(), 2);
        assert_eq!(acquire(&mut ts, &mut c, 3, Mode::Xw), Mode::Xw);
        assert_eq!(ts.holders(&FS, &META), vec![(3, Mode::Xw)]);
        assert_eq!(c[&1].mode(&META), Mode::Nl);
        assert_eq!(c[&2].mode(&META), Mode::Nl);
        // A reader downgrades the writer to RO.
        assert_eq!(acquire(&mut ts, &mut c, 1, Mode::Ro), Mode::Ro);
        assert_eq!(c[&3].mode(&META), Mode::Ro);
        let mut h = ts.holders(&FS, &META);
        h.sort();
        assert_eq!(h, vec![(1, Mode::Ro), (3, Mode::Ro)]);
        // Upgrade in place by the only other reader's revoke.
        assert_eq!(acquire(&mut ts, &mut c, 3, Mode::Xw), Mode::Xw);
        assert_eq!(ts.holders(&FS, &META), vec![(3, Mode::Xw)]);
    }

    #[test]
    fn stale_revoke_reply_is_ignored() {
        let mut ts = TokServer::new();
        let a = TokAcquire {
            req_id: 1,
            epochs: Epochs { mem: 1, role: 0 },
            flags: 0,
            keys: vec![TokReq {
                key: META,
                mode: Mode::Xw,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: Vec::new(),
        };
        let g = ts.acquire(FS, 1, &a);
        let TokResult::Granted { seq, .. } = g.results[0] else {
            panic!()
        };
        // Node 2 is told to revoke node 1, but node 1 re-acquires first.
        let g2 = ts.acquire(FS, 2, &a);
        assert!(matches!(g2.results[0], TokResult::Busy { .. }));
        let g1 = ts.acquire(FS, 1, &a);
        let TokResult::Granted { seq: seq1, .. } = g1.results[0] else {
            panic!()
        };
        assert!(seq1 > seq);
        let mut b = a.clone();
        b.revoke_replies = vec![TokRevokeReply {
            ticket: 1,
            key: META,
            kept_mode: Mode::Nl,
            kept: Vec::new(),
            seq,
            data: None,
        }];
        assert!(matches!(
            ts.acquire(FS, 2, &b).results[0],
            TokResult::Busy { .. }
        ));
        b.revoke_replies[0].seq = seq1;
        assert!(matches!(
            ts.acquire(FS, 2, &b).results[0],
            TokResult::Granted { .. }
        ));
    }

    /// A reader that gave the key up to a writer and asks again is granted
    /// in the writer's first round only: after that it waits its turn, or
    /// a reader re-asking at once holds the key whenever the writer comes
    /// back (one acquire of the inode file's object token took 4,000
    /// revoke rounds of another node's reads).
    #[test]
    fn a_holder_asking_again_waits_after_the_writers_first_round() {
        let mut ts = TokServer::new();
        let req = |mode, replies: Vec<TokRevokeReply>| TokAcquire {
            req_id: 1,
            epochs: Epochs { mem: 1, role: 0 },
            flags: 0,
            keys: vec![TokReq {
                key: META,
                mode,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: replies,
        };
        let reply = |seq| TokRevokeReply {
            ticket: 1,
            key: META,
            kept_mode: Mode::Nl,
            kept: Vec::new(),
            seq,
            data: None,
        };
        let TokResult::Granted { seq, .. } = ts.acquire(FS, 1, &req(Mode::Ro, vec![])).results[0]
        else {
            panic!()
        };
        // Round 1 of node 2's turn: node 1, which gave it up, asks again
        // and is granted.
        assert!(matches!(
            ts.acquire(FS, 2, &req(Mode::Xw, vec![])).results[0],
            TokResult::Busy { .. }
        ));
        let TokResult::Granted { seq: seq1, .. } =
            ts.acquire(FS, 1, &req(Mode::Ro, vec![])).results[0]
        else {
            panic!()
        };
        // Round 2: its reply is older than that grant; node 1 asking again
        // now waits.
        assert!(matches!(
            ts.acquire(FS, 2, &req(Mode::Xw, vec![reply(seq)])).results[0],
            TokResult::Busy { .. }
        ));
        assert!(matches!(
            ts.acquire(FS, 1, &req(Mode::Ro, vec![])).results[0],
            TokResult::Denied {
                err: tess_proto::msg::TokErr::Recovering,
                ..
            }
        ));
        assert!(matches!(
            ts.acquire(FS, 2, &req(Mode::Xw, vec![reply(seq1)])).results[0],
            TokResult::Granted { .. }
        ));
        // The turn is over: node 1 is answered again (Busy: node 2 holds).
        assert!(matches!(
            ts.acquire(FS, 1, &req(Mode::Ro, vec![])).results[0],
            TokResult::Busy { .. }
        ));
    }

    /// A reader revoking a writer gets its turn too: the writer, taking
    /// the key straight back after its first round, waits from the
    /// reader's second; another reader goes on meanwhile. (A metanode
    /// creating in a directory took its record back from a node
    /// revalidating the directory ten rounds in a row.)
    #[test]
    fn a_writer_asking_again_waits_after_a_readers_first_round() {
        let mut ts = TokServer::new();
        let req = |mode, replies: Vec<TokRevokeReply>| TokAcquire {
            req_id: 1,
            epochs: Epochs { mem: 1, role: 0 },
            flags: 0,
            keys: vec![TokReq {
                key: META,
                mode,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: replies,
        };
        let reply = |seq| TokRevokeReply {
            ticket: 1,
            key: META,
            kept_mode: Mode::Ro,
            kept: Vec::new(),
            seq,
            data: None,
        };
        let TokResult::Granted { seq, .. } = ts.acquire(FS, 1, &req(Mode::Xw, vec![])).results[0]
        else {
            panic!()
        };
        // Round 1 of node 2's turn: node 1 takes it straight back.
        assert!(matches!(
            ts.acquire(FS, 2, &req(Mode::Ro, vec![])).results[0],
            TokResult::Busy { .. }
        ));
        let TokResult::Granted { seq: seq1, .. } =
            ts.acquire(FS, 1, &req(Mode::Xw, vec![])).results[0]
        else {
            panic!()
        };
        // Round 2: node 1 asking again now waits; node 3, a reader, does not.
        assert!(matches!(
            ts.acquire(FS, 2, &req(Mode::Ro, vec![reply(seq)])).results[0],
            TokResult::Busy { .. }
        ));
        assert!(matches!(
            ts.acquire(FS, 1, &req(Mode::Xw, vec![])).results[0],
            TokResult::Denied {
                err: tess_proto::msg::TokErr::Recovering,
                ..
            }
        ));
        assert!(matches!(
            ts.acquire(FS, 3, &req(Mode::Ro, vec![])).results[0],
            TokResult::Busy { .. }
        ));
        assert!(matches!(
            ts.acquire(FS, 2, &req(Mode::Ro, vec![reply(seq1)])).results[0],
            TokResult::Granted { mode: Mode::Ro, .. }
        ));
    }

    /// A token this node had to give up is kept a while when it comes
    /// back (a batch per handoff); a first grant is not held.
    #[test]
    fn contended_tokens_are_held_a_while() {
        let k = TokenKey::InodeObj { ino: 5000 };
        let mut c = TokClient::new();
        c.granted_at(k, Mode::Xw, 1, 1000);
        c.used(|_| true);
        assert_eq!(
            c.begin_revoke_at(&k, false, 1001),
            Revoke::Proceed { held: Mode::Xw }
        );
        c.end_revoke(1, k, Mode::Nl);
        // Back again: held HOLD_MS.
        c.granted_at(k, Mode::Xw, 2, 2000);
        c.used(|_| true);
        assert_eq!(
            c.begin_revoke_at(&k, false, 2000 + HOLD_MS - 1),
            Revoke::Wait
        );
        assert_eq!(
            c.begin_revoke_at(&k, true, 2001),
            Revoke::Proceed { held: Mode::Xw }
        );
        c.end_revoke(2, k, Mode::Ro);
        // Lowered, then raised again: held too.
        c.granted_at(k, Mode::Xw, 3, 3000);
        c.used(|_| true);
        assert_eq!(c.begin_revoke_at(&k, false, 3010), Revoke::Wait);
        assert_eq!(
            c.begin_revoke_at(&k, false, 3000 + HOLD_MS),
            Revoke::Proceed { held: Mode::Xw }
        );
        c.end_revoke(3, k, Mode::Nl);
        // A file's token is held the whole HOLD_MS even when not pinned.
        c.granted_at(k, Mode::Xw, 6, 6000);
        c.used(|_| true);
        assert_eq!(c.begin_revoke_at(&k, false, 6001), Revoke::Wait);
        assert_eq!(
            c.begin_revoke_at(&k, false, 6001 + HOLD_IDLE_MS + 1),
            Revoke::Wait
        );
        assert_eq!(
            c.begin_revoke_at(&k, false, 6000 + HOLD_MS),
            Revoke::Proceed { held: Mode::Xw }
        );
        c.end_revoke(6, k, Mode::Nl);
        // An inode record unit is held only while used: one not pinned for
        // HOLD_IDLE_MS goes.
        let rec = TokenKey::InodeRec { unit: 70 };
        c.granted_at(rec, Mode::Xw, 7, 7000);
        c.end_revoke(7, rec, Mode::Nl);
        c.granted_at(rec, Mode::Xw, 8, 8000);
        c.used(|_| true);
        assert_eq!(c.begin_revoke_at(&rec, false, 8001), Revoke::Wait);
        assert_eq!(c.pin(&rec, Mode::Xw), Pin::Pinned);
        c.unpin(&rec);
        assert_eq!(c.begin_revoke_at(&rec, false, 8004), Revoke::Wait);
        assert_eq!(
            c.begin_revoke_at(&rec, false, 8004 + HOLD_IDLE_MS - 1),
            Revoke::Wait
        );
        assert_eq!(
            c.begin_revoke_at(&rec, false, 8004 + HOLD_IDLE_MS),
            Revoke::Proceed { held: Mode::Xw }
        );
        // A system file's tokens are never held.
        let ifile = TokenKey::InodeObj { ino: 1 };
        c.granted_at(ifile, Mode::Xw, 4, 4000);
        c.end_revoke(4, ifile, Mode::Nl);
        c.granted_at(ifile, Mode::Xw, 5, 5000);
        c.used(|_| true);
        assert_eq!(
            c.begin_revoke_at(&ifile, false, 5001),
            Revoke::Proceed { held: Mode::Xw }
        );
        // Without a clock nothing is held.
        let mut d = TokClient::new();
        d.granted(k, Mode::Xw, 1);
        d.end_revoke(1, k, Mode::Nl);
        d.granted(k, Mode::Xw, 2);
        d.used(|_| true);
        assert_eq!(
            d.begin_revoke(&k, false),
            Revoke::Proceed { held: Mode::Xw }
        );
    }

    /// A writer revoking readers keeps them from taking the key straight
    /// back before its retry; a reader asking meanwhile is told to retry.
    #[test]
    fn a_revoking_writer_goes_first() {
        let k = TokenKey::InodeObj { ino: 1 };
        let req = |node: u32, mode, replies: Vec<TokRevokeReply>| TokAcquire {
            req_id: u64::from(node),
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key: k,
                mode,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: replies,
        };
        let mut ts = TokServer::new();
        let TokResult::Granted { seq: s2, .. } =
            ts.acquire(FS, 2, &req(2, Mode::Ro, vec![])).results[0]
        else {
            panic!()
        };
        // Node 1 wants it exclusive: told to revoke node 2.
        assert!(matches!(
            ts.acquire(FS, 1, &req(1, Mode::Xw, vec![])).results[0],
            TokResult::Busy { .. }
        ));
        // Node 2 gives it up; node 3 asks before node 1 is back: turned
        // away.
        let rep = TokRevokeReply {
            ticket: 1,
            key: k,
            kept_mode: Mode::Nl,
            kept: Vec::new(),
            seq: s2,
            data: None,
        };
        assert!(matches!(
            ts.acquire(FS, 3, &req(3, Mode::Ro, vec![rep.clone()]))
                .results[0],
            TokResult::Denied {
                err: tess_proto::msg::TokErr::Recovering,
                ..
            }
        ));
        // Node 1's retry is granted, then node 3 waits for node 1 as usual.
        assert!(matches!(
            ts.acquire(FS, 1, &req(1, Mode::Xw, vec![rep])).results[0],
            TokResult::Granted { .. }
        ));
        assert!(matches!(
            ts.acquire(FS, 3, &req(3, Mode::Ro, vec![])).results[0],
            TokResult::Busy { .. }
        ));
    }

    /// A directory operation that may ship (§9.8): one other node holding
    /// the key ends the acquire at its first `Busy`, revoking nothing, and
    /// the server does not make the requester the key's waiting writer.
    /// With two holders the acquire revokes as any other.
    #[test]
    fn a_ship_acquire_stops_at_a_single_holder() {
        let k = TokenKey::InodeObj { ino: 9 };
        let req = |node: u32, mode| TokAcquire {
            req_id: u64::from(node),
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key: k,
                mode,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: Vec::new(),
        };
        let ship = |ts: &mut TokServer| {
            let mut op = Acquire::new(k, Mode::Xw, 1, 1, Epochs { mem: 1, role: 0 }, 7).with_ship();
            let Step::Send(rpcs) = op.start() else {
                panic!()
            };
            let Body::TokAcquire(a) = &rpcs[0].body else {
                panic!()
            };
            assert_ne!(a.flags & tess_proto::msg::acq_flags::SHIP, 0);
            let rep = ts.acquire(FS, 1, a);
            op.reply(0, TessErr::Ok, Some(Body::TokAcquireReply(rep)))
                .unwrap()
        };
        let mut ts = TokServer::new();
        ts.acquire(FS, 2, &req(2, Mode::Ro));
        assert!(matches!(ship(&mut ts), Step::Ship(2)));
        // No waiting writer: another reader is not turned away.
        assert!(matches!(
            ts.acquire(FS, 3, &req(3, Mode::Ro)).results[0],
            TokResult::Granted { .. }
        ));
        // Two holders: revoked as usual.
        let Step::Send(rpcs) = ship(&mut ts) else {
            panic!()
        };
        assert_eq!(rpcs.len(), 2);
        assert!(rpcs.iter().all(|r| matches!(r.body, Body::TokRevoke(_))));
    }

    /// A `stat` (§9.2) ships its whole-file `Ro` range request to a
    /// file's single writer, which answers the size and times from memory
    /// instead of being revoked; with writers on two nodes (disjoint
    /// bytes of a shared file) it revokes both as any other request.
    #[test]
    fn a_stat_ships_to_a_single_range_writer() {
        let k = TokenKey::Range { ino: 5 };
        let write = |node: u32, start: u64, end: u64| TokAcquire {
            req_id: u64::from(node),
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key: k,
                mode: Mode::Xw,
                required: Range64 { start, end },
                desired: Range64 { start, end },
            }],
            revoke_replies: Vec::new(),
        };
        let stat = |ts: &mut TokServer| {
            let mut op = Acquire::new(k, Mode::Ro, 1, 1, Epochs { mem: 1, role: 0 }, 7).with_ship();
            let Step::Send(rpcs) = op.start() else {
                panic!()
            };
            let Body::TokAcquire(a) = &rpcs[0].body else {
                panic!()
            };
            assert_eq!(a.keys[0].required, Range64::FULL);
            let rep = ts.acquire(FS, 1, a);
            op.reply(0, TessErr::Ok, Some(Body::TokAcquireReply(rep)))
                .unwrap()
        };
        let mut ts = TokServer::new();
        ts.acquire(FS, 2, &write(2, 0, 1 << 26));
        assert!(matches!(stat(&mut ts), Step::Ship(2)));
        // The writer keeps its bytes: it was not revoked.
        assert!(matches!(
            ts.acquire(FS, 2, &write(2, 0, 1 << 26)).results[0],
            TokResult::Granted { .. }
        ));
        ts.acquire(FS, 3, &write(3, 1 << 26, 2 << 26));
        let Step::Send(rpcs) = stat(&mut ts) else {
            panic!()
        };
        assert_eq!(rpcs.len(), 2);
        assert!(rpcs.iter().all(|r| matches!(r.body, Body::TokRevoke(_))));
    }

    /// A writer that never comes back keeps others out for a while only.
    #[test]
    fn a_waiter_gives_way_after_its_budget() {
        let k = TokenKey::InodeObj { ino: 1 };
        let req = |node: u32, mode| TokAcquire {
            req_id: u64::from(node),
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key: k,
                mode,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: Vec::new(),
        };
        let mut ts = TokServer::new();
        ts.acquire(FS, 2, &req(2, Mode::Ro));
        assert!(matches!(
            ts.acquire(FS, 1, &req(1, Mode::Xw)).results[0],
            TokResult::Busy { .. }
        ));
        let mut denied = 0;
        while matches!(
            ts.acquire(FS, 3, &req(3, Mode::Ro)).results[0],
            TokResult::Denied { .. }
        ) {
            denied += 1;
            assert!(denied <= WAITER_BUDGET);
        }
        assert_eq!(denied, WAITER_BUDGET);
    }

    /// Extra keys of an acquire are granted where nobody conflicts, never
    /// revoked for; a conflicting one is simply left out.
    #[test]
    fn extras_are_granted_only_where_free() {
        let k = |u| TokenKey::InodeRec { unit: u };
        let mut ts = TokServer::new();
        // Node 2 holds unit 11.
        let mut b = Acquire::new(k(11), Mode::Xw, 9, 2, Epochs::default(), 1);
        let Step::Send(rpcs) = b.start() else {
            panic!()
        };
        let Body::TokAcquire(req) = &rpcs[0].body else {
            panic!()
        };
        ts.acquire(FS, 2, req);
        // Node 1 asks for unit 10 with 11 and 12.
        let mut a = Acquire::new(k(10), Mode::Xw, 9, 1, Epochs::default(), 2).with_extras(vec![
            (k(11), Mode::Xw),
            (k(12), Mode::Xw),
            (k(10), Mode::Xw),
        ]);
        let Step::Send(rpcs) = a.start() else {
            panic!()
        };
        let Body::TokAcquire(req) = rpcs[0].body.clone() else {
            panic!()
        };
        assert_eq!(req.keys.len(), 3, "the main key is not repeated");
        let g = ts.acquire(FS, 1, &req);
        let step = a.reply(0, TessErr::Ok, Some(Body::TokAcquireReply(g)));
        assert!(matches!(step, Some(Step::Granted { mode: Mode::Xw, .. })));
        let got: Vec<_> = a.granted_extra.iter().map(|e| e.0).collect();
        assert_eq!(got, vec![k(12)]);
        assert_eq!(ts.holders(&FS, &k(11)).len(), 1);
        assert_eq!(ts.holders(&FS, &k(12)).len(), 1);
        // A retry after revokes asks for the main key only.
        let Step::Send(rpcs) = a.acquire_rpc() else {
            panic!()
        };
        let Body::TokAcquire(req) = &rpcs[0].body else {
            panic!()
        };
        assert_eq!(req.keys.len(), 1);
        // Installed without the grace: revocable at once.
        let mut c = TokClient::new();
        c.granted_extra(k(12), Mode::Xw, a.granted_extra[0].2);
        assert_eq!(
            c.begin_revoke(&k(12), false),
            Revoke::Proceed { held: Mode::Xw }
        );
    }

    #[test]
    fn pins_block_revoke_and_relinquish() {
        let mut c = TokClient::new();
        assert_eq!(c.pin(&META, Mode::Ro), Pin::Acquire);
        c.granted(META, Mode::Xw, 3);
        assert_eq!(c.begin_revoke(&META, false), Revoke::Wait, "fresh grant");
        assert_eq!(c.pin(&META, Mode::Ro), Pin::Pinned);
        assert_eq!(c.begin_revoke(&META, true), Revoke::Wait, "pinned");
        c.unpin(&META);
        assert_eq!(
            c.begin_revoke(&META, false),
            Revoke::Proceed { held: Mode::Xw }
        );
        assert_eq!(c.pin(&META, Mode::Ro), Pin::Revoking);
        let r = c.end_revoke(9, META, Mode::Ro);
        assert_eq!((r.seq, r.kept_mode), (3, Mode::Ro));
        assert!(c.usable(&META, Mode::Ro));
        assert!(!c.usable(&META, Mode::Xw));
        let mut ts = TokServer::new();
        let (r, seqs) = relinquish_of(c.take_all());
        ts.relinquish(FS, 1, &r, Some(&seqs));
        assert_eq!(c.mode(&META), Mode::Nl);
    }

    /// A key's grant seqs keep growing when its state was dropped (its
    /// last holder unmounted) and made again.
    #[test]
    fn seqs_grow_across_dropped_key_state() {
        let mut ts = TokServer::new();
        let mut clients = BTreeMap::new();
        acquire(&mut ts, &mut clients, 1, Mode::Xw);
        let first = clients
            .get(&1)
            .map(|c: &TokClient| c.seq(&META))
            .unwrap_or(0);
        let mut c1 = clients.remove(&1).unwrap_or_default();
        let (r, seqs) = relinquish_of(c1.take_all());
        ts.relinquish(FS, 1, &r, Some(&seqs));
        assert!(ts.holders(&FS, &META).is_empty());
        acquire(&mut ts, &mut clients, 2, Mode::Xw);
        let second = clients
            .get(&2)
            .map(|c: &TokClient| c.seq(&META))
            .unwrap_or(0);
        assert!(second > first, "{second} after {first}");
    }

    /// Two operations ask for the same key at once: the server grants
    /// seq 5, then seq 6 (which replaces 5). The reply of 6 is installed
    /// first and revoked; the reply of 5, installed after, must not bring
    /// the token back (the server no longer counts this node).
    #[test]
    fn a_late_grant_reply_does_not_undo_a_revoke() {
        let mut c = TokClient::new();
        c.granted(META, Mode::Ro, 6);
        assert_eq!(
            c.begin_revoke(&META, true),
            Revoke::Proceed { held: Mode::Ro }
        );
        assert_eq!(c.end_revoke(1, META, Mode::Nl).seq, 6);
        c.granted(META, Mode::Ro, 5);
        assert_eq!(c.mode(&META), Mode::Nl);
        assert_eq!(c.pin(&META, Mode::Ro), Pin::Acquire);
        // A newer grant is installed.
        c.granted(META, Mode::Xw, 7);
        assert_eq!(c.mode(&META), Mode::Xw);
    }

    #[test]
    fn xw_pins_are_counted_and_ro_pins_lower() {
        let mut c = TokClient::new();
        c.granted(META, Mode::Xw, 1);
        assert_eq!(c.pin(&META, Mode::Xw), Pin::Pinned);
        assert_eq!(c.pin(&META, Mode::Ro), Pin::Pinned);
        assert_eq!((c.pins(&META), c.xpins(&META)), (2, 1));
        c.unpin_mode(&META, Mode::Xw);
        assert_eq!((c.pins(&META), c.xpins(&META)), (1, 0));
        // Pinned only in Ro: a revoke reply keeping Ro lowers the mode.
        c.lower(&META, Mode::Ro);
        assert_eq!(c.mode(&META), Mode::Ro);
        c.lower(&META, Mode::Xw);
        assert_eq!(c.mode(&META), Mode::Ro, "never raised");
        assert_eq!(c.pin(&META, Mode::Xw), Pin::Acquire);
    }

    /// A grant whose reply never reached its requester (the request
    /// timed out) leaves a holder the node does not know of: its revoke
    /// reply says it holds nothing and waits for nothing, and the server
    /// forgets the grant, so the next requester gets the key (it looped
    /// on `Busy` forever).
    #[test]
    fn lost_grant_is_forgotten() {
        let mut ts = TokServer::new();
        let k = TokenKey::InodeObj { ino: 1 };
        let req = |node: u32, replies: Vec<TokRevokeReply>| TokAcquire {
            req_id: u64::from(node),
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key: k,
                mode: Mode::Xw,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: replies,
        };
        // Node 1 is granted, but never gets the reply.
        assert!(matches!(
            ts.acquire(FS, 1, &req(1, vec![])).results[0],
            TokResult::Granted { .. }
        ));
        // Node 2 asks: busy, revoke node 1.
        let TokResult::Busy { revoke_ticket, .. } =
            ts.acquire(FS, 2, &req(2, vec![])).results[0].clone()
        else {
            panic!()
        };
        let mut c1 = TokClient::new();
        // Node 1 answers at the round's ticket (with a request in flight
        // or not): the grant is forgotten, and node 1 refuses it if it
        // arrives late.
        let rep = c1.end_revoke_idle(revoke_ticket, k, Mode::Nl, false);
        assert!(matches!(
            ts.acquire(FS, 2, &req(2, vec![rep])).results[0],
            TokResult::Granted { .. }
        ));
        c1.granted(k, Mode::Xw, 1);
        assert_eq!(c1.mode(&k), Mode::Nl, "a late grant is refused");
        // An idle reply never drops a grant made after its round.
        let TokResult::Busy { revoke_ticket, .. } =
            ts.acquire(FS, 1, &req(1, vec![])).results[0].clone()
        else {
            panic!()
        };
        let old = c1.end_revoke_idle(revoke_ticket - 1, k, Mode::Nl, true);
        assert!(matches!(
            ts.acquire(FS, 1, &req(1, vec![old])).results[0],
            TokResult::Busy { .. }
        ));
    }

    /// A report larger than one message comes in pages (wi10: a node
    /// held more tokens than one reply carries, its reply never arrived,
    /// and the new token server waited for it forever).
    #[test]
    fn report_comes_in_pages() {
        let mut c = TokClient::new();
        let n = REPORT_PAGE * 2 + 17;
        for i in 0..n as u64 {
            c.granted(TokenKey::InodeObj { ino: 100 + i }, Mode::Ro, i + 1);
        }
        let mut ts = TokServer::new();
        ts.begin_rebuild(FS, [5]);
        let mut cursor = 0;
        let mut pages = 0;
        loop {
            let (page, next) = c.report_page(cursor);
            assert!(page.len() <= REPORT_PAGE);
            let body = Body::TokReportReply(tess_proto::msg::TokReportReply {
                tokens: page.clone(),
                next_cursor: next,
                plocks: Vec::new(),
            });
            assert!(body.encode().is_ok(), "a page fits one message");
            pages += 1;
            match next {
                Some(x) => {
                    assert!(ts.report_part(FS, 5, &page));
                    assert!(ts.rebuild(&FS).is_some(), "still waiting for pages");
                    cursor = x;
                }
                None => {
                    ts.report(FS, 5, &page);
                    break;
                }
            }
        }
        assert_eq!(pages, 3);
        assert!(ts.rebuild(&FS).is_none(), "rebuilt");
        assert_eq!(ts.held_by(&FS, 5).len(), n);
    }

    /// A grant that reaches a node after it answered a revoke round
    /// "nothing held" is not installed: the server forgot it on that
    /// answer and may have granted the key to another node (wi9: two
    /// nodes changed one directory block at once, entries were lost).
    #[test]
    fn a_grant_after_nothing_held_is_refused() {
        let mut ts = TokServer::new();
        let k = TokenKey::InodeObj { ino: 80 };
        let req = |node: u32, replies: Vec<TokRevokeReply>| TokAcquire {
            req_id: u64::from(node),
            epochs: Epochs::default(),
            flags: 0,
            keys: vec![TokReq {
                key: k,
                mode: Mode::Xw,
                required: Range64::FULL,
                desired: Range64::FULL,
            }],
            revoke_replies: replies,
        };
        // Node 1's grant is on its way (its acquire not installed yet).
        let TokResult::Granted { seq: s1, .. } = ts.acquire(FS, 1, &req(1, vec![])).results[0]
        else {
            panic!()
        };
        // Node 2 asks; node 1 answers the revoke before the grant arrives.
        let TokResult::Busy { revoke_ticket, .. } =
            ts.acquire(FS, 2, &req(2, vec![])).results[0].clone()
        else {
            panic!()
        };
        let mut c1 = TokClient::new();
        let rep = c1.end_revoke_idle(revoke_ticket, k, Mode::Nl, true);
        assert!(matches!(
            ts.acquire(FS, 2, &req(2, vec![rep])).results[0],
            TokResult::Granted { .. }
        ));
        // The late grant: refused.
        c1.granted(k, Mode::Xw, s1);
        assert_eq!(c1.mode(&k), Mode::Nl);
        // A newer one is installed.
        c1.granted(k, Mode::Xw, revoke_ticket + 5);
        assert_eq!(c1.mode(&k), Mode::Xw);
    }

    #[test]
    fn a_later_answer_at_an_older_ticket_keeps_refusing() {
        // Three grants of one key were asked at once; two are installed.
        let k = TokenKey::InodeObj { ino: 80 };
        let mut c = TokClient::new();
        c.granted(k, Mode::Xw, 60);
        c.granted(k, Mode::Xw, 61);
        // A revoke at ticket 62 keeps `Ro`: the server takes it for every
        // grant up to 62, the third (62, still on its way) too.
        assert!(matches!(c.begin_revoke(&k, true), Revoke::Proceed { .. }));
        c.end_revoke_idle(62, k, Mode::Ro, false);
        // An older round's revoke (ticket 61) takes the rest.
        assert!(matches!(c.begin_revoke(&k, true), Revoke::Proceed { .. }));
        c.end_revoke_idle(61, k, Mode::Nl, false);
        assert_eq!(c.mode(&k), Mode::Nl);
        // The third grant arrives: refused (it held `Xw` while another
        // node was granted the key).
        c.granted(k, Mode::Xw, 62);
        assert_eq!(c.mode(&k), Mode::Nl);
        c.granted(k, Mode::Ro, 63);
        assert_eq!(c.mode(&k), Mode::Ro);
    }

    /// Revokes of one key run one after the other: the second starts from
    /// what the first left (c16: a revoke keeping `Ro` and one taking all
    /// were handled at once from `Xw`; the `Ro` one ended last and the
    /// cache trusted `Ro` with nothing held, then dirtied a directory
    /// block another node had changed since: an acknowledged name lost).
    #[test]
    fn revokes_of_one_key_take_turns() {
        let k = TokenKey::InodeObj { ino: 80 };
        let r = TokenKey::Range { ino: 80 };
        let mut c = TokClient::new();
        c.granted(k, Mode::Xw, 5);
        c.granted(r, Mode::Xw, 6);
        assert!(matches!(
            c.begin_revoke(&k, true),
            Revoke::Proceed { held: Mode::Xw }
        ));
        assert!(matches!(c.begin_revoke(&k, true), Revoke::Wait));
        let a = Range64 {
            start: 0,
            end: 4096,
        };
        let b = Range64 {
            start: 8192,
            end: 12288,
        };
        assert!(matches!(
            c.begin_revoke_range_at(&r, a, true, 0),
            Revoke::Proceed { held: Mode::Xw }
        ));
        assert!(matches!(
            c.begin_revoke_range_at(&r, b, true, 0),
            Revoke::Wait
        ));
        let rep = c.end_revoke_idle(7, k, Mode::Nl, false);
        assert_eq!(rep.seq, 5);
        // The second sees the key gone: it keeps nothing.
        assert!(matches!(
            c.begin_revoke(&k, true),
            Revoke::Proceed { held: Mode::Nl }
        ));
        c.end_revoke_range(8, r, Mode::Nl, a);
        assert!(matches!(
            c.begin_revoke_range_at(&r, b, true, 0),
            Revoke::Proceed { held: Mode::Xw }
        ));
    }

    /// A key given up again and again (a busy directory) after more
    /// than `GIVEN_UP_KEEP` give-ups still refuses its late grants: its
    /// old places in the eviction order must not evict its live entry
    /// (c12: a late grant of `/w` installed, two nodes wrote its block
    /// from different versions, acknowledged names were lost).
    #[test]
    fn a_busy_key_keeps_refusing_late_grants() {
        let k = TokenKey::InodeObj { ino: 80 };
        let mut c = TokClient::new();
        let mut seq = 1;
        for _ in 0..GIVEN_UP_KEEP + 8 {
            c.granted(k, Mode::Ro, seq);
            assert_eq!(c.mode(&k), Mode::Ro);
            assert!(matches!(c.begin_revoke(&k, true), Revoke::Proceed { .. }));
            // The round's ticket takes a grant still on its way.
            c.end_revoke_idle(seq + 1, k, Mode::Nl, false);
            c.granted(k, Mode::Xw, seq + 1);
            assert_eq!(c.mode(&k), Mode::Nl, "late grant {} installed", seq + 1);
            seq += 2;
        }
        let last = seq - 1;
        // Many other keys given up once: the oldest are forgotten, the
        // busy key's last give-up is not.
        for ino in 1000..1000 + GIVEN_UP_KEEP as u64 - 1 {
            let o = TokenKey::InodeObj { ino };
            c.granted(o, Mode::Ro, seq);
            assert!(matches!(c.begin_revoke(&o, true), Revoke::Proceed { .. }));
            c.end_revoke_idle(seq, o, Mode::Nl, false);
            seq += 1;
        }
        c.granted(k, Mode::Xw, last);
        assert_eq!(c.mode(&k), Mode::Nl);
    }

    #[test]
    fn usable_range_excludes_partial_and_revoking_spans() {
        let k = TokenKey::Range { ino: 99 };
        let mut c = TokClient::new();
        assert!(!c.usable_range(&k, Mode::Ro, Range64::FULL));

        let lo = Range64 {
            start: 0,
            end: 65536,
        };
        let hi = Range64 {
            start: 65536,
            end: u64::MAX,
        };
        c.granted_range_at(k, Mode::Ro, lo, 1, 0);
        assert!(c.usable_range(&k, Mode::Ro, lo));
        assert!(!c.usable_range(&k, Mode::Ro, Range64::FULL));

        c.granted_range_at(k, Mode::Xw, Range64::FULL, 2, 0);
        assert!(c.usable_range(&k, Mode::Ro, Range64::FULL));
        assert!(c.usable_range(&k, Mode::Xw, Range64::FULL));

        assert!(matches!(
            c.begin_revoke_range_at(&k, hi, true, 0),
            Revoke::Proceed { held: Mode::Xw }
        ));
        assert!(c.usable_range(&k, Mode::Ro, lo));
        assert!(!c.usable_range(&k, Mode::Ro, Range64::FULL));

        c.end_revoke_range(3, k, Mode::Ro, hi);
        assert!(c.usable_range(&k, Mode::Ro, Range64::FULL));
        assert!(!c.usable_range(&k, Mode::Xw, Range64::FULL));
    }

    #[test]
    fn cached_count_matches_live_modes() {
        let mut c = TokClient::new();
        let check = |c: &TokClient| {
            let expected: usize = c
                .buckets
                .iter()
                .flatten()
                .map(|b| b.toks.values().filter(|h| h.mode != Mode::Nl).count())
                .sum();
            assert_eq!(c.cached(), expected);
        };
        check(&c);

        let k1 = TokenKey::InodeObj { ino: 10 };
        let k2 = TokenKey::InodeRec { unit: 20 };
        let kr = TokenKey::Range { ino: 30 };

        c.granted(k1, Mode::Ro, 1);
        c.granted(k2, Mode::Xw, 2);
        assert_eq!(c.cached(), 2);
        check(&c);

        // Any held byte range sets `h.mode` to the strongest mode in FULL.
        let lo = Range64 {
            start: 0,
            end: 65536,
        };
        let hi = Range64 {
            start: 65536,
            end: u64::MAX,
        };
        c.granted_range_at(kr, Mode::Ro, lo, 3, 0);
        assert_eq!(c.cached(), 3);
        check(&c);
        c.granted_range_at(kr, Mode::Ro, hi, 4, 0);
        assert_eq!(c.cached(), 3);
        check(&c);

        // Partial range revoke keeps lo in Ro (still cached); revoking lo drops to Nl.
        assert!(matches!(
            c.begin_revoke_range_at(&kr, hi, true, 0),
            Revoke::Proceed { .. }
        ));
        c.end_revoke_range(1, kr, Mode::Nl, hi);
        assert_eq!(c.cached(), 3);
        check(&c);

        assert!(matches!(
            c.begin_revoke_range_at(&kr, lo, true, 0),
            Revoke::Proceed { .. }
        ));
        c.end_revoke_range(2, kr, Mode::Nl, lo);
        assert_eq!(c.cached(), 2);
        check(&c);

        // Lower pinned key to Nl, shed another, and take_all.
        c.lower(&k1, Mode::Nl);
        assert_eq!(c.cached(), 1);
        check(&c);

        assert!(c.shed(&k2, true).is_some());
        assert_eq!(c.cached(), 0);
        check(&c);

        c.granted(k1, Mode::Xw, 10);
        assert_eq!(c.cached(), 1);
        c.take_all();
        assert_eq!(c.cached(), 0);
        check(&c);
    }

    #[test]
    fn reclaim_bounds_cached_tokens_and_prefers_evicted_inodes() {
        let mut c = TokClient::new();
        let cap = 512usize;
        let target = cap * 3 / 4;

        // System / barrier / allocator keys must never be reclaimed.
        let sys_keys = [
            TokenKey::FsGlobal { what: 1 },
            TokenKey::AllocRegion { pool: 0, region: 0 },
            TokenKey::InoRegion { region: 0 },
            TokenKey::InodeObj { ino: 1 },
        ];
        for (i, k) in sys_keys.iter().enumerate() {
            c.granted(*k, Mode::Ro, (i + 1) as u64);
        }

        // Traverse 3,000 user files (4 keys each = 12,000 tokens without cap),
        // reclaiming whenever we cross `cap`, like a deep `find` walk (§9.5).
        let mut seq = 100u64;
        let first = crate::fs::geo::sysino::FIRST_USER;
        for i in 0..3000u64 {
            let ino = first + i;
            c.granted(TokenKey::InodeObj { ino }, Mode::Ro, seq);
            seq += 1;
            c.granted_range_at(TokenKey::Range { ino }, Mode::Ro, Range64::FULL, seq, 0);
            seq += 1;
            c.granted(TokenKey::InodeRec { unit: ino / 4 }, Mode::Ro, seq);
            seq += 1;
            if i >= 64 {
                // Simulate VFS evicting older inodes as the walk advances.
                c.note_evicted_inode(first + i - 64, false);
            }
            if c.cached() > cap {
                let want = c.cached() - target;
                let picks = c.pick_reclaim(want, usize::MAX, true, 4);
                for (k, from_evicted) in picks.keys {
                    assert!(is_reclaimable_key(&k, 4));
                    assert!(c.shed_any(&k, true, from_evicted).is_some());
                }
            }
        }
        assert!(
            c.cached() <= cap,
            "cached tokens {} exceeded cap {cap}",
            c.cached()
        );
        // All system keys survived untouched.
        for k in &sys_keys {
            assert_eq!(c.mode(k), Mode::Ro);
        }

        // Re-pinning an evicted inode clears its evicted flag so its Range key
        // is not treated as evicted.
        let reopen = first + 5000;
        let kr = TokenKey::Range { ino: reopen };
        c.granted_range_at(kr, Mode::Ro, Range64::FULL, seq + 1, 0);
        c.note_evicted_inode(reopen, false);
        assert_eq!(c.pin_range(&kr, Mode::Ro, Range64::FULL), Pin::Pinned);
        c.unpin_range(&kr, Mode::Ro, Range64::FULL);
        let picks = c.pick_reclaim(1024, usize::MAX, true, 4);
        assert!(
            !picks.keys.iter().any(|&(k, ev)| k == kr && ev),
            "re-pinned inode Range token must not be reclaimed as evicted"
        );
    }

    /// An eviction is noted some time later. By then the file may be cached
    /// again and written: the token that covers its dirty pages stays.
    #[test]
    fn a_late_eviction_note_leaves_a_cached_inodes_range() {
        let ino = crate::fs::geo::sysino::FIRST_USER;
        let k = TokenKey::Range { ino };
        let mut c = TokClient::new();
        c.granted_range_at(k, Mode::Xw, Range64::FULL, 1, 0);
        // Written, unpinned, its pages dirty, when the note comes.
        assert_eq!(c.pin_range(&k, Mode::Xw, Range64::FULL), Pin::Pinned);
        c.unpin_range(&k, Mode::Xw, Range64::FULL);
        c.note_evicted_inode(ino, true);
        let picks = c.pick_reclaim(1024, usize::MAX, true, 4);
        assert!(!picks.keys.iter().any(|(p, _)| *p == k));
        assert_eq!(c.mode(&k), Mode::Xw);
        // Evicted again, it goes.
        c.note_evicted_inode(ino, false);
        let picks = c.pick_reclaim(1024, usize::MAX, true, 4);
        assert!(picks.keys.contains(&(k, true)));
    }

    /// A client over its cap whose tokens are nearly all of cached inodes
    /// (ranges, which stay): what a node with more inodes cached than
    /// `max_tokens` has room for holds.
    fn mostly_ranges(n: u64, objs: u64) -> TokClient {
        let first = crate::fs::geo::sysino::FIRST_USER;
        let mut c = TokClient::new();
        for i in 0..n {
            let k = TokenKey::Range { ino: first + i };
            c.granted_range_at(k, Mode::Ro, Range64::FULL, i + 1, 0);
        }
        for i in 0..objs {
            c.granted(TokenKey::InodeObj { ino: first + i }, Mode::Ro, n + i + 1);
        }
        c
    }

    #[test]
    fn a_reclaim_pass_looks_at_a_bounded_number_of_tokens() {
        const N: u64 = 500_000;
        const OBJS: u64 = 100;
        let mut c = mostly_ranges(N, OBJS);
        assert_eq!(c.cached() as u64, N + OBJS);

        let mut left = OBJS as usize;
        let mut turns = 0;
        while left > 0 {
            let before = left;
            let mut scanned = 0;
            loop {
                let p = c.pick_reclaim(RECLAIM_BATCH, RECLAIM_SCAN, true, 4);
                assert!(p.scanned <= RECLAIM_SCAN, "looked at {}", p.scanned);
                assert!(p.keys.len() <= RECLAIM_BATCH);
                scanned += p.scanned;
                for (k, ev) in p.keys {
                    assert!(c.shed_any(&k, true, ev).is_some());
                    left -= 1;
                }
                if p.turned {
                    break;
                }
                assert!(scanned < 2 * N as usize, "the turn does not end");
            }
            // A turn takes its share of what there is.
            assert!(before - left >= before.div_ceil(RECLAIM_SAMPLE));
            turns += 1;
        }
        assert!(turns <= 8, "{turns} turns");
        assert_eq!(c.cached() as u64, N);
    }

    #[test]
    fn the_clock_hand_sees_every_token_once_per_turn() {
        let mut b = LocalTokBucket::new();
        let first = crate::fs::geo::sysino::FIRST_USER;
        let key = |i: u64| TokenKey::InodeObj { ino: first + i };
        for i in 0..1000 {
            b.granted_at(key(i), Mode::Ro, i + 1, 0);
        }
        let turn = |b: &mut LocalTokBucket| {
            let mut out = Vec::new();
            b.clock_wrapped = false;
            while !b.clock_done() {
                let n = b.sample_lru(7, 7, true, 4, &mut out);
                assert!((1..=7).contains(&n));
            }
            out
        };
        // From the start: every key, none twice (1000 is no multiple of 7, so
        // the last call goes on around the end).
        let seen = turn(&mut b);
        let keys: alloc::collections::BTreeSet<_> = seen.iter().map(|&(_, k)| k).collect();
        assert_eq!(keys.len(), 1000);
        assert!(seen.len() < 1000 + 7);

        // The key the hand is at and those around it go, others come: it
        // goes on, and what is there all along is still seen.
        let at = b.clock.unwrap();
        let mut left: alloc::collections::BTreeSet<_> = keys;
        let around: Vec<_> = left.range(..=at).rev().take(3).copied().collect();
        for k in around {
            assert!(b.shed(&k, true).is_some());
            left.remove(&k);
        }
        for i in 2000..2010 {
            b.granted_at(key(i), Mode::Ro, i, 0);
        }
        let mut again: alloc::collections::BTreeSet<_> =
            turn(&mut b).into_iter().map(|(_, k)| k).collect();
        again.extend(turn(&mut b).into_iter().map(|(_, k)| k));
        assert!(left.is_subset(&again));

        // More asked for than there is: each key once.
        let all = left.len() + 10;
        let mut out = Vec::new();
        assert_eq!(b.sample_lru(all, usize::MAX, true, 4, &mut out), all);
        assert_eq!(out.len(), all);
        // Nothing held: nothing to look at, and the turn is over.
        b.take_all_into(&mut Vec::new());
        assert_eq!(b.sample_lru(7, 7, true, 4, &mut out), 0);
        assert!(b.clock_done());
    }

    #[test]
    fn a_reclaim_pass_takes_the_least_recently_used_it_looks_at() {
        let mut b = LocalTokBucket::new();
        let first = crate::fs::geo::sysino::FIRST_USER;
        let key = |i: u64| TokenKey::InodeObj { ino: first + i };
        for i in 0..8 {
            b.granted_at(key(i), Mode::Ro, i + 1, 0);
        }
        for i in (0..8).filter(|i| *i != 2 && *i != 5) {
            b.touch(&key(i));
        }
        let mut out = Vec::new();
        b.sample_lru(2, 32, true, 4, &mut out);
        let mut got: Vec<_> = out.into_iter().map(|(_, k)| k).collect();
        got.sort();
        assert_eq!(got, [key(2), key(5)]);
    }

    /// The reclaim work as the kernel runs it, on a clock of 1 ms per pass:
    /// the passes and the tokens looked at in `ms`.
    fn run_reclaim(c: &mut TokClient, target: usize, ms: u64) -> (usize, usize) {
        let (mut passes, mut scanned) = (0, 0);
        let mut now = 1;
        while now < ms && c.cached() > target {
            let cached = c.cached();
            let wanted = (cached - target).min(RECLAIM_BATCH);
            let p = c.pick_reclaim(wanted, c.pace.scan(now), true, 4);
            let went = p
                .keys
                .iter()
                .filter(|(k, ev)| c.shed_any(k, true, *ev).is_some())
                .count();
            passes += 1;
            scanned += p.scanned;
            now += 1;
            if let ReclaimNext::Pause(d) = c.pace.after(
                now,
                ReclaimPass {
                    cached,
                    wanted,
                    went,
                    waiting: 0,
                    turned: p.turned,
                },
            ) {
                now += d;
            }
        }
        (passes, scanned)
    }

    #[test]
    fn reclaim_that_cannot_reach_its_target_pauses() {
        // 60,000 inodes cached, room for 45,000: it never gets there.
        let mut c = mostly_ranges(60_000, 1_000);
        let (passes, scanned) = run_reclaim(&mut c, 45_000, 600_000);
        assert_eq!(c.cached(), 60_000, "all that can go went");
        // Ten minutes: about 1, 2, 4 .. 64 s apart, not one after another.
        assert!(scanned < 20 * 75_000, "looked at {scanned}");
        assert!(passes < 1_000, "{passes} passes");

        // Inodes evicted meanwhile give theirs up during a pause too.
        let first = crate::fs::geo::sysino::FIRST_USER;
        let now = c.pace.until_ms - 1;
        assert_eq!(c.pace.scan(now), 0);
        for i in 0..500 {
            c.note_evicted_inode(first + i, false);
        }
        let mut went = 0;
        loop {
            let p = c.pick_reclaim(RECLAIM_BATCH, c.pace.scan(now), true, 4);
            assert_eq!(p.scanned, 0);
            let n = p
                .keys
                .iter()
                .filter(|(k, _)| c.shed_any(k, true, true).is_some())
                .count();
            went += n;
            let pass = ReclaimPass {
                cached: c.cached(),
                wanted: RECLAIM_BATCH,
                went: n,
                ..Default::default()
            };
            if c.pace.after(now, pass) != ReclaimNext::Again {
                break;
            }
        }
        assert_eq!(went, 500);
    }

    #[test]
    fn reclaim_reaches_a_target_it_can_reach_without_a_pause() {
        let first = crate::fs::geo::sysino::FIRST_USER;
        let mut c = TokClient::new();
        for i in 0..60_000 {
            c.granted(TokenKey::InodeObj { ino: first + i }, Mode::Ro, i + 1);
        }
        let (passes, _) = run_reclaim(&mut c, 45_000, 1_000);
        assert_eq!(c.cached(), 45_000);
        assert!(passes < 200, "{passes} passes");
    }

    #[test]
    fn reclaim_pace_commits_once_a_turn_and_backs_off() {
        let mut p = ReclaimPace::default();
        let pass = |went, waiting, turned| ReclaimPass {
            cached: 6_400,
            wanted: RECLAIM_BATCH,
            went,
            waiting,
            turned,
        };
        // Changes in the way: committed only once the turn is through, and
        // not again if that freed nothing either.
        assert_eq!(p.after(1, pass(0, 5, false)), ReclaimNext::Again);
        assert_eq!(p.after(2, pass(0, 0, true)), ReclaimNext::Commit);
        assert_eq!(p.after(3, pass(0, 5, true)), ReclaimNext::Pause(1_000));
        assert_eq!(p.scan(1_002), 0);
        assert_eq!(p.after(1_002, pass(0, 0, false)), ReclaimNext::Pause(1));
        assert_eq!(p.scan(1_003), RECLAIM_SCAN);
        // Futile turns: twice as long each time, up to the maximum.
        let mut now = 1_003;
        for want in [2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 64_000] {
            assert_eq!(p.after(now, pass(99, 0, true)), ReclaimNext::Pause(want));
            now += want;
        }
        // A turn that frees 1/64 goes on and starts over.
        assert_eq!(p.after(now, pass(50, 0, false)), ReclaimNext::Again);
        assert_eq!(p.after(now, pass(50, 0, true)), ReclaimNext::Again);
        assert_eq!(p.after(now, pass(0, 0, true)), ReclaimNext::Pause(1_000));
        // The cap changed: no pause.
        p.reset();
        assert_eq!(p.scan(now), RECLAIM_SCAN);
    }

    #[test]
    fn meta_revoke_sm_covers_all_orchestration_paths() {
        // 1. Barrier key with missed marks: DrainMissed -> BeginRevoke -> CommitUnlocked -> SyncAndCheckpoint -> WaitReads -> EndRevoke -> Finish.
        let mut sm = MetaRevokeSm::new(true, false, false, false, Mode::Nl);
        let mut inp = MetaRevokeInput {
            has_missed: true,
            ..Default::default()
        };
        assert_eq!(sm.next(inp), MetaRevokeStep::DrainMissed);
        assert_eq!(sm.next(inp), MetaRevokeStep::BeginRevoke);
        inp.held = Mode::Ro;
        assert_eq!(sm.next(inp), MetaRevokeStep::CommitUnlocked);
        assert_eq!(sm.next(inp), MetaRevokeStep::SyncAndCheckpoint);
        assert_eq!(sm.next(inp), MetaRevokeStep::WaitReads);
        assert_eq!(sm.next(inp), MetaRevokeStep::EndRevoke);
        assert_eq!(
            sm.next(inp),
            MetaRevokeStep::Finish {
                keep: Mode::Nl,
                bump_meta_gen: true,
                bump_rec_gen: false,
                bump_obj_gen: false,
                forget_dir: false,
                forget_acls: false,
            }
        );

        // 2. XW InodeObj key with in-flight commit that cleans it -> fast skip of commit,
        //    then WaitReads -> EndRevoke fails -> RetryForceSyncAndEnd -> Finish with forget_dir/acls.
        let mut sm = MetaRevokeSm::new(false, false, false, true, Mode::Nl);
        let mut inp = MetaRevokeInput::default();
        assert_eq!(sm.next(inp), MetaRevokeStep::BeginRevoke);
        inp.held = Mode::Xw;
        inp.needs_commit = true;
        inp.committing_other = true;
        assert_eq!(sm.next(inp), MetaRevokeStep::WaitInflightCommit);
        inp.committing_other = false;
        inp.needs_commit = false; // in-flight commit already cleaned it!
        assert_eq!(sm.next(inp), MetaRevokeStep::WaitReads);
        assert_eq!(sm.next(inp), MetaRevokeStep::EndRevoke);
        inp.last_err = -16; // EBUSY -> triggers forced sync+checkpoint retry
        assert_eq!(sm.next(inp), MetaRevokeStep::RetryForceSyncAndEnd);
        inp.last_err = 0;
        assert_eq!(
            sm.next(inp),
            MetaRevokeStep::Finish {
                keep: Mode::Nl,
                bump_meta_gen: false,
                bump_rec_gen: false,
                bump_obj_gen: true,
                forget_dir: true,
                forget_acls: true,
            }
        );

        // 3. XW AllocRegion downgrade to RO: CheckpointKey fails to settle -> CommitUnlocked ->
        //    CheckpointKey succeeds -> ReportAlloc -> EndRevoke (no WaitReads because keep == Ro) -> Finish.
        let mut sm = MetaRevokeSm::new(false, true, false, false, Mode::Ro);
        let mut inp = MetaRevokeInput::default();
        assert_eq!(sm.next(inp), MetaRevokeStep::BeginRevoke);
        inp.held = Mode::Xw;
        inp.needs_commit = true;
        inp.alloc_dirty = true;
        assert_eq!(sm.next(inp), MetaRevokeStep::CheckpointKey);
        inp.checkpoint_done = false;
        assert_eq!(sm.next(inp), MetaRevokeStep::CommitUnlocked);
        assert_eq!(sm.next(inp), MetaRevokeStep::CheckpointKey);
        inp.checkpoint_done = true;
        assert_eq!(sm.next(inp), MetaRevokeStep::ReportAlloc);
        assert_eq!(sm.next(inp), MetaRevokeStep::EndRevoke);
        assert_eq!(
            sm.next(inp),
            MetaRevokeStep::Finish {
                keep: Mode::Ro,
                bump_meta_gen: false,
                bump_rec_gen: false,
                bump_obj_gen: false,
                forget_dir: false,
                forget_acls: false,
            }
        );
    }
}
