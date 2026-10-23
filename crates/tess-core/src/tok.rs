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
use tess_proto::types::{Epochs, Mode, NodeId, Range64, TessErr, TokenKey};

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

// ---- server -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holder {
    node: NodeId,
    mode: Mode,
    /// Grant sequence number this holder got.
    seq: u64,
}

#[derive(Debug, Default)]
struct KeyState {
    holders: Vec<Holder>,
    /// A node whose exclusive request was answered `Busy` and is revoking
    /// the holders: requests of other nodes are turned away meanwhile
    /// (`Recovering`: retry shortly), or readers that just gave the key
    /// up took it straight back before the writer's retry and it went
    /// round again (creates on three nodes passed the inode file's object
    /// token around thousands of times). Bounded by `budget` denials, so
    /// a writer that never comes back does not keep others out.
    waiter: Option<Waiter>,
}

#[derive(Debug, Clone, Copy)]
struct Waiter {
    node: NodeId,
    budget: u32,
}

/// `TokRevokeReply::seq` of a holder that has nothing of the key and no
/// request for any token in flight: grants made before the revoke round
/// that it never got (their request timed out) can be forgotten.
pub const NOTHING_HELD: u64 = u64::MAX;

/// Requests of others a [`Waiter`] turns away at most.
const WAITER_BUDGET: u32 = 64;

/// Token server state for every file system it serves (one partition per
/// file system).
#[derive(Debug, Default)]
pub struct TokServer {
    fss: BTreeMap<[u8; 16], BTreeMap<TokenKey, KeyState>>,
    /// Last grant seq per file system: one counter for all keys, so a
    /// key's seqs keep growing when its state is dropped (no holders
    /// left) and made again; clients rely on that ([`TokClient::granted`]).
    seqs: BTreeMap<[u8; 16], u64>,
    /// Failed nodes per file system whose journal is being recovered:
    /// their tokens stay, and conflicting requests are denied with
    /// `Recovering` until [`TokServer::recovered`] (§15.1 step 1).
    recovering: BTreeMap<[u8; 16], alloc::collections::BTreeSet<NodeId>>,
    /// File systems whose table is being rebuilt after this node took the
    /// token server role (§15.2): members that still have to report, and
    /// failed nodes whose tokens are unknown. Every request is denied
    /// with `Recovering` until both are empty.
    rebuilding: BTreeMap<[u8; 16], Rebuild>,
}

/// State of a token table rebuild (§15.2).
#[derive(Debug, Default, Clone)]
pub struct Rebuild {
    /// Members that have not reported yet.
    pub pending: alloc::collections::BTreeSet<NodeId>,
    /// Failed nodes whose tokens nobody can report: the whole file system
    /// waits until their journals are replayed.
    pub blind: alloc::collections::BTreeSet<NodeId>,
}

impl TokServer {
    /// Start serving `fs` with a table rebuilt from the reports of
    /// `members` (§15.2). Drops any state from an earlier term.
    pub fn begin_rebuild(&mut self, fs: [u8; 16], members: impl IntoIterator<Item = NodeId>) {
        self.fss.remove(&fs);
        self.recovering.remove(&fs);
        self.rebuilding.insert(
            fs,
            Rebuild {
                // Inserted one by one: `collect` into a set sorts with a
                // stack frame too large for the kernel.
                pending: {
                    let mut p = alloc::collections::BTreeSet::new();
                    for m in members {
                        p.insert(m);
                    }
                    p
                },
                blind: alloc::collections::BTreeSet::new(),
            },
        );
    }

    /// Stop serving `fs` (the role moved elsewhere).
    pub fn forget_fs(&mut self, fs: &[u8; 16]) {
        self.fss.remove(fs);
        self.recovering.remove(fs);
        self.rebuilding.remove(fs);
    }

    pub fn rebuild(&self, fs: &[u8; 16]) -> Option<&Rebuild> {
        self.rebuilding.get(fs)
    }

    /// Install the tokens `node` reports holding in `fs` (its last page).
    pub fn report(&mut self, fs: [u8; 16], node: NodeId, tokens: &[tess_proto::msg::HeldToken]) {
        if !self.report_part(fs, node, tokens) {
            return;
        }
        if let Some(rb) = self.rebuilding.get_mut(&fs) {
            rb.pending.remove(&node);
        }
        self.finish_rebuild(fs);
    }

    /// Install a page of `node`'s report (more follow). Returns whether
    /// its report was awaited.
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
        let keys = self.fss.entry(fs).or_default();
        let last = self.seqs.entry(fs).or_default();
        for t in tokens.iter().filter(|t| supported(t.mode)) {
            let st = keys.entry(t.key).or_default();
            *last = (*last).max(t.seq);
            st.holders.retain(|h| h.node != node);
            st.holders.push(Holder {
                node,
                mode: t.mode,
                seq: t.seq,
            });
        }
        true
    }

    /// A member that had to report failed: its tokens are unknown until
    /// its journal is replayed. Returns whether it was pending.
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

    fn finish_rebuild(&mut self, fs: [u8; 16]) {
        if self
            .rebuilding
            .get(&fs)
            .is_some_and(|r| r.pending.is_empty() && r.blind.is_empty())
        {
            self.rebuilding.remove(&fs);
        }
    }

    /// Whether any file system is waiting for reports.
    pub fn reports_pending(&self) -> Vec<([u8; 16], Vec<NodeId>)> {
        self.rebuilding
            .iter()
            .filter(|(_, r)| !r.pending.is_empty())
            .map(|(f, r)| (*f, r.pending.iter().copied().collect()))
            .collect()
    }

    /// Tokens `node` holds in `fs` according to this table (tests).
    pub fn held_by(&self, fs: &[u8; 16], node: NodeId) -> Vec<(TokenKey, Mode)> {
        self.fss
            .get(fs)
            .map(|keys| {
                keys.iter()
                    .filter_map(|(k, st)| {
                        st.holders
                            .iter()
                            .find(|h| h.node == node)
                            .map(|h| (*k, h.mode))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Handle `TokAcquire` from `from` (§9.3).
    pub fn acquire(&mut self, fs: [u8; 16], from: NodeId, a: &TokAcquire) -> TokGrant {
        if self.rebuilding.contains_key(&fs) {
            return TokGrant {
                req_id: a.req_id,
                results: a
                    .keys
                    .iter()
                    .map(|r| TokResult::Denied {
                        key: r.key,
                        err: tess_proto::msg::TokErr::Recovering,
                    })
                    .collect(),
            };
        }
        // A holder being recovered keeps its entries until its journal is
        // replayed, whatever its revoke replies say (a withdrawn mount
        // has forgotten its tokens, §15.5).
        let rec = self.recovering.get(&fs).cloned().unwrap_or_default();
        let keys = self.fss.entry(fs).or_default();
        let mut results = Vec::new();
        for (idx, r) in a.keys.iter().enumerate() {
            let st = keys.entry(r.key).or_default();
            // Apply the holders' revoke replies collected by the requester.
            // A reply counts if it names the grant the holder has, or if
            // that grant was made before the revoke round (its ticket is
            // the last seq then): a holder answering at a ticket refuses
            // every grant of the key up to it that has not reached it yet
            // (a request that timed out, a reply still on its way), so
            // what it answers is all it will ever hold of them. (Matching
            // the seq alone left a holder whose upgrade timed out with a
            // grant it never had, and every request for the key was
            // answered Busy for good, wi12.)
            for rep in a.revoke_replies.iter().filter(|x| x.key == r.key) {
                if let Some(i) = st.holders.iter().position(|h| {
                    h.node != from
                        && !rec.contains(&h.node)
                        && (h.seq == rep.seq || h.seq <= rep.ticket)
                }) {
                    if rep.kept_mode == Mode::Nl {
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
                results.push(TokResult::Denied {
                    key: r.key,
                    err: tess_proto::msg::TokErr::NoMem,
                });
                continue;
            }
            let conflicting: Vec<NodeId> = st
                .holders
                .iter()
                .filter(|h| h.node != from && !compatible(h.mode, r.mode))
                .map(|h| h.node)
                .collect();
            let rec = self.recovering.get(&fs);
            let held_by_failed = |n: &NodeId| rec.is_some_and(|s| s.contains(n));
            // The failed node's new instance waits as well until its
            // journal is replayed.
            if conflicting.iter().any(held_by_failed) || held_by_failed(&from) {
                results.push(TokResult::Denied {
                    key: r.key,
                    err: tess_proto::msg::TokErr::Recovering,
                });
                continue;
            }
            // A writer is revoking this key: others wait their turn (a
            // holder asking again for what it holds is not taking a turn).
            let holds = st
                .holders
                .iter()
                .any(|h| h.node == from && covers(h.mode, r.mode));
            if let Some(w) = st.waiter.as_mut()
                && w.node != from
                && !holds
            {
                if w.budget > 0 {
                    w.budget -= 1;
                    results.push(TokResult::Denied {
                        key: r.key,
                        err: tess_proto::msg::TokErr::Recovering,
                    });
                    continue;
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
                let mode = match st.holders.iter().find(|h| h.node == from) {
                    Some(h) if covers(h.mode, r.mode) => h.mode,
                    _ => r.mode,
                };
                st.holders.retain(|h| h.node != from);
                st.holders.push(Holder {
                    node: from,
                    mode,
                    seq,
                });
                results.push(TokResult::Granted {
                    key: r.key,
                    mode,
                    range: Range64::FULL,
                    seq,
                    data: None,
                });
            } else {
                // The ticket of a revoke round is the last seq granted:
                // grants after it are not covered by its replies.
                let ticket = self.seqs.get(&fs).copied().unwrap_or(0);
                // The main key of an exclusive request (extras, after it,
                // never wait: they are not revoked for).
                // Not for locks their users hold (flock, open): a holder
                // keeps those, and others' non-blocking tries must not wait.
                if idx == 0
                    && r.mode == Mode::Xw
                    && st.waiter.is_none()
                    && !r.key.is_held_by_users()
                {
                    st.waiter = Some(Waiter {
                        node: from,
                        budget: WAITER_BUDGET,
                    });
                }
                results.push(TokResult::Busy {
                    key: r.key,
                    holders: conflicting,
                    revoke_ticket: ticket,
                });
            }
        }
        TokGrant {
            req_id: a.req_id,
            results,
        }
    }

    /// Handle `TokRelinquish`: `from` gives up the listed tokens.
    pub fn relinquish(&mut self, fs: [u8; 16], from: NodeId, r: &TokRelinquish) {
        let Some(keys) = self.fss.get_mut(&fs) else {
            return;
        };
        for (k, m, _) in &r.keys {
            if let Some(st) = keys.get_mut(k) {
                if *m == Mode::Nl {
                    st.holders.retain(|h| h.node != from);
                } else if let Some(h) = st.holders.iter_mut().find(|h| h.node == from) {
                    h.mode = *m;
                }
                if st.waiter.is_some_and(|w| w.node == from) {
                    st.waiter = None;
                }
                if st.holders.is_empty() && st.waiter.is_none() {
                    keys.remove(k);
                }
            }
        }
    }

    /// `node` failed: hold its tokens until its journal of every file
    /// system it holds tokens of is recovered. Returns those file systems.
    pub fn begin_recovery(&mut self, node: NodeId) -> Vec<[u8; 16]> {
        let mut out = Vec::new();
        for (fs, keys) in &self.fss {
            let already = self.recovering.get(fs).is_some_and(|s| s.contains(&node));
            if !already
                && keys
                    .values()
                    .any(|st| st.holders.iter().any(|h| h.node == node))
            {
                out.push(*fs);
            }
        }
        for fs in &out {
            self.recovering.entry(*fs).or_default().insert(node);
        }
        out
    }

    /// `node` withdrew its mount of `fs` after an I/O error (§15.5): like
    /// [`TokServer::begin_recovery`] for that file system only. False if
    /// it holds nothing there (its journal is checkpointed: tokens are
    /// given up only after a checkpoint) or is being recovered already.
    pub fn withdraw(&mut self, fs: [u8; 16], node: NodeId) -> bool {
        let holds = self.fss.get(&fs).is_some_and(|keys| {
            keys.values()
                .any(|st| st.holders.iter().any(|h| h.node == node))
        });
        if !holds || self.is_recovering(&fs, node) {
            return false;
        }
        self.recovering.entry(fs).or_default().insert(node);
        true
    }

    /// State of every file system served here (status).
    pub fn status(&self) -> Vec<tess_proto::ctl::TsStatus> {
        // One by one (collecting into a set sorts on the stack: kernel
        // frame limit).
        let mut fss = alloc::collections::BTreeSet::new();
        for k in self
            .fss
            .keys()
            .chain(self.rebuilding.keys())
            .chain(self.recovering.keys())
        {
            fss.insert(*k);
        }
        let mut out = Vec::new();
        for fs in fss {
            let rb = self.rebuilding.get(&fs);
            let mut st = tess_proto::ctl::TsStatus {
                fs_id: fs,
                rebuilding: rb.is_some(),
                pending: Vec::new(),
                blind: Vec::new(),
                recovering: Vec::new(),
            };
            if let Some(r) = rb {
                for n in &r.pending {
                    st.pending.push(*n);
                }
                for n in &r.blind {
                    st.blind.push(*n);
                }
            }
            if let Some(s) = self.recovering.get(&fs) {
                for n in s {
                    st.recovering.push(*n);
                }
            }
            out.push(st);
        }
        out
    }

    pub fn is_recovering(&self, fs: &[u8; 16], node: NodeId) -> bool {
        self.recovering.get(fs).is_some_and(|s| s.contains(&node))
    }

    /// The journal of `node` in `fs` was replayed: forget its tokens there.
    pub fn recovered(&mut self, fs: [u8; 16], node: NodeId) {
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
    }

    /// Holders of `key` (for status and tests).
    pub fn holders(&self, fs: &[u8; 16], key: &TokenKey) -> Vec<(NodeId, Mode)> {
        self.fss
            .get(fs)
            .and_then(|k| k.get(key))
            .map(|st| st.holders.iter().map(|h| (h.node, h.mode)).collect())
            .unwrap_or_default()
    }
}

// ---- client -------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Held {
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
    /// Revoked to a lower mode once (contended).
    revoked: bool,
}

/// How long a contended token is kept after it is granted (ms): a batch
/// of operations per handoff. The kernel forces a revoke after 100 ms.
pub const HOLD_MS: u64 = 50;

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

/// One file system's token cache on a node.
#[derive(Debug, Default)]
pub struct TokClient {
    toks: BTreeMap<TokenKey, Held>,
    /// Keys whose `fresh` is set, so [`TokClient::used`] need not walk
    /// every cached token (a node can hold hundreds of thousands).
    fresh: alloc::collections::BTreeSet<TokenKey>,
    /// Grants given up (revoked to `Nl` and forgotten): their seq, the
    /// newest last. A grant reply is installed after the mount lock is
    /// taken again, so it can come after a revoke of a newer grant of
    /// the same key (two operations asked at once); installing it then
    /// made this node believe it held a token the server no longer
    /// counted, and it went on with cached blocks others changed (lost
    /// updates). Only the last [`GIVEN_UP_KEEP`] are kept: the window is
    /// a thread's wakeup.
    given_up: BTreeMap<TokenKey, u64>,
    given_up_order: alloc::collections::VecDeque<TokenKey>,
    /// The report being sent in pages ([`TokClient::report_page`]).
    report_snap: Vec<tess_proto::msg::HeldToken>,
}

/// Given-up grants remembered by [`TokClient`].
const GIVEN_UP_KEEP: usize = 16384;

/// Tokens per report page (about 50 bytes each; a message body is at most
/// 1 MiB).
pub const REPORT_PAGE: usize = 8192;

impl TokClient {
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

    /// Mark the token used (clears the post-grant grace).
    pub fn touch(&mut self, key: &TokenKey) {
        if let Some(h) = self.toks.get_mut(key) {
            h.fresh = false;
            self.fresh.remove(key);
        }
    }

    pub fn pin(&mut self, key: &TokenKey, mode: Mode) -> Pin {
        match self.toks.get_mut(key) {
            Some(h) if h.revoking => Pin::Revoking,
            Some(h) if covers(h.mode, mode) => {
                h.pins += 1;
                if mode == Mode::Xw {
                    h.xpins += 1;
                }
                if h.fresh {
                    h.fresh = false;
                    self.fresh.remove(key);
                }
                Pin::Pinned
            }
            _ => Pin::Acquire,
        }
    }

    pub fn unpin(&mut self, key: &TokenKey) {
        if let Some(h) = self.toks.get_mut(key) {
            h.pins = h.pins.saturating_sub(1);
        }
    }

    /// Release a pin taken in `mode`.
    pub fn unpin_mode(&mut self, key: &TokenKey, mode: Mode) {
        if let Some(h) = self.toks.get_mut(key) {
            h.pins = h.pins.saturating_sub(1);
            if mode == Mode::Xw {
                h.xpins = h.xpins.saturating_sub(1);
            }
        }
    }

    /// Pins of `key` that need `Xw`.
    pub fn xpins(&self, key: &TokenKey) -> u32 {
        self.toks.get(key).map_or(0, |h| h.xpins)
    }

    /// Lower the held mode of a pinned token whose holder answers a
    /// revoke keeping `mode` (the reply tells the server).
    pub fn lower(&mut self, key: &TokenKey, mode: Mode) {
        if let Some(h) = self.toks.get_mut(key)
            && !covers(mode, h.mode)
        {
            h.mode = mode;
        }
    }

    /// Grant sequence of the held mode of `key` (0 if not held).
    pub fn seq(&self, key: &TokenKey) -> u64 {
        self.toks.get(key).map_or(0, |h| h.seq)
    }

    /// Tokens cached (held in a mode other than `Nl`).
    pub fn cached(&self) -> usize {
        self.toks.values().filter(|h| h.mode != Mode::Nl).count()
    }

    pub fn pins(&self, key: &TokenKey) -> u32 {
        self.toks.get(key).map_or(0, |h| h.pins)
    }

    /// A grant arrived. Grants never lower a held mode.
    pub fn granted(&mut self, key: TokenKey, mode: Mode, seq: u64) {
        self.granted_at(key, mode, seq, 0);
    }

    /// [`TokClient::granted`] at `now_ms` (non-zero): a token this node had
    /// to give up before (or lower) is kept [`HOLD_MS`] before a revoke.
    pub fn granted_at(&mut self, key: TokenKey, mode: Mode, seq: u64, now_ms: u64) {
        let contended = held_on_contention(&key)
            && (self.given_up.contains_key(&key) || self.toks.get(&key).is_some_and(|h| h.revoked));
        if let Some(g) = self.given_up.get(&key).copied() {
            if seq <= g {
                // A reply older than a grant already given up.
                return;
            }
            self.given_up.remove(&key);
        }
        let e = self.toks.entry(key).or_insert(Held {
            mode: Mode::Nl,
            seq: 0,
            pins: 0,
            xpins: 0,
            revoking: false,
            fresh: false,
            hold_until_ms: 0,
            revoked: false,
        });
        if seq >= e.seq {
            e.mode = mode;
            e.seq = seq;
            e.fresh = true;
            self.fresh.insert(key);
            if contended && now_ms != 0 {
                e.hold_until_ms = now_ms + HOLD_MS;
            }
        }
    }

    /// A token granted unasked, along with another (prefetch): installed
    /// like [`TokClient::granted`] but without the post-grant grace (no
    /// operation of this node is waiting for it).
    pub fn granted_extra(&mut self, key: TokenKey, mode: Mode, seq: u64) {
        self.granted(key, mode, seq);
        self.fresh.remove(&key);
        if let Some(h) = self.toks.get_mut(&key) {
            h.fresh = false;
        }
    }

    /// An operation that waited for tokens has used them: end the
    /// post-grant grace of every token `f` selects.
    pub fn used(&mut self, f: impl Fn(&TokenKey) -> bool) {
        // A plain loop: `BTreeSet::retain` with a closure monomorphizes
        // into symbols too long for objtool.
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
            }
        }
    }

    /// Start handling a revoke of `key`. `force` skips the post-grant grace.
    pub fn begin_revoke(&mut self, key: &TokenKey, force: bool) -> Revoke {
        self.begin_revoke_at(key, force, 0)
    }

    /// [`TokClient::begin_revoke`] at `now_ms`: waits while a contended
    /// token is held (unless `force`).
    pub fn begin_revoke_at(&mut self, key: &TokenKey, force: bool, now_ms: u64) -> Revoke {
        match self.toks.get_mut(key) {
            None => Revoke::Proceed { held: Mode::Nl },
            Some(h)
                if h.pins > 0
                    || (!force && (h.fresh || (now_ms != 0 && h.hold_until_ms > now_ms))) =>
            {
                Revoke::Wait
            }
            Some(h) => {
                h.revoking = true;
                Revoke::Proceed { held: h.mode }
            }
        }
    }

    fn give_up(&mut self, key: TokenKey, seq: u64) {
        if self.given_up.insert(key, seq).is_none() {
            self.given_up_order.push_back(key);
        }
        while self.given_up_order.len() > GIVEN_UP_KEEP {
            if let Some(k) = self.given_up_order.pop_front() {
                self.given_up.remove(&k);
            }
        }
    }

    /// Tokens that hold up a revoke now (pinned, being revoked, fresh, or
    /// in a hold window), for diagnosis: `(key, mode, pins, xpins,
    /// revoking, fresh, hold_until_ms)`, at most `max`.
    pub fn busy(&self, max: usize) -> Vec<(TokenKey, Mode, u32, u32, bool, bool, u64)> {
        self.toks
            .iter()
            .filter(|(_, h)| h.pins > 0 || h.revoking || h.fresh)
            .take(max)
            .map(|(k, h)| {
                (
                    *k,
                    h.mode,
                    h.pins,
                    h.xpins,
                    h.revoking,
                    h.fresh,
                    h.hold_until_ms,
                )
            })
            .collect()
    }

    /// A new token server rebuilds its table from this node's report:
    /// its seqs are not comparable with the old server's.
    pub fn new_server(&mut self) {
        self.given_up.clear();
        self.given_up_order.clear();
    }

    /// Finish a revoke keeping `kept`; returns the reply for the server.
    /// `idle`: this node has no token request in flight (a key not held
    /// is answered [`NOTHING_HELD`]).
    pub fn end_revoke_idle(
        &mut self,
        ticket: u64,
        key: TokenKey,
        kept: Mode,
        idle: bool,
    ) -> TokRevokeReply {
        let mut r = self.end_revoke(ticket, key, kept);
        if idle && r.seq == 0 && kept == Mode::Nl {
            r.seq = NOTHING_HELD;
        }
        self.answered(key, ticket);
        r
    }

    /// A revoke of `key` at `ticket` was answered with what this node
    /// holds: the server takes that answer for every grant of the key up
    /// to the ticket, so one of them still on its way here (its request
    /// timed out, or the reply is late) must never be installed (two
    /// nodes would hold the key, wi9; or the server would wait for a
    /// grant the node never had, wi12).
    pub fn answered(&mut self, key: TokenKey, ticket: u64) {
        if ticket == 0 || ticket == NOTHING_HELD {
            return;
        }
        let g = self.given_up.get(&key).copied().unwrap_or(0);
        if ticket > g {
            self.give_up(key, ticket);
        }
    }

    /// Finish a revoke keeping `kept`; returns the reply for the server.
    pub fn end_revoke(&mut self, ticket: u64, key: TokenKey, kept: Mode) -> TokRevokeReply {
        let seq = match self.toks.get_mut(&key) {
            Some(h) => {
                h.revoking = false;
                if !covers(kept, h.mode) {
                    h.mode = kept;
                    h.revoked = true;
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

    /// Everything held, for `TokRelinquish` at unmount. Clears the cache.
    /// Everything held, for a new token server's `TokReport` (§15.2).
    /// A page of the report to a new token server (§15.2): tokens
    /// `cursor..` of a snapshot taken at cursor 0 (a page is one message;
    /// a node can hold more tokens than one carries). The cursor of the
    /// next page, if any.
    pub fn report_page(&mut self, cursor: u64) -> (Vec<tess_proto::msg::HeldToken>, Option<u64>) {
        if cursor == 0 {
            self.new_server();
            self.report_snap = self.report();
        }
        let from = (cursor as usize).min(self.report_snap.len());
        let to = (from + REPORT_PAGE).min(self.report_snap.len());
        let page = self.report_snap.get(from..to).unwrap_or_default().to_vec();
        if to < self.report_snap.len() {
            (page, Some(to as u64))
        } else {
            self.report_snap = Vec::new();
            (page, None)
        }
    }

    pub fn report(&self) -> Vec<tess_proto::msg::HeldToken> {
        self.toks
            .iter()
            .filter(|(_, h)| h.mode != Mode::Nl)
            .map(|(k, h)| tess_proto::msg::HeldToken {
                key: *k,
                mode: h.mode,
                ranges: vec![Range64::FULL],
                seq: h.seq,
            })
            .collect()
    }

    pub fn take_all(&mut self) -> TokRelinquish {
        let keys = core::mem::take(&mut self.toks)
            .into_keys()
            .map(|k| (k, Mode::Nl, Range64::FULL))
            .collect();
        TokRelinquish { keys }
    }
}

// ---- requester-driven acquire (§9.3) ---------------------------------

/// One message to send for an [`Acquire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rpc {
    pub dst: NodeId,
    pub body: Body,
}

/// Next step of an [`Acquire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send these; feed every reply to [`Acquire::reply`] (by index).
    Send(Vec<Rpc>),
    Granted {
        mode: Mode,
        seq: u64,
    },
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
    /// Keys asked for along with `key` in the first request, granted only
    /// if nobody holds them in a conflicting mode (never revoked for):
    /// the tokens the requester will likely need next, in one round trip.
    extras: Vec<(TokenKey, Mode)>,
    /// Extras the server granted: `(key, mode, seq)`. The requester must
    /// install them (the server counts them held), whatever the result
    /// of `key`.
    pub granted_extra: Vec<(TokenKey, Mode, u64)>,
}

impl Acquire {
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
            server,
            local,
            epochs,
            req_id,
            phase: Phase::Acquire,
            rounds: 0,
            ticket: 0,
            replies: Vec::new(),
            collected: Vec::new(),
            extras: Vec::new(),
            granted_extra: Vec::new(),
        }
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
        let mut keys = vec![TokReq {
            key: self.key,
            mode: self.mode,
            required: Range64::FULL,
            desired: Range64::FULL,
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
        let body = Body::TokAcquire(TokAcquire {
            req_id: self.req_id,
            epochs: self.epochs,
            flags: 0,
            keys,
            revoke_replies: replies,
        });
        self.phase = Phase::Acquire;
        self.replies = vec![None];
        Step::Send(vec![Rpc {
            dst: self.server,
            body,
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
            Some(TokResult::Granted { mode, seq, .. }) if covers(mode, self.mode) => {
                Step::Granted { mode, seq }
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
                                range: Range64::FULL,
                                requester: self.local,
                                deadline_ms: REVOKE_DEADLINE_MS,
                            }),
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
        for r in replies.into_iter().flatten() {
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
                }
                // The holder is down: it keeps its tokens until it is
                // declared failed and recovered (§15.1); retry later
                // instead of spinning.
                (TessErr::Shutdown | TessErr::StaleEpoch, _) => unreachable = true,
                (TessErr::Ok, Some(Body::TokRevokeReply(rep))) if rep.key == self.key => {
                    self.collected.push(rep);
                }
                // A failed revoke leaves the holder in the table: the next
                // acquire answers `Busy` again and the round repeats.
                _ => {}
            }
        }
        if unreachable {
            return Step::Failed(TessErr::Shutdown);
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
                Step::Granted { mode, seq } => {
                    clients.entry(node).or_default().granted(META, mode, seq);
                    return mode;
                }
                Step::Failed(e) => panic!("{e:?}"),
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
        // Node 2 gives it up; node 3 (or node 2 again) asks before node 1
        // is back: turned away.
        let rep = TokRevokeReply {
            ticket: 1,
            key: k,
            kept_mode: Mode::Nl,
            kept: Vec::new(),
            seq: s2,
            data: None,
        };
        for n in [3, 2] {
            assert!(matches!(
                ts.acquire(FS, n, &req(n, Mode::Ro, vec![rep.clone()]))
                    .results[0],
                TokResult::Denied {
                    err: tess_proto::msg::TokErr::Recovering,
                    ..
                }
            ));
        }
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
        ts.relinquish(FS, 1, &c.take_all());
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
            .map(|c: &TokClient| c.toks[&META].seq)
            .unwrap_or(0);
        let mut c1 = clients.remove(&1).unwrap_or_default();
        ts.relinquish(FS, 1, &c1.take_all());
        assert!(ts.holders(&FS, &META).is_empty());
        acquire(&mut ts, &mut clients, 2, Mode::Xw);
        let second = clients
            .get(&2)
            .map(|c: &TokClient| c.toks[&META].seq)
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
}
