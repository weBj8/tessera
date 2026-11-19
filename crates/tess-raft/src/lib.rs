//! Raft consensus for the cluster configuration store (§14.1).
//!
//! Sans-I/O like the rest of the core: [`Raft`] never touches disks,
//! sockets or clocks. The embedder (`tesserad`) feeds it messages
//! ([`Raft::step`]), clock ticks ([`Raft::tick`]) and proposals
//! ([`Raft::propose`]), and after each call drains a [`Ready`]:
//!
//! 1. persist `hard_state`, the log changes and an installed snapshot,
//! 2. then send `msgs`,
//! 3. then apply `committed` entries (and an installed snapshot first).
//!
//! Persist before sending is what makes votes and acknowledgements safe
//! across crashes. A leader's or candidate's requests may go out before
//! step 1 ([`Ready::may_send_first`]): the embedder handles a `Ready`
//! completely before it steps the next message, so the replies they draw
//! are counted only once the sender's own writes are durable.
//!
//! A tick that waited while the embedder was writing is fed as
//! [`Raft::tick_late`]: it ages the leader's lease but fires no timeout,
//! or a slow disk turns every election into the next one.
//!
//! Features: pre-vote (a partitioned node rejoining does not disrupt a
//! healthy leader), check-quorum (a leader that cannot reach a majority
//! steps down within one election timeout, so at most one node believes it
//! is the leader with a recent quorum contact: [`Raft::leader_lease`]),
//! single-server voter changes, log compaction with snapshots.

#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use tess_proto::wire::Bytes;
use tess_wire_derive::Wire;

pub type NodeId = u32;

/// Payload of a log entry.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryKind {
    /// Appended by every new leader to commit entries of older terms.
    Noop = 0,
    /// An opaque state machine command.
    Command(Bytes) = 1,
    /// New voter set; takes effect as soon as it is appended.
    Voters(Vec<NodeId>) = 2,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub term: u64,
    pub index: u64,
    pub kind: EntryKind,
}

/// Durable vote state.
#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HardState {
    pub term: u64,
    /// 0 = no vote in `term`.
    pub voted_for: NodeId,
}

/// State machine image covering the log up to `index`.
#[derive(Wire, Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub index: u64,
    pub term: u64,
    pub voters: Vec<NodeId>,
    pub data: Bytes,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Msg {
    /// Vote request; with `pre` a pre-vote that changes no state.
    Vote {
        term: u64,
        last_index: u64,
        last_term: u64,
        pre: bool,
    } = 0,
    VoteResp {
        term: u64,
        granted: bool,
        pre: bool,
    } = 1,
    Append {
        term: u64,
        prev_index: u64,
        prev_term: u64,
        entries: Vec<Entry>,
        commit: u64,
    } = 2,
    /// `index`: the follower's last matching index on success, its last
    /// index (a hint for the leader) on rejection.
    AppendResp {
        term: u64,
        success: bool,
        index: u64,
    } = 3,
    InstallSnapshot {
        term: u64,
        snapshot: Snapshot,
    } = 4,
}

impl Msg {
    pub fn term(&self) -> u64 {
        match self {
            Self::Vote { term, .. }
            | Self::VoteResp { term, .. }
            | Self::Append { term, .. }
            | Self::AppendResp { term, .. }
            | Self::InstallSnapshot { term, .. } => *term,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposeError {
    /// Not the leader; the known leader (0 if none).
    NotLeader(NodeId),
    /// A voter change is still uncommitted, or the change is not a single
    /// addition or removal.
    BadVoterChange,
}

/// Work for the embedder, in order: persist, send, apply.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ready {
    pub hard_state: Option<HardState>,
    /// Drop persisted entries with index ≥ this, then append `entries`.
    pub truncate_from: Option<u64>,
    pub entries: Vec<Entry>,
    /// A snapshot received from the leader: persist it, replace the state
    /// machine with it, and drop the persisted log up to its index.
    pub snapshot: Option<Snapshot>,
    pub msgs: Vec<(NodeId, Msg)>,
    /// Entries to apply, in order.
    pub committed: Vec<Entry>,
}

impl Ready {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `msgs` may go out before the writes are persisted: they are
    /// all requests of a leader or candidate (`Append`, `InstallSnapshot`,
    /// `Vote`), which promise nothing about this node's disk. The replies
    /// they draw are stepped only after this `Ready` was handled, so the
    /// sender's own log and vote are durable before they count.
    pub fn may_send_first(&self) -> bool {
        self.msgs.iter().all(|(_, m)| {
            matches!(
                m,
                Msg::Append { .. } | Msg::InstallSnapshot { .. } | Msg::Vote { .. }
            )
        })
    }
}

/// Timing in ticks.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Election timeout is uniformly random in `[election, 2 × election)`.
    pub election_ticks: u32,
    pub heartbeat_ticks: u32,
    /// Most entries per `Append`.
    pub max_batch: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            election_ticks: 10,
            heartbeat_ticks: 2,
            max_batch: 64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Progress {
    next: u64,
    matched: u64,
    /// Ticks since the peer last answered (check-quorum, lease).
    silent: u32,
}

pub struct Raft {
    id: NodeId,
    cfg: Config,
    hs: HardState,
    role: Role,
    leader: NodeId,
    voters: Vec<NodeId>,
    /// Non-voting members the leader replicates to (derived from the
    /// state machine by the embedder, not part of the log).
    learners: Vec<NodeId>,
    /// Log after the snapshot: `log[i]` has index `snap.index + 1 + i`.
    log: Vec<Entry>,
    snap: Snapshot,
    commit: u64,
    applied: u64,
    elapsed: u32,
    timeout: u32,
    votes: BTreeSet<NodeId>,
    progress: BTreeMap<NodeId, Progress>,
    rng: u64,
    ready: Ready,
    /// Smallest log index changed since the last [`Self::take_ready`].
    dirty_from: Option<u64>,
    /// Commit index the current leader announced last.
    leader_commit: u64,
}

/// Restored durable state.
#[derive(Debug, Clone, Default)]
pub struct Restored {
    pub hard_state: HardState,
    pub snapshot: Snapshot,
    /// Entries after the snapshot, contiguous.
    pub entries: Vec<Entry>,
}

impl Raft {
    /// Start from durable state. A fresh single-node cluster passes a
    /// snapshot at index 0 with `voters = [id]` and its initial state.
    pub fn new(id: NodeId, cfg: Config, st: Restored, seed: u64) -> Self {
        let mut r = Self {
            id,
            cfg,
            hs: st.hard_state,
            role: Role::Follower,
            leader: 0,
            voters: st.snapshot.voters.clone(),
            learners: Vec::new(),
            commit: st.snapshot.index,
            applied: st.snapshot.index,
            log: Vec::new(),
            snap: st.snapshot,
            elapsed: 0,
            timeout: 0,
            votes: BTreeSet::new(),
            progress: BTreeMap::new(),
            rng: seed | 1,
            ready: Ready::default(),
            dirty_from: None,
            leader_commit: 0,
        };
        for e in st.entries {
            if e.index == r.last_index() + 1 {
                if let EntryKind::Voters(v) = &e.kind {
                    r.voters = v.clone();
                }
                r.log.push(e);
            }
        }
        r.reset_timeout();
        r
    }

    pub fn id(&self) -> NodeId {
        self.id
    }
    pub fn role(&self) -> Role {
        self.role
    }
    pub fn term(&self) -> u64 {
        self.hs.term
    }
    /// The current leader as far as this node knows (0 if none).
    pub fn leader(&self) -> NodeId {
        self.leader
    }
    pub fn voters(&self) -> &[NodeId] {
        &self.voters
    }
    /// Replication progress of a follower or learner (leader only).
    pub fn matched(&self, n: NodeId) -> Option<u64> {
        self.progress.get(&n).map(|p| p.matched)
    }
    /// Whether this node may answer reads from its applied state: it is
    /// the leader, has committed an entry of its own term (so it applied
    /// everything committed before it), and heard from a majority within
    /// an election timeout (no newer leader can exist).
    pub fn can_read(&self) -> bool {
        self.role == Role::Leader
            && self.term_at(self.commit) == Some(self.hs.term)
            && self.applied >= self.commit
            && self.quorum_recent(self.cfg.election_ticks)
    }
    /// Whether a voter change is appended but not yet committed.
    pub fn voter_change_pending(&self) -> bool {
        ((self.commit + 1)..=self.last_index())
            .any(|i| matches!(self.entry(i).map(|e| &e.kind), Some(EntryKind::Voters(_))))
    }
    pub fn commit_index(&self) -> u64 {
        self.commit
    }
    /// Whether this node applied everything the leader reported committed
    /// (a follower that is current; always true on the leader).
    pub fn caught_up(&self) -> bool {
        match self.role {
            Role::Leader => self.applied >= self.commit,
            _ => self.leader != 0 && self.applied >= self.leader_commit,
        }
    }
    pub fn applied_index(&self) -> u64 {
        self.applied
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snap
    }
    pub fn last_index(&self) -> u64 {
        self.log.last().map_or(self.snap.index, |e| e.index)
    }
    fn last_term(&self) -> u64 {
        self.log.last().map_or(self.snap.term, |e| e.term)
    }

    /// Term of the entry at `i`, if known.
    fn term_at(&self, i: u64) -> Option<u64> {
        if i == self.snap.index {
            return Some(self.snap.term);
        }
        if i < self.snap.index {
            return None;
        }
        self.entry(i).map(|e| e.term)
    }

    fn entry(&self, i: u64) -> Option<&Entry> {
        let off = i.checked_sub(self.snap.index + 1)?;
        self.log.get(usize::try_from(off).ok()?)
    }

    fn is_voter(&self, n: NodeId) -> bool {
        self.voters.contains(&n)
    }

    fn quorum(&self) -> usize {
        self.voters.len() / 2 + 1
    }

    fn next_rand(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn reset_timeout(&mut self) {
        let e = u64::from(self.cfg.election_ticks.max(1));
        self.timeout = (e + self.next_rand() % e) as u32;
        self.elapsed = 0;
    }

    fn send(&mut self, to: NodeId, m: Msg) {
        self.ready.msgs.push((to, m));
    }

    fn set_hs(&mut self, term: u64, voted_for: NodeId) {
        let hs = HardState { term, voted_for };
        if hs != self.hs {
            self.hs = hs;
            self.ready.hard_state = Some(hs);
        }
    }

    fn become_follower(&mut self, term: u64, leader: NodeId) {
        if term > self.hs.term {
            self.set_hs(term, 0);
        }
        self.role = Role::Follower;
        if leader != self.leader {
            self.leader_commit = 0;
        }
        self.leader = leader;
        self.votes.clear();
        self.progress.clear();
        self.reset_timeout();
    }

    /// Advance the clock by one tick.
    pub fn tick(&mut self) {
        self.elapsed = self.elapsed.saturating_add(1);
        if self.role == Role::Leader {
            for p in self.progress.values_mut() {
                p.silent = p.silent.saturating_add(1);
            }
            // Check quorum: step down when a majority stayed silent for a
            // whole election timeout.
            if self.elapsed >= self.cfg.election_ticks
                && !self.quorum_recent(self.cfg.election_ticks)
            {
                let t = self.hs.term;
                self.become_follower(t, 0);
                return;
            }
            if self.elapsed.is_multiple_of(self.cfg.heartbeat_ticks.max(1)) {
                self.broadcast_append();
            }
            if self.elapsed >= self.cfg.election_ticks {
                self.elapsed = 0;
            }
            return;
        }
        if self.elapsed >= self.timeout && self.is_voter(self.id) {
            self.campaign(true);
        }
    }

    /// Advance the clock by one tick that passed while the embedder could
    /// not listen (the tick waited behind a slow write). It ages the
    /// leader's contact with its followers, so [`Self::leader_lease`] and
    /// [`Self::can_read`] stay bounded in real time, but fires no timeout:
    /// no node gives up an election, or a leader its term, over replies it
    /// has not read yet.
    pub fn tick_late(&mut self) {
        if self.role == Role::Leader {
            for p in self.progress.values_mut() {
                p.silent = p.silent.saturating_add(1);
            }
        }
    }

    /// Whether a majority (self included) answered within `ticks`.
    fn quorum_recent(&self, ticks: u32) -> bool {
        let n = 1 + self
            .progress
            .iter()
            .filter(|(id, p)| self.voters.contains(id) && p.silent < ticks)
            .count();
        n >= self.quorum()
    }

    /// True while this node is leader and a majority answered within the
    /// last `ticks` ticks: no other leader can have been elected in that
    /// window (§14.4 lease grants come only from such a leader).
    pub fn leader_lease(&self, ticks: u32) -> bool {
        self.role == Role::Leader && self.quorum_recent(ticks.min(self.cfg.election_ticks))
    }

    /// Start an election immediately (e.g. leadership transfer, tests).
    pub fn campaign(&mut self, pre: bool) {
        if !self.is_voter(self.id) {
            return;
        }
        self.reset_timeout();
        self.votes.clear();
        self.votes.insert(self.id);
        self.leader = 0;
        let term = if pre {
            self.role = Role::PreCandidate;
            self.hs.term + 1
        } else {
            self.role = Role::Candidate;
            let t = self.hs.term + 1;
            let me = self.id;
            self.set_hs(t, me);
            t
        };
        if self.votes.len() >= self.quorum() {
            self.won(pre);
            return;
        }
        let (li, lt) = (self.last_index(), self.last_term());
        for v in self.voters.clone() {
            if v != self.id {
                self.send(
                    v,
                    Msg::Vote {
                        term,
                        last_index: li,
                        last_term: lt,
                        pre,
                    },
                );
            }
        }
    }

    fn won(&mut self, pre: bool) {
        if pre {
            self.campaign(false);
            return;
        }
        self.role = Role::Leader;
        self.leader = self.id;
        self.elapsed = 0;
        self.progress.clear();
        let next = self.last_index() + 1;
        for v in self
            .voters
            .iter()
            .chain(&self.learners)
            .copied()
            .collect::<Vec<_>>()
        {
            if v != self.id {
                self.progress.insert(
                    v,
                    Progress {
                        next,
                        matched: 0,
                        silent: 0,
                    },
                );
            }
        }
        self.append_local(EntryKind::Noop);
        self.broadcast_append();
    }

    fn append_local(&mut self, kind: EntryKind) -> u64 {
        let index = self.last_index() + 1;
        if let EntryKind::Voters(v) = &kind {
            self.set_voters(v.clone());
        }
        self.log.push(Entry {
            term: self.hs.term,
            index,
            kind,
        });
        self.mark_dirty(index);
        self.maybe_commit();
        index
    }

    fn set_voters(&mut self, v: Vec<NodeId>) {
        self.voters = v;
        self.sync_progress();
    }

    /// Set the learners (non-voting members that receive the log).
    pub fn set_learners(&mut self, mut l: Vec<NodeId>) {
        l.sort_unstable();
        l.dedup();
        self.learners = l;
        self.sync_progress();
    }

    fn sync_progress(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        let next = self.last_index() + 1;
        let members: Vec<NodeId> = self.voters.iter().chain(&self.learners).copied().collect();
        for &n in &members {
            if n != self.id {
                self.progress.entry(n).or_insert(Progress {
                    next,
                    matched: 0,
                    silent: 0,
                });
            }
        }
        self.progress.retain(|n, _| members.contains(n));
    }

    fn mark_dirty(&mut self, index: u64) {
        self.dirty_from = Some(self.dirty_from.map_or(index, |d| d.min(index)));
    }

    /// Propose a state machine command; returns its log index. The command
    /// is committed if an entry with this index *and the current term* is
    /// later delivered in [`Ready::committed`].
    pub fn propose(&mut self, data: Vec<u8>) -> Result<(u64, u64), ProposeError> {
        if self.role != Role::Leader {
            return Err(ProposeError::NotLeader(self.leader));
        }
        let i = self.append_local(EntryKind::Command(Bytes(data)));
        self.broadcast_append();
        Ok((i, self.hs.term))
    }

    /// Propose adding or removing exactly one voter.
    pub fn propose_voters(&mut self, voters: Vec<NodeId>) -> Result<u64, ProposeError> {
        if self.role != Role::Leader {
            return Err(ProposeError::NotLeader(self.leader));
        }
        let pending = self.voter_change_pending();
        let mut new: Vec<NodeId> = voters;
        new.sort_unstable();
        new.dedup();
        let old: BTreeSet<_> = self.voters.iter().copied().collect();
        let newset: BTreeSet<_> = new.iter().copied().collect();
        let diff = old.symmetric_difference(&newset).count();
        if pending || diff != 1 || new.is_empty() {
            return Err(ProposeError::BadVoterChange);
        }
        let i = self.append_local(EntryKind::Voters(new));
        self.broadcast_append();
        Ok(i)
    }

    fn broadcast_append(&mut self) {
        let peers: Vec<NodeId> = self.progress.keys().copied().collect();
        for p in peers {
            self.send_append(p);
        }
    }

    fn send_append(&mut self, to: NodeId) {
        let Some(pr) = self.progress.get(&to).copied() else {
            return;
        };
        let term = self.hs.term;
        if pr.next <= self.snap.index {
            let snapshot = self.snap.clone();
            self.send(to, Msg::InstallSnapshot { term, snapshot });
            return;
        }
        let prev_index = pr.next - 1;
        let Some(prev_term) = self.term_at(prev_index) else {
            return;
        };
        let mut entries = Vec::new();
        let mut i = pr.next;
        while entries.len() < self.cfg.max_batch {
            match self.entry(i) {
                Some(e) => entries.push(e.clone()),
                None => break,
            }
            i += 1;
        }
        let commit = self.commit;
        self.send(
            to,
            Msg::Append {
                term,
                prev_index,
                prev_term,
                entries,
                commit,
            },
        );
    }

    /// Handle a message from `from`.
    pub fn step(&mut self, from: NodeId, m: Msg) {
        let term = m.term();
        // Pre-votes and their grants never move terms.
        let pre = matches!(
            m,
            Msg::Vote { pre: true, .. } | Msg::VoteResp { pre: true, .. }
        );
        if term > self.hs.term && !pre {
            match &m {
                // A vote request while we follow a live leader is ignored
                // (leader stickiness), so a rejoining node cannot depose
                // it; check-quorum bounds how long a dead leader is
                // followed.
                Msg::Vote { .. } if self.leader != 0 && self.elapsed < self.cfg.election_ticks => {
                    return;
                }
                Msg::Append { .. } | Msg::InstallSnapshot { .. } => {
                    self.become_follower(term, from)
                }
                _ => self.become_follower(term, 0),
            }
        }
        match m {
            Msg::Vote {
                term,
                last_index,
                last_term,
                pre,
            } => self.on_vote(from, term, last_index, last_term, pre),
            Msg::VoteResp { term, granted, pre } => self.on_vote_resp(from, term, granted, pre),
            Msg::Append {
                term,
                prev_index,
                prev_term,
                entries,
                commit,
            } => self.on_append(from, term, prev_index, prev_term, entries, commit),
            Msg::AppendResp {
                term,
                success,
                index,
            } => self.on_append_resp(from, term, success, index),
            Msg::InstallSnapshot { term, snapshot } => self.on_snapshot(from, term, snapshot),
        }
    }

    fn log_ok(&self, last_index: u64, last_term: u64) -> bool {
        (last_term, last_index) >= (self.last_term(), self.last_index())
    }

    fn on_vote(&mut self, from: NodeId, term: u64, last_index: u64, last_term: u64, pre: bool) {
        let up_to_date = self.log_ok(last_index, last_term);
        let granted = if pre {
            // Grant a pre-vote if a real vote could be granted later and
            // we do not hear from a leader.
            term > self.hs.term
                && up_to_date
                && (self.leader == 0 || self.elapsed >= self.cfg.election_ticks)
        } else {
            term == self.hs.term
                && up_to_date
                && (self.hs.voted_for == 0 || self.hs.voted_for == from)
        };
        if granted && !pre {
            self.set_hs(term, from);
            self.reset_timeout();
        }
        let t = if pre { term } else { self.hs.term };
        self.send(
            from,
            Msg::VoteResp {
                term: if granted { t } else { self.hs.term },
                granted,
                pre,
            },
        );
    }

    fn on_vote_resp(&mut self, from: NodeId, term: u64, granted: bool, pre: bool) {
        let want = match (self.role, pre) {
            (Role::PreCandidate, true) => self.hs.term + 1,
            (Role::Candidate, false) => self.hs.term,
            _ => return,
        };
        if term != want || !granted || !self.is_voter(from) {
            return;
        }
        self.votes.insert(from);
        if self.votes.len() >= self.quorum() {
            self.won(pre);
        }
    }

    fn on_append(
        &mut self,
        from: NodeId,
        term: u64,
        prev_index: u64,
        prev_term: u64,
        entries: Vec<Entry>,
        commit: u64,
    ) {
        if term < self.hs.term {
            let t = self.hs.term;
            self.send(
                from,
                Msg::AppendResp {
                    term: t,
                    success: false,
                    index: self.last_index(),
                },
            );
            return;
        }
        if self.role != Role::Follower || self.leader != from {
            self.become_follower(term, from);
        }
        self.elapsed = 0;
        self.leader_commit = self.leader_commit.max(commit);
        let t = self.hs.term;
        // Entries up to our snapshot are committed: skip them.
        let (mut prev_index, mut prev_term, mut entries) = (prev_index, prev_term, entries);
        if prev_index < self.snap.index {
            let skip = (self.snap.index - prev_index) as usize;
            if skip > entries.len() {
                self.send(
                    from,
                    Msg::AppendResp {
                        term: t,
                        success: true,
                        index: self.snap.index,
                    },
                );
                return;
            }
            entries.drain(..skip);
            prev_index = self.snap.index;
            prev_term = self.snap.term;
        }
        if self.term_at(prev_index) != Some(prev_term) {
            let hint = self.last_index().min(prev_index.saturating_sub(1));
            self.send(
                from,
                Msg::AppendResp {
                    term: t,
                    success: false,
                    index: hint,
                },
            );
            return;
        }
        let last_new = prev_index + entries.len() as u64;
        for e in entries {
            match self.term_at(e.index) {
                Some(et) if et == e.term => continue,
                Some(_) => {
                    // Conflict: drop it and everything after.
                    let keep = (e.index - self.snap.index - 1) as usize;
                    self.log.truncate(keep);
                    self.ready.truncate_from =
                        Some(self.ready.truncate_from.map_or(e.index, |x| x.min(e.index)));
                    self.recompute_voters();
                }
                None => {}
            }
            if e.index != self.last_index() + 1 {
                break;
            }
            if let EntryKind::Voters(v) = &e.kind {
                self.voters = v.clone();
            }
            self.mark_dirty(e.index);
            self.log.push(e);
        }
        let c = commit.min(last_new);
        if c > self.commit {
            self.commit = c;
        }
        self.send(
            from,
            Msg::AppendResp {
                term: t,
                success: true,
                index: last_new,
            },
        );
    }

    /// Voters after a truncation: the last `Voters` entry in the log, or
    /// the snapshot's.
    fn recompute_voters(&mut self) {
        self.voters = self
            .log
            .iter()
            .rev()
            .find_map(|e| match &e.kind {
                EntryKind::Voters(v) => Some(v.clone()),
                _ => None,
            })
            .unwrap_or_else(|| self.snap.voters.clone());
    }

    fn on_append_resp(&mut self, from: NodeId, term: u64, success: bool, index: u64) {
        if self.role != Role::Leader || term != self.hs.term {
            return;
        }
        let Some(p) = self.progress.get_mut(&from) else {
            return;
        };
        p.silent = 0;
        if success {
            if index > p.matched {
                p.matched = index;
            }
            p.next = p.matched + 1;
            self.maybe_commit();
            if self
                .progress
                .get(&from)
                .is_some_and(|p| p.next <= self.last_index())
            {
                self.send_append(from);
            }
        } else {
            p.next = (index + 1).min(p.next.saturating_sub(1)).max(1);
            self.send_append(from);
        }
    }

    fn maybe_commit(&mut self) {
        if self.role != Role::Leader {
            return;
        }
        let mut m: Vec<u64> = self
            .voters
            .iter()
            .map(|v| {
                if *v == self.id {
                    self.last_index()
                } else {
                    self.progress.get(v).map_or(0, |p| p.matched)
                }
            })
            .collect();
        m.sort_unstable_by(|a, b| b.cmp(a));
        let Some(&n) = m.get(self.quorum() - 1) else {
            return;
        };
        if n > self.commit && self.term_at(n) == Some(self.hs.term) {
            self.commit = n;
            // Tell followers soon; heartbeats carry it anyway.
            self.broadcast_append();
        }
    }

    fn on_snapshot(&mut self, from: NodeId, term: u64, s: Snapshot) {
        if term < self.hs.term {
            let t = self.hs.term;
            self.send(
                from,
                Msg::AppendResp {
                    term: t,
                    success: false,
                    index: self.last_index(),
                },
            );
            return;
        }
        self.elapsed = 0;
        self.leader = from;
        self.leader_commit = self.leader_commit.max(s.index);
        let t = self.hs.term;
        let idx = s.index;
        if idx > self.commit {
            // Keep a matching log suffix, else drop the whole log.
            if self.term_at(idx) == Some(s.term) {
                let drop = (idx - self.snap.index) as usize;
                self.log.drain(..drop.min(self.log.len()));
            } else {
                self.log.clear();
            }
            self.voters = s.voters.clone();
            self.recompute_voters_after_snapshot();
            self.commit = idx;
            self.applied = idx;
            self.snap = s.clone();
            self.ready.snapshot = Some(s);
            self.ready.committed.clear();
        }
        self.send(
            from,
            Msg::AppendResp {
                term: t,
                success: true,
                index: idx.max(self.commit.min(self.last_index())),
            },
        );
    }

    fn recompute_voters_after_snapshot(&mut self) {
        if let Some(v) = self.log.iter().rev().find_map(|e| match &e.kind {
            EntryKind::Voters(v) => Some(v.clone()),
            _ => None,
        }) {
            self.voters = v;
        }
    }

    /// Replace the log up to `index` (applied) by a state machine image.
    pub fn compact(&mut self, index: u64, data: Vec<u8>) {
        if index <= self.snap.index || index > self.applied {
            return;
        }
        let Some(term) = self.term_at(index) else {
            return;
        };
        // Voters as of `index`.
        let mut voters = self.snap.voters.clone();
        for e in &self.log {
            if e.index > index {
                break;
            }
            if let EntryKind::Voters(v) = &e.kind {
                voters = v.clone();
            }
        }
        let drop = (index - self.snap.index) as usize;
        self.log.drain(..drop.min(self.log.len()));
        self.snap = Snapshot {
            index,
            term,
            voters,
            data: Bytes(data),
        };
    }

    /// Collect the work produced since the last call.
    pub fn take_ready(&mut self) -> Ready {
        if let Some(from) = self.dirty_from.take() {
            let mut i = from.max(self.snap.index + 1);
            while let Some(e) = self.entry(i) {
                self.ready.entries.push(e.clone());
                i += 1;
            }
            if self.ready.truncate_from.is_none() && !self.ready.entries.is_empty() {
                // Appending at `from` replaces anything persisted there.
                self.ready.truncate_from = Some(from);
            }
        }
        // A leader only applies what it persisted: everything up to
        // `commit` is in the log handed out above, persisted before apply.
        while self.applied < self.commit {
            let i = self.applied + 1;
            match self.entry(i) {
                Some(e) => {
                    let e = e.clone();
                    self.ready.committed.push(e);
                    self.applied = i;
                }
                None => break,
            }
        }
        // A removed leader steps down once its removal is committed.
        if self.role == Role::Leader
            && !self.is_voter(self.id)
            && self.commit >= self.last_voters_index()
        {
            let t = self.hs.term;
            self.become_follower(t, 0);
        }
        core::mem::take(&mut self.ready)
    }

    fn last_voters_index(&self) -> u64 {
        self.log
            .iter()
            .rev()
            .find(|e| matches!(e.kind, EntryKind::Voters(_)))
            .map_or(self.snap.index, |e| e.index)
    }
}
