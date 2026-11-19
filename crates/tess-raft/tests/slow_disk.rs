#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Raft driven the way `tesserad` drives it, in simulated real time: one
//! event at a time from a queue (clock ticks every 100 ms, messages), and
//! a `Ready` that writes blocks the node until its write is durable. While
//! a node waits on its disk, its ticks and messages queue up behind it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

use tess_proto::wire::{Bytes, Wire};
use tess_raft::{Config, EntryKind, Msg, NodeId, Raft, Restored, Role, Snapshot};

const TICK_MS: u64 = 100;

/// (arrival ms, order, to, from, encoded message)
type InFlight = (u64, u64, NodeId, NodeId, Vec<u8>);

enum Ev {
    /// A tick, stamped with when it was due.
    Tick(u64),
    Msg(NodeId, Msg),
}

struct Node {
    raft: Option<Raft>,
    disk: Restored,
    q: VecDeque<Ev>,
    busy_until: u64,
    applied: Vec<(u64, Vec<u8>)>,
}

struct Sim {
    now: u64,
    nodes: BTreeMap<NodeId, Node>,
    wire: BinaryHeap<Reverse<InFlight>>,
    order: u64,
    rng: u64,
    seed: u64,
    /// A write takes between half of this and this long.
    write_ms: u64,
}

impl Sim {
    fn new(seed: u64, write_ms: u64) -> Self {
        let mut s = Self {
            now: 0,
            nodes: BTreeMap::new(),
            wire: BinaryHeap::new(),
            order: 0,
            rng: seed | 1,
            seed,
            write_ms,
        };
        for id in 1..=3 {
            let disk = Restored {
                snapshot: Snapshot {
                    voters: vec![1, 2, 3],
                    ..Snapshot::default()
                },
                ..Restored::default()
            };
            s.nodes.insert(
                id,
                Node {
                    raft: None,
                    disk,
                    q: VecDeque::new(),
                    busy_until: 0,
                    applied: Vec::new(),
                },
            );
            s.start(id);
        }
        s
    }

    fn rand(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    fn start(&mut self, id: NodeId) {
        let seed = self.seed.wrapping_mul(7919).wrapping_add(u64::from(id));
        let n = self.nodes.get_mut(&id).unwrap();
        n.raft = Some(Raft::new(id, Config::default(), n.disk.clone(), seed));
        n.applied.clear();
    }

    fn crash(&mut self, id: NodeId) {
        let n = self.nodes.get_mut(&id).unwrap();
        n.raft = None;
        n.q.clear();
        n.busy_until = 0;
    }

    /// What `tesserad` does with a `Ready`: write (blocking), send,
    /// apply; requests of a leader or candidate leave before the write.
    fn handle_ready(&mut self, id: NodeId) {
        let Some(rd) = self
            .nodes
            .get_mut(&id)
            .unwrap()
            .raft
            .as_mut()
            .map(Raft::take_ready)
        else {
            return;
        };
        let writes = rd.hard_state.is_some() || rd.snapshot.is_some() || !rd.entries.is_empty();
        let write_ms = if writes {
            self.write_ms / 2 + self.rand() % (self.write_ms / 2 + 1)
        } else {
            0
        };
        let first = rd.may_send_first();
        let n = self.nodes.get_mut(&id).unwrap();
        if let Some(hs) = rd.hard_state {
            n.disk.hard_state = hs;
        }
        if let Some(t) = rd.truncate_from {
            n.disk.entries.retain(|e| e.index < t);
        }
        n.disk.entries.extend(rd.entries.iter().cloned());
        n.busy_until = self.now + write_ms;
        for e in rd.committed {
            if let EntryKind::Command(Bytes(c)) = e.kind {
                n.applied.push((e.index, c));
            }
        }
        let sent = if first { self.now } else { self.now + write_ms };
        for (to, m) in rd.msgs {
            let at = sent + 1 + self.rand() % 2;
            self.order += 1;
            self.wire
                .push(Reverse((at, self.order, to, id, m.to_vec().unwrap())));
        }
    }

    /// One millisecond.
    fn step(&mut self) {
        self.now += 1;
        if self.now.is_multiple_of(TICK_MS) {
            for n in self.nodes.values_mut().filter(|n| n.raft.is_some()) {
                n.q.push_back(Ev::Tick(self.now));
            }
        }
        while let Some(Reverse((at, ..))) = self.wire.peek()
            && *at <= self.now
        {
            let Reverse((_, _, to, from, b)) = self.wire.pop().unwrap();
            let n = self.nodes.get_mut(&to).unwrap();
            if n.raft.is_some() {
                n.q.push_back(Ev::Msg(from, Msg::from_slice(&b).unwrap()));
            }
        }
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            loop {
                let now = self.now;
                let n = self.nodes.get_mut(&id).unwrap();
                if n.busy_until > now {
                    break;
                }
                let (Some(r), Some(ev)) = (n.raft.as_mut(), n.q.pop_front()) else {
                    break;
                };
                match ev {
                    // Late: it queued behind a write.
                    Ev::Tick(due) if now - due > TICK_MS => r.tick_late(),
                    Ev::Tick(_) => r.tick(),
                    Ev::Msg(from, m) => r.step(from, m),
                }
                self.handle_ready(id);
            }
        }
        self.check();
    }

    fn idle(&self, id: NodeId) -> bool {
        let n = &self.nodes[&id];
        n.raft.is_some() && n.busy_until <= self.now && n.q.is_empty()
    }

    fn check(&self) {
        let leaders: Vec<(NodeId, u64)> = self
            .nodes
            .iter()
            .filter_map(|(id, n)| {
                let r = n.raft.as_ref()?;
                (r.role() == Role::Leader).then(|| (*id, r.term()))
            })
            .collect();
        for (a, ta) in &leaders {
            for (b, tb) in &leaders {
                assert!(a == b || ta != tb, "two leaders in term {ta}");
            }
            // A leader that read everything and holds the lease has no
            // newer leader beside it.
            let r = self.nodes[a].raft.as_ref().unwrap();
            if self.idle(*a) && r.leader_lease(10) {
                assert!(
                    leaders.iter().all(|(_, t)| t <= ta),
                    "{a} holds the lease of term {ta} beside a newer leader at {} ms",
                    self.now
                );
            }
        }
        // One command per index.
        let mut at: BTreeMap<u64, &Vec<u8>> = BTreeMap::new();
        for n in self.nodes.values() {
            for (i, c) in &n.applied {
                if let Some(o) = at.insert(*i, c) {
                    assert_eq!(o, c, "different commands applied at {i}");
                }
            }
        }
    }

    /// The leader all running nodes follow.
    fn leader(&self) -> Option<NodeId> {
        let (id, l) = self.nodes.iter().find_map(|(id, n)| {
            let r = n.raft.as_ref()?;
            (r.role() == Role::Leader).then_some((*id, r))
        })?;
        self.nodes
            .values()
            .filter_map(|n| n.raft.as_ref())
            .all(|r| r.leader() == id && r.term() == l.term())
            .then_some(id)
    }

    fn propose(&mut self, c: u32) {
        let Some(l) = self.leader().filter(|l| self.idle(*l)) else {
            return;
        };
        let r = self.nodes.get_mut(&l).unwrap().raft.as_mut().unwrap();
        if r.propose(Vec::from(c.to_le_bytes())).is_ok() {
            self.handle_ready(l);
        }
    }
}

struct Run {
    term: u64,
    /// Longest time no leader was followed by all running nodes, after
    /// the first election.
    gap_ms: u64,
    committed: usize,
}

/// 90 s with a proposal every 300 ms, node 1 restarted at 45 s.
fn run(seed: u64, write_ms: u64) -> Run {
    let mut s = Sim::new(seed, write_ms);
    let (mut gap, mut cur, mut elected) = (0, 0, false);
    let mut c = 0;
    for ms in 0..90_000u64 {
        s.step();
        if ms % 300 == 0 {
            c += 1;
            s.propose(c);
        }
        if ms == 45_000 {
            s.crash(1);
        }
        if ms == 46_000 {
            s.start(1);
        }
        if s.leader().is_some() {
            elected = true;
            cur = 0;
        } else if elected && !(45_000..46_000).contains(&ms) {
            cur += 1;
            gap = gap.max(cur);
        }
    }
    Run {
        term: s
            .nodes
            .values()
            .filter_map(|n| n.raft.as_ref())
            .map(Raft::term)
            .max()
            .unwrap(),
        gap_ms: gap,
        committed: s.nodes[&2].applied.len(),
    }
}

/// Writes as slow as an election timeout (1–2 s) or slower do not keep the
/// group from electing a leader and committing: a node does not count the
/// time it waited on its disk against the election it runs or the leader
/// it follows, and a leader or candidate sends before its write is
/// durable. (Counting that time and writing first, the term climbed by one
/// every two seconds and no leader was elected with 1.5 s writes.)
#[test]
fn slow_writes_keep_a_leader() {
    for write_ms in [4, 500, 1000, 1500, 3000] {
        for seed in 1..=5 {
            let r = run(seed, write_ms);
            let what = format!("writes of up to {write_ms} ms, seed {seed}");
            // The restart of node 1 moves the term once or twice. Writes
            // longer than an election timeout cost a few more elections (a
            // leader waiting on its disk sends no heartbeats), no storm.
            let terms = if write_ms <= 1000 { 4 } else { 12 };
            assert!(r.term <= terms, "{what}: term {}", r.term);
            assert!(
                r.gap_ms <= 4 * write_ms + 3000,
                "{what}: {} ms without a leader",
                r.gap_ms
            );
            assert!(
                r.committed as u64 >= 75_000 / (write_ms + 300) / 4,
                "{what}: {} committed",
                r.committed
            );
        }
    }
}

#[test]
fn late_ticks_age_the_lease_but_fire_no_timeout() {
    let mut s = Sim::new(3, 4);
    while s.leader().is_none() || !(1..=3).all(|id| s.idle(id)) {
        s.step();
    }
    let l = s.leader().unwrap();
    let f = (1..=3).find(|id| *id != l).unwrap();
    let r = s.nodes.get_mut(&l).unwrap().raft.as_mut().unwrap();
    assert!(r.leader_lease(10));
    for _ in 0..30 {
        r.tick_late();
    }
    assert_eq!(r.role(), Role::Leader);
    assert!(!r.leader_lease(10) && !r.can_read());
    let r = s.nodes.get_mut(&f).unwrap().raft.as_mut().unwrap();
    for _ in 0..30 {
        r.tick_late();
    }
    assert_eq!((r.role(), r.leader()), (Role::Follower, l));
    assert!(r.take_ready().msgs.is_empty());
}
