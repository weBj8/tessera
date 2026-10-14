#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Raft over a simulated lossy network with crashes and partitions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use tess_proto::wire::Bytes;
use tess_raft::{
    Config, Entry, EntryKind, HardState, Msg, NodeId, ProposeError, Raft, Restored, Role, Snapshot,
};

/// What a node persisted.
#[derive(Default, Clone)]
struct Disk {
    hs: HardState,
    snap: Snapshot,
    log: Vec<Entry>,
}

struct Node {
    raft: Option<Raft>,
    disk: Disk,
    applied: Vec<(u64, Vec<u8>)>,
    /// State machine: the concatenation of applied commands.
    sm: Vec<Vec<u8>>,
}

struct Net {
    nodes: BTreeMap<NodeId, Node>,
    q: VecDeque<(NodeId, NodeId, Msg)>,
    cut: BTreeSet<(NodeId, NodeId)>,
    rng: u64,
    drop_pct: u64,
    seed: u64,
}

fn encode_sm(sm: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    for c in sm {
        v.push(c.len() as u8);
        v.extend_from_slice(c);
    }
    v
}

fn decode_sm(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let n = b[i] as usize;
        out.push(b[i + 1..i + 1 + n].to_vec());
        i += 1 + n;
    }
    out
}

impl Net {
    fn new(n: u32, seed: u64) -> Self {
        let voters: Vec<NodeId> = (1..=n).collect();
        let mut nodes = BTreeMap::new();
        for id in 1..=n {
            let disk = Disk {
                snap: Snapshot {
                    voters: voters.clone(),
                    ..Snapshot::default()
                },
                ..Disk::default()
            };
            nodes.insert(
                id,
                Node {
                    raft: None,
                    disk,
                    applied: Vec::new(),
                    sm: Vec::new(),
                },
            );
        }
        let mut net = Self {
            nodes,
            q: VecDeque::new(),
            cut: BTreeSet::new(),
            rng: seed | 1,
            drop_pct: 0,
            seed,
        };
        for id in 1..=n {
            net.start(id);
        }
        net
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
        let seed = self
            .seed
            .wrapping_mul(31)
            .wrapping_add(u64::from(id) * 7919);
        let n = self.nodes.get_mut(&id).unwrap();
        let st = Restored {
            hard_state: n.disk.hs,
            snapshot: n.disk.snap.clone(),
            entries: n.disk.log.clone(),
        };
        n.sm = decode_sm(&n.disk.snap.data.0);
        let cfg = Config {
            election_ticks: 10,
            heartbeat_ticks: 2,
            max_batch: 8,
        };
        n.raft = Some(Raft::new(id, cfg, st, seed));
    }

    fn crash(&mut self, id: NodeId) {
        self.nodes.get_mut(&id).unwrap().raft = None;
        self.q.retain(|(f, t, _)| *f != id && *t != id);
    }

    fn handle_ready(&mut self, id: NodeId) {
        let n = self.nodes.get_mut(&id).unwrap();
        let Some(r) = n.raft.as_mut() else { return };
        let rd = r.take_ready();
        if let Some(hs) = rd.hard_state {
            n.disk.hs = hs;
        }
        if let Some(s) = rd.snapshot {
            n.disk.log.retain(|e| e.index > s.index);
            n.sm = decode_sm(&s.data.0);
            n.disk.snap = s;
        }
        if let Some(t) = rd.truncate_from {
            n.disk.log.retain(|e| e.index < t);
        }
        for e in rd.entries {
            assert_eq!(
                e.index,
                n.disk.log.last().map_or(n.disk.snap.index, |l| l.index) + 1
            );
            n.disk.log.push(e);
        }
        for e in rd.committed {
            if let EntryKind::Command(Bytes(c)) = &e.kind {
                n.applied.push((e.index, c.clone()));
                n.sm.push(c.clone());
            }
        }
        for (to, m) in rd.msgs {
            self.q.push_back((id, to, m));
        }
    }

    fn deliver_all(&mut self) {
        let mut budget = 100_000;
        while let Some((from, to, m)) = self.q.pop_front() {
            budget -= 1;
            assert!(budget > 0, "message storm");
            if self.cut.contains(&(from, to)) || self.cut.contains(&(to, from)) {
                continue;
            }
            if self.drop_pct > 0 && self.rand() % 100 < self.drop_pct {
                continue;
            }
            let Some(r) = self.nodes.get_mut(&to).and_then(|n| n.raft.as_mut()) else {
                continue;
            };
            // Messages travel encoded, as on the wire.
            use tess_proto::wire::Wire;
            let m = Msg::from_slice(&m.to_vec().unwrap()).unwrap();
            r.step(from, m);
            self.handle_ready(to);
        }
    }

    fn tick(&mut self) {
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in ids {
            if let Some(r) = self.nodes.get_mut(&id).unwrap().raft.as_mut() {
                r.tick();
            }
            self.handle_ready(id);
        }
        self.deliver_all();
        self.check_safety();
    }

    fn run(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.tick();
        }
    }

    fn leaders(&self) -> Vec<(NodeId, u64)> {
        self.nodes
            .iter()
            .filter_map(|(id, n)| {
                n.raft
                    .as_ref()
                    .filter(|r| r.role() == Role::Leader)
                    .map(|r| (*id, r.term()))
            })
            .collect()
    }

    fn leader(&self) -> Option<NodeId> {
        let l = self.leaders();
        let max = l.iter().map(|x| x.1).max()?;
        l.iter().find(|x| x.1 == max).map(|x| x.0)
    }

    fn check_safety(&self) {
        // Election safety: at most one leader per term.
        let mut terms = BTreeSet::new();
        for (_, t) in self.leaders() {
            assert!(terms.insert(t), "two leaders in term {t}");
        }
        // State machine safety: one command per index on every node.
        let mut by_index: BTreeMap<u64, &Vec<u8>> = BTreeMap::new();
        for n in self.nodes.values() {
            for (i, c) in &n.applied {
                if let Some(o) = by_index.insert(*i, c) {
                    assert_eq!(o, c, "different commands applied at index {i}");
                }
            }
        }
    }

    fn propose(&mut self, data: &[u8]) -> Result<(u64, u64), ProposeError> {
        let l = self.leader().ok_or(ProposeError::NotLeader(0))?;
        let r = self
            .nodes
            .get_mut(&l)
            .unwrap()
            .raft
            .as_mut()
            .unwrap()
            .propose(data.to_vec());
        self.handle_ready(l);
        self.deliver_all();
        r
    }

    fn sm(&self, id: NodeId) -> &Vec<Vec<u8>> {
        &self.nodes[&id].sm
    }
}

#[test]
fn elects_and_replicates() {
    let mut net = Net::new(3, 1);
    net.run(40);
    let l = net.leader().expect("leader");
    for i in 0..20u8 {
        net.propose(&[i]).unwrap();
    }
    net.run(5);
    let want: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i]).collect();
    for id in 1..=3 {
        assert_eq!(net.sm(id), &want, "node {id}");
    }
    let f = if l == 1 { 2 } else { 1 };
    assert_eq!(
        net.nodes
            .get_mut(&f)
            .unwrap()
            .raft
            .as_mut()
            .unwrap()
            .propose(vec![1]),
        Err(ProposeError::NotLeader(l))
    );
    assert!(net.nodes[&l].raft.as_ref().unwrap().leader_lease(10));
}

#[test]
fn leader_crash_and_restart() {
    let mut net = Net::new(3, 7);
    net.run(40);
    for i in 0..5u8 {
        net.propose(&[i]).unwrap();
    }
    net.run(3);
    let l1 = net.leader().unwrap();
    net.crash(l1);
    net.run(60);
    let l2 = net.leader().expect("new leader");
    assert_ne!(l1, l2);
    for i in 5..10u8 {
        net.propose(&[i]).unwrap();
    }
    net.start(l1);
    net.run(30);
    let want: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i]).collect();
    for id in 1..=3 {
        assert_eq!(net.sm(id), &want, "node {id}");
    }
    assert_eq!(
        net.leader(),
        Some(l2),
        "a restarted node does not depose a healthy leader"
    );
}

#[test]
fn minority_partition_cannot_commit_and_old_leader_steps_down() {
    let mut net = Net::new(5, 3);
    net.run(40);
    let l = net.leader().unwrap();
    net.propose(b"a").unwrap();
    net.run(3);
    // Isolate the leader with one follower.
    let buddy = (1..=5).find(|x| *x != l).unwrap();
    for a in [l, buddy] {
        for b in 1..=5 {
            if b != l && b != buddy {
                net.cut.insert((a, b));
            }
        }
    }
    let lost = net.propose(b"lost");
    assert!(lost.is_ok());
    net.run(40);
    assert_ne!(
        net.nodes[&l].raft.as_ref().unwrap().role(),
        Role::Leader,
        "check quorum"
    );
    let l2 = net.leader().expect("majority side elects");
    assert!(l2 != l && l2 != buddy);
    net.propose(b"b").unwrap();
    net.cut.clear();
    net.run(40);
    for id in 1..=5 {
        assert_eq!(net.sm(id), &vec![b"a".to_vec(), b"b".to_vec()], "node {id}");
    }
}

#[test]
fn lossy_network_random_crashes() {
    for seed in 1..60u64 {
        let mut net = Net::new(5, seed);
        net.drop_pct = 10;
        let mut proposed = 0u32;
        for round in 0..60u32 {
            net.run(5);
            if net.propose(&round.to_le_bytes()).is_ok() {
                proposed += 1;
            }
            if round % 15 == 7 {
                let victim = (net.rand() % 5) as u32 + 1;
                net.crash(victim);
                net.run(3);
                net.start(victim);
            }
            if round % 20 == 3 {
                // Random two-way split for a while.
                net.cut.clear();
                let a = (net.rand() % 5) as u32 + 1;
                let b = (net.rand() % 5) as u32 + 1;
                for x in [a, b] {
                    for y in 1..=5 {
                        if y != a && y != b {
                            net.cut.insert((x, y));
                        }
                    }
                }
            }
            if round % 20 == 13 {
                net.cut.clear();
            }
        }
        net.drop_pct = 0;
        net.cut.clear();
        net.run(80);
        assert!(
            proposed > 20,
            "seed {seed}: only {proposed} proposals accepted"
        );
        let s1 = net.sm(1).clone();
        for id in 2..=5 {
            assert_eq!(net.sm(id), &s1, "seed {seed} node {id}");
        }
        assert!(s1.len() > 10, "seed {seed}: {} committed", s1.len());
    }
}

#[test]
fn snapshots_catch_up_lagging_node() {
    let mut net = Net::new(3, 11);
    net.run(40);
    let l = net.leader().unwrap();
    let lag = (1..=3).find(|x| *x != l).unwrap();
    net.crash(lag);
    for i in 0..50u8 {
        net.propose(&[i]).unwrap();
    }
    net.run(3);
    // Leader compacts everything applied.
    let n = net.nodes.get_mut(&l).unwrap();
    let r = n.raft.as_mut().unwrap();
    let idx = r.applied_index();
    let data = encode_sm(&n.sm);
    r.compact(idx, data);
    n.disk.log.retain(|e| e.index > idx);
    n.disk.snap = r.snapshot().clone();
    net.start(lag);
    net.run(30);
    let want: Vec<Vec<u8>> = (0..50u8).map(|i| vec![i]).collect();
    assert_eq!(net.sm(lag), &want);
    net.propose(b"x").unwrap();
    net.run(3);
    assert_eq!(net.sm(lag).last().unwrap(), b"x");
}

#[test]
fn voter_changes() {
    let mut net = Net::new(3, 5);
    // Node 4 starts as a non-voter learner of the same cluster.
    net.nodes.insert(
        4,
        Node {
            raft: None,
            disk: Disk {
                snap: Snapshot {
                    voters: vec![1, 2, 3],
                    ..Snapshot::default()
                },
                ..Disk::default()
            },
            applied: Vec::new(),
            sm: Vec::new(),
        },
    );
    net.start(4);
    net.run(40);
    let l = net.leader().unwrap();
    // As a learner it receives the log without voting.
    net.nodes
        .get_mut(&l)
        .unwrap()
        .raft
        .as_mut()
        .unwrap()
        .set_learners(vec![4]);
    net.propose(b"0").unwrap();
    net.run(5);
    assert_eq!(net.sm(4), &vec![b"0".to_vec()]);
    net.nodes
        .get_mut(&l)
        .unwrap()
        .raft
        .as_mut()
        .unwrap()
        .set_learners(vec![]);
    net.propose(b"1").unwrap();
    let r = net.nodes.get_mut(&l).unwrap().raft.as_mut().unwrap();
    assert_eq!(
        r.propose_voters(vec![1, 2, 3, 4, 5]),
        Err(ProposeError::BadVoterChange)
    );
    r.propose_voters(vec![1, 2, 3, 4]).unwrap();
    assert_eq!(
        r.propose_voters(vec![1, 2, 4]),
        Err(ProposeError::BadVoterChange),
        "one at a time"
    );
    net.handle_ready(l);
    net.run(10);
    for id in 1..=4 {
        assert_eq!(
            net.nodes[&id].raft.as_ref().unwrap().voters(),
            &[1, 2, 3, 4]
        );
    }
    assert_eq!(net.sm(4), &vec![b"0".to_vec(), b"1".to_vec()]);
    // Remove the leader itself: it steps down, the rest elect.
    let vs: Vec<u32> = (1..=4).filter(|x| *x != l).collect();
    net.nodes
        .get_mut(&l)
        .unwrap()
        .raft
        .as_mut()
        .unwrap()
        .propose_voters(vs.clone())
        .unwrap();
    net.handle_ready(l);
    net.run(60);
    let l2 = net.leader().unwrap();
    assert_ne!(l2, l);
    net.propose(b"2").unwrap();
    net.run(3);
    for id in vs {
        assert_eq!(
            net.sm(id),
            &vec![b"0".to_vec(), b"1".to_vec(), b"2".to_vec()]
        );
    }
}
