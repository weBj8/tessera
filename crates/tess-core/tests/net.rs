#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Drives several [`Node`]s over an in-memory network that delivers bytes
//! in order, in arbitrary chunk sizes.

use std::collections::{BTreeMap, VecDeque};

use tess_core::net::{Action, ConnId, Event, Node, PING_INTERVAL_NS};
use tess_proto::ctl::{Endpoint, Member, Membership, PeerState};

type Addr = ([u8; 4], u16);

struct Net {
    nodes: Vec<Node>,
    addrs: Vec<Addr>,
    /// (node index, conn) -> (node index, conn) of the other end.
    links: BTreeMap<(usize, ConnId), (usize, ConnId)>,
    /// Pending deliveries.
    wire: VecDeque<(usize, ConnId, Vec<u8>)>,
    events: Vec<(usize, Event)>,
    now: u64,
    chunk: usize,
    /// Nodes whose listener is down.
    dead: Vec<bool>,
}

fn view(n: u32, epoch: u64, local: u32) -> Membership {
    Membership {
        cluster_id: [7; 16],
        epoch,
        local,
        members: (1..=n)
            .map(|i| Member {
                node: i,
                tcp: Endpoint {
                    ipv4: [10, 0, 0, i as u8],
                    port: 1191,
                },
            })
            .collect(),
    }
}

impl Net {
    fn new(n: usize, chunk: usize) -> Self {
        Self {
            nodes: (0..n).map(|i| Node::new([i as u8 + 1; 16])).collect(),
            addrs: (0..n).map(|i| ([10, 0, 0, i as u8 + 1], 1191)).collect(),
            links: BTreeMap::new(),
            wire: VecDeque::new(),
            events: Vec::new(),
            now: 1,
            chunk,
            dead: vec![false; n],
        }
    }

    fn install(&mut self, n: u32, epoch: u64) {
        for i in 0..self.nodes.len() {
            self.nodes[i]
                .set_membership(view(n, epoch, i as u32 + 1), self.now)
                .unwrap();
        }
        self.pump();
    }

    fn pump(&mut self) {
        for _ in 0..10_000 {
            let mut progressed = false;
            for i in 0..self.nodes.len() {
                while let Some(a) = self.nodes[i].pop_action() {
                    progressed = true;
                    self.apply(i, a);
                }
            }
            if let Some((i, c, bytes)) = self.wire.pop_front() {
                progressed = true;
                for part in bytes.chunks(self.chunk) {
                    self.nodes[i].on_recv(c, part, self.now);
                }
            }
            if !progressed {
                return;
            }
        }
        panic!("network did not quiesce");
    }

    fn apply(&mut self, i: usize, a: Action) {
        match a {
            Action::Connect { conn, ipv4, port } => {
                let j = self.addrs.iter().position(|x| *x == (ipv4, port)).unwrap();
                if self.dead[j] {
                    self.nodes[i].on_closed(conn, self.now);
                    return;
                }
                let acc = self.nodes[j].on_accepted(self.now);
                self.links.insert((i, conn), (j, acc));
                self.links.insert((j, acc), (i, conn));
                self.nodes[i].on_connected(conn, self.now);
            }
            Action::Send { conn, bytes } => {
                if let Some(&(j, c)) = self.links.get(&(i, conn)) {
                    self.wire.push_back((j, c, bytes));
                }
            }
            Action::Close { conn } => {
                if let Some((j, c)) = self.links.remove(&(i, conn)) {
                    self.links.remove(&(j, c));
                    self.nodes[j].on_closed(c, self.now);
                }
            }
            Action::Event(e) => self.events.push((i, e)),
        }
    }

    fn advance(&mut self, ns: u64) {
        self.now += ns;
        for i in 0..self.nodes.len() {
            self.nodes[i].tick(self.now);
        }
        self.pump();
    }

    fn all_up(&self) -> bool {
        self.nodes.iter().all(|n| {
            let s = n.status();
            s.peers.len() == self.nodes.len() - 1
                && s.peers.iter().all(|p| p.state == PeerState::Up)
        })
    }
}

#[test]
fn three_nodes_form_full_mesh() {
    for chunk in [1, 7, 64, 4096] {
        let mut net = Net::new(3, chunk);
        net.install(3, 1);
        assert!(net.all_up(), "chunk {chunk}");
        // Exactly one connection per pair: 3 pairs, 6 link ends.
        assert_eq!(net.links.len(), 6);
        for (i, n) in net.nodes.iter().enumerate() {
            let s = n.status();
            assert_eq!(s.local, i as u32 + 1);
            assert_eq!(s.epoch, 1);
            for p in &s.peers {
                assert_eq!(p.boot_id, [p.node as u8; 16]);
                assert_eq!(p.proto, tess_proto::PROTO_VERSION);
            }
        }
    }
}

#[test]
fn pings_measure_rtt() {
    let mut net = Net::new(3, 4096);
    net.install(3, 1);
    net.advance(PING_INTERVAL_NS);
    assert!(net.all_up());
    // In-memory delivery is instantaneous within one pump.
    assert!(
        net.nodes
            .iter()
            .all(|n| n.status().peers.iter().all(|p| p.rtt_ns == 0))
    );
}

#[test]
fn reconnects_after_peer_restart() {
    let mut net = Net::new(3, 64);
    net.install(3, 1);
    // Node 3 goes away: its connections close, listener is down.
    net.nodes[2].shutdown();
    net.dead[2] = true;
    net.pump();
    for i in 0..2 {
        let s = net.nodes[i].status();
        let p3 = s.peers.iter().find(|p| p.node == 3).unwrap();
        assert_ne!(p3.state, PeerState::Up);
    }
    assert!(
        net.events
            .iter()
            .any(|(i, e)| *i == 0 && *e == Event::PeerDown { node: 3 })
    );
    // Dial attempts while dead keep failing.
    net.advance(2 * PING_INTERVAL_NS);
    // Node 3 comes back with a new boot id.
    net.nodes[2] = Node::new([0x33; 16]);
    net.dead[2] = false;
    net.nodes[2].set_membership(view(3, 1, 3), net.now).unwrap();
    net.advance(2 * PING_INTERVAL_NS);
    assert!(net.all_up());
    let s = net.nodes[0].status();
    assert_eq!(
        s.peers.iter().find(|p| p.node == 3).unwrap().boot_id,
        [0x33; 16]
    );
}

#[test]
fn view_changes() {
    let mut net = Net::new(3, 64);
    for i in 0..3 {
        net.nodes[i]
            .set_membership(view(2, 1, i as u32 + 1).clone(), net.now)
            .ok();
    }
    // Node 3 is not in the 2-node view: set_membership must have failed.
    assert!(net.nodes[2].local().is_none());
    net.pump();
    assert_eq!(net.nodes[0].status().peers.len(), 1);
    // Grow to 3 nodes.
    net.install(3, 2);
    assert!(net.all_up());
    // Stale and identical views.
    assert!(net.nodes[0].set_membership(view(3, 1, 1), net.now).is_err());
    assert!(net.nodes[0].set_membership(view(3, 2, 1), net.now).is_ok());
    // Shrink back to 2: node 3 is dropped by its peers.
    for i in 0..2 {
        net.nodes[i]
            .set_membership(view(2, 3, i as u32 + 1), net.now)
            .unwrap();
    }
    net.pump();
    assert_eq!(net.nodes[0].status().peers.len(), 1);
    assert_eq!(net.links.len(), 2);
}

#[test]
fn garbage_drops_connection_only() {
    let mut net = Net::new(2, 4096);
    net.install(2, 1);
    let acc = net.nodes[1].on_accepted(net.now);
    net.nodes[1].on_recv(acc, &[0xA5; 100], net.now);
    let mut closed = false;
    while let Some(a) = net.nodes[1].pop_action() {
        match a {
            Action::Close { conn } if conn == acc => closed = true,
            Action::Event(Event::ProtoError { conn, .. }) => assert_eq!(conn, acc),
            other => net.apply(1, other),
        }
    }
    assert!(closed);
    net.pump();
    assert!(net.all_up());
}
