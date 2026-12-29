#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::needless_range_loop
)]

//! Drives several [`Node`]s over an in-memory network that delivers bytes
//! in order, in arbitrary chunk sizes.

use std::collections::{BTreeMap, VecDeque};

use tess_core::net::{Action, ConnId, Event, Node, PING_INTERVAL_NS};
use tess_core::svc::{Out, Services};
use tess_proto::ctl::{Endpoint, Member, Membership, PeerState};
use tess_proto::types::NodeId;

type Addr = ([u8; 4], u16);

struct Net {
    nodes: Vec<Services>,
    /// Service outputs other than socket work, per node.
    outs: Vec<Vec<Out>>,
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
    /// Frozen nodes: nothing reaches them, they send nothing.
    frozen: Vec<bool>,
    /// Cluster key of each node's views.
    keys: Vec<[u8; 32]>,
    /// Two nodes that cannot connect to each other.
    cut: Option<(usize, usize)>,
}

fn view(n: u32, epoch: u64, local: u32) -> Membership {
    view_k(n, epoch, local, [0; 32])
}

fn view_k(n: u32, epoch: u64, local: u32, auth_key: [u8; 32]) -> Membership {
    Membership {
        auth_key,
        node_privkey: [0; 32],
        ping_ms: 0,
        peer_timeout_ms: 0,
        cluster_id: [7; 16],
        epoch,
        local,
        members: (1..=n)
            .map(|i| Member {
                node: i,
                tcp: Endpoint::v4([10, 0, 0, i as u8], 1191),
                extra_tcp: Vec::new(),
                incarnation: 0,
                boot: 0,
                pubkey: [0; 32],
            })
            .collect(),
    }
}

impl Net {
    fn new(n: usize, chunk: usize) -> Self {
        Self {
            nodes: (0..n)
                .map(|i| Services::new(Node::new([i as u8 + 1; 16])))
                .collect(),
            outs: vec![Vec::new(); n],
            addrs: (0..n).map(|i| ([10, 0, 0, i as u8 + 1], 1191)).collect(),
            links: BTreeMap::new(),
            wire: VecDeque::new(),
            events: Vec::new(),
            now: 1,
            chunk,
            dead: vec![false; n],
            frozen: vec![false; n],
            keys: vec![[0; 32]; n],
            cut: None,
        }
    }

    /// Every connection of node index `i` breaks.
    fn hang_up(&mut self, i: usize) {
        let ends: Vec<_> = self.links.keys().filter(|k| k.0 == i).copied().collect();
        for e in ends {
            let Some(other) = self.links.remove(&e) else {
                continue;
            };
            self.links.remove(&other);
            for (n, conn) in [e, other] {
                self.nodes[n].node_mut().on_closed(conn, self.now);
            }
        }
    }

    fn install(&mut self, n: u32, epoch: u64) {
        for i in 0..self.nodes.len() {
            self.nodes[i]
                .node_mut()
                .set_membership(view_k(n, epoch, i as u32 + 1, self.keys[i]), self.now)
                .unwrap();
        }
        self.pump();
    }

    fn pump(&mut self) {
        for _ in 0..10_000 {
            let mut progressed = false;
            for i in 0..self.nodes.len() {
                while let Some(o) = self.nodes[i].pop() {
                    progressed = true;
                    match o {
                        Out::Net(a) => self.apply(i, a),
                        o => self.outs[i].push(o),
                    }
                }
            }
            if let Some((i, c, bytes)) = self.wire.pop_front() {
                progressed = true;
                if self.frozen[i] {
                    continue;
                }
                for part in bytes.chunks(self.chunk) {
                    self.nodes[i].node_mut().on_recv(c, part, self.now);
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
            Action::Connect { conn, endpoint } => {
                let j = self
                    .addrs
                    .iter()
                    .position(|x| *x == (endpoint.ipv4(), endpoint.port))
                    .unwrap();
                if self.dead[j] || self.cut == Some((i.min(j), i.max(j))) {
                    self.nodes[i].node_mut().on_closed(conn, self.now);
                    return;
                }
                let acc = self.nodes[j].node_mut().on_accepted(self.now);
                self.links.insert((i, conn), (j, acc));
                self.links.insert((j, acc), (i, conn));
                self.nodes[i].node_mut().on_connected(conn, self.now);
            }
            Action::Send { conn, bytes } => {
                if let Some(&(j, c)) = self.links.get(&(i, conn)) {
                    self.wire.push_back((j, c, bytes));
                }
            }
            Action::SendSplit(s) => {
                panic!("unexpected SendSplit in non-split Net harness: {s:?}");
            }
            Action::Close { conn } => {
                if let Some((j, c)) = self.links.remove(&(i, conn)) {
                    self.links.remove(&(j, c));
                    self.nodes[j].node_mut().on_closed(c, self.now);
                }
            }
            Action::Event(e) => self.events.push((i, e)),
            Action::SelfFence { .. } => {}
            Action::Request(_) | Action::Reply { .. } => panic!("consumed by Services"),
        }
    }

    fn advance(&mut self, ns: u64) {
        self.now += ns;
        for i in 0..self.nodes.len() {
            if !self.frozen[i] {
                self.nodes[i].node_mut().tick(self.now);
            }
        }
        self.pump();
    }

    fn all_up(&self) -> bool {
        self.nodes.iter().all(|n| {
            let s = n.node().status();
            s.peers.len() == self.nodes.len() - 1
                && s.peers.iter().all(|p| p.state == PeerState::Up)
        })
    }
}

/// A module stays in the cluster and node id it joined.
#[test]
fn a_module_joins_one_cluster_only() {
    let mut net = Net::new(2, 100);
    net.install(2, 1);
    let mut other = view(2, 5, 1);
    other.cluster_id = [8; 16];
    assert_eq!(
        net.nodes[0].node_mut().set_membership(other, net.now),
        Err(tess_proto::types::TessErr::Denied)
    );
    assert_eq!(
        net.nodes[0]
            .node_mut()
            .set_membership(view(2, 5, 2), net.now),
        Err(tess_proto::types::TessErr::Denied)
    );
    assert_eq!(net.nodes[0].node().status().cluster_id, [7; 16]);
    net.nodes[0]
        .node_mut()
        .set_membership(view(2, 5, 1), net.now)
        .unwrap();
}

/// The peer timeout and ping interval come from the view: with a
/// 20 s timeout a frozen peer is still up after 6 s, down after 21 s.
#[test]
fn transport_timing_follows_the_view() {
    let mut net = Net::new(2, 100);
    for i in 0..2 {
        let mut v = view(2, 1, i as u32 + 1);
        v.ping_ms = 2_000;
        v.peer_timeout_ms = 20_000;
        net.nodes[i].node_mut().set_membership(v, net.now).unwrap();
    }
    net.pump();
    assert!(net.all_up());
    net.frozen[1] = true;
    let up = |net: &Net| net.nodes[0].node().status().peers[0].state == PeerState::Up;
    for _ in 0..6 {
        net.advance(1_000_000_000);
    }
    assert!(up(&net), "down before the configured timeout");
    for _ in 0..15 {
        net.advance(1_000_000_000);
    }
    assert!(!up(&net), "still up after the configured timeout");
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
            let s = n.node().status();
            assert_eq!(s.local, i as u32 + 1);
            assert_eq!(s.epoch, 1);
            for p in &s.peers {
                assert_eq!(p.boot_id, [p.node as u8; 16]);
                assert_eq!(p.proto, tess_proto::PROTO_VERSION);
            }
        }
    }
}

/// With a cluster key every connection authenticates (§20.2): nodes with
/// the key form the mesh and keep it, a node with another key or none is
/// refused, and a replayed frame drops the connection.
#[test]
fn authenticated_mesh() {
    for chunk in [1, 13, 4096] {
        let mut net = Net::new(3, chunk);
        net.keys = vec![[9; 32]; 3];
        net.install(3, 1);
        assert!(net.all_up(), "chunk {chunk}");
        net.advance(PING_INTERVAL_NS);
        net.advance(PING_INTERVAL_NS);
        assert!(net.all_up(), "pings verify, chunk {chunk}");
    }
    // Node 3 has another key; node 2 has none.
    for k3 in [[5u8; 32], [0; 32]] {
        let mut net = Net::new(3, 64);
        net.keys = vec![[9; 32], [9; 32], k3];
        net.install(3, 1);
        net.advance(PING_INTERVAL_NS);
        let up = |net: &Net, i: usize, peer: u32| {
            net.nodes[i]
                .node()
                .status()
                .peers
                .iter()
                .any(|p| p.node == peer && p.state == PeerState::Up)
        };
        assert!(up(&net, 0, 2) && up(&net, 1, 1));
        assert!(!up(&net, 0, 3) && !up(&net, 1, 3) && !up(&net, 2, 1));
    }
    // A replayed frame: the receiver drops the connection.
    let mut net = Net::new(2, 4096);
    net.keys = vec![[9; 32]; 2];
    net.install(2, 1);
    assert!(net.all_up());
    net.now += PING_INTERVAL_NS;
    net.nodes[1].node_mut().tick(net.now);
    while let Some(o) = net.nodes[1].pop() {
        if let Out::Net(a) = o {
            net.apply(1, a);
        }
    }
    let f = net.wire.back().cloned().unwrap();
    net.wire.push_back(f);
    net.pump();
    assert!(
        net.events
            .iter()
            .any(|(i, e)| *i == 0 && matches!(e, Event::ProtoError { .. })),
        "{:?}",
        net.events
    );
    // The connection comes back with a fresh session.
    net.advance(2 * PING_INTERVAL_NS);
    assert!(net.all_up());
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
            .all(|n| n.node().status().peers.iter().all(|p| p.rtt_ns == 0))
    );
}

#[test]
fn reconnects_after_peer_restart() {
    let mut net = Net::new(3, 64);
    net.install(3, 1);
    // Node 3 goes away: its connections close, listener is down.
    net.nodes[2].node_mut().shutdown();
    net.dead[2] = true;
    net.pump();
    for i in 0..2 {
        let s = net.nodes[i].node().status();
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
    net.nodes[2] = Services::new(Node::new([0x33; 16]));
    net.dead[2] = false;
    net.nodes[2]
        .node_mut()
        .set_membership(view(3, 1, 3), net.now)
        .unwrap();
    net.advance(2 * PING_INTERVAL_NS);
    assert!(net.all_up());
    let s = net.nodes[0].node().status();
    assert_eq!(
        s.peers.iter().find(|p| p.node == 3).unwrap().boot_id,
        [0x33; 16]
    );
}

/// A view that names the boot ids: only the module it names is talked to, as
/// the dialler (node 1), the one that answers (node 3) and with a cluster key.
/// A view that names another module ends the connection to the old one.
#[test]
fn only_the_module_the_view_names_is_talked_to() {
    for key in [[0; 32], [9; 32]] {
        for restarted in [1u32, 3] {
            let i = restarted as usize - 1;
            let mut net = Net::new(3, 64);
            net.keys = vec![key; 3];
            net.install(3, 1);
            net.advance(PING_INTERVAL_NS);
            assert!(net.all_up());
            let named = |epoch: u64, n: u32, inc: u32, boot: u8| {
                let mut v = view_k(3, epoch, n, key);
                for m in &mut v.members {
                    m.boot = tess_proto::ctl::boot_tag(&[m.node as u8; 16]);
                    if m.node == restarted {
                        m.incarnation = inc;
                        m.boot = tess_proto::ctl::boot_tag(&[boot; 16]);
                    }
                }
                v
            };
            net.events.clear();
            for n in 1..=3 {
                let v = named(2, n, 0, restarted as u8);
                net.nodes[n as usize - 1]
                    .node_mut()
                    .set_membership(v, net.now)
                    .unwrap();
            }
            net.pump();
            assert!(net.all_up());
            assert!(
                !net.events
                    .iter()
                    .any(|(_, e)| matches!(e, Event::PeerDown { .. })),
                "the boot ids they have already"
            );
            // A new module, whose daemon says nothing of its boot id.
            net.hang_up(i);
            net.nodes[i] = Services::new(Node::new([0x33; 16]));
            let mut v = named(2, restarted, 0, 0);
            v.members[i].boot = 0;
            net.nodes[i].node_mut().set_membership(v, net.now).unwrap();
            for _ in 0..5 {
                net.advance(PING_INTERVAL_NS);
            }
            let up = |net: &Net, a: u32, b: u32| {
                let s = net.nodes[a as usize - 1].node().status();
                s.peers
                    .iter()
                    .any(|p| p.node == b && p.state == PeerState::Up)
            };
            for n in (1..=3).filter(|n| *n != restarted) {
                assert!(!up(&net, n, restarted), "{n} talks to it");
                assert!(!up(&net, restarted, n), "it talks to {n}");
            }
            // It claims an incarnation, of which one peer hears late.
            net.nodes[i]
                .node_mut()
                .set_membership(named(3, restarted, 1, 0x33), net.now)
                .unwrap();
            net.nodes[1]
                .node_mut()
                .set_membership(named(3, 2, 1, 0x33), net.now)
                .unwrap();
            for _ in 0..3 {
                net.advance(PING_INTERVAL_NS);
            }
            let last = 4 - restarted;
            assert!(up(&net, 2, restarted));
            assert!(!up(&net, last, restarted));
            net.nodes[last as usize - 1]
                .node_mut()
                .set_membership(named(3, last, 1, 0x33), net.now)
                .unwrap();
            for _ in 0..3 {
                net.advance(PING_INTERVAL_NS);
            }
            assert!(net.all_up());
            // Another module is named, under the same incarnation: the
            // connection to this one is over.
            net.nodes[1]
                .node_mut()
                .set_membership(named(4, 2, 1, 0x34), net.now)
                .unwrap();
            for _ in 0..3 {
                net.advance(PING_INTERVAL_NS);
            }
            assert!(!up(&net, 2, restarted));
        }
    }
}

/// A node learns from its peers' frames that they are in a newer view
/// (disk states changed): its writes that skip a down disk wait for it.
#[test]
fn a_node_behind_the_view_knows_it() {
    let mut net = Net::new(3, 64);
    net.install(3, 1);
    assert!(net.all_up());
    assert!(!net.nodes[1].node().view_behind());
    // Nodes 1 and 3 move to epoch 2; node 2 has not yet.
    for i in [0usize, 2] {
        net.nodes[i]
            .node_mut()
            .set_membership(view(3, 2, i as u32 + 1), net.now)
            .unwrap();
    }
    for _ in 0..5 {
        net.advance(1_000_000_000);
    }
    assert!(net.nodes[1].node().view_behind());
    assert!(!net.nodes[0].node().view_behind());
    net.nodes[1]
        .node_mut()
        .set_membership(view(3, 2, 2), net.now)
        .unwrap();
    assert!(!net.nodes[1].node().view_behind());
}

/// The daemon tells of a view before it installs the disk states of it: the
/// node is behind until it has that view (§14.4).
#[test]
fn a_view_that_is_coming_is_a_newer_one() {
    let mut n = Node::new([1; 16]);
    assert!(!n.view_coming(1), "it has joined nothing yet");
    assert!(!n.view_behind());
    n.set_membership(view(3, 4, 1), 0).unwrap();
    // Settings alone changed, or the daemon is behind.
    assert!(!n.view_coming(4) && !n.view_coming(3));
    assert!(!n.view_behind());
    assert!(n.view_coming(6));
    assert!(n.view_behind());
    n.set_membership(view(3, 5, 1), 0).unwrap();
    assert!(n.view_behind());
    n.set_membership(view(3, 6, 1), 0).unwrap();
    assert!(!n.view_behind());
}

#[test]
fn view_changes() {
    let mut net = Net::new(3, 64);
    for i in 0..3 {
        net.nodes[i]
            .node_mut()
            .set_membership(view(2, 1, i as u32 + 1).clone(), net.now)
            .ok();
    }
    // Node 3 is not in the 2-node view: set_membership must have failed.
    assert!(net.nodes[2].node().local().is_none());
    net.pump();
    assert_eq!(net.nodes[0].node().status().peers.len(), 1);
    // Grow to 3 nodes.
    net.install(3, 2);
    assert!(net.all_up());
    // Stale and identical views.
    assert!(
        net.nodes[0]
            .node_mut()
            .set_membership(view(3, 1, 1), net.now)
            .is_err()
    );
    assert!(
        net.nodes[0]
            .node_mut()
            .set_membership(view(3, 2, 1), net.now)
            .is_ok()
    );
    // Shrink back to 2: node 3 is dropped by its peers.
    for i in 0..2 {
        net.nodes[i]
            .node_mut()
            .set_membership(view(2, 3, i as u32 + 1), net.now)
            .unwrap();
    }
    net.pump();
    assert_eq!(net.nodes[0].node().status().peers.len(), 1);
    assert_eq!(net.links.len(), 2);
}

#[test]
fn garbage_drops_connection_only() {
    let mut net = Net::new(2, 4096);
    net.install(2, 1);
    let acc = net.nodes[1].node_mut().on_accepted(net.now);
    net.nodes[1].node_mut().on_recv(acc, &[0xA5; 100], net.now);
    let mut closed = false;
    while let Some(Out::Net(a)) = net.nodes[1].pop() {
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

// ---- services over the in-memory network --------------------------------

mod svc {
    use super::*;
    use tess_core::svc::{FsRole, SECTOR, ServeOp};
    use tess_core::tok::TokClient;
    use tess_proto::ctl::{ServeNsds, ServedNsd};
    use tess_proto::types::{Mode, TessErr, TokenKey};
    use tess_proto::wire::{Bytes, Wire};

    const FS: [u8; 16] = [0xf5; 16];
    const KEY: TokenKey = TokenKey::FsGlobal { what: 1 };

    /// Three nodes up; node 1 runs the token server and serves an NSD
    /// backed by `disk`; every node has a token cache.
    struct Cluster {
        net: Net,
        disk: Vec<u8>,
        toks: Vec<TokClient>,
        /// `Out::Recover` seen per node.
        recover: Vec<(usize, NodeId)>,
        /// POSIX locks each node holds (what a mount keeps for reports).
        plocks: Vec<tess_core::plock::PlockTable>,
        /// Nodes whose embedder never answers a revoke (stuck mount).
        deaf: [bool; 3],
        /// The revokes deaf nodes got: (node index, from, xid).
        unanswered: Vec<(usize, NodeId, u64)>,
        /// Nodes whose answers to a `TokReport` stay in `late_reports`.
        slow: [bool; 3],
        /// Nodes that do not mount the file system.
        unmounted: [bool; 3],
        late_reports: Vec<LateReport>,
    }

    /// What a node held when it was asked, on its way to the server.
    struct LateReport {
        node: usize,
        from: NodeId,
        xid: u64,
        held: Vec<tess_proto::msg::HeldToken>,
        next: Option<u64>,
        locks: Vec<tess_proto::msg::Plock>,
        unreplayed: bool,
    }

    impl Cluster {
        fn new() -> Self {
            let mut net = Net::new(3, 100);
            net.install(3, 1);
            assert!(net.all_up());
            // Node 1 serves the tokens of FS.
            for i in 0..3 {
                net.nodes[i].update_roles(
                    &[FsRole {
                        fs_id: FS,
                        token_server: 1,
                        managers: Vec::new(),
                        slot_nodes: vec![1, 2, 3],
                        epoch: 0,
                    }],
                    &[],
                );
            }
            net.nodes[0].set_nsds(ServeNsds {
                nsds: vec![ServedNsd {
                    nsd_id: [9; 16],
                    dev: Bytes(Vec::from(&b"/dev/x"[..])),
                }],
            });
            let mut c = Self {
                net,
                disk: vec![0; 64 * 1024],
                toks: (0..3).map(|_| TokClient::new()).collect(),
                recover: Vec::new(),
                plocks: (0..3)
                    .map(|_| tess_core::plock::PlockTable::new())
                    .collect(),
                deaf: [false; 3],
                unanswered: Vec::new(),
                slow: [false; 3],
                unmounted: [false; 3],
                late_reports: Vec::new(),
            };
            // The token server collects everyone's (empty) reports.
            assert!(c.settle(0).is_empty());
            c
        }

        /// Deliver everything; act as the embedder for serve and revoke
        /// requests; return the completions of node `i`.
        fn settle(&mut self, i: usize) -> Vec<Out> {
            let mut done = Vec::new();
            for _ in 0..1000 {
                self.net.pump();
                let mut any = false;
                for n in 0..3 {
                    for o in std::mem::take(&mut self.net.outs[n]) {
                        any = true;
                        match o {
                            Out::Serve {
                                from,
                                xid,
                                op,
                                off,
                                len,
                                data,
                                ..
                            } => {
                                let (o, l) = (off as usize, len as usize);
                                let rd = match op {
                                    ServeOp::Read => self.disk[o..o + l].to_vec(),
                                    ServeOp::Write => {
                                        self.disk[o..o + l].copy_from_slice(&data);
                                        Vec::new()
                                    }
                                    _ => Vec::new(),
                                };
                                let size = self.disk.len() as u64;
                                self.net.nodes[n].serve_reply(
                                    from,
                                    xid,
                                    op,
                                    TessErr::Ok,
                                    &rd,
                                    size,
                                );
                            }
                            Out::Revoke {
                                from,
                                xid,
                                key,
                                want_mode,
                                ticket,
                                ..
                            } => {
                                if self.deaf[n] {
                                    self.unanswered.push((n, from, xid));
                                    continue;
                                }
                                let t = &mut self.toks[n];
                                let _ = t.begin_revoke(&key, true);
                                let rep = t.end_revoke(ticket, key, want_mode).to_vec().unwrap();
                                self.net.nodes[n].tok_revoke_reply(from, xid, &rep);
                            }
                            Out::Recover { node, .. } => self.recover.push((n, node)),
                            Out::Report {
                                from, xid, cursor, ..
                            } => {
                                let (mask, min_seq) = self.net.nodes[n].take_report_mask(from, xid);
                                let (held, next) =
                                    self.toks[n].report_page_for(from, mask, min_seq, cursor);
                                let locks = if cursor == 0 {
                                    self.plocks[n].of_node_mask(0, mask)
                                } else {
                                    Vec::new()
                                };
                                let r = LateReport {
                                    node: n,
                                    from,
                                    xid,
                                    held,
                                    next,
                                    locks,
                                    unreplayed: self.unmounted[n],
                                };
                                if self.slow[n] {
                                    self.late_reports.push(r);
                                } else {
                                    self.send_report(r);
                                }
                            }
                            o if n == i => done.push(o),
                            o => panic!("unexpected output on node {n}: {o:?}"),
                        }
                    }
                }
                if !any {
                    return done;
                }
            }
            panic!("services did not settle");
        }

        fn send_report(&mut self, r: LateReport) {
            self.net.nodes[r.node].tok_report_reply(
                r.from,
                r.xid,
                r.held,
                r.next,
                r.locks,
                r.unreplayed,
                false,
            );
        }

        /// Every node takes `role` in a new view, all members staying.
        fn change_role(&mut self, epoch: u64, role: &FsRole) {
            let now = self.net.now;
            for i in 0..3 {
                let v = view(3, epoch, i as u32 + 1);
                self.net.nodes[i].set_membership(v, now).unwrap();
            }
            for i in 0..3 {
                self.net.nodes[i].update_roles(core::slice::from_ref(role), &[]);
            }
        }

        fn acquire(&mut self, i: usize, mode: Mode) -> Mode {
            self.net.nodes[i].tok_acquire(7, 1, FS, KEY, mode);
            let out = self.settle(i);
            match out.as_slice() {
                [
                    Out::TokDone {
                        cookie: 7,
                        status: TessErr::Ok,
                        mode,
                        seq,
                        ..
                    },
                ] => {
                    self.toks[i].granted(KEY, *mode, *seq);
                    *mode
                }
                o => panic!("{o:?}"),
            }
        }
    }

    #[test]
    fn tokens_move_between_nodes() {
        let mut c = Cluster::new();
        // The token server is local to node 1: its own acquires loop back.
        assert_eq!(c.acquire(0, Mode::Xw), Mode::Xw);
        assert_eq!(c.acquire(1, Mode::Ro), Mode::Ro);
        assert_eq!(c.toks[0].mode(&KEY), Mode::Ro, "writer downgraded");
        assert_eq!(c.acquire(2, Mode::Ro), Mode::Ro);
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[0].mode(&KEY), Mode::Nl);
        assert_eq!(c.toks[1].mode(&KEY), Mode::Nl);
        assert_eq!(c.acquire(0, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[2].mode(&KEY), Mode::Nl);
    }

    /// A node giving up thousands of tokens at once (unmount after a
    /// busy run) reaches the server in several messages: none stays
    /// behind. One message of more than MAX_RELINQUISH keys used to be
    /// dropped whole.
    #[test]
    fn relinquish_of_many_tokens_clears_the_server() {
        let mut c = Cluster::new();
        let n = 3 * tess_proto::msg::MAX_RELINQUISH as u64 + 5;
        for ino in 0..n {
            let key = TokenKey::InodeRec { unit: ino };
            c.net.nodes[1].tok_acquire(ino + 100, 1, FS, key, Mode::Xw);
            let out = c.settle(1);
            assert!(
                matches!(
                    out.as_slice(),
                    [Out::TokDone {
                        status: TessErr::Ok,
                        ..
                    }]
                ),
                "{out:?}"
            );
        }
        assert_eq!(c.net.nodes[0].ts_held_by(&FS, 2).len() as u64, n);
        let given = (0..n)
            .map(|ino| (TokenKey::InodeRec { unit: ino }, u64::MAX))
            .collect();
        c.net.nodes[1].tok_relinquish(1, FS, given);
        assert!(c.settle(1).is_empty());
        assert!(c.net.nodes[0].ts_held_by(&FS, 2).is_empty());
    }

    /// A server that has stopped serving a disk still runs what came in for
    /// it: it answers no question about such a write by itself, and what it
    /// runs names the disk, not a place in a list that changes (§13.5).
    #[test]
    fn a_write_to_a_disk_not_served_any_more_is_settled_all_the_same() {
        let mut c = Cluster::new();
        let sent = c.net.nodes[2].nsd_write(1, 1, [9; 16], 0, &[7u8; 4096]);
        c.net.pump();
        assert!(c.net.outs[0].iter().any(|o| matches!(
            o,
            Out::Serve { nsd_id, op: ServeOp::Write, .. } if *nsd_id == [9; 16]
        )));
        c.net.outs[0].clear();
        c.net.nodes[0].set_nsds(ServeNsds { nsds: Vec::new() });
        c.net.nodes[2].cancel(1);
        c.net.nodes[2].nsd_settle(2, 1, [9; 16], sent);
        c.net.nodes[2].nsd_flush(3, 1, [9; 16]);
        c.net.pump();
        assert!(matches!(
            c.net.outs[0].as_slice(),
            [Out::Serve { op: ServeOp::Settle, off, .. }] if *off == sent
        ));
        assert!(matches!(
            c.net.outs[2].as_slice(),
            [Out::NsdDone {
                cookie: 3,
                status: TessErr::NotServed,
                ..
            }]
        ));
    }

    /// A write whose answer never came is settled by the xid it went out with,
    /// which need not be a multiple of a sector; so on the fast path (§13.5).
    #[test]
    fn a_write_is_settled_by_its_xid() {
        let mut c = Cluster::new();
        let data = vec![7u8; 4096];
        for cookie in 1..4 {
            let sent = c.net.nodes[2].nsd_write(cookie, 1, [9; 16], 0, &data);
            assert_ne!(sent, 0);
            c.net.pump();
            let w = std::mem::take(&mut c.net.outs[0]);
            assert!(w.iter().any(|o| matches!(
                o,
                Out::Serve { from: 3, xid, op: ServeOp::Write, .. } if *xid == sent
            )));
            // The connection is lost, or the call timed out: nobody waits.
            c.net.nodes[2].cancel(cookie);
            c.net.nodes[2].nsd_settle(100 + cookie, 1, [9; 16], sent);
            c.net.pump();
            let mut asked = 0;
            for o in std::mem::take(&mut c.net.outs[0]) {
                if let Out::Serve {
                    from: 3,
                    xid,
                    op: ServeOp::Settle,
                    off,
                    ..
                } = o
                {
                    assert_eq!(off, sent);
                    asked += 1;
                    c.net.nodes[0].serve_reply(3, xid, ServeOp::Settle, TessErr::Ok, &[], 0);
                }
            }
            assert_eq!(asked, 1);
            c.net.pump();
            assert!(c.settle(2).iter().any(|o| matches!(
                o,
                Out::NsdDone { cookie: k, status: TessErr::Ok, .. } if *k == 100 + cookie
            )));
        }

        use tess_core::svc::{
            decode_nsd_fast_reply, decode_nsd_fast_req, encode_nsd_fast_reply, encode_nsd_fast_req,
        };
        let xid = (1 << 63) | 12345;
        let (code, b) = encode_nsd_fast_req(ServeOp::Settle, [9; 16], xid, 0, 0).unwrap();
        let r = decode_nsd_fast_req(code, &b, 0).unwrap();
        assert_eq!((r.op, r.nsd_id, r.off), (ServeOp::Settle, [9; 16], xid));
        let (code, b) = encode_nsd_fast_reply(ServeOp::Settle, TessErr::Ok, 1, 0, 0, 0).unwrap();
        assert_eq!(
            decode_nsd_fast_reply(code, TessErr::Ok, &b, 0),
            (TessErr::Ok, 0)
        );
    }

    /// Expelling the FSM while it is replaying a failed node's journal
    /// immediately makes `recover_wanted` false so the replay stops writing (§15.2).
    #[test]
    fn expel_stops_active_recovery() {
        let mut c = Cluster::new();
        // Node 3 acquires a token so failing node 3 triggers recovery on FSM node 1.
        c.net.nodes[2].tok_acquire(1, 0, FS, KEY, Mode::Xw);
        let _ = c.settle(2);
        // Drop node 3 from view epoch 2 (2 members: nodes 1 and 2).
        let now = c.net.now;
        for i in 0..2 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 3);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[fs_role(1, &[])], &[3]);
        }
        let _ = c.settle(0);
        assert!(
            c.recover.contains(&(0, 3)),
            "expected Out::Recover for node 3 on node 1, got {:?}",
            c.recover
        );
        assert!(c.net.nodes[0].recover_wanted(FS, 3));
        c.net.nodes[0].expel();
        assert!(!c.net.nodes[0].recover_wanted(FS, 3));
    }

    #[test]
    fn nsd_read_write_remote_and_local() {
        let mut c = Cluster::new();
        let data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        c.net.nodes[2].nsd_write(1, 1, [9; 16], 8 * SECTOR, &data);
        let out = c.settle(2);
        assert!(
            matches!(
                out.as_slice(),
                [Out::NsdDone {
                    cookie: 1,
                    status: TessErr::Ok,
                    ..
                }]
            ),
            "{out:?}"
        );
        assert_eq!(&c.disk[4096..8192], &data[..]);
        for i in [0, 1, 2] {
            c.net.nodes[i].nsd_read(2, 1, [9; 16], 8 * SECTOR, 4096);
            match c.settle(i).as_slice() {
                [
                    Out::NsdDone {
                        status: TessErr::Ok,
                        data: d,
                        ..
                    },
                ] => assert_eq!(d, &data),
                o => panic!("{o:?}"),
            }
        }
        c.net.nodes[1].nsd_info(3, 1, [9; 16]);
        assert!(matches!(
            c.settle(1).as_slice(),
            [Out::NsdDone { size: 65536, .. }]
        ));
        // Unknown NSD and a server that does not serve it.
        c.net.nodes[1].nsd_read(4, 1, [8; 16], 0, 512);
        assert!(matches!(
            c.settle(1).as_slice(),
            [Out::NsdDone {
                status: TessErr::NotServed,
                ..
            }]
        ));
        c.net.nodes[0].nsd_read(5, 3, [9; 16], 0, 512);
        assert!(matches!(
            c.settle(0).as_slice(),
            [Out::NsdDone {
                status: TessErr::NotServed,
                ..
            }]
        ));
    }

    #[test]
    fn calls_fail_when_the_server_goes_down() {
        let mut c = Cluster::new();
        c.net.nodes[1].nsd_read(1, 1, [9; 16], 0, 512);
        // Node 1 dies before the request is delivered.
        c.net.nodes[0].node_mut().shutdown();
        c.net.dead[0] = true;
        let out = c.settle(1);
        assert!(
            out.iter().any(|o| matches!(
                o,
                Out::NsdDone {
                    cookie: 1,
                    status: TessErr::Shutdown,
                    ..
                }
            )),
            "{out:?}"
        );
        c.net.nodes[1].tok_acquire(2, 1, FS, KEY, Mode::Ro);
        let out = c.settle(1);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    status: TessErr::Shutdown,
                    ..
                }]
            ),
            "{out:?}"
        );
    }

    /// A holder whose transport is fine but whose mount never answers a
    /// revoke (§9.3): past the deadline the acquire fails (its
    /// caller retries) and the holder is reported unresponsive, for
    /// tesserad to have it declared failed.
    #[test]
    fn a_holder_that_never_answers_a_revoke_is_reported() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.deaf[2] = true;
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Ro);
        assert!(c.settle(1).is_empty());
        let step = 1_000_000_000;
        for k in 0..44 {
            c.net.advance(step);
            let now = c.net.now;
            for i in 0..3 {
                c.net.nodes[i].tick(now);
            }
            assert!(c.settle(1).is_empty(), "after {k} s");
            assert!(c.net.nodes[1].unresponsive().is_empty());
        }
        for _ in 0..2 {
            c.net.advance(step);
            let now = c.net.now;
            for i in 0..3 {
                c.net.nodes[i].tick(now);
            }
        }
        let out = c.settle(1);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    cookie: 9,
                    status: TessErr::Shutdown,
                    ..
                }]
            ),
            "{out:?}"
        );
        assert_eq!(c.net.nodes[1].unresponsive(), vec![3]);
        assert!(c.net.nodes[0].unresponsive().is_empty());
        // Reported for a minute, then forgotten.
        for _ in 0..61 {
            c.net.advance(step);
            let now = c.net.now;
            c.net.nodes[1].tick(now);
        }
        assert!(c.net.nodes[1].unresponsive().is_empty());
    }

    /// A holder slowed down by its disks (release13: a checkpoint's flush
    /// waited behind a saturated pool for over 45 s) says it is busy every
    /// 10 s (§9.3): it is not reported at the silence deadline, only once
    /// the revoke is 150 s old.
    #[test]
    fn a_busy_holder_is_reported_only_at_the_busy_limit() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.deaf[2] = true;
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Ro);
        assert!(c.settle(1).is_empty());
        let &[(2, from, xid)] = c.unanswered.as_slice() else {
            panic!("{:?}", c.unanswered);
        };
        assert_eq!(from, 2);
        let step = 1_000_000_000;
        let mut out = Vec::new();
        let mut secs = 0;
        while out.is_empty() && secs < 200 {
            c.net.advance(step);
            secs += 1;
            let now = c.net.now;
            for i in 0..3 {
                c.net.nodes[i].tick(now);
            }
            if secs % 10 == 0 {
                c.net.nodes[2].tok_revoke_busy(from, xid);
            }
            out = c.settle(1);
            if secs < 150 {
                assert!(out.is_empty(), "after {secs} s: {out:?}");
                assert!(c.net.nodes[1].unresponsive().is_empty(), "after {secs} s");
            }
        }
        assert!((150..=152).contains(&secs), "reported after {secs} s");
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    cookie: 9,
                    status: TessErr::Shutdown,
                    ..
                }]
            ),
            "{out:?}"
        );
        assert_eq!(c.net.nodes[1].unresponsive(), vec![3]);
    }

    /// Only the holder a revoke was sent to keeps it alive: a busy notice
    /// from another node for its xid is ignored.
    #[test]
    fn a_busy_notice_from_another_node_does_not_count() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.deaf[2] = true;
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Ro);
        assert!(c.settle(1).is_empty());
        let &[(_, from, xid)] = c.unanswered.as_slice() else {
            panic!("{:?}", c.unanswered);
        };
        let step = 1_000_000_000;
        for secs in 1..=46 {
            c.net.advance(step);
            let now = c.net.now;
            for i in 0..3 {
                c.net.nodes[i].tick(now);
            }
            if secs % 10 == 0 {
                c.net.nodes[0].tok_revoke_busy(from, xid);
            }
            let _ = c.settle(1);
        }
        assert_eq!(c.net.nodes[1].unresponsive(), vec![3]);
    }

    /// A mount that withdraws after an I/O error (§15.5) while its
    /// node stays up: the token server recovers its journal, others wait
    /// (`Recovering`) instead of taking its tokens, then get them; the
    /// withdraw is acknowledged once, and a second one changes nothing.
    #[test]
    fn a_withdrawn_mount_is_recovered_while_its_node_stays_up() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        // Node 3's mount withdraws: it forgets its tokens.
        c.toks[2] = TokClient::new();
        c.net.nodes[2].tok_withdraw(1, FS);
        assert!(c.settle(2).is_empty());
        assert!(c.net.nodes[2].withdraw_acked(&FS));
        assert_eq!(c.recover, vec![(0, 3)]);
        // Its tokens stay until the journal is replayed.
        c.net.nodes[1].tok_acquire(10, 1, FS, KEY, Mode::Xw);
        let out = c.settle(1);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    cookie: 10,
                    status: TessErr::Recovering,
                    ..
                }]
            ),
            "{out:?}"
        );
        // Again: nothing new to recover.
        c.net.nodes[2].tok_withdraw(1, FS);
        assert!(c.settle(2).is_empty());
        assert_eq!(c.recover, vec![(0, 3)]);
        c.net.nodes[0].recovered(FS, 3);
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
        // Unmounted: forgotten; a node holding nothing is not recovered.
        c.net.nodes[2].withdraw_forget(&FS);
        assert!(!c.net.nodes[2].withdraw_acked(&FS));
        c.net.nodes[2].tok_withdraw(1, FS);
        assert!(c.settle(2).is_empty());
        assert_eq!(c.recover, vec![(0, 3)]);
    }

    /// The token server role moves (§15.2) while a member cannot report
    /// (cut off): once that member is declared failed, the rebuild waits
    /// for the recovery of its journal instead of its report, and the
    /// file system serves again (chaos: the cut node held the role).
    #[test]
    fn a_rebuild_does_not_wait_for_a_member_that_failed() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Ro), Mode::Ro);
        c.net.frozen[2] = true;
        // Node 2 takes the role over; node 3 cannot report.
        for i in 0..2 {
            c.net.nodes[i].update_roles(
                &[FsRole {
                    fs_id: FS,
                    token_server: 2,
                    managers: Vec::new(),
                    slot_nodes: vec![1, 2, 3],
                    epoch: 0,
                }],
                &[],
            );
        }
        assert!(c.settle(1).is_empty());
        let st = c.net.nodes[1].status();
        assert!(
            st.ts.iter().any(|t| t.rebuilding && t.pending.contains(&3)),
            "{st:?}"
        );
        // Node 3 is declared failed.
        let now = c.net.now;
        for i in 0..2 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 3);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[fs_role(2, &[])], &[3]);
        }
        assert!(c.settle(1).is_empty());
        assert!(c.recover.contains(&(1, 3)), "{:?}", c.recover);
        c.net.nodes[1].recovered(FS, 3);
        let st = c.net.nodes[1].status();
        assert!(st.ts.iter().all(|t| !t.rebuilding), "{st:?}");
        c.net.nodes[0].tok_acquire(11, 2, FS, KEY, Mode::Xw);
        let out = c.settle(0);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    cookie: 11,
                    status: TessErr::Ok,
                    ..
                }]
            ),
            "{out:?}"
        );
    }

    /// A token server that was expelled and comes back as a new
    /// incarnation (chaos: cut off while it served the tokens) never
    /// recovers anyone from its stale table, itself least of all: the
    /// cluster did that while it was away, and a second replay of its
    /// journal would overwrite newer blocks.
    #[test]
    fn a_reborn_token_server_recovers_nobody() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(0, Mode::Xw), Mode::Xw);
        assert_eq!(c.acquire(2, Mode::Ro), Mode::Ro);
        // Node 1 (the token server) is back as incarnation 1, and node
        // 3 as incarnation 1 too (it failed meanwhile).
        let now = c.net.now;
        let mut v = view(3, 5, 1);
        for m in v.members.iter_mut() {
            if m.node == 1 || m.node == 3 {
                m.incarnation = 1;
            }
        }
        c.net.nodes[0].set_membership(v, now).unwrap();
        let _ = c.settle(0);
        assert!(c.recover.iter().all(|(n, _)| *n != 0), "{:?}", c.recover);
        assert!(!c.net.nodes[0].is_token_server(&FS));
    }

    #[test]
    fn frozen_holder_is_recovered_before_its_tokens_move() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.net.frozen[2] = true;
        // The revoke to the frozen holder never returns; the peer times
        // out and the acquire fails instead of hanging.
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Ro);
        assert!(c.settle(1).is_empty());
        for _ in 0..7 {
            c.net.advance(1_000_000_000);
        }
        let out = c.settle(1);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    cookie: 9,
                    status: TessErr::Shutdown,
                    ..
                }]
            ),
            "{out:?}"
        );
        // Node 3 is declared failed: the token server recovers it first.
        let now = c.net.now;
        for i in 0..2 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 3);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[fs_role(1, &[])], &[3]);
        }
        c.net.nodes[1].tok_acquire(10, 1, FS, KEY, Mode::Ro);
        let out = c.settle(1);
        assert_eq!(c.recover, vec![(0, 3)]);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    cookie: 10,
                    status: TessErr::Recovering,
                    ..
                }]
            ),
            "{out:?}"
        );
        c.net.nodes[0].recovered(FS, 3);
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
        // A node that comes back as a new incarnation is recovered again
        // only if it held something.
        let now = c.net.now;
        for i in 0..2 {
            let mut v = view(3, 3, i as u32 + 1);
            v.members.retain(|m| m.node != 3);
            c.net.nodes[i].set_membership(v, now).unwrap();
        }
        c.settle(1);
        assert_eq!(c.recover.len(), 1);
    }

    #[test]
    fn token_server_moves_and_rebuilds_from_reports() {
        let mut c = Cluster::new();
        const K2: TokenKey = TokenKey::Range { ino: 77 };
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
        // Node 3 holds a second key in RO.
        c.net.nodes[2].tok_acquire(8, 1, FS, K2, Mode::Ro);
        match c.settle(2).as_slice() {
            [
                Out::TokDone {
                    status: TessErr::Ok,
                    mode,
                    seq,
                    ..
                },
            ] => c.toks[2].granted(K2, *mode, *seq),
            o => panic!("{o:?}"),
        }
        // Node 1 (the token server) dies; node 2 takes the role.
        c.net.nodes[0].node_mut().shutdown();
        c.net.dead[0] = true;
        c.settle(1);
        let now = c.net.now;
        for i in 1..3 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 1);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(
                &[FsRole {
                    fs_id: FS,
                    token_server: 2,
                    managers: Vec::new(),
                    slot_nodes: vec![1, 2, 3],
                    epoch: 0,
                }],
                &[1],
            );
        }
        // Until node 1's journal is replayed nothing is granted.
        c.net.nodes[2].tok_acquire(9, 2, FS, KEY, Mode::Ro);
        let out = c.settle(2);
        assert_eq!(c.recover, vec![(1, 1)]);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    status: TessErr::Recovering,
                    ..
                }]
            ),
            "{out:?}"
        );
        c.net.nodes[1].recovered(FS, 1);
        // The rebuilt table knows node 2's XW and node 3's RO.
        assert!(c.net.nodes[1].is_token_server(&FS));
        c.net.nodes[2].tok_acquire(10, 2, FS, KEY, Mode::Ro);
        match c.settle(2).as_slice() {
            [
                Out::TokDone {
                    status: TessErr::Ok,
                    mode: Mode::Ro,
                    ..
                },
            ] => {}
            o => panic!("{o:?}"),
        }
        assert_eq!(c.toks[1].mode(&KEY), Mode::Ro, "the XW holder was revoked");
        c.net.nodes[1].tok_acquire(11, 2, FS, K2, Mode::Xw);
        match c.settle(1).as_slice() {
            [
                Out::TokDone {
                    status: TessErr::Ok,
                    mode: Mode::Xw,
                    ..
                },
            ] => {}
            o => panic!("{o:?}"),
        }
        assert_eq!(c.toks[2].mode(&K2), Mode::Nl, "the RO holder was revoked");
        // The old server, if it came back with stale state, refuses.
        assert!(!c.net.nodes[2].is_token_server(&FS));
    }

    /// A node that takes over partitions twice in a row asks again for all of
    /// them. The answer to its first question names no token of the partitions
    /// taken over second: it must not count as the node's report of those.
    #[test]
    fn a_report_counts_only_for_the_partitions_asked_for() {
        let mut c = Cluster::new_sharded(1, vec![1, 2, 3]);
        let k = TokenKey::InodeObj {
            ino: ino_on_mgr(&[1, 2, 3], 1),
        };
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
        let role = |managers| FsRole {
            fs_id: FS,
            token_server: 1,
            managers,
            slot_nodes: vec![1, 2, 3],
            epoch: 0,
        };
        // Node 2 takes over partitions of node 3; node 1's answer is slow.
        c.slow[0] = true;
        c.change_role(2, &role(vec![1, 2]));
        c.settle(0);
        let first = c.late_reports.iter().position(|r| r.from == 2).unwrap();
        let first = c.late_reports.remove(first);
        // Then those of node 1, `k`'s among them.
        c.change_role(3, &role(vec![2]));
        c.send_report(first);
        c.settle(0);
        c.slow[0] = false;
        for r in std::mem::take(&mut c.late_reports) {
            c.send_report(r);
        }
        c.settle(0);
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[0].mode(&k), Mode::Nl, "two nodes hold {k:?} in XW");
    }

    /// The role leaves a node and comes back while a report it asked for the
    /// first time is on its way: tokens granted in between are not in it.
    #[test]
    fn a_report_of_an_earlier_term_does_not_count() {
        let mut c = Cluster::new();
        let role = |token_server| FsRole {
            fs_id: FS,
            token_server,
            managers: Vec::new(),
            slot_nodes: vec![1, 2, 3],
            epoch: 0,
        };
        c.slow[2] = true;
        c.change_role(2, &role(2));
        c.settle(0);
        let old = c.late_reports.pop().unwrap();
        assert_eq!((old.node, old.from, old.held.len()), (2, 2, 0));
        c.slow[2] = false;
        c.change_role(3, &role(1));
        c.settle(0);
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.slow[2] = true;
        c.change_role(4, &role(2));
        c.send_report(old);
        c.settle(0);
        c.slow[2] = false;
        for r in std::mem::take(&mut c.late_reports) {
            c.send_report(r);
        }
        c.settle(0);
        c.net.nodes[0].tok_acquire(7, 2, FS, KEY, Mode::Xw);
        let out = c.settle(0);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    status: TessErr::Ok,
                    mode: Mode::Xw,
                    ..
                }]
            ),
            "{out:?}"
        );
        assert_eq!(
            c.toks[2].mode(&KEY),
            Mode::Nl,
            "two nodes hold the key in XW"
        );
    }

    /// The daemon installs only the newest view. A manager that missed one in
    /// which another node had its partitions does not know what that node
    /// granted: its table is no longer good.
    #[test]
    fn a_manager_that_missed_a_view_rebuilds_its_table() {
        // Node 3 is the file system manager throughout.
        let mut c = Cluster::new_sharded(3, vec![1]);
        let k = TokenKey::InodeObj { ino: 100 };
        let role = |manager| FsRole {
            fs_id: FS,
            token_server: 3,
            managers: vec![manager],
            slot_nodes: vec![1, 2, 3],
            epoch: 0,
        };
        // Nodes 2 and 3 are at view 2, where node 2 has the partitions; node
        // 1 still is at view 1.
        let now = c.net.now;
        for i in 1..3 {
            let v = view(3, 2, i as u32 + 1);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[role(2)], &[]);
        }
        c.settle(0);
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        // View 3 gives them back to node 1, which never saw view 2.
        c.change_role(3, &role(1));
        c.settle(0);
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[2].mode(&k), Mode::Nl, "two nodes hold {k:?} in XW");
    }

    /// The daemon hands over the roles of a view before the view itself. The
    /// manager of the old view goes on granting until it has the new one.
    #[test]
    fn a_new_manager_asks_for_reports_in_its_own_view() {
        let mut c = Cluster::new();
        let role = FsRole {
            fs_id: FS,
            token_server: 2,
            managers: Vec::new(),
            slot_nodes: vec![1, 2, 3],
            epoch: 2,
        };
        c.net.nodes[1].update_roles(core::slice::from_ref(&role), &[]);
        c.settle(0);
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.change_role(2, &role);
        c.settle(0);
        c.net.nodes[0].tok_acquire(7, 2, FS, KEY, Mode::Xw);
        let out = c.settle(0);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    status: TessErr::Ok,
                    ..
                }]
            ),
            "{out:?}"
        );
        assert_eq!(
            c.toks[2].mode(&KEY),
            Mode::Nl,
            "two nodes hold the key in XW"
        );
    }

    /// Node 3 fails and rejoins. Before its journal is replayed the manager
    /// fails too: the next one must still see to the replay before it grants
    /// what node 3 held.
    #[test]
    fn a_rejoined_node_is_recovered_by_the_next_manager() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        let role = |token_server, epoch| FsRole {
            fs_id: FS,
            token_server,
            managers: Vec::new(),
            slot_nodes: vec![1, 2, 3],
            epoch,
        };
        let now = c.net.now;
        for i in 0..2 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 3);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[role(1, 2)], &[3]);
        }
        c.settle(0);
        assert_eq!(c.recover, vec![(0, 3)], "node 1 is to replay the journal");
        // Node 3 is back, having forgotten its tokens; node 1 is gone.
        c.toks[2] = TokClient::new();
        c.unmounted[2] = true;
        c.net.nodes[0].node_mut().shutdown();
        c.net.dead[0] = true;
        for i in 1..3 {
            let mut v = view(3, 3, i as u32 + 1);
            v.members.retain(|m| m.node != 1);
            v.members[1].incarnation = 1;
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[role(2, 3)], &[1]);
        }
        // The connection was reset with the new incarnation: asked again.
        for _ in 0..3 {
            c.net.advance(1_000_000_000);
            let now = c.net.now;
            c.net.nodes[1].tick(now);
            c.settle(1);
        }
        assert!(c.recover.contains(&(1, 1)), "{:?}", c.recover);
        assert!(c.recover.contains(&(1, 3)), "{:?}", c.recover);
        c.net.nodes[1].recovered(FS, 1);
        c.net.nodes[1].tok_acquire(9, 2, FS, KEY, Mode::Xw);
        let refused = [Out::TokDone {
            cookie: 9,
            status: TessErr::Recovering,
            mode: Mode::Nl,
            seq: 0,
            range: tess_proto::types::Range64::FULL,
        }];
        assert_eq!(c.settle(1), refused, "its journal is not replayed yet");
        c.net.nodes[1].recovered(FS, 3);
        assert_eq!(c.acquire_auto(1, KEY, Mode::Xw), Mode::Xw);
    }

    /// View `epoch` with `members` (node, incarnation) and `role`.
    fn new_view(c: &mut Cluster, epoch: u64, members: &[(u32, u32)], role: &FsRole, gone: &[u32]) {
        let now = c.net.now;
        for &(n, _) in members {
            let mut v = view(3, epoch, n);
            v.members.retain(|m| members.iter().any(|x| x.0 == m.node));
            for m in &mut v.members {
                m.incarnation = members.iter().find(|x| x.0 == m.node).unwrap().1;
            }
            c.net.nodes[n as usize - 1].set_membership(v, now).unwrap();
        }
        for &(n, _) in members {
            c.net.nodes[n as usize - 1].update_roles(core::slice::from_ref(role), gone);
        }
    }

    fn tick(c: &mut Cluster, i: usize) -> Vec<Out> {
        let mut out = Vec::new();
        for _ in 0..3 {
            c.net.advance(1_000_000_000);
            let now = c.net.now;
            for n in 0..3 {
                if !c.net.dead[n] {
                    c.net.nodes[n].tick(now);
                }
            }
            out.extend(c.settle(i));
        }
        out
    }

    fn fs_role(token_server: u32, managers: &[u32]) -> FsRole {
        FsRole {
            fs_id: FS,
            token_server,
            managers: managers.to_vec(),
            slot_nodes: vec![1, 2, 3],
            epoch: 0,
        }
    }

    fn refused(out: &[Out]) -> bool {
        matches!(
            out,
            [Out::TokDone {
                status: TessErr::Recovering,
                ..
            }]
        )
    }

    /// The manager loses its role while it replays a journal: the next one
    /// does not start before it has stopped.
    #[test]
    fn two_managers_do_not_replay_one_journal_at_a_time() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        let both = [(1, 0), (2, 0)];
        new_view(&mut c, 2, &both, &fs_role(1, &[]), &[3]);
        c.settle(0);
        assert_eq!(c.recover, vec![(0, 3)]);
        assert!(c.net.nodes[0].recover_wanted(FS, 3));
        new_view(&mut c, 3, &both, &fs_role(2, &[]), &[]);
        tick(&mut c, 0);
        assert_eq!(c.recover, vec![(0, 3)], "node 1 still replays it");
        assert!(!c.net.nodes[0].recover_wanted(FS, 3));
        c.net.nodes[0].recover_stopped(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.recover, vec![(0, 3), (1, 3)]);
        c.net.nodes[1].recovered(FS, 3);
        assert_eq!(c.acquire_auto(0, KEY, Mode::Xw), Mode::Xw);
    }

    /// It has the role again before the replay stopped: that one does not
    /// count, as the node may have come back and failed again meanwhile.
    #[test]
    fn a_replay_of_an_earlier_term_does_not_count() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        let both = [(1, 0), (2, 0)];
        new_view(&mut c, 2, &both, &fs_role(1, &[]), &[3]);
        c.settle(0);
        new_view(&mut c, 3, &both, &fs_role(2, &[]), &[]);
        c.settle(0);
        new_view(&mut c, 4, &both, &fs_role(1, &[]), &[]);
        tick(&mut c, 0);
        assert!(!c.net.nodes[0].recover_wanted(FS, 3));
        assert_eq!(c.recover, vec![(0, 3)]);
        // It ended well nevertheless.
        c.net.nodes[0].recovered(FS, 3);
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Xw);
        assert!(refused(&c.settle(1)), "granted before the second replay");
        assert_eq!(c.recover, vec![(0, 3), (0, 3)]);
        assert!(c.net.nodes[0].recover_wanted(FS, 3));
        c.net.nodes[0].recovered(FS, 3);
        assert_eq!(c.acquire_auto(1, KEY, Mode::Xw), Mode::Xw);
    }

    /// A manager that gains partitions learns from the file system manager
    /// whom that one recovers: a member that is back holds nothing itself.
    #[test]
    fn a_new_partition_manager_waits_for_recoveries_under_way() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        new_view(&mut c, 2, &[(1, 0), (2, 0)], &fs_role(1, &[2]), &[3]);
        c.settle(0);
        assert_eq!(c.recover, vec![(0, 3)]);
        // Node 3 is back and is to manage the partitions itself.
        c.toks[2] = TokClient::new();
        c.unmounted[2] = true;
        new_view(&mut c, 3, &[(1, 0), (2, 0), (3, 1)], &fs_role(1, &[3]), &[]);
        tick(&mut c, 0);
        c.net.nodes[1].tok_acquire(9, 3, FS, k, Mode::Xw);
        assert!(refused(&c.settle(1)), "its journal is not replayed yet");
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(1, k, Mode::Xw), Mode::Xw);
    }

    /// While the file system manager asks the others what a failed node
    /// held, it keeps the node out; if that was nothing, it lets it in.
    #[test]
    fn a_failed_node_stays_out_while_the_shards_are_asked() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        new_view(&mut c, 2, &[(1, 0), (2, 0)], &fs_role(1, &[2]), &[3]);
        assert!(c.net.nodes[0].is_recovering(&FS, 3), "asked, not answered");
        tick(&mut c, 0);
        assert!(!c.net.nodes[0].is_recovering(&FS, 3));
        assert_eq!(c.recover, vec![], "it held nothing");
    }

    /// A server behind the view of the node that asks does not know who
    /// failed in it.
    #[test]
    fn a_server_behind_the_view_of_a_node_grants_nothing() {
        let mut c = Cluster::new();
        let now = c.net.now;
        c.net.nodes[1].set_membership(view(3, 2, 2), now).unwrap();
        c.net.nodes[1].update_roles(&[fs_role(1, &[])], &[]);
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Xw);
        assert!(refused(&c.settle(1)));
        c.net.nodes[0].set_membership(view(3, 2, 1), now).unwrap();
        c.net.nodes[0].update_roles(&[fs_role(1, &[])], &[]);
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
    }

    /// A token given back by a node in a newer view is not handed to one that
    /// has not heard of it: the first may have written past a disk that is
    /// down in its view, and the other would read that disk (§12.3).
    #[test]
    fn a_server_that_heard_of_a_newer_view_grants_nothing() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
        let now = c.net.now;
        c.net.nodes[1].set_membership(view(3, 2, 2), now).unwrap();
        c.net.nodes[1].update_roles(&[fs_role(1, &[])], &[]);
        let seq = c.toks[1].shed(&KEY, false).unwrap();
        c.net.nodes[1].tok_relinquish(1, FS, vec![(KEY, seq)]);
        assert!(c.settle(1).is_empty());
        assert!(c.net.nodes[0].ts_held_by(&FS, 2).is_empty());

        // Node 3 and the server are both in the first view still.
        c.net.nodes[2].tok_acquire(9, 1, FS, KEY, Mode::Ro);
        let out = c.settle(2);
        assert!(refused(&out), "node 3 knows of no newer view: {out:?}");
        assert!(!c.net.nodes[2].node().view_behind());

        // Granted once both are in the new one.
        for i in [0, 2] {
            let v = view(3, 2, i as u32 + 1);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[fs_role(1, &[])], &[]);
        }
        assert_eq!(c.acquire(2, Mode::Ro), Mode::Ro);
    }

    /// The holder comes to a newer view before it answers a revoke, and may
    /// have written past a disk that is down there. The one that asked has
    /// heard of that view by the answer: it does not take the token, which it
    /// could hand on under its old view (§12.3).
    #[test]
    fn a_node_that_heard_of_a_newer_view_takes_no_token() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
        c.deaf[1] = true;
        c.net.nodes[2].tok_acquire(9, 1, FS, KEY, Mode::Ro);
        assert!(c.settle(2).is_empty());
        let (n, from, xid) = c.unanswered[0];
        let now = c.net.now;
        c.net.nodes[1].set_membership(view(3, 2, 2), now).unwrap();
        c.net.nodes[1].update_roles(&[fs_role(1, &[])], &[]);
        let _ = c.toks[1].begin_revoke(&KEY, true);
        let rep = c.toks[1].end_revoke(1, KEY, Mode::Nl).to_vec().unwrap();
        c.net.nodes[n].tok_revoke_reply(from, xid, &rep);
        let out = c.settle(2);
        assert!(refused(&out), "node 3 is behind: {out:?}");
        assert!(c.net.nodes[2].node().view_behind());
        // The server was not told: whoever asks next is sent to the holder.
        assert!(!c.net.nodes[0].node().view_behind());
        assert!(c.net.nodes[0].ts_held_by(&FS, 3).is_empty());
        assert_eq!(c.net.nodes[0].ts_held_by(&FS, 2), [(KEY, Mode::Xw)]);

        // It asks for none either, and gets it in the new view.
        c.net.nodes[2].tok_acquire(10, 1, FS, KEY, Mode::Ro);
        assert!(refused(&std::mem::take(&mut c.settle(2))));
        c.deaf[1] = false;
        for i in [0, 2] {
            let v = view(3, 2, i as u32 + 1);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(&[fs_role(1, &[])], &[]);
        }
        assert_eq!(c.acquire(2, Mode::Ro), Mode::Ro);
    }

    /// A node that hears of a newer view while its request is under way takes
    /// neither the token nor the extras granted with it. The manager counts
    /// them held, and still finds its way: whoever asks for them next gets
    /// them, and so does the node itself in the new view.
    #[test]
    fn a_grant_refused_for_a_newer_view_is_in_nobodys_way() {
        let mut c = Cluster::new();
        let extra = TokenKey::InodeRec { unit: 77 };
        // It holds the extra in a lower mode, and goes on doing so.
        c.net.nodes[2].tok_acquire(8, 1, FS, extra, Mode::Ro);
        let out = c.settle(2);
        let [Out::TokDone { seq, .. }] = out.as_slice() else {
            panic!("{out:?}");
        };
        c.toks[2].granted(extra, Mode::Ro, *seq);

        c.net.nodes[2].tok_acquire_with(9, 1, FS, KEY, Mode::Xw, vec![(extra, Mode::Xw)]);
        assert!(c.net.nodes[2].node_mut().view_coming(2));
        let out = c.settle(2);
        assert!(refused(&out), "granted before it is there: {out:?}");
        assert!(c.net.nodes[2].take_extras(9).is_empty());
        assert_eq!(c.net.nodes[0].ts_held_by(&FS, 3).len(), 2);
        assert_eq!(c.toks[2].mode(&extra), Mode::Ro);

        // A reader of the extra finds the reader that is left.
        assert_eq!(c.acquire(1, Mode::Xw), Mode::Xw);
        c.net.nodes[1].tok_acquire(9, 1, FS, extra, Mode::Ro);
        let out = c.settle(1);
        assert!(
            matches!(
                out.as_slice(),
                [Out::TokDone {
                    status: TessErr::Ok,
                    ..
                }]
            ),
            "{out:?}"
        );
        assert_eq!(c.toks[2].mode(&extra), Mode::Ro);
        assert_eq!(
            c.net.nodes[0].ts_held_by(&FS, 3),
            [(extra, Mode::Ro)],
            "as its answer said"
        );

        c.change_role(2, &fs_role(1, &[]));
        assert!(c.settle(0).is_empty());
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
    }

    /// An expelled node has dropped its tokens, but its journal still names
    /// them: it must not answer a revoke as if nothing was held (§14.5).
    #[test]
    fn an_expelled_node_does_not_give_its_tokens_up() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.net.nodes[2].expel();
        c.toks[2] = TokClient::new();
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Xw);
        let out = c.settle(1);
        assert!(refused(&out), "its journal is not replayed: {out:?}");
    }

    /// The same if it comes back before it answers a revoke, or a manager's
    /// question, that it got before it was expelled.
    #[test]
    fn a_returned_node_does_not_answer_for_its_last_life() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.deaf[2] = true;
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Xw);
        assert!(c.settle(1).is_empty());
        let (n, from, xid) = c.unanswered[0];
        c.net.nodes[2].expel();
        c.toks[2] = TokClient::new();
        // The others have not heard of it.
        let mut v = view(3, 2, 3);
        v.members[2].incarnation = 1;
        let now = c.net.now;
        c.net.nodes[2].set_membership(v, now).unwrap();
        let t = &mut c.toks[2];
        let _ = t.begin_revoke(&KEY, true);
        let rep = t.end_revoke(1, KEY, Mode::Nl).to_vec().unwrap();
        c.net.nodes[n].tok_revoke_reply(from, xid, &rep);
        let out = c.settle(1);
        assert!(refused(&out), "its journal is not replayed: {out:?}");
    }

    /// The manager of the file system changes before it replayed the journal
    /// of a withdrawn mount: the node withdraws again, to the new one, and a
    /// late answer to an unmounted one marks nothing (§15.5).
    #[test]
    fn a_withdraw_is_repeated_to_the_next_manager() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        c.toks[2] = TokClient::new();
        c.unmounted[2] = true;
        c.net.nodes[2].tok_withdraw(0, FS);
        c.settle(2);
        assert!(c.net.nodes[2].withdraw_acked(&FS));
        assert_eq!(c.recover, vec![(0, 3)]);
        let all = [(1, 0), (2, 0), (3, 0)];
        new_view(&mut c, 2, &all, &fs_role(2, &[]), &[]);
        assert!(!c.net.nodes[2].withdraw_acked(&FS), "taken by the old one");
        c.net.nodes[0].recover_stopped(FS, 3);
        tick(&mut c, 2);
        assert!(c.net.nodes[2].withdraw_acked(&FS));
        assert!(c.recover.contains(&(1, 3)), "{:?}", c.recover);
        c.net.nodes[2].withdraw_forget(&FS);
        c.net.nodes[2].tok_withdraw(0, FS);
        c.net.nodes[2].withdraw_forget(&FS);
        c.settle(2);
        assert!(!c.net.nodes[2].withdraw_acked(&FS));
    }

    /// A mount that withdrew is hidden from revokes, or gone: the embedder
    /// says "nothing held", and the node refuses that until the manager took
    /// the withdraw. It goes on without the mount (§15.5).
    #[test]
    fn a_withdrawn_mount_gives_nothing_up_before_its_withdraw_is_taken() {
        for gone in [false, true] {
            let mut c = Cluster::new();
            assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
            c.net.nodes[2].withdraw_begin(FS);
            c.toks[2] = TokClient::new();
            c.unmounted[2] = true;
            c.net.nodes[2].tok_relinquish(0, FS, vec![(KEY, u64::MAX)]);
            // Its last writes have not ended: the manager is not told.
            tick(&mut c, 1);
            assert!(c.recover.is_empty());
            c.net.nodes[1].tok_acquire(77, 0, FS, KEY, Mode::Xw);
            let out = c.settle(1);
            assert!(refused(&out), "its journal is not replayed: {out:?}");
            assert!(c.net.nodes[2].withdraw_pending(&FS));
            if gone {
                c.net.nodes[2].withdraw_forget(&FS);
            } else {
                c.net.nodes[2].tok_withdraw(0, FS);
            }
            tick(&mut c, 2);
            assert!(!c.net.nodes[2].withdraw_pending(&FS));
            assert_eq!(c.net.nodes[2].withdraw_acked(&FS), !gone);
            assert_eq!(c.recover, vec![(0, 3)]);
        }
    }

    /// A member behind the view of a new manager of the file system could
    /// still withdraw to the old one: it reports when it is at that view.
    #[test]
    fn a_member_reports_to_a_new_manager_in_its_view() {
        let mut c = Cluster::new();
        let now = c.net.now;
        c.net.nodes[1].set_membership(view(3, 2, 2), now).unwrap();
        c.net.nodes[1].update_roles(&[fs_role(2, &[])], &[]);
        tick(&mut c, 1);
        let waits = |c: &Cluster| {
            let st = c.net.nodes[1].status();
            st.ts.iter().any(|t| t.pending.contains(&3))
        };
        assert!(waits(&c));
        for n in [1, 3] {
            let node = &mut c.net.nodes[n as usize - 1];
            node.set_membership(view(3, 2, n), now).unwrap();
            node.update_roles(&[fs_role(2, &[])], &[]);
        }
        tick(&mut c, 1);
        assert!(!waits(&c));
    }

    /// Calls made before and after a restart have different ids.
    #[test]
    fn call_ids_differ_between_boots() {
        let id = |boot: u8| {
            let mut n = Node::new([boot; 16]);
            n.set_membership(view(1, 1, 1), 1).unwrap();
            let (svc, op) = tess_proto::catalog::Op::TokReport.code();
            n.call(1, svc, op, &[], &[]).unwrap()
        };
        assert_ne!(id(1), id(2));
        assert!(id(0xff) < 1 << 62, "the bit of the fast NSD path");
    }

    /// The holder restarts while an acquire is under way. The node that asks
    /// hears of it, the server does not yet: that the new incarnation holds
    /// nothing says nothing of the journal of the old one.
    #[test]
    fn a_retry_is_of_the_view_the_revoke_was_made_in() {
        let mut c = Cluster::new();
        assert_eq!(c.acquire(2, Mode::Xw), Mode::Xw);
        // Under way to the server as the view changes.
        c.net.nodes[1].tok_acquire(9, 1, FS, KEY, Mode::Xw);
        while let Some(Out::Net(a)) = c.net.nodes[1].pop() {
            c.net.apply(1, a);
        }
        let request = std::mem::take(&mut c.net.wire);
        assert!(!request.is_empty());
        c.toks[2] = TokClient::new();
        let now = c.net.now;
        for n in [2, 3] {
            let mut v = view(3, 2, n);
            v.members[2].incarnation = 1;
            let node = &mut c.net.nodes[n as usize - 1];
            node.set_membership(v, now).unwrap();
            node.update_roles(&[fs_role(1, &[])], &[]);
        }
        assert!(tick(&mut c, 1).is_empty());
        c.net.wire = request;
        let out = c.settle(1);
        assert!(refused(&out), "the server does not know of the failure");
    }

    /// A node restarted, and the view told of it. That it connects with
    /// another boot id afterwards is no second failure.
    #[test]
    fn a_late_connection_of_a_restarted_node_is_no_failure() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        c.net.nodes[2].node_mut().shutdown();
        c.net.dead[2] = true;
        c.settle(0);
        let now = c.net.now;
        for n in [1, 2] {
            let mut v = view(3, 2, n);
            v.members[2].incarnation = 1;
            let node = &mut c.net.nodes[n as usize - 1];
            node.set_membership(v, now).unwrap();
            node.update_roles(&[fs_role(1, &[2])], &[3]);
        }
        tick(&mut c, 0);
        assert_eq!(c.recover, vec![(0, 3)]);
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        // Only now does it come up.
        c.net.nodes[2] = Services::new(Node::new([0x33; 16]));
        c.net.dead[2] = false;
        c.toks[2] = TokClient::new();
        let now = c.net.now;
        let mut v = view(3, 2, 3);
        v.members[2].incarnation = 1;
        c.net.nodes[2].set_membership(v, now).unwrap();
        c.net.nodes[2].update_roles(&[fs_role(1, &[2])], &[]);
        tick(&mut c, 0);
        assert_eq!(c.recover, vec![(0, 3)], "recovered a second time");
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
    }

    /// A holder restarts, and a manager notices before the new file system
    /// manager does. That one says that it recovers nobody: it does not know
    /// yet, and the holder's journal is not replayed.
    #[test]
    fn a_restart_the_manager_has_not_heard_of_is_not_forgotten() {
        let mut c = Cluster::new_sharded(2, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        let role = FsRole {
            epoch: 2,
            ..fs_role(1, &[2])
        };
        let install = |c: &mut Cluster, n: u32| {
            let now = c.net.now;
            let node = &mut c.net.nodes[n as usize - 1];
            node.update_roles(core::slice::from_ref(&role), &[]);
            node.set_membership(view(3, 2, n), now).unwrap();
            node.update_roles(core::slice::from_ref(&role), &[]);
        };
        // Node 1 has the role now, and node 3 tells it what it holds.
        install(&mut c, 1);
        install(&mut c, 3);
        tick(&mut c, 0);
        // Node 3 restarts; only node 2, which is behind, hears of it.
        c.net.nodes[2].node_mut().shutdown();
        c.net.dead[2] = true;
        c.settle(0);
        c.net.cut = Some((0, 2));
        c.net.nodes[2] = Services::new(Node::new([0x33; 16]));
        c.net.dead[2] = false;
        c.toks[2] = TokClient::new();
        c.unmounted[2] = true;
        install(&mut c, 3);
        tick(&mut c, 0);
        install(&mut c, 2);
        tick(&mut c, 0);
        assert!(c.recover.is_empty());
        c.net.nodes[0].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(0);
        assert!(refused(&out), "its journal is not replayed: {out:?}");
        // Then the manager hears of it too.
        c.net.cut = None;
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.recover, vec![(0, 3)]);
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
    }

    /// A node fails holding a token, comes back, and says that it holds
    /// nothing to a manager that rebuilds its table. That one then gets the
    /// file system too, and the node fails again: the table still being
    /// rebuilt waits for the journal like those it gained.
    #[test]
    fn a_table_being_rebuilt_waits_for_a_new_managers_recovery() {
        let mut c = Cluster::new_sharded(1, vec![1]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        let install = |c: &mut Cluster, n: u32, epoch: u64, fsm: u32, x: bool, gone: &[u32]| {
            let role = FsRole {
                epoch,
                ..fs_role(fsm, &[if epoch == 2 { 1 } else { 2 }])
            };
            let now = c.net.now;
            let mut v = view(3, epoch, n);
            v.members[2].incarnation = 1;
            if !x {
                v.members.pop();
            }
            let node = &mut c.net.nodes[n as usize - 1];
            node.update_roles(core::slice::from_ref(&role), &[]);
            node.set_membership(v, now).unwrap();
            node.update_roles(core::slice::from_ref(&role), gone);
        };
        // It is gone in view 2 and back in view 3, of which node 1 does not
        // hear.
        c.net.frozen[0] = true;
        c.net.dead[2] = true;
        install(&mut c, 2, 2, 1, false, &[3]);
        tick(&mut c, 1);
        c.net.dead[2] = false;
        c.net.nodes[2] = Services::new(Node::new([0x33; 16]));
        c.toks[2] = TokClient::new();
        c.unmounted[2] = true;
        install(&mut c, 2, 3, 1, true, &[]);
        install(&mut c, 3, 3, 1, true, &[]);
        tick(&mut c, 1);
        let st = c.net.nodes[1].status();
        assert!(st.ts.iter().any(|t| t.pending == [1]), "{:?}", st.ts);
        // And gone in view 4.
        c.net.dead[2] = true;
        c.net.frozen[0] = false;
        install(&mut c, 1, 4, 2, false, &[3]);
        install(&mut c, 2, 4, 2, false, &[3]);
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.recover, vec![(1, 3)]);
        c.net.nodes[0].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(0);
        assert!(refused(&out), "its journal is not replayed: {out:?}");
        c.net.nodes[1].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
    }

    /// Who is a member as which incarnation, of the module with which boot id
    /// (its bytes; 0: not recorded).
    type Lives = [(u32, u32, u8); 3];
    const FIRST: Lives = [(1, 0, 1), (2, 0, 2), (3, 0, 3)];

    /// View `epoch` with the boot ids recorded, as node `n` gets it.
    fn lives_view(epoch: u64, n: u32, lives: &Lives) -> Membership {
        let mut v = view(3, epoch, n);
        for (m, &(node, inc, boot)) in v.members.iter_mut().zip(lives) {
            assert_eq!(m.node, node);
            m.incarnation = inc;
            m.boot = match boot {
                0 => 0,
                b => tess_proto::ctl::boot_tag(&[b; 16]),
            };
        }
        v
    }

    /// Node `n` gets view `epoch`, its roles as the module takes them.
    fn install(c: &mut Cluster, n: u32, epoch: u64, lives: &Lives, role: &FsRole) {
        let now = c.net.now;
        let node = &mut c.net.nodes[n as usize - 1];
        let role = FsRole {
            epoch,
            ..role.clone()
        };
        node.update_roles(core::slice::from_ref(&role), &[]);
        let before = node.node().members();
        node.set_membership(lives_view(epoch, n, lives), now)
            .unwrap();
        let after = node.node().members();
        let gone: Vec<u32> = before
            .iter()
            .filter(|b| !after.contains(b))
            .map(|b| b.0)
            .collect();
        node.update_roles(core::slice::from_ref(&role), &gone);
    }

    /// Node `n` gets a module with boot id `boot`; it is in no view yet.
    fn restart(c: &mut Cluster, n: u32, boot: u8) {
        let i = n as usize - 1;
        c.net.nodes[i].node_mut().shutdown();
        c.net.dead[i] = true;
        c.settle(0);
        c.net.nodes[i] = Services::new(Node::new([boot; 16]));
        c.net.dead[i] = false;
        c.toks[i] = TokClient::new();
        c.unmounted[i] = true;
    }

    /// A holder restarts, and its daemon gives the new module the incarnation
    /// of the old one: nobody talks to it, so nobody takes its "nothing held"
    /// for the token given up, also when the partition moves. Once the view
    /// says that it restarted its journal is replayed, though the file system
    /// manager never had a connection to it.
    #[test]
    fn a_restarted_holder_is_recovered_when_its_partition_moves() {
        let mut c = Cluster::new_sharded(1, vec![1]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        for n in 1..=3 {
            install(&mut c, n, 2, &FIRST, &fs_role(1, &[1]));
        }
        tick(&mut c, 0);
        assert!(c.net.all_up(), "recording the boot ids breaks nothing");
        restart(&mut c, 3, 0x33);
        c.net.cut = Some((0, 2));
        let now = c.net.now;
        // Its own module refuses the view that names the one before it.
        assert_eq!(
            c.net.nodes[2].set_membership(lives_view(2, 3, &FIRST), now),
            Err(TessErr::Denied)
        );
        let mut hidden = FIRST;
        hidden[2].2 = 0;
        install(&mut c, 3, 2, &hidden, &fs_role(1, &[1]));
        for n in 1..=3 {
            let lives = if n == 3 { hidden } else { FIRST };
            install(&mut c, n, 3, &lives, &fs_role(1, &[2]));
        }
        for _ in 0..3 {
            tick(&mut c, 0);
        }
        c.net.nodes[1].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(1);
        assert!(refused(&out), "node 3's journal is not replayed: {out:?}");
        assert!(c.recover.is_empty());
        // It claims an incarnation of its own.
        let lives = [(1, 0, 1), (2, 0, 2), (3, 1, 0x33)];
        for n in 1..=3 {
            install(&mut c, n, 4, &lives, &fs_role(1, &[2]));
        }
        for _ in 0..3 {
            tick(&mut c, 0);
        }
        assert_eq!(c.recover, vec![(0, 3)]);
        c.net.nodes[1].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(1);
        assert!(refused(&out), "node 3's journal is not replayed: {out:?}");
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(1, k, Mode::Xw), Mode::Xw);
    }

    /// The file system manager restarts before it told the others of a journal
    /// it replayed, and nobody heard it go: its new incarnation tells them to
    /// ask again.
    #[test]
    fn a_file_system_manager_restarted_before_its_notice_is_asked_again() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        new_view(&mut c, 2, &[(1, 0), (2, 0)], &fs_role(1, &[2]), &[3]);
        c.settle(0);
        assert_eq!(c.recover, vec![(0, 3)]);
        c.toks[2] = TokClient::new();
        c.unmounted[2] = true;
        for n in 1..=3 {
            let lives = [(1, 0, 1), (2, 0, 2), (3, 1, 3)];
            install(&mut c, n, 3, &lives, &fs_role(1, &[2]));
        }
        c.settle(0);
        // The notice does not get through.
        c.net.cut = Some((0, 1));
        c.net.hang_up(0);
        c.net.nodes[0].recovered(FS, 3);
        c.settle(0);
        restart(&mut c, 1, 0x44);
        c.net.cut = None;
        for n in 1..=3 {
            let lives = [(1, 1, 0x44), (2, 0, 2), (3, 1, 3)];
            install(&mut c, n, 4, &lives, &fs_role(1, &[2]));
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        // Node 1's own journal, and that of node 3 if its report left doubt.
        for (_, x) in std::mem::take(&mut c.recover) {
            c.net.nodes[0].recovered(FS, x);
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.acquire_auto(1, k, Mode::Xw), Mode::Xw);
    }

    /// A manager restarts: what it grants then is newer than all it granted
    /// before, so nobody drops a grant.
    #[test]
    fn grants_of_a_restarted_manager_are_taken() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        for _ in 0..10 {
            assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
            assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
        }
        // Node 1 gives it back (as the module's shrinker does): nobody has it.
        c.toks[0] = TokClient::new();
        restart(&mut c, 2, 0x55);
        for n in 1..=3 {
            let lives = [(1, 0, 1), (2, 1, 0x55), (3, 0, 3)];
            install(&mut c, n, 2, &lives, &fs_role(1, &[2]));
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        for (_, x) in std::mem::take(&mut c.recover) {
            c.net.nodes[0].recovered(FS, x);
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[2].mode(&k), Mode::Xw, "the grant was dropped");
    }

    /// The file system manager, the only manager, restarts holding a token:
    /// it recovers the journal of its own last life.
    #[test]
    fn a_restarted_file_system_manager_recovers_its_last_life() {
        let mut c = Cluster::new_sharded(1, vec![1]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
        restart(&mut c, 1, 0x44);
        for n in 1..=3 {
            let lives = [(1, 1, 0x44), (2, 0, 2), (3, 0, 3)];
            install(&mut c, n, 2, &lives, &fs_role(1, &[1]));
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        c.net.nodes[1].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(1);
        assert!(refused(&out), "node 1's journal is not replayed: {out:?}");
        assert_eq!(c.recover, vec![(0, 1)]);
        c.net.nodes[0].recovered(FS, 1);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(1, k, Mode::Xw), Mode::Xw);
    }

    /// The file system manager asks about a node that failed again, and its
    /// notice of the recovery before arrives only then (another connection,
    /// or it was put off).
    #[test]
    fn a_notice_overtaken_by_the_next_question_is_void() {
        use tess_proto::catalog::{self, Body, EXT_FS_ID};
        use tess_proto::frame;
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        let mut b = Body::TokRecovered(tess_proto::msg::TokRecovered { node: 3, inc: 0 })
            .encode()
            .unwrap();
        catalog::push_ext(&mut b, EXT_FS_ID, &FS).unwrap();
        let (svc, op) = catalog::Op::TokRecovered.code();
        c.net.nodes[0].node_mut().call(2, svc, op, &b, &[]).unwrap();
        while let Some(Out::Net(a)) = c.net.nodes[0].pop() {
            c.net.apply(0, a);
        }
        let notice = std::mem::take(&mut c.net.wire);
        assert_eq!(notice.len(), 1);
        new_view(&mut c, 2, &[(1, 0), (2, 0)], &fs_role(1, &[2]), &[3]);
        c.settle(0);
        assert_eq!(c.recover, vec![(0, 3)]);
        // Sent in this view, as far as node 2 can tell.
        c.net.wire = notice
            .into_iter()
            .map(|(i, conn, bytes)| {
                let Ok(frame::Parsed::Frame { frame: f, .. }) = frame::parse(&bytes) else {
                    panic!("one frame");
                };
                let mut h = f.header;
                h.mem_epoch = 2;
                (i, conn, frame::build(h, f.body, f.bulk).unwrap())
            })
            .collect();
        c.settle(0);
        c.net.nodes[0].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(0);
        assert!(refused(&out), "its journal is not replayed: {out:?}");
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
    }

    /// The notice of a recovery comes late, or again: the node is back since,
    /// has a new token, and restarted once more. The notice is not of that.
    #[test]
    fn a_late_notice_is_not_of_a_later_restart() {
        use tess_proto::catalog::{self, Body, EXT_FS_ID};
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        c.net.nodes[2].node_mut().shutdown();
        c.net.dead[2] = true;
        c.settle(0);
        // Node 2 hears of the restart, the file system manager does not.
        c.net.cut = Some((0, 2));
        c.net.nodes[2] = Services::new(Node::new([0x33; 16]));
        c.net.dead[2] = false;
        c.toks[2] = TokClient::new();
        let now = c.net.now;
        c.net.nodes[2].set_membership(view(3, 1, 3), now).unwrap();
        c.net.nodes[2].update_roles(&[fs_role(1, &[2])], &[]);
        tick(&mut c, 0);
        let mut b = Body::TokRecovered(tess_proto::msg::TokRecovered { node: 3, inc: 0 })
            .encode()
            .unwrap();
        catalog::push_ext(&mut b, EXT_FS_ID, &FS).unwrap();
        let (svc, op) = catalog::Op::TokRecovered.code();
        c.net.nodes[0].node_mut().call(2, svc, op, &b, &[]).unwrap();
        c.settle(0);
        assert!(c.recover.is_empty());
        c.net.nodes[0].tok_acquire(9, 0, FS, k, Mode::Xw);
        let out = c.settle(0);
        assert!(refused(&out), "its journal is not replayed: {out:?}");
        c.net.cut = None;
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.recover, vec![(0, 3)]);
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
    }

    /// The file system manager restarts before it told the others of a journal
    /// it replayed. It keeps the role, but remembers nothing: they ask it
    /// again whom it recovers.
    #[test]
    fn a_restarted_file_system_manager_is_asked_again() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        let k = TokenKey::InodeObj { ino: 100 };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        new_view(&mut c, 2, &[(1, 0), (2, 0)], &fs_role(1, &[2]), &[3]);
        c.settle(0);
        assert_eq!(c.recover, vec![(0, 3)]);
        c.toks[2] = TokClient::new();
        let all = [(1, 0), (2, 0), (3, 1)];
        new_view(&mut c, 3, &all, &fs_role(1, &[2]), &[]);
        c.settle(0);
        // Its notice to node 2 is lost with the connection.
        c.net.nodes[0].recovered(FS, 3);
        let all = [(1, 1), (2, 0), (3, 1)];
        new_view(&mut c, 4, &all, &fs_role(1, &[2]), &[]);
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(1, k, Mode::Xw), Mode::Xw);
    }

    /// The manager of a file system says again that a node's journal was
    /// replayed (the first answer was lost). The node is back by then: the
    /// tokens it took since are its own.
    #[test]
    fn a_repeated_recovery_notice_leaves_new_tokens_alone() {
        use tess_proto::catalog::{self, Body, EXT_FS_ID};
        let mut c = Cluster::new_sharded(1, vec![1, 2]);
        let k = TokenKey::InodeObj {
            ino: ino_on_mgr(&[1, 2], 2),
        };
        assert_eq!(c.acquire_auto(2, k, Mode::Xw), Mode::Xw);
        let mut b = Body::TokRecovered(tess_proto::msg::TokRecovered { node: 3, inc: 0 })
            .encode()
            .unwrap();
        catalog::push_ext(&mut b, EXT_FS_ID, &FS).unwrap();
        let (svc, op) = catalog::Op::TokRecovered.code();
        c.net.nodes[0].node_mut().call(2, svc, op, &b, &[]).unwrap();
        c.settle(0);
        assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[2].mode(&k), Mode::Nl, "two nodes hold {k:?} in XW");
    }

    /// A conflicting lock: holder node, kind, pid, start, end.
    type Conflict = (u32, u8, u32, u64, u64);

    impl Cluster {
        /// A POSIX lock request from node `i`: status and conflict.
        fn plock(
            &mut self,
            i: usize,
            op: u8,
            owner: u64,
            kind: u8,
            start: u64,
            end: u64,
        ) -> (TessErr, Option<Conflict>) {
            use tess_proto::msg::{Plock, PlockReq, plock};
            let lock = Plock {
                ino: 42,
                owner,
                pid: 1000 + i as u32,
                start,
                end,
                kind,
            };
            let home = if self.net.dead[0] { 2 } else { 1 };
            self.net.nodes[i].plock(
                5,
                home,
                FS,
                PlockReq {
                    op,
                    lock: lock.clone(),
                },
            );
            let out = self.settle(i);
            let [
                Out::NsdDone {
                    cookie: 5,
                    status,
                    data,
                    size,
                },
            ] = out.as_slice()
            else {
                panic!("{out:?}");
            };
            assert_eq!(data.len(), tess_core::svc::PLOCK_CONFLICT_LEN);
            if *status == TessErr::Ok && op == plock::SET {
                self.plocks[i].apply(0, &lock);
            }
            let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            let u64_at = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
            let c = (*size == 1).then(|| {
                (
                    u32_at(0),
                    u32_at(4) as u8,
                    u32_at(8),
                    u64_at(16),
                    u64_at(24),
                )
            });
            (*status, c)
        }
    }

    /// POSIX byte-range locks are cluster-wide (§11.9): the lock home
    /// refuses conflicts between nodes, reports the holder, rebuilds its
    /// table from the nodes' reports when the role moves, and forgets a
    /// failed node's locks once it is recovered.
    #[test]
    fn posix_locks_across_nodes_and_failover() {
        use tess_proto::msg::plock::{READ, SET, TEST, UNLOCK, WRITE};
        let mut c = Cluster::new();
        assert_eq!(c.plock(1, SET, 1, WRITE, 0, 99).0, TessErr::Ok);
        assert_eq!(c.plock(2, SET, 1, READ, 50, 50).0, TessErr::Busy);
        // F_GETLK from node 3 sees node 2's lock, pid and range.
        let (st, conf) = c.plock(2, TEST, 1, READ, 0, 0);
        assert_eq!(st, TessErr::Ok);
        assert_eq!(conf, Some((2, WRITE, 1001, 0, 99)));
        // The same node's holder is reported as node 0.
        let (_, conf) = c.plock(1, TEST, 7, WRITE, 10, 10);
        assert_eq!(conf.map(|c| c.0), Some(0));
        // Shared readers on two nodes; a writer is refused by both.
        assert_eq!(c.plock(0, SET, 3, READ, 200, 299).0, TessErr::Ok);
        assert_eq!(c.plock(2, SET, 3, READ, 250, 349).0, TessErr::Ok);
        assert_eq!(c.plock(1, SET, 1, WRITE, 260, 260).0, TessErr::Busy);
        // Node 1 (the lock home) dies; node 2 takes over and rebuilds
        // the table from node 2's and node 3's reports.
        c.net.nodes[0].node_mut().shutdown();
        c.net.dead[0] = true;
        c.settle(1);
        let now = c.net.now;
        for i in 1..3 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 1);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(
                &[FsRole {
                    fs_id: FS,
                    token_server: 2,
                    managers: Vec::new(),
                    slot_nodes: vec![1, 2, 3],
                    epoch: 0,
                }],
                &[1],
            );
        }
        // Not before node 1's journal is replayed.
        assert_eq!(c.plock(2, SET, 1, WRITE, 0, 0).0, TessErr::Recovering);
        c.net.nodes[1].recovered(FS, 1);
        // Node 2's write lock and node 3's read lock survived the move;
        // node 1's read lock is gone with it.
        assert_eq!(c.plock(2, SET, 1, READ, 0, 0).0, TessErr::Busy);
        assert_eq!(c.plock(1, SET, 1, WRITE, 200, 249).0, TessErr::Ok);
        assert_eq!(c.plock(1, SET, 1, WRITE, 250, 250).0, TessErr::Busy);
        // Node 3 fails: its locks go once it is recovered.
        let now = c.net.now;
        let mut v = view(3, 3, 2);
        v.members.retain(|m| m.node == 2);
        c.net.nodes[1].set_membership(v, now).unwrap();
        c.net.nodes[1].recovered(FS, 3);
        assert_eq!(c.plock(1, SET, 1, WRITE, 250, 349).0, TessErr::Ok);
        assert_eq!(c.plock(1, SET, 1, UNLOCK, 0, u64::MAX).0, TessErr::Ok);
        assert!(c.net.nodes[1].plocks_empty(&FS));
    }

    impl Cluster {
        /// An allocation report from node `i` to the manager on node 1.
        fn alloc_report_ext(
            &mut self,
            i: usize,
            segs: &[(u32, u32)],
            seed: bool,
        ) -> (tess_proto::msg::AllocSummary, Vec<(u16, u32)>) {
            use tess_proto::msg::{AllocDisk, AllocReport, AllocSeg};
            let r = AllocReport {
                n_regions: 2,
                n_ino_regions: 1,
                disks: vec![AllocDisk {
                    disk: 1,
                    pool: 0,
                    segs_per_region: 1,
                }],
                segs: segs
                    .iter()
                    .map(|(seg, free)| AllocSeg {
                        disk: 1,
                        seg: *seg,
                        free: *free,
                    })
                    .collect(),
                inos: if seed { vec![(0, 4)] } else { Vec::new() },
                seed,
            };
            self.net.nodes[i].alloc_report(Some(9), 1, FS, r);
            let out = self.settle(i);
            let [
                Out::NsdDone {
                    cookie: 9,
                    status: TessErr::Ok,
                    data,
                    ..
                },
            ] = out.as_slice()
            else {
                panic!("{out:?}");
            };
            tess_proto::catalog::decode_alloc_summary(data).unwrap()
        }

        fn alloc_report(
            &mut self,
            i: usize,
            segs: &[(u32, u32)],
            seed: bool,
        ) -> tess_proto::msg::AllocSummary {
            self.alloc_report_ext(i, segs, seed).0
        }
    }

    /// The allocation manager (§10.7) answers reports with the cluster's
    /// counts; only a holder of a region's token changes its count.
    #[test]
    fn allocation_reports_reach_the_manager() {
        let mut c = Cluster::new();
        let s = c.alloc_report(1, &[], false);
        assert!(s.want_seed && !s.complete);
        let s = c.alloc_report(1, &[(0, 10), (1, 20)], true);
        assert!(s.complete && !s.want_seed);
        assert_eq!(s.disks[0].regions, vec![10, 20]);
        assert_eq!(s.used_inodes, 4);
        // Node 3 holds nothing: its count of region 0 is not taken.
        let s = c.alloc_report(2, &[(0, 0)], false);
        assert_eq!(s.disks[0].regions, vec![10, 20]);
        let key = TokenKey::AllocRegion { pool: 0, region: 0 };
        c.net.nodes[2].tok_acquire(7, 1, FS, key, Mode::Xw);
        assert!(matches!(
            c.settle(2).as_slice(),
            [Out::TokDone {
                status: TessErr::Ok,
                ..
            }]
        ));
        let (s, held_for_2) = c.alloc_report_ext(2, &[(0, 3)], false);
        assert_eq!(s.disks[0].regions, vec![3, 20]);
        assert!(held_for_2.is_empty());
        // Node 2 (index 1) sees Node 3's XW region in EXT_ALLOC_HELD.
        let (s2, held_for_1) = c.alloc_report_ext(1, &[], false);
        assert_eq!(s2.disks[0].regions, vec![3, 20]);
        assert_eq!(held_for_1, vec![(0, 0)]);
    }

    impl Cluster {
        fn new_sharded(token_server: NodeId, managers: Vec<NodeId>) -> Self {
            let mut net = Net::new(3, 100);
            net.install(3, 1);
            assert!(net.all_up());
            let role = FsRole {
                fs_id: FS,
                token_server,
                managers,
                slot_nodes: vec![1, 2, 3],
                epoch: 0,
            };
            for i in 0..3 {
                net.nodes[i].update_roles(core::slice::from_ref(&role), &[]);
            }
            let mut c = Self {
                net,
                disk: vec![0; 64 * 1024],
                toks: (0..3).map(|_| TokClient::new()).collect(),
                recover: Vec::new(),
                plocks: (0..3)
                    .map(|_| tess_core::plock::PlockTable::new())
                    .collect(),
                deaf: [false; 3],
                unanswered: Vec::new(),
                slow: [false; 3],
                unmounted: [false; 3],
                late_reports: Vec::new(),
            };
            assert!(c.settle(0).is_empty());
            c
        }

        #[track_caller]
        fn acquire_auto(&mut self, i: usize, key: TokenKey, mode: Mode) -> Mode {
            self.net.nodes[i].tok_acquire(7, 0, FS, key, mode);
            let out = self.settle(i);
            match out.as_slice() {
                [
                    Out::TokDone {
                        cookie: 7,
                        status: TessErr::Ok,
                        mode,
                        seq,
                        ..
                    },
                ] => {
                    self.toks[i].granted(key, *mode, *seq);
                    *mode
                }
                o => panic!("{o:?}"),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn plock_auto(
            &mut self,
            i: usize,
            ino: u64,
            op: u8,
            owner: u64,
            kind: u8,
            start: u64,
            end: u64,
        ) -> TessErr {
            use tess_proto::msg::{Plock, PlockReq, plock};
            let lock = Plock {
                ino,
                owner,
                pid: 1000 + i as u32,
                start,
                end,
                kind,
            };
            self.net.nodes[i].plock(
                5,
                0,
                FS,
                PlockReq {
                    op,
                    lock: lock.clone(),
                },
            );
            let out = self.settle(i);
            let [
                Out::NsdDone {
                    cookie: 5, status, ..
                },
            ] = out.as_slice()
            else {
                panic!("{out:?}");
            };
            if *status == TessErr::Ok && op == plock::SET {
                self.plocks[i].apply(0, &lock);
            }
            *status
        }
    }

    // ---- POSIX locks of a node that fails, or whose mount withdraws -------------

    use tess_proto::msg::plock::{SET, UNLOCK, WRITE};
    const INO: u64 = 100;

    /// Node `n` gets view `epoch` with `members` (node, incarnation).
    fn install_members(c: &mut Cluster, n: u32, epoch: u64, members: &[(u32, u32)], role: &FsRole) {
        let now = c.net.now;
        let mut v = view(3, epoch, n);
        v.members.retain(|m| members.iter().any(|x| x.0 == m.node));
        for m in &mut v.members {
            m.incarnation = members.iter().find(|x| x.0 == m.node).unwrap().1;
        }
        let node = &mut c.net.nodes[n as usize - 1];
        let role = FsRole {
            epoch,
            ..role.clone()
        };
        node.update_roles(core::slice::from_ref(&role), &[]);
        let mut gone = node.node().members();
        node.set_membership(v, now).unwrap();
        let after = node.node().members();
        gone.retain(|m| !after.contains(m));
        let gone: Vec<u32> = gone.iter().map(|m| m.0).collect();
        node.update_roles(core::slice::from_ref(&role), &gone);
    }

    /// A request for a lock of [`INO`] by `owner` of node `i`, on its way.
    fn late_plock(c: &mut Cluster, i: usize, owner: u64, kind: u8) -> VecDeque<Frame> {
        let lock = tess_proto::msg::Plock {
            ino: INO,
            owner,
            pid: 1,
            start: 0,
            end: 9,
            kind,
        };
        let req = tess_proto::msg::PlockReq { op: SET, lock };
        c.net.nodes[i].plock(6, 0, FS, req);
        while let Some(Out::Net(a)) = c.net.nodes[i].pop() {
            c.net.apply(i, a);
        }
        c.net.nodes[i].cancel(6);
        assert_eq!(c.net.wire.len(), 1);
        std::mem::take(&mut c.net.wire)
    }
    type Frame = (usize, ConnId, Vec<u8>);

    /// The mount of node 3 withdraws, and nobody is told yet.
    fn withdraw(c: &mut Cluster) {
        c.net.nodes[2].withdraw_begin(FS);
        c.toks[2] = TokClient::new();
        c.plocks[2] = tess_core::plock::PlockTable::new();
        c.unmounted[2] = true;
        c.net.nodes[2].tok_withdraw(0, FS);
    }

    /// Another mount follows on node 3.
    fn mount_again(c: &mut Cluster) {
        c.net.nodes[2].withdraw_forget(&FS);
        assert_eq!(c.acquire_auto(2, KEY, Mode::Ro), Mode::Ro);
        c.unmounted[2] = false;
    }

    /// Of a lock request nobody waits for any more nothing comes once its mount
    /// is recovered, whether the home handled a later one of its owner or not.
    #[test]
    fn a_late_lock_request_of_a_withdrawn_mount_is_void() {
        for handled_later in [true, false] {
            let mut c = Cluster::new_sharded(1, vec![2]);
            assert_eq!(c.acquire_auto(2, KEY, Mode::Ro), Mode::Ro);
            let late = late_plock(&mut c, 2, 1, WRITE);
            if handled_later {
                for kind in [WRITE, UNLOCK] {
                    assert_eq!(c.plock_auto(2, INO, SET, 1, kind, 0, 9), TessErr::Ok);
                }
            }
            withdraw(&mut c);
            c.settle(0);
            assert_eq!(c.recover, vec![(0, 3)]);
            c.net.nodes[0].recovered(FS, 3);
            tick(&mut c, 0);
            mount_again(&mut c);
            c.net.wire = late;
            tick(&mut c, 0);
            let held = c.net.nodes[1].plocks_of_node(&FS, 3);
            assert!(held.is_empty(), "handled later: {handled_later}: {held:?}");
            // The next mount's requests count.
            assert_eq!(c.plock_auto(2, INO, SET, 1, WRITE, 0, 9), TessErr::Ok);
        }
    }

    /// A node comes back with a boot id lower, or higher, than its last one:
    /// what the home remembers of the requests of its last life says nothing of
    /// those of this one.
    #[test]
    fn the_order_of_lock_requests_starts_anew_with_a_node() {
        for boot in [2, 0x33] {
            let mut c = Cluster::new_sharded(1, vec![1]);
            let others = |c: &mut Cluster, from: u64| {
                for o in from..from + 100 {
                    assert_eq!(c.plock_auto(2, INO + 1, SET, o, UNLOCK, 0, 9), TessErr::Ok);
                }
            };
            // It holds nothing when it fails: there is nothing to recover.
            others(&mut c, 1_000);
            // Gone in view 2.
            c.net.dead[2] = true;
            c.net.nodes[2].node_mut().shutdown();
            c.settle(0);
            for n in 1..=2 {
                install_members(&mut c, n, 2, &[(1, 0), (2, 0)], &fs_role(1, &[1]));
            }
            tick(&mut c, 0);
            assert!(c.recover.is_empty());
            c.net.nodes[2] = Services::new(Node::new([boot; 16]));
            c.net.dead[2] = false;
            for n in 1..=3 {
                install_members(&mut c, n, 3, &[(1, 0), (2, 0), (3, 1)], &fs_role(1, &[1]));
            }
            tick(&mut c, 0);
            c.toks[2] = TokClient::new();
            assert_eq!(c.acquire_auto(2, KEY, Mode::Ro), Mode::Ro);
            let late = late_plock(&mut c, 2, 1, WRITE);
            for kind in [WRITE, UNLOCK] {
                assert_eq!(c.plock_auto(2, INO, SET, 1, kind, 0, 9), TessErr::Ok);
            }
            others(&mut c, 2_000);
            c.net.wire = late;
            c.settle(0);
            let held = c.net.nodes[0].plocks_of_node(&FS, 3);
            assert!(held.is_empty(), "boot {boot:#x}: {held:?}");
        }
    }

    /// Node 2 becomes the lock home in view 2, and node 3 tells it of its lock.
    /// Node 1, the file system manager, does not answer it yet.
    fn reported_lock() -> Cluster {
        let mut c = Cluster::new_sharded(1, vec![1]);
        assert_eq!(c.acquire_auto(2, KEY, Mode::Ro), Mode::Ro);
        assert_eq!(c.plock_auto(2, INO, SET, 7, WRITE, 0, 9), TessErr::Ok);
        c.slow[0] = true;
        c
    }
    const ALL: [(u32, u32); 3] = [(1, 0), (2, 0), (3, 0)];

    /// The mount withdraws and is recovered after it reported its locks to a
    /// home that waits for others still. They are gone, whether the home hears
    /// that the node needs no recovery any more, or, the file system manager
    /// being another one, has every member report once more.
    #[test]
    fn a_home_drops_what_was_reported_before_a_recovery() {
        for other_fsm in [false, true] {
            let mut c = reported_lock();
            for n in 1..=3 {
                install_members(&mut c, n, 2, &ALL, &fs_role(1, &[2]));
            }
            tick(&mut c, 0);
            assert_eq!(c.net.nodes[1].plocks_of_node(&FS, 3).len(), 1);
            withdraw(&mut c);
            tick(&mut c, 0);
            assert_eq!(c.recover, vec![(0, 3)]);
            c.net.nodes[0].recovered(FS, 3);
            tick(&mut c, 0);
            mount_again(&mut c);
            c.slow[0] = false;
            if other_fsm {
                c.late_reports.clear();
                for n in 1..=3 {
                    install_members(&mut c, n, 3, &ALL, &fs_role(2, &[2]));
                }
            } else {
                for r in std::mem::take(&mut c.late_reports) {
                    c.send_report(r);
                }
            }
            for _ in 0..5 {
                tick(&mut c, 0);
            }
            assert_eq!(c.plock_auto(0, INO, SET, 1, WRITE, 0, 9), TessErr::Ok);
        }
    }

    /// Node 3 fails after it reported its lock to a home that waits for others
    /// still, is recovered, and comes back. Every member reports once more, to
    /// a new file system manager: the lock of its last life is not among them.
    #[test]
    fn a_new_report_of_a_node_replaces_the_locks_of_the_last() {
        let mut c = reported_lock();
        for n in 1..=3 {
            install_members(&mut c, n, 2, &ALL, &fs_role(1, &[2]));
        }
        tick(&mut c, 0);
        assert_eq!(c.net.nodes[1].plocks_of_node(&FS, 3).len(), 1);
        c.net.nodes[2].node_mut().shutdown();
        c.net.dead[2] = true;
        c.settle(0);
        for n in 1..=2 {
            install_members(&mut c, n, 3, &ALL[..2], &fs_role(1, &[2]));
        }
        tick(&mut c, 0);
        assert_eq!(c.recover, vec![(0, 3)]);
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        c.net.nodes[2] = Services::new(Node::new([0x33; 16]));
        c.net.dead[2] = false;
        c.toks[2] = TokClient::new();
        c.plocks[2] = tess_core::plock::PlockTable::new();
        c.unmounted[2] = true;
        let back = [(1, 0), (2, 0), (3, 1)];
        for n in 1..=3 {
            install_members(&mut c, n, 4, &back, &fs_role(1, &[2]));
        }
        tick(&mut c, 0);
        assert_eq!(c.acquire_auto(2, KEY, Mode::Ro), Mode::Ro);
        c.unmounted[2] = false;
        c.slow[0] = false;
        c.late_reports.clear();
        for n in 1..=3 {
            install_members(&mut c, n, 5, &back, &fs_role(2, &[2]));
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.plock_auto(0, INO, SET, 1, WRITE, 0, 9), TessErr::Ok);
    }

    /// Node 3 told the home of a later view of its lock. The recovery of its
    /// mount is one of that view, too: this home would not hear of one before.
    #[test]
    fn a_withdraw_waits_for_the_view_its_node_heard_of() {
        let mut c = reported_lock();
        install_members(&mut c, 2, 2, &ALL, &fs_role(1, &[2]));
        tick(&mut c, 0);
        assert_eq!(c.net.nodes[1].plocks_of_node(&FS, 3).len(), 1);
        withdraw(&mut c);
        tick(&mut c, 0);
        assert!(c.recover.is_empty(), "{:?}", c.recover);
        assert!(c.net.nodes[2].withdraw_pending(&FS));
        c.slow[0] = false;
        c.late_reports.clear();
        for n in [1, 3] {
            install_members(&mut c, n, 2, &ALL, &fs_role(1, &[2]));
        }
        for _ in 0..5 {
            tick(&mut c, 0);
        }
        assert_eq!(c.recover, vec![(0, 3)]);
        assert!(!c.net.nodes[2].withdraw_pending(&FS));
        c.net.nodes[0].recovered(FS, 3);
        tick(&mut c, 0);
        assert_eq!(c.plock_auto(0, INO, SET, 1, WRITE, 0, 9), TessErr::Ok);
    }

    /// A withdrawn mount gets no lock, and has none to clear.
    #[test]
    fn a_withdrawn_mount_asks_for_no_lock() {
        let mut c = Cluster::new_sharded(1, vec![2]);
        assert_eq!(c.acquire_auto(2, KEY, Mode::Ro), Mode::Ro);
        c.net.nodes[2].withdraw_begin(FS);
        for acked in [false, true] {
            assert_eq!(c.net.nodes[2].withdraw_acked(&FS), acked);
            assert_eq!(c.plock_auto(2, INO, SET, 1, WRITE, 0, 9), TessErr::Denied);
            assert_eq!(c.plock_auto(2, INO, SET, 1, UNLOCK, 0, 9), TessErr::Ok);
            assert!(c.net.nodes[1].plocks_empty(&FS));
            c.net.nodes[2].tok_withdraw(0, FS);
            c.settle(0);
        }
    }

    /// Find an inode whose partition routes to `want_mgr` under `mgrs`.
    fn ino_on_mgr(mgrs: &[NodeId], want_mgr: NodeId) -> u64 {
        (1..100_000u64)
            .map(|s| s * 32 + 4)
            .find(|&ino| tess_proto::types::route_ino(&FS, 1, mgrs, ino) == want_mgr)
            .expect("inode on target shard")
    }

    #[test]
    fn sharded_managers_route_tokens_and_plocks() {
        use tess_proto::msg::plock::{READ, SET, WRITE};
        let mut c = Cluster::new_sharded(1, vec![1, 2, 3]);

        // All 3 managers serve disjoint non-empty partition subsets summing to 64;
        // only node 1 serves the FSM role.
        let mut union = 0u64;
        for idx in 0..3 {
            let st = c.net.nodes[idx].status();
            assert_eq!(st.ts.len(), 1);
            let ts = &st.ts[0];
            assert!(!ts.rebuilding);
            assert!(ts.partitions != 0);
            assert_eq!(ts.fsm, idx == 0);
            assert_eq!(union & ts.partitions, 0);
            union |= ts.partitions;
        }
        assert_eq!(union, u64::MAX);

        // Acquire tokens routed to each of the 3 shards and FSM keys on node 1.
        let ino1 = ino_on_mgr(&[1, 2, 3], 1);
        let ino2 = ino_on_mgr(&[1, 2, 3], 2);
        let ino3 = ino_on_mgr(&[1, 2, 3], 3);
        for ino in [ino1, ino2, ino3] {
            let k = TokenKey::InodeObj { ino };
            assert_eq!(c.acquire_auto(0, k, Mode::Xw), Mode::Xw);
            assert_eq!(c.acquire_auto(2, k, Mode::Ro), Mode::Ro);
            assert_eq!(c.toks[0].mode(&k), Mode::Ro);
            assert_eq!(c.acquire_auto(1, k, Mode::Xw), Mode::Xw);
            assert_eq!(c.toks[0].mode(&k), Mode::Nl);
            assert_eq!(c.toks[2].mode(&k), Mode::Nl);
        }
        assert_eq!(
            c.acquire_auto(2, TokenKey::FsGlobal { what: 0 }, Mode::Xw),
            Mode::Xw
        );
        assert!(
            c.net.nodes[0]
                .ts_held_by(&FS, 3)
                .contains(&(TokenKey::FsGlobal { what: 0 }, Mode::Xw))
        );

        // POSIX byte-range locks route by inode to their shard.
        assert_eq!(c.plock_auto(0, ino2, SET, 1, WRITE, 0, 99), TessErr::Ok);
        assert_eq!(c.plock_auto(2, ino2, SET, 1, READ, 50, 50), TessErr::Busy);
        assert_eq!(c.plock_auto(1, ino3, SET, 1, WRITE, 0, 99), TessErr::Ok);
        assert_eq!(c.plock_auto(0, ino3, SET, 1, WRITE, 10, 20), TessErr::Busy);

        // Bucketed relinquish with server=0 clears tokens across all 3 shards.
        for idx in 0..3 {
            let r = c.toks[idx].take_all();
            c.net.nodes[idx].tok_relinquish(0, FS, r);
            assert!(c.settle(idx).is_empty());
        }
        for idx in 0..3 {
            for n in 1..=3 {
                assert!(c.net.nodes[idx].ts_held_by(&FS, n).is_empty());
            }
        }
    }

    #[test]
    fn manager_failure_rebuilds_only_lost_partitions_and_recovers_via_fsm() {
        use tess_proto::msg::plock::{SET, WRITE};
        let mut c = Cluster::new_sharded(1, vec![1, 2, 3]);
        // Under HRW, a partition owned by shard 2 in [1, 2, 3] is still owned
        // by shard 2 in [1, 2].
        let ino_stay = ino_on_mgr(&[1, 2, 3], 2);
        let ino_move = ino_on_mgr(&[1, 2, 3], 3);
        let k_stay = TokenKey::InodeObj { ino: ino_stay };
        let k_xw_2 = TokenKey::Range { ino: ino_stay };
        let k_move = TokenKey::InodeObj { ino: ino_move };

        assert_eq!(c.acquire_auto(1, k_stay, Mode::Ro), Mode::Ro);
        assert_eq!(c.acquire_auto(2, k_xw_2, Mode::Xw), Mode::Xw);
        assert_eq!(c.acquire_auto(1, k_move, Mode::Xw), Mode::Xw);
        assert_eq!(c.plock_auto(2, ino_stay, SET, 9, WRITE, 0, 63), TessErr::Ok);

        // Shard 3 crashes; managers shrink to [1, 2], FSM remains 1.
        c.net.nodes[2].node_mut().shutdown();
        c.net.dead[2] = true;
        c.settle(0);
        let now = c.net.now;
        let role = FsRole {
            fs_id: FS,
            token_server: 1,
            managers: vec![1, 2],
            slot_nodes: vec![1, 2, 3],
            epoch: 0,
        };
        for i in 0..2 {
            let mut v = view(3, 2, i as u32 + 1);
            v.members.retain(|m| m.node != 3);
            c.net.nodes[i].set_membership(v, now).unwrap();
            c.net.nodes[i].update_roles(core::slice::from_ref(&role), &[3]);
        }

        // Before reports even finish, shard 2's unchanged partition is NOT
        // rebuilding: only the partitions gained from shard 3 rebuild!
        assert_eq!(c.acquire_auto(0, k_stay, Mode::Xw), Mode::Xw);
        assert_eq!(c.toks[1].mode(&k_stay), Mode::Nl);

        // Gained partition from shard 3 refuses with Recovering until node 3's
        // journal is replayed; ONLY FSM node 1 emits Out::Recover for node 3,
        // and it gathered node 3's XW Range inodes from shard 2 (§12.4a).
        c.net.nodes[0].tok_acquire(19, 0, FS, k_move, Mode::Ro);
        let out = c.settle(0);
        assert!(matches!(
            out.as_slice(),
            [Out::TokDone {
                cookie: 19,
                status: TessErr::Recovering,
                ..
            }]
        ));
        assert_eq!(c.recover, vec![(0, 3)]);
        assert!(c.net.nodes[0].recover_xw_files(&FS, 3).contains(&ino_stay));

        // Node 3's tokens and plocks on shard 2 stay frozen until FSM finishes recovery.
        assert_eq!(
            c.plock_auto(0, ino_stay, SET, 1, WRITE, 0, 10),
            TessErr::Busy
        );

        // FSM finishes journal replay -> broadcasts TokRecovered to shard 2.
        c.net.nodes[0].recovered(FS, 3);
        assert!(c.settle(0).is_empty());
        assert_eq!(c.acquire_auto(0, k_move, Mode::Ro), Mode::Ro);
        assert_eq!(c.toks[1].mode(&k_move), Mode::Ro);
        assert_eq!(c.acquire_auto(0, k_xw_2, Mode::Xw), Mode::Xw);
        assert_eq!(c.plock_auto(0, ino_stay, SET, 1, WRITE, 0, 10), TessErr::Ok);
    }

    #[test]
    fn sharded_withdraw_freezes_all_shards_before_ack() {
        let mut c = Cluster::new_sharded(1, vec![1, 2, 3]);
        let ino2 = ino_on_mgr(&[1, 2, 3], 2);
        let k_xw = TokenKey::Range { ino: ino2 };
        // Node 3 holds a Range XW token ONLY on shard 2 (zero tokens on FSM 1).
        assert_eq!(c.acquire_auto(2, k_xw, Mode::Xw), Mode::Xw);
        assert!(c.net.nodes[0].ts_held_by(&FS, 3).is_empty());

        // Node 3's mount withdraws and sends TokWithdraw to FSM (server=0).
        c.toks[2] = TokClient::new();
        c.net.nodes[2].tok_withdraw(0, FS);
        assert!(c.settle(2).is_empty());
        assert!(c.net.nodes[2].withdraw_acked(&FS));
        assert_eq!(c.recover, vec![(0, 3)]);
        assert!(c.net.nodes[0].recover_xw_files(&FS, 3).contains(&ino2));

        // Shard 2 keeps node 3's token frozen in Recovering until FSM replays journal.
        c.net.nodes[1].tok_acquire(21, 0, FS, k_xw, Mode::Xw);
        let out = c.settle(1);
        assert!(matches!(
            out.as_slice(),
            [Out::TokDone {
                cookie: 21,
                status: TessErr::Recovering,
                ..
            }]
        ));

        c.net.nodes[0].recovered(FS, 3);
        assert!(c.settle(0).is_empty());
        assert_eq!(c.acquire_auto(1, k_xw, Mode::Xw), Mode::Xw);

        // Unmounted and holding nothing on any shard: acked without another Recover.
        c.net.nodes[2].withdraw_forget(&FS);
        c.net.nodes[2].tok_withdraw(0, FS);
        assert!(c.settle(2).is_empty());
        assert!(c.net.nodes[2].withdraw_acked(&FS));
        assert_eq!(c.recover, vec![(0, 3)]);
    }

    #[test]
    fn online_fsm_switch_keeps_token_shards_live() {
        let mut c = Cluster::new_sharded(1, vec![1, 2, 3]);
        let ino3 = ino_on_mgr(&[1, 2, 3], 3);
        assert_eq!(
            c.acquire_auto(0, TokenKey::InodeObj { ino: ino3 }, Mode::Xw),
            Mode::Xw
        );
        assert_eq!(
            c.acquire_auto(2, TokenKey::FsGlobal { what: 0 }, Mode::Ro),
            Mode::Ro
        );

        // Move FSM from node 1 to node 2 while keeping managers = [1, 2, 3].
        let now = c.net.now;
        let role = FsRole {
            fs_id: FS,
            token_server: 2,
            managers: vec![1, 2, 3],
            slot_nodes: vec![1, 2, 3],
            epoch: 0,
        };
        for i in 0..3 {
            c.net.nodes[i]
                .set_membership(view(3, 2, i as u32 + 1), now)
                .unwrap();
            c.net.nodes[i].update_roles(core::slice::from_ref(&role), &[]);
        }
        assert!(c.settle(1).is_empty());
        assert!(!c.net.nodes[0].status().ts[0].fsm);
        assert!(c.net.nodes[1].status().ts[0].fsm);
        assert!(!c.net.nodes[2].status().ts[0].fsm);

        // Rebuilt FSM on node 2 knows node 3's FsGlobal RO and revokes it for XW;
        // AllocReport with server=0 reaches node 2.
        assert_eq!(
            c.acquire_auto(0, TokenKey::FsGlobal { what: 0 }, Mode::Xw),
            Mode::Xw
        );
        assert_eq!(c.toks[2].mode(&TokenKey::FsGlobal { what: 0 }), Mode::Nl);
        let r = tess_proto::msg::AllocReport {
            n_regions: 1,
            n_ino_regions: 1,
            disks: vec![],
            segs: vec![],
            inos: vec![(0, 2)],
            seed: true,
        };
        c.net.nodes[2].alloc_report(Some(31), 0, FS, r);
        let out = c.settle(2);
        assert!(matches!(
            out.as_slice(),
            [Out::NsdDone {
                cookie: 31,
                status: TessErr::Ok,
                ..
            }]
        ));
    }

    #[test]
    fn multi_connection_pool_and_lane_failover() {
        for auth_key in [[0u8; 32], [0x42u8; 32]] {
            let mut net = Net::new(3, 256);
            net.keys = vec![auth_key; 3];
            for n in &mut net.nodes {
                n.node_mut().set_conns_per_peer(4);
                n.set_nsds(ServeNsds {
                    nsds: vec![ServedNsd {
                        nsd_id: [0xaa; 16],
                        dev: Bytes(b"/dev/vda".as_slice().to_vec()),
                    }],
                });
            }
            net.install(3, 1);
            assert!(net.all_up());
            // 3 pairs * 4 connections/pair * 2 ends = 24 link ends.
            assert_eq!(net.links.len(), 24, "key={auth_key:?}");

            // Issue 6 NSD reads from node 1 to node 2 and verify they round-robin
            // across the 3 auxiliary data lanes while control uses primary.
            let mut used_conns = std::collections::BTreeSet::new();
            for k in 0..6u64 {
                net.nodes[0].nsd_read(100 + k, 2, [0xaa; 16], k * 4096, 4096);
                while let Some(o) = net.nodes[0].pop() {
                    if let Out::Net(Action::Send { conn, bytes }) = o {
                        used_conns.insert(conn);
                        let (j, c) = net.links[&(0, conn)];
                        net.wire.push_back((j, c, bytes));
                    }
                }
            }
            assert_eq!(used_conns.len(), 3, "NSD spreads across 3 aux lanes");
            net.pump();
            let serves = std::mem::take(&mut net.outs[1]);
            assert_eq!(serves.len(), 6);

            // Drop one auxiliary lane while 1 call is in flight on it: peer stays Up
            // and only that lane's call fails with Shutdown, then tick redials it.
            let dead_lane = *used_conns.iter().next().unwrap();
            let (j, peer_lane) = net.links.remove(&(0, dead_lane)).unwrap();
            net.links.remove(&(j, peer_lane));
            net.nodes[0].node_mut().on_closed(dead_lane, net.now);
            net.nodes[j].node_mut().on_closed(peer_lane, net.now);
            net.pump();
            assert!(net.all_up(), "peer stays Up when one aux lane drops");
            assert!(
                !net.events
                    .iter()
                    .any(|(_, e)| matches!(e, Event::PeerDown { .. }))
            );
            let failed_nsd = net.outs[0]
                .iter()
                .filter(|o| {
                    matches!(
                        o,
                        Out::NsdDone {
                            status: TessErr::Shutdown,
                            ..
                        }
                    )
                })
                .count();
            assert_eq!(failed_nsd, 2);
            net.advance(2 * PING_INTERVAL_NS);
            assert_eq!(net.links.len(), 24, "dropped aux lane redialled");
        }
    }

    #[test]
    fn split_tx_and_direct_rx_streaming_and_cancel() {
        use tess_core::net::RxBulkKind;
        use tess_format::crc::crc32c;

        for auth_key in [[0u8; 32], [0x77u8; 32]] {
            for chunk_sz in [1usize, 13, 73, 4096] {
                let mut net = Net::new(2, 4096);
                net.keys = vec![auth_key; 2];
                net.nodes[1].set_nsds(ServeNsds {
                    nsds: vec![ServedNsd {
                        nsd_id: [0xbb; 16],
                        dev: Bytes(b"/dev/vdb".as_slice().to_vec()),
                    }],
                });
                net.install(2, 1);
                assert!(net.all_up());

                // 1) Split NsdWrite -> Direct Serve RX on server.
                let wdata: Vec<u8> = (0..8192usize).map(|i| (i * 31 + 7) as u8).collect();
                let wcrc = crc32c(&wdata);
                net.nodes[0].nsd_write_split(501, 2, [0xbb; 16], 4096, &wdata, wcrc);
                let mut wire_bytes = Vec::new();
                let mut dst_conn = 0;
                while let Some(o) = net.nodes[0].pop() {
                    if let Out::Net(Action::SendSplit(s)) = o {
                        assert_eq!(s.bulk_cookie, 501);
                        dst_conn = net.links[&(0, s.conn)].1;
                        wire_bytes.extend_from_slice(&s.frame.head[..s.frame.head_len]);
                        wire_bytes.extend_from_slice(&wdata);
                        wire_bytes.extend_from_slice(&s.frame.tail[..s.frame.tail_len]);
                    }
                }
                assert!(!wire_bytes.is_empty());

                // Feed `wire_bytes` in `chunk_sz` slices through `recv_step` + `finish_bulk`.
                let feed_direct = |svc: &mut Services,
                                   conn: ConnId,
                                   stream: &[u8],
                                   corrupt: bool,
                                   now: u64|
                 -> Vec<u8> {
                    let mut at = 0usize;
                    let mut captured = Vec::new();
                    while at < stream.len() {
                        let end = (at + chunk_sz).min(stream.len());
                        let (used, dir) = svc.recv_step(conn, &stream[at..end], now);
                        at += used;
                        if let Some(d) = dir {
                            let blen = d.bulk_len as usize;
                            let tlen = d.tail_len as usize;
                            captured = stream[at..at + blen].to_vec();
                            if corrupt {
                                captured[0] ^= 0xff;
                            }
                            let has_buf = !matches!(d.kind, RxBulkKind::Call { cookie: 0 });
                            let crc = if has_buf { crc32c(&captured) } else { 0 };
                            let digest = tess_proto::auth::hash_bulk(&captured);
                            let tail = &stream[at + blen..at + blen + tlen];
                            at += blen + tlen;
                            svc.finish_bulk(conn, crc, has_buf, Some(&digest), tail, now);
                        }
                    }
                    captured
                };

                let got_w = feed_direct(&mut net.nodes[1], dst_conn, &wire_bytes, false, net.now);
                assert_eq!(got_w, wdata);
                let Some(Out::Serve {
                    from: 1,
                    xid,
                    op: tess_core::svc::ServeOp::Write,
                    len: 8192,
                    data,
                    ..
                }) = net.nodes[1].pop()
                else {
                    panic!("expected direct Serve");
                };
                assert!(data.is_empty());
                net.nodes[1].serve_reply_split(
                    1,
                    xid,
                    tess_core::svc::ServeOp::Write,
                    TessErr::Ok,
                    &wdata,
                    0,
                    0,
                );
                net.pump();
                assert!(matches!(
                    net.outs[0].pop(),
                    Some(Out::NsdDone {
                        cookie: 501,
                        status: TessErr::Ok,
                        ..
                    })
                ));

                // 2) Two pipelined NsdRead replies: first cancelled (discarded),
                // second active (delivered), then a third with corrupted payload CRC.
                net.nodes[0].nsd_read(601, 2, [0xbb; 16], 0, 4096);
                net.nodes[0].nsd_read(602, 2, [0xbb; 16], 4096, 4096);
                net.nodes[0].nsd_read(603, 2, [0xbb; 16], 8192, 4096);
                net.pump();
                net.nodes[0].cancel(601);

                let serves = std::mem::take(&mut net.outs[1]);
                assert_eq!(serves.len(), 3);
                let rdata: Vec<u8> = (0..4096usize).map(|i| (i ^ 0x5c) as u8).collect();
                let rcrc = crc32c(&rdata);
                let mut reply_stream = Vec::new();
                let mut cli_conn = 0;
                for sv in serves {
                    let Out::Serve { from, xid, op, .. } = sv else {
                        panic!()
                    };
                    net.nodes[1].serve_reply_split(from, xid, op, TessErr::Ok, &rdata, 0, rcrc);
                    while let Some(o) = net.nodes[1].pop() {
                        if let Out::Net(Action::SendSplit(s)) = o {
                            cli_conn = net.links[&(1, s.conn)].1;
                            reply_stream.extend_from_slice(&s.frame.head[..s.frame.head_len]);
                            reply_stream.extend_from_slice(&rdata);
                            reply_stream.extend_from_slice(&s.frame.tail[..s.frame.tail_len]);
                        }
                    }
                }
                let one_len = reply_stream.len() / 3;
                // First two frames back-to-back in one stream (601 cancelled, 602 delivered).
                let got_r = feed_direct(
                    &mut net.nodes[0],
                    cli_conn,
                    &reply_stream[..2 * one_len],
                    false,
                    net.now,
                );
                assert_eq!(got_r, rdata);
                assert_eq!(
                    net.nodes[0].pop(),
                    Some(Out::NsdDone {
                        cookie: 602,
                        status: TessErr::Ok,
                        data: Vec::new(),
                        size: 4096,
                    })
                );
                // Third frame with corrupted bulk:
                // - unauthenticated: detected by CRC -> TessErr::Corrupt, connection stays alive.
                // - authenticated: bulk is covered by session MAC -> ProtoError(BadCrc) + close!
                feed_direct(
                    &mut net.nodes[0],
                    cli_conn,
                    &reply_stream[2 * one_len..],
                    true,
                    net.now,
                );
                if auth_key == [0; 32] {
                    assert_eq!(
                        net.nodes[0].pop(),
                        Some(Out::NsdDone {
                            cookie: 603,
                            status: TessErr::Corrupt,
                            data: Vec::new(),
                            size: 4096,
                        })
                    );
                    assert!(net.all_up());
                } else {
                    let mut saw_bad_mac = false;
                    let mut saw_shutdown = false;
                    while let Some(o) = net.nodes[0].pop() {
                        match o {
                            Out::Net(Action::Event(Event::ProtoError {
                                err: tess_proto::wire::WireError::BadCrc,
                                ..
                            })) => saw_bad_mac = true,
                            Out::NsdDone {
                                cookie: 603,
                                status: TessErr::Shutdown,
                                ..
                            } => saw_shutdown = true,
                            _ => {}
                        }
                    }
                    assert!(saw_bad_mac, "tampered bulk must fail session MAC");
                    assert!(saw_shutdown, "in-flight call must fail on MAC drop");
                }
            }
        }
    }
}

#[test]
fn conn_rx_cipher_fragmented_back_to_back_and_direct_bulk() {
    use tess_core::net::FastRxStep;
    use tess_core::svc::decide_direct_fast;
    use tess_format::crc::crc32c;
    use tess_proto::catalog::{Body, Op};
    use tess_proto::frame::{Kind, RpcHeader, Svc, flags};
    use tess_proto::msg::NsdWrite;
    use tess_proto::types::{DataLoc, IoClass, TessErr};

    let mut net = Net::new(2, 4096);
    net.keys = vec![[0x42; 32]; 2];
    net.install(2, 1);
    assert!(net.all_up());

    // Find an established connection between node 0 and node 1.
    let (&(_, c0), &(_, c1)) = net
        .links
        .iter()
        .find(|((a, _), (b, _))| *a == 0 && *b == 1)
        .unwrap();
    let (mut tx0, _rx0) = net.nodes[0].detach_conn_ciphers(c0).unwrap();
    let (_tx1, mut rx1) = net.nodes[1].detach_conn_ciphers(c1).unwrap();

    // Build two back-to-back non-bulk frames (xid 101 and 102) + one direct-bulk
    // NsdWrite frame (xid 103) with 4096 B bulk payload.
    let h1 = RpcHeader::new(Kind::Request, Svc::Tok, Op::TokAcquire.code().1, 101, 1, 2);
    let f1 = tx0.build_frame(h1, b"first-body", &[]).unwrap();
    let h2 = RpcHeader::new(Kind::Request, Svc::Tok, Op::TokAcquire.code().1, 102, 1, 2);
    let f2 = tx0.build_frame(h2, b"second-body", &[]).unwrap();

    let bulk = vec![0xABu8; 4096];
    let bulk_crc = crc32c(&bulk);
    let bulk_digest = tess_proto::auth::hash_bulk(&bulk);
    let nsd_body = Body::NsdWrite(NsdWrite {
        nsd_id: [7; 16],
        sector: 0,
        nsect: 8,
        class: IoClass::Data,
        flags: 0,
        data: DataLoc::Tcp,
        data_crc: bulk_crc,
    })
    .encode()
    .unwrap();
    let mut h3 = RpcHeader::new(Kind::Request, Svc::Nsd, Op::NsdWrite.code().1, 103, 1, 2);
    h3.flags |= flags::HAS_BULK | flags::BULK_CSUM;
    h3.mem_epoch = 1;
    let sf3 = tx0
        .build_split_frame(
            h3,
            &nsd_body,
            bulk.len() as u32,
            Some(bulk_crc),
            Some(&bulk_digest),
        )
        .unwrap();
    let mut f3 = Vec::new();
    f3.extend_from_slice(&sf3.head[..sf3.head_len]);
    f3.extend_from_slice(&bulk);
    f3.extend_from_slice(&sf3.tail[..sf3.tail_len]);

    // 1. Feed 20 bytes of f1 (partial header), then the rest of f1 + ALL of f2
    //    in one chunk. Must consume ONLY the remainder of f1, leaving f2 untouched.
    let mut stream12 = Vec::new();
    stream12.extend_from_slice(&f1);
    stream12.extend_from_slice(&f2);

    let (u0, st0) = rx1.recv_step(&stream12[..20], |p, h, b| {
        decide_direct_fast(p, h, b, 1, 1 << 63)
    });
    assert_eq!(u0, 20);
    assert!(matches!(st0, FastRxStep::Need));

    let rest = &stream12[20..];
    let (u1, st1) = rx1.recv_step(rest, |p, h, b| decide_direct_fast(p, h, b, 1, 1 << 63));
    assert_eq!(u1, f1.len() - 20);
    let FastRxStep::Frame(got1) = st1 else {
        panic!("expected frame 1, got {st1:?}");
    };
    assert_eq!(got1.header.xid, 101);
    assert_eq!(got1.body, b"first-body");

    // f2 must be parsed immediately from `rest[u1..]` with zero bytes trapped!
    let (u2, st2) = rx1.recv_step(&rest[u1..], |p, h, b| {
        decide_direct_fast(p, h, b, 1, 1 << 63)
    });
    assert_eq!(u2, f2.len());
    let FastRxStep::Frame(got2) = st2 else {
        panic!("expected frame 2, got {st2:?}");
    };
    assert_eq!(got2.header.xid, 102);
    assert_eq!(got2.body, b"second-body");

    // 2. Feed 70 bytes of f3 (header + partial body), then the rest of f3
    //    (remaining body + 4096 B bulk + trailer) in one chunk. Must stop at
    //    exact `head_len` so zero bulk bytes are swallowed into `rx1.rx`.
    let (u3a, st3a) = rx1.recv_step(&f3[..70], |p, h, b| decide_direct_fast(p, h, b, 1, 1 << 63));
    assert_eq!(u3a, 70);
    assert!(matches!(st3a, FastRxStep::Need));

    let rest3 = &f3[70..];
    let (u3b, st3b) = rx1.recv_step(rest3, |p, h, b| decide_direct_fast(p, h, b, 1, 1 << 63));
    assert_eq!(u3b, sf3.head_len - 70);
    let FastRxStep::Direct(dir) = st3b else {
        panic!("expected direct bulk, got {st3b:?}");
    };
    assert_eq!(dir.bulk_len as usize, bulk.len());
    assert_eq!(dir.tail_len as usize, sf3.tail_len);
    let bulk_and_tail = &rest3[u3b..];
    assert_eq!(&bulk_and_tail[..bulk.len()], &bulk[..]);
    let tail = &bulk_and_tail[bulk.len()..bulk.len() + dir.tail_len as usize];
    let (hdr3, _) = rx1
        .finish_bulk(bulk_crc, true, Some(&bulk_digest), tail)
        .unwrap();
    assert_eq!(hdr3.xid, 103);
    assert_eq!(hdr3.status, TessErr::Ok);
}

#[test]
fn self_fence_only_after_authenticated_handshake_and_never_on_forged_frames() {
    // Node 2 is at epoch 1 (simulating a VM that was paused and missed epoch 2).
    // Node 1 advances to epoch 2 and dials Node 2 with Hello(mem_epoch = 2).
    // With a cluster auth key configured (§14.5):
    // 1. An unauthenticated Hello(mem_epoch = 2) MUST NOT emit SelfFence.
    // 2. Completing the authenticated handshake (Node 1's first sealed Ping)
    //    MUST emit Action::SelfFence { epoch: 2, verified: true } strictly BEFORE
    //    the reply to that frame.
    let key = [0x42u8; 32];
    let mut v1 = view(2, 2, 1);
    v1.auth_key = key;
    let mut v2 = view(2, 1, 2);
    v2.auth_key = key;
    let mut n1 = Node::new([1; 16]);
    let mut n2 = Node::new([2; 16]);
    n1.set_membership(v1, 0).unwrap();
    n2.set_membership(v2, 0).unwrap();

    // Drain n1's Connect action and drive n1 -> Hello frame bytes.
    let mut dial_conn = None;
    while let Some(a) = n1.pop_action() {
        if let Action::Connect { conn, .. } = a {
            dial_conn = Some(conn);
        }
    }
    let dial_conn = dial_conn.expect("node 1 dials node 2");
    n1.on_connected(dial_conn, 10);
    let mut hello_bytes = Vec::new();
    while let Some(a) = n1.pop_action() {
        if let Action::Send { conn, bytes } = a
            && conn == dial_conn
        {
            hello_bytes.extend_from_slice(&bytes);
        }
    }
    assert!(!hello_bytes.is_empty());

    // Drain any initial actions on n2, then accept and feed unauthenticated Hello(epoch=2).
    while n2.pop_action().is_some() {}
    let acc = n2.on_accepted(20);
    n2.on_recv(acc, &hello_bytes, 25);

    let mut hello_reply = Vec::new();
    while let Some(a) = n2.pop_action() {
        assert!(
            !matches!(a, Action::SelfFence { .. }),
            "unauthenticated Hello must not trigger SelfFence: {a:?}"
        );
        if let Action::Send { conn, bytes } = a
            && conn == acc
        {
            hello_reply.extend_from_slice(&bytes);
        }
    }
    assert!(!hello_reply.is_empty(), "HelloReply must be emitted");

    // Feed HelloReply to n1: n1 verifies acceptor_proof and sends sealed Ping(epoch=2).
    n1.on_recv(dial_conn, &hello_reply, 30);
    let mut sealed_ping = Vec::new();
    while let Some(a) = n1.pop_action() {
        if let Action::Send { conn, bytes } = a
            && conn == dial_conn
        {
            sealed_ping.extend_from_slice(&bytes);
        }
    }
    assert!(!sealed_ping.is_empty(), "n1 must send sealed Ping");

    // Feed sealed Ping(epoch=2) to n2: authenticated frame triggers SelfFence BEFORE PingReply!
    n2.on_recv(acc, &sealed_ping, 35);
    let mut actions = Vec::new();
    while let Some(a) = n2.pop_action() {
        actions.push(a);
    }
    let fence_pos = actions
        .iter()
        .position(|a| {
            matches!(
                a,
                Action::SelfFence {
                    epoch: 2,
                    verified: true
                }
            )
        })
        .expect("verified SelfFence(epoch=2) must be emitted on first authenticated frame");
    let send_pos = actions
        .iter()
        .position(|a| matches!(a, Action::Send { conn, .. } if *conn == acc))
        .expect("PingReply Send must be emitted");
    assert!(
        fence_pos < send_pos,
        "SelfFence ({fence_pos}) must precede PingReply ({send_pos})"
    );

    // Now test forged unauthenticated Hello(epoch=999) and forged HelloReply(epoch=999)
    // with the wrong auth key: neither must trigger SelfFence or poison seen_epoch.
    let mut rogue = Node::new([9; 16]);
    let mut vr = view(2, 999, 1);
    vr.auth_key = [0x99u8; 32]; // wrong cluster key!
    rogue.set_membership(vr, 0).unwrap();
    let mut r_conn = None;
    while let Some(a) = rogue.pop_action() {
        if let Action::Connect { conn, .. } = a {
            r_conn = Some(conn);
        }
    }
    let r_conn = r_conn.unwrap();
    rogue.on_connected(r_conn, 10);
    let mut forged_hello = Vec::new();
    while let Some(a) = rogue.pop_action() {
        if let Action::Send { conn, bytes } = a
            && conn == r_conn
        {
            forged_hello.extend_from_slice(&bytes);
        }
    }
    let mut victim = Node::new([2; 16]);
    let mut vv = view(2, 1, 2);
    vv.auth_key = key;
    victim.set_membership(vv, 0).unwrap();
    let mut v_dial = None;
    while let Some(a) = victim.pop_action() {
        if let Action::Connect { conn, .. } = a {
            v_dial = Some(conn);
        }
    }
    let v_acc = victim.on_accepted(40);
    victim.on_recv(v_acc, &forged_hello, 45);
    while let Some(a) = victim.pop_action() {
        assert!(
            !matches!(a, Action::SelfFence { .. }),
            "forged Hello(epoch=999) must never trigger SelfFence: {a:?}"
        );
    }

    // Also feed a forged HelloReply(epoch=999) with wrong proof to victim's outgoing dial conn.
    let mut rogue_acc = Node::new([2; 16]);
    let mut vra = view(2, 999, 1);
    vra.auth_key = [0x99u8; 32];
    rogue_acc.set_membership(vra, 0).unwrap();
    while rogue_acc.pop_action().is_some() {}
    if let Some(v_dial) = v_dial {
        victim.on_connected(v_dial, 50);
        let mut v_hello = Vec::new();
        while let Some(a) = victim.pop_action() {
            if let Action::Send { conn, bytes } = a
                && conn == v_dial
            {
                v_hello.extend_from_slice(&bytes);
            }
        }
        let ra = rogue_acc.on_accepted(55);
        rogue_acc.on_recv(ra, &v_hello, 60);
        let mut forged_reply = Vec::new();
        while let Some(a) = rogue_acc.pop_action() {
            if let Action::Send { conn, bytes } = a
                && conn == ra
            {
                forged_reply.extend_from_slice(&bytes);
            }
        }
        assert!(!forged_reply.is_empty());
        victim.on_recv(v_dial, &forged_reply, 65);
        let mut saw_close = false;
        while let Some(a) = victim.pop_action() {
            assert!(
                !matches!(a, Action::SelfFence { .. }),
                "forged HelloReply(epoch=999) must never trigger SelfFence: {a:?}"
            );
            if matches!(a, Action::Close { conn } if conn == v_dial) {
                saw_close = true;
            }
        }
        assert!(saw_close, "forged HelloReply must drop the connection");
    }
}

/// Multi-address data network, IPv6 endpoints, and single-path failover (§13.1):
/// - dual-homed nodes (IPv4 + IPv6 endpoints) stripe `tcp_conns` across distinct paths;
/// - cutting the primary path promotes the surviving auxiliary path immediately so the
///   peer stays `PeerState::Up` (no expel), failing only in-flight RPCs on the dead socket
///   for immediate retry over the surviving path;
/// - only when ALL paths fail does the peer transition to `PeerState::Down`, and redials
///   rotate across endpoints automatically.
#[test]
fn multipath_failover_and_ipv6_endpoints() {
    use tess_proto::ctl::{AF_IPV4, AF_IPV6};
    use tess_proto::frame::Svc;
    use tess_proto::types::TessErr;

    let ep1_a = Endpoint::v4([10, 10, 0, 1], 1191);
    let ep1_b = Endpoint::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 1191);
    let ep2_a = Endpoint::v4([10, 10, 0, 2], 1191);
    let ep2_b = Endpoint::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 1191);
    assert_eq!(ep1_a.family, AF_IPV4);
    assert_eq!(ep1_b.family, AF_IPV6);
    assert!(ep1_b.is_ipv6());

    let mk_view = |local: u32| Membership {
        cluster_id: [0xd9; 16],
        epoch: 1,
        local,
        members: vec![
            Member {
                node: 1,
                tcp: ep1_a,
                extra_tcp: vec![ep1_b],
                incarnation: 0,
                boot: 0,
                pubkey: [0; 32],
            },
            Member {
                node: 2,
                tcp: ep2_a,
                extra_tcp: vec![ep2_b],
                incarnation: 0,
                boot: 0,
                pubkey: [0; 32],
            },
        ],
        auth_key: [0; 32],
        node_privkey: [0; 32],
        ping_ms: 1000,
        peer_timeout_ms: 5000,
    };

    let mut n1 = Node::new([1; 16]);
    let mut n2 = Node::new([2; 16]);
    n1.set_conns_per_peer(2);
    n2.set_conns_per_peer(2);
    n1.set_membership(mk_view(1), 1).unwrap();
    n2.set_membership(mk_view(2), 1).unwrap();
    assert_eq!(n1.listen_endpoints(), vec![ep1_a, ep1_b]);
    assert_eq!(n2.listen_endpoints(), vec![ep2_a, ep2_b]);

    let mut links: BTreeMap<(usize, u64), (usize, u64)> = BTreeMap::new();
    let mut dialed_eps: Vec<(u64, Endpoint)> = Vec::new();
    let mut wire: VecDeque<(usize, u64, Vec<u8>)> = VecDeque::new();
    let mut now = 10u64;

    let pump = |n1: &mut Node,
                n2: &mut Node,
                links: &mut BTreeMap<(usize, u64), (usize, u64)>,
                dialed_eps: &mut Vec<(u64, Endpoint)>,
                wire: &mut VecDeque<(usize, u64, Vec<u8>)>,
                replies: &mut Vec<(u64, TessErr)>,
                now: u64| {
        for _ in 0..200 {
            let mut moved = false;
            for side in 0..2 {
                loop {
                    let act = if side == 0 {
                        n1.pop_action()
                    } else {
                        n2.pop_action()
                    };
                    let Some(a) = act else { break };
                    moved = true;
                    match a {
                        Action::Connect { conn, endpoint } => {
                            dialed_eps.push((conn, endpoint));
                            let peer_node = if side == 0 { &mut *n2 } else { &mut *n1 };
                            let acc = peer_node.on_accepted(now);
                            let peer_side = 1 - side;
                            links.insert((side, conn), (peer_side, acc));
                            links.insert((peer_side, acc), (side, conn));
                            let node2 = if side == 0 { &mut *n1 } else { &mut *n2 };
                            node2.on_connected(conn, now);
                        }
                        Action::Send { conn, bytes } => {
                            if let Some(&(ps, pc)) = links.get(&(side, conn)) {
                                wire.push_back((ps, pc, bytes));
                            }
                        }
                        Action::Close { conn } => {
                            if let Some((ps, pc)) = links.remove(&(side, conn)) {
                                links.remove(&(ps, pc));
                            }
                        }
                        Action::Request(req) => {
                            let node2 = if side == 0 { &mut *n1 } else { &mut *n2 };
                            node2.reply(
                                req.from,
                                req.xid,
                                req.service,
                                req.op,
                                TessErr::Ok,
                                b"ok",
                                &[],
                            );
                        }
                        Action::Reply { xid, status, .. } => {
                            replies.push((xid, status));
                        }
                        _ => {}
                    }
                }
            }
            if let Some((side, c, bytes)) = wire.pop_front() {
                moved = true;
                let node = if side == 0 { &mut *n1 } else { &mut *n2 };
                node.on_recv(c, &bytes, now);
            }
            if !moved {
                break;
            }
        }
    };

    let mut replies = Vec::new();
    pump(
        &mut n1,
        &mut n2,
        &mut links,
        &mut dialed_eps,
        &mut wire,
        &mut replies,
        now,
    );

    // Both IPv4 (primary) and IPv6 (auxiliary) endpoints were dialed!
    assert_eq!(dialed_eps.len(), 2, "dialed={dialed_eps:?}");
    assert_eq!(dialed_eps[0].1, ep2_a, "primary dials IPv4 endpoint");
    assert_eq!(dialed_eps[1].1, ep2_b, "aux lane dials IPv6 endpoint");
    let primary_conn = dialed_eps[0].0;
    let aux_conn = dialed_eps[1].0;
    assert_eq!(n1.status().peers[0].state, PeerState::Up);

    // Start an RPC on the primary path, then cut ONLY the primary path (pulling NIC 1!).
    let xid1 = n1.call(2, Svc::Tok, 1, b"req1", &[]).unwrap();
    // Simulate primary NIC cable pulled before reply returns.
    if let Some((ps, pc)) = links.remove(&(0, primary_conn)) {
        links.remove(&(ps, pc));
    }
    now += 100_000;
    n1.on_closed(primary_conn, now);

    // Peer MUST stay Up (auxiliary IPv6 path promoted to primary; no node expel!).
    assert_eq!(
        n1.status().peers[0].state,
        PeerState::Up,
        "surviving IPv6 path must keep peer Up when primary IPv4 path fails"
    );
    // In-flight RPC on dead socket fails cleanly for immediate caller retry...
    pump(
        &mut n1,
        &mut n2,
        &mut links,
        &mut dialed_eps,
        &mut wire,
        &mut replies,
        now,
    );
    assert!(
        replies.contains(&(xid1, TessErr::Shutdown)),
        "in-flight RPC on cut path must fail cleanly for retry: {replies:?}"
    );
    // ...and retry succeeds immediately over the promoted IPv6 path!
    let xid2 = n1.call(2, Svc::Tok, 1, b"req2", &[]).unwrap();
    pump(
        &mut n1,
        &mut n2,
        &mut links,
        &mut dialed_eps,
        &mut wire,
        &mut replies,
        now,
    );
    assert!(
        replies.contains(&(xid2, TessErr::Ok)),
        "retried RPC must succeed over surviving IPv6 path: {replies:?}"
    );

    // Only when the last surviving path is ALSO cut does the peer go Down!
    if let Some((ps, pc)) = links.remove(&(0, aux_conn)) {
        links.remove(&(ps, pc));
    }
    n1.on_closed(aux_conn, now + 100);
    assert_eq!(n1.status().peers[0].state, PeerState::Down);
}

#[test]
fn x25519_revocation_and_bulk_tamper_rejected() {
    use tess_format::crc::crc32c;
    use tess_proto::auth::{hash_bulk, x25519_public};
    use tess_proto::catalog::{Body, Op};
    use tess_proto::frame::{Kind, RpcHeader, Svc, flags};
    use tess_proto::msg::NsdWrite;
    use tess_proto::types::{DataLoc, IoClass};

    let cluster_key = [0x99u8; 32];
    let priv1 = [0x11u8; 32];
    let priv2 = [0x22u8; 32];
    let priv3 = [0x33u8; 32];
    let pub1 = x25519_public(&priv1);
    let pub2 = x25519_public(&priv2);
    let pub3 = x25519_public(&priv3);

    let mk = |epoch: u64, local: u32, privk: [u8; 32], members: Vec<(u32, [u8; 32])>| Membership {
        cluster_id: [0xc8; 16],
        epoch,
        local,
        members: members
            .into_iter()
            .map(|(node, pubkey)| Member {
                node,
                tcp: Endpoint::v4([10, 0, 0, node as u8], 1191),
                extra_tcp: Vec::new(),
                incarnation: 0,
                boot: 0,
                pubkey,
            })
            .collect(),
        auth_key: cluster_key,
        node_privkey: privk,
        ping_ms: 1000,
        peer_timeout_ms: 5000,
    };

    // 1. 3-node X25519 mesh comes up and exchanges pairwise-authenticated RPCs.
    let mut nodes = [Node::new([1; 16]), Node::new([2; 16]), Node::new([3; 16])];
    let all3 = vec![(1, pub1), (2, pub2), (3, pub3)];
    nodes[0]
        .set_membership(mk(1, 1, priv1, all3.clone()), 1)
        .unwrap();
    nodes[1]
        .set_membership(mk(1, 2, priv2, all3.clone()), 1)
        .unwrap();
    nodes[2].set_membership(mk(1, 3, priv3, all3), 1).unwrap();

    let mut links: BTreeMap<(usize, u64), (usize, u64)> = BTreeMap::new();
    let mut wire: VecDeque<(usize, u64, Vec<u8>)> = VecDeque::new();
    let mut now = 1u64;
    let pump_nodes = |nodes: &mut [Node],
                      links: &mut BTreeMap<(usize, u64), (usize, u64)>,
                      wire: &mut VecDeque<(usize, u64, Vec<u8>)>,
                      now: u64|
     -> Vec<(usize, Event)> {
        let mut evs = Vec::new();
        for _ in 0..32 {
            let mut progress = false;
            for i in 0..nodes.len() {
                while let Some(a) = nodes[i].pop_action() {
                    progress = true;
                    match a {
                        Action::Connect { conn, endpoint } => {
                            let dst = (endpoint.addr[3] as usize).saturating_sub(1);
                            if dst < nodes.len() {
                                let ac = nodes[dst].on_accepted(now);
                                links.insert((i, conn), (dst, ac));
                                links.insert((dst, ac), (i, conn));
                                nodes[i].on_connected(conn, now);
                            }
                        }
                        Action::Send { conn, bytes } => {
                            if let Some(&(dst, dc)) = links.get(&(i, conn)) {
                                wire.push_back((dst, dc, bytes));
                            }
                        }
                        Action::Close { conn } => {
                            if let Some((dst, dc)) = links.remove(&(i, conn)) {
                                links.remove(&(dst, dc));
                                nodes[dst].on_closed(dc, now);
                            }
                        }
                        Action::Event(e) => evs.push((i, e)),
                        _ => {}
                    }
                }
            }
            while let Some((dst, dc, bytes)) = wire.pop_front() {
                progress = true;
                nodes[dst].on_recv(dc, &bytes, now);
            }
            if !progress {
                break;
            }
        }
        evs
    };
    pump_nodes(&mut nodes, &mut links, &mut wire, now);
    for n in &nodes {
        assert_eq!(n.status().peers.len(), 2);
        assert!(n.status().peers.iter().all(|p| p.state == PeerState::Up));
    }

    // 2. Tampering with bulk payload AND recomputing unkeyed BULK_CSUM CRC32C
    //    is still rejected by the keyed session MAC!
    let (&(_, c01), &(_, c10)) = links
        .iter()
        .find(|((a, _), (b, _))| *a == 0 && *b == 1)
        .unwrap();
    let (mut tx0, _rx0) = nodes[0].detach_conn_ciphers(c01).unwrap();
    let (_tx1, mut rx1) = nodes[1].detach_conn_ciphers(c10).unwrap();
    let mut bulk = vec![0x5Au8; 4096];
    let crc_orig = crc32c(&bulk);
    let dig_orig = hash_bulk(&bulk);
    let body = Body::NsdWrite(NsdWrite {
        nsd_id: [0xaa; 16],
        sector: 0,
        nsect: 8,
        class: IoClass::Data,
        flags: 0,
        data: DataLoc::Tcp,
        data_crc: crc_orig,
    })
    .encode()
    .unwrap();
    let mut h = RpcHeader::new(Kind::Request, Svc::Nsd, Op::NsdWrite.code().1, 901, 1, 2);
    h.flags |= flags::HAS_BULK | flags::BULK_CSUM;
    h.mem_epoch = 1;
    let sf = tx0
        .build_split_frame(h, &body, bulk.len() as u32, Some(crc_orig), Some(&dig_orig))
        .unwrap();
    // Attacker flips 1 bit in bulk and recomputes the unkeyed CRC32C trailer.
    bulk[123] ^= 0x01;
    let crc_forged = crc32c(&bulk);
    let dig_forged = hash_bulk(&bulk);
    let mut forged_tail = sf.tail;
    forged_tail[..4].copy_from_slice(&crc_forged.to_le_bytes());

    let (_, step) = rx1.recv_step(&sf.head[..sf.head_len], |p, hdr, b| {
        tess_core::svc::decide_direct_fast(p, hdr, b, 1, 1 << 63)
    });
    assert!(matches!(step, tess_core::net::FastRxStep::Direct(_)));
    let err = rx1
        .finish_bulk(
            crc_forged,
            true,
            Some(&dig_forged),
            &forged_tail[..sf.tail_len],
        )
        .unwrap_err();
    assert_eq!(
        err,
        tess_proto::wire::WireError::BadCrc,
        "recomputing unkeyed CRC32C must NOT bypass bulk-authenticated session MAC"
    );

    // 3. Revoke node 3 from nodes 1 & 2 (epoch 2): even knowing `cluster_key`,
    //    node 3 cannot impersonate node 2 (lacks priv2) or connect as node 3.
    now += 100;
    let only12 = vec![(1, pub1), (2, pub2)];
    nodes[0]
        .set_membership(mk(2, 1, priv1, only12.clone()), now)
        .unwrap();
    nodes[1]
        .set_membership(mk(2, 2, priv2, only12), now)
        .unwrap();
    pump_nodes(&mut nodes, &mut links, &mut wire, now);
    assert_eq!(nodes[0].status().peers.len(), 1);

    // Rogue node with cluster_key + priv3 tries to impersonate node 1 to node 2!
    let mut rogue = Node::new([9; 16]);
    rogue
        .set_membership(mk(2, 1, priv3, vec![(1, pub1), (2, pub2)]), now)
        .unwrap();
    let mut rogue_conn = 0;
    while let Some(a) = rogue.pop_action() {
        if let Action::Connect { conn, .. } = a {
            rogue_conn = conn;
        }
    }
    assert_ne!(rogue_conn, 0);
    let accept_c = nodes[1].on_accepted(now);
    rogue.on_connected(rogue_conn, now);
    let mut refused = false;
    for _ in 0..8 {
        while let Some(a) = rogue.pop_action() {
            match a {
                Action::Send { bytes, .. } => nodes[1].on_recv(accept_c, &bytes, now),
                Action::Event(Event::Refused { .. }) => refused = true,
                _ => {}
            }
        }
        while let Some(a) = nodes[1].pop_action() {
            match a {
                Action::Send { bytes, .. } => rogue.on_recv(rogue_conn, &bytes, now),
                Action::Event(Event::Refused { .. }) => refused = true,
                _ => {}
            }
        }
    }
    assert!(
        refused,
        "revoked node with shared cluster_key but wrong X25519 private key must be refused"
    );

    // 4. Key rotation on node 2 (epoch 3): node 1 closes old session and reconnects.
    let priv2_new = [0x44u8; 32];
    let pub2_new = x25519_public(&priv2_new);
    let rot = vec![(1, pub1), (2, pub2_new)];
    now += 100;
    nodes[0]
        .set_membership(mk(3, 1, priv1, rot.clone()), now)
        .unwrap();
    nodes[1]
        .set_membership(mk(3, 2, priv2_new, rot), now)
        .unwrap();
    let mut evs = pump_nodes(&mut nodes, &mut links, &mut wire, now);
    now += 1_000_000_000;
    nodes[0].tick(now);
    evs.extend(pump_nodes(&mut nodes, &mut links, &mut wire, now));
    assert!(
        evs.iter()
            .any(|(i, e)| *i == 0 && matches!(e, Event::PeerDown { node: 2 })),
        "rotating peer pubkey must tear down old session"
    );
    assert!(
        evs.iter()
            .any(|(i, e)| *i == 0 && matches!(e, Event::PeerUp { node: 2, .. })),
        "peers must reconnect using the rotated X25519 public key"
    );
    assert_eq!(nodes[0].status().peers[0].state, PeerState::Up);
}

#[test]
fn dir_batch_call_and_reply_over_authenticated_transport() {
    use tess_proto::msg::{
        DirAttr, DirOp, DirOpBatch, DirOpBatchReply, DirOpItem, DirOpReply, dir_op,
    };
    use tess_proto::wire::{Bytes, Wire};

    let mut net = Net::new(2, 4096);
    net.keys = vec![[0x55; 32]; 2];
    net.install(2, 1);
    assert!(net.all_up());

    let fs_id = [0xd2; 16];
    let items: Vec<DirOpItem> = (1..=8u64)
        .map(|seq| DirOpItem {
            op: DirOp {
                op: dir_op::CREATE,
                flags: 0,
                dir: 42,
                name: Bytes(format!("obj-{seq}").into_bytes()),
                name2: Bytes::default(),
                target: Bytes::default(),
                ino: 0,
                mode: 0o100644,
                umask: 0,
                uid: 1000,
                gid: 1000,
                rdev: 0,
                now: tess_format::inode::Ts {
                    sec: 1_700_000_000,
                    nsec: seq as u32,
                },
            },
            req_node: 1,
            req_inc: 1,
            req_seq: seq,
            req_retry: 0,
        })
        .collect();

    net.nodes[0].dir_batch_call(777, 2, fs_id, DirOpBatch { dir: 42, items });
    net.pump();

    let Some(Out::DirBatchServe {
        from: 1,
        xid,
        fs_id: got_fs,
        batch,
    }) = net.outs[1].pop()
    else {
        panic!("expected DirBatchServe on metanode");
    };
    assert_eq!(got_fs, fs_id);
    assert_eq!(batch.dir, 42);
    assert_eq!(batch.items.len(), 8);

    let mk_attr = |ino: u64| DirAttr {
        ino,
        generation: 1,
        mode: 0o100644,
        nlink: 1,
        uid: 1000,
        gid: 1000,
        rdev: 0,
        size: 0,
        blocks: 0,
        atime: tess_format::inode::Ts::default(),
        mtime: tess_format::inode::Ts::default(),
        ctime: tess_format::inode::Ts::default(),
        btime: tess_format::inode::Ts::default(),
        flags: 0,
    };
    let replies: Vec<DirOpReply> = batch
        .items
        .iter()
        .enumerate()
        .map(|(i, _)| DirOpReply {
            err: 0,
            flags: 0,
            attr: mk_attr(100 + i as u64),
            dir: mk_attr(42),
            other: mk_attr(0),
        })
        .collect();
    net.nodes[1].dir_batch_reply(1, xid, DirOpBatchReply { replies });
    net.pump();

    let Some(Out::NsdDone {
        cookie: 777,
        status: tess_proto::types::TessErr::Ok,
        data,
        ..
    }) = net.outs[0].pop()
    else {
        panic!("expected NsdDone for DirOpBatch");
    };
    let decoded = DirOpBatchReply::from_slice(&data).unwrap();
    assert_eq!(decoded.replies.len(), 8);
    assert_eq!(decoded.replies[0].attr.ino, 100);
    assert_eq!(decoded.replies[7].attr.ino, 107);
}

/// Below feature level 17 (`Member::boot == 0`), a node that fast-restarts
/// with a new `boot_id` under the same `incarnation` and view epoch is caught
/// on `Event::PeerUp` via `TokServer::saw_restart` (§15.2): a non-FSM token
/// manager that observed the restart freezes the node and refuses to release
/// it on an out-of-date `TokRecovered` notice from the FSM until the FSM asks
/// about the restart (`TokFreezeWithdraw`).
#[test]
fn pre_fl17_same_incarnation_peer_up_saw_restart_ignores_stale_recovered() {
    use tess_core::svc::FsRole;
    use tess_proto::catalog::{Body, EXT_FS_ID};
    use tess_proto::msg::TokRecovered;
    use tess_proto::types::{Mode, TessErr, TokenKey};

    let fs_id = [0x44; 16];
    let key = TokenKey::InodeObj { ino: 68 };
    let role = FsRole {
        fs_id,
        token_server: 1,
        managers: vec![2],
        slot_nodes: vec![3],
        epoch: 1,
    };

    // 3 nodes at view epoch 1 with boot=0 (pre-FL17), incarnation=0.
    // Node 1 = FSM, Node 2 = token manager for `key`, Node 3 = client.
    let mut net = Net::new(3, 65536);
    net.install(3, 1);
    for n in &mut net.nodes {
        n.update_roles(std::slice::from_ref(&role), &[]);
    }
    net.pump();

    // Answer initial rebuild reports on nodes 1 and 2 (empty tables).
    for _ in 0..4 {
        for i in 0..3 {
            for o in std::mem::take(&mut net.outs[i]) {
                if let Out::Report { from, xid, .. } = o {
                    net.nodes[i].take_report_mask(from, xid);
                    net.nodes[i].tok_report_reply(from, xid, vec![], None, vec![], false, false);
                }
            }
        }
        net.pump();
    }

    // Node 3 acquires `key` in XW from token manager node 2.
    net.nodes[2].tok_acquire(10, 0, fs_id, key, Mode::Xw);
    net.pump();
    let got = net.outs[2].drain(..).find_map(|o| match o {
        Out::TokDone {
            cookie: 10,
            status,
            mode,
            ..
        } => Some((status, mode)),
        _ => None,
    });
    assert_eq!(got, Some((TessErr::Ok, Mode::Xw)));
    assert!(!net.nodes[1].token_server().is_recovering(&fs_id, 3));

    // Node 3 crashes and fast-restarts with a new boot_id, same incarnation=0,
    // same view epoch 1 (pre-FL17), and reconnects to node 2 while cut off from
    // FSM (node 1) so node 1 does NOT know about the restart yet.
    net.hang_up(2);
    net.nodes[2] = Services::new(Node::new([0x99; 16]));
    net.cut = Some((0, 2)); // node 1 <-> node 3 cut; node 2 <-> node 3 connects
    net.nodes[2].set_membership(view(3, 1, 3), net.now).unwrap();
    net.nodes[2].update_roles(std::slice::from_ref(&role), &[]);
    net.pump();
    for _ in 0..4 {
        net.now += PING_INTERVAL_NS;
        for n in &mut net.nodes {
            n.tick(net.now);
        }
        net.pump();
    }

    // Node 2 observed node 3's `PeerUp` with a changed boot_id under the same
    // incarnation: it froze node 3 AND recorded `restarted` (`saw_restart`).
    assert!(
        net.nodes[1].token_server().is_recovering(&fs_id, 3),
        "node 2 must freeze node 3 on boot_id change"
    );

    // An out-of-date `TokRecovered(3)` from FSM (node 1) — which has not asked
    // node 2 about this restart — arrives at node 2. With `saw_restart`,
    // `TokShard::told_recovered` sees `awaits_question == true` and keeps node 3
    // frozen (refusing to release it prematurely).
    let mut body = Body::TokRecovered(TokRecovered { node: 3, inc: 0 })
        .encode()
        .unwrap();
    tess_proto::catalog::push_ext(&mut body, EXT_FS_ID, &fs_id).unwrap();
    let (svc, code) = tess_proto::catalog::Op::TokRecovered.code();
    net.nodes[0]
        .node_mut()
        .call(2, svc, code, &body, &[])
        .unwrap();
    net.pump();

    assert!(
        net.nodes[1].token_server().is_recovering(&fs_id, 3),
        "stale TokRecovered must NOT release node 3 before FSM asks about its restart"
    );

    // Verify node 1 cannot acquire `key` while node 3 remains frozen.
    net.nodes[0].tok_acquire(11, 0, fs_id, key, Mode::Xw);
    net.pump();
    let st = net.outs[0].drain(..).find_map(|o| match o {
        Out::TokDone {
            cookie: 11, status, ..
        } => Some(status),
        _ => None,
    });
    assert_eq!(st, Some(TessErr::Recovering));
}
