//! Replays traces of the Quint specs in `specs/quint` on the state machines
//! the module runs and compares the states after every step. See `tests/`.
//!
//! Here: what the replays share, an in-memory network between [`Services`]
//! and a count of the steps that ran.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use tess_core::net::{Action, ConnId, Node};
use tess_core::svc::{FsRole, Out, Services, classify_tok_fast, handle_tok_shard_fast};
use tess_proto::catalog::Op;
use tess_proto::ctl::{Endpoint, Member, Membership};
use tess_proto::frame::{self, Kind, Parsed, RpcHeader, Svc};
use tess_proto::msg::PingReply;
use tess_proto::types::NodeId;
use tess_proto::wire::Wire;

pub const FS: [u8; 16] = [7; 16];
const TICK_NS: u64 = 1_000_000;

/// A view of `epoch` as node `local` gets it; `members` with incarnations.
pub fn view(epoch: i64, local: NodeId, members: &[(NodeId, u32)]) -> Membership {
    let with_boot: Vec<_> = members.iter().map(|&(n, inc)| (n, inc, 0)).collect();
    view_boot(epoch, local, &with_boot)
}

/// A view of `epoch` as node `local` gets it; `members` with `(node, incarnation, boot)`.
pub fn view_boot(epoch: i64, local: NodeId, members: &[(NodeId, u32, u64)]) -> Membership {
    Membership {
        auth_key: [0; 32],
        node_privkey: [0; 32],
        ping_ms: 0,
        peer_timeout_ms: 0,
        cluster_id: [7; 16],
        epoch: epoch as u64,
        local,
        members: members
            .iter()
            .map(|&(node, incarnation, boot)| Member {
                node,
                tcp: Endpoint::v4([10, 0, 0, node as u8], 1191),
                extra_tcp: Vec::new(),
                incarnation,
                boot,
                pubkey: [0; 32],
            })
            .collect(),
    }
}

/// Nodes `1..=nodes.len()` over a network that delivers at once.
#[derive(Default)]
pub struct Net {
    pub nodes: Vec<Services>,
    /// Requests a shard can answer under its own lock go the way the module
    /// sends them, past `Services` (§9.7).
    pub fast: bool,
    /// How many went that way.
    pub fast_served: u64,
    /// Requests of this kind wait for [`Net::deliver`].
    pub hold: Option<Op>,
    /// So do these requests and replies.
    pub hold_if: Option<fn(&RpcHeader, &[u8]) -> bool>,
    /// And requests of these kinds.
    pub hold_also: Option<Op>,
    pub hold_more: Vec<Op>,
    held: Vec<(usize, ConnId, Vec<u8>)>,
    /// Every request ever held.
    sent: Vec<(usize, ConnId, Vec<u8>)>,
    /// Nodes that cannot connect to each other, the lower first.
    pub apart: BTreeSet<(i64, i64)>,
    /// Nodes that have not noticed that others are at a later view.
    pub unheard: BTreeSet<i64>,
    /// Replies are lost while this is set.
    pub deaf: bool,
    links: BTreeMap<(usize, ConnId), (usize, ConnId)>,
    /// Ends that did not notice yet that the other closed the connection: what
    /// it had sent before may still arrive. With who that is.
    half: BTreeMap<(usize, ConnId), usize>,
    /// Ends whose peer crashed ([`Net::crash`]) and that do not know, with who
    /// that is.
    half_open: BTreeMap<(usize, ConnId), usize>,
    wire: VecDeque<(usize, ConnId, Vec<u8>)>,
    now: u64,
}

impl Net {
    pub fn new(n: u8) -> Self {
        Self {
            nodes: (1..=n).map(|i| Services::new(Node::new([i; 16]))).collect(),
            now: 1,
            ..Self::default()
        }
    }

    pub fn node(&mut self, n: i64) -> &mut Services {
        &mut self.nodes[n as usize - 1]
    }

    pub fn epoch(&self, n: i64) -> i64 {
        self.nodes[n as usize - 1].node().epoch() as i64
    }

    /// The daemon hands over the roles of a view to come (`MOUNT_PREPARE`).
    pub fn prepare(&mut self, n: i64, role: &FsRole) {
        self.node(n).update_roles(std::slice::from_ref(role), &[]);
    }

    /// As `tess_node_set_membership` does, after [`Net::prepare`]: the view,
    /// then the roles with who left.
    pub fn install(&mut self, m: Membership, role: &FsRole) {
        let now = self.now;
        let me = m.local as usize - 1;
        let s = &mut self.nodes[me];
        let before = s.node().members();
        s.set_membership(m, now).unwrap();
        let after = s.node().members();
        let removed: Vec<NodeId> = before
            .iter()
            .filter(|b| !after.contains(b))
            .map(|b| b.0)
            .collect();
        s.update_roles(std::slice::from_ref(role), &removed);
        // One it left alone and knows again finds out now.
        let known: Vec<_> = self
            .half
            .iter()
            .filter(|(k, j)| **j == me && after.iter().any(|a| a.0 as usize - 1 == k.0))
            .map(|(k, _)| *k)
            .collect();
        for (i, c) in known {
            self.half.remove(&(i, c));
            self.held.retain(|h| (h.0, h.1) != (i, c));
            self.nodes[i].node_mut().on_closed(c, now);
        }
    }

    /// Every node in its first view and connected, then the roles.
    pub fn boot(&mut self, members: &[(NodeId, u32)], role: &FsRole) {
        let with_boot: Vec<_> = members.iter().map(|&(n, inc)| (n, inc, 0)).collect();
        self.boot_with(&with_boot, role);
    }

    /// As [`Net::boot`], with per-member boot tags (`Member::boot`).
    pub fn boot_with(&mut self, members: &[(NodeId, u32, u64)], role: &FsRole) {
        let now = self.now;
        for &(n, _, _) in members {
            let v = view_boot(1, n, members);
            self.node(i64::from(n)).set_membership(v, now).unwrap();
        }
        assert!(self.pump().is_empty());
        for &(n, _, _) in members {
            self.node(i64::from(n))
                .update_roles(std::slice::from_ref(role), &[]);
        }
    }

    pub fn tick(&mut self, n: i64) {
        self.now += TICK_NS;
        let now = self.now;
        // Not long enough after a crash to give the other end up.
        for (_, c) in self.half_open.keys().filter(|e| e.0 as i64 + 1 == n) {
            self.nodes[n as usize - 1].node_mut().on_recv(*c, &[], now);
        }
        self.node(n).tick(now);
    }

    /// Deliver every message; returns what the nodes ask of their embedder.
    pub fn pump(&mut self) -> Vec<(i64, Out)> {
        let mut outs = Vec::new();
        loop {
            let mut idle = true;
            for i in 0..self.nodes.len() {
                while let Some(o) = self.nodes[i].pop() {
                    idle = false;
                    match o {
                        Out::Net(a) => self.apply(i, a),
                        o => outs.push((i as i64 + 1, o)),
                    }
                }
            }
            for n in self.unheard.clone() {
                self.node(n).node_mut().forget_seen_epoch();
            }
            if let Some((i, c, bytes)) = self.wire.pop_front() {
                idle = false;
                self.recv(i, c, &bytes);
            }
            if idle {
                return outs;
            }
        }
    }

    /// Let the requests node `from` has under way arrive.
    pub fn deliver(&mut self, from: i64) {
        for (i, c, b) in std::mem::take(&mut self.held) {
            if head(&b).is_some_and(|(h, ..)| i64::from(h.src) == from) {
                self.recv(i, c, &b);
            } else {
                self.held.push((i, c, b));
            }
        }
    }

    /// The id of the last request of node `from` that is held.
    pub fn last_held(&self, from: i64) -> Option<u64> {
        let heads = self.held.iter().filter_map(|(_, _, b)| head(b));
        heads
            .filter(|(h, _)| i64::from(h.src) == from)
            .map(|(h, _)| h.xid)
            .max()
    }

    /// Request `xid` of node `from` arrives, or is `lost`.
    pub fn deliver_id(&mut self, from: i64, xid: u64, lost: bool) {
        let is = |b: &[u8]| head(b).is_some_and(|(h, _)| (i64::from(h.src), h.xid) == (from, xid));
        let at = self.held.iter().position(|(_, _, b)| is(b));
        let (i, c, b) = self.held.remove(at.expect("held"));
        if !lost {
            self.recv(i, c, &b);
        }
    }

    /// The requests `op` of node `from` that are held are lost.
    pub fn lose(&mut self, op: Op, from: i64) {
        self.held.retain(|(_, _, b)| {
            !head(b)
                .is_some_and(|(h, _)| (h.service, h.op) == op.code() && i64::from(h.src) == from)
        });
    }

    /// Whether request `xid` of node `from` is on its way still.
    pub fn is_held(&self, from: i64, xid: u64) -> bool {
        let is = |b: &[u8]| head(b).is_some_and(|(h, _)| (i64::from(h.src), h.xid) == (from, xid));
        self.held.iter().any(|(_, _, b)| is(b))
    }

    /// The held request `op` of node `from` in view `epoch` arrives; with
    /// `again`, once more later (sent again, its answer lost).
    pub fn deliver_one(&mut self, op: Op, from: i64, epoch: i64, again: bool) -> bool {
        let at = self
            .held
            .iter()
            .position(|(_, _, b)| is_request(b, op, from, epoch));
        let Some(at) = at else { return false };
        let (i, c, b) = self.held[at].clone();
        if !again {
            self.held.remove(at);
        }
        self.recv(i, c, &b);
        true
    }

    /// The first held request `op` of node `from` in view `epoch` is lost.
    pub fn lose_one(&mut self, op: Op, from: i64, epoch: i64) {
        let at = self
            .held
            .iter()
            .position(|(_, _, b)| is_request(b, op, from, epoch));
        self.held.remove(at.expect("held"));
    }

    /// The held replies to requests `op` arrive that `take` picks by their
    /// header; returns how many.
    pub fn deliver_replies(&mut self, op: Op, take: impl Fn(&RpcHeader) -> bool) -> usize {
        let now: Vec<_> = self
            .held
            .extract_if(.., |(_, _, b)| is_reply(b, op, &take))
            .collect();
        for (i, c, b) in &now {
            self.recv(*i, *c, b);
        }
        now.len()
    }

    /// How many requests `op` of view `epoch` node `from` has under way.
    pub fn has_held(&self, op: Op, from: i64, epoch: i64) -> usize {
        let of = self.held.iter();
        of.filter(|(_, _, b)| is_request(b, op, from, epoch))
            .count()
    }

    /// Put the last request `op` from node `from` to node `to` on its way once
    /// more, sent in view `epoch`, unless one is; false if none can come.
    pub fn send_again(&mut self, op: Op, from: i64, to: i64, epoch: i64) -> bool {
        let (i, j) = (to as usize - 1, from as usize - 1);
        if self
            .held
            .iter()
            .any(|h| h.0 == i && is_request(&h.2, op, from, epoch))
        {
            return true;
        }
        let half = self.half.iter().find(|(k, p)| (k.0, **p) == (i, j));
        let live = self.links.iter().find(|(x, y)| (x.0, y.0) == (i, j));
        let Some(c) = live.map(|(x, _)| x.1).or(half.map(|(k, _)| k.1)) else {
            return false;
        };
        let of = |b: &[u8]| {
            head(b).is_some_and(|(h, _)| {
                (h.kind, (h.service, h.op)) == (Kind::Request, op.code())
                    && i64::from(h.src) == from
            })
        };
        // The one of that view, with its id; else one like the last. A withdraw
        // like it would be another: nobody waits for its answer.
        let sent = self.sent.iter().rev();
        let then = sent
            .clone()
            .find(|m| m.0 == i && is_request(&m.2, op, from, epoch));
        let b = match then {
            Some(m) => m.2.clone(),
            None => {
                let Some(m) = sent.clone().find(|m| of(&m.2)) else {
                    return false;
                };
                let (mut h, body) = head(&m.2).unwrap();
                (h.mem_epoch, h.dst) = (epoch as u64, to as NodeId);
                if op == Op::TokWithdraw {
                    h.xid ^= 1 << 30;
                }
                frame::build(h, body, &[]).unwrap()
            }
        };
        self.held.push((i, c, b));
        true
    }

    /// The connections between two nodes break, with what is under way.
    pub fn disconnect(&mut self, a: i64, b: i64) {
        let (a, b) = (a as usize - 1, b as usize - 1);
        let ends: Vec<_> = self
            .links
            .iter()
            .filter(|(x, y)| (x.0, y.0) == (a, b))
            .map(|(x, y)| (*x, *y))
            .collect();
        for (x, y) in ends {
            for (i, c) in [x, y] {
                self.links.remove(&(i, c));
                self.held.retain(|(to, conn, _)| (*to, *conn) != (i, c));
                self.wire.retain(|(to, conn, _)| (*to, *conn) != (i, c));
                self.nodes[i].node_mut().on_closed(c, self.now);
            }
        }
    }

    /// Node `n` stops, and starts anew with the next boot id.
    pub fn restart(&mut self, n: i64, boot: u8) {
        let i = n as usize - 1;
        self.held
            .retain(|(to, _, b)| *to != i && head(b).is_some_and(|(h, ..)| i64::from(h.src) != n));
        self.wire.retain(|(to, ..)| *to != i);
        self.half.retain(|k, j| k.0 != i && *j != i);
        let ends: Vec<_> = self.links.keys().filter(|k| k.0 == i).copied().collect();
        for k in ends {
            let (j, c) = self.links.remove(&k).unwrap();
            self.links.remove(&(j, c));
            self.nodes[j].node_mut().on_closed(c, self.now);
        }
        self.nodes[i] = Services::new(Node::new([boot; 16]));
    }

    /// As [`Net::restart`], but the others keep their ends of the connections
    /// until they see it back, or gone from the view: what it sent may arrive.
    pub fn crash(&mut self, n: i64, boot: u8) {
        let i = n as usize - 1;
        self.held.retain(|(to, ..)| *to != i);
        self.wire.retain(|(to, ..)| *to != i);
        let ends: Vec<_> = self.links.keys().filter(|k| k.0 == i).copied().collect();
        for k in ends {
            let far = self.links.remove(&k).unwrap();
            self.links.remove(&far);
            self.half_open.insert(far, i);
        }
        self.nodes[i] = Services::new(Node::new([boot; 16]));
    }

    /// Node `n`, back from a crash, resets the connections of its last life.
    pub fn reset(&mut self, n: i64) {
        let gone = self.half_open.extract_if(.., |_, i| *i as i64 + 1 == n);
        for ((j, c), _) in gone.collect::<Vec<_>>() {
            self.held.retain(|h| (h.0, h.1) != (j, c));
            self.nodes[j].node_mut().on_closed(c, self.now);
        }
    }

    /// Time enough for connections to come up and what was refused to be
    /// asked again.
    pub fn pass(&mut self, ns: u64) {
        self.now += ns;
    }

    fn apply(&mut self, i: usize, a: Action) {
        let now = self.now;
        match a {
            Action::Connect { conn, endpoint } => {
                let j = usize::from(endpoint.ipv4()[3]) - 1;
                let ends = (i.min(j) as i64 + 1, i.max(j) as i64 + 1);
                if self.nodes[j].node().epoch() == 0 || self.apart.contains(&ends) {
                    self.nodes[i].node_mut().on_closed(conn, now);
                    return;
                }
                let acc = self.nodes[j].node_mut().on_accepted(now);
                self.links.insert((i, conn), (j, acc));
                self.links.insert((j, acc), (i, conn));
                self.nodes[i].node_mut().on_connected(conn, now);
            }
            Action::Send { conn, bytes } => {
                if let Some(&(j, c)) = self.links.get(&(i, conn)) {
                    let is = |kind: Kind, op: Option<Op>| {
                        head(&bytes).is_some_and(|(h, ..)| {
                            h.kind == kind && op.is_none_or(|op| (h.service, h.op) == op.code())
                        })
                    };
                    if self.deaf && is(Kind::Reply, None) {
                        return;
                    }
                    let waits = [self.hold, self.hold_also]
                        .into_iter()
                        .chain(self.hold_more.iter().map(|op| Some(*op)))
                        .any(|op| op.is_some() && is(Kind::Request, op))
                        || self
                            .hold_if
                            .is_some_and(|f| head(&bytes).is_some_and(|(h, b)| f(&h, b)));
                    let to = if waits {
                        self.sent.push((j, c, bytes.clone()));
                        self.held.push((j, c, bytes));
                        return;
                    } else {
                        &mut self.wire
                    };
                    to.push_back((j, c, bytes));
                } else if self.half.contains_key(&(i, conn))
                    && let Some((h, _)) = head(&bytes)
                    && (h.kind, (h.service, h.op)) == (Kind::Request, Op::Ping.code())
                {
                    // The spec knows no time: this end does not find out by
                    // the silence before what is under way has come.
                    let mut r = RpcHeader::new(Kind::Reply, h.service, h.op, h.xid, h.dst, h.src);
                    r.mem_epoch = self.nodes[i].node().epoch();
                    let body = PingReply {
                        t_send_ns: now,
                        t_recv_ns: now,
                    };
                    let b = frame::build(r, &body.to_vec().unwrap(), &[]).unwrap();
                    self.wire.push_back((i, conn, b));
                }
            }
            Action::Close { conn } => {
                self.half.remove(&(i, conn));
                self.half_open.remove(&(i, conn));
                self.held.retain(|h| (h.0, h.1) != (i, conn));
                if let Some((j, c)) = self.links.remove(&(i, conn)) {
                    self.links.remove(&(j, c));
                    // By a node the other is no member for any more.
                    let left = !self.nodes[i].node().is_member(j as NodeId + 1);
                    if left && self.sent.iter().any(|s| (s.0, s.1) == (j, c)) {
                        self.half.insert((j, c), i);
                    } else {
                        // What was under way is lost with the connection.
                        self.held.retain(|h| (h.0, h.1) != (j, c));
                        self.nodes[j].node_mut().on_closed(c, now);
                    }
                }
            }
            Action::Event(_) | Action::SelfFence { .. } => {}
            a => panic!("{a:?}"),
        }
    }

    fn recv(&mut self, i: usize, conn: ConnId, bytes: &[u8]) {
        if !(self.fast && self.recv_fast(i, conn, bytes)) {
            self.nodes[i].node_mut().on_recv(conn, bytes, self.now);
        }
    }

    /// `conn_dispatch_fast` of the module (kernel/net/tcp.c, step 3).
    fn recv_fast(&mut self, i: usize, conn: ConnId, bytes: &[u8]) -> bool {
        let Some((h, body)) = head(bytes) else {
            return false;
        };
        let node = self.nodes[i].node();
        let epoch = node.epoch();
        if h.kind != Kind::Request
            || h.service != Svc::Tok
            || h.mem_epoch != epoch
            || node.view_behind()
            || !node.is_member(h.src)
        {
            return false;
        }
        let Some(sid) = classify_tok_fast(h.op, body) else {
            return false;
        };
        let mut shard = self.nodes[i].take_tok_shard(sid).unwrap();
        let (status, reply) = handle_tok_shard_fast(&mut shard, h.op, h.src, h.xid, epoch, body);
        self.nodes[i].put_tok_shard(sid, shard);
        let mut r = RpcHeader::new(Kind::Reply, h.service, h.op, h.xid, h.dst, h.src);
        r.status = status;
        r.mem_epoch = epoch;
        // To nobody, if the sender crashed.
        if let Some(&(j, c)) = self.links.get(&(i, conn)) {
            self.wire
                .push_back((j, c, frame::build(r, &reply, &[]).unwrap()));
        }
        self.fast_served += 1;
        true
    }
}

fn is_request(bytes: &[u8], op: Op, from: i64, epoch: i64) -> bool {
    head(bytes).is_some_and(|(h, _)| {
        (h.kind, (h.service, h.op)) == (Kind::Request, op.code())
            && (i64::from(h.src), h.mem_epoch as i64) == (from, epoch)
    })
}

fn is_reply(bytes: &[u8], op: Op, take: impl Fn(&RpcHeader) -> bool) -> bool {
    head(bytes)
        .is_some_and(|(h, _)| (h.kind, (h.service, h.op)) == (Kind::Reply, op.code()) && take(&h))
}

/// The header and body of a message of one frame.
fn head(bytes: &[u8]) -> Option<(RpcHeader, &[u8])> {
    match frame::parse(bytes) {
        Ok(Parsed::Frame { frame, used }) if used == bytes.len() => {
            Some((frame.header, frame.body))
        }
        _ => None,
    }
}

/// Counts what ran, over all traces: a step that never did was not compared.
/// Checked when the driver is dropped after the last trace; one that diverged
/// ends the test before that, with its own report.
#[derive(Default)]
pub struct Coverage {
    traces: u64,
    want: Vec<&'static str>,
    seen: BTreeMap<String, u64>,
}

impl Coverage {
    pub fn new(traces: u64, want: &[&'static str]) -> Self {
        Self {
            traces,
            want: want.to_vec(),
            seen: BTreeMap::new(),
        }
    }

    pub fn saw(&mut self, what: &str) {
        *self.seen.entry(what.to_string()).or_default() += 1;
    }
}

impl Drop for Coverage {
    fn drop(&mut self) {
        let ran = self.seen.get("init").copied().unwrap_or(0);
        if std::thread::panicking() || self.want.is_empty() || ran < self.traces {
            return;
        }
        println!("{:?}", self.seen);
        let missing: Vec<_> = self
            .want
            .iter()
            .filter(|w| !self.seen.contains_key(**w))
            .collect();
        assert!(missing.is_empty(), "never ran: {missing:?}");
    }
}
