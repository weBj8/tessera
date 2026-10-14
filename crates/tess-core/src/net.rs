//! Node-to-node transport state machine (§11.2, §11.4, §12.7, B.2).
//!
//! [`Node`] owns the membership view, one logical connection per peer and
//! the `PING` service (`Hello`, `Ping`, `Goodbye`). It never touches a
//! socket: the embedder (C glue in the kernel, a test harness in
//! userspace) performs the [`Action`]s it emits and reports socket events
//! back. Connections are identified by [`ConnId`]s allocated here.
//!
//! Connection rule: for each pair of members the node with the smaller id
//! dials, the other accepts. An accepted connection is bound to a peer only
//! after a valid `Hello` from a member whose id is smaller than ours.
//!
//! Other services ride on the same connections: [`Node::call`] sends a
//! request with a pre-encoded body and later yields [`Action::Reply`];
//! requests from peers (or from this node itself, looped back without a
//! socket) come out as [`Action::Request`] and are answered with
//! [`Node::reply`]. Calls to a peer that goes down fail with
//! `TessErr::Shutdown`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use tess_proto::PROTO_VERSION;
use tess_proto::catalog::{self, Body};
use tess_proto::ctl::{Endpoint, Member, Membership, NodeStatus, PeerState, PeerStatus};
use tess_proto::frame::{self, Kind, Parsed, RpcHeader, Svc};
use tess_proto::msg::{Goodbye, Hello, HelloReply, Ping, PingReply};
use tess_proto::types::{Epochs, ErrInfo, NodeId, TessErr};
use tess_proto::wire::{Bytes, WireError};

/// Connection handle shared with the embedder.
pub type ConnId = u64;

/// Interval between `Ping`s on an idle `Up` peer and between dial attempts.
pub const PING_INTERVAL_NS: u64 = 1_000_000_000;
/// A connected peer silent this long (no frame, not even a ping reply) is
/// treated as down: its connection is dropped and calls to it fail, so
/// callers do not wait on a frozen or partitioned node.
pub const PEER_TIMEOUT_NS: u64 = 5_000_000_000;
pub const RECONNECT_NS: u64 = 1_000_000_000;
/// A connection that has not completed `Hello` within this time is closed.
pub const HELLO_TIMEOUT_NS: u64 = 2_000_000_000;
/// `Goodbye.reason` values.
pub const BYE_SHUTDOWN: u32 = 1;
pub const BYE_NOT_MEMBER: u32 = 2;

/// Work for the embedder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Open a TCP connection; report [`Node::on_connected`] or
    /// [`Node::on_closed`].
    Connect {
        conn: ConnId,
        ipv4: [u8; 4],
        port: u16,
    },
    /// Queue bytes on the connection, in order.
    Send { conn: ConnId, bytes: Vec<u8> },
    /// Close the connection; no `on_closed` callback is needed.
    Close { conn: ConnId },
    /// Something worth logging.
    Event(Event),
    /// A request for a service other than `PING`.
    Request(Request),
    /// The reply to a [`Node::call`]. `body` is the raw body (an `ErrInfo`
    /// when `status` is not `Ok`).
    Reply {
        xid: u64,
        status: TessErr,
        body: Vec<u8>,
        bulk: Vec<u8>,
    },
}

/// An incoming request, with its raw (CRC-verified) body and bulk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub from: NodeId,
    pub xid: u64,
    pub service: Svc,
    pub op: u16,
    pub body: Vec<u8>,
    pub bulk: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    ViewInstalled {
        epoch: u64,
        local: NodeId,
        members: u32,
    },
    PeerUp {
        node: NodeId,
        boot_id: [u8; 16],
        proto: u8,
    },
    PeerDown {
        node: NodeId,
    },
    /// A connection was dropped because of a protocol violation.
    ProtoError {
        conn: ConnId,
        err: WireError,
    },
    /// A `Hello` came from a node that is not a member or must not dial us.
    Refused {
        conn: ConnId,
        node: NodeId,
    },
}

#[derive(Debug)]
struct Conn {
    /// Peer this connection is bound to (always set for dialled ones).
    peer: Option<NodeId>,
    outgoing: bool,
    rx: Vec<u8>,
    opened_ns: u64,
}

#[derive(Debug)]
struct Peer {
    member: Member,
    conn: Option<ConnId>,
    state: PeerState,
    proto: u8,
    boot_id: [u8; 16],
    rtt_ns: u64,
    next_dial_ns: u64,
    last_ping_ns: u64,
    /// Last time anything arrived from the peer.
    last_recv_ns: u64,
}

/// One node's transport and membership state.
#[derive(Debug)]
pub struct Node {
    boot_id: [u8; 16],
    view: Option<Membership>,
    peers: BTreeMap<NodeId, Peer>,
    conns: BTreeMap<ConnId, Conn>,
    next_conn: ConnId,
    next_xid: u64,
    now_ns: u64,
    actions: VecDeque<Action>,
    /// Outstanding calls: xid → destination.
    calls: BTreeMap<u64, NodeId>,
}

impl Node {
    pub fn new(boot_id: [u8; 16]) -> Self {
        Self {
            boot_id,
            view: None,
            peers: BTreeMap::new(),
            conns: BTreeMap::new(),
            next_conn: 1,
            next_xid: 1,
            now_ns: 0,
            actions: VecDeque::new(),
            calls: BTreeMap::new(),
        }
    }

    pub fn local(&self) -> Option<NodeId> {
        self.view.as_ref().map(|v| v.local)
    }

    /// This node's own data endpoint from the current view.
    pub fn listen_endpoint(&self) -> Option<Endpoint> {
        let v = self.view.as_ref()?;
        v.member(v.local).map(|m| m.tcp)
    }

    pub fn epoch(&self) -> u64 {
        self.view.as_ref().map_or(0, |v| v.epoch)
    }

    /// `(node, incarnation)` of every member of the current view.
    pub fn members(&self) -> Vec<(NodeId, u32)> {
        self.view
            .as_ref()
            .map(|v| v.members.iter().map(|m| (m.node, m.incarnation)).collect())
            .unwrap_or_default()
    }

    /// Whether `node` is a member of the current view.
    pub fn is_member(&self, node: NodeId) -> bool {
        self.view.as_ref().is_some_and(|v| v.member(node).is_some())
    }

    /// Next action for the embedder, in emission order.
    pub fn pop_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// Install a membership view (§12.7). Views with an epoch not newer
    /// than the current one are rejected, except an identical re-push.
    pub fn set_membership(&mut self, m: Membership, now_ns: u64) -> Result<(), TessErr> {
        self.now_ns = now_ns;
        m.check().map_err(|_| TessErr::Proto)?;
        if let Some(v) = &self.view {
            if *v == m {
                return Ok(());
            }
            if m.epoch <= v.epoch || m.local != v.local || m.cluster_id != v.cluster_id {
                return Err(TessErr::StaleEpoch);
            }
        }
        let local = m.local;
        // Drop peers that left the view.
        let gone: Vec<NodeId> = self
            .peers
            .keys()
            .copied()
            .filter(|n| m.member(*n).is_none())
            .collect();
        for n in gone {
            if let Some(p) = self.peers.remove(&n) {
                if let Some(c) = p.conn {
                    self.goodbye_and_close(c, BYE_NOT_MEMBER);
                }
                if p.state == PeerState::Up {
                    self.event(Event::PeerDown { node: n });
                }
            }
        }
        for mem in m.members.iter().filter(|x| x.node != local) {
            match self.peers.get_mut(&mem.node) {
                Some(p) if p.member.tcp != mem.tcp => {
                    // Endpoint moved: reconnect.
                    p.member = mem.clone();
                    if let Some(c) = p.conn.take() {
                        self.close(c);
                    }
                    self.mark_down(mem.node);
                }
                Some(p) => p.member = mem.clone(),
                None => {
                    self.peers.insert(
                        mem.node,
                        Peer {
                            member: mem.clone(),
                            conn: None,
                            state: PeerState::Down,
                            proto: 0,
                            boot_id: [0; 16],
                            rtt_ns: 0,
                            next_dial_ns: 0,
                            last_ping_ns: 0,
                            last_recv_ns: 0,
                        },
                    );
                }
            }
        }
        self.event(Event::ViewInstalled {
            epoch: m.epoch,
            local,
            members: m.members.len() as u32,
        });
        self.view = Some(m);
        self.tick(now_ns);
        Ok(())
    }

    /// Periodic work: dial down peers, ping up peers, expire handshakes.
    pub fn tick(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
        let Some(local) = self.local() else { return };
        let stale: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(id, c)| {
                now_ns.saturating_sub(c.opened_ns) > HELLO_TIMEOUT_NS && !self.conn_is_up(**id)
            })
            .map(|(id, _)| *id)
            .collect();
        for c in stale {
            self.drop_conn(c);
        }
        let nodes: Vec<NodeId> = self.peers.keys().copied().collect();
        for n in nodes {
            let Some(p) = self.peers.get(&n) else {
                continue;
            };
            match p.state {
                PeerState::Up if now_ns.saturating_sub(p.last_recv_ns) >= PEER_TIMEOUT_NS => {
                    match p.conn {
                        Some(c) => self.drop_conn(c),
                        None => self.mark_down(n),
                    }
                }
                PeerState::Down if n > local && now_ns >= p.next_dial_ns => self.dial(n),
                PeerState::Up if now_ns.saturating_sub(p.last_ping_ns) >= PING_INTERVAL_NS => {
                    self.ping(n)
                }
                _ => {}
            }
        }
    }

    /// A connection the embedder accepted on the listening socket.
    pub fn on_accepted(&mut self, now_ns: u64) -> ConnId {
        self.now_ns = now_ns;
        let id = self.alloc_conn();
        self.conns.insert(
            id,
            Conn {
                peer: None,
                outgoing: false,
                rx: Vec::new(),
                opened_ns: now_ns,
            },
        );
        id
    }

    /// An outgoing connection is established: start the handshake.
    pub fn on_connected(&mut self, conn: ConnId, now_ns: u64) {
        self.now_ns = now_ns;
        let Some(peer) = self.conns.get(&conn).and_then(|c| c.peer) else {
            return;
        };
        let Some(local) = self.local() else { return };
        let hello = Body::Hello(Hello {
            node: local,
            boot_id: self.boot_id,
            proto_min: PROTO_VERSION,
            proto_max: PROTO_VERSION,
            features: 0,
            noise_msg: Bytes::default(),
        });
        self.request(conn, peer, &hello);
    }

    /// The connection failed or was closed by the other side.
    pub fn on_closed(&mut self, conn: ConnId, now_ns: u64) {
        self.now_ns = now_ns;
        self.forget_conn(conn);
    }

    /// Bytes received on `conn`.
    pub fn on_recv(&mut self, conn: ConnId, data: &[u8], now_ns: u64) {
        self.now_ns = now_ns;
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if c.rx.try_reserve(data.len()).is_err() {
            self.proto_error(conn, WireError::NoMem);
            return;
        }
        c.rx.extend_from_slice(data);
        if let Some(n) = c.peer
            && let Some(p) = self.peers.get_mut(&n)
            && p.conn == Some(conn)
        {
            p.last_recv_ns = now_ns;
        }
        loop {
            let Some(c) = self.conns.get_mut(&conn) else {
                return;
            };
            let rx = core::mem::take(&mut c.rx);
            let used = match frame::parse(&rx) {
                Ok(Parsed::Need(_)) => 0,
                Ok(Parsed::Frame { frame, used }) if frame.header.service != Svc::Ping => {
                    self.dispatch_raw(conn, &frame.header, frame.body, frame.bulk);
                    used
                }
                Ok(Parsed::Frame { frame, used }) => match catalog::decode_frame(&frame) {
                    Ok(m) => {
                        self.dispatch(conn, m.header, m.body);
                        used
                    }
                    Err(e) => {
                        self.proto_error(conn, e);
                        return;
                    }
                },
                Err(e) => {
                    self.proto_error(conn, e);
                    return;
                }
            };
            // The connection may have been closed by the dispatch.
            let Some(c) = self.conns.get_mut(&conn) else {
                return;
            };
            let mut rx = rx;
            rx.drain(..used);
            c.rx = rx;
            if used == 0 {
                return;
            }
        }
    }

    /// Say goodbye to every peer and close all connections.
    pub fn shutdown(&mut self) {
        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for c in ids {
            self.goodbye_and_close(c, BYE_SHUTDOWN);
        }
        let nodes: Vec<NodeId> = self.peers.keys().copied().collect();
        for n in nodes {
            self.mark_down(n);
        }
    }

    /// Send a request with an encoded `body` (plus extensions) to `dst`,
    /// which may be this node. The reply arrives as [`Action::Reply`] with
    /// the returned xid.
    pub fn call(
        &mut self,
        dst: NodeId,
        service: Svc,
        op: u16,
        body: &[u8],
        bulk: &[u8],
    ) -> Result<u64, TessErr> {
        let local = self.local().ok_or(TessErr::Shutdown)?;
        let xid = self.next_xid;
        self.next_xid += 1;
        if dst == local {
            self.calls.insert(xid, dst);
            self.actions.push_back(Action::Request(Request {
                from: local,
                xid,
                service,
                op,
                body: body.to_vec(),
                bulk: bulk.to_vec(),
            }));
            return Ok(xid);
        }
        let conn = self
            .peers
            .get(&dst)
            .filter(|p| p.state == PeerState::Up)
            .and_then(|p| p.conn)
            .ok_or(TessErr::Shutdown)?;
        let mut h = RpcHeader::new(Kind::Request, service, op, xid, local, dst);
        h.mem_epoch = self.epoch();
        let bytes = frame::build(h, body, bulk).map_err(|_| TessErr::Proto)?;
        self.calls.insert(xid, dst);
        self.actions.push_back(Action::Send { conn, bytes });
        Ok(xid)
    }

    /// Forget a call whose caller gave up; a late reply is dropped.
    pub fn cancel(&mut self, xid: u64) {
        self.calls.remove(&xid);
    }

    /// Answer a [`Request`]. With a non-`Ok` status the body is replaced by
    /// an `ErrInfo`. Replies to peers that went down are dropped (their
    /// caller fails the call).
    #[allow(clippy::too_many_arguments)]
    pub fn reply(
        &mut self,
        to: NodeId,
        xid: u64,
        service: Svc,
        op: u16,
        status: TessErr,
        body: &[u8],
        bulk: &[u8],
    ) {
        let Some(local) = self.local() else { return };
        let err_body;
        let (body, bulk) = if status == TessErr::Ok {
            (body, bulk)
        } else {
            err_body = Body::Error(ErrInfo {
                hint_node: 0,
                hint_epochs: Epochs {
                    mem: self.epoch(),
                    role: 0,
                },
            })
            .encode()
            .unwrap_or_default();
            (&err_body[..], &[][..])
        };
        if to == local {
            if self.calls.remove(&xid).is_some() {
                self.actions.push_back(Action::Reply {
                    xid,
                    status,
                    body: body.to_vec(),
                    bulk: bulk.to_vec(),
                });
            }
            return;
        }
        let Some(conn) = self
            .peers
            .get(&to)
            .filter(|p| p.state == PeerState::Up)
            .and_then(|p| p.conn)
        else {
            return;
        };
        let mut h = RpcHeader::new(Kind::Reply, service, op, xid, local, to);
        h.status = status;
        h.mem_epoch = self.epoch();
        match frame::build(h, body, bulk) {
            Ok(bytes) => self.actions.push_back(Action::Send { conn, bytes }),
            Err(e) => self.proto_error(conn, e),
        }
    }

    pub fn status(&self) -> NodeStatus {
        NodeStatus {
            boot_id: self.boot_id,
            epoch: self.epoch(),
            local: self.local().unwrap_or(0),
            peers: self
                .peers
                .values()
                .map(|p| PeerStatus {
                    node: p.member.node,
                    state: p.state,
                    proto: p.proto,
                    boot_id: p.boot_id,
                    rtt_ns: p.rtt_ns,
                })
                .collect(),
        }
    }

    // ---- internals ------------------------------------------------------

    fn dispatch(&mut self, conn: ConnId, h: RpcHeader, body: Option<Body>) {
        let epoch = self.epoch();
        if h.kind == Kind::Request && h.mem_epoch < epoch && !matches!(body, Some(Body::Hello(_))) {
            self.reply_err(conn, &h, TessErr::StaleEpoch);
            return;
        }
        match body {
            Some(Body::Hello(m)) => self.on_hello(conn, &h, m),
            Some(Body::HelloReply(m)) => self.on_hello_reply(conn, m),
            Some(Body::Ping(m)) => {
                let r = Body::PingReply(PingReply {
                    t_send_ns: m.t_send_ns,
                    t_recv_ns: self.now_ns,
                });
                self.reply_ping(conn, &h, &r);
            }
            Some(Body::PingReply(m)) => {
                if let Some(n) = self.conn_peer(conn)
                    && let Some(p) = self.peers.get_mut(&n)
                {
                    p.rtt_ns = self.now_ns.saturating_sub(m.t_send_ns);
                }
            }
            Some(Body::Goodbye(_)) => self.drop_conn(conn),
            Some(Body::Error(_)) => {}
            // Services not served by this node yet.
            _ if h.kind == Kind::Request => self.reply_err(conn, &h, TessErr::Proto),
            _ => {}
        }
    }

    /// Frames of services other than `PING`: only on connections bound to
    /// an `Up` peer, which must be the frame's source.
    fn dispatch_raw(&mut self, conn: ConnId, h: &RpcHeader, body: &[u8], bulk: &[u8]) {
        let Some(peer) = self.conn_peer(conn).filter(|_| self.conn_is_up(conn)) else {
            self.proto_error(conn, WireError::Invalid);
            return;
        };
        if h.src != peer || Some(h.dst) != self.local() {
            self.proto_error(conn, WireError::Invalid);
            return;
        }
        match h.kind {
            Kind::Request if h.mem_epoch < self.epoch() => {
                self.reply_err(conn, h, TessErr::StaleEpoch)
            }
            Kind::Request => self.actions.push_back(Action::Request(Request {
                from: peer,
                xid: h.xid,
                service: h.service,
                op: h.op,
                body: body.to_vec(),
                bulk: bulk.to_vec(),
            })),
            Kind::Reply if self.calls.get(&h.xid) == Some(&peer) => {
                self.calls.remove(&h.xid);
                self.actions.push_back(Action::Reply {
                    xid: h.xid,
                    status: h.status,
                    body: body.to_vec(),
                    bulk: bulk.to_vec(),
                });
            }
            // Oneway and cancel frames are not used by these services yet.
            _ => {}
        }
    }

    fn on_hello(&mut self, conn: ConnId, h: &RpcHeader, m: Hello) {
        let Some(local) = self.local() else {
            self.reply_err(conn, h, TessErr::Shutdown);
            self.drop_conn(conn);
            return;
        };
        let outgoing = self.conns.get(&conn).is_some_and(|c| c.outgoing);
        let ok_member = m.node < local && self.peers.contains_key(&m.node) && h.src == m.node;
        if outgoing || !ok_member {
            self.event(Event::Refused { conn, node: m.node });
            self.reply_err(conn, h, TessErr::Fenced);
            self.drop_conn(conn);
            return;
        }
        if !(m.proto_min..=m.proto_max).contains(&PROTO_VERSION) {
            self.reply_err(conn, h, TessErr::Proto);
            self.drop_conn(conn);
            return;
        }
        // A new connection from a peer replaces its previous one.
        if let Some(old) = self.peers.get(&m.node).and_then(|p| p.conn)
            && old != conn
        {
            self.close(old);
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.peer = Some(m.node);
        }
        let r = Body::HelloReply(HelloReply {
            node: local,
            boot_id: self.boot_id,
            proto: PROTO_VERSION,
            features: 0,
            noise_msg: Bytes::default(),
        });
        self.reply_ping(conn, h, &r);
        self.mark_up(m.node, conn, m.boot_id, PROTO_VERSION);
    }

    fn on_hello_reply(&mut self, conn: ConnId, m: HelloReply) {
        let Some(n) = self.conn_peer(conn) else {
            return;
        };
        let outgoing = self.conns.get(&conn).is_some_and(|c| c.outgoing);
        if !outgoing || m.node != n || m.proto != PROTO_VERSION {
            self.proto_error(conn, WireError::Invalid);
            return;
        }
        self.mark_up(n, conn, m.boot_id, m.proto);
    }

    fn mark_up(&mut self, n: NodeId, conn: ConnId, boot_id: [u8; 16], proto: u8) {
        let now = self.now_ns;
        if let Some(p) = self.peers.get_mut(&n) {
            p.conn = Some(conn);
            p.state = PeerState::Up;
            p.boot_id = boot_id;
            p.proto = proto;
            p.last_ping_ns = now;
            p.last_recv_ns = now;
            self.event(Event::PeerUp {
                node: n,
                boot_id,
                proto,
            });
        }
    }

    fn mark_down(&mut self, n: NodeId) {
        let now = self.now_ns;
        if let Some(p) = self.peers.get_mut(&n) {
            let was_up = p.state == PeerState::Up;
            p.conn = None;
            p.state = PeerState::Down;
            p.proto = 0;
            p.rtt_ns = 0;
            p.next_dial_ns = now + RECONNECT_NS;
            if was_up {
                self.event(Event::PeerDown { node: n });
            }
        }
        // Calls to the peer can no longer be answered.
        let failed: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, d)| **d == n)
            .map(|(x, _)| *x)
            .collect();
        for xid in failed {
            self.calls.remove(&xid);
            self.actions.push_back(Action::Reply {
                xid,
                status: TessErr::Shutdown,
                body: Vec::new(),
                bulk: Vec::new(),
            });
        }
    }

    fn dial(&mut self, n: NodeId) {
        let id = self.alloc_conn();
        let Some(p) = self.peers.get_mut(&n) else {
            return;
        };
        p.conn = Some(id);
        p.state = PeerState::Connecting;
        let ep = p.member.tcp;
        self.conns.insert(
            id,
            Conn {
                peer: Some(n),
                outgoing: true,
                rx: Vec::new(),
                opened_ns: self.now_ns,
            },
        );
        self.actions.push_back(Action::Connect {
            conn: id,
            ipv4: ep.ipv4,
            port: ep.port,
        });
    }

    fn ping(&mut self, n: NodeId) {
        let now = self.now_ns;
        let Some(p) = self.peers.get_mut(&n) else {
            return;
        };
        p.last_ping_ns = now;
        if let Some(c) = p.conn {
            self.request(c, n, &Body::Ping(Ping { t_send_ns: now }));
        }
    }

    fn header(&mut self, body: &Body, dst: NodeId) -> Option<RpcHeader> {
        let xid = self.next_xid;
        self.next_xid += 1;
        let mut h = catalog::header_for(body, xid, self.local().unwrap_or(0), dst)?;
        h.mem_epoch = self.epoch();
        Some(h)
    }

    fn request(&mut self, conn: ConnId, dst: NodeId, body: &Body) {
        if let Some(h) = self.header(body, dst) {
            self.send(conn, h, body);
        }
    }

    fn reply_ping(&mut self, conn: ConnId, req: &RpcHeader, body: &Body) {
        let Some((op, _)) = body.op_kind() else {
            return;
        };
        let (svc, code) = op.code();
        let mut h = RpcHeader::new(Kind::Reply, svc, code, req.xid, req.dst, req.src);
        h.mem_epoch = self.epoch();
        self.send(conn, h, body);
    }

    fn reply_err(&mut self, conn: ConnId, req: &RpcHeader, err: TessErr) {
        let mut h = RpcHeader::new(Kind::Reply, req.service, req.op, req.xid, req.dst, req.src);
        h.status = err;
        h.mem_epoch = self.epoch();
        let body = Body::Error(ErrInfo {
            hint_node: 0,
            hint_epochs: Epochs {
                mem: self.epoch(),
                role: 0,
            },
        });
        self.send(conn, h, &body);
    }

    fn send(&mut self, conn: ConnId, h: RpcHeader, body: &Body) {
        match catalog::encode_frame(h, body, &[]) {
            Ok(bytes) => self.actions.push_back(Action::Send { conn, bytes }),
            Err(e) => self.proto_error(conn, e),
        }
    }

    fn goodbye_and_close(&mut self, conn: ConnId, reason: u32) {
        if let Some(n) = self.conn_peer(conn)
            && self.conn_is_up(conn)
        {
            self.request(conn, n, &Body::Goodbye(Goodbye { reason }));
        }
        self.close(conn);
    }

    fn proto_error(&mut self, conn: ConnId, err: WireError) {
        self.event(Event::ProtoError { conn, err });
        self.drop_conn(conn);
    }

    /// Close a connection and update its peer.
    fn drop_conn(&mut self, conn: ConnId) {
        if self.conns.contains_key(&conn) {
            self.actions.push_back(Action::Close { conn });
        }
        self.forget_conn(conn);
    }

    fn close(&mut self, conn: ConnId) {
        if self.conns.remove(&conn).is_some() {
            self.actions.push_back(Action::Close { conn });
        }
    }

    fn forget_conn(&mut self, conn: ConnId) {
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        if let Some(n) = c.peer
            && self.peers.get(&n).is_some_and(|p| p.conn == Some(conn))
        {
            self.mark_down(n);
        }
    }

    fn conn_peer(&self, conn: ConnId) -> Option<NodeId> {
        self.conns.get(&conn).and_then(|c| c.peer)
    }

    fn conn_is_up(&self, conn: ConnId) -> bool {
        self.conn_peer(conn)
            .and_then(|n| self.peers.get(&n))
            .is_some_and(|p| p.conn == Some(conn) && p.state == PeerState::Up)
    }

    fn alloc_conn(&mut self) -> ConnId {
        let id = self.next_conn;
        self.next_conn += 1;
        id
    }

    fn event(&mut self, e: Event) {
        self.actions.push_back(Action::Event(e));
    }
}
