//! Node-to-node transport state machine (§13.2, §13.2, §14.3, B.2).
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

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use tess_proto::PROTO_VERSION;
use tess_proto::auth::{self, Key, MAC_LEN, NONCE_LEN, Session};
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
/// A connection that has not completed `Hello` within this time is closed.
pub const HELLO_TIMEOUT_NS: u64 = 2_000_000_000;
/// `Hello.features` bit: frames are authenticated (§20.2).
pub const FEAT_AUTH: u64 = 1;
/// `Hello.features` bit: peer supports multiple TCP connections (§13.1).
pub const FEAT_POOL: u64 = 1 << 1;
/// `Hello.features` bit: auxiliary data lane of an already-bound peer.
pub const FEAT_AUX: u64 = 1 << 2;
/// Upper bound on TCP connections per peer pair (`tcp_conns`, §13.1).
pub const MAX_CONNS_PER_PEER: usize = 16;
/// `Ping` service op of `Hello`/`HelloReply`.
const HELLO_OP: u16 = 1;
/// `Goodbye.reason` values.
pub const BYE_SHUTDOWN: u32 = 1;
pub const BYE_NOT_MEMBER: u32 = 2;

/// Scatter-gather outgoing frame: `frame.head[..head_len]`, external bulk of
/// `frame.bulk_len` bytes identified by `bulk_cookie`, then `frame.tail[..tail_len]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitSend {
    pub conn: ConnId,
    pub frame: frame::SplitFrame,
    pub bulk_cookie: u64,
}

/// Destination of an incoming bulk payload read straight from the socket (§13.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxBulkKind {
    /// Read into the destination buffer of call `cookie` (`0`: discard).
    Call { cookie: u64 },
    /// Read into a pooled serve buffer (`NsdWrite`).
    Serve,
}

/// Direct socket-read descriptor returned by [`Node::recv_step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxDirect {
    pub kind: RxBulkKind,
    pub bulk_len: u32,
    pub tail_len: u32,
}

/// Service-level state saved across a direct bulk receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxBulkState {
    ReadReply {
        xid: u64,
        peer: NodeId,
        expected_crc: u32,
    },
    WriteReq {
        from: NodeId,
        xid: u64,
        nsd_id: [u8; 16],
        sector: u64,
        nsect: u32,
        expected_crc: u32,
        valid_proto: bool,
    },
}

/// Service decision on a verified header+body with `bulk_len > 0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectDecision {
    NotDirect,
    ProtoError(WireError),
    Direct(RxDirect, RxBulkState),
}

/// Work for the embedder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Open a TCP connection (IPv4 or IPv6, §13.1); report [`Node::on_connected`]
    /// or [`Node::on_closed`].
    Connect { conn: ConnId, endpoint: Endpoint },
    /// Queue bytes on the connection, in order.
    Send { conn: ConnId, bytes: Vec<u8> },
    /// Queue a scatter-gather frame whose bulk payload stays in an external buffer.
    SendSplit(Box<SplitSend>),
    /// Close the connection; no `on_closed` callback is needed.
    Close { conn: ConnId },
    /// A peer frame carried a newer membership epoch than our installed view
    /// (§14.5): invalidate the local disk lease and drain in-flight local
    /// bios BEFORE answering handshakes or serving NSD requests.
    SelfFence { epoch: u64, verified: bool },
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
    pub mem_epoch: u64,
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
        /// Its incarnation in the view when it came up.
        inc: u32,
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
    /// A `Hello` came from a node that is not a member or must not dial us,
    /// or from another module than the view's incarnation of it belongs to.
    Refused {
        conn: ConnId,
        node: NodeId,
    },
}

#[derive(Debug)]
struct RxBulk {
    header: RpcHeader,
    head_len: usize,
    covered: [u8; frame::SPLIT_HEAD_MAX],
    state: RxBulkState,
}

#[derive(Debug)]
struct Conn {
    /// Peer this connection is bound to (always set for dialled ones).
    peer: Option<NodeId>,
    outgoing: bool,
    aux: bool,
    peer_pool: bool,
    confirmed: bool,
    rx: Vec<u8>,
    rx_bulk: Option<Box<RxBulk>>,
    opened_ns: u64,
    /// Authenticated transport: this side's handshake nonce, then the
    /// session (every later frame carries its MAC).
    nonce: [u8; NONCE_LEN],
    session: Option<Session>,
    /// Acceptor side: the dialer proved the key with a sealed frame.
    authed: bool,
    /// Post-handshake framing and MAC state was handed off to per-connection
    /// ciphers in the embedder (§11.10, §13.1).
    external_cipher: bool,
}

impl Conn {
    fn new(peer: Option<NodeId>, outgoing: bool, aux: bool, now_ns: u64) -> Self {
        Self {
            peer,
            outgoing,
            aux,
            peer_pool: false,
            confirmed: false,
            rx: Vec::new(),
            rx_bulk: None,
            opened_ns: now_ns,
            nonce: [0; NONCE_LEN],
            session: None,
            authed: false,
            external_cipher: false,
        }
    }
}

/// Active fast-ready connections of one peer node (§11.10).
#[derive(Debug, Clone)]
pub struct PeerConnEntry {
    pub node: NodeId,
    pub primary: ConnId,
    pub aux: Vec<ConnId>,
}

/// Immutable snapshot of active peers for RCU publication (§11.10).
#[derive(Debug, Clone)]
pub struct PeerConnsSnap {
    pub epoch: u64,
    pub local: NodeId,
    pub peers: Vec<PeerConnEntry>,
}

/// Per-connection outgoing MAC sealer owned by `c->tx_proto_lock` (§11.10).
#[derive(Debug)]
pub struct ConnTxCipher {
    peer: NodeId,
    local: NodeId,
    session: Option<Session>,
}

impl ConnTxCipher {
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    pub fn local(&self) -> NodeId {
        self.local
    }

    pub fn has_auth(&self) -> bool {
        self.session.is_some()
    }

    /// Seal an un-MACed contiguous frame buffer if auth is enabled, returning
    /// the 16-byte MAC to append (`None` if auth is off or already MACed).
    pub fn seal_contiguous(&mut self, buf: &mut [u8]) -> Result<Option<[u8; MAC_LEN]>, WireError> {
        let Some(s) = self.session.as_mut() else {
            return Ok(None);
        };
        let (head_len, bulk_len) = frame::frame_part_lens(buf)?;
        let flags_bytes = buf.get(8..12).ok_or(WireError::Truncated)?;
        let mut fb = [0u8; 4];
        fb.copy_from_slice(flags_bytes);
        if u32::from_le_bytes(fb) & frame::flags::MAC != 0 {
            return Ok(None);
        }
        let (head, rest) = buf.split_at_mut(head_len);
        let bulk = rest.get(..bulk_len).ok_or(WireError::Truncated)?;
        Ok(Some(frame::seal_unmaced_parts(head, bulk, s)?))
    }

    /// Seal an un-MACed split frame's head+body (binding `bulk_digest` when
    /// `bulk_len > 0`) and append the 16-byte MAC to `tail[..tail_len]`.
    pub fn seal_split(
        &mut self,
        head: &mut [u8],
        bulk_digest: Option<&[u8; 32]>,
        tail: &mut [u8; frame::SPLIT_TAIL_MAX],
        tail_len: &mut usize,
    ) -> Result<(), WireError> {
        let Some(s) = self.session.as_mut() else {
            return Ok(());
        };
        if head.len() < frame::HEADER_SIZE {
            return Err(WireError::Truncated);
        }
        let flags_bytes = head.get(8..12).ok_or(WireError::Truncated)?;
        let mut fb = [0u8; 4];
        fb.copy_from_slice(flags_bytes);
        if u32::from_le_bytes(fb) & frame::flags::MAC != 0 {
            return Ok(());
        }
        let mac = frame::seal_unmaced_digest(head, bulk_digest, s)?;
        if *tail_len + MAC_LEN > frame::SPLIT_TAIL_MAX {
            return Err(WireError::TooLarge);
        }
        if let Some(d) = tail.get_mut(*tail_len..*tail_len + MAC_LEN) {
            d.copy_from_slice(&mac);
        }
        *tail_len += MAC_LEN;
        Ok(())
    }

    /// Encode and seal a complete frame (used by fast-path NSD/TokShard replies).
    pub fn build_frame(
        &mut self,
        h: RpcHeader,
        body: &[u8],
        bulk: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        match self.session.as_mut() {
            Some(s) => frame::build_sealed(h, body, bulk, s),
            None => frame::build(h, body, bulk),
        }
    }

    /// Encode and seal a split frame (used by fast-path NSD write/read-reply).
    pub fn build_split_frame(
        &mut self,
        h: RpcHeader,
        body: &[u8],
        bulk_len: u32,
        bulk_crc: Option<u32>,
        bulk_digest: Option<&[u8; 32]>,
    ) -> Result<frame::SplitFrame, WireError> {
        frame::build_split_with_digest(
            h,
            body,
            bulk_len,
            bulk_crc,
            bulk_digest,
            self.session.as_mut(),
        )
    }
}

/// Verified incoming frame produced by [`ConnRxCipher::recv_step`] outside `tm.lock`.
#[derive(Debug)]
pub struct FastFrame {
    pub header: RpcHeader,
    pub body: Vec<u8>,
    pub bulk: Vec<u8>,
}

/// Outcome of one [`ConnRxCipher::recv_step`] call.
#[derive(Debug)]
pub enum FastRxStep {
    /// Need more bytes from the socket.
    Need,
    /// One complete, CRC- and MAC-verified frame ready for dispatch.
    Frame(FastFrame),
    /// Direct socket-to-buffer bulk payload follows immediately.
    Direct(RxDirect),
    /// Protocol or MAC violation: close connection.
    Error(WireError),
}

/// Per-connection incoming frame parser and MAC verifier owned exclusively by
/// `conn_rx` (single-threaded per connection, zero global lock, §11.10).
#[derive(Debug)]
pub struct ConnRxCipher {
    peer: NodeId,
    local: NodeId,
    session: Option<Session>,
    rx: Vec<u8>,
    rx_bulk: Option<Box<RxBulk>>,
}

impl ConnRxCipher {
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    pub fn local(&self) -> NodeId {
        self.local
    }

    /// Feed `data` from the socket and return `(bytes_consumed, step)`.
    /// Calls `decide_direct` when a frame header+body with `bulk_len > 0` is
    /// ready so NSD read replies and write requests bypass intermediate copies.
    ///
    /// Invariant: `self.rx` never absorbs bytes past the end of the current
    /// frame (or past `head_len` of a direct-bulk frame), so `conn_rx` always
    /// keeps any subsequent frame or bulk payload in `c->rxbuf` with exact
    /// byte-level `consumed` progress.
    pub fn recv_step(
        &mut self,
        data: &[u8],
        mut decide_direct: impl FnMut(NodeId, &RpcHeader, &[u8]) -> DirectDecision,
    ) -> (usize, FastRxStep) {
        if self.rx_bulk.is_some() {
            return (0, FastRxStep::Error(WireError::Invalid));
        }
        if self.rx.is_empty() {
            if data.is_empty() {
                return (0, FastRxStep::Need);
            }
            match self.try_parse_one(data, &mut decide_direct) {
                Ok(Some((used, step))) => return (used, step),
                Ok(None) => {}
                Err(e) => return (0, FastRxStep::Error(e)),
            }
            if self.rx.try_reserve(data.len()).is_err() {
                return (0, FastRxStep::Error(WireError::NoMem));
            }
            self.rx.extend_from_slice(data);
            return (data.len(), FastRxStep::Need);
        }

        // Buffered partial frame in `self.rx`: top up first to 64B header,
        // then to `64 + body_len` before touching any bulk bytes, then to
        // `64 + tail_len` before touching any following frame.
        let mut pos = 0usize;
        if self.rx.len() < frame::HEADER_SIZE {
            let take = (frame::HEADER_SIZE - self.rx.len()).min(data.len());
            if let Some(chunk) = data.get(..take) {
                if self.rx.try_reserve(chunk.len()).is_err() {
                    return (0, FastRxStep::Error(WireError::NoMem));
                }
                self.rx.extend_from_slice(chunk);
            }
            pos += take;
            if self.rx.len() < frame::HEADER_SIZE {
                return (pos, FastRxStep::Need);
            }
        }
        let header = {
            let Some(hb) = self.rx.get(..frame::HEADER_SIZE) else {
                return (pos, FastRxStep::Need);
            };
            let mut h = [0u8; frame::HEADER_SIZE];
            h.copy_from_slice(hb);
            match RpcHeader::decode(&h) {
                Ok(hdr) => hdr,
                Err(e) => return (pos, FastRxStep::Error(e)),
            }
        };
        let head_len = frame::HEADER_SIZE + header.body_len as usize;
        if self.rx.len() < head_len {
            let take = (head_len - self.rx.len()).min(data.len() - pos);
            if let Some(chunk) = data.get(pos..pos + take) {
                if self.rx.try_reserve(chunk.len()).is_err() {
                    return (0, FastRxStep::Error(WireError::NoMem));
                }
                self.rx.extend_from_slice(chunk);
            }
            pos += take;
            if self.rx.len() < head_len {
                return (pos, FastRxStep::Need);
            }
        }
        if self.rx.len() == head_len && header.bulk_len > 0 && head_len <= frame::SPLIT_HEAD_MAX {
            let ph = match frame::parse_head(&self.rx) {
                Ok(Some(ph)) => ph,
                Ok(None) => return (pos, FastRxStep::Need),
                Err(e) => return (pos, FastRxStep::Error(e)),
            };
            if ph.header.service != Svc::Ping
                && (ph.header.src != self.peer || ph.header.dst != self.local)
            {
                return (pos, FastRxStep::Error(WireError::Invalid));
            }
            match decide_direct(self.peer, &ph.header, ph.body) {
                DirectDecision::Direct(dir, state) => {
                    let hdr = ph.header;
                    let hl = ph.head_len;
                    let mut covered = [0u8; frame::SPLIT_HEAD_MAX];
                    if let Some(d) = covered.get_mut(..hl) {
                        d.copy_from_slice(ph.covered);
                    }
                    self.rx.clear();
                    self.rx_bulk = Some(Box::new(RxBulk {
                        header: hdr,
                        head_len: hl,
                        covered,
                        state,
                    }));
                    return (pos, FastRxStep::Direct(dir));
                }
                DirectDecision::ProtoError(e) => return (pos, FastRxStep::Error(e)),
                DirectDecision::NotDirect => {}
            }
        }
        let total = frame::HEADER_SIZE + header.tail_len();
        if self.rx.len() < total {
            let take = (total - self.rx.len()).min(data.len() - pos);
            if let Some(chunk) = data.get(pos..pos + take) {
                if self.rx.try_reserve(chunk.len()).is_err() {
                    return (0, FastRxStep::Error(WireError::NoMem));
                }
                self.rx.extend_from_slice(chunk);
            }
            pos += take;
            if self.rx.len() < total {
                return (pos, FastRxStep::Need);
            }
        }
        let mut buf = core::mem::take(&mut self.rx);
        match frame::parse(&buf) {
            Ok(Parsed::Frame { frame: f, used }) => {
                if f.header.service != Svc::Ping
                    && (f.header.src != self.peer || f.header.dst != self.local)
                {
                    return (pos, FastRxStep::Error(WireError::Invalid));
                }
                if !self.verify_mac(f.covered, f.bulk, f.mac) {
                    return (pos, FastRxStep::Error(WireError::BadCrc));
                }
                let out = FastFrame {
                    header: f.header,
                    body: f.body.to_vec(),
                    bulk: f.bulk.to_vec(),
                };
                if used < buf.len() {
                    buf.drain(..used);
                    self.rx = buf;
                }
                (pos, FastRxStep::Frame(out))
            }
            Ok(Parsed::Need(_)) => {
                self.rx = buf;
                (pos, FastRxStep::Need)
            }
            Err(e) => (pos, FastRxStep::Error(e)),
        }
    }

    fn verify_mac(&mut self, covered: &[u8], bulk: &[u8], mac: Option<&[u8]>) -> bool {
        match self.session.as_mut() {
            Some(s) => mac.is_some_and(|m| s.open_parts(covered, bulk, m)),
            None => mac.is_none(),
        }
    }

    fn verify_mac_digest(
        &mut self,
        covered: &[u8],
        bulk_digest: Option<&[u8; 32]>,
        mac: Option<&[u8]>,
    ) -> bool {
        match self.session.as_mut() {
            Some(s) => mac.is_some_and(|m| s.open_digest(covered, bulk_digest, m)),
            None => mac.is_none(),
        }
    }

    fn try_parse_one(
        &mut self,
        buf: &[u8],
        decide_direct: &mut impl FnMut(NodeId, &RpcHeader, &[u8]) -> DirectDecision,
    ) -> Result<Option<(usize, FastRxStep)>, WireError> {
        let Some(ph) = frame::parse_head(buf)? else {
            return Ok(None);
        };
        if ph.header.service != Svc::Ping
            && (ph.header.src != self.peer || ph.header.dst != self.local)
        {
            return Err(WireError::Invalid);
        }
        if ph.header.bulk_len > 0 && ph.head_len <= frame::SPLIT_HEAD_MAX {
            match decide_direct(self.peer, &ph.header, ph.body) {
                DirectDecision::Direct(dir, state) => {
                    let mut covered = [0u8; frame::SPLIT_HEAD_MAX];
                    if let Some(d) = covered.get_mut(..ph.head_len) {
                        d.copy_from_slice(ph.covered);
                    }
                    self.rx_bulk = Some(Box::new(RxBulk {
                        header: ph.header,
                        head_len: ph.head_len,
                        covered,
                        state,
                    }));
                    return Ok(Some((ph.head_len, FastRxStep::Direct(dir))));
                }
                DirectDecision::ProtoError(e) => return Err(e),
                DirectDecision::NotDirect => {}
            }
        }
        match frame::parse(buf)? {
            Parsed::Need(_) => Ok(None),
            Parsed::Frame { frame: f, used } => {
                if !self.verify_mac(f.covered, f.bulk, f.mac) {
                    return Err(WireError::BadCrc);
                }
                Ok(Some((
                    used,
                    FastRxStep::Frame(FastFrame {
                        header: f.header,
                        body: f.body.to_vec(),
                        bulk: f.bulk.to_vec(),
                    }),
                )))
            }
        }
    }

    /// Complete a direct bulk receive started by [`FastRxStep::Direct`]:
    /// verifies bulk CRC32C and session MAC (covering `bulk_digest`) outside `tm.lock`.
    pub fn finish_bulk(
        &mut self,
        crc: u32,
        has_buf: bool,
        bulk_digest: Option<&[u8; 32]>,
        tail: &[u8],
    ) -> Result<(RpcHeader, RxBulkState), WireError> {
        let rb = self.rx_bulk.take().ok_or(WireError::Invalid)?;
        let want_tail = frame::trailer_len(rb.header.flags);
        if tail.len() != want_tail {
            return Err(WireError::Truncated);
        }
        let mut at = 0usize;
        if rb.header.flags & frame::flags::BULK_CSUM != 0 {
            let cs = tail.get(..4).ok_or(WireError::Truncated)?;
            let mut a = [0u8; 4];
            a.copy_from_slice(cs);
            if has_buf && crc != u32::from_le_bytes(a) {
                return Err(WireError::BadCrc);
            }
            at = 4;
        }
        let mac = if rb.header.flags & frame::flags::MAC != 0 {
            Some(tail.get(at..want_tail).ok_or(WireError::Truncated)?)
        } else {
            None
        };
        let covered = rb.covered.get(..rb.head_len).ok_or(WireError::Truncated)?;
        let bd = if rb.header.bulk_len > 0 {
            if self.session.is_some() && bulk_digest.is_none() {
                return Err(WireError::BadCrc);
            }
            bulk_digest
        } else {
            None
        };
        if !self.verify_mac_digest(covered, bd, mac) {
            return Err(WireError::BadCrc);
        }
        Ok((rb.header, rb.state))
    }
}

#[derive(Debug)]
struct Peer {
    member: Member,
    conn: Option<ConnId>,
    aux_conns: Vec<ConnId>,
    aux_dialing: Vec<ConnId>,
    /// Next endpoint index to dial across `member.endpoints()` (§13.1).
    addr_idx: usize,
    pool_ok: bool,
    rr: usize,
    next_aux_ns: u64,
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
    /// Newest membership epoch an authenticated peer frame named: newer
    /// than ours means this node's view (disk states) is behind.
    seen_epoch: u64,
    conns_per_peer: usize,
    peers: BTreeMap<NodeId, Peer>,
    conns: BTreeMap<ConnId, Conn>,
    next_conn: ConnId,
    next_xid: u64,
    now_ns: u64,
    actions: VecDeque<Action>,
    /// Outstanding calls: xid → (destination, connection; 0 for local).
    calls: BTreeMap<u64, (NodeId, ConnId)>,
    /// Connection on which an unanswered peer request `(from, xid)` arrived.
    req_conns: BTreeMap<(NodeId, u64), ConnId>,
    /// Accepted connections whose `Hello` was answered but whose dialer
    /// has not proved the cluster key yet: its boot id and protocol.
    pending_hello: BTreeMap<ConnId, ([u8; 16], u8)>,
}

impl Node {
    pub fn new(boot_id: [u8; 16]) -> Self {
        // Calls of this boot have ids no other boot used: a late answer to a
        // call made before a restart must not pass for one to a new call.
        // Bit 62 marks calls of the fast NSD path.
        let [a, b, c, d, ..] = boot_id;
        let boot = u64::from(u32::from_le_bytes([a, b, c, d]) & 0x3fff_ffff);
        Self {
            boot_id,
            view: None,
            seen_epoch: 0,
            conns_per_peer: 1,
            peers: BTreeMap::new(),
            conns: BTreeMap::new(),
            next_conn: 1,
            next_xid: boot << 32 | 1,
            now_ns: 0,
            actions: VecDeque::new(),
            calls: BTreeMap::new(),
            req_conns: BTreeMap::new(),
            pending_hello: BTreeMap::new(),
        }
    }

    /// Target TCP connections per peer pair (`1..=MAX_CONNS_PER_PEER`, §13.1).
    pub fn set_conns_per_peer(&mut self, n: usize) {
        let want = n.clamp(1, MAX_CONNS_PER_PEER);
        if self.conns_per_peer == want {
            return;
        }
        self.conns_per_peer = want;
        let Some(local) = self.local() else { return };
        let nodes: Vec<NodeId> = self.peers.keys().copied().collect();
        for peer in nodes {
            if peer > local {
                self.sync_aux(peer);
            }
        }
    }

    pub fn conns_per_peer(&self) -> usize {
        self.conns_per_peer
    }

    pub fn local(&self) -> Option<NodeId> {
        self.view.as_ref().map(|v| v.local)
    }

    /// This node's primary data endpoint from the current view.
    pub fn listen_endpoint(&self) -> Option<Endpoint> {
        let v = self.view.as_ref()?;
        v.member(v.local).map(|m| m.tcp)
    }

    /// All configured local data endpoints (primary + extra, §13.1).
    pub fn listen_endpoints(&self) -> Vec<Endpoint> {
        self.view
            .as_ref()
            .and_then(|v| v.member(v.local))
            .map(Member::endpoints)
            .unwrap_or_default()
    }

    pub fn epoch(&self) -> u64 {
        self.view.as_ref().map_or(0, |v| v.epoch)
    }

    /// Forget that a peer was at a later view: a replay of a model decides
    /// itself when this node hears of one (tests).
    pub fn forget_seen_epoch(&mut self) {
        self.seen_epoch = self.epoch();
    }

    /// Whether a peer is already in a newer view than this node: its disk
    /// states may be out of date (a disk back up still down here), so a
    /// write skipping a copy waits for the new view.
    pub fn view_behind(&self) -> bool {
        self.seen_epoch > self.epoch()
    }

    /// The daemon is about to install the view `epoch`, its disk states first
    /// (§14.4): from now on this node is behind it, as if a peer had named it.
    /// Returns whether that is news to act on: not before the first view, nor
    /// for one installed already.
    pub fn view_coming(&mut self, epoch: u64) -> bool {
        let coming = self.view.is_some() && epoch > self.epoch();
        if coming {
            self.seen_epoch = self.seen_epoch.max(epoch);
        }
        coming
    }

    /// `(local_node, local_incarnation)` of the current view, or `(0, 0)` before join.
    pub fn local_identity(&self) -> (NodeId, u32) {
        self.view.as_ref().map_or((0, 0), |v| {
            (v.local, v.member(v.local).map_or(0, |m| m.incarnation))
        })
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

    /// Install a membership view (§14.3). Views with an epoch not newer
    /// than the current one are rejected, except an identical re-push.
    pub fn set_membership(&mut self, m: Membership, now_ns: u64) -> Result<(), TessErr> {
        self.now_ns = now_ns;
        m.check().map_err(|_| TessErr::Proto)?;
        // Its node's incarnation is another module's: joining, this one would
        // pass for it (§14.3).
        if m.member(m.local).is_some_and(|l| !l.is_boot(&self.boot_id)) {
            return Err(TessErr::Denied);
        }
        let old_local_pub = self
            .view
            .as_ref()
            .and_then(|v| v.member(v.local))
            .map(|mem| mem.pubkey)
            .unwrap_or([0; 32]);
        let new_local_pub = m.member(m.local).map(|mem| mem.pubkey).unwrap_or([0; 32]);
        if let Some(v) = &mut self.view {
            if *v == m {
                return Ok(());
            }
            // The cluster key, per-node X25519 keys, or timing tunables
            // arrived or changed within an epoch: update keys in place and
            // reconnect any peer whose pairwise key changed.
            let mut same = v.clone();
            same.auth_key = m.auth_key;
            same.node_privkey = m.node_privkey;
            same.ping_ms = m.ping_ms;
            same.peer_timeout_ms = m.peer_timeout_ms;
            if same.members.len() == m.members.len() {
                for (a, b) in same.members.iter_mut().zip(&m.members) {
                    if a.node == b.node {
                        a.pubkey = b.pubkey;
                    }
                }
            }
            if same == m {
                let local = m.local;
                let local_pub_changed = old_local_pub != new_local_pub;
                *v = m.clone();
                let mut reconnect = Vec::new();
                for mem in m.members.iter().filter(|x| x.node != local) {
                    if let Some(p) = self.peers.get_mut(&mem.node) {
                        let changed = p.member.pubkey != mem.pubkey
                            || (local_pub_changed && mem.pubkey.iter().any(|&b| b != 0));
                        p.member.pubkey = mem.pubkey;
                        if changed {
                            let old_conns: Vec<ConnId> = p
                                .conn
                                .take()
                                .into_iter()
                                .chain(core::mem::take(&mut p.aux_conns))
                                .chain(core::mem::take(&mut p.aux_dialing))
                                .collect();
                            reconnect.push((mem.node, old_conns));
                        }
                    }
                }
                for (node, old_conns) in reconnect {
                    for c in old_conns {
                        self.close(c);
                    }
                    self.mark_down(node);
                }
                self.tick(now_ns);
                return Ok(());
            }
            // One cluster and one node id per host: the module stays
            // in the cluster it joined until it is reloaded.
            if m.cluster_id != v.cluster_id || m.local != v.local {
                return Err(TessErr::Denied);
            }
            if m.epoch <= v.epoch {
                return Err(TessErr::StaleEpoch);
            }
        }
        let local = m.local;
        let local_pub_changed = old_local_pub != new_local_pub;
        // Drop peers that left the view.
        let gone: Vec<NodeId> = self
            .peers
            .keys()
            .copied()
            .filter(|n| m.member(*n).is_none())
            .collect();
        for n in gone {
            if let Some(p) = self.peers.remove(&n) {
                for c in p.aux_dialing.into_iter().chain(p.aux_conns) {
                    self.close(c);
                }
                if let Some(c) = p.conn {
                    self.goodbye_and_close(c, BYE_NOT_MEMBER);
                }
                if p.state == PeerState::Up {
                    self.event(Event::PeerDown { node: n });
                }
                self.fail_peer_calls(n);
            }
        }
        for mem in m.members.iter().filter(|x| x.node != local) {
            let peer_key_changed = self.peers.get(&mem.node).is_some_and(|p| {
                p.member.pubkey != mem.pubkey
                    || (local_pub_changed && mem.pubkey.iter().any(|&b| b != 0))
            });
            match self.peers.get_mut(&mem.node) {
                Some(p)
                    if p.member.tcp != mem.tcp
                        || p.member.extra_tcp != mem.extra_tcp
                        || p.member.incarnation != mem.incarnation
                        || (p.state == PeerState::Up && !mem.is_boot(&p.boot_id))
                        || peer_key_changed =>
                {
                    // Endpoints or X25519 identity key changed: reconnect. Also
                    // to another incarnation: a connection is of the one in
                    // the view when it came up (`Event::PeerUp`).
                    p.member = mem.clone();
                    p.addr_idx = 0;
                    let old_conns: Vec<ConnId> = p
                        .conn
                        .take()
                        .into_iter()
                        .chain(core::mem::take(&mut p.aux_conns))
                        .chain(core::mem::take(&mut p.aux_dialing))
                        .collect();
                    for c in old_conns {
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
                            aux_conns: Vec::new(),
                            aux_dialing: Vec::new(),
                            addr_idx: 0,
                            pool_ok: false,
                            rr: 0,
                            next_aux_ns: 0,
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

    /// Ping and dial interval of the view.
    fn ping_ns(&self) -> u64 {
        match self.view.as_ref().map_or(0, |v| v.ping_ms) {
            0 => PING_INTERVAL_NS,
            ms => u64::from(ms) * 1_000_000,
        }
    }

    /// Silence after which a connected peer is down.
    fn peer_timeout_ns(&self) -> u64 {
        match self.view.as_ref().map_or(0, |v| v.peer_timeout_ms) {
            0 => PEER_TIMEOUT_NS,
            ms => u64::from(ms) * 1_000_000,
        }
    }

    /// Periodic work: dial down peers, ping up peers, expire handshakes.
    pub fn tick(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
        let Some(local) = self.local() else { return };
        let (ping, timeout) = (self.ping_ns(), self.peer_timeout_ns());
        // A handshake gets two ping intervals.
        let hello = HELLO_TIMEOUT_NS.max(2 * ping);
        let stale: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(id, c)| now_ns.saturating_sub(c.opened_ns) > hello && !self.conn_is_up(**id))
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
                PeerState::Up if now_ns.saturating_sub(p.last_recv_ns) >= timeout => match p.conn {
                    Some(c) => self.drop_conn(c),
                    None => self.mark_down(n),
                },
                PeerState::Down if n > local && now_ns >= p.next_dial_ns => self.dial(n, false),
                PeerState::Up => {
                    if now_ns.saturating_sub(p.last_ping_ns) >= ping {
                        self.ping(n);
                    }
                    if n > local {
                        self.sync_aux(n);
                    }
                }
                _ => {}
            }
        }
    }

    /// A connection the embedder accepted on the listening socket.
    pub fn on_accepted(&mut self, now_ns: u64) -> ConnId {
        self.now_ns = now_ns;
        let id = self.alloc_conn();
        self.conns.insert(id, Conn::new(None, false, false, now_ns));
        id
    }

    /// An outgoing connection is established: start the handshake.
    pub fn on_connected(&mut self, conn: ConnId, now_ns: u64) {
        self.now_ns = now_ns;
        let Some((peer, aux)) = self.conns.get(&conn).and_then(|c| Some((c.peer?, c.aux))) else {
            return;
        };
        let Some(local) = self.local() else { return };
        let base_feat = FEAT_POOL | if aux { FEAT_AUX } else { 0 };
        let (features, noise) = match self.key() {
            Some(_) => {
                let na = self.nonce(conn);
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.nonce = na;
                }
                (base_feat | FEAT_AUTH, na.to_vec())
            }
            None => (base_feat, Vec::new()),
        };
        let hello = Body::Hello(Hello {
            node: local,
            boot_id: self.boot_id,
            proto_min: PROTO_VERSION,
            proto_max: PROTO_VERSION,
            features,
            noise_msg: Bytes(noise),
        });
        self.request(conn, peer, &hello);
    }

    /// The connection failed or was closed by the other side.
    pub fn on_closed(&mut self, conn: ConnId, now_ns: u64) {
        self.now_ns = now_ns;
        self.forget_conn(conn);
    }

    /// Bytes received on `conn`, pausing as soon as a direct-bulk frame's
    /// header+body is verified (`try_direct` returns [`DirectDecision::Direct`]):
    /// returns `(bytes_consumed_from_data, Some(RxDirect))` so the embedder
    /// reads the bulk payload straight from the socket into its destination
    /// buffer and finishes with [`Node::finish_bulk`].
    pub fn recv_step<F>(
        &mut self,
        conn: ConnId,
        data: &[u8],
        now_ns: u64,
        mut try_direct: F,
    ) -> (usize, Option<RxDirect>)
    where
        F: FnMut(NodeId, &RpcHeader, &[u8]) -> DirectDecision,
    {
        self.now_ns = now_ns;
        let Some(c) = self.conns.get(&conn) else {
            return (data.len(), None);
        };
        if c.rx_bulk.is_some() {
            self.proto_error(conn, WireError::Invalid);
            return (data.len(), None);
        }
        if let Some(n) = c.peer
            && self.peer_has_conn(n, conn)
            && let Some(p) = self.peers.get_mut(&n)
        {
            p.last_recv_ns = now_ns;
        }
        let mut pos = 0usize;
        while pos < data.len() {
            let rx_empty = match self.conns.get(&conn) {
                Some(c) => c.rx.is_empty(),
                None => return (data.len(), None),
            };
            if rx_empty {
                let slice = data.get(pos..).unwrap_or_default();
                let parsed_head = match frame::parse_head(slice) {
                    Ok(Some(ph)) => ph,
                    Ok(None) => {
                        if let Some(c) = self.conns.get_mut(&conn) {
                            if c.rx.try_reserve(slice.len()).is_err() {
                                self.proto_error(conn, WireError::NoMem);
                                return (data.len(), None);
                            }
                            c.rx.extend_from_slice(slice);
                        }
                        return (data.len(), None);
                    }
                    Err(e) => {
                        self.proto_error(conn, e);
                        return (data.len(), None);
                    }
                };
                if let Some(peer) =
                    self.can_direct_bulk(conn, &parsed_head.header, parsed_head.head_len)
                {
                    match try_direct(peer, &parsed_head.header, parsed_head.body) {
                        DirectDecision::NotDirect => {}
                        DirectDecision::ProtoError(e) => {
                            self.proto_error(conn, e);
                            return (data.len(), None);
                        }
                        DirectDecision::Direct(dir, state) => {
                            let mut covered = [0u8; frame::SPLIT_HEAD_MAX];
                            if let Some(dst) = covered.get_mut(..parsed_head.head_len) {
                                dst.copy_from_slice(parsed_head.covered);
                            }
                            if let Some(c) = self.conns.get_mut(&conn) {
                                c.rx_bulk = Some(Box::new(RxBulk {
                                    header: parsed_head.header,
                                    head_len: parsed_head.head_len,
                                    covered,
                                    state,
                                }));
                            }
                            return (pos + parsed_head.head_len, Some(dir));
                        }
                    }
                }
                let total = frame::HEADER_SIZE + parsed_head.header.tail_len();
                if slice.len() >= total {
                    let frame_slice = slice.get(..total).unwrap_or_default();
                    let parsed = frame::parse(frame_slice);
                    if !self.handle_frame(conn, parsed) {
                        return (data.len(), None);
                    }
                    pos += total;
                    if !self.conns.contains_key(&conn) {
                        return (data.len(), None);
                    }
                    continue;
                }
                if let Some(c) = self.conns.get_mut(&conn) {
                    if c.rx.try_reserve(slice.len()).is_err() {
                        self.proto_error(conn, WireError::NoMem);
                        return (data.len(), None);
                    }
                    c.rx.extend_from_slice(slice);
                }
                return (data.len(), None);
            }

            // Buffered partial frame in `c.rx`: top up first to 64B header,
            // then to `64 + body_len` before touching any bulk bytes.
            let cur_len = match self.conns.get(&conn) {
                Some(c) => c.rx.len(),
                None => return (data.len(), None),
            };
            if cur_len < frame::HEADER_SIZE {
                let take = (frame::HEADER_SIZE - cur_len).min(data.len() - pos);
                let chunk = data.get(pos..pos + take).unwrap_or_default();
                if let Some(c) = self.conns.get_mut(&conn) {
                    if c.rx.try_reserve(chunk.len()).is_err() {
                        self.proto_error(conn, WireError::NoMem);
                        return (data.len(), None);
                    }
                    c.rx.extend_from_slice(chunk);
                }
                pos += take;
                if cur_len + take < frame::HEADER_SIZE {
                    return (pos, None);
                }
            }
            let header = {
                let Some(hb) = self
                    .conns
                    .get(&conn)
                    .and_then(|c| c.rx.get(..frame::HEADER_SIZE))
                else {
                    return (pos, None);
                };
                let mut h = [0u8; frame::HEADER_SIZE];
                h.copy_from_slice(hb);
                match RpcHeader::decode(&h) {
                    Ok(hdr) => hdr,
                    Err(e) => {
                        self.proto_error(conn, e);
                        return (data.len(), None);
                    }
                }
            };
            let head_len = frame::HEADER_SIZE + header.body_len as usize;
            let cur_len = self.conns.get(&conn).map_or(0, |c| c.rx.len());
            if cur_len < head_len {
                let take = (head_len - cur_len).min(data.len() - pos);
                let chunk = data.get(pos..pos + take).unwrap_or_default();
                if let Some(c) = self.conns.get_mut(&conn) {
                    if c.rx.try_reserve(chunk.len()).is_err() {
                        self.proto_error(conn, WireError::NoMem);
                        return (data.len(), None);
                    }
                    c.rx.extend_from_slice(chunk);
                }
                pos += take;
                if cur_len + take < head_len {
                    return (pos, None);
                }
            }
            if cur_len <= head_len
                && let Some(peer) = self.can_direct_bulk(conn, &header, head_len)
            {
                let rx_copy = self
                    .conns
                    .get_mut(&conn)
                    .map(|c| core::mem::take(&mut c.rx))
                    .unwrap_or_default();
                let parsed_head = match frame::parse_head(&rx_copy) {
                    Ok(Some(ph)) => ph,
                    Ok(None) => {
                        if let Some(c) = self.conns.get_mut(&conn) {
                            c.rx = rx_copy;
                        }
                        return (pos, None);
                    }
                    Err(e) => {
                        self.proto_error(conn, e);
                        return (data.len(), None);
                    }
                };
                match try_direct(peer, &parsed_head.header, parsed_head.body) {
                    DirectDecision::NotDirect => {
                        if let Some(c) = self.conns.get_mut(&conn) {
                            c.rx = rx_copy;
                        }
                    }
                    DirectDecision::ProtoError(e) => {
                        self.proto_error(conn, e);
                        return (data.len(), None);
                    }
                    DirectDecision::Direct(dir, state) => {
                        let mut covered = [0u8; frame::SPLIT_HEAD_MAX];
                        if let Some(dst) = covered.get_mut(..parsed_head.head_len) {
                            dst.copy_from_slice(parsed_head.covered);
                        }
                        if let Some(c) = self.conns.get_mut(&conn) {
                            c.rx_bulk = Some(Box::new(RxBulk {
                                header: parsed_head.header,
                                head_len: parsed_head.head_len,
                                covered,
                                state,
                            }));
                        }
                        return (pos, Some(dir));
                    }
                }
            }

            let total = frame::HEADER_SIZE + header.tail_len();
            let cur_len = self.conns.get(&conn).map_or(0, |c| c.rx.len());
            if cur_len < total {
                let take = (total - cur_len).min(data.len() - pos);
                let chunk = data.get(pos..pos + take).unwrap_or_default();
                if let Some(c) = self.conns.get_mut(&conn) {
                    if c.rx.try_reserve(chunk.len()).is_err() {
                        self.proto_error(conn, WireError::NoMem);
                        return (data.len(), None);
                    }
                    c.rx.extend_from_slice(chunk);
                }
                pos += take;
                if cur_len + take < total {
                    return (pos, None);
                }
            }
            let rx = match self.conns.get_mut(&conn) {
                Some(c) => core::mem::take(&mut c.rx),
                None => return (data.len(), None),
            };
            let parsed = frame::parse(&rx);
            if !self.handle_frame(conn, parsed) {
                return (data.len(), None);
            }
            if !self.conns.contains_key(&conn) {
                return (data.len(), None);
            }
        }
        (pos, None)
    }

    /// Finish a direct bulk receive started by [`Node::recv_step`]: verifies
    /// any `BULK_CSUM` and session MAC (covering `bulk_digest`) in `tail` and
    /// returns the saved state.
    pub fn finish_bulk(
        &mut self,
        conn: ConnId,
        crc: u32,
        has_buf: bool,
        bulk_digest: Option<&[u8; 32]>,
        tail: &[u8],
        now_ns: u64,
    ) -> Option<(RpcHeader, RxBulkState)> {
        self.now_ns = now_ns;
        let rb = self.conns.get_mut(&conn)?.rx_bulk.take()?;
        if let Some(n) = self.conn_peer(conn)
            && self.peer_has_conn(n, conn)
            && let Some(p) = self.peers.get_mut(&n)
        {
            p.last_recv_ns = now_ns;
        }
        let want_tail = frame::trailer_len(rb.header.flags);
        if tail.len() != want_tail {
            self.proto_error(conn, WireError::Truncated);
            return None;
        }
        let mut at = 0usize;
        if rb.header.flags & frame::flags::BULK_CSUM != 0 {
            let Some(cs) = tail.get(..4) else {
                self.proto_error(conn, WireError::Truncated);
                return None;
            };
            let mut a = [0u8; 4];
            a.copy_from_slice(cs);
            if has_buf && crc != u32::from_le_bytes(a) {
                self.proto_error(conn, WireError::BadCrc);
                return None;
            }
            at = 4;
        }
        if self.key().is_none() {
            if rb.header.flags & frame::flags::MAC != 0 {
                self.proto_error(conn, WireError::BadCrc);
                return None;
            }
        } else {
            let bd = if rb.header.bulk_len > 0 {
                if bulk_digest.is_none() {
                    self.proto_error(conn, WireError::BadCrc);
                    return None;
                }
                bulk_digest
            } else {
                None
            };
            let ok = rb.header.flags & frame::flags::MAC != 0
                && tail.get(at..want_tail).is_some_and(|mac| {
                    let covered = rb.covered.get(..rb.head_len).unwrap_or_default();
                    self.open_mac_digest(conn, covered, bd, mac)
                });
            if !ok {
                self.proto_error(conn, WireError::BadCrc);
                return None;
            }
        }
        if self.conn_peer(conn).is_some() {
            self.note_peer_epoch(rb.header.mem_epoch, true);
        }
        let confirm_peer = match self.conns.get_mut(&conn) {
            Some(c) if c.outgoing && !c.aux && !c.confirmed => {
                c.confirmed = true;
                c.peer
            }
            _ => None,
        };
        if let Some(peer) = confirm_peer {
            self.sync_aux(peer);
        }
        if rb.header.kind == Kind::Request
            && let Some(peer) = self.conn_peer(conn)
        {
            self.req_conns.insert((peer, rb.header.xid), conn);
        }
        Some((rb.header, rb.state))
    }

    fn can_direct_bulk(&self, conn: ConnId, h: &RpcHeader, head_len: usize) -> Option<NodeId> {
        if h.bulk_len == 0 || head_len > frame::SPLIT_HEAD_MAX {
            return None;
        }
        let c = self.conns.get(&conn)?;
        if self.key().is_some() && (c.session.is_none() || (!c.outgoing && !c.authed)) {
            return None;
        }
        let peer = c.peer.filter(|_| self.conn_is_up(conn))?;
        if h.src != peer || Some(h.dst) != self.local() {
            return None;
        }
        Some(peer)
    }

    /// Bytes received on `conn`.
    pub fn on_recv(&mut self, conn: ConnId, data: &[u8], now_ns: u64) {
        self.now_ns = now_ns;
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        // Whole frames at the start of `data` are handled where they are
        // (no copy into the buffer); the rest is buffered.
        let mut data = data;
        if c.rx.is_empty() {
            if let Some(n) = c.peer
                && self.peer_has_conn(n, conn)
                && let Some(p) = self.peers.get_mut(&n)
            {
                p.last_recv_ns = now_ns;
            }
            loop {
                let parsed = frame::parse(data);
                let used = match &parsed {
                    Ok(Parsed::Frame { used, .. }) => *used,
                    Ok(Parsed::Need(_)) => 0,
                    // Errors are reported by the buffered path below.
                    Err(_) => 0,
                };
                if used == 0 {
                    break;
                }
                if !self.handle_frame(conn, parsed) {
                    return;
                }
                data = data.get(used..).unwrap_or_default();
                if !self.conns.contains_key(&conn) {
                    return;
                }
            }
            if data.is_empty() {
                return;
            }
        }
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if c.rx.try_reserve(data.len()).is_err() {
            self.proto_error(conn, WireError::NoMem);
            return;
        }
        c.rx.extend_from_slice(data);
        if let Some(n) = c.peer
            && self.peer_has_conn(n, conn)
            && let Some(p) = self.peers.get_mut(&n)
        {
            p.last_recv_ns = now_ns;
        }
        loop {
            let Some(c) = self.conns.get_mut(&conn) else {
                return;
            };
            let rx = core::mem::take(&mut c.rx);
            let parsed = frame::parse(&rx);
            let used = match &parsed {
                Ok(Parsed::Frame { used, .. }) => *used,
                _ => 0,
            };
            if !self.handle_frame(conn, parsed) {
                return;
            }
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

    /// Check and dispatch one parsed frame; false (after a protocol error
    /// on `conn`) if it is bad. `Need` is fine.
    fn handle_frame(&mut self, conn: ConnId, parsed: Result<Parsed<'_>, WireError>) -> bool {
        if let Ok(Parsed::Frame { frame, .. }) = &parsed
            && !self.check_mac(conn, frame)
        {
            self.proto_error(conn, WireError::BadCrc);
            return false;
        }
        if let Ok(Parsed::Frame { frame, .. }) = &parsed
            && self.conn_peer(conn).is_some()
        {
            let auth_done =
                self.key().is_none() || self.conns.get(&conn).is_some_and(|c| c.session.is_some());
            if auth_done && frame.header.mem_epoch > self.seen_epoch {
                self.seen_epoch = frame.header.mem_epoch;
            }
            let is_up = self.conn_is_up(conn);
            let confirm_peer = match self.conns.get_mut(&conn) {
                Some(c) if c.outgoing && !c.aux && !c.confirmed && is_up => {
                    c.confirmed = true;
                    c.peer
                }
                _ => None,
            };
            if let Some(peer) = confirm_peer {
                self.sync_aux(peer);
            }
        }
        match parsed {
            Ok(Parsed::Need(_)) => true,
            Ok(Parsed::Frame { frame, .. }) if frame.header.service != Svc::Ping => {
                self.dispatch_raw(conn, &frame.header, frame.body, frame.bulk);
                true
            }
            Ok(Parsed::Frame { frame, .. }) => match catalog::decode_frame(&frame) {
                Ok(m) => {
                    self.dispatch(conn, m.header, m.body);
                    true
                }
                Err(e) => {
                    self.proto_error(conn, e);
                    false
                }
            },
            Err(e) => {
                self.proto_error(conn, e);
                false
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

    /// No call was made yet with a later id than this.
    pub fn last_xid(&self) -> u64 {
        self.next_xid - 1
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
            self.calls.insert(xid, (dst, 0));
            let mem_epoch = self.epoch();
            self.actions.push_back(Action::Request(Request {
                from: local,
                xid,
                mem_epoch,
                service,
                op,
                body: body.to_vec(),
                bulk: bulk.to_vec(),
            }));
            return Ok(xid);
        }
        let conn = self.pick_conn(dst, service).ok_or(TessErr::Shutdown)?;
        let mut h = RpcHeader::new(Kind::Request, service, op, xid, local, dst);
        h.mem_epoch = self.epoch();
        let bytes = self
            .build_raw(conn, h, body, bulk)
            .map_err(|_| TessErr::Proto)?;
        self.calls.insert(xid, (dst, conn));
        self.actions.push_back(Action::Send { conn, bytes });
        Ok(xid)
    }

    /// Scatter-gather variant of [`Node::call`] for requests carrying an
    /// external bulk buffer (`bulk_len > 0`, identified by `bulk_cookie`).
    #[allow(clippy::too_many_arguments)]
    pub fn call_split(
        &mut self,
        dst: NodeId,
        service: Svc,
        op: u16,
        body: &[u8],
        bulk: &[u8],
        bulk_len: u32,
        bulk_crc: Option<u32>,
        bulk_cookie: u64,
    ) -> Result<u64, TessErr> {
        let local = self.local().ok_or(TessErr::Shutdown)?;
        if dst == local {
            return Err(TessErr::Proto);
        }
        let conn = self.pick_conn(dst, service).ok_or(TessErr::Shutdown)?;
        let xid = self.next_xid;
        self.next_xid += 1;
        let mut h = RpcHeader::new(Kind::Request, service, op, xid, local, dst);
        h.mem_epoch = self.epoch();
        let frame = self
            .build_split_raw(conn, h, body, bulk, bulk_len, bulk_crc)
            .map_err(|_| TessErr::Proto)?;
        self.calls.insert(xid, (dst, conn));
        self.actions
            .push_back(Action::SendSplit(Box::new(SplitSend {
                conn,
                frame,
                bulk_cookie,
            })));
        Ok(xid)
    }

    /// Forget a call whose caller gave up; a late reply is dropped.
    pub fn cancel(&mut self, xid: u64) {
        self.calls.remove(&xid);
    }

    /// Remove `xid` from outstanding calls when a direct bulk reply completes.
    pub(crate) fn complete_call(&mut self, xid: u64, peer: NodeId) -> bool {
        if self.calls.get(&xid).map(|(n, _)| *n) == Some(peer) {
            self.calls.remove(&xid);
            true
        } else {
            false
        }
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
        let req_conn = self.req_conns.remove(&(to, xid));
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
        let Some(conn) = req_conn
            .filter(|&c| self.peer_has_conn(to, c) && self.conn_is_up(c))
            .or_else(|| self.pick_conn(to, service))
        else {
            return;
        };
        let mut h = RpcHeader::new(Kind::Reply, service, op, xid, local, to);
        h.status = status;
        h.mem_epoch = self.epoch();
        match self.build_raw(conn, h, body, bulk) {
            Ok(bytes) => self.actions.push_back(Action::Send { conn, bytes }),
            Err(e) => self.proto_error(conn, e),
        }
    }

    /// Scatter-gather variant of [`Node::reply`] for `Ok` replies carrying an
    /// external bulk buffer (`bulk_len > 0`).
    #[allow(clippy::too_many_arguments)]
    pub fn reply_split(
        &mut self,
        to: NodeId,
        xid: u64,
        service: Svc,
        op: u16,
        body: &[u8],
        bulk: &[u8],
        bulk_len: u32,
        bulk_crc: Option<u32>,
        bulk_cookie: u64,
    ) {
        let Some(local) = self.local() else { return };
        let req_conn = self.req_conns.remove(&(to, xid));
        if to == local {
            return;
        }
        let Some(conn) = req_conn
            .filter(|&c| self.peer_has_conn(to, c) && self.conn_is_up(c))
            .or_else(|| self.pick_conn(to, service))
        else {
            return;
        };
        let mut h = RpcHeader::new(Kind::Reply, service, op, xid, local, to);
        h.status = TessErr::Ok;
        h.mem_epoch = self.epoch();
        match self.build_split_raw(conn, h, body, bulk, bulk_len, bulk_crc) {
            Ok(frame) => self
                .actions
                .push_back(Action::SendSplit(Box::new(SplitSend {
                    conn,
                    frame,
                    bulk_cookie,
                }))),
            Err(e) => self.proto_error(conn, e),
        }
    }

    pub fn status(&self) -> NodeStatus {
        let now = self.now_ns;
        NodeStatus {
            cluster_id: self.view.as_ref().map_or([0; 16], |v| v.cluster_id),
            boot_id: self.boot_id,
            epoch: self.epoch(),
            local: self.local().unwrap_or(0),
            peers: self
                .peers
                .values()
                .map(|p| {
                    let silent_ms = if p.state == PeerState::Up && p.last_recv_ns > 0 {
                        u32::try_from(now.saturating_sub(p.last_recv_ns) / 1_000_000)
                            .unwrap_or(u32::MAX)
                    } else {
                        u32::MAX
                    };
                    PeerStatus {
                        node: p.member.node,
                        state: p.state,
                        proto: p.proto,
                        boot_id: p.boot_id,
                        rtt_ns: p.rtt_ns,
                        silent_ms,
                    }
                })
                .collect(),
            ts: Vec::new(),
            svc_heartbeat: 0,
        }
    }

    /// Hand off `conn`'s post-handshake session keys and RX buffer to
    /// per-connection ciphers so TX/RX framing and MAC run outside `tm.lock`
    /// (§11.10). Returns `None` while the handshake or confirmation is pending.
    pub fn detach_conn_ciphers(&mut self, conn: ConnId) -> Option<(ConnTxCipher, ConnRxCipher)> {
        let local = self.local()?;
        let has_key = self.key().is_some();
        let is_up = self.conn_is_up(conn);
        let c = self.conns.get_mut(&conn)?;
        if c.external_cipher || !is_up || c.rx_bulk.is_some() {
            return None;
        }
        let peer = c.peer?;
        if c.outgoing && !c.aux && !c.confirmed {
            return None;
        }
        if has_key && (c.session.is_none() || (!c.outgoing && !c.authed)) {
            return None;
        }
        let sess = c.session.take();
        let rx = core::mem::take(&mut c.rx);
        c.external_cipher = true;
        let tx_cipher = ConnTxCipher {
            peer,
            local,
            session: sess.clone(),
        };
        let rx_cipher = ConnRxCipher {
            peer,
            local,
            session: sess,
            rx,
            rx_bulk: None,
        };
        Some((tx_cipher, rx_cipher))
    }

    /// Dispatch a frame whose CRC32C and MAC were already verified by
    /// [`ConnRxCipher`] outside `tm.lock`.
    pub fn dispatch_verified(
        &mut self,
        conn: ConnId,
        h: RpcHeader,
        body: &[u8],
        bulk: &[u8],
        now_ns: u64,
    ) {
        self.now_ns = now_ns;
        if let Some(n) = self.conn_peer(conn) {
            if self.peer_has_conn(n, conn)
                && let Some(p) = self.peers.get_mut(&n)
            {
                p.last_recv_ns = p.last_recv_ns.max(now_ns);
            }
            if h.mem_epoch > self.seen_epoch {
                self.seen_epoch = h.mem_epoch;
            }
        }
        if h.service != Svc::Ping {
            self.dispatch_raw(conn, &h, body, bulk);
            return;
        }
        let frame = frame::Frame {
            header: h,
            body,
            bulk,
            covered: &[],
            mac: None,
        };
        match catalog::decode_frame(&frame) {
            Ok(m) => self.dispatch(conn, m.header, m.body),
            Err(e) => self.proto_error(conn, e),
        }
    }

    /// Sync liveness timestamp and seen epoch from fast-path RX on `conn`.
    pub fn touch_conn(&mut self, conn: ConnId, last_recv_ns: u64, seen_epoch: u64) {
        if let Some(n) = self.conn_peer(conn)
            && self.peer_has_conn(n, conn)
            && let Some(p) = self.peers.get_mut(&n)
            && last_recv_ns > p.last_recv_ns
        {
            p.last_recv_ns = last_recv_ns;
        }
        if seen_epoch > self.seen_epoch {
            self.seen_epoch = seen_epoch;
        }
    }

    /// Immutable snapshot of active peers and their `Up` connections for RCU
    /// publication to the lockless NSD data plane (§11.10).
    pub fn peer_conns_snapshot(&self) -> PeerConnsSnap {
        let epoch = self.epoch();
        let local = self.local().unwrap_or(0);
        let mut peers = Vec::new();
        for (&id, p) in &self.peers {
            if p.state != PeerState::Up {
                continue;
            }
            let primary = p.conn.unwrap_or(0);
            let mut aux = Vec::new();
            for &cid in &p.aux_conns {
                if self.conns.get(&cid).is_some_and(|c| c.external_cipher) {
                    aux.push(cid);
                }
            }
            let primary_fast =
                if primary != 0 && self.conns.get(&primary).is_some_and(|c| c.external_cipher) {
                    primary
                } else {
                    0
                };
            peers.push(PeerConnEntry {
                node: id,
                primary: primary_fast,
                aux,
            });
        }
        PeerConnsSnap {
            epoch,
            local,
            peers,
        }
    }

    // ---- internals ------------------------------------------------------

    /// Record an observed peer `mem_epoch` and emit [`Action::SelfFence`] when
    /// it is newer than this node's installed view (§14.5). Only called for
    /// authenticated frames (`verified == true`): unauthenticated `Hello` or
    /// unverified `HelloReply` frames never invalidate a node's lease.
    fn note_peer_epoch(&mut self, mem_epoch: u64, verified: bool) {
        if !verified {
            return;
        }
        if mem_epoch > self.seen_epoch {
            self.seen_epoch = mem_epoch;
        }
        let local_epoch = self.epoch();
        if local_epoch > 0 && mem_epoch > local_epoch {
            self.actions.push_back(Action::SelfFence {
                epoch: mem_epoch,
                verified: true,
            });
        }
    }

    fn dispatch(&mut self, conn: ConnId, h: RpcHeader, body: Option<Body>) {
        let epoch = self.epoch();
        let verified = match body {
            Some(Body::Hello(_)) | Some(Body::HelloReply(_)) => self.key().is_none(),
            _ => self.conn_peer(conn).is_some(),
        };
        self.note_peer_epoch(h.mem_epoch, verified);
        if h.kind == Kind::Request && h.mem_epoch < epoch && !matches!(body, Some(Body::Hello(_))) {
            self.reply_err(conn, &h, TessErr::StaleEpoch);
            return;
        }
        match body {
            Some(Body::Hello(m)) => self.on_hello(conn, &h, m),
            Some(Body::HelloReply(m)) => self.on_hello_reply(conn, &h, m),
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
        self.note_peer_epoch(h.mem_epoch, true);
        match h.kind {
            Kind::Request if h.mem_epoch < self.epoch() => {
                self.reply_err(conn, h, TessErr::StaleEpoch)
            }
            Kind::Request => {
                self.req_conns.insert((peer, h.xid), conn);
                self.actions.push_back(Action::Request(Request {
                    from: peer,
                    xid: h.xid,
                    mem_epoch: h.mem_epoch,
                    service: h.service,
                    op: h.op,
                    body: body.to_vec(),
                    bulk: bulk.to_vec(),
                }));
            }
            Kind::Reply if self.calls.get(&h.xid).map(|(n, _)| *n) == Some(peer) => {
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
        let aux = m.features & FEAT_AUX != 0;
        let peer_pool = m.features & FEAT_POOL != 0;
        let ok_member = m.node < local && self.peer_boot_ok(m.node, &m.boot_id) && h.src == m.node;
        let aux_ok = !aux
            || self.peers.get(&m.node).is_some_and(|p| {
                p.state == PeerState::Up
                    && p.boot_id == m.boot_id
                    && 1 + p.aux_conns.len() < MAX_CONNS_PER_PEER
            });
        let auth_on = self.key().is_some();
        let key = if auth_on { self.peer_key(m.node) } else { None };
        // With a cluster key the dialer must ask for authentication and
        // send its nonce, and any configured per-node X25519 key must be valid.
        let na: Option<[u8; NONCE_LEN]> = m.noise_msg.0.as_slice().try_into().ok();
        let auth_ok = !auth_on || (key.is_some() && m.features & FEAT_AUTH != 0 && na.is_some());
        if outgoing || !ok_member || !aux_ok || !auth_ok {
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
        let reply_pool = if peer_pool { FEAT_POOL } else { 0 } | if aux { FEAT_AUX } else { 0 };
        let (Some(k), Some(na)) = (key, na) else {
            // No authentication: bind at once.
            if let Some(c) = self.conns.get_mut(&conn) {
                c.peer = Some(m.node);
                c.aux = aux;
                c.peer_pool = peer_pool;
            }
            let r = Body::HelloReply(HelloReply {
                node: local,
                boot_id: self.boot_id,
                proto: PROTO_VERSION,
                features: reply_pool,
                noise_msg: Bytes::default(),
            });
            self.reply_ping(conn, h, &r);
            self.pending_hello.insert(conn, (m.boot_id, PROTO_VERSION));
            // As from any later frame: known before the peer counts as up.
            self.seen_epoch = self.seen_epoch.max(h.mem_epoch);
            self.bind_accepted(conn, m.node);
            return;
        };
        // Answer with our nonce and a proof of the key; the connection is
        // bound once the dialer's first sealed frame arrives.
        let nb = self.nonce(conn);
        let mut noise = nb.to_vec();
        noise.extend_from_slice(&auth::acceptor_proof(&k, m.node, local, &na, &nb));
        let r = Body::HelloReply(HelloReply {
            node: local,
            boot_id: self.boot_id,
            proto: PROTO_VERSION,
            features: FEAT_AUTH | reply_pool,
            noise_msg: Bytes(noise),
        });
        self.reply_ping(conn, h, &r);
        if let Some(c) = self.conns.get_mut(&conn) {
            c.peer = Some(m.node);
            c.aux = aux;
            c.peer_pool = peer_pool;
            c.nonce = nb;
            c.session = Some(Session::derive(&k, m.node, local, &na, &nb, local));
        }
        self.pending_hello.insert(conn, (m.boot_id, PROTO_VERSION));
    }

    fn on_hello_reply(&mut self, conn: ConnId, h: &RpcHeader, m: HelloReply) {
        let Some((n, outgoing, aux)) = self
            .conns
            .get(&conn)
            .and_then(|c| Some((c.peer?, c.outgoing, c.aux)))
        else {
            return;
        };
        if !outgoing || m.node != n || m.proto != PROTO_VERSION {
            self.proto_error(conn, WireError::Invalid);
            return;
        }
        let has_key = self.key().is_some();
        if has_key {
            let ok = self
                .peer_key(n)
                .zip(self.local())
                .is_some_and(|(k, local)| {
                    let na = self.conns.get(&conn).map(|c| c.nonce).unwrap_or_default();
                    let noise = m.noise_msg.0.as_slice();
                    m.features & FEAT_AUTH != 0
                        && noise.len() == NONCE_LEN + MAC_LEN
                        && noise.get(..NONCE_LEN).is_some_and(|nb| {
                            let mut b = [0u8; NONCE_LEN];
                            b.copy_from_slice(nb);
                            let proof = auth::acceptor_proof(&k, local, n, &na, &b);
                            let ok = auth::ct_eq(&proof, noise.get(NONCE_LEN..).unwrap_or(&[]));
                            if ok && let Some(c) = self.conns.get_mut(&conn) {
                                c.session = Some(Session::derive(&k, local, n, &na, &b, local));
                            }
                            ok
                        })
                });
            if !ok {
                self.event(Event::Refused { conn, node: n });
                self.drop_conn(conn);
                return;
            }
            // Acceptor proved knowledge of the pairwise key: its epoch is verified.
            self.note_peer_epoch(h.mem_epoch, true);
        }
        if !self.peer_boot_ok(n, &m.boot_id) {
            self.event(Event::Refused { conn, node: n });
            self.drop_conn(conn);
            return;
        }
        if aux {
            let bound_ok = self.peers.get_mut(&n).is_some_and(|p| {
                if p.state != PeerState::Up || p.boot_id != m.boot_id {
                    return false;
                }
                p.aux_dialing.retain(|&c| c != conn);
                if !p.aux_conns.contains(&conn) {
                    p.aux_conns.push(conn);
                }
                true
            });
            if !bound_ok {
                self.drop_conn(conn);
                return;
            }
            if has_key {
                let now = self.now_ns;
                self.request(conn, n, &Body::Ping(Ping { t_send_ns: now }));
            }
            return;
        }
        if let Some(p) = self.peers.get_mut(&n) {
            p.pool_ok = m.features & FEAT_POOL != 0;
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.confirmed = !has_key;
        }
        self.mark_up(n, conn, m.boot_id, m.proto);
        // The first sealed frame proves the key to the acceptor; once its
        // reply returns, `confirmed` opens any auxiliary lanes.
        if has_key {
            self.ping(n);
        } else {
            self.sync_aux(n);
        }
    }

    /// Whether `n` is a member and `boot_id` the module its incarnation in
    /// the view belongs to, if the view says (§14.3).
    fn peer_boot_ok(&self, n: NodeId, boot_id: &[u8; 16]) -> bool {
        self.peers
            .get(&n)
            .is_some_and(|p| p.member.is_boot(boot_id))
    }

    fn mark_up(&mut self, n: NodeId, conn: ConnId, boot_id: [u8; 16], proto: u8) {
        let now = self.now_ns;
        if let Some(p) = self.peers.get_mut(&n) {
            let inc = p.member.incarnation;
            p.conn = Some(conn);
            p.state = PeerState::Up;
            p.boot_id = boot_id;
            p.proto = proto;
            p.last_ping_ns = now;
            p.last_recv_ns = now;
            self.event(Event::PeerUp {
                node: n,
                inc,
                boot_id,
                proto,
            });
        }
    }

    fn mark_down(&mut self, n: NodeId) {
        let now = self.now_ns;
        let retry = self.ping_ns();
        let (was_up, aux_to_close): (bool, Vec<ConnId>) = match self.peers.get_mut(&n) {
            Some(p) => {
                let was_up = p.state == PeerState::Up;
                let was_connecting = p.state == PeerState::Connecting;
                let n_eps = 1 + p.member.extra_tcp.len();
                if n_eps > 1 {
                    p.addr_idx = (p.addr_idx + 1) % n_eps;
                }
                p.conn = None;
                p.pool_ok = false;
                p.rr = 0;
                p.next_aux_ns = 0;
                p.state = PeerState::Down;
                p.proto = 0;
                p.rtt_ns = 0;
                // When another path exists after a failed connect attempt, try it right away.
                p.next_dial_ns = if was_connecting && n_eps > 1 {
                    now
                } else {
                    now + retry
                };
                let aux = core::mem::take(&mut p.aux_conns)
                    .into_iter()
                    .chain(core::mem::take(&mut p.aux_dialing))
                    .collect();
                (was_up, aux)
            }
            None => (false, Vec::new()),
        };
        if was_up {
            self.event(Event::PeerDown { node: n });
        }
        for c in aux_to_close {
            self.close(c);
        }
        self.req_conns.retain(|&(from, _), _| from != n);
        self.fail_peer_calls(n);
    }

    fn fail_peer_calls(&mut self, n: NodeId) {
        // Calls to the peer can no longer be answered.
        let failed: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, (d, _))| *d == n)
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

    fn fail_conn_calls(&mut self, conn: ConnId) {
        self.req_conns.retain(|_, &mut c| c != conn);
        let failed: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, (_, c))| *c == conn)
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

    fn dial(&mut self, n: NodeId, aux: bool) {
        let id = self.alloc_conn();
        let Some(p) = self.peers.get_mut(&n) else {
            return;
        };
        let eps = p.member.endpoints();
        let lane = if aux {
            1 + p.aux_conns.len() + p.aux_dialing.len()
        } else {
            0
        };
        let ep = *eps
            .get((p.addr_idx + lane) % eps.len().max(1))
            .unwrap_or(&p.member.tcp);
        if aux {
            p.aux_dialing.push(id);
        } else {
            p.conn = Some(id);
            p.state = PeerState::Connecting;
        }
        self.conns
            .insert(id, Conn::new(Some(n), true, aux, self.now_ns));
        self.actions.push_back(Action::Connect {
            conn: id,
            endpoint: ep,
        });
    }

    /// Open or trim auxiliary data lanes on an `Up` peer we dialled (`n > local`).
    fn sync_aux(&mut self, n: NodeId) {
        let want_aux = self.conns_per_peer.saturating_sub(1);
        let (state_ok, confirmed, cur_up, cur_dial, backoff_ok) = match self.peers.get(&n) {
            Some(p) => {
                let conf = p
                    .conn
                    .and_then(|c| self.conns.get(&c))
                    .is_some_and(|c| c.confirmed);
                (
                    p.state == PeerState::Up && p.pool_ok,
                    conf,
                    p.aux_conns.len(),
                    p.aux_dialing.len(),
                    self.now_ns >= p.next_aux_ns,
                )
            }
            None => return,
        };
        if !state_ok {
            return;
        }
        // Trim excess lanes if `conns_per_peer` was lowered at run time.
        if cur_up + cur_dial > want_aux {
            let mut drop_list = Vec::new();
            if let Some(p) = self.peers.get_mut(&n) {
                while p.aux_conns.len() + p.aux_dialing.len() > want_aux {
                    if let Some(c) = p.aux_dialing.pop() {
                        drop_list.push(c);
                    } else if let Some(c) = p.aux_conns.pop() {
                        drop_list.push(c);
                    } else {
                        break;
                    }
                }
            }
            for c in drop_list {
                self.close(c);
                self.fail_conn_calls(c);
            }
            return;
        }
        if !confirmed || !backoff_ok {
            return;
        }
        for _ in (cur_up + cur_dial)..want_aux {
            self.dial(n, true);
        }
    }

    fn pick_conn(&mut self, dst: NodeId, service: Svc) -> Option<ConnId> {
        let p = self
            .peers
            .get_mut(&dst)
            .filter(|p| p.state == PeerState::Up)?;
        if service == Svc::Nsd && !p.aux_conns.is_empty() {
            let idx = p.rr % p.aux_conns.len();
            p.rr = p.rr.wrapping_add(1);
            if let Some(&c) = p.aux_conns.get(idx) {
                return Some(c);
            }
        }
        p.conn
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

    /// The cluster key of the current view, if transport authentication
    /// is on.
    fn key(&self) -> Option<Key> {
        self.view
            .as_ref()
            .map(|v| v.auth_key)
            .filter(|k| k.iter().any(|b| *b != 0))
    }

    /// Effective authentication key for `peer` (§20.2, §20.5): when both
    /// members have published non-zero X25519 public keys in the view and
    /// our local X25519 private key is installed, derive the symmetric
    /// pairwise key `KDF(cluster_key, DH(local_priv, peer_pub))`. Otherwise
    /// fall back to the shared cluster key for rolling upgrade / legacy views.
    fn peer_key(&self, peer: NodeId) -> Option<Key> {
        let cluster_key = self.key()?;
        let v = self.view.as_ref()?;
        let local_pub = v.member(v.local).map(|m| m.pubkey).unwrap_or([0; 32]);
        let peer_pub = self
            .peers
            .get(&peer)
            .map(|p| p.member.pubkey)
            .unwrap_or([0; 32]);
        let has_local_priv = v.node_privkey.iter().any(|&b| b != 0);
        let has_local_pub = local_pub.iter().any(|&b| b != 0);
        let has_peer_pub = peer_pub.iter().any(|&b| b != 0);
        if has_local_priv && has_local_pub && has_peer_pub {
            auth::pairwise_key(&cluster_key, &v.node_privkey, &peer_pub)
        } else {
            Some(cluster_key)
        }
    }

    /// A fresh handshake nonce: unique per boot (boot id, connection,
    /// time, a counter), unpredictable without the key.
    fn nonce(&mut self, conn: ConnId) -> [u8; NONCE_LEN] {
        let k = self.key().unwrap_or_default();
        let x = self.next_xid;
        self.next_xid += 1;
        let d = auth::kdf(
            &k,
            &[
                b"tess-nonce-v1",
                &self.boot_id,
                &conn.to_le_bytes(),
                &self.now_ns.to_le_bytes(),
                &x.to_le_bytes(),
            ],
        );
        let mut n = [0u8; NONCE_LEN];
        for (x, y) in n.iter_mut().zip(d.iter()) {
            *x = *y;
        }
        n
    }

    fn build_raw(
        &mut self,
        conn: ConnId,
        h: RpcHeader,
        body: &[u8],
        bulk: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        match self.conns.get_mut(&conn).and_then(|c| c.session.as_mut()) {
            Some(s) => frame::build_sealed(h, body, bulk, s),
            None => frame::build(h, body, bulk),
        }
    }

    fn build_split_raw(
        &mut self,
        conn: ConnId,
        h: RpcHeader,
        body: &[u8],
        bulk: &[u8],
        bulk_len: u32,
        bulk_crc: Option<u32>,
    ) -> Result<frame::SplitFrame, WireError> {
        let s = self.conns.get_mut(&conn).and_then(|c| c.session.as_mut());
        frame::build_split_with_bulk(h, body, bulk, bulk_len, bulk_crc, s)
    }

    fn open_mac_digest(
        &mut self,
        conn: ConnId,
        covered: &[u8],
        bulk_digest: Option<&[u8; 32]>,
        mac: &[u8],
    ) -> bool {
        let Some(c) = self.conns.get_mut(&conn) else {
            return false;
        };
        let Some(s) = c.session.as_mut() else {
            return false;
        };
        let ok = s.open_digest(covered, bulk_digest, mac);
        if ok && !c.outgoing && !c.authed {
            c.authed = true;
            if let Some(n) = c.peer {
                self.bind_accepted(conn, n);
            }
        }
        ok
    }

    fn open_mac(&mut self, conn: ConnId, covered: &[u8], bulk: &[u8], mac: &[u8]) -> bool {
        let digest = if bulk.is_empty() {
            None
        } else {
            Some(auth::hash_bulk(bulk))
        };
        self.open_mac_digest(conn, covered, digest.as_ref(), mac)
    }

    /// Authenticate a received frame (§20.2). With a cluster key, every
    /// frame of a connection carries the MAC of its session, except the
    /// `Hello` exchange that sets the session up. The first sealed frame
    /// from a dialer proves it knows the key: only then is the connection
    /// bound to its peer.
    fn check_mac(&mut self, conn: ConnId, f: &frame::Frame<'_>) -> bool {
        if self.key().is_none() {
            return f.mac.is_none();
        }
        if self.conns.get(&conn).is_some_and(|c| c.session.is_none()) {
            // Only the handshake travels unsealed.
            return f.mac.is_none() && f.header.service == Svc::Ping && f.header.op == HELLO_OP;
        }
        f.mac
            .is_some_and(|m| self.open_mac(conn, f.covered, f.bulk, m))
    }

    /// Bind an accepted, authenticated connection to its peer.
    fn bind_accepted(&mut self, conn: ConnId, n: NodeId) {
        let (aux, peer_pool) = self
            .conns
            .get(&conn)
            .map_or((false, false), |c| (c.aux, c.peer_pool));
        let (boot_id, proto) = self
            .pending_hello
            .remove(&conn)
            .unwrap_or(([0; 16], PROTO_VERSION));
        // The view may have changed since its `Hello`.
        if !self.peer_boot_ok(n, &boot_id) {
            self.event(Event::Refused { conn, node: n });
            self.drop_conn(conn);
            return;
        }
        if aux {
            let added = self.peers.get_mut(&n).is_some_and(|p| {
                if p.state != PeerState::Up
                    || p.boot_id != boot_id
                    || 1 + p.aux_conns.len() >= MAX_CONNS_PER_PEER
                {
                    return false;
                }
                if !p.aux_conns.contains(&conn) {
                    p.aux_conns.push(conn);
                }
                true
            });
            if !added {
                self.drop_conn(conn);
            }
            return;
        }
        // A new primary connection from a peer replaces its previous pool.
        let old_conns: Vec<ConnId> = match self.peers.get_mut(&n) {
            Some(p) => {
                p.pool_ok = peer_pool;
                p.conn
                    .take()
                    .into_iter()
                    .chain(core::mem::take(&mut p.aux_conns))
                    .chain(core::mem::take(&mut p.aux_dialing))
                    .filter(|&c| c != conn)
                    .collect()
            }
            None => Vec::new(),
        };
        for old in old_conns {
            self.close(old);
            self.fail_conn_calls(old);
        }
        self.mark_up(n, conn, boot_id, proto);
    }

    fn send(&mut self, conn: ConnId, h: RpcHeader, body: &Body) {
        let s = self.conns.get_mut(&conn).and_then(|c| c.session.as_mut());
        match catalog::encode_frame_sealed(h, body, &[], s) {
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
        self.pending_hello.remove(&conn);
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        let Some(n) = c.peer else {
            return;
        };
        let now = self.now_ns;
        let retry = self.ping_ns();
        if self.peers.get(&n).is_some_and(|p| p.conn == Some(conn)) {
            // Multi-path failover (§13.1): if another lane is still Up, promote
            // it immediately to primary without marking the peer Down; only
            // RPCs in flight on the dead socket fail so they retry over the
            // surviving path.
            if let Some(promoted) = self.peers.get_mut(&n).and_then(|p| {
                if p.state == PeerState::Up && !p.aux_conns.is_empty() {
                    let next = p.aux_conns.remove(0);
                    p.conn = Some(next);
                    let n_eps = 1 + p.member.extra_tcp.len();
                    if n_eps > 1 {
                        p.addr_idx = (p.addr_idx + 1) % n_eps;
                    }
                    p.next_aux_ns = now + retry;
                    Some(next)
                } else {
                    None
                }
            }) {
                if let Some(pc) = self.conns.get_mut(&promoted) {
                    pc.aux = false;
                    pc.confirmed = true;
                }
                self.fail_conn_calls(conn);
                return;
            }
            self.mark_down(n);
            return;
        }
        let was_aux = self.peers.get_mut(&n).is_some_and(|p| {
            let had_up = p.aux_conns.contains(&conn);
            let had_dial = p.aux_dialing.contains(&conn);
            p.aux_conns.retain(|&x| x != conn);
            p.aux_dialing.retain(|&x| x != conn);
            if had_up || had_dial {
                p.next_aux_ns = now + retry;
            }
            had_up || had_dial
        });
        if was_aux {
            self.fail_conn_calls(conn);
        }
    }

    fn conn_peer(&self, conn: ConnId) -> Option<NodeId> {
        self.conns.get(&conn).and_then(|c| c.peer)
    }

    fn peer_has_conn(&self, n: NodeId, conn: ConnId) -> bool {
        self.peers
            .get(&n)
            .is_some_and(|p| p.conn == Some(conn) || p.aux_conns.contains(&conn))
    }

    fn conn_is_up(&self, conn: ConnId) -> bool {
        self.conn_peer(conn).and_then(|n| {
            self.peers.get(&n).map(|p| {
                p.state == PeerState::Up && (p.conn == Some(conn) || p.aux_conns.contains(&conn))
            })
        }) == Some(true)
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
