//! Cluster services on the node transport (§9.3, §9.7, §13.5): the token
//! server, requester-driven token acquires, NSD client calls and dispatch
//! of NSD requests to the embedder.
//!
//! [`Services`] owns the [`Node`]. The embedder drains [`Services::pop`]:
//! socket work and log events pass through as [`Out::Net`]; everything
//! that needs kernel objects (served disks, mounted file systems, waiting
//! callers) comes out as a typed [`Out`] carrying the caller's opaque
//! `cookie` or the request's `(from, xid)`, which the embedder answers
//! with the matching method. Token server requests are answered here.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use tess_format::crc::crc32c;
use tess_proto::catalog::{self, Body, EXT_FS_ID, Ext, Op};
use tess_proto::ctl::ServeNsds;
use tess_proto::frame::Kind;
use tess_proto::msg::{
    DirOp, DirOpReply, Empty, NsdFlush, NsdInfo, NsdInfoReply, NsdRead, NsdReadReply, NsdWrite,
    NsdWriteReply, Plock, PlockReply, PlockReq, TokRelinquish, plock,
};
use tess_proto::types::{DataLoc, Epochs, IoClass, Mode, NodeId, Range64, TessErr, TokenKey};

use crate::allocmgr::AllocMgr;
use crate::net::{
    Action, ConnId, DirectDecision, Event, Node, Request, RxBulkKind, RxBulkState, RxDirect,
};
use crate::plock::PlockTable;
use crate::tok::{Acquire, Step, TokServer};

/// NSD requests address 512-byte sectors.
pub const SECTOR: u64 = 512;

/// An NSD request for the embedder to execute on a served disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeOp {
    Read,
    Write,
    Flush,
    /// Report the device size.
    Info,
}

/// Bytes of a POSIX lock conflict in [`Out::NsdDone`]: holder node (0
/// for this node), kind, pid (u32 each, then 4 zero bytes), start and end (u64), little
/// endian; all zero for none.
pub const PLOCK_CONFLICT_LEN: usize = 32;

pub fn plock_conflict(c: Option<&(NodeId, Plock)>) -> Vec<u8> {
    let mut b = Vec::with_capacity(PLOCK_CONFLICT_LEN);
    let (n, l) = match c {
        Some((n, l)) => (*n, l.clone()),
        None => (
            0,
            Plock {
                ino: 0,
                owner: 0,
                pid: 0,
                start: 0,
                end: 0,
                kind: 0,
            },
        ),
    };
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&u32::from(l.kind).to_le_bytes());
    b.extend_from_slice(&l.pid.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&l.start.to_le_bytes());
    b.extend_from_slice(&l.end.to_le_bytes());
    b
}

/// Output for the embedder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Socket work or a log event ([`Action::Connect`], [`Action::Send`],
    /// [`Action::Close`], [`Action::Event`]).
    Net(Action),
    /// An NSD call finished: `data` for reads, `size` for `Info`.
    NsdDone {
        cookie: u64,
        status: TessErr,
        data: Vec<u8>,
        size: u64,
    },
    /// A token acquire finished.
    TokDone {
        cookie: u64,
        status: TessErr,
        mode: Mode,
        seq: u64,
        /// The bytes granted (range keys, §9.2); `FULL` for others.
        range: Range64,
    },
    /// A holder must give up `key` of file system `fs_id` down to
    /// `want_mode` (a range key: the bytes `range`); answer with
    /// [`Services::tok_revoke_reply`].
    Revoke {
        from: NodeId,
        xid: u64,
        fs_id: [u8; 16],
        key: TokenKey,
        want_mode: Mode,
        ticket: u64,
        range: Range64,
    },
    /// Node `node` failed while holding tokens of file system `fs_id`
    /// served here: replay its journal, then call [`Services::recovered`].
    /// `rebooted`: its new instance is up, so it cannot write any more and
    /// no lease wait is needed.
    Recover {
        fs_id: [u8; 16],
        node: NodeId,
        rebooted: bool,
    },
    /// A new token server asks which tokens this node holds in `fs_id`
    /// (§15.2); answer with [`Services::tok_report_reply`].
    Report {
        from: NodeId,
        xid: u64,
        fs_id: [u8; 16],
        /// Tokens already reported (the page to answer starts there).
        cursor: u64,
    },
    /// Node `from` ships a namespace operation in directory `op.dir` of
    /// file system `fs_id` to this node, the directory's metanode (§9.8);
    /// answer with [`Services::dir_reply`].
    DirServe {
        from: NodeId,
        xid: u64,
        fs_id: [u8; 16],
        op: Box<DirOp>,
    },
    /// Execute an NSD request on served disk `nsd` (index into the list
    /// of [`Services::set_nsds`]); answer with [`Services::serve_reply`].
    Serve {
        from: NodeId,
        xid: u64,
        op: ServeOp,
        nsd: usize,
        off: u64,
        len: u32,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    Nsd {
        cookie: u64,
        op: Op,
    },
    Acquire {
        cookie: u64,
        idx: usize,
        op: Op,
    },
    /// A POSIX lock request; finishes with [`Out::NsdDone`] carrying
    /// [`plock_conflict`] bytes.
    Plock {
        cookie: u64,
        set: bool,
    },
    /// Fire-and-forget (relinquish).
    Ignore,
    /// A `TokWithdraw` of `fs_id`: acknowledged once answered `Ok`.
    Withdraw {
        fs_id: [u8; 16],
    },
    /// A `TokReport` this node sent as the new token server of `fs_id`.
    Report {
        fs_id: [u8; 16],
        node: NodeId,
    },
}

/// Extras granted to a finished acquire: server, file system, grants.
type ExtrasDone = (NodeId, [u8; 16], Vec<(TokenKey, Mode, u64)>);

#[derive(Debug)]
struct AcqState {
    op: Acquire,
    fs_id: [u8; 16],
}

#[derive(Debug)]
pub struct Services {
    node: Node,
    ts: TokServer,
    /// POSIX lock tables of the file systems this node is the lock home
    /// (token server) of (§11.9).
    plocks: BTreeMap<[u8; 16], PlockTable>,
    calls: BTreeMap<u64, Pending>,
    acquires: BTreeMap<u64, AcqState>,
    /// Extras granted to finished acquires (see [`Services::take_extras`]),
    /// with the server and file system they came from.
    extras_done: BTreeMap<u64, ExtrasDone>,
    out: VecDeque<Out>,
    served: ServeNsds,
    /// Last boot id seen per peer.
    boots: BTreeMap<NodeId, [u8; 16]>,
    /// File systems this node is the token server of (§5).
    serving: alloc::collections::BTreeSet<[u8; 16]>,
    /// Reports in flight: `(fs, node)`.
    reporting: alloc::collections::BTreeSet<([u8; 16], NodeId)>,
    /// Pages of a report received so far: the cursor of the next one.
    report_cursor: BTreeMap<([u8; 16], NodeId), u64>,
    /// Revokes in flight (§9.3): xid → (holder, sent at, last heard of:
    /// sent, or its last `TokRevokeBusy`). One whose holder is silent for
    /// [`REVOKE_EXPEL_NS`], or that is not answered within
    /// [`REVOKE_BUSY_MAX_NS`], fails its acquire and reports the holder
    /// unresponsive.
    revokes: BTreeMap<u64, (NodeId, u64, u64)>,
    /// Holders that did not answer a revoke within the deadline, and when
    /// (`TokTimeoutReport`): `tesserad` has the cluster expel them.
    unresponsive: BTreeMap<NodeId, u64>,
    /// Time of the last tick.
    now_ns: u64,
    /// File systems whose withdraw the token server acknowledged.
    withdrawn: alloc::collections::BTreeSet<[u8; 16]>,
    /// Allocation records of the file systems served here (§10.7).
    allocs: BTreeMap<[u8; 16], AllocMgr>,
    /// Debugging aid: token server decisions on the keys of this inode
    /// (0: none) are traced ([`Services::take_trace`]).
    pub trace_ino: u64,
    trace: VecDeque<String>,
}

/// A revoke whose holder is silent this long (neither answers nor says it
/// is busy with it) reports the holder unresponsive.
pub const REVOKE_EXPEL_NS: u64 = 45_000_000_000;

/// A revoke not answered this long reports its holder unresponsive even
/// if it says it is busy: a holder that cannot commit and checkpoint in
/// that time is no use to the cluster. Below the kernel's call timeout
/// for an acquire (170 s), which would cancel the revoke and start over.
pub const REVOKE_BUSY_MAX_NS: u64 = 150_000_000_000;

/// How long a holder that missed a revoke deadline stays reported.
const UNRESPONSIVE_KEEP_NS: u64 = 60_000_000_000;

/// The token server role of one file system (from `MOUNT_PREPARE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsRole {
    pub fs_id: [u8; 16],
    pub token_server: NodeId,
    /// Owner of each log slot.
    pub slot_nodes: Vec<NodeId>,
}

fn encode(body: &Body, fs_id: Option<&[u8; 16]>) -> Result<Vec<u8>, TessErr> {
    let mut b = body.encode().map_err(|_| TessErr::Proto)?;
    if let Some(f) = fs_id {
        catalog::push_ext(&mut b, EXT_FS_ID, f).map_err(|_| TessErr::Proto)?;
    }
    Ok(b)
}

impl Services {
    pub fn new(node: Node) -> Self {
        Self {
            node,
            ts: TokServer::new(),
            plocks: BTreeMap::new(),
            calls: BTreeMap::new(),
            acquires: BTreeMap::new(),
            extras_done: BTreeMap::new(),
            out: VecDeque::new(),
            served: ServeNsds { nsds: Vec::new() },
            boots: BTreeMap::new(),
            serving: alloc::collections::BTreeSet::new(),
            reporting: alloc::collections::BTreeSet::new(),
            report_cursor: BTreeMap::new(),
            revokes: BTreeMap::new(),
            unresponsive: BTreeMap::new(),
            now_ns: 0,
            withdrawn: alloc::collections::BTreeSet::new(),
            allocs: BTreeMap::new(),
            trace_ino: 0,
            trace: VecDeque::new(),
        }
    }

    /// A traced line ([`Services::trace_ino`]), oldest first.
    pub fn take_trace(&mut self) -> Option<String> {
        self.trace.pop_front()
    }

    /// The keys of the traced inode, its record's too (two records a
    /// unit, the default geometry: the server does not know the file
    /// system's).
    fn traced(&self, k: &TokenKey) -> bool {
        self.trace_ino != 0
            && match *k {
                TokenKey::InodeObj { ino } | TokenKey::Inode { ino } | TokenKey::Range { ino } => {
                    ino == self.trace_ino
                }
                TokenKey::InodeRec { unit } => unit == self.trace_ino / 2,
                _ => false,
            }
    }

    /// Holders that did not answer a revoke within its deadline lately
    /// (`TokTimeoutReport`, §9.3): the cluster expels them.
    pub fn unresponsive(&self) -> Vec<NodeId> {
        let now = self.now_ns;
        self.unresponsive
            .iter()
            .filter(|(_, t)| now.saturating_sub(**t) < UNRESPONSIVE_KEEP_NS)
            .map(|(n, _)| *n)
            .collect()
    }

    /// Revokes past their deadline: the holder did not answer. The acquire
    /// fails (its caller retries) and the holder is reported.
    fn expire_revokes(&mut self) {
        // A holder may be slow and say so: its journal commit and
        // checkpoint wait on disks, a flush behind gigabytes of writes in
        // the disk's cache (release13) or retries for up to 30 s.
        let now = self.now_ns;
        let late: Vec<(u64, NodeId)> = self
            .revokes
            .iter()
            .filter(|(_, (_, sent, heard))| {
                now.saturating_sub(*heard) >= REVOKE_EXPEL_NS
                    || now.saturating_sub(*sent) >= REVOKE_BUSY_MAX_NS
            })
            .map(|(x, (n, _, _))| (*x, *n))
            .collect();
        for (xid, holder) in late {
            self.revokes.remove(&xid);
            self.node.cancel(xid);
            self.unresponsive.insert(holder, now);
            self.on_reply(xid, TessErr::Shutdown, &[], Vec::new());
        }
        self.unresponsive
            .retain(|_, t| now.saturating_sub(*t) < UNRESPONSIVE_KEEP_NS);
    }

    /// Install the token server roles after a view change (§15.2).
    /// `removed`: nodes (or incarnations) that left the view in this
    /// change. A file system this node starts serving gets a table rebuilt
    /// from every member's report; nodes whose tokens nobody can report
    /// (failed, or owners of a log slot that are not members) are
    /// recovered before anything is granted.
    pub fn update_roles(&mut self, roles: &[FsRole], removed: &[NodeId]) {
        let Some(local) = self.node.local() else {
            return;
        };
        let members: Vec<NodeId> = self.node.members().into_iter().map(|(n, _)| n).collect();
        for r in roles {
            let mine = r.token_server == local;
            if mine && !self.serving.contains(&r.fs_id) {
                self.serving.insert(r.fs_id);
                self.ts.begin_rebuild(r.fs_id, members.iter().copied());
                self.plocks.insert(r.fs_id, PlockTable::new());
                self.allocs.insert(r.fs_id, AllocMgr::new());
                let mut blind = alloc::collections::BTreeSet::new();
                for n in removed {
                    blind.insert(*n);
                }
                blind.extend(
                    r.slot_nodes
                        .iter()
                        .filter(|n| **n != 0 && !members.contains(n)),
                );
                for n in blind {
                    if self.ts.rebuild_lost(&r.fs_id, n) {
                        self.out.push_back(Out::Recover {
                            fs_id: r.fs_id,
                            node: n,
                            rebooted: members.contains(&n),
                        });
                    }
                }
                self.send_reports();
            } else if !mine && self.serving.remove(&r.fs_id) {
                self.ts.forget_fs(&r.fs_id);
                self.plocks.remove(&r.fs_id);
                self.allocs.remove(&r.fs_id);
            }
        }
        let known = |f: &[u8; 16]| roles.iter().any(|r| r.fs_id == *f);
        let gone: Vec<[u8; 16]> = self.serving.iter().filter(|f| !known(f)).copied().collect();
        for f in gone {
            self.serving.remove(&f);
            self.ts.forget_fs(&f);
            self.plocks.remove(&f);
            self.allocs.remove(&f);
        }
    }

    /// Whether this node serves the tokens of `fs_id`.
    pub fn is_token_server(&self, fs_id: &[u8; 16]) -> bool {
        self.serving.contains(fs_id)
    }

    /// Ask members that still owe a report (again).
    fn send_reports(&mut self) {
        for (fs, nodes) in self.ts.reports_pending() {
            for n in nodes {
                if self.reporting.contains(&(fs, n)) {
                    continue;
                }
                // A report comes in pages (a node can hold more tokens than
                // one message carries): the next one from where the last
                // ended.
                let cursor = self.report_cursor.get(&(fs, n)).copied().unwrap_or(0);
                let body = Body::TokReport(tess_proto::msg::TokReport {
                    partition: 0,
                    cursor,
                });
                if self
                    .call(
                        n,
                        &body,
                        Some(&fs),
                        &[],
                        Pending::Report { fs_id: fs, node: n },
                    )
                    .is_ok()
                {
                    self.reporting.insert((fs, n));
                }
            }
        }
    }

    /// Periodic work: transport tick, outstanding reports.
    pub fn tick(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
        self.node.tick(now_ns);
        self.send_reports();
        self.expire_revokes();
    }

    /// Answer a `TokReport` with the tokens this node holds.
    pub fn tok_report_reply(
        &mut self,
        from: NodeId,
        xid: u64,
        tokens: Vec<tess_proto::msg::HeldToken>,
        next_cursor: Option<u64>,
        plocks: Vec<Plock>,
    ) {
        let body = Body::TokReportReply(tess_proto::msg::TokReportReply {
            tokens,
            next_cursor,
            plocks,
        });
        self.reply(from, xid, &body, &[]);
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    /// The node's status with its token server state.
    pub fn status(&self) -> tess_proto::ctl::NodeStatus {
        let mut st = self.node.status();
        st.ts = self
            .ts
            .status()
            .into_iter()
            .filter(|t| self.serving.contains(&t.fs_id))
            .collect();
        st
    }

    pub fn node_mut(&mut self) -> &mut Node {
        &mut self.node
    }

    /// Receive bytes on `conn`, pausing at the start of any direct-bulk
    /// `NsdReadReply` or `NsdWrite` payload so the embedder reads `bulk`
    /// straight from the socket into its destination buffer (§13.2).
    pub fn recv_step(
        &mut self,
        conn: ConnId,
        data: &[u8],
        now_ns: u64,
    ) -> (usize, Option<RxDirect>) {
        let epoch = self.node.epoch();
        let calls = &self.calls;
        self.node.recv_step(conn, data, now_ns, |peer, hdr, body| {
            let tail_len = tess_proto::frame::trailer_len(hdr.flags) as u32;
            match (hdr.kind, hdr.service, hdr.op) {
                // Client receiving `NsdReadReply` (Nsd/1, Ok).
                (Kind::Reply, tess_proto::frame::Svc::Nsd, 1) if hdr.status == TessErr::Ok => {
                    let (decoded, rest) =
                        match Body::decode_for(Op::NsdRead, Kind::Reply, TessErr::Ok, body) {
                            Ok(x) => x,
                            Err(e) => return DirectDecision::ProtoError(e),
                        };
                    if let Err(e) = catalog::parse_exts(rest) {
                        return DirectDecision::ProtoError(e);
                    }
                    let Body::NsdReadReply(m) = decoded else {
                        return DirectDecision::ProtoError(tess_proto::wire::WireError::UnknownOp);
                    };
                    if m.len != hdr.bulk_len {
                        return DirectDecision::ProtoError(tess_proto::wire::WireError::Invalid);
                    }
                    let cookie = match calls.get(&hdr.xid) {
                        Some(Pending::Nsd {
                            cookie,
                            op: Op::NsdRead,
                        }) => *cookie,
                        _ => 0,
                    };
                    DirectDecision::Direct(
                        RxDirect {
                            kind: RxBulkKind::Call { cookie },
                            bulk_len: hdr.bulk_len,
                            tail_len,
                        },
                        RxBulkState::ReadReply {
                            xid: hdr.xid,
                            peer,
                            expected_crc: m.crc32c,
                        },
                    )
                }
                // Server receiving `NsdWrite` (Nsd/2) in the current or newer epoch.
                (Kind::Request, tess_proto::frame::Svc::Nsd, 2) if hdr.mem_epoch >= epoch => {
                    let parsed = Body::decode_for(Op::NsdWrite, Kind::Request, TessErr::Ok, body)
                        .and_then(|(b, rest)| {
                            catalog::parse_exts(rest)?;
                            Ok(b)
                        });
                    match parsed {
                        Ok(Body::NsdWrite(m)) => {
                            let valid_proto = u64::from(m.nsect) * SECTOR
                                == u64::from(hdr.bulk_len)
                                && m.data == DataLoc::Tcp;
                            let kind = if valid_proto {
                                RxBulkKind::Serve
                            } else {
                                RxBulkKind::Call { cookie: 0 }
                            };
                            DirectDecision::Direct(
                                RxDirect {
                                    kind,
                                    bulk_len: hdr.bulk_len,
                                    tail_len,
                                },
                                RxBulkState::WriteReq {
                                    from: peer,
                                    xid: hdr.xid,
                                    nsd_id: m.nsd_id,
                                    sector: m.sector,
                                    nsect: m.nsect,
                                    expected_crc: m.data_crc,
                                    valid_proto,
                                },
                            )
                        }
                        _ => DirectDecision::Direct(
                            RxDirect {
                                kind: RxBulkKind::Call { cookie: 0 },
                                bulk_len: hdr.bulk_len,
                                tail_len,
                            },
                            RxBulkState::WriteReq {
                                from: peer,
                                xid: hdr.xid,
                                nsd_id: [0; 16],
                                sector: 0,
                                nsect: 0,
                                expected_crc: 0,
                                valid_proto: false,
                            },
                        ),
                    }
                }
                _ => DirectDecision::NotDirect,
            }
        })
    }

    /// Complete a direct bulk receive started by [`Services::recv_step`].
    pub fn finish_bulk(&mut self, conn: ConnId, crc: u32, has_buf: bool, tail: &[u8], now_ns: u64) {
        let Some((hdr, state)) = self.node.finish_bulk(conn, crc, has_buf, tail, now_ns) else {
            return;
        };
        match state {
            RxBulkState::ReadReply {
                xid,
                peer,
                expected_crc,
            } => {
                if !self.node.complete_call(xid, peer) {
                    self.calls.remove(&xid);
                    return;
                }
                let Some(Pending::Nsd { cookie, .. }) = self.calls.remove(&xid) else {
                    return;
                };
                let status = if has_buf && crc == expected_crc {
                    TessErr::Ok
                } else {
                    TessErr::Corrupt
                };
                self.out.push_back(Out::NsdDone {
                    cookie,
                    status,
                    data: Vec::new(),
                    size: u64::from(hdr.bulk_len),
                });
            }
            RxBulkState::WriteReq {
                from,
                xid,
                nsd_id,
                sector,
                nsect,
                expected_crc,
                valid_proto,
            } => {
                let (svc, code) = Op::NsdWrite.code();
                if hdr.mem_epoch < self.node.epoch() {
                    self.node
                        .reply(from, xid, svc, code, TessErr::StaleEpoch, &[], &[]);
                } else if !valid_proto {
                    self.node
                        .reply(from, xid, svc, code, TessErr::Proto, &[], &[]);
                } else if !has_buf {
                    self.node
                        .reply(from, xid, svc, code, TessErr::NoMem, &[], &[]);
                } else if crc != expected_crc {
                    self.node
                        .reply(from, xid, svc, code, TessErr::Corrupt, &[], &[]);
                } else {
                    let req = Request {
                        from,
                        xid,
                        service: svc,
                        op: code,
                        body: Vec::new(),
                        bulk: Vec::new(),
                    };
                    self.serve(&req, ServeOp::Write, nsd_id, sector, nsect, Vec::new());
                }
            }
        }
    }

    /// Install a membership view (§14.3). Nodes that left it failed (or
    /// were removed): their tokens go into recovery.
    pub fn set_membership(
        &mut self,
        m: tess_proto::ctl::Membership,
        now_ns: u64,
    ) -> Result<(), TessErr> {
        let before = self.node.members();
        let me = self.node.local();
        self.node.set_membership(m, now_ns)?;
        let after = self.node.members();
        // This node was expelled and is back as a new incarnation: the
        // cluster moved its roles and recovered its journals meanwhile.
        // What it served is stale (a second replay of its own journal,
        // read from its own out-of-date copy, overwrote newer blocks in
        // chaos); the new token server's view decides.
        let reborn = me.is_some_and(|l| {
            before
                .iter()
                .any(|(n, inc)| *n == l && after.iter().all(|(a, i)| *a != l || *i != *inc))
        });
        if reborn {
            let served: Vec<[u8; 16]> = self.serving.iter().copied().collect();
            for fs in served {
                self.ts.forget_fs(&fs);
                self.plocks.remove(&fs);
            }
            self.allocs.clear();
            self.serving.clear();
            self.reporting.clear();
            self.out.retain(|o| !matches!(o, Out::Recover { .. }));
            return Ok(());
        }
        for (n, inc) in before {
            // Never this node itself: another node recovers it.
            if Some(n) == me {
                continue;
            }
            // Gone, or back as a new incarnation: the old one failed.
            if after.iter().all(|(a, i)| *a != n || *i != inc) {
                // Its missed revoke deadline is answered: it was declared
                // failed (a rejoined incarnation is not reported again).
                self.unresponsive.remove(&n);
                self.fail_node(n, false);
                // A table being rebuilt waits for its report no longer:
                // its tokens wait for the recovery of its journal.
                let fss: Vec<[u8; 16]> = self.serving.iter().copied().collect();
                for fs in fss {
                    let pending = self.ts.rebuild(&fs).is_some_and(|r| r.pending.contains(&n));
                    if pending && self.ts.rebuild_lost(&fs, n) {
                        self.reporting.remove(&(fs, n));
                        self.out.push_back(Out::Recover {
                            fs_id: fs,
                            node: n,
                            rebooted: after.iter().any(|(a, _)| *a == n),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// The allocation counts of the regions `node` holds in `XW` in `fs`
    /// (all served file systems if `None`) are lost with it: its journal
    /// replays its last changes, nobody reports them (§10.7).
    fn forget_alloc_of(&mut self, node: NodeId, fs: Option<[u8; 16]>) {
        let fss: Vec<[u8; 16]> = match fs {
            Some(f) => alloc::vec![f],
            None => self.allocs.keys().copied().collect(),
        };
        for f in fss {
            let keys: Vec<TokenKey> = self
                .ts
                .held_by(&f, node)
                .into_iter()
                .filter(|(k, m)| {
                    *m == Mode::Xw
                        && matches!(k, TokenKey::AllocRegion { .. } | TokenKey::InoRegion { .. })
                })
                .map(|(k, _)| k)
                .collect();
            if let Some(m) = self.allocs.get_mut(&f) {
                m.forget(&keys);
            }
        }
    }

    fn fail_node(&mut self, node: NodeId, rebooted: bool) {
        self.forget_alloc_of(node, None);
        for fs_id in self.ts.begin_recovery(node) {
            self.out.push_back(Out::Recover {
                fs_id,
                node,
                rebooted,
            });
        }
    }

    /// The journal of `node` in `fs_id` was replayed (§15.1 step 6).
    pub fn recovered(&mut self, fs_id: [u8; 16], node: NodeId) {
        self.ts.recovered(fs_id, node);
        // A failed node's POSIX locks go with it (§15).
        if let Some(t) = self.plocks.get_mut(&fs_id) {
            t.drop_node(node);
        }
    }

    /// POSIX locks of `fs_id` at this lock home (tests, status).
    pub fn plock_table(&self, fs_id: &[u8; 16]) -> Option<&PlockTable> {
        self.plocks.get(fs_id)
    }

    /// Set, clear or test a POSIX lock at the lock home `server` of
    /// `fs_id` (§11.9). Finishes with [`Out::NsdDone`] for `cookie`:
    /// status `Busy` when a set conflicts, `data` the conflict
    /// ([`plock_conflict`]) and `size` 1 if there is one.
    pub fn plock(&mut self, cookie: u64, server: NodeId, fs_id: [u8; 16], req: PlockReq) {
        let set = req.op == plock::SET;
        let p = Pending::Plock { cookie, set };
        if let Err(e) = self.call(server, &Body::Plock(req), Some(&fs_id), &[], p) {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: e,
                data: plock_conflict(None),
                size: 0,
            });
        }
    }

    /// Ship namespace operation `op` of file system `fs_id` to `server`,
    /// the directory's metanode (§9.8). Finishes with [`Out::NsdDone`] for
    /// `cookie`, `data` the encoded [`DirOpReply`].
    pub fn dir_call(&mut self, cookie: u64, server: NodeId, fs_id: [u8; 16], op: DirOp) {
        let p = Pending::Nsd {
            cookie,
            op: Op::DirOp,
        };
        if let Err(e) = self.call(server, &Body::DirOp(Box::new(op)), Some(&fs_id), &[], p) {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: e,
                data: Vec::new(),
                size: 0,
            });
        }
    }

    /// Answer an [`Out::DirServe`].
    pub fn dir_reply(&mut self, to: NodeId, xid: u64, reply: DirOpReply) {
        self.reply(to, xid, &Body::DirOpReply(Box::new(reply)), &[]);
    }

    /// Answer an [`Out::DirServe`] with `bulk` after the reply (an `FMAP`'s
    /// block locations); the requester's [`Out::NsdDone`] data is the
    /// encoded reply followed by `bulk`.
    pub fn dir_reply_bulk(&mut self, to: NodeId, xid: u64, reply: DirOpReply, bulk: &[u8]) {
        self.reply(to, xid, &Body::DirOpReply(Box::new(reply)), bulk);
    }

    /// Fail an [`Out::DirServe`] with `err`.
    pub fn dir_reply_err(&mut self, to: NodeId, xid: u64, err: TessErr) {
        let (svc, code) = Op::DirOp.code();
        self.node.reply(to, xid, svc, code, err, &[], &[]);
    }

    /// Whether `node`'s tokens of `fs_id` are in recovery.
    pub fn is_recovering(&self, fs_id: &[u8; 16], node: NodeId) -> bool {
        self.ts.is_recovering(fs_id, node)
    }

    /// Replace the list of disks this node serves.
    pub fn set_nsds(&mut self, s: ServeNsds) {
        self.served = s;
    }

    pub fn served(&self) -> &ServeNsds {
        &self.served
    }

    /// Next output, in order.
    pub fn pop(&mut self) -> Option<Out> {
        loop {
            if let Some(o) = self.out.pop_front() {
                return Some(o);
            }
            match self.node.pop_action()? {
                Action::Request(r) => self.on_request(r),
                Action::Reply {
                    xid,
                    status,
                    body,
                    bulk,
                } => self.on_reply(xid, status, &body, bulk),
                Action::Event(Event::PeerUp {
                    node,
                    boot_id,
                    proto,
                }) => {
                    // A restarted peer lost every token it held: recover
                    // its journal before anyone else gets them.
                    if self
                        .boots
                        .insert(node, boot_id)
                        .is_some_and(|b| b != boot_id)
                    {
                        self.fail_node(node, true);
                    }
                    return Some(Out::Net(Action::Event(Event::PeerUp {
                        node,
                        boot_id,
                        proto,
                    })));
                }
                a => return Some(Out::Net(a)),
            }
        }
    }

    fn epochs(&self) -> Epochs {
        Epochs {
            mem: self.node.epoch(),
            role: 0,
        }
    }

    fn call(
        &mut self,
        dst: NodeId,
        body: &Body,
        fs_id: Option<&[u8; 16]>,
        bulk: &[u8],
        p: Pending,
    ) -> Result<u64, TessErr> {
        self.call_ext(dst, body, fs_id, &[], bulk, p)
    }

    /// [`Services::call`] of a `TokAcquire` naming the nodes its revoke
    /// replies come from (`EXT_REPLIERS`; none if empty).
    fn call_ext(
        &mut self,
        dst: NodeId,
        body: &Body,
        fs_id: Option<&[u8; 16]>,
        repliers: &[NodeId],
        bulk: &[u8],
        p: Pending,
    ) -> Result<u64, TessErr> {
        let (op, _) = body.op_kind().ok_or(TessErr::Proto)?;
        let (svc, code) = op.code();
        let mut b = encode(body, fs_id)?;
        if !repliers.is_empty() {
            catalog::push_ext(
                &mut b,
                catalog::EXT_REPLIERS,
                &catalog::repliers_value(repliers),
            )
            .map_err(|_| TessErr::Proto)?;
        }
        let xid = self.node.call(dst, svc, code, &b, bulk)?;
        self.calls.insert(xid, p);
        Ok(xid)
    }

    fn reply(&mut self, r_from: NodeId, xid: u64, body: &Body, bulk: &[u8]) {
        self.reply_ext(r_from, xid, body, &[], bulk);
    }

    fn reply_ext(
        &mut self,
        r_from: NodeId,
        xid: u64,
        body: &Body,
        exts: &[(u16, &[u8])],
        bulk: &[u8],
    ) {
        let Some((op, _)) = body.op_kind() else {
            return;
        };
        let (svc, code) = op.code();
        let encoded = body.encode().and_then(|mut b| {
            for &(ty, val) in exts {
                catalog::push_ext(&mut b, ty, val)?;
            }
            if b.len() > tess_proto::MAX_BODY {
                return Err(tess_proto::wire::WireError::TooLarge);
            }
            Ok(b)
        });
        match encoded {
            Ok(b) => self
                .node
                .reply(r_from, xid, svc, code, TessErr::Ok, &b, bulk),
            Err(_) => self
                .node
                .reply(r_from, xid, svc, code, TessErr::Proto, &[], &[]),
        }
    }

    fn reply_err(&mut self, r: &Request, err: TessErr) {
        self.node
            .reply(r.from, r.xid, r.service, r.op, err, &[], &[]);
    }

    // ---- incoming requests ----------------------------------------------

    fn on_request(&mut self, r: Request) {
        let decoded = Op::from_code(r.service, r.op).and_then(|op| {
            let (body, rest) = Body::decode_for(op, Kind::Request, TessErr::Ok, &r.body)?;
            let exts: Vec<Ext<'_>> = catalog::parse_exts(rest)?;
            Ok((
                body,
                catalog::ext_fs_id(&exts),
                catalog::ext_repliers(&exts),
            ))
        });
        let Ok((body, fs_id, repliers)) = decoded else {
            self.reply_err(&r, TessErr::Proto);
            return;
        };
        match (body, fs_id) {
            // Tokens of a file system served elsewhere (the role moved):
            // the requester re-reads the role and retries.
            (
                Body::TokAcquire(_)
                | Body::TokRelinquish(_)
                | Body::Plock(_)
                | Body::AllocReport(_)
                | Body::TokWithdraw(_),
                Some(fs),
            ) if !self.serving.contains(&fs) => {
                self.reply_err(&r, TessErr::StaleEpoch);
            }
            // The lock table is complete once every member reported.
            (Body::Plock(_), Some(fs)) if self.ts.rebuild(&fs).is_some() => {
                self.reply_err(&r, TessErr::Recovering);
            }
            (Body::Plock(q), Some(fs)) => {
                let t = self.plocks.entry(fs).or_default();
                let conflict = if q.op == plock::TEST {
                    t.test(r.from, &q.lock)
                } else {
                    t.set(r.from, &q.lock).err()
                };
                let body = Body::PlockReply(PlockReply {
                    conflict: conflict.into_iter().collect(),
                });
                self.reply(r.from, r.xid, &body, &[]);
            }
            (Body::TokReport(t), Some(fs)) => self.out.push_back(Out::Report {
                from: r.from,
                xid: r.xid,
                fs_id: fs,
                cursor: t.cursor,
            }),
            (Body::AllocReport(a), Some(fs)) => {
                let now = self.now_ns;
                let ts = &self.ts;
                let from = r.from;
                let sum = self.allocs.entry(fs).or_default().report(
                    from,
                    &a,
                    |k| {
                        ts.holders(&fs, k)
                            .iter()
                            .any(|(n, m)| *n == from && *m != Mode::Nl)
                    },
                    now,
                );
                let held = self.ts.other_xw_alloc_regions(&fs, from);
                if held.is_empty() {
                    self.reply(r.from, r.xid, &Body::AllocReportReply(sum), &[]);
                } else {
                    let ext = catalog::alloc_held_value(&held);
                    self.reply_ext(
                        r.from,
                        r.xid,
                        &Body::AllocReportReply(sum),
                        &[(catalog::EXT_ALLOC_HELD, &ext)],
                        &[],
                    );
                }
            }
            (Body::TokAcquire(a), Some(fs)) => {
                let g = self.ts.acquire_from(fs, r.from, &a, repliers.as_deref());
                if self.trace.len() < 4096 && a.keys.iter().any(|k| self.traced(&k.key)) {
                    let line = alloc::format!(
                        "srv acq from {} req {} keys {:?} replies {:?} by {:?} -> {:?} holders {:?}",
                        r.from,
                        a.req_id,
                        a.keys.iter().map(|k| (k.key, k.mode)).collect::<Vec<_>>(),
                        a.revoke_replies
                            .iter()
                            .map(|x| (x.key, x.ticket, x.seq, x.kept_mode))
                            .collect::<Vec<_>>(),
                        repliers,
                        g.results,
                        a.keys.first().map(|k| self.ts.holder_ranges(&fs, &k.key))
                    );
                    self.trace.push_back(line);
                }
                self.reply(r.from, r.xid, &Body::TokAcquireReply(g), &[]);
            }
            (Body::TokWithdraw(_), Some(fs)) => {
                // Not while the table is rebuilt: the node retries.
                if self.ts.rebuild(&fs).is_some() {
                    self.reply_err(&r, TessErr::Recovering);
                    return;
                }
                self.forget_alloc_of(r.from, Some(fs));
                if self.ts.withdraw(fs, r.from) {
                    self.out.push_back(Out::Recover {
                        fs_id: fs,
                        node: r.from,
                        rebooted: false,
                    });
                }
                self.reply(r.from, r.xid, &Body::TokWithdrawReply(Empty {}), &[]);
            }
            (Body::TokRelinquish(x), Some(fs)) => {
                self.ts.relinquish(fs, r.from, &x);
                self.reply(r.from, r.xid, &Body::TokRelinquishReply(Empty {}), &[]);
            }
            // The holder of a revoke sent from here is still at it: not
            // silent (only the holder it was sent to counts).
            (Body::TokRevokeBusy(b), _) => {
                let now = self.now_ns;
                if let Some((holder, _, heard)) = self.revokes.get_mut(&b.xid)
                    && *holder == r.from
                {
                    *heard = now;
                }
                self.reply(r.from, r.xid, &Body::TokRevokeBusyReply(Empty {}), &[]);
            }
            (Body::TokRevoke(v), Some(fs)) => self.out.push_back(Out::Revoke {
                from: r.from,
                xid: r.xid,
                fs_id: fs,
                key: v.key,
                want_mode: v.want_mode,
                ticket: v.ticket,
                range: v.range,
            }),
            (Body::DirOp(op), Some(fs_id)) => self.out.push_back(Out::DirServe {
                from: r.from,
                xid: r.xid,
                fs_id,
                op,
            }),
            (Body::NsdRead(m), _) => {
                self.serve(&r, ServeOp::Read, m.nsd_id, m.sector, m.nsect, Vec::new())
            }
            (Body::NsdWrite(m), _) => {
                let len = u64::from(m.nsect) * SECTOR;
                if r.bulk.len() as u64 != len || m.data != DataLoc::Tcp {
                    self.reply_err(&r, TessErr::Proto);
                } else if crc32c(&r.bulk) != m.data_crc {
                    self.reply_err(&r, TessErr::Corrupt);
                } else {
                    let mut r = r;
                    let data = core::mem::take(&mut r.bulk);
                    self.serve(&r, ServeOp::Write, m.nsd_id, m.sector, m.nsect, data);
                }
            }
            (Body::NsdFlush(m), _) => self.serve(&r, ServeOp::Flush, m.nsd_id, 0, 0, Vec::new()),
            (Body::NsdInfo(m), _) => self.serve(&r, ServeOp::Info, m.nsd_id, 0, 0, Vec::new()),
            _ => self.reply_err(&r, TessErr::Proto),
        }
    }

    fn serve(
        &mut self,
        r: &Request,
        op: ServeOp,
        nsd_id: [u8; 16],
        sector: u64,
        nsect: u32,
        data: Vec<u8>,
    ) {
        let Some(nsd) = self.served.nsds.iter().position(|d| d.nsd_id == nsd_id) else {
            self.reply_err(r, TessErr::NotServed);
            return;
        };
        let Some(off) = sector.checked_mul(SECTOR) else {
            self.reply_err(r, TessErr::Range);
            return;
        };
        let len = u64::from(nsect) * SECTOR;
        let Ok(len) = u32::try_from(len) else {
            self.reply_err(r, TessErr::Range);
            return;
        };
        self.out.push_back(Out::Serve {
            from: r.from,
            xid: r.xid,
            op,
            nsd,
            off,
            len,
            data,
        });
    }

    /// Answer an [`Out::Serve`]: `data` for reads, `size` for `Info`.
    pub fn serve_reply(
        &mut self,
        from: NodeId,
        xid: u64,
        op: ServeOp,
        status: TessErr,
        data: &[u8],
        size: u64,
    ) {
        self.serve_reply_crc(from, xid, op, status, data, size, None);
    }

    /// [`Services::serve_reply`] with the CRC32C of a read's `data`
    /// computed by the caller already.
    #[allow(clippy::too_many_arguments)]
    pub fn serve_reply_crc(
        &mut self,
        from: NodeId,
        xid: u64,
        op: ServeOp,
        status: TessErr,
        data: &[u8],
        size: u64,
        crc: Option<u32>,
    ) {
        if status != TessErr::Ok {
            let o = match op {
                ServeOp::Read => Op::NsdRead,
                ServeOp::Write => Op::NsdWrite,
                ServeOp::Flush => Op::NsdFlush,
                ServeOp::Info => Op::NsdInfo,
            };
            let (svc, code) = o.code();
            self.node.reply(from, xid, svc, code, status, &[], &[]);
            return;
        }
        let (body, bulk) = match op {
            ServeOp::Read => (
                Body::NsdReadReply(NsdReadReply {
                    len: data.len() as u32,
                    crc32c: crc.unwrap_or_else(|| crc32c(data)),
                }),
                data,
            ),
            ServeOp::Write => (
                Body::NsdWriteReply(NsdWriteReply {
                    nsect: (data.len() as u64 / SECTOR) as u32,
                }),
                &[][..],
            ),
            ServeOp::Flush => (Body::NsdFlushReply(Empty {}), &[][..]),
            ServeOp::Info => (
                Body::NsdInfoReply(NsdInfoReply {
                    size,
                    sector_size: SECTOR as u32,
                    wcache: true,
                    pi: false,
                    state: 0,
                }),
                &[][..],
            ),
        };
        self.reply(from, xid, &body, bulk);
    }

    /// Zero-copy scatter-gather reply to an [`Out::Serve`] read when `from`
    /// is a remote peer (`data` stays in the caller's pooled buffer); falls
    /// back to [`Services::serve_reply_crc`] for loopback, errors and
    /// non-read replies.
    #[allow(clippy::too_many_arguments)]
    pub fn serve_reply_split(
        &mut self,
        from: NodeId,
        xid: u64,
        op: ServeOp,
        status: TessErr,
        data: &[u8],
        size: u64,
        crc: u32,
    ) {
        if status != TessErr::Ok
            || op != ServeOp::Read
            || data.is_empty()
            || self.node.local() == Some(from)
        {
            let crc_opt = (op == ServeOp::Read).then_some(crc);
            self.serve_reply_crc(from, xid, op, status, data, size, crc_opt);
            return;
        }
        let Ok(len) = u32::try_from(data.len()) else {
            let (svc, code) = Op::NsdRead.code();
            self.node
                .reply(from, xid, svc, code, TessErr::Proto, &[], &[]);
            return;
        };
        let body = Body::NsdReadReply(NsdReadReply { len, crc32c: crc });
        let (svc, code) = Op::NsdRead.code();
        match body.encode() {
            Ok(b) => self
                .node
                .reply_split(from, xid, svc, code, &b, len, Some(crc), 0),
            Err(_) => self
                .node
                .reply(from, xid, svc, code, TessErr::Proto, &[], &[]),
        }
    }

    /// Answer an [`Out::Revoke`] with an encoded `TokRevokeReply`.
    pub fn tok_revoke_reply(&mut self, from: NodeId, xid: u64, reply: &[u8]) {
        let (svc, code) = Op::TokRevoke.code();
        self.node
            .reply(from, xid, svc, code, TessErr::Ok, reply, &[]);
    }

    // ---- outgoing calls ---------------------------------------------------

    fn nsd_call(&mut self, cookie: u64, server: NodeId, body: Body, bulk: &[u8]) {
        let op = body.op_kind().map_or(Op::NsdRead, |(o, _)| o);
        if let Err(e) = self.call(server, &body, None, bulk, Pending::Nsd { cookie, op }) {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: e,
                data: Vec::new(),
                size: 0,
            });
        }
    }

    /// Read `len` bytes at byte `off` (both sector-aligned) of an NSD.
    pub fn nsd_read(&mut self, cookie: u64, server: NodeId, nsd_id: [u8; 16], off: u64, len: u32) {
        let body = Body::NsdRead(NsdRead {
            nsd_id,
            sector: off / SECTOR,
            nsect: (u64::from(len) / SECTOR) as u32,
            class: IoClass::Meta,
            data: DataLoc::Tcp,
        });
        self.nsd_call(cookie, server, body, &[]);
    }

    /// Write `data` at byte `off` (both sector-aligned).
    pub fn nsd_write(
        &mut self,
        cookie: u64,
        server: NodeId,
        nsd_id: [u8; 16],
        off: u64,
        data: &[u8],
    ) {
        let body = Body::NsdWrite(NsdWrite {
            nsd_id,
            sector: off / SECTOR,
            nsect: (data.len() as u64 / SECTOR) as u32,
            flags: 0,
            class: IoClass::Meta,
            data: DataLoc::Tcp,
            data_crc: crc32c(data),
        });
        self.nsd_call(cookie, server, body, data);
    }

    /// Zero-copy scatter-gather variant of [`Services::nsd_write`] with
    /// `data_crc` already computed outside the module lock; `data` stays in
    /// the caller's buffer (`bulk_cookie = cookie`) when `server` is remote.
    #[allow(clippy::too_many_arguments)]
    pub fn nsd_write_split(
        &mut self,
        cookie: u64,
        server: NodeId,
        nsd_id: [u8; 16],
        off: u64,
        data: &[u8],
        data_crc: u32,
    ) {
        let body = Body::NsdWrite(NsdWrite {
            nsd_id,
            sector: off / SECTOR,
            nsect: (data.len() as u64 / SECTOR) as u32,
            flags: 0,
            class: IoClass::Meta,
            data: DataLoc::Tcp,
            data_crc,
        });
        if data.is_empty() || self.node.local() == Some(server) {
            self.nsd_call(cookie, server, body, data);
            return;
        }
        let Ok(bulk_len) = u32::try_from(data.len()) else {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: TessErr::Proto,
                data: Vec::new(),
                size: 0,
            });
            return;
        };
        let (svc, code) = Op::NsdWrite.code();
        let res = encode(&body, None).and_then(|b| {
            self.node
                .call_split(server, svc, code, &b, bulk_len, Some(data_crc), cookie)
        });
        match res {
            Ok(xid) => {
                self.calls.insert(
                    xid,
                    Pending::Nsd {
                        cookie,
                        op: Op::NsdWrite,
                    },
                );
            }
            Err(e) => self.out.push_back(Out::NsdDone {
                cookie,
                status: e,
                data: Vec::new(),
                size: 0,
            }),
        }
    }

    /// Send `r` to the allocation manager of `fs_id` (its token server,
    /// §10.7). With a `cookie`, finishes with [`Out::NsdDone`] whose `data`
    /// is the encoded [`tess_proto::msg::AllocSummary`]; without, nobody
    /// waits for the answer.
    pub fn alloc_report(
        &mut self,
        cookie: Option<u64>,
        server: NodeId,
        fs_id: [u8; 16],
        r: tess_proto::msg::AllocReport,
    ) {
        let p = match cookie {
            Some(cookie) => Pending::Nsd {
                cookie,
                op: Op::AllocReport,
            },
            None => Pending::Ignore,
        };
        let res = self.call(server, &Body::AllocReport(r), Some(&fs_id), &[], p);
        if let (Err(e), Some(cookie)) = (res, cookie) {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: e,
                data: Vec::new(),
                size: 0,
            });
        }
    }

    pub fn nsd_flush(&mut self, cookie: u64, server: NodeId, nsd_id: [u8; 16]) {
        self.nsd_call(cookie, server, Body::NsdFlush(NsdFlush { nsd_id }), &[]);
    }

    pub fn nsd_info(&mut self, cookie: u64, server: NodeId, nsd_id: [u8; 16]) {
        self.nsd_call(cookie, server, Body::NsdInfo(NsdInfo { nsd_id }), &[]);
    }

    /// Acquire `key` in `mode` for file system `fs_id` from token server
    /// `server` (§9.3). Finishes with [`Out::TokDone`].
    /// Tokens `node` holds in `fs` according to this node's token server
    /// table (tests, diagnostics).
    pub fn ts_held_by(&self, fs: &[u8; 16], node: NodeId) -> Vec<(TokenKey, Mode)> {
        self.ts.held_by(fs, node)
    }

    pub fn tok_acquire(
        &mut self,
        cookie: u64,
        server: NodeId,
        fs_id: [u8; 16],
        key: TokenKey,
        mode: Mode,
    ) {
        self.tok_acquire_with(cookie, server, fs_id, key, mode, Vec::new());
    }

    /// [`Services::tok_acquire`] asking for `extras` too where nobody
    /// holds them in a conflicting mode; those granted are kept for
    /// [`Services::take_extras`] when [`Out::TokDone`] comes.
    pub fn tok_acquire_with(
        &mut self,
        cookie: u64,
        server: NodeId,
        fs_id: [u8; 16],
        key: TokenKey,
        mode: Mode,
        extras: Vec<(TokenKey, Mode)>,
    ) {
        self.tok_acquire_range(
            cookie,
            server,
            fs_id,
            key,
            mode,
            (Range64::FULL, Range64::FULL),
            extras,
        );
    }

    /// [`Services::tok_acquire_with`] of the bytes `(required, desired)`
    /// of a range key (§9.2).
    #[allow(clippy::too_many_arguments)]
    pub fn tok_acquire_range(
        &mut self,
        cookie: u64,
        server: NodeId,
        fs_id: [u8; 16],
        key: TokenKey,
        mode: Mode,
        (required, desired): (Range64, Range64),
        extras: Vec<(TokenKey, Mode)>,
    ) {
        let local = self.node.local().unwrap_or(0);
        let mut op = Acquire::new(key, mode, server, local, self.epochs(), cookie)
            .with_range(required, desired)
            .with_extras(extras);
        let step = op.start();
        self.acquires.insert(cookie, AcqState { op, fs_id });
        self.run(cookie, step);
    }

    /// [`Services::tok_acquire`] of a key for an operation that ships to
    /// the key's single conflicting holder instead of revoking it (a
    /// directory's for a namespace operation, §9.8; a file's range for a
    /// `stat`, §9.2): finishes with status `NotMetanode` and that holder
    /// in `seq`.
    pub fn tok_acquire_ship(
        &mut self,
        cookie: u64,
        server: NodeId,
        fs_id: [u8; 16],
        key: TokenKey,
        mode: Mode,
    ) {
        let local = self.node.local().unwrap_or(0);
        let mut op = Acquire::new(key, mode, server, local, self.epochs(), cookie).with_ship();
        let step = op.start();
        self.acquires.insert(cookie, AcqState { op, fs_id });
        self.run(cookie, step);
    }

    fn run(&mut self, cookie: u64, step: Step) {
        let mut step = step;
        loop {
            match step {
                Step::Granted { mode, seq, range } => {
                    self.finish_acquire(cookie);
                    self.out.push_back(Out::TokDone {
                        cookie,
                        status: TessErr::Ok,
                        mode,
                        seq,
                        range,
                    });
                    return;
                }
                // Ship the operation to the holder (§9.8): `NotMetanode`,
                // with the holder in `seq`.
                Step::Ship(holder) => {
                    self.finish_acquire(cookie);
                    self.out.push_back(Out::TokDone {
                        cookie,
                        status: TessErr::NotMetanode,
                        mode: Mode::Nl,
                        seq: u64::from(holder),
                        range: Range64::FULL,
                    });
                    return;
                }
                Step::Failed(e) => {
                    self.finish_acquire(cookie);
                    self.out.push_back(Out::TokDone {
                        cookie,
                        status: e,
                        mode: Mode::Nl,
                        seq: 0,
                        range: Range64::FULL,
                    });
                    return;
                }
                Step::Send(rpcs) => {
                    let Some(fs_id) = self.acquires.get(&cookie).map(|a| a.fs_id) else {
                        return;
                    };
                    let mut next = None;
                    for (idx, rpc) in rpcs.into_iter().enumerate() {
                        let op = rpc.body.op_kind().map_or(Op::TokAcquire, |(o, _)| o);
                        let p = Pending::Acquire { cookie, idx, op };
                        match self.call_ext(rpc.dst, &rpc.body, Some(&fs_id), &rpc.repliers, &[], p)
                        {
                            Ok(xid) => {
                                if op == Op::TokRevoke {
                                    let now = self.now_ns;
                                    self.revokes.insert(xid, (rpc.dst, now, now));
                                }
                            }
                            // A call that cannot be sent fails immediately.
                            Err(e) => {
                                if let Some(a) = self.acquires.get_mut(&cookie) {
                                    next = a.op.reply(idx, e, None).or(next);
                                }
                            }
                        }
                    }
                    match next {
                        Some(s) => step = s,
                        None => return,
                    }
                }
            }
        }
    }

    fn finish_acquire(&mut self, cookie: u64) {
        if let Some(a) = self.acquires.remove(&cookie)
            && !a.op.granted_extra.is_empty()
        {
            self.extras_done
                .insert(cookie, (a.op.server(), a.fs_id, a.op.granted_extra));
        }
    }

    /// The extras granted with the acquire of `cookie` (once its
    /// [`Out::TokDone`] is out): the caller installs them.
    pub fn take_extras(&mut self, cookie: u64) -> Vec<(TokenKey, Mode, u64)> {
        self.extras_done
            .remove(&cookie)
            .map(|e| e.2)
            .unwrap_or_default()
    }

    /// Tell `to`, which sent this node the revoke of call `xid`, that its
    /// mount is still working on it (§9.3). Fire and forget: the mount
    /// repeats it every 10 s until it answers.
    pub fn tok_revoke_busy(&mut self, to: NodeId, xid: u64) {
        let _ = self.call(
            to,
            &Body::TokRevokeBusy(tess_proto::msg::TokRevokeBusy { xid }),
            None,
            &[],
            Pending::Ignore,
        );
    }

    /// Refuse a revoke (`Recovering`): this node's mount of its file
    /// system withdrew and waits for its journal to be recovered, so it
    /// must not say it holds nothing (the server keeps its entries).
    pub fn tok_revoke_refuse(&mut self, from: NodeId, xid: u64) {
        let (svc, code) = Op::TokRevoke.code();
        self.node
            .reply(from, xid, svc, code, TessErr::Recovering, &[], &[]);
    }

    /// This node's mount of `fs_id` withdrew after an I/O error (§15.5):
    /// ask its token server to recover its journal and free its tokens.
    /// Fire and forget: the caller repeats it until unmount (idempotent).
    pub fn tok_withdraw(&mut self, server: NodeId, fs_id: [u8; 16]) {
        if self.withdrawn.contains(&fs_id) {
            return;
        }
        let _ = self.call(
            server,
            &Body::TokWithdraw(tess_proto::msg::TokWithdraw { reason: 0 }),
            Some(&fs_id),
            &[],
            Pending::Withdraw { fs_id },
        );
    }

    /// Whether the token server took this node's withdraw of `fs_id`
    /// (it recovers the journal; revokes may be answered from now on).
    pub fn withdraw_acked(&self, fs_id: &[u8; 16]) -> bool {
        self.withdrawn.contains(fs_id)
    }

    /// The withdrawn mount of `fs_id` is gone (unmounted).
    pub fn withdraw_forget(&mut self, fs_id: &[u8; 16]) {
        self.withdrawn.remove(fs_id);
    }

    /// Give up tokens of `fs_id` (encoded `TokRelinquish`), fire and forget.
    pub fn tok_relinquish(&mut self, server: NodeId, fs_id: [u8; 16], r: TokRelinquish) {
        // A message carries at most MAX_RELINQUISH keys: a node that held
        // more (a busy mount holds thousands) sends several. One message
        // too big for the wire used to be dropped whole, leaving every
        // key at the server, which then revoked them from the next mount
        // of this node forever (its replies name none of these grants).
        let mut keys = r.keys;
        while !keys.is_empty() {
            let rest = keys.split_off(keys.len().min(tess_proto::msg::MAX_RELINQUISH));
            // A server that is down holds no state worth releasing.
            let _ = self.call(
                server,
                &Body::TokRelinquish(TokRelinquish { keys }),
                Some(&fs_id),
                &[],
                Pending::Ignore,
            );
            keys = rest;
        }
    }

    /// Forget a call whose waiter gave up: no output will mention `cookie`.
    pub fn cancel(&mut self, cookie: u64) {
        self.acquires.remove(&cookie);
        // Extras nobody will install: the server counts them held.
        if let Some((server, fs_id, ex)) = self.extras_done.remove(&cookie) {
            let keys = ex
                .into_iter()
                .map(|(k, _, _)| (k, Mode::Nl, Range64::FULL))
                .collect();
            self.tok_relinquish(server, fs_id, TokRelinquish { keys });
        }
        let xids: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, p)| matches!(p, Pending::Nsd { cookie: c, .. } | Pending::Acquire { cookie: c, .. } if *c == cookie))
            .map(|(x, _)| *x)
            .collect();
        for x in xids {
            self.calls.remove(&x);
            self.revokes.remove(&x);
            self.node.cancel(x);
        }
        self.out
            .retain(|o| !matches!(o, Out::NsdDone { cookie: c, .. } | Out::TokDone { cookie: c, .. } if *c == cookie));
        self.calls
            .retain(|_, p| !matches!(p, Pending::Plock { cookie: c, .. } if *c == cookie));
    }

    fn on_reply(&mut self, xid: u64, status: TessErr, body: &[u8], bulk: Vec<u8>) {
        self.revokes.remove(&xid);
        let Some(p) = self.calls.remove(&xid) else {
            return;
        };
        match p {
            Pending::Ignore => {}
            Pending::Withdraw { fs_id } => {
                if status == TessErr::Ok {
                    self.withdrawn.insert(fs_id);
                }
            }
            Pending::Report { fs_id, node } => {
                self.reporting.remove(&(fs_id, node));
                if status == TessErr::Ok
                    && let Ok((Body::TokReportReply(m), _)) =
                        Body::decode_for(Op::TokReport, Kind::Reply, status, body)
                {
                    if self
                        .ts
                        .rebuild(&fs_id)
                        .is_some_and(|rb| rb.pending.contains(&node))
                    {
                        let t = self.plocks.entry(fs_id).or_default();
                        for l in &m.plocks {
                            t.apply(node, l);
                        }
                    }
                    match m.next_cursor {
                        // More pages: the next tick asks for the next one.
                        Some(c) => {
                            self.ts.report_part(fs_id, node, &m.tokens);
                            self.report_cursor.insert((fs_id, node), c);
                        }
                        None => {
                            self.ts.report(fs_id, node, &m.tokens);
                            self.report_cursor.remove(&(fs_id, node));
                        }
                    }
                } else {
                    // Otherwise the next tick asks again, from the start (a
                    // new snapshot; the pages installed so far stay, at
                    // worst tokens it has given up since).
                    self.report_cursor.remove(&(fs_id, node));
                }
            }
            Pending::Nsd { cookie, op } => {
                let mut done = Out::NsdDone {
                    cookie,
                    status,
                    data: Vec::new(),
                    size: 0,
                };
                if status == TessErr::Ok {
                    let parsed = Body::decode_for(op, Kind::Reply, status, body)
                        .and_then(|(b, rest)| catalog::parse_exts(rest).map(|_| b));
                    match parsed {
                        Ok(Body::NsdReadReply(m)) => {
                            if bulk.len() != m.len as usize || crc32c(&bulk) != m.crc32c {
                                done = Out::NsdDone {
                                    cookie,
                                    status: TessErr::Corrupt,
                                    data: Vec::new(),
                                    size: 0,
                                };
                            } else if let Out::NsdDone { data, .. } = &mut done {
                                *data = bulk;
                            }
                        }
                        Ok(Body::NsdInfoReply(m)) => {
                            if let Out::NsdDone { size, .. } = &mut done {
                                *size = m.size;
                            }
                        }
                        Ok(Body::NsdWriteReply(_) | Body::NsdFlushReply(_)) => {}
                        Ok(Body::DirOpReply(m)) => {
                            if let Out::NsdDone { data, status, .. } = &mut done {
                                match tess_proto::wire::Wire::to_vec(&m) {
                                    Ok(mut v) => {
                                        v.extend_from_slice(&bulk);
                                        *data = v
                                    }
                                    Err(_) => *status = TessErr::Proto,
                                }
                            }
                        }
                        Ok(Body::AllocReportReply(_)) => {
                            if let Out::NsdDone { data, .. } = &mut done {
                                *data = body.to_vec();
                            }
                        }
                        _ => {
                            if let Out::NsdDone { status, .. } = &mut done {
                                *status = TessErr::Proto;
                            }
                        }
                    }
                }
                self.out.push_back(done);
            }
            Pending::Plock { cookie, set } => {
                let reply = (status == TessErr::Ok)
                    .then(|| Body::decode_for(Op::Plock, Kind::Reply, status, body).ok())
                    .flatten();
                let (status, conflict) = match reply {
                    Some((Body::PlockReply(m), _)) => {
                        // A holder on this node is reported as node 0.
                        let local = self.node.local().unwrap_or(0);
                        let c = m
                            .conflict
                            .into_iter()
                            .next()
                            .map(|(n, l)| (if n == local { 0 } else { n }, l));
                        let st = if set && c.is_some() {
                            TessErr::Busy
                        } else {
                            TessErr::Ok
                        };
                        (st, c)
                    }
                    _ if status == TessErr::Ok => (TessErr::Proto, None),
                    _ => (status, None),
                };
                self.out.push_back(Out::NsdDone {
                    cookie,
                    status,
                    size: u64::from(conflict.is_some()),
                    data: plock_conflict(conflict.as_ref()),
                });
            }
            Pending::Acquire { cookie, idx, op } => {
                let b = if status == TessErr::Ok {
                    Body::decode_for(op, Kind::Reply, status, body)
                        .ok()
                        .map(|(b, _)| b)
                } else {
                    None
                };
                let status = if status == TessErr::Ok && b.is_none() {
                    TessErr::Proto
                } else {
                    status
                };
                let next = self
                    .acquires
                    .get_mut(&cookie)
                    .and_then(|a| a.op.reply(idx, status, b));
                if let Some(s) = next {
                    self.run(cookie, s);
                }
            }
        }
    }
}
