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
use tess_proto::catalog::{self, Body, EXT_FS_ID, Ext, Op, RecoveryExt};
use tess_proto::ctl::ServeNsds;
use tess_proto::frame::Kind;
use tess_proto::msg::{
    DirOp, DirOpBatch, DirOpBatchReply, DirOpReply, Empty, NsdDiscard, NsdFlush, NsdInfo,
    NsdInfoReply, NsdRead, NsdReadReply, NsdSettle, NsdWrite, NsdWriteReply, Plock, PlockReply,
    PlockReq, TokFreezeReply, TokFreezeWithdraw, TokRecovered, TokRelinquish, plock,
};
use tess_proto::types::{
    DataLoc, Epochs, IoClass, Mode, NodeId, PartMask, Range64, TessErr, TokenKey,
};

use crate::allocmgr::AllocMgr;
use crate::net::{
    Action, ConnId, ConnRxCipher, ConnTxCipher, DirectDecision, Event, Node, Request, RxBulkKind,
    RxBulkState, RxDirect,
};
use crate::tok::{
    Acquire, FSM_SHARD, Step, TokServer, TokShard, mask_has_shard, relinquish_of, shard_of_key,
};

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
    /// Wait until the sender's write whose xid is [`Out::Serve`]'s `off` has
    /// ended, and refuse it if it comes later (§13.5).
    Settle,
    /// Discard (UNMAP/TRIM) `len` bytes starting at `off` (§13.5, §18.2).
    Discard,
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
    /// `rebooted`: its new instance is up, so it writes nothing more itself.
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
        req_node: u32,
        req_inc: u32,
        req_seq: u64,
        req_retry: u8,
    },
    /// Node `from` ships a batch of namespace operations in `batch.dir` of
    /// file system `fs_id` to this node, the directory's metanode (§9.8);
    /// answer with [`Services::dir_batch_reply`].
    DirBatchServe {
        from: NodeId,
        xid: u64,
        fs_id: [u8; 16],
        batch: Box<DirOpBatch>,
    },
    /// Execute an NSD request on the served disk `nsd_id`, if it is served
    /// still by then; answer with [`Services::serve_reply`].
    Serve {
        from: NodeId,
        xid: u64,
        mem_epoch: u64,
        op: ServeOp,
        nsd_id: [u8; 16],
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
    /// A new FSM asked whom it recovers ([`Services::unsure`]).
    AskFsm {
        fs_id: [u8; 16],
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
        fsm: NodeId,
    },
    /// A `TokReport` this node sent as a token manager shard of `fs_id`.
    Report {
        fs_id: [u8; 16],
        node: NodeId,
    },
    /// FSM notifying token manager shard `dst` that `node` is recovered (§15.1).
    RecNotify {
        fs_id: [u8; 16],
        node: NodeId,
        dst: NodeId,
    },
    /// FSM asking token manager shard `dst` to freeze withdrawn `node` (§15.5).
    FreezeWithdraw {
        fs_id: [u8; 16],
        node: NodeId,
        dst: NodeId,
    },
}

#[derive(Debug, Default)]
struct WithdrawCoord {
    waiting: alloc::collections::BTreeSet<NodeId>,
    inflight: alloc::collections::BTreeSet<NodeId>,
    reply_to: Option<(NodeId, u64)>,
    /// See [`catalog::EXT_LAST_XID`]; 0: the node failed.
    last_xid: u64,
    min_epoch: u64,
    force: bool,
    any_held: bool,
    rebooted: bool,
}

/// Extras granted to a finished acquire: server, file system, grants.
type ExtrasDone = (NodeId, [u8; 16], Vec<(TokenKey, Mode, u64)>);

#[derive(Debug)]
struct AcqState {
    op: Acquire,
    fs_id: [u8; 16],
    /// Begun after the FSM took this node's withdraw: a grant shows that the
    /// journal was replayed.
    after_withdraw: bool,
}

/// A withdraw not acknowledged yet (§15.5).
#[derive(Debug, Clone, Copy, Default)]
struct Withdrawing {
    /// The mount writes no more: the FSM may be told.
    stopped: bool,
    /// The mount is gone: nobody asks for the acknowledgement.
    gone: bool,
    /// Last sent: a call may get lost with its connection.
    sent: Option<SentWithdraw>,
}

#[derive(Debug, Clone, Copy)]
struct SentWithdraw {
    fsm: NodeId,
    /// This node's view then.
    epoch: u64,
    at_ns: u64,
    /// The call (0: not sent).
    xid: u64,
}

impl Withdrawing {
    /// Of a mount that writes no more: another FSM is to take it.
    fn again() -> Self {
        Self {
            stopped: true,
            ..Self::default()
        }
    }
}

/// A withdraw not acknowledged is sent again after this time.
const WITHDRAW_EVERY_NS: u64 = 1_000_000_000;

#[derive(Debug)]
pub struct Services {
    node: Node,
    ts: TokServer,
    calls: BTreeMap<u64, Pending>,
    acquires: BTreeMap<u64, AcqState>,
    /// Extras granted to finished acquires (see [`Services::take_extras`]),
    /// with the server and file system they came from.
    extras_done: BTreeMap<u64, ExtrasDone>,
    out: VecDeque<Out>,
    served: ServeNsds,
    /// Last boot id seen per peer, with its incarnation in the view then.
    boots: BTreeMap<NodeId, (u32, [u8; 16])>,
    /// Known role map per file system (from `update_roles`).
    roles: BTreeMap<[u8; 16], FsRole>,
    /// Non-empty partition/FSM mask served on this node per file system (§9.7).
    serving: BTreeMap<[u8; 16], PartMask>,
    /// The view the roles of each file system were last taken in (§15.2).
    roles_at: BTreeMap<[u8; 16], u64>,
    /// The file system manager of those roles, with its incarnation: one that
    /// restarted knows no more of the recoveries under way than another node.
    fsm_at: BTreeMap<[u8; 16], (NodeId, Option<u32>)>,
    /// Requested `(PartMask, min_seq)` of incoming `TokReport`s keyed by `(from, xid)`.
    report_in: BTreeMap<(NodeId, u64), (PartMask, u64)>,
    /// Reports in flight: `(fs, node)`.
    reporting: alloc::collections::BTreeSet<([u8; 16], NodeId)>,
    /// Pages of a report received so far: the cursor of the next one.
    report_cursor: BTreeMap<([u8; 16], NodeId), u64>,
    /// `(fs_id, failed_node)` recoveries currently queued on this FSM.
    recovering_fsm: alloc::collections::BTreeSet<([u8; 16], NodeId)>,
    /// Token manager shards still owed a `TokRecovered` notice from this FSM.
    rec_notify: BTreeMap<([u8; 16], NodeId), alloc::collections::BTreeSet<NodeId>>,
    /// In-flight `TokRecovered` RPCs `(fs_id, failed_node, dst)`.
    rec_inflight: alloc::collections::BTreeSet<([u8; 16], NodeId, NodeId)>,
    /// The last question of an FSM what a node held (`TokFreezeWithdraw`):
    /// who asked, and the id of the call. A notice it sent before is of a
    /// recovery before (§15.1).
    asked_held: BTreeMap<([u8; 16], NodeId), (NodeId, u64)>,
    /// Active multi-shard freezes/queries coordinated by this FSM (§15.1, §15.5).
    withdraw_coord: BTreeMap<([u8; 16], NodeId), WithdrawCoord>,
    /// Replays asked for that wait for the reports of a rebuild, and whether
    /// the failed node can write no more (§15.2).
    recover_wait: BTreeMap<([u8; 16], NodeId), bool>,
    /// Journals the embedder replays ([`Out::Recover`]), until
    /// [`Services::recovered`] or [`Services::recover_stopped`].
    /// `false`: this node lost the role since, and the replay must stop. It
    /// does not count for a later term: the node may have been let in and
    /// failed again, and is then to be fenced anew.
    replaying: BTreeMap<([u8; 16], NodeId), bool>,
    /// This node was expelled: its mounts forgot their tokens, which their
    /// journals still name. It says nothing of tokens before it is back as a
    /// new incarnation (§14.5).
    expelled: bool,
    /// File systems whose new manager is asked whether nodes in recovery
    /// here still are (§15.2).
    unsure: alloc::collections::BTreeSet<[u8; 16]>,
    /// File systems whose manager failed before it told a table being rebuilt
    /// here whom it recovers: the next one is to say so (§15.2).
    untold: alloc::collections::BTreeSet<[u8; 16]>,
    /// Requests about recoveries that this node cannot answer before it is
    /// at a newer view, has its reports, or stopped a replay (§15.2).
    held_requests: Vec<Request>,
    /// Revokes given to the embedder and not answered yet, and their file
    /// systems.
    revokes_in: BTreeMap<(NodeId, u64), [u8; 16]>,
    /// By file system and shard: the least sequence of a grant to take, that
    /// of the last manager this node reported to. The mount's own table
    /// (`TokClient`) knows it too, but not of reports made before the mount.
    floors: BTreeMap<[u8; 16], Vec<u64>>,
    /// The file system of each `TokReport` not answered yet: `(from, xid)`.
    report_fs: BTreeMap<(NodeId, u64), [u8; 16]>,
    /// Files whose `Range` token a recovering node held in `XW` across all
    /// shards (§12.4a), kept on the FSM until [`Services::recovered`].
    recover_xw: BTreeMap<([u8; 16], NodeId), alloc::collections::BTreeSet<u64>>,
    /// Revokes in flight (§9.3): xid → (holder, sent at, last heard of:
    /// sent, or its last `TokRevokeBusy`). One whose holder is silent for
    /// [`REVOKE_EXPEL_NS`], or that is not answered within
    /// [`REVOKE_BUSY_MAX_NS`], fails its acquire and reports the holder
    /// unresponsive.
    revokes: BTreeMap<u64, (NodeId, [u8; 16], u64, u64)>,
    /// Holders that did not answer a revoke within the deadline, and when
    /// (`TokTimeoutReport`): `tesserad` has the cluster expel them.
    unresponsive: BTreeMap<NodeId, u64>,
    /// Per-file-system revoke timeouts: `(holder, fs_id) → reported_ns` (§9.3).
    unresponsive_fs: BTreeMap<(NodeId, [u8; 16]), u64>,
    /// Time of the last tick.
    now_ns: u64,
    /// File systems whose withdraw the FSM acknowledged.
    /// Whether its journal is known to be replayed since.
    withdrawn: BTreeMap<[u8; 16], bool>,
    /// Withdraws the FSM has not acknowledged, or one replaced before that
    /// was known: until then this node must not say it holds nothing.
    withdrawing: BTreeMap<[u8; 16], Withdrawing>,
    /// Allocation records of the file systems whose FSM runs here (§10.7).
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

/// File system manager and distributed token manager roles of one file
/// system (from `MOUNT_PREPARE`, §9.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsRole {
    pub fs_id: [u8; 16],
    /// File system manager (FSM): journal recovery, `AllocMgr`, and FSM keys.
    pub token_server: NodeId,
    /// Sorted online `manager` nodes serving the 64 token partitions; empty
    /// means `[token_server]`.
    pub managers: Vec<NodeId>,
    /// Owner of each log slot.
    pub slot_nodes: Vec<NodeId>,
    /// The view these roles belong to (0: the current one).
    pub epoch: u64,
}

impl FsRole {
    /// Active token manager nodes for this file system (`[token_server]` if
    /// `managers` is empty).
    pub fn active_managers(&self) -> &[NodeId] {
        if self.managers.is_empty() {
            core::slice::from_ref(&self.token_server)
        } else {
            &self.managers
        }
    }

    /// Node serving `key` in this file system (§9.7).
    pub fn route_key(&self, key: &TokenKey) -> NodeId {
        tess_proto::types::route_key(&self.fs_id, self.token_server, self.active_managers(), key)
    }

    /// Node serving POSIX locks (`Plock`) of `ino` in this file system (§9.7).
    pub fn route_ino(&self, ino: u64) -> NodeId {
        tess_proto::types::route_ino(&self.fs_id, self.token_server, self.active_managers(), ino)
    }

    /// Partition subset and FSM flag owned by `node` in this file system.
    pub fn mask_of(&self, node: NodeId) -> PartMask {
        tess_proto::types::node_part_mask(
            &self.fs_id,
            self.token_server,
            self.active_managers(),
            node,
        )
    }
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
            calls: BTreeMap::new(),
            acquires: BTreeMap::new(),
            extras_done: BTreeMap::new(),
            out: VecDeque::new(),
            served: ServeNsds { nsds: Vec::new() },
            boots: BTreeMap::new(),
            roles: BTreeMap::new(),
            serving: BTreeMap::new(),
            roles_at: BTreeMap::new(),
            fsm_at: BTreeMap::new(),
            report_in: BTreeMap::new(),
            reporting: alloc::collections::BTreeSet::new(),
            report_cursor: BTreeMap::new(),
            recovering_fsm: alloc::collections::BTreeSet::new(),
            recover_wait: BTreeMap::new(),
            expelled: false,
            replaying: BTreeMap::new(),
            unsure: alloc::collections::BTreeSet::new(),
            untold: alloc::collections::BTreeSet::new(),
            held_requests: Vec::new(),
            revokes_in: BTreeMap::new(),
            floors: BTreeMap::new(),
            report_fs: BTreeMap::new(),
            rec_notify: BTreeMap::new(),
            rec_inflight: alloc::collections::BTreeSet::new(),
            asked_held: BTreeMap::new(),
            withdraw_coord: BTreeMap::new(),
            recover_xw: BTreeMap::new(),
            revokes: BTreeMap::new(),
            unresponsive: BTreeMap::new(),
            unresponsive_fs: BTreeMap::new(),
            now_ns: 0,
            withdrawn: BTreeMap::new(),
            withdrawing: BTreeMap::new(),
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

    /// Per-file-system `(holder, fs_id)` pairs that missed a revoke deadline
    /// lately (§9.3, §15.5): `tesserad` first asks the holder to withdraw
    /// only that file system before escalating to full node expel.
    pub fn unresponsive_fs(&self) -> Vec<(NodeId, [u8; 16])> {
        let now = self.now_ns;
        self.unresponsive_fs
            .iter()
            .filter(|(_, t)| now.saturating_sub(**t) < UNRESPONSIVE_KEEP_NS)
            .map(|(k, _)| *k)
            .collect()
    }

    /// Revokes past their deadline: the holder did not answer. The acquire
    /// fails (its caller retries) and the holder is reported.
    fn expire_revokes(&mut self) {
        // A holder may be slow and say so: its journal commit and
        // checkpoint wait on disks, a flush behind gigabytes of writes in
        // the disk's cache (release13) or retries for up to 30 s.
        let now = self.now_ns;
        let late: Vec<(u64, NodeId, [u8; 16])> = self
            .revokes
            .iter()
            .filter(|(_, (_, _, sent, heard))| {
                now.saturating_sub(*heard) >= REVOKE_EXPEL_NS
                    || now.saturating_sub(*sent) >= REVOKE_BUSY_MAX_NS
            })
            .map(|(x, (n, fs, _, _))| (*x, *n, *fs))
            .collect();
        for (xid, holder, fs_id) in late {
            self.revokes.remove(&xid);
            self.node.cancel(xid);
            self.unresponsive.insert(holder, now);
            self.unresponsive_fs.insert((holder, fs_id), now);
            self.on_reply(xid, TessErr::Shutdown, &[], Vec::new());
        }
        self.unresponsive
            .retain(|_, t| now.saturating_sub(*t) < UNRESPONSIVE_KEEP_NS);
        self.unresponsive_fs
            .retain(|_, t| now.saturating_sub(*t) < UNRESPONSIVE_KEEP_NS);
    }

    /// Install the file system manager and token partition roles after a view
    /// change (§9.7, §15.2). `removed`: nodes (or incarnations) that left the
    /// view in this change. Unchanged partitions keep their tables; newly
    /// gained partitions rebuild from member reports, and only the FSM queues
    /// `Out::Recover` for blind/failed log slot owners.
    pub fn update_roles(&mut self, roles: &[FsRole], removed: &[NodeId]) {
        let prev_roles = core::mem::take(&mut self.roles);
        for r in roles {
            self.roles.insert(r.fs_id, r.clone());
        }
        let Some(local) = self.node.local() else {
            return;
        };
        let epoch = self.node.epoch();
        let incs = self.node.members();
        let members: Vec<NodeId> = incs.iter().map(|(n, _)| *n).collect();
        for r in roles {
            let roles_at = self.roles_at.get(&r.fs_id).copied();
            let fsm = (
                r.token_server,
                incs.iter()
                    .find(|(n, _)| *n == r.token_server)
                    .map(|(_, i)| *i),
            );
            let other_fsm = self.fsm_at.get(&r.fs_id).is_some_and(|f| *f != fsm);
            if r.epoch <= epoch && other_fsm && self.withdrawn.get(&r.fs_id) == Some(&false) {
                self.withdrawn.remove(&r.fs_id);
                self.withdrawing.insert(r.fs_id, Withdrawing::again());
            }
            // Roles of a view to come: the old ones hold until it is
            // installed. If the view moved on without them, whose the
            // partitions are now is not known: serve none.
            let early = r.epoch > epoch;
            if early
                && roles_at == Some(epoch)
                && let Some(old) = prev_roles.get(&r.fs_id)
            {
                self.roles.insert(r.fs_id, old.clone());
                continue;
            }
            let new_mask = if early {
                PartMask::NONE
            } else {
                self.roles_at.insert(r.fs_id, epoch);
                self.fsm_at.insert(r.fs_id, fsm);
                r.mask_of(local)
            };
            // In a view passed over, another node may have granted tokens in
            // the partitions served here: their tables are no longer good.
            // Nodes under recovery stay so, unless another FSM took over.
            let mut unrecovered = Vec::new();
            if roles_at.is_some_and(|at| epoch > at.saturating_add(1)) {
                unrecovered = self.ts.recovering_nodes(&r.fs_id);
                unrecovered.retain(|n| !other_fsm || !members.contains(n));
                self.ts.forget_fs(&r.fs_id);
            }
            let old_mask = self
                .serving
                .get(&r.fs_id)
                .copied()
                .unwrap_or(PartMask::NONE);
            let lost = old_mask.diff(new_mask);
            if lost.fsm {
                self.allocs.remove(&r.fs_id);
                self.drop_fsm_state(&r.fs_id);
            }
            // Whom this FSM recovers, those it still asks about included.
            let mine = self.recoveries(&r.fs_id);
            let gained = self.ts.update_parts(r.fs_id, new_mask, epoch, &members);
            // Another node is to say now whom it recovers.
            if !early && other_fsm {
                let untold = self.untold.remove(&r.fs_id);
                if self.ts.awaits_reports(&r.fs_id) || untold {
                    self.ts.await_all(&r.fs_id, &members, untold);
                    self.clear_fs_reports(&r.fs_id);
                }
                self.unsure.remove(&r.fs_id);
                if !new_mask.fsm && !self.ts.recovering_nodes(&r.fs_id).is_empty() {
                    self.unsure.insert(r.fs_id);
                }
            }
            if new_mask.is_empty() {
                self.serving.remove(&r.fs_id);
                self.allocs.remove(&r.fs_id);
                self.clear_fs_reports(&r.fs_id);
                continue;
            }
            self.serving.insert(r.fs_id, new_mask);
            if gained.fsm {
                self.allocs.insert(r.fs_id, AllocMgr::new());
            }
            if !gained.is_empty() {
                self.clear_fs_reports(&r.fs_id);
                // One by one: collecting a set sorts, on 4 KiB of stack.
                let mut blind = alloc::collections::BTreeSet::new();
                for n in unrecovered.into_iter().chain(mine) {
                    blind.insert(n);
                }
                for &n in removed {
                    if n != 0 {
                        blind.insert(n);
                    }
                }
                for &n in &r.slot_nodes {
                    if n != 0 && !members.contains(&n) {
                        blind.insert(n);
                    }
                }
                for n in blind {
                    // One that is back is asked as every member: it may have
                    // been let in, and hold tokens, in a view passed over.
                    // Only for the shards gained: the others know of it.
                    self.ts
                        .mark_blind_in(r.fs_id, gained, n, members.contains(&n));
                    if new_mask.fsm {
                        // One still being rebuilt does not: `n` may have
                        // reported in a later life than the journal is of.
                        self.ts.mark_blind(r.fs_id, n);
                        // The last FSM may have failed while it replayed:
                        // then wait for the fence even if `n` is back.
                        let rebooted = members.contains(&n) && !gained.fsm;
                        self.start_recover(r.fs_id, n, rebooted, true, 0, None);
                    }
                }
            }
            // If this node remains the FSM while new token manager shards joined,
            // immediately notify those new shards about offline slot owners whose
            // journals this FSM already replayed earlier (§15.2).
            if new_mask.fsm && !gained.fsm {
                let old_mgrs = prev_roles
                    .get(&r.fs_id)
                    .map(|pr| pr.active_managers())
                    .unwrap_or(&[]);
                let mut joined = Vec::new();
                for &m in r.active_managers() {
                    if m != local && !old_mgrs.contains(&m) {
                        joined.push(m);
                    }
                }
                if !joined.is_empty() {
                    for &n in &r.slot_nodes {
                        if n != 0
                            && !members.contains(&n)
                            && !self.recovering_fsm.contains(&(r.fs_id, n))
                            && !self.ts.is_recovering(&r.fs_id, n)
                        {
                            self.queue_rec_notify(r.fs_id, n, &joined);
                        }
                    }
                }
            }
        }
        let known = |f: &[u8; 16]| roles.iter().any(|r| r.fs_id == *f);
        let gone: Vec<[u8; 16]> = self.serving.keys().filter(|f| !known(f)).copied().collect();
        for f in gone {
            self.serving.remove(&f);
            self.roles_at.remove(&f);
            self.ts.forget_fs(&f);
            self.allocs.remove(&f);
            self.drop_fsm_state(&f);
            self.clear_fs_reports(&f);
            self.unsure.remove(&f);
        }
        self.start_replays();
        self.send_reports();
        self.ask_fsm();
        self.start_replays();
        self.send_rec_notifications();
        self.send_withdraw_freezes();
    }

    /// Forget the reports asked for: their answers are ignored. They may say
    /// nothing of partitions gained since, nor of tokens another manager
    /// granted since; counting them, two nodes could hold a token in `XW`
    /// (§15.2).
    fn clear_fs_reports(&mut self, fs: &[u8; 16]) {
        let asked: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, p)| {
                matches!(p, Pending::Report { fs_id, .. } | Pending::AskFsm { fs_id } if fs_id == fs)
            })
            .map(|(x, _)| *x)
            .collect();
        for x in asked {
            self.calls.remove(&x);
            self.node.cancel(x);
        }
        let drop_rep: Vec<([u8; 16], NodeId)> = self
            .reporting
            .iter()
            .filter(|(f, _)| f == fs)
            .copied()
            .collect();
        for k in drop_rep {
            self.reporting.remove(&k);
        }
        let drop_cur: Vec<([u8; 16], NodeId)> = self
            .report_cursor
            .keys()
            .filter(|(f, _)| f == fs)
            .copied()
            .collect();
        for k in drop_cur {
            self.report_cursor.remove(&k);
        }
    }

    fn drop_fsm_state(&mut self, fs: &[u8; 16]) {
        self.recover_wait.retain(|(f, _), _| f != fs);
        self.unqueue_replays(|f| f == fs);
        let drop_rf: Vec<([u8; 16], NodeId)> = self
            .recovering_fsm
            .iter()
            .filter(|(f, _)| f == fs)
            .copied()
            .collect();
        for k in drop_rf {
            self.recovering_fsm.remove(&k);
        }
        let drop_rn: Vec<([u8; 16], NodeId)> = self
            .rec_notify
            .keys()
            .filter(|(f, _)| f == fs)
            .copied()
            .collect();
        for k in drop_rn {
            self.rec_notify.remove(&k);
        }
        let drop_ri: Vec<([u8; 16], NodeId, NodeId)> = self
            .rec_inflight
            .iter()
            .filter(|(f, _, _)| f == fs)
            .copied()
            .collect();
        for k in drop_ri {
            self.rec_inflight.remove(&k);
        }
        let drop_wc: Vec<([u8; 16], NodeId)> = self
            .withdraw_coord
            .keys()
            .filter(|(f, _)| f == fs)
            .copied()
            .collect();
        for k in drop_wc {
            self.withdraw_coord.remove(&k);
        }
        let drop_rxw: Vec<([u8; 16], NodeId)> = self
            .recover_xw
            .keys()
            .filter(|(f, _)| f == fs)
            .copied()
            .collect();
        for k in drop_rxw {
            self.recover_xw.remove(&k);
        }
    }

    /// This node is not the FSM any more: replays the embedder has not been
    /// told of are off, the others must stop.
    fn unqueue_replays(&mut self, of: impl Fn(&[u8; 16]) -> bool) {
        let replaying = &mut self.replaying;
        self.out.retain(|o| match o {
            Out::Recover { fs_id, node, .. } if of(fs_id) => {
                replaying.remove(&(*fs_id, *node));
                false
            }
            _ => true,
        });
        for ((f, _), valid) in &mut self.replaying {
            if of(f) {
                *valid = false;
            }
        }
    }

    /// The token server, to look at (tests).
    pub fn token_server(&self) -> &TokServer {
        &self.ts
    }

    /// Nodes of `fs` this FSM recovers, or asks the other shards about.
    pub fn recoveries(&self, fs: &[u8; 16]) -> Vec<NodeId> {
        if !self.is_fsm(fs) {
            return Vec::new();
        }
        let mut nodes = alloc::collections::BTreeSet::new();
        for (f, n) in self.recovering_fsm.iter().chain(self.withdraw_coord.keys()) {
            if f == fs {
                nodes.insert(*n);
            }
        }
        nodes.into_iter().collect()
    }

    /// Have the journal of `node` replayed, once every member reported.
    fn queue_replay(&mut self, fs_id: [u8; 16], node: NodeId, rebooted: bool) {
        // Asking the other shards what it held is pointless now. Done after
        // the replay, that would start another one, of a live journal.
        let mut rebooted = rebooted;
        if let Some(wc) = self.withdraw_coord.remove(&(fs_id, node)) {
            rebooted &= wc.rebooted;
            if let Some((from, xid)) = wc.reply_to {
                self.reply(from, xid, &Body::TokWithdrawReply(Empty {}), &[]);
            }
        }
        if self.recovering_fsm.insert((fs_id, node)) {
            self.recover_wait.insert((fs_id, node), rebooted);
        }
        self.start_replays();
    }

    /// Hand the embedder the replays that need wait no longer. A member that
    /// replays a journal itself, as the FSM before, does not report until it
    /// has stopped: two nodes never replay one at a time (§15.2). Neither
    /// does this node beside a replay of its own earlier term.
    fn start_replays(&mut self) {
        // Another view is out, in which this node may not be the FSM.
        if self.node.view_behind() {
            self.answer_held();
            return;
        }
        let epoch = self.node.epoch();
        let ready: Vec<([u8; 16], NodeId)> = self
            .recover_wait
            .keys()
            // Nor before the roles of a view just installed are taken.
            .filter(|k| self.roles_at.get(&k.0) == Some(&epoch))
            .filter(|k| !self.ts.awaits_reports(&k.0) && !self.replaying.contains_key(k))
            .copied()
            .collect();
        for (fs_id, node) in ready {
            let Some(rebooted) = self.recover_wait.remove(&(fs_id, node)) else {
                continue;
            };
            self.replaying.insert((fs_id, node), true);
            self.out.push_back(Out::Recover {
                fs_id,
                node,
                rebooted,
            });
        }
        self.answer_held();
    }

    /// Put `r` off. The caller may have given up and asked again: only its
    /// last request of a kind and body counts.
    fn hold(&mut self, r: Request) {
        self.held_requests
            .retain(|h| (h.from, h.service, h.op) != (r.from, r.service, r.op) || h.body != r.body);
        self.held_requests.push(r);
    }

    /// Requests put off are looked at again.
    fn answer_held(&mut self) {
        for r in core::mem::take(&mut self.held_requests) {
            if r.mem_epoch < self.node.epoch() {
                self.reply_err(&r, TessErr::StaleEpoch);
            } else {
                self.on_request(r);
            }
        }
    }

    /// Whether the embedder may (still) replay the journal of `node`. If not,
    /// this node lost the role, or has it again and waits for reports: the
    /// embedder must stop, and say so with [`Services::recover_stopped`].
    pub fn recover_wanted(&self, fs_id: [u8; 16], node: NodeId) -> bool {
        self.replaying.get(&(fs_id, node)) == Some(&true) && !self.node.view_behind()
    }

    /// The embedder gave up the replay it was refused: the next FSM may start.
    pub fn recover_stopped(&mut self, fs_id: [u8; 16], node: NodeId) {
        self.replaying.remove(&(fs_id, node));
        // Stopped for a newer view, in which this node may still be the FSM.
        if self.recovering_fsm.contains(&(fs_id, node)) {
            self.recover_wait.entry((fs_id, node)).or_insert(false);
        }
        self.start_replays();
    }

    /// Whether this node serves any token partition or FSM role of `fs_id`.
    pub fn is_token_server(&self, fs_id: &[u8; 16]) -> bool {
        self.serving.get(fs_id).is_some_and(|m| !m.is_empty())
    }

    /// Whether this node serves the file system manager (FSM) role of `fs_id`.
    pub fn is_fsm(&self, fs_id: &[u8; 16]) -> bool {
        self.serving.get(fs_id).is_some_and(|m| m.fsm)
    }

    /// Consume the requested `(PartMask, min_seq)` of incoming `TokReport` `(from, xid)`.
    pub fn take_report_mask(&mut self, from: NodeId, xid: u64) -> (PartMask, u64) {
        let (mask, min_seq) = self
            .report_in
            .remove(&(from, xid))
            .unwrap_or((PartMask::ALL, 0));
        if let Some(fs) = self.report_fs.get(&(from, xid)) {
            let floors = self
                .floors
                .entry(*fs)
                .or_insert_with(|| alloc::vec![0; FSM_SHARD + 1]);
            for (i, f) in floors.iter_mut().enumerate() {
                if mask_has_shard(mask, i) {
                    *f = (*f).max(min_seq);
                }
            }
        }
        (mask, min_seq)
    }

    /// Ask members that still owe a report (again).
    fn send_reports(&mut self) {
        for (fs, mask, min_seq, nodes) in self.ts.reports_pending() {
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
                let mask_val = catalog::part_mask_value(mask, min_seq);
                let exts: &[(u16, &[u8])] = if mask == PartMask::ALL && min_seq == 0 {
                    &[]
                } else {
                    &[(catalog::EXT_PART_MASK, &mask_val)]
                };
                if self
                    .call_exts(
                        n,
                        &body,
                        Some(&fs),
                        exts,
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

    /// The FSM recovers `nodes` of `fs`, and no others. The shards of `asked`
    /// did not know; the others wait for those of `nodes` they have to
    /// already, unless a notice came first.
    fn keep_recovering(&mut self, fs: [u8; 16], nodes: &[NodeId], asked: PartMask) {
        for n in self.ts.recovering_nodes(&fs) {
            if nodes.contains(&n) {
                continue;
            }
            self.ts.not_recovering(fs, n, self.node.is_member(n));
        }
        for &n in nodes {
            self.ts.mark_blind_in(fs, asked, n, true);
        }
    }

    /// The FSM just told of a recovery: what it said before of all of them,
    /// if that is still on its way, is out of date. It is asked again.
    fn forget_fsm_answer(&mut self, fs: &[u8; 16], fsm: NodeId) {
        let asked: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, p)| match p {
                Pending::Report { fs_id, node } => fs_id == fs && *node == fsm,
                Pending::AskFsm { fs_id } => fs_id == fs,
                _ => false,
            })
            .map(|(x, _)| *x)
            .collect();
        for x in asked {
            self.calls.remove(&x);
            self.node.cancel(x);
        }
        self.reporting.remove(&(*fs, fsm));
        self.report_cursor.remove(&(*fs, fsm));
        self.send_reports();
        self.ask_fsm();
    }

    /// `fsm` tells whom it recovers. Notices it sent before waited for that,
    /// and are out of date: it may recover the same node once more (§15.1).
    fn void_notices(&mut self, fs: [u8; 16], fsm: NodeId) {
        let (svc, code) = Op::TokRecovered.code();
        let of_fs = |r: &Request| {
            Body::decode_for(Op::TokRecovered, Kind::Request, TessErr::Ok, &r.body)
                .ok()
                .and_then(|(_, rest)| catalog::ext_fs_id(&catalog::parse_exts(rest).ok()?))
        };
        let mut void = Vec::new();
        self.held_requests.retain(|r| {
            let is = (r.from, r.service, r.op) == (fsm, svc, code)
                && r.mem_epoch == self.node.epoch()
                && of_fs(r) == Some(fs);
            if is {
                void.push(r.xid);
            }
            !is
        });
        for xid in void {
            self.reply(fsm, xid, &Body::TokRecoveredReply(Empty {}), &[]);
        }
    }

    /// Member `node` reports: what that says of recoveries (§15.2). Before
    /// its report is installed, which may end the rebuild.
    /// `last_xid`: [`catalog::EXT_LAST_XID`].
    fn note_recovery(&mut self, fs: [u8; 16], node: NodeId, k: &RecoveryExt, last_xid: u64) {
        let Some(rb) = self.ts.rebuild(&fs).filter(|r| r.pending.contains(&node)) else {
            return;
        };
        let Some(role) = self.roles.get(&fs) else {
            return;
        };
        if !self.is_fsm(&fs) {
            if node == role.token_server {
                self.unsure.remove(&fs);
                self.void_notices(fs, node);
                let asked = self.ts.awaiting(&fs, node);
                self.keep_recovering(fs, &k.nodes, asked);
            }
        } else if k.withdrawn || rb.mask.fsm {
            // Without a log slot it has no journal.
            if k.unreplayed && (k.withdrawn || role.slot_nodes.contains(&node)) {
                self.ts.mark_blind(fs, node);
                let last = if k.withdrawn { last_xid } else { 0 };
                self.start_recover(fs, node, false, true, last, None);
            } else {
                // The FSM before let it in: it had replayed its journal.
                // Nothing began here before all have reported.
                self.recovering_fsm.remove(&(fs, node));
                self.recover_wait.remove(&(fs, node));
                self.withdraw_coord.remove(&(fs, node));
                self.recover_xw.remove(&(fs, node));
                self.ts.let_in(fs, node);
            }
        }
    }

    /// Ask the new FSM whether nodes in recovery here still are.
    fn ask_fsm(&mut self) {
        for fs_id in self.unsure.clone() {
            let asked = |p: &Pending| matches!(p, Pending::AskFsm { fs_id: f } if *f == fs_id);
            if self.calls.values().any(asked) || self.ts.awaits_reports(&fs_id) {
                continue;
            }
            if self.ts.recovering_nodes(&fs_id).is_empty() {
                self.unsure.remove(&fs_id);
                continue;
            }
            let Some(fsm) = self.roles.get(&fs_id).map(|r| r.token_server) else {
                continue;
            };
            let body = Body::TokReport(tess_proto::msg::TokReport {
                partition: 0,
                cursor: 0,
            });
            let none = catalog::part_mask_value(PartMask::NONE, 0);
            let _ = self.call_exts(
                fsm,
                &body,
                Some(&fs_id),
                &[(catalog::EXT_PART_MASK, &none)],
                &[],
                Pending::AskFsm { fs_id },
            );
        }
    }

    fn queue_rec_notify(&mut self, fs_id: [u8; 16], node: NodeId, targets: &[NodeId]) {
        let local = self.node.local().unwrap_or(0);
        let mut added = false;
        let set = self.rec_notify.entry((fs_id, node)).or_default();
        for &m in targets {
            if m != 0 && m != local {
                set.insert(m);
                added = true;
            }
        }
        if !added && set.is_empty() {
            self.rec_notify.remove(&(fs_id, node));
        }
    }

    fn send_rec_notifications(&mut self) {
        let local = self.node.local().unwrap_or(0);
        let keys: Vec<([u8; 16], NodeId)> = self.rec_notify.keys().copied().collect();
        let mut to_send = Vec::new();
        for (fs_id, node) in keys {
            if !self.is_fsm(&fs_id) {
                self.rec_notify.remove(&(fs_id, node));
                continue;
            }
            let mgrs: Vec<NodeId> = self
                .roles
                .get(&fs_id)
                .map(|r| r.active_managers().to_vec())
                .unwrap_or_default();
            if let Some(wait) = self.rec_notify.get_mut(&(fs_id, node)) {
                let stale: Vec<NodeId> = wait
                    .iter()
                    .filter(|&&m| m == local || !mgrs.contains(&m))
                    .copied()
                    .collect();
                for m in stale {
                    wait.remove(&m);
                }
                for &dst in wait.iter() {
                    if !self.rec_inflight.contains(&(fs_id, node, dst)) {
                        to_send.push((fs_id, node, dst));
                    }
                }
                if wait.is_empty() {
                    self.rec_notify.remove(&(fs_id, node));
                }
            }
        }
        for (fs_id, node, dst) in to_send {
            let body = Body::TokRecovered(TokRecovered { node, inc: 0 });
            if self
                .call(
                    dst,
                    &body,
                    Some(&fs_id),
                    &[],
                    Pending::RecNotify { fs_id, node, dst },
                )
                .is_ok()
            {
                self.rec_inflight.insert((fs_id, node, dst));
            }
        }
    }

    fn local_holds_any(&self, fs_id: &[u8; 16], node: NodeId) -> bool {
        self.ts.holds_any(fs_id, node) || self.ts.plock_holds_any(fs_id, node)
    }

    fn local_xw_range_inos(&self, fs_id: &[u8; 16], node: NodeId) -> Vec<u64> {
        self.ts
            .held_by(fs_id, node)
            .into_iter()
            .filter_map(|(k, m)| match (k, m) {
                (TokenKey::Range { ino }, Mode::Xw) => Some(ino),
                _ => None,
            })
            .collect()
    }

    /// Files whose `Range` token `node` held in `XW` across all token manager
    /// shards when its recovery began (§12.4a).
    pub fn recover_xw_files(
        &self,
        fs_id: &[u8; 16],
        node: NodeId,
    ) -> alloc::collections::BTreeSet<u64> {
        // Inserted one by one: `collect` into `BTreeSet` invokes `driftsort`
        // whose stack frame exceeds the kernel's 2048-byte limit.
        let mut out = alloc::collections::BTreeSet::new();
        for ino in self.local_xw_range_inos(fs_id, node) {
            out.insert(ino);
        }
        if let Some(s) = self.recover_xw.get(&(*fs_id, node)) {
            for &ino in s {
                out.insert(ino);
            }
        }
        out
    }

    fn peer_managers(&self, fs_id: &[u8; 16]) -> Vec<NodeId> {
        let local = self.node.local().unwrap_or(0);
        let mut out = Vec::new();
        if let Some(r) = self.roles.get(fs_id) {
            for &m in r.active_managers() {
                if m != 0 && m != local && self.node.is_member(m) {
                    out.push(m);
                }
            }
        }
        out
    }

    /// Recover the journal of `node`, once the managers of the other shards said
    /// whether it held anything there. `last_xid`: its mount withdrew, and used
    /// no later call id; `withdraw`: the call to answer then.
    fn start_recover(
        &mut self,
        fs_id: [u8; 16],
        node: NodeId,
        rebooted: bool,
        force: bool,
        last_xid: u64,
        withdraw: Option<(NodeId, u64)>,
    ) {
        if last_xid != 0 {
            self.ts.void_plocks(fs_id, node, last_xid);
        }
        // A shard not told yet that the node was recovered before has it in
        // recovery still: that notice must not release what the node held
        // since, the one of this recovery will do for both.
        let owed = self.rec_notify.remove(&(fs_id, node)).is_some();
        // Nor may the answer to that one pass for the answer to the next.
        let sent: Vec<([u8; 16], NodeId, NodeId)> = self
            .rec_inflight
            .iter()
            .filter(|(f, n, _)| *f == fs_id && *n == node)
            .copied()
            .collect();
        for k in sent {
            self.rec_inflight.remove(&k);
        }
        self.calls.retain(
            |_, p| !matches!(p, Pending::RecNotify { fs_id: f, node: n, .. } if *f == fs_id && *n == node),
        );
        let force = force || owed;
        let local_held = self.local_holds_any(&fs_id, node);
        let local_xw = self.local_xw_range_inos(&fs_id, node);
        if !local_xw.is_empty() {
            let entry = self.recover_xw.entry((fs_id, node)).or_default();
            for ino in local_xw {
                entry.insert(ino);
            }
        }
        let peers = self.peer_managers(&fs_id);
        // Kept out while the other shards are asked, too: back before they
        // answered, it would write its journal while it is replayed.
        if force || local_held || !peers.is_empty() {
            self.ts.freeze_recovery(fs_id, node);
        }
        if self.recovering_fsm.contains(&(fs_id, node)) {
            if let Some((from, xid)) = withdraw {
                self.reply(from, xid, &Body::TokWithdrawReply(Empty {}), &[]);
            }
            return;
        }
        if peers.is_empty() {
            if let Some((from, xid)) = withdraw {
                self.reply(from, xid, &Body::TokWithdrawReply(Empty {}), &[]);
            }
            if force || local_held {
                self.queue_replay(fs_id, node, rebooted);
            }
            return;
        }
        let epoch = self.node.epoch();
        let begun = self.withdraw_coord.contains_key(&(fs_id, node));
        let wc = self.withdraw_coord.entry((fs_id, node)).or_default();
        wc.force |= force;
        wc.any_held |= force || local_held;
        // Asked for before without: the FSM of then may still replay.
        wc.rebooted = rebooted && (wc.rebooted || !begun);
        if withdraw.is_some() {
            wc.reply_to = withdraw;
        }
        wc.last_xid = last_xid;
        // In a view before, a manager would take more requests of the node.
        wc.min_epoch = wc.min_epoch.max(epoch);
        for m in peers {
            wc.waiting.insert(m);
        }
        self.send_withdraw_freezes();
    }

    fn send_withdraw_freezes(&mut self) {
        let keys: Vec<([u8; 16], NodeId)> = self.withdraw_coord.keys().copied().collect();
        let mut ready = Vec::new();
        let mut to_send = Vec::new();
        for (fs_id, node) in keys {
            if !self.is_fsm(&fs_id) {
                self.withdraw_coord.remove(&(fs_id, node));
                continue;
            }
            // A member's report may show that it needs no recovery.
            if self.ts.awaits_reports(&fs_id) {
                continue;
            }
            let peers = self.peer_managers(&fs_id);
            if let Some(wc) = self.withdraw_coord.get_mut(&(fs_id, node)) {
                let stale: Vec<NodeId> = wc
                    .waiting
                    .iter()
                    .filter(|&&m| !peers.contains(&m))
                    .copied()
                    .collect();
                for m in stale {
                    wc.waiting.remove(&m);
                    wc.inflight.remove(&m);
                    // Peer manager died while queried: its shard table was lost.
                    wc.force = true;
                    wc.any_held = true;
                }
                if wc.waiting.is_empty() {
                    ready.push((fs_id, node));
                } else {
                    for &dst in &wc.waiting {
                        if !wc.inflight.contains(&dst) {
                            to_send.push((fs_id, node, dst, wc.last_xid, wc.min_epoch));
                        }
                    }
                }
            }
        }
        for (fs_id, node, dst, last_xid, min_epoch) in to_send {
            let body = Body::TokFreezeWithdraw(TokFreezeWithdraw {
                node,
                withdraw: last_xid != 0,
                min_epoch,
            });
            let last = last_xid.to_le_bytes();
            let exts: &[(u16, &[u8])] = match last_xid {
                0 => &[],
                _ => &[(catalog::EXT_LAST_XID, &last)],
            };
            if self
                .call_exts(
                    dst,
                    &body,
                    Some(&fs_id),
                    exts,
                    &[],
                    Pending::FreezeWithdraw { fs_id, node, dst },
                )
                .is_ok()
                && let Some(wc) = self.withdraw_coord.get_mut(&(fs_id, node))
            {
                wc.inflight.insert(dst);
            }
        }
        for (fs_id, node) in ready {
            self.finish_withdraw_freeze(fs_id, node);
        }
    }

    fn finish_withdraw_freeze(&mut self, fs_id: [u8; 16], node: NodeId) {
        let Some(mut wc) = self.withdraw_coord.remove(&(fs_id, node)) else {
            return;
        };
        if let Some((from, xid)) = wc.reply_to.take() {
            self.reply(from, xid, &Body::TokWithdrawReply(Empty {}), &[]);
        }
        if wc.force || wc.any_held {
            self.ts.freeze_recovery(fs_id, node);
            self.queue_replay(fs_id, node, wc.rebooted);
        } else {
            self.not_recovered(fs_id, node);
        }
    }

    /// `node` needs no recovery after all. The other managers may have been
    /// told that it is under way.
    fn not_recovered(&mut self, fs_id: [u8; 16], node: NodeId) {
        self.ts.release(fs_id, node);
        let peers = self.peer_managers(&fs_id);
        self.queue_rec_notify(fs_id, node, &peers);
    }

    /// Periodic work: transport tick, outstanding reports and shard recovery notices.
    pub fn tick(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
        self.node.tick(now_ns);
        self.repeat_withdraws();
        self.send_reports();
        self.ask_fsm();
        self.start_replays();
        self.send_rec_notifications();
        self.send_withdraw_freezes();
        self.expire_revokes();
    }

    /// Answer a `TokReport` with the tokens this node holds. `unreplayed`: it
    /// holds none at all and has no journal of its own open, so that of its
    /// last incarnation may not be replayed yet (§15.2). `failed`: its mount
    /// withdrew, or is about to.
    #[allow(clippy::too_many_arguments)]
    pub fn tok_report_reply(
        &mut self,
        from: NodeId,
        xid: u64,
        tokens: Vec<tess_proto::msg::HeldToken>,
        next_cursor: Option<u64>,
        plocks: Vec<Plock>,
        unreplayed: bool,
        failed: bool,
    ) {
        let body = Body::TokReportReply(tess_proto::msg::TokReportReply {
            tokens,
            next_cursor,
            plocks,
        });
        let fs = self.report_fs.remove(&(from, xid));
        // It may have become the FSM since it was asked, and not know yet whom
        // it is to recover.
        let unsure = Some(from) != self.node.local()
            && fs.is_some_and(|f| self.is_fsm(&f) && self.ts.fsm_awaits_reports(&f));
        let to_fsm = fs
            .and_then(|f| self.roles.get(&f))
            .is_some_and(|r| r.token_server == from);
        // A withdrawn mount that got a token since knows that its journal was
        // replayed: it may take the next one at any time.
        let unreplayed = unreplayed && fs.is_none_or(|f| self.withdrawn.get(&f) != Some(&true));
        // One that got none withdraws once more: this FSM is to replay the
        // journal, and no token is taken before it said so.
        if let Some(f) = fs
            && unreplayed
            && to_fsm
            && !self.expelled
            && !unsure
            && self.withdrawn.remove(&f).is_some()
        {
            self.withdrawing.insert(f, Withdrawing::again());
        }
        // Withdrawn, and the FSM does not know: only itself may hear that
        // nothing is held, as for a revoke (§15.5).
        let withdrawn = unreplayed
            && fs.is_some_and(|f| {
                self.withdrawing.contains_key(&f) || failed && !self.withdrawn.contains_key(&f)
            });
        // Nor that one before its last write has ended.
        let writes = fs
            .and_then(|f| self.withdrawing.get(&f))
            .is_some_and(|w| !w.stopped);
        if self.expelled || fs.is_none() || unsure || writes || (withdrawn && !to_fsm) {
            let (svc, code) = Op::TokReport.code();
            self.node
                .reply(from, xid, svc, code, TessErr::Recovering, &[], &[]);
            return;
        }
        let known = RecoveryExt {
            epoch: self.node.epoch(),
            fsm: fs.is_some_and(|f| self.is_fsm(&f)),
            unreplayed,
            withdrawn,
            nodes: fs.map_or(Vec::new(), |f| self.recoveries(&f)),
        };
        self.reply_ext(
            from,
            xid,
            &body,
            &[
                (catalog::EXT_RECOVERY, &known.value()),
                (catalog::EXT_LAST_XID, &self.node.last_xid().to_le_bytes()),
            ],
            &[],
        );
    }

    /// Whether a `TokReport` has to wait (§15.2). A new FSM starts to replay
    /// journals when all have reported: not before this node is at its view and
    /// has stopped its own replays, if it was the FSM until then. And the FSM
    /// tells whom it recovers only once it knows.
    fn must_not_report(&self, r: &Request, fs: &[u8; 16], mask: PartMask) -> bool {
        if Some(r.from) == self.node.local() {
            return false;
        }
        let stopped = !self.replaying.keys().any(|(f, _)| f == fs)
            // Behind that view, it could still withdraw to the FSM before.
            && r.mem_epoch <= self.node.epoch();
        (mask.fsm && !stopped) || (self.is_fsm(fs) && self.ts.fsm_awaits_reports(fs))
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
            .filter(|t| self.is_token_server(&t.fs_id))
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
    pub fn finish_bulk(
        &mut self,
        conn: ConnId,
        crc: u32,
        has_buf: bool,
        bulk_digest: Option<&[u8; 32]>,
        tail: &[u8],
        now_ns: u64,
    ) {
        let Some((hdr, state)) =
            self.node
                .finish_bulk(conn, crc, has_buf, bulk_digest, tail, now_ns)
        else {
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
                    if self.node.epoch() > 0 && hdr.mem_epoch > self.node.epoch() {
                        self.out.push_back(Out::Net(Action::SelfFence {
                            epoch: hdr.mem_epoch,
                            verified: true,
                        }));
                    }
                    let req = Request {
                        from,
                        xid,
                        mem_epoch: hdr.mem_epoch,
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
        let epochs = self.epochs();
        for a in self.acquires.values_mut() {
            a.op.set_epochs(epochs);
        }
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
            self.expelled = false;
            self.forget_asked();
            self.withdraws_done();
            let served: Vec<[u8; 16]> = self.serving.keys().copied().collect();
            for fs in served {
                self.ts.forget_fs(&fs);
                self.clear_fs_reports(&fs);
            }
            self.allocs.clear();
            self.serving.clear();
            self.roles_at.clear();
            self.fsm_at.clear();
            self.reporting.clear();
            self.report_cursor.clear();
            self.recovering_fsm.clear();
            self.rec_notify.clear();
            self.rec_inflight.clear();
            self.withdraw_coord.clear();
            self.recover_xw.clear();
            self.recover_wait.clear();
            self.unsure.clear();
            self.untold.clear();
            self.unqueue_replays(|_| true);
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
                self.unresponsive_fs.retain(|(h, _), _| *h != n);
                let rebooted = after.iter().any(|(a, _)| *a == n);
                self.ts.view_knows(n);
                self.fail_node(n, rebooted);
                // A table being rebuilt waits for its report no longer:
                // its tokens wait for the recovery of its journal.
                let fss: Vec<([u8; 16], PartMask)> =
                    self.serving.iter().map(|(f, m)| (*f, *m)).collect();
                for (fs, mask) in fss {
                    let pending = self.ts.rebuild(&fs).is_some_and(|r| r.pending.contains(&n));
                    if pending && self.ts.rebuild_lost(&fs, n) {
                        self.reporting.remove(&(fs, n));
                        self.report_cursor.remove(&(fs, n));
                        self.ts.freeze_recovery(fs, n);
                        if self.roles.get(&fs).is_some_and(|r| r.token_server == n) {
                            self.untold.insert(fs);
                        }
                        if mask.fsm {
                            self.start_recover(fs, n, rebooted, true, 0, None);
                        }
                    }
                }
            }
        }
        self.ts.set_view(self.node.epoch());
        self.send_withdraw_freezes();
        self.send_rec_notifications();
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
                m.forget_node(node);
            }
        }
    }

    fn fail_node(&mut self, node: NodeId, rebooted: bool) {
        self.forget_alloc_of(node, None);
        let served: Vec<([u8; 16], PartMask)> =
            self.serving.iter().map(|(f, m)| (*f, *m)).collect();
        for (fs_id, mask) in served {
            let was_mgr = self
                .roles
                .get(&fs_id)
                .is_some_and(|r| r.active_managers().contains(&node));
            if mask.fsm {
                self.start_recover(fs_id, node, rebooted, was_mgr, 0, None);
            } else if self.local_holds_any(&fs_id, node) {
                self.ts.freeze_recovery(fs_id, node);
            }
        }
    }

    fn apply_recovered(&mut self, fs_id: [u8; 16], node: NodeId) {
        // Releases both tokens and POSIX locks owned by `node` across all shards (§15).
        self.ts.release(fs_id, node);
    }

    /// The journal of `node` in `fs_id` was replayed on this FSM (§15.1 step 3):
    /// release its tokens locally and broadcast `TokRecovered` to every active
    /// token manager shard of `fs_id`.
    pub fn recovered(&mut self, fs_id: [u8; 16], node: NodeId) {
        // The role was another node's meanwhile: whoever has it now sees to
        // the recovery itself.
        let stale = self.replaying.remove(&(fs_id, node)) == Some(false);
        if stale || !self.recovering_fsm.remove(&(fs_id, node)) {
            self.start_replays();
            return;
        }
        self.recover_wait.remove(&(fs_id, node));
        self.answer_held();
        self.recover_xw.remove(&(fs_id, node));
        self.apply_recovered(fs_id, node);
        if self.is_fsm(&fs_id) {
            let mgrs: Vec<NodeId> = self
                .roles
                .get(&fs_id)
                .map(|r| r.active_managers().to_vec())
                .unwrap_or_default();
            self.queue_rec_notify(fs_id, node, &mgrs);
            self.send_rec_notifications();
        }
    }

    fn resolve_key_server(&self, server: NodeId, fs_id: &[u8; 16], key: &TokenKey) -> NodeId {
        if server != 0 {
            server
        } else {
            self.roles.get(fs_id).map_or(0, |r| r.route_key(key))
        }
    }

    fn resolve_ino_server(&self, server: NodeId, fs_id: &[u8; 16], ino: u64) -> NodeId {
        if server != 0 {
            server
        } else {
            self.roles.get(fs_id).map_or(0, |r| r.route_ino(ino))
        }
    }

    fn resolve_fsm(&self, server: NodeId, fs_id: &[u8; 16]) -> NodeId {
        if server != 0 {
            server
        } else {
            self.roles.get(fs_id).map_or(0, |r| r.token_server)
        }
    }

    /// POSIX locks of `node` in `fs_id` across all shards (tests, status).
    pub fn plocks_of_node(&self, fs_id: &[u8; 16], node: NodeId) -> Vec<Plock> {
        self.ts.plocks_of_node(fs_id, node)
    }

    /// Whether no POSIX locks are held in `fs_id` across all shards (tests).
    pub fn plocks_empty(&self, fs_id: &[u8; 16]) -> bool {
        self.ts.plocks_empty(fs_id)
    }

    /// Set, clear or test a POSIX lock at the lock home `server` (`0`: route
    /// by `req.lock.ino`, §9.7, §11.9) of `fs_id`. Finishes with
    /// [`Out::NsdDone`] for `cookie`: status `Busy` when a set conflicts,
    /// `data` the conflict ([`plock_conflict`]) and `size` 1 if there is one.
    /// A withdrawn mount gets no lock (`Denied`), and has none to clear.
    pub fn plock(&mut self, cookie: u64, server: NodeId, fs_id: [u8; 16], req: PlockReq) {
        let withdrawn =
            self.withdrawing.contains_key(&fs_id) || self.withdrawn.contains_key(&fs_id);
        if withdrawn && req.op == plock::SET {
            let clears = req.lock.kind == plock::UNLOCK;
            self.out.push_back(Out::NsdDone {
                cookie,
                status: if clears { TessErr::Ok } else { TessErr::Denied },
                data: plock_conflict(None),
                size: 0,
            });
            return;
        }
        let dst = self.resolve_ino_server(server, &fs_id, req.lock.ino);
        let set = req.op == plock::SET;
        let p = Pending::Plock { cookie, set };
        if let Err(e) = self.call(dst, &Body::Plock(req), Some(&fs_id), &[], p) {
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
        self.dir_call_idemp(cookie, server, fs_id, op, 0, 0, 0, 0);
    }

    /// [`Self::dir_call`] carrying an exactly-once request identity in
    /// [`catalog::EXT_DIROP_REQ`] (§9.8).
    #[allow(clippy::too_many_arguments)]
    pub fn dir_call_idemp(
        &mut self,
        cookie: u64,
        server: NodeId,
        fs_id: [u8; 16],
        op: DirOp,
        req_node: u32,
        req_inc: u32,
        req_seq: u64,
        req_retry: u8,
    ) {
        let p = Pending::Nsd {
            cookie,
            op: Op::DirOp,
        };
        let res = if req_seq != 0 && req_node != 0 {
            let ext = catalog::dirop_req_value(req_node, req_inc, req_seq, req_retry);
            self.call_exts(
                server,
                &Body::DirOp(Box::new(op)),
                Some(&fs_id),
                &[(catalog::EXT_DIROP_REQ, &ext)],
                &[],
                p,
            )
        } else {
            self.call(server, &Body::DirOp(Box::new(op)), Some(&fs_id), &[], p)
        };
        if let Err(e) = res {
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

    /// Ship a batch of same-directory namespace operations (`DirOpBatch`) of
    /// file system `fs_id` to `server`, the directory's metanode (§9.8).
    /// Finishes with [`Out::NsdDone`] for `cookie`, `data` the encoded
    /// [`DirOpBatchReply`].
    pub fn dir_batch_call(
        &mut self,
        cookie: u64,
        server: NodeId,
        fs_id: [u8; 16],
        batch: DirOpBatch,
    ) {
        let p = Pending::Nsd {
            cookie,
            op: Op::DirOpBatch,
        };
        if let Err(e) = self.call(
            server,
            &Body::DirOpBatch(Box::new(batch)),
            Some(&fs_id),
            &[],
            p,
        ) {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: e,
                data: Vec::new(),
                size: 0,
            });
        }
    }

    /// Answer an [`Out::DirBatchServe`].
    pub fn dir_batch_reply(&mut self, to: NodeId, xid: u64, reply: DirOpBatchReply) {
        self.reply(to, xid, &Body::DirOpBatchReply(Box::new(reply)), &[]);
    }

    /// Fail an [`Out::DirBatchServe`] with `err`.
    pub fn dir_batch_reply_err(&mut self, to: NodeId, xid: u64, err: TessErr) {
        let (svc, code) = Op::DirOpBatch.code();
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
                    inc,
                    boot_id,
                    proto,
                }) => {
                    // A restarted peer lost every token it held: recover
                    // its journal before anyone else gets them. If the view
                    // counts it as another incarnation by now, that was done
                    // with the view: what it holds it got since.
                    if self
                        .boots
                        .insert(node, (inc, boot_id))
                        .is_some_and(|(i, b)| i == inc && b != boot_id)
                    {
                        self.ts.saw_restart(node);
                        self.fail_node(node, true);
                    }
                    return Some(Out::Net(Action::Event(Event::PeerUp {
                        node,
                        inc,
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

    fn call_exts(
        &mut self,
        dst: NodeId,
        body: &Body,
        fs_id: Option<&[u8; 16]>,
        exts: &[(u16, &[u8])],
        bulk: &[u8],
        p: Pending,
    ) -> Result<u64, TessErr> {
        let (op, _) = body.op_kind().ok_or(TessErr::Proto)?;
        let (svc, code) = op.code();
        let mut b = encode(body, fs_id)?;
        for &(ty, val) in exts {
            catalog::push_ext(&mut b, ty, val).map_err(|_| TessErr::Proto)?;
        }
        let xid = self.node.call(dst, svc, code, &b, bulk)?;
        self.calls.insert(xid, p);
        Ok(xid)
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
                catalog::ext_part_mask(&exts),
                catalog::ext_dirty_budget(&exts).unwrap_or(0),
                catalog::ext_dirop_req(&exts).unwrap_or((0, 0, 0, 0)),
                catalog::ext_given_seqs(&exts),
                catalog::ext_last_xid(&exts),
            ))
        });
        let Ok((body, fs_id, repliers, part_mask, dirty_want, dirop_req, given, last_xid)) =
            decoded
        else {
            self.reply_err(&r, TessErr::Proto);
            return;
        };
        match (body, fs_id) {
            (Body::TokRevoke(_) | Body::TokReport(_), Some(_)) if self.expelled => {
                self.reply_err(&r, TessErr::Recovering);
            }
            // FSM-only requests (`AllocReport`, `TokWithdraw`): served on the FSM only.
            (Body::AllocReport(_) | Body::TokWithdraw(_), Some(fs)) if !self.is_fsm(&fs) => {
                self.reply_err(&r, TessErr::StaleEpoch);
            }
            (Body::Plock(q), Some(fs)) => {
                let mask = self.serving.get(&fs).copied().unwrap_or(PartMask::NONE);
                if !mask.contains_ino(q.lock.ino) {
                    self.reply_err(&r, TessErr::StaleEpoch);
                    return;
                }
                // From a later view: the inode may have another home in it,
                // that this node has reported to nobody (§15.1).
                if r.mem_epoch > self.node.epoch() {
                    self.reply_err(&r, TessErr::Recovering);
                    return;
                }
                match self
                    .ts
                    .plock_op(fs, r.from, r.xid, q.op == plock::TEST, &q.lock)
                {
                    Ok(conflict) => {
                        let body = Body::PlockReply(PlockReply {
                            conflict: conflict.into_iter().collect(),
                        });
                        self.reply(r.from, r.xid, &body, &[]);
                    }
                    Err(e) => self.reply_err(&r, e),
                }
            }
            (Body::TokReport(t), Some(fs)) => {
                let (mask, min_seq) = part_mask.unwrap_or((PartMask::ALL, 0));
                if self.must_not_report(&r, &fs, mask) {
                    self.hold(r);
                    return;
                }
                self.report_in.insert((r.from, r.xid), (mask, min_seq));
                self.report_fs.insert((r.from, r.xid), fs);
                self.out.push_back(Out::Report {
                    from: r.from,
                    xid: r.xid,
                    fs_id: fs,
                    cursor: t.cursor,
                });
            }
            (Body::AllocReport(a), Some(fs)) => {
                let now = self.now_ns;
                let ts = &self.ts;
                let from = r.from;
                let mgr = self.allocs.entry(fs).or_default();
                let (sum, dirty_grant) = mgr.report_with_budget(
                    from,
                    &a,
                    dirty_want,
                    |k| {
                        ts.holders(&fs, k)
                            .iter()
                            .any(|(n, m)| *n == from && *m != Mode::Nl)
                    },
                    now,
                );
                let others_reserved = mgr.dirty_granted_others(from);
                let held = self.ts.other_xw_alloc_regions(&fs, from);
                let held_ext = (!held.is_empty()).then(|| catalog::alloc_held_value(&held));
                let budget_ext = catalog::dirty_budget_value(dirty_grant);
                let reserved_ext = catalog::dirty_reserved_value(others_reserved);
                let mut exts: Vec<(u16, &[u8])> = Vec::new();
                if let Some(ref ext) = held_ext {
                    exts.push((catalog::EXT_ALLOC_HELD, ext.as_slice()));
                }
                if dirty_grant > 0 {
                    exts.push((catalog::EXT_DIRTY_BUDGET, &budget_ext));
                }
                if others_reserved > 0 {
                    exts.push((catalog::EXT_DIRTY_RESERVED, &reserved_ext));
                }
                if exts.is_empty() {
                    self.reply(r.from, r.xid, &Body::AllocReportReply(sum), &[]);
                } else {
                    self.reply_ext(r.from, r.xid, &Body::AllocReportReply(sum), &exts, &[]);
                }
            }
            (Body::TokAcquire(a), Some(fs)) => {
                let mask = self.serving.get(&fs).copied().unwrap_or(PartMask::NONE);
                let Some(first) = a.keys.first() else {
                    self.reply_err(&r, TessErr::Proto);
                    return;
                };
                if !mask.contains_key(&first.key) {
                    self.reply_err(&r, TessErr::StaleEpoch);
                    return;
                }
                // A node in a newer view may have given the token back after
                // it wrote past a disk that is down there. The one that asks
                // may not know that view, and would read that disk (§12.3).
                if self.node.view_behind() {
                    self.reply_err(&r, TessErr::Recovering);
                    return;
                }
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
                // Behind the view of the node, it may be the FSM no more.
                if r.mem_epoch > self.node.epoch() {
                    self.reply_err(&r, TessErr::StaleEpoch);
                    return;
                }
                // Not while the FSM's own table is still collecting live reports.
                if self
                    .ts
                    .rebuild(&fs)
                    .is_some_and(|rb| !rb.pending.is_empty())
                {
                    self.reply_err(&r, TessErr::Recovering);
                    return;
                }
                self.forget_alloc_of(r.from, Some(fs));
                self.start_recover(fs, r.from, false, false, r.xid, Some((r.from, r.xid)));
            }
            (Body::TokRecovered(m), Some(fs)) => {
                let valid_fsm = self
                    .roles
                    .get(&fs)
                    .is_some_and(|role| role.token_server == r.from);
                if !valid_fsm || !self.is_token_server(&fs) {
                    self.reply_err(&r, TessErr::StaleEpoch);
                    return;
                }
                // Too early to act on: this node puts the failed one into
                // recovery with the view, or when the FSM reports.
                if r.mem_epoch > self.node.epoch()
                    || self
                        .ts
                        .rebuild(&fs)
                        .is_some_and(|rb| rb.pending.contains(&r.from))
                {
                    self.hold(r);
                    return;
                }
                // Sent again, its answer lost: the node may be back, and
                // hold tokens granted since (§15.1).
                // Ids of another boot are far apart.
                let void = self
                    .asked_held
                    .get(&(fs, m.node))
                    .is_some_and(|&(n, x)| n == r.from && r.xid < x && x - r.xid < 1 << 31);
                if !void {
                    self.ts.told_recovered(fs, m.node);
                }
                self.reply(r.from, r.xid, &Body::TokRecoveredReply(Empty {}), &[]);
            }
            (Body::TokFreezeWithdraw(m), Some(fs)) => {
                let valid_fsm = self
                    .roles
                    .get(&fs)
                    .is_some_and(|role| role.token_server == r.from);
                if !valid_fsm || !self.is_token_server(&fs) {
                    self.reply_err(&r, TessErr::StaleEpoch);
                    return;
                }
                if self.node.epoch() < m.min_epoch {
                    self.hold(r);
                    return;
                }
                // What the node held is not known here yet: it may have held
                // anything. Not to wait for the reports: a withdrawn node
                // sends its own only when the FSM took the withdraw.
                let unknown = self.ts.awaits_reports(&fs);
                if unknown {
                    self.ts.mark_blind(fs, m.node);
                }
                if Some(r.from) != self.node.local() {
                    self.forget_fsm_answer(&fs, r.from);
                }
                self.asked_held.insert((fs, m.node), (r.from, r.xid));
                self.ts.restart_known(&fs, m.node);
                if let Some(last) = last_xid {
                    self.ts.void_plocks(fs, m.node, last);
                }
                self.forget_alloc_of(m.node, Some(fs));
                let held = self.local_holds_any(&fs, m.node)
                    || self.ts.recovering_nodes(&fs).contains(&m.node);
                let mut xw_inos = self.local_xw_range_inos(&fs, m.node);
                xw_inos.truncate(65_536);
                // Also if it held nothing: a withdrawn mount asks for tokens
                // again without one of the FSM, and takes a grant for a sign
                // that its journal was replayed (§15.5).
                self.ts.freeze_recovery(fs, m.node);
                self.reply(
                    r.from,
                    r.xid,
                    &Body::TokFreezeWithdrawReply(TokFreezeReply { held, xw_inos }),
                    &[],
                );
            }
            (Body::TokRelinquish(x), Some(fs)) => {
                let mask = self.serving.get(&fs).copied().unwrap_or(PartMask::NONE);
                if mask.is_empty() {
                    self.reply_err(&r, TessErr::StaleEpoch);
                    return;
                }
                let mut keys = Vec::new();
                let mut seqs = Vec::new();
                for (i, k) in x.keys.into_iter().enumerate() {
                    if mask.contains_key(&k.0) {
                        keys.push(k);
                        seqs.extend(given.as_ref().and_then(|g| g.get(i)));
                    }
                }
                if !keys.is_empty() {
                    let seqs = (seqs.len() == keys.len()).then_some(seqs.as_slice());
                    self.ts
                        .relinquish(fs, r.from, &TokRelinquish { keys }, seqs);
                }
                self.reply(r.from, r.xid, &Body::TokRelinquishReply(Empty {}), &[]);
            }
            // The holder of a revoke sent from here is still at it: not
            // silent (only the holder it was sent to counts).
            (Body::TokRevokeBusy(b), _) => {
                let now = self.now_ns;
                if let Some((holder, _, _, heard)) = self.revokes.get_mut(&b.xid)
                    && *holder == r.from
                {
                    *heard = now;
                }
                self.reply(r.from, r.xid, &Body::TokRevokeBusyReply(Empty {}), &[]);
            }
            (Body::TokRevoke(v), Some(fs)) => {
                self.revokes_in.insert((r.from, r.xid), fs);
                self.out.push_back(Out::Revoke {
                    from: r.from,
                    xid: r.xid,
                    fs_id: fs,
                    key: v.key,
                    want_mode: v.want_mode,
                    ticket: v.ticket,
                    range: v.range,
                });
            }
            (Body::DirOp(op), Some(fs_id)) => self.out.push_back(Out::DirServe {
                from: r.from,
                xid: r.xid,
                fs_id,
                op,
                req_node: dirop_req.0,
                req_inc: dirop_req.1,
                req_seq: dirop_req.2,
                req_retry: dirop_req.3,
            }),
            (Body::DirOpBatch(batch), Some(fs_id)) => self.out.push_back(Out::DirBatchServe {
                from: r.from,
                xid: r.xid,
                fs_id,
                batch,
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
            (Body::NsdSettle(m), _) => {
                self.serve_at(&r, ServeOp::Settle, m.nsd_id, m.xid, 0, Vec::new());
            }
            (Body::NsdDiscard(m), _) => {
                self.serve(
                    &r,
                    ServeOp::Discard,
                    m.nsd_id,
                    m.sector,
                    m.nsect,
                    Vec::new(),
                );
            }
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
        let Some(off) = sector.checked_mul(SECTOR) else {
            self.reply_err(r, TessErr::Range);
            return;
        };
        self.serve_at(r, op, nsd_id, off, nsect, data);
    }

    /// [`Services::serve`] with `off` as [`Out::Serve`] has it.
    fn serve_at(
        &mut self,
        r: &Request,
        op: ServeOp,
        nsd_id: [u8; 16],
        off: u64,
        nsect: u32,
        data: Vec<u8>,
    ) {
        // A write to settle may run though its disk is not served any more.
        if op != ServeOp::Settle && self.served.nsds.iter().all(|d| d.nsd_id != nsd_id) {
            self.reply_err(r, TessErr::NotServed);
            return;
        }
        let len = u64::from(nsect) * SECTOR;
        let Ok(len) = u32::try_from(len) else {
            self.reply_err(r, TessErr::Range);
            return;
        };
        self.out.push_back(Out::Serve {
            from: r.from,
            xid: r.xid,
            mem_epoch: r.mem_epoch,
            op,
            nsd_id,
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
                ServeOp::Settle => Op::NsdSettle,
                ServeOp::Discard => Op::NsdDiscard,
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
            ServeOp::Settle => (Body::NsdSettleReply(Empty {}), &[][..]),
            ServeOp::Discard => (Body::NsdDiscardReply(Empty {}), &[][..]),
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
                .reply_split(from, xid, svc, code, &b, data, len, Some(crc), 0),
            Err(_) => self
                .node
                .reply(from, xid, svc, code, TessErr::Proto, &[], &[]),
        }
    }

    /// Answer an [`Out::Revoke`] with an encoded `TokRevokeReply`.
    pub fn tok_revoke_reply(&mut self, from: NodeId, xid: u64, reply: &[u8]) {
        // Expelled since it came, or still: the tokens of then are forgotten.
        // So are those of a mount that withdraws.
        let fs = self.revokes_in.remove(&(from, xid));
        if self.expelled || fs.is_none_or(|f| self.withdrawing.contains_key(&f)) {
            self.tok_revoke_refuse(from, xid);
            return;
        }
        let (svc, code) = Op::TokRevoke.code();
        self.node
            .reply(from, xid, svc, code, TessErr::Ok, reply, &[]);
    }

    // ---- outgoing calls ---------------------------------------------------

    /// The request's xid on the wire (0: not sent).
    fn nsd_call(&mut self, cookie: u64, server: NodeId, body: Body, bulk: &[u8]) -> u64 {
        let op = body.op_kind().map_or(Op::NsdRead, |(o, _)| o);
        match self.call(server, &body, None, bulk, Pending::Nsd { cookie, op }) {
            Ok(xid) => xid,
            Err(e) => {
                self.out.push_back(Out::NsdDone {
                    cookie,
                    status: e,
                    data: Vec::new(),
                    size: 0,
                });
                0
            }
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

    /// Write `data` at byte `off` (both sector-aligned). Returns the xid it
    /// went out with (0: not sent).
    pub fn nsd_write(
        &mut self,
        cookie: u64,
        server: NodeId,
        nsd_id: [u8; 16],
        off: u64,
        data: &[u8],
    ) -> u64 {
        let body = Body::NsdWrite(NsdWrite {
            nsd_id,
            sector: off / SECTOR,
            nsect: (data.len() as u64 / SECTOR) as u32,
            flags: 0,
            class: IoClass::Meta,
            data: DataLoc::Tcp,
            data_crc: crc32c(data),
        });
        self.nsd_call(cookie, server, body, data)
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
    ) -> u64 {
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
            return self.nsd_call(cookie, server, body, data);
        }
        let Ok(bulk_len) = u32::try_from(data.len()) else {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: TessErr::Proto,
                data: Vec::new(),
                size: 0,
            });
            return 0;
        };
        let (svc, code) = Op::NsdWrite.code();
        let res = encode(&body, None).and_then(|b| {
            self.node.call_split(
                server,
                svc,
                code,
                &b,
                data,
                bulk_len,
                Some(data_crc),
                cookie,
            )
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
                xid
            }
            Err(e) => {
                self.out.push_back(Out::NsdDone {
                    cookie,
                    status: e,
                    data: Vec::new(),
                    size: 0,
                });
                0
            }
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
        self.alloc_report_with_budget(cookie, server, fs_id, r, 0);
    }

    /// [`Self::alloc_report`] carrying an unreserved dirty-data block budget
    /// request in [`catalog::EXT_DIRTY_BUDGET`] (§10.6, §10.7).
    pub fn alloc_report_with_budget(
        &mut self,
        cookie: Option<u64>,
        server: NodeId,
        fs_id: [u8; 16],
        r: tess_proto::msg::AllocReport,
        dirty_want: u64,
    ) {
        let dst = self.resolve_fsm(server, &fs_id);
        let p = match cookie {
            Some(cookie) => Pending::Nsd {
                cookie,
                op: Op::AllocReport,
            },
            None => Pending::Ignore,
        };
        let res = if dirty_want > 0 {
            let ext = catalog::dirty_budget_value(dirty_want);
            self.call_exts(
                dst,
                &Body::AllocReport(r),
                Some(&fs_id),
                &[(catalog::EXT_DIRTY_BUDGET, &ext)],
                &[],
                p,
            )
        } else {
            self.call(dst, &Body::AllocReport(r), Some(&fs_id), &[], p)
        };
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

    /// Ask whether write `xid` of this node, its outcome unknown (a timeout,
    /// a lost connection), has ended (§13.5).
    pub fn nsd_settle(&mut self, cookie: u64, server: NodeId, nsd_id: [u8; 16], xid: u64) {
        self.nsd_call(
            cookie,
            server,
            Body::NsdSettle(NsdSettle { nsd_id, xid }),
            &[],
        );
    }

    pub fn nsd_info(&mut self, cookie: u64, server: NodeId, nsd_id: [u8; 16]) {
        self.nsd_call(cookie, server, Body::NsdInfo(NsdInfo { nsd_id }), &[]);
    }

    /// Discard (UNMAP/TRIM) `len` bytes starting at `off` on `nsd_id`
    /// (§13.5, §18.2). Returns the request `xid` (0 if rejected locally).
    pub fn nsd_discard(
        &mut self,
        cookie: u64,
        server: NodeId,
        nsd_id: [u8; 16],
        off: u64,
        len: u32,
    ) -> u64 {
        if !off.is_multiple_of(SECTOR) || !u64::from(len).is_multiple_of(SECTOR) || len == 0 {
            self.out.push_back(Out::NsdDone {
                cookie,
                status: TessErr::Range,
                data: Vec::new(),
                size: 0,
            });
            return 0;
        }
        self.nsd_call(
            cookie,
            server,
            Body::NsdDiscard(NsdDiscard {
                nsd_id,
                sector: off / SECTOR,
                nsect: len / SECTOR as u32,
            }),
            &[],
        )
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
        let dst = self.resolve_key_server(server, &fs_id, &key);
        let extras = if server == 0 {
            extras
                .into_iter()
                .filter(|(ek, _)| self.resolve_key_server(0, &fs_id, ek) == dst)
                .collect()
        } else {
            extras
        };
        let local = self.node.local().unwrap_or(0);
        let mut op = Acquire::new(key, mode, dst, local, self.epochs(), cookie)
            .with_range(required, desired)
            .with_extras(extras);
        let step = op.start();
        let after_withdraw = self.withdrawn.contains_key(&fs_id);
        self.acquires.insert(
            cookie,
            AcqState {
                op,
                fs_id,
                after_withdraw,
            },
        );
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
        let dst = self.resolve_key_server(server, &fs_id, &key);
        let local = self.node.local().unwrap_or(0);
        let mut op = Acquire::new(key, mode, dst, local, self.epochs(), cookie).with_ship();
        let step = op.start();
        let after_withdraw = self.withdrawn.contains_key(&fs_id);
        self.acquires.insert(
            cookie,
            AcqState {
                op,
                fs_id,
                after_withdraw,
            },
        );
        self.run(cookie, step);
    }

    fn run(&mut self, cookie: u64, step: Step) {
        let mut step = step;
        loop {
            // A holder in a newer view may have written past a disk that is
            // down there. Behind that view this node would hand the token on
            // to one that has not heard of it either (§12.3). It asks again
            // when it is there; the manager is not told what was given up, so
            // it sends the next one to the holder, who names the view.
            if matches!(step, Step::Granted { .. } | Step::Send(_)) && self.node.view_behind() {
                step = Step::Failed(TessErr::Recovering);
            }
            match step {
                Step::Granted { seq, .. } if self.outdated(cookie, seq) => {
                    step = Step::Failed(TessErr::Recovering);
                }
                Step::Granted { mode, seq, range } => {
                    if let Some(a) = self.acquires.get(&cookie).filter(|a| a.after_withdraw)
                        && let Some(replayed) = self.withdrawn.get_mut(&a.fs_id)
                    {
                        *replayed = true;
                    }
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
                                    self.revokes.insert(xid, (rpc.dst, fs_id, now, now));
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

    /// Whether this node reported to a later manager of `key` since `seq`
    /// was granted: that one does not know of it (§15.2).
    fn below_floor(&self, fs: &[u8; 16], key: &TokenKey, seq: u64) -> bool {
        let floor = self
            .floors
            .get(fs)
            .and_then(|f| f.get(shard_of_key(key)).copied());
        floor.is_some_and(|f| seq < f)
    }

    fn outdated(&self, cookie: u64, seq: u64) -> bool {
        self.acquires.get(&cookie).is_some_and(|a| {
            self.withdrawing.contains_key(&a.fs_id) || self.below_floor(&a.fs_id, &a.op.key(), seq)
        })
    }

    fn finish_acquire(&mut self, cookie: u64) {
        let Some(mut a) = self.acquires.remove(&cookie) else {
            return;
        };
        let mut extras = core::mem::take(&mut a.op.granted_extra);
        // Behind a newer view none is kept, like the token asked for. Nor is
        // it given back: the mount may hold the key from before in a lower
        // mode, which the manager would forget too. A revoke clears it up.
        let behind = self.node.view_behind();
        extras.retain(|(k, _, seq)| !behind && !self.below_floor(&a.fs_id, k, *seq));
        a.op.granted_extra = extras;
        if !a.op.granted_extra.is_empty() {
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

    /// This node is expelled ([`Services::expelled`]). To be called before
    /// its mounts forget their tokens.
    pub fn expel(&mut self) {
        // Never a member since the module was loaded: it had no tokens, and
        // will not come back as another incarnation than the first.
        self.expelled = self.node.epoch() > 0;
        for wanted in self.replaying.values_mut() {
            *wanted = false;
        }
        self.recover_wait.clear();
        self.recovering_fsm.clear();
        self.forget_asked();
        self.withdraws_done();
    }

    /// Revokes and report questions not answered yet are of the last life of
    /// this node: what it holds in the next one is no answer to them.
    fn forget_asked(&mut self) {
        self.revokes_in.clear();
        self.report_fs.clear();
        self.report_in.clear();
    }

    /// Refuse a revoke (`Recovering`): this node's mount of its file
    /// system withdrew and waits for its journal to be recovered, so it
    /// must not say it holds nothing (the server keeps its entries).
    pub fn tok_revoke_refuse(&mut self, from: NodeId, xid: u64) {
        self.revokes_in.remove(&(from, xid));
        let (svc, code) = Op::TokRevoke.code();
        self.node
            .reply(from, xid, svc, code, TessErr::Recovering, &[], &[]);
    }

    /// This node failed as a whole: its journals are replayed for that.
    fn withdraws_done(&mut self) {
        self.withdrawn.clear();
        self.withdrawing.clear();
        self.calls
            .retain(|_, p| !matches!(p, Pending::Withdraw { .. }));
    }

    /// This node's mount of `fs_id` withdraws (§15.5). To be called before
    /// it forgets its tokens or is hidden from revokes: from now on they are
    /// refused. [`Services::tok_withdraw`] follows once it writes no more.
    pub fn withdraw_begin(&mut self, fs_id: [u8; 16]) {
        self.withdrawn.remove(&fs_id);
        self.withdrawing.insert(fs_id, Withdrawing::default());
    }

    /// This node's mount of `fs_id` withdrew (§15.5) and writes no more: ask
    /// its token server to recover its journal and free its tokens. Repeated
    /// at every tick until acknowledged.
    pub fn tok_withdraw(&mut self, server: NodeId, fs_id: [u8; 16]) {
        if self.withdrawn.contains_key(&fs_id) {
            return;
        }
        let dst = self.resolve_fsm(server, &fs_id);
        // A manager in the view this node heard of, which has its report, would
        // not learn of a recovery of the view before (§15.5).
        if self.node.view_behind() {
            self.withdrawing.entry(fs_id).or_default().stopped = true;
            return;
        }
        let xid = self
            .call(
                dst,
                &Body::TokWithdraw(tess_proto::msg::TokWithdraw { reason: 0 }),
                Some(&fs_id),
                &[],
                Pending::Withdraw { fs_id, fsm: dst },
            )
            .unwrap_or(0);
        let w = self.withdrawing.entry(fs_id).or_default();
        w.stopped = true;
        w.sent = Some(SentWithdraw {
            fsm: dst,
            epoch: self.node.epoch(),
            at_ns: self.now_ns,
            xid,
        });
    }

    fn repeat_withdraws(&mut self) {
        let mut due = Vec::new();
        for (fs, w) in &self.withdrawing {
            let fsm = self.resolve_fsm(0, fs);
            let waits = w.sent.is_some_and(|s| {
                (s.fsm, s.epoch) == (fsm, self.node.epoch())
                    && self.now_ns.saturating_sub(s.at_ns) < WITHDRAW_EVERY_NS
            });
            if w.stopped && !waits {
                due.push(*fs);
            }
        }
        for fs in due {
            self.tok_withdraw(0, fs);
        }
    }

    /// Whether the token server took this node's withdraw of `fs_id`
    /// (it recovers the journal; revokes may be answered from now on).
    pub fn withdraw_acked(&self, fs_id: &[u8; 16]) -> bool {
        self.withdrawn.contains_key(fs_id)
    }

    /// Whether a withdraw of `fs_id` is not acknowledged yet, its mount
    /// gone or not: a new mount must wait.
    pub fn withdraw_pending(&self, fs_id: &[u8; 16]) -> bool {
        self.withdrawing.contains_key(fs_id)
    }

    /// The withdrawn mount of `fs_id` is gone (unmounted). If its withdraw
    /// is not acknowledged yet, that goes on.
    pub fn withdraw_forget(&mut self, fs_id: &[u8; 16]) {
        if let Some(w) = self.withdrawing.get_mut(fs_id) {
            w.stopped = true;
            w.gone = true;
        } else if self.withdrawn.remove(fs_id).is_some() {
            // An answer still on its way is none to the next mount.
            self.calls
                .retain(|_, p| !matches!(p, Pending::Withdraw { fs_id: f, .. } if f == fs_id));
        }
    }

    /// Give tokens of `fs_id` back whole, each key with the grant given back
    /// (`TokRelinquish`), fire and forget. With `server == 0`, routes each
    /// key to its current token shard (§9.7).
    pub fn tok_relinquish(&mut self, server: NodeId, fs_id: [u8; 16], given: Vec<(TokenKey, u64)>) {
        // The replay of its journal releases them, not before.
        if self.withdrawing.contains_key(&fs_id) {
            return;
        }
        let mut by_dst: BTreeMap<NodeId, Vec<(TokenKey, u64)>> = BTreeMap::new();
        if server != 0 {
            by_dst.insert(server, given);
        } else {
            for (k, seq) in given {
                let dst = self.resolve_key_server(0, &fs_id, &k);
                if dst != 0 {
                    by_dst.entry(dst).or_default().push((k, seq));
                }
            }
        }
        for (dst, mut given) in by_dst {
            while !given.is_empty() {
                let rest = given.split_off(given.len().min(tess_proto::msg::MAX_RELINQUISH));
                let (r, seqs) = relinquish_of(given);
                let _ = self.call_exts(
                    dst,
                    &Body::TokRelinquish(r),
                    Some(&fs_id),
                    &[(catalog::EXT_GIVEN_SEQS, &catalog::given_seqs_value(&seqs))],
                    &[],
                    Pending::Ignore,
                );
                given = rest;
            }
        }
    }

    /// Forget a call whose waiter gave up: no output will mention `cookie`.
    pub fn cancel(&mut self, cookie: u64) {
        self.acquires.remove(&cookie);
        // Extras nobody will install: the server counts them held.
        if let Some((server, fs_id, ex)) = self.extras_done.remove(&cookie) {
            let given = ex.into_iter().map(|(k, _, seq)| (k, seq)).collect();
            self.tok_relinquish(server, fs_id, given);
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
            Pending::Withdraw { fs_id, fsm } => {
                // One replaced meanwhile will not replay the journal.
                let current = self.roles.get(&fs_id).is_none_or(|r| r.token_server == fsm);
                // Asked twice, the FSM takes the second for another withdraw
                // if the first is over: only the last answer counts. Nor does
                // one count that was asked for in another view, or comes from
                // a newer one: a manager this node still answers may not have
                // been told (§15.5).
                let last = self
                    .withdrawing
                    .get(&fs_id)
                    .and_then(|w| w.sent)
                    .is_some_and(|s| (s.xid, s.epoch) == (xid, self.node.epoch()));
                if status == TessErr::Ok
                    && current
                    && last
                    && !self.node.view_behind()
                    && let Some(w) = self.withdrawing.remove(&fs_id)
                {
                    if !w.gone {
                        self.withdrawn.insert(fs_id, false);
                    }
                    self.calls.retain(
                        |_, p| !matches!(p, Pending::Withdraw { fs_id: f, .. } if *f == fs_id),
                    );
                }
            }
            Pending::RecNotify { fs_id, node, dst } => {
                self.rec_inflight.remove(&(fs_id, node, dst));
                if status == TessErr::Ok
                    && let Some(wait) = self.rec_notify.get_mut(&(fs_id, node))
                {
                    wait.remove(&dst);
                    if wait.is_empty() {
                        self.rec_notify.remove(&(fs_id, node));
                    }
                }
            }
            Pending::FreezeWithdraw { fs_id, node, dst } => {
                let mut done = false;
                let mut got_xw = Vec::new();
                if let Some(wc) = self.withdraw_coord.get_mut(&(fs_id, node)) {
                    wc.inflight.remove(&dst);
                    if status == TessErr::Ok
                        && let Ok((Body::TokFreezeWithdrawReply(rep), _)) =
                            Body::decode_for(Op::TokFreezeWithdraw, Kind::Reply, status, body)
                    {
                        wc.any_held |= rep.held;
                        got_xw = rep.xw_inos;
                        wc.waiting.remove(&dst);
                        done = wc.waiting.is_empty();
                    }
                }
                if !got_xw.is_empty() {
                    let entry = self.recover_xw.entry((fs_id, node)).or_default();
                    for ino in got_xw {
                        entry.insert(ino);
                    }
                }
                if done {
                    self.finish_withdraw_freeze(fs_id, node);
                }
            }
            Pending::AskFsm { fs_id } => {
                if status != TessErr::Ok {
                    return;
                }
                let known = Body::decode_for(Op::TokReport, Kind::Reply, status, body)
                    .ok()
                    .and_then(|(_, rest)| catalog::ext_recovery(&catalog::parse_exts(rest).ok()?));
                match known {
                    // Not at this view yet: the next tick asks again.
                    Some(k) if k.epoch != self.node.epoch() || !k.fsm => {}
                    Some(k) => {
                        self.unsure.remove(&fs_id);
                        self.keep_recovering(fs_id, &k.nodes, PartMask::NONE);
                    }
                    // An older FSM: its notices have to do.
                    None => {
                        self.unsure.remove(&fs_id);
                    }
                }
            }
            Pending::Report { fs_id, node } => {
                self.reporting.remove(&(fs_id, node));
                let decoded = Body::decode_for(Op::TokReport, Kind::Reply, status, body);
                let exts = decoded
                    .as_ref()
                    .ok()
                    .and_then(|(_, rest)| catalog::parse_exts(rest).ok())
                    .unwrap_or_default();
                let known = catalog::ext_recovery(&exts);
                let last_xid = catalog::ext_last_xid(&exts).unwrap_or(0);
                let fsm = self.roles.get(&fs_id).map_or(0, |r| r.token_server);
                // The FSM does not know itself yet, or a withdrawn member
                // takes this node for the FSM: ask again.
                let early = known.as_ref().is_some_and(|k| {
                    (node == fsm
                        && Some(node) != self.node.local()
                        && (k.epoch != self.node.epoch() || !k.fsm))
                        || (k.withdrawn && !self.is_fsm(&fs_id))
                });
                if status == TessErr::Ok
                    && !early
                    && let Ok((Body::TokReportReply(m), _)) = decoded
                {
                    if !self.report_cursor.contains_key(&(fs_id, node)) {
                        self.ts.report_anew(fs_id, node);
                    }
                    if m.next_cursor.is_none()
                        && let Some(k) = known
                    {
                        self.note_recovery(fs_id, node, &k, last_xid);
                    }
                    let srv_mask = self.serving.get(&fs_id).copied().unwrap_or(PartMask::NONE);
                    if let Some(rb_mask) = self
                        .ts
                        .rebuild(&fs_id)
                        .filter(|rb| rb.pending.contains(&node))
                        .map(|rb| rb.mask)
                    {
                        let accept = srv_mask.inter(rb_mask);
                        for l in &m.plocks {
                            if accept.contains_ino(l.ino) {
                                self.ts.plock_apply(fs_id, node, l);
                            }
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
                            self.start_replays();
                            self.send_withdraw_freezes();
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
                        Ok(
                            Body::NsdWriteReply(_)
                            | Body::NsdFlushReply(_)
                            | Body::NsdSettleReply(_)
                            | Body::NsdDiscardReply(_),
                        ) => {}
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
                        Ok(Body::DirOpBatchReply(m)) => {
                            if let Out::NsdDone { data, status, .. } = &mut done {
                                match tess_proto::wire::Wire::to_vec(&m) {
                                    Ok(v) => *data = v,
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

    // ---- Phase 2: per-shard token server & lockless fast-path bridges ----

    pub fn take_tok_shard(&mut self, idx: usize) -> Option<Box<TokShard>> {
        self.ts.take_shard(idx)
    }

    pub fn put_tok_shard(&mut self, idx: usize, shard: Box<TokShard>) {
        self.ts.put_shard(idx, shard);
    }

    pub fn detach_conn_ciphers(&mut self, conn: ConnId) -> Option<(ConnTxCipher, ConnRxCipher)> {
        self.node.detach_conn_ciphers(conn)
    }

    pub fn dispatch_verified(
        &mut self,
        conn: ConnId,
        h: tess_proto::frame::RpcHeader,
        body: &[u8],
        bulk: &[u8],
        now_ns: u64,
    ) {
        self.now_ns = now_ns;
        self.node.dispatch_verified(conn, h, body, bulk, now_ns);
    }

    pub fn touch_conn(&mut self, conn: ConnId, last_recv_ns: u64, seen_epoch: u64) {
        self.node.touch_conn(conn, last_recv_ns, seen_epoch);
    }

    pub fn peer_conns_snapshot(&self) -> crate::net::PeerConnsSnap {
        self.node.peer_conns_snapshot()
    }
}

/// Fast-path classification of a verified `Svc::Tok` request: returns the
/// single shard index (`0..64` partition or `64` FSM) when every key in the
/// request belongs to that shard and can execute under its per-shard mutex
/// without taking `tm.lock` (§9.7, §11.10).
pub fn classify_tok_fast(op: u16, body: &[u8]) -> Option<usize> {
    let op_enum = Op::from_code(tess_proto::frame::Svc::Tok, op).ok()?;
    match op_enum {
        Op::TokAcquire => {
            let (Body::TokAcquire(a), rest) =
                Body::decode_for(Op::TokAcquire, Kind::Request, TessErr::Ok, body).ok()?
            else {
                return None;
            };
            let exts = catalog::parse_exts(rest).ok()?;
            catalog::ext_fs_id(&exts)?;
            let first = a.keys.first()?;
            let sid = shard_of_key(&first.key);
            if a.keys.iter().all(|k| shard_of_key(&k.key) == sid) {
                Some(sid)
            } else {
                None
            }
        }
        Op::TokRelinquish => {
            let (Body::TokRelinquish(r), rest) =
                Body::decode_for(Op::TokRelinquish, Kind::Request, TessErr::Ok, body).ok()?
            else {
                return None;
            };
            let exts = catalog::parse_exts(rest).ok()?;
            catalog::ext_fs_id(&exts)?;
            let first = r.keys.first()?;
            let sid = shard_of_key(&first.0);
            if r.keys.iter().all(|(k, _, _)| shard_of_key(k) == sid) {
                Some(sid)
            } else {
                None
            }
        }
        Op::Plock => {
            let (Body::Plock(q), rest) =
                Body::decode_for(Op::Plock, Kind::Request, TessErr::Ok, body).ok()?
            else {
                return None;
            };
            let exts = catalog::parse_exts(rest).ok()?;
            catalog::ext_fs_id(&exts)?;
            Some(shard_of_key(&TokenKey::Flock { ino: q.lock.ino }))
        }
        _ => None,
    }
}

/// Execute a single-shard `TokAcquire`, `TokRelinquish` or `Plock` request
/// directly on `shard` under its per-shard mutex (zero `tm.lock`, §9.7).
/// Returns `(status, reply_body_bytes)` ready to be framed and sealed on the
/// connection's `ConnTxCipher`.
pub fn handle_tok_shard_fast(
    shard: &mut TokShard,
    op: u16,
    from: NodeId,
    xid: u64,
    epoch: u64,
    body: &[u8],
) -> (TessErr, Vec<u8>) {
    let err_body = || {
        Body::Error(tess_proto::types::ErrInfo {
            hint_node: 0,
            hint_epochs: Epochs {
                mem: epoch,
                role: 0,
            },
        })
        .encode()
        .unwrap_or_default()
    };
    let Ok(op_enum) = Op::from_code(tess_proto::frame::Svc::Tok, op) else {
        return (TessErr::Proto, err_body());
    };
    let Ok((decoded, rest)) = Body::decode_for(op_enum, Kind::Request, TessErr::Ok, body) else {
        return (TessErr::Proto, err_body());
    };
    let Ok(exts) = catalog::parse_exts(rest) else {
        return (TessErr::Proto, err_body());
    };
    let Some(fs) = catalog::ext_fs_id(&exts) else {
        return (TessErr::Proto, err_body());
    };
    // `epoch` was looked at before the shard was locked: another view may have
    // come since.
    if !shard.serves_at(&fs, epoch) {
        return (TessErr::StaleEpoch, err_body());
    }
    let repliers = catalog::ext_repliers(&exts);
    match decoded {
        Body::TokAcquire(a) => {
            let g = shard.acquire_from(fs, from, &a, repliers.as_deref());
            match Body::TokAcquireReply(g).encode() {
                Ok(b) => (TessErr::Ok, b),
                Err(_) => (TessErr::Proto, err_body()),
            }
        }
        Body::TokRelinquish(x) => {
            let given = catalog::ext_given_seqs(&exts);
            shard.relinquish(fs, from, &x, given.as_deref());
            match Body::TokRelinquishReply(Empty {}).encode() {
                Ok(b) => (TessErr::Ok, b),
                Err(_) => (TessErr::Proto, err_body()),
            }
        }
        Body::Plock(q) => {
            let conflict = match shard.plock_op(fs, from, xid, q.op == plock::TEST, &q.lock) {
                Ok(c) => c,
                Err(e) => return (e, err_body()),
            };
            match Body::PlockReply(PlockReply {
                conflict: conflict.into_iter().collect(),
            })
            .encode()
            {
                Ok(b) => (TessErr::Ok, b),
                Err(_) => (TessErr::Proto, err_body()),
            }
        }
        _ => (TessErr::Proto, err_body()),
    }
}

/// Decoded fast-path NSD request (for lockless server dispatch, §13.5).
#[derive(Debug, Clone, Copy)]
pub struct FastNsdReq {
    pub op: ServeOp,
    pub nsd_id: [u8; 16],
    pub off: u64,
    pub size: u64,
    pub data_crc: u32,
}

/// Decode a verified `Svc::Nsd` request body outside `tm.lock`.
pub fn decode_nsd_fast_req(op: u16, body: &[u8], bulk_len: u32) -> Result<FastNsdReq, TessErr> {
    let op_enum = Op::from_code(tess_proto::frame::Svc::Nsd, op).map_err(|_| TessErr::Proto)?;
    let (decoded, rest) =
        Body::decode_for(op_enum, Kind::Request, TessErr::Ok, body).map_err(|_| TessErr::Proto)?;
    let _exts = catalog::parse_exts(rest).map_err(|_| TessErr::Proto)?;
    match decoded {
        Body::NsdRead(m) => {
            let len = u64::from(m.nsect) * SECTOR;
            let off = m.sector.checked_mul(SECTOR).ok_or(TessErr::Proto)?;
            Ok(FastNsdReq {
                op: ServeOp::Read,
                nsd_id: m.nsd_id,
                off,
                size: len,
                data_crc: 0,
            })
        }
        Body::NsdWrite(m) => {
            let len = u64::from(m.nsect) * SECTOR;
            if u64::from(bulk_len) != len || m.data != DataLoc::Tcp {
                return Err(TessErr::Proto);
            }
            let off = m.sector.checked_mul(SECTOR).ok_or(TessErr::Proto)?;
            Ok(FastNsdReq {
                op: ServeOp::Write,
                nsd_id: m.nsd_id,
                off,
                size: len,
                data_crc: m.data_crc,
            })
        }
        Body::NsdFlush(m) => Ok(FastNsdReq {
            op: ServeOp::Flush,
            nsd_id: m.nsd_id,
            off: 0,
            size: 0,
            data_crc: 0,
        }),
        Body::NsdInfo(m) => Ok(FastNsdReq {
            op: ServeOp::Info,
            nsd_id: m.nsd_id,
            off: 0,
            size: 0,
            data_crc: 0,
        }),
        Body::NsdSettle(m) => Ok(FastNsdReq {
            op: ServeOp::Settle,
            nsd_id: m.nsd_id,
            off: m.xid,
            size: 0,
            data_crc: 0,
        }),
        Body::NsdDiscard(m) => {
            let len = u64::from(m.nsect) * SECTOR;
            let off = m.sector.checked_mul(SECTOR).ok_or(TessErr::Proto)?;
            Ok(FastNsdReq {
                op: ServeOp::Discard,
                nsd_id: m.nsd_id,
                off,
                size: len,
                data_crc: 0,
            })
        }
        _ => Err(TessErr::Proto),
    }
}

/// Decode a verified `Svc::Nsd` reply outside `tm.lock`, returning `(status, size)`.
pub fn decode_nsd_fast_reply(
    op: u16,
    status: TessErr,
    body: &[u8],
    bulk_len: u32,
) -> (TessErr, u64) {
    if status != TessErr::Ok {
        return (status, 0);
    }
    let Ok(op_enum) = Op::from_code(tess_proto::frame::Svc::Nsd, op) else {
        return (TessErr::Proto, 0);
    };
    let Ok((decoded, _)) = Body::decode_for(op_enum, Kind::Reply, TessErr::Ok, body) else {
        return (TessErr::Proto, 0);
    };
    match decoded {
        Body::NsdReadReply(m) => {
            if m.len == bulk_len {
                (TessErr::Ok, u64::from(m.len))
            } else {
                (TessErr::Proto, 0)
            }
        }
        Body::NsdWriteReply(m) => (TessErr::Ok, u64::from(m.nsect) * SECTOR),
        Body::NsdFlushReply(_) | Body::NsdSettleReply(_) | Body::NsdDiscardReply(_) => {
            (TessErr::Ok, 0)
        }
        Body::NsdInfoReply(m) => (TessErr::Ok, m.size),
        _ => (TessErr::Proto, 0),
    }
}

/// Decide whether an incoming verified header+body on [`ConnRxCipher`] is a
/// direct-bulk `NsdReadReply` (for a fast-path `xid`) or `NsdWrite` request.
pub fn decide_direct_fast(
    peer: NodeId,
    hdr: &tess_proto::frame::RpcHeader,
    body: &[u8],
    epoch: u64,
    fast_xid_bit: u64,
) -> DirectDecision {
    let tail_len = tess_proto::frame::trailer_len(hdr.flags) as u32;
    match (hdr.kind, hdr.service, hdr.op) {
        (Kind::Reply, tess_proto::frame::Svc::Nsd, 1)
            if hdr.status == TessErr::Ok && (hdr.xid & fast_xid_bit) != 0 =>
        {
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
            DirectDecision::Direct(
                RxDirect {
                    kind: RxBulkKind::Call {
                        cookie: hdr.xid & !fast_xid_bit,
                    },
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
        (Kind::Request, tess_proto::frame::Svc::Nsd, 2) if hdr.mem_epoch >= epoch => {
            let parsed = Body::decode_for(Op::NsdWrite, Kind::Request, TessErr::Ok, body).and_then(
                |(b, rest)| {
                    catalog::parse_exts(rest)?;
                    Ok(b)
                },
            );
            match parsed {
                Ok(Body::NsdWrite(m)) => {
                    let valid_proto = u64::from(m.nsect) * SECTOR == u64::from(hdr.bulk_len)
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
}

/// Encode an NSD request body for fast-path lockless client sends (§13.5).
pub fn encode_nsd_fast_req(
    op: ServeOp,
    nsd_id: [u8; 16],
    off: u64,
    len: u32,
    crc: u32,
) -> Result<(u16, Vec<u8>), TessErr> {
    let xid = off;
    let off = if op == ServeOp::Settle { 0 } else { off };
    if !off.is_multiple_of(SECTOR) || !u64::from(len).is_multiple_of(SECTOR) {
        return Err(TessErr::Proto);
    }
    let sector = off / SECTOR;
    let nsect = len / SECTOR as u32;
    let body = match op {
        ServeOp::Read => Body::NsdRead(NsdRead {
            nsd_id,
            sector,
            nsect,
            class: IoClass::Meta,
            data: DataLoc::Tcp,
        }),
        ServeOp::Write => Body::NsdWrite(NsdWrite {
            nsd_id,
            sector,
            nsect,
            data_crc: crc,
            flags: 0,
            class: IoClass::Meta,
            data: DataLoc::Tcp,
        }),
        ServeOp::Flush => Body::NsdFlush(NsdFlush { nsd_id }),
        ServeOp::Info => Body::NsdInfo(NsdInfo { nsd_id }),
        ServeOp::Settle => Body::NsdSettle(NsdSettle { nsd_id, xid }),
        ServeOp::Discard => {
            if nsect == 0 {
                return Err(TessErr::Proto);
            }
            Body::NsdDiscard(NsdDiscard {
                nsd_id,
                sector,
                nsect,
            })
        }
    };
    let (_, code) = body.op_kind().ok_or(TessErr::Proto)?.0.code();
    let bytes = body.encode().map_err(|_| TessErr::Proto)?;
    Ok((code, bytes))
}

/// Encode an NSD reply body for fast-path lockless server replies (§13.5).
pub fn encode_nsd_fast_reply(
    op: ServeOp,
    status: TessErr,
    epoch: u64,
    len: u32,
    size: u64,
    crc: u32,
) -> Result<(u16, Vec<u8>), TessErr> {
    let op_enum = match op {
        ServeOp::Read => Op::NsdRead,
        ServeOp::Write => Op::NsdWrite,
        ServeOp::Flush => Op::NsdFlush,
        ServeOp::Info => Op::NsdInfo,
        ServeOp::Settle => Op::NsdSettle,
        ServeOp::Discard => Op::NsdDiscard,
    };
    let (_, code) = op_enum.code();
    if status != TessErr::Ok {
        let eb = Body::Error(tess_proto::types::ErrInfo {
            hint_node: 0,
            hint_epochs: Epochs {
                mem: epoch,
                role: 0,
            },
        })
        .encode()
        .map_err(|_| TessErr::Proto)?;
        return Ok((code, eb));
    }
    let body = match op {
        ServeOp::Read => Body::NsdReadReply(NsdReadReply { len, crc32c: crc }),
        ServeOp::Write => Body::NsdWriteReply(NsdWriteReply {
            nsect: (len as u64 / SECTOR) as u32,
        }),
        ServeOp::Flush => Body::NsdFlushReply(Empty {}),
        ServeOp::Settle => Body::NsdSettleReply(Empty {}),
        ServeOp::Discard => Body::NsdDiscardReply(Empty {}),
        ServeOp::Info => Body::NsdInfoReply(NsdInfoReply {
            size,
            sector_size: SECTOR as u32,
            wcache: true,
            pi: false,
            state: 0,
        }),
    };
    let bytes = body.encode().map_err(|_| TessErr::Proto)?;
    Ok((code, bytes))
}
