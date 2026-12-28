//! Message catalog (§13): `(service, op, kind)` → body type, plus the
//! trailing TLV extension area (§13.2).
//!
//! A body is the message encoding followed by an extension area:
//! zero or more `{ type: u16, len: u16, value: [u8; len] }` records up to the
//! end of the body. Bit 15 of `type` marks a critical extension: a receiver
//! that does not know a critical type rejects the message
//! ([`WireError::CriticalExt`]); unknown non-critical types are skipped. New
//! optional fields are added as extensions, so old receivers keep working
//! within one protocol major version (§19).

use alloc::vec::Vec;

use crate::MAX_BODY;
use crate::frame::{Frame, Kind, RpcHeader, Svc};
use crate::msg::*;
use crate::types::{ErrInfo, TessErr};
use crate::wire::{Dec, Enc, Wire, WireError};

/// Critical bit of an extension type.
pub const EXT_CRITICAL: u16 = 0x8000;

/// One TLV extension borrowed from a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext<'a> {
    pub ty: u16,
    pub value: &'a [u8],
}

/// File system a request applies to: 16-byte `fs_id`. Critical: a
/// receiver that does not know it must not guess the file system. Carried by
/// token (`TOK`, `TOKREV`) requests, whose keys are per file system.
pub const EXT_FS_ID: u16 = EXT_CRITICAL | 1;

/// Nodes the revoke replies of a `TokAcquire` come from (§9.3): one
/// little-endian `u32` per entry of `revoke_replies`, in order. Not
/// critical: a server that does not know it matches replies to holders by
/// their grant seq and ticket alone. A reply that names no grant of its
/// holder (it held nothing) could be taken for another holder's then, one
/// whose own revoke failed, which kept its token while the server counted
/// it given up.
pub const EXT_REPLIERS: u16 = 2;

/// `(pool, region)` pairs of `AllocRegion` tokens currently held in `XW` by
/// nodes other than the reporter on an `AllocReportReply` (§10.7): 8 bytes
/// per entry (`pool: u16`, `0u16`, `region: u32`, little-endian). Non-critical:
/// older clients ignore it.
pub const EXT_ALLOC_HELD: u16 = 3;

/// Partition mask requested by a `TokReport` (§9.7, §15.2): 9 bytes
/// (`parts: u64` little-endian + `fsm: u8` `0|1`). Non-critical: an older
/// client ignores it and reports all tokens, which the receiver filters.
pub const EXT_PART_MASK: u16 = 4;

/// Unreserved dirty-data block budget (§10.6, §10.7): 8 bytes (`u64`
/// little-endian physical blocks). On `AllocReport` it carries the
/// reporter's requested budget (0 when idle); on `AllocReportReply` it
/// carries the manager's granted budget. Non-critical: older peers ignore it.
pub const EXT_DIRTY_BUDGET: u16 = 5;

/// Exactly-once request identity for forwarded `DirOp` (§9.8): 17 bytes
/// (`req_node: u32`, `req_inc: u32`, `req_seq: u64`, `retry: u8`, LE).
/// Non-critical: older metanodes ignore it.
pub const EXT_DIROP_REQ: u16 = 6;

/// Physical blocks reserved by other nodes' granted unreserved dirty-data
/// budgets (§10.6, §10.7): 8 bytes (`u64` LE) on `AllocReportReply`.
/// Non-critical: older clients ignore it.
pub const EXT_DIRTY_RESERVED: u16 = 7;

/// Grant seqs a `TokRelinquish` gives back (§9.3): one little-endian `u64`
/// per entry of `keys`, in order. Not critical: a server that does not know
/// it drops the sender's entry whatever its grant.
pub const EXT_GIVEN_SEQS: u16 = 8;

/// What the sender of a `TokReportReply` knows of recoveries (§15.2):
/// [`RecoveryExt`]. Not critical: an older manager goes by the view alone.
pub const EXT_RECOVERY: u16 = 9;

/// The last call id that a mount that withdrew can have used for a POSIX lock
/// request (§11.9): `u64`, little-endian. On the `TokReportReply` of its node
/// and on `TokFreezeWithdraw`. Not critical: an older peer goes without.
pub const EXT_LAST_XID: u16 = 10;

/// Extension types this build understands.
pub const KNOWN_EXTS: &[u16] = &[
    EXT_FS_ID,
    EXT_REPLIERS,
    EXT_ALLOC_HELD,
    EXT_PART_MASK,
    EXT_DIRTY_BUDGET,
    EXT_DIROP_REQ,
    EXT_DIRTY_RESERVED,
    EXT_GIVEN_SEQS,
    EXT_RECOVERY,
    EXT_LAST_XID,
];

/// The `fs_id` carried by [`EXT_FS_ID`], if present and well-formed.
pub fn ext_fs_id(exts: &[Ext<'_>]) -> Option<[u8; 16]> {
    exts.iter()
        .find(|e| e.ty == EXT_FS_ID)
        .and_then(|e| <[u8; 16]>::try_from(e.value).ok())
}

/// The nodes carried by [`EXT_REPLIERS`], if present and well-formed.
pub fn ext_repliers(exts: &[Ext<'_>]) -> Option<Vec<u32>> {
    let e = exts.iter().find(|e| e.ty == EXT_REPLIERS)?;
    if e.value.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve(e.value.len() / 4).ok()?;
    for c in e.value.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes(*c));
    }
    Some(out)
}

/// The value of an [`EXT_REPLIERS`] extension naming `nodes`.
pub fn repliers_value(nodes: &[u32]) -> Vec<u8> {
    nodes.iter().flat_map(|n| n.to_le_bytes()).collect()
}

/// The grant seqs carried by [`EXT_GIVEN_SEQS`], if present and well-formed.
pub fn ext_given_seqs(exts: &[Ext<'_>]) -> Option<Vec<u64>> {
    let e = exts.iter().find(|e| e.ty == EXT_GIVEN_SEQS)?;
    if e.value.len() % 8 != 0 {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve(e.value.len() / 8).ok()?;
    for c in e.value.as_chunks::<8>().0 {
        out.push(u64::from_le_bytes(*c));
    }
    Some(out)
}

/// The call id carried by [`EXT_LAST_XID`], if present and well-formed.
pub fn ext_last_xid(exts: &[Ext<'_>]) -> Option<u64> {
    let e = exts.iter().find(|e| e.ty == EXT_LAST_XID)?;
    Some(u64::from_le_bytes(e.value.try_into().ok()?))
}

/// The value of an [`EXT_GIVEN_SEQS`] extension of `seqs`.
pub fn given_seqs_value(seqs: &[u64]) -> Vec<u8> {
    seqs.iter().flat_map(|s| s.to_le_bytes()).collect()
}

/// `(pool, region)` pairs carried by [`EXT_ALLOC_HELD`], if present and well-formed.
pub fn ext_alloc_held(exts: &[Ext<'_>]) -> Option<Vec<(u16, u32)>> {
    let e = exts.iter().find(|e| e.ty == EXT_ALLOC_HELD)?;
    if e.value.len() % 8 != 0 {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve(e.value.len() / 8).ok()?;
    for c in e.value.as_chunks::<8>().0 {
        let pool = u16::from_le_bytes([c[0], c[1]]);
        let pad = u16::from_le_bytes([c[2], c[3]]);
        let region = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        if pad != 0 {
            return None;
        }
        out.push((pool, region));
    }
    Some(out)
}

/// The value of an [`EXT_ALLOC_HELD`] extension naming `(pool, region)` pairs.
pub fn alloc_held_value(regions: &[(u16, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(regions.len() * 8);
    for &(pool, region) in regions {
        out.extend_from_slice(&pool.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&region.to_le_bytes());
    }
    out
}

/// Value of [`EXT_RECOVERY`]: `epoch: u64`, flags `u8` (1: `fsm`, 2:
/// `unreplayed`, 4: `withdrawn`), then `nodes`, one `u32` each, little-endian.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryExt {
    /// The sender's view.
    pub epoch: u64,
    /// The sender is the file system manager of that view: `nodes` are all
    /// the nodes it recovers.
    pub fsm: bool,
    /// The sender holds no token and has no journal of its own open: that
    /// of its last incarnation may not be replayed.
    pub unreplayed: bool,
    /// The sender's mount withdrew, and no file system manager has taken
    /// that yet: its journal surely is not replayed.
    pub withdrawn: bool,
    pub nodes: Vec<u32>,
}

impl RecoveryExt {
    pub fn value(&self) -> Vec<u8> {
        let mut v = Vec::from(self.epoch.to_le_bytes());
        v.push(
            u8::from(self.fsm) | (u8::from(self.unreplayed) << 1) | (u8::from(self.withdrawn) << 2),
        );
        v.extend(self.nodes.iter().flat_map(|n| n.to_le_bytes()));
        v
    }
}

/// The [`EXT_RECOVERY`] of a reply, if present and well-formed.
pub fn ext_recovery(exts: &[Ext<'_>]) -> Option<RecoveryExt> {
    let e = exts.iter().find(|e| e.ty == EXT_RECOVERY)?;
    let (epoch, rest) = e.value.split_first_chunk::<8>()?;
    let (&flags, nodes) = rest.split_first()?;
    if flags > 7 || nodes.len() % 4 != 0 {
        return None;
    }
    Some(RecoveryExt {
        epoch: u64::from_le_bytes(*epoch),
        fsm: flags & 1 != 0,
        unreplayed: flags & 2 != 0,
        withdrawn: flags & 4 != 0,
        nodes: nodes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect(),
    })
}

/// `([PartMask], min_seq)` carried by [`EXT_PART_MASK`], if present and valid.
pub fn ext_part_mask(exts: &[Ext<'_>]) -> Option<(crate::types::PartMask, u64)> {
    let e = exts.iter().find(|e| e.ty == EXT_PART_MASK)?;
    if e.value.len() != 9 && e.value.len() != 17 {
        return None;
    }
    let parts = u64::from_le_bytes(e.value.get(..8)?.try_into().ok()?);
    let fsm_byte = *e.value.get(8)?;
    if fsm_byte > 1 {
        return None;
    }
    let min_seq = if e.value.len() == 17 {
        u64::from_le_bytes(e.value.get(9..17)?.try_into().ok()?)
    } else {
        0
    };
    Some((
        crate::types::PartMask {
            parts,
            fsm: fsm_byte != 0,
        },
        min_seq,
    ))
}

/// Encode `(mask, min_seq)` as the 17-byte value of [`EXT_PART_MASK`].
pub fn part_mask_value(mask: crate::types::PartMask, min_seq: u64) -> [u8; 17] {
    let p = mask.parts.to_le_bytes();
    let s = min_seq.to_le_bytes();
    [
        p[0],
        p[1],
        p[2],
        p[3],
        p[4],
        p[5],
        p[6],
        p[7],
        u8::from(mask.fsm),
        s[0],
        s[1],
        s[2],
        s[3],
        s[4],
        s[5],
        s[6],
        s[7],
    ]
}

/// Physical-block dirty-data budget carried by [`EXT_DIRTY_BUDGET`], if present.
pub fn ext_dirty_budget(exts: &[Ext<'_>]) -> Option<u64> {
    let e = exts.iter().find(|e| e.ty == EXT_DIRTY_BUDGET)?;
    let b: [u8; 8] = e.value.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

/// Encode `blocks` as the 8-byte value of [`EXT_DIRTY_BUDGET`].
pub fn dirty_budget_value(blocks: u64) -> [u8; 8] {
    blocks.to_le_bytes()
}

/// `(req_node, req_inc, req_seq, retry)` carried by [`EXT_DIROP_REQ`], if present.
pub fn ext_dirop_req(exts: &[Ext<'_>]) -> Option<(u32, u32, u64, u8)> {
    let e = exts.iter().find(|e| e.ty == EXT_DIROP_REQ)?;
    if e.value.len() != 17 {
        return None;
    }
    let node = u32::from_le_bytes(e.value.get(0..4)?.try_into().ok()?);
    let inc = u32::from_le_bytes(e.value.get(4..8)?.try_into().ok()?);
    let seq = u64::from_le_bytes(e.value.get(8..16)?.try_into().ok()?);
    let retry = *e.value.get(16)?;
    Some((node, inc, seq, retry))
}

/// Encode `(req_node, req_inc, req_seq, retry)` as the 17-byte value of [`EXT_DIROP_REQ`].
pub fn dirop_req_value(req_node: u32, req_inc: u32, req_seq: u64, retry: u8) -> [u8; 17] {
    let n = req_node.to_le_bytes();
    let i = req_inc.to_le_bytes();
    let s = req_seq.to_le_bytes();
    [
        n[0], n[1], n[2], n[3], i[0], i[1], i[2], i[3], s[0], s[1], s[2], s[3], s[4], s[5], s[6],
        s[7], retry,
    ]
}

/// Decode an `AllocReport` payload (`AllocReport` followed by optional
/// TLV extensions such as [`EXT_DIRTY_BUDGET`]).
pub fn decode_alloc_report(b: &[u8]) -> Result<(AllocReport, u64), WireError> {
    let mut r = Dec::new(b);
    let rep = AllocReport::decode(&mut r)?;
    let exts = parse_exts(r.rest())?;
    Ok((rep, ext_dirty_budget(&exts).unwrap_or(0)))
}

/// Physical blocks reserved for peers' dirty-data budgets in [`EXT_DIRTY_RESERVED`].
pub fn ext_dirty_reserved(exts: &[Ext<'_>]) -> Option<u64> {
    let e = exts.iter().find(|e| e.ty == EXT_DIRTY_RESERVED)?;
    let b: [u8; 8] = e.value.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

/// Encode [`EXT_DIRTY_RESERVED`].
pub fn dirty_reserved_value(blocks: u64) -> [u8; 8] {
    blocks.to_le_bytes()
}

/// Decoded `AllocReportReply` payload:
/// `(summary, peer_xw_regions, dirty_grant_blocks, peers_dirty_reserved_blocks)`.
pub type AllocSummaryFull = (AllocSummary, Vec<(u16, u32)>, u64, u64);

/// Decode an `AllocReportReply` payload (`AllocSummary` followed by optional
/// TLV extensions such as [`EXT_ALLOC_HELD`], [`EXT_DIRTY_BUDGET`] and
/// [`EXT_DIRTY_RESERVED`]).
pub fn decode_alloc_summary_full(b: &[u8]) -> Result<AllocSummaryFull, WireError> {
    let mut r = Dec::new(b);
    let sum = AllocSummary::decode(&mut r)?;
    let exts = parse_exts(r.rest())?;
    Ok((
        sum,
        ext_alloc_held(&exts).unwrap_or_default(),
        ext_dirty_budget(&exts).unwrap_or(0),
        ext_dirty_reserved(&exts).unwrap_or(0),
    ))
}

/// Decode an `AllocReportReply` payload (`AllocSummary` followed by optional
/// TLV extensions such as [`EXT_ALLOC_HELD`]).
pub fn decode_alloc_summary(b: &[u8]) -> Result<(AllocSummary, Vec<(u16, u32)>), WireError> {
    let (sum, held, _, _) = decode_alloc_summary_full(b)?;
    Ok((sum, held))
}

/// Parse an extension area; returns known extensions only.
pub fn parse_exts(mut b: &[u8]) -> Result<Vec<Ext<'_>>, WireError> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let mut r = Dec::new(b);
        let ty = r.u16().map_err(|_| WireError::BadExt)?;
        let len = usize::from(r.u16().map_err(|_| WireError::BadExt)?);
        let value = r.take(len).map_err(|_| WireError::BadExt)?;
        if KNOWN_EXTS.contains(&ty) {
            out.try_reserve(1).map_err(|_| WireError::NoMem)?;
            out.push(Ext { ty, value });
        } else if ty & EXT_CRITICAL != 0 {
            return Err(WireError::CriticalExt);
        }
        b = r.rest();
    }
    Ok(out)
}

/// Append one extension to an encoded body.
pub fn push_ext(body: &mut Vec<u8>, ty: u16, value: &[u8]) -> Result<(), WireError> {
    let len = u16::try_from(value.len()).map_err(|_| WireError::TooLarge)?;
    body.try_reserve(4 + value.len())
        .map_err(|_| WireError::NoMem)?;
    body.extend_from_slice(&ty.to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(value);
    Ok(())
}

macro_rules! has_reply {
    () => {
        false
    };
    ($t:ident) => {
        true
    };
}

/// The DIR bodies are large: boxed, so a `Body` (on the stack of every
/// frame's handling) stays small.
pub type DirOpBody = alloc::boxed::Box<DirOp>;
pub type DirOpReplyBody = alloc::boxed::Box<DirOpReply>;
pub type DirOpBatchBody = alloc::boxed::Box<DirOpBatch>;
pub type DirOpBatchReplyBody = alloc::boxed::Box<DirOpBatchReply>;

macro_rules! catalog {
    ($( $svc:ident / $op:literal : $name:ident => $req:ident $(, $rname:ident ( $rep:ident ))? ; )*) => {
        /// Every body that can appear on the wire. Reply variants are named
        /// `<Op>Reply`.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
        pub enum Body {
            $( $name($req), )*
            $( $( $rname($rep), )? )*
            /// Body of a reply with non-`Ok` status.
            Error(ErrInfo),
        }

        /// Named ops.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Op { $( $name, )* }

        impl Op {
            pub const ALL: &[Op] = &[$( Op::$name, )*];

            pub fn code(self) -> (Svc, u16) {
                match self { $( Op::$name => (Svc::$svc, $op), )* }
            }

            pub fn from_code(svc: Svc, op: u16) -> Result<Self, WireError> {
                match (svc, op) {
                    $( (Svc::$svc, $op) => Ok(Op::$name), )*
                    _ => Err(WireError::UnknownOp),
                }
            }

            /// Whether the op has a reply (otherwise it is oneway).
            pub fn has_reply(self) -> bool {
                match self { $( Op::$name => has_reply!($($rep)?), )* }
            }
        }

        impl Body {
            /// The op and frame kind this body is sent with; `None` for `Error`.
            pub fn op_kind(&self) -> Option<(Op, Kind)> {
                match self {
                    $( Body::$name(_) => Some((Op::$name, if has_reply!($($rep)?) { Kind::Request } else { Kind::Oneway })), )*
                    $( $( Body::$rname(_) => Some((Op::$name, Kind::Reply)), )? )*
                    Body::Error(_) => None,
                }
            }

            pub fn encode(&self) -> Result<Vec<u8>, WireError> {
                let v = match self {
                    $( Body::$name(m) => m.to_vec(), )*
                    $( $( Body::$rname(m) => m.to_vec(), )? )*
                    Body::Error(m) => m.to_vec(),
                }?;
                if v.len() > MAX_BODY { return Err(WireError::TooLarge); }
                Ok(v)
            }

            /// Decode the body for `op` and `kind`; returns the message and
            /// the remaining bytes (extension area).
            pub fn decode_for(op: Op, kind: Kind, status: TessErr, b: &[u8]) -> Result<(Self, &[u8]), WireError> {
                let mut r = Dec::new(b);
                if kind == Kind::Reply && status != TessErr::Ok {
                    return Ok((Body::Error(ErrInfo::decode(&mut r)?), r.rest()));
                }
                let want = if kind == Kind::Reply { Kind::Reply } else if op.has_reply() { Kind::Request } else { Kind::Oneway };
                if kind != want { return Err(WireError::UnknownOp); }
                let body = match (kind, op) {
                    $( (Kind::Request | Kind::Oneway, Op::$name) => Body::$name($req::decode(&mut r)?), )*
                    $( $( (Kind::Reply, Op::$name) => Body::$rname($rep::decode(&mut r)?), )? )*
                    _ => return Err(WireError::UnknownOp),
                };
                Ok((body, r.rest()))
            }
        }
    };
}

catalog! {
    Ping/1: Hello => Hello, HelloReply(HelloReply);
    Ping/2: Ping => Ping, PingReply(PingReply);
    Ping/3: Goodbye => Goodbye;

    Tok/1: TokAcquire => TokAcquire, TokAcquireReply(TokGrant);
    Tok/3: TokRelinquish => TokRelinquish, TokRelinquishReply(Empty);
    Tok/5: TokReport => TokReport, TokReportReply(TokReportReply);
    Tok/8: Plock => PlockReq, PlockReply(PlockReply);
    Tok/9: TokWithdraw => TokWithdraw, TokWithdrawReply(Empty);
    Tok/10: AllocReport => AllocReport, AllocReportReply(AllocSummary);
    Tok/11: TokRecovered => TokRecovered, TokRecoveredReply(Empty);
    Tok/12: TokFreezeWithdraw => TokFreezeWithdraw, TokFreezeWithdrawReply(TokFreezeReply);

    TokRev/1: TokRevoke => TokRevoke, TokRevokeReply(TokRevokeReply);
    TokRev/2: TokRevokeBusy => TokRevokeBusy, TokRevokeBusyReply(Empty);

    Nsd/1: NsdRead => NsdRead, NsdReadReply(NsdReadReply);
    Nsd/2: NsdWrite => NsdWrite, NsdWriteReply(NsdWriteReply);
    Nsd/3: NsdFlush => NsdFlush, NsdFlushReply(Empty);
    Nsd/4: NsdInfo => NsdInfo, NsdInfoReply(NsdInfoReply);
    Nsd/5: NsdSettle => NsdSettle, NsdSettleReply(Empty);
    Nsd/6: NsdDiscard => NsdDiscard, NsdDiscardReply(Empty);

    Dir/1: DirOp => DirOpBody, DirOpReply(DirOpReplyBody);
    Dir/2: DirOpBatch => DirOpBatchBody, DirOpBatchReply(DirOpBatchReplyBody);
}

/// A fully decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    pub header: RpcHeader,
    pub op: Op,
    /// `None` for `Cancel` frames.
    pub body: Option<Body>,
    pub exts: Vec<crate::catalog::Ext<'a>>,
    pub bulk: &'a [u8],
}

/// Decode the body of a verified frame.
pub fn decode_frame<'a>(f: &Frame<'a>) -> Result<Message<'a>, WireError> {
    let h = f.header;
    let op = Op::from_code(h.service, h.op)?;
    if h.kind == Kind::Cancel {
        return Ok(Message {
            header: h,
            op,
            body: None,
            exts: Vec::new(),
            bulk: f.bulk,
        });
    }
    let (body, rest) = Body::decode_for(op, h.kind, h.status, f.body)?;
    let exts = parse_exts(rest)?;
    Ok(Message {
        header: h,
        op,
        body: Some(body),
        exts,
        bulk: f.bulk,
    })
}

/// Encode a request/oneway/reply frame for `body` (TCP framing).
pub fn encode_frame(header: RpcHeader, body: &Body, bulk: &[u8]) -> Result<Vec<u8>, WireError> {
    encode_frame_ext(header, body, &[], bulk)
}

/// [`encode_frame`] with extensions appended to the body.
pub fn encode_frame_ext(
    header: RpcHeader,
    body: &Body,
    exts: &[Ext<'_>],
    bulk: &[u8],
) -> Result<Vec<u8>, WireError> {
    match body.op_kind() {
        Some((op, kind)) => {
            let (svc, code) = op.code();
            if header.kind != kind || header.service != svc || header.op != code {
                return Err(WireError::UnknownOp);
            }
        }
        None => {
            if header.kind != Kind::Reply || header.status == TessErr::Ok {
                return Err(WireError::Invalid);
            }
        }
    }
    let mut b = body.encode()?;
    for e in exts {
        push_ext(&mut b, e.ty, e.value)?;
    }
    crate::frame::build(header, &b, bulk)
}

/// [`encode_frame`], sealed by `session` when there is one (§20.2).
pub fn encode_frame_sealed(
    header: RpcHeader,
    body: &Body,
    bulk: &[u8],
    session: Option<&mut crate::auth::Session>,
) -> Result<Vec<u8>, WireError> {
    let Some(s) = session else {
        return encode_frame(header, body, bulk);
    };
    // Validate kind and op exactly as the plain encoder does.
    encode_frame(header, body, &[])?;
    crate::frame::build_sealed(header, &body.encode()?, bulk, s)
}

/// Build the header for `body` with the given routing fields.
pub fn header_for(body: &Body, xid: u64, src: u32, dst: u32) -> Option<RpcHeader> {
    let (op, kind) = body.op_kind()?;
    let (svc, code) = op.code();
    Some(RpcHeader::new(kind, svc, code, xid, src, dst))
}

/// Encoder helper used by benches and tools.
pub fn encoded_len<T: Wire>(m: &T) -> Result<usize, WireError> {
    let mut e = Enc::new();
    m.encode(&mut e)?;
    Ok(e.written())
}
