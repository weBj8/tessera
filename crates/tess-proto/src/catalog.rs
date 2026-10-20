//! Message catalog (Appendix B): `(service, op, kind)` → body type, plus the
//! trailing TLV extension area (§11.2).
//!
//! A body is the message encoding followed by an extension area:
//! zero or more `{ type: u16, len: u16, value: [u8; len] }` records up to the
//! end of the body. Bit 15 of `type` marks a critical extension: a receiver
//! that does not know a critical type rejects the message
//! ([`WireError::CriticalExt`]); unknown non-critical types are skipped. New
//! optional fields are added as extensions, so old receivers keep working
//! within one protocol major version (§19.6).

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

/// Extension types this build understands.
pub const KNOWN_EXTS: &[u16] = &[EXT_FS_ID];

/// The `fs_id` carried by [`EXT_FS_ID`], if present and well-formed.
pub fn ext_fs_id(exts: &[Ext<'_>]) -> Option<[u8; 16]> {
    exts.iter()
        .find(|e| e.ty == EXT_FS_ID)
        .and_then(|e| <[u8; 16]>::try_from(e.value).ok())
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
    Tok/4: TokShrink => TokShrink, TokShrinkReply(TokShrinkReply);
    Tok/5: TokReport => TokReport, TokReportReply(TokReportReply);
    Tok/6: TokTimeoutReport => TokTimeoutReport, TokTimeoutReportReply(Empty);
    Tok/7: TokUpgradeInPlace => TokUpgradeInPlace, TokUpgradeInPlaceReply(TokGrant);
    Tok/8: Plock => PlockReq, PlockReply(PlockReply);
    Tok/9: TokWithdraw => TokWithdraw, TokWithdrawReply(Empty);

    TokRev/1: TokRevoke => TokRevoke, TokRevokeReply(TokRevokeReply);
    TokRev/3: TokFetchImage => TokFetchImage, TokFetchImageReply(Empty);

    Mn/1: MnUpdate => MnUpdate, MnUpdateReply(MnUpdateAck);
    Mn/3: MnGetattr => MnGetattr, MnGetattrReply(MnGetattrReply);
    Mn/4: MnReadPtrs => MnReadPtrs, MnReadPtrsReply(MnReadPtrsReply);
    Mn/5: MnSetattr => MnSetattr, MnSetattrReply(MnSetattrReply);
    Mn/6: MnRelinquished => MnRelinquished;
    Mn/7: MnDirOp => MnDirOp, MnDirOpReply(MnDirOpReply);

    Alloc/1: AllocWant => AllocWant, AllocWantReply(AllocWantReply);
    Alloc/2: AllocReport => AllocReport, AllocReportReply(Empty);
    Alloc/3: AllocHints => AllocHints;
    Alloc/4: AllocFree => AllocFree, AllocFreeReply(Empty);
    Alloc/5: AllocRelease => AllocRelease, AllocReleaseReply(Empty);
    Alloc/6: InoWant => InoWant, InoWantReply(AllocWantReply);

    Nsd/1: NsdRead => NsdRead, NsdReadReply(NsdReadReply);
    Nsd/2: NsdWrite => NsdWrite, NsdWriteReply(NsdWriteReply);
    Nsd/3: NsdFlush => NsdFlush, NsdFlushReply(Empty);
    Nsd/4: NsdInfo => NsdInfo, NsdInfoReply(NsdInfoReply);
    Nsd/5: NsdBatch => NsdBatch, NsdBatchReply(NsdBatchReply);
    Nsd/6: NsdSum => NsdSum, NsdSumReply(NsdReadReply);

    Ship/1: ShipJoin => ShipJoin, ShipJoinReply(Empty);
    Ship/2: ShipReady => ShipReady;
    Ship/3: ShipRead => ShipIo, ShipReadReply(ShipIoReply);
    Ship/4: ShipWrite => ShipIo, ShipWriteReply(ShipIoReply);
    Ship/5: ShipEnd => ShipEnd, ShipEndReply(Empty);
    Ship/6: ShipAbort => ShipAbort;

    Recov/1: RecovFreeze => RecovFreeze, RecovFreezeReply(Empty);
    Recov/2: RecovReplayDone => RecovNode, RecovReplayDoneReply(Empty);
    Recov/3: RecovRelease => RecovNode, RecovReleaseReply(Empty);
    Recov/4: RecovResendDeltas => RecovResendDeltas, RecovResendDeltasReply(Empty);
    Recov/5: SnapBarrier => SnapBarrier, SnapBarrierReply(Empty);

    Lock/1: LockReq => LockReq, LockReqReply(LockGrant);
    Lock/2: LockGrant => LockGrant;
    Lock/3: LockCancel => LockCancel, LockCancelReply(Empty);
    Lock/4: LockReclaim => LockReclaim, LockReclaimReply(Empty);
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
