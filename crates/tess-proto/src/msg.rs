//! Message bodies of the kernel RPC services (Appendix B.2–B.9).
//!
//! Each struct is the body of one `(service, op, kind)`; the catalog in
//! [`crate::catalog`] maps codes to these types. Field order is the wire
//! order. Types with `#[wire(check)]` validate cross-field invariants on
//! decode, so `tess-core` only ever sees well-formed messages.

use alloc::vec::Vec;
use tess_format::addr::{BlockPtr, DiskAddr};
use tess_wire_derive::Wire;

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

use crate::types::*;
use crate::wire::{Bytes, WireError};

macro_rules! msgs {
    ($($(#[$m:meta])* pub struct $n:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Wire, Debug, Clone, PartialEq, Eq)]
        #[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
        $(#[$m])*
        pub struct $n { $($(#[$fm])* pub $f: $t),* }
    )*};
}

fn at_most<T>(v: &[T], n: usize) -> Result<(), WireError> {
    if v.len() <= n {
        Ok(())
    } else {
        Err(WireError::TooMany)
    }
}

/// Limits of B.3/B.7.
pub const MAX_RELINQUISH: usize = 1024;
pub const MAX_NSD_BATCH: usize = 64;
pub const MAX_ACQUIRE_KEYS: usize = 64;
pub const MAX_HOLDERS: usize = 16_384;

// ---- B.2 PING ----------------------------------------------------------
msgs! {
    pub struct Hello {
        pub node: NodeId, pub boot_id: [u8; 16],
        pub proto_min: u8, pub proto_max: u8,
        pub features: u64, pub noise_msg: Bytes,
    }
    pub struct HelloReply {
        pub node: NodeId, pub boot_id: [u8; 16], pub proto: u8,
        pub features: u64, pub noise_msg: Bytes,
    }
    pub struct Ping { pub t_send_ns: u64 }
    pub struct PingReply { pub t_send_ns: u64, pub t_recv_ns: u64 }
    pub struct Goodbye { pub reason: u32 }
}

// ---- B.3 TOK (§8.2.1) --------------------------------------------------
/// `TokAcquire.flags`.
pub mod acq_flags {
    pub const TRY: u32 = 1 << 0;
    pub const PREFETCH: u32 = 1 << 1;
    pub const WITH_DATA: u32 = 1 << 2;
    pub const ALL: u32 = TRY | PREFETCH | WITH_DATA;
}

msgs! {
    #[wire(check)]
    pub struct TokReq { pub key: TokenKey, pub mode: Mode, pub required: Range64, pub desired: Range64 }
    #[wire(check)]
    pub struct TokAcquire {
        pub req_id: u64, pub epochs: Epochs, pub flags: u32,
        pub keys: Vec<TokReq>,
        /// Second round only: replies collected from holders (§8.2.2).
        pub revoke_replies: Vec<TokRevokeReply>,
    }
    pub struct TokGrant { pub req_id: u64, pub results: Vec<TokResult> }
    #[wire(check)]
    pub struct TokRelinquish { pub keys: Vec<(TokenKey, Mode, Range64)> }
    pub struct TokShrink { pub target_count: u32, pub key_types_mask: u32 }
    pub struct TokShrinkReply { pub released: u32 }
    pub struct TokReport { pub partition: u32, pub cursor: u64 }
    pub struct HeldToken { pub key: TokenKey, pub mode: Mode, pub ranges: Vec<Range64>, pub seq: u64 }
    pub struct TokReportReply {
        pub tokens: Vec<HeldToken>, pub next_cursor: Option<u64>,
        /// POSIX locks this node holds (§10.10), for the lock table.
        pub plocks: Vec<Plock>,
    }
    pub struct TokTimeoutReport { pub ticket: u64, pub key: TokenKey, pub holder: NodeId, pub waited_ms: u32 }
    /// The sender's mount of the file system (`EXT_FS_ID`) failed a
    /// metadata I/O and stopped all its I/O (§E.4, G32): the token
    /// server recovers its journal and then frees its tokens, as for a
    /// failed node, while the node stays up.
    pub struct TokWithdraw { pub reason: u32 }
    #[wire(check)]
    pub struct TokUpgradeInPlace { pub req_id: u64, pub epochs: Epochs, pub req: TokReq }
}

// ---- POSIX byte-range locks (§10.10) -------------------------------------
/// `Plock.kind` and `PlockReq.op`.
pub mod plock {
    pub const UNLOCK: u8 = 0;
    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    /// Set (or clear, with `UNLOCK`) the lock; fails `Busy` on a conflict.
    pub const SET: u8 = 0;
    /// Only report the first conflicting lock (`F_GETLK`).
    pub const TEST: u8 = 1;
}

/// Most locks one node reports to a new lock home.
pub const MAX_PLOCKS: usize = 65_536;

msgs! {
    /// One POSIX lock: bytes `start..=end` of inode `ino`, held by lock
    /// owner `owner` (unique on its node) of process `pid`.
    pub struct Plock {
        pub ino: u64, pub owner: u64, pub pid: u32,
        pub start: u64, pub end: u64, pub kind: u8,
    }
    #[wire(check)]
    pub struct PlockReq { pub op: u8, pub lock: Plock }
    /// The conflicting lock, if any (`TEST`, or a `SET` refused `Busy`),
    /// and the node holding it.
    pub struct PlockReply { pub conflict: Vec<(NodeId, Plock)> }
}

impl PlockReq {
    pub fn check(&self) -> Result<(), WireError> {
        if self.op > plock::TEST
            || self.lock.kind > plock::WRITE
            || self.lock.start > self.lock.end
            || (self.op == plock::TEST && self.lock.kind == plock::UNLOCK)
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

impl TokReq {
    pub fn check(&self) -> Result<(), WireError> {
        check_key(&self.key, self.mode, &[self.required, self.desired])?;
        // desired ⊇ required
        if self.key.is_range()
            && (self.desired.start > self.required.start || self.desired.end < self.required.end)
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

impl TokAcquire {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.keys, MAX_ACQUIRE_KEYS)?;
        at_most(&self.revoke_replies, MAX_HOLDERS)?;
        if self.keys.is_empty() || self.flags & !acq_flags::ALL != 0 {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

impl TokRelinquish {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.keys, MAX_RELINQUISH)?;
        self.keys
            .iter()
            .try_for_each(|(k, m, r)| check_key(k, *m, &[*r]))
    }
}

impl TokUpgradeInPlace {
    pub fn check(&self) -> Result<(), WireError> {
        self.req.check()
    }
}

/// Reason in `TokResult::Denied`.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum TokErr {
    StaleEpoch = 1,
    Recovering = 2,
    NoMem = 3,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
#[repr(u8)]
pub enum TokResult {
    Granted {
        key: TokenKey,
        mode: Mode,
        range: Range64,
        seq: u64,
        data: Option<BlockImageRef>,
    } = 0,
    Busy {
        key: TokenKey,
        holders: Vec<NodeId>,
        revoke_ticket: u64,
    } = 1,
    Denied {
        key: TokenKey,
        err: TokErr,
    } = 2,
}

impl TokResult {
    pub fn check(&self) -> Result<(), WireError> {
        match self {
            Self::Granted {
                key, mode, range, ..
            } => check_key(key, *mode, &[*range]),
            Self::Busy { holders, .. } if holders.is_empty() => Err(WireError::Invalid),
            Self::Busy { holders, .. } => at_most(holders, MAX_HOLDERS),
            Self::Denied { .. } => Ok(()),
        }
    }
}

// ---- B.4 TOKREV --------------------------------------------------------
msgs! {
    #[wire(check)]
    pub struct TokRevoke {
        pub ticket: u64, pub key: TokenKey,
        /// Mode the holder may keep (downgrade target).
        pub want_mode: Mode,
        /// Range that must be given up (Range keys).
        pub range: Range64,
        pub requester: NodeId, pub deadline_ms: u32,
    }
    #[wire(check)]
    pub struct TokRevokeReply {
        pub ticket: u64, pub key: TokenKey, pub kept_mode: Mode,
        pub kept: Vec<Range64>, pub seq: u64, pub data: Option<BlockImageRef>,
    }
    pub struct TokFetchImage { pub ticket: u64, pub key: TokenKey }
}

impl TokRevoke {
    pub fn check(&self) -> Result<(), WireError> {
        check_key(&self.key, self.want_mode, &[self.range])
    }
}

impl TokRevokeReply {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.kept, 1024)?;
        check_key(&self.key, self.kept_mode, &self.kept)
    }
}

// ---- B.5 MN ------------------------------------------------------------
pub const MN_SYNC: u32 = 1;

/// Changes requested through `MnSetattr`; `size` is a truncate.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum DirOpKind {
    Insert = 0,
    Remove = 1,
    Rename = 2,
}

msgs! {
    #[wire(check)]
    pub struct MnUpdate { pub ino: Ino, pub generation: u32, pub delta: InodeDelta, pub flags: u32 }
    pub struct MnUpdateAck { pub ino: Ino, pub seq: u64, pub committed_lsn: u64 }
    pub struct MnGetattr { pub ino: Ino, pub generation: u32, pub want_mask: u32 }
    pub struct MnGetattrReply { pub attrs: Attrs, pub change_count: u64 }
    pub struct MnReadPtrs { pub ino: Ino, pub logical_start: u64, pub count: u32 }
    pub struct MnReadPtrsReply { pub ptrs: Vec<BlockPtr> }
    pub struct MnSetattr { pub ino: Ino, pub generation: u32, pub mask: u32, pub attrs: Attrs }
    pub struct MnSetattrReply { pub attrs: Attrs }
    pub struct MnRelinquished { pub ino: Ino, pub new_mn: NodeId }
    pub struct DirEntryOp { pub name: Bytes, pub ino: Ino, pub generation: u32, pub dtype: u8, pub new_name: Option<Bytes> }
    pub struct MnDirOp { pub dir: Ino, pub op: DirOpKind, pub entries: Vec<DirEntryOp> }
    pub struct MnDirOpReply { pub results: Vec<TessErr> }
}

impl MnUpdate {
    pub fn check(&self) -> Result<(), WireError> {
        if self.flags & !MN_SYNC != 0 {
            return Err(WireError::NonZeroReserved);
        }
        Ok(())
    }
}

// ---- B.6 ALLOC ---------------------------------------------------------
msgs! {
    pub struct AllocWant { pub pool: u16, pub need_full: u64, pub need_sub: u64, pub prefer_disks: Vec<u32>, pub urgent: bool }
    pub struct AllocWantReply { pub regions: Vec<u32> }
    pub struct AllocReport { pub pool: u16, pub region: u32, pub seq: u64, pub free_full: Vec<u32>, pub free_sub: u64 }
    /// `owners` as runs `(first_region, count, owner)`.
    pub struct AllocHints { pub generation: u64, pub owners: Vec<(u32, u32, NodeId)> }
    pub struct AllocFree { pub pool: u16, pub region: u32, pub addrs: Vec<(DiskAddr, u16)> }
    pub struct AllocRelease { pub pool: u16, pub region: u32 }
    pub struct InoWant { pub fileset: u32, pub count: u32 }
}

// ---- B.7 NSD -----------------------------------------------------------
/// `NsdWrite.flags`.
pub mod nsd_flags {
    pub const FUA: u32 = 1 << 0;
    pub const PREFLUSH: u32 = 1 << 1;
    pub const ALL: u32 = FUA | PREFLUSH;
}

/// One element of `NsdBatch`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[repr(u8)]
pub enum NsdIo {
    Read(NsdRead) = 1,
    Write(NsdWrite) = 2,
}

msgs! {
    #[wire(check)]
    pub struct NsdRead { pub nsd_id: [u8; 16], pub sector: u64, pub nsect: u32, pub class: IoClass, pub data: DataLoc }
    pub struct NsdReadReply { pub len: u32, pub crc32c: u32 }
    #[wire(check)]
    pub struct NsdWrite { pub nsd_id: [u8; 16], pub sector: u64, pub nsect: u32, pub flags: u32, pub class: IoClass, pub data: DataLoc, pub data_crc: u32 }
    pub struct NsdWriteReply { pub nsect: u32 }
    pub struct NsdFlush { pub nsd_id: [u8; 16] }
    pub struct NsdInfo { pub nsd_id: [u8; 16] }
    /// Checksums of a range for a mirror resync (§14.2): the reply bulk
    /// holds one 8-byte sum per 64 KiB, computed by the server.
    pub struct NsdSum { pub nsd_id: [u8; 16], pub sector: u64, pub nsect: u32 }
    pub struct NsdInfoReply { pub size: u64, pub sector_size: u32, pub wcache: bool, pub pi: bool, pub state: u8 }
    #[wire(check)]
    pub struct NsdBatch { pub ios: Vec<NsdIo> }
    pub struct NsdBatchReply { pub results: Vec<(TessErr, u32)> }
}

impl NsdRead {
    pub fn check(&self) -> Result<(), WireError> {
        if self.nsect == 0 || self.sector.checked_add(u64::from(self.nsect)).is_none() {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

impl NsdWrite {
    pub fn check(&self) -> Result<(), WireError> {
        if self.flags & !nsd_flags::ALL != 0 {
            return Err(WireError::NonZeroReserved);
        }
        if self.nsect == 0 || self.sector.checked_add(u64::from(self.nsect)).is_none() {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

impl NsdBatch {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.ios, MAX_NSD_BATCH)?;
        if self.ios.is_empty() {
            Err(WireError::Invalid)
        } else {
            Ok(())
        }
    }
}

// ---- B.8 SHIP ----------------------------------------------------------
msgs! {
    pub struct ShipJoin { pub ino: Ino, pub group_id: u64, pub nodes: Vec<NodeId>, pub chunk: u64, pub map_hash: u64 }
    pub struct ShipReady { pub ino: Ino, pub group_id: u64 }
    pub struct ShipIo { pub ino: Ino, pub group_id: u64, pub off: u64, pub len: u32, pub data: DataLoc }
    pub struct ShipIoReply { pub len: u32 }
    pub struct ShipEnd { pub ino: Ino, pub group_id: u64 }
    pub struct ShipAbort { pub ino: Ino, pub group_id: u64, pub failed: NodeId }
}

// ---- B.9 RECOV and LOCK ------------------------------------------------
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum SnapPhase {
    Quiesce = 0,
    Resume = 1,
}

#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum LockType {
    Read = 0,
    Write = 1,
    Unlock = 2,
}

msgs! {
    pub struct RecovFreeze { pub epoch: u64, pub failed: Vec<NodeId> }
    pub struct RecovNode { pub epoch: u64, pub node: NodeId }
    pub struct RecovResendDeltas { pub inos: Vec<Ino> }
    pub struct SnapBarrier { pub fileset: u32, pub snap_id: u32, pub phase: SnapPhase }
    /// POSIX/OFD/flock owner: `(node, owner cookie)`.
    pub struct LockOwner { pub node: NodeId, pub pid: u32, pub cookie: u64 }
    pub struct LockReq { pub ino: Ino, pub owner: LockOwner, pub kind: LockType, pub start: u64, pub len: u64, pub wait: bool }
    pub struct LockGrant { pub ino: Ino, pub owner: LockOwner, pub start: u64, pub len: u64, pub conflict: Option<LockOwner> }
    pub struct LockCancel { pub ino: Ino, pub owner: LockOwner }
    pub struct HeldLock { pub owner: LockOwner, pub kind: LockType, pub start: u64, pub len: u64 }
    pub struct LockReclaim { pub ino: Ino, pub locks: Vec<HeldLock> }
    /// Empty body (acks and oneways without fields).
    pub struct Empty {}
}
