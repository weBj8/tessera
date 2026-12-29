//! Message bodies of the kernel RPC services (§13.4).
//!
//! Each struct is the body of one `(service, op, kind)`; the catalog in
//! [`crate::catalog`] maps codes to these types. Field order is the wire
//! order. Types with `#[wire(check)]` validate cross-field invariants on
//! decode, so `tess-core` only ever sees well-formed messages.

use alloc::vec::Vec;
use tess_wire_derive::Wire;

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

use crate::types::*;
use crate::wire::{Bytes, WireError};
use tess_format::inode::Ts;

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

// ---- B.3 TOK (§9.3) --------------------------------------------------
/// `TokAcquire.flags`.
pub mod acq_flags {
    pub const TRY: u32 = 1 << 0;
    pub const PREFETCH: u32 = 1 << 1;
    pub const WITH_DATA: u32 = 1 << 2;
    /// The requester may ship its operation to the holder instead (§9.8):
    /// a `Busy` naming a single other holder does not make it the key's
    /// waiting writer.
    pub const SHIP: u32 = 1 << 3;
    pub const ALL: u32 = TRY | PREFETCH | WITH_DATA | SHIP;
}

msgs! {
    #[wire(check)]
    pub struct TokReq { pub key: TokenKey, pub mode: Mode, pub required: Range64, pub desired: Range64 }
    #[wire(check)]
    pub struct TokAcquire {
        pub req_id: u64, pub epochs: Epochs, pub flags: u32,
        pub keys: Vec<TokReq>,
        /// Second round only: replies collected from holders (§9.3).
        pub revoke_replies: Vec<TokRevokeReply>,
    }
    pub struct TokGrant { pub req_id: u64, pub results: Vec<TokResult> }
    #[wire(check)]
    pub struct TokRelinquish { pub keys: Vec<(TokenKey, Mode, Range64)> }
    pub struct TokReport { pub partition: u32, pub cursor: u64 }
    pub struct HeldToken { pub key: TokenKey, pub mode: Mode, pub ranges: Vec<Range64>, pub seq: u64 }
    pub struct TokReportReply {
        pub tokens: Vec<HeldToken>, pub next_cursor: Option<u64>,
        /// POSIX locks this node holds (§11.9), for the lock table.
        pub plocks: Vec<Plock>,
    }
    /// The sender's mount of the file system (`EXT_FS_ID`) failed a
    /// metadata I/O and stopped all its I/O (§15.5): the file system
    /// manager freezes its tokens across all shards, recovers its journal
    /// and then frees its tokens, as for a failed node, while the node
    /// stays up.
    pub struct TokWithdraw { pub reason: u32 }
    /// Sent by the file system manager (`EXT_FS_ID`) to every active token
    /// manager shard once `node`'s journal was replayed (§15.1).
    pub struct TokRecovered { pub node: NodeId, pub inc: u32 }
    /// Sent by the file system manager (`EXT_FS_ID`) to every active token
    /// manager shard before recovering `node` (§15.1, §15.5).
    pub struct TokFreezeWithdraw {
        pub node: NodeId,
        /// Its mount withdrew: [`crate::catalog::EXT_LAST_XID`] says up to
        /// which call id.
        pub withdraw: bool,
        pub min_epoch: u64,
    }
    /// Shard's reply to [`TokFreezeWithdraw`]: whether `node` held any token
    /// or POSIX lock on this shard, and the files whose `Range` token `node`
    /// held in `XW` (§12.4a).
    #[wire(check)]
    pub struct TokFreezeReply {
        pub held: bool,
        pub xw_inos: Vec<u64>,
    }
}

impl TokFreezeReply {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.xw_inos, 65_536)
    }
}

// ---- Allocation manager (§10.7) ----------------------------------------
/// Most segments or inode regions in one [`AllocReport`].
pub const MAX_ALLOC_ENTRIES: usize = 32_768;
/// Most disks in an [`AllocReport`] or [`AllocSummary`].
pub const MAX_ALLOC_DISKS: usize = 4096;

msgs! {
    /// A disk that takes new blocks, as the reporter's geometry has it:
    /// its pool and the number of alloc map segments per region.
    pub struct AllocDisk { pub disk: u32, pub pool: u16, pub segs_per_region: u32 }
    /// Free full blocks of segment `seg` of `disk` (`region ×
    /// segs_per_region + k`).
    pub struct AllocSeg { pub disk: u32, pub seg: u32, pub free: u32 }
    /// A node's allocation changes, to the file system's allocation
    /// manager (its token server, `EXT_FS_ID`): the free blocks of the
    /// segments and the used inodes of the inode regions it changed, as of
    /// its last commit. Values of a region count only while the sender
    /// holds its token in `XW`; a `seed` (counted from disk, without
    /// tokens) only fills what the manager does not know.
    #[wire(check)]
    pub struct AllocReport {
        pub n_regions: u32, pub n_ino_regions: u32,
        pub disks: Vec<AllocDisk>,
        pub segs: Vec<AllocSeg>,
        /// `(inode region, used inodes)`.
        pub inos: Vec<(u32, u32)>,
        pub seed: bool,
    }
    /// Free blocks of one disk per region (`u64::MAX`: not known).
    pub struct AllocDiskFree { pub disk: u32, pub regions: Vec<u64> }
    /// The manager's view, for the reporter's disks: free blocks per disk
    /// and region, used inodes, whether every count is known, and whether
    /// the reporter should send a seed.
    #[wire(check)]
    pub struct AllocSummary {
        pub complete: bool, pub want_seed: bool,
        pub disks: Vec<AllocDiskFree>,
        pub used_inodes: u64,
    }
}

impl AllocReport {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.disks, MAX_ALLOC_DISKS)?;
        at_most(&self.segs, MAX_ALLOC_ENTRIES)?;
        at_most(&self.inos, MAX_ALLOC_ENTRIES)
    }
}

impl AllocSummary {
    pub fn check(&self) -> Result<(), WireError> {
        at_most(&self.disks, MAX_ALLOC_DISKS)
    }
}

// ---- POSIX byte-range locks (§11.9) -------------------------------------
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
    /// The holder is still working on the `TokRevoke` the requester sent
    /// as call `xid` (§9.3): sent every 10 s until it answers, it keeps
    /// the requester from declaring the holder unresponsive.
    pub struct TokRevokeBusy { pub xid: u64 }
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

// ---- B.8 DIR (directory metanode, §9.8) ----------------------------------
/// `DirOp.op`: the namespace operation a node ships to the metanode of a
/// directory.
pub mod dir_op {
    /// Look up `name`.
    pub const LOOKUP: u8 = 1;
    /// Create `name` (file, directory, special file per `mode`); with
    /// [`super::dir_flags::OPEN`] an existing regular file is returned
    /// instead (`open(O_CREAT)` without `O_EXCL`).
    pub const CREATE: u8 = 2;
    /// Symbolic link `name` to `target`.
    pub const SYMLINK: u8 = 3;
    /// Hard link `name` to inode `ino`.
    pub const LINK: u8 = 4;
    pub const UNLINK: u8 = 5;
    pub const RMDIR: u8 = 6;
    /// Rename `name` to `name2`, both in `dir`; `flags` carries the
    /// `RENAME_*` bits shifted by 8.
    pub const RENAME: u8 = 7;
    /// Make the operations shipped so far durable (fsync on the
    /// requester).
    pub const COMMIT: u8 = 8;
    /// Free orphan `ino` of generation `mode` (0: any) where its blocks
    /// are: a node that would free a file whose inode-object token
    /// another node holds sends it there (§10.4). `dir` and the names are
    /// unused. The receiver frees it (or, with the file open there, leaves it
    /// to its last close) and answers once done.
    pub const REAP: u8 = 9;
    /// The size, times and blocks of file `ino` of generation `mode`
    /// (0: any) as the node holding its range token in XW has them in
    /// memory (§9.2): a `stat` sent here by the token server's `Busy`
    /// instead of revoking the writer, which would write its data back
    /// first. `dir` and the names are unused. The receiver answers
    /// `attr`, or an error when it no longer holds the token in XW (the
    /// requester then revokes as before).
    pub const ATTR: u8 = 10;
    /// Map logical blocks `ino..ino + mode` of file `dir` whole, as for a
    /// writeback of whole blocks (§9.9): a node writing a file whose
    /// inode-object token another node holds (the file's metanode) asks
    /// it to map the blocks instead of taking the token, which would
    /// hand the block map back and forth between the writers of one
    /// file. At most [`MAX_FILE_MAP`] blocks. The receiver allocates,
    /// makes new blocks durable (commits) and answers each block's
    /// location as a [`FileLoc`] in the reply's bulk; the requester
    /// journals the write intents of blocks with copies it overwrites
    /// in place itself, then writes the data.
    pub const FMAP: u8 = 11;
    /// Blocks `ino..ino + mode` of file `dir`, mapped by an `FMAP`
    /// unwritten, are written: clear the flag, durably (commits).
    pub const FWRITTEN: u8 = 12;
    /// Publish the size (`rdev`), mtime (`now`) and ctime (`target`: 8
    /// bytes of seconds and 4 of nanoseconds, little-endian) of file
    /// `dir`, only growing, as the writer's inode writeback would (§9.2);
    /// with [`super::dir_flags::SYNC`], durably. `attr` answers the
    /// inode after.
    pub const FSIZE: u8 = 13;
    /// Check whether fileset `mode` (`root_ino` in `dir`) is busy on this
    /// mount (`dir != 0, uid == 0`: answer `EBUSY` if active dentries or open
    /// files reference it; `dir != 0, uid != 0`: invalidate its cached
    /// junction dentry and bump `meta_gen`; `dir == 0, uid == 0`: prompt
    /// queued background orphan reaping without waiting, answering `-EAGAIN`
    /// with target `reap_seq` in `attr.ino` until drained, §16.2).
    pub const FSET_CHECK: u8 = 14;
    pub const MAX: u8 = FSET_CHECK;
}

/// Most blocks one `FMAP` maps (the kernel's writeback group).
pub const MAX_FILE_MAP: u32 = 256;

/// `DirOp.flags`.
pub mod dir_flags {
    /// `CREATE`: return an existing regular file `name` instead of `EEXIST`.
    pub const OPEN: u32 = 1 << 0;
    /// `LOOKUP`: only the inode number `name` links to (`attr.ino`, the
    /// rest zero). A requester revalidating a name it has the inode of
    /// checks the generation itself: the metanode reading the inode's
    /// record would take its record token from the node changing it.
    pub const NAME: u32 = 1 << 1;
    /// `RENAME`: the Linux `RENAME_*` flags, shifted by this.
    pub const RENAME_SHIFT: u32 = 8;
    /// `FSIZE`: commit before answering (an fsync on the requester).
    pub const SYNC: u32 = 1 << 2;
    pub const ALL: u32 = OPEN | NAME | SYNC | (0xff << RENAME_SHIFT);
}

/// `DirOpReply.flags`.
pub mod dir_reply_flags {
    /// The metanode has no other use for the directory: the requester takes
    /// its tokens next time instead of shipping.
    pub const IDLE: u32 = 1 << 0;
    /// `CREATE` with `OPEN`: the file was created (not found).
    pub const CREATED: u32 = 1 << 1;
    /// `other` holds an inode's attributes (a rename's replaced or
    /// exchanged inode).
    pub const OTHER: u32 = 1 << 2;
    /// This node is not the directory's metanode (it holds none of its
    /// tokens, or has the file system unmounted): ask the token server
    /// again. Nothing was done.
    pub const NOT_METANODE: u32 = 1 << 3;
    /// The inode an `UNLINK`/`RMDIR` (`attr`) or a replacing `RENAME`
    /// (`other`) left without links was freed by the metanode.
    pub const FREED: u32 = 1 << 4;
    /// The holder only held `InodeObj` in `RO` with no recent local `XW`
    /// change and no other node shipping changes: the requester takes the
    /// directory on its next change without waiting out the busy window (§9.8).
    pub const RO_IDLE: u32 = 1 << 5;
}

/// Longest symbolic link target shipped.
pub const MAX_LINK_TARGET: usize = 4096;

msgs! {
    /// Attributes of an inode (as the kernel module's `tess_attr`).
    pub struct DirAttr {
        pub ino: u64, pub generation: u32, pub mode: u32, pub nlink: u32,
        pub uid: u32, pub gid: u32, pub rdev: u64, pub size: u64, pub blocks: u64,
        pub atime: Ts, pub mtime: Ts, pub ctime: Ts, pub btime: Ts, pub flags: u32,
    }
    /// A namespace operation in directory `dir` the requester ships to
    /// the directory's metanode (§9.8): the node holding its tokens runs
    /// it as its own, with the requester's ids, umask and time.
    #[wire(check)]
    pub struct DirOp {
        pub op: u8, pub flags: u32, pub dir: u64,
        pub name: Bytes, pub name2: Bytes, pub target: Bytes,
        pub ino: u64, pub mode: u32, pub umask: u32, pub uid: u32, pub gid: u32,
        pub rdev: u64, pub now: Ts,
    }
    /// One block an `FMAP` mapped, in its reply's bulk (a `Vec<FileLoc>`):
    /// its location and its other copies' (`disk` 0: none), and whether
    /// it is unwritten (`FWRITTEN` once written).
    pub struct FileLoc {
        pub disk: u32, pub off: u64, pub alt0_disk: u32, pub alt0_off: u64,
        pub alt1_disk: u32, pub alt1_off: u64, pub unwritten: bool,
    }
    /// `err`: 0 or the errno of the operation (positive). `attr`: the inode
    /// looked up, created, linked, removed (its link count after) or
    /// renamed; `dir`: the directory after the operation.
    pub struct DirOpReply {
        pub err: u32, pub flags: u32, pub attr: DirAttr, pub dir: DirAttr, pub other: DirAttr,
    }
    /// One item in a [`DirOpBatch`] (§9.8), carrying its own exactly-once
    /// request identity `(req_node, req_inc, req_seq, req_retry)`.
    #[wire(check)]
    pub struct DirOpItem {
        pub op: DirOp,
        pub req_node: u32,
        pub req_inc: u32,
        pub req_seq: u64,
        pub req_retry: u8,
    }
    /// Batch of namespace operations targeting the same directory `dir`
    /// shipped to its metanode in one RPC (§9.8).
    #[wire(check)]
    pub struct DirOpBatch {
        pub dir: u64,
        pub items: Vec<DirOpItem>,
    }
    /// Ordered outcomes for a [`DirOpBatch`] (1-to-1 with `items`).
    pub struct DirOpBatchReply {
        pub replies: Vec<DirOpReply>,
    }
}

/// Maximum number of operations carried in one [`DirOpBatch`] (§9.8).
pub const MAX_DIROP_BATCH: usize = 64;

impl DirOpItem {
    pub fn check(&self) -> Result<(), WireError> {
        self.op.check()?;
        if self.req_retry > 1 {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

impl DirOpBatch {
    pub fn check(&self) -> Result<(), WireError> {
        if self.dir == 0 || self.items.is_empty() || self.items.len() > MAX_DIROP_BATCH {
            return Err(WireError::Invalid);
        }
        for it in &self.items {
            it.check()?;
            if it.op.dir != self.dir {
                return Err(WireError::Invalid);
            }
        }
        Ok(())
    }
}

impl DirOp {
    pub fn check(&self) -> Result<(), WireError> {
        let name_ok = |b: &Bytes| b.0.len() <= 255 && !b.0.contains(&0) && !b.0.contains(&b'/');
        if self.op == 0
            || self.op > dir_op::MAX
            || self.flags & !dir_flags::ALL != 0
            || !name_ok(&self.name)
            || !name_ok(&self.name2)
            || self.target.0.len() > MAX_LINK_TARGET
            || (matches!(self.op, dir_op::FMAP | dir_op::FWRITTEN)
                && (self.mode == 0 || self.mode > MAX_FILE_MAP))
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

// ---- B.7 NSD -----------------------------------------------------------
/// `NsdWrite.flags`.
pub mod nsd_flags {
    pub const FUA: u32 = 1 << 0;
    pub const PREFLUSH: u32 = 1 << 1;
    pub const ALL: u32 = FUA | PREFLUSH;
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
    /// The write the sender sent as `xid` has ended, or never starts, once
    /// this is answered.
    pub struct NsdSettle { pub nsd_id: [u8; 16], pub xid: u64 }
    /// Discard (UNMAP/TRIM) `nsect` 512-byte sectors starting at `sector`
    /// on `nsd_id` (feature level 16, §13.5, §18.2).
    #[wire(check)]
    pub struct NsdDiscard { pub nsd_id: [u8; 16], pub sector: u64, pub nsect: u32 }
    pub struct NsdInfoReply { pub size: u64, pub sector_size: u32, pub wcache: bool, pub pi: bool, pub state: u8 }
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

impl NsdDiscard {
    pub fn check(&self) -> Result<(), WireError> {
        if self.nsect == 0 || self.sector.checked_add(u64::from(self.nsect)).is_none() {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

msgs! {
    /// Empty body (acks and oneways without fields).
    pub struct Empty {}
}
