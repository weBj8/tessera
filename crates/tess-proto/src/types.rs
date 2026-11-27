//! Common wire types (§19.1, §9.1).

use alloc::vec::Vec;
use tess_format::addr::BlockPtr;
use tess_format::inode::Ts;
use tess_wire_derive::Wire;

use crate::wire::WireError;

pub type NodeId = u32;
pub type Ino = u64;

/// Number of virtual token partitions per file system (§9.7).
pub const N_TOKEN_PARTS: u16 = 64;

/// Subset of a file system's token space: a bitmask over the 64 virtual
/// partitions (`parts`) plus the FSM-pinned key space (`fsm`, §9.7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PartMask {
    pub parts: u64,
    pub fsm: bool,
}

impl PartMask {
    pub const NONE: Self = Self {
        parts: 0,
        fsm: false,
    };
    pub const ALL: Self = Self {
        parts: u64::MAX,
        fsm: true,
    };

    pub const fn is_empty(self) -> bool {
        self.parts == 0 && !self.fsm
    }

    pub const fn union(self, other: Self) -> Self {
        Self {
            parts: self.parts | other.parts,
            fsm: self.fsm || other.fsm,
        }
    }

    pub const fn diff(self, other: Self) -> Self {
        Self {
            parts: self.parts & !other.parts,
            fsm: self.fsm && !other.fsm,
        }
    }

    pub const fn inter(self, other: Self) -> Self {
        Self {
            parts: self.parts & other.parts,
            fsm: self.fsm && other.fsm,
        }
    }

    pub const fn contains_part(self, part: u16) -> bool {
        part < N_TOKEN_PARTS && (self.parts & (1u64 << part)) != 0
    }

    pub fn contains_ino(self, ino: u64) -> bool {
        self.contains_part(ino_partition(ino))
    }

    pub fn contains_key(self, key: &TokenKey) -> bool {
        match key_partition(key) {
            None => self.fsm,
            Some(p) => self.contains_part(p),
        }
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Virtual token partition (`0..64`) of inode `ino`, hashed by 32-inode
/// stripe (`ino >> 5`) so every key of one file and 32 consecutive inodes
/// land on the same partition (§9.7).
pub fn ino_partition(ino: u64) -> u16 {
    (splitmix64(ino >> 5) as u16) & 63
}

/// Virtual token partition (`0..64`) of `key`, or `None` for keys pinned to
/// the file system manager (`FsGlobal`, `AllocRegion`, `InoRegion`, `Quota`,
/// §9.7).
pub fn key_partition(key: &TokenKey) -> Option<u16> {
    match *key {
        TokenKey::FsGlobal { .. }
        | TokenKey::AllocRegion { .. }
        | TokenKey::InoRegion { .. }
        | TokenKey::Quota { .. } => None,
        // Two 1 KiB inodes per 2 KiB `InodeRec` unit: `unit >> 4 == ino >> 5`.
        TokenKey::InodeRec { unit } => Some((splitmix64(unit >> 4) as u16) & 63),
        TokenKey::Inode { ino }
        | TokenKey::Metanode { ino }
        | TokenKey::Range { ino }
        | TokenKey::Xattr { ino }
        | TokenKey::Flock { ino }
        | TokenKey::InodeObj { ino }
        | TokenKey::Open { ino } => Some(ino_partition(ino)),
        TokenKey::DirBlock { dir, .. } | TokenKey::DirName { dir, .. } => Some(ino_partition(dir)),
    }
}

/// Deterministic Rendezvous (HRW) owner of virtual partition `part` among
/// `managers` for file system `fs_id` (§9.7). Returns `0` if `managers` is empty.
pub fn partition_owner(fs_id: &[u8; 16], part: u16, managers: &[NodeId]) -> NodeId {
    if managers.is_empty() {
        return 0;
    }
    if managers.len() == 1 {
        return managers.first().copied().unwrap_or(0);
    }
    let (chunks, _) = fs_id.as_chunks::<8>();
    let lo = chunks.first().copied().map_or(0, u64::from_le_bytes);
    let hi = chunks.get(1).copied().map_or(0, u64::from_le_bytes);
    let seed = splitmix64(lo ^ splitmix64(hi ^ u64::from(part)));
    let mut best_node = 0;
    let mut best_score = 0u64;
    for &m in managers {
        let score = splitmix64(seed ^ u64::from(m));
        if best_node == 0 || score > best_score || (score == best_score && m < best_node) {
            best_score = score;
            best_node = m;
        }
    }
    best_node
}

/// Target node serving `key` in `fs_id` given `fsm` and `managers` (§9.7).
pub fn route_key(fs_id: &[u8; 16], fsm: NodeId, managers: &[NodeId], key: &TokenKey) -> NodeId {
    match key_partition(key) {
        None => fsm,
        Some(p) => {
            if managers.is_empty() {
                fsm
            } else {
                let owner = partition_owner(fs_id, p, managers);
                if owner == 0 { fsm } else { owner }
            }
        }
    }
}

/// Target node serving POSIX locks (`Plock`) of `ino` in `fs_id` (§9.7).
pub fn route_ino(fs_id: &[u8; 16], fsm: NodeId, managers: &[NodeId], ino: u64) -> NodeId {
    if managers.is_empty() {
        fsm
    } else {
        let owner = partition_owner(fs_id, ino_partition(ino), managers);
        if owner == 0 { fsm } else { owner }
    }
}

/// Partition mask and FSM flag owned by `node` for `(fs_id, fsm, managers)`.
pub fn node_part_mask(
    fs_id: &[u8; 16],
    fsm: NodeId,
    managers: &[NodeId],
    node: NodeId,
) -> PartMask {
    if node == 0 {
        return PartMask::NONE;
    }
    let mut parts = 0u64;
    if managers.is_empty() {
        if fsm == node {
            parts = u64::MAX;
        }
    } else {
        for p in 0..N_TOKEN_PARTS {
            if partition_owner(fs_id, p, managers) == node {
                parts |= 1u64 << p;
            }
        }
    }
    PartMask {
        parts,
        fsm: fsm == node,
    }
}

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

/// Half-open byte range `[start, end)`; `end = u64::MAX` means ∞.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[wire(check)]
pub struct Range64 {
    pub start: u64,
    pub end: u64,
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for Range64 {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let (a, b) = <(u64, u64)>::arbitrary(u)?;
        Ok(Self {
            start: a.min(b),
            end: a.max(b),
        })
    }
}

impl Range64 {
    /// The whole token space; also the required value for keys without ranges.
    pub const FULL: Self = Self {
        start: 0,
        end: u64::MAX,
    };

    pub fn check(&self) -> Result<(), WireError> {
        if self.start <= self.end {
            Ok(())
        } else {
            Err(WireError::Invalid)
        }
    }
}

#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Epochs {
    pub mem: u64,
    pub role: u64,
}

/// Where a block image travels: inline in the bulk (TCP) or by RDMA READ.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[repr(u8)]
pub enum ImageLoc {
    /// Bytes are in the frame's bulk at `bulk_off`.
    Inline {
        bulk_off: u32,
    } = 0,
    Rdma {
        rkey: u32,
        raddr: u64,
    } = 1,
}

/// Reference to a block image (`BlockImageRef`, B.1).
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct BlockImageRef {
    pub loc: ImageLoc,
    pub len: u32,
    pub crc32c: u32,
}

/// Lockable objects (§9.1). Tag = declaration order.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum TokenKey {
    Inode {
        ino: Ino,
    },
    Metanode {
        ino: Ino,
    },
    Range {
        ino: Ino,
    },
    DirBlock {
        dir: Ino,
        bucket: u64,
    },
    DirName {
        dir: Ino,
        hash: u64,
    },
    AllocRegion {
        pool: u16,
        region: u32,
    },
    InoRegion {
        region: u32,
    },
    Xattr {
        ino: Ino,
    },
    Quota {
        kind: u8,
        id: u32,
    },
    FsGlobal {
        what: u16,
    },
    Flock {
        ino: Ino,
    },
    /// One metadata cache unit of inode records (the inodes
    /// `unit * per_unit ..`): their bytes are cached and journaled
    /// together (§9.1, per-unit refinement of `Inode`).
    InodeRec {
        unit: u64,
    },
    /// Metadata blocks owned by an inode: indirect blocks, directory
    /// blocks, symlink blocks.
    InodeObj {
        ino: Ino,
    },
    /// The file is open on the holder (`Ro`, pinned while it is), or the
    /// holder frees it once unlinked (`Xw`): a pinned `Ro` is kept on
    /// revoke, so an unlinked file is freed by the last node to close it
    /// (§10.3 orphan step).
    Open {
        ino: Ino,
    },
}

impl TokenKey {
    pub fn is_inode(&self) -> bool {
        matches!(self, Self::Inode { .. })
    }
    pub fn is_range(&self) -> bool {
        matches!(self, Self::Range { .. })
    }
    /// Keys whose pinned holders keep them when revoked (the requester
    /// is refused instead): locks and open files.
    pub fn is_held_by_users(&self) -> bool {
        matches!(self, Self::Flock { .. } | Self::Open { .. })
    }
}

/// Token modes (§9.2). Generic modes for all keys except `Inode`, inode
/// modes for `Inode` only; `Nl` is valid for both.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum Mode {
    Nl = 0,
    Ro = 1,
    Xw = 2,
    Ship = 3,
    InoRs = 4,
    InoWs = 5,
    InoRx = 6,
    InoXw = 7,
}

impl Mode {
    /// Whether `self` is a legal mode for `key`.
    pub fn valid_for(self, key: &TokenKey) -> bool {
        match self {
            Self::Nl => true,
            Self::Ro | Self::Xw => !key.is_inode(),
            Self::Ship => key.is_range(),
            Self::InoRs | Self::InoWs | Self::InoRx | Self::InoXw => key.is_inode(),
        }
    }
}

/// `(key, mode)` must be legal and ranges only appear on `Range` keys.
pub fn check_key(key: &TokenKey, mode: Mode, ranges: &[Range64]) -> Result<(), WireError> {
    if !mode.valid_for(key) {
        return Err(WireError::Invalid);
    }
    if !key.is_range() && ranges.iter().any(|r| *r != Range64::FULL) {
        return Err(WireError::Invalid);
    }
    Ok(())
}

/// Status codes (B.10); also the `status` field of reply headers.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[repr(u16)]
pub enum TessErr {
    Ok = 0,
    StaleEpoch = 1,
    Recovering = 2,
    NotMetanode = 3,
    Fenced = 4,
    StaleInstance = 5,
    NoMem = 6,
    NoSpc = 7,
    Io = 8,
    NotServed = 9,
    Range = 10,
    Busy = 11,
    Proto = 12,
    Denied = 13,
    Corrupt = 14,
    Shutdown = 15,
}

impl TessErr {
    pub fn from_u16(v: u16) -> Result<Self, WireError> {
        u8::try_from(v)
            .ok()
            .and_then(|b| <Self as crate::wire::Wire>::from_slice(&[b]).ok())
            .ok_or(WireError::BadEnum)
    }
}

/// Body of a reply whose header `status` is not `Ok`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct ErrInfo {
    /// Where to go instead (new MN, leader, server), 0 if unknown.
    pub hint_node: NodeId,
    pub hint_epochs: Epochs,
}

/// Pending inode changes of a `ws` writer (§9.2).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct InodeDelta {
    pub max_size: u64,
    pub max_mtime: Ts,
    pub ctime: Ts,
    pub nsub_delta: i64,
    /// `(logical block, pointer)`.
    pub new_ptrs: Vec<(u64, BlockPtr)>,
    pub seq: u64,
}

/// `attr_mask` bits selecting fields of [`Attrs`].
pub mod attr_mask {
    pub const MODE: u32 = 1 << 0;
    pub const UID: u32 = 1 << 1;
    pub const GID: u32 = 1 << 2;
    pub const NLINK: u32 = 1 << 3;
    pub const SIZE: u32 = 1 << 4;
    pub const NSUB: u32 = 1 << 5;
    pub const ATIME: u32 = 1 << 6;
    pub const MTIME: u32 = 1 << 7;
    pub const CTIME: u32 = 1 << 8;
    pub const BTIME: u32 = 1 << 9;
    pub const ALL: u32 = (1 << 10) - 1;
}

/// Inode attributes as served by the MN.
#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Attrs {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u64,
    pub nsub: u64,
    pub atime: Ts,
    pub mtime: Ts,
    pub ctime: Ts,
    pub btime: Ts,
}

/// One RDMA scatter/gather element.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Sge {
    pub addr: u64,
    pub len: u32,
    pub rkey: u32,
}

/// How bulk data moves for an I/O request.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[repr(u8)]
pub enum DataLoc {
    /// In the frame bulk (TCP).
    Tcp = 0,
    /// Client memory the server RDMA READs/WRITEs (§13.3).
    Rdma(Vec<Sge>) = 1,
}

/// I/O priority class at the NSD server.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum IoClass {
    Meta = 0,
    Journal = 1,
    Data = 2,
    Background = 3,
}
