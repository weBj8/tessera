//! Common wire types (Appendix B.1, §8.1).

use alloc::vec::Vec;
use tess_format::addr::BlockPtr;
use tess_format::inode::Ts;
use tess_wire_derive::Wire;

use crate::wire::WireError;

pub type NodeId = u32;
pub type Ino = u64;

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

/// Lockable objects (§8.1.1). Tag = declaration order.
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
    /// together (§8.1.1, per-unit refinement of `Inode`).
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
    /// (§9.3 orphan step).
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

/// Token modes (§8.1.2). Generic modes for all keys except `Inode`, inode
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

/// Pending inode changes of a `ws` writer (§8.6.2).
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
    /// Client memory the server RDMA READs/WRITEs (§11.3).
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
