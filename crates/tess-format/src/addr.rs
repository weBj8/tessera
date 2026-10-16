//! Disk addresses and block pointers (§7.1).

use crate::codec::{Fixed, Reader, Writer};
use crate::{FormatError, MAX_REPL};

/// One subblock-aligned location: disk index (1-based, 0 = null) and
/// subblock number from `data_start` of that disk. 12 bytes on disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DiskAddr {
    pub disk: u32,
    pub sub: u64,
}

impl DiskAddr {
    pub const NULL: Self = Self { disk: 0, sub: 0 };

    pub fn new(disk: u32, sub: u64) -> Self {
        Self { disk, sub }
    }

    pub fn is_null(&self) -> bool {
        self.disk == 0
    }
}

impl Fixed for DiskAddr {
    const SIZE: usize = 12;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(self.disk)?;
        w.u64(self.sub)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let disk = r.u32()?;
        let sub = r.u64()?;
        if disk == 0 && sub != 0 {
            return Err(FormatError::Inconsistent);
        }
        Ok(Self { disk, sub })
    }
}

/// `BlockPtr.flags` bits.
pub mod ptr_flags {
    /// Replica `i` is stale (bit `i`, i < 3).
    pub const STALE_MASK: u16 = 0b111;
    /// Preallocated, reads return zeros.
    pub const UNWRITTEN: u16 = 1 << 3;
    /// Logical block known to be all zeros, no I/O.
    pub const ZERO: u16 = 1 << 4;
    pub const ALL: u16 = STALE_MASK | UNWRITTEN | ZERO;
}

/// One logical block of a file with up to [`MAX_REPL`] replicas. 48 bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct BlockPtr {
    pub addr: [DiskAddr; MAX_REPL],
    /// Subblocks used: S for a full block, fewer for a fragment.
    pub nsub: u16,
    pub flags: u16,
    /// Snapshot epoch the block was allocated in (§15.1): the id of the
    /// newest snapshot taken before it. Snapshots with a larger id share
    /// it, so it is copied on write and kept when the file drops it.
    pub birth: u64,
}

impl BlockPtr {
    pub const NULL: Self = Self {
        addr: [DiskAddr::NULL; MAX_REPL],
        nsub: 0,
        flags: 0,
        birth: 0,
    };

    /// A hole: no replica allocated.
    pub fn is_hole(&self) -> bool {
        self.addr.iter().all(DiskAddr::is_null)
    }

    pub fn replicas(&self) -> impl Iterator<Item = (usize, &DiskAddr)> {
        self.addr.iter().enumerate().filter(|(_, a)| !a.is_null())
    }

    pub fn is_stale(&self, replica: usize) -> bool {
        replica < MAX_REPL && self.flags & (1 << replica) != 0
    }
}

impl Fixed for BlockPtr {
    const SIZE: usize = 48;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        for a in &self.addr {
            w.put(a)?;
        }
        w.u16(self.nsub)?;
        w.u16(self.flags)?;
        w.u64(self.birth) // 3 × 12 + 2 + 2 + 8 = 48
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let mut addr = [DiskAddr::NULL; MAX_REPL];
        for a in &mut addr {
            *a = r.get()?;
        }
        let nsub = r.u16()?;
        let flags = r.u16()?;
        let birth = r.u64()?;
        if flags & !ptr_flags::ALL != 0 {
            return Err(FormatError::NonZeroReserved);
        }
        let p = Self {
            addr,
            nsub,
            flags,
            birth,
        };
        if p.is_hole() && (nsub != 0 || flags != 0 || birth != 0) {
            return Err(FormatError::Inconsistent);
        }
        if !p.is_hole() && nsub == 0 {
            return Err(FormatError::Inconsistent);
        }
        Ok(p)
    }
}

// Fuzzing only: generate structurally valid values so round-trip properties
// exercise real encodings instead of stopping at validation.
#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for DiskAddr {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let disk = u32::arbitrary(u)?;
        let sub = if disk == 0 { 0 } else { u64::arbitrary(u)? };
        Ok(Self { disk, sub })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for BlockPtr {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let addr = <[DiskAddr; MAX_REPL]>::arbitrary(u)?;
        let mut p = Self {
            addr,
            nsub: 0,
            flags: 0,
            birth: 0,
        };
        if !p.is_hole() {
            p.nsub = u16::arbitrary(u)?.max(1);
            p.flags = u16::arbitrary(u)? & ptr_flags::ALL;
            p.birth = u64::arbitrary(u)?;
        }
        Ok(p)
    }
}
