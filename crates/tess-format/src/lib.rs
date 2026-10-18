//! Tessera on-disk format (architecture §6.1, §7, Appendices H and I).
//!
//! This crate is the single definition of every on-disk structure. It is
//! `no_std`, contains no `unsafe` code but the CRC32C instruction ([`crc`])
//! and never panics on data-dependent
//! paths: decoders take byte slices and return `Result`. It is linked into the
//! kernel module (through `tess-kabi`) and into all userspace tools, so both
//! sides parse disks with the same code.
//!
//! All integers are little-endian. Layout is defined by explicit field-by-field
//! encoding (see [`codec`]); sizes are asserted by tests and golden vectors.

#![no_std]

pub mod addr;
pub mod block;
pub mod codec;
pub mod crc;
pub mod desc;
pub mod dir;
pub mod inode;
pub mod inomap;
pub mod jnl;
pub mod label;
pub mod region;
pub mod systab;

pub use codec::{Fixed, Reader, Writer};

/// Errors produced while decoding or validating on-disk data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// Buffer shorter than the structure.
    Truncated,
    /// Magic number mismatch.
    BadMagic,
    /// CRC32C mismatch.
    BadCrc,
    /// Unsupported format or structure version.
    BadVersion,
    /// Unknown enum value or block type.
    BadEnum,
    /// A padding or reserved field is non-zero.
    NonZeroReserved,
    /// A field value is outside its allowed range.
    OutOfRange,
    /// Block header owner/type/position does not match what the caller expected.
    WrongOwner,
    /// Internal structure inconsistent (overlapping entries, bad offsets).
    Inconsistent,
    /// Not enough free space in the block for the requested change.
    NoSpace,
    /// Entry not found.
    NotFound,
    /// Entry already exists.
    Exists,
    /// No majority of valid replicas.
    NoQuorum,
}

impl core::fmt::Display for FormatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::Truncated => "truncated",
            Self::BadMagic => "bad magic",
            Self::BadCrc => "bad crc32c",
            Self::BadVersion => "unsupported version",
            Self::BadEnum => "unknown enum value",
            Self::NonZeroReserved => "non-zero reserved field",
            Self::OutOfRange => "field out of range",
            Self::WrongOwner => "block owner mismatch",
            Self::Inconsistent => "inconsistent structure",
            Self::NoSpace => "no space in block",
            Self::NotFound => "not found",
            Self::Exists => "already exists",
            Self::NoQuorum => "no replica majority",
        };
        f.write_str(s)
    }
}

/// On-disk format version written by this code (§19.6).
pub const FORMAT_VERSION: u32 = 1;

/// Maximum replicas per block (§7.1).
pub const MAX_REPL: usize = 3;

/// Size of one descriptor slot and of the descriptor area (§7.2).
pub const DESC_SLOT_SIZE: u64 = 512 * 1024;
pub const DESC_AREA_SIZE: u64 = 2 * DESC_SLOT_SIZE;

/// Log page size (§7.9.1).
pub const LOG_PAGE_SIZE: usize = 4096;

/// Well-known system inode numbers (§7.4).
pub mod ino {
    pub const INODE_FILE: u64 = 1;
    pub const ROOT_DIR: u64 = 2;
    pub const DISK_TABLE: u64 = 3;
    pub const POOL_TABLE: u64 = 4;
    pub const ALLOC_MAP_DIR: u64 = 5;
    pub const JOURNAL_TABLE: u64 = 6;
    pub const FILESET_TABLE: u64 = 7;
    pub const SNAPSHOT_TABLE: u64 = 8;
    pub const QUOTA_USER: u64 = 9;
    pub const QUOTA_GROUP: u64 = 10;
    pub const QUOTA_FILESET: u64 = 11;
    pub const POLICY: u64 = 12;
    pub const INODE_ALLOC_MAP: u64 = 13;
    pub const MUL_DIR: u64 = 14;
    /// First inode number for per-pool alloc map files.
    pub const ALLOC_MAP_FIRST: u64 = 64;
    /// First inode number available to user files.
    pub const FIRST_USER: u64 = 1024;
}
