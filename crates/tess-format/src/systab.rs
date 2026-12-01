//! System file record tables (§7.4).
//!
//! Every system-table block is a metadata block whose payload is
//! `count: u32, _pad: u32, records[count]`; records never cross blocks.

use crate::FormatError;
use crate::codec::{Fixed, Reader, Writer};

/// Records of type `T` that fit in one block payload of `payload_len` bytes.
pub fn records_per_block<T: Fixed>(payload_len: usize) -> usize {
    payload_len.saturating_sub(8) / T::SIZE
}

/// Decode all records of a table block payload.
pub fn decode_table<T: Fixed>(
    payload: &[u8],
    out: &mut impl FnMut(usize, T) -> Result<(), FormatError>,
) -> Result<usize, FormatError> {
    let mut r = Reader::new(payload);
    let count = r.u32()? as usize;
    r.zeros(4)?;
    if count > records_per_block::<T>(payload.len()) {
        return Err(FormatError::OutOfRange);
    }
    for i in 0..count {
        out(i, r.get()?)?;
    }
    r.zeros(r.remaining())?;
    Ok(count)
}

/// Encode records into a table block payload (rest zero-filled).
pub fn encode_table<'r, T: Fixed + 'r>(
    payload: &mut [u8],
    recs: impl ExactSizeIterator<Item = &'r T>,
) -> Result<(), FormatError> {
    if recs.len() > records_per_block::<T>(payload.len()) {
        return Err(FormatError::NoSpace);
    }
    payload.fill(0);
    let mut w = Writer::new(payload);
    w.u32(recs.len() as u32)?;
    w.zeros(4)?;
    for rec in recs {
        w.put(rec)?;
    }
    Ok(())
}

pub mod pool_flags {
    pub const SYSTEM: u16 = 1;
    pub const DATA: u16 = 2;
    pub const DEFAULT_PLACEMENT: u16 = 4;
    pub const FAST_TIER: u16 = 8;
    pub const ALL: u16 = 15;
}

/// Pool table entry (I.2). 128 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolEntry {
    pub id: u16,
    pub flags: u16,
    /// log2(block size), 16..=24.
    pub block_shift: u8,
    /// log2(subblocks per block), 5..=10.
    pub sub_shift: u8,
    pub stripe_method: u8,
    pub alloc_map_ino: u64,
    pub n_regions: u32,
    pub name: [u8; 32],
    pub created_ns: u64,
}

impl PoolEntry {
    pub fn block_size(&self) -> u64 {
        1 << self.block_shift
    }
    pub fn sub_size(&self) -> u64 {
        1 << (self.block_shift - self.sub_shift)
    }
}

impl Fixed for PoolEntry {
    const SIZE: usize = 128;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u16(self.id)?;
        w.u16(self.flags)?;
        w.u8(self.block_shift)?;
        w.u8(self.sub_shift)?;
        w.u8(self.stripe_method)?;
        w.zeros(1)?;
        w.u64(self.alloc_map_ino)?;
        w.u32(self.n_regions)?;
        w.zeros(4)?;
        w.bytes(&self.name)?;
        w.u64(self.created_ns)?;
        w.zeros(64)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let id = r.u16()?;
        let flags = r.u16()?;
        let block_shift = r.u8()?;
        let sub_shift = r.u8()?;
        let stripe_method = r.u8()?;
        r.zeros(1)?;
        let alloc_map_ino = r.u64()?;
        let n_regions = r.u32()?;
        r.zeros(4)?;
        let name = r.array()?;
        let created_ns = r.u64()?;
        r.zeros(64)?;
        if !(16..=24).contains(&block_shift)
            || !(crate::region::MIN_SUB_SHIFT..=crate::region::MAX_SUB_SHIFT).contains(&sub_shift)
            || block_shift - sub_shift < 9
            || flags & !pool_flags::ALL != 0
            || n_regions == 0
        {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self {
            id,
            flags,
            block_shift,
            sub_shift,
            stripe_method,
            alloc_map_ino,
            n_regions,
            name,
            created_ns,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    Free = 0,
    Assigned = 1,
    Clean = 2,
    Dirty = 3,
}

/// Journal table entry (I.3). 48 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalSlot {
    pub slot: u16,
    pub state: SlotState,
    pub node_id: u32,
    pub journal_ino: u64,
    pub size: u64,
    pub last_mount_ns: u64,
    pub last_clean_lsn: u64,
}

impl Fixed for JournalSlot {
    const SIZE: usize = 48;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u16(self.slot)?;
        w.u8(self.state as u8)?;
        w.zeros(1)?;
        w.u32(self.node_id)?;
        w.u64(self.journal_ino)?;
        w.u64(self.size)?;
        w.u64(self.last_mount_ns)?;
        w.u64(self.last_clean_lsn)?;
        w.zeros(8)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let slot = r.u16()?;
        let state = match r.u8()? {
            0 => SlotState::Free,
            1 => SlotState::Assigned,
            2 => SlotState::Clean,
            3 => SlotState::Dirty,
            _ => return Err(FormatError::BadEnum),
        };
        r.zeros(1)?;
        let e = Self {
            slot,
            state,
            node_id: r.u32()?,
            journal_ino: r.u64()?,
            size: r.u64()?,
            last_mount_ns: r.u64()?,
            last_clean_lsn: r.u64()?,
        };
        r.zeros(8)?;
        if !e.size.is_multiple_of(crate::LOG_PAGE_SIZE as u64) {
            return Err(FormatError::OutOfRange);
        }
        Ok(e)
    }
}

/// `FilesetEntry.flags` (§16.2).
pub mod fset_flags {
    /// An independent fileset: with the dependent filesets made inside it,
    /// an inode space that fileset snapshots cover (§16.1).
    pub const INDEPENDENT: u32 = 1 << 0;
    /// Detached from the live directory tree (`mmcrfileset` without `-J`,
    /// or after `tess fileset unlink`, §16.2).
    pub const UNLINKED: u32 = 1 << 1;
    /// `inode_space` holds the fileset's fixed inode space (§16.2, feature
    /// level 11); entries without it derive their space from `parent`.
    pub const EXPLICIT_SPACE: u32 = 1 << 2;
    /// Being deleted in resumable steps (`tess fileset delete`, §16.2).
    pub const DELETING: u32 = 1 << 3;
    /// Every flag this build knows.
    pub const KNOWN: u32 = INDEPENDENT | UNLINKED | EXPLICIT_SPACE | DELETING;
}

/// One fileset (§7.4): a directory subtree with its
/// own id, usage and limits (§16.2). Fileset 0 is the root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesetEntry {
    pub id: u32,
    pub flags: u32,
    /// Root directory of the fileset (its junction in the parent while linked).
    pub root_ino: u64,
    /// Fileset holding the junction (0 for the root fileset or while unlinked).
    pub parent: u32,
    /// Fixed snapshot/inode space when `fset_flags::EXPLICIT_SPACE` is set.
    pub inode_space: u32,
    pub created_ns: u64,
    pub name: [u8; 64],
    /// Hard inode limit of an independent fileset's space (`0` = unlimited).
    pub max_inodes: u64,
    /// Parent directory inode holding the junction (`0` while unlinked or legacy).
    pub junction_dir: u64,
    /// Resumable inode cursor while `fset_flags::DELETING` is set.
    pub del_cursor: u64,
}

impl Default for FilesetEntry {
    fn default() -> Self {
        Self {
            id: 0,
            flags: 0,
            root_ino: 0,
            parent: 0,
            inode_space: 0,
            created_ns: 0,
            name: [0; 64],
            max_inodes: 0,
            junction_dir: 0,
            del_cursor: 0,
        }
    }
}

impl Fixed for FilesetEntry {
    const SIZE: usize = 128;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(self.id)?;
        w.u32(self.flags)?;
        w.u64(self.root_ino)?;
        w.u32(self.parent)?;
        w.u32(self.inode_space)?;
        w.u64(self.created_ns)?;
        w.bytes(&self.name)?;
        w.u64(self.max_inodes)?;
        w.u64(self.junction_dir)?;
        w.u64(self.del_cursor)?;
        w.zeros(8)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let id = r.u32()?;
        let flags = r.u32()?;
        let root_ino = r.u64()?;
        let parent = r.u32()?;
        let inode_space = r.u32()?;
        let created_ns = r.u64()?;
        let name = r.array()?;
        let max_inodes = r.u64()?;
        let junction_dir = r.u64()?;
        let del_cursor = r.u64()?;
        r.zeros(8)?;
        if root_ino == 0
            || flags & !fset_flags::KNOWN != 0
            || (id == 0 && flags & (fset_flags::UNLINKED | fset_flags::DELETING) != 0)
            || (flags & fset_flags::EXPLICIT_SPACE == 0 && inode_space != 0)
            || (flags & fset_flags::INDEPENDENT == 0 && max_inodes != 0)
            || (flags & fset_flags::DELETING != 0 && flags & fset_flags::UNLINKED == 0)
        {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self {
            id,
            flags,
            root_ino,
            parent,
            inode_space,
            created_ns,
            name,
            max_inodes,
            junction_dir,
            del_cursor,
        })
    }
}

/// `SnapshotEntry.state` values.
pub mod snap_state {
    /// The table's first record: `id` 0, `created_ns` holds the snapshot
    /// epoch (the largest id ever handed out).
    pub const META: u8 = 0;
    pub const VALID: u8 = 1;
    pub const DELETING: u8 = 2;
}

/// One snapshot (§7.4, §16.1): read-only image at `created_ns` of the
/// whole file system (`space` 0) or of independent fileset `space`'s
/// inode space. Its records and dead list are in shadow inode file
/// `SNAP_BASE + slot % 16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub id: u64,
    pub state: u8,
    pub slot: u16,
    pub space: u32,
    pub created_ns: u64,
    pub name: [u8; 64],
}

impl Fixed for SnapshotEntry {
    const SIZE: usize = 128;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u64(self.id)?;
        w.u8(self.state)?;
        w.zeros(1)?;
        w.u16(self.slot)?;
        w.u32(self.space)?;
        w.u64(self.created_ns)?;
        w.bytes(&self.name)?;
        w.zeros(40)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let id = r.u64()?;
        let state = r.u8()?;
        r.zeros(1)?;
        let slot = r.u16()?;
        let space = r.u32()?;
        let created_ns = r.u64()?;
        let name = r.array()?;
        r.zeros(40)?;
        if state > snap_state::DELETING || (state == snap_state::META) != (id == 0) {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self {
            id,
            state,
            slot,
            space,
            created_ns,
            name,
        })
    }
}

/// One entry of a missed-update list (§12.4): a copy on disk `disk` of
/// a block of inode `ino` missed a write, recorded while the disk's
/// repair generation was `rgen` (inode 0: every inode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct MissedEntry {
    pub disk: u32,
    pub rgen: u32,
    pub ino: u64,
}

impl Fixed for MissedEntry {
    const SIZE: usize = 16;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(self.disk)?;
        w.u32(self.rgen)?;
        w.u64(self.ino)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let disk = r.u32()?;
        let rgen = r.u32()?;
        let ino = r.u64()?;
        if disk == 0 {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self { disk, rgen, ino })
    }
}

/// One entry of a log slot's forwarded `DirOp` idempotency ring (§9.8):
/// maps `(req_node, req_inc, req_seq)` to the recorded outcome so retries
/// after a metanode crash between commit and reply execute exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirDedupEntry {
    pub req_node: u32,
    pub req_inc: u32,
    pub req_seq: u64,
    pub dir: u64,
    pub err: u32,
    pub flags: u32,
    pub ino: u64,
    pub other_ino: u64,
}

impl Fixed for DirDedupEntry {
    const SIZE: usize = 48;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(self.req_node)?;
        w.u32(self.req_inc)?;
        w.u64(self.req_seq)?;
        w.u64(self.dir)?;
        w.u32(self.err)?;
        w.u32(self.flags)?;
        w.u64(self.ino)?;
        w.u64(self.other_ino)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let req_node = r.u32()?;
        let req_inc = r.u32()?;
        let req_seq = r.u64()?;
        let dir = r.u64()?;
        let err = r.u32()?;
        let flags = r.u32()?;
        let ino = r.u64()?;
        let other_ino = r.u64()?;
        if req_node == 0 || req_seq == 0 {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self {
            req_node,
            req_inc,
            req_seq,
            dir,
            err,
            flags,
            ino,
            other_ino,
        })
    }
}
