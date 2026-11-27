//! File system descriptor (§7.2) and disk table entries (§7.4).
//!
//! A descriptor replica is a 1 MiB area at `data_start` of an NSD in the
//! descriptor set, with two 512 KiB slots (A at offset 0, B at 512 KiB). Each
//! slot starts with one 4 KiB descriptor block.

use crate::addr::BlockPtr;
use crate::block::{self, BlockHeader, BlockTrailer, BlockType, Expect};
use crate::codec::{Fixed, Reader, Writer};
use crate::{FORMAT_VERSION, FormatError};

pub const DESC_BLOCK_SIZE: usize = 4096;
/// Descriptor block owner (FS-global).
pub const DESC_OWNER: u64 = 0;

/// Mount state recorded in the descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FsState {
    Clean = 0,
    Mounted = 1,
    NeedsRecovery = 2,
    Panic = 3,
}

impl FsState {
    fn from_u32(v: u32) -> Result<Self, FormatError> {
        Ok(match v {
            0 => Self::Clean,
            1 => Self::Mounted,
            2 => Self::NeedsRecovery,
            3 => Self::Panic,
            _ => return Err(FormatError::BadEnum),
        })
    }
}

/// Feature bits (§19).
pub mod features {
    /// incompat: compact block pointers (maxReplicas 1 or 2). Not yet supported.
    pub const INCOMPAT_COMPACT_PTR: u64 = 1 << 0;
    /// incompat: independent filesets and fileset snapshots, snapshot slots
    /// past 16, snapshot ids from 2^15 on (§16.1, §16.2, §18.4).
    pub const INCOMPAT_SNAP_SPACES: u64 = 1 << 1;
    /// incompat: fast-tier pool, per-file `fast_tier_blocks`, and `FILE_HEAT`
    /// fields in `DiskInode` (§6.3, §17.2, §17.4, §18.4).
    pub const INCOMPAT_TIERING: u64 = 1 << 2;
    /// incompat: unlinked filesets, explicit fileset inode spaces, space inode
    /// limits and ledgers, and resumable fileset deletion (§16.2, §18.4).
    pub const INCOMPAT_FILESET_LINKS: u64 = 1 << 3;
    /// incompat: regular-file inline data and 2 KiB data subblocks (§7.5, §7.6, §18.4).
    pub const INCOMPAT_SUBBLOCKS: u64 = 1 << 4;
    pub const INCOMPAT_SUPPORTED: u64 =
        INCOMPAT_SNAP_SPACES | INCOMPAT_TIERING | INCOMPAT_FILESET_LINKS | INCOMPAT_SUBBLOCKS;
    pub const RO_COMPAT_SUPPORTED: u64 = 0;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsDescriptor {
    pub fs_id: [u8; 16],
    pub cluster_id: [u8; 16],
    pub name: [u8; 64],
    pub desc_gen: u64,
    pub format_version: u32,
    pub compat: u64,
    pub ro_compat: u64,
    pub incompat: u64,
    pub created_at_ns: u64,
    pub hash_salt: [u8; 16],
    pub inode_size: u32,
    pub max_repl_data: u8,
    pub max_repl_meta: u8,
    pub def_repl_data: u8,
    pub def_repl_meta: u8,
    pub n_pools: u16,
    /// log2 of the `system` pool block size, needed to resolve the
    /// descriptor's `BlockPtr`s before the pool table is read.
    pub sys_block_shift: u8,
    /// log2 of subblocks per `system` pool block.
    pub sys_sub_shift: u8,
    pub n_disks: u32,
    pub n_regions_meta: u32,
    /// Inode alloc map regions (§7.5); inode numbers are below
    /// `n_ino_regions × INOS_PER_REGION`.
    pub n_ino_regions: u32,
    pub inode_file_root: BlockPtr,
    pub root_fileset_ino: u64,
    pub journal_table: BlockPtr,
    pub disk_table: BlockPtr,
    pub pool_table: BlockPtr,
    pub fileset_table: BlockPtr,
    pub snapshot_table: BlockPtr,
    pub quota_files: [u64; 3],
    pub policy_ino: u64,
    pub log_slots: u32,
    pub mount_gen: u64,
    pub state: FsState,
    /// The disks (indexes) holding this descriptor (§7.2, GPFS descriptor
    /// quorum): up to 5, on different failure groups where possible; 0
    /// ends the list. All zero (a file system made before): the first 1,
    /// 3 or 5 disks ([`legacy_desc_set`]).
    pub desc_disks: [u32; MAX_DESC_DISKS],
}

/// Most disks holding the descriptor (GPFS: 5 with 5 failure groups).
pub const MAX_DESC_DISKS: usize = 5;

/// The descriptor set of a file system made before `desc_disks`: the first
/// 1, 3 or 5 of its `n` disks.
pub fn legacy_desc_set(n: u32) -> u32 {
    match n {
        0 => 0,
        1 | 2 => 1,
        3 | 4 => 3,
        _ => 5,
    }
}

impl FsDescriptor {
    pub fn fs_id_lo(&self) -> u64 {
        fs_id_lo(&self.fs_id)
    }

    /// The disks holding this descriptor ([`FsDescriptor::desc_disks`]):
    /// the first `.1` of `.0`.
    pub fn desc_set(&self) -> ([u32; MAX_DESC_DISKS], usize) {
        let n = self.desc_disks.iter().take_while(|d| **d != 0).count();
        if n > 0 {
            return (self.desc_disks, n);
        }
        let mut v = [0u32; MAX_DESC_DISKS];
        let n = legacy_desc_set(self.n_disks) as usize;
        for (i, d) in v.iter_mut().take(n).enumerate() {
            *d = i as u32 + 1;
        }
        (v, n)
    }

    fn validate(&self) -> Result<(), FormatError> {
        if self.format_version != FORMAT_VERSION {
            return Err(FormatError::BadVersion);
        }
        if self.incompat & !features::INCOMPAT_SUPPORTED != 0 {
            return Err(FormatError::BadVersion);
        }
        if !matches!(self.inode_size, 512 | 1024 | 4096) {
            return Err(FormatError::OutOfRange);
        }
        let r = |v: u8| (1..=crate::MAX_REPL as u8).contains(&v);
        if !r(self.max_repl_data)
            || !r(self.max_repl_meta)
            || self.def_repl_data > self.max_repl_data
            || self.def_repl_meta > self.max_repl_meta
            || self.def_repl_data == 0
            || self.def_repl_meta == 0
        {
            return Err(FormatError::OutOfRange);
        }
        if !(16..=24).contains(&self.sys_block_shift)
            || !(crate::region::MIN_SUB_SHIFT..=crate::region::MAX_SUB_SHIFT)
                .contains(&self.sys_sub_shift)
            || self.n_regions_meta == 0
            || self.n_ino_regions == 0
            // Inode numbers stay below 2^36: a snapshot slot's records take
            // 2^32 blocks, and snapshot inodes are numbered from 2^40 on
            // (§16.1).
            || u64::from(self.n_ino_regions) * u64::from(crate::inomap::INOS_PER_REGION) > 1 << 36
        {
            return Err(FormatError::OutOfRange);
        }
        if self.log_slots == 0 || self.log_slots > u32::from(crate::block::Lsn::MAX_SLOT) + 1 {
            return Err(FormatError::OutOfRange);
        }
        Ok(())
    }

    /// Encode as a sealed descriptor block into `b` (`DESC_BLOCK_SIZE`
    /// bytes, overwritten entirely).
    pub fn encode_block(&self, b: &mut [u8]) -> Result<(), FormatError> {
        self.validate()?;
        if b.len() != DESC_BLOCK_SIZE {
            return Err(FormatError::OutOfRange);
        }
        b.fill(0);
        let range = block::payload_range(DESC_BLOCK_SIZE)?;
        {
            let p = b.get_mut(range).ok_or(FormatError::Truncated)?;
            let mut w = Writer::new(p);
            self.encode_payload(&mut w)?;
        }
        let hdr = BlockHeader::new(BlockType::Desc, self.fs_id_lo(), DESC_OWNER, 0, 0);
        block::seal(b, &hdr, &BlockTrailer::default())
    }

    /// Decode and verify a descriptor block. `fs_id_lo` is unknown before the
    /// first read, so the header owner check uses the value inside the payload.
    pub fn decode_block(b: &[u8]) -> Result<Self, FormatError> {
        let b = b.get(..DESC_BLOCK_SIZE).ok_or(FormatError::Truncated)?;
        let range = block::payload_range(DESC_BLOCK_SIZE)?;
        let mut r = Reader::new(b.get(range).ok_or(FormatError::Truncated)?);
        let d = Self::decode_payload(&mut r)?;
        let expect = Expect {
            block_type: BlockType::Desc,
            fs_id_lo: d.fs_id_lo(),
            owner_ino: DESC_OWNER,
            owner_gen: 0,
            logical: 0,
        };
        block::open(b, &expect)?;
        d.validate()?;
        Ok(d)
    }

    fn encode_payload(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.bytes(&self.fs_id)?;
        w.bytes(&self.cluster_id)?;
        w.bytes(&self.name)?;
        w.u64(self.desc_gen)?;
        w.u32(self.format_version)?;
        w.zeros(4)?;
        w.u64(self.compat)?;
        w.u64(self.ro_compat)?;
        w.u64(self.incompat)?;
        w.u64(self.created_at_ns)?;
        w.bytes(&self.hash_salt)?;
        w.u32(self.inode_size)?;
        w.u8(self.max_repl_data)?;
        w.u8(self.max_repl_meta)?;
        w.u8(self.def_repl_data)?;
        w.u8(self.def_repl_meta)?;
        w.u16(self.n_pools)?;
        w.u8(self.sys_block_shift)?;
        w.u8(self.sys_sub_shift)?;
        w.u32(self.n_disks)?;
        w.u32(self.n_regions_meta)?;
        w.u32(self.n_ino_regions)?;
        w.put(&self.inode_file_root)?;
        w.u64(self.root_fileset_ino)?;
        w.put(&self.journal_table)?;
        w.put(&self.disk_table)?;
        w.put(&self.pool_table)?;
        w.put(&self.fileset_table)?;
        w.put(&self.snapshot_table)?;
        for q in &self.quota_files {
            w.u64(*q)?;
        }
        w.u64(self.policy_ino)?;
        w.u32(self.log_slots)?;
        w.u32(self.state as u32)?;
        w.u64(self.mount_gen)?;
        for d in &self.desc_disks {
            w.u32(*d)?;
        }
        // Remainder of the payload stays zero (reserved).
        Ok(())
    }

    fn decode_payload(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let fs_id = r.array()?;
        let cluster_id = r.array()?;
        let name = r.array()?;
        let desc_gen = r.u64()?;
        let format_version = r.u32()?;
        r.zeros(4)?;
        let compat = r.u64()?;
        let ro_compat = r.u64()?;
        let incompat = r.u64()?;
        let created_at_ns = r.u64()?;
        let hash_salt = r.array()?;
        let inode_size = r.u32()?;
        let max_repl_data = r.u8()?;
        let max_repl_meta = r.u8()?;
        let def_repl_data = r.u8()?;
        let def_repl_meta = r.u8()?;
        let n_pools = r.u16()?;
        let sys_block_shift = r.u8()?;
        let sys_sub_shift = r.u8()?;
        let n_disks = r.u32()?;
        let n_regions_meta = r.u32()?;
        let n_ino_regions = r.u32()?;
        let inode_file_root = r.get()?;
        let root_fileset_ino = r.u64()?;
        let journal_table = r.get()?;
        let disk_table = r.get()?;
        let pool_table = r.get()?;
        let fileset_table = r.get()?;
        let snapshot_table = r.get()?;
        let quota_files = [r.u64()?, r.u64()?, r.u64()?];
        let policy_ino = r.u64()?;
        let log_slots = r.u32()?;
        let state = FsState::from_u32(r.u32()?)?;
        let mount_gen = r.u64()?;
        // Zero in descriptors made before (reserved space).
        let mut desc_disks = [0u32; MAX_DESC_DISKS];
        for d in &mut desc_disks {
            *d = r.u32()?;
        }
        r.zeros(r.remaining())?;
        Ok(Self {
            fs_id,
            cluster_id,
            name,
            desc_gen,
            format_version,
            compat,
            ro_compat,
            incompat,
            created_at_ns,
            hash_salt,
            inode_size,
            max_repl_data,
            max_repl_meta,
            def_repl_data,
            def_repl_meta,
            n_pools,
            sys_block_shift,
            sys_sub_shift,
            n_disks,
            n_regions_meta,
            n_ino_regions,
            inode_file_root,
            root_fileset_ino,
            journal_table,
            disk_table,
            pool_table,
            fileset_table,
            snapshot_table,
            quota_files,
            policy_ino,
            log_slots,
            mount_gen,
            desc_disks,
            state,
        })
    }
}

pub fn fs_id_lo(fs_id: &[u8; 16]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(fs_id.get(..8).unwrap_or(&[0; 8]));
    u64::from_le_bytes(a)
}

/// The two slots of one readable descriptor replica, each `None` if
/// unreadable or invalid.
#[derive(Debug, Clone, Default)]
pub struct ReplicaSlots {
    pub a: Option<FsDescriptor>,
    pub b: Option<FsDescriptor>,
}

/// Pick the committed descriptor (§7.2 Read rule): the highest `desc_gen`
/// present on a strict majority of the `set_size` replicas of the descriptor
/// set. `replicas` lists the replicas that could be read at all.
///
/// Returns the descriptor and which slot index (0 = A, 1 = B) is *inactive*
/// on each replica for the next write is left to the writer.
pub fn choose_descriptor(
    replicas: &[ReplicaSlots],
    set_size: usize,
) -> Result<FsDescriptor, FormatError> {
    if set_size == 0 || replicas.len() > set_size {
        return Err(FormatError::OutOfRange);
    }
    let need = set_size / 2 + 1;
    let mut best: Option<&FsDescriptor> = None;
    for cand in replicas
        .iter()
        .flat_map(|r| [r.a.as_ref(), r.b.as_ref()])
        .flatten()
    {
        if best.is_some_and(|b| b.desc_gen >= cand.desc_gen) {
            continue;
        }
        let votes = replicas
            .iter()
            .filter(|r| {
                [r.a.as_ref(), r.b.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|d| d == cand)
            })
            .count();
        if votes >= need {
            best = Some(cand);
        }
    }
    best.cloned().ok_or(FormatError::NoQuorum)
}

/// Pick the committed descriptor from the replicas read on disks (§7.2,
/// GPFS descriptor quorum): `replicas` pairs a disk index with what its
/// two slots hold (disks not read are absent). A candidate is committed if
/// a strict majority of its own descriptor set ([`FsDescriptor::desc_set`])
/// holds it; the highest such `desc_gen` wins. A set moves (a disk of it
/// went down) by writing the next generation, naming the new set, to the
/// new set: until a majority of that has it, the previous one still has
/// its majority.
///
/// A newer generation seen that could be committed (the disks of its set
/// holding it plus those not read are a majority) but cannot be shown to
/// be is a lost quorum, not a reason to fall back to an older one.
pub fn choose_descriptor_on(replicas: &[(u32, ReplicaSlots)]) -> Result<FsDescriptor, FormatError> {
    let all = || {
        replicas
            .iter()
            .flat_map(|(_, r)| [r.a.as_ref(), r.b.as_ref()])
            .flatten()
    };
    // (holding it, holding it or not read) of `cand`'s own set.
    let votes = |cand: &FsDescriptor| {
        let (set, n) = cand.desc_set();
        let set = set.get(..n).unwrap_or(&[]);
        let mut held = 0;
        let mut maybe = 0;
        for d in set {
            match replicas.iter().find(|(i, _)| i == d) {
                Some((_, r)) => {
                    if [r.a.as_ref(), r.b.as_ref()]
                        .into_iter()
                        .flatten()
                        .any(|x| x == cand)
                    {
                        held += 1;
                        maybe += 1;
                    }
                }
                None => maybe += 1,
            }
        }
        (held, maybe, set.len())
    };
    let mut best: Option<&FsDescriptor> = None;
    for cand in all() {
        if best.is_some_and(|b| b.desc_gen >= cand.desc_gen) {
            continue;
        }
        let (held, _, n) = votes(cand);
        if held > n / 2 {
            best = Some(cand);
        }
    }
    let best = best.ok_or(FormatError::NoQuorum)?;
    for cand in all() {
        if cand.desc_gen > best.desc_gen {
            let (_, maybe, n) = votes(cand);
            if maybe > n / 2 {
                return Err(FormatError::NoQuorum);
            }
        }
    }
    Ok(best.clone())
}

/// Slot to write the next generation into: the one not holding `current_gen`
/// (or A if neither does).
pub fn inactive_slot(r: &ReplicaSlots, current_gen: u64) -> usize {
    match (&r.a, &r.b) {
        (Some(a), _) if a.desc_gen == current_gen => 1,
        (_, Some(b)) if b.desc_gen == current_gen => 0,
        (Some(a), Some(b)) => usize::from(a.desc_gen > b.desc_gen),
        (Some(_), None) => 1,
        _ => 0,
    }
}

/// Disk usage (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DiskUsage {
    MetadataOnly = 0,
    DataOnly = 1,
    DataAndMetadata = 2,
    DescOnly = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DiskAvail {
    Up = 0,
    Down = 1,
    Recovering = 2,
    Unrecovered = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DiskStatus {
    Ready = 0,
    Suspended = 1,
    Emptying = 2,
    Replacing = 3,
    ToBeEmptied = 4,
    Removed = 5,
}

macro_rules! u8_enum {
    ($t:ty, $($v:ident = $n:expr),*) => {
        impl $t {
            pub fn from_u8(v: u8) -> Result<Self, FormatError> {
                match v { $($n => Ok(Self::$v),)* _ => Err(FormatError::BadEnum) }
            }
        }
    };
}
u8_enum!(
    DiskUsage,
    MetadataOnly = 0,
    DataOnly = 1,
    DataAndMetadata = 2,
    DescOnly = 3
);
u8_enum!(DiskAvail, Up = 0, Down = 1, Recovering = 2, Unrecovered = 3);
u8_enum!(
    DiskStatus,
    Ready = 0,
    Suspended = 1,
    Emptying = 2,
    Replacing = 3,
    ToBeEmptied = 4,
    Removed = 5
);

/// Disk table entry (§7.4). 64 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskEntry {
    pub nsd_id: [u8; 16],
    pub pool: u16,
    pub usage: DiskUsage,
    pub avail: DiskAvail,
    pub status: DiskStatus,
    /// Topology vector; `[fg, 0, 0]` for a flat failure group.
    pub fg: [u32; 3],
    pub size_sub: u64,
    /// Repair generations (§12.4): the last one started in the high 32
    /// bits, the last one completed in the low 32. A missed-update entry
    /// for this disk is current while its generation is at least the
    /// completed one.
    pub repair_gen: u64,
    pub added_gen: u64,
}

impl Fixed for DiskEntry {
    const SIZE: usize = 64;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.bytes(&self.nsd_id)?;
        w.u16(self.pool)?;
        w.u8(self.usage as u8)?;
        w.u8(self.avail as u8)?;
        w.u8(self.status as u8)?;
        w.zeros(3)?;
        for f in &self.fg {
            w.u32(*f)?;
        }
        w.u64(self.size_sub)?;
        w.u64(self.repair_gen)?;
        w.u64(self.added_gen)?;
        w.zeros(4)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let nsd_id = r.array()?;
        let pool = r.u16()?;
        let usage = DiskUsage::from_u8(r.u8()?)?;
        let avail = DiskAvail::from_u8(r.u8()?)?;
        let status = DiskStatus::from_u8(r.u8()?)?;
        r.zeros(3)?;
        let fg = [r.u32()?, r.u32()?, r.u32()?];
        let e = Self {
            nsd_id,
            pool,
            usage,
            avail,
            status,
            fg,
            size_sub: r.u64()?,
            repair_gen: r.u64()?,
            added_gen: r.u64()?,
        };
        r.zeros(4)?;
        Ok(e)
    }
}
