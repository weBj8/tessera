//! NSD label (§6.1). Two copies: at byte 4096 and at `size - 64 KiB`.

use crate::FormatError;
use crate::codec::{Fixed, Reader, Writer};
use crate::crc::crc32c;

pub const NSD_MAGIC: [u8; 8] = *b"TESSNSD\0";
pub const LABEL_FORMAT: u16 = 1;
pub const LABEL_SIZE: usize = 512;
pub const LABEL_OFFSET_PRIMARY: u64 = 4096;
pub const LABEL_BACKUP_FROM_END: u64 = 64 * 1024;
pub const DATA_ALIGN: u64 = 1024 * 1024;
pub const MIN_NSD_SIZE: u64 = 16 * DATA_ALIGN;

/// Byte offsets of both label copies for a device of `size` bytes.
pub fn label_offsets(size: u64) -> Result<[u64; 2], FormatError> {
    if size < MIN_NSD_SIZE {
        return Err(FormatError::OutOfRange);
    }
    Ok([LABEL_OFFSET_PRIMARY, (size - LABEL_BACKUP_FROM_END) & !4095])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsdLabel {
    pub flags: u16,
    pub sector_size: u32,
    pub nsd_id: [u8; 16],
    pub cluster_id: [u8; 16],
    /// All zero until the NSD joins an FS.
    pub fs_id: [u8; 16],
    /// Index in the FS disk table, `u32::MAX` if free.
    pub disk_index: u32,
    pub size_bytes: u64,
    pub data_start: u64,
    pub data_end: u64,
    pub created_at_ns: u64,
    pub label_gen: u64,
}

impl NsdLabel {
    /// A fresh label for a device of `size` bytes with default 1 MiB margins.
    pub fn new(
        nsd_id: [u8; 16],
        cluster_id: [u8; 16],
        size: u64,
        sector_size: u32,
        now_ns: u64,
    ) -> Result<Self, FormatError> {
        if size < MIN_NSD_SIZE {
            return Err(FormatError::OutOfRange);
        }
        let l = Self {
            flags: 0,
            sector_size,
            nsd_id,
            cluster_id,
            fs_id: [0; 16],
            disk_index: u32::MAX,
            size_bytes: size,
            data_start: DATA_ALIGN,
            data_end: (size & !(DATA_ALIGN - 1)) - DATA_ALIGN,
            created_at_ns: now_ns,
            label_gen: 1,
        };
        l.validate()?;
        Ok(l)
    }

    fn validate(&self) -> Result<(), FormatError> {
        if self.sector_size != 512 && self.sector_size != 4096 {
            return Err(FormatError::OutOfRange);
        }
        if !self.data_start.is_multiple_of(DATA_ALIGN)
            || !self.data_end.is_multiple_of(DATA_ALIGN)
            || self.data_start >= self.data_end
            || self.data_end > self.size_bytes
        {
            return Err(FormatError::OutOfRange);
        }
        Ok(())
    }

    /// Encode a full 512-byte label including CRC.
    pub fn encode_label(&self) -> Result<[u8; LABEL_SIZE], FormatError> {
        let mut b = [0u8; LABEL_SIZE];
        self.to_bytes(&mut b)?;
        Ok(b)
    }

    /// Pick the valid label from two copies (§6.1): higher `label_gen` wins.
    /// Returns the label and whether the copies differ (loser needs rewrite).
    pub fn choose(a: &[u8], b: &[u8]) -> Result<(Self, bool), FormatError> {
        match (Self::from_bytes(a), Self::from_bytes(b)) {
            (Ok(x), Ok(y)) => {
                let w = if y.label_gen > x.label_gen { y } else { x };
                Ok((w, x != y))
            }
            (Ok(x), Err(_)) | (Err(_), Ok(x)) => Ok((x, true)),
            (Err(e), Err(_)) => Err(e),
        }
    }
}

impl Fixed for NsdLabel {
    const SIZE: usize = LABEL_SIZE;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        let start = w.pos();
        let mut b = [0u8; LABEL_SIZE];
        {
            let mut lw = Writer::new(&mut b);
            lw.bytes(&NSD_MAGIC)?;
            lw.u16(LABEL_FORMAT)?;
            lw.u16(self.flags)?;
            lw.u32(self.sector_size)?;
            lw.bytes(&self.nsd_id)?;
            lw.bytes(&self.cluster_id)?;
            lw.bytes(&self.fs_id)?;
            lw.u32(self.disk_index)?;
            lw.zeros(4)?;
            lw.u64(self.size_bytes)?;
            lw.u64(self.data_start)?;
            lw.u64(self.data_end)?;
            lw.u64(self.created_at_ns)?;
            lw.u64(self.label_gen)?;
            lw.zeros(LABEL_SIZE - 4 - lw.pos())?;
        }
        let crc = crc32c(b.get(..LABEL_SIZE - 4).ok_or(FormatError::Truncated)?);
        crate::codec::put_u32(&mut b, LABEL_SIZE - 4, crc)?;
        let _ = start;
        w.bytes(&b)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let raw = r.take(LABEL_SIZE)?;
        let mut r = Reader::new(raw);
        if r.array::<8>()? != NSD_MAGIC {
            return Err(FormatError::BadMagic);
        }
        if r.u16()? != LABEL_FORMAT {
            return Err(FormatError::BadVersion);
        }
        let stored = crate::codec::get_u32(raw, LABEL_SIZE - 4)?;
        if crc32c(raw.get(..LABEL_SIZE - 4).ok_or(FormatError::Truncated)?) != stored {
            return Err(FormatError::BadCrc);
        }
        let flags = r.u16()?;
        let sector_size = r.u32()?;
        let nsd_id = r.array()?;
        let cluster_id = r.array()?;
        let fs_id = r.array()?;
        let disk_index = r.u32()?;
        r.zeros(4)?;
        let l = Self {
            flags,
            sector_size,
            nsd_id,
            cluster_id,
            fs_id,
            disk_index,
            size_bytes: r.u64()?,
            data_start: r.u64()?,
            data_end: r.u64()?,
            created_at_ns: r.u64()?,
            label_gen: r.u64()?,
        };
        r.zeros(LABEL_SIZE - 4 - r.pos())?;
        l.validate()?;
        Ok(l)
    }
}
