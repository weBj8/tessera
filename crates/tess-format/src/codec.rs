//! Bounds-checked little-endian byte codec.
//!
//! Every on-disk structure is encoded and decoded field by field through
//! [`Reader`] and [`Writer`]. Nothing is ever transmuted from raw bytes, so a
//! corrupt or truncated buffer can only produce a [`FormatError`], never an
//! out-of-bounds access.

use crate::FormatError;

/// A structure with a fixed encoded size.
pub trait Fixed: Sized {
    /// Encoded size in bytes.
    const SIZE: usize;

    /// Encode into `w`. Writes exactly `SIZE` bytes.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError>;

    /// Decode from `r`. Consumes exactly `SIZE` bytes. Performs structural
    /// validation (enum ranges, reserved bits) but not checksum checks, which
    /// belong to the enclosing block.
    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError>;

    /// Encode into a fresh buffer prefix. `buf` must be at least `SIZE` bytes.
    fn to_bytes(&self, buf: &mut [u8]) -> Result<(), FormatError> {
        let mut w = Writer::new(buf);
        self.encode(&mut w)
    }

    /// Decode from a buffer prefix.
    fn from_bytes(buf: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(buf);
        Self::decode(&mut r)
    }
}

/// Cursor over an immutable byte slice.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Take the next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or(FormatError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(FormatError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    pub fn skip(&mut self, n: usize) -> Result<(), FormatError> {
        self.take(n).map(|_| ())
    }

    /// Skip `n` bytes that must be zero (padding and reserved fields).
    pub fn zeros(&mut self, n: usize) -> Result<(), FormatError> {
        if self.take(n)?.iter().all(|b| *b == 0) {
            Ok(())
        } else {
            Err(FormatError::NonZeroReserved)
        }
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(u8::from_le_bytes(self.array()?))
    }
    pub fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn i64(&mut self) -> Result<i64, FormatError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub fn get<T: Fixed>(&mut self) -> Result<T, FormatError> {
        T::decode(self)
    }
}

/// Cursor over a mutable byte slice.
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn bytes(&mut self, src: &[u8]) -> Result<(), FormatError> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(FormatError::Truncated)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(FormatError::Truncated)?;
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    pub fn zeros(&mut self, n: usize) -> Result<(), FormatError> {
        let end = self.pos.checked_add(n).ok_or(FormatError::Truncated)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(FormatError::Truncated)?;
        dst.fill(0);
        self.pos = end;
        Ok(())
    }

    pub fn u8(&mut self, v: u8) -> Result<(), FormatError> {
        self.bytes(&v.to_le_bytes())
    }
    pub fn u16(&mut self, v: u16) -> Result<(), FormatError> {
        self.bytes(&v.to_le_bytes())
    }
    pub fn u32(&mut self, v: u32) -> Result<(), FormatError> {
        self.bytes(&v.to_le_bytes())
    }
    pub fn u64(&mut self, v: u64) -> Result<(), FormatError> {
        self.bytes(&v.to_le_bytes())
    }
    pub fn i64(&mut self, v: i64) -> Result<(), FormatError> {
        self.bytes(&v.to_le_bytes())
    }

    pub fn put<T: Fixed>(&mut self, v: &T) -> Result<(), FormatError> {
        v.encode(self)
    }
}

/// Read a little-endian u32 at `off` without a cursor.
pub fn get_u32(buf: &[u8], off: usize) -> Result<u32, FormatError> {
    let end = off.checked_add(4).ok_or(FormatError::Truncated)?;
    let s = buf.get(off..end).ok_or(FormatError::Truncated)?;
    let mut a = [0u8; 4];
    a.copy_from_slice(s);
    Ok(u32::from_le_bytes(a))
}

/// Write a little-endian u32 at `off` without a cursor.
pub fn put_u32(buf: &mut [u8], off: usize, v: u32) -> Result<(), FormatError> {
    let end = off.checked_add(4).ok_or(FormatError::Truncated)?;
    let s = buf.get_mut(off..end).ok_or(FormatError::Truncated)?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Write a little-endian u64 at `off` without a cursor.
pub fn put_u64(buf: &mut [u8], off: usize, v: u64) -> Result<(), FormatError> {
    let end = off.checked_add(8).ok_or(FormatError::Truncated)?;
    let s = buf.get_mut(off..end).ok_or(FormatError::Truncated)?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}
