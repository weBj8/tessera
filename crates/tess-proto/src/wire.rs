//! Wire encoding (§19.1).
//!
//! Integers are little-endian with no implicit padding. Variable-length
//! byte strings are `u32 len + bytes`, vectors are `u32 count + elements`,
//! `Option<T>` is a `u8` presence tag (0 or 1) followed by `T`, `bool` is one
//! byte that must be 0 or 1, enums are a `u8` tag followed by the variant's
//! fields. Structs are their fields in declaration order (`#[derive(Wire)]`).
//!
//! Decoding never panics and never allocates more than the input can
//! justify: a vector count is rejected unless `count × MIN_SIZE` fits in the
//! remaining bytes, so a 10-byte message can never request a 4 GiB vector.
//! Allocation is fallible (`try_reserve`), so an out-of-memory condition in
//! the kernel becomes [`WireError::NoMem`] instead of an abort.

use alloc::vec::Vec;
use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::inode::Ts;
use tess_format::{Fixed, FormatError};

/// Errors produced while encoding or decoding wire data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input ended before the structure.
    Truncated,
    /// Header magic is not `"TS"`.
    BadMagic,
    /// Unsupported protocol major version.
    BadVersion,
    /// Unknown enum tag, message kind, service or flag.
    BadEnum,
    /// A reserved field or bit is non-zero.
    NonZeroReserved,
    /// CRC32C mismatch over header + body or over bulk data.
    BadCrc,
    /// Body larger than [`crate::MAX_BODY`] or a length field that cannot fit.
    TooLarge,
    /// A vector exceeds the per-message element limit.
    TooMany,
    /// Unknown `(service, op)` pair or wrong kind for this op.
    UnknownOp,
    /// A field value violates a message invariant (bad range, bad mode for key).
    Invalid,
    /// Unknown TLV extension marked critical.
    CriticalExt,
    /// Malformed extension area.
    BadExt,
    /// Allocation failed.
    NoMem,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::Truncated => "truncated",
            Self::BadMagic => "bad magic",
            Self::BadVersion => "unsupported protocol version",
            Self::BadEnum => "unknown enum value",
            Self::NonZeroReserved => "non-zero reserved field",
            Self::BadCrc => "bad crc32c",
            Self::TooLarge => "message too large",
            Self::TooMany => "too many elements",
            Self::UnknownOp => "unknown service/op",
            Self::Invalid => "invalid field value",
            Self::CriticalExt => "unknown critical extension",
            Self::BadExt => "malformed extension area",
            Self::NoMem => "out of memory",
        };
        f.write_str(s)
    }
}

impl From<FormatError> for WireError {
    fn from(e: FormatError) -> Self {
        match e {
            FormatError::Truncated => Self::Truncated,
            FormatError::NonZeroReserved => Self::NonZeroReserved,
            FormatError::BadEnum => Self::BadEnum,
            _ => Self::Invalid,
        }
    }
}

/// Growable output buffer with fallible allocation.
#[derive(Debug, Default)]
pub struct Enc {
    buf: Vec<u8>,
    err: Option<WireError>,
}

impl Enc {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append raw bytes. Allocation failure is latched and reported by
    /// [`Enc::finish`] so that infallible primitive writers stay simple.
    pub fn bytes(&mut self, src: &[u8]) {
        if self.err.is_some() {
            return;
        }
        if self.buf.try_reserve(src.len()).is_err() {
            self.err = Some(WireError::NoMem);
            return;
        }
        self.buf.extend_from_slice(src);
    }

    pub fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }
    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.bytes(&v.to_le_bytes());
    }

    /// Length prefix for a byte string or vector.
    pub fn len(&mut self, n: usize) -> Result<(), WireError> {
        let n = u32::try_from(n).map_err(|_| WireError::TooLarge)?;
        self.u32(n);
        Ok(())
    }

    pub fn written(&self) -> usize {
        self.buf.len()
    }

    pub fn finish(self) -> Result<Vec<u8>, WireError> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(self.buf),
        }
    }
}

/// Bounds-checked cursor over received bytes.
#[derive(Debug, Clone)]
pub struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// The not yet consumed tail.
    pub fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn i64(&mut self) -> Result<i64, WireError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    /// Read a vector count and check that `count` elements of at least
    /// `min_size` bytes each can fit in the remaining input.
    pub fn count(&mut self, min_size: usize) -> Result<usize, WireError> {
        let n = usize::try_from(self.u32()?).map_err(|_| WireError::TooLarge)?;
        let need = n.checked_mul(min_size.max(1)).ok_or(WireError::Truncated)?;
        if need > self.remaining() {
            return Err(WireError::Truncated);
        }
        Ok(n)
    }

    /// Fail unless all input was consumed.
    pub fn end(&self) -> Result<(), WireError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(WireError::Invalid)
        }
    }
}

/// A type with a wire encoding.
pub trait Wire: Sized {
    /// Smallest possible encoded size; used to bound vector counts.
    const MIN_SIZE: usize;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError>;
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError>;

    /// Encode into a fresh buffer.
    fn to_vec(&self) -> Result<Vec<u8>, WireError> {
        let mut w = Enc::new();
        self.encode(&mut w)?;
        w.finish()
    }

    /// Decode a complete buffer; trailing bytes are an error.
    fn from_slice(buf: &[u8]) -> Result<Self, WireError> {
        let mut r = Dec::new(buf);
        let v = Self::decode(&mut r)?;
        r.end()?;
        Ok(v)
    }
}

macro_rules! prim {
    ($($t:ty, $n:literal);*) => {$(
        impl Wire for $t {
            const MIN_SIZE: usize = $n;
            fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
                w.bytes(&self.to_le_bytes());
                Ok(())
            }
            fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
                Ok(<$t>::from_le_bytes(r.array()?))
            }
        }
    )*};
}
prim!(u8, 1; u16, 2; u32, 4; u64, 8; i64, 8);

impl Wire for bool {
    const MIN_SIZE: usize = 1;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
        w.u8(u8::from(*self));
        Ok(())
    }
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
        match r.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::BadEnum),
        }
    }
}

impl<const N: usize> Wire for [u8; N] {
    const MIN_SIZE: usize = N;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
        w.bytes(self);
        Ok(())
    }
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
        r.array()
    }
}

impl<T: Wire> Wire for Option<T> {
    const MIN_SIZE: usize = 1;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
        match self {
            None => w.u8(0),
            Some(v) => {
                w.u8(1);
                v.encode(w)?;
            }
        }
        Ok(())
    }
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
        match r.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(r)?)),
            _ => Err(WireError::BadEnum),
        }
    }
}

/// A body kept on the heap (large catalog bodies: `Body` stays small).
impl<T: Wire> Wire for alloc::boxed::Box<T> {
    const MIN_SIZE: usize = T::MIN_SIZE;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
        (**self).encode(w)
    }
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
        Ok(alloc::boxed::Box::new(T::decode(r)?))
    }
}

impl<T: Wire> Wire for Vec<T> {
    const MIN_SIZE: usize = 4;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
        w.len(self.len())?;
        for v in self {
            v.encode(w)?;
        }
        Ok(())
    }
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
        let n = r.count(T::MIN_SIZE)?;
        let mut v = Vec::new();
        v.try_reserve_exact(n).map_err(|_| WireError::NoMem)?;
        for _ in 0..n {
            v.push(T::decode(r)?);
        }
        Ok(v)
    }
}

macro_rules! tuple {
    ($($n:ident),+) => {
        impl<$($n: Wire),+> Wire for ($($n,)+) {
            const MIN_SIZE: usize = 0 $(+ $n::MIN_SIZE)+;
            #[allow(non_snake_case)]
            fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
                let ($($n,)+) = self;
                $($n.encode(w)?;)+
                Ok(())
            }
            fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
                Ok(($($n::decode(r)?,)+))
            }
        }
    };
}
tuple!(A, B);
tuple!(A, B, C);

/// Opaque byte string (`u32 len + bytes`), copied in one step.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Bytes(pub Vec<u8>);

impl Wire for Bytes {
    const MIN_SIZE: usize = 4;
    fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
        w.len(self.0.len())?;
        w.bytes(&self.0);
        Ok(())
    }
    fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
        let n = r.count(1)?;
        let s = r.take(n)?;
        let mut v = Vec::new();
        v.try_reserve_exact(n).map_err(|_| WireError::NoMem)?;
        v.extend_from_slice(s);
        Ok(Self(v))
    }
}

/// On-disk structures travel in their on-disk encoding (same codec, same
/// validation), so a structure read from disk and one received in a message
/// are checked by identical code.
macro_rules! via_fixed {
    ($($t:ty),*) => {$(
        impl Wire for $t {
            const MIN_SIZE: usize = <$t as Fixed>::SIZE;
            fn encode(&self, w: &mut Enc) -> Result<(), WireError> {
                let mut b = [0u8; <$t as Fixed>::SIZE];
                self.to_bytes(&mut b)?;
                w.bytes(&b);
                Ok(())
            }
            fn decode(r: &mut Dec<'_>) -> Result<Self, WireError> {
                Ok(<$t as Fixed>::from_bytes(r.take(<$t as Fixed>::SIZE)?)?)
            }
        }
    )*};
}
via_fixed!(DiskAddr, BlockPtr, Ts);

impl core::error::Error for WireError {}
