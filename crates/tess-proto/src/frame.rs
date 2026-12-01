//! RPC framing (§13.2).
//!
//! A frame is a 64-byte [`RpcHeader`], `body_len` bytes of body and
//! `bulk_len` bytes of bulk payload. On TCP the bulk follows the body in the
//! stream; with [`flags::BULK_CSUM`] a 4-byte CRC32C of the bulk follows the
//! bulk. On RDMA the bulk moves by one-sided operations and only header and
//! body travel in the SEND.
//!
//! The header CRC32C covers the header (with the CRC field taken as zero)
//! and the body. Header fields are validated before the body is read, so a
//! receiver can reject a hostile `body_len` without buffering it.

use alloc::vec::Vec;
use tess_format::crc::{crc32c_skip, crc32c_update};

use crate::wire::WireError;
use crate::{MAX_BODY, MAX_BULK, PROTO_VERSION, TessErr};

/// Header magic: `"TS"` little-endian.
pub const MAGIC: u16 = 0x5453;
/// Encoded header size.
pub const HEADER_SIZE: usize = 64;
/// Offset of `crc32c` inside the header.
const CRC_OFF: usize = 52;
/// Maximum `HEADER_SIZE + body_len` encoded by [`build_split`].
pub const SPLIT_HEAD_MAX: usize = 128;
/// Maximum trailer length after `bulk` (`4` CRC32C + `16` MAC).
pub const SPLIT_TAIL_MAX: usize = 20;

/// Frame kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[repr(u8)]
pub enum Kind {
    Request = 1,
    Reply = 2,
    Oneway = 3,
    /// Cancel the request with the same `xid`; empty body, no reply.
    Cancel = 4,
}

impl Kind {
    fn from_u8(v: u8) -> Result<Self, WireError> {
        Ok(match v {
            1 => Self::Request,
            2 => Self::Reply,
            3 => Self::Oneway,
            4 => Self::Cancel,
            _ => return Err(WireError::BadEnum),
        })
    }
}

/// Service codes (§13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[repr(u16)]
pub enum Svc {
    Ping = 1,
    Tok = 2,
    TokRev = 3,
    // 4, 5, 7, 8 and 9 were services never used (metanode, allocation
    // manager, shipping, recovery, locks); their codes stay unassigned.
    Nsd = 6,
    /// Namespace operations shipped to a directory's metanode (§9.8).
    Dir = 10,
}

impl Svc {
    pub fn from_u16(v: u16) -> Result<Self, WireError> {
        Ok(match v {
            1 => Self::Ping,
            2 => Self::Tok,
            3 => Self::TokRev,
            6 => Self::Nsd,
            10 => Self::Dir,
            _ => return Err(WireError::UnknownOp),
        })
    }

    /// High-priority services get reserved credits (§13.2).
    pub fn high_priority(self) -> bool {
        !matches!(self, Self::Nsd)
    }
}

/// `RpcHeader.flags` bits.
pub mod flags {
    /// `bulk_len` bytes of bulk accompany the frame.
    pub const HAS_BULK: u32 = 1 << 0;
    pub const PRIORITY_HIGH: u32 = 1 << 1;
    /// Safe to resend without the reply cache.
    pub const IDEMPOTENT: u32 = 1 << 2;
    /// A CRC32C of the bulk follows the bulk on TCP (`tcpDataCsum`).
    pub const BULK_CSUM: u32 = 1 << 3;
    /// A 16-byte MAC of the connection session (§20.2) ends the frame,
    /// covering header and body.
    pub const MAC: u32 = 1 << 4;
    pub const ALL: u32 = HAS_BULK | PRIORITY_HIGH | IDEMPOTENT | BULK_CSUM | MAC;
}

/// The 64-byte frame header.
///
/// ```text
///  0 magic u16      2 version u8   3 kind u8     4 service u16   6 op u16
///  8 flags u32     12 status u16  14 _rsvd [6]  20 xid u64
/// 28 src u32       32 dst u32     36 mem_epoch u64               44 role_epoch u64
/// 52 crc32c u32    56 body_len u32               60 bulk_len u32
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct RpcHeader {
    pub version: u8,
    pub kind: Kind,
    pub service: Svc,
    pub op: u16,
    pub flags: u32,
    /// `TessErr` of a reply (B.10); `OK` on every other kind.
    pub status: TessErr,
    pub xid: u64,
    pub src: u32,
    pub dst: u32,
    pub mem_epoch: u64,
    pub role_epoch: u64,
    pub body_len: u32,
    pub bulk_len: u32,
}

impl RpcHeader {
    pub fn new(kind: Kind, service: Svc, op: u16, xid: u64, src: u32, dst: u32) -> Self {
        Self {
            version: PROTO_VERSION,
            kind,
            service,
            op,
            flags: if service.high_priority() {
                flags::PRIORITY_HIGH
            } else {
                0
            },
            status: TessErr::Ok,
            xid,
            src,
            dst,
            mem_epoch: 0,
            role_epoch: 0,
            body_len: 0,
            bulk_len: 0,
        }
    }

    /// Encode with `crc32c` computed over header and `body`.
    pub fn encode(&self, body: &[u8]) -> [u8; HEADER_SIZE] {
        let mut h = [0u8; HEADER_SIZE];
        let fields: [&[u8]; 14] = [
            &MAGIC.to_le_bytes(),
            &[self.version, self.kind as u8],
            &(self.service as u16).to_le_bytes(),
            &self.op.to_le_bytes(),
            &self.flags.to_le_bytes(),
            &(self.status as u16).to_le_bytes(),
            &[0; 6],
            &self.xid.to_le_bytes(),
            &self.src.to_le_bytes(),
            &self.dst.to_le_bytes(),
            &self.mem_epoch.to_le_bytes(),
            &self.role_epoch.to_le_bytes(),
            &[0; 4], // crc placeholder
            &self.body_len.to_le_bytes(),
        ];
        let mut pos = 0;
        for f in fields
            .iter()
            .chain(core::iter::once(&&self.bulk_len.to_le_bytes()[..]))
        {
            if let Some(d) = h.get_mut(pos..pos + f.len()) {
                d.copy_from_slice(f);
            }
            pos += f.len();
        }
        let crc = crc32c_update(crc32c_skip(&h, CRC_OFF), body);
        if let Some(d) = h.get_mut(CRC_OFF..CRC_OFF + 4) {
            d.copy_from_slice(&crc.to_le_bytes());
        }
        h
    }

    /// Decode and validate header fields (not the CRC, which needs the body).
    pub fn decode(h: &[u8; HEADER_SIZE]) -> Result<Self, WireError> {
        let mut r = crate::wire::Dec::new(h);
        if r.u16()? != MAGIC {
            return Err(WireError::BadMagic);
        }
        let version = r.u8()?;
        if version != PROTO_VERSION {
            return Err(WireError::BadVersion);
        }
        let kind = Kind::from_u8(r.u8()?)?;
        let service = Svc::from_u16(r.u16()?)?;
        let op = r.u16()?;
        let flags = r.u32()?;
        let status = TessErr::from_u16(r.u16()?)?;
        if r.take(6)?.iter().any(|b| *b != 0) || flags & !flags::ALL != 0 {
            return Err(WireError::NonZeroReserved);
        }
        let xid = r.u64()?;
        let src = r.u32()?;
        let dst = r.u32()?;
        let mem_epoch = r.u64()?;
        let role_epoch = r.u64()?;
        let _crc = r.u32()?;
        let body_len = r.u32()?;
        let bulk_len = r.u32()?;
        let hdr = Self {
            version,
            kind,
            service,
            op,
            flags,
            status,
            xid,
            src,
            dst,
            mem_epoch,
            role_epoch,
            body_len,
            bulk_len,
        };
        hdr.check()?;
        Ok(hdr)
    }

    /// Cross-field invariants shared by encoder and decoder.
    pub fn check(&self) -> Result<(), WireError> {
        if self.body_len as usize > MAX_BODY || self.bulk_len as usize > MAX_BULK {
            return Err(WireError::TooLarge);
        }
        let has_bulk = self.flags & flags::HAS_BULK != 0;
        if has_bulk != (self.bulk_len != 0) || (!has_bulk && self.flags & flags::BULK_CSUM != 0) {
            return Err(WireError::Invalid);
        }
        if self.kind != Kind::Reply && self.status != TessErr::Ok {
            return Err(WireError::Invalid);
        }
        if self.kind == Kind::Cancel && (self.body_len != 0 || has_bulk) {
            return Err(WireError::Invalid);
        }
        Ok(())
    }

    /// Bytes on a TCP stream after the header.
    pub fn tail_len(&self) -> usize {
        self.body_len as usize + self.bulk_len as usize + trailer_len(self.flags)
    }
}

/// Trailer bytes after `bulk` on a TCP stream (`BULK_CSUM` + `MAC`).
pub fn trailer_len(hdr_flags: u32) -> usize {
    let csum = if hdr_flags & flags::BULK_CSUM != 0 {
        4
    } else {
        0
    };
    let mac = if hdr_flags & flags::MAC != 0 {
        crate::auth::MAC_LEN
    } else {
        0
    };
    csum + mac
}

fn header_crc(h: &[u8; HEADER_SIZE]) -> u32 {
    let mut a = [0u8; 4];
    if let Some(s) = h.get(CRC_OFF..CRC_OFF + 4) {
        a.copy_from_slice(s);
    }
    u32::from_le_bytes(a)
}

/// One decoded frame borrowing body and bulk from the input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    pub header: RpcHeader,
    pub body: &'a [u8],
    pub bulk: &'a [u8],
    /// Header bytes and body, as covered by the MAC.
    pub covered: &'a [u8],
    /// The MAC, with [`flags::MAC`].
    pub mac: Option<&'a [u8]>,
}

/// Result of [`parse`] on a partial stream buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// At least this many more bytes are needed.
    Need(usize),
    /// A complete frame occupying the first `used` bytes.
    Frame { frame: Frame<'a>, used: usize },
}

/// Parse one frame from the front of a TCP receive buffer.
///
/// Rejects a bad header as soon as its 64 bytes are present, before the
/// body arrives. Verifies header CRC and, with `BULK_CSUM`, the bulk CRC.
pub fn parse(buf: &[u8]) -> Result<Parsed<'_>, WireError> {
    let Some(hb) = buf.get(..HEADER_SIZE) else {
        return Ok(Parsed::Need(HEADER_SIZE - buf.len()));
    };
    let mut h = [0u8; HEADER_SIZE];
    h.copy_from_slice(hb);
    let header = RpcHeader::decode(&h)?;
    let total = HEADER_SIZE + header.tail_len();
    if buf.len() < total {
        return Ok(Parsed::Need(total - buf.len()));
    }
    let body_end = HEADER_SIZE + header.body_len as usize;
    let bulk_end = body_end + header.bulk_len as usize;
    let body = buf.get(HEADER_SIZE..body_end).ok_or(WireError::Truncated)?;
    let bulk = buf.get(body_end..bulk_end).ok_or(WireError::Truncated)?;
    if crc32c_update(crc32c_skip(&h, CRC_OFF), body) != header_crc(&h) {
        return Err(WireError::BadCrc);
    }
    let mut end = bulk_end;
    if header.flags & flags::BULK_CSUM != 0 {
        let c = buf.get(end..end + 4).ok_or(WireError::Truncated)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(c);
        if crc32c_update(0, bulk) != u32::from_le_bytes(a) {
            return Err(WireError::BadCrc);
        }
        end += 4;
    }
    let mac = if header.flags & flags::MAC != 0 {
        Some(buf.get(end..total).ok_or(WireError::Truncated)?)
    } else {
        None
    };
    Ok(Parsed::Frame {
        frame: Frame {
            header,
            body,
            bulk,
            covered: buf.get(..body_end).ok_or(WireError::Truncated)?,
            mac,
        },
        used: total,
    })
}

/// Verified frame header and body at the start of a stream buffer, before
/// `bulk` is read (§13.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHead<'a> {
    pub header: RpcHeader,
    pub body: &'a [u8],
    /// Header and body bytes (`HEADER_SIZE + body_len`), covered by any MAC.
    pub covered: &'a [u8],
    pub head_len: usize,
}

/// Parse and verify the 64-byte header and `body` at the front of `buf`
/// without requiring `bulk` or the trailer to be buffered yet.
///
/// Rejects a malformed header as soon as 64 bytes are present, and verifies
/// the header+body CRC32C once `HEADER_SIZE + body_len` bytes are present.
/// Returns `Ok(None)` when more bytes are needed to reach the end of `body`.
pub fn parse_head(buf: &[u8]) -> Result<Option<ParsedHead<'_>>, WireError> {
    let Some(hb) = buf.get(..HEADER_SIZE) else {
        return Ok(None);
    };
    let mut h = [0u8; HEADER_SIZE];
    h.copy_from_slice(hb);
    let header = RpcHeader::decode(&h)?;
    let head_len = HEADER_SIZE + header.body_len as usize;
    let Some(covered) = buf.get(..head_len) else {
        return Ok(None);
    };
    let body = covered.get(HEADER_SIZE..).ok_or(WireError::Truncated)?;
    if crc32c_update(crc32c_skip(&h, CRC_OFF), body) != header_crc(&h) {
        return Err(WireError::BadCrc);
    }
    Ok(Some(ParsedHead {
        header,
        body,
        covered,
        head_len,
    }))
}

/// Encoded header+body and trailer of a frame whose bulk payload remains in
/// an external buffer for scatter-gather send (§13.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitFrame {
    pub head: [u8; SPLIT_HEAD_MAX],
    pub head_len: usize,
    pub bulk_len: u32,
    pub tail: [u8; SPLIT_TAIL_MAX],
    pub tail_len: usize,
}

/// Encode header+body and trailer without copying `bulk`. The wire stream
/// `head[..head_len] || bulk || tail[..tail_len]` is byte-for-byte identical
/// to [`build`] / [`build_sealed`], with `session` authenticating `bulk_digest`
/// (`blake2s_256(bulk)`) whenever `bulk_len > 0` (§13.2, §20.2).
pub fn build_split_with_digest(
    mut header: RpcHeader,
    body: &[u8],
    bulk_len: u32,
    bulk_crc32c: Option<u32>,
    bulk_digest: Option<&[u8; 32]>,
    session: Option<&mut crate::auth::Session>,
) -> Result<SplitFrame, WireError> {
    if session.is_some() {
        header.flags |= flags::MAC;
    } else {
        header.flags &= !flags::MAC;
    }
    header.body_len = u32::try_from(body.len()).map_err(|_| WireError::TooLarge)?;
    header.bulk_len = bulk_len;
    if bulk_len == 0 {
        header.flags &= !(flags::HAS_BULK | flags::BULK_CSUM);
    } else {
        header.flags |= flags::HAS_BULK;
    }
    header.check()?;
    let head_len = HEADER_SIZE + body.len();
    if head_len > SPLIT_HEAD_MAX {
        return Err(WireError::TooLarge);
    }
    let h = header.encode(body);
    let mut head = [0u8; SPLIT_HEAD_MAX];
    if let Some(d) = head.get_mut(..HEADER_SIZE) {
        d.copy_from_slice(&h);
    }
    if let Some(d) = head.get_mut(HEADER_SIZE..head_len) {
        d.copy_from_slice(body);
    }
    let mut tail = [0u8; SPLIT_TAIL_MAX];
    let mut tail_len = 0usize;
    if header.flags & flags::BULK_CSUM != 0 {
        let crc = bulk_crc32c.ok_or(WireError::Invalid)?;
        if let Some(d) = tail.get_mut(..4) {
            d.copy_from_slice(&crc.to_le_bytes());
        }
        tail_len += 4;
    }
    if let Some(s) = session {
        let covered = head.get(..head_len).ok_or(WireError::Truncated)?;
        let m = s.seal_digest(covered, if bulk_len > 0 { bulk_digest } else { None });
        if let Some(d) = tail.get_mut(tail_len..tail_len + crate::auth::MAC_LEN) {
            d.copy_from_slice(&m);
        }
        tail_len += crate::auth::MAC_LEN;
    }
    Ok(SplitFrame {
        head,
        head_len,
        bulk_len,
        tail,
        tail_len,
    })
}

/// [`build_split_with_digest`] computing `bulk_digest` from `bulk` directly.
pub fn build_split_with_bulk(
    header: RpcHeader,
    body: &[u8],
    bulk: &[u8],
    bulk_len: u32,
    bulk_crc32c: Option<u32>,
    session: Option<&mut crate::auth::Session>,
) -> Result<SplitFrame, WireError> {
    let digest = if bulk_len > 0 && !bulk.is_empty() && session.is_some() {
        Some(crate::auth::hash_bulk(bulk))
    } else {
        None
    };
    build_split_with_digest(
        header,
        body,
        bulk_len,
        bulk_crc32c,
        digest.as_ref(),
        session,
    )
}

/// [`build_split_with_digest`] when no bulk digest is provided (unauthenticated
/// or zero-length bulk).
pub fn build_split(
    header: RpcHeader,
    body: &[u8],
    bulk_len: u32,
    bulk_crc32c: Option<u32>,
    session: Option<&mut crate::auth::Session>,
) -> Result<SplitFrame, WireError> {
    build_split_with_digest(header, body, bulk_len, bulk_crc32c, None, session)
}

/// Build a complete TCP frame. `body_len`, `bulk_len` and `HAS_BULK` are
/// set from the arguments.
pub fn build(header: RpcHeader, body: &[u8], bulk: &[u8]) -> Result<Vec<u8>, WireError> {
    build_with(header, body, bulk, None)
}

/// Build a frame sealed by `session` (§20.2): [`flags::MAC`] is set and
/// the session's MAC over header and body ends the frame.
pub fn build_sealed(
    mut header: RpcHeader,
    body: &[u8],
    bulk: &[u8],
    session: &mut crate::auth::Session,
) -> Result<Vec<u8>, WireError> {
    header.flags |= flags::MAC;
    build_with(header, body, bulk, Some(session))
}

fn build_with(
    mut header: RpcHeader,
    body: &[u8],
    bulk: &[u8],
    session: Option<&mut crate::auth::Session>,
) -> Result<Vec<u8>, WireError> {
    if session.is_none() {
        header.flags &= !flags::MAC;
    }
    header.body_len = u32::try_from(body.len()).map_err(|_| WireError::TooLarge)?;
    header.bulk_len = u32::try_from(bulk.len()).map_err(|_| WireError::TooLarge)?;
    if bulk.is_empty() {
        header.flags &= !(flags::HAS_BULK | flags::BULK_CSUM);
    } else {
        header.flags |= flags::HAS_BULK;
    }
    header.check()?;
    let h = header.encode(body);
    let mut out = Vec::new();
    out.try_reserve_exact(HEADER_SIZE + header.tail_len())
        .map_err(|_| WireError::NoMem)?;
    out.extend_from_slice(&h);
    out.extend_from_slice(body);
    out.extend_from_slice(bulk);
    if header.flags & flags::BULK_CSUM != 0 {
        out.extend_from_slice(&crc32c_update(0, bulk).to_le_bytes());
    }
    if let Some(s) = session {
        let covered = out
            .get(..HEADER_SIZE + body.len())
            .ok_or(WireError::Truncated)?;
        let m = s.seal_parts(covered, bulk);
        out.extend_from_slice(&m);
    }
    Ok(out)
}

/// Seal an un-MACed frame buffer in place by setting `flags::MAC`, refreshing
/// the header+body CRC32C, and returning the 16-byte MAC over header, body,
/// and optional precomputed bulk digest (§13.2, §20.2).
pub fn seal_unmaced_digest(
    head_and_body: &mut [u8],
    bulk_digest: Option<&[u8; 32]>,
    session: &mut crate::auth::Session,
) -> Result<[u8; crate::auth::MAC_LEN], WireError> {
    if head_and_body.len() < HEADER_SIZE {
        return Err(WireError::Truncated);
    }
    let flags_bytes = head_and_body.get(8..12).ok_or(WireError::Truncated)?;
    let mut fb = [0u8; 4];
    fb.copy_from_slice(flags_bytes);
    let new_flags = u32::from_le_bytes(fb) | flags::MAC;
    if let Some(d) = head_and_body.get_mut(8..12) {
        d.copy_from_slice(&new_flags.to_le_bytes());
    }
    let crc = {
        let h = head_and_body
            .get(..HEADER_SIZE)
            .ok_or(WireError::Truncated)?;
        let body = head_and_body
            .get(HEADER_SIZE..)
            .ok_or(WireError::Truncated)?;
        crc32c_update(crc32c_skip(h, CRC_OFF), body)
    };
    if let Some(d) = head_and_body.get_mut(CRC_OFF..CRC_OFF + 4) {
        d.copy_from_slice(&crc.to_le_bytes());
    }
    Ok(session.seal_digest(head_and_body, bulk_digest))
}

/// Seal an un-MACed frame buffer in place by setting `flags::MAC`, refreshing
/// the header+body CRC32C, and returning the 16-byte MAC over header, body,
/// and `bulk` (§13.2, §20.2).
pub fn seal_unmaced_parts(
    head_and_body: &mut [u8],
    bulk: &[u8],
    session: &mut crate::auth::Session,
) -> Result<[u8; crate::auth::MAC_LEN], WireError> {
    let digest = if bulk.is_empty() {
        None
    } else {
        Some(crate::auth::hash_bulk(bulk))
    };
    seal_unmaced_digest(head_and_body, digest.as_ref(), session)
}

/// [`seal_unmaced_parts`] for a frame without bulk payload.
pub fn seal_unmaced_head(
    head_and_body: &mut [u8],
    session: &mut crate::auth::Session,
) -> Result<[u8; crate::auth::MAC_LEN], WireError> {
    seal_unmaced_parts(head_and_body, &[], session)
}

/// Return `(HEADER_SIZE + body_len, bulk_len)` from an encoded frame buffer.
pub fn frame_part_lens(buf: &[u8]) -> Result<(usize, usize), WireError> {
    let bl = buf.get(56..60).ok_or(WireError::Truncated)?;
    let mut a = [0u8; 4];
    a.copy_from_slice(bl);
    let body_len = u32::from_le_bytes(a) as usize;
    let kl = buf.get(60..64).ok_or(WireError::Truncated)?;
    a.copy_from_slice(kl);
    let bulk_len = u32::from_le_bytes(a) as usize;
    let head_len = HEADER_SIZE + body_len;
    if head_len.saturating_add(bulk_len) > buf.len() {
        return Err(WireError::Truncated);
    }
    Ok((head_len, bulk_len))
}

/// Return `HEADER_SIZE + body_len` from an encoded frame buffer.
pub fn frame_head_len(buf: &[u8]) -> Result<usize, WireError> {
    let bl = buf.get(56..60).ok_or(WireError::Truncated)?;
    let mut a = [0u8; 4];
    a.copy_from_slice(bl);
    let body_len = u32::from_le_bytes(a) as usize;
    let head_len = HEADER_SIZE + body_len;
    if head_len > buf.len() {
        return Err(WireError::Truncated);
    }
    Ok(head_len)
}
