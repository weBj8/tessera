//! Extended attributes (§16.4).
//!
//! An inode's attributes are one sorted list, stored inline at the end of
//! the inode tail when it fits there without displacing block pointers or
//! inline data in use, else in one xattr block (`xattr_blk`, a metadata
//! block owned by the inode). Encoding of a list:
//!
//! ```text
//! entry: name_len u8 | value_len u16 LE | name | value
//! ```
//!
//! Entries are sorted by name, names are unique, 1 to [`MAX_NAME`] bytes
//! (the full name with its namespace prefix, as the VFS passes it), and a
//! list ends where its area ends.

use alloc::vec::Vec;

use tess_format::FormatError;

/// Longest attribute name (`XATTR_NAME_MAX`).
pub const MAX_NAME: usize = 255;
/// Longest value of one attribute.
pub const MAX_VALUE: usize = u16::MAX as usize;
/// Bytes of an entry header.
pub const ENTRY_HDR: usize = 3;

/// One attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xattr {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Xattr {
    pub fn encoded_len(&self) -> usize {
        ENTRY_HDR + self.name.len() + self.value.len()
    }
}

/// Bytes of a list.
pub fn encoded_len(list: &[Xattr]) -> usize {
    list.iter().map(Xattr::encoded_len).sum()
}

/// Decode a list. An all-zero area (a zeroed block) is an empty list.
pub fn decode(mut b: &[u8]) -> Result<Vec<Xattr>, FormatError> {
    let mut out: Vec<Xattr> = Vec::new();
    while !b.is_empty() {
        let (&n, rest) = b.split_first().ok_or(FormatError::Truncated)?;
        if n == 0 {
            // Padding up to the end of the area.
            if rest.iter().any(|x| *x != 0) {
                return Err(FormatError::NonZeroReserved);
            }
            break;
        }
        let vl: [u8; 2] = rest
            .get(..2)
            .and_then(|v| v.try_into().ok())
            .ok_or(FormatError::Truncated)?;
        let vl = usize::from(u16::from_le_bytes(vl));
        let body = rest
            .get(2..2 + usize::from(n) + vl)
            .ok_or(FormatError::Truncated)?;
        let (name, value) = body.split_at(usize::from(n));
        if out.last().is_some_and(|l| l.name.as_slice() >= name) {
            return Err(FormatError::Inconsistent);
        }
        out.push(Xattr {
            name: name.to_vec(),
            value: value.to_vec(),
        });
        b = rest
            .get(2 + usize::from(n) + vl..)
            .ok_or(FormatError::Truncated)?;
    }
    Ok(out)
}

/// Encode `list` (sorted, unique names) into `out`, zero-filling the rest.
pub fn encode(list: &[Xattr], out: &mut [u8]) -> Result<(), FormatError> {
    if encoded_len(list) > out.len() {
        return Err(FormatError::OutOfRange);
    }
    let mut pos = 0;
    for (i, x) in list.iter().enumerate() {
        if x.name.is_empty()
            || x.name.len() > MAX_NAME
            || x.value.len() > MAX_VALUE
            || (i > 0 && list.get(i - 1).is_some_and(|p| p.name >= x.name))
        {
            return Err(FormatError::Inconsistent);
        }
        let e = out
            .get_mut(pos..pos + x.encoded_len())
            .ok_or(FormatError::OutOfRange)?;
        let (hdr, body) = e.split_at_mut(ENTRY_HDR);
        let vl = (x.value.len() as u16).to_le_bytes();
        hdr.copy_from_slice(&[x.name.len() as u8, vl[0], vl[1]]);
        let (n, v) = body.split_at_mut(x.name.len());
        n.copy_from_slice(&x.name);
        v.copy_from_slice(&x.value);
        pos += x.encoded_len();
    }
    if let Some(rest) = out.get_mut(pos..) {
        rest.fill(0);
    }
    Ok(())
}

#[cfg(test)]
mod format_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn round_trip_and_checks() {
        let l = alloc::vec![
            Xattr {
                name: b"security.selinux".to_vec(),
                value: b"x".to_vec()
            },
            Xattr {
                name: b"user.a".to_vec(),
                value: Vec::new()
            },
        ];
        let mut b = [0u8; 64];
        encode(&l, &mut b).unwrap();
        assert_eq!(decode(&b).unwrap(), l);
        assert_eq!(decode(&[0; 16]).unwrap(), Vec::new());
        assert!(encode(&l, &mut [0u8; 8]).is_err());
        let mut bad = l.clone();
        bad.swap(0, 1);
        assert!(encode(&bad, &mut b).is_err());
        b[0] = 200;
        assert!(decode(&b).is_err());
    }
}

// ---- file system operations ----------------------------------------------

use tess_format::addr::BlockPtr;
use tess_format::block::BlockType;
use tess_format::inode::{self, DiskInode, Ts, iflags, tail_ptr_count};

use super::ops::Fs;
use super::{Ctx, FsError};
use tess_proto::types::Mode;

/// `setxattr` flags (same values as Linux).
pub mod xattr_flags {
    /// Fail if the attribute exists.
    pub const CREATE: u32 = 1;
    /// Fail if it does not.
    pub const REPLACE: u32 = 2;
}

/// Tail pointer slots always left to the block map.
const MIN_TAIL_PTRS: usize = 2;

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    fn xattr_expect(&self, ino: u64, d: &DiskInode) -> tess_format::block::Expect {
        self.expect(BlockType::Xattr, ino, d.generation, 0)
    }

    /// The attribute list of `ino`.
    pub(crate) fn xattrs(&mut self, ino: u64) -> Result<(DiskInode, Vec<Xattr>), FsError> {
        let d = self.inode(ino)?;
        if !d.xattr_blk.is_hole() {
            let exp = self.xattr_expect(ino, &d);
            let l = decode(self.block(&d.xattr_blk, &exp)?)?;
            return Ok((d, l));
        }
        if d.xattr_len == 0 {
            return Ok((d, Vec::new()));
        }
        let t = inode::tail(self.rec(ino)?)?;
        let start = t
            .len()
            .checked_sub(usize::from(d.xattr_len))
            .ok_or(FsError::Corrupt)?;
        let l = decode(t.get(start..).ok_or(FsError::Corrupt)?)?;
        Ok((d, l))
    }

    /// Whether an inline area of `len` bytes leaves the tail's pointers
    /// and inline data in use alone.
    fn inline_fits(&mut self, ino: u64, d: &DiskInode, len: usize) -> Result<bool, FsError> {
        let isz = self.geo.inode_size;
        let Ok(l16) = u16::try_from(len) else {
            return Ok(false);
        };
        if len > isz.saturating_sub(inode::INODE_FIXED_SIZE) {
            return Ok(false);
        }
        if d.flags & iflags::INLINE_DATA != 0 {
            return Ok(d.size as usize <= inode::inline_capacity(isz, l16));
        }
        let keep = tail_ptr_count(isz, l16);
        if keep < MIN_TAIL_PTRS {
            return Ok(false);
        }
        let have = tail_ptr_count(isz, d.xattr_len);
        let rec = self.rec(ino)?;
        for i in keep..have {
            if !inode::tail_ptr(rec, d.xattr_len, i)?.is_hole() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Store `list` as the attributes of `ino`.
    pub(crate) fn put_xattrs(&mut self, ino: u64, list: &[Xattr], now: Ts) -> Result<(), FsError> {
        let mut d = self.inode(ino)?;
        let len = encoded_len(list);
        let s = u64::from(self.geo.subs_per_block());
        let old_blk = (!d.xattr_blk.is_hole()).then_some(d.xattr_blk);
        let old_birth = d.xattr_blk.birth;
        if self.inline_fits(ino, &d, len)? {
            // Inline: clear the old area, write the new one at the end.
            let old = usize::from(d.xattr_len);
            d.xattr_len = len as u16;
            d.xattr_blk = BlockPtr::NULL;
            if let Some(a) = old_blk {
                self.free_owned_block(ino, a, old_birth)?;
                d.nsub = d.nsub.checked_sub(s).ok_or(FsError::Corrupt)?;
            }
            d.ctime = super::mono_ctime(d.ctime, now);
            d.change_count += 1;
            self.put_inode(ino, &d)?;
            let rec = self.rec_mut(ino)?;
            let t = inode::tail_mut(rec)?;
            let n = t.len();
            t.get_mut(n - old..).ok_or(FsError::Corrupt)?.fill(0);
            encode(list, t.get_mut(n - len..).ok_or(FsError::Corrupt)?)?;
            inode::reseal_record(rec)?;
            return Ok(());
        }
        // Block: allocate one the first time, rewrite it as a whole.
        let bs = self.geo.block_size();
        if len > bs - tess_format::block::MIN_META_BLOCK {
            return Err(FsError::NoSpace);
        }
        // A block a snapshot shares is never rewritten in place (§16.1).
        let shared = self.shared(ino, &d.xattr_blk)?;
        if shared && let Some(a) = old_blk {
            self.free_owned_block(ino, a, old_birth)?;
            d.xattr_blk = BlockPtr::NULL;
            d.nsub = d.nsub.checked_sub(s).ok_or(FsError::Corrupt)?;
        }
        let a = match old_blk.filter(|_| !shared) {
            Some(a) => a,
            None => {
                let a = self.alloc_meta_ptr()?;
                d.xattr_blk = a;
                d.nsub += s;
                a
            }
        };
        let old = usize::from(d.xattr_len);
        d.xattr_len = 0;
        d.ctime = super::mono_ctime(d.ctime, now);
        d.change_count += 1;
        self.put_inode(ino, &d)?;
        if old > 0 {
            let rec = self.rec_mut(ino)?;
            let t = inode::tail_mut(rec)?;
            let n = t.len();
            t.get_mut(n - old..).ok_or(FsError::Corrupt)?.fill(0);
            inode::reseal_record(rec)?;
        }
        let exp = self.xattr_expect(ino, &d);
        self.new_block(&a, &exp, 0, |pl| Ok(encode(list, pl)?))
    }

    /// Free a metadata block owned by `ino` (§9.1): it may be reused
    /// for anything, so no other node may keep it cached under its
    /// `InodeObj` token, which this takes in `XW` first.
    fn free_owned_block(&mut self, ino: u64, a: BlockPtr, birth: u64) -> Result<(), FsError> {
        self.need(tess_proto::types::TokenKey::InodeObj { ino }, Mode::Xw)?;
        let mut p = a;
        p.birth = birth;
        self.release_ptr(ino, &p)
    }

    /// Free the xattr block of an inode being freed.
    pub(crate) fn free_xattr_block(&mut self, ino: u64) -> Result<(), FsError> {
        let mut d = self.inode(ino)?;
        if d.xattr_blk.is_hole() {
            return Ok(());
        }
        self.free_owned_block(ino, d.xattr_blk, d.xattr_blk.birth)?;
        d.xattr_blk = BlockPtr::NULL;
        d.nsub = d.nsub.saturating_sub(u64::from(self.geo.subs_per_block()));
        self.put_inode(ino, &d)
    }
}

fn check_xname(name: &[u8]) -> Result<(), FsError> {
    if name.is_empty() || name.len() > MAX_NAME || name.contains(&0) {
        return Err(FsError::Inval);
    }
    Ok(())
}

impl<L: crate::sync::LockBackend> Fs<L> {
    fn do_setxattr(
        c: &mut Ctx<'_, L>,
        ino: u64,
        name: &[u8],
        value: Option<&[u8]>,
        flags: u32,
        now: Ts,
    ) -> Result<(), FsError> {
        let (_, mut l) = c.xattrs(ino)?;
        let pos = l.binary_search_by(|x| x.name.as_slice().cmp(name));
        match (pos, value) {
            (Ok(_), Some(_)) if flags & xattr_flags::CREATE != 0 => return Err(FsError::Exist),
            (Err(_), Some(_)) if flags & xattr_flags::REPLACE != 0 => {
                return Err(FsError::NoData);
            }
            (Err(_), None) => return Err(FsError::NoData),
            (Ok(i), None) => {
                l.remove(i);
            }
            (Ok(i), Some(v)) => {
                if let Some(x) = l.get_mut(i) {
                    x.value = v.to_vec();
                }
            }
            (Err(i), Some(v)) => l.insert(
                i,
                Xattr {
                    name: name.to_vec(),
                    value: v.to_vec(),
                },
            ),
        }
        c.put_xattrs(ino, &l, now)
    }

    /// Value of attribute `name` of `ino`; `NoData` if it has none.
    pub fn getxattr(&mut self, ino: u64, name: &[u8]) -> Result<Vec<u8>, FsError> {
        self.ready()?;
        check_xname(name)?;
        self.run(|c| {
            let (_, l) = c.xattrs(ino)?;
            l.into_iter()
                .find(|x| x.name == name)
                .map(|x| x.value)
                .ok_or(FsError::NoData)
        })
    }

    /// Concurrent [`Fs::getxattr`] running on `&self` with caller-local `op`.
    pub fn getxattr_concurrent(
        &self,
        op: &mut super::OpCtx,
        ino: u64,
        name: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        self.ready()?;
        check_xname(name)?;
        self.run_concurrent(op, false, false, |c| {
            let (_, l) = c.xattrs(ino)?;
            l.into_iter()
                .find(|x| x.name == name)
                .map(|x| x.value)
                .ok_or(FsError::NoData)
        })
    }

    /// Names of the attributes of `ino`, sorted.
    pub fn listxattr(&mut self, ino: u64) -> Result<Vec<Vec<u8>>, FsError> {
        self.ready()?;
        self.run(|c| Ok(c.xattrs(ino)?.1.into_iter().map(|x| x.name).collect()))
    }

    /// Concurrent [`Fs::listxattr`] running on `&self` with caller-local `op`.
    pub fn listxattr_concurrent(
        &self,
        op: &mut super::OpCtx,
        ino: u64,
    ) -> Result<Vec<Vec<u8>>, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            Ok(c.xattrs(ino)?.1.into_iter().map(|x| x.name).collect())
        })
    }

    /// Set (`Some`) or remove (`None`) attribute `name` of `ino`
    /// ([`xattr_flags`]).
    pub fn setxattr(
        &mut self,
        ino: u64,
        name: &[u8],
        value: Option<&[u8]>,
        flags: u32,
        now: Ts,
    ) -> Result<(), FsError> {
        self.ready()?;
        check_xname(name)?;
        if value.is_some_and(|v| v.len() > MAX_VALUE) {
            return Err(FsError::NoSpace);
        }
        self.run(|c| Self::do_setxattr(c, ino, name, value, flags, now))
    }

    /// Concurrent [`Fs::setxattr`] running on `&self` with caller-local `op`.
    #[allow(clippy::too_many_arguments)]
    pub fn setxattr_concurrent(
        &self,
        op: &mut super::OpCtx,
        ino: u64,
        name: &[u8],
        value: Option<&[u8]>,
        flags: u32,
        now: Ts,
    ) -> Result<(), FsError> {
        self.ready()?;
        check_xname(name)?;
        if value.is_some_and(|v| v.len() > MAX_VALUE) {
            return Err(FsError::NoSpace);
        }
        self.run_concurrent(op, false, false, |c| {
            Self::do_setxattr(c, ino, name, value, flags, now)
        })
    }
}
