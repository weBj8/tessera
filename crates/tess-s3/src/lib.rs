//! The S3 protocol as `tess-s3d` speaks it (§18a), without I/O: routing
//! a request to an operation, AWS Signature Version 4, `aws-chunked`
//! bodies, checksums, object keys, the attribute record kept with an
//! object, listing in S3's order over a directory tree, XML, conditional
//! requests and ranges, S3 errors.

pub mod b64;
pub mod checksum;
pub mod chunked;
pub mod cond;
pub mod error;
pub mod key;
pub mod lifecycle;
pub mod list;
pub mod meta;
pub mod policy;
pub mod req;
pub mod sigv2;
pub mod sigv4;
pub mod tagging;
pub mod time;
pub mod uri;
pub mod xml;

pub use error::S3Error;

/// Lowercase hex of `b`.
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(nibble(x >> 4, b'a'));
        s.push(nibble(x & 15, b'a'));
    }
    s
}

/// The hex digit of `n` (< 16), letters from `a` (`b'a'` or `b'A'`).
pub fn nibble(n: u8, a: u8) -> char {
    (if n < 10 { b'0' + n } else { a + n - 10 }) as char
}

/// Parse lowercase or uppercase hex into exactly `N` bytes.
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (*b.get(2 * i)? as char).to_digit(16)?;
        let lo = (*b.get(2 * i + 1)? as char).to_digit(16)?;
        *o = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// A version id (§18a.11): `null` or 24 lowercase hex digits.
pub fn valid_version_id(v: &str) -> bool {
    v == "null"
        || (v.len() == 24
            && v.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// Directory of a directory's older versions, one subdirectory per name.
pub const VERSIONS_DIR: &str = ".tess-s3.versions";

/// Constant-time equality of two byte strings.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
