//! The checksums S3 clients send with data (`x-amz-checksum-*`), and
//! MD5 for ETags and `Content-MD5`.

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Crc32,
    Crc32c,
    Crc64Nvme,
    Sha1,
    Sha256,
}

pub const ALL: [Algo; 5] = [
    Algo::Crc32,
    Algo::Crc32c,
    Algo::Crc64Nvme,
    Algo::Sha1,
    Algo::Sha256,
];

impl Algo {
    /// As in `x-amz-checksum-algorithm` and XML (`CRC32`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Crc32 => "CRC32",
            Self::Crc32c => "CRC32C",
            Self::Crc64Nvme => "CRC64NVME",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
        }
    }

    /// The header carrying it (`x-amz-checksum-crc32`).
    pub fn header(self) -> &'static str {
        match self {
            Self::Crc32 => "x-amz-checksum-crc32",
            Self::Crc32c => "x-amz-checksum-crc32c",
            Self::Crc64Nvme => "x-amz-checksum-crc64nvme",
            Self::Sha1 => "x-amz-checksum-sha1",
            Self::Sha256 => "x-amz-checksum-sha256",
        }
    }

    /// The XML element of a part or object (`ChecksumCRC32`).
    pub fn xml(self) -> &'static str {
        match self {
            Self::Crc32 => "ChecksumCRC32",
            Self::Crc32c => "ChecksumCRC32C",
            Self::Crc64Nvme => "ChecksumCRC64NVME",
            Self::Sha1 => "ChecksumSHA1",
            Self::Sha256 => "ChecksumSHA256",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        ALL.into_iter().find(|a| a.name().eq_ignore_ascii_case(s))
    }

    pub fn from_header(s: &str) -> Option<Self> {
        ALL.into_iter().find(|a| a.header().eq_ignore_ascii_case(s))
    }

    /// Length of the raw checksum in bytes.
    pub fn size(self) -> usize {
        match self {
            Self::Crc32 | Self::Crc32c => 4,
            Self::Crc64Nvme => 8,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    /// CRCs can describe a whole multipart object (`FULL_OBJECT`); the
    /// hashes only as a hash of the parts' hashes (`COMPOSITE`).
    pub fn full_object_capable(self) -> bool {
        matches!(self, Self::Crc32 | Self::Crc32c | Self::Crc64Nvme)
    }
}

pub enum Hasher {
    Crc32(crc32fast::Hasher),
    Crc32c(u32),
    Crc64Nvme(crc64fast_nvme::Digest),
    Sha1(Sha1),
    Sha256(Sha256),
}

impl Hasher {
    pub fn new(a: Algo) -> Self {
        match a {
            Algo::Crc32 => Self::Crc32(crc32fast::Hasher::new()),
            Algo::Crc32c => Self::Crc32c(0),
            Algo::Crc64Nvme => Self::Crc64Nvme(crc64fast_nvme::Digest::new()),
            Algo::Sha1 => Self::Sha1(Sha1::new()),
            Algo::Sha256 => Self::Sha256(Sha256::new()),
        }
    }

    pub fn algo(&self) -> Algo {
        match self {
            Self::Crc32(_) => Algo::Crc32,
            Self::Crc32c(_) => Algo::Crc32c,
            Self::Crc64Nvme(_) => Algo::Crc64Nvme,
            Self::Sha1(_) => Algo::Sha1,
            Self::Sha256(_) => Algo::Sha256,
        }
    }

    pub fn update(&mut self, b: &[u8]) {
        match self {
            Self::Crc32(h) => h.update(b),
            Self::Crc32c(c) => *c = tess_format::crc::crc32c_update(*c, b),
            Self::Crc64Nvme(h) => h.write(b),
            Self::Sha1(h) => h.update(b),
            Self::Sha256(h) => h.update(b),
        }
    }

    /// The raw checksum (big-endian for the CRCs, as S3 encodes them).
    pub fn finish(self) -> Vec<u8> {
        match self {
            Self::Crc32(h) => h.finalize().to_be_bytes().to_vec(),
            Self::Crc32c(c) => c.to_be_bytes().to_vec(),
            Self::Crc64Nvme(h) => h.sum64().to_be_bytes().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
        }
    }

    /// As sent in headers: base64.
    pub fn finish_b64(self) -> String {
        crate::b64::encode(&self.finish())
    }
}

/// Checksum of `b` with `a`, base64.
pub fn of(a: Algo, b: &[u8]) -> String {
    let mut h = Hasher::new(a);
    h.update(b);
    h.finish_b64()
}

/// A checksum as a client sent it: valid base64 of the algorithm's size.
pub fn parse(a: Algo, v: &str) -> Option<Vec<u8>> {
    crate::b64::decode(v).filter(|b| b.len() == a.size())
}

/// Composite checksum of a multipart object: the checksum of its parts'
/// raw checksums, `-N` appended.
pub fn composite(a: Algo, parts: &[Vec<u8>]) -> String {
    let mut h = Hasher::new(a);
    for p in parts {
        h.update(p);
    }
    format!("{}-{}", h.finish_b64(), parts.len())
}

/// MD5, for ETags and `Content-MD5`.
#[derive(Clone, Default)]
pub struct Md5Hasher(Md5);

impl Md5Hasher {
    pub fn update(&mut self, b: &[u8]) {
        self.0.update(b);
    }

    pub fn finish(self) -> [u8; 16] {
        self.0.finalize().into()
    }
}

pub fn md5(b: &[u8]) -> [u8; 16] {
    Md5::digest(b).into()
}

/// The ETag of a multipart object: MD5 of the parts' MD5s, `-N`.
pub fn multipart_etag(parts: &[[u8; 16]]) -> String {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    let d: [u8; 16] = h.finalize().into();
    format!("{}-{}", crate::hex(&d), parts.len())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn known_values() {
        // "123456789", the CRC catalogue's check input.
        let b = b"123456789";
        assert_eq!(
            crate::hex(&crate::b64::decode(&of(Algo::Crc32, b)).unwrap()),
            "cbf43926"
        );
        assert_eq!(
            crate::hex(&crate::b64::decode(&of(Algo::Crc32c, b)).unwrap()),
            "e3069283"
        );
        assert_eq!(
            crate::hex(&crate::b64::decode(&of(Algo::Crc64Nvme, b)).unwrap()),
            "ae8b14860a799888"
        );
        assert_eq!(
            of(Algo::Sha256, b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        assert_eq!(of(Algo::Sha1, b""), "2jmj7l5rSw0yVb/vlWAYkK/YBwk=");
        assert_eq!(crate::hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert!(parse(Algo::Crc32, "AAAAAA==").is_some());
        assert!(parse(Algo::Crc32, "AAAAAAA=").is_none());
        assert_eq!(
            Algo::from_header("X-Amz-Checksum-CRC32C"),
            Some(Algo::Crc32c)
        );
    }
}
