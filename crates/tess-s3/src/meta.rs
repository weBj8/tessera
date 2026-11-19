//! The attribute record kept with an object (§18a.3): the extended
//! attribute `user.s3`, one `name: value` line per item, readable with
//! `getfattr`.
//!
//! ```text
//! etag: 9e107d9d372bb6826bd81d3542a419d6
//! size: 43
//! mtime: 1700000000123456789
//! content-type: text/plain
//! x-amz-meta-color: blue
//! checksum: CRC32 4fNlkQ== FULL_OBJECT
//! ```

use crate::S3Error;
use crate::checksum::Algo;

/// The extended attribute holding the record.
pub const XATTR: &str = "user.s3";
/// Most bytes of `x-amz-meta-*` names and values (S3: 2 KiB).
pub const MAX_USER_META: usize = 2048;

/// Headers stored with an object and returned with it.
pub const STORED_HEADERS: [&str; 6] = [
    "content-type",
    "content-encoding",
    "content-disposition",
    "content-language",
    "cache-control",
    "expires",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum {
    pub algo: Algo,
    /// Base64, with `-N` for a composite checksum of N parts.
    pub value: String,
    /// `FULL_OBJECT` (else `COMPOSITE`).
    pub full: bool,
}

impl Checksum {
    pub fn kind(&self) -> &'static str {
        if self.full {
            "FULL_OBJECT"
        } else {
            "COMPOSITE"
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    /// Hex MD5, or `hex-N` for a multipart object.
    pub etag: String,
    /// Size and modification time (ns) the ETag was computed for.
    pub size: u64,
    pub mtime_ns: i64,
    /// Stored headers (lowercase names) and `x-amz-meta-*` (names with
    /// the prefix, lowercase), in the order given.
    pub headers: Vec<(String, String)>,
    pub checksum: Option<Checksum>,
    /// A directory object (§18a.3).
    pub dir: bool,
    /// The part sizes of a multipart object, for reads of one part
    /// (`partNumber`); empty for other objects.
    pub parts: Vec<u64>,
    /// The version id (§18a.11); empty: `null`.
    pub version: String,
    /// A delete marker (an empty file in a versions directory).
    pub delete_marker: bool,
    /// When the version stopped being current (ns; 0: it is current).
    pub noncurrent_ns: i64,
    /// Tags (§18a.10).
    pub tags: crate::tagging::Tags,
}

/// Longest part list kept (bytes of its encoding); an object with more
/// varied part sizes keeps none, and reads of one part are refused.
const MAX_PARTS_TEXT: usize = 16 << 10;

/// Part sizes as `size*count,size*count`.
fn encode_parts(parts: &[u64]) -> String {
    let mut s = String::new();
    let mut i = 0;
    while let Some(&p) = parts.get(i) {
        let n = parts
            .get(i..)
            .unwrap_or_default()
            .iter()
            .take_while(|x| **x == p)
            .count();
        if !s.is_empty() {
            s.push(',');
        }
        if n > 1 {
            s.push_str(&format!("{p}*{n}"));
        } else {
            s.push_str(&p.to_string());
        }
        i += n;
    }
    s
}

fn parse_parts(s: &str) -> Vec<u64> {
    let mut v = Vec::new();
    for item in s.split(',') {
        let (size, n) = item.split_once('*').unwrap_or((item, "1"));
        let (Ok(size), Ok(n)) = (size.parse::<u64>(), n.parse::<usize>()) else {
            return Vec::new();
        };
        if v.len() + n > 10_000 {
            return Vec::new();
        }
        v.extend(std::iter::repeat_n(size, n));
    }
    v
}

fn clean(v: &str) -> bool {
    !v.contains(['\n', '\r', '\0'])
}

impl Record {
    pub fn encode(&self) -> String {
        let mut s = format!(
            "etag: {}\nsize: {}\nmtime: {}\n",
            self.etag, self.size, self.mtime_ns
        );
        if self.dir {
            s.push_str("dir: 1\n");
        }
        if !self.version.is_empty() {
            s.push_str(&format!("version: {}\n", self.version));
        }
        if self.delete_marker {
            s.push_str("delete-marker: 1\n");
        }
        if self.noncurrent_ns != 0 {
            s.push_str(&format!("noncurrent: {}\n", self.noncurrent_ns));
        }
        for (k, v) in &self.tags {
            s.push_str(&format!("tag: {}\n", crate::tagging::encode(k, v)));
        }
        if !self.parts.is_empty() {
            let p = encode_parts(&self.parts);
            if p.len() <= MAX_PARTS_TEXT {
                s.push_str(&format!("parts: {p}\n"));
            }
        }
        for (k, v) in &self.headers {
            if clean(k) && clean(v) {
                s.push_str(&format!("{k}: {v}\n"));
            }
        }
        if let Some(c) = &self.checksum {
            s.push_str(&format!(
                "checksum: {} {} {}\n",
                c.algo.name(),
                c.value,
                c.kind()
            ));
        }
        s
    }

    /// Parse a record; lines it does not know are skipped.
    pub fn parse(b: &[u8]) -> Self {
        let mut r = Self::default();
        for line in String::from_utf8_lossy(b).lines() {
            let Some((k, v)) = line.split_once(": ") else {
                continue;
            };
            match k {
                "etag" => r.etag = v.to_owned(),
                "size" => r.size = v.parse().unwrap_or(0),
                "mtime" => r.mtime_ns = v.parse().unwrap_or(0),
                "dir" => r.dir = v == "1",
                "parts" => r.parts = parse_parts(v),
                "version" => r.version = v.to_owned(),
                "delete-marker" => r.delete_marker = v == "1",
                "noncurrent" => r.noncurrent_ns = v.parse().unwrap_or(0),
                "tag" => {
                    if let Some(t) = crate::tagging::decode(v) {
                        r.tags.push(t);
                    }
                }
                "checksum" => {
                    let mut p = v.split(' ');
                    if let (Some(a), Some(val)) = (p.next().and_then(Algo::from_name), p.next()) {
                        r.checksum = Some(Checksum {
                            algo: a,
                            value: val.to_owned(),
                            full: p.next() != Some("COMPOSITE"),
                        });
                    }
                }
                k if STORED_HEADERS.contains(&k) || k.starts_with("x-amz-meta-") => {
                    r.headers.push((k.to_owned(), v.to_owned()));
                }
                _ => {}
            }
        }
        r
    }

    /// The `x-amz-meta-*` entries.
    pub fn user_meta(&self) -> impl Iterator<Item = &(String, String)> {
        self.headers
            .iter()
            .filter(|(k, _)| k.starts_with("x-amz-meta-"))
    }
}

/// The stored headers and user metadata of a request's headers
/// (lowercase names), checked against S3's limit.
pub fn from_request(headers: &[(String, String)]) -> Result<Vec<(String, String)>, S3Error> {
    let mut out = Vec::new();
    let mut user = 0;
    for (k, v) in headers {
        let k = k.to_ascii_lowercase();
        if k.starts_with("x-amz-meta-") {
            user += k.len() - "x-amz-meta-".len() + v.len();
        } else if !STORED_HEADERS.contains(&k.as_str()) {
            continue;
        }
        if !clean(v) {
            return Err(S3Error::invalid_argument(format!(
                "header {k} has a line break"
            )));
        }
        // `aws-chunked` describes the request's body, not the object.
        let v = if k == "content-encoding" {
            let rest: Vec<&str> = v
                .split(',')
                .map(str::trim)
                .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("aws-chunked"))
                .collect();
            if rest.is_empty() {
                continue;
            }
            rest.join(", ")
        } else {
            v.clone()
        };
        out.push((k, v));
    }
    if user > MAX_USER_META {
        return Err(S3Error::metadata_too_large());
    }
    Ok(out)
}

/// ETag of a file whose content changed through POSIX since its record
/// was written (or that has none): its modification time and inode.
pub fn fallback_etag(mtime_ns: i64, ino: u64) -> String {
    format!("{mtime_ns:x}-{ino:x}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip() {
        let r = Record {
            etag: "9e107d9d372bb6826bd81d3542a419d6".into(),
            size: 43,
            mtime_ns: 1_700_000_000_123_456_789,
            headers: vec![
                ("content-type".into(), "text/plain".into()),
                ("x-amz-meta-color".into(), "blue: green".into()),
            ],
            checksum: Some(Checksum {
                algo: Algo::Crc32,
                value: "4fNlkQ==".into(),
                full: true,
            }),
            dir: false,
            parts: vec![5 << 20, 5 << 20, 5 << 20, 17, 5 << 20, 3],
            version: "0123456789abcdef01234567".into(),
            delete_marker: false,
            noncurrent_ns: 17,
            tags: vec![("a b".into(), "c=d".into())],
        };
        assert_eq!(encode_parts(&r.parts), "5242880*3,17,5242880,3");
        assert_eq!(Record::parse(r.encode().as_bytes()), r);
        assert_eq!(Record::parse(b"garbage\netag: x\n").etag, "x");
        let h = vec![
            ("Content-Type".to_string(), "a/b".to_string()),
            ("X-Amz-Meta-K".to_string(), "v".to_string()),
            ("Authorization".to_string(), "secret".to_string()),
        ];
        assert_eq!(
            from_request(&h).unwrap(),
            vec![
                ("content-type".to_string(), "a/b".to_string()),
                ("x-amz-meta-k".to_string(), "v".to_string())
            ]
        );
        let ce =
            |v: &str| from_request(&[("Content-Encoding".to_string(), v.to_string())]).unwrap();
        assert_eq!(ce("aws-chunked"), vec![]);
        assert_eq!(
            ce("aws-chunked, gzip"),
            vec![("content-encoding".to_string(), "gzip".to_string())]
        );
        let big = vec![("x-amz-meta-a".to_string(), "x".repeat(2048))];
        assert_eq!(from_request(&big).unwrap_err().code, "MetadataTooLarge");
    }
}
