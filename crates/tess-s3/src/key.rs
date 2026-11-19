//! Object keys and the paths they name under a bucket's directory
//! (§18a.3).

use crate::S3Error;

/// Longest key, bytes.
pub const MAX_KEY: usize = 1024;
/// Longest segment between `/`, bytes (a file name).
pub const MAX_SEGMENT: usize = 255;
/// Names beginning so belong to the gateway.
pub const RESERVED: &str = ".tess-s3";

/// Whether `name` (one path segment) is the gateway's own.
pub fn reserved(name: &str) -> bool {
    name.starts_with(RESERVED)
}

/// A checked key: its segments, and whether it names a directory object
/// (ends in `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key<'a> {
    pub segments: Vec<&'a str>,
    pub dir: bool,
}

impl Key<'_> {
    /// The directories above the object (all segments of a directory
    /// object).
    pub fn parents(&self) -> &[&str] {
        if self.dir {
            &self.segments
        } else {
            self.segments.split_last().map_or(&[][..], |(_, rest)| rest)
        }
    }

    /// The file name of an object (`None` for a directory object).
    pub fn name(&self) -> Option<&str> {
        if self.dir {
            None
        } else {
            self.segments.last().copied()
        }
    }
}

/// Check `key` and split it. Keys that can't be files are refused with
/// S3's codes: too long (`KeyTooLongError`), empty segments, `.`, `..`,
/// NUL or the gateway's names (`InvalidArgument`).
pub fn parse(key: &str) -> Result<Key<'_>, S3Error> {
    if key.is_empty() {
        return Err(S3Error::invalid_argument("the key is empty"));
    }
    if key.len() > MAX_KEY {
        return Err(S3Error::key_too_long());
    }
    let (body, dir) = match key.strip_suffix('/') {
        Some(b) => (b, true),
        None => (key, false),
    };
    let mut segments = Vec::new();
    for s in body.split('/') {
        if s.is_empty() || s == "." || s == ".." || s.contains('\0') || reserved(s) {
            return Err(S3Error::invalid_argument(format!(
                "key {key:?}: a key's segments between '/' can't be empty, '.', '..' or begin with {RESERVED}"
            )));
        }
        if s.len() > MAX_SEGMENT {
            return Err(S3Error::key_too_long()
                .with_message("a key's segments between '/' are at most 255 bytes"));
        }
        segments.push(s);
    }
    Ok(Key { segments, dir })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn keys() {
        let k = parse("a/b/c.txt").unwrap();
        assert_eq!(k.segments, ["a", "b", "c.txt"]);
        assert_eq!(k.parents(), ["a", "b"]);
        assert_eq!(k.name(), Some("c.txt"));
        let d = parse("photos/2024/").unwrap();
        assert!(d.dir);
        assert_eq!(d.parents(), ["photos", "2024"]);
        assert_eq!(d.name(), None);
        for bad in [
            "",
            "/a",
            "a//b",
            "a/./b",
            "../a",
            "a/..",
            ".tess-s3/x",
            "a/.tess-s3.tmp",
            "/",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse(&"x".repeat(1025)).unwrap_err().code,
            "KeyTooLongError"
        );
        assert_eq!(parse(&"x".repeat(256)).unwrap_err().code, "KeyTooLongError");
        assert!(parse(&format!("{}/{}", "x".repeat(255), "y".repeat(255))).is_ok());
    }
}
