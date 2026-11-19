//! Conditional requests (`If-Match`, `If-None-Match`,
//! `If-Modified-Since`, `If-Unmodified-Since`) and byte ranges.

use crate::S3Error;

#[derive(Debug, Default, Clone, Copy)]
pub struct Conditions<'a> {
    pub if_match: Option<&'a str>,
    pub if_none_match: Option<&'a str>,
    pub if_modified_since: Option<&'a str>,
    pub if_unmodified_since: Option<&'a str>,
}

/// Whether ETag list `list` (`"a", "b"` or `*`) names `etag`.
fn matches(list: &str, etag: &str) -> bool {
    list.split(',').any(|t| {
        let t = t.trim();
        let t = t.strip_prefix("W/").unwrap_or(t);
        t == "*" || t.trim_matches('"') == etag
    })
}

/// Evaluate the conditions against an object (RFC 7232 order, as S3):
/// `If-Match` before `If-Unmodified-Since`, `If-None-Match` before
/// `If-Modified-Since`. A failed match is `412`; a read whose object did
/// not change is `304` (`read`: GET or HEAD).
pub fn check(c: &Conditions<'_>, etag: &str, mtime: i64, read: bool) -> Result<(), S3Error> {
    if let Some(m) = c.if_match {
        if !matches(m, etag) {
            return Err(S3Error::precondition_failed());
        }
    } else if let Some(t) = c.if_unmodified_since.and_then(crate::time::parse_http_date)
        && mtime > t
    {
        return Err(S3Error::precondition_failed());
    }
    if let Some(m) = c.if_none_match {
        if matches(m, etag) {
            return Err(if read {
                S3Error::not_modified()
            } else {
                S3Error::precondition_failed()
            });
        }
    } else if read
        && let Some(t) = c.if_modified_since.and_then(crate::time::parse_http_date)
        && mtime <= t
    {
        return Err(S3Error::not_modified());
    }
    Ok(())
}

/// The byte range a `Range` header asks of an object of `size` bytes:
/// `Ok(None)` for the whole object (no header, one S3 ignores, or several
/// ranges), `Ok(Some((first, last)))` inclusive, `Err` if unsatisfiable.
pub fn range(h: Option<&str>, size: u64) -> Result<Option<(u64, u64)>, S3Error> {
    let Some(spec) = h.and_then(|h| h.trim().strip_prefix("bytes=")) else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((a, b)) = spec.split_once('-') else {
        return Ok(None);
    };
    let (a, b) = (a.trim(), b.trim());
    let num = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            None
        } else {
            s.parse().ok()
        }
    };
    let r = if a.is_empty() {
        let Some(n) = num(b) else { return Ok(None) };
        if n == 0 || size == 0 {
            return Err(S3Error::invalid_range());
        }
        (size.saturating_sub(n), size - 1)
    } else {
        let Some(first) = num(a) else { return Ok(None) };
        let last = if b.is_empty() {
            u64::MAX
        } else {
            match num(b) {
                Some(l) if l >= first => l,
                _ => return Ok(None),
            }
        };
        if first >= size {
            return Err(S3Error::invalid_range());
        }
        (first, last.min(size - 1))
    };
    Ok(Some(r))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(range(None, 10).unwrap(), None);
        assert_eq!(range(Some("bytes=0-4"), 10).unwrap(), Some((0, 4)));
        assert_eq!(range(Some("bytes=5-"), 10).unwrap(), Some((5, 9)));
        assert_eq!(range(Some("bytes=-3"), 10).unwrap(), Some((7, 9)));
        assert_eq!(range(Some("bytes=-30"), 10).unwrap(), Some((0, 9)));
        assert_eq!(range(Some("bytes=8-100"), 10).unwrap(), Some((8, 9)));
        assert_eq!(range(Some("bytes=0-1,4-5"), 10).unwrap(), None);
        assert_eq!(range(Some("bytes=5-2"), 10).unwrap(), None);
        assert!(range(Some("bytes=10-"), 10).is_err());
        assert!(range(Some("bytes=-0"), 10).is_err());
        assert!(range(Some("bytes=0-"), 0).is_err());
    }

    #[test]
    fn conditions() {
        let t = crate::time::http_date(1000);
        let later = crate::time::http_date(2000);
        let ok = |c: Conditions<'_>| check(&c, "abc", 1000, true);
        assert!(ok(Conditions::default()).is_ok());
        assert!(
            ok(Conditions {
                if_match: Some("\"abc\""),
                ..Default::default()
            })
            .is_ok()
        );
        assert_eq!(
            ok(Conditions {
                if_match: Some("\"x\""),
                ..Default::default()
            })
            .unwrap_err()
            .status,
            412
        );
        assert_eq!(
            ok(Conditions {
                if_none_match: Some("\"abc\""),
                ..Default::default()
            })
            .unwrap_err()
            .status,
            304
        );
        assert_eq!(
            ok(Conditions {
                if_modified_since: Some(&t),
                ..Default::default()
            })
            .unwrap_err()
            .status,
            304
        );
        // If-Match true wins over If-Unmodified-Since false.
        assert!(
            ok(Conditions {
                if_match: Some("*"),
                if_unmodified_since: Some(&crate::time::http_date(10)),
                ..Default::default()
            })
            .is_ok()
        );
        // If-None-Match false and If-Modified-Since true: 304.
        assert_eq!(
            ok(Conditions {
                if_none_match: Some("\"abc\""),
                if_modified_since: Some(&later),
                ..Default::default()
            })
            .unwrap_err()
            .status,
            304
        );
        assert_eq!(
            check(
                &Conditions {
                    if_none_match: Some("*"),
                    ..Default::default()
                },
                "abc",
                1,
                false
            )
            .unwrap_err()
            .status,
            412
        );
    }
}
