//! Percent-encoding as SigV4 defines it, and query strings.

/// SigV4's `UriEncode`: every byte but `A-Z a-z 0-9 - _ . ~` (and `/`
/// unless `slash`) as `%XY`, uppercase.
pub fn encode(s: &str, slash: bool) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!slash && b == b'/')
        {
            o.push(b as char);
        } else {
            o.push('%');
            o.push(crate::nibble(b >> 4, b'A'));
            o.push(crate::nibble(b & 15, b'A'));
        }
    }
    o
}

/// Decode `%XY` (and `+` as a space if `plus`); `None` on a malformed
/// escape or bytes that are not UTF-8.
pub fn decode(s: &str, plus: bool) -> Option<String> {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                let h = (*b.get(i + 1)? as char).to_digit(16)?;
                let l = (*b.get(i + 2)? as char).to_digit(16)?;
                o.push((h * 16 + l) as u8);
                i += 3;
            }
            b'+' if plus => {
                o.push(b' ');
                i += 1;
            }
            _ => {
                o.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(o).ok()
}

/// A query string's `name=value` pairs, decoded, in their order.
pub fn parse_query(q: &str) -> Option<Vec<(String, String)>> {
    let mut v = Vec::new();
    for part in q.split('&').filter(|p| !p.is_empty()) {
        let (k, val) = part.split_once('=').unwrap_or((part, ""));
        v.push((decode(k, true)?, decode(val, true)?));
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(encode("a b/c~d!", false), "a%20b/c~d%21");
        assert_eq!(encode("a b/c", true), "a%20b%2Fc");
        assert_eq!(decode("a%20b%2fc+d", true).unwrap(), "a b/c d");
        assert_eq!(decode("a+b", false).unwrap(), "a+b");
        assert!(decode("%zz", false).is_none());
        assert!(decode("%ff", false).is_none());
        let q = parse_query("list-type=2&prefix=a%2Fb&uploads").unwrap();
        assert_eq!(
            q,
            vec![
                ("list-type".into(), "2".into()),
                ("prefix".into(), "a/b".into()),
                ("uploads".into(), String::new())
            ]
        );
    }
}
