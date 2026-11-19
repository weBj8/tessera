//! Standard base64 (RFC 4648, padded), for `Content-MD5` and checksums.

const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(b: &[u8]) -> String {
    let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, x)| n | u32::from(*x) << (16 - 8 * i));
        for i in 0..4 {
            if i <= c.len() {
                o.push(
                    A.get(((n >> (18 - 6 * i)) & 63) as usize)
                        .map_or('A', |c| *c as char),
                );
            } else {
                o.push('=');
            }
        }
    }
    o
}

fn val(c: u8) -> Option<u32> {
    A.iter().position(|x| *x == c).map(|p| p as u32)
}

pub fn decode(s: &str) -> Option<Vec<u8>> {
    let b = s.trim().as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let mut o = Vec::with_capacity(b.len() / 4 * 3);
    let quads = b.len() / 4;
    for (q, c) in b.chunks(4).enumerate() {
        let pad = c.iter().rev().take_while(|x| **x == b'=').count();
        if pad > 2 || (pad > 0 && q + 1 != quads) {
            return None;
        }
        let mut n = 0u32;
        for (i, x) in c.iter().enumerate() {
            let v = if i >= 4 - pad { 0 } else { val(*x)? };
            n |= v << (18 - 6 * i);
        }
        for i in 0..3 - pad {
            o.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(o)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        for (p, e) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(p.as_bytes()), e);
            assert_eq!(decode(e).unwrap(), p.as_bytes());
        }
        assert!(decode("Zm9").is_none());
        assert!(decode("Z===").is_none());
        assert!(decode("Zg==Zg==").is_none());
        assert!(decode("Z!9v").is_none());
    }
}
