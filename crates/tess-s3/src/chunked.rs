//! `aws-chunked` request bodies: chunks of data, each with its size and,
//! when signed, a signature chained on the previous one; then optional
//! trailing headers (checksums), signed or not.
//!
//! ```text
//! 10000;chunk-signature=ad80…\r\n<65536 bytes>\r\n
//! 0;chunk-signature=b6c6…\r\n
//! x-amz-checksum-crc32:AAAAAA==\r\n
//! x-amz-trailer-signature:…\r\n
//! \r\n
//! ```
//!
//! The decoder is fed the body as it arrives and hands out the data at
//! once; a bad signature is found at the end of its chunk, before the
//! object is published.

use crate::S3Error;
use crate::sigv4::{self, Scope};

/// The signing context of a signed body.
#[derive(Clone)]
pub struct Signing {
    pub key: [u8; 32],
    pub amz_date: String,
    pub scope: Scope,
    /// The request's signature (the seed).
    pub seed: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Reading a chunk header line.
    Header,
    /// So many data bytes of the chunk left.
    Data(u64),
    /// The CRLF after a chunk's data.
    DataEnd,
    /// Trailing header lines, up to an empty line.
    Trailer,
    Done,
}

/// Longest chunk header or trailer line.
const MAX_LINE: usize = 4096;
/// Largest chunk accepted.
const MAX_CHUNK: u64 = 16 << 20;
/// Most trailer bytes accepted.
const MAX_TRAILER: usize = 16 << 10;

pub struct Decoder {
    signing: Option<Signing>,
    prev: [u8; 32],
    state: State,
    line: Vec<u8>,
    chunk_sig: Option<[u8; 32]>,
    chunk_hash: Option<sha2::Sha256>,
    /// Trailer headers as signed: `name:value\n` each.
    trailer_text: Vec<u8>,
    pub trailers: Vec<(String, String)>,
    pub decoded: u64,
}

fn bad(msg: &str) -> S3Error {
    S3Error::incomplete_body().with_message(format!("malformed aws-chunked body: {msg}"))
}

impl Decoder {
    pub fn new(signing: Option<Signing>) -> Self {
        let prev = signing.as_ref().map_or([0; 32], |s| s.seed);
        Self {
            signing,
            prev,
            state: State::Header,
            line: Vec::new(),
            chunk_sig: None,
            chunk_hash: None,
            trailer_text: Vec::new(),
            trailers: Vec::new(),
            decoded: 0,
        }
    }

    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Take one line (without its CRLF) from `input` into `self.line`;
    /// `Some(consumed)` once the line is complete.
    fn take_line(&mut self, input: &[u8]) -> Result<(usize, bool), S3Error> {
        match input.iter().position(|b| *b == b'\n') {
            Some(i) => {
                self.line
                    .extend_from_slice(input.get(..i).unwrap_or_default());
                if self.line.last() != Some(&b'\r') {
                    return Err(bad("line without CR"));
                }
                self.line.pop();
                Ok((i + 1, true))
            }
            None => {
                self.line.extend_from_slice(input);
                if self.line.len() > MAX_LINE {
                    return Err(bad("line too long"));
                }
                Ok((input.len(), false))
            }
        }
    }

    fn chunk_header(&mut self) -> Result<(), S3Error> {
        let line = String::from_utf8(std::mem::take(&mut self.line))
            .map_err(|_| bad("header not UTF-8"))?;
        let (size, ext) = line.split_once(';').unwrap_or((&line, ""));
        let size = u64::from_str_radix(size.trim(), 16).map_err(|_| bad("chunk size"))?;
        if size > MAX_CHUNK {
            return Err(bad("chunk too large"));
        }
        self.chunk_sig = match ext.trim().strip_prefix("chunk-signature=") {
            Some(s) => Some(crate::unhex::<32>(s.trim()).ok_or_else(|| bad("chunk signature"))?),
            None if ext.trim().is_empty() => None,
            None => return Err(bad("chunk extension")),
        };
        if self.signing.is_some() != self.chunk_sig.is_some() {
            return Err(S3Error::signature_mismatch()
                .with_message("chunk signature missing or not expected"));
        }
        if self.signing.is_some() {
            use sha2::Digest;
            self.chunk_hash = Some(sha2::Sha256::new());
        }
        if size == 0 {
            self.end_chunk()?;
            self.state = State::Trailer;
        } else {
            self.state = State::Data(size);
        }
        Ok(())
    }

    fn end_chunk(&mut self) -> Result<(), S3Error> {
        if let (Some(s), Some(h), Some(sig)) = (
            self.signing.as_ref(),
            self.chunk_hash.take(),
            self.chunk_sig.take(),
        ) {
            use sha2::Digest;
            let hash: [u8; 32] = h.finalize().into();
            let want = sigv4::chunk_signature(&s.key, &s.amz_date, &s.scope, &self.prev, &hash);
            if !crate::ct_eq(&want, &sig) {
                return Err(S3Error::signature_mismatch()
                    .with_message("a chunk's signature does not match"));
            }
            self.prev = want;
        }
        Ok(())
    }

    fn trailer_line(&mut self) -> Result<bool, S3Error> {
        let line = String::from_utf8(std::mem::take(&mut self.line))
            .map_err(|_| bad("trailer not UTF-8"))?;
        if line.is_empty() {
            return Ok(true);
        }
        let (name, value) = line.split_once(':').ok_or_else(|| bad("trailer line"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if name == "x-amz-trailer-signature" {
            let Some(s) = self.signing.as_ref() else {
                return Err(bad("trailer signature in an unsigned body"));
            };
            let sig = crate::unhex::<32>(&value).ok_or_else(|| bad("trailer signature"))?;
            let want = sigv4::trailer_signature(
                &s.key,
                &s.amz_date,
                &s.scope,
                &self.prev,
                &self.trailer_text,
            );
            if !crate::ct_eq(&want, &sig) {
                return Err(S3Error::signature_mismatch()
                    .with_message("the trailer's signature does not match"));
            }
        } else {
            self.trailer_text.extend_from_slice(name.as_bytes());
            self.trailer_text.push(b':');
            self.trailer_text.extend_from_slice(value.as_bytes());
            self.trailer_text.push(b'\n');
            if self.trailer_text.len() > MAX_TRAILER {
                return Err(bad("trailers too long"));
            }
            self.trailers.push((name, value));
        }
        Ok(false)
    }

    /// Decode `input`, appending the data to `out`.
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), S3Error> {
        while !input.is_empty() {
            match self.state {
                State::Header => {
                    let (n, full) = self.take_line(input)?;
                    input = input.get(n..).unwrap_or_default();
                    if full {
                        self.chunk_header()?;
                    }
                }
                State::Data(left) => {
                    let n = usize::try_from(left).unwrap_or(usize::MAX).min(input.len());
                    let (d, rest) = input.split_at(n);
                    out.extend_from_slice(d);
                    if let Some(h) = self.chunk_hash.as_mut() {
                        use sha2::Digest;
                        h.update(d);
                    }
                    self.decoded += n as u64;
                    input = rest;
                    let left = left - n as u64;
                    self.state = if left == 0 {
                        State::DataEnd
                    } else {
                        State::Data(left)
                    };
                }
                State::DataEnd => {
                    let (n, full) = self.take_line(input)?;
                    input = input.get(n..).unwrap_or_default();
                    if full {
                        if !self.line.is_empty() {
                            return Err(bad("data longer than its chunk size"));
                        }
                        self.end_chunk()?;
                        self.state = State::Header;
                    }
                }
                State::Trailer => {
                    let (n, full) = self.take_line(input)?;
                    input = input.get(n..).unwrap_or_default();
                    if full && self.trailer_line()? {
                        self.state = State::Done;
                    }
                }
                State::Done => return Err(bad("data after the last chunk")),
            }
        }
        Ok(())
    }

    /// The body ended: was it complete?
    pub fn finish(&self) -> Result<(), S3Error> {
        if self.state == State::Done {
            Ok(())
        } else {
            Err(bad("body ended inside a chunk"))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn run(d: &mut Decoder, body: &[u8], step: usize) -> Result<Vec<u8>, S3Error> {
        let mut out = Vec::new();
        for c in body.chunks(step) {
            d.feed(c, &mut out)?;
        }
        d.finish()?;
        Ok(out)
    }

    #[test]
    fn unsigned_with_trailer() {
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:DUoRhQ==\r\n\r\n";
        for step in [1, 3, 7, 1000] {
            let mut d = Decoder::new(None);
            assert_eq!(run(&mut d, body, step).unwrap(), b"hello world");
            assert_eq!(
                d.trailers,
                vec![("x-amz-checksum-crc32".into(), "DUoRhQ==".into())]
            );
        }
        let mut d = Decoder::new(None);
        assert!(run(&mut d, b"5\r\nhel", 100).is_err());
        let mut d = Decoder::new(None);
        assert!(run(&mut d, b"2\r\nhello\r\n0\r\n\r\n", 100).is_err());
    }

    /// AWS's streaming example: 64 KiB of 'a' then 1 KiB, signed.
    #[test]
    fn signed_aws_example() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let scope =
            Scope::parse("AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request").unwrap();
        let signing = Signing {
            key: scope.signing_key(secret),
            amz_date: "20130524T000000Z".into(),
            scope,
            seed: crate::unhex("4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9")
                .unwrap(),
        };
        let mut body = Vec::new();
        body.extend_from_slice(b"10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n");
        body.extend_from_slice(&[b'a'; 65536]);
        body.extend_from_slice(b"\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n");
        body.extend_from_slice(&[b'a'; 1024]);
        body.extend_from_slice(b"\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n");
        let mut d = Decoder::new(Some(signing.clone()));
        assert_eq!(run(&mut d, &body, 4093).unwrap().len(), 66560);
        // A changed byte breaks its chunk's signature.
        let mut bad = body.clone();
        if let Some(b) = bad.get_mut(200) {
            *b = b'b';
        }
        let mut d = Decoder::new(Some(signing));
        assert_eq!(
            run(&mut d, &bad, 4096).unwrap_err().code,
            "SignatureDoesNotMatch"
        );
    }
}
