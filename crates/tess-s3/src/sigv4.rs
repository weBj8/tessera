//! AWS Signature Version 4 for S3: the `Authorization` header and
//! presigned URLs, and the signatures of `aws-chunked` chunks and
//! trailers.
//!
//! The server recomputes the signature from the request it received and
//! the secret of the access key the request names. Requests are given as
//! decoded parts: method, the path as sent (still percent-encoded), the
//! raw query string, and the headers.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::S3Error;
use crate::uri;

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// Payload hash of a request whose body is not signed.
pub const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
pub const STREAMING: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
pub const STREAMING_TRAILER: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
pub const STREAMING_UNSIGNED_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
/// Largest clock difference accepted (S3: 15 minutes).
pub const MAX_SKEW: i64 = 15 * 60;
/// Longest a presigned URL may be valid (S3: 7 days).
pub const MAX_EXPIRES: i64 = 7 * 24 * 3600;

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

pub fn sha256_hex(b: &[u8]) -> String {
    crate::hex(&sha256(b))
}

/// Hex SHA-256 of the empty string.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts keys of any length.
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| <Hmac<Sha256> as KeyInit>::new(&Default::default()));
    m.update(data);
    m.finalize().into_bytes().into()
}

/// The credential scope of a signature: `date/region/service/aws4_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub access_key: String,
    /// `YYYYMMDD`
    pub date: String,
    pub region: String,
    pub service: String,
}

impl Scope {
    /// Parse `AKID/20130524/us-east-1/s3/aws4_request`.
    pub fn parse(s: &str) -> Result<Self, S3Error> {
        let bad = || S3Error::auth_malformed(format!("malformed credential {s:?}"));
        // The access key comes first and contains no '/'.
        let mut p = s.split('/');
        let access_key = p.next().ok_or_else(bad)?.to_owned();
        let date = p.next().ok_or_else(bad)?.to_owned();
        let region = p.next().ok_or_else(bad)?.to_owned();
        let service = p.next().ok_or_else(bad)?.to_owned();
        if p.next() != Some("aws4_request") || p.next().is_some() {
            return Err(bad());
        }
        if access_key.is_empty() || date.len() != 8 || !date.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        if service != "s3" {
            return Err(S3Error::auth_malformed(format!(
                "credential should be scoped to service s3, not {service:?}"
            )));
        }
        Ok(Self {
            access_key,
            date,
            region,
            service,
        })
    }

    /// `date/region/service/aws4_request`
    pub fn string(&self) -> String {
        format!(
            "{}/{}/{}/aws4_request",
            self.date, self.region, self.service
        )
    }

    /// The signing key of this scope for `secret`.
    pub fn signing_key(&self, secret: &str) -> [u8; 32] {
        let k = hmac(format!("AWS4{secret}").as_bytes(), self.date.as_bytes());
        let k = hmac(&k, self.region.as_bytes());
        let k = hmac(&k, self.service.as_bytes());
        hmac(&k, b"aws4_request")
    }
}

/// What a request says about its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub scope: Scope,
    /// Lowercase names, sorted, as signed.
    pub signed_headers: Vec<String>,
    pub signature: [u8; 32],
    /// `x-amz-date` (or `X-Amz-Date`), seconds since the epoch, and as given.
    pub time: i64,
    pub amz_date: String,
    /// The presigned URL's validity, seconds (query authentication only).
    pub expires: Option<i64>,
}

/// Parse `Authorization: AWS4-HMAC-SHA256 Credential=…, SignedHeaders=…,
/// Signature=…` (with `x-amz-date` or `date` for the time).
pub fn parse_header(authz: &str, amz_date: Option<&str>) -> Result<Auth, S3Error> {
    let rest = authz
        .strip_prefix(ALGORITHM)
        .ok_or_else(|| S3Error::auth_malformed("unsupported authorization type"))?;
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            cred = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            sig = Some(v);
        } else if !part.is_empty() {
            return Err(S3Error::auth_malformed(format!("unknown field {part:?}")));
        }
    }
    let (Some(cred), Some(signed), Some(sig)) = (cred, signed, sig) else {
        return Err(S3Error::auth_malformed(
            "Credential, SignedHeaders and Signature are needed",
        ));
    };
    let amz_date =
        amz_date.ok_or_else(|| S3Error::access_denied().with_message("x-amz-date is missing"))?;
    finish(cred, signed, sig, amz_date, None)
}

/// Parse the `X-Amz-*` query parameters of a presigned URL.
pub fn parse_query(q: &[(String, String)]) -> Result<Auth, S3Error> {
    let get = |n: &str| q.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    if get("X-Amz-Algorithm") != Some(ALGORITHM) {
        return Err(S3Error::auth_malformed(
            "X-Amz-Algorithm must be AWS4-HMAC-SHA256",
        ));
    }
    let need = |n: &str| {
        get(n).ok_or_else(|| S3Error::auth_malformed(format!("query parameter {n} is missing")))
    };
    let expires: i64 = need("X-Amz-Expires")?
        .parse()
        .map_err(|_| S3Error::auth_malformed("X-Amz-Expires is not a number"))?;
    // 0 is a URL valid no longer than its own second; outside 0 to 7 days
    // the URL is refused as an expired one is.
    if !(0..=MAX_EXPIRES).contains(&expires) {
        return Err(S3Error::access_denied()
            .with_message("X-Amz-Expires must be between 0 and 604800 seconds"));
    }
    finish(
        need("X-Amz-Credential")?,
        need("X-Amz-SignedHeaders")?,
        need("X-Amz-Signature")?,
        need("X-Amz-Date")?,
        Some(expires),
    )
}

fn finish(
    cred: &str,
    signed: &str,
    sig: &str,
    amz_date: &str,
    expires: Option<i64>,
) -> Result<Auth, S3Error> {
    let scope = Scope::parse(cred)?;
    let signed_headers: Vec<String> = signed.split(';').map(str::to_ascii_lowercase).collect();
    if signed_headers.iter().any(String::is_empty) || !signed_headers.contains(&"host".into()) {
        return Err(S3Error::auth_malformed("SignedHeaders must include host"));
    }
    let signature = crate::unhex::<32>(sig)
        .ok_or_else(|| S3Error::auth_malformed("Signature must be 64 hex digits"))?;
    let time = crate::time::parse_amz_date(amz_date)
        .ok_or_else(|| S3Error::access_denied().with_message("malformed x-amz-date"))?;
    if !amz_date.starts_with(&scope.date) {
        return Err(S3Error::signature_mismatch()
            .with_message("the credential's date is not the request's date"));
    }
    Ok(Auth {
        scope,
        signed_headers,
        signature,
        time,
        amz_date: amz_date.to_owned(),
        expires,
    })
}

/// A header value as SigV4 canonicalizes it: trimmed, inner runs of
/// spaces collapsed to one.
fn canonical_value(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    let mut space = false;
    for c in v.trim().chars() {
        if c == ' ' || c == '\t' {
            space = true;
        } else {
            if space && !o.is_empty() {
                o.push(' ');
            }
            space = false;
            o.push(c);
        }
    }
    o
}

/// The canonical request. `path` is the request path as received
/// (percent-encoded), `query` the raw query string, `headers` every
/// header (name, value; several values of a name are joined with `,`),
/// `payload` the payload hash as the client gave it.
pub fn canonical_request(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    signed: &[String],
    payload: &str,
    presigned: bool,
) -> Result<String, S3Error> {
    let decoded =
        uri::decode(path, false).ok_or_else(|| S3Error::invalid_argument("malformed path"))?;
    let canonical_uri = uri::encode(&decoded, false);
    let mut q: Vec<(String, String)> = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let k = uri::decode(k, true).ok_or_else(|| S3Error::invalid_argument("malformed query"))?;
        let v = uri::decode(v, true).ok_or_else(|| S3Error::invalid_argument("malformed query"))?;
        if presigned && k == "X-Amz-Signature" {
            continue;
        }
        q.push((uri::encode(&k, true), uri::encode(&v, true)));
    }
    q.sort();
    let canonical_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut ch = String::new();
    for name in signed {
        let vals: Vec<String> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| canonical_value(v))
            .collect();
        if vals.is_empty() {
            return Err(S3Error::access_denied()
                .with_message(format!("signed header {name} is not in the request")));
        }
        ch.push_str(name);
        ch.push(':');
        ch.push_str(&vals.join(","));
        ch.push('\n');
    }
    Ok(format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{ch}\n{}\n{payload}",
        signed.join(";")
    ))
}

/// The string to sign of a canonical request.
pub fn string_to_sign(amz_date: &str, scope: &Scope, canonical: &str) -> String {
    format!(
        "{ALGORITHM}\n{amz_date}\n{}\n{}",
        scope.string(),
        sha256_hex(canonical.as_bytes())
    )
}

pub fn sign(key: &[u8; 32], sts: &str) -> [u8; 32] {
    hmac(key, sts.as_bytes())
}

/// The signature of a chunk of an `aws-chunked` body, chained on the
/// previous one (the request's for the first chunk).
pub fn chunk_signature(
    key: &[u8; 32],
    amz_date: &str,
    scope: &Scope,
    prev: &[u8; 32],
    chunk_sha256: &[u8; 32],
) -> [u8; 32] {
    let sts = format!(
        "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{}\n{}\n{EMPTY_SHA256}\n{}",
        scope.string(),
        crate::hex(prev),
        crate::hex(chunk_sha256)
    );
    sign(key, &sts)
}

/// The signature of the trailing headers of an `aws-chunked` body.
pub fn trailer_signature(
    key: &[u8; 32],
    amz_date: &str,
    scope: &Scope,
    prev: &[u8; 32],
    trailer: &[u8],
) -> [u8; 32] {
    let sts = format!(
        "AWS4-HMAC-SHA256-TRAILER\n{amz_date}\n{}\n{}\n{}",
        scope.string(),
        crate::hex(prev),
        sha256_hex(trailer)
    );
    sign(key, &sts)
}

/// Check a request's signature: `Ok(signing key)` if it matches, so the
/// chunks of a streamed body can be checked with it.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    auth: &Auth,
    secret: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload: &str,
    now: i64,
) -> Result<[u8; 32], S3Error> {
    match auth.expires {
        None => {
            if (now - auth.time).abs() > MAX_SKEW {
                return Err(S3Error::time_skewed());
            }
        }
        Some(e) => {
            if now > auth.time + e {
                return Err(S3Error::access_denied().with_message("Request has expired"));
            }
            if auth.time - now > MAX_SKEW {
                return Err(S3Error::access_denied().with_message("Request is not valid yet"));
            }
        }
    }
    let canonical = canonical_request(
        method,
        path,
        query,
        headers,
        &auth.signed_headers,
        payload,
        auth.expires.is_some(),
    )?;
    let key = auth.scope.signing_key(secret);
    let got = sign(
        &key,
        &string_to_sign(&auth.amz_date, &auth.scope, &canonical),
    );
    if crate::ct_eq(&got, &auth.signature) {
        Ok(key)
    } else {
        Err(S3Error::signature_mismatch())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    fn h(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect()
    }

    /// AWS's "GET Object" example (Signature Calculations for the
    /// Authorization Header, S3 API reference).
    #[test]
    fn aws_get_object_example() {
        let headers = h(&[
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("Range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        let authz = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
        let a = parse_header(authz, Some("20130524T000000Z")).unwrap();
        assert_eq!(a.scope.access_key, "AKIAIOSFODNN7EXAMPLE");
        verify(
            &a,
            SECRET,
            "GET",
            "/test.txt",
            "",
            &headers,
            EMPTY_SHA256,
            a.time + 60,
        )
        .unwrap();
        assert_eq!(
            verify(
                &a,
                "wrong",
                "GET",
                "/test.txt",
                "",
                &headers,
                EMPTY_SHA256,
                a.time
            ),
            Err(S3Error::signature_mismatch())
        );
        assert_eq!(
            verify(
                &a,
                SECRET,
                "GET",
                "/test.txt",
                "",
                &headers,
                EMPTY_SHA256,
                a.time + 3600
            ),
            Err(S3Error::time_skewed())
        );
    }

    /// AWS's "PUT Object" example.
    #[test]
    fn aws_put_object_example() {
        let payload = sha256_hex(b"Welcome to Amazon S3.");
        let headers = h(&[
            ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", &payload),
        ]);
        let authz = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd";
        let a = parse_header(authz, Some("20130524T000000Z")).unwrap();
        verify(
            &a,
            SECRET,
            "PUT",
            "/test%24file.text",
            "",
            &headers,
            &payload,
            a.time,
        )
        .unwrap();
    }

    /// AWS's "GET Bucket Lifecycle" and "Get Bucket (List Objects)"
    /// examples: query strings in the canonical request.
    #[test]
    fn aws_query_examples() {
        let headers = h(&[
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-content-sha256", EMPTY_SHA256),
        ]);
        let authz = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543";
        let a = parse_header(authz, Some("20130524T000000Z")).unwrap();
        verify(
            &a,
            SECRET,
            "GET",
            "/",
            "lifecycle",
            &headers,
            EMPTY_SHA256,
            a.time,
        )
        .unwrap();
        let authz = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7";
        let a = parse_header(authz, Some("20130524T000000Z")).unwrap();
        verify(
            &a,
            SECRET,
            "GET",
            "/",
            "max-keys=2&prefix=J",
            &headers,
            EMPTY_SHA256,
            a.time,
        )
        .unwrap();
    }

    /// AWS's presigned URL example (Authenticating Requests: Using Query
    /// Parameters).
    #[test]
    fn aws_presigned_example() {
        let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        let q = uri::parse_query(query).unwrap();
        let a = parse_query(&q).unwrap();
        let headers = h(&[("Host", "examplebucket.s3.amazonaws.com")]);
        verify(
            &a,
            SECRET,
            "GET",
            "/test.txt",
            query,
            &headers,
            UNSIGNED,
            a.time + 100,
        )
        .unwrap();
        assert!(
            verify(
                &a,
                SECRET,
                "GET",
                "/test.txt",
                query,
                &headers,
                UNSIGNED,
                a.time + 86_401
            )
            .is_err()
        );
    }

    /// AWS's streaming example (Signature Calculations for the
    /// Authorization Header: Transferring Payload in Multiple Chunks): the
    /// seed signature and the first chunk's.
    #[test]
    fn aws_chunked_example() {
        let headers = h(&[
            ("Host", "s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", STREAMING),
            ("Content-Encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "66560"),
            ("Content-Length", "66824"),
        ]);
        let authz = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9";
        let a = parse_header(authz, Some("20130524T000000Z")).unwrap();
        let key = verify(
            &a,
            SECRET,
            "PUT",
            "/examplebucket/chunkObject.txt",
            "",
            &headers,
            STREAMING,
            a.time,
        )
        .unwrap();
        let chunk = vec![b'a'; 65536];
        let s1 = chunk_signature(&key, &a.amz_date, &a.scope, &a.signature, &sha256(&chunk));
        assert_eq!(
            crate::hex(&s1),
            "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"
        );
        let s2 = chunk_signature(&key, &a.amz_date, &a.scope, &s1, &sha256(&[b'a'; 1024]));
        assert_eq!(
            crate::hex(&s2),
            "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"
        );
        let s3 = chunk_signature(&key, &a.amz_date, &a.scope, &s2, &sha256(b""));
        assert_eq!(
            crate::hex(&s3),
            "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"
        );
    }

    #[test]
    fn malformed_credentials() {
        assert!(Scope::parse("AK/20130524/us-east-1/s3").is_err());
        assert!(Scope::parse("AK/2013052/us-east-1/s3/aws4_request").is_err());
        assert!(Scope::parse("AK/20130524/us-east-1/ec2/aws4_request").is_err());
        assert!(parse_header("AWS4-HMAC-SHA256 Credential=AK/20130524/r/s3/aws4_request,SignedHeaders=x-amz-date,Signature=00", Some("20130524T000000Z")).is_err());
        assert_eq!(canonical_value("  a   b \t c "), "a b c");
    }
}
