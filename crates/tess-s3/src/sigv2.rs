//! AWS Signature Version 2: `Authorization: AWS AKID:signature` and
//! presigned URLs with `AWSAccessKeyId`, `Signature` and `Expires`, as
//! older clients and boto3's default presigned URLs in `us-east-1` sign.
//!
//! The signature is HMAC-SHA1 of the method, `Content-MD5`,
//! `Content-Type`, the date (or the URL's expiry), the `x-amz-*` headers
//! and the resource: the bucket, the path as sent and the subresources.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::S3Error;
use crate::uri;

/// Query parameters that are part of the signed resource.
const SUBRESOURCES: &[&str] = &[
    "accelerate",
    "acl",
    "analytics",
    "cors",
    "delete",
    "inventory",
    "legal-hold",
    "lifecycle",
    "location",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "partNumber",
    "policy",
    "replication",
    "requestPayment",
    "response-cache-control",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-content-type",
    "response-expires",
    "restore",
    "retention",
    "select",
    "select-type",
    "tagging",
    "torrent",
    "uploadId",
    "uploads",
    "versionId",
    "versioning",
    "versions",
    "website",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub access_key: String,
    pub signature: Vec<u8>,
    /// A presigned URL's expiry (seconds since the epoch).
    pub expires: Option<i64>,
}

/// Parse `Authorization: AWS AKID:base64signature`.
pub fn parse_header(authz: &str) -> Result<Auth, S3Error> {
    let rest = authz
        .strip_prefix("AWS ")
        .ok_or_else(|| S3Error::auth_malformed("unsupported authorization type"))?;
    let (ak, sig) = rest
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| S3Error::auth_malformed("malformed AWS authorization"))?;
    Ok(Auth {
        access_key: ak.to_owned(),
        signature: crate::b64::decode(sig)
            .ok_or_else(|| S3Error::auth_malformed("malformed signature"))?,
        expires: None,
    })
}

/// Parse `AWSAccessKeyId`, `Signature` and `Expires`.
pub fn parse_query(q: &[(String, String)]) -> Result<Auth, S3Error> {
    let get = |n: &str| {
        q.iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| S3Error::auth_malformed(format!("query parameter {n} is missing")))
    };
    let expires = get("Expires")?
        .parse()
        .map_err(|_| S3Error::auth_malformed("Expires is not a number"))?;
    Ok(Auth {
        access_key: get("AWSAccessKeyId")?.to_owned(),
        signature: crate::b64::decode(get("Signature")?)
            .ok_or_else(|| S3Error::auth_malformed("malformed signature"))?,
        expires: Some(expires),
    })
}

/// The resource signed: `/bucket` (virtual-hosted style), the path as
/// sent, then the subresources in name order.
pub fn resource(vhost_bucket: Option<&str>, path: &str, query: &str) -> String {
    let mut r = String::new();
    if let Some(b) = vhost_bucket {
        r.push('/');
        r.push_str(b);
    }
    r.push_str(path);
    let mut sub: Vec<(String, Option<String>)> = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        };
        let Some(k) = uri::decode(k, true) else {
            continue;
        };
        if SUBRESOURCES.contains(&k.as_str()) {
            sub.push((k, v.and_then(|v| uri::decode(v, true))));
        }
    }
    sub.sort();
    for (i, (k, v)) in sub.iter().enumerate() {
        r.push(if i == 0 { '?' } else { '&' });
        r.push_str(k);
        if let Some(v) = v {
            r.push('=');
            r.push_str(v);
        }
    }
    r
}

/// The string to sign; `date` is the `Date` header, empty when
/// `x-amz-date` is sent, or a presigned URL's `Expires`.
pub fn string_to_sign(
    method: &str,
    headers: &[(String, String)],
    date: &str,
    resource: &str,
) -> String {
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map_or("", |(_, v)| v.trim())
    };
    let mut amz: Vec<(String, Vec<&str>)> = Vec::new();
    for (k, v) in headers {
        let k = k.to_ascii_lowercase();
        if !k.starts_with("x-amz-") {
            continue;
        }
        match amz.iter_mut().find(|(n, _)| *n == k) {
            Some((_, vs)) => vs.push(v.trim()),
            None => amz.push((k, vec![v.trim()])),
        }
    }
    amz.sort();
    let mut s = format!(
        "{method}\n{}\n{}\n{date}\n",
        get("content-md5"),
        get("content-type")
    );
    for (k, vs) in amz {
        s.push_str(&format!("{k}:{}\n", vs.join(",")));
    }
    s.push_str(resource);
    s
}

pub fn sign(secret: &str, sts: &str) -> [u8; 20] {
    let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| <Hmac<Sha1> as KeyInit>::new(&Default::default()));
    m.update(sts.as_bytes());
    m.finalize().into_bytes().into()
}

/// Check a request signed with Signature Version 2.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    auth: &Auth,
    secret: &str,
    method: &str,
    vhost_bucket: Option<&str>,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    now: i64,
) -> Result<(), S3Error> {
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    };
    let date = match auth.expires {
        Some(e) => {
            if now > e {
                return Err(S3Error::access_denied().with_message("Request has expired"));
            }
            e.to_string()
        }
        None => {
            let (t, line) = match get("x-amz-date") {
                Some(d) => (d, String::new()),
                None => {
                    let d = get("date").ok_or_else(|| {
                        S3Error::access_denied().with_message("the request has no date")
                    })?;
                    (d, d.trim().to_owned())
                }
            };
            let t = crate::time::parse_http_date(t)
                .or_else(|| crate::time::parse_amz_date(t.trim()))
                .ok_or_else(|| S3Error::access_denied().with_message("malformed date"))?;
            if (now - t).abs() > crate::sigv4::MAX_SKEW {
                return Err(S3Error::time_skewed());
            }
            line
        }
    };
    let sts = string_to_sign(method, headers, &date, &resource(vhost_bucket, path, query));
    if crate::ct_eq(&sign(secret, &sts), &auth.signature) {
        Ok(())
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

    fn sig(method: &str, hs: &[(&str, &str)], date: &str, res: &str) -> String {
        crate::b64::encode(&sign(SECRET, &string_to_sign(method, &h(hs), date, res)))
    }

    /// The examples of AWS's "Signing and Authenticating REST Requests"
    /// (Signature Version 2), bucket `johnsmith`.
    #[test]
    fn aws_examples() {
        let d = "Tue, 27 Mar 2007 19:36:42 +0000";
        let r = resource(Some("johnsmith"), "/photos/puppy.jpg", "");
        assert_eq!(
            sig("GET", &[("Date", d)], d, &r),
            "bWq2s1WEIj+Ydj0vQ697zp+IXMU="
        );
        let d = "Tue, 27 Mar 2007 21:15:45 +0000";
        assert_eq!(
            sig(
                "PUT",
                &[("Content-Type", "image/jpeg"), ("Content-Length", "94328")],
                d,
                &r
            ),
            "MyyxeRY7whkBe+bq8fHCL/2kKUg="
        );
        let d = "Tue, 27 Mar 2007 19:42:41 +0000";
        let r = resource(
            Some("johnsmith"),
            "/",
            "prefix=photos&max-keys=50&marker=puppy",
        );
        assert_eq!(r, "/johnsmith/");
        assert_eq!(sig("GET", &[], d, &r), "htDYFYduRNen8P9ZfE/s9SuKy0U=");
        let d = "Tue, 27 Mar 2007 19:44:46 +0000";
        let r = resource(None, "/johnsmith/", "acl");
        assert_eq!(r, "/johnsmith/?acl");
        assert_eq!(sig("GET", &[], d, &r), "c2WLPFtWHVgbEmeEG93a4cG37dM=");
        // x-amz-date: the date line is empty, the header is signed.
        let r = resource(None, "/johnsmith/photos/puppy.jpg", "");
        assert_eq!(
            sig(
                "DELETE",
                &[("X-Amz-Date", "Tue, 27 Mar 2007 21:20:26 +0000")],
                "",
                &r
            ),
            "R4dJ53KECjStyBO5iTBJZ4XVOaI="
        );
        assert_eq!(
            resource(
                None,
                "/b/k",
                "uploadId=x&partNumber=2&foo=1&response-content-type=a%2Fb"
            ),
            "/b/k?partNumber=2&response-content-type=a/b&uploadId=x"
        );
    }

    #[test]
    fn query_auth() {
        let q = uri::parse_query(
            "AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&Expires=1175139620&Signature=NpgCjnDzrM%2BWFzoENXmpNDUsSn8%3D",
        )
        .unwrap();
        let a = parse_query(&q).unwrap();
        assert_eq!(a.expires, Some(1_175_139_620));
        let hs = h(&[("Host", "johnsmith.s3.amazonaws.com")]);
        verify(
            &a,
            SECRET,
            "GET",
            Some("johnsmith"),
            "/photos/puppy.jpg",
            "AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&Expires=1175139620&Signature=NpgCjnDzrM%2BWFzoENXmpNDUsSn8%3D",
            &hs,
            1_175_139_000,
        )
        .unwrap();
        assert!(
            verify(
                &a,
                SECRET,
                "GET",
                Some("johnsmith"),
                "/photos/puppy.jpg",
                "",
                &hs,
                1_175_139_621,
            )
            .is_err()
        );
    }
}
