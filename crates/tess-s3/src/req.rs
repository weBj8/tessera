//! Which S3 operation a request is: from its method, host, path and
//! query (§18a.6).

use crate::S3Error;
use crate::uri;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    ListBuckets,
    CreateBucket,
    DeleteBucket,
    HeadBucket,
    GetBucketLocation,
    GetBucketVersioning,
    ListObjects,
    ListObjectsV2,
    ListMultipartUploads,
    ListObjectVersions,
    DeleteObjects,
    PutObject,
    CopyObject,
    GetObject,
    HeadObject,
    DeleteObject,
    CreateMultipartUpload,
    UploadPart,
    UploadPartCopy,
    CompleteMultipartUpload,
    AbortMultipartUpload,
    ListParts,
    PutBucketVersioning,
    PutBucketPolicy,
    GetBucketPolicy,
    DeleteBucketPolicy,
    GetBucketPolicyStatus,
    PutBucketLifecycle,
    GetBucketLifecycle,
    DeleteBucketLifecycle,
    PutObjectTagging,
    GetObjectTagging,
    DeleteObjectTagging,
}

impl Op {
    /// The operation's name, as in metrics and logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::ListBuckets => "ListBuckets",
            Self::CreateBucket => "CreateBucket",
            Self::DeleteBucket => "DeleteBucket",
            Self::HeadBucket => "HeadBucket",
            Self::GetBucketLocation => "GetBucketLocation",
            Self::GetBucketVersioning => "GetBucketVersioning",
            Self::ListObjects => "ListObjects",
            Self::ListObjectsV2 => "ListObjectsV2",
            Self::ListMultipartUploads => "ListMultipartUploads",
            Self::ListObjectVersions => "ListObjectVersions",
            Self::DeleteObjects => "DeleteObjects",
            Self::PutObject => "PutObject",
            Self::CopyObject => "CopyObject",
            Self::GetObject => "GetObject",
            Self::HeadObject => "HeadObject",
            Self::DeleteObject => "DeleteObject",
            Self::CreateMultipartUpload => "CreateMultipartUpload",
            Self::UploadPart => "UploadPart",
            Self::UploadPartCopy => "UploadPartCopy",
            Self::CompleteMultipartUpload => "CompleteMultipartUpload",
            Self::AbortMultipartUpload => "AbortMultipartUpload",
            Self::ListParts => "ListParts",
            Self::PutBucketVersioning => "PutBucketVersioning",
            Self::PutBucketPolicy => "PutBucketPolicy",
            Self::GetBucketPolicy => "GetBucketPolicy",
            Self::DeleteBucketPolicy => "DeleteBucketPolicy",
            Self::GetBucketPolicyStatus => "GetBucketPolicyStatus",
            Self::PutBucketLifecycle => "PutBucketLifecycleConfiguration",
            Self::GetBucketLifecycle => "GetBucketLifecycleConfiguration",
            Self::DeleteBucketLifecycle => "DeleteBucketLifecycle",
            Self::PutObjectTagging => "PutObjectTagging",
            Self::GetObjectTagging => "GetObjectTagging",
            Self::DeleteObjectTagging => "DeleteObjectTagging",
        }
    }
}

/// Query parameters that select a subresource S3 has and the gateway
/// does not (§18a.6).
const UNSUPPORTED: &[&str] = &[
    "accelerate",
    "acl",
    "analytics",
    "attributes",
    "cors",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "legal-hold",
    "logging",
    "metadataConfiguration",
    "metrics",
    "notification",
    "object-lock",
    "ownershipControls",
    "publicAccessBlock",
    "replication",
    "requestPayment",
    "restore",
    "retention",
    "select",
    "torrent",
    "website",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub bucket: Option<String>,
    /// The bucket came from the host name (virtual-hosted style).
    pub vhost: bool,
    pub key: Option<String>,
    pub op: Op,
}

/// Route a request. `host` is the `Host` header without port, `path` the
/// path as received (percent-encoded), `query` its decoded parameters,
/// `copy_source` whether `x-amz-copy-source` is present, `domains` the
/// domains of virtual-hosted-style requests.
pub fn route(
    method: &str,
    host: &str,
    path: &str,
    query: &[(String, String)],
    copy_source: bool,
    domains: &[String],
) -> Result<Route, S3Error> {
    let has = |n: &str| query.iter().any(|(k, _)| k == n);
    let path =
        uri::decode(path, false).ok_or_else(|| S3Error::invalid_argument("malformed path"))?;
    let path = path
        .strip_prefix('/')
        .ok_or_else(|| S3Error::invalid_argument("the path must begin with /"))?;
    let host = host.to_ascii_lowercase();
    let vhost = domains.iter().find_map(|d| {
        host.strip_suffix(d.as_str())
            .and_then(|b| b.strip_suffix('.'))
            .filter(|b| !b.is_empty())
            .map(str::to_owned)
    });
    let is_vhost = vhost.is_some();
    let (bucket, key) = match vhost {
        Some(b) => (Some(b), Some(path.to_owned()).filter(|k| !k.is_empty())),
        None => match path.split_once('/') {
            Some((b, k)) => (
                Some(b.to_owned()),
                Some(k.to_owned()).filter(|k| !k.is_empty()),
            ),
            None => (Some(path.to_owned()).filter(|b| !b.is_empty()), None),
        },
    };
    if let Some(u) = UNSUPPORTED.iter().find(|u| has(u)) {
        return Err(
            S3Error::not_implemented().with_message(format!("the {u} subresource is not offered"))
        );
    }
    let op = match (method, &bucket, &key) {
        ("GET", None, _) => Op::ListBuckets,
        (_, None, _) => return Err(S3Error::method_not_allowed()),
        ("GET", Some(_), None) if has("policyStatus") => Op::GetBucketPolicyStatus,
        ("GET", Some(_), None) if has("policy") => Op::GetBucketPolicy,
        ("PUT", Some(_), None) if has("policy") => Op::PutBucketPolicy,
        ("DELETE", Some(_), None) if has("policy") => Op::DeleteBucketPolicy,
        ("GET", Some(_), None) if has("lifecycle") => Op::GetBucketLifecycle,
        ("PUT", Some(_), None) if has("lifecycle") => Op::PutBucketLifecycle,
        ("DELETE", Some(_), None) if has("lifecycle") => Op::DeleteBucketLifecycle,
        ("PUT", Some(_), None) if has("versioning") => Op::PutBucketVersioning,
        (_, Some(_), None) if has("tagging") => {
            return Err(S3Error::not_implemented().with_message("bucket tags are not offered"));
        }
        ("GET", Some(_), Some(_)) if has("tagging") => Op::GetObjectTagging,
        ("PUT", Some(_), Some(_)) if has("tagging") => Op::PutObjectTagging,
        ("DELETE", Some(_), Some(_)) if has("tagging") => Op::DeleteObjectTagging,
        ("GET", Some(_), None) => {
            if has("location") {
                Op::GetBucketLocation
            } else if has("versioning") {
                Op::GetBucketVersioning
            } else if has("uploads") {
                Op::ListMultipartUploads
            } else if has("versions") {
                Op::ListObjectVersions
            } else if query.iter().any(|(k, v)| k == "list-type" && v == "2") {
                Op::ListObjectsV2
            } else {
                Op::ListObjects
            }
        }
        ("HEAD", Some(_), None) => Op::HeadBucket,
        ("PUT", Some(_), None) => Op::CreateBucket,
        ("DELETE", Some(_), None) => Op::DeleteBucket,
        ("POST", Some(_), None) if has("delete") => Op::DeleteObjects,
        ("GET", Some(_), Some(_)) if has("uploadId") => Op::ListParts,
        ("GET", Some(_), Some(_)) => Op::GetObject,
        ("HEAD", Some(_), Some(_)) => Op::HeadObject,
        ("PUT", Some(_), Some(_)) if has("uploadId") || has("partNumber") => {
            if !(has("uploadId") && has("partNumber")) {
                return Err(S3Error::invalid_argument(
                    "UploadPart needs both uploadId and partNumber",
                ));
            }
            if copy_source {
                Op::UploadPartCopy
            } else {
                Op::UploadPart
            }
        }
        ("PUT", Some(_), Some(_)) if copy_source => Op::CopyObject,
        ("PUT", Some(_), Some(_)) => Op::PutObject,
        ("DELETE", Some(_), Some(_)) if has("uploadId") => Op::AbortMultipartUpload,
        ("DELETE", Some(_), Some(_)) => Op::DeleteObject,
        ("POST", Some(_), Some(_)) if has("uploads") => Op::CreateMultipartUpload,
        ("POST", Some(_), Some(_)) if has("uploadId") => Op::CompleteMultipartUpload,
        _ => return Err(S3Error::method_not_allowed()),
    };
    // A version id is `null` or 24 hex digits (§18a.11).
    if let Some((_, v)) = query.iter().find(|(k, _)| k == "versionId")
        && !crate::valid_version_id(v)
    {
        return Err(S3Error::invalid_argument("Invalid version id specified"));
    }
    Ok(Route {
        bucket,
        vhost: is_vhost,
        key,
        op,
    })
}

/// `x-amz-copy-source`: `bucket/key` or `/bucket/key`, percent-encoded,
/// perhaps with `?versionId=` (only `null` is accepted).
pub fn copy_source(v: &str) -> Result<(String, String, Option<String>), S3Error> {
    let (path, version) = match v.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (v, None),
    };
    let vid = match version {
        None => None,
        Some(q) => match q.strip_prefix("versionId=") {
            Some(v) if crate::valid_version_id(v) => Some(v.to_owned()),
            _ => return Err(S3Error::invalid_argument("Invalid version id specified")),
        },
    };
    let path = uri::decode(path, false)
        .ok_or_else(|| S3Error::invalid_argument("malformed x-amz-copy-source"))?;
    let path = path.strip_prefix('/').unwrap_or(&path);
    match path.split_once('/') {
        Some((b, k)) if !b.is_empty() && !k.is_empty() => Ok((b.to_owned(), k.to_owned(), vid)),
        _ => Err(S3Error::invalid_argument(
            "x-amz-copy-source must name a bucket and a key",
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn r(method: &str, host: &str, path: &str, query: &str, copy: bool) -> Result<Route, S3Error> {
        let q = uri::parse_query(query).unwrap();
        route(
            method,
            host,
            path,
            &q,
            copy,
            &["s3.example.com".to_string()],
        )
    }

    #[test]
    fn routes() {
        let x = r("GET", "10.0.0.1", "/", "", false).unwrap();
        assert_eq!((x.bucket, x.op), (None, Op::ListBuckets));
        let x = r("GET", "10.0.0.1", "/b", "list-type=2&prefix=a", false).unwrap();
        assert_eq!((x.bucket.as_deref(), x.op), (Some("b"), Op::ListObjectsV2));
        let x = r("PUT", "10.0.0.1", "/b/a%20b/c", "", false).unwrap();
        assert_eq!((x.key.as_deref(), x.op), (Some("a b/c"), Op::PutObject));
        let x = r(
            "PUT",
            "b.s3.example.com",
            "/k",
            "partNumber=2&uploadId=u",
            true,
        )
        .unwrap();
        assert_eq!(
            (x.bucket.as_deref(), x.key.as_deref(), x.op),
            (Some("b"), Some("k"), Op::UploadPartCopy)
        );
        let x = r("POST", "s3.example.com", "/b/k", "uploads", false).unwrap();
        assert_eq!(x.op, Op::CreateMultipartUpload);
        let x = r("POST", "10.0.0.1", "/b", "delete", false).unwrap();
        assert_eq!(x.op, Op::DeleteObjects);
        let x = r("GET", "10.0.0.1", "/b", "versioning", false).unwrap();
        assert_eq!(x.op, Op::GetBucketVersioning);
        let x = r("GET", "10.0.0.1", "/b", "versions&prefix=a", false).unwrap();
        assert_eq!(x.op, Op::ListObjectVersions);
        assert!(r("GET", "10.0.0.1", "/b/k", "versionId=null", false).is_ok());
        assert!(
            r(
                "GET",
                "10.0.0.1",
                "/b/k",
                "versionId=0123456789abcdef01234567",
                false
            )
            .is_ok()
        );
        assert_eq!(
            r("GET", "10.0.0.1", "/b/k", "versionId=3HL4kq", false)
                .unwrap_err()
                .code,
            "InvalidArgument"
        );
        assert_eq!(
            r("PUT", "10.0.0.1", "/b", "policy", false).unwrap().op,
            Op::PutBucketPolicy
        );
        assert_eq!(
            r("PUT", "10.0.0.1", "/b", "versioning", false).unwrap().op,
            Op::PutBucketVersioning
        );
        assert_eq!(
            r("DELETE", "10.0.0.1", "/b/k", "tagging", false)
                .unwrap()
                .op,
            Op::DeleteObjectTagging
        );
        assert_eq!(
            r("GET", "10.0.0.1", "/b/k", "acl", false).unwrap_err().code,
            "NotImplemented"
        );
        assert_eq!(
            r("POST", "10.0.0.1", "/b/k", "", false).unwrap_err().status,
            405
        );
        assert_eq!(
            copy_source("/src/a%2Fb?versionId=null").unwrap(),
            ("src".into(), "a/b".into(), Some("null".into()))
        );
        assert!(copy_source("src").is_err());
    }
}
