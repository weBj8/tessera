//! HTTP side of the gateway: each request is routed, authenticated
//! (§20.4) and handed to its operation (`ops`); errors become S3's XML
//! error documents.

use std::convert::Infallible;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use sha2::Digest;
use tess_s3::S3Error;
use tess_s3::chunked::{Decoder, Signing};
use tess_s3::req::{self, Route};
use tess_s3::{sigv2, sigv4};
use tesserad::s3::S3Account;
use tokio::sync::mpsc;

use crate::body::{self, ChannelBody, ResBody};
use crate::conf::{Conf, Shared};
use crate::fsops::{self, DirCache};
use crate::ident::{self, Ident};
use crate::metrics::Metrics;

pub struct State {
    pub conf: Arc<Shared>,
    pub metrics: Arc<Metrics>,
    pub cache: Arc<DirCache>,
    /// Serve buckets on any file system (tests).
    pub any_fs: bool,
    /// `tesserad`'s API socket, for bucket creation and deletion.
    pub api_socket: PathBuf,
}

pub type Res = Response<ResBody>;

/// How a request's body is protected (`x-amz-content-sha256`).
#[derive(Clone)]
pub enum Payload {
    Unsigned,
    Hash([u8; 32]),
    Chunked { signing: Option<Signing> },
}

/// One request being answered.
pub struct Ctx {
    pub st: Arc<State>,
    pub conf: Arc<Conf>,
    pub account: S3Account,
    pub ident: Ident,
    pub route: Route,
    pub method: String,
    /// Lowercase names.
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub payload: Payload,
    pub body: Option<Incoming>,
    pub rid: String,
    /// The request is unsigned: `account` is the anonymous account.
    pub anon: bool,
    /// The client's address (the proxy's, behind one).
    pub peer: Option<std::net::IpAddr>,
}

impl Ctx {
    pub fn h(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn q(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn bucket_name(&self) -> &str {
        self.route.bucket.as_deref().unwrap_or_default()
    }

    pub fn key(&self) -> &str {
        self.route.key.as_deref().unwrap_or_default()
    }

    /// The version id asked for, if any.
    pub fn vid(&self) -> Option<&str> {
        self.q("versionId")
    }

    /// The bucket's versioning.
    pub fn mode(&self) -> crate::versions::Mode {
        crate::versions::Mode::of(
            self.conf
                .bucket(self.bucket_name())
                .map_or("", |b| b.versioning.as_str()),
        )
    }

    /// The bucket's directory, if the request may do its operation there
    /// (§18a.9).
    pub fn bucket_path(&self) -> Result<String, S3Error> {
        let key = self.route.key.clone();
        self.authorized(self.bucket_name(), self.action(), key.as_deref())
    }

    /// The S3 action of the request, as bucket policies name it.
    pub fn action(&self) -> &'static str {
        use tess_s3::req::Op::*;
        let v = self.vid().is_some();
        match self.route.op {
            ListBuckets | HeadBucket | ListObjects | ListObjectsV2 => "s3:ListBucket",
            CreateBucket => "s3:CreateBucket",
            DeleteBucket => "s3:DeleteBucket",
            GetBucketLocation => "s3:GetBucketLocation",
            GetBucketVersioning => "s3:GetBucketVersioning",
            PutBucketVersioning => "s3:PutBucketVersioning",
            ListObjectVersions => "s3:ListBucketVersions",
            ListMultipartUploads => "s3:ListBucketMultipartUploads",
            DeleteObjects => "s3:DeleteObject",
            PutObject
            | CopyObject
            | CreateMultipartUpload
            | UploadPart
            | UploadPartCopy
            | CompleteMultipartUpload => "s3:PutObject",
            GetObject | HeadObject if v => "s3:GetObjectVersion",
            GetObject | HeadObject => "s3:GetObject",
            DeleteObject if v => "s3:DeleteObjectVersion",
            DeleteObject => "s3:DeleteObject",
            AbortMultipartUpload => "s3:AbortMultipartUpload",
            ListParts => "s3:ListMultipartUploadParts",
            PutBucketPolicy => "s3:PutBucketPolicy",
            GetBucketPolicy => "s3:GetBucketPolicy",
            DeleteBucketPolicy => "s3:DeleteBucketPolicy",
            GetBucketPolicyStatus => "s3:GetBucketPolicyStatus",
            PutBucketLifecycle | DeleteBucketLifecycle => "s3:PutLifecycleConfiguration",
            GetBucketLifecycle => "s3:GetLifecycleConfiguration",
            PutObjectTagging if v => "s3:PutObjectVersionTagging",
            PutObjectTagging => "s3:PutObjectTagging",
            GetObjectTagging if v => "s3:GetObjectVersionTagging",
            GetObjectTagging => "s3:GetObjectTagging",
            DeleteObjectTagging if v => "s3:DeleteObjectVersionTagging",
            DeleteObjectTagging => "s3:DeleteObjectTagging",
        }
    }

    /// The directory of bucket `name` if the requester may do `action` on
    /// it (`key`: on that object): its owner unless a policy denies it,
    /// another account (or the anonymous one) if a policy allows it.
    pub fn authorized(
        &self,
        name: &str,
        action: &str,
        key: Option<&str>,
    ) -> Result<String, S3Error> {
        let b = self.conf.bucket(name).ok_or_else(S3Error::no_such_bucket)?;
        let owner = !self.anon && b.account == self.account.name;
        if b.policy.is_empty() {
            return if owner {
                Ok(b.path.clone())
            } else {
                Err(S3Error::access_denied())
            };
        }
        // The owner keeps managing the policy whatever it says.
        if owner && action.ends_with("BucketPolicy") {
            return Ok(b.path.clone());
        }
        let Ok(policy) = tess_s3::policy::parse(&b.policy, name) else {
            return if owner {
                Ok(b.path.clone())
            } else {
                Err(S3Error::access_denied())
            };
        };
        let resource = match key {
            Some(k) => format!("arn:aws:s3:::{name}/{k}"),
            None => format!("arn:aws:s3:::{name}"),
        };
        let hkeys: Vec<(String, &str)> = self
            .headers
            .iter()
            .filter(|(k, _)| k.starts_with("x-amz-"))
            .map(|(k, v)| (format!("s3:{k}"), v.as_str()))
            .collect();
        let mut keys: Vec<(&str, &str)> = hkeys.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        for (ck, q) in [
            ("s3:prefix", "prefix"),
            ("s3:delimiter", "delimiter"),
            ("s3:max-keys", "max-keys"),
        ] {
            if let Some(v) = self.q(q) {
                keys.push((ck, v));
            }
        }
        let d = policy.evaluate(&tess_s3::policy::Request {
            account: (!self.anon).then_some(self.account.name.as_str()),
            action,
            resource: &resource,
            keys: &keys,
            source_ip: self.peer,
        });
        match d {
            tess_s3::policy::Decision::Deny => Err(S3Error::access_denied()),
            tess_s3::policy::Decision::Allow => Ok(b.path.clone()),
            tess_s3::policy::Decision::None if owner => Ok(b.path.clone()),
            tess_s3::policy::Decision::None => Err(S3Error::access_denied()),
        }
    }

    /// A reader of the request body, decoded and checked.
    pub fn body_reader(&mut self) -> BodyReader {
        let expected = match &self.payload {
            Payload::Chunked { .. } => self.h("x-amz-decoded-content-length"),
            _ => self.h("content-length"),
        }
        .and_then(|v| v.parse().ok());
        BodyReader {
            body: self.body.take(),
            decoder: match &self.payload {
                Payload::Chunked { signing } => Some(Decoder::new(signing.clone())),
                _ => None,
            },
            hash: match self.payload {
                Payload::Hash(h) => Some((sha2::Sha256::new(), h)),
                _ => None,
            },
            expected,
            got: 0,
            metrics: self.st.metrics.clone(),
            pending: Vec::new(),
        }
    }

    /// The whole body, at most `limit` bytes (XML documents).
    pub async fn read_all(&mut self, limit: usize) -> Result<Vec<u8>, S3Error> {
        let mut r = self.body_reader();
        let mut v = Vec::new();
        while let Some(b) = r.next().await? {
            if v.len() + b.len() > limit {
                return Err(S3Error::invalid_request("the request body is too large"));
            }
            v.extend_from_slice(&b);
        }
        r.finish()?;
        Ok(v)
    }
}

/// Reads a request body as data: `aws-chunked` decoded, the signed
/// payload hash and the length checked at the end.
pub struct BodyReader {
    body: Option<Incoming>,
    decoder: Option<Decoder>,
    hash: Option<(sha2::Sha256, [u8; 32])>,
    expected: Option<u64>,
    got: u64,
    metrics: Arc<Metrics>,
    pending: Vec<u8>,
}

impl BodyReader {
    /// The next piece of data, `None` at the end.
    pub async fn next(&mut self) -> Result<Option<Bytes>, S3Error> {
        loop {
            let Some(body) = self.body.as_mut() else {
                return Ok(None);
            };
            let Some(frame) = body.frame().await else {
                self.body = None;
                return Ok(None);
            };
            let frame = frame.map_err(|e| {
                S3Error::incomplete_body().with_message(format!("reading the body: {e}"))
            })?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            self.metrics
                .received
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            let data = match self.decoder.as_mut() {
                Some(d) => {
                    self.pending.clear();
                    d.feed(&data, &mut self.pending)?;
                    Bytes::from(std::mem::take(&mut self.pending))
                }
                None => data,
            };
            if data.is_empty() {
                continue;
            }
            if let Some((h, _)) = self.hash.as_mut() {
                h.update(&data);
            }
            self.got += data.len() as u64;
            if self.expected.is_some_and(|e| self.got > e) {
                return Err(S3Error::incomplete_body()
                    .with_message("the body is longer than its declared length"));
            }
            return Ok(Some(data));
        }
    }

    /// Check the body once read: its length, the payload hash and the
    /// chunked encoding's end; returns the trailers.
    pub fn finish(self) -> Result<Vec<(String, String)>, S3Error> {
        if self.expected.is_some_and(|e| e != self.got) {
            return Err(S3Error::incomplete_body());
        }
        if let Some((h, want)) = self.hash {
            let got: [u8; 32] = h.finalize().into();
            if !tess_s3::ct_eq(&got, &want) {
                return Err(S3Error::sha256_mismatch());
            }
        }
        match self.decoder {
            Some(d) => {
                d.finish()?;
                Ok(d.trailers)
            }
            None => Ok(Vec::new()),
        }
    }

    pub fn len(&self) -> u64 {
        self.got
    }

    pub fn is_empty(&self) -> bool {
        self.got == 0
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Run blocking work off the async threads.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, S3Error> + Send + 'static,
) -> Result<T, S3Error> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| S3Error::internal())?
}

/// Run blocking work as the account.
pub async fn as_user<T: Send + 'static>(
    id: &Ident,
    f: impl FnOnce() -> Result<T, S3Error> + Send + 'static,
) -> Result<T, S3Error> {
    let id = id.clone();
    blocking(move || ident::as_user(&id, f)?).await
}

/// A response with headers; invalid header values are left out.
pub fn response(status: u16, headers: &[(&str, String)], body: ResBody) -> Res {
    let mut r = Response::new(body);
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (k, v) in headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            r.headers_mut().append(n, v);
        }
    }
    r
}

pub fn xml_response(status: u16, doc: String) -> Res {
    response(
        status,
        &[("content-type", "application/xml".into())],
        body::full(doc),
    )
}

fn error_response(e: &S3Error, resource: &str, rid: &str, head: bool) -> Res {
    if head || e.status == 304 {
        return response(e.status, &[], body::empty());
    }
    xml_response(e.status, e.to_xml(resource, rid))
}

/// An operation that may take long (copies, completing an upload): as S3
/// does, the `200` goes out at once and a space every 10 seconds until
/// the result, or an error, ends the document.
pub fn long_response(
    rid: String,
    resource: String,
    work: impl FnOnce() -> Result<String, S3Error> + Send + 'static,
) -> Res {
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(4);
    tokio::spawn(async move {
        let _ = tx
            .send(Ok(Bytes::from_static(tess_s3::xml::HEADER.as_bytes())))
            .await;
        let mut h = tokio::task::spawn_blocking(work);
        let doc = loop {
            match tokio::time::timeout(Duration::from_secs(10), &mut h).await {
                Ok(Ok(Ok(doc))) => break doc,
                Ok(Ok(Err(e))) => {
                    let x = e.to_xml(&resource, &rid);
                    break x
                        .strip_prefix(tess_s3::xml::HEADER)
                        .unwrap_or(&x)
                        .to_owned();
                }
                Ok(Err(_)) => {
                    break S3Error::internal()
                        .to_xml(&resource, &rid)
                        .replace(tess_s3::xml::HEADER, "");
                }
                Err(_) => {
                    if tx.send(Ok(Bytes::from_static(b" "))).await.is_err() {
                        return;
                    }
                }
            }
        };
        let _ = tx.send(Ok(Bytes::from(doc))).await;
    });
    response(
        200,
        &[("content-type", "application/xml".into())],
        ChannelBody::new(rx, None).boxed(),
    )
}

/// Authenticate a request: the account and how its body is protected.
fn authenticate(
    conf: &Conf,
    vhost_bucket: Option<&str>,
    method: &str,
    path: &str,
    raw_query: &str,
    headers: &[(String, String)],
    query: &[(String, String)],
) -> Result<(S3Account, Payload, bool), S3Error> {
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    // Signature Version 2 (older clients, boto3's presigned URLs).
    let v2 = match get("authorization") {
        Some(a) if a.starts_with("AWS ") => Some(sigv2::parse_header(a)?),
        None if query.iter().any(|(k, _)| k == "AWSAccessKeyId") => {
            Some(sigv2::parse_query(query)?)
        }
        _ => None,
    };
    if let Some(a) = v2 {
        let (account, secret) = conf
            .key(&a.access_key)
            .ok_or_else(S3Error::invalid_access_key)?;
        // A path-style request to a bucket is signed with the bucket's
        // resource as `/bucket/` by some clients (botocore) and as sent by
        // others.
        let alt = (vhost_bucket.is_none()
            && path.len() > 1
            && !path.trim_start_matches('/').contains('/'))
        .then(|| format!("{path}/"));
        sigv2::verify(
            &a,
            secret,
            method,
            vhost_bucket,
            path,
            raw_query,
            headers,
            now(),
        )
        .or_else(|e| match &alt {
            Some(p) => sigv2::verify(
                &a,
                secret,
                method,
                vhost_bucket,
                p,
                raw_query,
                headers,
                now(),
            ),
            None => Err(e),
        })?;
        let payload =
            match get("x-amz-content-sha256") {
                Some(h) => Payload::Hash(tess_s3::unhex::<32>(h).ok_or_else(|| {
                    S3Error::invalid_argument("x-amz-content-sha256 is malformed")
                })?),
                None => Payload::Unsigned,
            };
        return Ok((account.clone(), payload, false));
    }
    let (auth, payload) = if let Some(a) = get("authorization") {
        let auth = sigv4::parse_header(a, get("x-amz-date"))?;
        let p = get("x-amz-content-sha256").ok_or_else(|| {
            S3Error::invalid_request(
                "Missing required header for this request: x-amz-content-sha256",
            )
        })?;
        (auth, p.to_owned())
    } else if query.iter().any(|(k, _)| k == "X-Amz-Algorithm") {
        let auth = sigv4::parse_query(query)?;
        let p = get("x-amz-content-sha256")
            .filter(|_| {
                auth.signed_headers
                    .iter()
                    .any(|h| h == "x-amz-content-sha256")
            })
            .unwrap_or(sigv4::UNSIGNED);
        (auth, p.to_owned())
    } else {
        // Unsigned: the anonymous account's, if there is one (§18a.9).
        return match conf.s3.accounts.iter().find(|a| a.anonymous) {
            Some(a) => Ok((a.clone(), Payload::Unsigned, true)),
            None => {
                Err(S3Error::access_denied().with_message("anonymous requests are not accepted"))
            }
        };
    };
    let (account, secret) = conf
        .key(&auth.scope.access_key)
        .ok_or_else(S3Error::invalid_access_key)?;
    let key = sigv4::verify(
        &auth,
        secret,
        method,
        path,
        raw_query,
        headers,
        &payload,
        now(),
    )?;
    let signing = Signing {
        key,
        amz_date: auth.amz_date.clone(),
        scope: auth.scope.clone(),
        seed: auth.signature,
    };
    let payload = match payload.as_str() {
        sigv4::UNSIGNED => Payload::Unsigned,
        sigv4::STREAMING | sigv4::STREAMING_TRAILER => Payload::Chunked {
            signing: Some(signing),
        },
        sigv4::STREAMING_UNSIGNED_TRAILER => Payload::Chunked { signing: None },
        h => Payload::Hash(
            tess_s3::unhex::<32>(h)
                .ok_or_else(|| S3Error::invalid_argument("x-amz-content-sha256 is malformed"))?,
        ),
    };
    Ok((account.clone(), payload, false))
}

/// Answer one request.
pub async fn handle(
    st: Arc<State>,
    req: hyper::Request<Incoming>,
    peer: Option<std::net::IpAddr>,
) -> Result<Res, Infallible> {
    let start = Instant::now();
    st.metrics.in_flight.fetch_add(1, Ordering::Relaxed);
    let rid = fsops::random_hex(8).to_uppercase();
    let head = req.method() == hyper::Method::HEAD;
    let resource = req.uri().path().to_owned();
    let (op, mut res) = match process(st.clone(), req, &rid, peer).await {
        Ok(x) => x,
        Err((op, e)) => (op, error_response(&e, &resource, &rid, head)),
    };
    if let Ok(v) = HeaderValue::from_str(&rid) {
        res.headers_mut().insert("x-amz-request-id", v);
    }
    res.headers_mut()
        .insert("server", HeaderValue::from_static("tess-s3d"));
    st.metrics
        .record(op, res.status().as_u16(), start.elapsed().as_secs_f64());
    st.metrics.in_flight.fetch_sub(1, Ordering::Relaxed);
    Ok(res)
}

type Fail = (&'static str, S3Error);

async fn process(
    st: Arc<State>,
    req: hyper::Request<Incoming>,
    rid: &str,
    peer: Option<std::net::IpAddr>,
) -> Result<(&'static str, Res), Fail> {
    let (parts, body) = req.into_parts();
    let unknown = |e: S3Error| ("Unknown", e);
    let mut headers = Vec::with_capacity(parts.headers.len());
    for (n, v) in &parts.headers {
        let v = v.to_str().map_err(|_| {
            unknown(S3Error::invalid_argument(format!(
                "header {n} is not ASCII"
            )))
        })?;
        headers.push((n.as_str().to_owned(), v.to_owned()));
    }
    let path = parts.uri.path();
    let raw_query = parts.uri.query().unwrap_or("");
    let query = tess_s3::uri::parse_query(raw_query)
        .ok_or_else(|| unknown(S3Error::invalid_argument("malformed query string")))?;
    let conf = st.conf.get();
    let host = headers
        .iter()
        .find(|(k, _)| k == "host")
        .map(|(_, v)| v.as_str())
        .or_else(|| parts.uri.host())
        .unwrap_or("");
    let host = match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|c| c.is_ascii_digit()) && !h.ends_with(']') => h,
        _ => host,
    };
    let method = parts.method.as_str().to_owned();
    let route = req::route(
        &method,
        host,
        path,
        &query,
        headers.iter().any(|(k, _)| k == "x-amz-copy-source"),
        &conf.s3.domains,
    )
    .map_err(unknown)?;
    let op = route.op.name();
    let vb = route.bucket.as_deref().filter(|_| route.vhost);
    let (account, payload, anon) =
        authenticate(&conf, vb, &method, path, raw_query, &headers, &query).map_err(|e| (op, e))?;
    let ident = Ident {
        uid: account.uid,
        gid: account.gid,
        groups: account.groups.clone(),
    };
    let ctx = Ctx {
        st,
        conf,
        account,
        ident,
        route,
        method,
        headers,
        query,
        payload,
        body: Some(body),
        rid: rid.to_owned(),
        anon,
        peer,
    };
    crate::ops::dispatch(ctx)
        .await
        .map(|r| (op, r))
        .map_err(|e| (op, e))
}
