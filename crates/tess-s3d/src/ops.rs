//! The S3 operations (§18a.2–§18a.6).

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use bytes::Bytes;
use rustix::fs::{AtFlags, OFlags};
use rustix::io::Errno;
use tess_s3::S3Error;
use tess_s3::checksum::{self, ALL, Algo, Hasher, Md5Hasher};
use tess_s3::cond::{self, Conditions};
use tess_s3::key;
use tess_s3::list::{self, Item, Params};
use tess_s3::meta::{self, Checksum, Record};
use tess_s3::req::Op;
use tess_s3::time;
use tess_s3::xml::{self, HEADER, NS, elem, escape};
use tokio::sync::mpsc;

use crate::body::{self, ChannelBody};
use crate::config_ops as cfg;
use crate::fsops::{self, Bucket, NewFile, Stat, s3err};
use crate::server::{Ctx, Res, as_user, blocking, long_response, response, xml_response};
use crate::versions::{self, Mode};

/// Largest object of one PUT, and largest part.
const MAX_PUT: u64 = 5 << 30;
/// Smallest part but the last.
const MIN_PART: u64 = 5 << 20;
const MAX_PARTS: u32 = 10_000;
/// Directory of multipart uploads in a bucket.
pub(crate) const UPLOADS: [&str; 2] = [key::RESERVED, "uploads"];
/// ETag of empty content (directory objects).
const EMPTY_ETAG: &str = "d41d8cd98f00b204e9800998ecf8427e";

pub async fn dispatch(mut c: Ctx) -> Result<Res, S3Error> {
    match c.route.op {
        Op::ListBuckets => list_buckets(&c).await,
        Op::CreateBucket => create_bucket(&mut c).await,
        Op::DeleteBucket => delete_bucket(&c).await,
        Op::HeadBucket => head_bucket(&c).await,
        Op::GetBucketLocation => {
            c.bucket_path()?;
            let r = c.conf.s3.region();
            let r = if r == tesserad::s3::DEFAULT_REGION {
                ""
            } else {
                r
            };
            Ok(xml_response(
                200,
                format!(
                    "{HEADER}<LocationConstraint xmlns=\"{NS}\">{}</LocationConstraint>",
                    escape(r)
                ),
            ))
        }
        Op::GetBucketVersioning => cfg::get_versioning(&c).await,
        Op::PutBucketVersioning => cfg::put_versioning(&mut c).await,
        Op::PutBucketPolicy => cfg::put_policy(&mut c).await,
        Op::GetBucketPolicy => cfg::get_policy(&c).await,
        Op::DeleteBucketPolicy => cfg::delete_policy(&c).await,
        Op::GetBucketPolicyStatus => cfg::policy_status(&c).await,
        Op::PutBucketLifecycle => cfg::put_lifecycle(&mut c).await,
        Op::GetBucketLifecycle => cfg::get_lifecycle(&c).await,
        Op::DeleteBucketLifecycle => cfg::delete_lifecycle(&c).await,
        Op::PutObjectTagging => cfg::put_tagging(&mut c).await,
        Op::GetObjectTagging => cfg::get_tagging(&c).await,
        Op::DeleteObjectTagging => cfg::delete_tagging(&c).await,
        Op::ListObjects => list_objects(&c, false).await,
        Op::ListObjectsV2 => list_objects(&c, true).await,
        Op::ListObjectVersions => crate::vlist::list_versions(&c).await,
        Op::ListMultipartUploads => list_uploads(&c).await,
        Op::DeleteObjects => delete_objects(&mut c).await,
        Op::PutObject => put_object(&mut c).await,
        Op::CopyObject => copy_object(&c).await,
        Op::GetObject => get_object(&c, false).await,
        Op::HeadObject => get_object(&c, true).await,
        Op::DeleteObject => delete_object(&c).await,
        Op::CreateMultipartUpload => create_upload(&c).await,
        Op::UploadPart => upload_part(&mut c).await,
        Op::UploadPartCopy => upload_part_copy(&c).await,
        Op::CompleteMultipartUpload => complete_upload(&mut c).await,
        Op::AbortMultipartUpload => abort_upload(&c).await,
        Op::ListParts => list_parts(&c).await,
    }
}

pub(crate) fn quoted(etag: &str) -> String {
    format!("\"{etag}\"")
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"')
}

pub(crate) fn iso(ns: i64) -> String {
    time::iso8601(
        ns.div_euclid(1_000_000_000),
        ns.rem_euclid(1_000_000_000) as u32,
    )
}

fn http_date(ns: i64) -> String {
    time::http_date(ns.div_euclid(1_000_000_000))
}

pub(crate) fn owner_xml(c: &Ctx) -> String {
    format!(
        "<Owner><ID>{0}</ID><DisplayName>{0}</DisplayName></Owner>",
        escape(&c.account.name)
    )
}

fn enoent_key() -> S3Error {
    S3Error::no_such_key()
}

fn open_bucket(path: &str, any_fs: bool) -> Result<Bucket, S3Error> {
    fsops::open_bucket(path, any_fs)
}

// ---------------------------------------------------------------- buckets

async fn list_buckets(c: &Ctx) -> Result<Res, S3Error> {
    if c.anon {
        return Err(S3Error::access_denied());
    }
    let prefix = c.q("prefix").unwrap_or("").to_owned();
    let after = match c.q("continuation-token") {
        Some(t) => String::from_utf8(
            tess_s3::b64::decode(t)
                .ok_or_else(|| S3Error::invalid_argument("the continuation token is not valid"))?,
        )
        .map_err(|_| S3Error::invalid_argument("the continuation token is not valid"))?,
        None => String::new(),
    };
    let max = match c.q("max-buckets") {
        None => usize::MAX,
        Some(m) => m
            .parse::<usize>()
            .ok()
            .filter(|m| (1..=10_000).contains(m))
            .ok_or_else(|| S3Error::invalid_argument("max-buckets must be 1 to 10000"))?,
    };
    let mut mine: Vec<(String, String)> = c
        .conf
        .s3
        .buckets
        .iter()
        .filter(|b| b.account == c.account.name && b.name.starts_with(&prefix) && b.name > after)
        .map(|b| (b.name.clone(), b.path.clone()))
        .collect();
    mine.sort();
    let token = (mine.len() > max)
        .then(|| {
            mine.get(max - 1)
                .map(|(n, _)| tess_s3::b64::encode(n.as_bytes()))
        })
        .flatten();
    mine.truncate(max);
    let dated = blocking(move || {
        Ok(mine
            .into_iter()
            .map(|(n, p)| {
                let t = std::fs::metadata(&p)
                    .and_then(|m| m.created().or_else(|_| m.modified()))
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos() as i64);
                (n, t)
            })
            .collect::<Vec<_>>())
    })
    .await?;
    let mut x = format!(
        "{HEADER}<ListAllMyBucketsResult xmlns=\"{NS}\">{}<Buckets>",
        owner_xml(c)
    );
    for (n, t) in dated {
        x.push_str(&format!(
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            escape(&n),
            iso(t)
        ));
    }
    x.push_str("</Buckets>");
    if let Some(t) = token {
        x.push_str(&elem("ContinuationToken", &t));
    }
    if !prefix.is_empty() {
        x.push_str(&elem("Prefix", &prefix));
    }
    x.push_str("</ListAllMyBucketsResult>");
    Ok(xml_response(200, x))
}

async fn head_bucket(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let any = c.st.any_fs;
    as_user(&c.ident, move || open_bucket(&path, any).map(|_| ())).await?;
    Ok(response(
        200,
        &[("x-amz-bucket-region", c.conf.s3.region().to_owned())],
        body::empty(),
    ))
}

/// Change the configuration through the local `tesserad` and use the
/// result at once.
pub(crate) async fn s3_config_op(
    c: &Ctx,
    f: impl FnOnce(
        tesserad::api::Client,
    ) -> Result<tesserad::config::ClusterConfig, Box<dyn std::error::Error>>
    + Send
    + 'static,
) -> Result<(), S3Error> {
    let sock = c.st.api_socket.clone();
    let shared = c.st.conf.clone();
    blocking(move || {
        let client = tesserad::api::Client::new(sock).retry_for(std::time::Duration::from_secs(10));
        let next = f(client)
            .map_err(|e| S3Error::unavailable().with_message(format!("configuration: {e}")))?;
        shared.install(&next);
        Ok(())
    })
    .await
}

async fn create_bucket(c: &mut Ctx) -> Result<Res, S3Error> {
    if c.anon {
        return Err(S3Error::access_denied());
    }
    let name = c.bucket_name().to_owned();
    if !tesserad::s3::valid_bucket_name(&name) {
        return Err(S3Error::invalid_bucket_name());
    }
    // The location constraint (if any) is not checked: one region.
    let _ = c.read_all(64 << 10).await?;
    if let Some(b) = c.conf.bucket(&name) {
        // As S3 in us-east-1: creating one's own bucket again succeeds.
        if b.account == c.account.name && c.conf.s3.region() == tesserad::s3::DEFAULT_REGION {
            return Ok(response(
                200,
                &[("location", format!("/{name}"))],
                body::empty(),
            ));
        }
        return Err(if b.account == c.account.name {
            S3Error::bucket_owned()
        } else {
            S3Error::bucket_exists()
        });
    }
    if c.account.new_buckets_path.is_empty() {
        return Err(S3Error::access_denied().with_message("this account can't create buckets"));
    }
    let path = format!("{}/{name}", c.account.new_buckets_path);
    let parent = c.account.new_buckets_path.clone();
    let (n, any) = (name.clone(), c.st.any_fs);
    as_user(&c.ident, move || {
        let p = open_bucket(&parent, any)?;
        match rustix::fs::mkdirat(
            &p.fd,
            n.as_str(),
            rustix::fs::Mode::from_raw_mode(fsops::DIR_MODE),
        ) {
            Ok(()) => Ok(()),
            Err(Errno::EXIST) => Err(S3Error::bucket_exists()
                .with_message("a directory of that name exists in the account's new_buckets_path")),
            Err(e) => Err(s3err(e, S3Error::no_such_bucket)),
        }
    })
    .await?;
    let (n, acct, p) = (name.clone(), c.account.name.clone(), path.clone());
    let r = s3_config_op(c, move |client| {
        client.s3_create_bucket(tesserad::s3::S3Bucket {
            name: n,
            account: acct,
            path: p,
            created: true,
            ..Default::default()
        })
    })
    .await;
    if let Err(e) = r {
        let (parent, n) = (c.account.new_buckets_path.clone(), name.clone());
        let _ = as_user(&c.ident, move || {
            let p = open_bucket(&parent, true)?;
            let _ = rustix::fs::unlinkat(&p.fd, n.as_str(), AtFlags::REMOVEDIR);
            Ok(())
        })
        .await;
        return Err(if e.message.contains("the bucket exists") {
            S3Error::bucket_exists()
        } else {
            e
        });
    }
    Ok(response(
        200,
        &[("location", format!("/{name}"))],
        body::empty(),
    ))
}

async fn delete_bucket(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let name = c.bucket_name().to_owned();
    let any = c.st.any_fs;
    let p = path.clone();
    as_user(&c.ident, move || {
        let b = open_bucket(&p, any)?;
        let d = b
            .open("", OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(|e| s3err(e, S3Error::no_such_bucket))?;
        for e in rustix::fs::Dir::read_from(&d).map_err(|e| s3err(e, S3Error::no_such_bucket))? {
            let e = e.map_err(|e| s3err(e, S3Error::no_such_bucket))?;
            let n = e.file_name().to_bytes();
            if n != b"." && n != b".." && n != key::RESERVED.as_bytes() {
                return Err(S3Error::bucket_not_empty());
            }
        }
        Ok(())
    })
    .await?;
    let n = name.clone();
    s3_config_op(c, move |client| client.s3_delete_bucket(&n)).await?;
    if c.conf.bucket(&name).is_some_and(|b| b.created) {
        let _ = as_user(&c.ident, move || {
            let b = open_bucket(&path, true)?;
            let _ = fsops::remove_tree(&b, &[key::RESERVED]);
            if let Some((parent, leaf)) = path.rsplit_once('/') {
                let pb = open_bucket(if parent.is_empty() { "/" } else { parent }, true)?;
                let _ = rustix::fs::unlinkat(&pb.fd, leaf, AtFlags::REMOVEDIR);
            }
            Ok(())
        })
        .await;
    }
    Ok(response(204, &[], body::empty()))
}

// ---------------------------------------------------------------- listing

struct Listed {
    contents: Vec<(String, u64, i64, String)>,
    prefixes: Vec<String>,
    truncated: bool,
    next: Option<String>,
}

fn list_tree(b: &Bucket, cache: &fsops::DirCache, p: Params<'_>) -> Result<Listed, S3Error> {
    let mut tree = fsops::Tree {
        bucket: b,
        cache,
        error: None,
        versions: false,
    };
    let l = list::list(&mut tree, p);
    if let Some(e) = tree.error {
        return Err(s3err(e, S3Error::no_such_bucket));
    }
    let next = if l.truncated {
        l.items.last().map(|i| i.text().to_owned())
    } else {
        None
    };
    let mut out = Listed {
        contents: Vec::new(),
        prefixes: Vec::new(),
        truncated: l.truncated,
        next,
    };
    let mut cur: Option<(String, rustix::fd::OwnedFd)> = None;
    for item in l.items {
        match item {
            Item::Prefix(p) => out.prefixes.push(p),
            Item::Key(k) => {
                let body = k.strip_suffix('/').unwrap_or(&k);
                let (dir, name) = body.rsplit_once('/').unwrap_or(("", body));
                if cur.as_ref().is_none_or(|(d, _)| d != dir) {
                    let segs: Vec<&str> = if dir.is_empty() {
                        Vec::new()
                    } else {
                        dir.split('/').collect()
                    };
                    match b.dir(&segs) {
                        Ok(fd) => cur = Some((dir.to_owned(), fd)),
                        Err(_) => continue,
                    }
                }
                let Some((_, dfd)) = cur.as_ref() else {
                    continue;
                };
                let Ok(st) = fsops::stat_at(dfd, name) else {
                    continue;
                };
                let rec = fsops::record_at(dfd, name);
                if k.ends_with('/') {
                    out.contents
                        .push((k, 0, st.mtime_ns, EMPTY_ETAG.to_owned()));
                } else {
                    let e = fsops::etag(rec.as_ref(), &st);
                    out.contents.push((k, st.size, st.mtime_ns, e));
                }
            }
        }
    }
    Ok(out)
}

async fn list_objects(c: &Ctx, v2: bool) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let max = match c.q("max-keys") {
        None => 1000,
        Some(m) => m
            .parse::<i64>()
            .map_err(|_| S3Error::invalid_argument("max-keys must be a number"))?
            .clamp(0, 1000) as usize,
    };
    let prefix = c.q("prefix").unwrap_or("").to_owned();
    let delimiter = c.q("delimiter").unwrap_or("").to_owned();
    let url = match c.q("encoding-type") {
        None => false,
        Some("url") => true,
        Some(_) => return Err(S3Error::invalid_argument("encoding-type must be url")),
    };
    let token = c.q("continuation-token").map(str::to_owned);
    let start_after = c.q("start-after").unwrap_or("").to_owned();
    let marker =
        if v2 {
            match &token {
                Some(t) => String::from_utf8(tess_s3::b64::decode(t).ok_or_else(|| {
                    S3Error::invalid_argument("the continuation token is not valid")
                })?)
                .map_err(|_| S3Error::invalid_argument("the continuation token is not valid"))?,
                None => start_after.clone(),
            }
        } else {
            c.q("marker").unwrap_or("").to_owned()
        };
    let (any, cache) = (c.st.any_fs, c.st.cache.clone());
    let (pf, dl, mk) = (prefix.clone(), delimiter.clone(), marker.clone());
    let l = as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        list_tree(
            &b,
            &cache,
            Params {
                prefix: &pf,
                delimiter: &dl,
                marker: &mk,
                max,
            },
        )
    })
    .await?;
    let enc = |s: &str| {
        if url {
            tess_s3::uri::encode(s, false)
        } else {
            s.to_owned()
        }
    };
    let mut x = format!(
        "{HEADER}<ListBucketResult xmlns=\"{NS}\">{}{}{}<IsTruncated>{}</IsTruncated>",
        elem("Name", c.bucket_name()),
        // ListObjects (V1) answers the prefix as given: clients decode it
        // only in V2 answers.
        elem("Prefix", &if v2 { enc(&prefix) } else { prefix.clone() }),
        elem("MaxKeys", &max.to_string()),
        l.truncated
    );
    if !delimiter.is_empty() {
        x.push_str(&elem("Delimiter", &enc(&delimiter)));
    }
    if url {
        x.push_str("<EncodingType>url</EncodingType>");
    }
    let fetch_owner = !v2 || c.q("fetch-owner") == Some("true");
    if v2 {
        x.push_str(&elem(
            "KeyCount",
            &(l.contents.len() + l.prefixes.len()).to_string(),
        ));
        if let Some(t) = &token {
            x.push_str(&elem("ContinuationToken", t));
        }
        if !start_after.is_empty() {
            x.push_str(&elem("StartAfter", &enc(&start_after)));
        }
        if let Some(n) = &l.next {
            x.push_str(&elem(
                "NextContinuationToken",
                &tess_s3::b64::encode(n.as_bytes()),
            ));
        }
    } else {
        x.push_str(&elem("Marker", &enc(&marker)));
        if let Some(n) = &l.next {
            x.push_str(&elem("NextMarker", &enc(n)));
        }
    }
    for (k, size, mtime, etag) in &l.contents {
        x.push_str(&format!(
            "<Contents>{}{}{}{}<StorageClass>STANDARD</StorageClass>{}</Contents>",
            elem("Key", &enc(k)),
            elem("LastModified", &iso(*mtime)),
            elem("ETag", &quoted(etag)),
            elem("Size", &size.to_string()),
            if fetch_owner {
                owner_xml(c)
            } else {
                String::new()
            }
        ));
    }
    for p in &l.prefixes {
        x.push_str(&format!(
            "<CommonPrefixes>{}</CommonPrefixes>",
            elem("Prefix", &enc(p))
        ));
    }
    x.push_str("</ListBucketResult>");
    Ok(xml_response(200, x))
}

// ---------------------------------------------------------------- objects

/// What was received of an upload.
struct Received {
    file: NewFile,
    md5: [u8; 16],
    sum: Option<(Algo, Vec<u8>)>,
    trailers: Vec<(String, String)>,
}

/// The checksum a request carries: its algorithm and the value in a
/// header, or the algorithm with the value to come in a trailer, or only
/// the algorithm to compute.
fn wanted_checksum(c: &Ctx) -> Result<(Option<Algo>, Option<String>), S3Error> {
    for a in ALL {
        if let Some(v) = c.h(a.header()) {
            return Ok((Some(a), Some(v.to_owned())));
        }
    }
    if let Some(t) = c.h("x-amz-trailer") {
        let a = Algo::from_header(t.trim())
            .ok_or_else(|| S3Error::invalid_argument(format!("unknown trailer {t}")))?;
        return Ok((Some(a), None));
    }
    if let Some(n) = c
        .h("x-amz-sdk-checksum-algorithm")
        .or_else(|| c.h("x-amz-checksum-algorithm"))
    {
        let a = Algo::from_name(n)
            .ok_or_else(|| S3Error::invalid_argument(format!("unknown checksum algorithm {n}")))?;
        return Ok((Some(a), None));
    }
    Ok((None, None))
}

/// Receive the request body into a new file in directory `dir` of the
/// bucket at `path`, hashing it on the way.
async fn receive(
    c: &mut Ctx,
    path: String,
    dir: Vec<String>,
    algo: Option<Algo>,
) -> Result<Received, S3Error> {
    let any = c.st.any_fs;
    let nf = as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        let segs: Vec<&str> = dir.iter().map(String::as_str).collect();
        let d = b.make_dir(&segs).map_err(|e| s3err(e, enoent_key))?;
        fsops::create_tmp(d).map_err(|e| s3err(e, enoent_key))
    })
    .await?;
    let (tx, mut rx) = mpsc::channel::<Bytes>(8);
    let writer = tokio::task::spawn_blocking(move || {
        let mut nf = nf;
        let mut md5 = Md5Hasher::default();
        let mut sum = algo.map(Hasher::new);
        let mut buf: Vec<u8> = Vec::with_capacity(1 << 20);
        let write = |f: &mut File, b: &mut Vec<u8>| -> Result<(), S3Error> {
            f.write_all(b).map_err(|e| {
                s3err(
                    Errno::from_io_error(&e).unwrap_or(Errno::IO),
                    S3Error::internal,
                )
            })?;
            b.clear();
            Ok(())
        };
        while let Some(b) = rx.blocking_recv() {
            md5.update(&b);
            if let Some(s) = sum.as_mut() {
                s.update(&b);
            }
            buf.extend_from_slice(&b);
            if buf.len() >= 1 << 20 {
                write(&mut nf.file, &mut buf)?;
            }
        }
        write(&mut nf.file, &mut buf)?;
        Ok::<_, S3Error>((nf, md5.finish(), sum.map(|s| (s.algo(), s.finish()))))
    });
    let mut r = c.body_reader();
    let mut size = 0u64;
    let fed = async {
        while let Some(b) = r.next().await? {
            size += b.len() as u64;
            if size > MAX_PUT {
                return Err(S3Error::entity_too_large());
            }
            if tx.send(b).await.is_err() {
                break;
            }
        }
        Ok(())
    }
    .await;
    drop(tx);
    let written = writer.await.map_err(|_| S3Error::internal())?;
    fed?;
    let (file, md5, sum) = written?;
    let trailers = r.finish()?;
    Ok(Received {
        file,
        md5,
        sum,
        trailers,
    })
}

/// Check `Content-MD5` and the checksum against what was received; the
/// checksum to store.
fn check_digests(
    c: &Ctx,
    r: &Received,
    header_value: Option<String>,
) -> Result<Option<Checksum>, S3Error> {
    if let Some(m) = c.h("content-md5") {
        let want = tess_s3::b64::decode(m)
            .filter(|b| b.len() == 16)
            .ok_or_else(S3Error::invalid_digest)?;
        if !tess_s3::ct_eq(&want, &r.md5) {
            return Err(S3Error::bad_digest());
        }
    }
    let Some((a, got)) = &r.sum else {
        return Ok(None);
    };
    let given = header_value.or_else(|| {
        r.trailers
            .iter()
            .find(|(k, _)| k == a.header())
            .map(|(_, v)| v.clone())
    });
    if let Some(v) = given {
        // A malformed value can't match: S3 answers BadDigest.
        let want = checksum::parse(*a, &v).ok_or_else(S3Error::bad_digest)?;
        if want != *got {
            return Err(S3Error::bad_digest().with_message(format!(
                "The {} you specified did not match the calculated checksum.",
                a.name()
            )));
        }
    }
    Ok(Some(Checksum {
        algo: *a,
        value: tess_s3::b64::encode(got),
        full: true,
    }))
}

/// Write the record, make the file durable and publish it as `name`.
fn finish_file(
    nf: NewFile,
    mut rec: Record,
    name: &str,
    noreplace: bool,
) -> Result<Record, S3Error> {
    let st = fsops::stat(&nf.file).map_err(|e| s3err(e, S3Error::internal))?;
    rec.size = st.size;
    rec.mtime_ns = st.mtime_ns;
    fsops::set_record(&nf.file, &rec).map_err(|e| s3err(e, S3Error::internal))?;
    rustix::fs::fsync(&nf.file).map_err(|e| s3err(e, S3Error::internal))?;
    nf.publish(name, noreplace).map_err(|e| match e {
        Errno::EXIST if noreplace => S3Error::precondition_failed(),
        e => s3err(e, enoent_key),
    })?;
    Ok(rec)
}

/// Write the record (a new version id where versioning is enabled), make
/// the file durable and publish it as the current version of
/// `parents/name` (§18a.11).
#[allow(clippy::too_many_arguments)]
fn finish_object(
    b: &Bucket,
    cache: &fsops::DirCache,
    nf: NewFile,
    mut rec: Record,
    parents: &[&str],
    name: &str,
    mode: Mode,
    noreplace: bool,
) -> Result<Record, S3Error> {
    let st = fsops::stat(&nf.file).map_err(|e| s3err(e, S3Error::internal))?;
    rec.size = st.size;
    rec.mtime_ns = st.mtime_ns;
    // Chosen beforehand when the answer had to name it first.
    rec.version = match mode {
        Mode::Enabled if !rec.version.is_empty() => rec.version,
        Mode::Enabled => versions::new_vid(),
        _ => String::new(),
    };
    fsops::set_record(&nf.file, &rec).map_err(|e| s3err(e, S3Error::internal))?;
    rustix::fs::fsync(&nf.file).map_err(|e| s3err(e, S3Error::internal))?;
    versions::publish(b, nf, &rec, parents, name, mode, noreplace)?;
    if let Ok(dir_fd) = b.dir(parents) {
        cache.note_put(&dir_fd, name, false);
    }
    Ok(rec)
}

/// The id of a version about to be written (empty: `null`).
fn new_version(mode: Mode) -> String {
    if mode == Mode::Enabled {
        versions::new_vid()
    } else {
        String::new()
    }
}

/// Name the version a long answer will write in its headers: a write
/// names its version where versioning is enabled only (S3 names no `null`
/// version it writes).
fn with_version(mut r: Res, mode: Mode, vid: &str) -> Res {
    if mode == Mode::Enabled
        && let Ok(h) = hyper::header::HeaderValue::from_str(vid)
    {
        r.headers_mut().insert("x-amz-version-id", h);
    }
    r
}

/// `x-amz-version-id` of a versioned bucket's object.
fn version_header(mode: Mode, rec: Option<&Record>, h: &mut Vec<(&'static str, String)>) {
    if mode != Mode::Off {
        h.push((
            "x-amz-version-id",
            rec.map_or("null", versions::vid_of).to_owned(),
        ));
    }
}

/// `x-amz-expiration` of a current object under an expiration rule
/// (§18a.12): the earliest date a rule gives it, and that rule.
fn expiration_header(
    c: &Ctx,
    size: u64,
    tags: &tess_s3::tagging::Tags,
    mtime_ns: i64,
    h: &mut Vec<(&'static str, String)>,
) {
    let Some(b) = c.conf.bucket(c.bucket_name()) else {
        return;
    };
    if b.lifecycle.is_empty() {
        return;
    }
    let Ok(rules) = tess_s3::lifecycle::parse(b.lifecycle.as_bytes()) else {
        return;
    };
    let mtime = mtime_ns.div_euclid(1_000_000_000);
    let first = rules
        .iter()
        .filter(|r| r.matches(c.key(), size, tags))
        .filter_map(|r| r.expiry(mtime).map(|t| (t, &r.id)))
        .min_by_key(|(t, _)| *t);
    if let Some((t, id)) = first {
        h.push((
            "x-amz-expiration",
            format!("expiry-date=\"{}\", rule-id=\"{id}\"", time::http_date(t)),
        ));
    }
}

/// The tags of `x-amz-tagging`, if given.
fn header_tags(c: &Ctx) -> Result<tess_s3::tagging::Tags, S3Error> {
    match c.h("x-amz-tagging") {
        Some(t) => tess_s3::tagging::from_header(t),
        None => Ok(Vec::new()),
    }
}

async fn put_object(c: &mut Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let k = c.key().to_owned();
    let parsed = key::parse(&k)?;
    if c.h("if-match").is_some() {
        return Err(S3Error::not_implemented().with_message("conditional writes with If-Match"));
    }
    let noreplace = match c.h("if-none-match") {
        None => false,
        Some("*") => true,
        Some(_) => {
            return Err(S3Error::not_implemented().with_message("If-None-Match other than *"));
        }
    };
    let headers = meta::from_request(&c.headers)?;
    if parsed.dir {
        // Read some of it, for the error to say what is wrong.
        let body = c.read_all(64 << 10).await.map_err(|e| {
            if e.message.contains("too large") {
                S3Error::invalid_request("a key ending in / names a directory and can't hold data")
            } else {
                e
            }
        })?;
        if !body.is_empty() {
            return Err(S3Error::invalid_request(
                "a key ending in / names a directory and can't hold data",
            ));
        }
        let segs: Vec<String> = parsed.segments.iter().map(|s| (*s).to_owned()).collect();
        let any = c.st.any_fs;
        as_user(&c.ident, move || {
            let b = open_bucket(&path, any)?;
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            b.make_dir(&refs).map_err(|e| s3err(e, enoent_key))?;
            let d = b
                .open(&fsops::join(&refs), OFlags::RDONLY | OFlags::DIRECTORY)
                .map_err(|e| s3err(e, enoent_key))?;
            let rec = Record {
                etag: EMPTY_ETAG.into(),
                headers,
                dir: true,
                ..Record::default()
            };
            fsops::set_record(&d, &rec).map_err(|e| s3err(e, S3Error::internal))
        })
        .await?;
        return Ok(response(
            200,
            &[("etag", quoted(EMPTY_ETAG))],
            body::empty(),
        ));
    }
    let dir: Vec<String> = parsed.parents().iter().map(|s| (*s).to_owned()).collect();
    let name = parsed.name().unwrap_or_default().to_owned();
    if c.h("content-length").is_none()
        && c.h("x-amz-decoded-content-length").is_none()
        && c.h("transfer-encoding").is_none()
    {
        return Err(S3Error::missing_content_length());
    }
    let (algo, value) = wanted_checksum(c)?;
    let tags = header_tags(c)?;
    let (mode, any, p2, d2) = (c.mode(), c.st.any_fs, path.clone(), dir.clone());
    let r = receive(c, path, dir, algo).await?;
    let sum = check_digests(c, &r, value)?;
    let rec = Record {
        etag: tess_s3::hex(&r.md5),
        headers,
        checksum: sum.clone(),
        tags,
        ..Record::default()
    };
    let cache = c.st.cache.clone();
    let rec = as_user(&c.ident, move || {
        let b = open_bucket(&p2, any)?;
        let segs: Vec<&str> = d2.iter().map(String::as_str).collect();
        finish_object(&b, &cache, r.file, rec, &segs, &name, mode, noreplace)
    })
    .await?;
    let mut h = vec![("etag", quoted(&rec.etag))];
    if mode == Mode::Enabled {
        h.push(("x-amz-version-id", rec.version.clone()));
    }
    expiration_header(c, rec.size, &rec.tags, rec.mtime_ns, &mut h);
    if let Some(s) = &sum {
        h.push((s.algo.header(), s.value.clone()));
    }
    Ok(response(200, &h, body::empty()))
}

/// An object opened for reading.
struct Opened {
    file: Option<File>,
    st: Stat,
    rec: Option<Record>,
    etag: String,
    /// The version is a delete marker, or the key's latest version is one
    /// (its id): GET answers 405 or 404 with `x-amz-delete-marker`.
    marker: Option<String>,
}

/// Open object `k` (its version `vid`) of the bucket at `path`
/// (blocking, as the account).
fn open_object(path: &str, any: bool, k: &str, vid: Option<&str>) -> Result<Opened, S3Error> {
    let parsed = key::parse(k).map_err(|e| {
        if e.code == "KeyTooLongError" {
            e
        } else {
            S3Error::no_such_key()
        }
    })?;
    let b = open_bucket(path, any)?;
    let rel = fsops::join(&parsed.segments);
    if parsed.dir {
        let d = b
            .open(&rel, OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(|e| s3err(e, enoent_key))?;
        let rec = fsops::record_of(&d)
            .filter(|r| r.dir)
            .ok_or_else(S3Error::no_such_key)?;
        let mut st = fsops::stat(&d).map_err(|e| s3err(e, enoent_key))?;
        st.size = 0;
        return Ok(Opened {
            file: None,
            st,
            etag: rec.etag.clone(),
            rec: Some(rec),
            marker: None,
        });
    }
    let name = parsed.name().unwrap_or_default();
    let parents = parsed.parents();
    let current = match b.open(&rel, OFlags::RDONLY) {
        Ok(fd) => Some(fd),
        Err(Errno::NOENT) => None,
        Err(Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => return Err(S3Error::no_such_key()),
        Err(e) => return Err(s3err(e, enoent_key)),
    };
    let mut fd = None;
    if let Some(cur) = current {
        let st = fsops::stat(&cur).map_err(|e| s3err(e, enoent_key))?;
        if !st.regular {
            return Err(S3Error::no_such_key());
        }
        let rec = fsops::record_of(&cur);
        if vid.is_none_or(|v| rec.as_ref().map_or("null", versions::vid_of) == v) {
            fd = Some((cur, rec));
        }
    }
    let (fd, rec) = match (fd, vid) {
        (Some(x), _) => x,
        (None, Some(v)) => {
            let (fd, rec) = versions::open_older(&b, parents, name, v)?;
            (fd, Some(rec))
        }
        (None, None) => {
            // Deleted with a marker: 404, saying so.
            return match versions::latest_marker(&b, parents, name) {
                Some(m) => Ok(Opened {
                    file: None,
                    st: fsops::Stat {
                        size: 0,
                        mtime_ns: 0,
                        ino: 0,
                        dir: false,
                        regular: true,
                    },
                    rec: None,
                    etag: String::new(),
                    marker: Some(m),
                }),
                None => Err(S3Error::no_such_key()),
            };
        }
    };
    let st = fsops::stat(&fd).map_err(|e| s3err(e, enoent_key))?;
    if rec.as_ref().is_some_and(|r| r.delete_marker) {
        let vid = rec.as_ref().map_or("null", versions::vid_of).to_owned();
        return Ok(Opened {
            file: None,
            st,
            rec,
            etag: String::new(),
            marker: Some(vid),
        });
    }
    let etag = fsops::etag(rec.as_ref(), &st);
    Ok(Opened {
        file: Some(File::from(fd)),
        st,
        rec,
        etag,
        marker: None,
    })
}

/// Headers describing an object.
fn object_headers(c: &Ctx, o: &Opened, whole: bool) -> Vec<(&'static str, String)> {
    let mut h: Vec<(&'static str, String)> = vec![
        ("etag", quoted(&o.etag)),
        ("last-modified", http_date(o.st.mtime_ns)),
        ("accept-ranges", "bytes".into()),
    ];
    let rec = o.rec.as_ref();
    let mut typed = false;
    for (k, v) in rec.map(|r| r.headers.as_slice()).unwrap_or_default() {
        if let Some(n) = meta::STORED_HEADERS.iter().find(|s| **s == k.as_str()) {
            typed |= *n == "content-type";
            h.push((n, v.clone()));
        }
    }
    if !typed {
        h.push(("content-type", "binary/octet-stream".into()));
    }
    version_header(c.mode(), rec, &mut h);
    if c.vid().is_none() {
        let tags = rec.map(|r| r.tags.clone()).unwrap_or_default();
        expiration_header(c, o.st.size, &tags, o.st.mtime_ns, &mut h);
    }
    if let Some(r) = rec.filter(|r| !r.tags.is_empty()) {
        h.push(("x-amz-tagging-count", r.tags.len().to_string()));
    }
    for (q, name) in [
        ("response-content-type", "content-type"),
        ("response-content-language", "content-language"),
        ("response-expires", "expires"),
        ("response-cache-control", "cache-control"),
        ("response-content-disposition", "content-disposition"),
        ("response-content-encoding", "content-encoding"),
    ] {
        if let Some(v) = c.q(q) {
            h.retain(|(k, _)| *k != name);
            h.push((name, v.to_owned()));
        }
    }
    if whole
        && c.h("x-amz-checksum-mode")
            .is_some_and(|m| m.eq_ignore_ascii_case("ENABLED"))
        && let Some(s) = rec.and_then(|r| r.checksum.as_ref())
        && rec.is_some_and(|r| r.size == o.st.size && r.mtime_ns == o.st.mtime_ns)
    {
        h.push((s.algo.header(), s.value.clone()));
        h.push(("x-amz-checksum-type", s.kind().into()));
    }
    h
}

async fn get_object(c: &Ctx, head: bool) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let k = c.key().to_owned();
    let any = c.st.any_fs;
    let vid = c.vid().map(str::to_owned);
    let o = as_user(&c.ident, move || {
        open_object(&path, any, &k, vid.as_deref())
    })
    .await?;
    if let Some(m) = &o.marker {
        // A delete marker: asked for by id, 405; the latest, 404.
        let h = [
            ("x-amz-delete-marker", "true".to_owned()),
            ("x-amz-version-id", m.clone()),
        ];
        let e = if c.vid().is_some() {
            S3Error::method_not_allowed()
        } else {
            S3Error::no_such_key()
        };
        let mut r = if head {
            response(e.status, &h, body::empty())
        } else {
            response(
                e.status,
                &h,
                body::full(e.to_xml(&format!("/{}/{}", c.bucket_name(), c.key()), &c.rid)),
            )
        };
        if !head && let Ok(v) = hyper::header::HeaderValue::from_str("application/xml") {
            r.headers_mut().insert("content-type", v);
        }
        return Ok(r);
    }
    let conds = Conditions {
        if_match: c.h("if-match"),
        if_none_match: c.h("if-none-match"),
        if_modified_since: c.h("if-modified-since"),
        if_unmodified_since: c.h("if-unmodified-since"),
    };
    if let Err(e) = cond::check(
        &conds,
        &o.etag,
        o.st.mtime_ns.div_euclid(1_000_000_000),
        true,
    ) {
        if e.status == 304 {
            let h = [
                ("etag", quoted(&o.etag)),
                ("last-modified", http_date(o.st.mtime_ns)),
            ];
            return Ok(response(304, &h, body::empty()));
        }
        return Err(e);
    }
    let size = o.st.size;
    // One part of a multipart object (`partNumber`): its byte range, from
    // the part sizes kept with the object while its content is the one
    // they describe.
    let parts: &[u64] = o
        .rec
        .as_ref()
        .filter(|r| r.size == size && r.mtime_ns == o.st.mtime_ns)
        .map(|r| r.parts.as_slice())
        .unwrap_or_default();
    let mut part_range = None;
    if let Some(p) = c.q("partNumber") {
        let n = p
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_PARTS as usize).contains(n))
            .ok_or_else(|| {
                S3Error::invalid_argument(
                    "Part number must be an integer between 1 and 10000, inclusive",
                )
            })?;
        if c.h("range").is_some() {
            return Err(S3Error::invalid_request(
                "Cannot specify both Range header and partNumber query parameter",
            ));
        }
        if parts.is_empty() {
            if n != 1 {
                return Err(S3Error::invalid_part_number());
            }
        } else {
            let first: u64 = parts.iter().take(n - 1).sum();
            let len = *parts.get(n - 1).ok_or_else(S3Error::invalid_part_number)?;
            part_range = Some((first, len, parts.len()));
        }
    }
    let range = match part_range {
        Some((first, len, _)) if len > 0 => Some((first, first + len - 1)),
        Some(_) => None,
        None => cond::range(c.h("range"), size)?,
    };
    let mut h = object_headers(c, &o, range.is_none());
    if let Some((_, _, count)) = part_range {
        h.push(("x-amz-mp-parts-count", count.to_string()));
    }
    for (k, v) in o.rec.iter().flat_map(|r| r.user_meta()) {
        // User metadata names are dynamic.
        h.push((leak_name(k), v.clone()));
    }
    let (status, first, len) = match range {
        Some((a, b)) => {
            h.push(("content-range", format!("bytes {a}-{b}/{size}")));
            (206, a, b - a + 1)
        }
        None => (200, 0, size),
    };
    h.push(("content-length", len.to_string()));
    if head || len == 0 {
        return Ok(response(status, &h, body::empty()));
    }
    let Some(file) = o.file else {
        return Ok(response(status, &h, body::empty()));
    };
    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(4);
    let metrics = c.st.metrics.clone();
    tokio::task::spawn_blocking(move || {
        let mut off = first;
        let end = first + len;
        while off < end {
            let n = usize::try_from((end - off).min(1 << 20)).unwrap_or(1 << 20);
            let mut buf = vec![0u8; n];
            let got = match file.read_at(&mut buf, off) {
                Ok(0) => Err(std::io::Error::other("the object shrank while it was read")),
                Ok(g) => Ok(g),
                Err(e) => Err(e),
            };
            match got {
                Ok(g) => {
                    buf.truncate(g);
                    off += g as u64;
                    metrics
                        .sent
                        .fetch_add(g as u64, std::sync::atomic::Ordering::Relaxed);
                    if tx.blocking_send(Ok(Bytes::from(buf))).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    return;
                }
            }
        }
    });
    Ok(response(
        status,
        &h,
        ChannelBody::new(rx, Some(len)).boxed(),
    ))
}

/// Header names of user metadata, kept for the response (a set bounded by
/// what clients store, interned).
fn leak_name(k: &str) -> &'static str {
    use std::collections::HashSet;
    use std::sync::Mutex;
    static NAMES: Mutex<Option<HashSet<&'static str>>> = Mutex::new(None);
    let mut g = match NAMES.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let set = g.get_or_insert_with(HashSet::new);
    if let Some(n) = set.get(k) {
        return n;
    }
    if set.len() > 100_000 {
        return "x-amz-meta-dropped";
    }
    let n: &'static str = Box::leak(k.to_owned().into_boxed_str());
    set.insert(n);
    n
}

/// Delete object `k`: its file (or directory object's mark), then the
/// directories it leaves empty.
pub(crate) fn delete_key(b: &Bucket, k: &str) -> Result<(), S3Error> {
    let parsed = match key::parse(k) {
        Ok(p) => p,
        Err(e) if e.code == "KeyTooLongError" => return Err(e),
        Err(_) => return Ok(()),
    };
    let segs = parsed.segments.clone();
    let Some((name, parents)) = segs.split_last() else {
        return Ok(());
    };
    let parent = match b.dir(parents) {
        Ok(d) => d,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
        Err(e) => return Err(s3err(e, enoent_key)),
    };
    if parsed.dir {
        if !fsops::record_at(&parent, name).is_some_and(|r| r.dir) {
            return Ok(());
        }
        match rustix::fs::unlinkat(&parent, *name, AtFlags::REMOVEDIR) {
            Ok(()) => {}
            Err(Errno::NOTEMPTY | Errno::EXIST) => {
                // Objects below it stay: only the mark goes.
                let d = b
                    .open(&fsops::join(&segs), OFlags::RDONLY | OFlags::DIRECTORY)
                    .map_err(|e| s3err(e, enoent_key))?;
                let _ = rustix::fs::fremovexattr(&d, meta::XATTR);
                return Ok(());
            }
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(s3err(e, enoent_key)),
        }
    } else {
        match rustix::fs::unlinkat(&parent, *name, AtFlags::empty()) {
            Ok(()) => {}
            Err(Errno::NOENT | Errno::ISDIR | Errno::NOTDIR | Errno::PERM)
                if fsops::stat_at(&parent, name).map_or(true, |s| s.dir) =>
            {
                return Ok(());
            }
            Err(e) => return Err(s3err(e, enoent_key)),
        }
    }
    fsops::prune(b, parents);
    Ok(())
}

/// Delete key `k` (version `vid`) in a bucket with versioning `mode`.
fn delete_versioned(
    b: &Bucket,
    k: &str,
    mode: Mode,
    vid: Option<&str>,
) -> Result<versions::Deleted, S3Error> {
    if mode == Mode::Off && vid.is_none_or(|v| v == "null") {
        delete_key(b, k)?;
        return Ok(versions::Deleted::default());
    }
    let parsed = match key::parse(k) {
        Ok(p) if !p.dir => p,
        Ok(_) => {
            delete_key(b, k)?;
            return Ok(versions::Deleted::default());
        }
        Err(e) if e.code == "KeyTooLongError" => return Err(e),
        Err(_) => return Ok(versions::Deleted::default()),
    };
    versions::delete(
        b,
        parsed.parents(),
        parsed.name().unwrap_or_default(),
        mode,
        vid,
    )
}

async fn delete_object(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let k = c.key().to_owned();
    let (any, mode, vid, cache) = (
        c.st.any_fs,
        c.mode(),
        c.vid().map(str::to_owned),
        c.st.cache.clone(),
    );
    let d = as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        let res = delete_versioned(&b, &k, mode, vid.as_deref())?;
        if let Ok(parsed) = key::parse(&k)
            && let Some(leaf) = parsed.name()
            && let Ok(dir_fd) = b.dir(parsed.parents())
        {
            cache.note_delete(&dir_fd, leaf, parsed.dir);
        }
        Ok(res)
    })
    .await?;
    let mut h = Vec::new();
    if let Some(v) = d.vid {
        h.push(("x-amz-version-id", v));
    }
    if d.marker {
        h.push(("x-amz-delete-marker", "true".to_owned()));
    }
    Ok(response(204, &h, body::empty()))
}

async fn delete_objects(c: &mut Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let doc = c.read_all(xml::MAX_DOC).await?;
    let root = xml::parse(&doc)?;
    if root.name != "Delete" {
        return Err(S3Error::malformed_xml());
    }
    let quiet = root
        .text_of("Quiet")
        .is_some_and(|q| q.eq_ignore_ascii_case("true"));
    let keys: Vec<(String, Option<String>)> = root
        .children_named("Object")
        .filter_map(|o| {
            o.child("Key")
                .map(|k| (k.text.clone(), o.text_of("VersionId").map(str::to_owned)))
        })
        .collect();
    if keys.is_empty() || keys.len() > 1000 {
        return Err(S3Error::malformed_xml());
    }
    // Each key is authorized as a DeleteObject of its own.
    let allowed: Vec<Result<(), S3Error>> = keys
        .iter()
        .map(|(k, v)| {
            let action = if v.is_some() {
                "s3:DeleteObjectVersion"
            } else {
                "s3:DeleteObject"
            };
            c.authorized(c.bucket_name(), action, Some(k)).map(|_| ())
        })
        .collect();
    let (any, mode, cache) = (c.st.any_fs, c.mode(), c.st.cache.clone());
    let results = as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        Ok(keys
            .into_iter()
            .zip(allowed)
            .map(|((k, v), ok)| {
                let r = ok.and_then(|()| {
                    let res = delete_versioned(&b, &k, mode, v.as_deref())?;
                    if let Ok(parsed) = key::parse(&k)
                        && let Some(leaf) = parsed.name()
                        && let Ok(dir_fd) = b.dir(parsed.parents())
                    {
                        cache.note_delete(&dir_fd, leaf, parsed.dir);
                    }
                    Ok(res)
                });
                (k, r)
            })
            .collect::<Vec<_>>())
    })
    .await?;
    let mut x = format!("{HEADER}<DeleteResult xmlns=\"{NS}\">");
    for (k, r) in results {
        match r {
            Ok(d) if !quiet => {
                x.push_str("<Deleted>");
                x.push_str(&elem("Key", &k));
                if let Some(v) = &d.vid {
                    if d.marker {
                        x.push_str("<DeleteMarker>true</DeleteMarker>");
                        x.push_str(&elem("DeleteMarkerVersionId", v));
                    } else {
                        x.push_str(&elem("VersionId", v));
                    }
                }
                x.push_str("</Deleted>");
            }
            Ok(_) => {}
            Err(e) => x.push_str(&format!(
                "<Error>{}{}{}</Error>",
                elem("Key", &k),
                elem("Code", e.code),
                elem("Message", &e.message)
            )),
        }
    }
    x.push_str("</DeleteResult>");
    Ok(xml_response(200, x))
}

/// Copy `len` bytes of `src` from `off` to `dst`, hashing them.
fn copy_hashing(
    src: &File,
    mut off: u64,
    len: u64,
    dst: &mut File,
    algo: Option<Algo>,
) -> Result<([u8; 16], Option<Vec<u8>>), S3Error> {
    let mut md5 = Md5Hasher::default();
    let mut sum = algo.map(Hasher::new);
    let mut buf = vec![0u8; 1 << 20];
    let end = off + len;
    let io = |e: std::io::Error| {
        s3err(
            Errno::from_io_error(&e).unwrap_or(Errno::IO),
            S3Error::internal,
        )
    };
    while off < end {
        let want = usize::try_from((end - off).min(buf.len() as u64)).unwrap_or(buf.len());
        let b = buf.get_mut(..want).unwrap_or_default();
        let n = src.read_at(b, off).map_err(io)?;
        if n == 0 {
            return Err(S3Error::internal().with_message("the source shrank while it was copied"));
        }
        let d = b.get(..n).unwrap_or_default();
        md5.update(d);
        if let Some(s) = sum.as_mut() {
            s.update(d);
        }
        dst.write_all(d).map_err(io)?;
        off += n as u64;
    }
    Ok((md5.finish(), sum.map(Hasher::finish)))
}

/// Source of a copy: its bucket's path, the opened object and its
/// checked conditions.
async fn open_copy_source(c: &Ctx) -> Result<(String, String, Opened), S3Error> {
    let (sb, sk, vid) = tess_s3::req::copy_source(c.h("x-amz-copy-source").unwrap_or(""))?;
    let action = if vid.is_some() {
        "s3:GetObjectVersion"
    } else {
        "s3:GetObject"
    };
    let spath = c.authorized(&sb, action, Some(&sk))?;
    let any = c.st.any_fs;
    let k = sk.clone();
    let o = as_user(&c.ident, move || {
        open_object(&spath, any, &k, vid.as_deref())
    })
    .await?;
    if o.marker.is_some() {
        return Err(
            if c.h("x-amz-copy-source")
                .is_some_and(|s| s.contains("versionId="))
            {
                S3Error::invalid_request(
                    "The source of a copy request may not specifically refer to a delete marker by version id.",
                )
            } else {
                S3Error::no_such_key()
            },
        );
    }
    let conds = Conditions {
        if_match: c.h("x-amz-copy-source-if-match"),
        if_none_match: c.h("x-amz-copy-source-if-none-match"),
        if_modified_since: c.h("x-amz-copy-source-if-modified-since"),
        if_unmodified_since: c.h("x-amz-copy-source-if-unmodified-since"),
    };
    cond::check(
        &conds,
        &o.etag,
        o.st.mtime_ns.div_euclid(1_000_000_000),
        false,
    )
    .map_err(|_| S3Error::precondition_failed())?;
    Ok((sb, sk, o))
}

async fn copy_object(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let mode = c.mode();
    let vid = new_version(mode);
    let k = c.key().to_owned();
    let parsed = key::parse(&k)?;
    if parsed.dir {
        return Err(S3Error::invalid_request(
            "can't copy onto a directory object",
        ));
    }
    let (sb, sk, src) = open_copy_source(c).await?;
    let replace = match c.h("x-amz-metadata-directive") {
        None | Some("COPY") => false,
        Some("REPLACE") => true,
        Some(_) => {
            return Err(S3Error::invalid_argument(
                "x-amz-metadata-directive must be COPY or REPLACE",
            ));
        }
    };
    if sb == c.bucket_name() && sk == k && !replace {
        return Err(S3Error::invalid_request(
            "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.",
        ));
    }
    let headers = if replace {
        meta::from_request(&c.headers)?
    } else {
        src.rec
            .as_ref()
            .map(|r| r.headers.clone())
            .unwrap_or_default()
    };
    let tags = match c.h("x-amz-tagging-directive") {
        None | Some("COPY") => src.rec.as_ref().map(|r| r.tags.clone()).unwrap_or_default(),
        Some("REPLACE") => header_tags(c)?,
        Some(_) => {
            return Err(S3Error::invalid_argument(
                "x-amz-tagging-directive must be COPY or REPLACE",
            ));
        }
    };
    let algo = match c.h("x-amz-checksum-algorithm") {
        Some(n) => Some(
            Algo::from_name(n)
                .ok_or_else(|| S3Error::invalid_argument("unknown checksum algorithm"))?,
        ),
        None => None,
    };
    let dir: Vec<String> = parsed.parents().iter().map(|s| (*s).to_owned()).collect();
    let name = parsed.name().unwrap_or_default().to_owned();
    let (ident, any, cache) = (c.ident.clone(), c.st.any_fs, c.st.cache.clone());
    let Some(sfile) = src.file else {
        return Err(S3Error::invalid_request("can't copy a directory object"));
    };
    let size = src.st.size;
    if size > MAX_PUT {
        return Err(S3Error::invalid_request(
            "objects over 5 GiB are copied with UploadPartCopy",
        ));
    }
    let vh = vid.clone();
    Ok(with_version(
        long_response(
            c.rid.clone(),
            format!("/{}/{k}", c.bucket_name()),
            move || {
                crate::ident::as_user(&ident, move || {
                    let b = open_bucket(&path, any)?;
                    let segs: Vec<&str> = dir.iter().map(String::as_str).collect();
                    let d = b.make_dir(&segs).map_err(|e| s3err(e, enoent_key))?;
                    let mut nf = fsops::create_tmp(d).map_err(|e| s3err(e, enoent_key))?;
                    let (md5, sum) = copy_hashing(&sfile, 0, size, &mut nf.file, algo)?;
                    let checksum = sum.map(|s| Checksum {
                        algo: algo.unwrap_or(Algo::Crc32),
                        value: tess_s3::b64::encode(&s),
                        full: true,
                    });
                    let rec = Record {
                        etag: tess_s3::hex(&md5),
                        headers,
                        checksum: checksum.clone(),
                        tags,
                        version: vid,
                        ..Record::default()
                    };
                    let rec = finish_object(&b, &cache, nf, rec, &segs, &name, mode, false)?;
                    let mut x = format!(
                        "<CopyObjectResult xmlns=\"{NS}\">{}{}",
                        elem("LastModified", &iso(rec.mtime_ns)),
                        elem("ETag", &quoted(&rec.etag))
                    );
                    if let Some(s) = checksum {
                        x.push_str(&elem(s.algo.xml(), &s.value));
                    }
                    x.push_str("</CopyObjectResult>");
                    Ok(x)
                })?
            },
        ),
        mode,
        &vh,
    ))
}

// ---------------------------------------------------------------- multipart

/// What CreateMultipartUpload recorded.
#[derive(Debug, Clone, Default)]
pub(crate) struct UploadInfo {
    pub(crate) key: String,
    pub(crate) initiated: i64,
    algo: Option<Algo>,
    full: bool,
    headers: Vec<(String, String)>,
    tags: tess_s3::tagging::Tags,
}

impl UploadInfo {
    fn encode(&self) -> String {
        let mut s = format!("key: {}\ninitiated: {}\n", self.key, self.initiated);
        if let Some(a) = self.algo {
            s.push_str(&format!(
                "checksum-algorithm: {}\nchecksum-type: {}\n",
                a.name(),
                if self.full {
                    "FULL_OBJECT"
                } else {
                    "COMPOSITE"
                }
            ));
        }
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\n"));
        }
        for (k, v) in &self.tags {
            s.push_str(&format!("tag: {}\n", tess_s3::tagging::encode(k, v)));
        }
        s
    }

    fn parse(t: &str) -> Self {
        let mut u = Self::default();
        let rec = Record::parse(t.as_bytes());
        u.headers = rec.headers;
        u.tags = rec.tags;
        for line in t.lines() {
            let Some((k, v)) = line.split_once(": ") else {
                continue;
            };
            match k {
                "key" => u.key = v.to_owned(),
                "initiated" => u.initiated = v.parse().unwrap_or(0),
                "checksum-algorithm" => u.algo = Algo::from_name(v),
                "checksum-type" => u.full = v == "FULL_OBJECT",
                _ => {}
            }
        }
        u
    }
}

pub(crate) fn upload_segs(id: &str) -> Vec<&str> {
    vec![UPLOADS[0], UPLOADS[1], id]
}

pub(crate) fn valid_upload_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

pub(crate) fn read_info(b: &Bucket, id: &str) -> Result<UploadInfo, S3Error> {
    if !valid_upload_id(id) {
        return Err(S3Error::no_such_upload());
    }
    let mut p = upload_segs(id);
    p.push("info");
    let fd = b
        .open(&fsops::join(&p), OFlags::RDONLY)
        .map_err(|e| s3err(e, S3Error::no_such_upload))?;
    let mut s = String::new();
    File::from(fd)
        .read_to_string(&mut s)
        .map_err(|_| S3Error::internal())?;
    Ok(UploadInfo::parse(&s))
}

async fn create_upload(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let k = c.key().to_owned();
    let parsed = key::parse(&k)?;
    if parsed.dir {
        return Err(S3Error::invalid_request(
            "a key ending in / names a directory and can't hold data",
        ));
    }
    let algo = match c.h("x-amz-checksum-algorithm") {
        Some(n) => Some(
            Algo::from_name(n)
                .ok_or_else(|| S3Error::invalid_argument("unknown checksum algorithm"))?,
        ),
        None => None,
    };
    let full = match (algo, c.h("x-amz-checksum-type")) {
        (Some(Algo::Crc64Nvme), None) => true,
        (_, None) => false,
        (Some(a), Some(t)) if t.eq_ignore_ascii_case("FULL_OBJECT") && a.full_object_capable() => {
            true
        }
        (Some(a), Some(t)) if t.eq_ignore_ascii_case("COMPOSITE") && a != Algo::Crc64Nvme => false,
        _ => {
            return Err(S3Error::invalid_request(
                "this checksum type is not offered with this algorithm",
            ));
        }
    };
    let info = UploadInfo {
        key: k.clone(),
        initiated: crate::server::now(),
        algo,
        full,
        headers: meta::from_request(&c.headers)?,
        tags: header_tags(c)?,
    };
    let id = fsops::random_hex(16);
    let any = c.st.any_fs;
    let uid = id.clone();
    as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        let d = b
            .make_dir(&upload_segs(&uid))
            .map_err(|e| s3err(e, S3Error::internal))?;
        let mut nf = fsops::create_tmp(d).map_err(|e| s3err(e, S3Error::internal))?;
        nf.file
            .write_all(info.encode().as_bytes())
            .map_err(|_| S3Error::internal())?;
        nf.publish("info", false)
            .map_err(|e| s3err(e, S3Error::internal))
    })
    .await?;
    let mut h = Vec::new();
    if let Some(a) = algo {
        h.push(("x-amz-checksum-algorithm", a.name().to_owned()));
        h.push((
            "x-amz-checksum-type",
            if full { "FULL_OBJECT" } else { "COMPOSITE" }.to_owned(),
        ));
        h.push(("content-type", "application/xml".to_owned()));
    } else {
        h.push(("content-type", "application/xml".to_owned()));
    }
    let x = format!(
        "{HEADER}<InitiateMultipartUploadResult xmlns=\"{NS}\">{}{}{}</InitiateMultipartUploadResult>",
        elem("Bucket", c.bucket_name()),
        elem("Key", &k),
        elem("UploadId", &id)
    );
    Ok(response(200, &h, body::full(x)))
}

fn part_number(c: &Ctx) -> Result<u32, S3Error> {
    c.q("partNumber")
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|n| (1..=MAX_PARTS).contains(n))
        .ok_or_else(|| {
            S3Error::invalid_argument(
                "Part number must be an integer between 1 and 10000, inclusive",
            )
        })
}

/// The upload's id and info, checked against the request's key.
async fn the_upload(c: &Ctx, path: &str) -> Result<(String, UploadInfo), S3Error> {
    let id = c.q("uploadId").unwrap_or("").to_owned();
    let (p, any, i) = (path.to_owned(), c.st.any_fs, id.clone());
    let info = as_user(&c.ident, move || {
        let b = open_bucket(&p, any)?;
        read_info(&b, &i)
    })
    .await?;
    if info.key != c.key() {
        return Err(S3Error::no_such_upload());
    }
    Ok((id, info))
}

async fn upload_part(c: &mut Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let n = part_number(c)?;
    let (id, info) = the_upload(c, &path).await?;
    let (algo, value) = wanted_checksum(c)?;
    if let (Some(a), Some(u)) = (algo, info.algo)
        && a != u
    {
        return Err(S3Error::invalid_request(format!(
            "the upload's checksum algorithm is {}",
            u.name()
        )));
    }
    let algo = algo.or(info.algo);
    let dir: Vec<String> = upload_segs(&id).into_iter().map(str::to_owned).collect();
    let r = receive(c, path, dir, algo).await?;
    let sum = check_digests(c, &r, value)?;
    let rec = Record {
        etag: tess_s3::hex(&r.md5),
        checksum: sum.clone(),
        ..Record::default()
    };
    let name = format!("part-{n}");
    let rec = as_user(&c.ident, move || finish_file(r.file, rec, &name, false)).await?;
    let mut h = vec![("etag", quoted(&rec.etag))];
    if let Some(s) = &sum {
        h.push((s.algo.header(), s.value.clone()));
    }
    Ok(response(200, &h, body::empty()))
}

async fn upload_part_copy(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let n = part_number(c)?;
    let (id, info) = the_upload(c, &path).await?;
    let (_, _, src) = open_copy_source(c).await?;
    let size = src.st.size;
    let (first, len) = match c.h("x-amz-copy-source-range") {
        None => (0, size),
        Some(r) => {
            // A part's range must lie within the source.
            let whole = r
                .trim()
                .strip_prefix("bytes=")
                .and_then(|s| s.split_once('-'))
                .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)))
                .filter(|(a, b)| a <= b);
            match whole {
                Some((a, b)) if b < size => (a, b - a + 1),
                Some(_) => {
                    return Err(S3Error::invalid_range().with_message(format!(
                        "Range specified is not valid for source object of size: {size}"
                    )));
                }
                None => {
                    return Err(S3Error::invalid_argument(
                        "x-amz-copy-source-range must be bytes=first-last",
                    ));
                }
            }
        }
    };
    if len > MAX_PUT {
        return Err(S3Error::entity_too_large());
    }
    let Some(sfile) = src.file else {
        return Err(S3Error::invalid_request("can't copy a directory object"));
    };
    let (ident, any, algo) = (c.ident.clone(), c.st.any_fs, info.algo);
    Ok(long_response(
        c.rid.clone(),
        format!("/{}/{}", c.bucket_name(), c.key()),
        move || {
            crate::ident::as_user(&ident, move || {
                let b = open_bucket(&path, any)?;
                let d = b
                    .dir(&upload_segs(&id))
                    .map_err(|e| s3err(e, S3Error::no_such_upload))?;
                let mut nf = fsops::create_tmp(d).map_err(|e| s3err(e, S3Error::internal))?;
                let (md5, sum) = copy_hashing(&sfile, first, len, &mut nf.file, algo)?;
                let checksum = sum.zip(algo).map(|(s, a)| Checksum {
                    algo: a,
                    value: tess_s3::b64::encode(&s),
                    full: true,
                });
                let rec = Record {
                    etag: tess_s3::hex(&md5),
                    checksum: checksum.clone(),
                    ..Record::default()
                };
                let rec = finish_file(nf, rec, &format!("part-{n}"), false)?;
                let mut x = format!(
                    "<CopyPartResult xmlns=\"{NS}\">{}{}",
                    elem("LastModified", &iso(rec.mtime_ns)),
                    elem("ETag", &quoted(&rec.etag))
                );
                if let Some(s) = checksum {
                    x.push_str(&elem(s.algo.xml(), &s.value));
                }
                x.push_str("</CopyPartResult>");
                Ok(x)
            })?
        },
    ))
}

/// A stored part: number, record and stat.
struct Part {
    n: u32,
    rec: Record,
    st: Stat,
}

fn read_parts(b: &Bucket, id: &str) -> Result<Vec<Part>, S3Error> {
    let d = b
        .open(
            &fsops::join(&upload_segs(id)),
            OFlags::RDONLY | OFlags::DIRECTORY,
        )
        .map_err(|e| s3err(e, S3Error::no_such_upload))?;
    let mut v = Vec::new();
    for e in rustix::fs::Dir::read_from(&d).map_err(|e| s3err(e, S3Error::internal))? {
        let e = e.map_err(|e| s3err(e, S3Error::internal))?;
        let Some(n) = e
            .file_name()
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("part-"))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let name = format!("part-{n}");
        let (Ok(st), Some(rec)) = (fsops::stat_at(&d, &name), fsops::record_at(&d, &name)) else {
            continue;
        };
        v.push(Part { n, rec, st });
    }
    v.sort_unstable_by_key(|p| p.n);
    Ok(v)
}

async fn list_parts(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let (id, info) = the_upload(c, &path).await?;
    let marker: u32 = c
        .q("part-number-marker")
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    let max: usize = c
        .q("max-parts")
        .and_then(|m| m.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let (any, i) = (c.st.any_fs, id.clone());
    let parts = as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        read_parts(&b, &i)
    })
    .await?;
    let after: Vec<&Part> = parts.iter().filter(|p| p.n > marker).collect();
    let truncated = after.len() > max;
    let page = after.get(..max.min(after.len())).unwrap_or_default();
    let mut x = format!(
        "{HEADER}<ListPartsResult xmlns=\"{NS}\">{}{}{}{}{}{}<IsTruncated>{truncated}</IsTruncated>",
        elem("Bucket", c.bucket_name()),
        elem("Key", c.key()),
        elem("UploadId", &id),
        elem("PartNumberMarker", &marker.to_string()),
        elem(
            "NextPartNumberMarker",
            &page.last().map_or(marker, |p| p.n).to_string()
        ),
        elem("MaxParts", &max.to_string()),
    );
    x.push_str(&format!(
        "<Initiator><ID>{0}</ID><DisplayName>{0}</DisplayName></Initiator>{1}<StorageClass>STANDARD</StorageClass>",
        escape(&c.account.name),
        owner_xml(c)
    ));
    if let Some(a) = info.algo {
        x.push_str(&elem("ChecksumAlgorithm", a.name()));
    }
    for p in page {
        x.push_str(&format!(
            "<Part>{}{}{}{}",
            elem("PartNumber", &p.n.to_string()),
            elem("LastModified", &iso(p.st.mtime_ns)),
            elem("ETag", &quoted(&p.rec.etag)),
            elem("Size", &p.st.size.to_string())
        ));
        if let Some(s) = &p.rec.checksum {
            x.push_str(&elem(s.algo.xml(), &s.value));
        }
        x.push_str("</Part>");
    }
    x.push_str("</ListPartsResult>");
    Ok(xml_response(200, x))
}

/// A part as CompleteMultipartUpload lists it: number, ETag, checksums.
type AskedPart = (u32, String, Vec<(Algo, String)>);
/// A part to concatenate: number, size, MD5, raw checksum.
type ChosenPart = (u32, u64, [u8; 16], Option<Vec<u8>>);

/// Where completed uploads are remembered for a day, so a retried
/// CompleteMultipartUpload (its client lost the first answer) gets the
/// same answer.
const DONE: [&str; 2] = [key::RESERVED, "done"];
const DONE_KEEP_SECS: i64 = 24 * 3600;

fn complete_result(bucket: &str, k: &str, etag: &str, sum: Option<&Checksum>) -> String {
    let mut x = format!(
        "<CompleteMultipartUploadResult xmlns=\"{NS}\">{}{}{}{}",
        elem("Location", &format!("/{bucket}/{k}")),
        elem("Bucket", bucket),
        elem("Key", k),
        elem("ETag", &quoted(etag))
    );
    if let Some(s) = sum {
        x.push_str(&elem(s.algo.xml(), &s.value));
        x.push_str(&elem("ChecksumType", s.kind()));
    }
    x.push_str("</CompleteMultipartUploadResult>");
    x
}

/// Remember that upload `id` completed as `key` with the ETag and
/// checksum of `rec`; forget uploads completed more than a day ago.
fn remember_done(b: &Bucket, id: &str, k: &str, rec: &Record) {
    let Ok(d) = b.make_dir(&DONE) else { return };
    let done = Record {
        etag: rec.etag.clone(),
        checksum: rec.checksum.clone(),
        ..Record::default()
    };
    if let Ok(mut nf) = fsops::create_tmp(d)
        && nf
            .file
            .write_all(format!("key: {k}\n{}", done.encode()).as_bytes())
            .is_ok()
    {
        let _ = nf.publish(id, false);
    }
    let Ok(d) = b.open(&fsops::join(&DONE), OFlags::RDONLY | OFlags::DIRECTORY) else {
        return;
    };
    let now = crate::server::now();
    let Ok(dir) = rustix::fs::Dir::read_from(&d) else {
        return;
    };
    for e in dir.take(10_000).flatten() {
        let Ok(name) = e.file_name().to_str() else {
            continue;
        };
        if valid_upload_id(name)
            && fsops::stat_at(&d, name)
                .is_ok_and(|st| now - st.mtime_ns / 1_000_000_000 > DONE_KEEP_SECS)
        {
            let _ = rustix::fs::unlinkat(&d, name, AtFlags::empty());
        }
    }
}

/// The ETag and checksum upload `id` completed with, if it completed as
/// `k`.
fn done_record(b: &Bucket, id: &str, k: &str) -> Option<Record> {
    if !valid_upload_id(id) {
        return None;
    }
    let mut p = DONE.to_vec();
    p.push(id);
    let fd = b.open(&fsops::join(&p), OFlags::RDONLY).ok()?;
    let mut s = String::new();
    File::from(fd).read_to_string(&mut s).ok()?;
    let key_ok = s.lines().any(|l| l.strip_prefix("key: ") == Some(k));
    Some(Record::parse(s.as_bytes())).filter(|r| key_ok && !r.etag.is_empty())
}

async fn complete_upload(c: &mut Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let mode = c.mode();
    let vid = new_version(mode);
    let (id, info) = match the_upload(c, &path).await {
        Ok(x) => x,
        Err(e) if e.code == "NoSuchUpload" => {
            let (p, any, i, k) = (
                path.clone(),
                c.st.any_fs,
                c.q("uploadId").unwrap_or("").to_owned(),
                c.key().to_owned(),
            );
            let done = as_user(&c.ident, move || {
                let b = open_bucket(&p, any)?;
                Ok(done_record(&b, &i, &k))
            })
            .await?;
            let Some(done) = done else { return Err(e) };
            let _ = c.read_all(xml::MAX_DOC).await?;
            return Ok(xml_response(
                200,
                format!(
                    "{HEADER}{}",
                    complete_result(c.bucket_name(), c.key(), &done.etag, done.checksum.as_ref())
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let doc = c.read_all(xml::MAX_DOC).await?;
    let root = xml::parse(&doc)?;
    if root.name != "CompleteMultipartUpload" {
        return Err(S3Error::malformed_xml());
    }
    let mut asked: Vec<AskedPart> = Vec::new();
    for p in root.children_named("Part") {
        let n = p
            .text_of("PartNumber")
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(S3Error::malformed_xml)?;
        let etag = unquote(p.text_of("ETag").ok_or_else(S3Error::malformed_xml)?).to_owned();
        let sums = ALL
            .iter()
            .filter_map(|a| p.text_of(a.xml()).map(|v| (*a, v.to_owned())))
            .collect();
        asked.push((n, etag, sums));
    }
    if asked.is_empty() {
        return Err(S3Error::malformed_xml().with_message("the upload has no parts listed"));
    }
    if asked.windows(2).any(|w| matches!(w, [a, b] if a.0 >= b.0)) {
        return Err(S3Error::invalid_part_order());
    }
    let (any, i, p2) = (c.st.any_fs, id.clone(), path.clone());
    let stored = as_user(&c.ident, move || {
        let b = open_bucket(&p2, any)?;
        read_parts(&b, &i)
    })
    .await?;
    let last = asked.len() - 1;
    let mut chosen: Vec<ChosenPart> = Vec::new();
    for (idx, (n, etag, sums)) in asked.iter().enumerate() {
        let p = stored
            .iter()
            .find(|p| p.n == *n)
            .ok_or_else(S3Error::invalid_part)?;
        if p.rec.etag != *etag {
            return Err(S3Error::invalid_part());
        }
        for (a, v) in sums {
            if p.rec
                .checksum
                .as_ref()
                .is_some_and(|s| s.algo == *a && s.value != *v)
            {
                return Err(
                    S3Error::invalid_part().with_message("a part's checksum does not match")
                );
            }
        }
        if idx != last && p.st.size < MIN_PART {
            return Err(S3Error::entity_too_small());
        }
        let md5 = tess_s3::unhex::<16>(&p.rec.etag).ok_or_else(S3Error::invalid_part)?;
        let raw = p
            .rec
            .checksum
            .as_ref()
            .filter(|s| Some(s.algo) == info.algo)
            .and_then(|s| tess_s3::b64::decode(&s.value));
        chosen.push((*n, p.st.size, md5, raw));
    }
    let full_value = info.algo.and_then(|a| c.h(a.header()).map(str::to_owned));
    // A composite checksum given with the request must be the parts'.
    if let (Some(a), false, Some(v)) = (info.algo, info.full, &full_value) {
        let raws: Option<Vec<Vec<u8>>> = chosen.iter().map(|p| p.3.clone()).collect();
        let want = raws.map(|r| checksum::composite(a, &r)).unwrap_or_default();
        let base = want.rsplit_once('-').map_or(want.as_str(), |(b, _)| b);
        if v != &want && v != base {
            return Err(S3Error::bad_digest());
        }
    }
    let part_sizes: Vec<u64> = chosen.iter().map(|p| p.1).collect();
    let parsed = key::parse(&info.key)?;
    let dir: Vec<String> = parsed.parents().iter().map(|s| (*s).to_owned()).collect();
    let name = parsed.name().unwrap_or_default().to_owned();
    let (ident, any, cache) = (c.ident.clone(), c.st.any_fs, c.st.cache.clone());
    let (bucket, k) = (c.bucket_name().to_owned(), c.key().to_owned());
    let vh = vid.clone();
    Ok(with_version(
        long_response(c.rid.clone(), format!("/{bucket}/{k}"), move || {
            crate::ident::as_user(&ident, move || {
                let b = open_bucket(&path, any)?;
                let segs: Vec<&str> = dir.iter().map(String::as_str).collect();
                let d = b.make_dir(&segs).map_err(|e| s3err(e, enoent_key))?;
                let mut nf = fsops::create_tmp(d).map_err(|e| s3err(e, enoent_key))?;
                let up = b
                    .dir(&upload_segs(&id))
                    .map_err(|e| s3err(e, S3Error::no_such_upload))?;
                let mut full = info.algo.filter(|_| info.full).map(Hasher::new);
                let mut dst_off = 0u64;
                for (n, size, _, _) in &chosen {
                    let b_up = fsops::Bucket {
                        fd: up.try_clone().map_err(|_| S3Error::internal())?,
                    };
                    let pname = format!("part-{n}");
                    let fd = if full.is_none() {
                        b_up.open(&pname, OFlags::RDWR)
                            .or_else(|_| b_up.open(&pname, OFlags::RDONLY))
                    } else {
                        b_up.open(&pname, OFlags::RDONLY)
                    }
                    .map_err(|e| s3err(e, S3Error::invalid_part))?;
                    let pf = File::from(fd);
                    match full.as_mut() {
                        Some(h) => {
                            let mut buf = vec![0u8; 1 << 20];
                            let mut off = 0;
                            while off < *size {
                                let want =
                                    usize::try_from((*size - off).min(1 << 20)).unwrap_or(1 << 20);
                                let bb = buf.get_mut(..want).unwrap_or_default();
                                let got = pf.read_at(bb, off).map_err(|_| S3Error::internal())?;
                                if got == 0 {
                                    return Err(S3Error::internal());
                                }
                                let data = bb.get(..got).unwrap_or_default();
                                h.update(data);
                                nf.file.write_all(data).map_err(|_| S3Error::internal())?;
                                off += got as u64;
                            }
                        }
                        None => {
                            fsops::donate_or_copy_range(&pf, 0, &nf.file, dst_off, *size)
                                .map_err(|e| s3err(e, S3Error::internal))?;
                        }
                    }
                    dst_off += *size;
                }
                let md5s: Vec<[u8; 16]> = chosen.iter().map(|p| p.2).collect();
                let etag = checksum::multipart_etag(&md5s);
                let sum = match (info.algo, full) {
                    (Some(a), Some(h)) => {
                        let got = h.finish();
                        if let Some(v) = &full_value {
                            let want = checksum::parse(a, v).ok_or_else(S3Error::bad_digest)?;
                            if want != got {
                                return Err(S3Error::bad_digest());
                            }
                        }
                        Some(Checksum {
                            algo: a,
                            value: tess_s3::b64::encode(&got),
                            full: true,
                        })
                    }
                    (Some(a), None) => {
                        let raws: Option<Vec<Vec<u8>>> =
                            chosen.iter().map(|p| p.3.clone()).collect();
                        raws.map(|r| Checksum {
                            algo: a,
                            value: checksum::composite(a, &r),
                            full: false,
                        })
                    }
                    _ => None,
                };
                let rec = Record {
                    etag: etag.clone(),
                    headers: info.headers.clone(),
                    checksum: sum.clone(),
                    parts: part_sizes,
                    tags: info.tags.clone(),
                    version: vid,
                    ..Record::default()
                };
                let rec = finish_object(&b, &cache, nf, rec, &segs, &name, mode, false)?;
                remember_done(&b, &id, &k, &rec);
                let _ = fsops::remove_tree(&b, &upload_segs(&id));
                Ok(complete_result(&bucket, &k, &etag, sum.as_ref()))
            })?
        }),
        mode,
        &vh,
    ))
}

async fn abort_upload(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let (id, _) = the_upload(c, &path).await?;
    let any = c.st.any_fs;
    as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        fsops::remove_tree(&b, &upload_segs(&id)).map_err(|e| s3err(e, S3Error::no_such_upload))
    })
    .await?;
    Ok(response(204, &[], body::empty()))
}

async fn list_uploads(c: &Ctx) -> Result<Res, S3Error> {
    let path = c.bucket_path()?;
    let prefix = c.q("prefix").unwrap_or("").to_owned();
    let delimiter = c.q("delimiter").unwrap_or("").to_owned();
    let key_marker = c.q("key-marker").unwrap_or("").to_owned();
    let id_marker = c.q("upload-id-marker").unwrap_or("").to_owned();
    let max: usize = c
        .q("max-uploads")
        .and_then(|m| m.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let any = c.st.any_fs;
    let all = as_user(&c.ident, move || {
        let b = open_bucket(&path, any)?;
        let d = match b.open(&fsops::join(&UPLOADS), OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(d) => d,
            Err(Errno::NOENT) => return Ok(Vec::new()),
            Err(e) => return Err(s3err(e, S3Error::internal)),
        };
        let mut v = Vec::new();
        for e in rustix::fs::Dir::read_from(&d).map_err(|e| s3err(e, S3Error::internal))? {
            let e = e.map_err(|e| s3err(e, S3Error::internal))?;
            let Ok(id) = e.file_name().to_str() else {
                continue;
            };
            if !valid_upload_id(id) {
                continue;
            }
            if let Ok(info) = read_info(&b, id) {
                v.push((info.key, id.to_owned(), info.initiated));
            }
        }
        v.sort();
        Ok(v)
    })
    .await?;
    let mut uploads = Vec::new();
    let mut prefixes: Vec<String> = Vec::new();
    let mut truncated = false;
    for (k, id, t) in all {
        let after = if key_marker.is_empty() {
            true
        } else if id_marker.is_empty() {
            k.as_str() > key_marker.as_str()
        } else {
            (k.as_str(), id.as_str()) > (key_marker.as_str(), id_marker.as_str())
        };
        if !k.starts_with(&prefix) || !after {
            continue;
        }
        let group = (!delimiter.is_empty())
            .then(|| {
                k.get(prefix.len()..)
                    .and_then(|r| r.find(&delimiter))
                    .and_then(|i| k.get(..prefix.len() + i + delimiter.len()))
            })
            .flatten()
            .map(str::to_owned);
        if let Some(g) = &group
            && prefixes.last() == Some(g)
        {
            continue;
        }
        if uploads.len() + prefixes.len() >= max {
            truncated = true;
            break;
        }
        match group {
            Some(g) => prefixes.push(g),
            None => uploads.push((k, id, t)),
        }
    }
    let mut x = format!(
        "{HEADER}<ListMultipartUploadsResult xmlns=\"{NS}\">{}{}{}{}{}<IsTruncated>{truncated}</IsTruncated>",
        elem("Bucket", c.bucket_name()),
        elem("KeyMarker", &key_marker),
        elem("UploadIdMarker", &id_marker),
        elem("Prefix", &prefix),
        elem("MaxUploads", &max.to_string()),
    );
    if !delimiter.is_empty() {
        x.push_str(&elem("Delimiter", &delimiter));
    }
    if let Some((k, id, _)) = uploads.last().filter(|_| truncated) {
        x.push_str(&elem("NextKeyMarker", k));
        x.push_str(&elem("NextUploadIdMarker", id));
    }
    for (k, id, t) in &uploads {
        x.push_str(&format!(
            "<Upload>{}{}<Initiator><ID>{2}</ID><DisplayName>{2}</DisplayName></Initiator>{3}<StorageClass>STANDARD</StorageClass>{4}</Upload>",
            elem("Key", k),
            elem("UploadId", id),
            escape(&c.account.name),
            owner_xml(c),
            elem("Initiated", &iso(t.saturating_mul(1_000_000_000)))
        ));
    }
    for p in &prefixes {
        x.push_str(&format!(
            "<CommonPrefixes>{}</CommonPrefixes>",
            elem("Prefix", p)
        ));
    }
    x.push_str("</ListMultipartUploadsResult>");
    Ok(xml_response(200, x))
}

#[allow(dead_code)]
fn _assert_send() {
    fn s<T: Send>() {}
    s::<Arc<crate::server::State>>();
}
