//! Bucket settings kept in the configuration (policy, versioning,
//! lifecycle; §18a.9, §18a.11, §18a.12) and object tags (§18a.10).

use rustix::fs::OFlags;
use tess_s3::S3Error;
use tess_s3::key;
use tess_s3::meta::Record;
use tess_s3::xml::{self, HEADER, NS, elem};

use crate::body;
use crate::fsops::{self, s3err};
use crate::ops::update_config;
use crate::server::{Ctx, Res, as_user, response, xml_response};
use crate::versions;

fn no_such(code: &'static str, msg: &str) -> S3Error {
    S3Error {
        code,
        status: 404,
        message: msg.into(),
    }
}

/// Change bucket `name`'s entry in the configuration.
async fn set_bucket(
    c: &Ctx,
    f: impl Fn(&mut tesserad::s3::S3Bucket) + Send + 'static,
) -> Result<(), S3Error> {
    let name = c.bucket_name().to_owned();
    update_config(c, move |cfg| {
        let b = cfg
            .s3
            .buckets
            .iter_mut()
            .find(|b| b.name == name)
            .ok_or("the bucket is gone")?;
        f(b);
        Ok(())
    })
    .await
}

fn bucket(c: &Ctx) -> Result<&tesserad::s3::S3Bucket, S3Error> {
    c.conf
        .bucket(c.bucket_name())
        .ok_or_else(S3Error::no_such_bucket)
}

pub async fn put_policy(c: &mut Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let doc = c.read_all(tesserad::s3::MAX_POLICY + 1).await?;
    let text =
        String::from_utf8(doc).map_err(|_| S3Error::invalid_argument("the policy is not UTF-8"))?;
    tess_s3::policy::parse(&text, c.bucket_name())?;
    set_bucket(c, move |b| b.policy = text.clone()).await?;
    Ok(response(204, &[], body::empty()))
}

pub async fn get_policy(c: &Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let b = bucket(c)?;
    if b.policy.is_empty() {
        return Err(no_such(
            "NoSuchBucketPolicy",
            "The bucket policy does not exist",
        ));
    }
    Ok(response(
        200,
        &[("content-type", "application/json".into())],
        body::full(b.policy.clone()),
    ))
}

pub async fn delete_policy(c: &Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    set_bucket(c, |b| b.policy.clear()).await?;
    Ok(response(204, &[], body::empty()))
}

pub async fn policy_status(c: &Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let b = bucket(c)?;
    if b.policy.is_empty() {
        return Err(no_such(
            "NoSuchBucketPolicy",
            "The bucket policy does not exist",
        ));
    }
    let public = tess_s3::policy::parse(&b.policy, &b.name).is_ok_and(|p| p.is_public());
    Ok(xml_response(
        200,
        format!(
            "{HEADER}<PolicyStatus xmlns=\"{NS}\"><IsPublic>{public}</IsPublic></PolicyStatus>"
        ),
    ))
}

pub async fn get_versioning(c: &Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let b = bucket(c)?;
    let body = if b.versioning.is_empty() {
        String::new()
    } else {
        elem("Status", &b.versioning)
    };
    Ok(xml_response(
        200,
        format!("{HEADER}<VersioningConfiguration xmlns=\"{NS}\">{body}</VersioningConfiguration>"),
    ))
}

pub async fn put_versioning(c: &mut Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let doc = c.read_all(64 << 10).await?;
    let root = xml::parse(&doc)?;
    if root.name != "VersioningConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    if root.text_of("MfaDelete") == Some("Enabled") {
        return Err(S3Error::not_implemented().with_message("MFA delete is not offered"));
    }
    let status = match root.text_of("Status") {
        Some(s @ ("Enabled" | "Suspended")) => s.to_owned(),
        _ => return Err(S3Error::malformed_xml()),
    };
    // Never enabled, a bucket stays unversioned when "suspended".
    let was = bucket(c)?.versioning.clone();
    if !(was.is_empty() && status == "Suspended") {
        set_bucket(c, move |b| b.versioning = status.clone()).await?;
    }
    Ok(response(200, &[], body::empty()))
}

pub async fn put_lifecycle(c: &mut Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let doc = c.read_all(tesserad::s3::MAX_LIFECYCLE).await?;
    let rules = tess_s3::lifecycle::parse(&doc)?;
    let text = tess_s3::lifecycle::to_xml(&rules);
    set_bucket(c, move |b| b.lifecycle = text.clone()).await?;
    Ok(response(200, &[], body::empty()))
}

pub async fn get_lifecycle(c: &Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let b = bucket(c)?;
    if b.lifecycle.is_empty() {
        return Err(no_such(
            "NoSuchLifecycleConfiguration",
            "The lifecycle configuration does not exist",
        ));
    }
    Ok(xml_response(200, b.lifecycle.clone()))
}

pub async fn delete_lifecycle(c: &Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    set_bucket(c, |b| b.lifecycle.clear()).await?;
    Ok(response(204, &[], body::empty()))
}

/// Read or change the record of key `k`'s version `vid` (its current
/// version without one); returns the record and its version id.
fn with_record(
    path: &str,
    any: bool,
    k: &str,
    vid: Option<&str>,
    change: Option<tess_s3::tagging::Tags>,
) -> Result<(Record, String), S3Error> {
    let parsed = key::parse(k).map_err(|_| S3Error::no_such_key())?;
    if parsed.dir {
        return Err(S3Error::no_such_key());
    }
    let b = fsops::open_bucket(path, any)?;
    let rel = fsops::join(&parsed.segments);
    let name = parsed.name().unwrap_or_default();
    let cur = b
        .open(&rel, OFlags::RDONLY)
        .ok()
        .filter(|fd| fsops::stat(fd).is_ok_and(|s| s.regular));
    let (fd, rec) = match cur {
        Some(fd) => {
            let rec = fsops::record_of(&fd).unwrap_or_default();
            if vid.is_none_or(|v| versions::vid_of(&rec) == v) {
                (fd, rec)
            } else {
                versions::open_older(&b, parsed.parents(), name, vid.unwrap_or("null"))?
            }
        }
        None => match vid {
            Some(v) => versions::open_older(&b, parsed.parents(), name, v)?,
            None => return Err(S3Error::no_such_key()),
        },
    };
    if rec.delete_marker {
        return Err(S3Error::method_not_allowed());
    }
    let mut rec = rec;
    if let Some(tags) = change {
        // A file written through POSIX has no record yet: its ETag must
        // stay the one made of its time and inode.
        if rec.etag.is_empty() {
            rec.mtime_ns = -1;
        }
        rec.tags = tags;
        fsops::set_record(&fd, &rec).map_err(|e| s3err(e, S3Error::internal))?;
    }
    let v = versions::vid_of(&rec).to_owned();
    Ok((rec, v))
}

async fn tagging(
    c: &Ctx,
    change: Option<tess_s3::tagging::Tags>,
) -> Result<(Record, String), S3Error> {
    let path = c.bucket_path()?;
    let (any, k, vid) = (c.st.any_fs, c.key().to_owned(), c.vid().map(str::to_owned));
    as_user(&c.ident, move || {
        with_record(&path, any, &k, vid.as_deref(), change)
    })
    .await
}

fn version_headers(c: &Ctx, v: String) -> Vec<(&'static str, String)> {
    if c.mode() == versions::Mode::Off {
        Vec::new()
    } else {
        vec![("x-amz-version-id", v)]
    }
}

pub async fn get_tagging(c: &Ctx) -> Result<Res, S3Error> {
    let (rec, v) = tagging(c, None).await?;
    let mut h = version_headers(c, v);
    h.push(("content-type", "application/xml".into()));
    Ok(response(
        200,
        &h,
        body::full(tess_s3::tagging::to_xml(&rec.tags)),
    ))
}

pub async fn put_tagging(c: &mut Ctx) -> Result<Res, S3Error> {
    c.bucket_path()?;
    let doc = c.read_all(64 << 10).await?;
    let tags = tess_s3::tagging::from_xml(&doc)?;
    let (_, v) = tagging(c, Some(tags)).await?;
    Ok(response(200, &version_headers(c, v), body::empty()))
}

pub async fn delete_tagging(c: &Ctx) -> Result<Res, S3Error> {
    let (_, v) = tagging(c, Some(Vec::new())).await?;
    Ok(response(204, &version_headers(c, v), body::empty()))
}
