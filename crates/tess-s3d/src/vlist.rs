//! ListObjectVersions (§18a.11): each key's current version, then its
//! older versions and delete markers, newest first.

use tess_s3::S3Error;
use tess_s3::key;
use tess_s3::list::{self, Item, Params};
use tess_s3::meta::Record;
use tess_s3::xml::{HEADER, NS, elem};

use crate::fsops::{self, Bucket, s3err};
use crate::ops::{iso, owner_xml, quoted};
use crate::server::{Ctx, Res, as_user, xml_response};
use crate::versions;

/// One version in the listing.
struct Row {
    key: String,
    vid: String,
    latest: bool,
    marker: bool,
    mtime_ns: i64,
    etag: String,
    size: u64,
}

/// The versions of key `k`, newest first.
fn rows_of(b: &Bucket, k: &str) -> Vec<Row> {
    let Ok(parsed) = key::parse(k) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    if parsed.dir {
        if let Ok(d) = b.dir(parsed.segments.split_last().map_or(&[][..], |(_, p)| p))
            && let Some(name) = parsed.segments.last()
            && let (Ok(st), Some(rec)) = (fsops::stat_at(&d, name), fsops::record_at(&d, name))
            && rec.dir
        {
            rows.push(Row {
                key: k.to_owned(),
                vid: versions::vid_of(&rec).to_owned(),
                latest: true,
                marker: false,
                mtime_ns: st.mtime_ns,
                etag: rec.etag,
                size: 0,
            });
        }
        return rows;
    }
    let parents = parsed.parents();
    let name = parsed.name().unwrap_or_default();
    if let Ok(d) = b.dir(parents)
        && let Ok(st) = fsops::stat_at(&d, name)
        && st.regular
    {
        let rec = fsops::record_at(&d, name).unwrap_or_default();
        rows.push(Row {
            key: k.to_owned(),
            vid: versions::vid_of(&rec).to_owned(),
            latest: true,
            marker: false,
            mtime_ns: st.mtime_ns,
            etag: fsops::etag(Some(&rec), &st),
            size: st.size,
        });
    }
    for v in versions::older(b, parents, name) {
        let latest = rows.is_empty();
        let r: &Record = &v.rec;
        rows.push(Row {
            key: k.to_owned(),
            vid: v.vid.clone(),
            latest,
            marker: r.delete_marker,
            mtime_ns: if r.delete_marker {
                r.noncurrent_ns
            } else {
                v.st.mtime_ns
            },
            etag: fsops::etag(Some(r), &v.st),
            size: v.st.size,
        });
    }
    rows
}

pub async fn list_versions(c: &Ctx) -> Result<Res, S3Error> {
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
    let key_marker = c.q("key-marker").unwrap_or("").to_owned();
    let vid_marker = c.q("version-id-marker").unwrap_or("").to_owned();
    if !vid_marker.is_empty() && key_marker.is_empty() {
        return Err(S3Error::invalid_argument(
            "A version-id marker cannot be specified without a key marker.",
        ));
    }
    let url = c.q("encoding-type") == Some("url");
    let (any, cache) = (c.st.any_fs, c.st.cache.clone());
    let (pf, dl, km, vm) = (
        prefix.clone(),
        delimiter.clone(),
        key_marker.clone(),
        vid_marker.clone(),
    );
    let (rows, prefixes, truncated) = as_user(&c.ident, move || {
        let b = fsops::open_bucket(&path, any)?;
        let mut rows: Vec<Row> = Vec::new();
        // The rest of the marker key's versions, after the marker one.
        if !vm.is_empty() && km.starts_with(&pf) {
            let all = rows_of(&b, &km);
            let after = all
                .iter()
                .position(|r| r.vid == vm)
                .map_or(all.len(), |i| i + 1);
            rows.extend(all.into_iter().skip(after));
        }
        let mut tree = fsops::Tree {
            bucket: &b,
            cache: &cache,
            error: None,
            versions: true,
        };
        // Keys come one at a time: a key may have many versions.
        let l = list::list(
            &mut tree,
            Params {
                prefix: &pf,
                delimiter: &dl,
                marker: &km,
                max: max.saturating_add(1),
            },
        );
        if let Some(e) = tree.error {
            return Err(s3err(e, S3Error::no_such_bucket));
        }
        let mut prefixes = Vec::new();
        let mut truncated = l.truncated;
        for item in l.items {
            if rows.len() + prefixes.len() > max {
                truncated = true;
                break;
            }
            match item {
                Item::Prefix(p) => prefixes.push(p),
                Item::Key(k) => rows.extend(rows_of(&b, &k)),
            }
        }
        if rows.len() + prefixes.len() > max {
            truncated = true;
        }
        Ok((rows, prefixes, truncated))
    })
    .await?;
    let enc = |s: &str| {
        if url {
            tess_s3::uri::encode(s, false)
        } else {
            s.to_owned()
        }
    };
    // Keep `max` entries, versions and prefixes in key order.
    let mut entries: Vec<(String, Option<Row>)> = rows
        .into_iter()
        .map(|r| (r.key.clone(), Some(r)))
        .chain(prefixes.into_iter().map(|p| (p, None)))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let truncated = truncated || entries.len() > max;
    entries.truncate(max);
    let mut x = format!(
        "{HEADER}<ListVersionsResult xmlns=\"{NS}\">{}{}{}{}{}<IsTruncated>{truncated}</IsTruncated>",
        elem("Name", c.bucket_name()),
        elem("Prefix", &enc(&prefix)),
        elem("KeyMarker", &enc(&key_marker)),
        elem("VersionIdMarker", &vid_marker),
        elem("MaxKeys", &max.to_string()),
    );
    if !delimiter.is_empty() {
        x.push_str(&elem("Delimiter", &enc(&delimiter)));
    }
    if url {
        x.push_str("<EncodingType>url</EncodingType>");
    }
    if truncated && let Some((k, r)) = entries.last() {
        x.push_str(&elem("NextKeyMarker", &enc(k)));
        if let Some(r) = r {
            x.push_str(&elem("NextVersionIdMarker", &r.vid));
        }
    }
    for (k, r) in &entries {
        match r {
            Some(r) if r.marker => x.push_str(&format!(
                "<DeleteMarker>{}{}<IsLatest>{}</IsLatest>{}{}</DeleteMarker>",
                elem("Key", &enc(k)),
                elem("VersionId", &r.vid),
                r.latest,
                elem("LastModified", &iso(r.mtime_ns)),
                owner_xml(c)
            )),
            Some(r) => x.push_str(&format!(
                "<Version>{}{}<IsLatest>{}</IsLatest>{}{}{}<StorageClass>STANDARD</StorageClass>{}</Version>",
                elem("Key", &enc(k)),
                elem("VersionId", &r.vid),
                r.latest,
                elem("LastModified", &iso(r.mtime_ns)),
                elem("ETag", &quoted(&r.etag)),
                elem("Size", &r.size.to_string()),
                owner_xml(c)
            )),
            None => x.push_str(&format!(
                "<CommonPrefixes>{}</CommonPrefixes>",
                elem("Prefix", &enc(k))
            )),
        }
    }
    x.push_str("</ListVersionsResult>");
    Ok(xml_response(200, x))
}
