//! Lifecycle rules (§18a.12), applied by the first S3 node that is not
//! declared failed, every `interval`, walking each bucket with rules as
//! its owner and doing what a DELETE (or AbortMultipartUpload) would.

use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{self, OFlags};
use tess_s3::lifecycle::Rule;

use crate::fsops::{self, Bucket};
use crate::ident::{self, Ident};
use crate::server::State;
use crate::versions::{self, Mode};

/// What one sweep removed.
#[derive(Debug, Default)]
pub struct Swept {
    pub expired: u64,
    pub noncurrent: u64,
    pub markers: u64,
    pub uploads: u64,
}

fn now() -> i64 {
    crate::server::now()
}

/// Sweep one bucket.
pub fn sweep(b: &Bucket, rules: &[Rule], mode: Mode, day: i64) -> Swept {
    let mut s = Swept::default();
    walk(b, &mut Vec::new(), rules, mode, day, &mut s);
    uploads(b, rules, day, &mut s);
    s
}

fn walk(b: &Bucket, segs: &mut Vec<String>, rules: &[Rule], mode: Mode, day: i64, s: &mut Swept) {
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let Ok(fd) = b.open(&fsops::join(&refs), OFlags::RDONLY | OFlags::DIRECTORY) else {
        return;
    };
    let Ok(dir) = fs::Dir::read_from(&fd) else {
        return;
    };
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut versioned = false;
    for e in dir.flatten() {
        let Ok(n) = e.file_name().to_str() else {
            continue;
        };
        if n == "." || n == ".." {
            continue;
        }
        if n == tess_s3::VERSIONS_DIR {
            versioned = true;
            continue;
        }
        if tess_s3::key::reserved(n) {
            continue;
        }
        match e.file_type() {
            fs::FileType::RegularFile => files.push(n.to_owned()),
            fs::FileType::Directory => dirs.push(n.to_owned()),
            _ => {}
        }
    }
    let prefix = if refs.is_empty() {
        String::new()
    } else {
        format!("{}/", fsops::join(&refs))
    };
    let t = now();
    for f in &files {
        let key = format!("{prefix}{f}");
        let (Ok(st), rec) = (fsops::stat_at(&fd, f), fsops::record_at(&fd, f)) else {
            continue;
        };
        let rec = rec.unwrap_or_default();
        let due = rules.iter().any(|r| {
            r.matches(&key, st.size, &rec.tags) && r.expired(st.mtime_ns / 1_000_000_000, t, day)
        });
        if due {
            let ok = if mode == Mode::Off {
                crate::ops::delete_key(b, &key).is_ok()
            } else {
                versions::delete(b, &refs, f, mode, None).is_ok()
            };
            s.expired += u64::from(ok);
        }
    }
    if versioned {
        noncurrent(b, &refs, &prefix, rules, mode, day, s);
    }
    for d in dirs {
        segs.push(d);
        walk(b, segs, rules, mode, day, s);
        segs.pop();
    }
}

/// Older versions and lone delete markers of the keys of one directory.
fn noncurrent(
    b: &Bucket,
    refs: &[&str],
    prefix: &str,
    rules: &[Rule],
    mode: Mode,
    day: i64,
    s: &mut Swept,
) {
    let mut vsegs: Vec<&str> = refs.to_vec();
    vsegs.push(tess_s3::VERSIONS_DIR);
    let Ok(vd) = b.open(&fsops::join(&vsegs), OFlags::RDONLY | OFlags::DIRECTORY) else {
        return;
    };
    let Ok(dir) = fs::Dir::read_from(&vd) else {
        return;
    };
    let names: Vec<String> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str().ok().map(str::to_owned))
        .filter(|n| n != "." && n != "..")
        .collect();
    let t = now();
    for name in names {
        let key = format!("{prefix}{name}");
        let older = versions::older(b, refs, &name);
        let current = b
            .dir(refs)
            .ok()
            .is_some_and(|d| fsops::stat_at(&d, &name).is_ok_and(|st| st.regular));
        let mut kept = 0u32;
        for v in &older {
            if v.rec.delete_marker {
                continue;
            }
            let rule = rules
                .iter()
                .find(|r| r.noncurrent_days.is_some() && r.matches(&key, v.st.size, &v.rec.tags));
            let Some(r) = rule else { continue };
            kept += 1;
            if r.newer_noncurrent.is_some_and(|n| kept <= n) {
                continue;
            }
            let days = i64::from(r.noncurrent_days.unwrap_or(0));
            if v.rec.noncurrent_ns / 1_000_000_000 + days * day <= t
                && versions::delete(b, refs, &name, mode, Some(&v.vid)).is_ok()
            {
                s.noncurrent += 1;
            }
        }
        // A delete marker that is all that is left of a key: removed by
        // `ExpiredObjectDeleteMarker`, or by `Days` once older than them.
        let older = versions::older(b, refs, &name);
        if !current
            && older.len() == 1
            && let Some(m) = older.first()
            && m.rec.delete_marker
            && rules.iter().any(|r| {
                r.matches(&key, 0, &Vec::new())
                    && (r.expired_delete_marker
                        || r.expire_days.is_some_and(|d| {
                            m.rec.noncurrent_ns / 1_000_000_000 + i64::from(d) * day <= t
                        }))
            })
            && versions::delete(b, refs, &name, mode, Some(&m.vid)).is_ok()
        {
            s.markers += 1;
        }
    }
}

/// Multipart uploads begun longer ago than a rule allows.
fn uploads(b: &Bucket, rules: &[Rule], day: i64, s: &mut Swept) {
    let Ok(d) = b.open(
        &fsops::join(&crate::ops::UPLOADS),
        OFlags::RDONLY | OFlags::DIRECTORY,
    ) else {
        return;
    };
    let Ok(dir) = fs::Dir::read_from(&d) else {
        return;
    };
    let t = now();
    for e in dir.flatten() {
        let Ok(id) = e.file_name().to_str() else {
            continue;
        };
        if !crate::ops::valid_upload_id(id) {
            continue;
        }
        let Ok(info) = crate::ops::read_info(b, id) else {
            continue;
        };
        let due = rules.iter().any(|r| {
            r.enabled
                && r.abort_days
                    .is_some_and(|d| info.initiated + i64::from(d) * day <= t)
                && info.key.starts_with(&r.filter.prefix)
        });
        if due && fsops::remove_tree(b, &crate::ops::upload_segs(id)).is_ok() {
            s.uploads += 1;
        }
    }
}

/// Run the sweeps for as long as the gateway runs.
pub async fn run(st: Arc<State>, interval: Duration, day: i64) {
    loop {
        tokio::time::sleep(interval).await;
        let conf = st.conf.get();
        if !conf.lifecycle_node {
            continue;
        }
        for b in conf.s3.buckets.iter().filter(|b| !b.lifecycle.is_empty()) {
            let Ok(rules) = tess_s3::lifecycle::parse(b.lifecycle.as_bytes()) else {
                eprintln!(
                    "tess-s3d: bucket {}: lifecycle configuration unreadable",
                    b.name
                );
                continue;
            };
            let Some(owner) = conf.s3.account(&b.account) else {
                continue;
            };
            let id = Ident {
                uid: owner.uid,
                gid: owner.gid,
                groups: owner.groups.clone(),
            };
            let (path, any, mode, name) = (
                b.path.clone(),
                st.any_fs,
                Mode::of(&b.versioning),
                b.name.clone(),
            );
            let r = tokio::task::spawn_blocking(move || {
                ident::as_user(&id, || {
                    fsops::open_bucket(&path, any).map(|bk| sweep(&bk, &rules, mode, day))
                })
            })
            .await;
            match r {
                Ok(Ok(Ok(s))) => {
                    if s.expired + s.noncurrent + s.markers + s.uploads > 0 {
                        eprintln!(
                            "tess-s3d: lifecycle of {name}: {} expired, {} older versions, {} delete markers, {} uploads",
                            s.expired, s.noncurrent, s.markers, s.uploads
                        );
                    }
                }
                Ok(Ok(Err(e)) | Err(e)) => eprintln!("tess-s3d: lifecycle of {name}: {e}"),
                Err(e) => eprintln!("tess-s3d: lifecycle of {name}: {e}"),
            }
        }
    }
}
