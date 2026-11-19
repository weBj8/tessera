//! Versioning (§18a.11), as NooBaa's NSFS: the current version of a key
//! is the file at its path; older versions and delete markers are files
//! in `<dir>/.tess-s3.versions/<name>/`, named by version id (`null` for
//! the null version). Invariant: if the key's path exists, it is the
//! latest version.

use std::os::fd::{AsRawFd, OwnedFd};

use rustix::fs::{self, AtFlags, Mode as FMode, OFlags, RenameFlags};
use rustix::io::Errno;
use tess_s3::S3Error;
use tess_s3::meta::Record;

use crate::fsops::{self, Bucket, NewFile, s3err};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Never enabled: a PUT replaces, a DELETE removes.
    Off,
    Enabled,
    Suspended,
}

impl Mode {
    pub fn of(s: &str) -> Self {
        match s {
            "Enabled" => Self::Enabled,
            "Suspended" => Self::Suspended,
            _ => Self::Off,
        }
    }
}

/// A new version id: 16 hex digits of the inverted time (ns), so ids sort
/// newest first, and 8 random ones.
pub fn new_vid() -> String {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    format!("{:016x}{}", u64::MAX - ns, fsops::random_hex(4))
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i64)
}

/// The attribute of a key's versions directory that holds the last
/// noncurrent time given there.
const LAST: &str = "user.s3.last";

/// The time a version stops being current, which orders a key's versions:
/// the clock, but later than any given before, also by a node whose clock
/// is ahead of this one's.
fn noncurrent_now(vd: &OwnedFd) -> i64 {
    let path = format!("/proc/self/fd/{}", vd.as_raw_fd());
    let mut buf = [0u8; 24];
    let last = fs::getxattr(path.as_str(), LAST, &mut buf[..])
        .ok()
        .and_then(|n| std::str::from_utf8(buf.get(..n)?).ok()?.parse::<i64>().ok())
        .unwrap_or(0);
    let t = now_ns().max(last.saturating_add(1));
    let _ = fs::setxattr(
        path.as_str(),
        LAST,
        t.to_string().as_bytes(),
        fs::XattrFlags::empty(),
    );
    t
}

/// The id a record names (`null` when it has none).
pub fn vid_of(r: &Record) -> &str {
    if r.version.is_empty() {
        "null"
    } else {
        &r.version
    }
}

fn not_found() -> S3Error {
    S3Error {
        code: "NoSuchVersion",
        status: 404,
        message: "The specified version does not exist.".into(),
    }
}

/// The versions directory of `name` in directory `parents`.
fn vdir(b: &Bucket, parents: &[&str], name: &str, create: bool) -> Result<OwnedFd, Errno> {
    let mut segs: Vec<&str> = parents.to_vec();
    segs.push(tess_s3::VERSIONS_DIR);
    segs.push(name);
    if create {
        b.make_dir(&segs)
    } else {
        b.dir(&segs)
    }
}

/// Remove the versions directory of `name` if it is empty, and the
/// directory's versions directory if that is empty too.
fn tidy(b: &Bucket, parents: &[&str], name: &str) {
    let mut segs: Vec<&str> = parents.to_vec();
    segs.push(tess_s3::VERSIONS_DIR);
    if let Ok(d) = b.dir(&segs)
        && fs::unlinkat(&d, name, AtFlags::REMOVEDIR).is_ok()
        && let Ok(p) = b.dir(parents)
        && fs::unlinkat(&p, tess_s3::VERSIONS_DIR, AtFlags::REMOVEDIR).is_ok()
    {
        // The key's last trace gone: its directories go as a DELETE's do.
        fsops::prune(b, parents);
    }
}

/// One version of a key, not the current one.
pub struct Version {
    pub vid: String,
    pub rec: Record,
    pub st: fsops::Stat,
}

/// The older versions and delete markers of `name`, newest first.
pub fn older(b: &Bucket, parents: &[&str], name: &str) -> Vec<Version> {
    let Ok(d) = vdir(b, parents, name, false) else {
        return Vec::new();
    };
    let Ok(rd) = b.open(
        &format!(
            "{}{}/{name}",
            if parents.is_empty() {
                String::new()
            } else {
                format!("{}/", fsops::join(parents))
            },
            tess_s3::VERSIONS_DIR
        ),
        OFlags::RDONLY | OFlags::DIRECTORY,
    ) else {
        return Vec::new();
    };
    let mut v = Vec::new();
    if let Ok(dir) = fs::Dir::read_from(&rd) {
        for e in dir.flatten() {
            let Ok(n) = e.file_name().to_str() else {
                continue;
            };
            if !tess_s3::valid_version_id(n) {
                continue;
            }
            let (Ok(st), Some(rec)) = (fsops::stat_at(&d, n), fsops::record_at(&d, n)) else {
                continue;
            };
            v.push(Version {
                vid: n.to_owned(),
                rec,
                st,
            });
        }
    }
    // Newest first: by when each stopped being current.
    v.sort_by(|a, b| {
        b.rec
            .noncurrent_ns
            .cmp(&a.rec.noncurrent_ns)
            .then_with(|| a.vid.cmp(&b.vid))
    });
    v
}

/// Move the file `from` of directory `dir` (the key's former current
/// version, record `rec`) into the versions directory as noncurrent.
fn retire(
    b: &Bucket,
    dir: &OwnedFd,
    from: &str,
    parents: &[&str],
    name: &str,
    rec: &Record,
) -> Result<(), S3Error> {
    let vd = vdir(b, parents, name, true).map_err(|e| s3err(e, S3Error::internal))?;
    let vid = vid_of(rec).to_owned();
    fs::renameat(dir, from, &vd, vid.as_str()).map_err(|e| s3err(e, S3Error::internal))?;
    let mut r = rec.clone();
    r.noncurrent_ns = noncurrent_now(&vd);
    let path = format!("/proc/self/fd/{}/{vid}", vd.as_raw_fd());
    fs::lsetxattr(
        path,
        tess_s3::meta::XATTR,
        r.encode().as_bytes(),
        fs::XattrFlags::empty(),
    )
    .map_err(|e| s3err(e, S3Error::internal))
}

/// Drop the null version among the older ones, if any.
fn drop_null(b: &Bucket, parents: &[&str], name: &str) {
    if let Ok(vd) = vdir(b, parents, name, false) {
        let _ = fs::unlinkat(&vd, "null", AtFlags::empty());
    }
}

/// Publish `nf` (its record written, synced) as the current version of
/// `parents/name`, displacing the current one as versioning `mode` says.
pub fn publish(
    b: &Bucket,
    nf: NewFile,
    rec: &Record,
    parents: &[&str],
    name: &str,
    mode: Mode,
    noreplace: bool,
) -> Result<(), S3Error> {
    if mode == Mode::Off || noreplace {
        return nf.publish(name, noreplace).map_err(|e| match e {
            Errno::EXIST if noreplace => S3Error::precondition_failed(),
            e => s3err(e, S3Error::no_such_key),
        });
    }
    let dir = b.dir(parents).map_err(|e| s3err(e, S3Error::no_such_key))?;
    let tmp = nf.link_tmp().map_err(|e| s3err(e, S3Error::internal))?;
    loop {
        match fs::renameat_with(&dir, tmp.as_str(), &dir, name, RenameFlags::EXCHANGE) {
            Ok(()) => {
                // The old current version is now under the temporary name.
                let old = fsops::record_at(&dir, &tmp).unwrap_or_default();
                if mode == Mode::Suspended && vid_of(&old) == "null" {
                    let _ = fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
                } else {
                    retire(b, &dir, &tmp, parents, name, &old)?;
                }
                if mode == Mode::Suspended {
                    drop_null(b, parents, name);
                }
                let _ = rec;
                return Ok(());
            }
            Err(Errno::NOENT) => {
                match fs::renameat_with(&dir, tmp.as_str(), &dir, name, RenameFlags::NOREPLACE) {
                    Ok(()) => {
                        if mode == Mode::Suspended {
                            drop_null(b, parents, name);
                        }
                        return Ok(());
                    }
                    // Another PUT made the key meanwhile: exchange with it.
                    Err(Errno::EXIST) => continue,
                    Err(e) => {
                        let _ = fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
                        return Err(s3err(e, S3Error::no_such_key));
                    }
                }
            }
            Err(e) => {
                let _ = fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
                return Err(s3err(e, S3Error::no_such_key));
            }
        }
    }
}

/// What a DELETE did.
#[derive(Debug, Default)]
pub struct Deleted {
    /// The version removed or the delete marker made.
    pub vid: Option<String>,
    pub marker: bool,
}

fn make_marker(b: &Bucket, parents: &[&str], name: &str, vid: &str) -> Result<(), S3Error> {
    let vd = vdir(b, parents, name, true).map_err(|e| s3err(e, S3Error::internal))?;
    let fd = fs::openat(
        &vd,
        vid,
        OFlags::CREATE | OFlags::WRONLY | OFlags::TRUNC | OFlags::CLOEXEC,
        FMode::from_raw_mode(fsops::FILE_MODE),
    )
    .map_err(|e| s3err(e, S3Error::internal))?;
    let r = Record {
        etag: String::new(),
        version: if vid == "null" {
            String::new()
        } else {
            vid.to_owned()
        },
        delete_marker: true,
        noncurrent_ns: noncurrent_now(&vd),
        ..Record::default()
    };
    fsops::set_record(&fd, &r).map_err(|e| s3err(e, S3Error::internal))
}

/// Make the newest older version current again if it is not a delete
/// marker (the key's path being free).
fn promote(b: &Bucket, parents: &[&str], name: &str) {
    let Some(v) = older(b, parents, name).into_iter().next() else {
        tidy(b, parents, name);
        fsops::prune(b, parents);
        return;
    };
    if v.rec.delete_marker {
        return;
    }
    let (Ok(vd), Ok(dir)) = (vdir(b, parents, name, false), b.dir(parents)) else {
        return;
    };
    if fs::renameat_with(&vd, v.vid.as_str(), &dir, name, RenameFlags::NOREPLACE).is_ok() {
        let mut r = v.rec;
        r.noncurrent_ns = 0;
        if let Ok(fd) = b.open(&fsops::join(&[parents, &[name]].concat()), OFlags::RDONLY) {
            let _ = fsops::set_record(&fd, &r);
        }
        tidy(b, parents, name);
    }
}

/// DELETE of `parents/name` (`vid`: of one version).
pub fn delete(
    b: &Bucket,
    parents: &[&str],
    name: &str,
    mode: Mode,
    vid: Option<&str>,
) -> Result<Deleted, S3Error> {
    let dir = match b.dir(parents) {
        Ok(d) => Some(d),
        Err(Errno::NOENT | Errno::NOTDIR) => None,
        Err(e) => return Err(s3err(e, S3Error::no_such_key)),
    };
    let current = dir
        .as_ref()
        .and_then(|d| {
            fsops::stat_at(d, name)
                .ok()
                .filter(|s| s.regular)
                .map(|_| d)
        })
        .map(|d| fsops::record_at(d, name).unwrap_or_default());
    match vid {
        Some(v) => {
            if let (Some(d), Some(cur)) = (dir.as_ref(), current.as_ref())
                && vid_of(cur) == v
            {
                fs::unlinkat(d, name, AtFlags::empty())
                    .map_err(|e| s3err(e, S3Error::no_such_key))?;
                promote(b, parents, name);
                return Ok(Deleted {
                    vid: Some(v.to_owned()),
                    marker: false,
                });
            }
            let Ok(vd) = vdir(b, parents, name, false) else {
                // S3 answers a delete of a version that isn't there with
                // success.
                return Ok(Deleted {
                    vid: Some(v.to_owned()),
                    marker: false,
                });
            };
            let rec = fsops::record_at(&vd, v);
            match fs::unlinkat(&vd, v, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(s3err(e, S3Error::internal)),
            }
            let marker = rec.as_ref().is_some_and(|r| r.delete_marker);
            if current.is_none() {
                promote(b, parents, name);
            } else {
                let has_older = !older(b, parents, name).is_empty();
                if !has_older {
                    tidy(b, parents, name);
                }
            }
            Ok(Deleted {
                vid: Some(v.to_owned()),
                marker,
            })
        }
        None => {
            if mode == Mode::Off {
                return Ok(Deleted::default());
            }
            if let (Some(d), Some(cur)) = (dir.as_ref(), current.as_ref()) {
                if mode == Mode::Suspended && vid_of(cur) == "null" {
                    let _ = fs::unlinkat(d, name, AtFlags::empty());
                } else {
                    retire(b, d, name, parents, name, cur)?;
                }
            }
            let mvid = if mode == Mode::Enabled {
                new_vid()
            } else {
                drop_null(b, parents, name);
                "null".to_owned()
            };
            make_marker(b, parents, name, &mvid)?;
            Ok(Deleted {
                vid: Some(mvid),
                marker: true,
            })
        }
    }
}

/// The version `vid` of `parents/name` other than the current one, opened.
pub fn open_older(
    b: &Bucket,
    parents: &[&str],
    name: &str,
    vid: &str,
) -> Result<(OwnedFd, Record), S3Error> {
    let vd = vdir(b, parents, name, false).map_err(|_| not_found())?;
    let fd = fs::openat(&vd, vid, OFlags::RDONLY | OFlags::CLOEXEC, FMode::empty())
        .map_err(|e| s3err(e, not_found))?;
    let rec = fsops::record_of(&fd).unwrap_or_default();
    Ok((fd, rec))
}

/// The latest delete marker of a key whose path is free, if it has one.
pub fn latest_marker(b: &Bucket, parents: &[&str], name: &str) -> Option<String> {
    older(b, parents, name)
        .into_iter()
        .next()
        .filter(|v| v.rec.delete_marker)
        .map(|v| v.vid)
}
