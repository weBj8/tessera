//! File system side of the gateway (§18a.3–§18a.5): buckets, objects as
//! files, the attribute record, publishing new files, directory listings.
//! Everything here is blocking and runs as the request's account
//! (`ident::as_user`).

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags, ResolveFlags, XattrFlags};
use rustix::io::Errno;
use tess_s3::S3Error;
use tess_s3::list::{self, Entry};
use tess_s3::meta::{self, Record};

/// `statfs` type of a Tessera file system ("TESS").
pub const TESSERA_MAGIC: i64 = 0x5445_5353;
/// Mode of files and directories the gateway makes.
pub const FILE_MODE: u32 = 0o644;
pub const DIR_MODE: u32 = 0o755;

/// An S3 error for a failed system call; `missing` stands for `ENOENT`.
pub fn s3err(e: Errno, missing: fn() -> S3Error) -> S3Error {
    match e {
        Errno::NOENT => missing(),
        Errno::ACCESS | Errno::PERM | Errno::ROFS => S3Error::access_denied(),
        Errno::NAMETOOLONG => S3Error::key_too_long(),
        Errno::NOTDIR | Errno::ISDIR | Errno::EXIST | Errno::NOTEMPTY => {
            S3Error::invalid_request("the key conflicts with a file or directory in its path")
                .with_message(format!(
                    "the key conflicts with a file or directory in its path ({e})"
                ))
        }
        Errno::NOSPC => S3Error::unavailable().with_message("no space left on the file system"),
        Errno::DQUOT => S3Error::access_denied().with_message("quota exceeded"),
        e => S3Error::internal().with_message(format!("file system error: {e}")),
    }
}

/// A bucket's directory, opened.
pub struct Bucket {
    pub fd: OwnedFd,
}

/// Open the directory of a bucket; it must be on a Tessera file system
/// unless `any_fs` (tests).
pub fn open_bucket(path: &str, any_fs: bool) -> Result<Bucket, S3Error> {
    let fd = fs::open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => S3Error::unavailable()
            .with_message("the bucket's directory is missing (is its file system mounted?)"),
        e => s3err(e, S3Error::no_such_bucket),
    })?;
    if !any_fs {
        let st = fs::fstatfs(&fd).map_err(|e| s3err(e, S3Error::no_such_bucket))?;
        #[allow(clippy::unnecessary_cast)]
        if st.f_type as i64 != TESSERA_MAGIC {
            return Err(S3Error::unavailable()
                .with_message("the bucket's file system is not mounted on this node"));
        }
    }
    Ok(Bucket { fd })
}

fn beneath<Fd: AsFd>(dir: Fd, path: &str, flags: OFlags, mode: u32) -> Result<OwnedFd, Errno> {
    fs::openat2(
        dir,
        if path.is_empty() { "." } else { path },
        flags | OFlags::CLOEXEC,
        Mode::from_raw_mode(mode),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
    )
}

pub fn join(segs: &[&str]) -> String {
    segs.join("/")
}

impl Bucket {
    /// Directory `segs` below the bucket (`O_PATH`).
    pub fn dir(&self, segs: &[&str]) -> Result<OwnedFd, Errno> {
        beneath(&self.fd, &join(segs), OFlags::PATH | OFlags::DIRECTORY, 0)
    }

    /// Directory `segs`, made with its missing parents.
    pub fn make_dir(&self, segs: &[&str]) -> Result<OwnedFd, Errno> {
        match self.dir(segs) {
            Err(Errno::NOENT) => {}
            r => return r,
        }
        for i in 0..segs.len() {
            let parent = self.dir(segs.get(..i).unwrap_or_default())?;
            let name = segs.get(i).copied().unwrap_or_default();
            match fs::mkdirat(&parent, name, Mode::from_raw_mode(DIR_MODE)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e),
            }
        }
        self.dir(segs)
    }

    /// Open `path` (below the bucket) with `flags`.
    pub fn open(&self, path: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
        beneath(&self.fd, path, flags, 0)
    }
}

/// `/proc/self/fd/N/name`: a path to `name` in an `O_PATH` directory,
/// for the calls that have no `*at` form.
fn proc_path(dir: &OwnedFd, name: &str) -> String {
    if name.is_empty() {
        format!("/proc/self/fd/{}", dir.as_raw_fd())
    } else {
        format!("/proc/self/fd/{}/{name}", dir.as_raw_fd())
    }
}

/// The attribute record of an open file or directory.
pub fn record_of<Fd: AsFd>(fd: Fd) -> Option<Record> {
    let mut buf = vec![0u8; 16 << 10];
    let n = fs::fgetxattr(fd, meta::XATTR, &mut buf[..]).ok()?;
    Some(Record::parse(buf.get(..n)?))
}

/// The attribute record of `name` in directory `dir` (not following a
/// symbolic link).
pub fn record_at(dir: &OwnedFd, name: &str) -> Option<Record> {
    let mut buf = vec![0u8; 16 << 10];
    let n = fs::lgetxattr(proc_path(dir, name), meta::XATTR, &mut buf[..]).ok()?;
    Some(Record::parse(buf.get(..n)?))
}

pub fn set_record<Fd: AsFd>(fd: Fd, r: &Record) -> Result<(), Errno> {
    fs::fsetxattr(fd, meta::XATTR, r.encode().as_bytes(), XattrFlags::empty())
}

/// Size, modification time (ns), inode and type of a file.
#[derive(Debug, Clone, Copy)]
pub struct Stat {
    pub size: u64,
    pub mtime_ns: i64,
    pub ino: u64,
    pub dir: bool,
    pub regular: bool,
}

#[allow(clippy::unnecessary_cast)]
fn conv(s: &fs::Stat) -> Stat {
    let ft = fs::FileType::from_raw_mode(s.st_mode as _);
    Stat {
        size: s.st_size as u64,
        mtime_ns: (s.st_mtime as i64)
            .saturating_mul(1_000_000_000)
            .saturating_add(s.st_mtime_nsec as i64),
        ino: s.st_ino as u64,
        dir: ft == fs::FileType::Directory,
        regular: ft == fs::FileType::RegularFile,
    }
}

pub fn stat<Fd: AsFd>(fd: Fd) -> Result<Stat, Errno> {
    fs::fstat(fd).map(|s| conv(&s))
}

pub fn stat_at(dir: &OwnedFd, name: &str) -> Result<Stat, Errno> {
    fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map(|s| conv(&s))
}

/// The ETag of a file: its record's, if the record still describes its
/// content, else one made of its modification time and inode.
pub fn etag(r: Option<&Record>, st: &Stat) -> String {
    match r {
        Some(r) if !r.etag.is_empty() && r.size == st.size && r.mtime_ns == st.mtime_ns => {
            r.etag.clone()
        }
        _ => meta::fallback_etag(st.mtime_ns, st.ino),
    }
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    if fs::open(
        "/dev/urandom",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|f| rustix::io::read(&f, &mut b[..]))
    .is_err()
    {
        // Unique enough for temporary names and request ids.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> ((i % 16) * 8)) as u8 ^ (i as u8);
        }
    }
    tess_s3::hex(&b)
}

/// A file being written, not yet published under its key.
pub struct NewFile {
    pub file: File,
    /// Its directory.
    pub dir: OwnedFd,
    /// The temporary name, if the file system has no `O_TMPFILE`.
    named: Option<String>,
}

fn tmp_name() -> String {
    format!("{}.tmp.{}", tess_s3::key::RESERVED, random_hex(12))
}

/// A new unnamed file in `dir`.
pub fn create_tmp(dir: OwnedFd) -> Result<NewFile, Errno> {
    match fs::openat(
        &dir,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    ) {
        Ok(fd) => Ok(NewFile {
            file: File::from(fd),
            dir,
            named: None,
        }),
        Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL) => {
            let name = tmp_name();
            let fd = fs::openat(
                &dir,
                &name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
                Mode::from_raw_mode(FILE_MODE),
            )?;
            Ok(NewFile {
                file: File::from(fd),
                dir,
                named: Some(name),
            })
        }
        Err(e) => Err(e),
    }
}

impl NewFile {
    /// Link the file under a temporary name of its directory and return
    /// the name (the caller renames it into place, or removes it).
    pub fn link_tmp(mut self) -> Result<String, Errno> {
        match self.named.take() {
            Some(t) => Ok(t),
            None => {
                let t = tmp_name();
                fs::linkat(
                    fs::CWD,
                    format!("/proc/self/fd/{}", self.file.as_raw_fd()),
                    &self.dir,
                    &t,
                    AtFlags::SYMLINK_FOLLOW,
                )?;
                Ok(t)
            }
        }
    }

    /// Give the file the name `name` in its directory, atomically
    /// replacing what was there (`noreplace`: failing with `EEXIST`).
    pub fn publish(mut self, name: &str, noreplace: bool) -> Result<(), Errno> {
        let tmp = match self.named.take() {
            Some(t) => t,
            None => {
                let t = tmp_name();
                fs::linkat(
                    fs::CWD,
                    format!("/proc/self/fd/{}", self.file.as_raw_fd()),
                    &self.dir,
                    &t,
                    AtFlags::SYMLINK_FOLLOW,
                )?;
                t
            }
        };
        let flags = if noreplace {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        let r = fs::renameat_with(&self.dir, &tmp, &self.dir, name, flags);
        if r.is_err() {
            let _ = fs::unlinkat(&self.dir, &tmp, AtFlags::empty());
        }
        r
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        // Not published: a named temporary file goes.
        if let Some(t) = self.named.take() {
            let _ = fs::unlinkat(&self.dir, &t, AtFlags::empty());
        }
    }
}

/// Remove the directories `segs` leaves empty, deepest first, up to the
/// bucket; directory objects stay.
pub fn prune(b: &Bucket, segs: &[&str]) {
    let mut n = segs.len();
    while n > 0 {
        let Some((name, parents)) = segs.get(..n).and_then(|s| s.split_last()) else {
            return;
        };
        let Ok(parent) = b.dir(parents) else { return };
        if record_at(&parent, name).is_some_and(|r| r.dir) {
            return;
        }
        if fs::unlinkat(&parent, *name, AtFlags::REMOVEDIR).is_err() {
            return;
        }
        n -= 1;
    }
}

/// Remove directory `segs` below the bucket and everything in it.
pub fn remove_tree(b: &Bucket, segs: &[&str]) -> Result<(), Errno> {
    let path = join(segs);
    let fd = b.open(&path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let mut names = Vec::new();
    for e in fs::Dir::read_from(&fd)? {
        let e = e?;
        let n = e.file_name().to_string_lossy().into_owned();
        if n != "." && n != ".." {
            names.push((n, e.file_type() == fs::FileType::Directory));
        }
    }
    for (n, is_dir) in names {
        if is_dir {
            let mut s: Vec<&str> = segs.to_vec();
            s.push(&n);
            remove_tree(b, &s)?;
        } else {
            match fs::unlinkat(&fd, n.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e),
            }
        }
    }
    drop(fd);
    let Some((name, parents)) = segs.split_last() else {
        return Ok(());
    };
    let parent = b.dir(parents)?;
    match fs::unlinkat(&parent, *name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// A directory's modification and change times (ns) and sorted entries.
type Cached = (i64, i64, Arc<Vec<Entry>>);

/// Sorted directory listings, kept while the directory's times stay
/// (§18a.5).
#[derive(Default)]
pub struct DirCache {
    map: Mutex<HashMap<(u64, u64), Cached>>,
}

/// Directories and entries the cache holds at most.
const CACHE_DIRS: usize = 4096;
const CACHE_ENTRIES: usize = 4 << 20;

impl DirCache {
    #[allow(clippy::unnecessary_cast)]
    fn entries(&self, fd: &OwnedFd) -> Result<Arc<Vec<Entry>>, Errno> {
        let st = fs::fstat(fd)?;
        let id = (st.st_dev as u64, st.st_ino as u64);
        let times = (
            (st.st_mtime as i64) * 1_000_000_000 + st.st_mtime_nsec as i64,
            (st.st_ctime as i64) * 1_000_000_000 + st.st_ctime_nsec as i64,
        );
        if let Ok(m) = self.map.lock()
            && let Some((mt, ct, v)) = m.get(&id)
            && (*mt, *ct) == times
        {
            return Ok(v.clone());
        }
        let mut v = Vec::new();
        for e in fs::Dir::read_from(fd)? {
            let e = e?;
            let Ok(name) = e.file_name().to_str() else {
                continue;
            };
            if name == "." || name == ".." || tess_s3::key::reserved(name) {
                continue;
            }
            let dir = match e.file_type() {
                fs::FileType::Directory => true,
                fs::FileType::RegularFile => false,
                fs::FileType::Unknown => match fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(s) => match fs::FileType::from_raw_mode(s.st_mode as _) {
                        fs::FileType::Directory => true,
                        fs::FileType::RegularFile => false,
                        _ => continue,
                    },
                    Err(_) => continue,
                },
                _ => continue,
            };
            v.push(Entry {
                name: name.to_owned(),
                dir,
            });
        }
        list::sort(&mut v);
        let v = Arc::new(v);
        if let Ok(mut m) = self.map.lock() {
            let total: usize = m.values().map(|(_, _, e)| e.len()).sum();
            if m.len() >= CACHE_DIRS || total + v.len() > CACHE_ENTRIES {
                m.clear();
            }
            if v.len() <= CACHE_ENTRIES {
                m.insert(id, (times.0, times.1, v.clone()));
            }
        }
        Ok(v)
    }
}

/// A bucket's tree for listing.
pub struct Tree<'a> {
    pub bucket: &'a Bucket,
    pub cache: &'a DirCache,
    /// The first error met (permissions), reported instead of a listing
    /// with holes.
    pub error: Option<Errno>,
    /// Also list the names that have older versions only (deleted keys,
    /// ListObjectVersions).
    pub versions: bool,
}

impl list::Tree for Tree<'_> {
    fn entries(&mut self, dir: &str) -> Option<Arc<Vec<Entry>>> {
        // A directory of keys has no empty segment (a prefix like `/` or
        // `a//` names none).
        if dir.starts_with('/') || dir.contains("//") {
            return None;
        }
        let path = dir.trim_end_matches('/');
        let fd = match self.bucket.open(path, OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::XDEV | Errno::LOOP | Errno::NAMETOOLONG) => {
                return None;
            }
            Err(e) => {
                self.error.get_or_insert(e);
                return None;
            }
        };
        let v = match self.cache.entries(&fd) {
            Ok(v) => v,
            Err(e) => {
                self.error.get_or_insert(e);
                return None;
            }
        };
        if !self.versions {
            return Some(v);
        }
        // Not cached: a change in the versions directory leaves the
        // directory's own times as they were.
        let mut all: Vec<Entry> = (*v).clone();
        let vpath = if path.is_empty() {
            tess_s3::VERSIONS_DIR.to_owned()
        } else {
            format!("{path}/{}", tess_s3::VERSIONS_DIR)
        };
        if let Ok(vd) = self.bucket.open(&vpath, OFlags::RDONLY | OFlags::DIRECTORY)
            && let Ok(dir) = fs::Dir::read_from(&vd)
        {
            for e in dir.flatten() {
                let Ok(n) = e.file_name().to_str() else {
                    continue;
                };
                if n == "." || n == ".." {
                    continue;
                }
                if !all.iter().any(|x| x.name == n && !x.dir) {
                    all.push(Entry {
                        name: n.to_owned(),
                        dir: false,
                    });
                }
            }
            list::sort(&mut all);
        }
        Some(Arc::new(all))
    }

    fn is_dir_object(&mut self, dir: &str) -> bool {
        if dir.starts_with('/') || dir.contains("//") {
            return false;
        }
        let path = dir.trim_end_matches('/');
        self.bucket
            .open(path, OFlags::RDONLY | OFlags::DIRECTORY)
            .ok()
            .and_then(record_of)
            .is_some_and(|r| r.dir)
    }
}

/// Copy `len` bytes of `src` from `off` to the end of `dst`.
pub fn copy_range(src: &File, mut off: u64, dst: &File, mut len: u64) -> Result<(), Errno> {
    while len > 0 {
        let chunk = usize::try_from(len.min(1 << 30)).unwrap_or(1 << 30);
        let n = match fs::copy_file_range(src, Some(&mut off), dst, None, chunk) {
            Ok(0) => return Err(Errno::IO),
            Ok(n) => n,
            Err(Errno::XDEV | Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => {
                return copy_by_read(src, off, dst, len);
            }
            Err(e) => return Err(e),
        };
        len -= n as u64;
    }
    Ok(())
}

fn copy_by_read(src: &File, mut off: u64, dst: &File, mut len: u64) -> Result<(), Errno> {
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; 1 << 20];
    let mut d = dst;
    while len > 0 {
        let want = usize::try_from(len.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = src
            .read_at(buf.get_mut(..want).unwrap_or_default(), off)
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
        if n == 0 {
            return Err(Errno::IO);
        }
        d.write_all(buf.get(..n).unwrap_or_default())
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
        off += n as u64;
        len -= n as u64;
    }
    Ok(())
}
