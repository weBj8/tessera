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
/// Directories with more than this many entries stream through bounded
/// min-selection (`select_top_k`, §18a.5) instead of caching the full list.
const CACHE_DIR_LIMIT: usize = 16_384;

type DirId = (u64, u64);
type DirTimes = (i64, i64);

#[allow(clippy::unnecessary_cast)]
fn dir_stat_key(fd: &OwnedFd) -> Result<(DirId, DirTimes), Errno> {
    let st = fs::fstat(fd)?;
    let id = (st.st_dev as u64, st.st_ino as u64);
    let times = (
        (st.st_mtime as i64) * 1_000_000_000 + st.st_mtime_nsec as i64,
        (st.st_ctime as i64) * 1_000_000_000 + st.st_ctime_nsec as i64,
    );
    Ok((id, times))
}

fn read_dir_entry(fd: &OwnedFd, e: &fs::DirEntry) -> Option<Entry> {
    let name = e.file_name().to_str().ok()?;
    if name == "." || name == ".." || tess_s3::key::reserved(name) {
        return None;
    }
    let dir = match e.file_type() {
        fs::FileType::Directory => true,
        fs::FileType::RegularFile => false,
        fs::FileType::Unknown => match fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => match fs::FileType::from_raw_mode(s.st_mode as _) {
                fs::FileType::Directory => true,
                fs::FileType::RegularFile => false,
                _ => return None,
            },
            Err(_) => return None,
        },
        _ => return None,
    };
    Some(Entry {
        name: name.to_owned(),
        dir,
    })
}

impl DirCache {
    /// Incrementally patch a cached directory after a local put/mkdir without
    /// discarding and re-reading the entire directory (§18a.5).
    pub fn note_put(&self, dir_fd: &OwnedFd, name: &str, dir: bool) {
        if tess_s3::key::reserved(name) {
            return;
        }
        let Ok((id, times)) = dir_stat_key(dir_fd) else {
            return;
        };
        let Ok(mut m) = self.map.lock() else {
            return;
        };
        let Some((mt, ct, arc)) = m.get_mut(&id) else {
            return;
        };
        let entry = Entry {
            name: name.to_owned(),
            dir,
        };
        let v = Arc::make_mut(arc);
        if v.len() >= CACHE_DIR_LIMIT {
            m.remove(&id);
            return;
        }
        let pos = v.partition_point(|e| {
            let a = e.name.as_bytes().iter().chain(e.dir.then_some(&b'/'));
            let b = entry
                .name
                .as_bytes()
                .iter()
                .chain(entry.dir.then_some(&b'/'));
            a.cmp(b) == std::cmp::Ordering::Less
        });
        if v.get(pos) != Some(&entry) {
            v.insert(pos, entry);
        }
        *mt = times.0;
        *ct = times.1;
    }

    /// Incrementally patch a cached directory after a local unlink/rmdir (§18a.5).
    pub fn note_delete(&self, dir_fd: &OwnedFd, name: &str, dir: bool) {
        let Ok((id, times)) = dir_stat_key(dir_fd) else {
            return;
        };
        let Ok(mut m) = self.map.lock() else {
            return;
        };
        let Some((mt, ct, arc)) = m.get_mut(&id) else {
            return;
        };
        let v = Arc::make_mut(arc);
        if let Some(pos) = v.iter().position(|e| e.name == name && e.dir == dir) {
            v.remove(pos);
        }
        *mt = times.0;
        *ct = times.1;
    }

    #[allow(clippy::unnecessary_cast)]
    fn entries(&self, fd: &OwnedFd) -> Result<Arc<Vec<Entry>>, Errno> {
        let (id, times) = dir_stat_key(fd)?;
        if let Ok(m) = self.map.lock()
            && let Some((mt, ct, v)) = m.get(&id)
            && (*mt, *ct) == times
        {
            return Ok(v.clone());
        }
        let mut v = Vec::new();
        for e in fs::Dir::read_from(fd)? {
            let e = e?;
            if let Some(ent) = read_dir_entry(fd, &e) {
                v.push(ent);
            }
        }
        list::sort(&mut v);
        let v = Arc::new(v);
        if v.len() <= CACHE_DIR_LIMIT
            && let Ok(mut m) = self.map.lock()
        {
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

    /// Bounded-memory listing of directory `fd`: hits the cache when warm,
    /// caches small directories (`<= CACHE_DIR_LIMIT`), and streams larger
    /// directories directly through `list::select_top_k` (`O(limit)` memory,
    /// §18a.5).
    fn entries_window(
        &self,
        fd: &OwnedFd,
        dir: &str,
        np: Option<&str>,
        marker: &str,
        limit: usize,
    ) -> Result<(Arc<Vec<Entry>>, bool), Errno> {
        let (id, times) = dir_stat_key(fd)?;
        if let Ok(m) = self.map.lock()
            && let Some((mt, ct, v)) = m.get(&id)
            && (*mt, *ct) == times
        {
            return Ok((v.clone(), false));
        }
        let mut small: Option<Vec<Entry>> = Some(Vec::new());
        let mut streamed: Vec<Entry> = Vec::new();
        let mut has_more = false;
        let mut raw_iter = fs::Dir::read_from(fd)?;
        while let Some(res) = raw_iter.next() {
            let e = res?;
            let Some(ent) = read_dir_entry(fd, &e) else {
                continue;
            };
            if let Some(v) = small.as_mut() {
                v.push(ent);
                if v.len() > CACHE_DIR_LIMIT {
                    // Spill into bounded O(limit) top-k selection for the rest of the dir.
                    let taken = small.take().unwrap_or_default();
                    let rest = raw_iter.filter_map(|r| r.ok().and_then(|d| read_dir_entry(fd, &d)));
                    let (top, more) =
                        list::select_top_k(taken.into_iter().chain(rest), dir, np, marker, limit);
                    streamed = top;
                    has_more = more;
                    break;
                }
            }
        }
        if let Some(mut v) = small {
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
            Ok((v, false))
        } else {
            Ok((Arc::new(streamed), has_more))
        }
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

    fn entries_window(
        &mut self,
        dir: &str,
        np: Option<&str>,
        marker: &str,
        limit: usize,
    ) -> Option<(Arc<Vec<Entry>>, bool)> {
        if self.versions {
            return self.entries(dir).map(|v| (v, false));
        }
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
        match self.cache.entries_window(&fd, dir, np, marker, limit) {
            Ok(v) => Some(v),
            Err(e) => {
                self.error.get_or_insert(e);
                None
            }
        }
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

/// Split a range copy `(src_off, dst_off, len)` on a file system with data
/// block size `blk_size` into `(prefix_copy, aligned_donate, suffix_copy)`
/// bytes (§18a.4). When `src_off` and `dst_off` have different alignments mod
/// `blk_size`, nothing is block-aligned and `(len, 0, 0)` is returned.
pub fn plan_donate_range(src_off: u64, dst_off: u64, len: u64, blk_size: u64) -> (u64, u64, u64) {
    if blk_size == 0 || !blk_size.is_power_of_two() || len < blk_size {
        return (len, 0, 0);
    }
    let mask = blk_size - 1;
    if (src_off & mask) != (dst_off & mask) {
        return (len, 0, 0);
    }
    let rem = src_off & mask;
    let prefix = if rem == 0 { 0 } else { blk_size - rem };
    if prefix >= len {
        return (len, 0, 0);
    }
    let after_prefix = len - prefix;
    let donate = after_prefix & !mask;
    let suffix = after_prefix - donate;
    (prefix, donate, suffix)
}

#[repr(C)]
struct TessDonateReq {
    src_fd: i32,
    flags: u32,
    src_off: u64,
    dst_off: u64,
    len: u64,
    donated: u64,
}

const _: () = assert!(std::mem::size_of::<TessDonateReq>() == 40);
/// `_IOWR('T', 0x11, struct tess_donate_req)` matching `kernel/tessera.h`.
const TESS_IOC_DONATE_BLOCKS: rustix::ioctl::Opcode =
    rustix::ioctl::opcode::read_write::<TessDonateReq>(b'T', 0x11);

#[allow(unsafe_code)]
fn donate_ioctl(
    src: &File,
    src_off: u64,
    dst: &File,
    dst_off: u64,
    len: u64,
) -> Result<u64, Errno> {
    use std::os::fd::AsRawFd;
    let mut req = TessDonateReq {
        src_fd: src.as_raw_fd(),
        flags: 0,
        src_off,
        dst_off,
        len,
        donated: 0,
    };
    // SAFETY: `TESS_IOC_DONATE_BLOCKS` expects a mutable `TessDonateReq` pointer.
    let ctl = unsafe {
        rustix::ioctl::Updater::<{ TESS_IOC_DONATE_BLOCKS }, TessDonateReq>::new(&mut req)
    };
    // SAFETY: `dst` is a valid open file descriptor; `req` lives across the syscall.
    unsafe { rustix::ioctl::ioctl(dst, ctl) }?;
    Ok(req.donated)
}

/// Append `len` bytes from `src` at `src_off` to `dst` at `dst_off`, donating
/// whole-block aligned runs via `TESS_IOC_DONATE_BLOCKS` when supported and
/// copying only unaligned boundary bytes or non-donatable blocks (§18a.4).
/// Returns `(donated_bytes, copied_bytes)`.
pub fn donate_or_copy_range(
    src: &File,
    src_off: u64,
    dst: &File,
    dst_off: u64,
    len: u64,
) -> Result<(u64, u64), Errno> {
    use std::io::{Seek, SeekFrom};
    let blk_size = fs::fstat(dst).map_or(65_536, |st| (st.st_blksize as u64).max(4096));
    let (prefix, donate_len, suffix) = plan_donate_range(src_off, dst_off, len, blk_size);
    let mut donated_total = 0u64;
    let mut copied_total = 0u64;
    let mut s_off = src_off;
    let mut d_off = dst_off;

    if prefix > 0 {
        copy_range(src, s_off, dst, prefix)?;
        s_off += prefix;
        d_off += prefix;
        copied_total += prefix;
    }
    if donate_len > 0 {
        match donate_ioctl(src, s_off, dst, d_off, donate_len) {
            Ok(got) if got > 0 => {
                donated_total += got;
                s_off += got;
                d_off += got;
                let mut d = dst;
                d.seek(SeekFrom::Start(d_off))
                    .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
                let rem = donate_len - got;
                if rem > 0 {
                    copy_range(src, s_off, dst, rem)?;
                    s_off += rem;
                    copied_total += rem;
                }
            }
            Ok(_)
            | Err(Errno::NOTTY | Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL | Errno::ACCESS) => {
                copy_range(src, s_off, dst, donate_len)?;
                s_off += donate_len;
                copied_total += donate_len;
            }
            Err(e) => return Err(e),
        }
    }
    if suffix > 0 {
        copy_range(src, s_off, dst, suffix)?;
        copied_total += suffix;
    }
    Ok((donated_total, copied_total))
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn plan_donate_10gib_multipart_writes_under_1_percent() {
        // 10 GiB upload: 1,024 parts of 10 MiB each (multiple of 64 KiB and 2 MiB;
        // also test 4 MiB aligned parts of 8 MiB).
        for (blk_size, part_size, n_parts) in [
            (64 * 1024u64, 10 * 1024 * 1024u64, 1024u64),
            (4 * 1024 * 1024u64, 8 * 1024 * 1024u64, 1280u64),
        ] {
            let total = part_size * n_parts;
            let mut dst_off = 0u64;
            let mut donated = 0u64;
            let mut copied = 0u64;
            for _ in 0..n_parts {
                let (pre, don, suf) = plan_donate_range(0, dst_off, part_size, blk_size);
                copied += pre + suf;
                donated += don;
                dst_off += part_size;
            }
            assert_eq!(donated + copied, total);
            assert_eq!(copied, 0, "block-aligned parts must copy 0 bytes");
            assert!(copied * 100 < total);
        }
        // Final unaligned tail part (e.g. 500 KiB + 123 B) copies only the 123 B tail!
        let tail = 500 * 1024 + 123u64;
        let (pre, don, suf) = plan_donate_range(0, 10 << 30, tail, 64 * 1024);
        assert_eq!(pre, 0);
        assert_eq!(don, 7 * 64 * 1024);
        assert_eq!(suf, tail - don);
    }
}
