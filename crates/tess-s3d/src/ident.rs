//! Running file operations as an account (§18a.7): the calling thread
//! takes the account's uid, gid and supplementary gids for the duration,
//! with per-thread system calls (glibc's would change every thread), its
//! saved uid staying 0 so it can switch back.

use std::sync::atomic::{AtomicBool, Ordering};

use rustix::process::{Gid, Uid};
use rustix::thread::{set_thread_groups, set_thread_res_gid, set_thread_res_uid};
use tess_s3::S3Error;

/// Whether to switch at all: only a process running as root can, and a
/// gateway started as another user (tests) acts as that user.
static SWITCH: AtomicBool = AtomicBool::new(false);

/// Decide at start whether identities are switched.
pub fn init() -> bool {
    let root = rustix::process::geteuid().is_root();
    SWITCH.store(root, Ordering::Relaxed);
    root
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// Puts the thread back to root; a thread that can't be restored must not
/// run anything else, so the process stops.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        let r = set_thread_res_uid(None, Some(Uid::ROOT), None)
            .and_then(|()| set_thread_res_gid(None, Some(Gid::ROOT), None))
            .and_then(|()| set_thread_groups(&[]));
        if let Err(e) = r {
            eprintln!("tess-s3d: cannot switch a thread back to root: {e}");
            std::process::abort();
        }
    }
}

/// Run `f` as `id`.
pub fn as_user<T>(id: &Ident, f: impl FnOnce() -> T) -> Result<T, S3Error> {
    if !SWITCH.load(Ordering::Relaxed) {
        return Ok(f());
    }
    let groups: Vec<Gid> = id.groups.iter().map(|g| Gid::from_raw(*g)).collect();
    // Groups and gid first: once the euid is not 0, the thread can't
    // change them.
    let r = set_thread_groups(&groups)
        .and_then(|()| set_thread_res_gid(None, Some(Gid::from_raw(id.gid)), None));
    let restore = Restore;
    r.and_then(|()| set_thread_res_uid(None, Some(Uid::from_raw(id.uid)), None))
        .map_err(|e| {
            S3Error::internal().with_message(format!("cannot take the account's identity: {e}"))
        })?;
    let out = f();
    drop(restore);
    Ok(out)
}
