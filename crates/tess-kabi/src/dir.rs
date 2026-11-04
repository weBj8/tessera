//! Directory metanodes (§9.8): namespace operations a node ships to the
//! node holding a directory's tokens, as C structs.

use tess_format::inode::Ts;
use tess_proto::msg::{DirAttr, DirOp, DirOpReply, dir_flags, dir_op, dir_reply_flags};
use tess_proto::types::Mode;
use tess_proto::wire::{Bytes, Wire};

use crate::fs::{tess_attr, tess_ts};
use crate::{TESS_EINVAL, id16, node, slice, tess_node};

/// Longest name in a `tess_dirop`.
pub const TESS_DIR_NAME_MAX: usize = 255;
/// Longest symbolic link target in a `tess_dirop`.
pub const TESS_DIR_TARGET_MAX: usize = 4096;
const _: () = assert!(TESS_DIR_TARGET_MAX == tess_proto::msg::MAX_LINK_TARGET);
/// Size of a name buffer of `tess_dirop` (the longest name and a NUL).
pub const TESS_DIR_NAME_BUF: usize = 256;
const _: () = assert!(TESS_DIR_NAME_BUF == TESS_DIR_NAME_MAX + 1);

/// A shipped namespace operation (`DirOp`): `op` one of `TESS_DIROP_*`
/// (the values of `tess_proto::msg::dir_op`), `flags` of `DirOp.flags`.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_dirop {
    pub op: u32,
    pub flags: u32,
    pub dir: u64,
    pub ino: u64,
    pub mode: u32,
    pub umask: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub now: tess_ts,
    pub name_len: u32,
    pub name2_len: u32,
    pub target_len: u32,
    pub name: [u8; TESS_DIR_NAME_BUF],
    pub name2: [u8; TESS_DIR_NAME_BUF],
    pub target: [u8; TESS_DIR_TARGET_MAX],
}

pub const TESS_DIROP_LOOKUP: u32 = 1;
pub const TESS_DIROP_CREATE: u32 = 2;
pub const TESS_DIROP_SYMLINK: u32 = 3;
pub const TESS_DIROP_LINK: u32 = 4;
pub const TESS_DIROP_UNLINK: u32 = 5;
pub const TESS_DIROP_RMDIR: u32 = 6;
pub const TESS_DIROP_RENAME: u32 = 7;
pub const TESS_DIROP_COMMIT: u32 = 8;
/// Free orphan `ino` (generation in `mode`) on the node holding its
/// inode-object token; `dir` and the names are unused (§10.4).
pub const TESS_DIROP_REAP: u32 = 9;
/// The in-memory size and times of a file from its XW range holder (§9.2).
pub const TESS_DIROP_ATTR: u32 = 10;
/// `CREATE`: an existing `name` is returned instead of `EEXIST`.
pub const TESS_DIRF_OPEN: u32 = 1;
/// `LOOKUP`: only the inode number (`attr.ino`); the requester checks the
/// generation of the inode it has itself.
pub const TESS_DIRF_NAME: u32 = 2;
/// `RENAME`: the `RENAME_*` flags are shifted by this.
pub const TESS_DIRF_RENAME_SHIFT: u32 = 8;
/// Reply: the metanode has no other use for the directory: take its
/// tokens next time instead of shipping.
pub const TESS_DIRR_IDLE: u32 = 1;
/// Reply to `CREATE` with `TESS_DIRF_OPEN`: the file was created.
pub const TESS_DIRR_CREATED: u32 = 2;
/// Reply: `other` holds an inode's attributes.
pub const TESS_DIRR_OTHER: u32 = 4;
/// Reply: this node is not the directory's metanode (it holds none of
/// its tokens or does not have the file system mounted): ask the token
/// server again.
pub const TESS_DIRR_NOT_METANODE: u32 = 8;
/// Reply: the inode left without links (`attr` of an unlink, `other` of a
/// rename) is freed by the metanode, so the requester's eviction leaves
/// it. No longer set: the requester frees it (§9.8).
pub const TESS_DIRR_FREED: u32 = 16;

// The values above are the wire's (literals for cbindgen).
const _: () = {
    assert!(TESS_DIROP_LOOKUP == dir_op::LOOKUP as u32);
    assert!(TESS_DIROP_CREATE == dir_op::CREATE as u32);
    assert!(TESS_DIROP_SYMLINK == dir_op::SYMLINK as u32);
    assert!(TESS_DIROP_LINK == dir_op::LINK as u32);
    assert!(TESS_DIROP_UNLINK == dir_op::UNLINK as u32);
    assert!(TESS_DIROP_RMDIR == dir_op::RMDIR as u32);
    assert!(TESS_DIROP_RENAME == dir_op::RENAME as u32);
    assert!(TESS_DIROP_COMMIT == dir_op::COMMIT as u32);
    assert!(TESS_DIROP_REAP == dir_op::REAP as u32);
    assert!(TESS_DIROP_ATTR == dir_op::ATTR as u32);
    assert!(TESS_DIRF_OPEN == dir_flags::OPEN);
    assert!(TESS_DIRF_NAME == dir_flags::NAME);
    assert!(TESS_DIRF_RENAME_SHIFT == dir_flags::RENAME_SHIFT);
    assert!(TESS_DIRR_IDLE == dir_reply_flags::IDLE);
    assert!(TESS_DIRR_CREATED == dir_reply_flags::CREATED);
    assert!(TESS_DIRR_OTHER == dir_reply_flags::OTHER);
    assert!(TESS_DIRR_NOT_METANODE == dir_reply_flags::NOT_METANODE);
    assert!(TESS_DIRR_FREED == dir_reply_flags::FREED);
};

/// The answer to a `tess_dirop`: `err` 0 or a negated errno.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_dir_reply {
    pub err: i32,
    pub flags: u32,
    pub attr: tess_attr,
    pub dir: tess_attr,
    pub other: tess_attr,
}

fn ts(t: tess_ts) -> Ts {
    Ts {
        sec: t.sec,
        nsec: t.nsec,
    }
}

fn cts(t: Ts) -> tess_ts {
    tess_ts {
        sec: t.sec,
        nsec: t.nsec,
    }
}

fn wattr(a: &tess_attr) -> DirAttr {
    DirAttr {
        ino: a.ino,
        generation: a.generation,
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        rdev: a.rdev,
        size: a.size,
        blocks: a.blocks,
        atime: ts(a.atime),
        mtime: ts(a.mtime),
        ctime: ts(a.ctime),
        btime: ts(a.btime),
        flags: a.flags,
    }
}

fn cattr(a: &DirAttr) -> tess_attr {
    tess_attr {
        ino: a.ino,
        generation: a.generation,
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        rdev: a.rdev,
        size: a.size,
        blocks: a.blocks,
        atime: cts(a.atime),
        mtime: cts(a.mtime),
        ctime: cts(a.ctime),
        btime: cts(a.btime),
        flags: a.flags,
    }
}

fn bytes(b: &[u8], len: u32) -> Option<Bytes> {
    let v = b.get(..len as usize)?;
    let mut out = alloc::vec::Vec::new();
    out.try_reserve_exact(v.len()).ok()?;
    out.extend_from_slice(v);
    Some(Bytes(out))
}

fn fill(dst: &mut [u8], src: &[u8]) -> Option<u32> {
    dst.get_mut(..src.len())?.copy_from_slice(src);
    u32::try_from(src.len()).ok()
}

/// Ship `op` of file system `fs_id` to `server`, the directory's metanode.
/// Completes with `TESS_ACT_NSD_DONE` for `cookie`, `data[..len]` the
/// encoded reply ([`tess_dir_reply_decode`]).
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes; `op` a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dir_call(
    n: *mut tess_node,
    cookie: u64,
    server: u32,
    fs_id: *const u8,
    op: *const tess_dirop,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    if op.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let o = unsafe { &*op };
    let (Ok(code), Some(name), Some(name2), Some(target)) = (
        u8::try_from(o.op),
        bytes(&o.name, o.name_len),
        bytes(&o.name2, o.name2_len),
        bytes(&o.target, o.target_len),
    ) else {
        return TESS_EINVAL;
    };
    let d = DirOp {
        op: code,
        flags: o.flags,
        dir: o.dir,
        name,
        name2,
        target,
        ino: o.ino,
        mode: o.mode,
        umask: o.umask,
        uid: o.uid,
        gid: o.gid,
        rdev: o.rdev,
        now: ts(o.now),
    };
    if d.check().is_err() {
        return TESS_EINVAL;
    }
    n.svc.dir_call(cookie, server, fs, d);
    0
}

/// Decode the reply data of a `tess_node_dir_call` into `out`.
///
/// # Safety
/// `data` readable for `len` bytes; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dir_reply_decode(
    data: *const u8,
    len: usize,
    out: *mut tess_dir_reply,
) -> i32 {
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let Ok(r) = DirOpReply::from_slice(unsafe { slice(data, len) }) else {
        return crate::TESS_EIO;
    };
    let err = match i32::try_from(r.err) {
        Ok(e) if e < 4096 => -e,
        _ => crate::TESS_EIO,
    };
    // SAFETY: caller contract.
    unsafe {
        *out = tess_dir_reply {
            err,
            flags: r.flags,
            attr: cattr(&r.attr),
            dir: cattr(&r.dir),
            other: cattr(&r.other),
        };
    }
    0
}

/// Decode the `data[..len]` of a `TESS_ACT_DIROP` into `out`.
///
/// # Safety
/// `data` readable for `len` bytes; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dirop_decode(
    data: *const u8,
    len: usize,
    out: *mut tess_dirop,
) -> i32 {
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let Ok(d) = DirOp::from_slice(unsafe { slice(data, len) }) else {
        return crate::TESS_EIO;
    };
    // SAFETY: caller contract (`out` is large: filled in place).
    let o = unsafe { &mut *out };
    o.op = u32::from(d.op);
    o.flags = d.flags;
    o.dir = d.dir;
    o.ino = d.ino;
    o.mode = d.mode;
    o.umask = d.umask;
    o.uid = d.uid;
    o.gid = d.gid;
    o.rdev = d.rdev;
    o.now = cts(d.now);
    let (Some(a), Some(b), Some(c)) = (
        fill(&mut o.name, &d.name.0),
        fill(&mut o.name2, &d.name2.0),
        fill(&mut o.target, &d.target.0),
    ) else {
        return crate::TESS_EIO;
    };
    o.name_len = a;
    o.name2_len = b;
    o.target_len = c;
    0
}

/// Answer a `TESS_ACT_DIROP` from `(from, xid)`.
///
/// # Safety
/// `n` must be live; `r` a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dir_reply(
    n: *mut tess_node,
    from: u32,
    xid: u64,
    r: *const tess_dir_reply,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    if r.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let r = unsafe { &*r };
    let reply = DirOpReply {
        err: r.err.unsigned_abs(),
        flags: r.flags,
        attr: wattr(&r.attr),
        dir: wattr(&r.dir),
        other: wattr(&r.other),
    };
    n.svc.dir_reply(from, xid, reply);
}

/// Acquire key `key_type`/`ino` in `want` (all of it for a range key)
/// for an operation that ships to the key's single conflicting holder
/// instead of revoking it: a directory's `InodeObj` for a namespace
/// operation to its metanode (§9.8), a file's `Range` in RO for a
/// `stat` asked of its writer (§9.2). Completes with `TESS_ACT_TOK_DONE`
/// for `cookie`: status `-EREMOTE` with the holder in `seq`, or as
/// `tess_node_tok_acquire`.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_acquire_ship(
    n: *mut tess_node,
    cookie: u64,
    server: u32,
    fs_id: *const u8,
    key_type: u32,
    ino: u64,
    want: u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    let Some(key) = crate::key(key_type, ino) else {
        return TESS_EINVAL;
    };
    let Some(m) = crate::mode(want) else {
        return TESS_EINVAL;
    };
    if m == Mode::Nl {
        return TESS_EINVAL;
    }
    let server = if server != 0 {
        server
    } else {
        match n.prepared.iter().find(|p| p.fs_id == fs) {
            Some(p) => p.token_server,
            None => return TESS_EINVAL,
        }
    };
    n.svc.tok_acquire_ship(cookie, server, fs, key, m);
    0
}
