//! Directory metanodes (§9.8): namespace operations a node ships to the
//! node holding a directory's tokens, as C structs.

use alloc::vec::Vec;
use tess_format::inode::Ts;
use tess_proto::msg::{
    DirAttr, DirOp, DirOpBatch, DirOpBatchReply, DirOpItem, DirOpReply, FileLoc, MAX_DIROP_BATCH,
    MAX_FILE_MAP, dir_flags, dir_op, dir_reply_flags,
};
use tess_proto::types::Mode;
use tess_proto::wire::{Bytes, Dec, Wire};

use crate::fs::{tess_attr, tess_copy, tess_loc, tess_ts};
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
    /// Exactly-once request identity (`EXT_DIROP_REQ`, §9.8): `(req_node, req_inc, req_seq)`
    /// plus `req_retry` (`1` on retry after transient failure or metanode failover).
    pub req_node: u32,
    pub req_inc: u32,
    pub req_seq: u64,
    pub req_retry: u8,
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
/// Map whole blocks `ino..ino + mode` of file `dir` at its metanode
/// (`tess_proto::msg::dir_op::FMAP`); the reply carries their locations.
pub const TESS_DIROP_FMAP: u32 = 11;
/// Blocks an `FMAP` mapped unwritten are written (`dir_op::FWRITTEN`).
pub const TESS_DIROP_FWRITTEN: u32 = 12;
/// Publish a file's size and times at its metanode (`dir_op::FSIZE`).
pub const TESS_DIROP_FSIZE: u32 = 13;
/// Busy check (`uid == 0`) or dcache drop (`uid != 0`) for unlinking a fileset.
pub const TESS_DIROP_FSET_CHECK: u32 = 14;
/// Most blocks one `FMAP` maps.
pub const TESS_FILE_MAP_MAX: u32 = 256;
/// Most operations carried in one `DirOpBatch` RPC (§9.8).
pub const TESS_DIROP_BATCH_MAX: u32 = 32;
const _: () = assert!(TESS_DIROP_BATCH_MAX as usize <= MAX_DIROP_BATCH);
/// `CREATE`: an existing `name` is returned instead of `EEXIST`.
pub const TESS_DIRF_OPEN: u32 = 1;
/// `LOOKUP`: only the inode number (`attr.ino`); the requester checks the
/// generation of the inode it has itself.
pub const TESS_DIRF_NAME: u32 = 2;
/// `FSIZE`: commit before answering.
pub const TESS_DIRF_SYNC: u32 = 4;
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
/// Reply: the holder only held `InodeObj` in `RO` with no recent local `XW`
/// change and no other node shipping changes (§9.8).
pub const TESS_DIRR_RO_IDLE: u32 = 32;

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
    assert!(TESS_DIROP_FMAP == dir_op::FMAP as u32);
    assert!(TESS_DIROP_FWRITTEN == dir_op::FWRITTEN as u32);
    assert!(TESS_DIROP_FSIZE == dir_op::FSIZE as u32);
    assert!(TESS_DIROP_FSET_CHECK == dir_op::FSET_CHECK as u32);
    assert!(TESS_FILE_MAP_MAX == MAX_FILE_MAP);
    assert!(TESS_FILE_MAP_MAX as usize == crate::fs::TESS_MAP_RANGE_MAX);
    assert!(TESS_DIRF_SYNC == dir_flags::SYNC);
    assert!(TESS_DIRF_RENAME_SHIFT == dir_flags::RENAME_SHIFT);
    assert!(TESS_DIRR_IDLE == dir_reply_flags::IDLE);
    assert!(TESS_DIRR_CREATED == dir_reply_flags::CREATED);
    assert!(TESS_DIRR_OTHER == dir_reply_flags::OTHER);
    assert!(TESS_DIRR_NOT_METANODE == dir_reply_flags::NOT_METANODE);
    assert!(TESS_DIRR_FREED == dir_reply_flags::FREED);
    assert!(TESS_DIRR_RO_IDLE == dir_reply_flags::RO_IDLE);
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

/// Current `(node_id, incarnation)` of `n` (0, 0 before join), for tagging
/// forwarded `DirOp` requests (§9.8).
///
/// # Safety
/// `n` must be live; `node_id` and `inc` writable if non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_local_id(n: *const tess_node, node_id: *mut u32, inc: *mut u32) {
    // SAFETY: caller contract.
    let (id, incarnation) = unsafe { n.as_ref() }.map_or((0, 0), |n| n.svc.node().local_identity());
    if !node_id.is_null() {
        // SAFETY: caller contract.
        unsafe { node_id.write(id) };
    }
    if !inc.is_null() {
        // SAFETY: caller contract.
        unsafe { inc.write(incarnation) };
    }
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
    n.svc.dir_call_idemp(
        cookie,
        server,
        fs,
        d,
        o.req_node,
        o.req_inc,
        o.req_seq,
        o.req_retry,
    );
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
    // SAFETY: caller contract.
    unsafe { put_reply(&r, out) };
    0
}

/// Fill `out` from `r`.
///
/// # Safety
/// `out` writable.
unsafe fn put_reply(r: &DirOpReply, out: *mut tess_dir_reply) {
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
}

/// Decode the reply data of an `FMAP` sent by `tess_node_dir_call`: the
/// reply into `out` and, when it succeeded, up to `max` block locations
/// into `loc` and whether each is unwritten into `unwritten`. The number
/// of locations, or `TESS_EIO` for a malformed reply.
///
/// # Safety
/// `data` readable for `len` bytes; `out` writable; `loc` and
/// `unwritten` writable for `max` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dir_reply_decode_locs(
    data: *const u8,
    len: usize,
    out: *mut tess_dir_reply,
    loc: *mut tess_loc,
    unwritten: *mut bool,
    max: u32,
) -> i32 {
    if out.is_null() || loc.is_null() || unwritten.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let mut d = Dec::new(unsafe { slice(data, len) });
    let Ok(r) = DirOpReply::decode(&mut d) else {
        return crate::TESS_EIO;
    };
    // SAFETY: caller contract.
    unsafe { put_reply(&r, out) };
    if r.err != 0 {
        return 0;
    }
    let Ok(v) = Vec::<FileLoc>::decode(&mut d) else {
        return crate::TESS_EIO;
    };
    if d.end().is_err() || v.len() > max as usize {
        return crate::TESS_EIO;
    }
    for (i, l) in v.iter().enumerate() {
        // SAFETY: i < v.len() <= max, caller contract.
        unsafe {
            *loc.add(i) = tess_loc {
                disk: l.disk,
                len: 0,
                off: l.off,
                alt: [
                    tess_copy {
                        disk: l.alt0_disk,
                        off: l.alt0_off,
                    },
                    tess_copy {
                        disk: l.alt1_disk,
                        off: l.alt1_off,
                    },
                ],
                ino: 0,
                logical: 0,
            };
            *unwritten.add(i) = l.unwritten;
        }
    }
    v.len() as i32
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
    let raw = unsafe { slice(data, len) };
    let mut dec = Dec::new(raw);
    let Ok(d) = DirOp::decode(&mut dec) else {
        return crate::TESS_EIO;
    };
    let req_id = tess_proto::catalog::parse_exts(dec.rest())
        .ok()
        .and_then(|exts| tess_proto::catalog::ext_dirop_req(&exts))
        .unwrap_or((0, 0, 0, 0));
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
    o.req_node = req_id.0;
    o.req_inc = req_id.1;
    o.req_seq = req_id.2;
    o.req_retry = req_id.3;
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

/// Ship a batch of `count` same-directory operations (`ops[0..count]`) of file
/// system `fs_id` to `server`, the directory's metanode (§9.8). Completes with
/// `TESS_ACT_NSD_DONE` for `cookie`, `data[..len]` the encoded batch reply
/// ([`tess_dir_batch_reply_decode`]).
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes; `ops` readable for `count`
/// non-null `tess_dirop` pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dir_batch_call(
    n: *mut tess_node,
    cookie: u64,
    server: u32,
    fs_id: *const u8,
    ops: *const *const tess_dirop,
    count: u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    if ops.is_null() || count == 0 || count > TESS_DIROP_BATCH_MAX {
        return TESS_EINVAL;
    }
    let mut items = Vec::new();
    if items.try_reserve_exact(count as usize).is_err() {
        return -12;
    }
    let mut dir = 0u64;
    for i in 0..count as usize {
        // SAFETY: `i < count`, caller contract.
        let p = unsafe { *ops.add(i) };
        if p.is_null() {
            return TESS_EINVAL;
        }
        // SAFETY: checked non-null.
        let o = unsafe { &*p };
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
        if i == 0 {
            dir = d.dir;
        }
        items.push(DirOpItem {
            op: d,
            req_node: o.req_node,
            req_inc: o.req_inc,
            req_seq: o.req_seq,
            req_retry: o.req_retry,
        });
    }
    let batch = DirOpBatch { dir, items };
    if batch.check().is_err() {
        return TESS_EINVAL;
    }
    n.svc.dir_batch_call(cookie, server, fs, batch);
    0
}

/// Decode the reply data of a `tess_node_dir_batch_call` into `out[0..max]`.
/// Returns the number of decoded replies, or a negative errno.
///
/// # Safety
/// `data` readable for `len` bytes; `out` writable for `max` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dir_batch_reply_decode(
    data: *const u8,
    len: usize,
    out: *mut tess_dir_reply,
    max: u32,
) -> i32 {
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let Ok(r) = DirOpBatchReply::from_slice(unsafe { slice(data, len) }) else {
        return crate::TESS_EIO;
    };
    if r.replies.len() > max as usize {
        return crate::TESS_EIO;
    }
    for (i, rep) in r.replies.iter().enumerate() {
        // SAFETY: `i < r.replies.len() <= max`.
        unsafe { put_reply(rep, out.add(i)) };
    }
    r.replies.len() as i32
}

/// Decode a `TESS_ACT_DIROP_BATCH` payload (`data[..len]`) into `out[0..max]`.
/// Returns the number of decoded operations, or a negative errno.
///
/// # Safety
/// `data` readable for `len` bytes; `out` writable for `max` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_dirop_batch_decode(
    data: *const u8,
    len: usize,
    out: *mut tess_dirop,
    max: u32,
) -> i32 {
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let Ok(b) = DirOpBatch::from_slice(unsafe { slice(data, len) }) else {
        return crate::TESS_EIO;
    };
    if b.items.len() > max as usize {
        return crate::TESS_EIO;
    }
    for (i, it) in b.items.iter().enumerate() {
        // SAFETY: `i < b.items.len() <= max`.
        let o = unsafe { &mut *out.add(i) };
        o.op = u32::from(it.op.op);
        o.flags = it.op.flags;
        o.dir = it.op.dir;
        o.ino = it.op.ino;
        o.mode = it.op.mode;
        o.umask = it.op.umask;
        o.uid = it.op.uid;
        o.gid = it.op.gid;
        o.rdev = it.op.rdev;
        o.now = cts(it.op.now);
        o.req_node = it.req_node;
        o.req_inc = it.req_inc;
        o.req_seq = it.req_seq;
        o.req_retry = it.req_retry;
        let (Some(nl), Some(n2l), Some(tl)) = (
            fill(&mut o.name, &it.op.name.0),
            fill(&mut o.name2, &it.op.name2.0),
            fill(&mut o.target, &it.op.target.0),
        ) else {
            return crate::TESS_EIO;
        };
        o.name_len = nl;
        o.name2_len = n2l;
        o.target_len = tl;
        if let Some(z) = o.name.get_mut(nl as usize) {
            *z = 0;
        }
        if let Some(z) = o.name2.get_mut(n2l as usize) {
            *z = 0;
        }
    }
    b.items.len() as i32
}

/// Answer a `TESS_ACT_DIROP_BATCH` from `(from, xid)` with `count` replies.
///
/// # Safety
/// `n` must be live; `replies` readable for `count` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dir_batch_reply(
    n: *mut tess_node,
    from: u32,
    xid: u64,
    replies: *const tess_dir_reply,
    count: u32,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    if replies.is_null() || count == 0 || count > TESS_DIROP_BATCH_MAX {
        return;
    }
    let mut out = Vec::new();
    if out.try_reserve_exact(count as usize).is_err() {
        n.svc
            .dir_batch_reply_err(from, xid, tess_proto::types::TessErr::NoMem);
        return;
    }
    for i in 0..count as usize {
        // SAFETY: `i < count`, caller contract.
        let r = unsafe { &*replies.add(i) };
        out.push(DirOpReply {
            err: r.err.unsigned_abs(),
            flags: r.flags,
            attr: wattr(&r.attr),
            dir: wattr(&r.dir),
            other: wattr(&r.other),
        });
    }
    n.svc
        .dir_batch_reply(from, xid, DirOpBatchReply { replies: out });
}

/// Fail a `TESS_ACT_DIROP_BATCH` from `(from, xid)` with negated errno `err`.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dir_batch_reply_err(
    n: *mut tess_node,
    from: u32,
    xid: u64,
    err: i32,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    let te = if err == -12 {
        tess_proto::types::TessErr::NoMem
    } else {
        tess_proto::types::TessErr::Proto
    };
    n.svc.dir_batch_reply_err(from, xid, te);
}

/// Answer an `FMAP` from `(from, xid)`: `r`, and when it succeeded the
/// `cnt` block locations `loc` and their unwritten flags `unwritten`.
///
/// # Safety
/// `n` must be live; `r` a valid pointer; `loc` and `unwritten`
/// readable for `cnt` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dir_reply_locs(
    n: *mut tess_node,
    from: u32,
    xid: u64,
    r: *const tess_dir_reply,
    loc: *const tess_loc,
    unwritten: *const bool,
    cnt: u32,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    if r.is_null() || (cnt > 0 && (loc.is_null() || unwritten.is_null())) || cnt > MAX_FILE_MAP {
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
    let mut v = Vec::new();
    if r.err == 0 {
        if v.try_reserve_exact(cnt as usize).is_err() {
            n.svc
                .dir_reply_err(from, xid, tess_proto::types::TessErr::NoMem);
            return;
        }
        for i in 0..cnt as usize {
            // SAFETY: i < cnt, caller contract.
            let (l, u) = unsafe { (&*loc.add(i), *unwritten.add(i)) };
            v.push(FileLoc {
                disk: l.disk,
                off: l.off,
                alt0_disk: l.alt[0].disk,
                alt0_off: l.alt[0].off,
                alt1_disk: l.alt[1].disk,
                alt1_off: l.alt[1].off,
                unwritten: u,
            });
        }
    }
    match Wire::to_vec(&v) {
        Ok(bulk) => n.svc.dir_reply_bulk(from, xid, reply, &bulk),
        Err(_) => n
            .svc
            .dir_reply_err(from, xid, tess_proto::types::TessErr::NoMem),
    }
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
    if server == 0 && !n.prepared.iter().any(|p| p.fs_id == fs) {
        return TESS_EINVAL;
    }
    n.svc.tok_acquire_ship(cookie, server, fs, key, m);
    0
}
