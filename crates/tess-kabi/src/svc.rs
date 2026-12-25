//! Cluster service entry points (§9.3, §13.5): NSD client calls, serving
//! local disks to peers, and token acquire/revoke/relinquish. Results come
//! back through [`crate::tess_node_pop_action`]. Same locking rules as the
//! rest of `tess_node`.

use tess_proto::ctl::ServeNsds;
use tess_proto::types::{Range64, TessErr};
use tess_proto::wire::Wire;

use crate::{TESS_EINVAL, id16, key, mode, node, slice, tess_node};

/// Replace the disks this node serves (Wire-encoded [`ServeNsds`]).
///
/// # Safety
/// `n` must be live; `blob` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_set_nsds(n: *mut tess_node, blob: *const u8, len: usize) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), b) = (unsafe { node(n) }, unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    match ServeNsds::from_slice(b) {
        Ok(s) => {
            n.svc.set_nsds(s);
            0
        }
        Err(_) => TESS_EINVAL,
    }
}

/// Number of served disks.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_n_nsds(n: *mut tess_node) -> u32 {
    // SAFETY: caller contract.
    unsafe { node(n) }.map_or(0, |n| n.svc.served().nsds.len() as u32)
}

/// Device path of served disk `i` into `buf`; returns the length.
///
/// # Safety
/// `n` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_nsd_path(
    n: *mut tess_node,
    i: u32,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = n.svc.served().nsds.get(i as usize) else {
        return TESS_EINVAL;
    };
    let p = &d.dev.0;
    if p.len() > cap || buf.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: `buf` is writable for `cap >= p.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), buf, p.len()) };
    p.len() as i32
}

/// Check the two label copies read from served disk `i` (§6.1): it must
/// carry the label of the NSD configured there.
///
/// # Safety
/// `n` must be live; `a`, `b` readable for `LABEL_SIZE` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_nsd_label_ok(
    n: *mut tess_node,
    i: u32,
    a: *const u8,
    b: *const u8,
) -> i32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return TESS_EINVAL;
    };
    let Some(d) = n.svc.served().nsds.get(i as usize) else {
        return TESS_EINVAL;
    };
    let len = tess_format::label::LABEL_SIZE;
    // SAFETY: caller contract.
    let (a, b) = unsafe { (slice(a, len), slice(b, len)) };
    match tess_format::label::NsdLabel::choose(a, b) {
        Ok((l, _)) if l.nsd_id == d.nsd_id => 0,
        Ok(_) => -22,
        Err(_) => -117,
    }
}

/// Answer a `TESS_ACT_SERVE`: `status` 0 or a negated errno, read data in
/// `data[..len]`, device size in `size` (`INFO`). For a read, `crc` is
/// the CRC32C of the data (`tess_crc_castagnoli`, computed without the module
/// lock); 0 for other ops (the reply computes what it needs).
///
/// # Safety
/// `n` must be live; `data` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_serve_reply(
    n: *mut tess_node,
    from: u32,
    xid: u64,
    serve_op: u32,
    status: i32,
    data: *const u8,
    len: usize,
    size: u64,
    crc: u32,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    let op = match serve_op {
        crate::TESS_SERVE_READ => tess_core::svc::ServeOp::Read,
        crate::TESS_SERVE_WRITE => tess_core::svc::ServeOp::Write,
        crate::TESS_SERVE_FLUSH => tess_core::svc::ServeOp::Flush,
        crate::TESS_SERVE_SETTLE => tess_core::svc::ServeOp::Settle,
        crate::TESS_SERVE_DISCARD => tess_core::svc::ServeOp::Discard,
        _ => tess_core::svc::ServeOp::Info,
    };
    let st = if status == 0 {
        TessErr::Ok
    } else if status == -19 {
        TessErr::NotServed
    } else if status == -13 {
        TessErr::Fenced
    } else if status == crate::TESS_EAGAIN || status == crate::TESS_ESTALE {
        TessErr::StaleEpoch
    } else {
        TessErr::Io
    };
    // SAFETY: caller contract.
    n.svc
        .serve_reply_split(from, xid, op, st, unsafe { slice(data, len) }, size, crc);
}

/// CRC32C (Castagnoli) of `p[..len]`, as the wire and on-disk formats use.
///
/// # Safety
/// `p` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_crc_castagnoli(p: *const u8, len: usize) -> u32 {
    // SAFETY: caller contract.
    tess_format::crc::crc32c(unsafe { slice(p, len) })
}

/// Unkeyed BLAKE2s-256 digest of a bulk payload (`p[..len]`) into `out[..32]`,
/// computed outside transport locks for frame MAC binding (§20.2).
///
/// # Safety
/// `p` readable for `len` bytes; `out` writable for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_hash_bulk(p: *const u8, len: usize, out: *mut u8) {
    if out.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let d = tess_proto::auth::hash_bulk(unsafe { slice(p, len) });
    // SAFETY: `out` checked non-null and writable for 32 bytes.
    unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), out, 32) };
}

/// Opaque streaming BLAKE2s-256 hasher for discarded bulk payloads (§20.2).
#[allow(non_camel_case_types)]
pub struct tess_bulk_hasher {
    inner: tess_proto::auth::BulkHasher,
}

/// Allocate a streaming bulk hasher.
#[unsafe(no_mangle)]
pub extern "C" fn tess_bulk_hasher_new() -> *mut tess_bulk_hasher {
    alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_bulk_hasher {
        inner: tess_proto::auth::BulkHasher::new(),
    }))
}

/// Feed `p[..len]` into a streaming bulk hasher.
///
/// # Safety
/// `h` live or NULL; `p` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_bulk_hasher_update(
    h: *mut tess_bulk_hasher,
    p: *const u8,
    len: usize,
) {
    if h.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe { (*h).inner.update(slice(p, len)) };
}

/// Finalize and free a streaming bulk hasher, writing 32 bytes to `out`.
///
/// # Safety
/// `h` from `tess_bulk_hasher_new` or NULL; `out` NULL or writable for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_bulk_hasher_finish(h: *mut tess_bulk_hasher, out: *mut u8) {
    if h.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let b = unsafe { alloc::boxed::Box::from_raw(h) };
    let d = b.inner.finish();
    if !out.is_null() {
        // SAFETY: `out` checked non-null and writable for 32 bytes.
        unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), out, 32) };
    }
}

/// Free a streaming bulk hasher without finalizing.
///
/// # Safety
/// `h` from `tess_bulk_hasher_new` or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_bulk_hasher_free(h: *mut tess_bulk_hasher) {
    if !h.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { alloc::boxed::Box::from_raw(h) });
    }
}

/// Start an NSD call (`TESS_SERVE_*` kinds) to `server` for disk `nsd_id`
/// at byte `off`; writes send `data[..len]` with precomputed `crc`
/// (scatter-gather when remote), reads fetch `len` bytes. Completes with
/// `TESS_ACT_NSD_DONE` for `cookie`. `TESS_SERVE_SETTLE`: `off` is the xid of
/// the write to settle. A write's own xid goes to `xid` (0: not sent).
///
/// # Safety
/// `n` must be live; `nsd_id` readable for 16 bytes; `data` for `len`;
/// `xid` writable or NULL.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_node_nsd_call(
    n: *mut tess_node,
    cookie: u64,
    server: u32,
    nsd_id: *const u8,
    op: u32,
    off: u64,
    data: *const u8,
    len: usize,
    crc: u32,
    xid: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(id)) = (unsafe { node(n) }, unsafe { id16(nsd_id) }) else {
        return TESS_EINVAL;
    };
    let Ok(l32) = u32::try_from(len) else {
        return TESS_EINVAL;
    };
    match op {
        crate::TESS_SERVE_READ => n.svc.nsd_read(cookie, server, id, off, l32),
        crate::TESS_SERVE_WRITE => {
            // SAFETY: caller contract.
            let d = unsafe { slice(data, len) };
            let sent = n.svc.nsd_write_split(cookie, server, id, off, d, crc);
            if !xid.is_null() {
                // SAFETY: caller contract.
                unsafe { *xid = sent };
            }
        }
        crate::TESS_SERVE_FLUSH => n.svc.nsd_flush(cookie, server, id),
        crate::TESS_SERVE_INFO => n.svc.nsd_info(cookie, server, id),
        crate::TESS_SERVE_SETTLE => n.svc.nsd_settle(cookie, server, id, off),
        crate::TESS_SERVE_DISCARD => {
            let sent = n.svc.nsd_discard(cookie, server, id, off, l32);
            if !xid.is_null() {
                // SAFETY: caller contract.
                unsafe { *xid = sent };
            }
        }
        _ => return TESS_EINVAL,
    }
    0
}

/// Start acquiring a token (`TESS_KEY_*`, `TESS_MODE_*`) of file system
/// `fs_id` from `server`; of a range key, the bytes `[req_start,
/// req_end)` at least and `[des_start, des_end)` where nobody else holds
/// them (§9.2; ignored for other keys). Completes with
/// `TESS_ACT_TOK_DONE` for `cookie`, with the bytes granted.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_node_tok_acquire(
    n: *mut tess_node,
    cookie: u64,
    server: u32,
    fs_id: *const u8,
    key_type: u32,
    key_ino: u64,
    want: u32,
    req_start: u64,
    req_end: u64,
    des_start: u64,
    des_end: u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    let (Some(k), Some(m)) = (key(key_type, key_ino), mode(want)) else {
        return TESS_EINVAL;
    };
    // 0: route automatically to the key's current shard or FSM (§9.7).
    if server == 0 && !n.prepared.iter().any(|p| p.fs_id == fs) {
        return TESS_EINVAL;
    }
    let ranges = if k.is_range() {
        let r = Range64 {
            start: req_start,
            end: req_end,
        };
        let d = Range64 {
            start: des_start,
            end: des_end,
        };
        if r.start >= r.end || d.start > d.end {
            return TESS_EINVAL;
        }
        (r, d)
    } else {
        (Range64::FULL, Range64::FULL)
    };
    n.svc
        .tok_acquire_range(cookie, server, fs, k, m, ranges, alloc::vec::Vec::new());
    0
}

/// Most extra keys of [`tess_node_tok_acquire_with`].
pub const TESS_TOK_EXTRA_MAX: usize = 63;
const _: () = assert!(TESS_TOK_EXTRA_MAX < tess_proto::msg::MAX_ACQUIRE_KEYS);

/// [`tess_node_tok_acquire`] that also asks for `n_extra` more keys
/// (`extra_type[i]`, `extra_ino[i]` in `extra_mode[i]`), granted only
/// where nobody holds them in a conflicting mode: the tokens of the next
/// few operations in one round trip. Those granted are taken with
/// [`tess_node_tok_extras`] once `TESS_ACT_TOK_DONE` came.
///
/// # Safety
/// `n` live; `fs_id` 16 bytes; the three arrays `n_extra` long.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_acquire_with(
    n: *mut tess_node,
    cookie: u64,
    server: u32,
    fs_id: *const u8,
    key_type: u32,
    key_ino: u64,
    want: u32,
    extra_type: *const u32,
    extra_ino: *const u64,
    extra_mode: *const u32,
    n_extra: u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    let (Some(k), Some(m)) = (key(key_type, key_ino), mode(want)) else {
        return TESS_EINVAL;
    };
    let ne = (n_extra as usize).min(TESS_TOK_EXTRA_MAX);
    let mut extras = alloc::vec::Vec::new();
    if ne > 0 && !extra_type.is_null() && !extra_ino.is_null() && !extra_mode.is_null() {
        // SAFETY: caller contract (`n_extra` elements each).
        let (t, i, md) = unsafe {
            (
                core::slice::from_raw_parts(extra_type, ne),
                core::slice::from_raw_parts(extra_ino, ne),
                core::slice::from_raw_parts(extra_mode, ne),
            )
        };
        for ((tj, ij), mj) in t.iter().zip(i).zip(md) {
            if let (Some(k), Some(m)) = (key(*tj, *ij), mode(*mj)) {
                extras.push((k, m));
            }
        }
    }
    if server == 0 && !n.prepared.iter().any(|p| p.fs_id == fs) {
        return TESS_EINVAL;
    }
    n.svc.tok_acquire_with(cookie, server, fs, k, m, extras);
    0
}

/// The extra tokens granted to the acquire `cookie`: up to `cap` into
/// the arrays; returns how many. The caller installs every one
/// (`tess_fs_tok_granted_extra`): the server counts them held.
///
/// # Safety
/// `n` live; the four arrays writable for `cap` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_extras(
    n: *mut tess_node,
    cookie: u64,
    key_type: *mut u32,
    key_ino: *mut u64,
    mode_out: *mut u32,
    seq: *mut u64,
    cap: u32,
) -> u32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return 0;
    };
    let ex = n.svc.take_extras(cookie);
    let mut c = 0usize;
    for (k, m, s) in ex.into_iter().take(cap as usize) {
        let Some((t, i)) = crate::key_c(&k) else {
            continue;
        };
        // SAFETY: c < cap.
        unsafe {
            *key_type.add(c) = t;
            *key_ino.add(c) = i;
            *mode_out.add(c) = crate::mode_c(m);
            *seq.add(c) = s;
        }
        c += 1;
    }
    c as u32
}

/// Set (`op` 0) or test (`op` 1) a POSIX lock of `fs_id` at its lock home
/// (§11.9): bytes `start..=end` of `ino`, `kind` 0 unlock, 1 read,
/// 2 write, for lock owner `owner` (unique on this node) of process `pid`.
/// Completes with `TESS_ACT_NSD_DONE` for `cookie`: status `-EBUSY` when
/// a set conflicts; `data` the conflict (`TESS_PLOCK_CONFLICT_LEN` bytes:
/// node, kind, pid as u32, 4 zero bytes, start, end as u64), `size` 1 if
/// there is one.
///
/// # Safety
/// `n` live, `fs_id` 16 readable bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_node_plock(
    n: *mut tess_node,
    cookie: u64,
    fs_id: *const u8,
    op: u32,
    ino: u64,
    owner: u64,
    pid: u32,
    start: u64,
    end: u64,
    kind: u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    if !n.prepared.iter().any(|p| p.fs_id == fs) {
        return TESS_EINVAL;
    }
    let (Ok(op), Ok(kind)) = (u8::try_from(op), u8::try_from(kind)) else {
        return TESS_EINVAL;
    };
    let req = tess_proto::msg::PlockReq {
        op,
        lock: tess_proto::msg::Plock {
            ino,
            owner,
            pid,
            start,
            end,
            kind,
        },
    };
    if req.check().is_err() {
        return TESS_EINVAL;
    }
    n.svc.plock(cookie, 0, fs, req);
    0
}

/// Bytes of a POSIX lock conflict ([`tess_node_plock`]).
pub const TESS_PLOCK_CONFLICT_LEN: usize = 32;
const _: () = assert!(TESS_PLOCK_CONFLICT_LEN == tess_core::svc::PLOCK_CONFLICT_LEN);

/// Forget call `cookie` (its waiter gave up).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_cancel(n: *mut tess_node, cookie: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.cancel(cookie);
    }
}

/// Answer a `TESS_ACT_REVOKE`: the holder now keeps `kept` and held the
/// grant `seq`.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_revoke_reply(
    n: *mut tess_node,
    from: u32,
    xid: u64,
    ticket: u64,
    key_type: u32,
    key_ino: u64,
    kept: u32,
    seq: u64,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    let (Some(k), Some(m)) = (key(key_type, key_ino), mode(kept)) else {
        return;
    };
    let rep = tess_proto::msg::TokRevokeReply {
        ticket,
        key: k,
        kept_mode: m,
        kept: if m == tess_proto::types::Mode::Nl {
            alloc::vec::Vec::new()
        } else {
            alloc::vec![Range64::FULL]
        },
        seq,
        data: None,
    };
    if let Ok(b) = rep.to_vec() {
        n.svc.tok_revoke_reply(from, xid, &b);
    }
}

/// Refuse a revoke: the mount withdrew (§15.5) and waits for recovery.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_revoke_refuse(n: *mut tess_node, from: u32, xid: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.tok_revoke_refuse(from, xid);
    }
}

/// The revoke `xid` from `from` is still being worked on (§9.3): sent
/// every 10 s until it is answered.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_revoke_busy(n: *mut tess_node, from: u32, xid: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.tok_revoke_busy(from, xid);
    }
}

/// This node's mount of `fs_id` withdrew after an I/O error (§15.5): ask
/// the file system's token server to recover its journal and free its
/// tokens. Repeat until unmount (idempotent).
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_withdraw(n: *mut tess_node, fs_id: *const u8) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return TESS_EINVAL;
    };
    if !n.prepared.iter().any(|p| p.fs_id == fs) {
        return TESS_EINVAL;
    }
    n.svc.tok_withdraw(0, fs);
    0
}

/// Send a Wire-encoded [`tess_proto::msg::AllocReport`] to the allocation
/// manager of `fs_id` (its token server, §10.7); finishes with a
/// `TESS_ACT_NSD_DONE` for `cookie` whose data is the Wire-encoded
/// [`tess_proto::msg::AllocSummary`].
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes; `blob` for `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_alloc_report(
    n: *mut tess_node,
    cookie: u64,
    fs_id: *const u8,
    blob: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), Some(fs), b) = (unsafe { node(n) }, unsafe { id16(fs_id) }, unsafe {
        slice(blob, len)
    }) else {
        return TESS_EINVAL;
    };
    if !n.prepared.iter().any(|p| p.fs_id == fs) {
        return TESS_EINVAL;
    }
    let Ok((r, dirty_want)) = tess_proto::catalog::decode_alloc_report(b) else {
        return TESS_EINVAL;
    };
    n.svc
        .alloc_report_with_budget(Some(cookie), 0, fs, r, dirty_want);
    0
}

/// This node's mount of `fs_id` withdraws (§15.5): from now on revokes are
/// refused until the token server took that. To be called before the mount
/// forgets its tokens or is marked, under the same hold of the node lock;
/// [`tess_node_tok_withdraw`] follows once its last write has ended.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_withdraw_begin(n: *mut tess_node, fs_id: *const u8) {
    // SAFETY: caller contract.
    if let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) {
        n.svc.withdraw_begin(fs);
    }
}

/// Whether a withdraw of `fs_id` is not taken yet, its mount gone or not: a
/// new mount must wait.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_withdraw_pending(n: *mut tess_node, fs_id: *const u8) -> u8 {
    // SAFETY: caller contract.
    match (unsafe { node(n) }, unsafe { id16(fs_id) }) {
        (Some(n), Some(fs)) => u8::from(n.svc.withdraw_pending(&fs)),
        _ => 0,
    }
}

/// Whether the token server took the withdraw of `fs_id`; with `forget`, the
/// mount is gone and wrote its last: a withdraw not taken yet goes on.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_withdraw_acked(
    n: *mut tess_node,
    fs_id: *const u8,
    forget: bool,
) -> bool {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return false;
    };
    if forget {
        n.svc.withdraw_forget(&fs);
        return false;
    }
    n.svc.withdraw_acked(&fs)
}

// ---- Phase 2: 65-shard TokenServer & per-connection fast-path FFI ----------

/// Number of intra-node token server shards (64 HRW partitions + 1 FSM).
pub const TESS_TOK_SHARDS: usize = 65;
const _: () = assert!(TESS_TOK_SHARDS == tess_core::tok::NUM_TOK_SHARDS);

/// Opaque per-shard token server handle protected by `tm.tok_lock[shard]`.
#[allow(non_camel_case_types)]
pub struct tess_tok_shard {
    inner: tess_core::tok::TokShard,
}

/// Opaque per-connection outgoing MAC/framing handle (`c->tx_proto_lock`).
#[allow(non_camel_case_types)]
pub struct tess_tx_cipher {
    inner: tess_core::net::ConnTxCipher,
}

/// Opaque per-connection incoming parser/MAC handle (owned by `conn_rx`).
#[allow(non_camel_case_types)]
pub struct tess_rx_cipher {
    inner: tess_core::net::ConnRxCipher,
}

/// Fast-path RX step kind (`tess_fast_frame::step`).
pub const TESS_FAST_NEED: u32 = 0;
pub const TESS_FAST_FRAME: u32 = 1;
pub const TESS_FAST_DIRECT: u32 = 2;

/// One CRC- and MAC-verified frame produced by [`tess_rx_cipher_step`].
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_fast_frame {
    pub step: u32,
    pub kind: u8,
    pub version: u8,
    pub service: u16,
    pub op: u16,
    pub status: u16,
    pub flags: u32,
    pub xid: u64,
    pub src: u32,
    pub dst: u32,
    pub mem_epoch: u64,
    pub role_epoch: u64,
    pub body: *mut u8,
    pub body_len: usize,
    pub body_cap: usize,
    pub bulk: *mut u8,
    pub bulk_len: usize,
    pub bulk_cap: usize,
}

/// Result of [`tess_rx_cipher_finish_bulk`].
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_fast_bulk_done {
    /// 1 = NsdReadReply, 2 = NsdWrite request.
    pub kind: u32,
    pub status: i32,
    pub from: u32,
    pub xid: u64,
    pub mem_epoch: u64,
    pub nsd_id: [u8; 16],
    pub off: u64,
    pub size: u64,
}

/// Decoded fast-path NSD request (`tess_nsd_decode_fast_req`).
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_fast_nsd_req {
    pub serve_op: u32,
    pub nsd_id: [u8; 16],
    pub off: u64,
    pub size: u64,
    pub data_crc: u32,
}

/// One peer's fast-ready connections for RCU snapshot publication.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_peer_snap {
    pub node: u32,
    pub n_aux: u32,
    pub primary: u64,
    pub aux: [u64; 16],
}

fn vec_into_raw(mut v: alloc::vec::Vec<u8>) -> (*mut u8, usize, usize) {
    if v.capacity() == 0 {
        return (core::ptr::null_mut(), 0, 0);
    }
    let ptr = v.as_mut_ptr();
    let len = v.len();
    let cap = v.capacity();
    core::mem::forget(v);
    (ptr, len, cap)
}

/// Detach token shard `idx` (`0..65`) from `n` for independent per-shard locking.
///
/// # Safety
/// `n` must be live under `tm.lock` + `percpu_down_write(&tm.tok_ctl_sem)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_take_tok_shard(
    n: *mut tess_node,
    idx: u32,
) -> *mut tess_tok_shard {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return core::ptr::null_mut();
    };
    match n.svc.take_tok_shard(idx as usize) {
        Some(b) => {
            alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_tok_shard { inner: *b }))
        }
        None => core::ptr::null_mut(),
    }
}

/// Re-attach token shard `idx` back into `n` before multi-shard control ops.
///
/// # Safety
/// `n` and `shard` must be live under `tm.lock` + `percpu_down_write`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_put_tok_shard(
    n: *mut tess_node,
    idx: u32,
    shard: *mut tess_tok_shard,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    if shard.is_null() {
        return;
    }
    // SAFETY: `shard` was allocated by `tess_node_take_tok_shard`.
    let b = unsafe { alloc::boxed::Box::from_raw(shard) };
    n.svc
        .put_tok_shard(idx as usize, alloc::boxed::Box::new(b.inner));
}

/// Free a detached token shard at module exit.
///
/// # Safety
/// `shard` must come from `tess_node_take_tok_shard` or be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tok_shard_free(shard: *mut tess_tok_shard) {
    if !shard.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { alloc::boxed::Box::from_raw(shard) });
    }
}

/// Classify a verified `Svc::Tok` request: returns `0..64` shard id if every
/// key belongs to one shard, else `-1` (use slow path).
///
/// # Safety
/// `body` readable for `body_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tok_classify_fast(op: u16, body: *const u8, body_len: usize) -> i32 {
    // SAFETY: caller contract.
    let b = unsafe { slice(body, body_len) };
    tess_core::svc::classify_tok_fast(op, b).map_or(-1, |s| s as i32)
}

/// Handle a single-shard `TokAcquire`, `TokRelinquish` or `Plock` request
/// under `tm.tok_lock[shard]` without taking `tm.lock` (§9.7).
/// Returns `TessErr as u16` and writes an owned reply body to `out_*` (freed
/// with `tess_kfree(*out_buf, *out_cap)`).
///
/// # Safety
/// `shard` must be live under its per-shard mutex; `body` readable for `body_len`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tok_shard_handle_fast(
    shard: *mut tess_tok_shard,
    op: u16,
    from: u32,
    epoch: u64,
    body: *const u8,
    body_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
    out_cap: *mut usize,
) -> u16 {
    if shard.is_null() || out_buf.is_null() || out_len.is_null() || out_cap.is_null() {
        return TessErr::Proto as u16;
    }
    // SAFETY: caller holds `tm.tok_lock[shard]`.
    let s = unsafe { &mut (*shard).inner };
    // SAFETY: caller contract.
    let b = unsafe { slice(body, body_len) };
    let (st, reply) = tess_core::svc::handle_tok_shard_fast(s, op, from, epoch, b);
    let (p, l, c) = vec_into_raw(reply);
    // SAFETY: pointers checked non-null.
    unsafe {
        *out_buf = p;
        *out_len = l;
        *out_cap = c;
    }
    st as u16
}

/// Detach post-handshake TX/RX ciphers for `conn` so framing and BLAKE2s MAC
/// run per connection outside `tm.lock` (§11.10). Returns 1 if detached, 0 else.
///
/// # Safety
/// `n` must be live under `tm.lock`; `tx_out`/`rx_out` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_detach_ciphers(
    n: *mut tess_node,
    conn: u64,
    tx_out: *mut *mut tess_tx_cipher,
    rx_out: *mut *mut tess_rx_cipher,
) -> u8 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return 0;
    };
    if tx_out.is_null() || rx_out.is_null() {
        return 0;
    }
    let Some((tx, rx)) = n.svc.detach_conn_ciphers(conn) else {
        return 0;
    };
    let tx_p = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_tx_cipher { inner: tx }));
    let rx_p = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(tess_rx_cipher { inner: rx }));
    // SAFETY: pointers checked non-null.
    unsafe {
        *tx_out = tx_p;
        *rx_out = rx_p;
    }
    1
}

/// Whether a detached TX cipher has transport authentication enabled (`1` or `0`).
///
/// # Safety
/// `c` must be live or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tx_cipher_has_auth(c: *const tess_tx_cipher) -> u8 {
    if c.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    u8::from(unsafe { (*c).inner.has_auth() })
}

/// Free a detached TX cipher.
///
/// # Safety
/// `c` must come from `tess_node_detach_ciphers` or be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tx_cipher_free(c: *mut tess_tx_cipher) {
    if !c.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { alloc::boxed::Box::from_raw(c) });
    }
}

/// Free a detached RX cipher.
///
/// # Safety
/// `c` must come from `tess_node_detach_ciphers` or be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_rx_cipher_free(c: *mut tess_rx_cipher) {
    if !c.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { alloc::boxed::Box::from_raw(c) });
    }
}

/// Seal an un-MACed contiguous frame buffer under `c->tx_proto_lock`.
/// Returns 1 if 16-byte MAC was written to `mac_out`, 0 if none needed, <0 on error.
///
/// # Safety
/// `c` held under `tx_proto_lock`; `data` writable for `len`; `mac_out` writable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tx_cipher_seal_raw(
    c: *mut tess_tx_cipher,
    data: *mut u8,
    len: usize,
    mac_out: *mut u8,
) -> i32 {
    if c.is_null() || data.is_null() || mac_out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let tx = unsafe { &mut (*c).inner };
    // SAFETY: caller contract.
    let buf = unsafe { core::slice::from_raw_parts_mut(data, len) };
    match tx.seal_contiguous(buf) {
        Ok(Some(mac)) => {
            // SAFETY: `mac_out` writable for 16 bytes.
            unsafe { core::ptr::copy_nonoverlapping(mac.as_ptr(), mac_out, mac.len()) };
            1
        }
        Ok(None) => 0,
        Err(_) => TESS_EINVAL,
    }
}

/// Seal an un-MACed split frame's head+body under `c->tx_proto_lock`, binding
/// `bulk_digest` (NULL or 32 bytes) and appending any 16-byte MAC to `tail[..*tail_len]`.
///
/// # Safety
/// `c` held under `tx_proto_lock`; `head` writable for `head_len`;
/// `bulk_digest` NULL or readable for 32 bytes; `tail` writable for 20 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tx_cipher_seal_split(
    c: *mut tess_tx_cipher,
    head: *mut u8,
    head_len: usize,
    bulk_digest: *const u8,
    tail: *mut u8,
    tail_len: *mut usize,
) -> i32 {
    if c.is_null() || head.is_null() || tail.is_null() || tail_len.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let tx = unsafe { &mut (*c).inner };
    // SAFETY: caller contract.
    let h = unsafe { core::slice::from_raw_parts_mut(head, head_len) };
    let mut bd = [0u8; 32];
    let digest = if bulk_digest.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        unsafe { core::ptr::copy_nonoverlapping(bulk_digest, bd.as_mut_ptr(), 32) };
        Some(&bd)
    };
    // SAFETY: `tail_len` checked non-null.
    let mut tl = unsafe { *tail_len };
    let mut tb = [0u8; tess_proto::frame::SPLIT_TAIL_MAX];
    if tl > tb.len() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(tail, tb.as_mut_ptr(), tl) };
    if tx.seal_split(h, digest, &mut tb, &mut tl).is_err() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    unsafe {
        core::ptr::copy_nonoverlapping(tb.as_ptr(), tail, tl);
        *tail_len = tl;
    }
    0
}

/// Build and seal a complete frame on `c` under `c->tx_proto_lock` (fast-path
/// token shard replies or small NSD messages). Returns 0 on success.
///
/// # Safety
/// `c` held under `tx_proto_lock`; `body` readable for `body_len`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tx_cipher_build_frame(
    c: *mut tess_tx_cipher,
    kind: u8,
    service: u16,
    op: u16,
    status: u16,
    xid: u64,
    epoch: u64,
    body: *const u8,
    body_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
    out_cap: *mut usize,
) -> i32 {
    if c.is_null() || out_buf.is_null() || out_len.is_null() || out_cap.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let tx = unsafe { &mut (*c).inner };
    let k = match kind {
        1 => tess_proto::frame::Kind::Request,
        2 => tess_proto::frame::Kind::Reply,
        3 => tess_proto::frame::Kind::Oneway,
        4 => tess_proto::frame::Kind::Cancel,
        _ => return TESS_EINVAL,
    };
    let Ok(svc) = tess_proto::frame::Svc::from_u16(service) else {
        return TESS_EINVAL;
    };
    let Ok(st) = TessErr::from_u16(status) else {
        return TESS_EINVAL;
    };
    let mut h = tess_proto::frame::RpcHeader::new(k, svc, op, xid, tx.local(), tx.peer());
    h.status = st;
    h.mem_epoch = epoch;
    // SAFETY: caller contract.
    let b = unsafe { slice(body, body_len) };
    let Ok(buf) = tx.build_frame(h, b, &[]) else {
        return crate::TESS_EIO;
    };
    let (p, l, cap) = vec_into_raw(buf);
    // SAFETY: checked non-null.
    unsafe {
        *out_buf = p;
        *out_len = l;
        *out_cap = cap;
    }
    0
}

/// Build and seal a fast-path NSD request on `c` under `c->tx_proto_lock`.
/// For `TESS_SERVE_WRITE` with `len > 0`, returns split `head[..*head_len]` +
/// `tail[..*tail_len]` (caller sends `bulk` zero-copy); for other ops, returns
/// the entire frame in `head[..*head_len]` with `*tail_len = 0`.
///
/// # Safety
/// `c` held under `tx_proto_lock`; `nsd_id` 16 B; `head_out` 128 B; `tail_out` 20 B.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tx_cipher_build_nsd_req(
    c: *mut tess_tx_cipher,
    xid: u64,
    epoch: u64,
    serve_op: u32,
    nsd_id: *const u8,
    off: u64,
    len: u32,
    crc: u32,
    bulk_digest: *const u8,
    head_out: *mut u8,
    head_len: *mut usize,
    tail_out: *mut u8,
    tail_len: *mut usize,
) -> i32 {
    if c.is_null()
        || head_out.is_null()
        || head_len.is_null()
        || tail_out.is_null()
        || tail_len.is_null()
    {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let (tx, Some(nsd)) = (unsafe { &mut (*c).inner }, unsafe { id16(nsd_id) }) else {
        return TESS_EINVAL;
    };
    let op = match serve_op {
        crate::TESS_SERVE_READ => tess_core::svc::ServeOp::Read,
        crate::TESS_SERVE_WRITE => tess_core::svc::ServeOp::Write,
        crate::TESS_SERVE_FLUSH => tess_core::svc::ServeOp::Flush,
        crate::TESS_SERVE_INFO => tess_core::svc::ServeOp::Info,
        crate::TESS_SERVE_SETTLE => tess_core::svc::ServeOp::Settle,
        crate::TESS_SERVE_DISCARD => tess_core::svc::ServeOp::Discard,
        _ => return TESS_EINVAL,
    };
    let Ok((code, body)) = tess_core::svc::encode_nsd_fast_req(op, nsd, off, len, crc) else {
        return TESS_EINVAL;
    };
    let mut h = tess_proto::frame::RpcHeader::new(
        tess_proto::frame::Kind::Request,
        tess_proto::frame::Svc::Nsd,
        code,
        xid,
        tx.local(),
        tx.peer(),
    );
    h.mem_epoch = epoch;
    if matches!(op, tess_core::svc::ServeOp::Write) && len > 0 {
        let mut bd = [0u8; 32];
        let digest = if bulk_digest.is_null() {
            None
        } else {
            // SAFETY: caller contract.
            unsafe { core::ptr::copy_nonoverlapping(bulk_digest, bd.as_mut_ptr(), 32) };
            Some(&bd)
        };
        h.flags |= tess_proto::frame::flags::BULK_CSUM;
        let Ok(sf) = tx.build_split_frame(h, &body, len, Some(crc), digest) else {
            return crate::TESS_EIO;
        };
        // SAFETY: caller buffers are SPLIT_HEAD_MAX / SPLIT_TAIL_MAX.
        unsafe {
            core::ptr::copy_nonoverlapping(sf.head.as_ptr(), head_out, sf.head_len);
            *head_len = sf.head_len;
            core::ptr::copy_nonoverlapping(sf.tail.as_ptr(), tail_out, sf.tail_len);
            *tail_len = sf.tail_len;
        }
        return 1;
    }
    let Ok(sf) = tx.build_split_frame(h, &body, 0, None, None) else {
        return crate::TESS_EIO;
    };
    // SAFETY: caller buffers are SPLIT_HEAD_MAX / SPLIT_TAIL_MAX.
    unsafe {
        core::ptr::copy_nonoverlapping(sf.head.as_ptr(), head_out, sf.head_len);
        *head_len = sf.head_len;
        core::ptr::copy_nonoverlapping(sf.tail.as_ptr(), tail_out, sf.tail_len);
        *tail_len = sf.tail_len;
    }
    0
}

/// Build and seal a fast-path NSD reply on `c` under `c->tx_proto_lock`.
/// Returns 1 for split frame (`NsdRead` Ok with `len > 0`), 0 for head+tail only, <0 on error.
///
/// # Safety
/// `c` held under `tx_proto_lock`; `bulk_digest` NULL or 32 B; `head_out` 128 B; `tail_out` 20 B.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_tx_cipher_build_nsd_reply(
    c: *mut tess_tx_cipher,
    xid: u64,
    epoch: u64,
    serve_op: u32,
    status: i32,
    len: u32,
    size: u64,
    crc: u32,
    bulk_digest: *const u8,
    head_out: *mut u8,
    head_len: *mut usize,
    tail_out: *mut u8,
    tail_len: *mut usize,
) -> i32 {
    if c.is_null()
        || head_out.is_null()
        || head_len.is_null()
        || tail_out.is_null()
        || tail_len.is_null()
    {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let tx = unsafe { &mut (*c).inner };
    let op = match serve_op {
        crate::TESS_SERVE_READ => tess_core::svc::ServeOp::Read,
        crate::TESS_SERVE_WRITE => tess_core::svc::ServeOp::Write,
        crate::TESS_SERVE_FLUSH => tess_core::svc::ServeOp::Flush,
        crate::TESS_SERVE_INFO => tess_core::svc::ServeOp::Info,
        crate::TESS_SERVE_SETTLE => tess_core::svc::ServeOp::Settle,
        crate::TESS_SERVE_DISCARD => tess_core::svc::ServeOp::Discard,
        _ => return TESS_EINVAL,
    };
    let st = if status == 0 {
        TessErr::Ok
    } else if status == -19 {
        TessErr::NotServed
    } else if status == -13 {
        TessErr::Fenced
    } else if status == crate::TESS_EAGAIN || status == crate::TESS_ESTALE {
        TessErr::StaleEpoch
    } else {
        TessErr::Io
    };
    let Ok((code, body)) = tess_core::svc::encode_nsd_fast_reply(op, st, epoch, len, size, crc)
    else {
        return TESS_EINVAL;
    };
    let mut h = tess_proto::frame::RpcHeader::new(
        tess_proto::frame::Kind::Reply,
        tess_proto::frame::Svc::Nsd,
        code,
        xid,
        tx.local(),
        tx.peer(),
    );
    h.status = st;
    h.mem_epoch = epoch;
    let is_split = st == TessErr::Ok && matches!(op, tess_core::svc::ServeOp::Read) && len > 0;
    let sf = if is_split {
        let mut bd = [0u8; 32];
        let digest = if bulk_digest.is_null() {
            None
        } else {
            // SAFETY: caller contract.
            unsafe { core::ptr::copy_nonoverlapping(bulk_digest, bd.as_mut_ptr(), 32) };
            Some(&bd)
        };
        h.flags |= tess_proto::frame::flags::BULK_CSUM;
        tx.build_split_frame(h, &body, len, Some(crc), digest)
    } else {
        tx.build_split_frame(h, &body, 0, None, None)
    };
    let Ok(sf) = sf else {
        return crate::TESS_EIO;
    };
    // SAFETY: caller buffers are SPLIT_HEAD_MAX / SPLIT_TAIL_MAX.
    unsafe {
        core::ptr::copy_nonoverlapping(sf.head.as_ptr(), head_out, sf.head_len);
        *head_len = sf.head_len;
        core::ptr::copy_nonoverlapping(sf.tail.as_ptr(), tail_out, sf.tail_len);
        *tail_len = sf.tail_len;
    }
    i32::from(is_split)
}

/// Step per-connection RX parser and MAC verifier outside `tm.lock` (§11.10).
/// Returns consumed bytes (`>= 0`) or `-EIO` on protocol/MAC violation.
///
/// # Safety
/// `c` owned exclusively by `conn_rx`; `data` readable for `len`; `frame_out`/`dir_out` non-null.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_rx_cipher_step(
    c: *mut tess_rx_cipher,
    data: *const u8,
    len: usize,
    epoch: u64,
    fast_xid_bit: u64,
    frame_out: *mut tess_fast_frame,
    dir_out: *mut crate::tess_rx_direct,
) -> isize {
    if c.is_null() || frame_out.is_null() || dir_out.is_null() {
        return TESS_EINVAL as isize;
    }
    // SAFETY: caller contract.
    let rx = unsafe { &mut (*c).inner };
    // SAFETY: caller contract.
    let bytes = unsafe { slice(data, len) };
    // SAFETY: pointers checked non-null.
    unsafe {
        *dir_out = crate::tess_rx_direct {
            kind: crate::TESS_RX_NONE,
            tail_len: 0,
            cookie: 0,
            bulk_len: 0,
        };
        (*frame_out).step = TESS_FAST_NEED;
        (*frame_out).body = core::ptr::null_mut();
        (*frame_out).body_len = 0;
        (*frame_out).body_cap = 0;
        (*frame_out).bulk = core::ptr::null_mut();
        (*frame_out).bulk_len = 0;
        (*frame_out).bulk_cap = 0;
    }
    let (used, step) = rx.recv_step(bytes, |peer, hdr, body| {
        tess_core::svc::decide_direct_fast(peer, hdr, body, epoch, fast_xid_bit)
    });
    match step {
        tess_core::net::FastRxStep::Need => used as isize,
        tess_core::net::FastRxStep::Error(_) => crate::TESS_EIO as isize,
        tess_core::net::FastRxStep::Direct(d) => {
            let (kind, cookie) = match d.kind {
                tess_core::net::RxBulkKind::Call { cookie } => (crate::TESS_RX_CALL, cookie),
                tess_core::net::RxBulkKind::Serve => (crate::TESS_RX_SERVE, 0),
            };
            // SAFETY: checked non-null.
            unsafe {
                (*frame_out).step = TESS_FAST_DIRECT;
                *dir_out = crate::tess_rx_direct {
                    kind,
                    tail_len: d.tail_len,
                    cookie,
                    bulk_len: d.bulk_len as usize,
                };
            }
            used as isize
        }
        tess_core::net::FastRxStep::Frame(f) => {
            let (bp, bl, bc) = vec_into_raw(f.body);
            let (kp, kl, kc) = vec_into_raw(f.bulk);
            // SAFETY: checked non-null.
            unsafe {
                *frame_out = tess_fast_frame {
                    step: TESS_FAST_FRAME,
                    kind: f.header.kind as u8,
                    version: f.header.version,
                    service: f.header.service as u16,
                    op: f.header.op,
                    status: f.header.status as u16,
                    flags: f.header.flags,
                    xid: f.header.xid,
                    src: f.header.src,
                    dst: f.header.dst,
                    mem_epoch: f.header.mem_epoch,
                    role_epoch: f.header.role_epoch,
                    body: bp,
                    body_len: bl,
                    body_cap: bc,
                    bulk: kp,
                    bulk_len: kl,
                    bulk_cap: kc,
                };
            }
            used as isize
        }
    }
}

/// Complete a direct bulk receive on `c` outside `tm.lock` (verifies CRC32C and MAC).
///
/// # Safety
/// `c` owned exclusively by `conn_rx`; `bulk_digest` NULL or 32 B; `tail`
/// readable for `tail_len`; `out` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_rx_cipher_finish_bulk(
    c: *mut tess_rx_cipher,
    crc: u32,
    has_buf: u8,
    bulk_digest: *const u8,
    tail: *const u8,
    tail_len: usize,
    out: *mut tess_fast_bulk_done,
) -> i32 {
    if c.is_null() || out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let rx = unsafe { &mut (*c).inner };
    // SAFETY: caller contract.
    let t = unsafe { slice(tail, tail_len) };
    let mut bd = [0u8; 32];
    let digest = if bulk_digest.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        unsafe { core::ptr::copy_nonoverlapping(bulk_digest, bd.as_mut_ptr(), 32) };
        Some(&bd)
    };
    let Ok((hdr, state)) = rx.finish_bulk(crc, has_buf != 0, digest, t) else {
        return crate::TESS_EIO;
    };
    match state {
        tess_core::net::RxBulkState::ReadReply {
            xid,
            peer,
            expected_crc,
        } => {
            let status = if has_buf == 0 {
                -12
            } else if crc != expected_crc {
                crate::TESS_EIO
            } else {
                0
            };
            // SAFETY: checked non-null.
            unsafe {
                *out = tess_fast_bulk_done {
                    kind: 1,
                    status,
                    from: peer,
                    xid,
                    mem_epoch: hdr.mem_epoch,
                    nsd_id: [0; 16],
                    off: 0,
                    size: u64::from(hdr.bulk_len),
                };
            }
        }
        tess_core::net::RxBulkState::WriteReq {
            from,
            xid,
            nsd_id,
            sector,
            nsect,
            expected_crc,
            valid_proto,
        } => {
            let status = if !valid_proto {
                TESS_EINVAL
            } else if has_buf == 0 {
                -12
            } else if crc != expected_crc {
                crate::TESS_EIO
            } else {
                0
            };
            // SAFETY: checked non-null.
            unsafe {
                *out = tess_fast_bulk_done {
                    kind: 2,
                    status,
                    from,
                    xid,
                    mem_epoch: hdr.mem_epoch,
                    nsd_id,
                    off: sector.saturating_mul(tess_core::svc::SECTOR),
                    size: u64::from(nsect).saturating_mul(tess_core::svc::SECTOR),
                };
            }
        }
    }
    0
}

/// Dispatch a frame already verified by `tess_rx_cipher_step` onto `n` under `tm.lock`.
///
/// # Safety
/// `n` held under `tm.lock`; `f` readable with valid `body`/`bulk` slices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_dispatch_verified(
    n: *mut tess_node,
    conn: u64,
    f: *const tess_fast_frame,
    now_ns: u64,
) {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return;
    };
    if f.is_null() {
        return;
    }
    // SAFETY: checked non-null.
    let ff = unsafe { &*f };
    let kind = match ff.kind {
        1 => tess_proto::frame::Kind::Request,
        2 => tess_proto::frame::Kind::Reply,
        3 => tess_proto::frame::Kind::Oneway,
        4 => tess_proto::frame::Kind::Cancel,
        _ => return,
    };
    let Ok(service) = tess_proto::frame::Svc::from_u16(ff.service) else {
        return;
    };
    let Ok(status) = TessErr::from_u16(ff.status) else {
        return;
    };
    let h = tess_proto::frame::RpcHeader {
        version: ff.version,
        kind,
        service,
        op: ff.op,
        flags: ff.flags,
        status,
        xid: ff.xid,
        src: ff.src,
        dst: ff.dst,
        mem_epoch: ff.mem_epoch,
        role_epoch: ff.role_epoch,
        body_len: ff.body_len as u32,
        bulk_len: ff.bulk_len as u32,
    };
    // SAFETY: caller contract.
    let body = unsafe { slice(ff.body, ff.body_len) };
    // SAFETY: caller contract.
    let bulk = unsafe { slice(ff.bulk, ff.bulk_len) };
    n.svc.dispatch_verified(conn, h, body, bulk, now_ns);
}

/// Sync fast-path connection liveness timestamp and seen epoch into `n`.
///
/// # Safety
/// `n` held under `tm.lock`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_touch_conn(
    n: *mut tess_node,
    conn: u64,
    last_recv_ns: u64,
    seen_epoch: u64,
) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.touch_conn(conn, last_recv_ns, seen_epoch);
    }
}

/// Export active fast-ready peer connections for RCU snapshot publication.
///
/// # Safety
/// `n` held under `tm.lock`; `peers_out` writable for `max_peers` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_peer_snap(
    n: *mut tess_node,
    epoch_out: *mut u64,
    local_out: *mut u32,
    peers_out: *mut tess_peer_snap,
    max_peers: u32,
) -> u32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return 0;
    };
    let snap = n.svc.peer_conns_snapshot();
    if !epoch_out.is_null() {
        // SAFETY: checked non-null.
        unsafe { *epoch_out = snap.epoch };
    }
    if !local_out.is_null() {
        // SAFETY: checked non-null.
        unsafe { *local_out = snap.local };
    }
    if peers_out.is_null() || max_peers == 0 {
        return snap.peers.len() as u32;
    }
    let mut written = 0u32;
    for p in snap.peers.iter().take(max_peers as usize) {
        let mut aux = [0u64; 16];
        let mut n_aux = 0u32;
        for (dst, &cid) in aux.iter_mut().zip(p.aux.iter()) {
            *dst = cid;
            n_aux += 1;
        }
        // SAFETY: `written < max_peers`.
        unsafe {
            *peers_out.add(written as usize) = tess_peer_snap {
                node: p.node,
                n_aux,
                primary: p.primary,
                aux,
            };
        }
        written += 1;
    }
    written
}

/// Export served NSD id `i` into `nsd_id_out` (16 bytes); returns 1 if valid.
///
/// # Safety
/// `n` held under `tm.lock`; `nsd_id_out` writable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_nsd_id(n: *mut tess_node, i: u32, nsd_id_out: *mut u8) -> u8 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return 0;
    };
    if nsd_id_out.is_null() {
        return 0;
    }
    let Some(d) = n.svc.served().nsds.get(i as usize) else {
        return 0;
    };
    // SAFETY: checked non-null, 16 bytes.
    unsafe { core::ptr::copy_nonoverlapping(d.nsd_id.as_ptr(), nsd_id_out, 16) };
    1
}

/// Decode a verified `Svc::Nsd` request body outside `tm.lock`.
///
/// # Safety
/// `body` readable for `body_len`; `out` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_nsd_decode_fast_req(
    op: u16,
    body: *const u8,
    body_len: usize,
    bulk_len: u32,
    out: *mut tess_fast_nsd_req,
) -> i32 {
    if out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    let b = unsafe { slice(body, body_len) };
    match tess_core::svc::decode_nsd_fast_req(op, b, bulk_len) {
        Ok(r) => {
            let serve_op = match r.op {
                tess_core::svc::ServeOp::Read => crate::TESS_SERVE_READ,
                tess_core::svc::ServeOp::Write => crate::TESS_SERVE_WRITE,
                tess_core::svc::ServeOp::Flush => crate::TESS_SERVE_FLUSH,
                tess_core::svc::ServeOp::Info => crate::TESS_SERVE_INFO,
                tess_core::svc::ServeOp::Settle => crate::TESS_SERVE_SETTLE,
                tess_core::svc::ServeOp::Discard => crate::TESS_SERVE_DISCARD,
            };
            // SAFETY: checked non-null.
            unsafe {
                *out = tess_fast_nsd_req {
                    serve_op,
                    nsd_id: r.nsd_id,
                    off: r.off,
                    size: r.size,
                    data_crc: r.data_crc,
                };
            }
            0
        }
        Err(e) => crate::errno(e),
    }
}

/// Decode a verified `Svc::Nsd` reply outside `tm.lock`.
///
/// # Safety
/// `body` readable for `body_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_nsd_decode_fast_reply(
    op: u16,
    status: u16,
    body: *const u8,
    body_len: usize,
    bulk_len: u32,
    size_out: *mut u64,
) -> i32 {
    let Ok(st) = TessErr::from_u16(status) else {
        return crate::TESS_EIO;
    };
    // SAFETY: caller contract.
    let b = unsafe { slice(body, body_len) };
    let (res, size) = tess_core::svc::decode_nsd_fast_reply(op, st, b, bulk_len);
    if !size_out.is_null() {
        // SAFETY: checked non-null.
        unsafe { *size_out = size };
    }
    crate::errno(res)
}
