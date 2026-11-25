//! Cluster service entry points (§9.3, §13.5): NSD client calls, serving
//! local disks to peers, and token acquire/revoke/relinquish. Results come
//! back through [`crate::tess_node_pop_action`]. Same locking rules as the
//! rest of `tess_node`.

use tess_proto::ctl::ServeNsds;
use tess_proto::msg::TokRelinquish;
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
        _ => tess_core::svc::ServeOp::Info,
    };
    let st = if status == 0 {
        TessErr::Ok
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

/// Start an NSD call (`TESS_SERVE_*` kinds) to `server` for disk `nsd_id`
/// at byte `off`; writes send `data[..len]` with precomputed `crc`
/// (scatter-gather when remote), reads fetch `len` bytes. Completes with
/// `TESS_ACT_NSD_DONE` for `cookie`.
///
/// # Safety
/// `n` must be live; `nsd_id` readable for 16 bytes; `data` for `len`.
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
            n.svc.nsd_write_split(cookie, server, id, off, d, crc);
        }
        crate::TESS_SERVE_FLUSH => n.svc.nsd_flush(cookie, server, id),
        crate::TESS_SERVE_INFO => n.svc.nsd_info(cookie, server, id),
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
    // 0: the file system's current token server (the role can move).
    let server = if server != 0 {
        server
    } else {
        match n.prepared.iter().find(|p| p.fs_id == fs) {
            Some(p) => p.token_server,
            None => return TESS_EINVAL,
        }
    };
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
    let server = if server != 0 {
        server
    } else {
        match n.prepared.iter().find(|p| p.fs_id == fs) {
            Some(p) => p.token_server,
            None => return TESS_EINVAL,
        }
    };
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
    let Some(server) = n
        .prepared
        .iter()
        .find(|p| p.fs_id == fs)
        .map(|p| p.token_server)
    else {
        return TESS_EINVAL;
    };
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
    n.svc.plock(cookie, server, fs, req);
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
    let Some(server) = n
        .prepared
        .iter()
        .find(|p| p.fs_id == fs)
        .map(|p| p.token_server)
    else {
        return TESS_EINVAL;
    };
    n.svc.tok_withdraw(server, fs);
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
    let Some(server) = n
        .prepared
        .iter()
        .find(|p| p.fs_id == fs)
        .map(|p| p.token_server)
    else {
        return TESS_EINVAL;
    };
    let Ok(r) = tess_proto::msg::AllocReport::from_slice(b) else {
        return TESS_EINVAL;
    };
    n.svc.alloc_report(Some(cookie), server, fs, r);
    0
}

/// Whether the token server took the withdraw of `fs_id`; with `forget`,
/// drop that (the mount is gone).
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

/// Give up one token entirely (fire and forget).
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tok_relinquish(
    n: *mut tess_node,
    server: u32,
    fs_id: *const u8,
    key_type: u32,
    key_ino: u64,
) {
    // SAFETY: caller contract.
    let (Some(n), Some(fs)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) else {
        return;
    };
    let Some(k) = key(key_type, key_ino) else {
        return;
    };
    let r = TokRelinquish {
        keys: alloc::vec![(k, tess_proto::types::Mode::Nl, Range64::FULL)],
    };
    n.svc.tok_relinquish(server, fs, r);
}
