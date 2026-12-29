//! `extern "C"` boundary between the `tessera.ko` C glue and `tess-core`
//! (architecture §11.1, §1.5).
//!
//! This is the only crate in the module with `unsafe`: it turns C
//! `(ptr, len)` pairs into slices, owns the opaque [`tess_node`] handle and
//! provides the kernel global allocator and panic handler. Rust never holds
//! kernel object pointers; connections are integer ids, and all callouts
//! are returned to C as [`tess_action`]s instead of being called directly,
//! so the C side keeps full control of locking and sleeping (§1.5 rules
//! 2–4). Every entry point must be called with the caller's per-node lock
//! held.
//!
//! `cbindgen` generates `kernel/include/tess_kabi.h` from this file.

#![cfg_attr(target_os = "none", no_std)]
// Our own allocation-failure handler (kernel.rs): objtool has to see it
// end, which it does not with the default one.
#![cfg_attr(target_os = "none", feature(alloc_error_handler))]

extern crate alloc;

pub mod copies;
pub mod dir;
pub mod fs;
#[cfg(target_os = "none")]
mod kernel;
pub mod mount;
pub mod queues;
pub mod retry;
pub mod reuse;
pub mod revoke;
pub mod scrub;
pub mod serve;
pub mod svc;
mod sync;
pub mod writeback;

/// A line in the kernel log (warning level); stderr on the host.
pub(crate) fn log(s: &str) {
    #[cfg(target_os = "none")]
    kernel::klog(s);
    #[cfg(not(target_os = "none"))]
    {
        extern crate std;
        std::eprintln!("{s}");
    }
}

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write;

use tess_core::net::{Action, Event, Node, RxBulkKind};
use tess_core::svc::{Out, ServeOp, Services};
use tess_core::tok::{TOK_FSETTAB, TOK_JNLTAB, TOK_META};
use tess_proto::ctl::Membership;
use tess_proto::frame::{SPLIT_HEAD_MAX, SPLIT_TAIL_MAX};
use tess_proto::types::TessErr;
use tess_proto::types::{Mode, TokenKey};
use tess_proto::wire::Wire;

/// Opaque per-module transport state.
#[allow(non_camel_case_types)]
pub struct tess_node {
    svc: Services,
    /// File systems prepared for mounting (`MOUNT_PREPARE`).
    prepared: Vec<tess_proto::ctl::MountPrepare>,
    /// Bytes referenced by the last returned action.
    held: Vec<u8>,
    /// Header+body bytes referenced by the last `TESS_ACT_SEND_SPLIT`.
    split_head: [u8; SPLIT_HEAD_MAX],
    /// Members dropped or reincarnated by the last `SET_MEMBERSHIP` (§14.4).
    last_removed: Vec<u32>,
}

/// No action pending.
pub const TESS_ACT_NONE: u32 = 0;
/// Dial `ipv4:port` for connection `conn`.
pub const TESS_ACT_CONNECT: u32 = 1;
/// Send `data[..len]` on `conn`.
pub const TESS_ACT_SEND: u32 = 2;
/// Close `conn`.
pub const TESS_ACT_CLOSE: u32 = 3;
/// Log the text `data[..len]` (not NUL-terminated).
pub const TESS_ACT_LOG: u32 = 4;
/// An NSD call `cookie` finished: `status`, read data in `data[..len]`,
/// device size in `size`.
pub const TESS_ACT_NSD_DONE: u32 = 5;
/// A token acquire `cookie` finished: `status`, `mode`, `seq`.
pub const TESS_ACT_TOK_DONE: u32 = 6;
/// Revoke `key_type`/`key_ino` of file system `fs_id` down to `mode`
/// (`ticket`); answer with [`tess_node_tok_revoke_reply`] to `(from, xid)`.
pub const TESS_ACT_REVOKE: u32 = 7;
/// Serve NSD request `serve_op` on served disk `nsd` at byte `off`, `size`
/// bytes (write data in `data[..len]`); answer with
/// [`tess_node_serve_reply`] to `(from, xid)`.
pub const TESS_ACT_SERVE: u32 = 8;

/// Node `from` failed holding tokens of file system `fs_id` served here:
/// replay its journal ([`fs::tess_fs_open_recovery`]) once the NSD servers have
/// drained its requests, then call [`tess_node_recovered`]. `mode` 1: it
/// restarted.
pub const TESS_ACT_RECOVER: u32 = 9;
/// Node `from` (a new token server) asks for the tokens held in file
/// system `fs_id`: answer `(from, xid)` with [`fs::tess_fs_tok_report`]
/// or [`fs::tess_node_tok_report_none`].
pub const TESS_ACT_REPORT: u32 = 10;
/// Node `from` ships namespace operation `data[..len]` (decode with
/// [`dir::tess_dirop_decode`]) in file system `fs_id` to this node, the
/// directory's metanode (§9.8); answer with [`dir::tess_node_dir_reply`]
/// to `(from, xid)`.
pub const TESS_ACT_DIROP: u32 = 11;
/// Scatter-gather send on `conn`: `data[..len]` (header+body), external
/// bulk of `size` bytes (`cookie == 0`: the serve buffer, else the write
/// call `cookie`), then `tail[..tail_len]` (§13.2).
pub const TESS_ACT_SEND_SPLIT: u32 = 12;
/// A peer frame carried a newer membership epoch (`seq`) than the installed
/// view (`mode != 0` when MAC-verified or unauthenticated mode, §14.5):
/// invalidate the disk lease and drain in-flight local bios before answering.
pub const TESS_ACT_SELF_FENCE: u32 = 13;
/// Node `from` ships a batch of same-directory namespace operations
/// `data[..len]` (decode with [`dir::tess_dirop_batch_decode`]) in file system
/// `fs_id` to this node, the directory's metanode (§9.8); answer with
/// [`dir::tess_node_dir_batch_reply`] to `(from, xid)`.
pub const TESS_ACT_DIROP_BATCH: u32 = 14;

/// Direct socket-read kinds ([`tess_rx_direct::kind`]).
pub const TESS_RX_NONE: u32 = 0;
/// Read `bulk_len` bytes straight into the buffer of call `cookie` (`0`: discard).
pub const TESS_RX_CALL: u32 = 1;
/// Read `bulk_len` bytes straight into a pooled serve buffer (`NsdWrite`).
pub const TESS_RX_SERVE: u32 = 2;

/// Direct socket-read descriptor filled by [`tess_node_recv_step`].
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_rx_direct {
    pub kind: u32,
    pub tail_len: u32,
    pub cookie: u64,
    pub bulk_len: usize,
}

/// Token key types (`key_type`, with the 64-bit id `ino`).
/// Whole-file-system metadata token (unused by the VFS since per-unit
/// metadata tokens).
pub const TESS_KEY_META: u32 = 1;
/// Range token of file `ino`.
pub const TESS_KEY_RANGE: u32 = 2;
/// Inode record unit `ino` (`TokenKey::InodeRec`).
pub const TESS_KEY_INOREC: u32 = 3;
/// Metadata blocks owned by inode `ino` (`TokenKey::InodeObj`).
pub const TESS_KEY_INOOBJ: u32 = 4;
/// Allocation region: `ino` = pool << 32 | region.
pub const TESS_KEY_ALLOC: u32 = 5;
/// Inode allocation region `ino`.
pub const TESS_KEY_INOALLOC: u32 = 6;
/// The journal table.
pub const TESS_KEY_JNLTAB: u32 = 7;
/// Quota block: `ino` = kind << 32 | logical block.
pub const TESS_KEY_QUOTA: u32 = 8;
/// Cluster-wide `flock` of file `ino` (§11.9).
pub const TESS_KEY_FLOCK: u32 = 9;
/// File `ino` is open on this node (`RO`, pinned) or is being freed
/// (`XW`) (§10.3).
pub const TESS_KEY_OPEN: u32 = 10;
/// `FsGlobal` fileset table key (§16.2).
pub const TESS_KEY_FSETTAB: u32 = 11;
/// Token modes.
pub const TESS_MODE_NL: u32 = 0;
pub const TESS_MODE_RO: u32 = 1;
pub const TESS_MODE_XW: u32 = 2;
/// NSD request kinds (`serve_op`).
pub const TESS_SERVE_READ: u32 = 1;
pub const TESS_SERVE_WRITE: u32 = 2;
pub const TESS_SERVE_FLUSH: u32 = 3;
pub const TESS_SERVE_INFO: u32 = 4;
/// Settle the sender's write whose xid is `off`.
pub const TESS_SERVE_SETTLE: u32 = 5;
/// Discard (UNMAP/TRIM) `size` bytes starting at `off` (§13.5, §18.2).
pub const TESS_SERVE_DISCARD: u32 = 6;

/// Errors returned by entry points (negated errno values).
pub const TESS_EINVAL: i32 = -22;
pub const TESS_ESTALE: i32 = -116;
pub const TESS_ENOSPC: i32 = -28;
pub const TESS_EIO: i32 = -5;
/// Transient: the peer is down or the membership epoch is changing; retry.
pub const TESS_EAGAIN: i32 = -11;
pub const TESS_EBUSY: i32 = -16;
pub const TESS_ETIMEDOUT: i32 = -110;
/// A token holder failed and its journal is being recovered: retry.
pub const TESS_ERECOVERING: i32 = -115;
/// A token acquire for a directory operation: ship it to the metanode in
/// `seq` instead (§9.8). EREMOTE.
pub const TESS_ESHIP: i32 = -66;

/// One unit of work for the C side. `data` stays valid until the next call
/// on the same node.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_action {
    pub kind: u32,
    pub port: u16,
    /// Address family of `TESS_ACT_CONNECT` (`4` = IPv4, `6` = IPv6, §13.1).
    pub family: u8,
    pub ipv4: [u8; 4],
    /// Full address bytes (`addr[..4]` for IPv4, `addr[..16]` for IPv6, §13.1).
    pub addr: [u8; 16],
    pub conn: u64,
    pub data: *const u8,
    pub len: usize,
    pub cookie: u64,
    /// 0 or a negated errno.
    pub status: i32,
    pub mode: u32,
    pub seq: u64,
    pub size: u64,
    pub from: u32,
    pub xid: u64,
    pub fs_id: [u8; 16],
    pub key_type: u32,
    pub key_ino: u64,
    pub ticket: u64,
    pub serve_op: u32,
    /// The disk of `TESS_ACT_SERVE`.
    pub nsd_id: [u8; 16],
    pub off: u64,
    /// The bytes `[range_start, range_end)` of a range key granted
    /// (`TESS_ACT_TOK_DONE`) or to give up (`TESS_ACT_REVOKE`), §9.2.
    pub range_start: u64,
    pub range_end: u64,
    /// Frame trailer of `TESS_ACT_SEND_SPLIT` (`tail[..tail_len]`).
    pub tail: [u8; 20],
    pub tail_len: u32,
}

const _: () = assert!(SPLIT_TAIL_MAX == 20);

pub(crate) fn errno(e: TessErr) -> i32 {
    match e {
        TessErr::Ok => 0,
        TessErr::Busy => TESS_EBUSY,
        TessErr::Recovering => TESS_ERECOVERING,
        TessErr::Shutdown | TessErr::StaleEpoch => TESS_EAGAIN,
        TessErr::NotServed => -19,
        TessErr::NotMetanode => TESS_ESHIP,
        _ => TESS_EIO,
    }
}

/// The token key for a C `(key_type, ino)`.
pub(crate) fn key(key_type: u32, ino: u64) -> Option<TokenKey> {
    match key_type {
        TESS_KEY_META => Some(TokenKey::FsGlobal { what: TOK_META }),
        TESS_KEY_RANGE => Some(TokenKey::Range { ino }),
        TESS_KEY_INOREC => Some(TokenKey::InodeRec { unit: ino }),
        TESS_KEY_INOOBJ => Some(TokenKey::InodeObj { ino }),
        TESS_KEY_ALLOC => Some(TokenKey::AllocRegion {
            pool: u16::try_from(ino >> 32).ok()?,
            region: ino as u32,
        }),
        TESS_KEY_INOALLOC => Some(TokenKey::InoRegion {
            region: u32::try_from(ino).ok()?,
        }),
        TESS_KEY_JNLTAB => Some(TokenKey::FsGlobal { what: TOK_JNLTAB }),
        TESS_KEY_FSETTAB => Some(TokenKey::FsGlobal { what: TOK_FSETTAB }),
        TESS_KEY_FLOCK => Some(TokenKey::Flock { ino }),
        TESS_KEY_OPEN => Some(TokenKey::Open { ino }),
        TESS_KEY_QUOTA => Some(TokenKey::Quota {
            kind: u8::try_from(ino >> 32).ok()?,
            id: ino as u32,
        }),
        _ => None,
    }
}

pub(crate) fn key_c(k: &TokenKey) -> Option<(u32, u64)> {
    match k {
        TokenKey::FsGlobal { what } if *what == TOK_META => Some((TESS_KEY_META, 0)),
        TokenKey::FsGlobal { what } if *what == TOK_JNLTAB => Some((TESS_KEY_JNLTAB, 0)),
        TokenKey::FsGlobal { what } if *what == TOK_FSETTAB => Some((TESS_KEY_FSETTAB, 0)),
        TokenKey::Range { ino } => Some((TESS_KEY_RANGE, *ino)),
        TokenKey::InodeRec { unit } => Some((TESS_KEY_INOREC, *unit)),
        TokenKey::InodeObj { ino } => Some((TESS_KEY_INOOBJ, *ino)),
        TokenKey::AllocRegion { pool, region } => {
            Some((TESS_KEY_ALLOC, u64::from(*pool) << 32 | u64::from(*region)))
        }
        TokenKey::InoRegion { region } => Some((TESS_KEY_INOALLOC, u64::from(*region))),
        TokenKey::Flock { ino } => Some((TESS_KEY_FLOCK, *ino)),
        TokenKey::Open { ino } => Some((TESS_KEY_OPEN, *ino)),
        TokenKey::Quota { kind, id } => {
            Some((TESS_KEY_QUOTA, u64::from(*kind) << 32 | u64::from(*id)))
        }
        _ => None,
    }
}

pub(crate) fn mode(m: u32) -> Option<Mode> {
    match m {
        TESS_MODE_NL => Some(Mode::Nl),
        TESS_MODE_RO => Some(Mode::Ro),
        TESS_MODE_XW => Some(Mode::Xw),
        _ => None,
    }
}

pub(crate) fn mode_c(m: Mode) -> u32 {
    match m {
        Mode::Ro => TESS_MODE_RO,
        Mode::Xw => TESS_MODE_XW,
        _ => TESS_MODE_NL,
    }
}

/// 16 bytes at `p`.
///
/// # Safety
/// `p` must be readable for 16 bytes.
pub(crate) unsafe fn id16(p: *const u8) -> Option<[u8; 16]> {
    // SAFETY: caller contract.
    unsafe { slice(p, 16) }.try_into().ok()
}

/// Borrow `len` bytes at `p`; an empty slice for a null or zero-length input.
///
/// # Safety
/// `p` must be valid for reads of `len` bytes for the returned lifetime.
unsafe fn slice<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: guaranteed by the caller.
        unsafe { core::slice::from_raw_parts(p, len) }
    }
}

/// # Safety
/// `n` must be a live pointer from [`tess_node_new`], not used concurrently.
unsafe fn node<'a>(n: *mut tess_node) -> Option<&'a mut tess_node> {
    // SAFETY: guaranteed by the caller.
    unsafe { n.as_mut() }
}

/// Create the node state. `boot_id` points to 16 random bytes.
///
/// # Safety
/// `boot_id` must be valid for reads of 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_new(boot_id: *const u8) -> *mut tess_node {
    let mut id = [0u8; 16];
    // SAFETY: caller provides 16 readable bytes.
    id.copy_from_slice(unsafe { slice(boot_id, 16) }.get(..16).unwrap_or(&[0; 16]));
    Box::into_raw(Box::new(tess_node {
        svc: Services::new(Node::new(id)),
        prepared: Vec::new(),
        held: Vec::new(),
        split_head: [0; SPLIT_HEAD_MAX],
        last_removed: Vec::new(),
    }))
}

/// Free the node state.
///
/// # Safety
/// `n` must come from [`tess_node_new`] and is invalid afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_free(n: *mut tess_node) {
    if !n.is_null() {
        // SAFETY: `n` was created by `Box::into_raw` in `tess_node_new`.
        drop(unsafe { Box::from_raw(n) });
    }
}

pub(crate) fn sync_roles(n: &mut tess_node, removed: &[u32]) {
    let roles: Vec<tess_core::svc::FsRole> = n
        .prepared
        .iter()
        .map(|p| tess_core::svc::FsRole {
            fs_id: p.fs_id,
            token_server: p.token_server,
            managers: p.token_managers.clone(),
            slot_nodes: p.slot_nodes.clone(),
            epoch: p.epoch,
        })
        .collect();
    n.svc.update_roles(&roles, removed);
}

/// Install a Wire-encoded [`Membership`] (`SET_MEMBERSHIP`, §14.3).
///
/// # Safety
/// `n` as for [`tess_node_free`] but still live; `blob` readable for `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_set_membership(
    n: *mut tess_node,
    blob: *const u8,
    len: usize,
    now_ns: u64,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(n), b) = (unsafe { node(n) }, unsafe { slice(blob, len) }) else {
        return TESS_EINVAL;
    };
    let Ok(m) = Membership::from_slice(b) else {
        return TESS_EINVAL;
    };
    let before = n.svc.node().members();
    match n.svc.set_membership(m, now_ns) {
        Ok(()) => {
            let after = n.svc.node().members();
            let removed: Vec<u32> = before
                .iter()
                .filter(|(b, i)| after.iter().all(|(a, j)| a != b || i != j))
                .map(|(b, _)| *b)
                .collect();
            sync_roles(n, &removed);
            n.last_removed = removed;
            0
        }
        Err(TessErr::StaleEpoch) => TESS_ESTALE,
        // Another cluster or node id than the one the module joined.
        Err(TessErr::Denied) => -17,
        Err(_) => TESS_EINVAL,
    }
}

/// The journal of `node` in file system `fs_id` was replayed: release its
/// tokens.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_recovered(n: *mut tess_node, fs_id: *const u8, node_id: u32) {
    // SAFETY: caller contract.
    if let (Some(n), Some(f)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) {
        n.svc.recovered(f, node_id);
    }
}

/// This node was declared failed: from now on, until it is a member again
/// with a new incarnation, it says nothing of the tokens it held (§14.5).
/// To be called before its mounts are marked expelled.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_expel(n: *mut tess_node) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.expel();
    }
}

/// Whether the journal of `node_id` may (still) be replayed here (§15.2).
/// 0: this node is not the file system manager any more; stop, then call
/// [`tess_node_recover_stopped`].
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_recover_wanted(
    n: *mut tess_node,
    fs_id: *const u8,
    node_id: u32,
) -> u8 {
    // SAFETY: caller contract.
    match (unsafe { node(n) }, unsafe { id16(fs_id) }) {
        (Some(n), Some(f)) => u8::from(n.svc.recover_wanted(f, node_id)),
        _ => 0,
    }
}

/// A replay that is not wanted any more has stopped: nothing of it is
/// written from now on. The next file system manager waits for this.
///
/// # Safety
/// `n` must be live; `fs_id` readable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_recover_stopped(
    n: *mut tess_node,
    fs_id: *const u8,
    node_id: u32,
) {
    // SAFETY: caller contract.
    if let (Some(n), Some(f)) = (unsafe { node(n) }, unsafe { id16(fs_id) }) {
        n.svc.recover_stopped(f, node_id);
    }
}

/// Whether `node_id` is a member of the current view (NSD-server fencing,
/// §14.5).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_is_member(n: *const tess_node, node_id: u32) -> bool {
    // SAFETY: caller contract.
    unsafe { n.as_ref() }.is_some_and(|n| n.svc.node().is_member(node_id))
}

/// Drain the member node ids dropped or reincarnated by the last
/// [`tess_node_set_membership`] into `out[..cap]`, returning how many were
/// copied (or the total count if `out` is null).
///
/// # Safety
/// `n` must be live; `out` writable for `cap` elements when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_take_removed(
    n: *mut tess_node,
    out: *mut u32,
    cap: usize,
) -> u32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return 0;
    };
    let removed = core::mem::take(&mut n.last_removed);
    if out.is_null() || cap == 0 {
        return removed.len() as u32;
    }
    let count = removed.len().min(cap);
    // SAFETY: caller guarantees `out` is writable for `cap >= count` elements.
    unsafe { core::ptr::copy_nonoverlapping(removed.as_ptr(), out, count) };
    removed.len() as u32
}

/// Decode a Wire-encoded `Lease` (`SET_LEASE`): time left and lease
/// duration in milliseconds, and the view epoch for which it was granted.
///
/// # Safety
/// `blob` readable for `len` bytes; outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_lease_parse(
    blob: *const u8,
    len: usize,
    valid_ms: *mut u32,
    lease_ms: *mut u32,
    epoch: *mut u64,
) -> i32 {
    // SAFETY: caller contract.
    match tess_proto::ctl::Lease::from_slice(unsafe { slice(blob, len) }) {
        Ok(l) => {
            // SAFETY: caller contract.
            unsafe {
                if let Some(v) = valid_ms.as_mut() {
                    *v = l.valid_ms;
                }
                if let Some(v) = lease_ms.as_mut() {
                    *v = l.lease_ms;
                }
                if let Some(v) = epoch.as_mut() {
                    *v = l.epoch;
                }
            }
            0
        }
        Err(_) => TESS_EINVAL,
    }
}

/// Decode a Wire-encoded [`tess_proto::ctl::WithdrawFs`] (`WITHDRAW_FS`).
///
/// # Safety
/// `blob` readable for `len` bytes; `fs_id_out` writable for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_withdraw_fs_parse(
    blob: *const u8,
    len: usize,
    fs_id_out: *mut u8,
) -> i32 {
    if fs_id_out.is_null() {
        return TESS_EINVAL;
    }
    // SAFETY: caller contract.
    match tess_proto::ctl::WithdrawFs::from_slice(unsafe { slice(blob, len) }) {
        Ok(w) => {
            // SAFETY: caller guarantees `fs_id_out` writable for 16 bytes.
            unsafe { core::ptr::copy_nonoverlapping(w.fs_id.as_ptr(), fs_id_out, 16) };
            0
        }
        Err(_) => TESS_EINVAL,
    }
}

/// Membership epoch of this node's view (0 before the first).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_epoch(n: *const tess_node) -> u64 {
    // SAFETY: caller contract.
    unsafe { n.as_ref() }.map_or(0, |n| n.svc.node().epoch())
}

/// TCP port this node listens on, 0 before the first membership.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_listen_port(n: *const tess_node) -> u16 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { n.as_ref() }) else {
        return 0;
    };
    n.svc.node().listen_endpoint().map_or(0, |e| e.port)
}

/// IPv4 address (network order bytes, as a `u32` read from memory) this
/// node listens on: its data endpoint in the view, 0 before the first
/// membership.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_listen_ip(n: *const tess_node) -> u32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { n.as_ref() }) else {
        return 0;
    };
    n.svc
        .node()
        .listen_endpoint()
        .map_or(0, |e| u32::from_ne_bytes(e.ipv4()))
}

/// Number of configured local data endpoints (IPv4 and/or IPv6, §13.1).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_listen_count(n: *const tess_node) -> u32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { n.as_ref() }) else {
        return 0;
    };
    n.svc.node().listen_endpoints().len() as u32
}

/// Read local data endpoint `idx` (`family` = 4 or 6, `addr[16]`, `port`).
/// Returns `1` if `idx` is in range, else `0`.
///
/// # Safety
/// `n` must be live; `family`, `addr` (16 bytes), and `port` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_listen_at(
    n: *const tess_node,
    idx: u32,
    family: *mut u8,
    addr: *mut u8,
    port: *mut u16,
) -> u8 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { n.as_ref() }) else {
        return 0;
    };
    let eps = n.svc.node().listen_endpoints();
    let Some(ep) = eps.get(idx as usize) else {
        return 0;
    };
    // SAFETY: caller contract.
    unsafe {
        if !family.is_null() {
            *family = ep.family;
        }
        if !addr.is_null() {
            core::ptr::copy_nonoverlapping(ep.addr.as_ptr(), addr, 16);
        }
        if !port.is_null() {
            *port = ep.port;
        }
    }
    1
}

/// Periodic timer.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tick(n: *mut tess_node, now_ns: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.tick(now_ns);
    }
}

/// Whether a peer is in a newer membership view than this node
/// ([`tess_core::net::Node::view_behind`]).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_view_behind(n: *const tess_node) -> bool {
    // SAFETY: caller contract.
    unsafe { n.as_ref() }.is_some_and(|n| n.svc.node().view_behind())
}

/// The daemon is about to install the view `epoch`, its disk states first
/// ([`tess_core::net::Node::view_coming`]). 1: disk I/O waits from now on for
/// a lease of that view; 0: nothing new.
///
/// # Safety
/// `n` must be live and not in use elsewhere (`tm.lock`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_view_coming(n: *mut tess_node, epoch: u64) -> u8 {
    // SAFETY: caller contract.
    unsafe { node(n) }.map_or(0, |n| u8::from(n.svc.node_mut().view_coming(epoch)))
}

/// Register an accepted connection; returns its id.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_accepted(n: *mut tess_node, now_ns: u64) -> u64 {
    // SAFETY: caller contract.
    unsafe { node(n) }.map_or(0, |n| n.svc.node_mut().on_accepted(now_ns))
}

/// An outgoing connection from a `CONNECT` action is established.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_connected(n: *mut tess_node, conn: u64, now_ns: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.node_mut().on_connected(conn, now_ns);
    }
}

/// A connection failed or was closed by the peer.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_closed(n: *mut tess_node, conn: u64, now_ns: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.node_mut().on_closed(conn, now_ns);
    }
}

/// Set the target TCP connection pool size per peer (`1..=16`, §13.1).
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_set_conns(n: *mut tess_node, conns: u32) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.node_mut().set_conns_per_peer(conns as usize);
    }
}

/// Bytes received on `conn`.
///
/// # Safety
/// `n` must be live; `data` readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_recv(
    n: *mut tess_node,
    conn: u64,
    data: *const u8,
    len: usize,
    now_ns: u64,
) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        // SAFETY: caller contract.
        n.svc
            .node_mut()
            .on_recv(conn, unsafe { slice(data, len) }, now_ns);
    }
}

/// Feed received bytes on `conn`, pausing when a direct-bulk `NsdReadReply`
/// or `NsdWrite` header+body is verified: returns the number of bytes
/// consumed from `data[..len]` and sets `*out` (`out->kind != TESS_RX_NONE`
/// when the caller must read `bulk_len + tail_len` bytes straight from the
/// socket and call [`tess_node_recv_finish_bulk`]).
///
/// # Safety
/// `n` must be live; `data` readable for `len` bytes; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_recv_step(
    n: *mut tess_node,
    conn: u64,
    data: *const u8,
    len: usize,
    now_ns: u64,
    out: *mut tess_rx_direct,
) -> usize {
    // SAFETY: caller contract.
    let (Some(n), Some(out)) = (unsafe { node(n) }, unsafe { out.as_mut() }) else {
        return len;
    };
    *out = tess_rx_direct {
        kind: TESS_RX_NONE,
        tail_len: 0,
        cookie: 0,
        bulk_len: 0,
    };
    // SAFETY: caller contract.
    let (used, dir) = n.svc.recv_step(conn, unsafe { slice(data, len) }, now_ns);
    if let Some(d) = dir {
        let (kind, cookie) = match d.kind {
            RxBulkKind::Call { cookie } => (TESS_RX_CALL, cookie),
            RxBulkKind::Serve => (TESS_RX_SERVE, 0),
        };
        *out = tess_rx_direct {
            kind,
            tail_len: d.tail_len,
            cookie,
            bulk_len: d.bulk_len as usize,
        };
    }
    used
}

/// Complete a direct bulk receive started by [`tess_node_recv_step`]: `crc`
/// is the CRC32C computed outside `tm.lock` (`has_buf != 0` when the target
/// buffer existed), `bulk_digest` is NULL or the 32-byte BLAKE2s-256 digest
/// of the bulk payload (§20.2), and `tail[..tail_len]` holds the trailer bytes.
///
/// # Safety
/// `n` must be live; `bulk_digest` NULL or readable for 32 bytes; `tail`
/// readable for `tail_len` bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tess_node_recv_finish_bulk(
    n: *mut tess_node,
    conn: u64,
    crc: u32,
    has_buf: u8,
    bulk_digest: *const u8,
    tail: *const u8,
    tail_len: usize,
    now_ns: u64,
) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        let mut bd = [0u8; 32];
        let digest = if bulk_digest.is_null() {
            None
        } else {
            // SAFETY: caller contract (`bulk_digest` readable for 32 bytes).
            unsafe { core::ptr::copy_nonoverlapping(bulk_digest, bd.as_mut_ptr(), 32) };
            Some(&bd)
        };
        // SAFETY: caller contract.
        n.svc.finish_bulk(
            conn,
            crc,
            has_buf != 0,
            digest,
            unsafe { slice(tail, tail_len) },
            now_ns,
        );
    }
}

/// Send `Goodbye` to all peers and close every connection.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_shutdown(n: *mut tess_node) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.node_mut().shutdown();
    }
}

/// Encode the Wire [`tess_proto::ctl::NodeStatus`] into `buf`; returns the
/// length, or `TESS_ENOSPC` if `cap` is too small.
///
/// # Safety
/// `n` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_status(
    n: *const tess_node,
    svc_hb: u64,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { n.as_ref() }) else {
        return TESS_EINVAL;
    };
    let mut st = n.svc.status();
    st.svc_heartbeat = svc_hb;
    let Ok(v) = st.to_vec() else {
        return TESS_EINVAL;
    };
    if v.len() > cap || buf.is_null() || v.len() > i32::MAX as usize {
        return TESS_ENOSPC;
    }
    // SAFETY: `buf` is writable for `cap >= v.len()` bytes and cannot
    // overlap the freshly allocated `v`.
    unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), buf, v.len()) };
    v.len() as i32
}

/// Debugging aid: trace the token server's decisions on the keys of inode
/// `ino` (0: off); the lines come out of [`tess_node_take_trace`].
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_set_trace_ino(n: *mut tess_node, ino: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.svc.trace_ino = ino;
    }
}

/// The next traced line (see [`tess_node_set_trace_ino`]) into `buf`
/// (cut at `cap` bytes); returns its length, 0 when none.
///
/// # Safety
/// `n` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_take_trace(
    n: *mut tess_node,
    buf: *mut u8,
    cap: usize,
) -> usize {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return 0;
    };
    let Some(l) = n.svc.take_trace() else {
        return 0;
    };
    let len = l.len().min(cap);
    if buf.is_null() {
        return 0;
    }
    // SAFETY: `buf` is writable for `cap >= len` bytes, `l` is fresh.
    unsafe { core::ptr::copy_nonoverlapping(l.as_ptr(), buf, len) };
    len
}

/// Pop the next action into `out`; returns false when none is pending.
///
/// # Safety
/// `n` must be live; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_pop_action(n: *mut tess_node, out: *mut tess_action) -> bool {
    // SAFETY: caller contract.
    let (Some(n), Some(out)) = (unsafe { node(n) }, unsafe { out.as_mut() }) else {
        return false;
    };
    let Some(a) = n.svc.pop() else {
        return false;
    };
    let mut r = tess_action {
        kind: TESS_ACT_NONE,
        port: 0,
        family: 0,
        ipv4: [0; 4],
        addr: [0; 16],
        conn: 0,
        data: core::ptr::null(),
        len: 0,
        cookie: 0,
        status: 0,
        mode: 0,
        seq: 0,
        size: 0,
        from: 0,
        xid: 0,
        fs_id: [0; 16],
        key_type: 0,
        key_ino: 0,
        ticket: 0,
        serve_op: 0,
        nsd_id: [0; 16],
        off: 0,
        range_start: 0,
        range_end: u64::MAX,
        tail: [0; SPLIT_TAIL_MAX],
        tail_len: 0,
    };
    let mut data = false;
    match a {
        Out::Net(Action::Connect { conn, endpoint }) => {
            r.kind = TESS_ACT_CONNECT;
            r.conn = conn;
            r.family = endpoint.family;
            r.ipv4 = endpoint.ipv4();
            r.addr = endpoint.addr;
            r.port = endpoint.port;
        }
        Out::Net(Action::Send { conn, bytes }) => {
            r.kind = TESS_ACT_SEND;
            r.conn = conn;
            n.held = bytes;
            data = true;
        }
        Out::Net(Action::SendSplit(s)) => {
            r.kind = TESS_ACT_SEND_SPLIT;
            r.conn = s.conn;
            r.cookie = s.bulk_cookie;
            r.size = u64::from(s.frame.bulk_len);
            n.split_head = s.frame.head;
            r.data = n.split_head.as_ptr();
            r.len = s.frame.head_len;
            r.tail = s.frame.tail;
            r.tail_len = s.frame.tail_len as u32;
        }
        Out::Net(Action::Close { conn }) => {
            r.kind = TESS_ACT_CLOSE;
            r.conn = conn;
        }
        Out::Net(Action::SelfFence { epoch, verified }) => {
            r.kind = TESS_ACT_SELF_FENCE;
            r.seq = epoch;
            r.mode = u32::from(verified);
        }
        Out::Net(Action::Event(e)) => {
            r.kind = TESS_ACT_LOG;
            n.held.clear();
            let _ = write!(Text(&mut n.held), "{}", Show(&e));
            data = true;
        }
        // `Services` consumes requests and replies itself.
        Out::Net(Action::Request(_) | Action::Reply { .. }) => {}
        Out::NsdDone {
            cookie,
            status,
            data: d,
            size,
        } => {
            r.kind = TESS_ACT_NSD_DONE;
            r.cookie = cookie;
            r.status = errno(status);
            r.size = size;
            n.held = d;
            data = true;
        }
        Out::TokDone {
            cookie,
            status,
            mode,
            seq,
            range,
        } => {
            r.kind = TESS_ACT_TOK_DONE;
            r.cookie = cookie;
            r.status = errno(status);
            r.mode = mode_c(mode);
            r.seq = seq;
            r.range_start = range.start;
            r.range_end = range.end;
        }
        Out::Revoke {
            from,
            xid,
            fs_id,
            key,
            want_mode,
            ticket,
            range,
        } => match key_c(&key) {
            Some((t, ino)) => {
                r.kind = TESS_ACT_REVOKE;
                r.from = from;
                r.xid = xid;
                r.fs_id = fs_id;
                r.key_type = t;
                r.key_ino = ino;
                r.mode = mode_c(want_mode);
                r.ticket = ticket;
                r.range_start = range.start;
                r.range_end = range.end;
            }
            None => {
                // Keys this node never acquires: nothing to give up.
                let rep =
                    tess_core::tok::TokClient::new().end_revoke_idle(ticket, key, Mode::Nl, true);
                if let Ok(b) = rep.to_vec() {
                    n.svc.tok_revoke_reply(from, xid, &b);
                }
            }
        },
        Out::Serve {
            from,
            xid,
            mem_epoch,
            op,
            nsd_id,
            off,
            len,
            data: d,
        } => {
            r.kind = TESS_ACT_SERVE;
            r.from = from;
            r.xid = xid;
            r.seq = mem_epoch;
            r.serve_op = match op {
                ServeOp::Read => TESS_SERVE_READ,
                ServeOp::Write => TESS_SERVE_WRITE,
                ServeOp::Flush => TESS_SERVE_FLUSH,
                ServeOp::Info => TESS_SERVE_INFO,
                ServeOp::Settle => TESS_SERVE_SETTLE,
                ServeOp::Discard => TESS_SERVE_DISCARD,
            };
            r.nsd_id = nsd_id;
            r.off = off;
            r.size = u64::from(len);
            n.held = d;
            data = true;
        }
        Out::DirServe {
            from,
            xid,
            fs_id,
            op,
            req_node,
            req_inc,
            req_seq,
            req_retry,
        } => {
            let encoded = op.to_vec().and_then(|mut b| {
                if req_seq != 0 && req_node != 0 {
                    let ext =
                        tess_proto::catalog::dirop_req_value(req_node, req_inc, req_seq, req_retry);
                    tess_proto::catalog::push_ext(
                        &mut b,
                        tess_proto::catalog::EXT_DIROP_REQ,
                        &ext,
                    )?;
                }
                Ok(b)
            });
            match encoded {
                Ok(b) => {
                    r.kind = TESS_ACT_DIROP;
                    r.from = from;
                    r.xid = xid;
                    r.fs_id = fs_id;
                    n.held = b;
                    data = true;
                }
                Err(_) => n.svc.dir_reply_err(from, xid, TessErr::NoMem),
            }
        }
        Out::DirBatchServe {
            from,
            xid,
            fs_id,
            batch,
        } => match batch.to_vec() {
            Ok(b) => {
                r.kind = TESS_ACT_DIROP_BATCH;
                r.from = from;
                r.xid = xid;
                r.fs_id = fs_id;
                n.held = b;
                data = true;
            }
            Err(_) => n.svc.dir_batch_reply_err(from, xid, TessErr::NoMem),
        },
        Out::Report {
            from,
            xid,
            fs_id,
            cursor,
        } => {
            r.kind = TESS_ACT_REPORT;
            r.from = from;
            r.xid = xid;
            r.fs_id = fs_id;
            r.off = cursor;
        }
        Out::Recover {
            fs_id,
            node,
            rebooted,
        } => {
            r.kind = TESS_ACT_RECOVER;
            r.fs_id = fs_id;
            r.from = node;
            r.mode = u32::from(rebooted);
        }
    }
    if data {
        r.data = n.held.as_ptr();
        r.len = n.held.len();
    }
    *out = r;
    true
}

/// Take the bytes of the last action returned (`TESS_ACT_SEND`) instead of
/// copying them: returns the buffer and its allocation size in `*cap`, to
/// be freed with `tess_kfree(p, *cap)`. NULL if there is none.
///
/// # Safety
/// `n` live, `cap` writable; only for the module build (the buffer comes
/// from the module's allocator).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_take_held(n: *mut tess_node, cap: *mut usize) -> *mut u8 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { node(n) }) else {
        return core::ptr::null_mut();
    };
    if cap.is_null() || n.held.capacity() == 0 {
        return core::ptr::null_mut();
    }
    let mut v = core::mem::ManuallyDrop::new(core::mem::take(&mut n.held));
    // SAFETY: caller contract.
    unsafe { *cap = v.capacity() };
    v.as_mut_ptr()
}

struct Text<'a>(&'a mut Vec<u8>);

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.try_reserve(s.len()).map_err(|_| core::fmt::Error)?;
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

struct Show<'a>(&'a Event);

impl core::fmt::Display for Show<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Event::ViewInstalled {
                epoch,
                local,
                members,
            } => {
                write!(
                    f,
                    "membership epoch {epoch}: local node {local}, {members} members"
                )
            }
            Event::PeerUp {
                node,
                boot_id,
                proto,
                ..
            } => {
                write!(
                    f,
                    "peer {node} up (proto {proto}, boot {})",
                    Hex(boot_id.get(..4).unwrap_or(&[]))
                )
            }
            Event::PeerDown { node } => write!(f, "peer {node} down"),
            Event::ProtoError { conn, err } => {
                write!(f, "connection {conn}: protocol error: {err}")
            }
            Event::Refused { conn, node } => {
                write!(f, "connection {conn}: refused hello from node {node}")
            }
        }
    }
}

/// Centralized timing and handoff policy constants exported from
/// `tess-core::timing::TimingPolicy` (§9.5, C2).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_timing_policy {
    pub hold_ms: u32,
    pub hold_idle_ms: u32,
    pub revoke_grace_ms: u32,
    pub revoke_wait_ms: u32,
    pub tick_ms: u32,
    pub failing_ms: u32,
    pub reap_quiet_ms: u32,
    pub reap_max_ms: u32,
    pub dir_commit_ms: u32,
    pub dir_retry_ms: u32,
    pub member_retry_ms: u32,
    pub disk_retry_ms: u32,
    pub call_retry_ms: u32,
    pub recovery_retry_ms: u32,
    pub retry_step_ms: u32,
    pub call_backoff_ms: u32,
    pub plock_retry_ms: u32,
}

/// Populate `*out` with `tess-core::timing::TimingPolicy::DEFAULT` (§9.5).
///
/// # Safety
/// `out` must be a valid writable pointer to `tess_timing_policy`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_timing_policy(out: *mut tess_timing_policy) {
    if out.is_null() {
        return;
    }
    let p = tess_core::timing::TimingPolicy::DEFAULT;
    // SAFETY: caller contract.
    unsafe {
        out.write(tess_timing_policy {
            hold_ms: p.hold_ms,
            hold_idle_ms: p.hold_idle_ms,
            revoke_grace_ms: p.revoke_grace_ms,
            revoke_wait_ms: p.revoke_wait_ms,
            tick_ms: p.tick_ms,
            failing_ms: p.failing_ms,
            reap_quiet_ms: p.reap_quiet_ms,
            reap_max_ms: p.reap_max_ms,
            dir_commit_ms: p.dir_commit_ms,
            dir_retry_ms: p.dir_retry_ms,
            member_retry_ms: p.member_retry_ms,
            disk_retry_ms: p.disk_retry_ms,
            call_retry_ms: p.call_retry_ms,
            recovery_retry_ms: p.recovery_retry_ms,
            retry_step_ms: p.retry_step_ms,
            call_backoff_ms: p.call_backoff_ms,
            plock_retry_ms: p.plock_retry_ms,
        });
    }
}

/// Metadata revoke state machine steps returned by `tess_revoke_sm_next` (§9.4, C3).
pub const TESS_REV_DRAIN_MISSED: u32 = 1;
pub const TESS_REV_BEGIN: u32 = 2;
pub const TESS_REV_WAIT_COMMIT: u32 = 3;
pub const TESS_REV_CHECKPOINT_KEY: u32 = 4;
pub const TESS_REV_COMMIT_UNLOCKED: u32 = 5;
pub const TESS_REV_SYNC_CHECKPOINT: u32 = 6;
pub const TESS_REV_REPORT_ALLOC: u32 = 7;
pub const TESS_REV_WAIT_READS: u32 = 8;
pub const TESS_REV_END_REVOKE: u32 = 9;
pub const TESS_REV_RETRY_WAIT_COMMIT: u32 = 10;
pub const TESS_REV_RETRY_FORCE_SYNC: u32 = 11;
pub const TESS_REV_FINISH: u32 = 12;

/// Opaque POD mirror of `tess_core::tok::MetaRevokeSm` for stack allocation in C.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_meta_revoke_sm {
    pub stage: u8,
    pub is_barrier: u8,
    pub is_alloc: u8,
    pub is_inorec: u8,
    pub is_inoobj: u8,
    pub want_mode: u8,
    pub held: u8,
    pub keep: u8,
    pub need_commit: u8,
    pub _pad: [u8; 3],
    pub err: i32,
}

/// Observations fed by C into `tess_revoke_sm_next`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_meta_revoke_input {
    pub held: u32,
    pub expelled: u8,
    pub withdrawn: u8,
    pub has_missed: u8,
    pub needs_commit: u8,
    pub committing_other: u8,
    pub checkpoint_done: u8,
    pub alloc_dirty: u8,
    pub _pad: u8,
    pub last_err: i32,
}

/// Action returned by `tess_revoke_sm_next`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_meta_revoke_action {
    pub step: u32,
    pub keep: u32,
    pub err: i32,
    pub bump_meta_gen: u8,
    pub bump_rec_gen: u8,
    pub bump_obj_gen: u8,
    pub forget_dir: u8,
    pub forget_acls: u8,
    pub _pad: [u8; 3],
}

fn mode_from_u32(m: u32) -> Mode {
    match m {
        1 => Mode::Ro,
        2 => Mode::Xw,
        _ => Mode::Nl,
    }
}

fn stage_to_u8(s: tess_core::tok::MetaRevokeStage) -> u8 {
    use tess_core::tok::MetaRevokeStage::*;
    match s {
        Start => 0,
        AfterDrainMissed => 1,
        AfterBegin => 2,
        AfterWaitCommit => 3,
        AfterFastCheckpoint => 4,
        AfterCommitUnlocked => 5,
        AfterUnlockedCheckpoint => 6,
        AfterFullSync => 7,
        AfterReportAlloc => 8,
        AfterWaitReads => 9,
        AfterEndRevoke => 10,
        AfterRetryWaitCommit => 11,
        AfterRetryForceSync => 12,
        Done => 13,
    }
}

fn stage_from_u8(v: u8) -> tess_core::tok::MetaRevokeStage {
    use tess_core::tok::MetaRevokeStage::*;
    match v {
        0 => Start,
        1 => AfterDrainMissed,
        2 => AfterBegin,
        3 => AfterWaitCommit,
        4 => AfterFastCheckpoint,
        5 => AfterCommitUnlocked,
        6 => AfterUnlockedCheckpoint,
        7 => AfterFullSync,
        8 => AfterReportAlloc,
        9 => AfterWaitReads,
        10 => AfterEndRevoke,
        11 => AfterRetryWaitCommit,
        12 => AfterRetryForceSync,
        _ => Done,
    }
}

/// Initialize a metadata revoke state machine (`tess_core::tok::MetaRevokeSm`).
///
/// # Safety
/// `sm` must point to writable memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_revoke_sm_init(
    sm: *mut tess_meta_revoke_sm,
    key_type: u32,
    want_mode: u32,
) {
    if sm.is_null() {
        return;
    }
    let s = tess_core::tok::MetaRevokeSm::new(
        key_type == TESS_KEY_META,
        key_type == TESS_KEY_ALLOC || key_type == TESS_KEY_INOALLOC,
        key_type == TESS_KEY_INOREC,
        key_type == TESS_KEY_INOOBJ,
        mode_from_u32(want_mode),
    );
    // SAFETY: caller contract.
    unsafe {
        sm.write(tess_meta_revoke_sm {
            stage: stage_to_u8(s.stage),
            is_barrier: u8::from(s.is_barrier),
            is_alloc: u8::from(s.is_alloc),
            is_inorec: u8::from(s.is_inorec),
            is_inoobj: u8::from(s.is_inoobj),
            want_mode: s.want_mode as u8,
            held: s.held as u8,
            keep: s.keep as u8,
            need_commit: u8::from(s.need_commit),
            _pad: [0; 3],
            err: s.err,
        });
    }
}

/// Advance the metadata revoke state machine by one step (§9.4, C3).
///
/// # Safety
/// `sm`, `inp`, and `out` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_revoke_sm_next(
    sm: *mut tess_meta_revoke_sm,
    inp: *const tess_meta_revoke_input,
    out: *mut tess_meta_revoke_action,
) {
    if sm.is_null() || inp.is_null() || out.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let raw = unsafe { *sm };
    // SAFETY: caller contract.
    let ri = unsafe { *inp };
    let mut core_sm = tess_core::tok::MetaRevokeSm {
        stage: stage_from_u8(raw.stage),
        is_barrier: raw.is_barrier != 0,
        is_alloc: raw.is_alloc != 0,
        is_inorec: raw.is_inorec != 0,
        is_inoobj: raw.is_inoobj != 0,
        want_mode: mode_from_u32(u32::from(raw.want_mode)),
        held: mode_from_u32(u32::from(raw.held)),
        keep: mode_from_u32(u32::from(raw.keep)),
        err: raw.err,
        need_commit: raw.need_commit != 0,
    };
    let step = core_sm.next(tess_core::tok::MetaRevokeInput {
        held: mode_from_u32(ri.held),
        expelled: ri.expelled != 0,
        withdrawn: ri.withdrawn != 0,
        has_missed: ri.has_missed != 0,
        needs_commit: ri.needs_commit != 0,
        committing_other: ri.committing_other != 0,
        checkpoint_done: ri.checkpoint_done != 0,
        alloc_dirty: ri.alloc_dirty != 0,
        last_err: ri.last_err,
    });
    // SAFETY: caller contract.
    unsafe {
        sm.write(tess_meta_revoke_sm {
            stage: stage_to_u8(core_sm.stage),
            is_barrier: u8::from(core_sm.is_barrier),
            is_alloc: u8::from(core_sm.is_alloc),
            is_inorec: u8::from(core_sm.is_inorec),
            is_inoobj: u8::from(core_sm.is_inoobj),
            want_mode: core_sm.want_mode as u8,
            held: core_sm.held as u8,
            keep: core_sm.keep as u8,
            need_commit: u8::from(core_sm.need_commit),
            _pad: [0; 3],
            err: core_sm.err,
        });
    }
    use tess_core::tok::MetaRevokeStep::*;
    let act = match step {
        DrainMissed => tess_meta_revoke_action {
            step: TESS_REV_DRAIN_MISSED,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        BeginRevoke => tess_meta_revoke_action {
            step: TESS_REV_BEGIN,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        WaitInflightCommit => tess_meta_revoke_action {
            step: TESS_REV_WAIT_COMMIT,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        CheckpointKey => tess_meta_revoke_action {
            step: TESS_REV_CHECKPOINT_KEY,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        CommitUnlocked => tess_meta_revoke_action {
            step: TESS_REV_COMMIT_UNLOCKED,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        SyncAndCheckpoint => tess_meta_revoke_action {
            step: TESS_REV_SYNC_CHECKPOINT,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        ReportAlloc => tess_meta_revoke_action {
            step: TESS_REV_REPORT_ALLOC,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        WaitReads => tess_meta_revoke_action {
            step: TESS_REV_WAIT_READS,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        EndRevoke => tess_meta_revoke_action {
            step: TESS_REV_END_REVOKE,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        RetryWaitCommit => tess_meta_revoke_action {
            step: TESS_REV_RETRY_WAIT_COMMIT,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        RetryForceSyncAndEnd => tess_meta_revoke_action {
            step: TESS_REV_RETRY_FORCE_SYNC,
            keep: core_sm.keep as u32,
            err: core_sm.err,
            bump_meta_gen: 0,
            bump_rec_gen: 0,
            bump_obj_gen: 0,
            forget_dir: 0,
            forget_acls: 0,
            _pad: [0; 3],
        },
        Finish {
            keep,
            bump_meta_gen,
            bump_rec_gen,
            bump_obj_gen,
            forget_dir,
            forget_acls,
        } => tess_meta_revoke_action {
            step: TESS_REV_FINISH,
            keep: keep as u32,
            err: core_sm.err,
            bump_meta_gen: u8::from(bump_meta_gen),
            bump_rec_gen: u8::from(bump_rec_gen),
            bump_obj_gen: u8::from(bump_obj_gen),
            forget_dir: u8::from(forget_dir),
            forget_acls: u8::from(forget_acls),
            _pad: [0; 3],
        },
    };
    // SAFETY: caller contract.
    unsafe { out.write(act) };
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn token_keys_roundtrip_through_c() {
        for k in [
            TokenKey::FsGlobal { what: TOK_META },
            TokenKey::FsGlobal { what: TOK_JNLTAB },
            TokenKey::FsGlobal { what: TOK_FSETTAB },
            TokenKey::Range { ino: 77 },
            TokenKey::InodeRec { unit: 9 },
            TokenKey::InodeObj { ino: 81 },
            TokenKey::AllocRegion {
                pool: 0,
                region: 63,
            },
            TokenKey::AllocRegion {
                pool: 15,
                region: 7,
            },
            TokenKey::InoRegion { region: 3 },
            TokenKey::Flock { ino: 90 },
            TokenKey::Open { ino: 91 },
            TokenKey::Quota { kind: 1, id: 4242 },
        ] {
            let (t, i) = key_c(&k).unwrap();
            assert_eq!(key(t, i), Some(k));
        }
    }
}
