//! `extern "C"` boundary between the `tessera.ko` C glue and `tess-core`
//! (architecture §10.1, §E.3).
//!
//! This is the only crate in the module with `unsafe`: it turns C
//! `(ptr, len)` pairs into slices, owns the opaque [`tess_node`] handle and
//! provides the kernel global allocator and panic handler. Rust never holds
//! kernel object pointers; connections are integer ids, and all callouts
//! are returned to C as [`tess_action`]s instead of being called directly,
//! so the C side keeps full control of locking and sleeping (§E.3 rules
//! 2–4). Every entry point must be called with the caller's per-node lock
//! held.
//!
//! `cbindgen` generates `kernel/include/tess_kabi.h` from this file.

#![cfg_attr(target_os = "none", no_std)]

extern crate alloc;

pub mod fs;
#[cfg(target_os = "none")]
mod kernel;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write;

use tess_core::net::{Action, Event, Node};
use tess_proto::ctl::Membership;
use tess_proto::types::TessErr;
use tess_proto::wire::Wire;

/// Opaque per-module transport state.
#[allow(non_camel_case_types)]
pub struct tess_node {
    node: Node,
    /// File systems prepared for mounting (`MOUNT_PREPARE`).
    prepared: Vec<tess_proto::ctl::MountPrepare>,
    /// Bytes referenced by the last returned action.
    held: Vec<u8>,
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

/// Errors returned by entry points (negated errno values).
pub const TESS_EINVAL: i32 = -22;
pub const TESS_ESTALE: i32 = -116;
pub const TESS_ENOSPC: i32 = -28;

/// One unit of work for the C side. `data` stays valid until the next call
/// on the same node.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct tess_action {
    pub kind: u32,
    pub port: u16,
    pub ipv4: [u8; 4],
    pub conn: u64,
    pub data: *const u8,
    pub len: usize,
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
        node: Node::new(id),
        prepared: Vec::new(),
        held: Vec::new(),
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

/// Install a Wire-encoded [`Membership`] (`SET_MEMBERSHIP`, §12.7).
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
    match n.node.set_membership(m, now_ns) {
        Ok(()) => 0,
        Err(TessErr::StaleEpoch) => TESS_ESTALE,
        Err(_) => TESS_EINVAL,
    }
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
    n.node.listen_endpoint().map_or(0, |e| e.port)
}

/// Periodic timer.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_tick(n: *mut tess_node, now_ns: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.node.tick(now_ns);
    }
}

/// Register an accepted connection; returns its id.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_accepted(n: *mut tess_node, now_ns: u64) -> u64 {
    // SAFETY: caller contract.
    unsafe { node(n) }.map_or(0, |n| n.node.on_accepted(now_ns))
}

/// An outgoing connection from a `CONNECT` action is established.
///
/// # Safety
/// `n` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_connected(n: *mut tess_node, conn: u64, now_ns: u64) {
    // SAFETY: caller contract.
    if let Some(n) = unsafe { node(n) } {
        n.node.on_connected(conn, now_ns);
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
        n.node.on_closed(conn, now_ns);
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
        n.node.on_recv(conn, unsafe { slice(data, len) }, now_ns);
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
        n.node.shutdown();
    }
}

/// Encode the Wire [`tess_proto::ctl::NodeStatus`] into `buf`; returns the
/// length, or `TESS_ENOSPC` if `cap` is too small.
///
/// # Safety
/// `n` must be live; `buf` writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_node_status(n: *const tess_node, buf: *mut u8, cap: usize) -> i32 {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { n.as_ref() }) else {
        return TESS_EINVAL;
    };
    let Ok(v) = n.node.status().to_vec() else {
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
    let Some(a) = n.node.pop_action() else {
        return false;
    };
    let mut r = tess_action {
        kind: TESS_ACT_NONE,
        port: 0,
        ipv4: [0; 4],
        conn: 0,
        data: core::ptr::null(),
        len: 0,
    };
    match a {
        Action::Connect { conn, ipv4, port } => {
            r.kind = TESS_ACT_CONNECT;
            r.conn = conn;
            r.ipv4 = ipv4;
            r.port = port;
        }
        Action::Send { conn, bytes } => {
            r.kind = TESS_ACT_SEND;
            r.conn = conn;
            n.held = bytes;
        }
        Action::Close { conn } => {
            r.kind = TESS_ACT_CLOSE;
            r.conn = conn;
        }
        Action::Event(e) => {
            r.kind = TESS_ACT_LOG;
            n.held.clear();
            let _ = write!(Text(&mut n.held), "{}", Show(&e));
        }
    }
    if r.kind == TESS_ACT_SEND || r.kind == TESS_ACT_LOG {
        r.data = n.held.as_ptr();
        r.len = n.held.len();
    }
    *out = r;
    true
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
            } => write!(
                f,
                "membership epoch {epoch}: local node {local}, {members} members"
            ),
            Event::PeerUp {
                node,
                boot_id,
                proto,
            } => write!(
                f,
                "peer {node} up (proto {proto}, boot {})",
                Hex(boot_id.get(..4).unwrap_or(&[]))
            ),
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
