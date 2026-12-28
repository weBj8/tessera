//! `tess_core::serve` for the C glue: the NSD server's requests under way
//! and the client's steps with a write of unknown outcome (§13.5, §14.4).

use alloc::boxed::Box;

use tess_core::serve::{
    FenceAnswer, FenceNext, FenceRound, Fences, Serving, SettleStep, Spare, admit, settle_step,
};
use tess_core::svc::ServeOp;
use tess_proto::types::TessErr;

use crate::{TESS_EAGAIN, TESS_EINVAL};

const TESS_EACCES: i32 = -13;
const TESS_ENOMEM: i32 = -12;

/// The write has ended or never will run.
pub const TESS_SETTLE_DONE: u32 = 0;
/// Ask its server (`TESS_SERVE_SETTLE`), again after a pause.
pub const TESS_SETTLE_ASK: u32 = 1;
/// Leave it counted as under way and ask later.
pub const TESS_SETTLE_LATER: u32 = 2;

/// The requests an NSD server has under way; under `tm.serve_lock`.
#[allow(non_camel_case_types)]
pub struct tess_serving {
    inner: Serving,
    fences: Fences,
}

/// Memory for a [`tess_serving`] to grow into.
#[allow(non_camel_case_types)]
pub struct tess_serving_spare {
    inner: Spare,
}

fn serve_op(op: u32) -> Option<ServeOp> {
    Some(match op {
        crate::TESS_SERVE_READ => ServeOp::Read,
        crate::TESS_SERVE_WRITE => ServeOp::Write,
        crate::TESS_SERVE_FLUSH => ServeOp::Flush,
        crate::TESS_SERVE_INFO => ServeOp::Info,
        crate::TESS_SERVE_SETTLE => ServeOp::Settle,
        crate::TESS_SERVE_DISCARD => ServeOp::Discard,
        _ => return None,
    })
}

fn status(e: TessErr) -> i32 {
    match e {
        TessErr::Ok => 0,
        TessErr::Fenced => TESS_EACCES,
        TessErr::NoMem => TESS_ENOMEM,
        _ => TESS_EAGAIN,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tess_serving_new() -> *mut tess_serving {
    Box::into_raw(Box::new(tess_serving {
        inner: Serving::new(),
        fences: Fences::new(),
    }))
}

/// # Safety
/// `s` came from [`tess_serving_new`] and is not used any more, or is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_free(s: *mut tess_serving) {
    if !s.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(s) });
    }
}

/// Whether [`tess_serving_begin`] and [`tess_serving_refuse`] have room; if
/// not, [`tess_serving_grow`] first.
///
/// # Safety
/// `s` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_has_room(s: *const tess_serving) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { s.as_ref() }.is_some_and(|s| s.inner.has_room()))
}

/// # Safety
/// `s` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_capacity(s: *const tess_serving) -> usize {
    // SAFETY: caller contract.
    unsafe { s.as_ref() }.map_or(0, |s| s.inner.capacity())
}

/// Allocate, without the lock, what a table of capacity `cap` grows into;
/// NULL if there is no memory.
#[unsafe(no_mangle)]
pub extern "C" fn tess_serving_spare_new(cap: usize) -> *mut tess_serving_spare {
    match Spare::new(cap) {
        Some(inner) => Box::into_raw(Box::new(tess_serving_spare { inner })),
        None => core::ptr::null_mut(),
    }
}

/// Free `p`, with the memory [`tess_serving_grow`] left in it.
///
/// # Safety
/// `p` came from [`tess_serving_spare_new`] and is not used any more.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_spare_free(p: *mut tess_serving_spare) {
    if !p.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(p) });
    }
}

/// # Safety
/// `s` must be live and locked, `p` live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_grow(s: *mut tess_serving, p: *mut tess_serving_spare) {
    // SAFETY: caller contract.
    if let (Some(s), Some(p)) = unsafe { (s.as_mut(), p.as_mut()) } {
        s.inner.grow(&mut p.inner);
    }
}

/// Request `xid` of node `from` came in: 0 and what [`tess_serving_end`]
/// takes in `*slot`, or the status to refuse it with.
///
/// # Safety
/// `s` must be live and locked; `slot` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_begin(
    s: *mut tess_serving,
    from: u32,
    xid: u64,
    op: u32,
    slot: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(s), Some(slot)) = (unsafe { (s.as_mut(), slot.as_mut()) }) else {
        return TESS_EINVAL;
    };
    let Some(op) = serve_op(op) else {
        return TESS_EINVAL;
    };
    match s.inner.begin(from, xid, op) {
        Ok(i) => {
            *slot = i;
            0
        }
        Err(e) => status(e),
    }
}

/// # Safety
/// `s` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_end(s: *mut tess_serving, slot: u32) {
    // SAFETY: caller contract.
    if let Some(s) = unsafe { s.as_mut() } {
        s.inner.end(slot);
    }
}

/// Node `from` settles its write `xid`: it starts no more. Settled once
/// [`tess_serving_runs`] is 0. 0 if there is no room.
///
/// # Safety
/// `s` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_refuse(
    s: *mut tess_serving,
    from: u32,
    xid: u64,
    now_ms: u64,
) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { s.as_mut() }.is_some_and(|s| s.inner.refuse(from, xid, now_ms)))
}

/// # Safety
/// `s` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_runs(s: *const tess_serving, from: u32, xid: u64) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { s.as_ref() }.is_some_and(|s| s.inner.runs(from, xid)))
}

/// The last request that came in, for [`tess_serving_drained`].
///
/// # Safety
/// `s` must be live and locked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_generation(s: *const tess_serving) -> u64 {
    // SAFETY: caller contract.
    unsafe { s.as_ref() }.map_or(0, |s| s.inner.generation())
}

/// Whether no request of the `n` nodes `removed` (of any node if `n` is 0)
/// up to `generation` is under way.
///
/// # Safety
/// `s` must be live and locked; `removed` readable for `n` nodes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_drained(
    s: *const tess_serving,
    removed: *const u32,
    n: u32,
    generation: u64,
) -> u8 {
    let nodes = if n == 0 || removed.is_null() {
        &[][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(removed, n as usize) }
    };
    // SAFETY: caller contract.
    u8::from(unsafe { s.as_ref() }.is_some_and(|s| s.inner.drained(nodes, generation)))
}

/// This node installed view `epoch` (called in the order of the views);
/// `removes`: some members left, and [`tess_serving_drain_ended`] follows once
/// their requests have ended. Returns the last fenced view (§14.4).
///
/// # Safety
/// `s` must be live and locked, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_view(s: *mut tess_serving, epoch: u64, removes: u8) -> u64 {
    // SAFETY: caller contract.
    let Some(s) = (unsafe { s.as_mut() }) else {
        return 0;
    };
    s.fences.installed(epoch, removes != 0);
    s.fences.fenced()
}

/// The requests of the members that one view removed have ended. Returns the
/// last fenced view.
///
/// # Safety
/// `s` must be live and locked, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_serving_drain_ended(s: *mut tess_serving) -> u64 {
    // SAFETY: caller contract.
    let Some(s) = (unsafe { s.as_mut() }) else {
        return 0;
    };
    s.fences.drained();
    s.fences.fenced()
}

/// A round of asking the servers of a file system's disks whether the view is
/// fenced, zero at first (`tess_core::serve::FenceRound`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct tess_fence_round {
    pub server: u32,
    pub settled: u8,
    pub no_disk: u8,
    pub again: u8,
    pub lease: u8,
}

impl tess_fence_round {
    fn get(&self) -> FenceRound {
        FenceRound {
            server: self.server,
            settled: self.settled != 0,
            no_disk: self.no_disk != 0,
            again: self.again != 0,
            lease: self.lease != 0,
        }
    }

    fn set(&mut self, r: FenceRound) {
        *self = Self {
            server: r.server,
            settled: u8::from(r.settled),
            no_disk: u8::from(r.no_disk),
            again: u8::from(r.again),
            lease: u8::from(r.lease),
        };
    }
}

/// Replay the journal.
pub const TESS_FENCE_REPLAY: u32 = 0;
/// Replay it once the failed node's lease is over for certain.
pub const TESS_FENCE_AFTER_LEASE: u32 = 1;
/// Another round.
pub const TESS_FENCE_AGAIN: u32 = 2;

/// Whether to ask `server` about its next disk.
///
/// # Safety
/// `r` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fence_ask(
    r: *mut tess_fence_round,
    server: u32,
    reachable: u8,
) -> u8 {
    // SAFETY: caller contract.
    let Some(r) = (unsafe { r.as_mut() }) else {
        return 0;
    };
    let mut x = r.get();
    let ask = x.ask(server, reachable != 0);
    r.set(x);
    u8::from(ask)
}

/// The server asked last answered `err` (0 or a negated errno, also of the
/// call itself).
///
/// # Safety
/// `r` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fence_answer(r: *mut tess_fence_round, err: i32) {
    // SAFETY: caller contract.
    let Some(r) = (unsafe { r.as_mut() }) else {
        return;
    };
    let mut x = r.get();
    x.answer(match err {
        0 => FenceAnswer::Fenced,
        e if e == crate::errno(TessErr::NotServed) => FenceAnswer::NoDisk,
        _ => FenceAnswer::NotYet,
    });
    r.set(x);
}

/// What follows (`TESS_FENCE_*`) when all were asked.
///
/// # Safety
/// `r` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_fence_next(r: *const tess_fence_round) -> u32 {
    // SAFETY: caller contract.
    match unsafe { r.as_ref() }.map(|r| r.get().next()) {
        Some(FenceNext::Replay) => TESS_FENCE_REPLAY,
        Some(FenceNext::AfterLease) => TESS_FENCE_AFTER_LEASE,
        Some(FenceNext::AskAgain) | None => TESS_FENCE_AGAIN,
    }
}

/// Whether a request runs (0), or the status to refuse it with
/// (`tess_core::serve::admit`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_serve_admit(
    op: u32,
    member: u8,
    epoch: u64,
    req_epoch: u64,
    fenced: u64,
) -> i32 {
    match serve_op(op) {
        Some(op) => status(admit(op, member != 0, epoch, req_epoch, fenced)),
        None => TESS_EINVAL,
    }
}

/// What to do next about a write of unknown outcome (`TESS_SETTLE_*`).
/// `asked`: its server was asked, and answered `err` (0 or a negated errno,
/// also of the call itself).
#[unsafe(no_mangle)]
pub extern "C" fn tess_settle_step(
    expelled: u8,
    server_left: u8,
    asked: u8,
    err: i32,
    late: u8,
) -> u32 {
    let answer = (asked != 0).then_some(if err == 0 { TessErr::Ok } else { TessErr::Io });
    match settle_step(expelled != 0, server_left != 0, answer, late != 0) {
        SettleStep::Settled => TESS_SETTLE_DONE,
        SettleStep::Ask => TESS_SETTLE_ASK,
        SettleStep::Later => TESS_SETTLE_LATER,
    }
}
