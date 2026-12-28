//! `tess_core::copies` for the C glue: what a write does about each copy of
//! a block (§12.3).

use tess_core::copies::{CopyLimits, CopyStep, CopyTries, DiskView, miss_stands};

use crate::fs::{TESS_DISK_RECOVERING, TESS_DISK_UP};

/// Write the copy.
pub const TESS_COPY_WRITE: u32 = 0;
/// Look again after `*pause_ms`.
pub const TESS_COPY_PAUSE: u32 = 1;
/// Report its disk failing, then look again.
pub const TESS_COPY_REPORT: u32 = 2;
/// Its disk is down: skipped, as long as [`tess_miss_stands`].
pub const TESS_COPY_MISSED: u32 = 3;
/// It cannot be written, nor skipped: the write fails.
pub const TESS_COPY_FAIL: u32 = 4;

/// The tries of the write of one copy, zero before the first
/// (`tess_core::copies::CopyTries`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct tess_copy_tries {
    pub paused_ms: u32,
    pub failing_since: u64,
    pub reported_at: u64,
}

/// `TESS_DISK_*`; a disk removed is as one that is down.
fn view(disk: u32) -> DiskView {
    match disk {
        TESS_DISK_UP => DiskView::Up,
        TESS_DISK_RECOVERING => DiskView::Recovering,
        _ => DiskView::Down,
    }
}

/// What to do next (`TESS_COPY_*`) about a copy whose disk is seen in state
/// `disk` (`TESS_DISK_*`). `behind`: a peer has a newer view, looked at before
/// `disk`; `failed`: a try just failed; `stopped`: the mount does no I/O any
/// more; `now_ms`: never 0. A copy failing on a recovering disk is reported
/// after `report_ms`; the write fails after `fail_ms`.
///
/// # Safety
/// `t` and `pause_ms` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_copy_next(
    t: *mut tess_copy_tries,
    disk: u32,
    behind: u8,
    failed: u8,
    stopped: u8,
    now_ms: u64,
    report_ms: u32,
    fail_ms: u32,
    pause_ms: *mut u32,
) -> u32 {
    // SAFETY: caller contract.
    let (Some(t), Some(pause)) = (unsafe { (t.as_mut(), pause_ms.as_mut()) }) else {
        return TESS_COPY_FAIL;
    };
    let mut x = CopyTries {
        paused_ms: t.paused_ms,
        failing_since: t.failing_since,
        reported_at: t.reported_at,
    };
    let lim = CopyLimits { report_ms, fail_ms };
    let step = x.next(
        view(disk),
        behind != 0,
        failed != 0,
        stopped != 0,
        now_ms,
        lim,
    );
    *t = tess_copy_tries {
        paused_ms: x.paused_ms,
        failing_since: x.failing_since,
        reported_at: x.reported_at,
    };
    match step {
        CopyStep::Write => TESS_COPY_WRITE,
        CopyStep::Pause(ms) => {
            *pause = ms;
            TESS_COPY_PAUSE
        }
        CopyStep::Report => TESS_COPY_REPORT,
        CopyStep::Missed => TESS_COPY_MISSED,
        CopyStep::Fail => TESS_COPY_FAIL,
    }
}

/// Whether a copy on a disk in state `disk` may stay skipped now that the
/// others are done (`tess_core::copies::miss_stands`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_miss_stands(disk: u32, behind: u8) -> u8 {
    u8::from(miss_stands(view(disk), behind != 0))
}
