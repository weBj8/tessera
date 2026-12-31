//! `tess_core::writeback` for the C glue (§11.4). No lock is needed.

use tess_core::writeback::{Batch, LIMITS, Next, ioend_delay_ms, next};

/// Blocks not written yet at which a pass waits, its own and the mount's.
pub const TESS_WB_OUT: i32 = 512;
/// Blocks written but not marked written yet at which a pass waits.
pub const TESS_WB_MARKS: i32 = 4096;
const _: () = assert!(TESS_WB_OUT as u32 == LIMITS.out);
const _: () = assert!(TESS_WB_MARKS as u32 == LIMITS.marks);
const _: () = assert!(crate::fs::TESS_MAP_RANGE_MAX as u32 == LIMITS.group);

/// A whole block, the one after the open group's last.
pub const TESS_WB_FOLLOWS: u32 = 0;
/// A whole block, another one.
pub const TESS_WB_BLOCK: u32 = 1;
/// Part of a block.
pub const TESS_WB_PART: u32 = 2;
/// The pass is at its end.
pub const TESS_WB_END: u32 = 3;
/// A trailing tail-whole subblock immediately following the open group (§11.4).
pub const TESS_WB_TAIL: u32 = 4;

/// Hand out the open group, then ask again.
pub const TESS_WB_SUBMIT: u32 = 0;
/// Wait for `TESS_WB_OUT` of the pass, then ask again.
pub const TESS_WB_WAIT_PASS: u32 = 1;
/// Wait for `TESS_WB_OUT` of the mount, then ask again.
pub const TESS_WB_WAIT_MOUNT: u32 = 2;
/// Wait for `TESS_WB_MARKS`, then ask again.
pub const TESS_WB_WAIT_MARKS: u32 = 3;
/// Hand out the batch by itself.
pub const TESS_WB_ALONE: u32 = 4;
/// It joins the open group, or begins one.
pub const TESS_WB_JOIN: u32 = 5;
/// Nothing is left.
pub const TESS_WB_DONE: u32 = 6;

/// What a writeback pass does next.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct tess_wb_next {
    /// `TESS_WB_SUBMIT` to `TESS_WB_DONE`.
    pub act: u32,
    /// Blocks of the mount that are out from this step on.
    pub count: u32,
}

/// What a writeback pass does with `batch` (`TESS_WB_FOLLOWS` to
/// `TESS_WB_END`): `open` blocks are in its open group, `pending` of its blocks
/// in groups or out; `out` and `marks` are the mount's.
#[unsafe(no_mangle)]
pub extern "C" fn tess_wb_step(
    batch: u32,
    open: u32,
    pending: u32,
    out: u32,
    marks: u32,
) -> tess_wb_next {
    let batch = match batch {
        TESS_WB_FOLLOWS => Batch::Follows,
        TESS_WB_BLOCK => Batch::Block,
        TESS_WB_PART => Batch::Part,
        TESS_WB_TAIL => Batch::Tail,
        _ => Batch::End,
    };
    let (n, count) = next(&LIMITS, batch, open, pending, out, marks);
    let act = match n {
        Next::Submit => TESS_WB_SUBMIT,
        Next::WaitPass => TESS_WB_WAIT_PASS,
        Next::WaitMount => TESS_WB_WAIT_MOUNT,
        Next::WaitMarks => TESS_WB_WAIT_MARKS,
        Next::Alone => TESS_WB_ALONE,
        Next::Join => TESS_WB_JOIN,
        Next::Done => TESS_WB_DONE,
    };
    tess_wb_next { act, count }
}

/// Coalescing delay in milliseconds before running `ioend_work` to flush
/// `UNWRITTEN` writes and clear `UNWRITTEN` flags (§11.4). Returns `0` when
/// `sync_waiters != 0` or `pending_blocks` reaches the immediate flush
/// threshold.
#[unsafe(no_mangle)]
pub extern "C" fn tess_wb_ioend_delay_ms(pending_blocks: u32, sync_waiters: u8) -> u32 {
    ioend_delay_ms(pending_blocks, sync_waiters != 0)
}
