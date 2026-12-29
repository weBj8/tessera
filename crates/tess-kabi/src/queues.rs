//! `tess_core::queues` for the C glue (§11.10): which queue a work goes to and
//! what the waits of the workers do. No lock is needed.

use tess_core::queues::{
    Piece, Queue, Room, Work, commit_waits, drained, ends_here, map_apart, op_work, piece, queue,
    reap_unpin, room, workers,
};

/// Map a group of blocks for writeback.
pub const TESS_WORK_MAP: u32 = 1;
/// Write mapped blocks, or part of one.
pub const TESS_WORK_BLOCK: u32 = 2;
/// Write a piece of the write cache home.
pub const TESS_WORK_PIECE: u32 = 3;
/// Mark groups written.
pub const TESS_WORK_MARK: u32 = 4;
/// Commit: get the group ready, then `TESS_WORK_LOG`.
pub const TESS_WORK_COMMIT: u32 = 5;
/// An operation of another node.
pub const TESS_WORK_OP: u32 = 6;
/// Free a file for another node.
pub const TESS_WORK_REAP: u32 = 7;
/// Give up bytes of a file.
pub const TESS_WORK_REVOKE_RANGE: u32 = 8;
/// Give up a metadata token but the barrier.
pub const TESS_WORK_REVOKE_META: u32 = 9;
/// Flush a disk for another node, tell its size, or how a write ended.
pub const TESS_WORK_FLUSH: u32 = 10;
/// A small NSD request.
pub const TESS_WORK_NSD_SMALL: u32 = 11;
/// A large NSD request.
pub const TESS_WORK_NSD_LARGE: u32 = 12;
/// Everything else served.
pub const TESS_WORK_SERVICE: u32 = 13;
/// Replay a failed node's journal.
pub const TESS_WORK_RECOVER: u32 = 14;
/// Give up the barrier.
pub const TESS_WORK_REVOKE_BARRIER: u32 = 15;
/// The writes and flushes of a commit, by whoever began it.
pub const TESS_WORK_LOG: u32 = 16;

pub const TESS_QUEUE_WRITEBACK: u32 = 1;
pub const TESS_QUEUE_IO: u32 = 2;
pub const TESS_QUEUE_OP: u32 = 3;
pub const TESS_QUEUE_REAP: u32 = 4;
pub const TESS_QUEUE_RANGE: u32 = 5;
pub const TESS_QUEUE_SERVICE: u32 = 6;
pub const TESS_QUEUE_FLUSH: u32 = 7;
pub const TESS_QUEUE_NSD_SMALL: u32 = 8;
pub const TESS_QUEUE_NSD_LARGE: u32 = 9;
pub const TESS_QUEUE_RECOVERY: u32 = 10;

const _: () = {
    assert!(TESS_WORK_MAP == Work::Map as u32);
    assert!(TESS_WORK_BLOCK == Work::Block as u32);
    assert!(TESS_WORK_PIECE == Work::Piece as u32);
    assert!(TESS_WORK_MARK == Work::Mark as u32);
    assert!(TESS_WORK_COMMIT == Work::Commit as u32);
    assert!(TESS_WORK_OP == Work::Op as u32);
    assert!(TESS_WORK_REAP == Work::Reap as u32);
    assert!(TESS_WORK_REVOKE_RANGE == Work::RevokeRange as u32);
    assert!(TESS_WORK_REVOKE_META == Work::RevokeMeta as u32);
    assert!(TESS_WORK_FLUSH == Work::Flush as u32);
    assert!(TESS_WORK_NSD_SMALL == Work::NsdSmall as u32);
    assert!(TESS_WORK_NSD_LARGE == Work::NsdLarge as u32);
    assert!(TESS_WORK_SERVICE == Work::Service as u32);
    assert!(TESS_WORK_RECOVER == Work::Recover as u32);
    assert!(TESS_WORK_REVOKE_BARRIER == Work::RevokeBarrier as u32);
    assert!(TESS_WORK_LOG == Work::Log as u32);
    assert!(TESS_QUEUE_WRITEBACK == Queue::Writeback as u32);
    assert!(TESS_QUEUE_IO == Queue::Io as u32);
    assert!(TESS_QUEUE_OP == Queue::Op as u32);
    assert!(TESS_QUEUE_REAP == Queue::Reap as u32);
    assert!(TESS_QUEUE_RANGE == Queue::Range as u32);
    assert!(TESS_QUEUE_SERVICE == Queue::Service as u32);
    assert!(TESS_QUEUE_FLUSH == Queue::Flush as u32);
    assert!(TESS_QUEUE_NSD_SMALL == Queue::NsdSmall as u32);
    assert!(TESS_QUEUE_NSD_LARGE == Queue::NsdLarge as u32);
    assert!(TESS_QUEUE_RECOVERY == Queue::Recovery as u32);
};

/// The queue (`TESS_QUEUE_*`) of a work (`TESS_WORK_*`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_queue_of(work: u32) -> u32 {
    Work::from_u32(work).map_or(TESS_QUEUE_SERVICE, |w| queue(w) as u32)
}

/// Workers of a queue; 0: the kernel's default.
#[unsafe(no_mangle)]
pub extern "C" fn tess_queue_workers(q: u32) -> u32 {
    match q {
        TESS_QUEUE_WRITEBACK => workers(Queue::Writeback),
        TESS_QUEUE_IO => workers(Queue::Io),
        TESS_QUEUE_OP => workers(Queue::Op),
        TESS_QUEUE_REAP => workers(Queue::Reap),
        TESS_QUEUE_RANGE => workers(Queue::Range),
        TESS_QUEUE_FLUSH => workers(Queue::Flush),
        TESS_QUEUE_NSD_SMALL => workers(Queue::NsdSmall),
        TESS_QUEUE_NSD_LARGE => workers(Queue::NsdLarge),
        TESS_QUEUE_RECOVERY => workers(Queue::Recovery),
        _ => workers(Queue::Service),
    }
}

/// The work of an operation another node sent (`TESS_DIROP_*`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_work_of_op(op: u32) -> u32 {
    u8::try_from(op).map_or(Work::Op, op_work) as u32
}

/// The work of a disk request of `size` bytes (`TESS_SERVE_*`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_work_of_serve(op: u32, size: u64) -> u32 {
    let w = match op {
        crate::TESS_SERVE_READ | crate::TESS_SERVE_WRITE => Work::nsd(size),
        crate::TESS_SERVE_DISCARD => Work::NsdLarge,
        _ => Work::Flush,
    };
    w as u32
}

/// The work of a revoke of a key (`TESS_KEY_*`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_work_of_revoke(key_type: u32) -> u32 {
    let w = match key_type {
        crate::TESS_KEY_RANGE => Work::RevokeRange,
        crate::TESS_KEY_META => Work::RevokeBarrier,
        crate::TESS_KEY_FLOCK | crate::TESS_KEY_OPEN => Work::Service,
        _ => Work::RevokeMeta,
    };
    w as u32
}

/// Whether a group is mapped by a worker: `ships` if the file's metanode may.
#[unsafe(no_mangle)]
pub extern "C" fn tess_wb_map_apart(ships: u8) -> u8 {
    u8::from(map_apart(ships != 0))
}

/// Whether who wrote the last blocks of a group ends it (`ends_here`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_wb_ends_here(failed: u8, shipped: u8, unwritten: u8) -> u8 {
    u8::from(ends_here(failed != 0, shipped != 0, unwritten != 0))
}

/// Leave the worker, look again after the next commit.
pub const TESS_PIECE_LEAVE: u32 = 0;
/// Write it home.
pub const TESS_PIECE_HOME: u32 = 1;
/// The mount failed.
pub const TESS_PIECE_LOST: u32 = 2;

/// What a piece's work does: `durable` as of `tess_fs_piece_durable`.
#[unsafe(no_mangle)]
pub extern "C" fn tess_piece_step(durable: i32) -> u32 {
    match piece(if durable < 0 { None } else { Some(durable > 0) }) {
        Piece::Leave => TESS_PIECE_LEAVE,
        Piece::Home => TESS_PIECE_HOME,
        Piece::Lost => TESS_PIECE_LOST,
    }
}

/// Commit.
pub const TESS_ROOM_COMMIT: u32 = 0;
/// Wait until no commit runs.
pub const TESS_ROOM_WAIT: u32 = 1;
/// Wait until no commit runs and nobody is about to start one.
pub const TESS_ROOM_WAIT_STARTER: u32 = 2;

/// What an operation does that needs a commit (`tess_core::queues::room`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_room_step(committing: u8, starter: u8, mine: u8) -> u32 {
    match room(committing != 0, starter != 0, mine != 0) {
        Room::Commit => TESS_ROOM_COMMIT,
        Room::Wait => TESS_ROOM_WAIT,
        Room::WaitStarter => TESS_ROOM_WAIT_STARTER,
    }
}

/// Whether a commit waits for the one that runs.
#[unsafe(no_mangle)]
pub extern "C" fn tess_commit_waits(committing: u8, mine: u8) -> u8 {
    u8::from(commit_waits(committing != 0, mine != 0))
}

/// Whether an operation that needs pieces home looks again.
#[unsafe(no_mangle)]
pub extern "C" fn tess_drained(seen: u32, now: u32, pending: u32) -> u8 {
    u8::from(drained(seen, now, pending))
}

/// Whether a writer holding `Range` must unpin it before waiting for the
/// orphan reaper (`tess_core::queues::reap_unpin`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_reap_unpin(pending: u8, reaped: u8) -> u8 {
    u8::from(reap_unpin(pending != 0, reaped != 0))
}
