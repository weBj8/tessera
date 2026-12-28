//! `tess_core::mount` for the C glue: the life of a mount (§15.5, §15.7).

use tess_core::mount::{MountState, Refusal, Want, commit_covers};

/// Bits of a mount's state (`tess_core::mount::MountState`).
pub const TESS_MOUNT_UP: u32 = 1;
pub const TESS_MOUNT_STOPPING: u32 = 2;
pub const TESS_MOUNT_EXPELLED: u32 = 4;
pub const TESS_MOUNT_WITHDRAWN: u32 = 8;
pub const TESS_MOUNT_ERRORS_SHUTDOWN: u32 = 16;

/// An operation that changes nothing wants to start.
pub const TESS_WANT_READ: u32 = 0;
/// An operation that changes something.
pub const TESS_WANT_CHANGE: u32 = 1;
/// Work the node does by itself.
pub const TESS_WANT_BACKGROUND: u32 = 2;

/// The super block turns read-only.
pub const TESS_FAIL_READ_ONLY: u32 = 1;
/// The mount withdraws.
pub const TESS_FAIL_WITHDRAW: u32 = 2;
/// The file system manager is told of that in the background.
pub const TESS_FAIL_TELL: u32 = 4;

const TESS_EROFS: i32 = -30;

fn state(bits: u32) -> MountState {
    MountState {
        mounted: bits & TESS_MOUNT_UP != 0,
        stopping: bits & TESS_MOUNT_STOPPING != 0,
        expelled: bits & TESS_MOUNT_EXPELLED != 0,
        withdrawn: bits & TESS_MOUNT_WITHDRAWN != 0,
        errors_shutdown: bits & TESS_MOUNT_ERRORS_SHUTDOWN != 0,
    }
}

/// 0 if a mount in `st` (`TESS_MOUNT_*`) lets `want` (`TESS_WANT_*`) start,
/// else the error it gets.
#[unsafe(no_mangle)]
pub extern "C" fn tess_mount_refusal(st: u32, want: u32) -> i32 {
    let want = match want {
        TESS_WANT_READ => Want::Read,
        TESS_WANT_CHANGE => Want::Change,
        _ => Want::Background,
    };
    match state(st).refuses(want) {
        None => 0,
        Some(Refusal::Io) => crate::TESS_EIO,
        Some(Refusal::ReadOnly) => TESS_EROFS,
    }
}

/// The core refuses changes after an I/O error (`reads`: it still serves
/// reads): what the mount does (`TESS_FAIL_*`).
#[unsafe(no_mangle)]
pub extern "C" fn tess_mount_failure(st: u32, reads: u8) -> u32 {
    let f = state(st).on_failure(reads != 0);
    let bit = |on: bool, b: u32| if on { b } else { 0 };
    bit(f.read_only, TESS_FAIL_READ_ONLY)
        | bit(f.withdraw, TESS_FAIL_WITHDRAW)
        | bit(f.tell, TESS_FAIL_TELL)
}

/// Whether a mount that ends leaves its journal to another node; `unclean`:
/// the journal may name what is not home; `locks`: a lock home may keep a lock
/// for it.
#[unsafe(no_mangle)]
pub extern "C" fn tess_mount_leaves_withdrawn(st: u32, unclean: u8, locks: u8) -> u8 {
    u8::from(state(st).leaves_withdrawn(unclean != 0, locks != 0))
}

/// Whether the background commit has something to do.
#[unsafe(no_mangle)]
pub extern "C" fn tess_mount_commit_now(st: u32, missed: u8, committing: u8, due: u8) -> u8 {
    u8::from(state(st).commit_now(missed != 0, committing != 0, due != 0))
}

/// Whether the commit a caller waited for saves it its own (§8.1).
#[unsafe(no_mangle)]
pub extern "C" fn tess_commit_covers(
    full: u8,
    revoke: u8,
    missed: u8,
    committed: i64,
    mine: i64,
) -> u8 {
    u8::from(commit_covers(
        full != 0,
        revoke != 0,
        missed != 0,
        committed,
        mine,
    ))
}
