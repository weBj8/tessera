//! `tess_core::revoke` for the C glue: revokes of `Range`, `Flock` and `Open`
//! tokens (§9.4, §11.9).

use tess_core::revoke::{RangeRevoke, RangeStep, answer_held};

use crate::fs::{tb, tess_tok_bucket};
use crate::{key, mode, mode_c, mode_from_u32};

/// Commit.
pub const TESS_RANGE_COMMIT: u32 = 1;
/// Checkpoint.
pub const TESS_RANGE_CHECKPOINT: u32 = 2;
/// Give the bytes up.
pub const TESS_RANGE_END: u32 = 3;

/// The answer to a revoke of a `Flock` or `Open` token.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_held_reply {
    pub seq: u64,
    /// The mode kept (`TESS_MODE_*`).
    pub kept: u32,
    /// A lock or an open file here uses the token.
    pub in_use: u8,
    /// It was given up: wake who waits for the key.
    pub given_up: u8,
}

/// Answer a revoke of a `Flock` or `Open` token that leaves at most `want`.
///
/// # Safety
/// `b` must be live and locked exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tb_answer_held(
    b: *mut tess_tok_bucket,
    key_type: u32,
    ino: u64,
    want: u32,
    ticket: u64,
) -> tess_held_reply {
    // SAFETY: caller contract.
    let (Some(b), Some(k), Some(m)) = (unsafe { tb(b) }, key(key_type, ino), mode(want)) else {
        return tess_held_reply {
            seq: 0,
            kept: crate::TESS_MODE_NL,
            in_use: 0,
            given_up: 0,
        };
    };
    let r = answer_held(b, k, m, ticket);
    tess_held_reply {
        seq: r.seq,
        kept: mode_c(r.kept),
        in_use: u8::from(r.in_use),
        given_up: u8::from(r.given_up),
    }
}

/// A revoke of bytes of a file (`tess_core::revoke::RangeRevoke`).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_range_revoke {
    /// The mode given up, and the one that stays (`TESS_MODE_*`).
    pub held: u32,
    pub keep: u32,
    /// The first error.
    pub err: i32,
    /// The last step, 0 before the first.
    pub last: u32,
    /// The node reads the bytes no more.
    pub gone: u8,
}

fn from_c(r: &tess_range_revoke) -> RangeRevoke {
    RangeRevoke {
        held: mode_from_u32(r.held),
        keep: mode_from_u32(r.keep),
        err: r.err,
        last: match r.last {
            TESS_RANGE_COMMIT => Some(RangeStep::Commit),
            TESS_RANGE_CHECKPOINT => Some(RangeStep::Checkpoint),
            TESS_RANGE_END => Some(RangeStep::End),
            _ => None,
        },
    }
}

fn step_c(s: RangeStep) -> u32 {
    match s {
        RangeStep::Commit => TESS_RANGE_COMMIT,
        RangeStep::Checkpoint => TESS_RANGE_CHECKPOINT,
        RangeStep::End => TESS_RANGE_END,
    }
}

/// The bytes are held in `held` and no one uses them; the requester leaves at
/// most `want`.
#[unsafe(no_mangle)]
pub extern "C" fn tess_range_revoke_begin(held: u32, want: u32) -> tess_range_revoke {
    let r = RangeRevoke::new(mode_from_u32(held), mode_from_u32(want));
    tess_range_revoke {
        held: mode_c(r.held),
        keep: mode_c(r.keep),
        err: r.err,
        last: 0,
        gone: u8::from(r.gone()),
    }
}

/// One cached inode of the file was written back and dropped, or failed with
/// `err`.
///
/// # Safety
/// `r` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_range_revoke_done(r: *mut tess_range_revoke, err: i32) {
    // SAFETY: caller contract.
    if let Some(r) = unsafe { r.as_mut() } {
        let mut c = from_c(r);
        c.done(err);
        r.err = c.err;
    }
}

/// The next step once every cached inode is done (`TESS_RANGE_*`): `in_log`,
/// the journal names pieces that are home ([`crate::fs::tess_fs_data_in_log`]);
/// `err`, how the last step ended (0 before the first).
///
/// # Safety
/// `r` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_range_revoke_next(
    r: *mut tess_range_revoke,
    in_log: u8,
    err: i32,
) -> u32 {
    // SAFETY: caller contract.
    let Some(r) = (unsafe { r.as_mut() }) else {
        return TESS_RANGE_END;
    };
    let mut c = from_c(r);
    let step = step_c(c.next(in_log != 0, err));
    r.err = c.err;
    r.last = step;
    step
}
