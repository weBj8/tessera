//! `tess_core::reuse` for the C glue: cached inodes whose number is used
//! again, and freeing orphans (§10.4).

use tess_core::reuse::{FreeStep, Visit, free_step, visit, visit_written};
use tess_proto::types::Mode;

/// It was freed: drop its pages unwritten and mark it dead.
pub const TESS_VISIT_DISCARD: u32 = 0;
/// Write it back, then ask `tess_range_visit_written`.
pub const TESS_VISIT_WRITE: u32 = 1;
/// Drop its pages in the range.
pub const TESS_VISIT_DROP: u32 = 2;
/// Its pages stay.
pub const TESS_VISIT_KEEP: u32 = 3;

/// Not (any more) an orphan to free.
pub const TESS_FREE_LEAVE: u32 = 0;
/// Drop this node's own pages of it first, then look again.
pub const TESS_FREE_DROP_PAGES: u32 = 1;
/// Free it.
pub const TESS_FREE_NOW: u32 = 2;

fn visit_c(v: Visit) -> u32 {
    match v {
        Visit::Discard => TESS_VISIT_DISCARD,
        Visit::WriteBack => TESS_VISIT_WRITE,
        Visit::Drop => TESS_VISIT_DROP,
        Visit::Keep => TESS_VISIT_KEEP,
    }
}

/// What a `Range` revoke does with a cached inode of the number
/// (`TESS_VISIT_*`): `dead`, freed already; `held`, the mode given up;
/// `keep`, the mode that stays.
#[unsafe(no_mangle)]
pub extern "C" fn tess_range_visit(dead: u8, held: u32, keep: u32) -> u32 {
    let m = |m| crate::mode(m).unwrap_or(Mode::Nl);
    visit_c(visit(dead != 0, m(held), m(keep)))
}

/// After `TESS_VISIT_WRITE`; `stale`: writing it showed that it was freed.
#[unsafe(no_mangle)]
pub extern "C" fn tess_range_visit_written(stale: u8, keep: u32) -> u32 {
    visit_c(visit_written(
        stale != 0,
        crate::mode(keep).unwrap_or(Mode::Nl),
    ))
}

/// What to do next to free orphan `known` (a generation, 0: any)
/// (`TESS_FREE_*`): `found` and `nlink` of the inode that has the number.
#[unsafe(no_mangle)]
pub extern "C" fn tess_free_step(known: u32, found: u32, nlink: u32, dropped: u8) -> u32 {
    match free_step(known, found, nlink, dropped != 0) {
        FreeStep::Leave => TESS_FREE_LEAVE,
        FreeStep::DropPages => TESS_FREE_DROP_PAGES,
        FreeStep::Free => TESS_FREE_NOW,
    }
}
