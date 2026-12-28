//! `tess_core::scrub` for the C glue (§12.8).

use tess_core::scrub::{CopyRead, Repair, repair};

/// [`tess_scrub_repair`]: there is nothing to repair.
pub const TESS_SCRUB_NOTHING: i32 = -1;
/// No copy passes its checksum.
pub const TESS_SCRUB_NONE_VALID: i32 = -2;
/// Data without a checksum differs and the operator chose no disk.
pub const TESS_SCRUB_UNDECIDED: i32 = -3;
/// Every readable copy is on a disk the operator distrusts.
pub const TESS_SCRUB_ALL_EXCLUDED: i32 = -4;

/// What the scrub read of one copy (`tess_core::scrub::CopyRead`).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_scrub_copy {
    pub version: u64,
    pub readable: u8,
    pub sum_ok: u8,
    pub same: u8,
    pub excluded: u8,
}

/// The copy to repair the others of `c[..n]` (3 at most) from, or
/// `TESS_SCRUB_*`.
///
/// # Safety
/// `c` readable for `n` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_scrub_repair(
    meta: u8,
    summed: u8,
    chosen: u8,
    c: *const tess_scrub_copy,
    n: u32,
) -> i32 {
    let mut v = [CopyRead::default(); 3];
    let n = (n as usize).min(v.len());
    if c.is_null() {
        return TESS_SCRUB_NOTHING;
    }
    for (i, o) in v.iter_mut().enumerate().take(n) {
        // SAFETY: caller contract; i < n.
        let c = unsafe { &*c.add(i) };
        *o = CopyRead {
            readable: c.readable != 0,
            sum_ok: c.sum_ok != 0,
            same: c.same != 0,
            excluded: c.excluded != 0,
            version: c.version,
        };
    }
    match repair(
        meta != 0,
        summed != 0,
        chosen != 0,
        v.get(..n).unwrap_or(&v),
    ) {
        Repair::Nothing => TESS_SCRUB_NOTHING,
        Repair::From(i) => i as i32,
        Repair::NoneValid => TESS_SCRUB_NONE_VALID,
        Repair::Undecided => TESS_SCRUB_UNDECIDED,
        Repair::AllExcluded => TESS_SCRUB_ALL_EXCLUDED,
    }
}
