//! `tess_core::retry` for the C glue: errors of other nodes that pass, and
//! the tries of a token request (§9.3).

use tess_core::retry::{Tries, passes};
use tess_core::timing::TimingPolicy;

/// Whether what ended with `err` (a negated errno) may succeed when made
/// again: the peer, the view or the token's holder may let it by then.
#[unsafe(no_mangle)]
pub extern "C" fn tess_err_passes(err: i32) -> u8 {
    u8::from(passes(err))
}

/// The tries of one token request; starts zeroed.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct tess_tok_tries {
    pub waited_ms: u32,
    pub pause_ms: u32,
}

/// A try ended with `err`: the pause before the next one (ms), or 0 to give
/// up with `err`.
///
/// # Safety
/// `t` must be a live `tess_tok_tries`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tess_tok_again(t: *mut tess_tok_tries, err: i32) -> u32 {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { t.as_mut() }) else {
        return 0;
    };
    let mut tries = Tries {
        waited_ms: t.waited_ms,
        pause_ms: t.pause_ms,
    };
    let pause = tries.failed(err, &TimingPolicy::DEFAULT);
    t.waited_ms = tries.waited_ms;
    t.pause_ms = tries.pause_ms;
    pause.unwrap_or(0)
}
