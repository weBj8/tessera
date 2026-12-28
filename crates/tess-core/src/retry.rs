//! Which errors of a request to another node pass, and how long a token
//! request is made again (§9.3, §15.2).

use crate::timing::TimingPolicy;

const EAGAIN: i32 = -11;
const EBUSY: i32 = -16;
const ENOTCONN: i32 = -107;
const ECONNRESET: i32 = -104;
const ETIMEDOUT: i32 = -110;
/// The module's errno for [`tess_proto::types::TessErr::Recovering`].
const ERECOVERING: i32 = -115;

/// Whether a request that ended with `err` (a negated errno) may succeed when
/// made again: the peer is down or restarts, the view changes, the role moves
/// and its holders are recovered, or another node keeps the token for now.
pub const fn passes(err: i32) -> bool {
    matches!(
        err,
        EAGAIN | EBUSY | ENOTCONN | ECONNRESET | ETIMEDOUT | ERECOVERING
    )
}

/// The tries of one token request.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tries {
    /// Pauses between the tries so far (ms).
    pub waited_ms: u32,
    /// The last pause (ms).
    pub pause_ms: u32,
}

impl Tries {
    /// A try ended with `err`: the pause before the next one (ms, never 0),
    /// or `None` to give up with that error. Short pauses first: a writer
    /// that gives the key up is done in milliseconds. A holder that keeps the
    /// token is asked for a shorter time than a server that recovers: the
    /// token of a failed node is free only once the node is declared failed,
    /// its lease ran out and its journal is replayed.
    pub fn failed(&mut self, err: i32, t: &TimingPolicy) -> Option<u32> {
        let limit = match err {
            EBUSY => t.call_retry_ms.min(t.recovery_retry_ms),
            e if passes(e) => t.recovery_retry_ms,
            _ => return None,
        };
        if self.waited_ms >= limit {
            return None;
        }
        self.pause_ms = self.pause_ms.saturating_mul(2).min(t.retry_step_ms).max(1);
        self.waited_ms = self.waited_ms.saturating_add(self.pause_ms);
        Some(self.pause_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: [i32; 6] = [EAGAIN, EBUSY, ENOTCONN, ECONNRESET, ETIMEDOUT, ERECOVERING];

    #[test]
    fn only_errors_of_the_peer_or_the_view_pass() {
        for e in -200..=0 {
            assert_eq!(passes(e), PASS.contains(&e), "{e}");
        }
    }

    #[test]
    fn a_request_is_made_again_until_its_limit() {
        let t = TimingPolicy::DEFAULT;
        for e in -200..=0 {
            let mut tries = Tries::default();
            let mut pauses = alloc::vec::Vec::new();
            while let Some(ms) = tries.failed(e, &t) {
                assert!(ms > 0 && ms <= t.retry_step_ms);
                pauses.push(ms);
            }
            assert_eq!(pauses.is_empty(), !PASS.contains(&e), "{e}");
            if pauses.is_empty() {
                continue;
            }
            assert_eq!(pauses.get(..8), Some(&[1, 2, 4, 8, 16, 32, 64, 100][..]));
            let limit = if e == EBUSY {
                t.call_retry_ms
            } else {
                t.recovery_retry_ms
            };
            assert!(tries.waited_ms >= limit && tries.waited_ms < limit + t.retry_step_ms);
        }
    }

    /// A holder that keeps the token ends a request that waited for a server
    /// longer than that already.
    #[test]
    fn busy_after_a_long_wait_ends_it() {
        let t = TimingPolicy::DEFAULT;
        let mut tries = Tries::default();
        while tries.waited_ms < t.call_retry_ms {
            assert!(tries.failed(ERECOVERING, &t).is_some());
        }
        assert_eq!(tries.failed(EBUSY, &t), None);
        assert!(tries.failed(ERECOVERING, &t).is_some());
    }
}
