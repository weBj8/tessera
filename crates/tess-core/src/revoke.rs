//! What a holder does with a revoke of a `Range`, `Flock` or `Open` token
//! (§9.4, §11.9). Metadata tokens: [`crate::tok::MetaRevokeSm`]; one cached
//! inode of a `Range`: [`crate::reuse::visit`].

use crate::tok::{LocalTokBucket, Revoke};
use tess_proto::types::{Mode, TokenKey};

/// The mode that stays of a token held in `held` when `want` is the most the
/// requester leaves.
pub fn kept(held: Mode, want: Mode) -> Mode {
    if (held as u8) < (want as u8) {
        held
    } else {
        want
    }
}

/// The answer to a revoke of a `Flock` or `Open` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldReply {
    pub kept: Mode,
    pub seq: u64,
    /// A lock or an open file here uses the token.
    pub in_use: bool,
    /// It was given up: whoever waits for the key may go on.
    pub given_up: bool,
}

/// Answer a revoke of `key` that leaves at most `want`, at `ticket` (§9.3). A
/// lock or an open file lasts as long as it likes, so one that is in use is
/// never waited for: the answer says at once what this node keeps. A token
/// nobody uses goes whole.
pub fn answer_held(b: &mut LocalTokBucket, key: TokenKey, want: Mode, ticket: u64) -> HeldReply {
    let held = b.mode(&key);
    let in_use = b.pins(&key) > 0;
    if in_use || b.begin_revoke_at(&key, true, 0) == Revoke::Wait {
        let mut kept = held;
        if in_use && want == Mode::Ro && held != Mode::Nl && b.xpins(&key) == 0 {
            kept = Mode::Ro;
            b.lower(&key, kept);
        }
        let seq = b.seq(&key);
        b.answered(key, ticket);
        return HeldReply {
            kept,
            seq,
            in_use,
            given_up: false,
        };
    }
    HeldReply {
        kept: Mode::Nl,
        seq: b.end_revoke_idle(ticket, key, Mode::Nl, false).seq,
        in_use,
        given_up: true,
    }
}

/// What the journal still needs before bytes of a file are given up (§8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeStep {
    /// Commit.
    Commit,
    /// Checkpoint.
    Checkpoint,
    /// Nothing more: give them up.
    End,
}

/// A revoke of bytes of a file, once its users are done with them. The file's
/// cached inodes are written back and dropped first, which also waits until
/// the write cache's pieces of them are home; then the journal must not name
/// those pieces any more, or a replay would write them over what the next
/// holder wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeRevoke {
    pub held: Mode,
    pub keep: Mode,
    /// The first error (0: none). The bytes go all the same: the requester
    /// must not wait for a file that cannot be written.
    pub err: i32,
    pub last: Option<RangeStep>,
}

impl RangeRevoke {
    pub fn new(held: Mode, want: Mode) -> Self {
        Self {
            held,
            keep: kept(held, want),
            err: 0,
            last: None,
        }
    }

    /// The node reads the bytes no more: what it cached of the file by the
    /// token's generation is stale.
    pub fn gone(&self) -> bool {
        self.keep == Mode::Nl && self.held != Mode::Nl
    }

    /// One cached inode, or the last step, ended with `err`.
    pub fn done(&mut self, err: i32) {
        if self.err == 0 {
            self.err = err;
        }
    }

    /// The next step. `in_log`: the journal names pieces that are home;
    /// `err`: how the last step ended.
    pub fn next(&mut self, in_log: bool, err: i32) -> RangeStep {
        self.done(err);
        // An error of the files does not count here: their pieces that are
        // home are still in the journal.
        let step = match self.last {
            _ if !in_log || err != 0 => RangeStep::End,
            None => RangeStep::Commit,
            Some(RangeStep::Commit) => RangeStep::Checkpoint,
            Some(_) => RangeStep::End,
        };
        self.last = Some(step);
        step
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    const MODES: [Mode; 3] = [Mode::Nl, Mode::Ro, Mode::Xw];
    const FLOCK: TokenKey = TokenKey::Flock { ino: 7 };
    const EIO: i32 = -5;
    const ENOSPC: i32 = -28;

    #[test]
    fn a_revoke_never_raises_a_mode() {
        for held in MODES {
            for want in MODES {
                let k = kept(held, want);
                assert!(k as u8 <= held as u8 && k as u8 <= want as u8);
                assert!(k == held || k == want);
                let r = RangeRevoke::new(held, want);
                assert_eq!(r.keep, k);
                assert_eq!(r.gone(), held != Mode::Nl && want == Mode::Nl);
            }
        }
    }

    /// Every mode held, wanted and in use.
    #[test]
    fn a_lock_or_open_file_in_use_is_kept() {
        for held in MODES {
            for want in [Mode::Nl, Mode::Ro] {
                for pin in [None, Some(Mode::Ro), Some(Mode::Xw)] {
                    if pin.is_some_and(|p| p as u8 > held as u8) {
                        continue;
                    }
                    let mut b = LocalTokBucket::default();
                    if held != Mode::Nl {
                        b.granted_at(FLOCK, held, 5, 0);
                    }
                    if let Some(p) = pin {
                        assert_eq!(b.pin(&FLOCK, p), crate::tok::Pin::Pinned);
                    }
                    let r = answer_held(&mut b, FLOCK, want, 9);
                    let expect = match pin {
                        None => Mode::Nl,
                        // Held for reading: so is what the requester wants.
                        Some(Mode::Ro) if want == Mode::Ro => Mode::Ro,
                        Some(_) => held,
                    };
                    let what = (held, want, pin);
                    assert_eq!(r.kept, expect, "{what:?}");
                    assert_eq!(b.mode(&FLOCK), expect, "{what:?}");
                    assert_eq!(r.seq, if held == Mode::Nl { 0 } else { 5 }, "{what:?}");
                    assert_eq!(r.in_use, pin.is_some());
                    assert_eq!(r.given_up, pin.is_none());
                    // A grant from before the ticket comes too late, unless it
                    // is what the node still holds.
                    b.granted_at(FLOCK, Mode::Xw, 8, 0);
                    assert_eq!(b.mode(&FLOCK), expect, "{what:?}");
                }
            }
        }
    }

    #[test]
    fn a_token_being_revoked_already_is_answered_with_what_is_held() {
        let mut b = LocalTokBucket::default();
        b.granted_at(FLOCK, Mode::Xw, 5, 0);
        assert_eq!(
            b.begin_revoke_at(&FLOCK, true, 0),
            Revoke::Proceed { held: Mode::Xw }
        );
        let r = answer_held(&mut b, FLOCK, Mode::Nl, 9);
        assert_eq!((r.kept, r.seq), (Mode::Xw, 5));
        assert!(!r.in_use && !r.given_up);
    }

    /// Runs the steps; `clears`: the step after which the journal names none
    /// of the pieces.
    fn steps(r: &mut RangeRevoke, clears: Option<RangeStep>, err: i32) -> [Option<RangeStep>; 3] {
        let mut out = [None; 3];
        let (mut in_log, mut last_err) = (true, 0);
        for o in &mut out {
            let s = r.next(in_log, last_err);
            *o = Some(s);
            if s == RangeStep::End {
                return out;
            }
            in_log = clears != Some(s);
            last_err = err;
        }
        panic!("does not end: {out:?}");
    }

    #[test]
    fn pieces_leave_the_journal_before_the_bytes_go() {
        use RangeStep::{Checkpoint, Commit, End};
        let new = || RangeRevoke::new(Mode::Xw, Mode::Nl);
        assert_eq!(new().next(false, 0), End);
        assert_eq!(
            steps(&mut new(), Some(Commit), 0),
            [Some(Commit), Some(End), None]
        );
        assert_eq!(
            steps(&mut new(), Some(Checkpoint), 0),
            [Some(Commit), Some(Checkpoint), Some(End)]
        );
        // The commit failed: so would the checkpoint.
        let mut r = new();
        assert_eq!(steps(&mut r, None, EIO), [Some(Commit), Some(End), None]);
        assert_eq!(r.err, EIO);
    }

    /// Pages that could not be written (no space, a quota) or dropped say
    /// nothing about the pieces of the file that are home: a replay would
    /// still write those over the next holder's.
    #[test]
    fn a_failed_writeback_does_not_leave_pieces_in_the_journal() {
        let mut r = RangeRevoke::new(Mode::Xw, Mode::Nl);
        r.done(ENOSPC);
        assert_eq!(
            steps(&mut r, Some(RangeStep::Checkpoint), 0),
            [
                Some(RangeStep::Commit),
                Some(RangeStep::Checkpoint),
                Some(RangeStep::End)
            ]
        );
        assert_eq!(r.err, ENOSPC);
    }
}
