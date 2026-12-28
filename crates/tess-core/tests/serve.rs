//! The NSD server's decisions about writes of unknown outcome and about
//! fencing (`tess_core::serve`, §13.5, §14.4).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use tess_core::serve::{
    FenceAnswer, FenceNext, FenceRound, Fences, REFUSED_KEEP_MS, Serving, SettleStep, Spare, admit,
    settle_step,
};
use tess_core::svc::ServeOp;
use tess_proto::types::TessErr;

fn roomy() -> Serving {
    let mut s = Serving::new();
    s.grow(&mut Spare::new(0).unwrap());
    s
}

#[test]
fn a_settled_write_never_starts() {
    let mut s = roomy();
    assert!(s.refuse(3, 7, 0));
    assert_eq!(s.begin(3, 7, ServeOp::Write), Err(TessErr::StaleEpoch));
    assert_eq!(s.begin(3, 7, ServeOp::Discard), Err(TessErr::StaleEpoch));
    // Other writes, other senders, and reads do.
    assert!(s.begin(3, 8, ServeOp::Write).is_ok());
    assert!(s.begin(2, 7, ServeOp::Write).is_ok());
    assert!(s.begin(3, 7, ServeOp::Read).is_ok());
}

#[test]
fn a_running_write_is_settled_when_it_ends() {
    for op in [ServeOp::Write, ServeOp::Discard] {
        let mut s = roomy();
        let w = s.begin(3, 7, op).unwrap();
        assert!(s.refuse(3, 7, 0));
        assert!(s.runs(3, 7));
        s.end(w);
        assert!(!s.runs(3, 7));
        // Ending twice frees one place only.
        s.end(w);
        let a = s.begin(3, 9, op).unwrap();
        assert_ne!(a, s.begin(3, 10, op).unwrap());
    }
}

#[test]
fn a_refusal_is_forgotten_only_after_its_time() {
    let mut s = roomy();
    assert!(s.refuse(3, 7, 1000));
    for x in 100..1000 {
        assert!(s.refuse(3, x, 1000 + REFUSED_KEEP_MS) || !s.has_room());
    }
    assert!(s.begin(3, 7, ServeOp::Write).is_err());
}

#[test]
fn a_view_is_fenced_once_the_removed_nodes_requests_ended() {
    let mut s = roomy();
    let old = s.begin(3, 1, ServeOp::Read).unwrap();
    let other = s.begin(2, 1, ServeOp::Write).unwrap();
    let upto = s.generation();
    assert!(!s.drained(&[3], upto));
    // One that came in later was checked against the new view.
    s.begin(3, 2, ServeOp::Write).unwrap();
    s.end(old);
    assert!(s.drained(&[3], upto));
    assert!(!s.drained(&[], upto));
    s.end(other);
    assert!(s.drained(&[], upto));
    assert!(!s.drained(&[3], s.generation()));
}

/// A later view that removes nobody, or whose drain ends first, does not
/// fence the earlier one.
#[test]
fn a_view_is_not_fenced_before_an_earlier_drain_has_ended() {
    let mut f = Fences::new();
    f.installed(4, false);
    assert_eq!(f.fenced(), 4);
    f.installed(5, true);
    f.installed(6, false);
    assert_eq!(f.fenced(), 4);
    f.installed(7, true);
    f.drained();
    assert_eq!(f.fenced(), 4, "one of the drains of views 5 and 7 is left");
    f.drained();
    assert_eq!(f.fenced(), 7);
    f.installed(8, false);
    assert_eq!(f.fenced(), 8);
}

/// (server, reachable, what it says of each of its disks)
type Server = (u32, bool, &'static [FenceAnswer]);

/// The questions asked, and what follows.
fn round(servers: &[Server]) -> (usize, FenceNext) {
    let mut r = FenceRound::default();
    let mut asked = 0;
    for (server, reachable, disks) in servers {
        for d in *disks {
            if r.ask(*server, *reachable) {
                asked += 1;
                r.answer(*d);
            }
        }
    }
    (asked, r.next())
}

#[test]
fn a_journal_is_replayed_once_every_server_is_fenced() {
    use FenceAnswer::{Fenced, NoDisk, NotYet};
    use FenceNext::{AfterLease, AskAgain, Replay};
    assert_eq!(
        round(&[(1, true, &[Fenced, Fenced]), (2, true, &[Fenced])]),
        (2, Replay)
    );
    assert_eq!(
        round(&[(1, true, &[NotYet]), (2, true, &[Fenced])]),
        (2, AskAgain)
    );
    assert_eq!(
        round(&[(1, true, &[Fenced]), (2, false, &[Fenced])]),
        (1, AfterLease)
    );
    assert_eq!(
        round(&[(1, false, &[Fenced]), (2, true, &[NotYet])]),
        (1, AskAgain)
    );
    // A disk that is not open: another one of the server tells.
    assert_eq!(round(&[(1, true, &[NoDisk, Fenced, NotYet])]), (2, Replay));
    assert_eq!(round(&[(1, true, &[NoDisk, NotYet])]), (2, AskAgain));
    // None is open: nobody asks for ever.
    assert_eq!(round(&[(1, true, &[NoDisk, NoDisk])]), (2, AfterLease));
    assert_eq!(
        round(&[(1, true, &[NoDisk]), (2, true, &[Fenced])]),
        (2, AfterLease)
    );
}

#[test]
fn who_is_served() {
    use ServeOp::{Info, Write};
    assert_eq!(admit(Write, false, 5, 5, 5), TessErr::Fenced);
    assert_eq!(admit(Write, true, 5, 4, 5), TessErr::StaleEpoch);
    assert_eq!(admit(Write, true, 5, 5, 4), TessErr::Ok);
    assert_eq!(admit(Write, true, 5, 0, 5), TessErr::Ok);
    // "Is the view fenced?"
    assert_eq!(admit(Info, true, 5, 5, 4), TessErr::StaleEpoch);
    assert_eq!(admit(Info, true, 5, 5, 5), TessErr::Ok);
}

/// Only the server's "yes" settles a write: one that fences this node, has
/// no memory or no such disk may still run it.
#[test]
fn a_refused_question_settles_nothing() {
    for e in [
        TessErr::Fenced,
        TessErr::NoMem,
        TessErr::Io,
        TessErr::NotServed,
        TessErr::Shutdown,
        TessErr::StaleEpoch,
        TessErr::Proto,
    ] {
        assert_eq!(settle_step(false, false, Some(e), false), SettleStep::Ask);
        assert_eq!(settle_step(false, false, Some(e), true), SettleStep::Later);
        assert_eq!(settle_step(true, false, Some(e), true), SettleStep::Settled);
        assert_eq!(settle_step(false, true, Some(e), true), SettleStep::Settled);
    }
    // At least one question, however late it is.
    assert_eq!(settle_step(false, false, None, true), SettleStep::Ask);
    assert_eq!(
        settle_step(false, false, Some(TessErr::Ok), true),
        SettleStep::Settled
    );
}

/// Random calls against sets that do the same, and room kept as the module
/// keeps it.
#[test]
fn agrees_with_plain_sets() {
    for seed in 1..200u64 {
        let mut r = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut next = |n: u64| {
            r ^= r << 13;
            r ^= r >> 7;
            r ^= r << 17;
            r % n
        };
        let mut s = Serving::new();
        let mut active: BTreeMap<u32, (u32, u64, bool, u64)> = BTreeMap::new();
        let mut refused: BTreeSet<(u32, u64)> = BTreeSet::new();
        for _ in 0..600 {
            if !s.has_room() {
                let mut spare = Spare::new(s.capacity()).unwrap();
                s.grow(&mut spare);
            }
            assert!(s.has_room());
            let (from, xid) = (1 + next(3) as u32, next(60));
            match next(5) {
                0 | 1 => {
                    let op = [ServeOp::Write, ServeOp::Read, ServeOp::Discard][next(3) as usize];
                    let w = op != ServeOp::Read;
                    match s.begin(from, xid, op) {
                        Ok(slot) => {
                            assert!(!(w && refused.contains(&(from, xid))));
                            let old = active.insert(slot, (from, xid, w, s.generation()));
                            assert!(old.is_none());
                        }
                        Err(e) => {
                            assert_eq!(e, TessErr::StaleEpoch);
                            assert!(w && refused.contains(&(from, xid)));
                        }
                    }
                }
                2 | 3 => {
                    let k = active.keys().nth(next(8) as usize).copied();
                    if let Some(k) = k {
                        active.remove(&k);
                        s.end(k);
                    }
                }
                _ => {
                    assert!(s.refuse(from, xid, 5));
                    refused.insert((from, xid));
                }
            }
            let runs = active.values().any(|a| a.2 && (a.0, a.1) == (from, xid));
            assert_eq!(s.runs(from, xid), runs);
            let upto = next(s.generation() + 1);
            let left = active.values().any(|a| a.0 == from && a.3 <= upto);
            assert_eq!(s.drained(&[from], upto), !left);
        }
    }
}
