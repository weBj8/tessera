//! Requests a shard answers under its own lock (`handle_tok_shard_fast`, §9.7):
//! what the node refuses on the way through `Services` has to be refused here
//! too, since the module sends almost every request this way.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU64, Ordering};

use tess_core::svc::{classify_tok_fast, handle_tok_shard_fast};
use tess_core::tok::{TokServer, TokShard, shard_of_key};
use tess_proto::catalog::{self, Body, EXT_FS_ID, Op};
use tess_proto::frame::Kind;
use tess_proto::msg::{Plock, PlockReq, TokAcquire, TokRelinquish, TokReq, TokResult, plock};
use tess_proto::types::{Epochs, Mode, Range64, TessErr, TokenKey};

const FS: [u8; 16] = [7; 16];
const INO: u64 = 68;
const KEY: TokenKey = TokenKey::InodeObj { ino: INO };

fn send(sh: &mut TokShard, from: u32, epoch: u64, body: &Body) -> (TessErr, Option<Body>) {
    static XID: AtomicU64 = AtomicU64::new(1);
    send_as(sh, from, XID.fetch_add(1, Ordering::Relaxed), epoch, body)
}

fn send_as(
    sh: &mut TokShard,
    from: u32,
    xid: u64,
    epoch: u64,
    body: &Body,
) -> (TessErr, Option<Body>) {
    let op = body.op_kind().unwrap().0;
    let mut b = body.encode().unwrap();
    catalog::push_ext(&mut b, EXT_FS_ID, &FS).unwrap();
    assert_eq!(classify_tok_fast(op.code().1, &b), Some(usize::from(sh.id)));
    let (st, reply) = handle_tok_shard_fast(sh, op.code().1, from, xid, epoch, &b);
    let reply = (st == TessErr::Ok).then(|| decode(op, &reply));
    (st, reply)
}

fn decode(op: Op, b: &[u8]) -> Body {
    Body::decode_for(op, Kind::Reply, TessErr::Ok, b).unwrap().0
}

fn acquire(mem: u64) -> Body {
    Body::TokAcquire(TokAcquire {
        req_id: 1,
        epochs: Epochs { mem, role: 0 },
        flags: 0,
        keys: vec![TokReq {
            key: KEY,
            mode: Mode::Xw,
            required: Range64::FULL,
            desired: Range64::FULL,
        }],
        revoke_replies: vec![],
    })
}

fn lock(op: u8) -> Body {
    lock_of(op, 1, plock::WRITE)
}

fn lock_of(op: u8, owner: u64, kind: u8) -> Body {
    Body::Plock(PlockReq {
        op,
        lock: Plock {
            ino: INO,
            owner,
            pid: 1,
            start: 0,
            end: 9,
            kind,
        },
    })
}

/// A request its node gave up on, and cleared the lock of, arrives after that.
#[test]
fn a_lock_request_overtaken_by_a_later_one_is_refused() {
    let mut sh = rebuilt();
    let set = lock(plock::SET);
    let clear = lock_of(plock::SET, 1, plock::UNLOCK);
    let boot = 9 << 32;
    assert_eq!(send_as(&mut sh, 2, boot + 8, 5, &clear).0, TessErr::Ok);
    for late in [7, 8] {
        let st = send_as(&mut sh, 2, boot + late, 5, &set).0;
        assert_eq!(st, TessErr::Recovering);
    }
    // Not one of another owner or node, nor a question.
    let other = lock_of(plock::SET, 2, plock::UNLOCK);
    assert_eq!(send_as(&mut sh, 2, boot + 5, 5, &other).0, TessErr::Ok);
    assert_eq!(send_as(&mut sh, 1, boot + 6, 5, &clear).0, TessErr::Ok);
    let test = lock(plock::TEST);
    assert_eq!(send_as(&mut sh, 2, boot + 4, 5, &test).0, TessErr::Ok);
    assert!(sh.plock_table_ref(&FS).is_none_or(|t| t.is_empty()));
    assert_eq!(send_as(&mut sh, 2, boot + 9, 5, &set).0, TessErr::Ok);
    // Started again, a node may number its requests from anywhere.
    assert_eq!(send_as(&mut sh, 2, 1, 5, &clear).0, TessErr::Ok);
}

/// Whatever ids a node counts from after it came back, even just below those
/// of its last life. Its recovery alone does not show that it did: that of a
/// mount that withdrew leaves the node counting on.
#[test]
fn a_restarted_node_numbers_its_lock_requests_anew() {
    let sid = shard_of_key(&KEY);
    let mut ts = TokServer::new();
    ts.put_shard(sid, Box::new(rebuilt()));
    let ask = |ts: &mut TokServer, xid: u64, kind: u8| {
        let mut sh = ts.take_shard(sid).unwrap();
        let st = send_as(&mut sh, 2, xid, 5, &lock_of(plock::SET, 1, kind)).0;
        ts.put_shard(sid, sh);
        st
    };
    let restarts: [fn(&mut TokServer); 2] = [|ts| ts.saw_restart(2), |ts| ts.view_knows(2)];
    for restart in restarts {
        for kind in [plock::WRITE, plock::UNLOCK] {
            assert_eq!(ask(&mut ts, 100, kind), TessErr::Ok);
            ts.freeze_recovery(FS, 2);
            ts.recovered(FS, 2);
            assert_eq!(ask(&mut ts, 50, kind), TessErr::Recovering);
            restart(&mut ts);
            ts.recovered(FS, 2);
            assert_eq!(ask(&mut ts, 50, kind), TessErr::Ok);
            restart(&mut ts);
            ts.recovered(FS, 2);
        }
    }
}

/// The home forgets old requests, and refuses what may be older than those.
#[test]
fn a_late_lock_request_is_refused_however_many_came_since() {
    let mut sh = rebuilt();
    for i in 1..=500 {
        let b = lock_of(plock::SET, i, plock::UNLOCK);
        assert_eq!(send_as(&mut sh, 2, i + 100, 5, &b).0, TessErr::Ok);
    }
    for i in 1..=500 {
        let b = lock_of(plock::SET, i, plock::WRITE);
        let st = send_as(&mut sh, 2, i + 99, 5, &b).0;
        assert_eq!(st, TessErr::Recovering, "{i}");
    }
}

/// The shard of `KEY`, gained in view 5 of nodes 1 and 2.
fn gained() -> TokShard {
    let mut sh = TokShard::new(shard_of_key(&KEY) as u8);
    assert!(sh.update_served(FS, true, 5, &[1, 2]));
    sh
}

fn rebuilt() -> TokShard {
    let mut sh = gained();
    for n in 1..=2 {
        assert!(sh.report_part(FS, n, &[]));
        sh.report_done(FS, n);
    }
    sh
}

#[test]
fn a_shard_being_rebuilt_gives_no_posix_lock() {
    let mut sh = gained();
    // Node 1 may hold a lock on it that it has not reported yet.
    for op in [plock::SET, plock::TEST] {
        assert_eq!(send(&mut sh, 2, 5, &lock(op)).0, TessErr::Recovering);
    }
    let mut sh = rebuilt();
    assert_eq!(send(&mut sh, 2, 5, &lock(plock::SET)).0, TessErr::Ok);
    let (st, Some(Body::PlockReply(r))) = send(&mut sh, 1, 5, &lock(plock::SET)) else {
        panic!()
    };
    assert_eq!((st, r.conflict.len()), (TessErr::Ok, 1));
}

#[test]
fn a_node_under_recovery_gets_no_posix_lock() {
    let mut sh = rebuilt();
    sh.freeze_recovery(FS, 2);
    assert_eq!(
        send(&mut sh, 2, 5, &lock(plock::SET)).0,
        TessErr::Recovering
    );
    assert_eq!(send(&mut sh, 1, 5, &lock(plock::SET)).0, TessErr::Ok);
}

/// The module checks the view before it has the shard: another one may be
/// installed while the request waits for its lock, in which the sender failed.
#[test]
fn a_shard_answers_only_at_its_own_view() {
    let given = Body::TokRelinquish(TokRelinquish {
        keys: vec![(KEY, Mode::Nl, Range64::FULL)],
    });
    for at in [4, 6] {
        let mut sh = rebuilt();
        for b in [acquire(at), lock(plock::SET), given.clone()] {
            assert_eq!(send(&mut sh, 2, at, &b).0, TessErr::StaleEpoch, "{b:?}");
        }
        assert!(sh.holder_ranges(&FS, &KEY).is_empty());
    }
    let mut sh = rebuilt();
    let (_, Some(Body::TokAcquireReply(g))) = send(&mut sh, 2, 5, &acquire(5)) else {
        panic!()
    };
    assert!(matches!(g.results[0], TokResult::Granted { .. }));
}

#[test]
fn a_shard_not_served_answers_nothing() {
    let sid = shard_of_key(&KEY) as u8;
    let mut lost = rebuilt();
    lost.update_served(FS, false, 6, &[1, 2]);
    let mut forgotten = rebuilt();
    forgotten.forget_fs(&FS);
    for mut sh in [TokShard::new(sid), lost, forgotten] {
        for b in [acquire(5), lock(plock::SET)] {
            assert_eq!(send(&mut sh, 2, 5, &b).0, TessErr::StaleEpoch, "{b:?}");
        }
    }
}
