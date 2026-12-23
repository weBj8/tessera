#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

//! Tokens given back unasked while another request of the node is on its way
//! (§9.5): found by `specs/quint/tokens.qnt`.

use tess_core::tok::{Pin, TokClient, TokServer, relinquish_of};
use tess_proto::msg::{TokAcquire, TokReq, TokResult};
use tess_proto::types::{Epochs, Mode, Range64, TokenKey};

const FS: [u8; 16] = [7; 16];
const KEY: TokenKey = TokenKey::InodeRec { unit: 40 };

fn acquire(req_id: u64, mode: Mode) -> TokAcquire {
    TokAcquire {
        req_id,
        epochs: Epochs { mem: 1, role: 0 },
        flags: 0,
        keys: vec![TokReq {
            key: KEY,
            mode,
            required: Range64::FULL,
            desired: Range64::FULL,
        }],
        revoke_replies: vec![],
    }
}

fn granted(r: &TokResult) -> (Mode, u64) {
    match r {
        TokResult::Granted { mode, seq, .. } => (*mode, *seq),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_token_given_back_does_not_take_a_later_grant_with_it() {
    let mut srv = TokServer::new();
    let mut two = TokClient::new();
    let mut one = TokClient::new();

    // Two threads of node 2 ask for the key; both requests are sent.
    assert_eq!(two.pin(&KEY, Mode::Xw), Pin::Acquire);
    assert_eq!(two.pin(&KEY, Mode::Xw), Pin::Acquire);
    let first = srv.acquire(FS, 2, &acquire(1, Mode::Xw));
    let (m, s) = granted(&first.results[0]);
    two.granted(KEY, m, s);

    // The first grant is given back before the second request is served;
    // the relinquish is behind that request on the connection.
    let given = two.shed(&KEY, false).unwrap();
    let second = srv.acquire(FS, 2, &acquire(2, Mode::Xw));
    let (r, seqs) = relinquish_of(vec![(KEY, given)]);
    srv.relinquish(FS, 2, &r, Some(&seqs));

    let other = srv.acquire(FS, 1, &acquire(3, Mode::Xw));
    let (m, s) = granted(&second.results[0]);
    two.granted(KEY, m, s);
    if let TokResult::Granted { mode, seq, .. } = &other.results[0] {
        one.granted(KEY, *mode, *seq);
    }
    assert!(
        !(two.usable(&KEY, Mode::Xw) && one.usable(&KEY, Mode::Xw)),
        "two nodes hold the key exclusively"
    );
}
