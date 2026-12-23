//! `specs/quint/tokens.qnt` on `TokServer`, `TokClient` and `Acquire`.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use quint_connect::*;
use serde::Deserialize;
use tess_core::tok::{
    Acquire, NOTHING_HELD, Pin, Revoke, Step as Next, TokClient, TokServer, relinquish_of,
};
use tess_proto::catalog::Body;
use tess_proto::msg::{TokAcquire, TokGrant, TokRelinquish, TokResult, TokRevoke, TokRevokeReply};
use tess_proto::types::{Epochs, Mode, NodeId, Range64, TessErr, TokenKey};

const FS: [u8; 16] = [7; 16];
const SERVER: NodeId = 9;
const KEY: TokenKey = TokenKey::InodeRec { unit: 40 };

fn mode(m: i64) -> Mode {
    match m {
        0 => Mode::Nl,
        1 => Mode::Ro,
        _ => Mode::Xw,
    }
}

fn num(m: Mode) -> i64 {
    match m {
        Mode::Nl => 0,
        Mode::Ro => 1,
        _ => 2,
    }
}

fn seq_num(s: u64) -> i64 {
    if s == NOTHING_HELD { -1 } else { s as i64 }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Held {
    mode: i64,
    seq: i64,
    pins: i64,
    revoking: bool,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
struct Waiter {
    node: i64,
    mode: i64,
    budget: i64,
    rounds: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Entry {
    mode: i64,
    seq: i64,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Reply {
    from: i64,
    ticket: i64,
    kept: i64,
    seq: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Op {
    node: i64,
    mode: i64,
    phase: String,
    got_mode: i64,
    got_seq: i64,
    ticket: i64,
    asked: BTreeSet<i64>,
    replies: BTreeSet<Reply>,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Shared {
    holders: BTreeMap<i64, Entry>,
    waiter: Waiter,
    held: BTreeMap<i64, Held>,
    given_up: BTreeMap<i64, i64>,
    ops: BTreeMap<i64, Op>,
    inflight: BTreeMap<i64, i64>,
}

enum Msg {
    Acquire {
        op: i64,
        a: TokAcquire,
        repliers: Vec<NodeId>,
    },
    Relinquish(TokRelinquish, Vec<u64>),
}

struct RealOp {
    node: i64,
    mode: i64,
    a: Acquire,
    phase: &'static str,
    /// The server's answer on its way.
    grant: Option<TokGrant>,
    got: (i64, i64),
    ticket: i64,
    /// The revokes of the current round, by holder: reply index and message.
    revokes: BTreeMap<i64, (usize, TokRevoke)>,
    keep: BTreeMap<i64, Mode>,
    replies: BTreeMap<i64, TokRevokeReply>,
}

#[derive(Default)]
struct Tokens {
    server: TokServer,
    nodes: BTreeMap<i64, TokClient>,
    inflight: BTreeMap<i64, i64>,
    pinned: BTreeMap<(i64, i64), Mode>,
    ops: BTreeMap<i64, RealOp>,
    next_op: i64,
    to_server: BTreeMap<i64, VecDeque<Msg>>,
}

impl State<Tokens> for Shared {
    fn from_driver(d: &Tokens) -> Result<Self> {
        Ok(Self {
            holders: d
                .server
                .holder_ranges(&FS, &KEY)
                .into_iter()
                .map(|(n, _, m, s)| {
                    (
                        i64::from(n),
                        Entry {
                            mode: num(m),
                            seq: s as i64,
                        },
                    )
                })
                .collect(),
            waiter: d.server.waiting(&FS, &KEY).map_or_else(
                Waiter::default,
                |(n, m, budget, rounds)| Waiter {
                    node: i64::from(n),
                    mode: num(m),
                    budget: i64::from(budget),
                    rounds: i64::from(rounds),
                },
            ),
            given_up: d
                .nodes
                .iter()
                .map(|(n, c)| (*n, c.given_up(&KEY) as i64))
                .collect(),
            held: d
                .nodes
                .iter()
                .map(|(n, c)| {
                    (
                        *n,
                        Held {
                            mode: num(c.mode(&KEY)),
                            seq: c.seq(&KEY) as i64,
                            pins: i64::from(c.pins(&KEY)),
                            revoking: c.revoking(&KEY),
                        },
                    )
                })
                .collect(),
            ops: d
                .ops
                .iter()
                .map(|(i, o)| {
                    (
                        *i,
                        Op {
                            node: o.node,
                            mode: o.mode,
                            phase: o.phase.into(),
                            got_mode: o.got.0,
                            got_seq: o.got.1,
                            ticket: o.ticket,
                            asked: o.revokes.keys().copied().collect(),
                            replies: o
                                .replies
                                .iter()
                                .map(|(n, r)| Reply {
                                    from: *n,
                                    ticket: r.ticket as i64,
                                    kept: num(r.kept_mode),
                                    seq: seq_num(r.seq),
                                })
                                .collect(),
                        },
                    )
                })
                .collect(),
            inflight: d.inflight.clone(),
        })
    }
}

impl Driver for Tokens {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        switch!(step {
            init => self.init(),
            pin(node: i64, th: i64, mode: i64) => self.pin(node, th, mode),
            unpin(node: i64, th: i64) => self.unpin(node, th),
            ask(node: i64, mode: i64) => self.ask(node, mode),
            serve(node: i64) => self.serve(node),
            hear(op: i64) => self.hear(op),
            askAgain(op: i64) => self.ask_again(op),
            install(op: i64) => self.install(op),
            timeout(op: i64) => self.timeout(op),
            revokeBegin(op: i64, node: i64) => self.revoke_begin(op, node),
            revokeEnd(op: i64, node: i64) => self.revoke_end(op, node),
            shed(node: i64) => self.shed(node),
            pinRefused(node: i64, mode: i64) => self.pin_refused(node, mode),
            shedRefused(node: i64) => self.shed_refused(node),
            revokeWaits(node: i64) => self.revoke_waits(node),
        })
    }
}

impl Tokens {
    fn init(&mut self) {
        *self = Self {
            next_op: 1,
            ..Self::default()
        };
        for n in [1, 2] {
            self.nodes.insert(n, TokClient::new());
            self.inflight.insert(n, 0);
            self.to_server.insert(n, VecDeque::new());
        }
    }

    fn client(&mut self, n: i64) -> &mut TokClient {
        self.nodes.get_mut(&n).unwrap()
    }

    fn pin(&mut self, n: i64, th: i64, m: i64) {
        assert_eq!(self.client(n).pin(&KEY, mode(m)), Pin::Pinned);
        self.pinned.insert((n, th), mode(m));
    }

    fn unpin(&mut self, n: i64, th: i64) {
        let m = self.pinned.remove(&(n, th)).unwrap();
        self.client(n).unpin_mode(&KEY, m);
    }

    fn ask(&mut self, n: i64, m: i64) {
        assert_eq!(self.client(n).pin(&KEY, mode(m)), Pin::Acquire);
        let op = self.next_op;
        self.next_op += 1;
        let ep = Epochs { mem: 1, role: 0 };
        let mut a = Acquire::new(KEY, mode(m), SERVER, n as NodeId, ep, op as u64);
        let first = a.start();
        self.ops.insert(
            op,
            RealOp {
                node: n,
                mode: m,
                a,
                phase: "sent",
                grant: None,
                got: (0, 0),
                ticket: 0,
                revokes: BTreeMap::new(),
                keep: BTreeMap::new(),
                replies: BTreeMap::new(),
            },
        );
        *self.inflight.get_mut(&n).unwrap() += 1;
        self.send(op, first);
    }

    /// Queue the acquire `next` sends.
    fn send(&mut self, op: i64, next: Next) {
        let Next::Send(rpcs) = next else {
            panic!("{next:?}")
        };
        let n = self.ops[&op].node;
        for r in rpcs {
            let Body::TokAcquire(a) = r.body else {
                panic!("not an acquire")
            };
            self.to_server.get_mut(&n).unwrap().push_back(Msg::Acquire {
                op,
                a,
                repliers: r.repliers,
            });
        }
    }

    fn serve(&mut self, n: i64) {
        match self.to_server.get_mut(&n).unwrap().pop_front().unwrap() {
            Msg::Relinquish(r, seqs) => {
                self.server.relinquish(FS, n as NodeId, &r, Some(&seqs));
            }
            Msg::Acquire { op, a, repliers } => {
                let g = self
                    .server
                    .acquire_from(FS, n as NodeId, &a, Some(&repliers));
                let o = self.ops.get_mut(&op).unwrap();
                if o.phase == "dead" {
                    return;
                }
                match g.results.first().unwrap() {
                    TokResult::Granted { mode, seq, .. } => {
                        o.phase = "granted";
                        o.got = (num(*mode), *seq as i64);
                    }
                    TokResult::Busy {
                        holders,
                        revoke_ticket,
                        ..
                    } => {
                        o.phase = "busy";
                        o.ticket = *revoke_ticket as i64;
                        o.replies.clear();
                        // The messages themselves come from `Acquire` (`hear`).
                        o.revokes = holders
                            .iter()
                            .enumerate()
                            .map(|(i, h)| (i64::from(*h), (i, revoke_of(*revoke_ticket))))
                            .collect();
                    }
                    TokResult::Denied { .. } => o.phase = "denied",
                }
                o.grant = Some(g);
            }
        }
    }

    fn hear(&mut self, op: i64) {
        let o = self.ops.get_mut(&op).unwrap();
        let g = o.grant.take().unwrap();
        let next =
            o.a.reply(0, TessErr::Ok, Some(Body::TokAcquireReply(g)))
                .unwrap();
        match next {
            Next::Granted { mode, seq, .. } => {
                assert_eq!(o.got, (num(mode), seq as i64));
                o.phase = "install";
            }
            Next::Send(rpcs) => {
                o.phase = "revoking";
                let asked: Vec<i64> = o.revokes.keys().copied().collect();
                assert_eq!(asked.len(), rpcs.len());
                for (i, r) in rpcs.into_iter().enumerate() {
                    let Body::TokRevoke(rv) = r.body else {
                        panic!("not a revoke")
                    };
                    let slot = o.revokes.get_mut(&i64::from(r.dst)).unwrap();
                    *slot = (i, rv);
                }
            }
            Next::Failed(TessErr::Recovering) => {
                let n = o.node;
                self.ops.remove(&op);
                *self.inflight.get_mut(&n).unwrap() -= 1;
            }
            other => panic!("{other:?}"),
        }
    }

    fn ask_again(&mut self, op: i64) {
        let o = self.ops.get_mut(&op).unwrap();
        let mut next = None;
        for (n, (i, _)) in &o.revokes {
            let r = o.replies[n].clone();
            assert!(next.is_none());
            next = o.a.reply(*i, TessErr::Ok, Some(Body::TokRevokeReply(r)));
        }
        o.phase = "sent";
        self.send(op, next.unwrap());
    }

    fn install(&mut self, op: i64) {
        let o = self.ops.remove(&op).unwrap();
        self.client(o.node)
            .granted(KEY, mode(o.got.0), o.got.1 as u64);
        *self.inflight.get_mut(&o.node).unwrap() -= 1;
    }

    fn timeout(&mut self, op: i64) {
        let o = self.ops.get_mut(&op).unwrap();
        o.phase = "dead";
        *self.inflight.get_mut(&o.node).unwrap() -= 1;
    }

    fn revoke_begin(&mut self, op: i64, n: i64) {
        let (_, rv) = self.ops[&op].revokes[&n].clone();
        let c = self.nodes.get_mut(&n).unwrap();
        let Revoke::Proceed { held } = c.begin_revoke(&KEY, true) else {
            panic!("the revoke has to wait")
        };
        let want = if mode(self.ops[&op].mode) == Mode::Xw {
            Mode::Nl
        } else {
            Mode::Ro
        };
        let keep = held.min(want);
        if held == Mode::Nl {
            let r = c.end_revoke_idle(rv.ticket, KEY, Mode::Nl, self.inflight[&n] == 0);
            self.ops.get_mut(&op).unwrap().replies.insert(n, r);
        } else {
            self.ops.get_mut(&op).unwrap().keep.insert(n, keep);
        }
    }

    fn revoke_end(&mut self, op: i64, n: i64) {
        let idle = self.inflight[&n] == 0;
        let o = self.ops.get_mut(&op).unwrap();
        let keep = o.keep.remove(&n).unwrap();
        let ticket = o.revokes[&n].1.ticket;
        let r = self
            .nodes
            .get_mut(&n)
            .unwrap()
            .end_revoke_idle(ticket, KEY, keep, idle);
        o.replies.insert(n, r);
    }

    fn pin_refused(&mut self, n: i64, m: i64) {
        let c = self.client(n);
        let want = if c.revoking(&KEY) {
            Pin::Revoking
        } else {
            Pin::Acquire
        };
        assert_eq!(c.pin(&KEY, mode(m)), want);
    }

    fn shed_refused(&mut self, n: i64) {
        let idle = self.inflight[&n] == 0;
        assert_eq!(self.client(n).shed(&KEY, idle), None);
    }

    fn revoke_waits(&mut self, n: i64) {
        assert_eq!(self.client(n).begin_revoke(&KEY, true), Revoke::Wait);
    }

    fn shed(&mut self, n: i64) {
        let idle = self.inflight[&n] == 0;
        let seq = self.client(n).shed(&KEY, idle).unwrap();
        let (r, seqs) = relinquish_of(vec![(KEY, seq)]);
        self.to_server
            .get_mut(&n)
            .unwrap()
            .push_back(Msg::Relinquish(r, seqs));
    }
}

/// Stands for the revoke `Acquire` sends once it hears `Busy`.
fn revoke_of(ticket: u64) -> TokRevoke {
    TokRevoke {
        ticket,
        key: KEY,
        want_mode: Mode::Nl,
        range: Range64::FULL,
        requester: 0,
        deadline_ms: 0,
    }
}

#[quint_run(
    spec = "../../specs/quint/tokens.qnt",
    max_samples = 400,
    max_steps = 60
)]
fn tokens_follow_the_spec() -> impl Driver {
    Tokens::default()
}
