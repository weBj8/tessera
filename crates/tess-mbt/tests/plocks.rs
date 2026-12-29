//! `specs/quint/plocks.qnt` on `Services`, `TokShard` and `HeldLocks`: nodes 1
//! and 2 lock a range of one file whose lock home moves between them; node 3
//! is the file system manager. Requests go the module's fast path in every
//! other trace, and always from a node to itself.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::plock::{Heard, HeldLocks, Next, Tries};
use tess_core::svc::{FsRole, Out, handle_tok_shard_fast};
use tess_core::tok::{TokClient, shard_of_key};
use tess_mbt::{Coverage, FS, Net, view};
use tess_proto::catalog::{self, Body, EXT_FS_ID, Op};
use tess_proto::frame::Kind;
use tess_proto::msg::{Plock, PlockReq, plock};
use tess_proto::types::{NodeId, TessErr, TokenKey};

const FSM: i64 = 3;
const MEMBERS: [(NodeId, u32); 3] = [(1, 0), (2, 0), (3, 0)];

fn lock(on: bool) -> Plock {
    Plock {
        ino: 68,
        owner: 5,
        pid: 1,
        start: 0,
        end: 9,
        kind: if on { plock::WRITE } else { plock::UNLOCK },
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Shard {
    pending: BTreeSet<i64>,
    holders: BTreeSet<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Req {
    phase: String,
    on: bool,
    view: i64,
    to: i64,
    lost: bool,
}

/// A request on its way: its id, and what it was in.
#[derive(Debug, Clone, Copy)]
struct Sent {
    xid: u64,
    on: bool,
    view: i64,
    to: i64,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Shared {
    view: BTreeMap<i64, i64>,
    shards: BTreeMap<i64, Shard>,
    kept: BTreeSet<i64>,
    unsure: BTreeSet<i64>,
    reqs: BTreeMap<i64, Req>,
}

#[derive(Default)]
struct Plocks {
    net: Net,
    homes: Vec<i64>,
    locks: BTreeMap<i64, HeldLocks>,
    reqs: BTreeMap<i64, Req>,
    /// Per-node retry state kept across retries of one request.
    tries: BTreeMap<i64, Tries>,
    /// The request of `reqs` that is on its way.
    sent: BTreeMap<i64, Sent>,
    /// Those nobody waits for, the oldest first.
    late: BTreeMap<i64, Vec<Sent>>,
    ids: u64,
    /// Of the last try of each node.
    cookies: BTreeMap<i64, u64>,
    /// Questions members have not answered: `(home, member)` to the call.
    asked: BTreeMap<(i64, i64), u64>,
    traces: u64,
    cov: Coverage,
}

fn idle() -> Req {
    Req {
        phase: "idle".into(),
        on: false,
        view: 0,
        to: 0,
        lost: false,
    }
}

impl State<Plocks> for Shared {
    fn from_driver(d: &Plocks) -> Result<Self> {
        Ok(Self {
            view: (1..=3).map(|n| (n, d.net.epoch(n))).collect(),
            shards: (1..=2)
                .map(|n| {
                    let s = &d.net.nodes[n as usize - 1];
                    let ts = s.status().ts;
                    let pending = ts.iter().flat_map(|t| t.pending.clone());
                    let shard = Shard {
                        pending: pending.map(i64::from).collect(),
                        holders: (1..=3)
                            .filter(|m| !s.plocks_of_node(&FS, *m as NodeId).is_empty())
                            .collect(),
                    };
                    (n, shard)
                })
                .collect(),
            kept: d
                .locks
                .iter()
                .filter(|(_, l)| !l.all().is_empty())
                .map(|(n, _)| *n)
                .collect(),
            unsure: d
                .locks
                .iter()
                .filter(|(_, l)| l.next_unsure(None).is_some())
                .map(|(n, _)| *n)
                .collect(),
            reqs: d.reqs.clone(),
        })
    }
}

impl Driver for Plocks {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        switch!(step {
            init => self.init(),
            newHome(h: i64) => self.homes.push(h),
            install(n: i64, e: i64) => self.install(n, e),
            installFsm => self.install(FSM, self.net.epoch(FSM) + 1),
            report(n: i64, m: i64) => self.report(n, m),
            ask(n: i64, on: bool) => self.ask(n, on),
            serve(n: i64) => self.serve(n),
            hear(n: i64) => self.hear(n),
            noAnswer(n: i64) => self.no_answer(n),
            again(n: i64) => self.again(n),
            serveLate(n: i64, i: i64, lost: bool) => self.serve_late(n, i as usize, lost),
        })
    }
}

impl Plocks {
    fn init(&mut self) {
        if self.net.fast_served > 0 {
            self.cov.saw("fast");
        }
        let mut net = Net::new(3);
        net.fast = self.traces % 2 == 1;
        net.hold = Some(Op::Plock);
        *self = Self {
            net,
            homes: vec![1],
            locks: (1..=2).map(|n| (n, HeldLocks::new())).collect(),
            reqs: (1..=2).map(|n| (n, idle())).collect(),
            tries: (1..=2).map(|n| (n, Tries::default())).collect(),
            sent: BTreeMap::new(),
            late: BTreeMap::new(),
            ids: 0,
            cookies: BTreeMap::new(),
            asked: BTreeMap::new(),
            traces: self.traces + 1,
            cov: std::mem::take(&mut self.cov),
        };
        let role = self.role(1);
        self.net.boot(&MEMBERS, &role);
        self.pump();
        // The first home's table and the manager's: nobody holds anything.
        for _ in 0..3 {
            for (n, m) in self.asked.keys().copied().collect::<Vec<_>>() {
                self.answer(n, m);
            }
        }
        assert!(self.asked.is_empty());
    }

    fn role(&self, e: i64) -> FsRole {
        FsRole {
            fs_id: FS,
            token_server: FSM as NodeId,
            managers: vec![self.homes[e as usize - 1] as NodeId],
            slot_nodes: vec![1, 2, 3],
            epoch: e as u64,
        }
    }

    fn install(&mut self, n: i64, e: i64) {
        let role = self.role(e);
        let v = view(e, n as NodeId, &MEMBERS);
        self.net.prepare(n, &role);
        self.pump();
        self.net.install(v, &role);
        self.pump();
    }

    fn pump(&mut self) {
        for (i, o) in self.net.pump() {
            match o {
                Out::Report {
                    from, xid, cursor, ..
                } => {
                    assert_eq!(cursor, 0);
                    self.asked.insert((i64::from(from), i), xid);
                }
                Out::NsdDone { cookie, status, .. } => {
                    assert_eq!(cookie, self.cookies[&i]);
                    self.done(i, status);
                }
                o => panic!("{o:?}"),
            }
        }
    }

    fn report(&mut self, n: i64, m: i64) {
        // Asked again, if it was refused.
        self.net.tick(n);
        self.pump();
        self.answer(n, m);
    }

    /// `tess_fs_tok_report` of member `m`.
    fn answer(&mut self, n: i64, m: i64) {
        let xid = self.asked.remove(&(n, m)).expect("a question");
        let s = self.net.node(m);
        let (mask, min_seq) = s.take_report_mask(n as NodeId, xid);
        let locks = self
            .locks
            .get_mut(&m)
            .map_or(Vec::new(), |l| l.report(mask, min_seq));
        let (page, next) = TokClient::new().report_page_for(n as NodeId, mask, min_seq, 0);
        // A mount with its journal open, so that nobody needs recovery.
        s.tok_report_reply(n as NodeId, xid, page, next, locks, false, false);
        self.pump();
    }

    fn done(&mut self, n: i64, status: TessErr) {
        let r = self.reqs.get_mut(&n).unwrap();
        assert_eq!(r.phase, "sent");
        r.phase = match status {
            TessErr::Ok => "ok",
            TessErr::Busy => "busy",
            TessErr::Recovering | TessErr::StaleEpoch => "refused",
            e => panic!("{e:?}"),
        }
        .into();
        self.cov.saw(&self.reqs[&n].phase);
    }

    fn ask(&mut self, n: i64, on: bool) {
        let l = &self.locks[&n];
        if on == !l.all().is_empty() {
            // Nothing the user asks for: what the home is told.
            assert_eq!(l.to_settle(68, 5), Some(lock(on)));
            self.cov.saw("settle");
        }
        self.tries.insert(n, Tries::default());
        self.send(n, on, false);
    }

    fn send(&mut self, n: i64, on: bool, lost: bool) {
        let at = self.net.epoch(n);
        let to = self.homes[at as usize - 1];
        let r = Req {
            phase: "sent".into(),
            on,
            view: at,
            to,
            lost,
        };
        self.reqs.insert(n, r);
        self.ids += 1;
        let xid = if to == n {
            // Served as it is made: here, later, with an id of now.
            self.ids
        } else {
            let req = PlockReq {
                op: plock::SET,
                lock: lock(on),
            };
            // One for every try, as the module's.
            let cookie = self.ids;
            self.cookies.insert(n, cookie);
            self.net.node(n).plock(cookie, 0, FS, req);
            self.pump();
            self.net.last_held(n).unwrap()
        };
        let s = Sent {
            xid,
            on,
            view: at,
            to,
        };
        self.sent.insert(n, s);
    }

    /// `s` arrives; the answer, if its home is the node itself.
    fn arrive(&mut self, n: i64, s: Sent) -> Option<TessErr> {
        if s.to != n {
            self.net.deliver_id(n, s.xid, false);
            return None;
        }
        let body = Body::Plock(PlockReq {
            op: plock::SET,
            lock: lock(s.on),
        });
        let mut b = body.encode().unwrap();
        catalog::push_ext(&mut b, EXT_FS_ID, &FS).unwrap();
        let sid = shard_of_key(&TokenKey::Flock { ino: 68 });
        let node = &mut self.net.nodes[n as usize - 1];
        let mut shard = node.take_tok_shard(sid).unwrap();
        let op = Op::Plock.code().1;
        let (st, reply) =
            handle_tok_shard_fast(&mut shard, op, n as NodeId, s.xid, s.view as u64, &b);
        node.put_tok_shard(sid, shard);
        if st != TessErr::Ok {
            return Some(st);
        }
        match Body::decode_for(Op::Plock, Kind::Reply, st, &reply)
            .unwrap()
            .0
        {
            Body::PlockReply(r) if r.conflict.is_empty() => Some(TessErr::Ok),
            Body::PlockReply(_) => Some(TessErr::Busy),
            b => panic!("{b:?}"),
        }
    }

    fn serve(&mut self, n: i64) {
        let s = self.sent.remove(&n).unwrap();
        if let Some(st) = self.arrive(n, s) {
            self.done(n, st);
        }
        self.pump();
        assert_ne!(self.reqs[&n].phase, "sent", "no answer");
    }

    fn serve_late(&mut self, n: i64, i: usize, lost: bool) {
        let s = self.late.get_mut(&n).unwrap().remove(i);
        if !lost {
            let before = self.net.nodes[s.to as usize - 1].plocks_of_node(&FS, n as NodeId);
            self.arrive(n, s);
            self.pump();
            let after = self.net.nodes[s.to as usize - 1].plocks_of_node(&FS, n as NodeId);
            if before != after {
                self.cov.saw("late one counts");
            }
        } else if s.to != n {
            self.net.deliver_id(n, s.xid, true);
        }
    }

    /// The try of `n` ended, and what its caller makes of it. Its answer, if it
    /// comes, is for nobody. `give_up`: this try exhausts patience (`silent_ms > limit_ms`).
    fn ended(&mut self, n: i64, h: Heard, give_up: bool) -> (Req, Tries) {
        if let Some(cookie) = self.cookies.remove(&n) {
            self.net.node(n).cancel(cookie);
        }
        if let Some(s) = self.sent.remove(&n) {
            self.late.entry(n).or_default().push(s);
        }
        let r = self.reqs.insert(n, idle()).unwrap();
        let t = self.tries.entry(n).or_default();
        assert_eq!(t.lost, r.lost);
        let limit = t.silent_ms.saturating_add(2);
        let took = if give_up { 3 } else { 1 };
        let next = t.failed(h, false, took, limit);
        let want = if h == Heard::Busy {
            Next::Conflict
        } else if give_up {
            Next::GiveUp
        } else {
            Next::Again
        };
        assert_eq!(next, want);
        let out = *t;
        if give_up || h == Heard::Busy {
            *t = Tries::default();
        }
        (r, out)
    }

    fn no_answer(&mut self, n: i64) {
        let (r, t) = self.ended(n, Heard::Lost, true);
        let l = self.locks.get_mut(&n).unwrap();
        assert!(l.gave_up(&lock(r.on), t.lost));
    }

    fn again(&mut self, n: i64) {
        let h = match self.reqs[&n].phase.clone().as_str() {
            "sent" => Heard::Lost,
            "refused" => Heard::Refused,
            _ => {
                assert!(!self.counts(n));
                Heard::Granted
            }
        };
        let (r, t) = self.ended(n, h, false);
        self.send(n, r.on, t.lost);
    }

    fn counts(&mut self, n: i64) -> bool {
        let r = &self.reqs[&n];
        let l = self.locks.get_mut(&n).unwrap();
        l.answered(r.view as u64, &lock(r.on))
    }

    fn hear(&mut self, n: i64) {
        let phase = self.reqs[&n].phase.clone();
        if phase == "ok" && self.counts(n) {
            self.reqs.insert(n, idle());
            self.tries.insert(n, Tries::default());
            return;
        }
        let h = match phase.as_str() {
            "ok" => {
                self.cov.saw("outdated");
                Heard::Granted
            }
            "busy" => Heard::Busy,
            _ => Heard::Refused,
        };
        let (r, t) = self.ended(n, h, true);
        if h == Heard::Refused && !r.on {
            self.cov.saw("unlock refused");
        }
        if h != Heard::Busy {
            let l = self.locks.get_mut(&n).unwrap();
            l.gave_up(&lock(r.on), t.lost);
        }
    }
}

#[quint_run(
    spec = "../../specs/quint/plocks.qnt",
    max_samples = 1200,
    max_steps = 60
)]
fn plocks_follow_the_spec() -> impl Driver {
    Plocks {
        cov: Coverage::new(
            1200,
            &[
                "newHome",
                "install",
                "installFsm",
                "report",
                "ask",
                "serve",
                "hear",
                "ok",
                "busy",
                "refused",
                "outdated",
                "fast",
                "noAnswer",
                "again",
                "serveLate",
                "late one counts",
                "settle",
                "unlock refused",
            ],
        ),
        ..Plocks::default()
    }
}
