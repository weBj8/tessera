//! `specs/quint/plock_order.qnt` on `Services`, `TokShard` and `HeldLocks`:
//! node 2 is the home of the locks two owners of node 3 and one of its own
//! have, node 1 the file system manager. Lock requests and withdraws wait until
//! the spec has them arrive. Requests go the module's fast path in every other
//! trace.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::plock::{HeldLocks, ORDER_KEEP};
use tess_core::svc::{FsRole, Out};
use tess_mbt::{Coverage, FS, Net, view};
use tess_proto::catalog::Op;
use tess_proto::msg::{Plock, PlockReq, plock};
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey};

const FSM: i64 = 1;
const HOME: i64 = 2;
const A: i64 = 3;
const LOCK_COOKIE: u64 = 1;
const TOK_COOKIE: u64 = 2;
/// Every mount holds it, so that its recovery is never needless.
const MOUNT: TokenKey = TokenKey::FsGlobal { what: 1 };
/// The file, and another one of its partition.
const INO: u64 = 68;
const FLOOD_INO: u64 = 69;

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Shared {
    home: BTreeMap<i64, i64>,
    others: i64,
    kept: BTreeMap<i64, i64>,
    unsure: BTreeSet<i64>,
}

#[derive(Default)]
struct Order {
    net: Net,
    locks: BTreeMap<i64, HeldLocks>,
    epoch: i64,
    inc: u32,
    /// Node 3 comes back in another view, or before the others knew it gone.
    by_view: bool,
    late: Vec<u64>,
    /// Owners the home handled a request of since it last forgot some.
    handled: BTreeSet<u64>,
    /// The last owner of a flood.
    owners: u64,
    told: bool,
    tok_done: Option<TessErr>,
    lock_done: Option<TessErr>,
    traces: u64,
    cov: Coverage,
}

fn lock(ino: u64, owner: u64, kind: i64) -> Plock {
    Plock {
        ino,
        owner,
        pid: 1,
        start: 0,
        end: 9,
        kind: match kind {
            0 => plock::UNLOCK,
            1 => plock::READ,
            2 => plock::WRITE,
            k => panic!("{k}"),
        },
    }
}

fn kinds(locks: &[Plock]) -> BTreeMap<i64, i64> {
    let kind = |l: &Plock| if l.kind == plock::WRITE { 2 } else { 1 };
    let mut m: BTreeMap<i64, i64> = [(1, 0), (2, 0)].into();
    m.extend(locks.iter().map(|l| (l.owner as i64, kind(l))));
    m
}

impl State<Order> for Shared {
    fn from_driver(d: &Order) -> Result<Self> {
        let home = &d.net.nodes[HOME as usize - 1];
        let l = &d.locks[&A];
        let mut unsure = BTreeSet::new();
        let mut after = None;
        while let Some((ino, owner)) = l.next_unsure(after) {
            unsure.insert(owner as i64);
            after = Some((ino, owner));
        }
        Ok(Self {
            home: kinds(&home.plocks_of_node(&FS, A as NodeId)),
            others: kinds(&home.plocks_of_node(&FS, HOME as NodeId))[&1],
            kept: kinds(&l.all()),
            unsure,
        })
    }
}

impl Driver for Order {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        switch!(step {
            init => self.init(),
            ask(owner: i64, kind: i64) => {
                self.ask(A, owner, kind);
            },
            askLate(owner: i64, kind: i64) => self.ask_late(owner, kind),
            serveLate(i: i64, lost: bool) => self.serve_late(i as usize, lost),
            flood => self.flood(),
            crash => {
                self.net.crash(A, 9);
                self.locks.insert(A, HeldLocks::new());
            },
            back(b: i64) => self.back(b),
            withdraw => {
                self.net.node(A).withdraw_begin(FS);
                self.locks.get_mut(&A).unwrap().withdraw();
                self.net.node(A).tok_withdraw(0, FS);
                self.pump();
            },
            named => {
                self.beat();
                while self.net.deliver_one(Op::TokWithdraw, A, self.epoch, false) {
                    self.pump();
                }
                assert!(self.net.node(A).withdraw_acked(&FS));
                self.handled.clear();
            },
            recovered => {
                self.beat();
                assert!(std::mem::take(&mut self.told));
                self.net.node(FSM).recovered(FS, A as NodeId);
                self.pump();
            },
            mount => self.mount(),
            otherAsks(kind: i64) => {
                if self.ask(HOME, 1, kind) == TessErr::Busy {
                    self.cov.saw("other busy");
                }
            },
        })
    }
}

impl Order {
    fn init(&mut self) {
        if self.net.fast_served > 0 {
            self.cov.saw("fast");
        }
        let mut net = Net::new(3);
        net.fast = self.traces.is_multiple_of(2);
        net.hold = Some(Op::Plock);
        net.hold_also = Some(Op::TokWithdraw);
        *self = Self {
            net,
            locks: [(HOME, HeldLocks::new()), (A, HeldLocks::new())].into(),
            epoch: 1,
            traces: self.traces + 1,
            by_view: self.traces % 4 < 2,
            cov: std::mem::take(&mut self.cov),
            ..Self::default()
        };
        // The spec's first boot id.
        self.net.crash(A, 2);
        self.net.boot(&self.members(true), &self.role());
        self.pump();
        self.beat();
        self.mount();
    }

    fn members(&self, with: bool) -> Vec<(NodeId, u32)> {
        let mut m = vec![(FSM as NodeId, 0), (HOME as NodeId, 0)];
        if with {
            m.push((A as NodeId, self.inc));
        }
        m
    }

    fn role(&self) -> FsRole {
        FsRole {
            fs_id: FS,
            token_server: FSM as NodeId,
            managers: vec![HOME as NodeId],
            slot_nodes: vec![A as NodeId],
            epoch: self.epoch as u64,
        }
    }

    fn pump(&mut self) {
        loop {
            let outs = self.net.pump();
            if outs.is_empty() {
                return;
            }
            for (i, o) in outs {
                match o {
                    // The first tables: nobody has anything.
                    Out::Report { from, xid, .. } => {
                        assert_eq!(self.epoch, 1);
                        let s = self.net.node(i);
                        s.take_report_mask(from, xid);
                        s.tok_report_reply(from, xid, vec![], None, vec![], false, false);
                    }
                    Out::Recover { node, .. } => {
                        assert_eq!((i, i64::from(node)), (FSM, A));
                        assert!(!std::mem::replace(&mut self.told, true));
                    }
                    Out::TokDone {
                        cookie: TOK_COOKIE,
                        status,
                        ..
                    } => self.tok_done = Some(status),
                    Out::NsdDone {
                        cookie: LOCK_COOKIE,
                        status,
                        ..
                    } => self.lock_done = Some(status),
                    o => panic!("{o:?}"),
                }
            }
        }
    }

    /// Connections come up, and what was refused is asked again.
    fn beat(&mut self) {
        for _ in 0..12 {
            self.net.pass(250_000_000);
            for n in 1..=3 {
                if self.net.epoch(n) > 0 {
                    self.net.tick(n);
                }
            }
            self.pump();
        }
    }

    /// The id of the request, if it is under way.
    fn send(&mut self, n: i64, lock: Plock) -> Option<u64> {
        let before = self.net.last_held(n);
        let req = PlockReq {
            op: plock::SET,
            lock,
        };
        self.net.node(n).plock(LOCK_COOKIE, 0, FS, req);
        self.pump();
        self.net.last_held(n).filter(|x| Some(*x) > before)
    }

    fn round(&mut self, n: i64, l: &Plock) -> TessErr {
        if let Some(xid) = self.send(n, l.clone()) {
            self.net.deliver_id(n, xid, false);
            self.pump();
        }
        if n == A {
            self.handled.insert(l.owner);
        }
        self.lock_done.take().expect("an answer")
    }

    fn ask(&mut self, n: i64, owner: i64, kind: i64) -> TessErr {
        let l = lock(INO, owner as u64, kind);
        let st = self.round(n, &l);
        match st {
            TessErr::Ok => {
                let at = self.epoch as u64;
                assert!(self.locks.get_mut(&n).unwrap().answered(at, &l));
            }
            TessErr::Busy => self.cov.saw("busy"),
            e => panic!("{e:?}"),
        }
        st
    }

    fn ask_late(&mut self, owner: i64, kind: i64) {
        let l = lock(INO, owner as u64, kind);
        let xid = self.send(A, l.clone()).expect("under way");
        self.late.push(xid);
        self.net.node(A).cancel(LOCK_COOKIE);
        assert!(self.locks.get_mut(&A).unwrap().gave_up(&l, true));
    }

    fn serve_late(&mut self, i: usize, lost: bool) {
        let xid = self.late.remove(i);
        let held = |d: &Self| d.net.nodes[HOME as usize - 1].plocks_of_node(&FS, A as NodeId);
        let before = held(self);
        self.net.deliver_id(A, xid, lost);
        self.pump();
        if before != held(self) {
            self.cov.saw("late one counts");
        }
    }

    /// Of as many other owners as make the home forget those before the last
    /// time, and no more.
    fn flood(&mut self) {
        for _ in self.handled.len()..=ORDER_KEEP {
            self.owners += 1;
            let l = lock(FLOOD_INO, 1000 + self.owners, 0);
            assert_eq!(self.round(A, &l), TessErr::Ok);
        }
        self.handled = [1000 + self.owners].into();
    }

    fn back(&mut self, boot: i64) {
        self.net.crash(A, boot as u8);
        self.late.clear();
        self.handled.clear();
        if self.by_view {
            for with in [false, true] {
                self.epoch += 1;
                self.inc += u32::from(with);
                for n in [FSM, HOME] {
                    self.install(n, with);
                }
            }
        }
        self.install(A, true);
        self.net.reset(A);
        self.beat();
    }

    fn install(&mut self, n: i64, with: bool) {
        let role = self.role();
        let v = view(self.epoch, n as NodeId, &self.members(with));
        self.net.prepare(n, &role);
        self.pump();
        self.net.install(v, &role);
        self.pump();
    }

    fn mount(&mut self) {
        let a = self.net.node(A);
        a.withdraw_forget(&FS);
        a.tok_acquire(TOK_COOKIE, 0, FS, MOUNT, Mode::Ro);
        self.pump();
        assert_eq!(self.tok_done.take(), Some(TessErr::Ok));
        self.locks.insert(A, HeldLocks::new());
    }
}

#[quint_run(
    spec = "../../specs/quint/plock_order.qnt",
    max_samples = 1200,
    max_steps = 60
)]
fn plock_order_follows_the_spec() -> impl Driver {
    Order {
        cov: Coverage::new(
            1200,
            &[
                "ask",
                "busy",
                "askLate",
                "serveLate",
                "late one counts",
                "flood",
                "crash",
                "back",
                "withdraw",
                "named",
                "recovered",
                "mount",
                "otherAsks",
                "other busy",
                "fast",
            ],
        ),
        ..Order::default()
    }
}
