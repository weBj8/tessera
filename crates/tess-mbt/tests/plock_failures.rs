//! `specs/quint/plock_failures.qnt` on `Services`, `TokShard`, `HeldLocks` and
//! `TokClient`: nodes 1 and 2 share the roles of file system manager and lock
//! home, node 3 mounts the file system and takes a lock, fails or withdraws,
//! and comes back. Withdraws, freezes, notices and lock requests wait until the
//! spec has them arrive. Requests go the module's fast path in every other
//! trace.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::plock::{Heard, HeldLocks, Next, Tries};
use tess_core::svc::{FsRole, Out};
use tess_core::tok::TokClient;
use tess_mbt::{Coverage, FS, Net, view};
use tess_proto::catalog::Op;
use tess_proto::msg::{Plock, PlockReq, plock};
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey};

const X: i64 = 3;
const TOK_COOKIE: u64 = 7;
const LOCK_COOKIE: u64 = 8;
/// Every mount holds it; the file system manager grants it.
const MOUNT: TokenKey = TokenKey::FsGlobal { what: 1 };
const INO: u64 = 68;

/// The lock as node `n` sets or clears it.
fn lock(n: i64, on: bool) -> Plock {
    Plock {
        ino: INO,
        owner: 5,
        pid: n as u32,
        start: 0,
        end: 9,
        kind: if on { plock::WRITE } else { plock::UNLOCK },
    }
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
struct Shard {
    serves: bool,
    pending: BTreeSet<i64>,
    blind: bool,
    frozen: bool,
    holders: BTreeSet<i64>,
}

#[derive(Debug, Deserialize)]
struct SpecRecovery {
    state: String,
}

/// The spec's state.
#[derive(Debug, Deserialize)]
struct Spec {
    view: BTreeMap<i64, i64>,
    shards: BTreeMap<(i64, String), Shard>,
    recovery: BTreeMap<i64, SpecRecovery>,
    replays: BTreeMap<i64, bool>,
    mounted: bool,
    wd: String,
    kept: bool,
    unsure: bool,
    other: bool,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "Spec")]
struct Shared {
    view: BTreeMap<i64, i64>,
    /// Of the shards served.
    shards: BTreeMap<(i64, String), Shard>,
    /// Managers with a recovery of node 3 before them or under way.
    recovering: BTreeSet<i64>,
    /// Nodes that replay its journal, and whether they may go on.
    replays: BTreeMap<i64, bool>,
    mounted: bool,
    wd: String,
    kept: bool,
    unsure: bool,
    other: bool,
}

impl From<Spec> for Shared {
    fn from(s: Spec) -> Self {
        let recovering = s.recovery.into_iter().filter(|(_, r)| r.state != "none");
        Self {
            view: s.view,
            shards: s.shards.into_iter().filter(|(_, s)| s.serves).collect(),
            recovering: recovering.map(|(n, _)| n).collect(),
            replays: s.replays,
            mounted: s.mounted,
            wd: s.wd,
            kept: s.kept,
            unsure: s.unsure,
            other: s.other,
        }
    }
}

struct View {
    fsm: i64,
    mgr: i64,
    /// The incarnation of node 3 if it is a member.
    x: Option<u32>,
}

#[derive(Default)]
struct Failures {
    net: Net,
    toks: Vec<TokClient>,
    /// Of node 1's mount, and of the last one of node 3.
    locks: BTreeMap<i64, HeldLocks>,
    views: Vec<View>,
    inc: u32,
    boot: u8,
    /// The view the spec has node 3 at, which may not run.
    x_view: i64,
    /// The latest view of a manager node 3 reported to.
    x_heard: i64,
    mounted: bool,
    /// The view the FSM of which was told of the withdraw: node 3 does not ask
    /// again before the answer had time to come.
    told_at: i64,
    /// Lock requests of node 3 nobody waits for, the oldest first.
    late: Vec<u64>,
    /// Questions members have not answered: `(manager, member)` to the calls.
    asked: BTreeMap<(i64, i64), Vec<u64>>,
    /// Notices the spec has on their way: from, and the view.
    noticed: BTreeSet<(i64, i64)>,
    /// Replays a node was told to start and has not yet, and those running.
    told: BTreeSet<i64>,
    running: BTreeSet<i64>,
    tok_done: Option<(TessErr, Mode, u64)>,
    lock_done: Option<TessErr>,
    traces: u64,
    cov: Coverage,
}

impl State<Failures> for Shared {
    fn from_driver(d: &Failures) -> Result<Self> {
        let mut shards = BTreeMap::new();
        for n in 1..=2 {
            let ts = d.net.nodes[n as usize - 1].token_server();
            for (role, key) in [("f", MOUNT), ("k", TokenKey::Flock { ino: INO })] {
                let s = ts.shard_for(&key).unwrap();
                if !s.serves_at(&FS, d.net.epoch(n) as u64) {
                    continue;
                }
                let rb = s.rebuild_of(&FS);
                let holders = if role == "f" {
                    let of = s.holder_ranges(&FS, &key);
                    of.iter().map(|h| i64::from(h.0)).collect()
                } else {
                    let has = |m: &i64| {
                        s.plock_table_ref(&FS)
                            .is_some_and(|t| t.has_node(*m as NodeId))
                    };
                    (1..=3).filter(has).collect()
                };
                let shard = Shard {
                    serves: true,
                    pending: rb
                        .iter()
                        .flat_map(|r| r.pending.iter().map(|m| i64::from(*m)))
                        .collect(),
                    blind: rb.is_some_and(|r| r.blind.contains(&(X as NodeId))),
                    frozen: s.is_recovering(&FS, X as NodeId),
                    holders,
                };
                shards.insert((n, role.to_string()), shard);
            }
        }
        let x = &d.net.nodes[X as usize - 1];
        let wanted = |n: &i64| {
            let s = &d.net.nodes[*n as usize - 1];
            (*n, s.recover_wanted(FS, X as NodeId))
        };
        Ok(Self {
            view: [(1, d.net.epoch(1)), (2, d.net.epoch(2)), (X, d.x_view)].into(),
            shards,
            recovering: (1..=2)
                .filter(|n| !d.net.nodes[*n as usize - 1].recoveries(&FS).is_empty())
                .collect(),
            replays: d.running.iter().map(wanted).collect(),
            mounted: d.mounted,
            wd: if x.withdraw_pending(&FS) {
                "asks"
            } else if x.withdraw_acked(&FS) {
                "acked"
            } else {
                "no"
            }
            .into(),
            kept: !d.locks[&X].all().is_empty(),
            unsure: d.locks[&X].next_unsure(None).is_some(),
            other: !d.locks[&1].all().is_empty(),
        })
    }
}

impl Driver for Failures {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        switch!(step {
            init => self.init(),
            newView(fsm: i64, mgr: i64, up: bool) => self.new_view(fsm, mgr, up),
            installX(e: i64) => self.install_x(e),
            install(n: i64, e: i64) => self.install(n, e),
            report(n: i64, m: i64) => self.report(n, m),
            reportAgain(n: i64) => self.report(n, X),
            withdraw => self.withdraw(),
            takeWithdraw(n: i64) => {
                self.beat();
                self.arrive(Op::TokWithdraw, X, n);
                self.told_at = self.net.epoch(X);
            },
            startReplay(n: i64) => self.start_replay(n),
            endReplay(n: i64) => {
                assert!(self.running.remove(&n));
                self.net.node(n).recovered(FS, X as NodeId);
                self.pump();
            },
            dropReplay(n: i64) => {
                assert!(self.running.remove(&n));
                self.net.node(n).recover_stopped(FS, X as NodeId);
                self.pump();
            },
            sendNotice(n: i64) => {
                let at = self.net.epoch(n);
                self.net.send_again(Op::TokRecovered, n, 3 - n, at);
                self.noticed.insert((n, at));
            },
            hearNotice(m: (i64, i64), acked: bool) => self.hear_notice(m, acked),
            mount => self.mount(),
            ask(on: bool) => self.ask(on),
            askLate(on: bool) => self.ask_late(on),
            serveLate(i: i64, lost: bool) => self.serve_late(i as usize, lost),
            otherAsks => self.other_asks(),
            withdrawnRefused => self.withdrawn_refused(),
        })
    }
}

impl Failures {
    fn init(&mut self) {
        if self.net.fast_served > 0 {
            self.cov.saw("fast");
        }
        *self = Self {
            net: Net::new(3),
            toks: (0..3).map(|_| TokClient::new()).collect(),
            locks: [(1, HeldLocks::new()), (X, HeldLocks::new())].into(),
            views: vec![View {
                fsm: 1,
                mgr: 1,
                x: Some(0),
            }],
            boot: 3,
            x_view: 1,
            traces: self.traces + 1,
            cov: std::mem::take(&mut self.cov),
            ..Self::default()
        };
        self.net.fast = self.traces.is_multiple_of(2);
        self.net.hold = Some(Op::TokFreezeWithdraw);
        self.net.hold_also = Some(Op::TokRecovered);
        self.net.hold_more = vec![Op::TokWithdraw, Op::Plock];
        let role = self.role(1);
        self.net.boot(&self.members(1), &role);
        self.pump();
        // The first tables: nobody holds anything, node 3's journal is clean.
        for m in 1..=3 {
            for xid in self.asked.remove(&(1, m)).unwrap() {
                self.answer(1, m, xid, false);
            }
        }
    }

    fn members(&self, e: i64) -> Vec<(NodeId, u32)> {
        let x = self.views[e as usize - 1].x;
        [(1, 0), (2, 0)]
            .into_iter()
            .chain(x.map(|inc| (X as NodeId, inc)))
            .collect()
    }

    fn role(&self, e: i64) -> FsRole {
        let v = &self.views[e as usize - 1];
        FsRole {
            fs_id: FS,
            token_server: v.fsm as NodeId,
            managers: vec![v.mgr as NodeId],
            slot_nodes: vec![X as NodeId],
            epoch: e as u64,
        }
    }

    /// Whether node `n` has a view with node 3 in this life.
    fn knows_x(&self, n: i64) -> bool {
        let e = self.net.epoch(n);
        e > 0 && self.views[e as usize - 1].x == Some(self.inc)
    }

    fn pump(&mut self) {
        // That a manager meets node 3 in a life its view does not have is the
        // matter of `recovery.qnt`.
        for n in 1..=2 {
            if self.net.epoch(n) > 0 && !self.knows_x(n) {
                self.net.apart.insert((n, X));
            } else {
                self.net.apart.remove(&(n, X));
            }
        }
        loop {
            let outs = self.net.pump();
            let idle = outs.is_empty();
            for (i, o) in outs {
                match o {
                    Out::Report { from, xid, .. } => self
                        .asked
                        .entry((i64::from(from), i))
                        .or_default()
                        .push(xid),
                    Out::Recover { node, .. } => {
                        assert_eq!(i64::from(node), X);
                        assert!(self.told.insert(i) && !self.running.contains(&i));
                    }
                    Out::TokDone {
                        cookie: TOK_COOKIE,
                        status,
                        mode,
                        seq,
                        ..
                    } => assert!(self.tok_done.replace((status, mode, seq)).is_none()),
                    Out::NsdDone {
                        cookie: LOCK_COOKIE,
                        status,
                        ..
                    } => assert!(self.lock_done.replace(status).is_none()),
                    o => panic!("{o:?}"),
                }
            }
            for n in 1..=3 {
                // Node 3 hears of a later view with a question it answers.
                if n != X || self.x_heard <= self.net.epoch(X) {
                    self.net.node(n).node_mut().forget_seen_epoch();
                }
            }
            // A replay called off before it began.
            let off = self
                .told
                .iter()
                .copied()
                .find(|n| !self.net.nodes[*n as usize - 1].recover_wanted(FS, X as NodeId));
            if let Some(n) = off {
                self.told.remove(&n);
                self.net.node(n).recover_stopped(FS, X as NodeId);
            } else if idle {
                return;
            }
        }
    }

    /// Connections come up, and what was refused is asked again.
    fn beat(&mut self) {
        for _ in 0..12 {
            self.net.pass(250_000_000);
            let told = self.told_at == self.net.epoch(X)
                && self.net.nodes[X as usize - 1].withdraw_pending(&FS);
            for n in 1..=3 {
                if self.net.epoch(n) > 0 && !(n == X && told) {
                    self.net.tick(n);
                }
            }
            self.pump();
        }
    }

    fn new_view(&mut self, fsm: i64, mgr: i64, up: bool) {
        let was = self.views.last().unwrap().x;
        if up && was.is_none() {
            self.inc += 1;
        }
        self.views.push(View {
            fsm,
            mgr,
            x: up.then_some(self.inc),
        });
        if was.is_some() && !up {
            self.boot = if self.boot > 5 { 2 } else { self.boot + 7 };
            self.net.crash(X, self.boot);
            self.toks[X as usize - 1] = TokClient::new();
            self.locks.insert(X, HeldLocks::new());
            self.mounted = false;
            self.x_heard = 0;
            self.asked.retain(|(n, m), _| *n != X && *m != X);
            self.pump();
        }
    }

    fn install_x(&mut self, e: i64) {
        self.x_view = e;
        // A view of a life that is over is not one it runs in.
        let last = self.views.last().unwrap().x;
        if last.is_some() && self.views[e as usize - 1].x == last {
            self.install(X, e);
        }
    }

    fn install(&mut self, n: i64, e: i64) {
        let role = self.role(e);
        let v = view(e, n as NodeId, &self.members(e));
        self.net.prepare(n, &role);
        self.pump();
        self.net.install(v, &role);
        self.pump();
    }

    fn report(&mut self, n: i64, m: i64) {
        self.beat();
        if !self.asked.contains_key(&(n, m)) {
            // Asked before, about more than now: put off until `m` is at the
            // view of `n`, or asked anew.
            self.cov.saw("askedAnew");
            self.ask_again(n, m);
        }
        let at = self.net.epoch(n);
        // A notice that comes before waits for the report.
        let rb = self.net.nodes[n as usize - 1].token_server().rebuild(&FS);
        let waits = m != n && rb.is_some_and(|r| r.pending.contains(&(m as NodeId)));
        if waits && self.net.epoch(m) == at && self.noticed.remove(&(m, at)) {
            self.net.send_again(Op::TokRecovered, m, n, at);
            while self.net.deliver_one(Op::TokRecovered, m, at, false) {
                self.cov.saw("noticeWaits");
                self.pump();
            }
        }
        let xids = self.asked.remove(&(n, m)).expect("a question");
        let unreplayed = m == X && !self.mounted && self.toks[m as usize - 1].holds_none();
        for xid in xids {
            self.answer(n, m, xid, unreplayed);
        }
    }

    /// The connections between `n` and `m` break, but what node 3 asked for
    /// arrives on them all the same.
    fn ask_again(&mut self, n: i64, m: i64) {
        assert!(m != X || self.late.iter().all(|x| !self.net.is_held(X, *x)));
        self.net.disconnect(n, m);
        self.beat();
    }

    /// `tess_fs_tok_report` of member `m`, or `tess_node_tok_report_none`.
    fn answer(&mut self, n: i64, m: i64, xid: u64, unreplayed: bool) {
        if m == X && self.net.epoch(n) > self.net.epoch(X) {
            self.x_heard = self.x_heard.max(self.net.epoch(n));
            let to = self.x_heard as u64;
            self.net.node(X).node_mut().view_coming(to);
        }
        let s = self.net.node(m);
        let failed = s.withdraw_pending(&FS) || s.withdraw_acked(&FS);
        let acked = s.withdraw_acked(&FS);
        let (mask, min_seq) = s.take_report_mask(n as NodeId, xid);
        let locks = match self.locks.get_mut(&m) {
            Some(l) if m != X || self.mounted || failed => l.report(mask, min_seq),
            _ => Vec::new(),
        };
        let (page, next) = self.toks[m as usize - 1].report_page_for(n as NodeId, mask, min_seq, 0);
        s.tok_report_reply(n as NodeId, xid, page, next, locks, unreplayed, failed);
        if m == X && acked && s.withdraw_pending(&FS) {
            self.cov.saw("again");
            self.told_at = 0;
        }
        self.pump();
    }

    fn withdraw(&mut self) {
        self.told_at = 0;
        self.net.node(X).withdraw_begin(FS);
        self.locks.get_mut(&X).unwrap().withdraw();
        self.toks[X as usize - 1] = TokClient::new();
        self.mounted = false;
        self.net.node(X).tok_withdraw(0, FS);
        self.pump();
    }

    /// Requests `op` of node `n` arrive at `to`, sent in its view or before;
    /// one of an earlier view is refused, and made again.
    fn arrive(&mut self, op: Op, n: i64, to: i64) -> bool {
        let mut any = false;
        for e in 1..=self.net.epoch(to) {
            while self.net.deliver_one(op, n, e, false) {
                any = true;
                self.pump();
            }
        }
        any
    }

    fn start_replay(&mut self, n: i64) {
        for _ in 0..3 {
            self.beat();
            // Not to a manager behind: it holds the question back.
            if self.net.epoch(3 - n) == self.net.epoch(n)
                && self.arrive(Op::TokFreezeWithdraw, n, 3 - n)
                && {
                    self.noticed.retain(|m| m.0 != n);
                    true
                }
                // Notices sent before arrive only now.
                && self.arrive(Op::TokRecovered, n, 3 - n)
            {
                self.cov.saw("void");
            }
        }
        if self.told.remove(&n) {
            self.running.insert(n);
        } else {
            self.cov.saw("needless");
        }
    }

    fn hear_notice(&mut self, (n, at): (i64, i64), acked: bool) {
        self.net.send_again(Op::TokRecovered, n, 3 - n, at);
        self.net.deaf = !acked;
        if acked {
            self.noticed.remove(&(n, at));
        }
        assert!(self.net.deliver_one(Op::TokRecovered, n, at, !acked));
        self.pump();
        self.net.deaf = false;
    }

    /// `tess_fill_super`, the mount before gone.
    fn mount(&mut self) {
        // Withdraws made again: they do not overtake each other, nor what the
        // new mount asks for on the same connection.
        self.net.lose(Op::TokWithdraw, X);
        self.net.node(X).withdraw_forget(&FS);
        self.beat();
        self.net
            .node(X)
            .tok_acquire(TOK_COOKIE, 0, FS, MOUNT, Mode::Ro);
        self.pump();
        let (status, mode, seq) = self.tok_done.take().expect("an answer");
        assert_eq!(status, TessErr::Ok);
        self.toks[X as usize - 1].granted(MOUNT, mode, seq);
        self.locks.insert(X, HeldLocks::new());
        self.mounted = true;
    }

    /// Node `n` asks for the lock, or clears it: the id of the request, if it
    /// is under way.
    fn send(&mut self, n: i64, on: bool) -> Option<u64> {
        self.beat();
        let before = self.net.last_held(n);
        let lock = lock(n, on);
        let req = PlockReq {
            op: plock::SET,
            lock,
        };
        self.net.node(n).plock(LOCK_COOKIE, 0, FS, req);
        self.pump();
        self.net.last_held(n).filter(|x| Some(*x) > before)
    }

    fn try_lock(&mut self, n: i64, on: bool) -> TessErr {
        if let Some(xid) = self.send(n, on) {
            self.net.deliver_id(n, xid, false);
            self.pump();
        }
        self.lock_done.take().expect("an answer")
    }

    /// The caller of `tess_posix_lock` ends its tries.
    fn gives_up(&mut self, h: Heard, on: bool) {
        let mut t = Tries::default();
        let next = t.failed(h, false, 1, 0);
        assert_eq!(next == Next::Conflict, h == Heard::Busy);
        if next == Next::GiveUp {
            self.locks
                .get_mut(&X)
                .unwrap()
                .gave_up(&lock(X, on), t.lost);
        }
    }

    fn ask(&mut self, on: bool) {
        if on == !self.locks[&X].all().is_empty() {
            // Nothing the user asks for: what the home is told.
            assert_eq!(self.locks[&X].to_settle(INO, 5), Some(lock(X, on)));
            self.cov.saw("settle");
        }
        let at = self.net.epoch(X) as u64;
        let h = match self.try_lock(X, on) {
            TessErr::Ok => {
                let l = self.locks.get_mut(&X).unwrap();
                if l.answered(at, &lock(X, on)) {
                    self.cov.saw("granted");
                    return;
                }
                self.cov.saw("outdated");
                Heard::Granted
            }
            TessErr::Busy => Heard::Busy,
            // That a home did nothing is not always known: `askLate`.
            _ => Heard::Refused,
        };
        self.cov.saw(&format!("{h:?}"));
        self.gives_up(h, on);
    }

    fn ask_late(&mut self, on: bool) {
        let home = self.views[self.net.epoch(X) as usize - 1].mgr;
        let sent = self.send(X, on);
        assert_eq!(sent.is_some(), self.knows_x(home));
        self.late.extend(sent);
        self.lock_done = None;
        self.net.node(X).cancel(LOCK_COOKIE);
        self.gives_up(Heard::Failed, on);
    }

    fn serve_late(&mut self, i: usize, lost: bool) {
        let xid = self.late.remove(i);
        let held = |d: &Self| -> Vec<Vec<Plock>> {
            let of = |n: &tess_core::svc::Services| n.plocks_of_node(&FS, X as NodeId);
            d.net.nodes.iter().map(of).collect()
        };
        let before = held(self);
        // Lost with its connection, if the home closed that.
        if self.net.is_held(X, xid) {
            self.net.deliver_id(X, xid, lost);
            self.pump();
        }
        if before != held(self) {
            self.cov.saw("late one counts");
        }
    }

    fn other_asks(&mut self) {
        let on = self.locks[&1].all().is_empty();
        let at = self.net.epoch(1) as u64;
        match self.try_lock(1, on) {
            TessErr::Ok => assert!(self.locks.get_mut(&1).unwrap().answered(at, &lock(1, on))),
            TessErr::Busy => self.cov.saw("other busy"),
            e => panic!("{e:?}"),
        }
    }

    fn withdrawn_refused(&mut self) {
        assert_eq!(self.send(X, true), None);
        assert_eq!(self.lock_done.take(), Some(TessErr::Denied));
        assert_eq!(self.send(X, false), None);
        assert_eq!(self.lock_done.take(), Some(TessErr::Ok));
    }
}

#[quint_run(
    spec = "../../specs/quint/plock_failures.qnt",
    max_samples = 3600,
    max_steps = 60
)]
fn plock_failures_follow_the_spec() -> impl Driver {
    Failures {
        cov: Coverage::new(
            3600,
            &[
                "newView",
                "installX",
                "install",
                "report",
                "again",
                "noticeWaits",
                "withdraw",
                "takeWithdraw",
                "startReplay",
                "endReplay",
                "dropReplay",
                "sendNotice",
                "hearNotice",
                "mount",
                "ask",
                "granted",
                "outdated",
                "Busy",
                "Refused",
                "settle",
                "askLate",
                "serveLate",
                "late one counts",
                "otherAsks",
                "other busy",
                "withdrawnRefused",
                "fast",
            ],
        ),
        ..Failures::default()
    }
}

/// Deterministic witness for `plock_failures.qnt` `LET_IN_DROPS`:
/// node 3 holds a lock and reports it to a rebuilding lock home (node 2),
/// then crashes and is recovered by the FSM (node 1) while node 2's rebuild
/// is still open (`pending` non-empty). When node 1 reports to node 2 at the
/// view where node 3 returned, `TokShard::let_in` must drop node 3's stale
/// pre-crash lock (`rb.stale`).
#[test]
fn let_in_drops_stale_plock_witness() {
    let mut d = Failures::default();
    d.init();
    d.mount();
    d.ask(true);
    assert!(!d.locks[&X].all().is_empty());

    // V2: lock home moves to node 2 while FSM stays node 1; node 3 reports its
    // lock to node 2 while node 2's rebuild still awaits nodes 1 and 2.
    d.new_view(1, 2, true);
    d.install(2, 2);
    d.report(2, X);
    let s = Shared::from_driver(&d).unwrap();
    assert!(s.shards[&(2, "k".into())].holders.contains(&X));
    assert!(!s.shards[&(2, "k".into())].pending.is_empty());

    // V3: node 3 crashes; V4: node 3 returns with a new incarnation.
    d.new_view(1, 2, false);
    d.new_view(1, 2, true);

    // Node 2 steps V2 -> V3 (freezes X and marks `rb.stale` while rebuild stays
    // open), then node 1 (FSM) moves to V3, recovers node 3, and both advance
    // to V4 where node 3 is a member again and node 2 still awaits `{1, 2}`.
    d.install(1, 2);
    d.install(2, 3);
    d.install(1, 3);
    d.start_replay(1);
    assert!(d.running.remove(&1));
    d.net.node(1).recovered(FS, X as NodeId);
    d.pump();
    d.install(1, 4);
    d.install(2, 4);
    let before = Shared::from_driver(&d).unwrap();
    let k_before = &before.shards[&(2, "k".into())];
    assert!(k_before.frozen && k_before.holders.contains(&X));
    assert!(k_before.pending.contains(&1) && k_before.pending.contains(&2));

    // FSM (node 1) reports to node 2 that node 3 is not recovering: `let_in`
    // must clear node 3's stale pre-crash lock while rebuild is still open.
    d.report(2, 1);
    let after = Shared::from_driver(&d).unwrap();
    let k_after = &after.shards[&(2, "k".into())];
    assert!(
        !k_after.holders.contains(&X),
        "stale pre-crash lock survived let_in during rebuild: {k_after:?}"
    );
    assert!(!k_after.frozen && k_after.pending == BTreeSet::from([2]));

    // Finish rebuild on node 2 and verify node 1 can acquire the lock cleanly.
    d.report(2, 2);
    d.other_asks();
    assert!(Shared::from_driver(&d).unwrap().other);
}
