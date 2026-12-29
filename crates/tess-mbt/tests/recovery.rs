//! `specs/quint/recovery.qnt` on `Services`, `TokShard` and `TokClient`: nodes
//! 1 and 2 share the roles of file system manager and token manager, node 3
//! mounts the file system; all fail, are expelled and come back, and the mount
//! of node 3 withdraws. What is said of node 3 (questions, freezes, notices,
//! withdraws and their answers) waits until the spec has it arrive, and a node
//! hears of a newer view when the spec says so. The recovery of a manager's own
//! journal is done at once. Token requests go the module's fast path in every
//! other trace.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::svc::{FsRole, Out};
use tess_core::tok::{Revoke, TokClient, shard_of_key};
use tess_mbt::{Coverage, FS, Net, view_boot};
use tess_proto::catalog::{Body, Op};
use tess_proto::ctl::boot_tag;
use tess_proto::frame::{Kind, RpcHeader};
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey};
use tess_proto::wire::Wire;

const X: i64 = 3;
const COOKIE: u64 = 7;
const WAITS: usize = 70;
/// Every mount holds it; the file system manager grants it.
const MOUNT: TokenKey = TokenKey::FsGlobal { what: 1 };
const KEY: TokenKey = TokenKey::InodeObj { ino: 68 };

/// What the spec decides about: when it arrives.
fn of_x(h: &RpcHeader, body: &[u8]) -> bool {
    let is = |op: Op| (h.service, h.op) == op.code();
    let node = |op| match Body::decode_for(op, Kind::Request, TessErr::Ok, body) {
        Ok((Body::TokFreezeWithdraw(m), _)) => i64::from(m.node),
        Ok((Body::TokRecovered(m), _)) => i64::from(m.node),
        r => panic!("{r:?}"),
    };
    is(Op::TokWithdraw)
        || h.kind == Kind::Request
            && [Op::TokFreezeWithdraw, Op::TokRecovered]
                .into_iter()
                .any(|op| is(op) && node(op) == X)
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

#[derive(Debug, Deserialize)]
struct SpecReplay {
    valid: bool,
}

#[derive(Debug, Deserialize)]
struct SpecWithdraw {
    state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct View {
    fsm: i64,
    mgr: i64,
    out: BTreeSet<i64>,
    inc: BTreeMap<i64, i64>,
    boot: BTreeMap<i64, i64>,
}

impl View {
    fn life(&self, n: i64) -> Option<i64> {
        (!self.out.contains(&n)).then(|| self.inc[&n])
    }

    fn members(&self) -> Vec<(NodeId, u32, u64)> {
        (1..=3)
            .filter_map(|n| {
                let inc = self.life(n)? as u32;
                let tag = boot_tag(&[(10 * self.boot[&n] + n) as u8; 16]);
                Some((n as NodeId, inc, tag))
            })
            .collect()
    }
}

/// The spec's state.
#[derive(Debug, Deserialize)]
struct Spec {
    view: BTreeMap<i64, i64>,
    behind: BTreeSet<i64>,
    shards: BTreeMap<(i64, String), Shard>,
    recovery: BTreeMap<i64, SpecRecovery>,
    replays: BTreeMap<i64, SpecReplay>,
    mounted: bool,
    wd: SpecWithdraw,
    held: BTreeSet<i64>,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "Spec")]
struct Shared {
    view: BTreeMap<i64, i64>,
    behind: BTreeSet<i64>,
    /// Of the shards served.
    shards: BTreeMap<(i64, String), Shard>,
    /// Managers with a recovery of node 3 before them or under way.
    recovering: BTreeSet<i64>,
    /// Nodes that replay its journal, and whether they may go on.
    replays: BTreeMap<i64, bool>,
    mounted: bool,
    /// The mount of node 3 withdraws; the file system manager took it.
    withdraws: bool,
    withdrawn: bool,
    held: BTreeSet<i64>,
}

impl From<Spec> for Shared {
    fn from(s: Spec) -> Self {
        let wd = s.wd.state.as_str();
        Self {
            view: s.view,
            behind: s.behind,
            shards: s.shards.into_iter().filter(|(_, s)| s.serves).collect(),
            recovering: s
                .recovery
                .into_iter()
                .filter(|(_, r)| r.state != "none")
                .map(|(n, _)| n)
                .collect(),
            replays: s.replays.into_iter().map(|(n, r)| (n, r.valid)).collect(),
            mounted: s.mounted,
            withdraws: ["stops", "asks", "gone"].contains(&wd),
            withdrawn: ["acked", "reads"].contains(&wd),
            held: s.held,
        }
    }
}

#[derive(Default)]
struct Recovery {
    net: Net,
    toks: Vec<TokClient>,
    views: Vec<View>,
    /// The view the spec has a node at, which may not run.
    at: BTreeMap<i64, i64>,
    /// Nodes that run; `None`: started, and in no view yet.
    life: BTreeMap<i64, Option<i64>>,
    /// Expelled and not back: what they still know is of no life.
    expelled: BTreeSet<i64>,
    /// How often a node crashed.
    boot: BTreeMap<i64, i64>,
    behind: BTreeSet<i64>,
    mounted: bool,
    /// Node 3 has a withdrawn mount.
    failed: bool,
    /// The view its withdraw arrived in last.
    told_at: i64,
    /// Questions members have not answered: `(manager, member)` to the calls.
    asked: BTreeMap<(i64, i64), Vec<u64>>,
    /// Replays a node was told to start and has not yet, and those running.
    told: BTreeSet<i64>,
    running: BTreeSet<i64>,
    /// Recoveries of managers' journals: the FSM, and whose. The spec does
    /// without them.
    managers: BTreeSet<(i64, NodeId)>,
    /// Of those running on nodes that heard of a later view since: whether
    /// they might go on until then.
    valid: BTreeMap<i64, bool>,
    /// Notices the spec has on their way: from, and the view.
    noticed: BTreeSet<(i64, i64)>,
    /// What an acquire came to.
    done: Option<(TessErr, Mode, u64)>,
    traces: u64,
    cov: Coverage,
}

impl State<Recovery> for Shared {
    fn from_driver(d: &Recovery) -> Result<Self> {
        let mut shards = BTreeMap::new();
        for n in d.running_nodes().filter(|n| *n != X) {
            let ts = d.net.nodes[n as usize - 1].token_server();
            for (role, key) in [("f", MOUNT), ("k", KEY)] {
                let s = ts.shard_for(&key).unwrap();
                if !s.serves_at(&FS, d.net.epoch(n) as u64) {
                    continue;
                }
                let rb = s.rebuild_of(&FS);
                let shard = Shard {
                    serves: true,
                    pending: rb
                        .iter()
                        .flat_map(|r| r.pending.iter().map(|m| i64::from(*m)))
                        .collect(),
                    blind: rb.is_some_and(|r| r.blind.contains(&(X as NodeId))),
                    frozen: s.is_recovering(&FS, X as NodeId),
                    holders: s
                        .holder_ranges(&FS, &key)
                        .iter()
                        .map(|h| i64::from(h.0))
                        .collect(),
                };
                shards.insert((n, role.to_string()), shard);
            }
        }
        let x = &d.net.nodes[X as usize - 1];
        Ok(Self {
            view: d.at.clone(),
            behind: d
                .running_nodes()
                .filter(|n| d.net.nodes[*n as usize - 1].node().view_behind())
                .collect(),
            shards,
            recovering: d
                .running_nodes()
                .filter(|n| {
                    let r = d.net.nodes[*n as usize - 1].recoveries(&FS);
                    r.contains(&(X as NodeId))
                })
                .collect(),
            replays: d
                .running
                .iter()
                .map(|n| {
                    let s = &d.net.nodes[*n as usize - 1];
                    // One that is only behind gives up, too, but may go on.
                    let wanted = s.recover_wanted(FS, X as NodeId);
                    (*n, d.valid.get(n).copied().unwrap_or(wanted))
                })
                .collect(),
            mounted: d.mounted,
            withdraws: x.withdraw_pending(&FS),
            withdrawn: x.withdraw_acked(&FS),
            held: (1..=3)
                .filter(|n| d.toks[*n as usize - 1].mode(&KEY) == Mode::Xw)
                .collect(),
        })
    }
}

impl Driver for Recovery {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        switch!(step {
            init => self.init(),
            newView(fsm: i64, mgr: i64, who: i64, how: String) => self.new_view(fsm, mgr, who, &how),
            expel(n: i64) => self.expel(n),
            hear(n: i64) => self.hear(n),
            installX(e: i64) => self.install(X, e),
            install(n: i64, e: i64) => self.install(n, e),
            report(n: i64, m: i64) => self.report(n, m),
            reportAgain(n: i64) => self.report(n, X),
            reportRefused(n: i64) => self.report_refused(n),
            withdraw => self.withdraw(),
            writesEnd => {
                self.net.node(X).tok_withdraw(0, FS);
                self.pump();
            },
            unmount => self.unmount(),
            hearWithdraw(e: i64) => self.hear_withdraw(e),
            hearAck => self.hear_ack(),
            startReplay(n: i64) => self.start_replay(n),
            endReplay(n: i64) => self.end_replay(n),
            dropReplay(n: i64) => self.drop_replay(n),
            sendNotice(n: i64) => {
                self.beat();
                // To a node it cannot reach nothing goes: that one is not at
                // its view, and does not hear it in the spec either.
                let at = self.net.epoch(n);
                self.net.send_again(Op::TokRecovered, n, 3 - n, at);
                self.noticed.insert((n, at));
            },
            hearNotice(m: (i64, i64), acked: bool) => self.hear_notice(m, acked),
            mount => self.mount(),
            acquire(n: i64) => self.acquire(n),
            mountRefused => {
                let got = self.ask_token(X, MOUNT, Mode::Ro);
                assert_ne!(got.0, TessErr::Ok);
            },
            acquireRefused(n: i64) => {
                let got = self.ask_token(n, KEY, Mode::Xw);
                assert_ne!(got.0, TessErr::Ok);
            },
        })
    }
}

impl Recovery {
    fn init(&mut self) {
        if self.net.fast_served > 0 {
            self.cov.saw("fast");
        }
        *self = Self {
            net: Net::new(3),
            toks: (0..3).map(|_| TokClient::new()).collect(),
            views: vec![View {
                fsm: 1,
                mgr: 1,
                out: BTreeSet::new(),
                inc: (1..=3).map(|n| (n, 0)).collect(),
                boot: (1..=3).map(|n| (n, 0)).collect(),
            }],
            at: (1..=3).map(|n| (n, 1)).collect(),
            life: (1..=3).map(|n| (n, Some(0))).collect(),
            boot: (1..=3).map(|n| (n, 0)).collect(),
            traces: self.traces + 1,
            cov: std::mem::take(&mut self.cov),
            ..Self::default()
        };
        self.net.fast = self.traces.is_multiple_of(2);
        self.net.hold_if = Some(of_x);
        let role = self.role(1);
        self.net.boot_with(&self.views[0].members(), &role);
        self.pump();
        // The first tables: nobody holds anything, node 3's journal is clean.
        for m in 1..=3 {
            for xid in self.asked.remove(&(1, m)).unwrap() {
                self.answer(1, m, xid, false);
            }
        }
    }

    /// Nodes in the view the spec has them at.
    fn running_nodes(&self) -> impl Iterator<Item = i64> {
        (1..=3).filter(|n| self.life[n].is_some() && !self.expelled.contains(n))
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

    /// Nodes that have not heard of a later view keep their `seen_epoch` cleared.
    /// Boot-tag mismatches between views are enforced by `Node::peer_boot_ok`
    /// via real `Member::boot` tags rather than driver-side `net.apart`.
    fn part(&mut self) {
        self.net.apart.clear();
        self.net.unheard = (1..=3).filter(|n| !self.behind.contains(n)).collect();
    }

    /// An FSM that lost the role stops to replay the journal of a manager.
    fn stop_managers(&mut self) {
        for (n, m) in std::mem::take(&mut self.managers) {
            let s = &mut self.net.nodes[n as usize - 1];
            if s.recover_wanted(FS, m) || self.behind.contains(&n) {
                self.managers.insert((n, m));
            } else {
                self.net.node(n).recover_stopped(FS, m);
            }
        }
    }

    fn pump(&mut self) {
        self.part();
        self.stop_managers();
        loop {
            let outs = self.net.pump();
            let mut idle = outs.is_empty();
            for (i, o) in outs {
                match o {
                    Out::Report { from, xid, .. } => self
                        .asked
                        .entry((i64::from(from), i))
                        .or_default()
                        .push(xid),
                    Out::Recover { node, .. } if i64::from(node) == X => {
                        assert!(self.told.insert(i) && !self.running.contains(&i));
                    }
                    Out::Recover { node, .. } => {
                        self.managers.insert((i, node));
                    }
                    Out::Revoke {
                        from,
                        xid,
                        key,
                        want_mode,
                        ticket,
                        ..
                    } => {
                        let t = &mut self.toks[i as usize - 1];
                        assert!(matches!(t.begin_revoke(&key, true), Revoke::Proceed { .. }));
                        let r = t.end_revoke_idle(ticket, key, want_mode, true);
                        self.net
                            .node(i)
                            .tok_revoke_reply(from, xid, &r.to_vec().unwrap());
                    }
                    Out::TokDone {
                        cookie: COOKIE,
                        status,
                        mode,
                        seq,
                        ..
                    } => assert!(self.done.replace((status, mode, seq)).is_none()),
                    o => panic!("{o:?}"),
                }
            }
            // A manager's own journal is replayed at once.
            for n in 1..=2 {
                for m in self.net.nodes[n as usize - 1].recoveries(&FS) {
                    let s = self.net.node(n);
                    if i64::from(m) != X && s.recover_wanted(FS, m) {
                        s.recovered(FS, m);
                        idle = false;
                    }
                }
            }
            idle &= !self.recover_managers();
            // So is the question of a manager that has only the other one in
            // recovery, whether that still is: the spec has none of it.
            for (n, m) in [(1, 2), (2, 1)] {
                let ts = self.net.nodes[n as usize - 1].token_server();
                let others = ts.rebuild(&FS).is_none()
                    && ts.recovering_nodes(&FS).contains(&(m as NodeId))
                    && !ts.is_recovering(&FS, X as NodeId);
                if others && self.asked.contains_key(&(n, m)) {
                    idle = false;
                    for xid in self.asked.remove(&(n, m)).unwrap() {
                        self.answer_one(n, m, xid, false);
                    }
                }
            }
            // An answer from a view to come is none.
            let at = self.net.epoch(X);
            if self
                .net
                .deliver_replies(Op::TokWithdraw, |h| h.mem_epoch as i64 > at)
                > 0
            {
                self.cov.saw("ackOfNextView");
                idle = false;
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

    /// Connections come up, and what was refused is asked again. Node 3 does
    /// not send its withdraw once more after that arrived: the spec has it do
    /// so in hearWithdraw.
    fn beat(&mut self) {
        for _ in 0..12 {
            self.net.pass(250_000_000);
            let told = self.net.nodes[X as usize - 1].withdraw_pending(&FS)
                && self.told_at == self.net.epoch(X);
            for n in 1..=3 {
                if self.net.epoch(n) > 0 && !(n == X && told) {
                    self.net.tick(n);
                }
            }
            self.pump();
        }
    }

    fn new_view(&mut self, fsm: i64, mgr: i64, who: i64, how: &str) {
        let mut v = self.views.last().unwrap().clone();
        (v.fsm, v.mgr) = (fsm, mgr);
        if who != 0 {
            self.cov.saw(how);
            if ["leaves", "cut"].contains(&how) {
                v.out.insert(who);
            } else {
                v.out.remove(&who);
                *v.inc.get_mut(&who).unwrap() += 1;
            }
            if ["leaves", "restarts"].contains(&how) {
                *v.boot.get_mut(&who).unwrap() += 1;
                let boot = v.boot[&who];
                self.net.restart(who, (10 * boot + who) as u8);
                self.boot.insert(who, boot);
                self.ends(who);
                self.expelled.remove(&who);
                self.life.insert(who, None);
            }
        }
        self.views.push(v);
        self.pump();
    }

    /// What the embedder of node `n` had is over.
    fn ends(&mut self, n: i64) {
        self.toks[n as usize - 1] = TokClient::new();
        self.told.remove(&n);
        self.running.remove(&n);
        self.managers.retain(|m| m.0 != n);
        self.valid.remove(&n);
        self.noticed.retain(|m| m.0 != n);
        self.behind.remove(&n);
        if n == X {
            self.mounted = false;
            self.failed = false;
            self.told_at = 0;
        }
    }

    fn expel(&mut self, n: i64) {
        self.net.node(n).expel();
        if self.told.contains(&n) || self.running.contains(&n) {
            self.net.node(n).recover_stopped(FS, X as NodeId);
        }
        self.ends(n);
        self.expelled.insert(n);
        self.pump();
    }

    fn hear(&mut self, n: i64) {
        if self.running.contains(&n) {
            let wanted = self.net.nodes[n as usize - 1].recover_wanted(FS, X as NodeId);
            self.valid.insert(n, wanted);
        }
        self.behind.insert(n);
        self.beat();
        if !self.net.nodes[n as usize - 1].node().view_behind() {
            // No other node told: the daemon does.
            self.cov.saw("viewComing");
            let e = self.views.len() as u64;
            assert!(self.net.node(n).node_mut().view_coming(e));
        }
        if n == X && self.net.deliver_replies(Op::TokWithdraw, |_| true) > 0 {
            // Refused: see hearAck.
            self.cov.saw("ackBehind");
        }
        self.pump();
    }

    fn install(&mut self, n: i64, e: i64) {
        // Before it leaves its view, node 3 asks in it.
        let at = self.net.epoch(X);
        if n == X
            && self.told_at != at
            && self.net.nodes[X as usize - 1].withdraw_pending(&FS)
            && self.net.has_held(Op::TokWithdraw, X, at) == 0
        {
            self.net.pass(1_000_000_000);
            self.net.tick(X);
            self.pump();
        }
        let role = self.role(e);
        let v = view_boot(e, n as NodeId, &self.views[e as usize - 1].members());
        self.net.prepare(n, &role);
        self.pump();
        self.net.install(v, &role);
        self.at.insert(n, e);
        self.behind.remove(&n);
        self.valid.remove(&n);
        self.noticed.retain(|m| m.0 == n || m.1 >= e);
        self.expelled.remove(&n);
        self.life.insert(n, self.views[e as usize - 1].life(n));
        self.pump();
        if n == X
            && self
                .net
                .deliver_replies(Op::TokWithdraw, |h| (h.mem_epoch as i64) < e)
                > 0
        {
            self.cov.saw("ackOfLastView");
            self.pump();
        }
    }

    fn report(&mut self, n: i64, m: i64) {
        self.beat();
        if !self.asked.contains_key(&(n, m)) {
            self.ask_anew(n, m);
        }
        let at = self.net.epoch(n);
        // A notice that comes before waits for the report.
        let comes = m != n
            && self.waits_for(n, m)
            && self.net.epoch(m) == at
            && self.noticed.remove(&(m, at));
        if comes {
            self.net.send_again(Op::TokRecovered, m, n, at);
        }
        while comes && self.net.deliver_one(Op::TokRecovered, m, at, false) {
            self.cov.saw("noticeWaits");
            self.pump();
        }
        self.answer_all(n, m);
        if self.waits_for(n, m) {
            // That was the question of an earlier view.
            self.ask_anew(n, m);
            self.answer_all(n, m);
        }
    }

    /// Whether a table of `n` waits for the report of `m`.
    fn waits_for(&self, n: i64, m: i64) -> bool {
        let r = self.net.nodes[n as usize - 1].token_server().rebuild(&FS);
        r.is_some_and(|r| r.pending.contains(&(m as NodeId)))
    }

    /// `m` was asked before, about more than now: it puts that off until it is
    /// at the view of `n`, or is asked anew.
    fn ask_anew(&mut self, n: i64, m: i64) {
        self.cov.saw("askedAnew");
        self.net.disconnect(n, m);
        self.beat();
    }

    /// The first question is answered, and those that were asked since.
    fn answer_all(&mut self, n: i64, m: i64) {
        let xids = self.asked.remove(&(n, m)).expect("a question");
        for xid in xids {
            // Not mounted, or withdrawn: the journal is another node's.
            let unreplayed = m == X && !self.mounted && self.toks[m as usize - 1].holds_none();
            self.answer(n, m, xid, unreplayed);
        }
    }

    fn report_refused(&mut self, n: i64) {
        self.beat();
        if self.asked.contains_key(&(n, X)) {
            self.cov.saw("refused");
            self.answer_all(n, X);
        }
    }

    fn answer(&mut self, n: i64, m: i64, xid: u64, unreplayed: bool) {
        self.answer_one(n, m, xid, unreplayed);
        self.pump();
    }

    fn answer_one(&mut self, n: i64, m: i64, xid: u64, unreplayed: bool) {
        let failed = m == X && self.failed;
        let s = self.net.node(m);
        let (mask, min_seq) = s.take_report_mask(n as NodeId, xid);
        let (page, next) = self.toks[m as usize - 1].report_page_for(n as NodeId, mask, min_seq, 0);
        s.tok_report_reply(n as NodeId, xid, page, next, Vec::new(), unreplayed, failed);
    }

    fn withdraw(&mut self) {
        self.net.node(X).withdraw_begin(FS);
        self.toks[X as usize - 1] = TokClient::new();
        self.mounted = false;
        self.failed = true;
        self.told_at = 0;
        self.pump();
    }

    fn unmount(&mut self) {
        self.net.node(X).withdraw_forget(&FS);
        self.toks[X as usize - 1] = TokClient::new();
        self.failed = false;
        self.pump();
    }

    /// The request node 3 sent last in view `e` arrives. In this one it sends
    /// another, if that did already; the answer to the one before is void.
    fn hear_withdraw(&mut self, e: i64) {
        let op = Op::TokWithdraw;
        if self.net.has_held(op, X, e) == 0 && self.net.epoch(X) == e {
            self.net.pass(1_000_000_000);
            self.net.tick(X);
            self.pump();
        }
        if self.net.epoch(X) == e && self.net.deliver_replies(op, |_| true) > 0 {
            self.cov.saw("ackOfRequestBefore");
            self.pump();
        }
        if self.net.has_held(op, X, e) == 0 {
            let fsm = self.views[e as usize - 1].fsm;
            self.net.send_again(op, X, fsm, e);
        }
        while self.net.has_held(op, X, e) > 1 {
            self.net.lose_one(op, X, e);
        }
        assert!(self.net.deliver_one(op, X, e, false));
        self.told_at = self.told_at.max(e);
        self.pump();
    }

    fn hear_ack(&mut self) {
        assert!(self.net.deliver_replies(Op::TokWithdraw, |_| true) > 0);
        self.pump();
    }

    fn start_replay(&mut self, n: i64) {
        for _ in 0..3 {
            self.beat();
            let at = self.net.epoch(n);
            // Of an earlier view: refused, and asked again.
            for e in 1..=at {
                let mut asked = false;
                // Not to a manager behind: see the spec.
                while self.net.epoch(3 - n) == at
                    && self.net.deliver_one(Op::TokFreezeWithdraw, n, e, false)
                {
                    asked = true;
                    self.noticed.remove(&(n, at));
                    self.pump();
                }
                // Notices sent before arrive only now.
                while asked && self.net.deliver_one(Op::TokRecovered, n, e, false) {
                    self.cov.saw("void");
                    self.pump();
                }
            }
        }
        if self.told.remove(&n) {
            self.running.insert(n);
        } else {
            self.cov.saw("needless");
        }
    }

    fn end_replay(&mut self, n: i64) {
        assert!(self.running.remove(&n));
        self.valid.remove(&n);
        self.net.node(n).recovered(FS, X as NodeId);
        self.pump();
    }

    fn drop_replay(&mut self, n: i64) {
        assert!(self.running.remove(&n));
        self.valid.remove(&n);
        self.net.node(n).recover_stopped(FS, X as NodeId);
        self.pump();
    }

    fn hear_notice(&mut self, (n, at): (i64, i64), acked: bool) {
        if !self.net.send_again(Op::TokRecovered, n, 3 - n, at) {
            // Their connection timed out.
            self.beat();
            self.net.send_again(Op::TokRecovered, n, 3 - n, at);
        }
        self.net.deaf = !acked;
        if acked {
            self.noticed.remove(&(n, at));
        }
        assert!(self.net.deliver_one(Op::TokRecovered, n, at, !acked));
        self.pump();
        self.net.deaf = false;
    }

    fn ask_token(&mut self, n: i64, key: TokenKey, mode: Mode) -> (TessErr, Mode, u64) {
        self.beat();
        self.net.node(n).tok_acquire(COOKIE, 0, FS, key, mode);
        self.pump();
        for _ in 0..WAITS {
            if self.done.is_some() {
                break;
            }
            // A holder that cannot be reached: the manager gives up in time.
            self.net.pass(1_000_000_000);
            self.beat();
        }
        self.done.take().expect("an answer")
    }

    /// The answer to one that the spec grants.
    fn granted(&mut self, n: i64, key: TokenKey, mode: Mode) -> (TessErr, Mode, u64) {
        // One turned away before has the next turn, for a while.
        for _ in 0..WAITS {
            let got = self.ask_token(n, key, mode);
            if got.0 != TessErr::Recovering {
                return got;
            }
        }
        panic!("not granted");
    }

    /// The spec does without the recovery of a manager's journal: a table with
    /// all its reports does not wait for that. False if none did.
    fn recover_managers(&mut self) -> bool {
        let mut any = false;
        for n in self.running_nodes().filter(|n| *n != X).collect::<Vec<_>>() {
            for key in [MOUNT, KEY] {
                let (s, sid) = (self.net.node(n), shard_of_key(&key));
                let mut shard = s.take_tok_shard(sid).unwrap();
                let waits = shard.rebuild_of(&FS).is_none_or(|r| r.pending.is_empty());
                for m in 1..=2 {
                    if waits && shard.is_recovering(&FS, m) {
                        shard.release(FS, m);
                        any = true;
                    }
                }
                s.put_tok_shard(sid, shard);
            }
        }
        any
    }

    fn mount(&mut self) {
        if self.failed {
            // The withdrawn mount goes first.
            self.unmount();
        }
        let (status, mode, seq) = self.granted(X, MOUNT, Mode::Ro);
        assert_eq!(status, TessErr::Ok);
        self.toks[X as usize - 1].granted(MOUNT, mode, seq);
        self.mounted = true;
    }

    fn acquire(&mut self, n: i64) {
        let (status, mode, seq) = self.granted(n, KEY, Mode::Xw);
        assert_eq!((status, mode), (TessErr::Ok, Mode::Xw));
        self.toks[n as usize - 1].granted(KEY, mode, seq);
    }
}

/// `quint` keeps all traces of a run in memory: two runs.
const TRACES: u64 = 600;
const SEEN: &[&str] = &[
    "newView",
    "leaves",
    "cut",
    "restarts",
    "returns",
    "expel",
    "hear",
    "installX",
    "install",
    "report",
    "refused",
    "withdraw",
    "writesEnd",
    "unmount",
    "hearWithdraw",
    "hearAck",
    "ackBehind",
    "ackOfLastView",
    "ackOfRequestBefore",
    "viewComing",
    "startReplay",
    "endReplay",
    "dropReplay",
    "sendNotice",
    "hearNotice",
    "noticeWaits",
    "void",
    "mount",
    "acquire",
    "mountRefused",
    "acquireRefused",
    "fast",
];

fn driver() -> Recovery {
    Recovery {
        cov: Coverage::new(TRACES, SEEN),
        ..Recovery::default()
    }
}

#[quint_run(
    spec = "../../specs/quint/recovery.qnt",
    max_samples = 600,
    max_steps = 60
)]
fn recovery_follows_the_spec() -> impl Driver {
    driver()
}

#[quint_run(
    spec = "../../specs/quint/recovery.qnt",
    max_samples = 600,
    max_steps = 60
)]
fn recovery_follows_the_spec_once_more() -> impl Driver {
    driver()
}

/// Deterministic witness for `Services::void_notices`:
/// FSM (node 1) recovers node 3 in view 2 and sends `TokRecovered(3, v2)` to
/// manager node 2 while node 2 is rebuilding shard `"k"` (so node 2 queues
/// `TokRecovered` in `held_requests`). Before node 1 answers node 2's report,
/// node 3 mounts and withdraws again in view 2, starting a second recovery.
/// When node 1 reports to node 2 with `3` in `k.nodes`, `note_recovery` must
/// void the queued stale `TokRecovered`; otherwise `answer_held` replays it
/// once node 2's rebuild finishes and prematurely unfreezes node 3.
#[test]
fn void_notices_drops_stale_recovered_witness() {
    let mut d = driver();
    d.init();
    d.mount();

    // V2: FSM=1, token manager moves to node 2; node 3 is still a member.
    d.new_view(1, 2, 0, "");
    d.install(1, 2);
    d.install(2, 2);
    d.install(X, 2);

    // Node 2 collects reports from nodes 2 and 3, leaving only FSM (node 1)
    // pending so node 2's rebuild stays open and holds incoming notices.
    d.report(2, 2);
    d.report(2, X);
    assert!(d.waits_for(2, 1));

    // Recovery #1 of node 3 in V2 (via withdraw): completes while node 2 is
    // still awaiting node 1's report.
    d.withdraw();
    d.net.node(X).tok_withdraw(0, FS);
    d.pump();
    d.hear_withdraw(2);
    d.start_replay(1);
    d.hear_ack();
    d.end_replay(1);

    // Deliver the `TokRecovered` notice from Recovery #1 to rebuilding node 2:
    // node 2 holds it in `held_requests` until FSM (node 1) reports.
    d.beat();
    assert!(d.waits_for(2, 1));
    assert!(d.net.send_again(Op::TokRecovered, 1, 2, 2));
    assert!(d.net.deliver_one(Op::TokRecovered, 1, 2, false));
    d.pump();

    // Recovery #2 of node 3 in the SAME view 2: node 3 remounts and withdraws
    // again, so FSM (node 1) now has node 3 back in `recoveries(&FS)`.
    d.mount();
    d.withdraw();
    d.net.node(X).tok_withdraw(0, FS);
    d.pump();
    d.hear_withdraw(2);
    assert!(d.net.nodes[0].recoveries(&FS).contains(&(X as NodeId)));

    // Now FSM (node 1) reports to node 2 with node 3 in `k.nodes`, finishing
    // pending reports and triggering `answer_held()`. `note_recovery` must have
    // voided the stale `TokRecovered` from Recovery #1 so it does not release
    // node 3 during Recovery #2.
    d.report(2, 1);
    let s = Shared::from_driver(&d).unwrap();
    let k = &s.shards[&(2, "k".into())];
    assert!(k.pending.is_empty(), "rebuild should be complete: {k:?}");
    assert!(
        k.frozen,
        "stale TokRecovered from Recovery #1 prematurely unfroze node 3 during Recovery #2"
    );
}
