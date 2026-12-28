//! `specs/quint/nsd_settle.qnt` on `tess_core::serve`, which decides for the
//! module's NSD server and for its clients; the driver takes the module's
//! steps (`kernel/net/call.c`, `nsd_settle` in `kernel/blk/disk.c`). Every
//! other trace has discards instead of writes.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::serve::{Fences, Serving, SettleStep, Spare, admit, settle_step};
use tess_core::svc::ServeOp;
use tess_mbt::Coverage;
use tess_proto::types::{NodeId, TessErr};

const S: i64 = 3;
const M: i64 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct View {
    inc: BTreeMap<i64, i64>,
    server: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Write {
    from: i64,
    inc: i64,
    xid: i64,
    epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Active {
    w: Write,
    started: bool,
    gone: BTreeSet<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Client {
    inc: i64,
    token: bool,
    write: i64,
    unsure: bool,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Shared {
    view: BTreeMap<i64, i64>,
    client: BTreeMap<i64, Client>,
    active: BTreeSet<Active>,
    refused: BTreeSet<(i64, i64)>,
    fenced: i64,
    drains: BTreeSet<i64>,
}

/// A request the server's threads have: its place and when it came in.
struct Work {
    w: Write,
    slot: u32,
    generation: u64,
    started: bool,
}

/// `tess_fence_drain`: a view waits for the requests of `removed`.
struct Drain {
    epoch: i64,
    removed: Vec<NodeId>,
    generation: u64,
}

#[derive(Default)]
struct Nsd {
    serving: Serving,
    op: Option<ServeOp>,
    views: Vec<View>,
    view: BTreeMap<i64, i64>,
    client: BTreeMap<i64, Client>,
    holder: (i64, i64),
    next_xid: i64,
    work: Vec<Work>,
    drains: Vec<Drain>,
    fences: Fences,
    traces: u64,
    cov: Coverage,
}

impl State<Nsd> for Shared {
    fn from_driver(d: &Nsd) -> Result<Self> {
        // What the server waits for before it calls its view fenced.
        let waits = |k: &Work, x: &Drain| {
            x.removed.contains(&(k.w.from as NodeId)) && k.generation <= x.generation
        };
        for x in &d.drains {
            assert_eq!(
                d.serving.drained(&x.removed, x.generation),
                !d.work.iter().any(|k| waits(k, x))
            );
        }
        // What it would say about each write, and to the manager.
        for (c, x) in (1..=2).flat_map(|c| (1..d.next_xid).map(move |x| (c, x))) {
            assert_eq!(
                d.serving.runs(c as NodeId, x as u64),
                d.work.iter().any(|k| (k.w.from, k.w.xid) == (c, x))
            );
        }
        let (at, asks) = (d.view[&S], d.view[&M]);
        assert_eq!(
            d.admits(ServeOp::Info, None, asks) == TessErr::Ok,
            at <= asks && asks <= d.fences.fenced() as i64
        );
        let refuses = |from: i64, xid: i64| {
            let mut s = d.serving.clone();
            make_room(&mut s);
            s.begin(from as NodeId, xid as u64, d.op.unwrap()).is_err()
        };
        Ok(Self {
            view: d.view.clone(),
            client: d.client.clone(),
            active: d
                .work
                .iter()
                .map(|k| Active {
                    w: k.w.clone(),
                    started: k.started,
                    gone: d
                        .drains
                        .iter()
                        .filter(|x| waits(k, x))
                        .map(|x| x.epoch)
                        .collect(),
                })
                .collect(),
            refused: (1..=2)
                .flat_map(|c| (1..d.next_xid).map(move |x| (c, x)))
                .filter(|&(c, x)| refuses(c, x))
                .collect(),
            fenced: d.fences.fenced() as i64,
            drains: d.drains.iter().map(|x| x.epoch).collect(),
        })
    }
}

fn make_room(s: &mut Serving) {
    if !s.has_room() {
        s.grow(&mut Spare::new(s.capacity()).unwrap());
    }
    assert!(s.has_room());
}

impl Driver for Nsd {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        switch!(step {
            init => self.init(),
            newView(n: i64, back: bool) => self.new_view(n, back),
            managerInstalls(e: i64) => { self.view.insert(M, e); },
            clientInstalls(c: i64, e: i64) => self.client_installs(c, e),
            expelled(c: i64) => self.expelled(c),
            serverInstalls(e: i64) => self.server_installs(e),
            drained(e: i64) => self.drained(e),
            grant(c: i64) => self.grant(c),
            release(c: i64) => self.release(c),
            recover => self.recover(),
            send(c: i64) => self.send(c),
            answered(c: i64) => self.client(c).write = 0,
            noAnswer(c: i64) => self.client(c).unsure = true,
            ask(c: i64) => self.ask(c),
            askRefused(c: i64) => self.ask(c),
            settled(c: i64) => self.settled(c),
            settledServerLeft(c: i64) => self.client_step(c, None),
            arrive(w: Write) => self.arrive(w),
            start(a: Active) => self.start(&a.w),
            finish(a: Active) => self.finish(&a.w),
        })
    }
}

impl Nsd {
    fn init(&mut self) {
        *self = Self {
            op: Some([ServeOp::Write, ServeOp::Discard][(self.traces % 2) as usize]),
            views: vec![View {
                inc: BTreeMap::from([(1, 1), (2, 1)]),
                server: true,
            }],
            view: (1..=4).map(|n| (n, 1)).collect(),
            client: (1..=2).map(|c| (c, fresh(1))).collect(),
            next_xid: 1,
            fences: {
                let mut f = Fences::new();
                f.installed(1, false);
                f
            },
            traces: self.traces + 1,
            cov: std::mem::take(&mut self.cov),
            ..Self::default()
        };
    }

    fn client(&mut self, c: i64) -> &mut Client {
        self.client.get_mut(&c).unwrap()
    }

    fn at(&self, n: i64) -> &View {
        &self.views[self.view[&n] as usize - 1]
    }

    fn new_view(&mut self, n: i64, back: bool) {
        let mut v = self.views.last().unwrap().clone();
        if n == S {
            v.server = !v.server;
        } else {
            let top = self.views.iter().map(|v| v.inc[&n]).max().unwrap();
            v.inc.insert(n, if back { top + 1 } else { 0 });
        }
        self.views.push(v);
    }

    fn client_installs(&mut self, c: i64, e: i64) {
        self.view.insert(c, e);
        let inc = self.at(c).inc[&c];
        if self.client[&c].inc != inc {
            self.client.insert(c, fresh(inc));
        }
    }

    /// `tess_expel`: whatever waits for a write ends.
    fn expelled(&mut self, c: i64) {
        if self.client[&c].unsure {
            assert_eq!(settle_step(true, false, None, false), SettleStep::Settled);
        }
        self.client.insert(c, fresh(0));
    }

    /// `tess_node_set_membership` with `tess_fence_view`, then
    /// `tess_fence_drain`.
    fn server_installs(&mut self, e: i64) {
        let before = self.at(S).inc.clone();
        self.view.insert(S, e);
        let after = &self.at(S).inc;
        let removed = before
            .iter()
            .filter(|(c, i)| **i != 0 && after[c] != **i)
            .map(|(c, _)| *c as NodeId)
            .collect::<Vec<_>>();
        self.fences.installed(e as u64, !removed.is_empty());
        if !removed.is_empty() {
            self.drains.push(Drain {
                epoch: e,
                removed,
                generation: self.serving.generation(),
            });
        }
    }

    /// The drains run side by side (`tm.svc_wq`): any may end first.
    fn drained(&mut self, e: i64) {
        let i = self.drains.iter().position(|x| x.epoch == e).unwrap();
        let x = self.drains.remove(i);
        assert!(self.serving.drained(&x.removed, x.generation));
        self.fences.drained();
    }

    fn grant(&mut self, c: i64) {
        self.holder = (c, self.client[&c].inc);
        self.client(c).token = true;
    }

    fn release(&mut self, c: i64) {
        let inc = self.client[&c].inc;
        if self.holder == (c, inc) && self.at(M).inc[&c] == inc {
            self.holder = (0, 0);
        }
        self.client(c).token = false;
    }

    /// The manager asks a server it has in its view whether it is fenced.
    fn recover(&mut self) {
        if self.at(M).server {
            let r = self.admits(ServeOp::Info, None, self.view[&M]);
            assert_eq!(r, TessErr::Ok);
        }
        self.holder = (0, 0);
    }

    fn send(&mut self, c: i64) {
        self.client(c).write = self.next_xid;
        self.next_xid += 1;
    }

    /// What the server says to a request of client `c` (or of the manager)
    /// from view `epoch`.
    fn admits(&self, op: ServeOp, c: Option<i64>, epoch: i64) -> TessErr {
        let member = c.is_none_or(|c| self.at(S).inc[&c] != 0);
        admit(
            op,
            member,
            self.view[&S] as u64,
            epoch as u64,
            self.fences.fenced(),
        )
    }

    /// `nsd_settle` after `answer`.
    fn client_step(&mut self, c: i64, answer: Option<TessErr>) {
        let left = !self.at(c).server;
        if settle_step(false, left, answer, false) == SettleStep::Settled {
            let k = self.client(c);
            (k.write, k.unsure) = (0, false);
        }
    }

    fn ask(&mut self, c: i64) {
        let (xid, epoch) = (self.client[&c].write, self.view[&c]);
        assert_eq!(settle_step(false, false, None, false), SettleStep::Ask);
        match self.admits(ServeOp::Settle, Some(c), epoch) {
            TessErr::Ok => {
                make_room(&mut self.serving);
                assert!(self.serving.refuse(c as NodeId, xid as u64, 0));
            }
            e => self.client_step(c, Some(e)),
        }
    }

    fn settled(&mut self, c: i64) {
        let xid = self.client[&c].write as u64;
        if !self.serving.runs(c as NodeId, xid) {
            self.client_step(c, Some(TessErr::Ok));
        }
    }

    fn arrive(&mut self, w: Write) {
        make_room(&mut self.serving);
        let op = self.op.unwrap();
        if let Ok(slot) = self.serving.begin(w.from as NodeId, w.xid as u64, op) {
            self.work.push(Work {
                w,
                slot,
                generation: self.serving.generation(),
                started: false,
            });
        }
    }

    fn place(&self, w: &Write) -> usize {
        self.work.iter().position(|k| k.w == *w).unwrap()
    }

    fn start(&mut self, w: &Write) {
        let i = self.place(w);
        // The lease holds for the server's own view only, while it is in the
        // cluster's (`tess_local_io_enter`).
        let lease = w.epoch == self.view[&S]
            && self.views[self.view[&S] as usize..]
                .iter()
                .all(|v| v.server);
        if self.admits(self.op.unwrap(), Some(w.from), w.epoch) == TessErr::Ok && lease {
            self.work[i].started = true;
        } else {
            self.finish(w);
        }
    }

    fn finish(&mut self, w: &Write) {
        let k = self.work.remove(self.place(w));
        self.serving.end(k.slot);
    }
}

fn fresh(inc: i64) -> Client {
    Client {
        inc,
        token: false,
        write: 0,
        unsure: false,
    }
}

#[quint_run(
    spec = "../../specs/quint/nsd_settle.qnt",
    max_samples = 1200,
    max_steps = 60
)]
fn nsd_settle_follows_the_spec() -> impl Driver {
    Nsd {
        cov: Coverage::new(
            1200,
            &[
                "newView",
                "managerInstalls",
                "clientInstalls",
                "expelled",
                "serverInstalls",
                "drained",
                "grant",
                "release",
                "recover",
                "send",
                "answered",
                "noAnswer",
                "ask",
                "askRefused",
                "settled",
                "settledServerLeft",
                "arrive",
                "start",
                "finish",
            ],
        ),
        ..Nsd::default()
    }
}
