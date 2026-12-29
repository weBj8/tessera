//! `specs/quint/queues_barrier.qnt` on `tess_core::queues`: checks the barrier
//! token, missed-copy commits, metadata revokes, service works and flushes
//! against `queue()`, `one_per_mount()`, `may_wait()` and [`Watch`].
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::queues::{self, Did, Queue, Watch, Work};
use tess_mbt::Coverage;

const NL: i64 = 0;
const RO: i64 = 1;
const XW: i64 = 2;

const META: i64 = 1;
const BARRIER: i64 = 2;
const SVC: i64 = 3;
const FLUSH: i64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Ask {
    kind: i64,
    id: i64,
    step: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Node {
    bar: i64,
    #[serde(rename = "wantBar")]
    want_bar: i64,
    dirty: bool,
    missed: bool,
    commit: i64,
    log: i64,
    asks: BTreeSet<Ask>,
    askq: BTreeMap<i64, Vec<Ask>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Shared {
    node: BTreeMap<i64, Node>,
}

#[derive(Default)]
struct BarrierNodes {
    s: Shared,
    watch: BTreeMap<i64, Watch>,
    cov: Coverage,
}

impl State<BarrierNodes> for Shared {
    fn from_driver(d: &BarrierNodes) -> Result<Self> {
        Ok(d.s.clone())
    }
}

fn ask_work(kind: i64) -> Work {
    match kind {
        META => Work::RevokeMeta,
        BARRIER => Work::RevokeBarrier,
        SVC => Work::Service,
        FLUSH => Work::Flush,
        k => panic!("ask kind {k}"),
    }
}

fn queue_no(w: Work) -> i64 {
    i64::from(queues::queue(w) as u32)
}

/// Distinct virtual task id per worker slot on a node so `Watch` tracks
/// one-per-mount `RevokeBarrier` beside shared `Q_SERVICE` workers.
fn ask_task(a: &Ask) -> i64 {
    match a.kind {
        BARRIER => 20,
        _ => 10 + queue_no(ask_work(a.kind)),
    }
}

fn num(x: i64) -> u64 {
    u64::try_from(x).unwrap()
}

impl Driver for BarrierNodes {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        self.act(step)?;
        self.check();
        Ok(())
    }
}

impl BarrierNodes {
    fn at(&mut self, n: i64) -> &mut Node {
        self.s.node.get_mut(&n).unwrap()
    }

    fn did(&mut self, n: i64, task: i64, did: Did) {
        let w = self.watch.get_mut(&n).unwrap();
        assert_eq!(w.step(u32::try_from(task).unwrap(), 0, did), Ok(()));
    }

    fn has_ask(&self, n: i64, kind: i64, id: i64) -> bool {
        let s = &self.s.node[&n];
        s.asks.iter().any(|a| a.kind == kind && a.id == id)
            || s.askq
                .values()
                .any(|q| q.iter().any(|a| a.kind == kind && a.id == id))
    }

    fn enqueue_ask(&mut self, n: i64, kind: i64, id: i64) {
        if self.has_ask(n, kind, id) {
            return;
        }
        let work = ask_work(kind);
        let q = queue_no(work);
        self.at(n)
            .askq
            .get_mut(&q)
            .unwrap()
            .push(Ask { kind, id, step: 0 });
        self.did(
            n,
            0,
            Did::Queued {
                work,
                queue: u32::try_from(q).unwrap(),
                id: num(id),
            },
        );
    }

    fn ask_done(&mut self, n: i64, a: &Ask) {
        assert!(self.at(n).asks.remove(a), "{a:?}");
        let work = ask_work(a.kind);
        self.did(
            n,
            ask_task(a),
            Did::Ended {
                work,
                id: num(a.id),
            },
        );
    }

    fn act(&mut self, step: &Step) -> Result {
        switch!(step {
            init => {
                let askq: BTreeMap<_, _> = [
                    i64::from(Queue::Service as u32),
                    i64::from(Queue::Flush as u32),
                ]
                .into_iter()
                .map(|q| (q, Vec::new()))
                .collect();
                let node = Node { askq, ..Node::default() };
                self.s.node = [(1, node.clone()), (2, node)].into();
                self.watch = [(1, Watch::default()), (2, Watch::default())].into();
                // Rule assertions against `tess_core::queues`.
                assert!(Work::RevokeBarrier.one_per_mount());
                assert!(!queues::may_wait(Work::RevokeMeta, Work::Commit));
                assert!(!queues::may_wait(Work::RevokeMeta, Work::RevokeMeta));
                assert!(!queues::may_wait(Work::Service, Work::RevokeBarrier));
                assert_ne!(queues::queue(Work::Flush), queues::queue(Work::RevokeMeta));
            },
            wantBarrier(n: i64, mode: i64) => {
                let o_bar = self.s.node[&(3 - n)].bar;
                let o_want = self.s.node[&(3 - n)].want_bar;
                let conflict = (mode == RO && o_bar == XW) || (mode == XW && o_bar > NL);
                let peer_conflicts =
                    (o_want == RO && mode == XW) || (o_want == XW && mode > NL);
                if !conflict {
                    self.at(n).bar = mode;
                    if peer_conflicts {
                        self.enqueue_ask(n, BARRIER, 0);
                    }
                } else {
                    self.at(n).want_bar = mode;
                    self.enqueue_ask(3 - n, BARRIER, 0);
                }
            },
            grantBarrier(n: i64) => {
                let want = self.s.node[&n].want_bar;
                let o_want = self.s.node[&(3 - n)].want_bar;
                let peer_conflicts =
                    (o_want == RO && want == XW) || (o_want == XW && want > NL);
                let s = self.at(n);
                s.bar = want;
                s.want_bar = 0;
                if peer_conflicts {
                    self.enqueue_ask(n, BARRIER, 0);
                }
            },
            mutate(n: i64, miss: bool) => {
                let s = self.at(n);
                if miss {
                    s.missed = true;
                } else {
                    s.dirty = true;
                }
            },
            newService(n: i64) => self.enqueue_ask(n, SVC, 0),
            startCommit(n: i64) => self.at(n).commit = 1,
            commitAskMeta(n: i64) => {
                assert!(queues::may_wait(Work::Commit, Work::RevokeMeta));
                self.at(n).commit = 2;
                self.enqueue_ask(3 - n, META, 1);
            },
            commitBeginLog(n: i64) => {
                let s = self.at(n);
                s.commit = 0;
                s.log = 1;
                s.dirty = false;
                s.missed = false;
            },
            logAskFlush(n: i64) => {
                assert!(queues::may_wait(Work::Log, Work::Flush));
                self.at(n).log = 2;
                self.enqueue_ask(3 - n, FLUSH, 0);
            },
            logEnd(n: i64) => self.at(n).log = 0,
            serve(n: i64, q: i64) => {
                let h = self.at(n).askq.get_mut(&q).unwrap().remove(0);
                let a = Ask { step: 1, ..h };
                let work = ask_work(a.kind);
                assert_eq!(queue_no(work), q);
                self.at(n).asks.insert(a);
                self.did(
                    n,
                    ask_task(&a),
                    Did::Started {
                        work,
                        id: num(a.id),
                    },
                );
            },
            metaStartLog(n: i64) => {
                let s = self.at(n);
                s.log = 1;
                s.dirty = false;
            },
            metaGive(n: i64, a: Ask) => {
                self.ask_done(n, &a);
                let o = self.at(3 - n);
                if a.id == 1 && o.commit == 2 {
                    o.commit = 3;
                }
            },
            barrierDrainMissed(n: i64) => self.at(n).commit = 1,
            barrierStartLog(n: i64) => {
                let s = self.at(n);
                s.log = 1;
                s.dirty = false;
            },
            barrierGive(n: i64, a: Ask) => {
                self.ask_done(n, &a);
                self.at(n).bar = NL;
            },
            serviceDone(n: i64, a: Ask) => self.ask_done(n, &a),
            flushed(n: i64, a: Ask) => {
                self.ask_done(n, &a);
                let o = self.at(3 - n);
                if o.log == 2 {
                    o.log = 3;
                }
            },
        })
    }

    /// Feed every active wait into `Watch` so `tess_core::queues::may_wait`
    /// validates every state reached by the model.
    fn check(&mut self) {
        for (n, s) in self.s.node.clone() {
            for a in &s.asks {
                let wait = match a.kind {
                    META if s.log > 0 => Some(Work::Log),
                    BARRIER if s.commit > 0 => Some(Work::Commit),
                    BARRIER if s.log > 0 => Some(Work::Log),
                    _ => None,
                };
                if let Some(on) = wait {
                    let task = ask_task(a);
                    self.did(n, task, Did::Waits { on });
                    self.did(n, task, Did::Goes { on });
                }
            }
            if s.want_bar > 0 {
                assert!(queues::may_wait(Work::Op, Work::RevokeBarrier));
                assert!(queues::may_wait(Work::Commit, Work::RevokeBarrier));
            }
        }
    }
}

#[quint_run(
    spec = "../../specs/quint/queues_barrier.qnt",
    max_samples = 300,
    max_steps = 80
)]
fn queues_barrier_follow_the_spec() -> impl Driver {
    BarrierNodes {
        cov: Coverage::new(
            300,
            &[
                "wantBarrier",
                "grantBarrier",
                "mutate",
                "newService",
                "startCommit",
                "commitAskMeta",
                "commitBeginLog",
                "logAskFlush",
                "logEnd",
                "serve",
                "metaStartLog",
                "metaGive",
                "barrierDrainMissed",
                "barrierStartLog",
                "barrierGive",
                "serviceDone",
                "flushed",
            ],
        ),
        ..BarrierNodes::default()
    }
}
