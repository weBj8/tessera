//! `specs/quint/queues_recovery.qnt` on `tess_core::queues`: checks recovery,
//! NSD view-drain fencing, `NsdSettle`, small/large NSD queues and background
//! orphan freeing against `queue()`, `Work::nsd()`, `may_wait()` and [`Watch`].
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::queues::{self, Did, NSD_SMALL, Queue, Watch, Work};
use tess_mbt::Coverage;

const NSD_S: i64 = 1;
const NSD_L: i64 = 2;
const SETTLE: i64 = 3;
const INFO: i64 = 4;
const FENCE: i64 = 5;
const RECOVER: i64 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Ask {
    kind: i64,
    id: i64,
    step: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Node {
    fenced: bool,
    recovered: BTreeSet<i64>,
    orphans: BTreeSet<i64>,
    asks: BTreeSet<Ask>,
    askq: BTreeMap<i64, Vec<Ask>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Shared {
    node: BTreeMap<i64, Node>,
}

#[derive(Default)]
struct RecoveryQueueNodes {
    s: Shared,
    watch: BTreeMap<i64, Watch>,
    cov: Coverage,
}

impl State<RecoveryQueueNodes> for Shared {
    fn from_driver(d: &RecoveryQueueNodes) -> Result<Self> {
        Ok(d.s.clone())
    }
}

fn ask_work(kind: i64) -> Work {
    match kind {
        NSD_S => Work::nsd(NSD_SMALL),
        NSD_L => Work::nsd(NSD_SMALL + 1),
        SETTLE | INFO => Work::Flush,
        FENCE => Work::Service,
        RECOVER => Work::Recover,
        k => panic!("ask kind {k}"),
    }
}

fn queue_no(w: Work) -> i64 {
    i64::from(queues::queue(w) as u32)
}

fn num(x: i64) -> u64 {
    u64::try_from(x).unwrap()
}

impl Driver for RecoveryQueueNodes {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        self.act(step)?;
        self.check();
        Ok(())
    }
}

impl RecoveryQueueNodes {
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
            10 + queue_no(work),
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
                    i64::from(Queue::NsdSmall as u32),
                    i64::from(Queue::NsdLarge as u32),
                    i64::from(Queue::Recovery as u32),
                ]
                .into_iter()
                .map(|q| (q, Vec::new()))
                .collect();
                let node = Node {
                    fenced: true,
                    askq,
                    ..Node::default()
                };
                self.s.node = [(1, node.clone()), (2, node)].into();
                self.watch = [(1, Watch::default()), (2, Watch::default())].into();
                // Rule assertions against `tess_core::queues`.
                assert_ne!(queues::queue(Work::Recover), queues::queue(Work::Service));
                assert_ne!(queues::queue(Work::Flush), queues::queue(Work::NsdLarge));
                assert_ne!(queues::queue(Work::Service), queues::queue(Work::NsdLarge));
                assert!(!queues::may_wait(Work::Recover, Work::RevokeMeta));
                assert!(!queues::may_wait(Work::Recover, Work::RevokeRange));
            },
            newNsd(n: i64, kind: i64) => self.enqueue_ask(n, kind, 0),
            newSettle(n: i64) => self.enqueue_ask(n, SETTLE, 0),
            newFence(n: i64) => {
                self.at(n).fenced = false;
                self.enqueue_ask(n, FENCE, 0);
            },
            newRecover(f: i64) => self.enqueue_ask(1, RECOVER, f),
            serve(n: i64, q: i64) => {
                let h = self.at(n).askq.get_mut(&q).unwrap().remove(0);
                let a = Ask { step: 1, ..h };
                let work = ask_work(a.kind);
                assert_eq!(queue_no(work), q);
                self.at(n).asks.insert(a);
                self.did(
                    n,
                    10 + q,
                    Did::Started {
                        work,
                        id: num(a.id),
                    },
                );
            },
            nsdDone(n: i64, a: Ask) => self.ask_done(n, &a),
            settleDone(n: i64, a: Ask) => self.ask_done(n, &a),
            fenceDone(n: i64, a: Ask) => {
                self.at(n).fenced = true;
                self.ask_done(n, &a);
            },
            infoDone(n: i64, a: Ask) => {
                self.ask_done(n, &a);
                let o = self.at(3 - n);
                let updated: Vec<Ask> = o
                    .asks
                    .iter()
                    .copied()
                    .map(|x| {
                        if x.kind == RECOVER && x.step == 2 {
                            Ask { step: 3, ..x }
                        } else {
                            x
                        }
                    })
                    .collect();
                o.asks = updated.into_iter().collect();
            },
            recoverAskInfo(n: i64, a: Ask) => {
                assert!(self.at(n).asks.remove(&a));
                self.at(n).asks.insert(Ask { step: 2, ..a });
                self.enqueue_ask(3 - n, INFO, 0);
            },
            recoverReplayDone(n: i64, a: Ask) => {
                let peer_failed = 3 - a.id;
                let needs_peer_tok = self.has_ask(n, RECOVER, peer_failed)
                    && !self.s.node[&n].recovered.contains(&peer_failed);
                self.ask_done(n, &a);
                let s = self.at(n);
                s.recovered.insert(a.id);
                if needs_peer_tok {
                    s.orphans.insert(peer_failed);
                }
            },
            orphanDone(n: i64, dep: i64) => {
                assert!(self.at(n).orphans.remove(&dep));
            },
        })
    }

    fn check(&mut self) {
        for (n, s) in self.s.node.clone() {
            for a in &s.asks {
                let wait = match (a.kind, a.step) {
                    (SETTLE, _) | (FENCE, _) => Some(Work::NsdLarge),
                    (RECOVER, 1) if !s.fenced => Some(Work::Service),
                    (RECOVER, 2) => Some(Work::Flush),
                    (RECOVER, 3) => Some(Work::NsdSmall),
                    _ => None,
                };
                if let Some(on) = wait {
                    let task = 10 + queue_no(ask_work(a.kind));
                    self.did(n, task, Did::Waits { on });
                    self.did(n, task, Did::Goes { on });
                }
            }
        }
    }
}

#[quint_run(
    spec = "../../specs/quint/queues_recovery.qnt",
    max_samples = 600,
    max_steps = 160
)]
fn queues_recovery_follow_the_spec() -> impl Driver {
    RecoveryQueueNodes {
        cov: Coverage::new(
            600,
            &[
                "newNsd",
                "newSettle",
                "newFence",
                "newRecover",
                "serve",
                "nsdDone",
                "settleDone",
                "fenceDone",
                "infoDone",
                "recoverAskInfo",
                "recoverReplayDone",
                "orphanDone",
            ],
        ),
        ..RecoveryQueueNodes::default()
    }
}
