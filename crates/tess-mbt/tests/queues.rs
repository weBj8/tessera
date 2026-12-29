//! `specs/quint/queues.qnt` on `tess_core::queues`, which tells the module
//! where each work goes and what its waits do; the driver takes the steps of
//! the workers in `kernel/`. What they do is also shown to the [`Watch`] that
//! checks the module's own reports (`tess-tools check-trace`).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::queues::{self, Did, Room, Watch, Work};
use tess_mbt::Coverage;
use tess_proto::msg::dir_op;

const HERE: i64 = 1;
const THERE: i64 = 2;
const PIECE: i64 = 3;
const BLOCK: i64 = 4;
const MARKED: i64 = 5;

const MAP: i64 = 1;
const MARK: i64 = 2;
const REAP: i64 = 3;
const RANGE: i64 = 4;
const META: i64 = 5;
const FLUSH: i64 = 6;

/// Of the spec.
const ROOM: i64 = 1;
const LOG: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Job {
    id: i64,
    kind: i64,
    step: i64,
    range: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Ask {
    kind: i64,
    id: i64,
    step: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Node {
    jobs: BTreeSet<Job>,
    queue: Vec<i64>,
    pieceq: Vec<i64>,
    fresh: BTreeSet<i64>,
    going: BTreeSet<i64>,
    durable: BTreeSet<i64>,
    group: i64,
    busy: i64,
    asks: BTreeSet<Ask>,
    askq: BTreeMap<i64, Vec<Ask>>,
    #[serde(rename = "reapWait")]
    reap_wait: i64,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Shared {
    node: BTreeMap<i64, Node>,
}

#[derive(Default)]
struct Nodes {
    s: Shared,
    watch: BTreeMap<i64, Watch>,
    cov: Coverage,
}

impl State<Nodes> for Shared {
    fn from_driver(d: &Nodes) -> Result<Self> {
        Ok(d.s.clone())
    }
}

fn job_work(j: &Job) -> Work {
    match j.kind {
        HERE | THERE => Work::Map,
        BLOCK => Work::Block,
        PIECE => Work::Piece,
        MARKED => Work::Mark,
        k => panic!("job {k}"),
    }
}

fn ask_work(kind: i64) -> Work {
    match kind {
        MAP => queues::op_work(dir_op::FMAP),
        MARK => queues::op_work(dir_op::FWRITTEN),
        REAP => queues::op_work(dir_op::REAP),
        RANGE => Work::RevokeRange,
        META => Work::RevokeMeta,
        FLUSH => Work::Flush,
        k => panic!("request {k}"),
    }
}

fn queue_no(w: Work) -> i64 {
    i64::from(queues::queue(w) as u32)
}

/// What the work of a job or a request on a worker waits for in this step.
fn job_waits(j: &Job) -> Work {
    match (j.kind, j.step) {
        (HERE, 2) => Work::RevokeMeta,
        (THERE | BLOCK, _) => Work::Op,
        _ => Work::Commit,
    }
}

fn ask_waits(a: &Ask) -> Option<Work> {
    match (a.kind, a.step) {
        (MAP | MARK, 2) => Some(Work::RevokeMeta),
        (MAP | MARK, _) => Some(Work::Commit),
        (META, _) => Some(Work::Log),
        (REAP, _) => Some(Work::RevokeRange),
        (RANGE, _) => Some(Work::Map),
        _ => None,
    }
}

impl Driver for Nodes {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        self.act(step)?;
        self.check();
        Ok(())
    }
}

impl Nodes {
    fn act(&mut self, step: &Step) -> Result {
        switch!(step {
            init => {
                let askq: BTreeMap<_, _> = (3..=7).map(|q| (q, Vec::new())).collect();
                let node = Node { askq, ..Node::default() };
                self.s.node = [(1, node.clone()), (2, node)].into();
                self.watch = [(1, Watch::default()), (2, Watch::default())].into();
            },
            newMap(n: i64, kind: i64) => self.queue_job(n, kind, false),
            newPiece(n: i64) => {
                let id = self.new_id(n);
                let s = self.at(n);
                s.jobs.insert(Job { id, kind: PIECE, step: 0, range: false });
                s.fresh.insert(id);
                s.group += 1;
                // Its work looks at once, and leaves its worker.
                assert_eq!(queues::piece(Some(false)), queues::Piece::Leave);
            },
            newReap(n: i64) => self.ask(n, REAP, 1),
            writeSpace(n: i64) => {
                assert!(queues::reap_unpin(true, false));
                self.at(n).reap_wait = 1;
            },
            start(n: i64) => {
                let s = self.at(n);
                let id = s.queue.remove(0);
                let j = *s.jobs.iter().find(|j| j.id == id).unwrap();
                self.job(n, j, |j| j.step = 1);
                self.did(n, id, Did::Started { work: job_work(&j), id: num(id) });
            },
            mapHere(n: i64, j: Job, mark: bool) => {
                self.change(n);
                self.job_leaves(n, &j);
                if queues::ends_here(false, false, mark) {
                    self.job_done(n, &j);
                } else {
                    self.job(n, j, |j| (j.kind, j.step) = (MARKED, 0));
                }
            },
            mapNeeds(n: i64, j: Job) => {
                self.job(n, j, |j| j.step = 2);
                self.ask(3 - n, META, 2);
            },
            ask(n: i64, j: Job) => {
                self.job(n, j, |j| j.step = 2);
                self.ask(3 - n, if j.kind == THERE { MAP } else { MARK }, j.id);
            },
            markHere(n: i64, j: Job) => {
                self.change(n);
                self.job_done(n, &j);
            },
            serve(n: i64, q: i64) => {
                let s = self.at(n);
                assert!(s.asks.iter().all(|a| queue_no(ask_work(a.kind)) != q));
                let a = s.askq.get_mut(&q).unwrap().remove(0);
                s.asks.insert(Ask { step: 1, ..a });
                self.did(n, 10 + q, Did::Started { work: ask_work(a.kind), id: num(a.id) });
            },
            answer(n: i64, a: Ask, mark: bool) => {
                self.change(n);
                self.ask_done(n, &a);
                let o = 3 - n;
                let j = *self.at(o).jobs.iter().find(|j| j.id == a.id).unwrap();
                self.job_leaves(o, &j);
                if a.kind == MARK || !mark {
                    self.job_done(o, &j);
                } else {
                    // Written by another worker, which has it marked.
                    assert!(queues::ends_here(false, true, true));
                    self.job(o, j, |j| (j.kind, j.step) = (BLOCK, 0));
                    self.at(o).queue.push(j.id);
                    self.queued(o, Work::Block, j.id);
                }
            },
            askNeeds(n: i64, a: Ask) => {
                self.ask_step(n, a, 2);
                self.ask(3 - n, META, 1);
            },
            reap(n: i64, a: Ask) => {
                self.ask_step(n, a, 2);
                self.ask(3 - n, RANGE, 1);
            },
            writeBack(n: i64, a: Ask, kind: i64) => {
                self.ask_step(n, a, 2);
                self.queue_job(n, kind, true);
            },
            give(n: i64, a: Ask) => {
                self.ask_done(n, &a);
                let o = 3 - n;
                let s = self.at(o);
                if a.id == 1 {
                    let x = *s.asks.iter().find(|x| x.kind <= MARK && x.step == 2).unwrap();
                    self.ask_step(o, x, 3);
                } else {
                    let j = *s.jobs.iter().find(|j| j.kind == HERE && j.step == 2).unwrap();
                    self.job(o, j, |j| j.step = 3);
                }
            },
            flushed(n: i64, a: Ask) => {
                self.ask_done(n, &a);
                self.at(3 - n).busy = 3;
            },
            commitBegin(n: i64) => {
                assert_eq!(queues::room(false, false, false), Room::Commit);
                assert!(!queues::commit_waits(false, false));
                let s = self.at(n);
                assert!(s.busy == 0 && s.durable.len() < LOG);
                (s.busy, s.group) = (1, 0);
                s.going = std::mem::take(&mut s.fresh);
            },
            commitAsks(n: i64) => {
                self.at(n).busy = 2;
                self.ask(3 - n, FLUSH, 0);
            },
            commitEnd(n: i64) => {
                let s = self.at(n);
                s.busy = 0;
                let going = std::mem::take(&mut s.going);
                s.durable.extend(going);
            },
            home(n: i64, j: Job) => {
                let s = self.at(n);
                assert_eq!(queues::piece(Some(s.durable.remove(&j.id))), queues::Piece::Home);
                s.jobs.remove(&j);
            },
        })
    }
}

fn num(x: i64) -> u64 {
    u64::try_from(x).unwrap()
}

impl Nodes {
    fn at(&mut self, n: i64) -> &mut Node {
        self.s.node.get_mut(&n).unwrap()
    }

    fn did(&mut self, n: i64, task: i64, did: Did) {
        let w = self.watch.get_mut(&n).unwrap();
        assert_eq!(w.step(u32::try_from(task).unwrap(), 0, did), Ok(()));
    }

    fn queued(&mut self, n: i64, work: Work, id: i64) {
        let queue = queues::queue(work) as u32;
        self.did(
            n,
            0,
            Did::Queued {
                work,
                queue,
                id: num(id),
            },
        );
    }

    fn new_id(&mut self, n: i64) -> i64 {
        let s = self.at(n);
        (1..=2).find(|i| s.jobs.iter().all(|j| j.id != *i)).unwrap()
    }

    /// Something changes in the open group of the log.
    fn change(&mut self, n: i64) {
        let s = self.at(n);
        assert!(s.group < ROOM);
        s.group += 1;
    }

    fn queue_job(&mut self, n: i64, kind: i64, range: bool) {
        assert!(queues::map_apart(true));
        let id = self.new_id(n);
        let s = self.at(n);
        s.jobs.insert(Job {
            id,
            kind,
            step: 0,
            range,
        });
        s.queue.push(id);
        self.queued(n, Work::Map, id);
    }

    fn job(&mut self, n: i64, j: Job, f: impl Fn(&mut Job)) {
        let s = self.at(n);
        assert!(s.jobs.remove(&j), "{j:?}");
        let mut to = j;
        f(&mut to);
        s.jobs.insert(to);
    }

    /// The job's work ends.
    fn job_leaves(&mut self, n: i64, j: &Job) {
        self.did(
            n,
            j.id,
            Did::Ended {
                work: job_work(j),
                id: num(j.id),
            },
        );
    }

    /// The writeback of a job is over: a revoke may have waited for it, and a
    /// reap at the other node for that (plus any writer waiting on the reap).
    fn job_done(&mut self, n: i64, j: &Job) {
        assert!(self.at(n).jobs.remove(j), "{j:?}");
        if j.range {
            for (n, kind) in [(n, RANGE), (3 - n, REAP)] {
                let a = *self.at(n).asks.iter().find(|a| a.kind == kind).unwrap();
                self.ask_done(n, &a);
            }
            if self.at(3 - n).reap_wait != 0 {
                assert!(!queues::reap_unpin(true, true));
                self.at(3 - n).reap_wait = 0;
            }
        }
    }

    fn ask(&mut self, n: i64, kind: i64, id: i64) {
        let work = ask_work(kind);
        let q = self.at(n).askq.get_mut(&queue_no(work)).unwrap();
        q.push(Ask { kind, id, step: 0 });
        self.queued(n, work, id);
    }

    fn ask_step(&mut self, n: i64, a: Ask, step: i64) {
        let s = self.at(n);
        assert!(s.asks.remove(&a), "{a:?}");
        s.asks.insert(Ask { step, ..a });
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

    /// The rules know every wait there is now.
    fn check(&mut self) {
        for (n, s) in self.s.node.clone() {
            let jobs = s.jobs.iter().filter(|j| j.step > 0);
            let asks = s.asks.iter().filter(|a| ask_waits(a).is_some());
            let waits: Vec<(i64, Work)> = jobs
                .map(|j| (j.id, job_waits(j)))
                .chain(asks.map(|a| {
                    let task = 10 + queue_no(ask_work(a.kind));
                    (task, ask_waits(a).unwrap())
                }))
                .collect();
            for (task, on) in waits {
                self.did(n, task, Did::Waits { on });
                self.did(n, task, Did::Goes { on });
            }
            for j in s.jobs.iter().filter(|j| j.kind == PIECE) {
                let home = queues::piece(Some(s.durable.contains(&j.id)));
                assert_eq!(home == queues::Piece::Home, s.durable.contains(&j.id));
            }
            if s.busy > 0 {
                assert_eq!(queues::room(true, false, false), Room::WaitStarter);
                assert!(queues::commit_waits(true, false));
                assert!(queues::may_wait(Work::Log, Work::Flush));
            }
            if s.durable.len() >= LOG {
                assert!(queues::may_wait(Work::Commit, Work::Piece));
            }
        }
    }
}

#[quint_run(
    spec = "../../specs/quint/queues.qnt",
    max_samples = 300,
    max_steps = 80
)]
fn queues_follow_the_spec() -> impl Driver {
    Nodes {
        cov: Coverage::new(
            300,
            &[
                "newMap",
                "newPiece",
                "newReap",
                "writeSpace",
                "start",
                "mapHere",
                "mapNeeds",
                "ask",
                "markHere",
                "serve",
                "answer",
                "askNeeds",
                "reap",
                "writeBack",
                "give",
                "flushed",
                "commitBegin",
                "commitAsks",
                "commitEnd",
                "home",
            ],
        ),
        ..Nodes::default()
    }
}
