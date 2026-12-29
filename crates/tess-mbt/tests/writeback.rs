//! `specs/quint/writeback.qnt` on `tess_core::writeback`, which tells the
//! module's writeback passes when to hand their group out and when to wait;
//! the driver takes the steps of `wb_batch`, `wb_group_finish` and
//! `tess_ioend_work` (`kernel/vfs/file.c`).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::writeback::{Batch, Limits, Next, next};
use tess_mbt::Coverage;

/// Of the spec.
const LIMITS: Limits = Limits {
    group: 2,
    out: 4,
    marks: 4,
};
const BLOCKS: i64 = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Pass {
    file: i64,
    pos: i64,
    hand: i64,
    open: i64,
    pending: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Out {
    by: i64,
    file: i64,
    from: i64,
    n: i64,
    step: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Odd {
    at: i64,
    kind: i64,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Shared {
    odd: BTreeMap<i64, Odd>,
    pass: BTreeMap<i64, Pass>,
    outs: BTreeSet<Out>,
    inflight: i64,
    marks: i64,
}

#[derive(Default)]
struct Passes {
    s: Shared,
    cov: Coverage,
}

impl State<Passes> for Shared {
    fn from_driver(d: &Passes) -> Result<Self> {
        Ok(d.s.clone())
    }
}

impl Driver for Passes {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        switch!(step {
            init(file: BTreeMap<i64, i64>, at: BTreeMap<i64, i64>, kind: i64) => {
                self.s = Shared {
                    odd: at.into_iter().map(|(f, at)| (f, Odd { at, kind })).collect(),
                    pass: file
                        .into_iter()
                        .map(|(p, file)| (p, Pass { file, pos: 1, ..Pass::default() }))
                        .collect(),
                    ..Shared::default()
                };
            },
            gather(p: i64) => {
                let s = self.pass(p);
                s.pos += 1;
                s.hand += 1;
            },
            submit(p: i64) => self.place(p, Next::Submit),
            join(p: i64) => self.place(p, Next::Join),
            alone(p: i64) => self.place(p, Next::Alone),
            passWaits(p: i64) => {
                let s = &self.s.pass[&p];
                let want = if s.pending >= i64::from(LIMITS.out) {
                    Next::WaitPass
                } else if self.s.inflight >= i64::from(LIMITS.out) {
                    Next::WaitMount
                } else {
                    assert!(self.s.marks >= i64::from(LIMITS.marks));
                    Next::WaitMarks
                };
                assert_eq!(self.next(p), (want, 0));
                self.cov.saw(&format!("wait:{want:?}"));
            },
            written(o: Out, mark: bool) => {
                self.take(&o);
                self.s.inflight -= o.n;
                self.pass(o.by).pending -= o.n;
                if mark {
                    self.s.outs.insert(Out { step: 2, ..o });
                }
            },
            toMark(o: Out) => {
                self.take(&o);
                self.s.marks += o.n;
                self.s.outs.insert(Out { step: 3, ..o });
            },
            marked(o: Out) => {
                self.take(&o);
                self.s.marks -= o.n;
            },
            end => {
                for p in 1..=3 {
                    assert_eq!(self.next(p), (Next::Done, 0));
                }
            },
        })
    }
}

impl Passes {
    fn pass(&mut self, p: i64) -> &mut Pass {
        self.s.pass.get_mut(&p).unwrap()
    }

    fn take(&mut self, o: &Out) {
        assert!(self.s.outs.remove(o));
    }

    /// What `wb_batch` asks for the first batch in the pass's hands.
    fn next(&self, p: i64) -> (Next, u32) {
        let s = &self.s.pass[&p];
        let odd = &self.s.odd[&s.file];
        let batch = if s.hand == 0 {
            assert!(s.pos > BLOCKS);
            Batch::End
        } else if odd.at == s.pos - s.hand {
            [Batch::Part, Batch::Block][odd.kind as usize - 1]
        } else if s.open == 0 {
            Batch::Block
        } else {
            Batch::Follows
        };
        let n = |x: i64| u32::try_from(x).unwrap();
        let (open, pending) = (n(s.open), n(s.pending));
        next(
            &LIMITS,
            batch,
            open,
            pending,
            n(self.s.inflight),
            n(self.s.marks),
        )
    }

    fn place(&mut self, p: i64, want: Next) {
        let (act, count) = self.next(p);
        assert_eq!(act, want);
        self.s.inflight += i64::from(count);
        let s = self.pass(p);
        let first = s.pos - s.hand;
        let (from, n) = match act {
            Next::Submit => (first - s.open, std::mem::take(&mut s.open)),
            _ => {
                s.hand -= 1;
                s.pending += 1;
                if act == Next::Join {
                    s.open += 1;
                    return;
                }
                (first, 1)
            }
        };
        let file = s.file;
        self.s.outs.insert(Out {
            by: p,
            file,
            from,
            n,
            step: 1,
        });
    }
}

#[quint_run(
    spec = "../../specs/quint/writeback.qnt",
    max_samples = 800,
    max_steps = 80
)]
fn writeback_follows_the_spec() -> impl Driver {
    Passes {
        cov: Coverage::new(
            800,
            &[
                "gather",
                "submit",
                "join",
                "alone",
                "passWaits",
                "wait:WaitPass",
                "wait:WaitMount",
                "wait:WaitMarks",
                "written",
                "toMark",
                "marked",
                "end",
            ],
        ),
        ..Passes::default()
    }
}
