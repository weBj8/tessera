//! `specs/quint/inode_reuse.qnt` on `tess_core::reuse`, which decides for the
//! module what happens to cached inodes of a number that is used again, and on
//! the token caches of the nodes; the driver takes the module's steps (the
//! `Range` revoke in `kernel/vfs/tok.c`, `tess_free_orphan` and
//! `drain_evict_ring` in `kernel/vfs/inode.c`, `write_batch` in
//! `kernel/vfs/file.c`).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::fs::geo::sysino::FIRST_USER;
use tess_core::reuse::{FreeStep, Visit, free_step, is_current, visit, visit_written};
use tess_core::tok::{Pin, Revoke, TokClient};
use tess_mbt::Coverage;
use tess_proto::types::{Mode, Range64, TokenKey};

const KEY: TokenKey = TokenKey::Range { ino: FIRST_USER };
const FULL: Range64 = Range64::FULL;
/// Of the spec.
const MAX_GEN: i64 = 3;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Ent {
    g: i64,
    open: bool,
    dead: bool,
    dirty: bool,
    wb: i64,
    going: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Reap {
    node: i64,
    step: i64,
    known: i64,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Shared {
    live: bool,
    r#gen: i64,
    linked: bool,
    mapped: bool,
    unwritten: bool,
    own: bool,
    holder: i64,
    visited: i64,
    icache: BTreeMap<i64, BTreeSet<Ent>>,
    reap: Reap,
    ring: BTreeMap<i64, bool>,
    noted: BTreeMap<i64, bool>,
}

#[derive(Default)]
struct Reuse {
    s: Shared,
    toks: Vec<TokClient>,
    seq: u64,
    cov: Coverage,
}

impl State<Reuse> for Shared {
    fn from_driver(d: &Reuse) -> Result<Self> {
        Ok(d.s.clone())
    }
}

impl Driver for Reuse {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.cov.saw(&step.action_taken);
        self.act(step)?;
        for n in 1..=2 {
            let noted = self.tok(n).is_evicted_key(&KEY);
            self.s.noted.insert(n, noted);
        }
        Ok(())
    }
}

impl Reuse {
    fn act(&mut self, step: &Step) -> Result {
        switch!(step {
            init => {
                self.s = Shared {
                    icache: (1..=2).map(|n| (n, BTreeSet::new())).collect(),
                    ring: (1..=2).map(|n| (n, false)).collect(),
                    noted: (1..=2).map(|n| (n, false)).collect(),
                    ..Shared::default()
                };
                self.toks = (0..2).map(|_| TokClient::new()).collect();
            },
            create(n: i64) => {
                self.s.live = true;
                self.s.r#gen += 1;
                self.s.linked = true;
                (self.s.mapped, self.s.unwritten, self.s.own) = (false, false, false);
                self.add(n, true);
            },
            unlink => self.s.linked = false,
            lookup(n: i64) => self.add(n, false),
            open(n: i64, e: Ent) => self.replace(n, &e, Ent { open: true, ..e.clone() }),
            close(n: i64, e: Ent) => self.replace(n, &e, Ent { open: false, ..e.clone() }),
            write(n: i64, e: Ent) => {
                self.touch(n);
                self.replace(n, &e, Ent { dirty: true, ..e.clone() });
            },
            evictBegin(n: i64, e: Ent) => {
                self.replace(n, &e, Ent { dirty: false, going: true, ..e.clone() });
            },
            evictEnd(n: i64, e: Ent) => {
                assert!(self.cache(n).remove(&e));
                self.s.ring.insert(n, true);
            },
            wbStart(n: i64, e: Ent) => {
                self.replace(n, &e, Ent { dirty: false, wb: 1, ..e.clone() });
            },
            wbMap(n: i64, e: Ent) => self.map(n, &e),
            wbLand(n: i64, e: Ent) => {
                self.s.own = self.s.live && e.g == self.s.r#gen;
                self.replace(n, &e, Ent { wb: 3, ..e.clone() });
            },
            wbWritten(n: i64, e: Ent) => self.written(n, &e),
            take(n: i64) => {
                self.seq += 1;
                let seq = self.seq;
                self.tok(n).granted_range_at(KEY, Mode::Xw, FULL, seq, 0);
                self.touch(n);
                self.s.holder = n;
            },
            revokeBegin => {
                let h = self.s.holder;
                let held = Revoke::Proceed { held: Mode::Xw };
                assert_eq!(self.tok(h).begin_revoke_range_at(&KEY, FULL, true, 0), held);
                self.s.visited = MAX_GEN + 1;
            },
            revokeVisit => self.visit(),
            revokeEnd => {
                let h = self.s.holder;
                assert!(self.next().is_none());
                self.tok(h).end_revoke_range(0, KEY, Mode::Nl, FULL);
                (self.s.holder, self.s.visited) = (0, 0);
            },
            note(n: i64) => {
                let cached = !self.cache(n).is_empty();
                self.tok(n).note_evicted_inode(FIRST_USER, cached);
                self.s.ring.insert(n, false);
            },
            shed(n: i64) => {
                let picks = self.tok(n).pick_reclaim(8, 0, true, 4);
                assert_eq!(picks.keys, [(KEY, true)]);
                assert!(self.tok(n).shed_any(&KEY, true, true).is_some());
                self.s.holder = 0;
            },
            reapBegin(n: i64, known: i64) => {
                self.touch(n);
                self.s.reap = Reap { node: n, step: 1, known };
            },
            reapLook => {
                let r = self.s.reap.node;
                if self.free_step(false) == FreeStep::DropPages {
                    let g = self.s.r#gen;
                    let old = std::mem::take(self.cache(r));
                    *self.cache(r) = old
                        .into_iter()
                        .map(|e| if e.g == g { Ent { dead: true, dirty: false, ..e } } else { e })
                        .collect();
                    self.s.reap.step = 2;
                } else {
                    self.s.reap = Reap::default();
                }
            },
            reapDrop => {
                let (n, g) = (self.s.reap.node, self.s.r#gen);
                assert!(self.cache(n).iter().all(|e| e.g != g || e.wb == 0));
                self.s.reap.step = 3;
            },
            reapFree => {
                if self.free_step(true) == FreeStep::Free {
                    self.s.live = false;
                    (self.s.mapped, self.s.unwritten) = (false, false);
                }
                self.s.reap = Reap::default();
            },
        })
    }

    fn tok(&mut self, n: i64) -> &mut TokClient {
        &mut self.toks[n as usize - 1]
    }

    /// An operation uses the range.
    fn touch(&mut self, n: i64) {
        assert_eq!(self.tok(n).pin_range(&KEY, Mode::Xw, FULL), Pin::Pinned);
        self.tok(n).unpin_range(&KEY, Mode::Xw, FULL);
    }

    fn cache(&mut self, n: i64) -> &mut BTreeSet<Ent> {
        self.s.icache.get_mut(&n).unwrap()
    }

    fn add(&mut self, n: i64, open: bool) {
        let g = self.s.r#gen;
        self.cache(n).insert(Ent {
            g,
            open,
            dead: false,
            dirty: false,
            wb: 0,
            going: false,
        });
    }

    fn replace(&mut self, n: i64, old: &Ent, new: Ent) {
        assert!(self.cache(n).remove(old));
        self.cache(n).insert(new);
    }

    /// Whether the core takes an operation of `e` (`Ctx::inode_gen`).
    fn current(&self, e: &Ent) -> bool {
        self.s.live && is_current(e.g as u32, self.s.r#gen as u32)
    }

    fn map(&mut self, n: i64, e: &Ent) {
        if !e.dead && self.current(e) {
            self.s.unwritten |= !self.s.mapped;
            self.s.mapped = true;
            self.replace(n, e, Ent { wb: 2, ..e.clone() });
        } else {
            let gone = Ent {
                wb: 0,
                dead: true,
                dirty: false,
                ..e.clone()
            };
            self.replace(n, e, gone);
        }
    }

    fn written(&mut self, n: i64, e: &Ent) {
        let ok = self.current(e);
        let dead = e.dead || !ok;
        self.s.unwritten &= !ok;
        let done = Ent {
            wb: 0,
            dead,
            dirty: e.dirty && !dead,
            ..e.clone()
        };
        self.replace(n, e, done);
    }

    /// `tess_icached_next`: the newest generation not visited yet.
    fn next(&mut self) -> Option<Ent> {
        let (h, v) = (self.s.holder, self.s.visited);
        self.cache(h).iter().rfind(|e| e.g < v).cloned()
    }

    fn visit(&mut self) {
        let e = self.next().unwrap();
        // The spec writes the pages back in steps of its own first.
        assert!(e.wb == 0 && !e.dirty);
        let first = visit(e.dead, Mode::Xw, Mode::Nl);
        if e.dead {
            assert_eq!(first, Visit::Discard);
            self.cov.saw("visitDiscard");
        } else {
            assert_eq!(first, Visit::WriteBack);
            assert_eq!(visit_written(false, Mode::Nl), Visit::Drop);
            self.cov.saw("visitDrop");
        }
        self.s.visited = e.g;
    }

    fn free_step(&self, dropped: bool) -> FreeStep {
        if !self.s.live {
            return FreeStep::Leave;
        }
        let (known, cur) = (self.s.reap.known as u32, self.s.r#gen as u32);
        free_step(known, cur, u32::from(self.s.linked), dropped)
    }
}

#[quint_run(
    spec = "../../specs/quint/inode_reuse.qnt",
    max_samples = 1200,
    max_steps = 80
)]
fn inode_reuse_follows_the_spec() -> impl Driver {
    Reuse {
        cov: Coverage::new(
            1200,
            &[
                "create",
                "unlink",
                "lookup",
                "open",
                "close",
                "write",
                "evictBegin",
                "evictEnd",
                "wbStart",
                "wbMap",
                "wbLand",
                "wbWritten",
                "take",
                "revokeBegin",
                "revokeVisit",
                "visitDiscard",
                "visitDrop",
                "revokeEnd",
                "note",
                "shed",
                "reapBegin",
                "reapLook",
                "reapDrop",
                "reapFree",
            ],
        ),
        ..Reuse::default()
    }
}
