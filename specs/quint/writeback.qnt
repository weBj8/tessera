// The writeback passes of a mount (architecture §11.4): what each gathers,
// when it hands it out, and when it waits, holding folios others may wait for.
//
// A pass goes over the blocks of a file in order. A block it wants may be under
// writeback by another pass: it waits for that, with what it has gathered. A
// block is gathered before the one ahead of it is placed (`writeback_iter`,
// then `wb_batch`), so up to two are in its hands. Placing a block, the pass
// does what `tess_core::writeback::next` says.
//
// What was handed out is written, and then marked written by one worker; that
// this always comes to an end is `queues.qnt`'s matter.
//
// The rules are switches: `check.sh rules` turns them off, and must then find
// passes that wait for each other for good.
module writeback {
  pure val PASSES = 1.to(3)
  pure val FILES = Set(1, 2)
  pure val BLOCKS = 5
  // Blocks of a full group, blocks out, and blocks written but not marked, at
  // which a pass waits.
  pure val GROUP = 2
  pure val MOST = 4
  pure val MARKS = 4

  // Blocks are counted out when they are handed out, not when gathered. Counted
  // when gathered, passes waited for blocks that none of them had handed out.
  pure val COUNT_LATE = true
  // A pass hands its open group out before it waits. Either rule alone keeps
  // the passes going; this one also lets the folios go early.
  pure val SUBMIT_FIRST = true

  // A block's batch: whole and next to the one before, part of a block, or
  // whole after a hole. END: there is none left.
  pure val FOLLOWS = 0
  pure val PART = 1
  pure val BLOCK = 2
  pure val END = 3

  // `pos`: the next block to gather. `hand`: blocks gathered, not placed.
  // `open`: blocks in its group, the last of them before those in its hands.
  type Pass = { file: int, pos: int, hand: int, open: int, pending: int }
  // Handed out by `by`: blocks from..from + n of a file. 1: to be written,
  // 2: written, 3: to be marked.
  type Out = { by: int, file: int, from: int, n: int, step: int }
  type Odd = { at: int, kind: int }

  // The one block of each file that does not just follow (0: none; only the
  // file with more than one pass has one).
  var odd: int -> Odd
  var pass: int -> Pass
  var outs: Set[Out]
  var inflight: int
  var marks: int

  action init = all {
    nondet file = PASSES.setOfMaps(FILES).oneOf()
    all {
      file.get(1) == 1, file.get(2) == 1,
      pass' = PASSES.mapBy(p =>
        { file: file.get(p), pos: 1, hand: 0, open: 0, pending: 0 }),
      nondet at = FILES.setOfMaps(Set(0, 3)).oneOf()
      nondet kind = Set(PART, BLOCK).oneOf()
      all {
        kind == PART or at.get(1) + at.get(2) > 0,
        at.get(2) == 0,
        odd' = FILES.mapBy(f => { at: at.get(f), kind: kind }),
      },
    },
    outs' = Set(), inflight' = 0, marks' = 0,
  }

  // Under writeback: in the hands or the open group of a pass, or handed out.
  def busy(f: int, b: int): bool = or {
    PASSES.exists(p => {
      val s = pass.get(p)
      s.file == f and b < s.pos and b >= s.pos - s.hand - s.open
    }),
    outs.exists(o => o.file == f and b >= o.from and b < o.from + o.n),
  }

  // writeback_iter: waits for the folio's old writeback, then begins one.
  action gather = {
    nondet p = PASSES.oneOf()
    val s = pass.get(p)
    all {
      s.pos <= BLOCKS, s.hand < 2, not(busy(s.file, s.pos)),
      // Passes over one file are alike: they begin in order.
      PASSES.forall(q => (q < p and pass.get(q).file == s.file) implies pass.get(q).pos > 1),
      pass' = pass.set(p, { ...s, pos: s.pos + 1, hand: s.hand + 1 }),
      odd' = odd, outs' = outs, inflight' = inflight, marks' = marks,
    }
  }

  // The batch to place next.
  def kindOf(s: Pass): int = {
    val b = s.pos - s.hand
    if (s.hand == 0) END
    else if (odd.get(s.file).at == b) odd.get(s.file).kind
    else if (s.open == 0) BLOCK
    else FOLLOWS
  }
  def places(p: int): bool = {
    val s = pass.get(p)
    s.hand == 2 or (s.pos > BLOCKS and s.hand + s.open > 0)
  }
  def waits(s: Pass): bool = s.pending >= MOST or inflight >= MOST or marks >= MARKS

  // What it does with it (`writeback::next`).
  def whatNext(s: Pass): str = {
    val kind = kindOf(s)
    if (s.open > 0 and (s.open >= GROUP or kind != FOLLOWS or (SUBMIT_FIRST and waits(s)))) "submit"
    else if (kind == END) "end"
    else if (waits(s)) "wait"
    else if (kind == PART) "alone"
    else "join"
  }

  action submit = {
    nondet p = PASSES.oneOf()
    val s = pass.get(p)
    all {
      places(p), whatNext(s) == "submit",
      outs' = outs.union(Set(
        { by: p, file: s.file, from: s.pos - s.hand - s.open, n: s.open, step: 1 })),
      inflight' = inflight + (if (COUNT_LATE) s.open else 0),
      pass' = pass.set(p, { ...s, open: 0 }),
      odd' = odd, marks' = marks,
    }
  }

  action join = {
    nondet p = PASSES.oneOf()
    val s = pass.get(p)
    all {
      places(p), whatNext(s) == "join",
      pass' = pass.set(p, { ...s, hand: s.hand - 1, open: s.open + 1, pending: s.pending + 1 }),
      inflight' = inflight + (if (COUNT_LATE) 0 else 1),
      odd' = odd, outs' = outs, marks' = marks,
    }
  }

  action alone = {
    nondet p = PASSES.oneOf()
    val s = pass.get(p)
    all {
      places(p), whatNext(s) == "alone",
      outs' = outs.union(Set({ by: p, file: s.file, from: s.pos - s.hand, n: 1, step: 1 })),
      pass' = pass.set(p, { ...s, hand: s.hand - 1, pending: s.pending + 1 }),
      inflight' = inflight + 1,
      odd' = odd, marks' = marks,
    }
  }

  // Nothing changes: the replay asks the code, which must have it wait.
  action passWaits = {
    nondet p = PASSES.oneOf()
    all {
      places(p), whatNext(pass.get(p)) == "wait",
      pass' = pass, odd' = odd, outs' = outs, inflight' = inflight, marks' = marks,
    }
  }

  // Its blocks are on the disk. They count for the bound no more, in a step
  // before they count as to be marked (wb_group_finish), or need no mark and
  // are done (wb_group_done, wb_done).
  action written = {
    nondet o = outs.oneOf()
    nondet mark = Set(true, false).oneOf()
    val s = pass.get(o.by)
    all {
      o.step == 1,
      outs' = outs.exclude(Set(o)).union(if (mark) Set({ ...o, step: 2 }) else Set()),
      inflight' = inflight - o.n,
      pass' = pass.set(o.by, { ...s, pending: s.pending - o.n }),
      odd' = odd, marks' = marks,
    }
  }

  action toMark = {
    nondet o = outs.oneOf()
    all {
      o.step == 2,
      outs' = outs.exclude(Set(o)).union(Set({ ...o, step: 3 })),
      marks' = marks + o.n,
      pass' = pass, odd' = odd, inflight' = inflight,
    }
  }

  // tess_ioend_work: the folios' writeback ends.
  action marked = {
    nondet o = outs.oneOf()
    all {
      o.step == 3,
      outs' = outs.exclude(Set(o)),
      marks' = marks - o.n,
      pass' = pass, odd' = odd, inflight' = inflight,
    }
  }

  val finished = outs == Set() and PASSES.forall(p => {
    val s = pass.get(p)
    s.pos > BLOCKS and s.hand + s.open == 0
  })

  action end = all {
    finished,
    pass' = pass, odd' = odd, outs' = outs, inflight' = inflight, marks' = marks,
  }

  action step = any {
    gather, submit, join, alone, passWaits, written, toMark, marked, end,
  }

  // ---- properties ---------------------------------------------------------------

  // Something can always go on: a pass, or what was handed out.
  val live = or {
    finished,
    outs != Set(),
    PASSES.exists(p => {
      val s = pass.get(p)
      (s.pos <= BLOCKS and s.hand < 2 and not(busy(s.file, s.pos)) and
        PASSES.forall(q => (q < p and pass.get(q).file == s.file) implies pass.get(q).pos > 1))
        or (places(p) and whatNext(s) != "wait")
    }),
  }
  // What is out ends without a pass: nothing counted is still gathered.
  val counted = inflight == outs.filter(o => o.step == 1).fold(0, (a, o) => a + o.n)
  // Every pass may hand out what it gathered once more after the bound.
  val bounded = inflight < MOST + PASSES.size() * GROUP
  val safe = live and counted and bounded
}
