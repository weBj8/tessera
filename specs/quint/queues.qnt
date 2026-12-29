// What the works handed to workers wait for while they keep them: other
// workers, commits, the log, the other node (architecture §8.6, §9.9, §11.4,
// §11.10). `writeback.qnt` takes for granted that this ends; here it must.
//
// Two nodes, each the metanode of files the other writes. Every queue has a
// single worker: whatever fills one does so with the first work that waits.
//
//   map     looks up the blocks of a group, here or, for a file of the other
//           node, there (`Op`). It changes metadata where it is done: it may
//           have to take a token the other node holds, and waits for a commit
//           while the open group of the log has no room (`NeedCommit`).
//   block   the blocks written, which the other node is to mark written (`Op`);
//           those mapped here are marked by the one work that does (`Mark`).
//   piece   a write-cache piece: it goes home once the commit that logged it
//           is done.
//   reap    frees a file for the other node: takes the file's bytes back from
//           it (`RevokeRange`), which writes them back first.
//   meta    a metadata token given up, what it covers committed first.
//   commit  waits for room in the log, which older pieces keep until they are
//           home (`NeedDrain`), and for the other node to flush its disk.
//
// The rules are switches, `check.sh rules` turns each off and must see the
// model break. `tess_core::queues` has them for any number of nodes.
module queues {
  pure val NODES = Set(1, 2)
  pure val ROOM = 1         // changes in the open group of the log
  pure val LOG = 1          // pieces on the disk, not home, that fill the log
  pure val JOBS = 1.to(2)   // maps and pieces of a node at a time

  // A piece waits for its commit without a worker.
  pure val PIECE_OFF = true
  // Not on the queue of what they wait for: reaps, revokes of bytes, and what
  // commits ask of the other node.
  pure val REAPS_APART = true
  pure val RANGES_APART = true
  pure val FLUSHES_APART = true
  // A writer drops its Range pin before waiting for the orphan reaper
  // (tess_write_space, tess_fallocate).
  pure val REAP_UNPINNED = true

  // Kinds of jobs.
  pure val HERE = 1
  pure val THERE = 2
  pure val PIECE = 3
  pure val BLOCK = 4
  pure val MARKED = 5
  // `step`: 0 without a worker, 1 on one, 2 on one and the other node asked,
  // 3 answered. `range`: a revoke of bytes here waits for it.
  type Job = { id: int, kind: int, step: int, range: bool }

  // Kinds of requests.
  pure val MAP = 1
  pure val MARK = 2
  pure val REAP = 3
  pure val RANGE = 4
  pure val META = 5
  pure val FLUSH = 6
  // `id`: the job it is for; of META, 1 for a request here and 2 for a map.
  // `step`: as of a job.
  type Ask = { kind: int, id: int, step: int }

  // Queues of requests, numbered as in `tess_core::queues`.
  pure val Q_OP = 3
  pure val Q_REAP = 4
  pure val Q_RANGE = 5
  pure val Q_SERVICE = 6
  pure val Q_FLUSH = 7
  pure val QUEUES = 3.to(7)
  pure def queueOf(kind: int): int =
    if (kind == REAP) { if (REAPS_APART) Q_REAP else Q_OP }
    else if (kind == RANGE) { if (RANGES_APART) Q_RANGE else Q_SERVICE }
    else if (kind == FLUSH) { if (FLUSHES_APART) Q_FLUSH else Q_SERVICE }
    else if (kind == META) Q_SERVICE
    else Q_OP

  type Node = {
    jobs: Set[Job],
    // Those that want a writeback worker, and pieces that want one of theirs,
    // the oldest first.
    queue: List[int], pieceq: List[int],
    // Pieces logged in the open group, in the one being written, and on the
    // disk, but not home.
    fresh: Set[int], going: Set[int], durable: Set[int],
    // Changes in the open group.
    group: int,
    // The commit: 0 none, 1 written, 2 the other node flushes, 3 it has.
    busy: int,
    // Requests of the other node, on a worker and queued.
    asks: Set[Ask], askq: int -> List[Ask],
    // A writer flushing local orphans before preallocating (`tess_write_space`,
    // `tess_fallocate`): 1 while waiting for `reaping(s)` to finish.
    reapWait: int,
  }

  var node: int -> Node

  pure def other(n: int): int = 3 - n
  pure def fits(s: Node): bool = s.group < ROOM
  pure def onWorker(s: Node): bool =
    s.jobs.exists(j => j.step > 0 and j.kind != PIECE and j.kind != MARKED)
  // Marks, and commits nobody waits for, run beside the pieces.
  pure def ioFree(s: Node): bool = not(s.jobs.exists(j => j.step > 0 and j.kind == PIECE))
  pure def freeIds(s: Node): Set[int] = JOBS.filter(i => s.jobs.forall(j => j.id != i))
  // The first free id stands for any.
  pure def newId(s: Node): int = freeIds(s).fold(99, (a, i) => if (i < a) i else a)
  pure def without(s: Node, id: int): Node = { ...s, jobs: s.jobs.filter(j => j.id != id) }
  pure def withJob(s: Node, job: Job): Node =
    { ...s, jobs: s.jobs.filter(j => j.id != job.id).union(Set(job)) }
  pure def queued(s: Node, job: Job): Node =
    { ...withJob(s, job), queue: s.queue.append(job.id) }
  pure def asked(s: Node, kind: int, id: int): Node =
    { ...s, askq: s.askq.setBy(queueOf(kind), l => l.append({ kind: kind, id: id, step: 0 })) }
  pure def withAsk(s: Node, a: Ask, step: int): Node =
    { ...s, asks: s.asks.exclude(Set(a)).union(Set({ ...a, step: step })) }
  pure def reaping(s: Node): bool =
    s.asks.exists(a => a.kind == REAP) or
    QUEUES.exists(q => s.askq.get(q).select(a => a.kind == REAP) != List())

  action init = node' = NODES.mapBy(_ => {
    jobs: Set(), queue: List(), pieceq: List(),
    fresh: Set(), going: Set(), durable: Set(), group: 0, busy: 0,
    asks: Set(), askq: QUEUES.mapBy(_ => List()), reapWait: 0,
  })

  // ---- what comes in, at any time -----------------------------------------------

  action newMap = {
    nondet n = NODES.oneOf()
    nondet kind = Set(HERE, THERE).oneOf()
    val s = node.get(n)
    all {
      freeIds(s) != Set(),
      node' = node.set(n, queued(s, { id: newId(s), kind: kind, step: 0, range: false })),
    }
  }

  // tess_wc_take: logged in the open group, its page under writeback.
  action newPiece = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    val i = newId(s)
    val t = withJob(s, { id: i, kind: PIECE, step: 0, range: false })
    all {
      freeIds(s) != Set(), fits(s),
      node' = node.set(n, { ...t, fresh: s.fresh.union(Set(i)), group: s.group + 1,
        pieceq: if (PIECE_OFF) s.pieceq else s.pieceq.append(i) }),
    }
  }

  // One at a time: the next would wait behind it.
  action newReap = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all { not(reaping(s)), node' = node.set(n, asked(s, REAP, 1)) }
  }

  // A writer (tess_write_space, tess_fallocate) flushes pending orphans when
  // space is short. Without REAP_UNPINNED it keeps Range pinned across the
  // wait, blocking any Range revoke on this node.
  action writeSpace = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all { s.reapWait == 0, reaping(s), node' = node.set(n, { ...s, reapWait: 1 }) }
  }

  // ---- writeback here ---------------------------------------------------------------

  // Each action's guard also says whether it can go on (`live`).
  def canStart(n: int): bool = node.get(n).queue.length() > 0 and not(onWorker(node.get(n)))
  action start = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    val id = s.queue.head()
    all {
      canStart(n),
      node' = node.set(n, { ...s, queue: s.queue.tail(),
        jobs: s.jobs.map(j => if (j.id == id) { ...j, step: 1 } else j) }),
    }
  }

  // A job is done, and with it the revoke that waited for it, and with that the
  // reap at the other node (and any writer waiting on that reap).
  pure def done(ns: int -> Node, n: int, j: Job): int -> Node = {
    val s = without(ns.get(n), j.id)
    val o = ns.get(other(n))
    if (not(j.range)) ns.set(n, s) else
      ns.set(n, { ...s, asks: s.asks.filter(a => a.kind != RANGE) })
        .set(other(n), { ...o, asks: o.asks.filter(a => a.kind != REAP), reapWait: 0 })
  }

  def canMap(n: int, j: Job): bool =
    j.kind == HERE and (j.step == 1 or j.step == 3) and fits(node.get(n))
  action mapHere = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    nondet mark = Set(true, false).oneOf()
    val s = node.get(n)
    val t = node.set(n, { ...s, group: s.group + 1 })
    all {
      canMap(n, j),
      node' = if (mark) t.set(n, withJob(t.get(n), { ...j, kind: MARKED, step: 0 }))
        else done(t, n, j),
    }
  }
  // It needs a token of the other node.
  action mapNeeds = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    all {
      j.kind == HERE, j.step == 1,
      node' = node.set(n, withJob(node.get(n), { ...j, step: 2 }))
        .set(other(n), asked(node.get(other(n)), META, 2)),
    }
  }

  // FMAP, FWRITTEN.
  def canAsk(j: Job): bool = (j.kind == THERE or j.kind == BLOCK) and j.step == 1
  action ask = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    all {
      canAsk(j),
      node' = node.set(n, withJob(node.get(n), { ...j, step: 2 }))
        .set(other(n), asked(node.get(other(n)), if (j.kind == THERE) MAP else MARK, j.id)),
    }
  }

  // tess_ioend_work, one after the other.
  def canMark(n: int, j: Job): bool = j.kind == MARKED and fits(node.get(n)) and ioFree(node.get(n))
  action markHere = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    val s = node.get(n)
    all {
      canMark(n, j),
      node' = done(node.set(n, { ...s, group: s.group + 1 }), n, j),
    }
  }

  // ---- requests of the other node -----------------------------------------------------

  def canServe(n: int, q: int): bool =
    node.get(n).askq.get(q).length() > 0 and
    node.get(n).asks.forall(a => queueOf(a.kind) != q)
  action serve = {
    nondet n = NODES.oneOf()
    nondet q = QUEUES.oneOf()
    val s = node.get(n)
    all {
      canServe(n, q),
      node' = node.set(n, { ...s, askq: s.askq.setBy(q, l => l.tail()),
        asks: s.asks.union(Set({ ...s.askq.get(q).head(), step: 1 })) }),
    }
  }

  // The other node's map or mark, done here.
  def canAnswer(n: int, a: Ask): bool =
    (a.kind == MAP or a.kind == MARK) and (a.step == 1 or a.step == 3) and fits(node.get(n))
  action answer = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    nondet mark = Set(true, false).oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    val t = node.set(n, { ...s, group: s.group + 1, asks: s.asks.exclude(Set(a)) })
    val js = o.jobs.filter(j => j.id == a.id)
    all {
      canAnswer(n, a),
      node' = js.fold(t, (ns, j) =>
        if (a.kind == MAP and mark)
          ns.set(other(n), queued(ns.get(other(n)), { ...j, kind: BLOCK, step: 0 }))
        else done(ns, other(n), j)),
    }
  }
  action askNeeds = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    all {
      a.kind == MAP or a.kind == MARK, a.step == 1,
      node' = node.set(n, withAsk(node.get(n), a, 2))
        .set(other(n), asked(node.get(other(n)), META, 1)),
    }
  }

  def canReap(a: Ask): bool = a.kind == REAP and a.step == 1
  action reap = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    all {
      canReap(a),
      node' = node.set(n, withAsk(node.get(n), a, 2))
        .set(other(n), asked(node.get(other(n)), RANGE, 1)),
    }
  }

  // The bytes are written back: a map, here or at the other node.
  def canFlush(n: int, a: Ask): bool =
    a.kind == RANGE and a.step == 1 and freeIds(node.get(n)) != Set() and
    (REAP_UNPINNED or node.get(n).reapWait == 0)
  action writeBack = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    nondet kind = Set(HERE, THERE).oneOf()
    val s = withAsk(node.get(n), a, 2)
    all {
      canFlush(n, a),
      node' = node.set(n, queued(s, { id: newId(s), kind: kind, step: 0, range: true })),
    }
  }

  // Everything is committed, more than is asked for.
  def canGive(n: int, a: Ask): bool =
    a.kind == META and node.get(n).group == 0 and node.get(n).busy == 0
  action give = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      canGive(n, a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) })
        .set(other(n), if (a.id == 1)
          { ...o, asks: o.asks.map(x => if (queueOf(x.kind) == Q_OP and x.kind != REAP and x.step == 2)
            { ...x, step: 3 } else x) }
        else
          { ...o, jobs: o.jobs.map(j => if (j.kind == HERE and j.step == 2)
            { ...j, step: 3 } else j) }),
    }
  }

  action flushed = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      a.kind == FLUSH,
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) })
        .set(other(n), { ...node.get(other(n)), busy: 3 }),
    }
  }

  // ---- the log ------------------------------------------------------------------------

  // Who needs room, or a commit, begins it; else a worker, every 5 s.
  def wanted(s: Node): bool = or {
    s.jobs.exists(j => j.kind == HERE and (j.step == 1 or j.step == 3)),
    s.asks.exists(a => a.kind == META or
      ((a.kind == MAP or a.kind == MARK) and a.step != 2)),
  }
  def canCommit(n: int): bool = {
    val s = node.get(n)
    s.group > 0 and s.busy == 0 and s.durable.size() < LOG and (wanted(s) or ioFree(s))
  }
  action commitBegin = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canCommit(n),
      node' = node.set(n, { ...s, busy: 1, group: 0, going: s.fresh, fresh: Set() }),
    }
  }
  action commitAsks = {
    nondet n = NODES.oneOf()
    all {
      node.get(n).busy == 1,
      node' = node.set(n, { ...node.get(n), busy: 2 })
        .set(other(n), asked(node.get(other(n)), FLUSH, 0)),
    }
  }
  action commitEnd = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      s.busy == 3,
      node' = node.set(n, { ...s, busy: 0, durable: s.durable.union(s.going), going: Set() }),
    }
  }

  // Only without PIECE_OFF.
  def canStartPiece(n: int): bool = node.get(n).pieceq.length() > 0 and ioFree(node.get(n))
  action startPiece = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    val id = s.pieceq.head()
    all {
      canStartPiece(n),
      node' = node.set(n, { ...s, pieceq: s.pieceq.tail(),
        jobs: s.jobs.map(j => if (j.id == id) { ...j, step: 1 } else j) }),
    }
  }
  def canHome(n: int, j: Job): bool =
    j.kind == PIECE and node.get(n).durable.contains(j.id) and (PIECE_OFF or j.step == 1)
  action home = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    val s = node.get(n)
    all {
      canHome(n, j),
      node' = node.set(n, { ...without(s, j.id), durable: s.durable.exclude(Set(j.id)) }),
    }
  }

  action step = any {
    newMap, newPiece, newReap, writeSpace,
    start, mapHere, mapNeeds, ask, markHere,
    serve, answer, askNeeds, reap, writeBack, give, flushed,
    commitBegin, commitAsks, commitEnd, startPiece, home,
  }

  // Only node 1 frees files for the other: far fewer states.
  action newReapHere = all {
    not(reaping(node.get(1))), node' = node.set(1, asked(node.get(1), REAP, 1)),
  }
  action stepFew = any {
    newMap, newPiece, newReapHere, writeSpace,
    start, mapHere, mapNeeds, ask, markHere,
    serve, answer, askNeeds, reap, writeBack, give, flushed,
    commitBegin, commitAsks, commitEnd, startPiece, home,
  }

  // ---- properties ---------------------------------------------------------------------

  // Whatever is under way, something of it can go on without anything new. (A
  // step brings what is under way nearer to its end, so all of it ends.)
  val live = or {
    NODES.forall(n => {
      val s = node.get(n)
      s.jobs == Set() and s.busy == 0 and s.asks == Set() and
        s.reapWait == 0 and
        QUEUES.forall(q => s.askq.get(q) == List())
    }),
    NODES.exists(n => {
      val s = node.get(n)
      or {
        s.busy == 1, s.busy == 3,
        canStart(n), canStartPiece(n), canCommit(n),
        QUEUES.exists(q => canServe(n, q)),
        s.jobs.exists(j => canMap(n, j) or canAsk(j) or canMark(n, j) or canHome(n, j)),
        s.asks.exists(a => canAnswer(n, a) or canReap(a) or canFlush(n, a) or
          canGive(n, a) or a.kind == FLUSH),
      }
    }),
  }
  val safe = live
}
