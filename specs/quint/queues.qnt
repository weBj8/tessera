// What writeback waits for once it is handed out: workers, commits, the log,
// the other node (architecture §8.6, §9.9, §11.4). `writeback.qnt` takes for
// granted that this ends; here it must.
//
// Two nodes, each the metanode of files the other writes. A node has few
// writeback workers, and few that serve the other's requests; its other queues
// have more than can be busy at once. Who runs on a worker keeps it while it
// waits.
//
//   map     looks up the blocks of a group, here or, for a file of the other
//           node, there (wb_group_map, wb_group_ship). It changes metadata
//           where it is done, and waits for a commit while the open group of
//           the log there has no room (`NeedCommit`).
//   piece   a write-cache piece: it goes home once the commit that logged it
//           is done (tess_piece_home).
//   mark    a group written, to be marked written, one after the other
//           (tess_ioend_work), here or there, like a map.
//   reap    a request that waits until the other node has written a file back
//           (a revoke of `Range`), that file being this node's.
//   commit  waits for room in the log, which older pieces keep until they are
//           home (`NeedDrain`).
//
// The rules are switches, `check.sh rules` turns each off and must see the
// model break.
module queues {
  pure val NODES = Set(1, 2)
  pure val WB = 1           // writeback workers
  pure val DIR = 2          // workers for the other node's requests
  pure val ROOM = 1         // changes in the open group of the log
  pure val LOG = 1          // pieces on the disk, not home, that fill the log
  pure val JOBS = 1.to(2)   // maps and pieces of a node at a time

  // A piece waits for its commit without a worker.
  pure val PIECE_OFF = true
  // The requests that wait for writeback of the other node leave a worker to
  // those that end it. Each node sends one at a time, and there are 1,024
  // workers: it holds below 1,024 nodes.
  pure val REAPS_LEAVE_ONE = true

  pure val HERE = 1
  pure val THERE = 2
  pure val PIECE = 3
  // `step`: 0 without a worker, 1 on one, 2 on one, and the other node asked.
  // `reap`: the reap there that waits for this map (0: none).
  type Job = { id: int, kind: int, step: int, reap: int }

  pure val MAP = 1
  pure val MARK = 2
  pure val REAP = 3
  // `id`: of the other node's job, or of the reap. `step`: 0 queued, 1 on a
  // worker, 2 (reap) the other node has been told.
  type Ask = { kind: int, id: int, step: int }

  type Node = {
    jobs: Set[Job],
    // Those that want a writeback worker, the oldest first.
    queue: List[int],
    // Pieces logged in the open group, in the one being written, and on the
    // disk, but not home.
    fresh: Set[int], going: Set[int], durable: Set[int],
    // Changes in the open group; one is being written.
    group: int, busy: bool,
    // The group being marked written: 0 none, HERE, THERE, 3 there, asked.
    mark: int,
    asks: Set[Ask], askq: List[Ask],
  }

  var node: int -> Node

  pure def other(n: int): int = 3 - n
  pure def fits(s: Node): bool = s.group < ROOM
  pure def on(s: Node): int = s.jobs.filter(j => j.step > 0).size()
  pure def freeIds(s: Node): Set[int] = JOBS.filter(i => s.jobs.forall(j => j.id != i))
  pure def without(s: Node, id: int): Node = { ...s, jobs: s.jobs.filter(j => j.id != id) }
  pure def withStep(s: Node, id: int, step: int): Node =
    { ...s, jobs: s.jobs.map(j => if (j.id == id) { ...j, step: step } else j) }
  pure def reaps(s: Node): Set[int] =
    s.asks.union(s.askq.indices().map(i => s.askq[i])).filter(a => a.kind == REAP).map(a => a.id)
  // The first free id stands for any.
  pure def newId(s: Node): int = freeIds(s).fold(99, (a, i) => if (i < a) i else a)
  pure def queued(s: Node, kind: int, reap: int): Node = {
    ...s,
    jobs: s.jobs.union(Set({ id: newId(s), kind: kind, step: 0, reap: reap })),
    queue: s.queue.append(newId(s)),
  }
  pure def asked(s: Node, kind: int, id: int): Node =
    { ...s, askq: s.askq.append({ kind: kind, id: id, step: 0 }) }

  action init = node' = NODES.mapBy(_ => {
    jobs: Set(), queue: List(), fresh: Set(), going: Set(), durable: Set(),
    group: 0, busy: false, mark: 0, asks: Set(), askq: List(),
  })

  // ---- what comes in, at any time -----------------------------------------------

  action newMap = {
    nondet n = NODES.oneOf()
    nondet kind = Set(HERE, THERE).oneOf()
    all {
      freeIds(node.get(n)) != Set(),
      node' = node.set(n, queued(node.get(n), kind, 0)),
    }
  }

  // tess_wc_log: logged in the open group, its page under writeback.
  action newPiece = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    val i = newId(s)
    val t = if (PIECE_OFF) { ...s, jobs: s.jobs.union(Set({ id: i, kind: PIECE, step: 0, reap: 0 })) }
      else queued(s, PIECE, 0)
    all {
      freeIds(s) != Set(), fits(s),
      node' = node.set(n, { ...t, fresh: s.fresh.union(Set(i)), group: s.group + 1 }),
    }
  }

  action newReap = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    val most = if (REAPS_LEAVE_ONE) DIR - 1 else DIR
    all {
      reaps(s).size() < most,
      node' = node.set(n, asked(s, REAP, if (reaps(s).contains(1)) 2 else 1)),
    }
  }

  // ---- what goes on -----------------------------------------------------------------

  // Each action's guard also says whether it can go on (`live`).
  def canStart(n: int): bool = node.get(n).queue.length() > 0 and on(node.get(n)) < WB
  action start = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canStart(n),
      node' = node.set(n, withStep({ ...s, queue: s.queue.tail() }, s.queue.head(), 1)),
    }
  }

  // A map is done: its group is written, and may have to be marked. The reap
  // that waited for it is done.
  pure def mapped(ns: int -> Node, n: int, j: Job, mark: int): int -> Node = {
    val s = without(ns.get(n), j.id)
    val o = ns.get(other(n))
    ns.set(n, if (s.mark == 0) { ...s, mark: mark } else s)
      .set(other(n), if (j.reap == 0) o else
        { ...o, asks: o.asks.filter(a => not(a.kind == REAP and a.id == j.reap)) })
  }

  def canMap(n: int, j: Job): bool = j.kind == HERE and j.step == 1 and fits(node.get(n))
  action mapHere = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    nondet mark = Set(0, HERE).oneOf()
    val s = node.get(n)
    all {
      canMap(n, j),
      node' = mapped(node.set(n, { ...s, group: s.group + 1 }), n, j, mark),
    }
  }

  def canAsk(j: Job): bool = j.kind == THERE and j.step == 1
  action askMap = {
    nondet n = NODES.oneOf()
    nondet j = node.get(n).jobs.oneOf()
    all {
      canAsk(j),
      node' = node.set(n, withStep(node.get(n), j.id, 2))
        .set(other(n), asked(node.get(other(n)), MAP, j.id)),
    }
  }

  def canServe(n: int): bool =
    node.get(n).askq.length() > 0 and node.get(n).asks.size() < DIR
  action serve = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canServe(n),
      node' = node.set(n, { ...s, askq: s.askq.tail(),
        asks: s.asks.union(Set({ ...s.askq.head(), step: 1 })) }),
    }
  }

  // The other node's map or mark, done here.
  def canAnswer(n: int, a: Ask): bool = a.kind != REAP and fits(node.get(n))
  action answer = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    nondet mark = Set(0, THERE).oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    val done = node.set(n, { ...s, group: s.group + 1, asks: s.asks.exclude(Set(a)) })
    val js = o.jobs.filter(j => j.id == a.id)
    all {
      canAnswer(n, a),
      node' = if (a.kind == MARK) done.set(other(n), { ...o, mark: 0 })
        else js.fold(done, (ns, j) => mapped(ns, other(n), j, mark)),
    }
  }

  // The revoke has the other node write back: a map of that node, here.
  def canFlush(n: int, a: Ask): bool =
    a.kind == REAP and a.step == 1 and freeIds(node.get(other(n))) != Set()
  action flush = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canFlush(n, a),
      node' = node
        .set(n, { ...s, asks: s.asks.exclude(Set(a)).union(Set({ ...a, step: 2 })) })
        .set(other(n), queued(node.get(other(n)), THERE, a.id)),
    }
  }

  def canMark(n: int): bool = node.get(n).mark == HERE and fits(node.get(n))
  action markHere = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all { canMark(n), node' = node.set(n, { ...s, mark: 0, group: s.group + 1 }) }
  }
  action askMark = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      s.mark == THERE,
      node' = node.set(n, { ...s, mark: 3 })
        .set(other(n), asked(node.get(other(n)), MARK, 0)),
    }
  }

  // By whoever waits for it, or every 5 s.
  def canCommit(n: int): bool = {
    val s = node.get(n)
    s.group > 0 and not(s.busy) and s.durable.size() < LOG
  }
  action commitBegin = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canCommit(n),
      node' = node.set(n, { ...s, busy: true, group: 0, going: s.fresh, fresh: Set() }),
    }
  }
  action commitEnd = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      s.busy,
      node' = node.set(n, { ...s, busy: false, durable: s.durable.union(s.going), going: Set() }),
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
    newMap, newPiece, newReap,
    start, mapHere, askMap, serve, answer, flush, markHere, askMark, commitBegin, commitEnd, home,
  }

  // ---- properties ---------------------------------------------------------------------

  // Whatever is under way, something of it can go on without anything new.
  val live = or {
    NODES.forall(n => {
      val s = node.get(n)
      s.jobs == Set() and s.mark == 0 and not(s.busy) and s.asks == Set() and s.askq == List()
    }),
    NODES.exists(n => {
      val s = node.get(n)
      or {
        s.busy, s.mark == THERE,
        canStart(n), canServe(n), canMark(n), canCommit(n),
        s.jobs.exists(j => canMap(n, j) or canAsk(j) or canHome(n, j)),
        s.asks.exists(a => canAnswer(n, a) or canFlush(n, a)),
      }
    }),
  }
  val bounded = NODES.forall(n => on(node.get(n)) <= WB and node.get(n).asks.size() <= DIR)
  val safe = live and bounded
}
