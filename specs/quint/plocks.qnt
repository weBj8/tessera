// POSIX locks whose home moves between managers (architecture §9.7, §11.9,
// §15.2): a lock has no grant sequence, so what tells an answer of an earlier
// home from one that counts is the view its request was sent in.
// `crates/tess-mbt` replays this module's traces on `Services`, `TokShard`
// and `HeldLocks`.
//
// A request may get no answer (a timeout, a lost connection) and still reach
// its home later, after others of its node. A home takes no request older than
// one it has handled, and a node that does not know what its home has for it
// tells the home what it holds until it is answered.
//
// One lock, exclusive, one owner per node. No node fails and no mount withdraws:
// see `plock_failures.qnt`, and `plock_order.qnt` for several owners.
module plocks {
  pure val NODES = Set(1, 2)
  // The file system manager, a third node: it takes one view after the other,
  // and a rebuild waits for its word at the same view (§15.2).
  pure val FSM = 3
  pure val VIEWS = 4
  // Requests without an answer that a node has under way at once.
  pure val LATE = 2

  type Shard = {
    serves: bool,
    // Members whose report the rebuild waits for.
    pending: Set[int],
    holders: Set[int],
  }
  // A node's request to set or clear the lock. `view`: the one it was sent
  // in. sent; ok, busy, refused: the answer is under way, or was heard and is
  // not acted on yet.
  // lost: one like it, sent before, got no answer that says what it did.
  type Req = { phase: str, on: bool, view: int, to: int, lost: bool }
  // One nobody waits for. `passed`: its home has handled a later one.
  type Late = { on: bool, view: int, to: int, passed: bool }
  pure val IDLE: Req = { phase: "idle", on: false, view: 0, to: 0, lost: false }

  // The home of the lock in each view, from 1.
  var homes: List[int]
  var view: int -> int
  var shards: int -> Shard
  // Nodes whose user has the lock. One that clears it has it no more when it
  // asks for that, not when the answer comes.
  var held: Set[int]
  // Nodes that have it in the table they report from (`HeldLocks`).
  var kept: Set[int]
  // Nodes that do not know what their home has for them.
  var unsure: Set[int]
  var reqs: int -> Req
  // Oldest first.
  var late: int -> List[Late]
  // The view of the last home each node reported to.
  var floor: int -> int

  pure def imax(a: int, b: int): int = if (a > b) a else b
  def homeAt(e: int): int = homes.nth(e - 1)

  action init = all {
    homes' = List(1),
    view' = Map(1 -> 1, 2 -> 1, FSM -> 1),
    shards' = NODES.mapBy(n => { serves: n == 1, pending: Set(), holders: Set() }),
    held' = Set(),
    kept' = Set(),
    unsure' = Set(),
    late' = NODES.mapBy(_ => List()),
    reqs' = NODES.mapBy(_ => IDLE),
    floor' = Map(1 -> 1, 2 -> 1, FSM -> 1),
  }

  action newHome(most: int): bool = {
    nondet h = NODES.oneOf()
    all {
      homes.length() < most,
      homes' = homes.append(h),
      view' = view, shards' = shards, held' = held, kept' = kept, unsure' = unsure, reqs' = reqs, late' = late, floor' = floor,
    }
  }

  // A home that passed over a view starts anew: another one may have been
  // the home in it.
  action install = {
    nondet n = NODES.oneOf()
    nondet e = 2.to(VIEWS).oneOf()
    all {
      e > view.get(n), e <= homes.length(),
      val s = shards.get(n)
      val now =
        if (homeAt(e) != n) { serves: false, pending: Set(), holders: Set() }
        else if (s.serves and e == view.get(n) + 1) s
        else { serves: true, pending: NODES.union(Set(FSM)), holders: Set() }
      shards' = shards.set(n, now),
      view' = view.set(n, e),
      homes' = homes, held' = held, kept' = kept, unsure' = unsure, reqs' = reqs, late' = late, floor' = floor,
    }
  }

  action installFsm = all {
    view.get(FSM) < homes.length(),
    view' = view.setBy(FSM, e => e + 1),
    homes' = homes, shards' = shards, held' = held, kept' = kept, unsure' = unsure, reqs' = reqs, late' = late, floor' = floor,
  }

  // Member `m` tells home `n` what it holds.
  action report = {
    nondet n = NODES.oneOf()
    nondet m = NODES.union(Set(FSM)).oneOf()
    val s = shards.get(n)
    all {
      s.pending.contains(m),
      view.get(m) <= view.get(n),
      m == FSM implies view.get(m) == view.get(n),
      shards' = shards.set(n, { ...s,
        pending: s.pending.exclude(Set(m)),
        holders: if (kept.contains(m)) s.holders.union(Set(m)) else s.holders }),
      floor' = floor.set(m, imax(floor.get(m), view.get(n))),
      homes' = homes, view' = view, held' = held, kept' = kept, unsure' = unsure, reqs' = reqs, late' = late,
    }
  }

  // Set the lock, or clear it; or, not knowing what the home has, tell it.
  action ask = {
    nondet n = NODES.oneOf()
    nondet on = Set(true, false).oneOf()
    all {
      reqs.get(n).phase == "idle",
      on != kept.contains(n) or unsure.contains(n),
      reqs' = reqs.set(n, { phase: "sent", on: on, view: view.get(n), to: homeAt(view.get(n)), lost: false }),
      held' = if (on) held else held.exclude(Set(n)),
      homes' = homes, view' = view, shards' = shards, kept' = kept, unsure' = unsure, late' = late, floor' = floor,
    }
  }

  // What home `s` at view `at` answers to a request of node `n`.
  pure def answer(s: Shard, at: int, n: int, on: bool, sent: int): str =
    if (sent != at or not(s.serves) or s.pending != Set()) "refused"
    else if (on and s.holders.exclude(Set(n)) != Set()) "busy"
    else "ok"

  pure def after(s: Shard, a: str, n: int, on: bool): Shard =
    if (a != "ok") s
    else { ...s, holders: if (on) s.holders.union(Set(n)) else s.holders.exclude(Set(n)) }

  // The first `k` of `l` at home `h` are older than what it handled now.
  pure def pass(l: List[Late], h: int, k: int): List[Late] =
    range(0, l.length()).foldl(List(), (acc, i) =>
      acc.append({ ...l[i], passed: l[i].passed or (i < k and l[i].to == h) }))

  action serve = {
    nondet n = NODES.oneOf()
    val r = reqs.get(n)
    all {
      r.phase == "sent",
      val a = answer(shards.get(r.to), view.get(r.to), n, r.on, r.view)
      all {
        reqs' = reqs.set(n, { ...r, phase: a }),
        shards' = shards.setBy(r.to, s => after(s, a, n, r.on)),
        late' = if (a == "refused") late
                else late.setBy(n, l => pass(l, r.to, l.length())),
      },
      homes' = homes, view' = view, held' = held, kept' = kept, unsure' = unsure, floor' = floor,
    }
  }

  // What goes on its way without anybody waiting for it.
  def leave(n: int, r: Req): List[Late] =
    if (r.phase != "sent") late.get(n)
    else late.get(n).append({ on: r.on, view: r.view, to: r.to, passed: false })

  // The answer does not come, and the node does not wait any longer. It goes
  // by the weaker of what it had and what it asked for: that its home cannot
  // have given to another.
  action noAnswer(most: int): bool = {
    nondet n = NODES.oneOf()
    val r = reqs.get(n)
    all {
      r.phase != "idle",
      r.phase == "sent" implies late.get(n).length() < most,
      reqs' = reqs.set(n, IDLE),
      kept' = if (r.on) kept else kept.exclude(Set(n)),
      unsure' = unsure.union(Set(n)),
      late' = late.set(n, leave(n, r)),
      homes' = homes, view' = view, shards' = shards, held' = held, floor' = floor,
    }
  }

  // Nor this time, or it was none that counts: the node asks once more.
  action again(most: int): bool = {
    nondet n = NODES.oneOf()
    val r = reqs.get(n)
    all {
      Set("sent", "ok", "refused").contains(r.phase),
      r.phase == "sent" implies late.get(n).length() < most,
      r.phase == "ok" implies r.view < floor.get(n),
      reqs' = reqs.set(n, { phase: "sent", on: r.on, view: view.get(n), to: homeAt(view.get(n)),
                            lost: r.lost or r.phase != "refused" }),
      late' = late.set(n, leave(n, r)),
      homes' = homes, view' = view, shards' = shards, held' = held, kept' = kept, unsure' = unsure,
      floor' = floor,
    }
  }

  // It arrives, or is lost.
  action serveLate = {
    nondet n = NODES.oneOf()
    nondet i = 0.to(LATE - 1).oneOf()
    nondet lost = Set(true, false).oneOf()
    all {
      i < late.get(n).length(),
      val l = late.get(n)
      val r = l[i]
      val a = if (lost or r.passed) "refused"
              else answer(shards.get(r.to), view.get(r.to), n, r.on, r.view)
      val p = if (a == "refused") l else pass(l, r.to, i)
      all {
        shards' = shards.setBy(r.to, s => after(s, a, n, r.on)),
        late' = late.set(n, p.slice(0, i).concat(p.slice(i + 1, p.length()))),
      },
      homes' = homes, view' = view, held' = held, kept' = kept, unsure' = unsure, reqs' = reqs, floor' = floor,
    }
  }

  // The node acts on the answer. One of a home before the last it reported to
  // does not count, and is as none. A conflict tells that none of the requests
  // before was granted, or will be.
  action hear = {
    nondet n = NODES.oneOf()
    val r = reqs.get(n)
    val counts = r.phase == "ok" and r.view >= floor.get(n)
    val open = r.phase == "ok" or (r.phase == "refused" and (r.lost or not(r.on)))
    all {
      Set("ok", "busy", "refused").contains(r.phase),
      reqs' = reqs.set(n, IDLE),
      held' = if (counts and r.on and not(kept.contains(n))) held.union(Set(n)) else held,
      kept' = if (counts and r.on) kept.union(Set(n))
              else if (r.on) kept
              else kept.exclude(Set(n)),
      unsure' = if (counts) unsure.exclude(Set(n))
                else if (open) unsure.union(Set(n))
                else unsure,
      homes' = homes, view' = view, shards' = shards, late' = late, floor' = floor,
    }
  }

  action others = any { install, installFsm, report, ask, serve, serveLate, hear }
  action step = any { newHome(VIEWS), noAnswer(LATE), again(LATE), others }
  // Few enough states for every check.
  action stepFew = any { newHome(3), noAnswer(1), again(1), others }

  // ---- properties ---------------------------------------------------------------

  val exclusive = held.size() <= 1

  // The newest home, its table rebuilt, knows of every lock held, and of none
  // that is not, but for nodes that know they have to tell it.
  val known = {
    val h = homeAt(homes.length())
    val s = shards.get(h)
    (view.get(h) == homes.length() and s.pending == Set()) implies
      NODES.forall(n => kept.contains(n) != s.holders.contains(n) implies
        (unsure.contains(n) or reqs.get(n).phase != "idle"))
  }

  // A node that tells its home of a lock it holds is never refused it.
  val restorable = NODES.forall(n => reqs.get(n).phase == "busy" implies not(kept.contains(n)))

  val safe = exclusive and known and restorable
}
