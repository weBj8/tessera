// The token protocol of one whole key (architecture §9.3, §9.4, §9.5): a
// token server, the nodes' token caches, requests, revokes, and tokens given
// back unasked. `crates/tess-mbt` replays this module's traces on `TokServer`,
// `TokClient` and `Acquire` and compares the state after every step.
//
// Messages of one node to the server arrive in the order sent (one
// connection); every other message arrives in any order.
module tokens {
  // Modes: 0 none (NL), 1 shared (RO), 2 exclusive (XW).
  pure val NODES = Set(1, 2)
  pure val THREADS = Set(1, 2)
  pure val WAITER_BUDGET = 64
  // `TokRevokeReply::seq` of a holder with nothing held and nothing asked for.
  pure val NOTHING = -1

  type Held = { mode: int, seq: int, pins: int, revoking: bool }
  type Entry = { mode: int, seq: int }
  type Waiter = { node: int, mode: int, budget: int, rounds: int }
  type Reply = { from: int, ticket: int, kept: int, seq: int }
  type Op = {
    node: int, th: int, mode: int,
    // sent, granted, busy, denied (the reply is under way), revoking,
    // install (the grant waits for the mount's lock), dead (timed out).
    phase: str,
    // The reply: mode and seq granted, or the ticket and holders to revoke.
    gotMode: int, gotSeq: int, ticket: int, asked: Set[int],
    // Holders at work on this round's revoke with the mode they will keep.
    begun: int -> int,
    replies: Set[Reply],
  }
  // A relinquish names the grant given back.
  type Msg = Acquire({ op: int, replies: Set[Reply] }) | Relinquish(int)

  var holders: int -> Entry
  var waiter: Waiter
  var last: int
  var held: int -> Held
  var givenUp: int -> int
  var inflight: int -> int
  // The mode each thread has pinned (0: none).
  var pinned: (int, int) -> int
  var ops: int -> Op
  var nextOp: int
  var toServer: int -> List[Msg]

  pure def covers(a: int, b: int): bool = a >= b
  pure def compatible(a: int, b: int): bool = a == 0 or b == 0 or (a == 1 and b == 1)
  pure def keepFor(want: int): int = if (want == 2) 0 else 1
  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure val NO_WAITER: Waiter = { node: 0, mode: 0, budget: 0, rounds: 0 }
  pure val NOT_HELD: Held = { mode: 0, seq: 0, pins: 0, revoking: false }

  def busyThread(n: int, t: int): bool =
    pinned.get((n, t)) > 0 or
    ops.keys().exists(o => ops.get(o).phase != "dead" and ops.get(o).node == n and ops.get(o).th == t)

  action init = all {
    holders' = Map(),
    waiter' = NO_WAITER,
    last' = 0,
    held' = NODES.mapBy(n => NOT_HELD),
    givenUp' = NODES.mapBy(n => 0),
    inflight' = NODES.mapBy(n => 0),
    pinned' = tuples(NODES, THREADS).mapBy(x => 0),
    ops' = Map(),
    nextOp' = 1,
    toServer' = NODES.mapBy(n => List()),
  }

  // ---- threads ----------------------------------------------------------

  action pin = {
    nondet node = NODES.oneOf()
    nondet th = THREADS.oneOf()
    nondet mode = Set(1, 2).oneOf()
    val h = held.get(node)
    all {
      not(busyThread(node, th)),
      not(h.revoking), covers(h.mode, mode),
      held' = held.set(node, { ...h, pins: h.pins + 1 }),
      pinned' = pinned.set((node, th), mode),
      holders' = holders, waiter' = waiter, last' = last, givenUp' = givenUp,
      inflight' = inflight, ops' = ops, nextOp' = nextOp, toServer' = toServer,
    }
  }

  action unpin = {
    nondet node = NODES.oneOf()
    nondet th = THREADS.oneOf()
    val h = held.get(node)
    all {
      pinned.get((node, th)) > 0,
      held' = held.set(node, { ...h, pins: h.pins - 1 }),
      pinned' = pinned.set((node, th), 0),
      holders' = holders, waiter' = waiter, last' = last, givenUp' = givenUp,
      inflight' = inflight, ops' = ops, nextOp' = nextOp, toServer' = toServer,
    }
  }

  action ask = {
    nondet node = NODES.oneOf()
    nondet th = THREADS.oneOf()
    nondet mode = Set(1, 2).oneOf()
    val h = held.get(node)
    all {
      not(busyThread(node, th)),
      not(h.revoking), not(covers(h.mode, mode)),
      ops' = ops.put(nextOp, {
        node: node, th: th, mode: mode, phase: "sent",
        gotMode: 0, gotSeq: 0, ticket: 0, asked: Set(), begun: Map(), replies: Set(),
      }),
      nextOp' = nextOp + 1,
      inflight' = inflight.set(node, inflight.get(node) + 1),
      toServer' = toServer.set(node,
        toServer.get(node).append(Acquire({ op: nextOp, replies: Set() }))),
      holders' = holders, waiter' = waiter, last' = last, held' = held,
      givenUp' = givenUp, pinned' = pinned,
    }
  }

  // ---- server (TokShard::acquire_key, relinquish_key) ---------------------

  pure def applyReply(hs: int -> Entry, from: int, r: Reply): int -> Entry =
    if (r.from == from or not(hs.keys().contains(r.from))) hs
    else {
      val h = hs.get(r.from)
      if (h.seq != r.seq and h.seq > r.ticket and r.seq != NOTHING) hs
      else if (h.seq > r.ticket and r.seq == NOTHING) hs
      else if (r.kept == 0) hs.keys().exclude(Set(r.from)).mapBy(n => hs.get(n))
      else hs.set(r.from, { mode: r.kept, seq: if (r.seq > 0) r.seq else h.seq })
    }

  action serve = {
    nondet node = NODES.oneOf()
    val q = toServer.get(node)
    all {
      q.length() > 0,
      toServer' = toServer.set(node, q.tail()),
      held' = held, givenUp' = givenUp, inflight' = inflight, pinned' = pinned, nextOp' = nextOp,
      match q.head() {
        | Relinquish(seq) => {
            val later = holders.keys().contains(node) and holders.get(node).seq > seq
            all {
              holders' = if (later) holders
                else holders.keys().exclude(Set(node)).mapBy(n => holders.get(n)),
              waiter' = if (not(later) and waiter.node == node) NO_WAITER else waiter,
              last' = last, ops' = ops,
            }
          }
        | Acquire(a) => {
            val op = ops.get(a.op)
            val hs = a.replies.fold(holders, (acc, r) => applyReply(acc, node, r))
            val conflicting = hs.keys().filter(n => n != node and not(compatible(hs.get(n).mode, op.mode)))
            val holds = hs.keys().contains(node) and covers(hs.get(node).mode, op.mode)
            val barred = waiter.node != 0 and waiter.node != node
              and not(compatible(waiter.mode, op.mode)) and not(holds and waiter.rounds <= 1)
            val w = if (barred) NO_WAITER else waiter
            def answered(o) = if (op.phase == "dead") ops else ops.set(a.op, o)
            if (barred and waiter.budget > 0) all {
              holders' = hs,
              waiter' = { ...waiter, budget: waiter.budget - 1 },
              last' = last,
              ops' = answered({ ...op, phase: "denied" }),
            } else if (conflicting == Set()) {
              val m = if (holds) hs.get(node).mode else op.mode
              all {
                holders' = hs.put(node, { mode: m, seq: last + 1 }),
                waiter' = if (w.node == node) NO_WAITER else w,
                last' = last + 1,
                ops' = answered({ ...op, phase: "granted", gotMode: m, gotSeq: last + 1 }),
              }
            } else all {
              holders' = hs,
              waiter' = if (w.node == node) { ...w, rounds: w.rounds + 1 }
                else if (w.node == 0) { node: node, mode: op.mode, budget: WAITER_BUDGET, rounds: 1 }
                else w,
              last' = last,
              ops' = answered({ ...op, phase: "busy", ticket: last, asked: conflicting,
                begun: Map(), replies: Set() }),
            }
          }
      }
    }
  }

  // ---- requester (Acquire) -------------------------------------------------

  action hear = {
    nondet op = ops.keys().oneOf()
    val o = ops.get(op)
    all {
      Set("granted", "busy", "denied").contains(o.phase),
      ops' = if (o.phase == "denied") ops.keys().exclude(Set(op)).mapBy(i => ops.get(i))
        else ops.set(op, { ...o, phase: if (o.phase == "granted") "install" else "revoking" }),
      inflight' = if (o.phase == "denied") inflight.set(o.node, inflight.get(o.node) - 1) else inflight,
      holders' = holders, waiter' = waiter, last' = last, held' = held, givenUp' = givenUp,
      pinned' = pinned, nextOp' = nextOp, toServer' = toServer,
    }
  }

  // Every holder answered: ask again, with their answers.
  action askAgain = {
    nondet op = ops.keys().oneOf()
    val o = ops.get(op)
    all {
      o.phase == "revoking", o.replies.map(r => r.from) == o.asked,
      ops' = ops.set(op, { ...o, phase: "sent" }),
      toServer' = toServer.set(o.node,
        toServer.get(o.node).append(Acquire({ op: op, replies: o.replies }))),
      holders' = holders, waiter' = waiter, last' = last, held' = held, givenUp' = givenUp,
      inflight' = inflight, pinned' = pinned, nextOp' = nextOp,
    }
  }

  // The grant goes into the node's cache (LocalTokBucket::granted_at).
  action install = {
    nondet op = ops.keys().oneOf()
    val o = ops.get(op)
    val h = held.get(o.node)
    val late = givenUp.get(o.node) > 0 and o.gotSeq <= givenUp.get(o.node)
    val newer = o.gotSeq > h.seq or (o.gotSeq == h.seq and not(covers(h.mode, o.gotMode)))
    all {
      o.phase == "install",
      held' = if (late or not(newer)) held
        else held.set(o.node, { ...h, mode: o.gotMode, seq: o.gotSeq }),
      givenUp' = if (late) givenUp else givenUp.set(o.node, 0),
      ops' = ops.keys().exclude(Set(op)).mapBy(i => ops.get(i)),
      inflight' = inflight.set(o.node, inflight.get(o.node) - 1),
      holders' = holders, waiter' = waiter, last' = last, pinned' = pinned,
      nextOp' = nextOp, toServer' = toServer,
    }
  }

  // The caller gave up waiting: whatever was sent for it still arrives.
  action timeout = {
    nondet op = ops.keys().oneOf()
    val o = ops.get(op)
    all {
      Set("sent", "granted", "busy", "denied", "revoking").contains(o.phase),
      ops' = ops.set(op, { ...o, phase: "dead" }),
      inflight' = inflight.set(o.node, inflight.get(o.node) - 1),
      holders' = holders, waiter' = waiter, last' = last, held' = held, givenUp' = givenUp,
      pinned' = pinned, nextOp' = nextOp, toServer' = toServer,
    }
  }

  // ---- holder of a revoke ---------------------------------------------------

  def answerOf(n: int, kept: int, seq: int, ticket: int): Reply =
    { from: n, ticket: ticket, kept: kept,
      seq: if (seq == 0 and kept == 0 and inflight.get(n) == 0) NOTHING else seq }

  // The revoke of request `op` reaches a holder. One that holds nothing
  // answers at once.
  action revokeBegin = {
    nondet op = ops.keys().oneOf()
    nondet node = NODES.oneOf()
    val o = ops.get(op)
    val h = held.get(node)
    all {
      Set("revoking", "dead").contains(o.phase),
      o.asked.contains(node),
      not(o.begun.keys().contains(node)), not(o.replies.exists(r => r.from == node)),
      not(h.revoking), h.pins == 0,
      if (h.mode == 0) all {
        held' = held,
        givenUp' = givenUp.set(node, imax(givenUp.get(node), o.ticket)),
        ops' = ops.set(op, { ...o, replies: o.replies.union(Set(answerOf(node, 0, 0, o.ticket))) }),
      } else all {
        held' = held.set(node, { ...h, revoking: true }),
        givenUp' = givenUp,
        ops' = ops.set(op, { ...o, begun: o.begun.put(node, imin(h.mode, keepFor(o.mode))) }),
      },
      holders' = holders, waiter' = waiter, last' = last, inflight' = inflight,
      pinned' = pinned, nextOp' = nextOp, toServer' = toServer,
    }
  }

  action revokeEnd = {
    nondet op = ops.keys().oneOf()
    nondet node = NODES.oneOf()
    val o = ops.get(op)
    val h = held.get(node)
    all {
      o.begun.keys().contains(node),
      val kept = o.begun.get(node)
      val gone = imin(h.mode, kept) == 0
      all {
        held' = held.set(node, if (gone) NOT_HELD else { ...h, mode: imin(h.mode, kept), revoking: false }),
        givenUp' = givenUp.set(node,
          imax(imax(givenUp.get(node), if (gone) h.seq else 0), o.ticket)),
        ops' = ops.set(op, { ...o,
          begun: o.begun.keys().exclude(Set(node)).mapBy(n => o.begun.get(n)),
          replies: o.replies.union(Set(answerOf(node, kept, h.seq, o.ticket))) }),
      },
      holders' = holders, waiter' = waiter, last' = last, inflight' = inflight,
      pinned' = pinned, nextOp' = nextOp, toServer' = toServer,
    }
  }

  // Given back unasked (LocalTokBucket::shed: reclaim, freed records).
  def canShed(n: int): bool = {
    val h = held.get(n)
    h.pins == 0 and not(h.revoking) and (h.mode == 2 or (h.mode == 1 and inflight.get(n) == 0))
  }

  action shed = {
    nondet node = NODES.oneOf()
    val h = held.get(node)
    all {
      canShed(node),
      held' = held.set(node, NOT_HELD),
      givenUp' = givenUp.set(node, imax(givenUp.get(node), h.seq)),
      toServer' = toServer.set(node, toServer.get(node).append(Relinquish(h.seq))),
      holders' = holders, waiter' = waiter, last' = last, inflight' = inflight,
      pinned' = pinned, ops' = ops, nextOp' = nextOp,
    }
  }

  // ---- what must be turned down ---------------------------------------------
  // Nothing changes in the model. The replay asks the code all the same, and
  // the code must refuse: without these, code that allows more than the model
  // would pass.

  action unchanged = all {
    holders' = holders, waiter' = waiter, last' = last, held' = held, givenUp' = givenUp,
    inflight' = inflight, pinned' = pinned, ops' = ops, nextOp' = nextOp, toServer' = toServer,
  }

  action pinRefused = {
    nondet node = NODES.oneOf()
    nondet mode = Set(1, 2).oneOf()
    all { held.get(node).revoking or not(covers(held.get(node).mode, mode)), unchanged }
  }

  action shedRefused = {
    nondet node = NODES.oneOf()
    all { not(canShed(node)), unchanged }
  }

  action revokeWaits = {
    nondet node = NODES.oneOf()
    all { held.get(node).revoking or held.get(node).pins > 0, unchanged }
  }

  action step = any {
    pin, unpin, ask, serve, hear, askAgain, install, timeout, revokeBegin, revokeEnd, shed,
    pinRefused, shedRefused, revokeWaits,
  }

  // The same with few requests: every state can be visited (`quint verify`).
  pure val FEW = 3
  action askFew = all { nextOp <= FEW, ask }
  action stepFew = any {
    pin, unpin, askFew, serve, hear, askAgain, install, timeout, revokeBegin, revokeEnd, shed,
  }

  // ---- properties ------------------------------------------------------------

  // No two nodes hold the key in conflicting modes.
  val exclusive = NODES.forall(a => NODES.forall(b =>
    a == b or compatible(held.get(a).mode, held.get(b).mode)))

  // The server knows of every token a node trusts.
  val known = NODES.forall(n => held.get(n).mode == 0 or
    (holders.keys().contains(n) and holders.get(n).mode >= held.get(n).mode))

  val safe = exclusive and known
}
