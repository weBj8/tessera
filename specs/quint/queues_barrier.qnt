// The barrier token, commits with missed-copy marks, metadata revokes, service
// works and flushes sharing the service queue (architecture §9.6, §11.10,
// §12.4). Checks the barrier acyclicity argument of `tess_core::queues::may_wait`
// that the static `stuck()` check omits.
//
// Two nodes, one worker per queue (with `RevokeBarrier` one-per-mount running
// beside `RevokeMeta`/`Service` when `BARRIER_ONE_PER_MOUNT` holds).
//
// The rules are switches; `check.sh rules` turns each off and must see `live`
// break.
module queues_barrier {
  pure val NODES = Set(1, 2)

  // Metadata token revokes wait for a running log write, never for a commit
  // being prepared (which may need metadata tokens for missed-copy marks).
  pure val REVOKE_SKIPS_COMMIT = true
  // A metadata revoke's own commit leaves out missed-copy marks.
  pure val REVOKE_SKIPS_MISSED = true
  // RevokeBarrier is one-per-mount, so it does not keep RevokeMeta off Service.
  pure val BARRIER_ONE_PER_MOUNT = true
  // Service works never wait for RevokeBarrier (`may_wait(Service, RevokeBarrier)`).
  pure val NO_SERVICE_BARRIER = true
  // Flushes run on their own queue, off Service.
  pure val FLUSHES_APART = true

  // Barrier modes held: 0 NL, 1 RO, 2 XW.
  pure val NL = 0
  pure val RO = 1
  pure val XW = 2

  // Request kinds.
  pure val META = 1
  pure val BARRIER = 2
  pure val SVC = 3
  pure val FLUSH = 4
  // `id`: for META, 1 = commit missed-copy mark, 2 = revoke-with-missed (only
  // when REVOKE_SKIPS_MISSED is false). `step`: 0 queued, 1 running, 2 waiting.
  type Ask = { kind: int, id: int, step: int }

  // Queues, numbered as in `tess_core::queues`.
  pure val Q_SERVICE = 6
  pure val Q_FLUSH = 7
  pure val QUEUES = Set(Q_SERVICE, Q_FLUSH)

  pure def queueOf(kind: int): int =
    if (kind == FLUSH) { if (FLUSHES_APART) Q_FLUSH else Q_SERVICE }
    else Q_SERVICE

  type Node = {
    // Barrier token held (NL/RO/XW) and desired (0 none, RO, XW).
    bar: int, wantBar: int,
    // Dirty metadata and missed-copy marks pending in the open group.
    dirty: bool, missed: bool,
    // Commit preparation: 0 none, 1 preparing, 2 waiting on peer META(1), 3 ready.
    commit: int,
    // Log write: 0 none, 1 asking FLUSH, 2 waiting on peer FLUSH, 3 flushed.
    log: int,
    // Requests of the other node, active and queued.
    asks: Set[Ask], askq: int -> List[Ask],
  }

  var node: int -> Node

  pure def other(n: int): int = 3 - n
  pure def hasAsk(s: Node, kind: int, id: int): bool =
    s.asks.exists(a => a.kind == kind and a.id == id) or
    QUEUES.exists(q => s.askq.get(q).select(a => a.kind == kind and a.id == id) != List())
  pure def asked(s: Node, kind: int, id: int): Node =
    if (hasAsk(s, kind, id)) s else
      { ...s, askq: s.askq.setBy(queueOf(kind), l => l.append({ kind: kind, id: id, step: 0 })) }
  pure def withAsk(s: Node, a: Ask, step: int): Node =
    { ...s, asks: s.asks.exclude(Set(a)).union(Set({ ...a, step: step })) }

  // Whether `a` occupies the shared worker of its queue (one-per-mount
  // RevokeBarrier has its own slot beside RevokeMeta/Service).
  pure def takesShared(a: Ask): bool =
    not(BARRIER_ONE_PER_MOUNT and a.kind == BARRIER)

  // Whether queue `q` on `s` has room for its head request.
  pure def canServeHead(s: Node, q: int): bool =
    if (s.askq.get(q).length() == 0) false
    else {
      val h = s.askq.get(q).head()
      if (BARRIER_ONE_PER_MOUNT and h.kind == BARRIER)
        not(s.asks.exists(a => a.kind == BARRIER))
      else
        s.asks.forall(a => queueOf(a.kind) != q or not(takesShared(a)))
    }

  action init = node' = NODES.mapBy(_ => {
    bar: NL, wantBar: 0, dirty: false, missed: false, commit: 0, log: 0,
    asks: Set(), askq: QUEUES.mapBy(_ => List()),
  })

  // ---- barrier acquisition and local mutations --------------------------------

  // Request Barrier(RO) or Barrier(XW).
  action wantBarrier = {
    nondet n = NODES.oneOf()
    nondet mode = Set(RO, XW).oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    val conflict = (mode == RO and o.bar == XW) or (mode == XW and o.bar > NL)
    val peerConflicts = (o.wantBar == RO and mode == XW) or (o.wantBar == XW and mode > NL)
    val s1 = { ...s, bar: mode }
    all {
      s.wantBar == 0, s.bar < mode,
      // Cannot upgrade to XW while already holding XW; a peer holding RO may
      // concurrently request XW even if a barrier revoke is already queued here.
      node' = if (not(conflict))
        node.set(n, if (peerConflicts) asked(s1, BARRIER, 0) else s1)
      else
        node.set(n, { ...s, wantBar: mode })
          .set(other(n), asked(o, BARRIER, 0)),
    }
  }

  def canGrantBar(n: int): bool = {
    val s = node.get(n)
    val o = node.get(other(n))
    s.wantBar > 0 and
    ((s.wantBar == RO and o.bar < XW) or (s.wantBar == XW and o.bar == NL))
  }
  action grantBarrier = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    // If peer still wants a conflicting barrier (e.g. both wanted XW), ask
    // for ours right away so the waiter keeps progressing.
    val peerConflicts = (o.wantBar == RO and s.wantBar == XW) or
      (o.wantBar == XW and s.wantBar > NL)
    val s1 = { ...s, bar: s.wantBar, wantBar: 0 }
    all {
      canGrantBar(n),
      node' = node.set(n, if (peerConflicts) asked(s1, BARRIER, 0) else s1),
    }
  }

  // Dirty metadata or record a missed copy while holding the barrier (§9.6).
  action mutate = {
    nondet n = NODES.oneOf()
    nondet miss = Set(true, false).oneOf()
    val s = node.get(n)
    all {
      s.bar > NL, not(hasAsk(s, BARRIER, 0)),
      (not(s.dirty) and not(miss)) or (not(s.missed) and miss),
      node' = node.set(n, { ...s, dirty: s.dirty or not(miss), missed: s.missed or miss }),
    }
  }

  // Queue a background service request (e.g., Flock/Open revoke, report, fence).
  action newService = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all { not(hasAsk(s, SVC, 0)), node' = node.set(n, asked(s, SVC, 0)) }
  }

  // ---- commits and log writes -------------------------------------------------

  action startCommit = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      s.commit == 0, s.dirty or s.missed, s.bar > NL,
      node' = node.set(n, { ...s, commit: 1 }),
    }
  }

  def canCommitAsk(n: int): bool =
    node.get(n).commit == 1 and node.get(n).missed
  action commitAskMeta = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canCommitAsk(n),
      node' = node.set(n, { ...s, commit: 2 })
        .set(other(n), asked(node.get(other(n)), META, 1)),
    }
  }

  def canCommitLog(n: int): bool = {
    val s = node.get(n)
    s.log == 0 and ((s.commit == 1 and not(s.missed)) or s.commit == 3)
  }
  action commitBeginLog = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canCommitLog(n),
      node' = node.set(n, { ...s, commit: 0, log: 1, dirty: false, missed: false }),
    }
  }

  def canLogAsk(n: int): bool = node.get(n).log == 1
  action logAskFlush = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canLogAsk(n),
      node' = node.set(n, { ...s, log: 2 })
        .set(other(n), asked(node.get(other(n)), FLUSH, 0)),
    }
  }

  def canLogEnd(n: int): bool = node.get(n).log == 3
  action logEnd = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      canLogEnd(n),
      node' = node.set(n, { ...s, log: 0 }),
    }
  }

  // ---- worker queues ----------------------------------------------------------

  def canServe(n: int, q: int): bool = canServeHead(node.get(n), q)
  action serve = {
    nondet n = NODES.oneOf()
    nondet q = QUEUES.oneOf()
    val s = node.get(n)
    val h = s.askq.get(q).head()
    all {
      canServe(n, q),
      node' = node.set(n, { ...s,
        askq: s.askq.setBy(q, l => l.tail()),
        asks: s.asks.union(Set({ ...h, step: 1 })),
      }),
    }
  }

  // RevokeMeta: skips missed-copy marks and waits for running log only.
  def canMetaAskMissed(n: int, a: Ask): bool =
    not(REVOKE_SKIPS_MISSED) and a.kind == META and a.step == 1 and node.get(n).missed
  action metaAskMissed = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    all {
      canMetaAskMissed(n, a),
      node' = node.set(n, withAsk(node.get(n), a, 2))
        .set(other(n), asked(node.get(other(n)), META, 2)),
    }
  }

  def canMetaLog(n: int, a: Ask): bool = {
    val s = node.get(n)
    a.kind == META and (a.step == 1 or a.step == 3) and
    (REVOKE_SKIPS_MISSED or not(s.missed)) and
    (REVOKE_SKIPS_COMMIT or s.commit == 0) and
    s.dirty and s.log == 0
  }
  action metaStartLog = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canMetaLog(n, a),
      node' = node.set(n, { ...s, log: 1, dirty: false }),
    }
  }

  def canMetaGive(n: int, a: Ask): bool = {
    val s = node.get(n)
    a.kind == META and (a.step == 1 or a.step == 3) and
    (REVOKE_SKIPS_MISSED or not(s.missed)) and
    (REVOKE_SKIPS_COMMIT or s.commit == 0) and
    not(s.dirty) and s.log == 0
  }
  action metaGive = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      canMetaGive(n, a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) })
        .set(other(n), if (a.id == 1)
          { ...o, commit: if (o.commit == 2) 3 else o.commit }
        else
          { ...o, asks: o.asks.map(x => if (x.kind == META and x.step == 2) { ...x, step: 3 } else x) }),
    }
  }

  // RevokeBarrier: drains missed-copy marks via Commit, commits dirty units,
  // then drops the barrier to NL.
  def canBarrierDrain(n: int, a: Ask): bool = {
    val s = node.get(n)
    a.kind == BARRIER and a.step == 1 and s.commit == 0 and s.missed
  }
  action barrierDrainMissed = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canBarrierDrain(n, a),
      node' = node.set(n, { ...s, commit: 1 }),
    }
  }

  def canBarrierLog(n: int, a: Ask): bool = {
    val s = node.get(n)
    a.kind == BARRIER and a.step == 1 and s.commit == 0 and
    not(s.missed) and s.dirty and s.log == 0
  }
  action barrierStartLog = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canBarrierLog(n, a),
      node' = node.set(n, { ...s, log: 1, dirty: false }),
    }
  }

  def canBarrierGive(n: int, a: Ask): bool = {
    val s = node.get(n)
    a.kind == BARRIER and a.step == 1 and s.commit == 0 and s.log == 0 and
    not(s.dirty) and not(s.missed)
  }
  action barrierGive = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      canBarrierGive(n, a),
      node' = node.set(n, { ...s, bar: NL, asks: s.asks.exclude(Set(a)) })
        .set(other(n), { ...o, asks: o.asks.map(x =>
          if (x.kind == SVC and x.step == 2) { ...x, step: 3 } else x) }),
    }
  }

  // Service work on Q_SERVICE. Only waits on RevokeBarrier when
  // NO_SERVICE_BARRIER is switched off.
  action serviceWaitBarrier = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      not(NO_SERVICE_BARRIER), a.kind == SVC, a.step == 1,
      s.bar == NL, o.bar == XW,
      node' = node.set(n, withAsk(s, a, 2))
        .set(other(n), asked(o, BARRIER, 0)),
    }
  }

  def canServiceDone(a: Ask): bool =
    a.kind == SVC and (a.step == 1 or a.step == 3)
  action serviceDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canServiceDone(a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) }),
    }
  }

  def canFlushed(a: Ask): bool = a.kind == FLUSH
  action flushed = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      canFlushed(a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) })
        .set(other(n), { ...o, log: if (o.log == 2) 3 else o.log }),
    }
  }

  action step = any {
    wantBarrier, grantBarrier, mutate, newService,
    startCommit, commitAskMeta, commitBeginLog, logAskFlush, logEnd,
    serve, metaAskMissed, metaStartLog, metaGive,
    barrierDrainMissed, barrierStartLog, barrierGive,
    serviceWaitBarrier, serviceDone, flushed,
  }

  // ---- properties -------------------------------------------------------------

  // Mutual exclusion of the barrier token.
  val excl = not(
    (node.get(1).bar == XW and node.get(2).bar > NL) or
    (node.get(2).bar == XW and node.get(1).bar > NL)
  )

  // Whatever work or barrier wait is under way, something can progress without
  // any new external request.
  val live = or {
    NODES.forall(n => {
      val s = node.get(n)
      s.wantBar == 0 and s.commit == 0 and s.log == 0 and s.asks == Set() and
        QUEUES.forall(q => s.askq.get(q) == List())
    }),
    NODES.exists(n => {
      val s = node.get(n)
      or {
        canGrantBar(n), canCommitAsk(n), canCommitLog(n), canLogAsk(n), canLogEnd(n),
        QUEUES.exists(q => canServe(n, q)),
        s.asks.exists(a =>
          canMetaAskMissed(n, a) or canMetaLog(n, a) or canMetaGive(n, a) or
          canBarrierDrain(n, a) or canBarrierLog(n, a) or canBarrierGive(n, a) or
          canServiceDone(a) or canFlushed(a)),
      }
    }),
  }

  val safe = excl and live
}
