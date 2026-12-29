// Journal recovery, NSD view-drain fencing, NsdSettle, small/large NSD queues,
// and background orphan reclamation (architecture §11.10, §13.5, §14.4, §15.1).
//
// Two nodes (one worker per queue): each node serves NSD reads/writes, drains
// removed peers' requests (`fence_drain` on `Service`), answers `INFO`/`SETTLE`
// (`Flush`), and replays failed nodes' journals (`Recover`).
//
// The rules are switches; `check.sh rules` turns each off and must see `live`
// break.
module queues_recovery {
  pure val NODES = Set(1, 2)
  // Two failed peers whose journals may need recovery on a manager.
  pure val FAILED = Set(1, 2)

  // Recovery runs on its own queue, off Service (where fence_drain runs).
  pure val RECOVER_APART = true
  // Flush / INFO / SETTLE runs on its own queue, off the NSD queues.
  pure val FLUSH_OFF_NSD = true
  // Service (fence_drain) runs on its own queue, off the NSD queues.
  pure val SERVICE_OFF_NSD = true
  // Orphans found by recovery are freed off the recovery queue (tm.maint_wq),
  // so freeing does not block behind another failed node's queued recovery.
  pure val ORPHANS_OFF_RECOVER = true

  // Work kinds.
  pure val NSD_S = 1       // NsdSmall
  pure val NSD_L = 2       // NsdLarge
  pure val SETTLE = 3      // Flush (TESS_SERVE_SETTLE: waits for active NSD write)
  pure val INFO = 4        // Flush (TESS_SERVE_INFO: checks local fence_drain)
  pure val FENCE = 5       // Service (fence_drain: waits for active NSD writes)
  pure val RECOVER = 6     // Recover (waits for local FENCE, remote INFO, NSD I/O)
  // `id`: for RECOVER, which failed peer (1 or 2); for SETTLE/INFO, 0.
  // `step`: 0 queued, 1 running, 2 waiting on remote INFO / NSD / token.
  type Ask = { kind: int, id: int, step: int }

  // Queues, numbered as in `tess_core::queues`.
  pure val Q_SERVICE = 6
  pure val Q_FLUSH = 7
  pure val Q_NSD_SMALL = 8
  pure val Q_NSD_LARGE = 9
  pure val Q_RECOVERY = 10
  pure val QUEUES = Set(Q_SERVICE, Q_FLUSH, Q_NSD_SMALL, Q_NSD_LARGE, Q_RECOVERY)

  pure def queueOf(kind: int): int =
    if (kind == NSD_S) Q_NSD_SMALL
    else if (kind == NSD_L) Q_NSD_LARGE
    else if (kind == SETTLE or kind == INFO) { if (FLUSH_OFF_NSD) Q_FLUSH else Q_NSD_LARGE }
    else if (kind == FENCE) { if (SERVICE_OFF_NSD) Q_SERVICE else Q_NSD_LARGE }
    else { if (RECOVER_APART) Q_RECOVERY else Q_SERVICE }

  type Node = {
    // Whether local NSD fence_drain has completed for the current view.
    fenced: bool,
    // Failed peers already recovered by this node (releasing their tokens).
    recovered: Set[int],
    // Orphan-reclaim work handed off to background maint_wq (waiting on token
    // of failed peer `id` until recovered).
    orphans: Set[int],
    // Active and queued works on the ruled queues.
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

  // Whether any NSD write is queued or running on `s`.
  pure def nsdActive(s: Node): bool =
    s.asks.exists(a => a.kind == NSD_S or a.kind == NSD_L) or
    QUEUES.exists(q => s.askq.get(q).select(a => a.kind == NSD_S or a.kind == NSD_L) != List())

  action init = node' = NODES.mapBy(_ => {
    fenced: true, recovered: Set(), orphans: Set(),
    asks: Set(), askq: QUEUES.mapBy(_ => List()),
  })

  // ---- incoming requests ------------------------------------------------------

  // An NSD read or write (small or large) arrives at `n`.
  action newNsd = {
    nondet n = NODES.oneOf()
    nondet kind = Set(NSD_S, NSD_L).oneOf()
    val s = node.get(n)
    all { not(hasAsk(s, kind, 0)), node' = node.set(n, asked(s, kind, 0)) }
  }

  // A peer asks `n` to settle an uncertain write (`TESS_SERVE_SETTLE`).
  action newSettle = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all { not(hasAsk(s, SETTLE, 0)), node' = node.set(n, asked(s, SETTLE, 0)) }
  }

  // A membership view removes a member: `n` resets `fenced` and queues
  // `fence_drain` (`Service`).
  action newFence = {
    nondet n = NODES.oneOf()
    val s = node.get(n)
    all {
      s.fenced, not(hasAsk(s, FENCE, 0)),
      node' = node.set(n, asked({ ...s, fenced: false }, FENCE, 0)),
    }
  }

  // Queue journal recovery of failed peer `f` on manager node `n` (only node 1
  // acts as FSM in this 2-node cluster, matching sticky FSM §9.7).
  action newRecover = {
    nondet f = FAILED.oneOf()
    val s = node.get(1)
    all {
      not(s.recovered.contains(f)),
      not(hasAsk(s, RECOVER, f)),
      node' = node.set(1, asked(s, RECOVER, f)),
    }
  }

  // ---- worker execution -------------------------------------------------------

  def canServe(n: int, q: int): bool =
    node.get(n).askq.get(q).length() > 0 and
    node.get(n).asks.forall(a => queueOf(a.kind) != q)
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

  // Leaf NSD I/O completes.
  def canNsdDone(a: Ask): bool = a.kind == NSD_S or a.kind == NSD_L
  action nsdDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canNsdDone(a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) }),
    }
  }

  // `serve_settle` waits until active NSD writes on `n` have ended.
  def canSettleDone(n: int, a: Ask): bool =
    a.kind == SETTLE and not(nsdActive(node.get(n)))
  action settleDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canSettleDone(n, a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) }),
    }
  }

  // `fence_drain` waits until active NSD writes on `n` have drained, then
  // publishes `fenced = true`.
  def canFenceDone(n: int, a: Ask): bool =
    a.kind == FENCE and not(nsdActive(node.get(n)))
  action fenceDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canFenceDone(n, a),
      node' = node.set(n, { ...s, fenced: true, asks: s.asks.exclude(Set(a)) }),
    }
  }

  // `TESS_SERVE_INFO` answers once this server is fenced, unblocking the
  // recovering FSM's `wait_nsd_fence`.
  def canInfoDone(n: int, a: Ask): bool =
    a.kind == INFO and node.get(n).fenced
  action infoDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      canInfoDone(n, a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) })
        .set(other(n), { ...o, asks: o.asks.map(x =>
          if (x.kind == RECOVER and x.step == 2) { ...x, step: 3 } else x) }),
    }
  }

  // `tess_recover_work`: waits for local fence_drain (`s.fenced`), asks peer
  // NSD server for `INFO` (`step: 1 -> 2 -> 3`), performs replay NSD I/O, and
  // either hands orphan freeing to `maint_wq` (`ORPHANS_OFF_RECOVER = true`)
  // or runs it inline (`step: 3 -> 4`, waiting for failed peer `other` to be
  // recovered first if an orphan's token was held by that failed peer).
  def canRecoverAsk(n: int, a: Ask): bool =
    a.kind == RECOVER and a.step == 1 and node.get(n).fenced
  action recoverAskInfo = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val o = node.get(other(n))
    all {
      canRecoverAsk(n, a),
      node' = node.set(n, withAsk(s, a, 2))
        .set(other(n), asked(o, INFO, 0)),
    }
  }

  def canRecoverReplay(a: Ask): bool =
    a.kind == RECOVER and a.step == 3
  action recoverReplayDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    val peerFailed = 3 - a.id
    val needsPeerTok = hasAsk(s, RECOVER, peerFailed) and not(s.recovered.contains(peerFailed))
    all {
      canRecoverReplay(a),
      node' = if (ORPHANS_OFF_RECOVER)
        // Release recovered tokens and hand orphan freeing to background maint_wq.
        node.set(n, { ...s,
          asks: s.asks.exclude(Set(a)),
          recovered: s.recovered.union(Set(a.id)),
          orphans: if (needsPeerTok) s.orphans.union(Set(peerFailed)) else s.orphans,
        })
      else if (needsPeerTok)
        // Inline orphan freeing keeps the recovery worker while waiting for
        // tokens still held by `peerFailed`, whose recovery is queued behind it.
        node.set(n, { ...withAsk(s, a, 4), recovered: s.recovered.union(Set(a.id)) })
      else
        node.set(n, { ...s,
          asks: s.asks.exclude(Set(a)),
          recovered: s.recovered.union(Set(a.id)),
        }),
    }
  }

  def canRecoverInlineOrphan(n: int, a: Ask): bool =
    a.kind == RECOVER and a.step == 4 and node.get(n).recovered.contains(3 - a.id)
  action recoverInlineOrphanDone = {
    nondet n = NODES.oneOf()
    nondet a = node.get(n).asks.oneOf()
    val s = node.get(n)
    all {
      canRecoverInlineOrphan(n, a),
      node' = node.set(n, { ...s, asks: s.asks.exclude(Set(a)) }),
    }
  }

  def canOrphanDone(n: int, dep: int): bool =
    node.get(n).orphans.contains(dep) and node.get(n).recovered.contains(dep)
  action orphanDone = {
    nondet n = NODES.oneOf()
    nondet dep = node.get(n).orphans.oneOf()
    val s = node.get(n)
    all {
      canOrphanDone(n, dep),
      node' = node.set(n, { ...s, orphans: s.orphans.exclude(Set(dep)) }),
    }
  }

  action step = any {
    newNsd, newSettle, newFence, newRecover,
    serve, nsdDone, settleDone, fenceDone, infoDone,
    recoverAskInfo, recoverReplayDone, recoverInlineOrphanDone, orphanDone,
  }

  // ---- properties -------------------------------------------------------------

  // Whatever work, fence or recovery is under way, something can go on without
  // any new external event.
  val live = or {
    NODES.forall(n => {
      val s = node.get(n)
      s.fenced and s.asks == Set() and s.orphans == Set() and
        QUEUES.forall(q => s.askq.get(q) == List())
    }),
    NODES.exists(n => {
      val s = node.get(n)
      or {
        QUEUES.exists(q => canServe(n, q)),
        s.orphans.exists(dep => canOrphanDone(n, dep)),
        s.asks.exists(a =>
          canNsdDone(a) or canSettleDone(n, a) or canFenceDone(n, a) or
          canInfoDone(n, a) or canRecoverAsk(n, a) or canRecoverReplay(a) or
          canRecoverInlineOrphan(n, a)),
      }
    }),
  }

  val safe = live
}
