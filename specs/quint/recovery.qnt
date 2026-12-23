// A node fails, comes back, and its journal is replayed while the managers
// change (architecture §15.1, §15.2): no token it held may be granted before
// its journal is replayed, and nobody may replay a journal once that is so.
//
// Nodes 1 and 2 are the managers: one is the file system manager (FSM), which
// replays journals, and one serves the partition of the only key; they may be
// the same. Node 3 mounts the file system, holds the key, fails and rejoins.
// Late reports and grants are `handover.qnt`'s matter: here a member answers
// a report, and a grant arrives, in one step.
module recovery {
  pure val MANAGERS = Set(1, 2)
  pure val X = 3
  pure val VIEWS = 4

  // `up`: node 3 is a member, for the `inc`th time.
  type View = { fsm: int, mgr: int, up: bool, inc: int }

  // What a manager keeps of a role: of the FSM's own keys ("f"), or of the key.
  type Shard = {
    serves: bool,
    // Members whose report the rebuild waits for.
    pending: Set[int],
    // Nothing is granted until node 3 is recovered.
    blind: bool,
    // Node 3's tokens stay until it is recovered.
    frozen: bool,
    // The FSM changed since: the new one is asked whether they still wait.
    unsure: bool,
    holders: Set[int],
  }
  pure val IDLE: Shard = { serves: false, pending: Set(), blind: false, frozen: false, unsure: false, holders: Set() }

  // The FSM's recovery of node 3: none; to start, once it knows whether
  // node 3 held anything ("ask") or whatever it held ("must"); replaying.
  type Recovery = { state: str, owed: bool }

  var views: List[View]
  var view: int -> int
  var shards: (int, str) -> Shard
  var recovery: int -> Recovery
  // Nodes replaying node 3's journal, and whether they read it before it was
  // replayed.
  var replays: int -> bool
  // Notices that node 3 is recovered, under way: sender and its view.
  var notices: Set[(int, int)]
  // Node 3's old journal names the key and is not replayed.
  var dirty: bool
  var mounted: bool
  var held: Set[int]
  // The view of the last manager each node answered: it takes no grant of
  // an earlier one.
  var floor: int -> int

  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def at(vs: List[View], e: int): View = vs.nth(e - 1)
  def latest: View = at(views, views.length())
  def viewOf(n: int): View = at(views, view.get(n))
  // Node 3 runs, as the member it now is.
  def xRuns: bool = latest.up and viewOf(X).inc == latest.inc

  action init = all {
    views' = List({ fsm: 1, mgr: 1, up: true, inc: 0 }),
    view' = Map(1 -> 1, 2 -> 1, 3 -> 1),
    shards' = tuples(MANAGERS, Set("f", "k")).mapBy(s =>
      if (s._1 == 1) { ...IDLE, serves: true } else IDLE),
    recovery' = MANAGERS.mapBy(n => { state: "none", owed: false }),
    replays' = Map(),
    notices' = Set(),
    dirty' = false,
    mounted' = false,
    held' = Set(),
    floor' = Map(1 -> 1, 2 -> 1, 3 -> 1),
  }

  // ---- views ------------------------------------------------------------------

  // Node 3 leaving the view has failed: it stops, its journal stays.
  action newView = {
    nondet fsm = MANAGERS.oneOf()
    nondet mgr = MANAGERS.oneOf()
    nondet up = Set(true, false).oneOf()
    val old = latest
    val v = { fsm: fsm, mgr: mgr, up: up, inc: if (up and not(old.up)) old.inc + 1 else old.inc }
    val fails = old.up and not(up)
    all {
      views.length() < VIEWS,
      v != old,
      views' = views.append(v),
      dirty' = if (fails and held.contains(X)) true else dirty,
      mounted' = if (fails) false else mounted,
      held' = if (fails) held.exclude(Set(X)) else held,
      view' = view, shards' = shards, recovery' = recovery, replays' = replays,
      notices' = notices, floor' = floor,
    }
  }

  action installX = {
    nondet e = 2.to(VIEWS).oneOf()
    all {
      e > view.get(X), e <= views.length(), at(views, e).up,
      view' = view.set(X, e),
      views' = views, shards' = shards, recovery' = recovery, replays' = replays, notices' = notices,
      dirty' = dirty, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  // A manager hears of a newer view, maybe not of every one before it.
  action install = {
    nondet n = MANAGERS.oneOf()
    nondet e = 2.to(VIEWS).oneOf()
    all {
      e > view.get(n), e <= views.length(),
      val was = viewOf(n)
      val now = at(views, e)
      val anew = e > view.get(n) + 1
      // Node 3, a member here before, left, or left and came back.
      val failed = was.up and (not(now.up) or was.inc != now.inc)
      val f = shards.get((n, "f"))
      val isFsm = now.fsm == n
      val gainsF = isFsm and (not(f.serves) or anew)
      val keepsF = isFsm and not(gainsF)
      val members = if (now.up) Set(1, 2, X) else Set(1, 2)
      // Under recovery here before: only the FSM itself knows.
      val known = isFsm and was.fsm == n and recovery.get(n).state != "none"
      def installed(s: Shard, mine: bool): Shard =
        if (not(mine)) IDLE
        else if (not(s.serves) or anew)
          { serves: true, pending: members, blind: failed or not(now.up) or known or (anew and s.frozen and now.fsm == was.fsm),
            frozen: failed or not(now.up) or known or (anew and s.frozen and now.fsm == was.fsm), unsure: false, holders: Set() }
        else if (failed)
          { ...s, pending: s.pending.exclude(Set(X)), blind: s.blind or s.pending.contains(X),
            frozen: s.frozen or s.pending.contains(X) or s.holders.contains(X) }
        else s
      val f0 = installed(f, isFsm)
      val nk = {
        val s0 = installed(shards.get((n, "k")), now.mgr == n)
        // One found lost is lost to every shard being rebuilt.
        val s = if (s0.serves and s0.pending != Set() and f0.blind) { ...s0, blind: true, frozen: true } else s0
        // Whom the FSM recovers is another's to say now: all are asked again.
        if (s.serves and s.pending != Set() and now.fsm != was.fsm) { ...s, pending: members }
        else if (s.serves and s.frozen and now.fsm != was.fsm and not(isFsm)) { ...s, unsure: true }
        else s
      }
      // Kept out from the start: it may be back before the answer is in.
      val nf = {
        if (isFsm and (failed or nk.blind)) { ...f0, frozen: true } else f0
      }
      all {
        view' = view.set(n, e),
        shards' = shards.set((n, "f"), nf).set((n, "k"), nk),
        recovery' = recovery.set(n,
          if (not(isFsm)) { state: "none", owed: false }
          else if (nf.blind or nk.blind) {
            { state: if (known and recovery.get(n).state == "replay") "replay" else "must", owed: false }
          }
          else if (keepsF and recovery.get(n).state == "replay") recovery.get(n)
          else if (keepsF and failed) { state: if (recovery.get(n).owed or recovery.get(n).state == "must") "must" else "ask", owed: false }
          // Who could tell what node 3 held has lost its table.
          else if (keepsF and recovery.get(n).state == "ask" and now.mgr != was.mgr) { state: "must", owed: false }
          else if (gainsF) { state: "none", owed: false }
          else recovery.get(n)),
      },
      views' = views, replays' = replays, notices' = notices,
      dirty' = dirty, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  // ---- reports ----------------------------------------------------------------

  // Node 3 holds nothing and has no journal open: the one of its last life
  // may not be replayed.
  def xUnreplayed: bool = not(mounted) and not(held.contains(X))

  // Member `m` answers manager `n`.
  action report = {
    nondet n = MANAGERS.oneOf()
    nondet m = Set(1, 2, X).oneOf()
    val v = viewOf(n)
    val f = shards.get((n, "f"))
    val k = shards.get((n, "k"))
    val toF = f.pending.contains(m)
    val toK = k.pending.contains(m)
    // The FSM of this view tells which nodes it recovers.
    val fromFsm = m == v.fsm and m != n
    all {
      toF or toK or (fromFsm and k.unsure),
      view.get(m) <= view.get(n),
      m == X implies xRuns,
      // It is asked again until it is at this view and knows itself.
      fromFsm implies (view.get(m) == view.get(n) and shards.get((m, "f")).pending == Set()),
      // The last FSM says nothing to the new one before it knows that it lost
      // the role, nor while it replays.
      (toF and m != n and m != X) implies
        (not(replays.keys().contains(m)) and (viewOf(m).fsm == m implies view.get(m) == view.get(n))),
      val lost = m == X and toF and xUnreplayed
      val clean = m == X and toF and not(xUnreplayed)
      val listed = fromFsm and recovery.get(m).state != "none"
      def heard(s: Shard, asked: bool): Shard = {
        val a = if (asked) { ...s, pending: s.pending.exclude(Set(m)), holders: if (held.contains(m)) s.holders.union(Set(m)) else s.holders } else s
        if (lost and asked) { ...a, blind: true, frozen: true }
        else if (listed) { ...a, blind: a.blind or asked, frozen: true, unsure: false }
        else if (clean or (fromFsm and not(listed)))
          { ...a, blind: false, frozen: false, unsure: false, holders: if (a.frozen and not(asked)) a.holders.exclude(Set(X)) else a.holders }
        else a
      }
      all {
        shards' = shards.set((n, "f"), if (f.serves) heard(f, toF) else f)
          .set((n, "k"), if (k.serves) heard(k, toK) else k),
        recovery' = if (lost) recovery.setBy(n, r => { ...r, state: if (r.state == "replay") "replay" else "must" })
          else if (clean) recovery.set(n, { state: "none", owed: false })
          else recovery,
      },
      floor' = floor.set(m, imax(floor.get(m), view.get(n))),
      views' = views, view' = view, replays' = replays, notices' = notices,
      dirty' = dirty, mounted' = mounted, held' = held,
    }
  }

  // ---- recovery ---------------------------------------------------------------

  // The FSM has every member's report, so no other node replays; the manager
  // of the key says whether node 3 held it, and keeps it if so.
  action startReplay = {
    nondet n = MANAGERS.oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    val r = recovery.get(n)
    all {
      viewOf(n).fsm == n,
      Set("ask", "must").contains(r.state),
      shards.get((n, "f")).pending == Set(),
      s != n implies view.get(s) == view.get(n),
      // It does not know before its own table is rebuilt.
      k.pending == Set(),
      val holds = k.holders.contains(X) or k.frozen
      val must = r.state == "must" or holds
      all {
        recovery' = recovery.set(n, { ...r, state: if (must) "replay" else "none" }),
        replays' = if (must and not(replays.keys().contains(n))) replays.put(n, dirty) else replays,
        shards' = if (must)
            shards.setBy((n, "f"), f => { ...f, frozen: true })
              .setBy((s, "k"), j => { ...j, frozen: j.frozen or holds })
          else shards.setBy((n, "f"), release),
      },
      views' = views, view' = view, notices' = notices, dirty' = dirty,
      mounted' = mounted, held' = held, floor' = floor,
    }
  }

  pure def release(s: Shard): Shard =
    if (s.blind or s.frozen) { ...s, blind: false, frozen: false, unsure: false, holders: s.holders.exclude(Set(X)) } else s

  // Done. A node that lost the role meanwhile has replayed it all the same.
  action endReplay = {
    nondet n = replays.keys().oneOf()
    val mine = viewOf(n).fsm == n and recovery.get(n).state == "replay"
    all {
      replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
      dirty' = if (replays.get(n)) false else dirty,
      shards' = if (mine) shards.setBy((n, "f"), release).setBy((n, "k"), release) else shards,
      recovery' = if (mine) recovery.set(n, { state: "none", owed: viewOf(n).mgr != n }) else recovery,
      views' = views, view' = view, notices' = notices, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  // It gives up between two tries, the role lost.
  action dropReplay = {
    nondet n = replays.keys().oneOf()
    all {
      recovery.get(n).state != "replay",
      replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
      views' = views, view' = view, shards' = shards, recovery' = recovery, notices' = notices,
      dirty' = dirty, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  action sendNotice = {
    nondet n = MANAGERS.oneOf()
    all {
      recovery.get(n).owed,
      notices' = notices.union(Set((n, view.get(n)))),
      views' = views, view' = view, shards' = shards, recovery' = recovery, replays' = replays,
      dirty' = dirty, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  // The manager of the key hears it, once or, its answer lost, again.
  action hearNotice = {
    nondet m = notices.oneOf()
    nondet acked = Set(true, false).oneOf()
    val s = if (m._1 == 1) 2 else 1
    val k = shards.get((s, "k"))
    all {
      // Behind that view, it would put node 3 into recovery only later.
      m._2 == view.get(s),
      viewOf(s).fsm == m._1,
      k.serves,
      // It has not heard yet whom the FSM recovers.
      not(k.pending.contains(m._1)),
      shards' = shards.set((s, "k"), release(k)),
      recovery' = if (acked and view.get(m._1) == m._2) recovery.setBy(m._1, r => { ...r, owed: false }) else recovery,
      notices' = if (acked) notices.exclude(Set(m)) else notices,
      views' = views, view' = view, replays' = replays,
      dirty' = dirty, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  // ---- tokens -----------------------------------------------------------------

  // Manager `s` answers node `n`, which takes its grant.
  def grants(s: int, role: str, n: int): bool = {
    val sh = shards.get((s, role))
    and {
      sh.serves, sh.pending == Set(), not(sh.blind),
      n == X implies not(sh.frozen),
      // At a view behind the node's it may not know yet that a holder failed.
      view.get(s) == view.get(n),
      view.get(s) >= floor.get(n),
    }
  }

  // Needs a token of the FSM; the node replays its own journal if it is dirty.
  action mount = all {
    xRuns, not(mounted),
    grants(viewOf(X).fsm, "f", X),
    mounted' = true,
    dirty' = false,
    views' = views, view' = view, shards' = shards, recovery' = recovery, replays' = replays,
    notices' = notices, held' = held, floor' = floor,
  }

  action acquire = {
    nondet n = Set(1, 2, X).oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    val others = k.holders.exclude(Set(n))
    all {
      not(held.contains(n)),
      n == X implies (xRuns and mounted),
      grants(s, "k", n),
      // Node 3's token stays while it is recovered, or does not answer.
      others.contains(X) implies (not(k.frozen) and xRuns and
        viewOf(n).up and viewOf(n).inc == viewOf(X).inc and view.get(X) <= view.get(n)),
      shards' = shards.set((s, "k"), { ...k, holders: Set(n) }),
      held' = held.exclude(others).union(Set(n)),
      views' = views, view' = view, recovery' = recovery, replays' = replays, notices' = notices,
      dirty' = dirty, mounted' = mounted, floor' = floor,
    }
  }

  action step = any {
    newView, installX, install, report, startReplay, endReplay, dropReplay,
    sendNotice, hearNotice, mount, acquire,
  }

  // ---- properties ---------------------------------------------------------------

  val exclusive = held.size() <= 1
  // What an unreplayed journal names is nobody's.
  val covered = dirty implies held == Set()
  // Nobody replays a journal its node writes, or an old copy of it over what
  // was written since.
  val alone = replays.keys().forall(n => not(mounted) and (replays.get(n) implies held == Set()))

  // Nothing stays shut for good: with every node at the newest view and
  // nothing left to do, no shard waits for a recovery.
  val settled = (MANAGERS.forall(n => view.get(n) == views.length() and
      recovery.get(n) == { state: "none", owed: false }) and
      shards.keys().forall(s => shards.get(s).pending == Set() and not(shards.get(s).unsure))) implies
    shards.keys().forall(s => not(shards.get(s).blind) and not(shards.get(s).frozen))

  val safe = exclusive and covered and alone and settled
}
