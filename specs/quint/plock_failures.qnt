// POSIX locks of a node that fails, or whose mount withdraws, while the lock
// home and the file system manager change (architecture §11.9, §15.1, §15.2,
// §15.5): the recovery drops the locks the node had, nothing else drops them,
// and nothing brings them back. `plocks.qnt` has two nodes that do not fail,
// `plock_order.qnt` the requests a home remembers; `recovery.qnt` the journals.
// `crates/tess-mbt` replays this module's traces on `Services`, `TokShard` and
// `HeldLocks`.
//
// Nodes 1 and 2 are the managers: one is the file system manager (FSM), which
// recovers node 3, and one the home of the only lock; they may be the same.
// Node 3 mounts the file system and takes the lock; it crashes and comes back,
// or its mount withdraws and another one follows. A user on node 1 takes the
// lock, too. A request is answered at once, or nobody waits for its answer and
// it arrives later, or never. The managers do not fail, and node 3 is not cut
// off while it runs.
module plock_failures {
  pure val MANAGERS = Set(1, 2)
  pure val X = 3
  pure val ALL = Set(1, 2, X)

  // ---- rules: each is needed ----------------------------------------------------

  // The first page of a report takes the place of the locks reported before.
  pure val REPORTS_ANEW = true
  // A member that needs no recovery keeps the locks it reported for a rebuild,
  // but not those it reported before it failed or withdrew.
  pure val LET_IN_DROPS = true
  // A home still refuses, once a node was recovered, what came before the last
  // request it handled for a lock owner.
  pure val ORDER_STAYS = true
  // The question what a withdrawn mount held names the last id its lock
  // requests may have, and no home handles one of them from then on.
  pure val WITHDRAW_NAMED = true
  // A home answers that question only in the view it is asked in, or later.
  pure val HOME_WAITS = true
  // A withdrawn mount forgets its locks.
  pure val WITHDRAW_FORGETS = true
  // It asks for none until the FSM took the withdraw.
  pure val WITHDRAW_SILENT = true
  // A node that reported to a manager of a later view is behind it: until it is
  // in that view it does not tell the FSM of a withdraw, whose recovery that
  // manager would not hear of, and takes no token, so nothing is mounted.
  pure val WITHDRAW_WAITS = true
  pure val MOUNT_WAITS = true

  // `up`: node 3 is a member, for the `inc`th time.
  type View = { fsm: int, mgr: int, up: bool, inc: int }

  // What a manager keeps of a role: of the FSM's own keys ("f"), of which node
  // 3 holds one while it has the file system mounted, or of the lock ("k").
  type Shard = {
    serves: bool,
    // Members whose report the rebuild waits for.
    pending: Set[int],
    // Nothing is granted until node 3 is recovered.
    blind: bool,
    // What node 3 has stays until it is recovered, and it gets nothing.
    frozen: bool,
    // The FSM changed since: the new one is asked whether they still wait.
    unsure: bool,
    // During a rebuild: what node 3 reported is of before it was frozen.
    stale: bool,
    holders: Set[int],
  }
  pure val IDLE: Shard = { serves: false, pending: Set(), blind: false, frozen: false, unsure: false, stale: false, holders: Set() }
  pure def rebuilds(s: Shard): bool = s.pending != Set() or s.blind
  pure def freeze(s: Shard): Shard = { ...s, frozen: true, stale: s.stale or rebuilds(s) }

  // The FSM's recovery of node 3: none; to start, once the home of the lock
  // said whether node 3 has it ("ask"), or whatever it says ("must"), or
  // without asking it ("go"); replaying. `owed`: the home is to be told that it
  // is over. `named`: of a withdrawn mount; `told`: by itself, and it has no answer
  // yet.
  type Recovery = { state: str, owed: bool, named: bool, told: bool }
  pure val NONE: Recovery = { state: "none", owed: false, named: false, told: false }

  // A request of node 3 nobody waits for. `passed`: its home does not take it
  // any more.
  type Late = { on: bool, view: int, passed: bool }

  var views: List[View]
  var view: int -> int
  var shards: (int, str) -> Shard
  var recovery: int -> Recovery
  // Nodes replaying node 3's journal, and whether the role they do it for is
  // still theirs.
  var replays: int -> bool
  // Notices that node 3 is recovered, under way: sender and its view.
  var notices: Set[(int, int)]
  var mounted: bool
  // The withdraw of node 3's last mount: "no", "asks" until the FSM took it,
  // or "acked", and that mount is not gone.
  var wd: str
  // Node 3's mount has the lock, and so has its user.
  var kept: bool
  // It does not know what the home has for it.
  var unsure: bool
  // The withdrawn mount would still report it.
  var ghost: bool
  // The user on node 1 has the lock.
  var other: bool
  // Oldest first.
  var late: List[Late]
  // The view of the last manager of each role node 3 reported to.
  var floor: str -> int

  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def at(vs: List[View], e: int): View = vs.nth(e - 1)
  def latest: View = at(views, views.length())
  def viewOf(n: int): View = at(views, view.get(n))
  // Node 3 has heard of a later view than its own.
  def behind: bool = floor.keys().exists(r => floor.get(r) > view.get(X))
  // Node 3 runs, as the member it now is.
  def xRuns: bool = latest.up and viewOf(X).inc == latest.inc

  action init = all {
    views' = List({ fsm: 1, mgr: 1, up: true, inc: 0 }),
    view' = ALL.mapBy(_ => 1),
    shards' = tuples(MANAGERS, Set("f", "k")).mapBy(s =>
      if (s._1 == 1) { ...IDLE, serves: true } else IDLE),
    recovery' = MANAGERS.mapBy(_ => NONE),
    replays' = Map(),
    notices' = Set(),
    mounted' = false,
    wd' = "no",
    kept' = false,
    unsure' = false,
    ghost' = false,
    other' = false,
    late' = List(),
    floor' = Set("f", "k").mapBy(_ => 1),
  }

  action sameNode = all {
    mounted' = mounted, wd' = wd, kept' = kept, unsure' = unsure, ghost' = ghost,
  }
  action sameManagers = all {
    shards' = shards, recovery' = recovery, replays' = replays, notices' = notices,
  }

  // ---- views ------------------------------------------------------------------

  // Up to `max` views. Node 3 leaving the view has crashed: what it asked for
  // may still arrive.
  action newView(max: int): bool = {
    nondet fsm = MANAGERS.oneOf()
    nondet mgr = MANAGERS.oneOf()
    nondet up = Set(true, false).oneOf()
    val old = latest
    val v = { fsm: fsm, mgr: mgr, up: up, inc: if (up and not(old.up)) old.inc + 1 else old.inc }
    val fails = old.up and not(up)
    all {
      views.length() < max,
      v != old,
      views' = views.append(v),
      mounted' = (mounted and not(fails)),
      wd' = if (fails) "no" else wd,
      kept' = (kept and not(fails)),
      unsure' = (unsure and not(fails)),
      ghost' = (ghost and not(fails)),
      floor' = if (fails) floor.keys().mapBy(_ => 1) else floor,
      view' = view, sameManagers, other' = other, late' = late,
    }
  }

  action installX = {
    nondet e = 2.to(views.length()).oneOf()
    all {
      e > view.get(X), at(views, e).up, at(views, e).inc == latest.inc,
      view' = view.set(X, e),
      // Another FSM may not know that the journal is not replayed.
      wd' = if (wd == "acked" and xRuns and at(views, e).fsm != viewOf(X).fsm) "asks" else wd,
      views' = views, sameManagers, mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost,
      other' = other, late' = late, floor' = floor,
    }
  }

  // A manager hears of a newer view, maybe not of every one before it.
  action install = {
    nondet n = MANAGERS.oneOf()
    nondet e = 2.to(views.length()).oneOf()
    all {
      e > view.get(n),
      val was = viewOf(n)
      val now = at(views, e)
      val anew = e > view.get(n) + 1
      // Node 3, a member here before, left, or left and came back.
      val failed = was.up and (not(now.up) or was.inc != now.inc)
      val f = shards.get((n, "f"))
      val k = shards.get((n, "k"))
      val old = recovery.get(n)
      val isFsm = now.fsm == n
      val gainsF = isFsm and (not(f.serves) or anew)
      val keepsF = isFsm and not(gainsF)
      val members = if (now.up) ALL else MANAGERS
      // Under recovery here before: only the FSM itself knows.
      val known = isFsm and was.fsm == n and old.state != "none"
      // What one shard here knows of node 3 keeps what it has on both.
      val known3 = Set(f, k).exists(s => s.holders.contains(X) or s.pending.contains(X))
      // A report of node 3 still waited for is lost to every table that is
      // being rebuilt.
      val lostReport = Set(f, k).exists(s => s.pending.contains(X))
      // To be recovered as far as a table begun now can tell.
      val blind0 = failed or not(now.up) or known or (anew and (f.frozen or k.frozen) and now.fsm == was.fsm)
      def installed(s: Shard, mine: bool): Shard =
        if (not(mine)) IDLE
        else if (not(s.serves) or anew)
          { serves: true, pending: members, blind: blind0, frozen: blind0, unsure: false, stale: blind0, holders: Set() }
        else if (failed) {
          val j = { ...s, pending: s.pending.exclude(Set(X)), blind: s.blind or (lostReport and s.pending != Set()) }
          if (known3) { ...freeze(s), pending: j.pending, blind: j.blind } else j
        }
        else s
      val f0 = installed(f, isFsm)
      val nk = {
        val s0 = installed(k, now.mgr == n)
        // Whom a new FSM recovers may have reported in a later life than the
        // journal is of.
        val s = if (gainsF and s0.serves and s0.pending != Set() and f0.blind) { ...freeze(s0), blind: true } else s0
        // Whom the FSM recovers is another's to say now: all are asked again.
        if (s.serves and s.pending != Set() and now.fsm != was.fsm) { ...s, pending: members }
        else if (s.serves and s.frozen and now.fsm != was.fsm and not(isFsm)) { ...s, unsure: true }
        else s
      }
      // This node knows by itself that node 3 is to be recovered. An FSM that
      // only finds a member blind in a table it kept waits for the member's
      // report, which says whether its journal was replayed.
      val gainsK = now.mgr == n and (not(k.serves) or anew)
      val lost3 = f0.blind or (nk.blind and gainsK)
      // Kept out from the start: it may be back before the answer is in.
      val nf = {
        val b = keepsF and gainsK and nk.blind and f.pending != Set()
        if (isFsm and (failed or lost3)) { ...freeze(f0), blind: f0.blind or b } else f0
      }
      // Whom it asks: the managers of the view node 3 failed in, too.
      val single = now.mgr == n or (keepsF and was.mgr == n)
      // It had both tables in the view node 3 failed in, and needed no answer.
      val decided = failed and was.fsm == n and was.mgr == n and known3
      // The home that was to be asked lost its table.
      val lostTable = keepsF and now.mgr != was.mgr and Set("ask", "must").contains(old.state)
      // A withdraw is not answered any more: that would be of a view before.
      val rec: Recovery =
        if (not(isFsm)) NONE
        else if (lost3)
          { ...NONE, state: if (known and Set("replay", "go").contains(old.state)) old.state else if (lostTable or single or decided) "go" else "must" }
        else if (keepsF and Set("replay", "go").contains(old.state)) old
        else if (keepsF and failed) {
          val must = old.owed or old.state == "must" or known3
          if (single) { ...NONE, state: if (must) "go" else "none", owed: not(must) and now.mgr != n and not(now.up) }
          else { ...NONE, state: if (must) "must" else "ask" }
        }
        else if (lostTable) { ...NONE, state: "go" }
        else if (gainsF) NONE
        // A new home hears at once that node 3, not a member, was recovered.
        // Else it asks this FSM itself.
        else if (old.state == "none" and not(nf.frozen) and was.mgr == n and now.mgr != n and not(now.up))
          { ...NONE, owed: true }
        else { ...old, owed: old.owed and now.mgr == was.mgr, told: false }
      // Every shard here keeps node 3 out for a recovery that begins, and for
      // none that need not be.
      def out(j: Shard): Shard =
        if (not(isFsm) or not(j.serves) or not(failed or lost3)) j
        else if (rec.state != "none") freeze(j)
        else { ...j, frozen: false }
      all {
        view' = view.set(n, e),
        shards' = shards.set((n, "f"), out(nf)).set((n, "k"), out(nk)),
        recovery' = recovery.set(n, rec),
      },
      wd' = wd,
      // Lost with the role, and not good for a later term.
      replays' = if (replays.keys().contains(n) and at(views, e).fsm != n) replays.set(n, false) else replays,
      views' = views, notices' = notices, mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost,
      other' = other, late' = late, floor' = floor,
    }
  }

  // The state of the withdraw once FSM `n` answered it, if it was told of one:
  // node 3 heeds only the FSM of its own view, while that is the latest it
  // heard of.
  def answered(n: int): str =
    if (recovery.get(n).told and wd == "asks" and viewOf(X).fsm == n and view.get(X) == view.get(n) and not(behind)) "acked" else wd

  // Node 3 is asked by the FSM of its view, which is that no more at its own.
  def takesForFsm(n: int): bool =
    not(mounted) and wd == "acked" and viewOf(X).fsm == n and viewOf(n).fsm != n

  // It withdraws once more, and its report says so: that counts for the FSM only.
  action reportAgain = {
    nondet n = MANAGERS.oneOf()
    all {
      Set("f", "k").exists(r => shards.get((n, r)).pending.contains(X)),
      xRuns, view.get(X) <= view.get(n),
      takesForFsm(n),
      wd' = "asks",
      views' = views, view' = view, sameManagers, mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost,
      other' = other, late' = late, floor' = floor,
    }
  }

  // ---- reports ----------------------------------------------------------------

  // Member `m` answers manager `n`.
  action report = {
    nondet n = MANAGERS.oneOf()
    nondet m = ALL.oneOf()
    val v = viewOf(n)
    val f = shards.get((n, "f"))
    val k = shards.get((n, "k"))
    val toF = f.pending.contains(m)
    val toK = k.pending.contains(m)
    // One question for every table that is being rebuilt.
    val asksF = f.serves and (f.pending != Set() or f.blind)
    // The FSM of this view tells whether it recovers node 3.
    val fromFsm = m == v.fsm and m != n
    val withdraws = m == X and wd == "asks"
    all {
      toF or toK or (fromFsm and k.unsure),
      view.get(m) <= view.get(n),
      m == X implies xRuns,
      // A report of node 1 made behind the home is `plocks.qnt`'s matter.
      m == 1 implies view.get(m) == view.get(n),
      // One that withdraws tells only the FSM that it holds nothing.
      withdraws implies (v.fsm == n and viewOf(X).fsm == n and (WITHDRAW_WAITS implies not(behind))),
      not(m == X and takesForFsm(n)),
      // It is asked again until it is at this view and knows itself.
      fromFsm implies (view.get(m) == view.get(n) and shards.get((m, "f")).pending == Set()),
      // Nor does the FSM of an earlier view answer before it does.
      (m != n and m != X) implies shards.get((m, "f")).pending == Set(),
      // The new FSM hears nothing of one behind its view, nor of one that
      // still replays.
      (asksF and m != n) implies (view.get(m) == view.get(n) and not(replays.keys().contains(m))),
      // It has no journal open: the one of its last life, or of its withdrawn
      // mount, may not be replayed.
      // The FSM of its view replays the journal once more: it withdraws again.
      val again = m == X and not(mounted) and wd == "acked" and v.fsm == n and viewOf(X).fsm == n
      val lost = m == X and (asksF or withdraws or again) and not(mounted)
      val clean = m == X and asksF and mounted
      val listed = fromFsm and recovery.get(m).state != "none"
      def heard(s: Shard, asked: bool, has: bool, anew: bool): Shard = {
        val a = if (not(asked)) s
          else { ...s, pending: s.pending.exclude(Set(m)), stale: s.stale and m != X,
            holders: if (has) s.holders.union(Set(m)) else if (anew) s.holders.exclude(Set(m)) else s.holders }
        val f = { ...a, blind: a.blind or s.pending != Set(), frozen: true, stale: a.stale or rebuilds(s) }
        if (lost) f
        else if (listed) { ...f, blind: a.blind or asked, unsure: false }
        else if (clean or (fromFsm and not(listed)))
          { ...a, blind: false, frozen: false, unsure: false, stale: false,
            // A member let in keeps what it reported for this rebuild.
            holders: if ((s.frozen or s.blind) and (not(v.up and rebuilds(s)) or (LET_IN_DROPS and a.stale))) a.holders.exclude(Set(X)) else a.holders }
        else if (rebuilds(a)) a else { ...a, stale: false }
      }
      val has = if (m == X) kept or ghost else m == 1 and other
      all {
        shards' = shards.set((n, "f"), if (f.serves) heard(f, toF, m == X and mounted, true) else f)
          .set((n, "k"), if (k.serves) heard(k, toK, has, REPORTS_ANEW) else k),
        // Notices of the recovery before are not sent any more.
        recovery' = if (lost) recovery.setBy(n, r => {
              if (Set("replay", "go").contains(r.state)) { ...r, owed: false }
              else if (v.mgr == n) { ...NONE, state: "go" }
              else { ...r, owed: false, state: "must", named: withdraws or again } })
          else if (clean) recovery.set(n, NONE)
          else if (fromFsm and toK and notices.contains((m, view.get(m)))) recovery.setBy(m, o => { ...o, owed: false })
          else recovery,
        // Notices it sent before waited for the report, and are void.
        notices' = if (fromFsm and toK) notices.exclude(Set((m, view.get(m)))) else notices,
        // The home at the FSM itself knows the id with the report.
        late' = if ((withdraws or again) and v.mgr == n) late.passAll(n) else late,
        wd' = if (again) "asks" else if (lost and v.mgr == n) answered(n) else wd,
      },
      floor' = if (m != X) floor else floor.keys().mapBy(r =>
        if (if (r == "f") toF else toK) imax(floor.get(r), view.get(n)) else floor.get(r)),
      views' = views, view' = view, replays' = replays,
      mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost, other' = other,
    }
  }

  // Home `h` takes none of `l` any more, as far as they are for it.
  def passAll(l: List[Late], h: int): List[Late] =
    if (not(WITHDRAW_NAMED)) l else l.over(r => { ...r, passed: r.passed or at(views, r.view).mgr == h })

  pure def over(l: List[Late], f: Late => Late): List[Late] =
    range(0, l.length()).foldl(List(), (acc, i) => acc.append(f(l[i])))

  // ---- recovery ---------------------------------------------------------------

  // The mount of node 3 fails: it forgets its locks, and what it asked for may
  // still arrive.
  action withdraw = all {
    xRuns, mounted,
    mounted' = false,
    wd' = "asks",
    ghost' = (kept and not(WITHDRAW_FORGETS)),
    kept' = false,
    unsure' = false,
    views' = views, view' = view, sameManagers, other' = other, late' = late, floor' = floor,
  }

  // The FSM hears of it. It asks the home first, if that is another node.
  action takeWithdraw = {
    nondet n = MANAGERS.oneOf()
    val v = viewOf(n)
    val f = shards.get((n, "f"))
    val k = shards.get((n, "k"))
    val old = recovery.get(n)
    val must = old.owed or old.state == "must" or f.holders.contains(X) or k.holders.contains(X)
    val single = v.mgr == n
    val runs = Set("replay", "go").contains(old.state)
    all {
      xRuns, wd == "asks",
      v.fsm == n, view.get(n) == view.get(X),
      f.pending == Set(), k.pending == Set(),
      not(old.told),
      WITHDRAW_WAITS implies not(behind),
      recovery' = recovery.set(n,
        if (runs) { ...old, owed: false }
        else if (single) { ...NONE, state: if (must) "go" else "none" }
        else { state: if (must) "must" else "ask", owed: false, named: true, told: true }),
      shards' = if (not(must) and single) shards
        else shards.setBy((n, "f"), freeze).setBy((n, "k"), j => if (j.serves) freeze(j) else j),
      wd' = if (runs or single) "acked" else wd,
      late' = if (single) late.passAll(n) else late,
      views' = views, view' = view, replays' = replays, notices' = notices,
      mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost, other' = other, floor' = floor,
    }
  }

  // The home is asked what a withdrawn mount had before it has the view.
  action askedEarly = {
    nondet n = MANAGERS.oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    val r = recovery.get(n)
    all {
      not(HOME_WAITS),
      viewOf(n).fsm == n, r.named, Set("ask", "must").contains(r.state),
      s != n, view.get(s) < view.get(n), viewOf(s).fsm == n, k.serves,
      shards.get((n, "f")).pending == Set(),
      not(replays.keys().contains(n)),
      val holds = k.pending != Set() or k.holders.contains(X) or k.frozen
      val must = r.state != "ask" or holds
      all {
        recovery' = recovery.set(n, { ...NONE, owed: not(must), state: if (must) "replay" else "none" }),
        replays' = if (must) replays.put(n, true) else replays,
        shards' = shards.setBy((n, "f"), j => if (must) freeze(j) else release(j))
          .setBy((s, "k"), j => { ...freeze(j), blind: j.blind or k.pending != Set() }),
        late' = late.over(l => { ...l, passed: l.passed or (WITHDRAW_NAMED and l.view <= view.get(s) and at(views, l.view).mgr == s) }),
      },
      wd' = answered(n),
      views' = views, view' = view, notices' = notices.exclude(Set((n, view.get(n)))),
      mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost, other' = other, floor' = floor,
    }
  }

  // The FSM has every member's report, so no other node replays; the home says
  // whether node 3 has the lock, and keeps it if so. One whose table is not
  // rebuilt yet says that it may have. It keeps node 3 out in any case.
  action startReplay = {
    nondet n = MANAGERS.oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    val r = recovery.get(n)
    all {
      viewOf(n).fsm == n,
      Set("ask", "must", "go").contains(r.state),
      shards.get((n, "f")).pending == Set(),
      s == n implies k.pending == Set(),
      // One of its own earlier term has to stop first.
      not(replays.keys().contains(n)),
      r.state != "go" implies (s != n and view.get(s) == view.get(n)),
      val unknown = r.state != "go" and k.pending != Set()
      val holds = unknown or k.holders.contains(X) or k.frozen
      val must = r.state != "ask" or holds
      all {
        // The home may have been told that it is under way.
        recovery' = recovery.set(n, { ...NONE, owed: not(must), state: if (must) "replay" else "none" }),
        replays' = if (must) replays.put(n, true) else replays,
        shards' = {
          val f = shards.setBy((n, "f"), j => if (must) freeze(j) else release(j))
          if (r.state == "go") f
          else f.setBy((s, "k"), j => { ...freeze(j), blind: j.blind or unknown })
        },
        late' = if (r.named and r.state != "go") late.passAll(s) else late,
        // The withdraw is answered only now.
        wd' = answered(n),
      },
      // A notice from before the question is void.
      notices' = if (r.state == "go") notices else notices.exclude(Set((n, view.get(n)))),
      views' = views, view' = view, mounted' = mounted, kept' = kept, unsure' = unsure, ghost' = ghost,
      other' = other, floor' = floor,
    }
  }

  pure def release(s: Shard): Shard =
    if (s.blind or s.frozen) { ...s, blind: false, frozen: false, unsure: false, stale: false, holders: s.holders.exclude(Set(X)) } else s

  // Home `h` drops what node 3 had.
  def dropped(l: List[Late], h: int): List[Late] =
    if (ORDER_STAYS or not(shards.get((h, "k")).frozen or shards.get((h, "k")).blind)) l
    else l.over(r => { ...r, passed: r.passed and at(views, r.view).mgr != h })

  // Done. A node that lost the role meanwhile has replayed it all the same.
  action endReplay = {
    nondet n = replays.keys().oneOf()
    val mine = replays.get(n)
    all {
      replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
      shards' = if (mine) shards.setBy((n, "f"), release).setBy((n, "k"), release) else shards,
      late' = if (mine) late.dropped(n) else late,
      recovery' = if (mine) recovery.set(n, { ...NONE, owed: viewOf(n).mgr != n }) else recovery,
      views' = views, view' = view, notices' = notices, sameNode, other' = other, floor' = floor,
    }
  }

  // It gives up between two tries, the role lost.
  action dropReplay = {
    nondet n = replays.keys().oneOf()
    all {
      not(replays.get(n)),
      replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
      views' = views, view' = view, shards' = shards, recovery' = recovery, notices' = notices, sameNode,
      other' = other, late' = late, floor' = floor,
    }
  }

  action sendNotice = {
    nondet n = MANAGERS.oneOf()
    all {
      recovery.get(n).owed,
      notices' = notices.union(Set((n, view.get(n)))),
      views' = views, view' = view, shards' = shards, recovery' = recovery, replays' = replays, sameNode,
      other' = other, late' = late, floor' = floor,
    }
  }

  // The home hears it, once or, its answer lost, again.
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
      late' = late.dropped(s),
      recovery' = if (acked) recovery.setBy(m._1, r => { ...r, owed: false }) else recovery,
      notices' = if (acked) notices.exclude(Set(m)) else notices,
      views' = views, view' = view, replays' = replays, sameNode, other' = other, floor' = floor,
    }
  }

  // ---- the mount and its lock ---------------------------------------------------

  // Needs a token of the FSM, and that the withdraw before was taken.
  action mount = {
    val s = viewOf(X).fsm
    val f = shards.get((s, "f"))
    all {
      xRuns, not(mounted), wd != "asks",
      f.serves, f.pending == Set(), not(f.blind), not(f.frozen),
      view.get(s) == view.get(X),
      if (MOUNT_WAITS) not(behind) else view.get(s) >= floor.get("f"),
      mounted' = true,
      wd' = "no",
      ghost' = false,
      shards' = shards.set((s, "f"), { ...f, holders: Set(X) }),
      // The new mount does not know to whom the node reported before it.
      floor' = floor.set("k", 1),
      views' = views, view' = view, recovery' = recovery, replays' = replays, notices' = notices,
      kept' = kept, unsure' = unsure, other' = other, late' = late,
    }
  }

  // What the home of view `sent` says to a request of node `n` made then.
  def answer(n: int, on: bool, sent: int): str = {
    val h = at(views, sent).mgr
    val s = shards.get((h, "k"))
    if (sent != view.get(h) or not(s.serves) or s.pending != Set() or s.blind or (n == X and s.frozen)) "refused"
    else if (on and s.holders.exclude(Set(n)) != Set()) "busy"
    else "ok"
  }

  pure def after(s: Shard, a: str, n: int, on: bool): Shard =
    if (a != "ok") s
    else { ...s, holders: if (on) s.holders.union(Set(n)) else s.holders.exclude(Set(n)) }

  // The mount asks for the lock, clears it, or tells the home what it has. A
  // grant of a home before the last one it reported to does not count.
  action ask = {
    nondet on = Set(true, false).oneOf()
    val e = view.get(X)
    val h = viewOf(X).mgr
    val a = answer(X, on, e)
    val counts = a == "ok" and e >= floor.get("k")
    // It may have been granted.
    val open = a == "ok" or (a == "refused" and not(on))
    all {
      xRuns, mounted,
      on != kept or unsure,
      shards' = shards.setBy((h, "k"), s => after(s, a, X, on)),
      kept' = if (counts) on else kept and on,
      unsure' = if (counts) false else unsure or open,
      late' = if (a == "refused") late
              else late.over(r => { ...r, passed: r.passed or at(views, r.view).mgr == h }),
      views' = views, view' = view, recovery' = recovery, replays' = replays, notices' = notices,
      mounted' = mounted, wd' = wd, ghost' = ghost, other' = other, floor' = floor,
    }
  }

  // The answer does not come, and the mount stops waiting: it goes by the
  // weaker of what it had and what it asked for.
  action askLate(most: int): bool = {
    nondet on = Set(true, false).oneOf()
    all {
      xRuns, mounted or (not(WITHDRAW_SILENT) and wd != "no"),
      late.length() < most,
      on != kept or unsure,
      kept' = (kept and on),
      unsure' = mounted,
      // Nothing is sent to a home that does not know node 3 in this life.
      late' = if (viewOf(viewOf(X).mgr).up and viewOf(viewOf(X).mgr).inc == latest.inc)
                late.append({ on: on, view: view.get(X), passed: false })
              else late,
      views' = views, view' = view, sameManagers, mounted' = mounted, wd' = wd, ghost' = ghost,
      other' = other, floor' = floor,
    }
  }

  // It arrives, or is lost.
  action serveLate = {
    nondet i = 0.to(late.length() - 1).oneOf()
    nondet lost = Set(true, false).oneOf()
    val r = late[i]
    val h = at(views, r.view).mgr
    val a = if (lost or r.passed) "refused" else answer(X, r.on, r.view)
    all {
      late.length() > 0,
      shards' = shards.setBy((h, "k"), s => after(s, a, X, r.on)),
      late' = range(0, late.length()).foldl(List(), (acc, j) =>
        if (j == i) acc
        else acc.append({ ...late[j], passed: late[j].passed or (a != "refused" and j < i and at(views, late[j].view).mgr == h) })),
      views' = views, view' = view, recovery' = recovery, replays' = replays, notices' = notices, sameNode,
      other' = other, floor' = floor,
    }
  }

  // The user on node 1 takes the lock, or clears it.
  action otherAsks = {
    val h = viewOf(1).mgr
    val a = answer(1, not(other), view.get(1))
    all {
      a != "refused",
      other' = if (a == "ok") not(other) else other,
      shards' = shards.setBy((h, "k"), s => after(s, a, 1, not(other))),
      views' = views, view' = view, recovery' = recovery, replays' = replays, notices' = notices, sameNode,
      late' = late, floor' = floor,
    }
  }

  // Steps the code has to turn down; they change nothing.
  action same = all {
    views' = views, view' = view, sameManagers, sameNode, other' = other, late' = late, floor' = floor,
  }

  // The withdrawn mount asks for the lock.
  action withdrawnRefused = all { xRuns, wd != "no", same }

  action others = any {
    installX, install, report, reportAgain, withdraw, takeWithdraw, askedEarly, startReplay, endReplay, dropReplay,
    sendNotice, hearNotice, mount, ask, serveLate, otherAsks, withdrawnRefused,
  }
  // Few enough states for every check.
  action stepFew = any { newView(4), askLate(1), others }

  // For the simulation and the replay on the code.
  action step = any {
    newView(5), installX, install, report, report, report, reportAgain, withdraw, takeWithdraw, askedEarly,
    startReplay, startReplay, endReplay, endReplay, dropReplay, sendNotice, hearNotice, mount, mount,
    ask, ask, askLate(2), serveLate, otherAsks, withdrawnRefused,
  }

  // ---- properties ---------------------------------------------------------------

  val exclusive = not(kept and other)

  def open(s: Shard): bool = s.serves and s.pending == Set() and not(s.blind)

  // The newest home, its table rebuilt, knows of every lock held, and of none
  // that is not, but for what node 3 knows it has to tell, or a recovery drops.
  val known = {
    val h = latest.mgr
    val s = shards.get((h, "k"))
    (view.get(h) == views.length() and open(s)) implies and {
      s.holders.contains(1) == other,
      (kept and not(unsure)) implies s.holders.contains(X),
      (s.holders.contains(X) and not(kept)) implies (unsure or s.frozen or wd == "asks"),
    }
  }

  // What the mount tells its home of a lock it holds is never refused for
  // another's.
  val restorable = (kept and view.get(viewOf(X).mgr) == view.get(X)) implies {
    val s = shards.get((viewOf(X).mgr, "k"))
    open(s) implies not(s.holders.contains(1))
  }

  // Nothing stays shut for good: with every node at the newest view and
  // nothing left to do, no shard waits for a recovery.
  val settled = (MANAGERS.forall(n => view.get(n) == views.length() and recovery.get(n) == NONE) and
      wd != "asks" and
      shards.keys().forall(s => shards.get(s).pending == Set() and not(shards.get(s).unsure))) implies
    shards.keys().forall(s => not(shards.get(s).blind) and not(shards.get(s).frozen))

  val safe = exclusive and known and restorable and settled
}
