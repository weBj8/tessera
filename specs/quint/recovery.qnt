// A node fails or its mount withdraws, comes back, and its journal is replayed
// while the managers change (architecture §14.3-§14.5, §15.1, §15.2, §15.5): no
// token it held may be granted before its journal is replayed, and nobody may
// replay a journal once that is so.
//
// Nodes 1 and 2 are the managers: one is the file system manager (FSM), which
// replays journals, and one serves the partition of the only key; they may be
// the same. Node 3 mounts the file system and holds the key. Every node may
// crash, or be expelled, which it learns some time after the others; it comes
// back in another life (incarnation), which a view tells of. The mount of node
// 3 may withdraw, and the node stays a member.
//
// Late reports and grants are `handover.qnt`'s matter: here a member answers a
// report, and a grant arrives, in one step. So does the FSM's question what
// node 3 held; one that reaches a manager still behind only keeps node 3's
// tokens for longer. A manager holds nothing itself from when a view has it
// failed: the recovery of its own journal would be that of node 3's once more.
module recovery {
  pure val MANAGERS = Set(1, 2)
  pure val X = 3
  pure val NODES = Set(1, 2, X)

  // `inc`: the life of each node, member or, `out`, not; `boot`: how often it
  // had crashed.
  type View = { fsm: int, mgr: int, out: Set[int], inc: int -> int, boot: int -> int }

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

  // The FSM's recovery of node 3: none; to start, once the manager of the key
  // said whether node 3 held it ("ask"), or whatever it says ("must"), or
  // without asking it ("go"); replaying. `asker`: a withdraw is answered with
  // that answer. `owed`: the manager of the key is to hear that it is over.
  type Recovery = { state: str, owed: bool, asker: bool }
  pure val NONE: Recovery = { state: "none", owed: false, asker: false }

  // The withdrawn mount of node 3.
  type Withdraw = {
    // "stops" while writes it had started have not ended, "asks" until the FSM
    // took the withdraw, also without the mount ("gone"), "acked", or "reads"
    // once it got a token again. Else "no".
    state: str,
    // Views in which it was sent, that may still arrive.
    asked: Set[int],
    // The answer to the last one, sent in this view, is on its way.
    ack: bool,
  }
  pure val NOT: Withdraw = { state: "no", asked: Set(), ack: false }

  var views: List[View]
  var view: int -> int
  // Nodes that left the view and have not heard: they go on as before.
  var cut: Set[int]
  // Nodes that know of a newer view than their own.
  var behind: Set[int]
  var shards: (int, str) -> Shard
  var recovery: int -> Recovery
  // Nodes replaying node 3's journal: `old`, they read it before it was
  // replayed; `valid`, they have been the FSM ever since.
  var replays: int -> { old: bool, valid: bool }
  // Notices that node 3 is recovered, under way: sender and its view.
  var notices: Set[(int, int)]
  // Node 3's old journal names the key and is not replayed.
  var dirty: bool
  // It is not replayed, whatever it names.
  var open: bool
  var mounted: bool
  var wd: Withdraw
  var held: Set[int]
  // The view of the last manager of the key a node answered, if later than its
  // own (else 0): it takes no grant of an earlier one.
  var floor: int -> int

  pure def at(vs: List[View], e: int): View = vs.nth(e - 1)
  pure def member(v: View, n: int): bool = not(v.out.contains(n))
  // Node `n` is a member of both, in one life.
  pure def same(v: View, w: View, n: int): bool = member(v, n) and member(w, n) and v.inc.get(n) == w.inc.get(n)
  // Both have the same FSM, which remembers what it was told.
  pure def oneFsm(v: View, w: View): bool = v.fsm == w.fsm and same(v, w, v.fsm)

  def latest: View = at(views, views.length())
  def viewOf(n: int): View = at(views, view.get(n))
  // Node `n` runs, and takes itself for a member.
  def lives(n: int): bool = cut.contains(n) or same(latest, viewOf(n), n)
  // Both are members for each other, and neither crashed since the other's
  // view: who comes back from a crash is refused by those that do not know.
  def meet(a: int, b: int): bool = a == b or and {
    member(viewOf(a), b), member(viewOf(b), a),
    viewOf(a).boot.get(b) == viewOf(b).boot.get(b), viewOf(a).boot.get(a) == viewOf(b).boot.get(a),
  }
  // Node 3 must not say that it holds nothing.
  def withdraws: bool = Set("stops", "asks", "gone").contains(wd.state)
  // It may still write what its tokens covered.
  def writes: bool = mounted or wd.state == "stops"

  action init = all {
    views' = List({ fsm: 1, mgr: 1, out: Set(), inc: NODES.mapBy(_ => 0), boot: NODES.mapBy(_ => 0) }),
    view' = NODES.mapBy(_ => 1),
    cut' = Set(),
    behind' = Set(),
    shards' = tuples(MANAGERS, Set("f", "k")).mapBy(s =>
      if (s._1 == 1) { ...IDLE, serves: true } else IDLE),
    recovery' = MANAGERS.mapBy(n => NONE),
    replays' = Map(),
    notices' = Set(),
    dirty' = false,
    open' = false,
    mounted' = false,
    wd' = NOT,
    held' = Set(),
    floor' = NODES.mapBy(_ => 0),
  }

  // ---- views ------------------------------------------------------------------

  // Up to `max` views; managers fail `fails` times in all.
  action newView(max: int, fails: int): bool = {
    nondet fsm = MANAGERS.oneOf()
    nondet mgr = MANAGERS.oneOf()
    nondet who = NODES.union(Set(0)).oneOf()
    nondet how = Set("leaves", "cut", "restarts", "returns").oneOf()
    val old = latest
    val v = { fsm: fsm, mgr: mgr,
      out: if (Set("leaves", "cut").contains(how)) old.out.union(Set(who)).intersect(NODES) else old.out.exclude(Set(who)),
      inc: if (who != 0 and Set("restarts", "returns").contains(how)) old.inc.setBy(who, i => i + 1) else old.inc,
      boot: if (who != 0 and Set("restarts", "leaves").contains(how)) old.boot.setBy(who, i => i + 1) else old.boot }
    all {
      views.length() < max,
      who == 0 implies how == "leaves",
      who != 0 implies (how == "returns") == old.out.contains(who),
      // It asks to come back once it has heard.
      how == "returns" implies not(cut.contains(who)),
      how == "cut" implies lives(who),
      member(v, fsm), member(v, mgr),
      v != old,
      (MANAGERS.contains(who) and how != "returns") implies not(held.contains(who)),
      v.out.intersect(MANAGERS).size() + v.inc.get(1) + v.inc.get(2) <= fails,
      views' = views.append(v),
      if (Set("leaves", "restarts").contains(how) and who != 0) stops(who, cut)
      else all {
        cut' = if (how == "cut") cut.union(Set(who)) else cut,
        behind' = behind, shards' = shards, recovery' = recovery, replays' = replays, notices' = notices,
        dirty' = dirty, open' = open, mounted' = mounted, wd' = wd, held' = held, floor' = floor,
      },
      view' = view,
    }
  }

  // Node `n` ends this life: what it knew is gone, its journal stays.
  action stops(n: int, others: Set[int]): bool = all {
    cut' = others,
    behind' = behind.exclude(Set(n)),
    shards' = shards.keys().mapBy(s => if (s._1 == n) IDLE else shards.get(s)),
    recovery' = recovery.keys().mapBy(m => if (m == n) NONE else recovery.get(m)),
    replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
    notices' = notices.filter(m => m._1 != n),
    dirty' = (dirty or (n == X and held.contains(X))),
    open' = (open or (n == X and mounted)),
    mounted' = (mounted and n != X),
    // What was under way from or to it goes with its connections; an answer
    // that came before may as well have been heard then.
    wd' = if (n == X) NOT
      else { ...wd, asked: wd.asked.filter(e => at(views, e).fsm != n), ack: wd.ack and viewOf(X).fsm != n },
    held' = held.exclude(Set(n)),
    floor' = floor.set(n, 0),
  }

  // It hears that it was expelled. The mount of node 3 fails and forgets its
  // tokens without giving them back.
  action expel = {
    nondet n = NODES.oneOf()
    all {
      cut.contains(n),
      stops(n, cut.exclude(Set(n))),
      views' = views, view' = view,
    }
  }

  // Node `n` hears of a newer view from another node.
  action hear = {
    nondet n = NODES.oneOf()
    all {
      lives(n), view.get(n) < views.length(), not(behind.contains(n)),
      behind' = behind.union(Set(n)),
      views' = views, view' = view, cut' = cut, shards' = shards, recovery' = recovery, replays' = replays, notices' = notices,
      dirty' = dirty, open' = open, mounted' = mounted, wd' = wd, held' = held, floor' = floor,
    }
  }

  // Node `n` gets a view later than its own, maybe not every one before it: of
  // this life, or, stopped, of its next.
  def comes(n: int, e: int): bool = and {
    e > view.get(n), e <= views.length(),
    same(at(views, e), if (lives(n)) viewOf(n) else latest, n),
  }

  action installX = {
    nondet e = 2.to(views.length()).oneOf()
    val asks = Set("asks", "gone").contains(wd.state) or
      // Another FSM was not told, and may not know that the journal is not
      // replayed.
      (wd.state == "acked" and not(oneFsm(viewOf(X), at(views, e))))
    all {
      comes(X, e),
      view' = view.set(X, e),
      behind' = behind.exclude(Set(X)),
      // What was said in the view before is no answer in this one.
      wd' = { state: if (wd.state == "acked" and asks) "asks" else wd.state, ack: false,
        asked: if (asks and view.get(at(views, e).fsm) <= e) wd.asked.union(Set(e)) else wd.asked },
      floor' = floor.setBy(X, f => if (f > e) f else 0),
      views' = views, cut' = cut, shards' = shards, recovery' = recovery, replays' = replays, notices' = notices,
      dirty' = dirty, open' = open, mounted' = mounted, held' = held,
    }
  }

  action install = {
    nondet n = MANAGERS.oneOf()
    nondet e = 2.to(views.length()).oneOf()
    all {
      comes(n, e),
      val was = viewOf(n)
      val now = at(views, e)
      // Of its roles in a life before it knows nothing, and of the view then
      // only if it was expelled.
      val fresh = not(lives(n))
      val knew = was.boot.get(n) == now.boot.get(n)
      val anew = e > view.get(n) + 1
      // Node 3, a member here before, left, or left and came back.
      val failed = knew and member(was, X) and not(same(was, now, X))
      // The other manager did: its report is waited for no more.
      val lost = MANAGERS.filter(m => not(fresh) and member(was, m) and not(same(was, now, m)))
      val f = shards.get((n, "f"))
      val k = shards.get((n, "k"))
      val old = recovery.get(n)
      val isFsm = now.fsm == n
      val gainsF = isFsm and (not(f.serves) or anew)
      val keepsF = isFsm and not(gainsF)
      val members = NODES.filter(m => member(now, m))
      val other = fresh or not(oneFsm(was, now))
      // Under recovery here before: only the FSM itself knows.
      val known = isFsm and was.fsm == n and old.state != "none"
      // What one shard here knows of node 3 keeps its tokens on both.
      val known3 = Set(f, k).exists(s => s.holders.contains(X) or s.pending.contains(X))
      // A report of node 3 still waited for is lost to every table that is
      // being rebuilt.
      val lostReport = Set(f, k).exists(s => s.pending.contains(X))
      // It is to be recovered as far as a table begun now can tell.
      val blind0 = failed or not(member(now, X)) or known or (anew and (f.frozen or k.frozen) and not(other))
      def installed(s: Shard, mine: bool): Shard =
        if (not(mine)) IDLE
        else if (not(s.serves) or anew)
          { serves: true, pending: members, blind: blind0, frozen: blind0, unsure: false, holders: Set() }
        else if (failed)
          { ...s, pending: s.pending.exclude(lost).exclude(Set(X)), blind: s.blind or (lostReport and s.pending != Set()),
            frozen: s.frozen or known3 }
        else { ...s, pending: s.pending.exclude(lost) }
      val f0 = installed(f, isFsm)
      val nk = {
        val s0 = installed(k, now.mgr == n)
        // Whom the FSM recovers is another's to say now: all are asked again,
        // also if only the report of the FSM before was missing.
        val untold = k.pending.contains(was.fsm) and lost.contains(was.fsm)
        // Whom a new FSM recovers may have reported in a later life than the
        // journal is of.
        val s = if (gainsF and s0.serves and (s0.pending != Set() or untold) and f0.blind) { ...s0, blind: true, frozen: true } else s0
        if (s.serves and (s.pending != Set() or untold) and other) { ...s, pending: members }
        else if (s.serves and s.frozen and other and not(isFsm)) { ...s, unsure: true }
        else s
      }
      // This node knows by itself that node 3 is to be recovered. An FSM that
      // only finds a member blind in a table it kept waits for the member's
      // report, which says whether its journal was replayed.
      val gainsK = now.mgr == n and (not(k.serves) or anew)
      val lost3 = f0.blind or (nk.blind and gainsK)
      // Kept out from the start: it may be back before the answer is in.
      val nf = {
        // Also if the last report it waited for is given up with this view.
        val b = keepsF and gainsK and nk.blind and f.pending != Set()
        if (isFsm and (failed or lost3)) { ...f0, frozen: true, blind: f0.blind or b } else f0
      }
      // Whom it asks: the managers of the view node 3 failed in, too.
      val single = now.mgr == n or (keepsF and was.mgr == n)
      // It had both tables in the view node 3 failed in, and needed no answer.
      val decided = failed and was.fsm == n and was.mgr == n and known3
      // The manager of the key that was to be asked lost its table.
      val lostTable = keepsF and now.mgr != was.mgr and Set("ask", "must").contains(old.state)
      // A withdraw is not answered any more: that would be of a view before.
      val rec: Recovery =
        if (not(isFsm)) NONE
        else if (lost3)
          { ...NONE, state: if (known and Set("replay", "go").contains(old.state)) old.state else if (lostTable or single or decided) "go" else "must" }
        else if (keepsF and Set("replay", "go").contains(old.state)) old
        else if (keepsF and failed) {
          val must = old.owed or old.state == "must" or known3
          if (single) { ...NONE, state: if (must) "go" else "none", owed: not(must) and now.mgr != n and not(member(now, X)) }
          else { ...NONE, state: if (must) "must" else "ask" }
        }
        else if (lostTable) { ...NONE, state: "go" }
        else if (gainsF) NONE
        // A new manager of the key hears at once that node 3, not a member,
        // was recovered. Else it asks this FSM itself.
        else if (old.state == "none" and not(nf.frozen) and was.mgr == n and now.mgr != n and not(member(now, X)))
          { ...NONE, owed: true }
        else { ...old, owed: old.owed and now.mgr == was.mgr, asker: false }
      // Every shard here keeps node 3 out for a recovery that begins, and for
      // none that need not be.
      def kept(j: Shard): Shard =
        if (not(isFsm) or not(j.serves) or not(failed or lost3)) j
        else { ...j, frozen: rec.state != "none" }
      all {
        view' = view.set(n, e),
        behind' = behind.exclude(Set(n)),
        shards' = shards.set((n, "f"), kept(nf)).set((n, "k"), kept(nk)),
        recovery' = recovery.set(n, rec),
        floor' = floor.setBy(n, w => if (w > e) w else 0),
      },
      // Lost with the role, and not good for a later term.
      replays' = if (replays.keys().contains(n) and at(views, e).fsm != n) replays.setBy(n, j => { ...j, valid: false }) else replays,
      // What was sent to it in the view before is refused.
      notices' = notices.filter(m => m._1 == n or m._2 >= e),
      wd' = { ...wd, asked: wd.asked.filter(a => a >= e or at(views, a).fsm != n),
        ack: wd.ack and (viewOf(X).fsm != n or same(viewOf(n), at(views, e), X)) },
      views' = views, cut' = cut, dirty' = dirty, open' = open, mounted' = mounted, held' = held,
    }
  }

  // ---- reports ----------------------------------------------------------------

  // Node 3 holds nothing and has no journal open: the one of its last life,
  // or of its withdrawn mount, may not be replayed. A mount that got a token
  // since knows better: it may ask for the next one while the FSM recovers it.
  def unreplayed: bool = not(mounted) and not(held.contains(X)) and wd.state != "reads"

  // Member `m` answers manager `n`.
  action report = {
    nondet n = MANAGERS.oneOf()
    nondet m = NODES.oneOf()
    val v = viewOf(n)
    val f = shards.get((n, "f"))
    val k = shards.get((n, "k"))
    val toF = f.pending.contains(m)
    val toK = k.pending.contains(m)
    // One question for every table that is being rebuilt.
    val asksF = f.serves and (f.pending != Set() or f.blind)
    // The FSM of this view tells which nodes it recovers.
    val fromFsm = m == v.fsm and m != n
    all {
      lives(n), lives(m), same(v, viewOf(m), m), meet(n, m),
      toF or toK or (fromFsm and k.unsure),
      view.get(m) <= view.get(n),
      // One that withdraws tells only its FSM that it holds nothing, once its
      // writes have ended.
      (m == X and withdraws) implies (viewOf(X).fsm == n and v.fsm == n and wd.state != "stops"),
      not(m == X and takesForFsm(n)),
      // It is asked again until it is at this view and knows itself.
      fromFsm implies (view.get(m) == view.get(n) and shards.get((m, "f")).pending == Set()),
      // Nor does the FSM of an earlier view answer before it does.
      (m != n and m != X) implies shards.get((m, "f")).pending == Set(),
      // The new FSM hears nothing of one behind its view, nor of one that
      // still replays.
      (asksF and m != n) implies (view.get(m) == view.get(n) and not(replays.keys().contains(m))),
      val again = m == X and unreplayed and wd.state == "acked" and v.fsm == n and viewOf(X).fsm == n
      val lost = m == X and unreplayed and (asksF or withdraws or again)
      val clean = m == X and asksF and not(unreplayed)
      val r = recovery.get(n)
      val listed = fromFsm and recovery.get(m).state != "none"
      def heard(s: Shard, asked: bool, has: bool): Shard = {
        val a = if (asked) { ...s, pending: s.pending.exclude(Set(m)), holders: if (has) s.holders.union(Set(m)) else s.holders.exclude(Set(m)) } else s
        if (lost) { ...a, blind: s.blind or s.pending != Set(), frozen: true }
        else if (listed) { ...a, blind: a.blind or asked, frozen: true, unsure: false }
        else if (clean or (fromFsm and not(listed)))
          { ...a, blind: false, frozen: false, unsure: false,
            // A member let in keeps what it reported for this rebuild.
            holders: if ((s.frozen or s.blind) and not(member(v, X) and (s.pending != Set() or s.blind))) a.holders.exclude(Set(X)) else a.holders }
        else a
      }
      all {
        shards' = shards.set((n, "f"), if (f.serves) heard(f, toF, m == X and mounted) else f)
          .set((n, "k"), if (k.serves) heard(k, toK, held.contains(m)) else k),
        // Notices of the recovery before are not sent any more. Those it did
        // send came before the report, waited for it, and are void.
        notices' = if (fromFsm and toK) notices.exclude(Set((m, view.get(m)))) else notices,
        recovery' = if (fromFsm and toK and notices.contains((m, view.get(m)))) recovery.setBy(m, o => { ...o, owed: false })
          else if (lost) recovery.set(n,
            if (Set("replay", "go").contains(r.state)) { ...r, owed: false }
            else if (v.mgr == n) { ...NONE, state: "go" }
            else { ...r, owed: false, state: "must" })
          else if (clean) recovery.set(n, NONE)
          else recovery,
        // The FSM replays the journal once more: node 3 takes no token before
        // it is told so.
        wd' = if (again) { ...wd, state: "asks", asked: wd.asked.union(tells) }
          else if (lost and v.mgr == n and r.asker) answered(n)
          else wd,
      },
      floor' = if (toK and view.get(n) > view.get(m)) floor.setBy(m, w => if (w > view.get(n)) w else view.get(n)) else floor,
      views' = views, view' = view, cut' = cut, behind' = behind, replays' = replays,
      dirty' = dirty, open' = open, mounted' = mounted, held' = held,
    }
  }

  // Node 3, its withdraw answered, is asked by the FSM of its view, which is
  // that no more at its own.
  def takesForFsm(n: int): bool = and {
    unreplayed, wd.state == "acked", viewOf(X).fsm == n, viewOf(n).fsm != n,
  }

  // It withdraws once more, and its report says so: that counts for the FSM only.
  action reportAgain = {
    nondet n = MANAGERS.oneOf()
    all {
      Set("f", "k").exists(r => shards.get((n, r)).pending.contains(X)),
      lives(n), lives(X), same(viewOf(n), viewOf(X), X), meet(n, X), view.get(X) <= view.get(n),
      takesForFsm(n),
      wd' = { ...wd, state: "asks", asked: wd.asked.union(tells) },
      keeps,
    }
  }

  // Node 3 is asked, or was before, what it holds, and must not answer: it was
  // expelled, or withdraws.
  action reportRefused = {
    nondet n = MANAGERS.oneOf()
    all {
      Set("f", "k").exists(r => shards.get((n, r)).pending.contains(X)),
      lives(n), view.get(X) == view.get(n),
      not(lives(X)) or wd.state == "stops" or (withdraws and viewOf(n).fsm != n),
      keeps, wd' = wd,
    }
  }

  // ---- withdraw ---------------------------------------------------------------

  // A metadata error: the mount starts no write any more and forgets its tokens.
  action withdraw = all {
    lives(X), mounted,
    wd' = { ...wd, state: "stops" },
    dirty' = (dirty or held.contains(X)),
    open' = true,
    mounted' = false,
    held' = held.exclude(Set(X)),
    views' = views, view' = view, cut' = cut, behind' = behind, shards' = shards, recovery' = recovery, replays' = replays,
    notices' = notices, floor' = floor,
  }

  // Nothing changes but `wd`.
  action keeps = all {
    views' = views, view' = view, cut' = cut, behind' = behind, shards' = shards, recovery' = recovery, replays' = replays,
    notices' = notices, dirty' = dirty, open' = open, mounted' = mounted, held' = held, floor' = floor,
  }

  // The last write it had started ended: the FSM is told, again and again.
  action writesEnd = all {
    wd.state == "stops",
    wd' = { state: "asks", asked: wd.asked.union(tells), ack: false },
    keeps,
  }

  // The withdrawn mount is unmounted. The withdraw goes on.
  action unmount = all {
    Set("asks", "acked", "reads").contains(wd.state),
    wd' = { ...wd, state: if (wd.state == "asks") "gone" else "no" },
    held' = held.exclude(Set(X)),
    views' = views, view' = view, cut' = cut, behind' = behind, shards' = shards, recovery' = recovery, replays' = replays,
    notices' = notices, dirty' = dirty, open' = open, mounted' = mounted, floor' = floor,
  }

  // The view it asks the FSM in now: of none while it heard of a later one. It
  // may have reported to a manager of that, which this FSM would not tell.
  def tells: Set[int] = if (behind.contains(X)) Set() else Set(view.get(X))

  // FSM `n` answers the request of node 3 in its view. It counts if node 3 is
  // still there.
  def answered(n: int): Withdraw =
    if (view.get(X) == view.get(n) and lives(X) and Set("asks", "gone").contains(wd.state)) { ...wd, ack: true } else wd

  // The FSM hears of a withdraw, maybe not for the first time. It freezes what
  // node 3 holds, and answers once the manager of the key has, too.
  action hearWithdraw = {
    nondet e = wd.asked.oneOf()
    val n = at(views, e).fsm
    val f = shards.get((n, "f"))
    val k = shards.get((n, "k"))
    val old = recovery.get(n)
    val single = viewOf(n).mgr == n
    val must = old.owed or old.state == "must" or f.holders.contains(X) or k.holders.contains(X)
    val under = Set("replay", "go").contains(old.state)
    all {
      lives(n), view.get(n) == e,
      f.pending == Set(), k.pending == Set(),
      recovery' = recovery.set(n,
        if (under) { ...old, owed: false }
        else if (single) { ...NONE, state: if (must) "go" else "none" }
        else { state: if (must) "must" else "ask", owed: false, asker: true }),
      shards' = if (must or not(single))
          shards.setBy((n, "f"), j => { ...j, frozen: true })
            .setBy((n, "k"), j => if (j.serves) { ...j, frozen: true } else j)
        else shards,
      // Its answer to the request before is not one to the last.
      wd' = if (under or single) answered(n) else { ...wd, ack: wd.ack and view.get(X) != e },
      views' = views, view' = view, cut' = cut, behind' = behind, replays' = replays, notices' = notices,
      dirty' = dirty, open' = open, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  // The answer counts only to the last request, else the FSM would take the
  // next for another withdraw; and only from the FSM of this view: one ahead of
  // node 3 may not have told a manager whom node 3 still answers.
  action hearAck = all {
    lives(X), wd.ack, not(behind.contains(X)),
    wd' = { state: if (wd.state == "gone") "no" else "acked", ack: false, asked: wd.asked.exclude(Set(view.get(X))) },
    keeps,
  }

  // ---- recovery ---------------------------------------------------------------

  // The FSM has every member's report, so no other node replays; the manager
  // of the key says whether node 3 held it, and keeps it. One whose table is
  // not rebuilt yet says that it may have. It keeps node 3 out in any case: a
  // withdrawn mount asks it for tokens without having one of the FSM.
  action startReplay = {
    nondet n = MANAGERS.oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    val r = recovery.get(n)
    all {
      lives(n), viewOf(n).fsm == n,
      Set("ask", "must", "go").contains(r.state),
      // It may have lost the role in the newer view.
      not(behind.contains(n)),
      shards.get((n, "f")).pending == Set(),
      s == n implies k.pending == Set(),
      // One of its own earlier term has to stop first.
      not(replays.keys().contains(n)),
      r.state != "go" implies (s != n and lives(s) and view.get(s) == view.get(n)),
      val unknown = r.state != "go" and k.pending != Set()
      val holds = unknown or k.holders.contains(X) or k.frozen
      val must = r.state != "ask" or holds
      all {
        // Nodes that left this view are fenced first (§14.4).
        must implies cut.forall(c => same(viewOf(n), viewOf(c), c)),
        // The other manager may have been told that it is under way.
        recovery' = recovery.set(n, { ...NONE, owed: not(must), state: if (must) "replay" else "none" }),
        replays' = if (must) replays.put(n, { old: dirty, valid: true }) else replays,
        shards' = {
          val f = shards.setBy((n, "f"), j => if (must) { ...j, frozen: true } else release(j))
          if (r.state == "go") f
          else f.setBy((s, "k"), j => { ...j, blind: j.blind or unknown, frozen: true })
        },
      },
      wd' = if (r.state != "go" and r.asker) answered(n) else wd,
      // A notice from before the question is void.
      notices' = if (r.state == "go") notices else notices.exclude(Set((n, view.get(n)))),
      views' = views, view' = view, cut' = cut, behind' = behind,
      dirty' = dirty, open' = open, mounted' = mounted, held' = held, floor' = floor,
    }
  }

  pure def release(s: Shard): Shard =
    if (s.blind or s.frozen) { ...s, blind: false, frozen: false, unsure: false, holders: s.holders.exclude(Set(X)) } else s

  // Done. A node that lost the role meanwhile has replayed it all the same.
  action endReplay = {
    nondet n = replays.keys().oneOf()
    val mine = replays.get(n).valid
    all {
      replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
      dirty' = if (replays.get(n).old) false else dirty,
      open' = false,
      shards' = if (mine) shards.setBy((n, "f"), release).setBy((n, "k"), release) else shards,
      recovery' = if (mine) recovery.set(n, { ...NONE, owed: viewOf(n).mgr != n }) else recovery,
      views' = views, view' = view, cut' = cut, behind' = behind, notices' = notices, mounted' = mounted, wd' = wd,
      held' = held, floor' = floor,
    }
  }

  // It gives up between two tries, the role lost, or maybe lost.
  action dropReplay = {
    nondet n = replays.keys().oneOf()
    val mine = replays.get(n).valid
    all {
      not(mine) or behind.contains(n),
      replays' = replays.keys().exclude(Set(n)).mapBy(m => replays.get(m)),
      recovery' = if (mine) recovery.set(n, { ...NONE, state: "go" }) else recovery,
      views' = views, view' = view, cut' = cut, behind' = behind, shards' = shards, notices' = notices,
      dirty' = dirty, open' = open, mounted' = mounted, wd' = wd, held' = held, floor' = floor,
    }
  }

  action sendNotice = {
    nondet n = MANAGERS.oneOf()
    all {
      lives(n), recovery.get(n).owed, not(notices.contains((n, view.get(n)))),
      notices' = notices.union(Set((n, view.get(n)))),
      views' = views, view' = view, cut' = cut, behind' = behind, shards' = shards, recovery' = recovery, replays' = replays,
      dirty' = dirty, open' = open, mounted' = mounted, wd' = wd, held' = held, floor' = floor,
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
      lives(s), m._2 == view.get(s),
      viewOf(s).fsm == m._1,
      k.serves,
      // It has not heard yet whom the FSM recovers.
      not(k.pending.contains(m._1)),
      shards' = shards.set((s, "k"), release(k)),
      recovery' = if (acked) recovery.setBy(m._1, r => { ...r, owed: false }) else recovery,
      notices' = if (acked) notices.exclude(Set(m)) else notices,
      views' = views, view' = view, cut' = cut, behind' = behind, replays' = replays,
      dirty' = dirty, open' = open, mounted' = mounted, wd' = wd, held' = held, floor' = floor,
    }
  }

  // ---- tokens -----------------------------------------------------------------

  // Manager `s` answers node `n`, which takes its grant.
  def grants(s: int, role: str, n: int): bool = {
    val sh = shards.get((s, role))
    and {
      lives(s), lives(n),
      sh.serves, sh.pending == Set(), not(sh.blind),
      n == X implies not(sh.frozen),
      // At a view behind the node's it may not know yet that a holder failed.
      view.get(s) == view.get(n),
      // It may have lost the role, and the node may have reported to another.
      not(behind.contains(s)), not(behind.contains(n)),
      role == "k" implies floor.get(n) == 0,
    }
  }

  // Needs a token of the FSM; the node replays its own journal if it is dirty.
  action mount = all {
    not(mounted), not(withdraws),
    grants(viewOf(X).fsm, "f", X),
    mounted' = true,
    dirty' = false,
    open' = false,
    // What the withdrawn mount read under is forgotten.
    held' = held.exclude(Set(X)),
    wd' = { ...wd, state: "no" },
    shards' = shards.setBy((viewOf(X).fsm, "f"), f => { ...f, holders: Set(X) }),
    views' = views, view' = view, cut' = cut, behind' = behind, recovery' = recovery, replays' = replays,
    notices' = notices, floor' = floor,
  }

  // Its mount asks for tokens; so does a withdrawn one, to read.
  def reads: bool = mounted or Set("acked", "reads").contains(wd.state)

  // Holder `o` answers the manager's revoke for node `n`: it gives up, or holds
  // nothing.
  def yields(o: int, n: int): bool = and {
    lives(o), same(viewOf(n), viewOf(o), o), meet(viewOf(n).mgr, o),
    // A holder at a later view does not answer a revoke from this one, nor one
    // that the node cannot reach.
    view.get(o) <= view.get(n),
    meet(n, o),
    o == X implies not(withdraws),
  }

  action acquire = {
    nondet n = NODES.oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    val others = k.holders.exclude(Set(n))
    all {
      not(held.contains(n)),
      if (n == X) reads else not(cut.contains(n)),
      grants(s, "k", n),
      others.forall(o => yields(o, n)),
      // Node 3's token stays while it is recovered.
      others.contains(X) implies not(k.frozen),
      shards' = shards.set((s, "k"), { ...k, holders: Set(n) }),
      held' = held.exclude(others).union(Set(n)),
      wd' = if (n == X and wd.state == "acked") { ...wd, state: "reads" } else wd,
      views' = views, view' = view, cut' = cut, behind' = behind, recovery' = recovery, replays' = replays, notices' = notices,
      dirty' = dirty, open' = open, mounted' = mounted, floor' = floor,
    }
  }

  // Steps the code has to turn down.
  action mountRefused = {
    val s = viewOf(X).fsm
    val f = shards.get((s, "f"))
    all {
      lives(X), lives(s), not(mounted), not(withdraws), view.get(s) == view.get(X), f.serves,
      f.pending != Set() or f.blind or f.frozen or behind.contains(s) or behind.contains(X),
      keeps, wd' = wd,
    }
  }

  action acquireRefused = {
    nondet n = NODES.oneOf()
    val s = viewOf(n).mgr
    val k = shards.get((s, "k"))
    all {
      not(held.contains(n)), lives(n), lives(s),
      n == X implies reads,
      view.get(s) == view.get(n), k.serves,
      val early = k.pending != Set() or k.blind or behind.contains(s) or behind.contains(n) or
        (k.frozen and (n == X or k.holders.contains(X)))
      // Of several holders those that can give up do, for nothing; the table
      // forgets them when all have.
      val gone = if (early) Set() else k.holders.filter(o => o != n and yields(o, n))
      all {
        early or (n != X and k.holders.contains(X) and not(yields(X, n))),
        held' = held.exclude(gone),
      },
      views' = views, view' = view, cut' = cut, behind' = behind, shards' = shards, recovery' = recovery, replays' = replays,
      notices' = notices, dirty' = dirty, open' = open, mounted' = mounted, floor' = floor, wd' = wd,
    }
  }

  action rest = any {
    expel, hear, installX, install, report, reportAgain, reportRefused, startReplay, endReplay, dropReplay,
    sendNotice, hearNotice, mount, acquire, mountRefused, acquireRefused,
  }
  action withdraws3 = any { withdraw, writesEnd, unmount, hearWithdraw, hearAck }

  // Two views: 70 thousand states, for trying out changes.
  action stepFew = any { newView(2, 1), rest, withdraws3 }
  // Every state of three views, nodes 1 and 2 failing once in all: 10 million.
  action stepAll = any { newView(3, 1), rest, withdraws3 }

  // For the simulation and the replay on the code: more of what fails and
  // recovers, less of nodes 1 and 2 taking the key from each other.
  action step = any {
    newView(5, 2), expel, hear, installX, install, install, report, report, reportAgain, reportRefused,
    startReplay, startReplay, endReplay, dropReplay, sendNotice, hearNotice,
    withdraw, writesEnd, unmount, hearWithdraw, hearWithdraw, hearAck,
    mount, mount, mountRefused, acquireRefused,
    all { reads, not(held.contains(X)), acquire },
    all { MANAGERS.exists(n => shards.get((n, "k")).holders.contains(X)), acquire },
  }

  // ---- properties ---------------------------------------------------------------

  val exclusive = held.size() <= 1
  // What an unreplayed journal names is nobody's.
  val covered = dirty implies held == Set()
  // Nobody replays a journal its node writes, or an old copy of it over what
  // was written since; nor do two at a time.
  val alone = replays.keys().size() <= 1 and
    replays.keys().forall(n => not(writes) and (replays.get(n).old implies held == Set()))
  // A token shows a withdrawn mount that its journal was replayed: the next FSM
  // is not told of it.
  val replayed = wd.state == "reads" implies not(open)

  // Nothing stays shut for good: with every node at the newest view and
  // nothing left to do, no shard waits for a recovery.
  val settled = (MANAGERS.forall(n => view.get(n) == views.length() and
      recovery.get(n) == NONE) and cut == Set() and not(withdraws) and
      shards.keys().forall(s => shards.get(s).pending == Set() and not(shards.get(s).unsure))) implies
    shards.keys().forall(s => not(shards.get(s).blind) and not(shards.get(s).frozen))

  val safe = exclusive and covered and alone and replayed and settled
}
