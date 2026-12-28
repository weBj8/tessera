// Token partitions moving between managers (architecture §9.7, §15.2): each
// view names the manager of every key; a node that gains a key rebuilds its
// table from what the members report, while other nodes may still be at an
// older view, answers are on their way, and so are grants. `crates/tess-mbt`
// replays this module's traces on `Services` and `TokClient`.
//
// How a token is revoked is `tokens.qnt`'s matter: here a conflicting acquire
// takes the token from its holder in one step. Tokens are exclusive only, and
// no node fails.
module handover {
  pure val NODES = Set(1, 2)
  // Two keys of different partitions. Node 1 or node 2 manages both, or,
  // with both nodes managers (role 0), node 1 manages "b" and node 2 "a".
  pure val KEYS = Set("a", "b")
  pure val ROLES = Set(0, 1, 2)
  pure def owner(role: int, k: str): int =
    if (role != 0) role else if (k == "a") 2 else 1

  // Grant seqs are anchored at the epoch: `epoch << 40` in the code.
  pure def floorOf(epoch: int): int = epoch * 100
  pure def imax(a: int, b: int): int = if (a > b) a else b

  type Shard = {
    serves: bool,
    // The view the key was gained in.
    since: int,
    // Members whose report the rebuild waits for.
    pending: Set[int],
    // The seq of each holder's grant.
    holders: int -> int,
  }
  // A question to `node` about `keys`: open until `srv` has the answer or
  // gives the question up. `snap`: what the node held when it was asked.
  // `kept`: the node has put it off.
  type Ask = { srv: int, node: int, keys: Set[str], min: int, at: int, kept: bool, open: bool, answered: bool, snap: str -> int }
  type Grant = { node: int, key: str, seq: int }

  // The role of each epoch, from 1.
  var roles: List[int]
  var view: int -> int
  // The newest view each node has heard of, if newer than its own (else 0).
  var heard: int -> int
  var shards: (int, str) -> Shard
  var last: (int, str) -> int
  var asks: int -> Ask
  // The seq of the token each node trusts (0: none), and the seqs up to which
  // it refuses grants: of earlier managers, and given up.
  var held: (int, str) -> int
  var floor: (int, str) -> int
  var givenUp: (int, str) -> int
  var grants: Set[Grant]
  var granted: int

  pure def roleAt(rs: List[int], epoch: int): int = rs.nth(epoch - 1)
  // The least free id of a question by `srv` to `n`, so that the states stay
  // finite. Those put off have ids of their own.
  pure def idOf(old: int -> Ask, off: bool, srv: int, n: int): int = {
    val low = (if (off) 1000 else 0) + srv * 10 + n
    1.to(9).fold(-1, (id, k) =>
      if (id < 0 and not(old.keys().contains(k * 100 + low))) k * 100 + low else id)
  }
  pure val IDLE: Shard = { serves: false, since: 0, pending: Set(), holders: Map() }

  action init = all {
    roles' = List(1),
    view' = NODES.mapBy(n => 1),
    heard' = NODES.mapBy(n => 0),
    shards' = tuples(NODES, KEYS).mapBy(x =>
      if (x._1 == 1) { ...IDLE, serves: true, since: 1 } else IDLE),
    last' = tuples(NODES, KEYS).mapBy(x => if (x._1 == 1) floorOf(1) else 0),
    asks' = Map(),
    held' = tuples(NODES, KEYS).mapBy(x => 0),
    floor' = tuples(NODES, KEYS).mapBy(x => floorOf(1)),
    givenUp' = tuples(NODES, KEYS).mapBy(x => 0),
    grants' = Set(),
    granted' = 0,
  }

  // ---- views ------------------------------------------------------------------

  action newRole = {
    nondet role = ROLES.oneOf()
    all {
      role != roleAt(roles, roles.length()),
      roles' = roles.append(role),
      view' = view, heard' = heard, shards' = shards, last' = last, asks' = asks,
      held' = held, floor' = floor, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  // The file system manager (its keys move with "b") does not report while it
  // awaits reports itself. Nobody reports to a new one before they are at its
  // view: they may be replaying a journal, or yet withdraw to the one before.
  // They keep the question, asked in view `at`.
  pure def silent(rs: List[int], sh: (int, str) -> Shard, v: int -> int,
                  srv: int, n: int, about: Set[str], at: int): bool =
    n != srv and or {
      owner(roleAt(rs, v.get(n)), "b") == n and sh.get((n, "b")).pending != Set(),
      about.contains("b") and v.get(n) < at,
    }

  // The questions of `srv` still open, those it gives up left out, and new
  // ones to every member it waits for and has not asked. A member at a newer
  // view refuses, and is asked again later.
  pure def askAll(rs: List[int], srv: int, sh: (int, str) -> Shard, v: int -> int,
                  old: int -> Ask, giveUp: bool): int -> Ask = {
    val at = v.get(srv)
    val left = old.keys().filter(i =>
        not(giveUp and old.get(i).srv == srv and old.get(i).answered))
      .mapBy(i => if (giveUp and old.get(i).srv == srv) { ...old.get(i), open: false } else old.get(i))
    val about = KEYS.filter(k => sh.get((srv, k)).pending != Set())
    val low = about.fold(0, (m, k) => imax(m, floorOf(sh.get((srv, k)).since)))
    val waiting = NODES.filter(n =>
      about.exists(k => sh.get((srv, k)).pending.contains(n)) and
      v.get(n) <= at and
      not(left.keys().exists(i => left.get(i).open and left.get(i).srv == srv and left.get(i).node == n)))
    val quiet = waiting.filter(n => silent(rs, sh, v, srv, n, about, at))
    // Of the same questions kept for `srv`, only the last.
    val base = left.keys().filter(i =>
        not(left.get(i).kept and left.get(i).srv == srv and quiet.contains(left.get(i).node) and
          left.get(i).keys == about and left.get(i).min == low))
      .mapBy(i => left.get(i))
    waiting.fold(base, (m, n) => m.put(idOf(m, quiet.contains(n), srv, n),
      { srv: srv, node: n, keys: about, min: low, at: at, kept: quiet.contains(n),
        open: true, answered: false, snap: Map() }))
  }

  // Node `n` looks at the questions it kept: those of an earlier view it
  // refuses. Of two by one manager only the last matters: the first was given
  // up.
  pure def wake(rs: List[int], n: int, sh: (int, str) -> Shard, v: int -> int,
                old: int -> Ask): int -> Ask = {
    val mine = old.keys().filter(i => old.get(i).kept and old.get(i).node == n)
    val stale = mine.filter(i => old.get(i).at < v.get(n))
    val go = mine.exclude(stale).filter(i =>
      not(silent(rs, sh, v, old.get(i).srv, n, old.get(i).keys, old.get(i).at)))
    val rest = old.keys().exclude(stale).exclude(go).mapBy(i => old.get(i))
    val newest = go.filter(i => go.forall(j =>
      old.get(j).srv != old.get(i).srv or old.get(j).at <= old.get(i).at))
    newest.fold(rest, (m, i) =>
      m.put(idOf(m, false, old.get(i).srv, n), { ...old.get(i), kept: false }))
  }

  // Node `n` hears of a newer view, maybe not of every one before it: then
  // another node may have managed its keys meanwhile, and it starts over. If
  // the file system manager is another one, it asks for the reports it still
  // awaits again, of every member: who is being recovered comes with them.
  action install = {
    nondet n = NODES.oneOf()
    nondet epoch = 2.to(4).oneOf()
    all {
      epoch > view.get(n), epoch <= roles.length(),
      val role = roleAt(roles, epoch)
      val gains = KEYS.filter(k => owner(role, k) == n and
        (not(shards.get((n, k)).serves) or epoch > view.get(n) + 1))
      val other = owner(role, "b") != owner(roleAt(roles, view.get(n)), "b")
      val taken = shards.keys().mapBy(x =>
        if (x._1 != n) shards.get(x)
        else if (owner(role, x._2) != n) IDLE
        else if (gains.contains(x._2)) { serves: true, since: epoch, pending: NODES, holders: Map() }
        else shards.get(x))
      val again = other and KEYS.exists(k => taken.get((n, k)).pending != Set())
      val now = taken.keys().mapBy(x =>
        if (again and x._1 == n and taken.get(x).pending != Set()) { ...taken.get(x), pending: NODES }
        else taken.get(x))
      val v = view.set(n, epoch)
      all {
        view' = v,
        heard' = if (heard.get(n) > epoch) heard else heard.set(n, 0),
        shards' = now,
        last' = last.keys().mapBy(x =>
          if (x._1 == n and owner(role, x._2) == n) imax(last.get(x), floorOf(epoch)) else last.get(x)),
        // The roles come before the view: the timer's work is done first.
        asks' = wake(roles, n, now, v,
          askAll(roles, n, now, v,
            wake(roles, n, shards, view, askAll(roles, n, shards, view, asks, false)),
            again or gains != Set() or KEYS.forall(k => owner(role, k) != n))),
      },
      roles' = roles, held' = held, floor' = floor, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  // A peer in a newer view, or its own daemon, names it to node `n`.
  action hear = {
    nondet n = NODES.oneOf()
    nondet epoch = 2.to(4).oneOf()
    all {
      epoch > view.get(n), epoch > heard.get(n), epoch <= roles.length(),
      heard' = heard.set(n, epoch),
      roles' = roles, view' = view, shards' = shards, last' = last, asks' = asks,
      held' = held, floor' = floor, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  // The timer: members not asked yet, or that refused, are asked.
  action tick = {
    nondet n = NODES.oneOf()
    val more = wake(roles, n, shards, view,
      askAll(roles, n, shards, view, asks, false))
    all {
      more != asks,
      asks' = more,
      roles' = roles, view' = view, heard' = heard, shards' = shards, last' = last,
      held' = held, floor' = floor, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  // ---- reports ----------------------------------------------------------------

  // The member notes what it holds, and takes no grant of an earlier manager
  // from then on.
  action report = {
    nondet i = asks.keys().oneOf()
    val a = asks.get(i)
    val snap = a.keys.filter(k => held.get((a.node, k)) > 0).mapBy(k => held.get((a.node, k)))
    all {
      not(a.answered),
      not(a.kept),
      floor' = floor.keys().mapBy(x =>
        if (x._1 == a.node and a.keys.contains(x._2)) imax(floor.get(x), a.min) else floor.get(x)),
      asks' = asks.set(i, { ...a, answered: true, snap: snap }),
      roles' = roles, view' = view, heard' = heard, shards' = shards, last' = last,
      held' = held, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  // The answer reaches the manager. Every key it rebuilds then has the
  // member's report, so it may only count if it was asked about all of them.
  action hearReport = {
    nondet i = asks.keys().oneOf()
    val a = asks.get(i)
    // The file system manager in another view does not know yet whom it
    // recovers, nor does a member that became it and awaits reports itself:
    // it is asked again.
    val early = a.node != a.srv and
      or {
        view.get(a.node) != view.get(a.srv) and
          owner(roleAt(roles, view.get(a.srv)), "b") == a.node,
        owner(roleAt(roles, view.get(a.node)), "b") == a.node and
          shards.get((a.node, "b")).pending != Set(),
      }
    val counts = KEYS.filter(k =>
      a.open and not(early) and shards.get((a.srv, k)).pending.contains(a.node))
    val now = shards.keys().mapBy(x => {
      val s = shards.get(x)
      if (x._1 != a.srv or not(counts.contains(x._2))) s
      else {
        ...s, pending: s.pending.exclude(Set(a.node)),
        // It replaces an earlier report.
        holders: if (a.snap.keys().contains(x._2)) s.holders.put(a.node, a.snap.get(x._2))
          else s.holders.keys().exclude(Set(a.node)).mapBy(h => s.holders.get(h)),
      }
    })
    val rest = asks.keys().exclude(Set(i)).mapBy(j => asks.get(j))
    val woken = wake(roles, a.srv, now, view, rest)
    all {
      a.answered,
      shards' = now,
      last' = last.keys().mapBy(x =>
        if (x._1 == a.srv and counts.contains(x._2) and a.snap.keys().contains(x._2))
          imax(last.get(x), a.snap.get(x._2)) else last.get(x)),
      asks' = woken,
      roles' = roles, view' = view, heard' = heard,
      held' = held, floor' = floor, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  // ---- tokens -----------------------------------------------------------------

  def server(n: int, k: str): int = owner(roleAt(roles, view.get(n)), k)

  // The manager, as node `n` sees it, answers `n`.
  def answers(n: int, k: str): bool = {
    val s = server(n, k)
    val sh = shards.get((s, k))
    // Behind that view, it may not know yet who failed (`recovery.qnt`).
    // Neither grants nor takes one that has heard of a newer view: what that
    // changes of the disks it does not know (`repair.qnt`).
    view.get(s) == view.get(n) and heard.get(s) == 0 and heard.get(n) == 0 and sh.serves and sh.since <= view.get(n) and sh.pending == Set()
  }

  action acquire = {
    nondet n = NODES.oneOf()
    nondet k = KEYS.oneOf()
    val s = server(n, k)
    val sh = shards.get((s, k))
    val others = sh.holders.keys().exclude(Set(n))
    val seq = last.get((s, k)) + 1
    all {
      held.get((n, k)) == 0,
      answers(n, k),
      // A holder at a newer view refuses the revoke.
      others.forall(o => view.get(o) <= view.get(n)),
      held' = held.keys().mapBy(x => if (x._2 == k and others.contains(x._1)) 0 else held.get(x)),
      givenUp' = givenUp.keys().mapBy(x =>
        if (x._2 == k and others.contains(x._1))
          imax(givenUp.get(x), imax(held.get(x), last.get((s, k)))) else givenUp.get(x)),
      shards' = shards.set((s, k), { ...sh, holders: Map(n -> seq) }),
      last' = last.set((s, k), seq),
      // Reported to a later manager since: the node drops it.
      grants' = if (seq < floor.get((n, k))) grants
        else grants.union(Set({ node: n, key: k, seq: seq })),
      granted' = granted + 1,
      roles' = roles, view' = view, heard' = heard, asks' = asks, floor' = floor,
    }
  }

  action installGrant = {
    nondet g = grants.oneOf()
    val x = (g.node, g.key)
    all {
      held' = if (g.seq > floor.get(x) and g.seq > givenUp.get(x)) held.set(x, imax(held.get(x), g.seq)) else held,
      grants' = grants.exclude(Set(g)),
      roles' = roles, view' = view, heard' = heard, shards' = shards, last' = last, asks' = asks,
      floor' = floor, givenUp' = givenUp, granted' = granted,
    }
  }

  // Nothing changes: the replay checks that the code refuses as well.
  action acquireRefused = {
    nondet n = NODES.oneOf()
    nondet k = KEYS.oneOf()
    all {
      not(answers(n, k)),
      roles' = roles, view' = view, heard' = heard, shards' = shards, last' = last, asks' = asks,
      held' = held, floor' = floor, givenUp' = givenUp, grants' = grants, granted' = granted,
    }
  }

  action newRoleFew = all { roles.length() < 4, newRole }
  action step = any {
    newRoleFew, install, hear, tick, report, hearReport, acquire, installGrant, acquireRefused,
  }

  // The same with few grants: every state can be visited (`quint verify`).
  // Without `hear`, which only keeps `acquire` from what it may do here.
  pure val FEW = 2
  action acquireFew = all { granted < FEW, acquire }
  action stepFew = any { newRoleFew, install, tick, report, hearReport, acquireFew, installGrant }

  action newRoleFewer = all { roles.length() < 3, newRole }
  action stepFewer = any { newRoleFewer, install, tick, report, hearReport, acquireFew, installGrant }

  // ---- properties ---------------------------------------------------------------

  // No two nodes hold a key.
  val exclusive = KEYS.forall(k =>
    NODES.filter(n => held.get((n, k)) > 0).size() <= 1)

  // The manager of the newest view, once it has rebuilt its table, knows of
  // every token a node trusts.
  val known = KEYS.forall(k => {
    val s = owner(roleAt(roles, roles.length()), k)
    val sh = shards.get((s, k))
    (view.get(s) == roles.length() and sh.serves and sh.pending == Set()) implies
      NODES.forall(n => held.get((n, k)) > 0 implies sh.holders.keys().contains(n))
  })

  val safe = exclusive and known
}
