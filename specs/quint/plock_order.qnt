// What a lock home remembers of the requests it handled (architecture §11.9):
// none of a node takes effect after a later one for the same lock owner, nor
// once the mount or the node that sent it is gone. The home remembers the
// owners asked for last, and forgets the others.
// `crates/tess-mbt` replays this module's traces on `Services`, `TokShard`
// (`PlockOrder`) and `HeldLocks`.
//
// One range of one file, shared or exclusive, and one home. Node A has two lock
// owners, crashes and comes back, and its mounts withdraw; its requests may be
// late. A user on the home's own node takes the lock, too. That homes move is
// the matter of `plocks.qnt` and `plock_failures.qnt`.
module plock_order {
  // ---- rules: each is needed ----------------------------------------------------

  // A home refuses what is older than the last request it handled for an owner,
  pure val ORDERED = true
  // or, if it does not remember that, than any it forgot.
  pure val FLOOR = true
  // What was handled for a node in its last life says nothing of this one.
  pure val RESTART_FORGETS = true
  // The recovery of a node does not make the home forget: it may have been for a
  // mount that withdrew, and the node goes on.
  pure val RECOVERY_REMEMBERS = true
  // The last id a withdrawn mount's requests may have is named to the home.
  pure val WITHDRAW_NAMED = true
  // A mount that gives up goes by the weaker of what it had and asked for.
  pure val WEAKER = true

  pure val OWNERS = Set(1, 2)
  // Of a lock: none, read, write.
  pure val KINDS = 0.to(2)

  // Ids of requests: `BOOT` times the boot id of the node, and a count that
  // starts anew with it.
  pure val BOOT = 100
  type Late = { id: int, owner: int, kind: int }
  // The last request handled for an owner, 0: not remembered. `old`: among
  // those forgotten next.
  type Last = { id: int, old: bool }
  pure val FORGOTTEN: Last = { id: 0, old: false }

  // The home: the locks of node A, by owner, and of its own user.
  var home: int -> int
  var others: int
  var last: int -> Last
  // The latest request of those forgotten, and of those forgotten next.
  var floor: int
  var aging: int
  // Nothing of node A is granted or dropped before it is recovered.
  var frozen: bool

  // Node A: "up", "crashed", or "stops" while its withdrawn mount is not known
  // to the home; "gone" until another mount follows.
  var node: str
  var boot: int
  // What the owners have, and those of whom it does not know what the home has.
  var kept: int -> int
  var unsure: Set[int]
  // Requests nobody waits for, oldest first.
  var late: List[Late]

  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure def clash(a: int, b: int): bool = a + b > 2

  action init = all {
    home' = OWNERS.mapBy(_ => 0),
    others' = 0,
    last' = OWNERS.mapBy(_ => FORGOTTEN),
    floor' = 0,
    aging' = 0,
    frozen' = false,
    node' = "up",
    boot' = 2,
    kept' = OWNERS.mapBy(_ => 0),
    unsure' = Set(),
    late' = List(),
  }

  // What the home remembers.
  type Order = { last: int -> Last, floor: int, aging: int }
  def order: Order = { last: last, floor: floor, aging: aging }
  pure val EMPTY: Order = { last: OWNERS.mapBy(_ => FORGOTTEN), floor: 0, aging: 0 }

  // Sets the memory and the requests under way. The counts of the ids are made
  // as small as they can be in the same order.
  action remember(o: Order, l: List[Late]): bool = {
    val ids = l.foldl(Set(o.floor, o.aging), (s, r) => s.union(Set(r.id)))
      .union(OWNERS.map(w => o.last.get(w).id))
    def small(id: int): int =
      if (id == 0) 0 else id / BOOT * BOOT + ids.filter(i => i / BOOT == id / BOOT and i <= id).size()
    all {
      last' = o.last.keys().mapBy(w => { ...o.last.get(w), id: small(o.last.get(w).id) }),
      floor' = small(o.floor),
      aging' = small(o.aging),
      late' = l.foldl(List(), (acc, r) => acc.append({ ...r, id: small(r.id) })),
    }
  }

  // The id of the next request of node A.
  def fresh: int = {
    val ids = late.foldl(Set(floor, aging), (s, r) => s.union(Set(r.id)))
      .union(OWNERS.map(w => last.get(w).id))
    boot * BOOT + ids.filter(i => i / BOOT == boot).fold(0, (m, i) => imax(m, i % BOOT)) + 1
  }

  // Whether request `id` for `owner` comes after what the home handled. Those of
  // another boot are not compared.
  pure def isNew(o: Order, owner: int, id: int): bool = {
    val w = o.last.get(owner)
    val m = if (w.id != 0) (if (ORDERED) w.id else 0) else if (FLOOR) o.floor else 0
    m / BOOT != id / BOOT or m < id
  }

  // What the home says to request `id` of node A.
  def answer(owner: int, kind: int, id: int): str =
    if (frozen or not(isNew(order, owner, id))) "refused"
    else if (kind != 0 and (clash(kind, others) or OWNERS.exists(w => w != owner and clash(kind, home.get(w))))) "busy"
    else "ok"

  def handled(owner: int, id: int): Order = { ...order, last: last.set(owner, { id: id, old: false }) }

  // ---- node A -------------------------------------------------------------------

  // An owner sets a lock, clears it, or tells the home what it has.
  action ask = {
    nondet owner = OWNERS.oneOf()
    nondet kind = KINDS.oneOf()
    val a = answer(owner, kind, fresh)
    all {
      node == "up",
      a != "refused",
      kind != kept.get(owner) or unsure.contains(owner),
      home' = if (a == "ok") home.set(owner, kind) else home,
      kept' = if (a == "ok") kept.set(owner, kind) else kept,
      unsure' = if (a == "ok") unsure.exclude(Set(owner)) else unsure,
      remember(handled(owner, fresh), late),
      others' = others, frozen' = frozen, node' = node, boot' = boot,
    }
  }

  // It gives up: the request is under way.
  action askLate(most: int): bool = {
    nondet owner = OWNERS.oneOf()
    nondet kind = KINDS.oneOf()
    all {
      node == "up",
      late.length() < most,
      kind != kept.get(owner) or unsure.contains(owner),
      kept' = if (WEAKER) kept.setBy(owner, k => imin(k, kind)) else kept,
      unsure' = unsure.union(Set(owner)),
      remember(order, late.append({ id: fresh, owner: owner, kind: kind })),
      home' = home, others' = others, frozen' = frozen, node' = node, boot' = boot,
    }
  }

  // One arrives, or is lost.
  action serveLate = {
    nondet i = 0.to(late.length() - 1).oneOf()
    nondet lost = Set(true, false).oneOf()
    val r = late[i]
    val a = if (lost) "refused" else answer(r.owner, r.kind, r.id)
    val rest = late.slice(0, i).concat(late.slice(i + 1, late.length()))
    all {
      late.length() > 0,
      home' = if (a == "ok") home.set(r.owner, r.kind) else home,
      remember(if (a == "refused") order else handled(r.owner, r.id), rest),
      others' = others, frozen' = frozen, node' = node, boot' = boot, kept' = kept, unsure' = unsure,
    }
  }

  // Requests for so many other owners that the home forgets some.
  action flood = all {
    node == "up", not(frozen),
    remember({
      floor: imax(floor, aging),
      aging: fresh,
      last: last.keys().mapBy(w => {
        val l = last.get(w)
        if (l.id == 0 or l.old) FORGOTTEN else { ...l, old: true }
      }),
    }, late),
    home' = home, others' = others, frozen' = frozen, node' = node, boot' = boot, kept' = kept, unsure' = unsure,
  }

  // ---- the end of a mount, or a node ----------------------------------------------

  action ends(how: str): bool = all {
    node == "up",
    node' = how,
    kept' = OWNERS.mapBy(_ => 0),
    unsure' = Set(),
    last' = last, floor' = floor, aging' = aging, late' = late,
    home' = home, others' = others, frozen' = frozen, boot' = boot,
  }

  action crash(boots: Set[int]): bool = all {
    boots.exists(b => b != boot),
    ends("crashed"),
  }

  // The home sees it back, in another life, whose ids are higher or lower. What
  // was under way is lost with the connections.
  action back(boots: Set[int]): bool = {
    nondet b = boots.oneOf()
    all {
      node == "crashed", b != boot,
      boot' = b,
      node' = "gone",
      frozen' = true,
      remember(if (RESTART_FORGETS) EMPTY else order, List()),
      home' = home, others' = others, kept' = kept, unsure' = unsure,
    }
  }

  action withdraw = ends("stops")

  // The home hears of the withdraw.
  action named = all {
    node == "stops",
    node' = "gone",
    frozen' = true,
    remember(if (WITHDRAW_NAMED) { last: OWNERS.mapBy(_ => FORGOTTEN), floor: fresh, aging: fresh } else order, late),
    home' = home, others' = others, boot' = boot, kept' = kept, unsure' = unsure,
  }

  action recovered = all {
    node == "gone", frozen,
    frozen' = false,
    home' = OWNERS.mapBy(_ => 0),
    remember(if (RECOVERY_REMEMBERS) order else EMPTY, late),
    others' = others, node' = node, boot' = boot, kept' = kept, unsure' = unsure,
  }

  action mount = all {
    node == "gone", not(frozen),
    node' = "up",
    last' = last, floor' = floor, aging' = aging, late' = late,
    home' = home, others' = others, frozen' = frozen, boot' = boot, kept' = kept, unsure' = unsure,
  }

  // ---- the user on the home's node ------------------------------------------------

  action otherAsks = {
    nondet kind = KINDS.oneOf()
    all {
      kind != others,
      others' = if (OWNERS.exists(w => clash(kind, home.get(w)))) others else kind,
      last' = last, floor' = floor, aging' = aging, late' = late,
      home' = home, frozen' = frozen, node' = node, boot' = boot, kept' = kept, unsure' = unsure,
    }
  }

  action rest = any { ask, serveLate, flood, withdraw, named, recovered, mount, otherAsks }
  // Few enough states for every check.
  action stepFew = any { askLate(2), crash(Set(1, 3)), back(Set(1, 3)), rest }
  // For the simulation and the replay on the code.
  action step = any { askLate(4), ask, serveLate, flood, crash(1.to(4)), back(1.to(4)), rest }

  // ---- properties ---------------------------------------------------------------

  val exclusive = and {
    OWNERS.forall(w => not(clash(kept.get(w), others))),
    not(clash(kept.get(1), kept.get(2))),
  }

  // The home knows what the owners have, but for what the node knows it has to
  // tell, or a recovery drops.
  val known = OWNERS.forall(w =>
    home.get(w) == kept.get(w) or unsure.contains(w) or frozen or Set("crashed", "stops").contains(node))

  // What the node tells the home is never refused for another's lock.
  val restorable = OWNERS.forall(w => kept.get(w) != 0 implies
    not(clash(kept.get(w), others)) and OWNERS.forall(v => v != w implies not(clash(kept.get(w), home.get(v)))))

  val safe = exclusive and known and restorable
}
