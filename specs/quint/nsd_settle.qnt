// Remote NSD writes with unknown outcome (NsdSettle, architecture §13.5), and
// the fencing of members that left (§14.4, §14.5).
//
// Clients 1 and 2 write one block under an exclusive token, through the NSD
// server S, over a network that delays, reorders and loses. A client whose
// write got no answer settles it before it writes again or gives the token
// up: S says it has ended or never will run, or this node was expelled, or S
// left the view. A token whose holder left goes on once S has fenced the view
// without it.
//
// Every node learns of a view by itself. S drains the requests of removed
// members after it installed the view, one drain per view, which end in any
// order: meanwhile a removed client that does not know it yet still gives
// tokens up to a manager that does not know it either. A discard is a write
// here.
//
// Not modelled: the disk lease by time. A write runs only if it came with S's
// own view, since a newer one ends S's lease at once (§14.5); a server that
// was removed ends what it runs before it serves again.
module nsd_settle {
  pure val CLIENTS = Set(1, 2)
  pure val S = 3
  pure val M = 4                    // the token manager, always a member
  pure val MAX_WRITES = 3
  pure val MAX_VIEWS = 4

  // Incarnations of the clients, 0: not a member; whether S is one.
  type View = { inc: int -> int, server: bool }
  type Write = { from: int, inc: int, xid: int, epoch: int }
  // `gone`: the views S installed since that removed its sender.
  type Active = { w: Write, started: bool, gone: Set[int] }
  // `write`: the xid not known to have ended, 0 for none; `unsure`: its
  // answer will not come.
  type Client = { inc: int, token: bool, write: int, unsure: bool }

  var views: List[View]
  var view: int -> int              // the view each node is in, from 1
  var client: int -> Client         // inc 0: expelled
  var holder: (int, int)            // the manager's: node and incarnation
  var nextXid: int
  var net: Set[Write]
  var active: Set[Active]           // at S, waiting for a thread or running
  var refused: Set[(int, int)]      // at S
  var fenced: int                   // at S: the view it is drained for
  var drains: Set[int]              // at S: the views whose drain has not ended
  // Writes a client went on after, and whether one landed later than that, or
  // while somebody else had the token.
  var ended: Set[int]
  var late: bool

  pure def at(vs: List[View], e: int): View = vs[e - 1]
  val latest = views.length()
  pure val nobody = (0, 0)

  action init = all {
    views' = [{ inc: CLIENTS.mapBy(_ => 1), server: true }],
    view' = Set(1, 2, S, M).mapBy(_ => 1),
    client' = CLIENTS.mapBy(_ => { inc: 1, token: false, write: 0, unsure: false }),
    holder' = nobody,
    nextXid' = 1,
    net' = Set(),
    active' = Set(),
    refused' = Set(),
    fenced' = 1,
    drains' = Set(),
    ended' = Set(),
    late' = false,
  }

  // S was removed since the view it is in: what it still writes goes to a
  // disk nobody uses.
  val cut = range(view.get(S) + 1, latest + 1).select(e => not(at(views, e).server)).length() > 0

  // ---- the cluster's views

  // One node leaves, comes back, or restarts.
  action newView(most: int): bool = {
    nondet n = Set(1, 2, S).oneOf()
    val v = at(views, latest)
    // The highest incarnation a client had so far.
    val top = range(1, latest + 1).foldl(0, (m, e) =>
      if (n == S) 0
      else if (at(views, e).inc.get(n) > m) at(views, e).inc.get(n)
      else m)
    nondet back = Set(true, false).oneOf()
    val changed =
      if (n == S) { ...v, server: not(v.server) }
      else { ...v, inc: v.inc.set(n, if (back) top + 1 else 0) }
    all {
      latest < most,
      if (n == S or back) true else v.inc.get(n) != 0,
      views' = views.append(changed),
      view' = view, client' = client, holder' = holder, nextXid' = nextXid,
      net' = net, active' = active, refused' = refused, fenced' = fenced, drains' = drains,
      ended' = ended, late' = late,
    }
  }

  action managerInstalls = {
    nondet e = 2.to(MAX_VIEWS).oneOf()
    all {
      e > view.get(M), e <= latest,
      view' = view.set(M, e),
      views' = views, client' = client, holder' = holder, nextXid' = nextXid,
      net' = net, active' = active, refused' = refused, fenced' = fenced, drains' = drains,
      ended' = ended, late' = late,
    }
  }

  // A client in a view that has it. One that came back knows of nothing.
  action clientInstalls = {
    nondet c = CLIENTS.oneOf()
    nondet e = 2.to(MAX_VIEWS).oneOf()
    all {
      e > view.get(c), e <= latest,
      at(views, e).inc.get(c) != 0,
      view' = view.set(c, e),
      client' = if (at(views, e).inc.get(c) == client.get(c).inc) client
                else client.set(c, { inc: at(views, e).inc.get(c), token: false, write: 0, unsure: false }),
      views' = views, holder' = holder, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  // It hears that the others go on without it: its mount fails.
  action expelled = {
    nondet c = CLIENTS.oneOf()
    all {
      client.get(c).inc != 0,
      at(views, latest).inc.get(c) != client.get(c).inc,
      client' = client.set(c, { inc: 0, token: false, write: 0, unsure: false }),
      view' = view, views' = views, holder' = holder, nextXid' = nextXid,
      net' = net, active' = active, refused' = refused, fenced' = fenced, drains' = drains,
      ended' = ended, late' = late,
    }
  }

  action serverInstalls = {
    nondet e = 2.to(MAX_VIEWS).oneOf()
    val old = at(views, view.get(S))
    def left(c: int): bool = old.inc.get(c) != 0 and at(views, e).inc.get(c) != old.inc.get(c)
    val waits = CLIENTS.exists(c => left(c))
    all {
      e > view.get(S), e <= latest,
      at(views, e).server,
      not(cut) or not(active.exists(a => a.started)),
      view' = view.set(S, e),
      active' = active.map(a => if (left(a.w.from)) { ...a, gone: a.gone.union(Set(e)) } else a),
      drains' = if (waits) drains.union(Set(e)) else drains,
      fenced' = if (waits or drains != Set()) fenced else e,
      views' = views, client' = client, holder' = holder, nextXid' = nextXid,
      net' = net, refused' = refused, ended' = ended, late' = late,
    }
  }

  // The requests of the members view `e` removed have ended. S says that its
  // view is fenced once no drain is left, of no view.
  action drained = {
    nondet e = drains.oneOf()
    all {
      not(active.exists(a => a.gone.contains(e))),
      drains' = drains.exclude(Set(e)),
      fenced' = if (drains == Set(e)) view.get(S) else fenced,
      views' = views, view' = view, client' = client, holder' = holder,
      nextXid' = nextXid, net' = net, active' = active, refused' = refused,
      ended' = ended, late' = late,
    }
  }

  // ---- the token

  action grant = {
    nondet c = CLIENTS.oneOf()
    all {
      holder == nobody,
      client.get(c).inc != 0,
      at(views, view.get(M)).inc.get(c) == client.get(c).inc,
      view.get(c) >= view.get(M),
      holder' = (c, client.get(c).inc),
      client' = client.setBy(c, k => { ...k, token: true }),
      views' = views, view' = view, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  // Only once no write is under way (tess_writes_drain).
  action release = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.token, k.write == 0,
      client' = client.set(c, { ...k, token: false }),
      holder' = if (holder == (c, k.inc) and at(views, view.get(M)).inc.get(c) == k.inc) nobody
                else holder,
      views' = views, view' = view, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  // The holder left: its token goes on once S says that it fenced the
  // manager's view (NsdInfo), or S left as well.
  action recover = all {
    holder != nobody,
    at(views, view.get(M)).inc.get(holder._1) != holder._2,
    not(at(views, view.get(M)).server)
      or (view.get(M) >= view.get(S) and fenced >= view.get(M)),
    holder' = nobody,
    views' = views, view' = view, client' = client, nextXid' = nextXid,
    net' = net, active' = active, refused' = refused, fenced' = fenced, drains' = drains,
    ended' = ended, late' = late,
  }

  // ---- the client's write

  action send = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.token, k.write == 0, nextXid <= MAX_WRITES,
      at(views, view.get(c)).server,
      client' = client.set(c, { ...k, write: nextXid }),
      net' = net.union(Set({ from: c, inc: k.inc, xid: nextXid, epoch: view.get(c) })),
      nextXid' = nextXid + 1,
      views' = views, view' = view, holder' = holder, active' = active,
      refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  def outstanding(x: int): bool =
    net.exists(w => w.xid == x) or active.exists(a => a.w.xid == x)

  // The answer comes, that it was written or refused.
  action answered = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.write != 0, not(k.unsure), not(outstanding(k.write)),
      client' = client.set(c, { ...k, write: 0 }),
      ended' = ended.union(Set(k.write)),
      views' = views, view' = view, holder' = holder, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, late' = late,
    }
  }

  // The connection is lost or the call times out.
  action noAnswer = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.write != 0, not(k.unsure),
      client' = client.set(c, { ...k, unsure: true }),
      views' = views, view' = view, holder' = holder, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  // Whether S takes a request of client c in view e.
  def admits(c: int, e: int): bool =
    at(views, view.get(S)).inc.get(c) != 0 and e >= view.get(S)

  // The question reaches S, which refuses the write from now on.
  action ask = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.unsure, at(views, view.get(c)).server,
      admits(c, view.get(c)),
      refused' = refused.union(Set((c, k.write))),
      views' = views, view' = view, client' = client, holder' = holder,
      nextXid' = nextXid, net' = net, active' = active, fenced' = fenced, drains' = drains,
      ended' = ended, late' = late,
    }
  }

  // S does not take the question: that settles nothing.
  action askRefused = {
    nondet c = CLIENTS.oneOf()
    all {
      client.get(c).unsure, at(views, view.get(c)).server,
      not(admits(c, view.get(c))),
      views' = views, view' = view, client' = client, holder' = holder,
      nextXid' = nextXid, net' = net, active' = active, refused' = refused,
      fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  // S answers the question once the write does not run.
  action settled = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.unsure, at(views, view.get(c)).server,
      refused.contains((c, k.write)),
      not(active.exists(a => a.w.from == c and a.w.xid == k.write)),
      client' = client.set(c, { ...k, write: 0, unsure: false }),
      ended' = ended.union(Set(k.write)),
      views' = views, view' = view, holder' = holder, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, late' = late,
    }
  }

  action settledServerLeft = {
    nondet c = CLIENTS.oneOf()
    val k = client.get(c)
    all {
      k.unsure, not(at(views, view.get(c)).server),
      client' = client.set(c, { ...k, write: 0, unsure: false }),
      ended' = ended.union(Set(k.write)),
      views' = views, view' = view, holder' = holder, nextXid' = nextXid, net' = net,
      active' = active, refused' = refused, fenced' = fenced, drains' = drains, late' = late,
    }
  }

  // ---- the server's work

  // A write comes in: it is refused, or waits for a thread.
  action arrive = {
    nondet w = net.oneOf()
    all {
      net' = net.exclude(Set(w)),
      active' = if (refused.contains((w.from, w.xid))) active
                else active.union(Set({ w: w, started: false, gone: Set() })),
      views' = views, view' = view, client' = client, holder' = holder,
      nextXid' = nextXid, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  action start = {
    nondet a = active.oneOf()
    all {
      not(a.started),
      active' = if (admits(a.w.from, a.w.epoch) and a.w.epoch == view.get(S) and not(cut))
                  active.exclude(Set(a)).union(Set({ ...a, started: true }))
                else active.exclude(Set(a)),
      views' = views, view' = view, client' = client, holder' = holder, net' = net,
      nextXid' = nextXid, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended, late' = late,
    }
  }

  action finish = {
    nondet a = active.oneOf()
    all {
      a.started,
      active' = active.exclude(Set(a)),
      late' = (late or (not(cut) and (ended.contains(a.w.xid)
                or (holder != nobody and holder != (a.w.from, a.w.inc))))),
      views' = views, view' = view, client' = client, holder' = holder, net' = net,
      nextXid' = nextXid, refused' = refused, fenced' = fenced, drains' = drains, ended' = ended,
    }
  }

  action others = any {
    managerInstalls, clientInstalls, expelled, serverInstalls, drained,
    grant, release, recover,
    send, answered, noAnswer, ask, askRefused, settled, settledServerLeft,
    arrive, start, finish,
  }

  action step = any { newView(MAX_VIEWS), others }
  // For every check: four views take many minutes (exhaust_long).
  action stepFew = any { newView(3), others }

  // No write lands after its client went on, or while another node holds
  // the token.
  val safe = not(late)
}
