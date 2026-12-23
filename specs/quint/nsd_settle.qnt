// Remote NSD writes with unknown outcome (NsdSettle, architecture §13.5, §14.4).
//
// Two clients share a block under a mutually exclusive write token (at most one
// client holds the token at a time) and write to an NSD server S over an
// asynchronous network where writes may be delayed, reordered, or have their
// replies lost. Before retrying an uncertain write or releasing its token (on
// revoke, withdraw, shutdown or unmount), a client settles the write's xid via
// NsdSettle, or observes that it was expelled (S drains removed members) or
// that S left the view (S's disk lease stops its writes).
//
// Safety properties checked exhaustively by TLC:
// - noClobber: no older write ever overwrites a newer write on disk.
// - noWriteWithoutLease: S never executes a write once its disk lease expires.
module nsd_settle {
  pure val CLIENTS = Set(1, 2)
  pure val MAX_WRITES = 3

  type WriteReq = { from: int, xid: int, epoch: int, val_: int }

  var tokenHolder: int              // 0 = none, 1 or 2
  var nextXid: int                  // monotonically increasing xid & write value
  var clientEpoch: int -> int       // view epoch known to each client
  var clientExpels: int -> int      // expel count of each client
  var serverEpoch: int              // S's current view epoch
  var serverMembers: Set[int]       // members in S's current view
  var serverLease: bool             // S holds a valid disk lease (§14.4)

  // Client-side write tracking:
  // inflight: (client, xid, writeExpels) waiting for normal write reply
  // unsure:   (client, xid, writeExpels) timed out / conn dropped, needs settle
  var inflight: Set[(int, int, int)]
  var unsure: Set[(int, int, int)]

  // Network bags:
  var netWrites: Set[WriteReq]          // NsdWrite frames on the wire
  var netWriteReplies: Set[(int, int)]  // (client, xid) successful replies
  var netSettles: Set[(int, int)]       // (client, xid) NsdSettle requests
  var netSettleReplies: Set[(int, int)] // (client, xid) NsdSettle Ok replies

  // Server state:
  var serverActive: Set[WriteReq]       // writes currently executing on S
  var serverRefused: Set[(int, int)]    // (from, xid) refused by serve_settle

  // Disk state & monotonicity ghost variable:
  var diskVal: int                      // value currently stored on disk
  var clobbered: bool                   // true if any write landed with val_ < diskVal
  var wroteWithoutLease: bool           // true if any write executed with !serverLease

  action init = all {
    tokenHolder' = 0,
    nextXid' = 1,
    clientEpoch' = Map(1 -> 1, 2 -> 1),
    clientExpels' = Map(1 -> 0, 2 -> 0),
    serverEpoch' = 1,
    serverMembers' = CLIENTS,
    serverLease' = true,
    inflight' = Set(),
    unsure' = Set(),
    netWrites' = Set(),
    netWriteReplies' = Set(),
    netSettles' = Set(),
    netSettleReplies' = Set(),
    serverActive' = Set(),
    serverRefused' = Set(),
    diskVal' = 0,
    clobbered' = false,
    wroteWithoutLease' = false,
  }

  def clientHasWrites(c: int): bool =
    inflight.exists(w => w._1 == c) or unsure.exists(w => w._1 == c)

  // A client acquires the exclusive write token when nobody holds it.
  action acquireToken = {
    nondet c = CLIENTS.oneOf()
    all {
      tokenHolder == 0,
      serverMembers.contains(c),
      not(clientHasWrites(c)),
      tokenHolder' = c,
      nextXid' = nextXid, clientEpoch' = clientEpoch, clientExpels' = clientExpels,
      serverEpoch' = serverEpoch, serverMembers' = serverMembers, serverLease' = serverLease,
      inflight' = inflight, unsure' = unsure, netWrites' = netWrites,
      netWriteReplies' = netWriteReplies, netSettles' = netSettles,
      netSettleReplies' = netSettleReplies, serverActive' = serverActive,
      serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // The token holder issues a new remote NSD write (only when no earlier write
  // of this client is still unsettled or in flight on the same block).
  action issueWrite = {
    val c = tokenHolder
    val x = nextXid
    all {
      c != 0,
      x <= MAX_WRITES,
      not(clientHasWrites(c)),
      nextXid' = x + 1,
      inflight' = inflight.union(Set((c, x, clientExpels.get(c)))),
      netWrites' = netWrites.union(Set({ from: c, xid: x, epoch: clientEpoch.get(c), val_: x })),
      tokenHolder' = tokenHolder, clientEpoch' = clientEpoch, clientExpels' = clientExpels,
      serverEpoch' = serverEpoch, serverMembers' = serverMembers, serverLease' = serverLease,
      unsure' = unsure, netWriteReplies' = netWriteReplies, netSettles' = netSettles,
      netSettleReplies' = netSettleReplies, serverActive' = serverActive,
      serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Connection drops or RPC times out: client moves write from inflight to unsure.
  // The NsdWrite packet remains in netWrites / serverActive (server may still run it!).
  action writeUncertain = {
    nondet w = inflight.oneOf()
    all {
      inflight' = inflight.exclude(Set(w)),
      unsure' = unsure.union(Set(w)),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, netWrites' = netWrites, netWriteReplies' = netWriteReplies,
      netSettles' = netSettles, netSettleReplies' = netSettleReplies,
      serverActive' = serverActive, serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Client sends NsdSettle(xid) for an uncertain write.
  action sendSettle = {
    nondet w = unsure.oneOf()
    all {
      serverMembers.contains(w._1),
      not(netSettles.contains((w._1, w._2))),
      netSettles' = netSettles.union(Set((w._1, w._2))),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, inflight' = inflight, unsure' = unsure,
      netWrites' = netWrites, netWriteReplies' = netWriteReplies,
      netSettleReplies' = netSettleReplies, serverActive' = serverActive,
      serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Server receives an NsdWrite from the network (serve_track_begin + tess_serve_work).
  action serverReceiveWrite = {
    nondet req = netWrites.oneOf()
    val accepted =
      not(serverRefused.contains((req.from, req.xid)))
      and serverMembers.contains(req.from)
      and req.epoch >= serverEpoch
      and serverLease
    all {
      netWrites' = netWrites.exclude(Set(req)),
      serverActive' = if (accepted) serverActive.union(Set(req)) else serverActive,
      // If refused or fenced, server replies with error (write never starts).
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, inflight' = inflight, unsure' = unsure,
      netWriteReplies' = netWriteReplies, netSettles' = netSettles,
      netSettleReplies' = netSettleReplies, serverRefused' = serverRefused,
      diskVal' = diskVal, clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Server finishes executing an active write on disk.
  action serverFinishWrite = {
    nondet req = serverActive.oneOf()
    all {
      serverActive' = serverActive.exclude(Set(req)),
      diskVal' = req.val_,
      clobbered' = (clobbered or (req.val_ < diskVal)),
      wroteWithoutLease' = (wroteWithoutLease or not(serverLease)),
      netWriteReplies' = netWriteReplies.union(Set((req.from, req.xid))),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, inflight' = inflight, unsure' = unsure,
      netWrites' = netWrites, netSettles' = netSettles,
      netSettleReplies' = netSettleReplies, serverRefused' = serverRefused,
    }
  }

  // Server handles NsdSettle(from, xid): adds (from, xid) to refused table;
  // replies Ok only once no active write with (from, xid) remains.
  action serverHandleSettle = {
    nondet s = netSettles.oneOf()
    val stillActive = serverActive.exists(r => r.from == s._1 and r.xid == s._2)
    all {
      serverMembers.contains(s._1),
      serverRefused' = serverRefused.union(Set(s)),
      netSettles' = if (stillActive) netSettles else netSettles.exclude(Set(s)),
      netSettleReplies' = if (stillActive) netSettleReplies else netSettleReplies.union(Set(s)),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, inflight' = inflight, unsure' = unsure,
      netWrites' = netWrites, netWriteReplies' = netWriteReplies,
      serverActive' = serverActive, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Client receives normal NsdWrite Ok reply.
  action clientRecvWriteReply = {
    nondet r = netWriteReplies.oneOf()
    all {
      netWriteReplies' = netWriteReplies.exclude(Set(r)),
      inflight' = inflight.filter(w => not(w._1 == r._1 and w._2 == r._2)),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, unsure' = unsure, netWrites' = netWrites,
      netSettles' = netSettles, netSettleReplies' = netSettleReplies,
      serverActive' = serverActive, serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Client receives NsdSettle Ok reply: write is settled.
  action clientRecvSettleReply = {
    nondet r = netSettleReplies.oneOf()
    all {
      netSettleReplies' = netSettleReplies.exclude(Set(r)),
      unsure' = unsure.filter(w => not(w._1 == r._1 and w._2 == r._2)),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, inflight' = inflight, netWrites' = netWrites,
      netWriteReplies' = netWriteReplies, netSettles' = netSettles,
      serverActive' = serverActive, serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Client settles uncertain write because it was expelled or S left the view
  // (after S drained active writes or lost its lease, §13.5).
  action clientSettleByFence = {
    nondet w = unsure.oneOf()
    val clientWasExpelled = clientExpels.get(w._1) != w._3
    val serverFenced = not(serverLease) and serverActive == Set()
    all {
      clientWasExpelled or serverFenced,
      // Expelled client's active writes were drained by serverViewDropClient.
      unsure' = unsure.exclude(Set(w)),
      tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
      clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
      serverLease' = serverLease, inflight' = inflight, netWrites' = netWrites,
      netWriteReplies' = netWriteReplies, netSettles' = netSettles,
      netSettleReplies' = netSettleReplies, serverActive' = serverActive,
      serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Token holder releases the token ONLY after tess_writes_drain (no inflight
  // or unsettled writes remain).
  action releaseToken = {
    val c = tokenHolder
    all {
      c != 0,
      not(clientHasWrites(c)),
      tokenHolder' = 0,
      nextXid' = nextXid, clientEpoch' = clientEpoch, clientExpels' = clientExpels,
      serverEpoch' = serverEpoch, serverMembers' = serverMembers, serverLease' = serverLease,
      inflight' = inflight, unsure' = unsure, netWrites' = netWrites,
      netWriteReplies' = netWriteReplies, netSettles' = netSettles,
      netSettleReplies' = netSettleReplies, serverActive' = serverActive,
      serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Cluster expels client c: S installs a new view without c and waits for
  // c's active writes to drain (tess_fence_after_view) before tokens move.
  action expelClient = {
    nondet c = CLIENTS.oneOf()
    all {
      serverMembers.contains(c),
      serverMembers.size() > 1,
      // tess_fence_after_view drains active_serves of c before recovery/token release.
      not(serverActive.exists(r => r.from == c)),
      serverEpoch' = serverEpoch + 1,
      serverMembers' = serverMembers.exclude(Set(c)),
      clientExpels' = clientExpels.set(c, clientExpels.get(c) + 1),
      tokenHolder' = if (tokenHolder == c) 0 else tokenHolder,
      inflight' = inflight.filter(w => w._1 != c),
      clientEpoch' = CLIENTS.mapBy(k => if (k == c) clientEpoch.get(k) else serverEpoch + 1),
      nextXid' = nextXid, serverLease' = serverLease, unsure' = unsure,
      netWrites' = netWrites, netWriteReplies' = netWriteReplies,
      netSettles' = netSettles, netSettleReplies' = netSettleReplies,
      serverActive' = serverActive, serverRefused' = serverRefused, diskVal' = diskVal,
      clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
    }
  }

  // Server S leaves the view and loses its disk lease (tess_local_io_enter
  // prevents new writes; local_io_inflight drains before lease expiry).
  action serverLoseLease = all {
    serverLease,
    serverActive == Set(),
    serverLease' = false,
    tokenHolder' = tokenHolder, nextXid' = nextXid, clientEpoch' = clientEpoch,
    clientExpels' = clientExpels, serverEpoch' = serverEpoch, serverMembers' = serverMembers,
    inflight' = inflight, unsure' = unsure, netWrites' = netWrites,
    netWriteReplies' = netWriteReplies, netSettles' = netSettles,
    netSettleReplies' = netSettleReplies, serverActive' = serverActive,
    serverRefused' = serverRefused, diskVal' = diskVal,
    clobbered' = clobbered, wroteWithoutLease' = wroteWithoutLease,
  }

  action step = any {
    acquireToken,
    issueWrite,
    writeUncertain,
    sendSettle,
    serverReceiveWrite,
    serverFinishWrite,
    serverHandleSettle,
    clientRecvWriteReply,
    clientRecvSettleReply,
    clientSettleByFence,
    releaseToken,
    expelClient,
    serverLoseLease,
  }

  val noClobber = not(clobbered)
  val noWriteWithoutLease = not(wroteWithoutLease)
  val safe = noClobber and noWriteWithoutLease
}
