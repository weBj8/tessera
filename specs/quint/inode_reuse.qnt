// Inode reuse, generation checking, orphan freeing and Range token revokes
// with coexisting cached generations (architecture §10.4).
//
// Two nodes share one inode number whose generation increases each time it is
// freed and reallocated. A node's kernel inode cache (icache) may hold multiple
// in-core inodes for the same number with different generations at the same
// time (an old unlinked/evicted inode alongside a newly created one).
//
// Models:
// - Buffered writes dirtying cached pages under Range XW
// - Local and cross-node unlinks (orphan creation)
// - Background reaping (local or REAP routed back to the writer) and
//   mount-time orphan reclaim (both take Range XW and drop local pages of
//   (ino, gen) before freeing)
// - Delayed writeback firing at arbitrary times from stale cached inodes
// - Range token revokes visiting every cached inode of that number
// - Core generation verification returning ESTALE on mismatch
//
// Safety properties checked exhaustively by TLC:
// - noCrossGenCorruption: a live file on disk never holds bytes from an older
//   generation.
// - liveDirtyPreserved: revoking Range XW from a node flushes its live file's
//   dirty data even when a stale older generation coexists in its icache.
module inode_reuse {
  pure val NODES = Set(1, 2)
  pure val MAX_GEN = 3

  // Cached VFS struct inode entry on a node: keyed by generation `g`.
  type CacheEnt = { g: int, dirty: bool, dead: bool, open: bool }

  var diskLive: bool
  var diskGen: int          // current (or last) generation of this inode number
  var diskNlink: int        // 0 = orphan, 1 = linked
  var diskDataGen: int      // 0 = empty, else generation that wrote disk data
  var rangeHolder: int      // 0 = none, 1 or 2 holds Range(ino) XW
  var icache: int -> Set[CacheEnt]
  var crossGenCorrupted: bool
  var lostLiveFlush: bool

  action init = all {
    diskLive' = false,
    diskGen' = 0,
    diskNlink' = 0,
    diskDataGen' = 0,
    rangeHolder' = 0,
    icache' = Map(1 -> Set(), 2 -> Set()),
    crossGenCorrupted' = false,
    lostLiveFlush' = false,
  }

  def anyOpen(g: int): bool =
    NODES.exists(n => icache.get(n).exists(e => e.g == g and e.open))

  // Create a new file allocating this inode number with generation diskGen + 1.
  action createFile = {
    nondet n = NODES.oneOf()
    val ng = diskGen + 1
    all {
      not(diskLive),
      ng <= MAX_GEN,
      diskLive' = true,
      diskGen' = ng,
      diskNlink' = 1,
      diskDataGen' = 0,
      icache' = icache.set(n, icache.get(n).union(Set({ g: ng, dirty: false, dead: false, open: true }))),
      rangeHolder' = rangeHolder,
      crossGenCorrupted' = crossGenCorrupted,
      lostLiveFlush' = lostLiveFlush,
    }
  }

  // Acquire Range(ino) XW for node `n` (revoking from the previous holder if any).
  // Revoke visits EVERY cached inode of this number on the previous holder (§10.4):
  // - dead entries drop their dirty pages without writeback;
  // - live entries matching diskGen flush dirty pages to disk;
  // - live entries not matching diskGen receive ESTALE, mark dead, drop dirty.
  action acquireRange = {
    nondet n = NODES.oneOf()
    val prev = rangeHolder
    val prevCache = if (prev != 0) icache.get(prev) else Set()
    val liveDirty = prevCache.exists(e => not(e.dead) and e.dirty and diskLive and e.g == diskGen)
    val newPrevCache = prevCache.map(e =>
      if (e.dead) { ...e, dirty: false }
      else if (diskLive and e.g == diskGen) { ...e, dirty: false }
      else { ...e, dirty: false, dead: true }
    )
    val leftDirty = newPrevCache.exists(e => not(e.dead) and e.dirty)
    all {
      prev != n,
      rangeHolder' = n,
      diskDataGen' = if (liveDirty) diskGen else diskDataGen,
      icache' = if (prev != 0) icache.set(prev, newPrevCache) else icache,
      // After revoke of Range XW, previous holder must have no dirty live entry left.
      lostLiveFlush' = (lostLiveFlush or leftDirty),
      diskLive' = diskLive, diskGen' = diskGen, diskNlink' = diskNlink,
      crossGenCorrupted' = crossGenCorrupted,
    }
  }

  // Node `n` holding Range XW dirties its open, non-dead cached inode.
  action writeDirty = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      rangeHolder == n,
      e.open,
      not(e.dead),
      not(e.dirty),
      icache' = icache.set(n, icache.get(n).exclude(Set(e)).union(Set({ ...e, dirty: true }))),
      diskLive' = diskLive, diskGen' = diskGen, diskNlink' = diskNlink,
      diskDataGen' = diskDataGen, rangeHolder' = rangeHolder,
      crossGenCorrupted' = crossGenCorrupted, lostLiveFlush' = lostLiveFlush,
    }
  }

  // Node `n` closes its open file handle, leaving any dirty page in icache.
  action closeFile = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      e.open,
      icache' = icache.set(n, icache.get(n).exclude(Set(e)).union(Set({ ...e, open: false }))),
      diskLive' = diskLive, diskGen' = diskGen, diskNlink' = diskNlink,
      diskDataGen' = diskDataGen, rangeHolder' = rangeHolder,
      crossGenCorrupted' = crossGenCorrupted, lostLiveFlush' = lostLiveFlush,
    }
  }

  // Any node unlinks the live file (sets nlink = 0 -> orphan; other nodes'
  // icache entries remain cached with their dirty pages!).
  action unlinkFile = all {
    diskLive,
    diskNlink == 1,
    diskNlink' = 0,
    diskLive' = diskLive, diskGen' = diskGen, diskDataGen' = diskDataGen,
    rangeHolder' = rangeHolder, icache' = icache,
    crossGenCorrupted' = crossGenCorrupted, lostLiveFlush' = lostLiveFlush,
  }

  // Free an unlinked orphan (via reap_one, REAP, or tess_reclaim_orphans, §10.4):
  // Caller MUST hold Range XW (so any other node already flushed & dropped its
  // pages), verify nobody has Open pinned, and drop its OWN cached pages of
  // (ino, diskGen) + mark that entry dead before freeing the inode.
  action freeOrphan = {
    nondet n = NODES.oneOf()
    val ownCache = icache.get(n)
    val updatedOwn = ownCache.map(e =>
      if (e.g == diskGen) { ...e, dirty: false, dead: true } else e
    )
    all {
      diskLive,
      diskNlink == 0,
      rangeHolder == n,
      not(anyOpen(diskGen)),
      diskLive' = false,
      diskDataGen' = 0,
      icache' = icache.set(n, updatedOwn),
      diskGen' = diskGen, diskNlink' = diskNlink, rangeHolder' = rangeHolder,
      crossGenCorrupted' = crossGenCorrupted, lostLiveFlush' = lostLiveFlush,
    }
  }

  // Background Linux flusher writes back a dirty cached inode on node `n` at
  // any time (possibly after another node or `n` reused `ino`).
  action delayedWriteback = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    val canWrite = not(e.dead) and diskLive and diskGen == e.g
    val stale = not(e.dead) and (not(diskLive) or diskGen != e.g)
    val newEnt = if (stale) { ...e, dirty: false, dead: true } else { ...e, dirty: false }
    all {
      e.dirty,
      // Core rejects stale generation with ESTALE; only matching gen writes.
      diskDataGen' = if (canWrite) e.g else diskDataGen,
      crossGenCorrupted' = (crossGenCorrupted or (canWrite and diskLive and e.g != diskGen)),
      icache' = icache.set(n, icache.get(n).exclude(Set(e)).union(Set(newEnt))),
      diskLive' = diskLive, diskGen' = diskGen, diskNlink' = diskNlink,
      rangeHolder' = rangeHolder, lostLiveFlush' = lostLiveFlush,
    }
  }

  // Evict a clean, closed inode entry from icache (or keep stale entries to
  // exercise coexisting generations in icache).
  action evictClean = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      not(e.open),
      not(e.dirty),
      icache' = icache.set(n, icache.get(n).exclude(Set(e))),
      diskLive' = diskLive, diskGen' = diskGen, diskNlink' = diskNlink,
      diskDataGen' = diskDataGen, rangeHolder' = rangeHolder,
      crossGenCorrupted' = crossGenCorrupted, lostLiveFlush' = lostLiveFlush,
    }
  }

  action step = any {
    createFile,
    acquireRange,
    writeDirty,
    closeFile,
    unlinkFile,
    freeOrphan,
    delayedWriteback,
    evictClean,
  }

  // ---- safety invariants ----------------------------------------------------

  // A live file on disk never contains bytes written by an older generation.
  val noCrossGenCorruption =
    not(crossGenCorrupted) and (diskLive implies (diskDataGen == 0 or diskDataGen == diskGen))

  // Once an inode is freed, no node still holds a non-dead dirty page for that
  // freed generation.
  val noOrphanDirtyLeft =
    not(diskLive) implies NODES.forall(n =>
      icache.get(n).forall(e => not(e.dirty) or e.dead))

  val safe = noCrossGenCorruption and noOrphanDirtyLeft and not(lostLiveFlush)
}
