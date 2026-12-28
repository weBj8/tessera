// Inode numbers used again, while writes of the old file may be on their way
// (architecture §10.4, §9.4, §9.5).
//
// Two nodes and one inode number. Its generation grows each time it is
// allocated, so a node may have several inodes of the number cached. Every
// file has one block, always the same one: nothing in the code keeps a freed
// block from its next owner once the commit that freed it is durable (§10.3),
// and here it is free at once, which is worse.
//
// A cached page is written back in the steps the module takes: it is put under
// writeback, its block is looked up (and allocated, unwritten), the bytes land
// on the disk, the block is marked written. Anything may happen in between.
// `noForeign` and `noLoss` look at what is on the disk, not at the steps.
//
// The rules are switches, `check.sh rules` turns each off and must see the
// model break.
module inode_reuse {
  pure val NODES = Set(1, 2)
  pure val MAX_GEN = 3

  // Orphans are freed with the `Range` token in XW, so the other nodes wrote
  // their pages back and dropped them (reap_one, tess_reclaim_orphans).
  pure val RANGE_FIRST = true
  // Its revoke visits every cached inode of the number, not only the one it
  // finds first (tess_handle_revoke, tess_icached_next).
  pure val VISIT_ALL = true
  // It waits for the writes on their way (filemap_write_and_wait_range), also
  // of an inode that leaves the cache (ilookup5 waits for one being freed).
  pure val VISIT_WAITS = true
  // An orphan open on any node stays (`Open` in XW).
  pure val OPEN_XW = true
  // The node that frees it waits for its own writes first (drop_freed).
  pure val OWN_WAITS = true
  // Looking up a block compares generations.
  pure val MAP_CHECKS = true
  // So does marking it written. To spare: whoever could free the file waits
  // for the page, so nothing breaks without it.
  pure val WRITTEN_CHECKS = true
  // The token of an evicted inode goes back only if no inode of the number is
  // cached by then (TokClient::note_evicted_inode).
  pure val NOTE_LOOKS = true

  // `wb`: the page under writeback. 0 no, 1 yes, 2 its block looked up, the
  // write on its way, 3 the write is on the disk. `dirty`: written to since.
  // `going`: being evicted. What is dirty of a dead inode goes nowhere, so a
  // dead one is never `dirty` here.
  type Ent = { g: int, open: bool, dead: bool, dirty: bool, wb: int, going: bool }
  // A node reaping an orphan of generation `known` (0: any). 1: it holds the
  // tokens, 2: it looked and marked its own inode dead, 3: its pages are gone.
  type Reap = { node: int, step: int, known: int }

  var live: bool
  var gen: int              // of the file, or the last one
  var linked: bool
  // The file has a block; it is unwritten (reads as zeroes).
  var mapped: bool
  var unwritten: bool
  // The block holds bytes written for this file, and its last write.
  var own: bool
  var current: bool
  // Who holds `Range` in XW, and the revoke at work there: the generation it
  // visited last (0: none at work).
  var holder: int
  var visited: int
  var icache: int -> Set[Ent]
  var reap: Reap
  // Evicted inodes not noted yet, and the note (`TokClient::evicted`).
  var ring: int -> bool
  var noted: int -> bool
  // A file was freed that a node had open.
  var cut: bool

  pure val NO_REAP: Reap = { node: 0, step: 0, known: 0 }

  action init = all {
    live' = false, gen' = 0, linked' = false, mapped' = false, unwritten' = false,
    own' = false, current' = true, holder' = 0, visited' = 0,
    icache' = NODES.mapBy(_ => Set()), reap' = NO_REAP,
    ring' = NODES.mapBy(_ => false), noted' = NODES.mapBy(_ => false), cut' = false,
  }

  action keepFile = all {
    live' = live, gen' = gen, linked' = linked, mapped' = mapped, unwritten' = unwritten,
    own' = own, current' = current, cut' = cut,
  }
  action keepTokens = all {
    holder' = holder, visited' = visited, reap' = reap, ring' = ring, noted' = noted,
  }

  pure def swap(c: int -> Set[Ent], n: int, e: Ent, by: Set[Ent]): int -> Set[Ent] =
    c.set(n, c.get(n).exclude(Set(e)).union(by))
  def opensOf(g: int): bool = NODES.exists(n => icache.get(n).exists(e => e.g == g and e.open))
  def anyOpen: bool = NODES.exists(n => icache.get(n).exists(e => e.open))
  // `Open` in XW at the reaper: opens wait.
  val openHeld = OPEN_XW and reap.step >= 1

  // ---- the file ---------------------------------------------------------------

  action create = {
    nondet n = NODES.oneOf()
    all {
      not(live), gen < MAX_GEN, not(openHeld),
      gen > 0 or n == 1, // the nodes are alike
      live' = true, gen' = gen + 1, linked' = true, mapped' = false, unwritten' = false,
      current' = true, own' = false, cut' = cut,
      icache' = icache.set(n, icache.get(n).union(
        Set({ g: gen + 1, open: true, dead: false, dirty: false, wb: 0, going: false }))),
      keepTokens,
    }
  }

  action unlink = all {
    live, linked,
    linked' = false,
    live' = live, gen' = gen, mapped' = mapped, unwritten' = unwritten, own' = own,
    current' = current, cut' = cut, icache' = icache, keepTokens,
  }

  // ---- cached inodes ----------------------------------------------------------

  // Looked up by name.
  action lookup = {
    nondet n = NODES.oneOf()
    all {
      live, linked, not(icache.get(n).exists(e => e.g == gen)),
      icache' = icache.set(n, icache.get(n).union(
        Set({ g: gen, open: false, dead: false, dirty: false, wb: 0, going: false }))),
      keepFile, keepTokens,
    }
  }

  // Also one whose file is long gone and whose inode is still cached, through
  // a descriptor or a name looked up before: only `dead` is looked at
  // (tess_file_open).
  action open = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      not(e.open), not(e.dead), not(e.going), not(openHeld),
      icache' = swap(icache, n, e, Set({ ...e, open: true })),
      keepFile, keepTokens,
    }
  }

  action close = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      e.open,
      icache' = swap(icache, n, e, Set({ ...e, open: false })),
      keepFile, keepTokens,
    }
  }

  // write(2) or a store to a mapping, `Range` pinned in XW. Pinned again, the
  // key is no evicted inode's any more (LocalTokBucket::pin_range).
  action write = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      holder == n, visited == 0,
      e.open, not(e.dead),
      icache' = swap(icache, n, e, Set({ ...e, dirty: true })),
      noted' = noted.set(n, false),
      current' = if (live and e.g == gen) false else current,
      live' = live, gen' = gen, linked' = linked, mapped' = mapped, unwritten' = unwritten,
      own' = own, cut' = cut,
      holder' = holder, visited' = visited, reap' = reap, ring' = ring,
    }
  }

  // Pages go from an inode nobody uses only once they are written, but for a
  // file without a name, whose pages are dropped (tess_evict_inode).
  action evictBegin = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      not(e.open), not(e.going),
      not(e.dirty) or (e.g == gen and not(linked)),
      icache' = swap(icache, n, e, Set({ ...e, dirty: false, going: true })),
      keepFile, keepTokens,
    }
  }

  // Its pages are gone, so are their writes (truncate_inode_pages_final).
  action evictEnd = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      e.going, e.wb == 0,
      icache' = swap(icache, n, e, Set()),
      ring' = ring.set(n, true),
      keepFile,
      holder' = holder, visited' = visited, reap' = reap, noted' = noted,
    }
  }

  // ---- writeback --------------------------------------------------------------

  // By the flusher, an fsync or a revoke, at any time.
  action wbStart = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      e.dirty, e.wb == 0,
      icache' = swap(icache, n, e, Set({ ...e, dirty: false, wb: 1 })),
      keepFile, keepTokens,
    }
  }

  // Nothing of a dead inode is written; another generation is ESTALE, which
  // makes it dead (Fs::map_whole_range*_gen, map_copies_bytes*_gen).
  action wbMap = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    val goes = not(e.dead) and live and (e.g == gen or not(MAP_CHECKS))
    all {
      e.wb == 1,
      icache' = swap(icache, n, e, Set(if (goes) { ...e, wb: 2 } else { ...e, wb: 0, dead: true, dirty: false })),
      mapped' = (mapped or goes),
      unwritten' = if (goes and not(mapped)) true else unwritten,
      live' = live, gen' = gen, linked' = linked, own' = own, current' = current, cut' = cut,
      keepTokens,
    }
  }

  action wbLand = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    all {
      e.wb == 2,
      icache' = swap(icache, n, e, Set({ ...e, wb: 3 })),
      own' = (live and e.g == gen),
      current' = if (live and e.g == gen) not(e.dirty) else current,
      live' = live, gen' = gen, linked' = linked, mapped' = mapped, unwritten' = unwritten,
      cut' = cut, keepTokens,
    }
  }

  // The block reads as its bytes from now on (Fs::written*_gen).
  action wbWritten = {
    nondet n = NODES.oneOf()
    nondet e = icache.get(n).oneOf()
    val ok = live and (e.g == gen or not(WRITTEN_CHECKS))
    val dies = e.dead or not(ok)
    all {
      e.wb == 3,
      icache' = swap(icache, n, e, Set({ ...e, wb: 0, dead: dies, dirty: e.dirty and not(dies) })),
      unwritten' = (unwritten and not(ok)),
      live' = live, gen' = gen, linked' = linked, mapped' = mapped, own' = own,
      current' = current, cut' = cut, keepTokens,
    }
  }

  // ---- the token --------------------------------------------------------------

  action take = {
    nondet n = NODES.oneOf()
    all {
      holder == 0,
      holder' = n,
      noted' = noted.set(n, false),
      visited' = visited, reap' = reap, ring' = ring, icache' = icache, keepFile,
    }
  }

  // Another node wants it; who has it pinned is waited for.
  action revokeBegin = all {
    holder != 0, visited == 0,
    not(RANGE_FIRST and reap.step >= 1),
    visited' = MAX_GEN + 1,
    holder' = holder, reap' = reap, ring' = ring, noted' = noted, icache' = icache, keepFile,
  }

  // The cached inodes not visited yet; the newest is next.
  def left: Set[Ent] = if (visited == 0) Set() else
    icache.get(holder).filter(e =>
      e.g < visited and (VISIT_ALL or visited > MAX_GEN) and (VISIT_WAITS or not(e.going)))

  // What is done with one (`reuse::visit`, `visit_written`): the pages of a
  // dead one are dropped, those of another written, which may show that it is
  // dead, and then dropped. Either waits for the writes on their way.
  action revokeVisit = {
    nondet e = left.oneOf()
    all {
      not(VISIT_ALL) or left.forall(o => o.g <= e.g),
      not(VISIT_WAITS) or e.wb == 0,
      not(e.dirty),
      icache' = icache,
      visited' = e.g,
      holder' = holder, reap' = reap, ring' = ring, noted' = noted, keepFile,
    }
  }

  action revokeEnd = all {
    visited != 0, left == Set(),
    holder' = 0, visited' = 0,
    noted' = noted.set(holder, false),
    reap' = reap, ring' = ring, icache' = icache, keepFile,
  }

  // The reclaim worker notes evicted inodes some time later
  // (drain_evict_ring), and gives back the tokens of those noted
  // (LocalTokBucket::pop_evicted, shed_any).
  action note = {
    nondet n = NODES.oneOf()
    all {
      ring.get(n),
      ring' = ring.set(n, false),
      noted' = noted.set(n, noted.get(n) or
        (holder == n and (not(NOTE_LOOKS) or icache.get(n) == Set()))),
      holder' = holder, visited' = visited, reap' = reap, icache' = icache, keepFile,
    }
  }

  action shed = {
    nondet n = NODES.oneOf()
    all {
      noted.get(n), holder == n, visited == 0, not(RANGE_FIRST and reap.step >= 1),
      holder' = 0,
      noted' = noted.set(n, false),
      visited' = visited, reap' = reap, ring' = ring, icache' = icache, keepFile,
    }
  }

  // ---- freeing (tess_free_orphan) ---------------------------------------------

  // Asked for the file as it was some time ago, or for any (at mount).
  action reapBegin = {
    nondet n = NODES.oneOf()
    nondet known = 0.to(MAX_GEN).oneOf()
    all {
      reap.step == 0, known <= gen, gen > 0,
      not(RANGE_FIRST) or (holder == n and visited == 0),
      not(OPEN_XW) or not(anyOpen),
      reap' = { node: n, step: 1, known: known },
      noted' = if (RANGE_FIRST) noted.set(n, false) else noted,
      holder' = holder, visited' = visited, ring' = ring, icache' = icache, keepFile,
    }
  }

  // It looks, and marks its own inode dead (`reuse::free_step`, drop_freed).
  action reapLook = {
    val go = live and not(linked) and (reap.known == 0 or reap.known == gen)
    all {
      reap.step == 1,
      reap' = if (go) { ...reap, step: 2 } else NO_REAP,
      icache' = if (go) icache.set(reap.node, icache.get(reap.node).map(e =>
          if (e.g == gen) { ...e, dead: true, dirty: false } else e))
        else icache,
      holder' = holder, visited' = visited, ring' = ring, noted' = noted, keepFile,
    }
  }

  action reapDrop = all {
    reap.step == 2,
    not(OWN_WAITS) or icache.get(reap.node).forall(e => e.g == gen implies e.wb == 0),
    icache' = icache,
    reap' = { ...reap, step: 3 },
    holder' = holder, visited' = visited, ring' = ring, noted' = noted, keepFile,
  }

  // It looks again, and frees.
  action reapFree = {
    val go = live and not(linked) and (reap.known == 0 or reap.known == gen)
    all {
      reap.step == 3,
      reap' = NO_REAP,
      live' = (live and not(go)),
      mapped' = (mapped and not(go)), unwritten' = (unwritten and not(go)),
      current' = (current or go),
      cut' = (cut or (go and opensOf(gen))),
      gen' = gen, linked' = linked, own' = own,
      icache' = icache, holder' = holder, visited' = visited, ring' = ring, noted' = noted,
    }
  }

  action step = any {
    create, unlink, lookup, open, close, write, evictBegin, evictEnd,
    wbStart, wbMap, wbLand, wbWritten,
    take, revokeBegin, revokeVisit, revokeEnd, note, shed,
    reapBegin, reapLook, reapDrop, reapFree,
  }

  // ---- properties ---------------------------------------------------------------

  // A file never shows bytes of another one.
  val noForeign = (live and mapped and not(unwritten)) implies own

  // Nor is a write on its way to a block that its file has no more.
  val noStray = NODES.forall(n => icache.get(n).forall(e =>
    e.wb == 2 implies (live and e.g == gen and mapped)))

  // The last write to a file with a name is on the disk, or the node that
  // holds the token is yet to write it: whoever takes the token next reads it.
  val noLoss = (live and linked and not(current)) implies
    (holder != 0 and icache.get(holder).exists(e =>
      e.g == gen and not(e.dead) and (e.dirty or e.wb == 1 or e.wb == 2)))

  // A file open somewhere is not freed.
  val noCut = not(cut)

  val safe = noForeign and noStray and noLoss and noCut
}
