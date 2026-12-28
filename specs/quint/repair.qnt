// A block with a copy on each of two disks, while a disk goes down, misses
// writes and is repaired (architecture §6.4, §12.3, §12.4, §12.4a, §12.7).
//
// The nodes learn of a disk's new state one by one: a view is a state of the
// cluster configuration. Whoever gives a token up answers with its view, and
// a node does no disk I/O before it has the newest view it heard of (§14.4).
//
// `DATA`: a data block, whose pointer has a stale bit per copy: of a copy on a
// disk down when the write is mapped set there, of one missed later by a
// commit after the write; else a metadata block, which has none, and whose
// write is in the journal first.
// The other constants switch single rules off, to see that each is needed.
//
// Every action names the code whose step it is; steps between which the code
// lets go of its locks are actions of their own.
module repair {
  const NODES: Set[int]
  const DATA: bool
  const MAX_VIEW: int
  const CRASHES: int
  // A manager that has heard of a newer view grants nothing.
  const MANAGER_WAITS: bool
  // A node that has heard of a newer view takes no token.
  const TAKER_WAITS: bool
  // A write past a down disk opens a write intent, though it goes to one copy
  // only: its stale bit is not committed yet.
  const INTENT_PAST_DOWN: bool
  // A write ends once every copy has it whose disk is not down by then: in the
  // step that records the misses it looks at the disks again, and whether the
  // node is behind.
  const NONE_BEHIND: bool
  // A miss is recorded while the node holds the barrier,
  const RECORD_HOLDS: bool
  // which it gives up only with every miss listed.
  const BARRIER_LISTS: bool
  // The journal does not let go of a write (a write intent closed; for
  // metadata a checkpoint, or a group for new write intents) before its misses
  // are listed, and the stale bits set for it committed.
  const LISTED_FIRST: bool
  // A mark for a disk whose repair began after the miss is void: the repair
  // rewrites the copy.
  const MARKS_EXPIRE: bool
  // A repair begins at a node in the view that has the disk recovering.
  const BEGIN_WAITS: bool
  // It begins once the file system manager is in that view too, and has no
  // failed node to recover: a recovery goes by the disk states of the view it
  // began in, and would leave out a disk that was down then.
  const MANAGER_FIRST: bool
  // A job's chunk is done once what it changed is committed.
  const JOB_COMMITS: bool
  // The writes a failed node had open are listed for disks being repaired too.
  const LISTS_RECOVERING: bool
  // Not needed, given the others (each may be switched on):
  // a range token is given up after the stale bits of copies on disks that
  // are not down;
  const MARKS_FIRST: bool
  // a repair is run again if misses were recorded since it began;
  const END_LOOKS: bool
  // a repair begins once every node is in the view with the disk recovering.
  const ALL_WAIT: bool

  // The disk of the pointer's first copy, or 0: either.
  const FIRST: int

  pure val DISKS = Set(1, 2)
  pure val UP = 0
  pure val DOWN = 1
  pure val REC = 2
  // What a copy holds: something older than the last write done, that write,
  // or one under way on top of it. (Older ones are all alike, so any number
  // of writes is covered.)
  pure val OLD = -1
  pure val LAST = 0
  pure val NEW = 1
  // Modes of a token.
  pure val NL = 0
  pure val RO = 1
  pure val XW = 2
  pure def max(a: int, b: int): int = if (a > b) a else b

  // stage 0: none, 1: the copies are written, 2: the misses are recorded.
  // done: a copy on a disk that is up has it.
  type Write = { stage: int, todo: Set[int], done: bool, skip: Set[int] }
  pure val IDLE: Write = { stage: 0, todo: Set(), done: false, skip: Set() }
  // phase 0: none, 1: the disk is recovering, 2: begun, 3: a node (`by`) has
  // the scope, 4: read a fresh copy (`buf`), 5: wrote it, 6: the job is done,
  // 7: ended. `view`: the first with the disk recovering; `clear`: the manager
  // is there and recovers nobody.
  type Op = { phase: int, disk: int, view: int, clear: bool, by: int, visit: bool, buf: int }
  pure val NO_OP: Op = { phase: 0, disk: 0, view: 0, clear: false, by: 0, visit: false, buf: 0 }

  // Disk states of every view; the last is the committed one.
  var views: List[int -> int]
  // The view of each node, and the newest heard of. (0: the file system
  // manager, which serves the tokens and recovers failed nodes.)
  var at: int -> int
  var seen: int -> int
  // The block's token (a data block's range token), and the barrier.
  var holds: int -> int
  var bar: int -> int
  var copy: int -> int
  var stale: Set[int]
  // The stale bits committed, and the node that changed the pointer since
  // (0: none). (It has the inode's token: whoever wants it waits for a commit.)
  var saved: Set[int]
  var dirty: int
  var wr: int -> Write
  // Per node: misses not on its list yet, copies to mark stale in the order
  // they were missed, disks it knows the block's file is listed for, disks
  // whose repair began since it read the disk table, and whether its journal
  // still tells of its writes.
  var missed: int -> Set[int]
  var marks: int -> List[int]
  var listed: int -> Set[int]
  var unread: int -> Set[int]
  var intent: Set[int]
  // Disks with a current entry on some list: from before the disk's last
  // repair began, and since.
  var before: Set[int]
  var since: Set[int]
  var op: Op
  var dead: Set[int]
  // The view without the failed node (0: none yet), and the one its recovery
  // under way goes by (0: none).
  var failed: int
  var replay: int
  var crashes: int
  // A recovery copied an old copy over a newer one.
  var lost: bool

  def newest = views.length() - 1
  def state(n: int, d: int): int = views[at.get(n)].get(d)
  def current(n: int): bool = seen.get(n) <= at.get(n)
  def alive = NODES.exclude(dead)
  def works(n: int): bool = not(dead.contains(n)) and current(n)
  def writing(n: int): bool = wr.get(n).stage != 0
  // `Fs::no_open_commit`: one group at a time.
  def syncs(n: int): bool = works(n) and (DATA or not(writing(n)))
  def fresh = DISKS.exclude(stale)
  // `n` can have the inode's token without waiting for another's commit.
  def pointer(n: int): bool = dirty == 0 or dirty == n
  // What a failed node left is not recovered yet, and
  def left(n: int): bool =
    dead.contains(n) and (intent.contains(n) or holds.get(n) != NL or bar.get(n) != NL)
  // the manager knows (`Services::start_recover`).
  def recovering = failed != 0 and at.get(0) >= failed and NODES.exists(n => left(n))
  // `n` copies the block under its token.
  def visiting(n: int): bool = op.by == n and (op.phase == 4 or op.phase == 5)
  // `Ctx::mark_stale_at` for each of `l`: never the last fresh copy.
  def marked(s: Set[int], l: List[int]): Set[int] =
    l.foldl(s, (a, d) => if (DISKS.exclude(a.union(Set(d))).size() > 0) a.union(Set(d)) else a)
  def addMarks(l: List[int], ds: Set[int]): List[int] =
    ds.fold(l, (a, d) => if (a.indices().exists(i => a[i] == d)) a else a.append(d))

  // Nodes in the same state are alike: only the first of them acts.
  def twins(m: int, n: int): bool = and {
    op.by != m, op.by != n, dirty != m, dirty != n,
    dead.contains(m) == dead.contains(n),
    intent.contains(m) == intent.contains(n),
    at.get(m) == at.get(n), seen.get(m) == seen.get(n),
    holds.get(m) == holds.get(n), bar.get(m) == bar.get(n),
    wr.get(m) == wr.get(n), missed.get(m) == missed.get(n),
    marks.get(m) == marks.get(n), listed.get(m) == listed.get(n),
    unread.get(m) == unread.get(n),
  }
  def actors = NODES.filter(n => not(NODES.exists(m => m < n and twins(m, n))))

  action init = all {
    views' = [DISKS.mapBy(_ => UP)],
    at' = Set(0).union(NODES).mapBy(_ => 0),
    seen' = Set(0).union(NODES).mapBy(_ => 0),
    holds' = NODES.mapBy(_ => NL),
    bar' = NODES.mapBy(_ => NL),
    copy' = DISKS.mapBy(_ => LAST),
    stale' = Set(),
    saved' = Set(),
    dirty' = 0,
    wr' = NODES.mapBy(_ => IDLE),
    missed' = NODES.mapBy(_ => Set()),
    marks' = NODES.mapBy(_ => []),
    listed' = NODES.mapBy(_ => Set()),
    unread' = NODES.mapBy(_ => Set()),
    intent' = Set(),
    before' = Set(),
    since' = Set(),
    op' = NO_OP,
    dead' = Set(),
    failed' = 0,
    replay' = 0,
    crashes' = 0,
    lost' = false,
  }

  // ---- configuration --------------------------------------------------

  // A disk reported failing (daemon.rs), its server's failure (config.rs
  // `mark_down`), `tess nsd stop`: only while the other disk is up
  // (`ClusterConfig::may_go_down`), or while the disk itself is being repaired.
  // (The disks are alike: the first to go down is 2.)
  action goDown(d: int): bool = all {
    newest < MAX_VIEW,
    newest > 0 or d == 2,
    views[newest].get(d) != DOWN,
    DISKS.exclude(Set(d)).forall(o => views[newest].get(o) == UP),
    views' = views.append(views[newest].set(d, DOWN)),
    op' = if (op.phase != 0 and op.disk == d) NO_OP else op,
    at' = at, seen' = seen, holds' = holds, bar' = bar, copy' = copy,
    stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks,
    listed' = listed, unread' = unread, intent' = intent, before' = before,
    since' = since, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // daemon.rs `step_admin_op`, stage Recovering.
  action startDisk(d: int): bool = all {
    newest < MAX_VIEW,
    op.phase == 0,
    views[newest].get(d) == DOWN,
    views' = views.append(views[newest].set(d, REC)),
    op' = { ...NO_OP, phase: 1, disk: d, view: newest + 1 },
    at' = at, seen' = seen, holds' = holds, bar' = bar, copy' = copy,
    stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks,
    listed' = listed, unread' = unread, intent' = intent, before' = before,
    since' = since, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // daemon.rs `step_admin_op`, stage Up.
  action diskUp: bool = all {
    newest < MAX_VIEW,
    op.phase == 7,
    views' = views.append(views[newest].set(op.disk, UP)),
    op' = NO_OP,
    at' = at, seen' = seen, holds' = holds, bar' = bar, copy' = copy,
    stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks,
    listed' = listed, unread' = unread, intent' = intent, before' = before,
    since' = since, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // Node `n` installs the next view: genl.c `tess_mount_prepare` (disk
  // states, tess-kabi `push_down`) and `tess_set_membership` (the epoch), one
  // step for its I/O.
  action install(n: int): bool = all {
    not(dead.contains(n)),
    at.get(n) < newest,
    at' = at.setBy(n, v => v + 1),
    seen' = seen.setBy(n, v => max(v, at.get(n) + 1)),
    views' = views, holds' = holds, bar' = bar, copy' = copy, stale' = stale,
    saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since, op' = op,
    dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // ---- tokens ---------------------------------------------------------

  // `n` answers a revoke, or gives a token back: it and the manager hear of
  // each other's view (`Node` takes `mem_epoch` of every frame).
  def told(n: int): int -> int =
    seen.setBy(n, v => max(v, at.get(0))).setBy(0, v => max(v, at.get(n)))

  // svc.rs `Services::on_request`, `Body::TokAcquire`: requests of the
  // manager's own view only.
  def granted(n: int): bool = and {
    not(dead.contains(n)),
    at.get(n) == at.get(0),
    MANAGER_WAITS implies current(0),
    TAKER_WAITS implies current(n),
  }

  // tok.c `tess_handle_revoke`: for a range token writeback ends first. A
  // metadata token goes after a checkpoint (`Fs::checkpoint_key`): the
  // journal tells of the block no more.
  action giveUp(n: int, m: int): bool = all {
    not(dead.contains(n)),
    holds.get(n) > m,
    not(writing(n)),
    not(visiting(n)),
    DATA or holds.get(n) != XW or not(intent.contains(n)),
    (MARKS_FIRST and marks.get(n) != []) implies
      (current(n) and marks.get(n).indices().forall(i => state(n, marks.get(n)[i]) == DOWN)),
    holds' = holds.set(n, m),
    seen' = told(n),
    views' = views, at' = at, bar' = bar, copy' = copy, stale' = stale,
    saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since, op' = op,
    dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // tok.c `tess_tok_get_with`, tok.rs `TokShard`.
  action grant(n: int, m: int): bool = all {
    granted(n),
    holds.get(n) < m,
    pointer(n),
    NODES.exclude(Set(n)).forall(h => holds.get(h) == NL or (m == RO and holds.get(h) == RO)),
    holds' = holds.set(n, m),
    views' = views, at' = at, seen' = seen, bar' = bar, copy' = copy,
    stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks,
    listed' = listed, unread' = unread, intent' = intent, before' = before,
    since' = since, op' = op, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // tok.c `tess_handle_revoke` for the barrier: what is dirty is committed and
  // checkpointed (`MetaRevokeSm`), again if a miss was recorded after its last
  // group (`Fs::tok_end_revoke`).
  action giveBarrier(n: int, m: int): bool = all {
    not(dead.contains(n)),
    bar.get(n) > m,
    dirty != n,
    DATA or (not(writing(n)) and not(intent.contains(n))),
    BARRIER_LISTS implies missed.get(n) == Set(),
    bar' = bar.set(n, m),
    seen' = told(n),
    views' = views, at' = at, holds' = holds, copy' = copy, stale' = stale,
    saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since, op' = op,
    dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // tok.c `tess_meta_begin`; a node that did not hold it reads the disk table
  // again (`Fs::tok_changed`).
  action takeBarrier(n: int, m: int): bool = all {
    granted(n),
    bar.get(n) < m,
    NODES.exclude(Set(n)).forall(h => bar.get(h) == NL or (m == RO and bar.get(h) == RO)),
    bar' = bar.set(n, m),
    listed' = listed.setBy(n, l => l.exclude(unread.get(n))),
    marks' = if (MARKS_EXPIRE) marks.setBy(n, l => l.select(d => not(unread.get(n).contains(d))))
             else marks,
    unread' = unread.set(n, Set()),
    views' = views, at' = at, seen' = seen, holds' = holds, copy' = copy,
    stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, intent' = intent,
    before' = before, since' = since, op' = op, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // ---- writes ---------------------------------------------------------

  // file.c `tess_map_how_bytes_raw`, `wb_group_map`: `Fs::map_copies` marks
  // the copies on down disks stale and has the file listed for them, in one
  // transaction (`Ctx::write_ptr`); the write intent is in the journal first
  // (`Fs::note_intents`; its group is a commit if a miss is to be listed first,
  // `Fs::list_misses`). A block with one fresh copy may be mapped already
  // (`tess_extcache_lookup`). A metadata write is a commit, `Fs::sync_begin`:
  // its group lists the disks down (`Fs::miss_dirty`). A write that no copy on
  // a disk that is up took is made again.
  action writeStart(n: int): bool = {
    val down = fresh.filter(d => state(n, d) == DOWN)
    val pre = if (bar.get(n) == NL or (DATA and down == fresh)) Set() else down
    val opens = bar.get(n) != NL and (INTENT_PAST_DOWN or fresh.exclude(pre).size() == 2)
    val misses = missed.get(n).union(pre.exclude(listed.get(n)))
    val lists = DATA and LISTED_FIRST and opens and not(intent.contains(n)) and misses != Set()
    all {
      not(dead.contains(n)),
      holds.get(n) == XW,
      not(visiting(n)),
      if (writing(n)) and { wr.get(n).stage == 1, wr.get(n).todo == Set(), not(wr.get(n).done) }
      else if (DATA) bar.get(n) != NL or stale != Set()
      else and { bar.get(n) != NL, LISTED_FIRST implies missed.get(n) == Set() },
      current(n),
      pointer(n),
      wr' = wr.set(n, { stage: 1, todo: if (DATA) fresh.exclude(pre) else fresh,
                        done: false, skip: Set() }),
      intent' = if (DATA and not(opens)) intent else intent.union(Set(n)),
      stale' = if (DATA) stale.union(pre) else stale,
      saved' = if (lists) stale.union(pre) else saved,
      dirty' = if (lists) 0 else if (DATA and pre != Set()) n else dirty,
      missed' = if (lists) missed.set(n, Set()) else if (DATA) missed.set(n, misses) else missed,
      since' = if (lists) since.union(misses) else if (DATA) since else since.union(pre),
      listed' = if (lists) listed.setBy(n, l => l.union(misses))
                else if (DATA) listed else listed.setBy(n, l => l.union(pre)),
      views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
      copy' = copy, marks' = marks, unread' = unread,
      before' = before, op' = op, dead' = dead, failed' = failed, replay' = replay,
      crashes' = crashes, lost' = lost,
    }
  }

  // disk.c `copy_write_one`, each copy on its own (`copies_write`). A write is
  // of a part of the block: an old copy stays old.
  action writeCopy(n: int, d: int): bool = all {
    wr.get(n).stage == 1,
    wr.get(n).todo.contains(d),
    current(n),
    state(n, d) != DOWN,
    copy' = copy.setBy(d, v => if (v == LAST) NEW else v),
    wr' = wr.setBy(n, w => { ...w, todo: w.todo.exclude(Set(d)),
                             done: w.done or state(n, d) == UP }),
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    stale' = stale, saved' = saved, dirty' = dirty, missed' = missed, marks' = marks,
    listed' = listed, unread' = unread, intent' = intent, before' = before,
    since' = since, op' = op, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // disk.c `copy_write_one`: the copy's disk is down. (Without `NONE_BEHIND`,
  // also one being repaired that failed; it goes down later, `goDown`.)
  action skipCopy(n: int, d: int): bool = all {
    wr.get(n).stage == 1,
    wr.get(n).todo.contains(d),
    state(n, d) == DOWN or (not(NONE_BEHIND) and state(n, d) == REC),
    wr' = wr.setBy(n, w => { ...w, todo: w.todo.exclude(Set(d)), skip: w.skip.union(Set(d)) }),
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, op' = op, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // disk.c `copies_missed`, one step under the mount lock: a last look at the
  // disks missed, and the misses recorded in memory (`Fs::missed_data`,
  // `Fs::missed_meta`, but not those a commit lists itself), with the barrier
  // (`Fs::miss_begin`).
  action record(n: int): bool = all {
    wr.get(n).stage == 1,
    wr.get(n).todo == Set(),
    wr.get(n).done,
    NONE_BEHIND implies (current(n) and wr.get(n).skip.forall(d => state(n, d) == DOWN)),
    (RECORD_HOLDS and wr.get(n).skip != Set()) implies bar.get(n) != NL,
    wr' = wr.setBy(n, w => { ...w, stage: 2 }),
    missed' = missed.setBy(n, m => m.union(wr.get(n).skip.exclude(listed.get(n)))),
    marks' = if (DATA) marks.setBy(n, l => addMarks(l, wr.get(n).skip)) else marks,
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since, op' = op,
    dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // `copies_missed` finds the disk of a copy skipped back: the copy is written after all,
  // the disk's repair may have been here already.
  action writeBack(n: int, d: int): bool = all {
    NONE_BEHIND,
    wr.get(n).stage == 1,
    wr.get(n).todo == Set(),
    wr.get(n).skip.contains(d),
    current(n),
    state(n, d) != DOWN,
    wr' = wr.setBy(n, w => { ...w, stage: 1, skip: w.skip.exclude(Set(d)),
                             todo: w.todo.union(Set(d)) }),
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, op' = op, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // The write is acknowledged and lets go of the token.
  action writeEnd(n: int): bool = all {
    wr.get(n).stage == 2,
    copy' = copy.keys().mapBy(d => if (copy.get(d) == NEW) LAST else OLD),
    wr' = wr.set(n, IDLE),
    missed' = missed, views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    stale' = stale, saved' = saved, dirty' = dirty, marks' = marks, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since, op' = op,
    dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // `Fs::commit_build`: a group of the journal lists the misses
  // (`Fs::miss_flush`) and, unless a revoke asked for it, sets stale bits
  // (`Fs::mark_missed`).
  action commit(n: int, revoke: bool): bool = all {
    syncs(n),
    bar.get(n) != NL,
    missed.get(n) != Set() or dirty == n or (not(revoke) and marks.get(n) != []),
    not(revoke) and marks.get(n) != [] implies pointer(n),
    since' = since.union(missed.get(n)),
    listed' = listed.setBy(n, l => l.union(missed.get(n))),
    missed' = missed.set(n, Set()),
    stale' = if (revoke) stale else marked(stale, marks.get(n)),
    saved' = if (not(pointer(n))) saved
             else if (revoke) stale else marked(stale, marks.get(n)),
    marks' = if (revoke) marks else marks.set(n, []),
    dirty' = if (dirty == n) 0 else dirty,
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, wr' = wr, unread' = unread, intent' = intent, before' = before,
    op' = op, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // The journal lets go of the writes done: `Journal::intent_rotate` and the
  // next group of any kind, a commit after the intent was last used
  // (`Fs::intent_rotate`); for metadata the next group, `Fs::checkpoint`.
  action forget(n: int): bool = all {
    works(n),
    bar.get(n) != NL,
    intent.contains(n),
    not(writing(n)),
    LISTED_FIRST implies (missed.get(n) == Set() and dirty != n),
    intent' = intent.exclude(Set(n)),
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, before' = before,
    since' = since, op' = op, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // ---- repair ---------------------------------------------------------

  // genl.c `tess_disk_state_cmd` with DISK_REPAIR_BEGIN, `Fs::repair_gen`:
  // the node's own group goes first, then the started generation is raised.
  action begin(n: int): bool = all {
    op.phase == 1,
    syncs(n),
    bar.get(n) == XW,
    BEGIN_WAITS implies at.get(n) >= op.view,
    MANAGER_FIRST implies op.clear,
    ALL_WAIT implies alive.forall(m => at.get(m) >= op.view),
    state(n, op.disk) == REC,
    before' = before.union(since.union(missed.get(n)).intersect(Set(op.disk))),
    since' = since.union(missed.get(n)).exclude(Set(op.disk)),
    marks.get(n) != [] implies pointer(n),
    stale' = marked(stale, marks.get(n)),
    saved' = if (pointer(n)) marked(stale, marks.get(n)) else saved,
    marks' = marks.set(n, []),
    missed' = missed.set(n, Set()),
    dirty' = if (dirty == n) 0 else dirty,
    listed' = listed.setBy(n, l => l.union(missed.get(n)).exclude(Set(op.disk))),
    unread' = unread.keys().mapBy(m => if (m == n or dead.contains(m)) unread.get(m) else unread.get(m).union(Set(op.disk))),
    op' = { ...op, phase: 2 },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, wr' = wr, intent' = intent, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // file.c `tess_job_run` on any node, `Fs::load_repair_scope`.
  action scope(n: int): bool = all {
    op.phase == 2,
    works(n),
    bar.get(n) == XW,
    op' = { ...op, phase: 3, by: n, visit: before.union(since).contains(op.disk) },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // file.c `tess_move`: `Fs::move_alloc` and the read of `move_copy`, from a
  // fresh copy on a disk that is up, under the token (kept until the last of
  // these steps); metadata: `Fs::repair_meta`.
  action visitRead: bool = all {
    op.phase == 3,
    op.visit,
    works(op.by),
    holds.get(op.by) == XW,
    DATA implies bar.get(op.by) != NL,
    not(writing(op.by)),
    nondet s = fresh.filter(d => d != op.disk and state(op.by, d) == UP).oneOf()
    op' = { ...op, phase: 4, buf: copy.get(s) },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // file.c `move_copy`, the write: it fails if the disk is down.
  action visitWrite: bool = all {
    op.phase == 4,
    works(op.by),
    state(op.by, op.disk) != DOWN,
    copy' = copy.set(op.disk, op.buf),
    op' = { ...op, phase: 5 },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks,
    listed' = listed, unread' = unread, intent' = intent, before' = before,
    since' = since, dead' = dead, failed' = failed, replay' = replay, crashes' = crashes,
    lost' = lost,
  }

  // file.c `tess_move`, `Fs::move_switch`: the copy is fresh again, in memory.
  action visitSwitch: bool = all {
    op.phase == 5,
    not(dead.contains(op.by)),
    DATA implies (bar.get(op.by) != NL and pointer(op.by)),
    stale' = stale.exclude(Set(op.disk)),
    saved' = saved,
    dirty' = if (stale.contains(op.disk)) op.by else dirty,
    op' = { ...op, phase: 3, visit: false },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, wr' = wr, missed' = missed, marks' = marks, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since,
    dead' = dead, failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // config.rs `ClusterConfig::job_done`, after `tess_job_run`.
  action jobDone: bool = all {
    op.phase == 3,
    not(op.visit),
    not(dead.contains(op.by)),
    JOB_COMMITS implies dirty != op.by,
    op' = { ...op, phase: 6, by: 0 },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // `Fs::repair_gen` for DISK_REPAIR_END: the entries from before the repair
  // retire.
  action end(n: int): bool = all {
    op.phase == 6,
    syncs(n),
    bar.get(n) == XW,
    val again = END_LOOKS and since.union(missed.get(n)).contains(op.disk)
    all {
      before' = if (again) before else before.exclude(Set(op.disk)),
      op' = { ...op, phase: if (again) 1 else 7 },
    },
    since' = since.union(missed.get(n)),
    marks.get(n) != [] implies pointer(n),
    stale' = marked(stale, marks.get(n)),
    saved' = if (pointer(n)) marked(stale, marks.get(n)) else saved,
    marks' = marks.set(n, []),
    listed' = listed.setBy(n, l => l.union(missed.get(n))),
    missed' = missed.set(n, Set()),
    dirty' = if (dirty == n) 0 else dirty,
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, wr' = wr, unread' = unread, intent' = intent, dead' = dead,
    failed' = failed, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // daemon.rs `step_admin_op` on the manager's node, from the status of its
  // module (`repair_clear`).
  action clearRepair: bool = all {
    MANAGER_FIRST,
    op.phase == 1,
    not(op.clear),
    at.get(0) >= op.view,
    not(recovering),
    op' = { ...op, clear: true },
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, dead' = dead, failed' = failed, replay' = replay,
    crashes' = crashes, lost' = lost,
  }

  // ---- failure of a node ----------------------------------------------

  // What it only had in memory is gone. A chunk of the repair job it had is
  // another node's from the start (config.rs `ClusterConfig::job_claim`).
  action crash(n: int): bool = all {
    crashes < CRASHES,
    not(dead.contains(n)),
    op' = if (op.by == n) { ...op, phase: 2, by: 0, visit: false, buf: 0 } else op,
    dead' = dead.union(Set(n)),
    failed' = failed, replay' = replay,
    crashes' = crashes + 1,
    at' = at.set(n, 0),
    seen' = seen.set(n, 0),
    wr' = wr.set(n, IDLE),
    missed' = missed.set(n, Set()),
    marks' = marks.set(n, []),
    listed' = listed.set(n, Set()),
    unread' = unread.set(n, Set()),
    stale' = if (dirty == n) saved else stale,
    saved' = saved,
    dirty' = if (dirty == n) 0 else dirty,
    views' = views, holds' = holds, bar' = bar, copy' = copy, intent' = intent,
    before' = before, since' = since, lost' = lost,
  }

  // The cluster takes the failed node out: daemon.rs, the leader's failure
  // detection.
  action expel(n: int): bool = all {
    dead.contains(n),
    failed == 0,
    newest < MAX_VIEW,
    views' = views.append(views[newest]),
    failed' = newest + 1,
    at' = at, seen' = seen, holds' = holds, bar' = bar, copy' = copy, stale' = stale,
    saved' = saved, dirty' = dirty, wr' = wr, missed' = missed, marks' = marks, listed' = listed,
    unread' = unread, intent' = intent, before' = before, since' = since, op' = op,
    dead' = dead, replay' = replay, crashes' = crashes, lost' = lost,
  }

  // call.c `recover_once` on the manager's node: `tess_fs_open_recovery` takes
  // the disk states of its view for the whole replay. (One that fails is begun
  // again.)
  action recoverBegin: bool = all {
    recovering,
    replay != at.get(0),
    replay' = at.get(0),
    views' = views, at' = at, seen' = seen, holds' = holds, bar' = bar,
    copy' = copy, stale' = stale, saved' = saved, dirty' = dirty, wr' = wr, missed' = missed,
    marks' = marks, listed' = listed, unread' = unread, intent' = intent,
    before' = before, since' = since, op' = op, dead' = dead, failed' = failed,
    crashes' = crashes, lost' = lost,
  }

  // `tess_fs_mount` of the recovery's handle, `Fs::resolve_intents` and
  // `Fs::miss_replay`: the writes the journal of `n` tells of are listed for
  // the disks that miss them. The copies of a data block `n` still held are
  // made the same; those of a metadata block are written from the journal.
  // Then its tokens go (`Services::recovered`).
  action recover(n: int): bool = {
    val now = views[replay]
    val out = DISKS.filter(d =>
      now.get(d) == DOWN or ((LISTS_RECOVERING or not(DATA)) and now.get(d) == REC))
    val open = intent.contains(n)
    val src = fresh.filter(d => now.get(d) == UP)
    val written = fresh.filter(d => now.get(d) != DOWN)
    all {
      left(n),
      replay != 0,
      current(0),
      since' = if (open) since.union(out) else since,
      if (open and holds.get(n) == XW) {
        // (`Ctx::fresh_copies` in the pointer's order.)
        nondet s = src.filter(d => d == FIRST or not(src.contains(FIRST))).oneOf()
        val got = if (DATA) copy.get(s)
          else if (DISKS.exists(d => copy.get(d) == NEW)) NEW else LAST
        all {
          // A write never acknowledged: done with if the copies get it,
          // undone if not; what else has it differs from now on.
          copy' = copy.keys().mapBy(d =>
            if (got == OLD) copy.get(d)
            else if (written.contains(d) or copy.get(d) == got) LAST
            else OLD),
          lost' = (lost or got == OLD),
        }
      } else all { copy' = copy, lost' = lost },
      holds' = holds.set(n, NL),
      bar' = bar.set(n, NL),
      intent' = intent.exclude(Set(n)),
      replay' = 0,
      views' = views, at' = at, seen' = seen, stale' = stale, saved' = saved, dirty' = dirty,
      wr' = wr, missed' = missed, marks' = marks, listed' = listed, unread' = unread,
      before' = before, op' = op, dead' = dead, failed' = failed, crashes' = crashes,
    }
  }

  action step = any {
    nondet d = DISKS.oneOf()
    goDown(d),
    nondet d = DISKS.oneOf()
    startDisk(d),
    diskUp,
    clearRepair,
    nondet n = Set(0).union(actors).oneOf()
    install(n),
    nondet n = actors.oneOf()
    nondet m = Set(NL, RO).oneOf()
    giveUp(n, m),
    nondet n = actors.oneOf()
    nondet m = Set(RO, XW).oneOf()
    grant(n, m),
    nondet n = actors.oneOf()
    nondet m = Set(NL, RO).oneOf()
    giveBarrier(n, m),
    nondet n = actors.oneOf()
    nondet m = Set(RO, XW).oneOf()
    takeBarrier(n, m),
    nondet n = actors.oneOf()
    writeStart(n),
    nondet n = actors.oneOf()
    nondet d = DISKS.oneOf()
    writeCopy(n, d),
    nondet n = actors.oneOf()
    nondet d = DISKS.oneOf()
    skipCopy(n, d),
    nondet n = actors.oneOf()
    record(n),
    nondet n = actors.oneOf()
    nondet d = DISKS.oneOf()
    writeBack(n, d),
    nondet n = actors.oneOf()
    writeEnd(n),
    nondet n = actors.oneOf()
    nondet revoke = Set(true, false).oneOf()
    commit(n, revoke),
    nondet n = actors.oneOf()
    forget(n),
    nondet n = actors.oneOf()
    begin(n),
    nondet n = actors.oneOf()
    scope(n),
    visitRead,
    visitWrite,
    visitSwitch,
    jobDone,
    nondet n = actors.oneOf()
    end(n),
    nondet n = actors.oneOf()
    crash(n),
    nondet n = NODES.oneOf()
    expel(n),
    recoverBegin,
    nondet n = NODES.oneOf()
    recover(n),
  }

  // For the replay: repairs get done more often than by chance.
  action stepRepair = any {
    step,
    step,
    any {
      clearRepair,
      nondet n = Set(0).union(actors).oneOf()
      install(n),
      nondet n = actors.oneOf()
      begin(n),
      nondet n = actors.oneOf()
      scope(n),
      visitRead,
      visitWrite,
      visitSwitch,
      jobDone,
      nondet n = actors.oneOf()
      end(n),
      diskUp,
    },
  }

  // ---- properties -----------------------------------------------------

  // Whatever copy a node may read has every write done.
  val readsAreFresh = alive.forall(n =>
    (holds.get(n) != NL and not(writing(n)) and current(n)) implies
      DISKS.forall(d =>
        (state(n, d) == UP and not(stale.contains(d))) implies copy.get(d) != OLD))

  // No recovery undoes a write that was done.
  val nothingLost = not(lost)

  // A disk that is up has a copy to read.
  val available = fresh.exists(d => views[newest].get(d) == UP and copy.get(d) != OLD)

  val safe = readsAreFresh and nothingLost and available
}

module repairData {
  import repair(NODES = Set(1, 2, 3), DATA = true, MAX_VIEW = 5, CRASHES = 1,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 0).*
}

module repairMeta {
  import repair(NODES = Set(1, 2, 3), DATA = false, MAX_VIEW = 5, CRASHES = 1,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 0).*
}

module repairDataCrash {
  import repair(NODES = Set(1, 2), DATA = true, MAX_VIEW = 5, CRASHES = 1,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 0).*
}

module repairMetaCrash {
  import repair(NODES = Set(1, 2), DATA = false, MAX_VIEW = 5, CRASHES = 1,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 0).*
}

// What crates/tess-mbt/tests/repair.rs replays.
module repairReplay {
  import repair(NODES = Set(1, 2), DATA = true, MAX_VIEW = 5, CRASHES = 1,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 1).*
}

module repairDataThree {
  import repair(NODES = Set(1, 2, 3), DATA = true, MAX_VIEW = 4, CRASHES = 0,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 0).*
}

module repairMetaThree {
  import repair(NODES = Set(1, 2, 3), DATA = false, MAX_VIEW = 4, CRASHES = 0,
    MANAGER_WAITS = true, TAKER_WAITS = true, INTENT_PAST_DOWN = true, NONE_BEHIND = true,
    RECORD_HOLDS = true, BARRIER_LISTS = true, LISTED_FIRST = true, MARKS_EXPIRE = true, BEGIN_WAITS = true, MANAGER_FIRST = true,
    JOB_COMMITS = true, LISTS_RECOVERING = true, MARKS_FIRST = false, END_LOOKS = false, ALL_WAIT = false, FIRST = 0).*
}
