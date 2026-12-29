// SPDX-License-Identifier: GPL-2.0-only
/*
 * Disk access for a mount (§6.1, §13.5): opens each NSD of the file system
 * through its access path (a local block device, or the NSD protocol to
 * the disk's server) and executes the I/O queued by the Rust core. A disk
 * of the file system is one NSD; a block has 1 to 3 copies on disks of
 * different failure groups (§12): writes go to every copy whose disk is
 * up or recovering, reads to a fresh copy on an up disk.
 *
 * Metadata I/O is synchronous and runs under the mount lock; it is small
 * and the core batches it per operation. Remote requests are split into
 * pieces of at most TESS_NSD_MAX bytes.
 */
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/pid_namespace.h>
#include <linux/sched/debug.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "../tessera.h"

void tess_sb_init_temp_locks(struct tess_sb *s)
{
	int i;

	init_rwsem(&s->meta_rwsem);
	init_rwsem(&s->tok_rwsem);
	mutex_init(&s->jnl_lock);
	atomic64_set(&s->jnl_seq, 0);
	atomic64_set(&s->jnl_committed, 0);
	atomic64_set(&s->jnl_flushed_seq, 0);
	init_waitqueue_head(&s->jnl_wq);
	init_waitqueue_head(&s->rd_wq);
	spin_lock_init(&s->open_cached_lock);
	spin_lock_init(&s->range_ro_lock);
	spin_lock_init(&s->toksets_lock);
	for (i = 0; i < TESS_LOCAL_TOK_BUCKETS; i++) {
		mutex_init(&s->tok_lock[i]);
		atomic_long_set(&s->tok_ev[i], 0);
		init_waitqueue_head(&s->tok_wq[i]);
	}
}

int tess_sb_init_locks(struct tess_sb *s)
{
	int err;

	tess_sb_init_temp_locks(s);
	err = percpu_init_rwsem(&s->barrier_rwsem);
	if (err)
		return err;
	s->percpu_locks_init = true;
	return 0;
}

void tess_sb_destroy_locks(struct tess_sb *s)
{
	if (s->percpu_locks_init) {
		percpu_free_rwsem(&s->barrier_rwsem);
		s->percpu_locks_init = false;
	}
}

static void lock_taken(struct tess_sb *s)
{
	/* Reclaim must never re-enter the file system while we hold it. */
	s->nofs = memalloc_nofs_save();
	WRITE_ONCE(s->lock_pid, current->pid);
	WRITE_ONCE(s->lock_at, jiffies);
}

void tess_lock(struct tess_sb *s)
{
	if (s->percpu_locks_init)
		percpu_down_read(&s->barrier_rwsem);
	down_write(&s->meta_rwsem);
	lock_taken(s);
}

/* Lockdep callbacks invoked by tess-kabi fs_mut() / fs_shared(). */
void tess_kabi_assert_meta_write(const void *rwsem);
void tess_kabi_assert_meta_write(const void *rwsem)
{
	if (rwsem)
		lockdep_assert_held_write((struct rw_semaphore *)rwsem);
}

void tess_kabi_assert_meta_read(const void *rwsem);
void tess_kabi_assert_meta_read(const void *rwsem)
{
	if (rwsem)
		lockdep_assert_held((struct rw_semaphore *)rwsem);
}

/* tess_lock if the mount lock is free now. */
bool tess_trylock(struct tess_sb *s)
{
	if (s->percpu_locks_init && !percpu_down_read_trylock(&s->barrier_rwsem))
		return false;
	if (!down_write_trylock(&s->meta_rwsem)) {
		if (s->percpu_locks_init)
			percpu_up_read(&s->barrier_rwsem);
		return false;
	}
	lock_taken(s);
	return true;
}

void tess_unlock(struct tess_sb *s)
{
	/* Dirty metadata piles up: commit it in the background, its I/O
	 * without this lock (tess_commit_work), before an operation has to
	 * commit it under the lock. */
	if (s->fs && !READ_ONCE(s->committing) && READ_ONCE(s->mounted) &&
	    tess_fs_commit_due(s->fs))
		tess_queue(TESS_WORK_COMMIT, &s->commit_work);
	if (s->fs && !READ_ONCE(s->alloc_running) && READ_ONCE(s->mounted) &&
	    tess_fs_alloc_urgent(s->fs))
		mod_delayed_work(tm.io_wq, &s->alloc_work, 0);
	WRITE_ONCE(s->lock_pid, 0);
	memalloc_nofs_restore(s->nofs);
	up_write(&s->meta_rwsem);
	if (s->percpu_locks_init)
		percpu_up_read(&s->barrier_rwsem);
}

unsigned int tess_rd_lock(struct tess_sb *s)
{
	unsigned int nofs;

	if (s->percpu_locks_init)
		percpu_down_read(&s->barrier_rwsem);
	down_read(&s->meta_rwsem);
	nofs = memalloc_nofs_save();
	return nofs;
}

void tess_rd_unlock(struct tess_sb *s, unsigned int nofs)
{
	if (s->fs && !READ_ONCE(s->committing) && READ_ONCE(s->mounted) &&
	    tess_fs_commit_due(s->fs))
		tess_queue(TESS_WORK_COMMIT, &s->commit_work);
	if (s->fs && !READ_ONCE(s->alloc_running) && READ_ONCE(s->mounted) &&
	    tess_fs_alloc_urgent(s->fs))
		mod_delayed_work(tm.io_wq, &s->alloc_work, 0);
	memalloc_nofs_restore(nofs);
	up_read(&s->meta_rwsem);
	if (s->percpu_locks_init)
		percpu_up_read(&s->barrier_rwsem);
}

void tess_barrier_write_lock(struct tess_sb *s)
{
	if (s->percpu_locks_init)
		percpu_down_write(&s->barrier_rwsem);
	down_write(&s->meta_rwsem);
	lock_taken(s);
}

void tess_barrier_write_unlock(struct tess_sb *s)
{
	WRITE_ONCE(s->lock_pid, 0);
	memalloc_nofs_restore(s->nofs);
	up_write(&s->meta_rwsem);
	if (s->percpu_locks_init)
		percpu_up_write(&s->barrier_rwsem);
}

struct lock_wait {
	struct timer_list t;
	struct tess_sb *s;
	const char *why;
};

static void lock_wait_report(struct timer_list *t)
{
	struct lock_wait *w = timer_container_of(w, t, t);

	tess_lock_report(w->s, w->why);
}

/*
 * tess_lock, saying who holds the lock (tess_lock_report) if it is still
 * waited for at `report_at` (jiffies). It queues on the mutex: polling it
 * with tess_trylock lost to busy operations for 100s of ms (each revoke of
 * a shared directory waited 30 ms on average for the lock it polled).
 */
void tess_lock_reporting(struct tess_sb *s, const char *why,
			 unsigned long report_at)
{
	struct lock_wait w = { .s = s, .why = why };

	if (tess_trylock(s))
		return;
	if (time_after_eq(jiffies, report_at)) {
		tess_lock(s);
		return;
	}
	timer_setup_on_stack(&w.t, lock_wait_report, 0);
	mod_timer(&w.t, report_at);
	tess_lock(s);
	timer_delete_sync(&w.t);
	timer_destroy_on_stack(&w.t);
}

/*
 * The mount lock has kept `why` waiting long: log who holds it, for how
 * long, and its stack (a revoke not answered in time gets this node
 * declared failed).
 */
void tess_lock_report(struct tess_sb *s, const char *why)
{
	pid_t pid = READ_ONCE(s->lock_pid);
	unsigned long at = READ_ONCE(s->lock_at);
	struct task_struct *t;

	if (!pid) {
		pr_warn("tessera: %s waits for the mount lock of %16phN (holder unknown)\n",
			why, s->fs_id);
		return;
	}
	pr_warn("tessera: %s waits for the mount lock of %16phN, held by pid %d for %u ms:\n",
		why, s->fs_id, pid, jiffies_to_msecs(jiffies - at));
	rcu_read_lock();
	t = pid_task(find_pid_ns(pid, &init_pid_ns), PIDTYPE_PID);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();
	if (t) {
		sched_show_task(t);
		put_task_struct(t);
	}
}


#define TESS_NSD_MAX (1 << 20)
#define TESS_DISCARD_MAX (256 << 20)

static struct tess_disk *get_disk(struct tess_sb *s, u32 disk)
{
	/* Pairs with tess_disks_grow's release: a disk counted is complete. */
	if (disk == 0 || disk > smp_load_acquire(&s->n_disks))
		return NULL;
	return &s->disks[disk - 1];
}

/*
 * Current state of a member (follows MOUNT_PREPARE after the mount).
 * Asked for every block I/O: taking tm.lock each time made readers of
 * all disks queue behind the receive path, which holds tm.lock while it
 * hands read data to the core. The state only changes when a
 * MOUNT_PREPARE is installed, which bumps tm.prep_gen afterwards, so a
 * state looked up under the current generation stays good without the
 * lock. The generation is read before the lookup: a newer install
 * either shows in the lookup or bumps the generation past the cache.
 */
static u32 member_state(struct tess_sb *s, struct tess_member *m)
{
	u32 gen;
	u64 c;
	u32 st;

	/* Once removed, a disk never returns (§6.4); its NSD may be deleted. */
	if (READ_ONCE(m->state0) == TESS_DISK_REMOVED)
		return TESS_DISK_REMOVED;
	gen = (u32)atomic_read_acquire(&tm.prep_gen) + 1;
	c = READ_ONCE(m->st_cache);

	if (c >> 32 == gen)
		return (u32)c;
	mutex_lock(&tm.lock);
	st = tess_node_nsd_state(tm.node, s->fs_id, m->nsd_id);
	mutex_unlock(&tm.lock);
	/* A disk not in the configuration yet (being added) and a handle
	 * not prepared (mkfs) keep their own state. */
	if (st == TESS_STATE_UNKNOWN)
		return READ_ONCE(m->state0);
	WRITE_ONCE(m->st_cache, (u64)gen << 32 | st);
	return st;
}

/* Transient failures of a disk's server are retried this long, unless
 * the disk is declared down meanwhile (the other block copies carry
 * on). */
#define TESS_MEMBER_RETRY_MS (tess_tp.member_retry_ms)

/* No I/O of the mount any more: expelled, or a write and it withdrew. */
static bool io_stopped(struct tess_sb *s, bool write)
{
	return s && (READ_ONCE(s->expelled) ||
		     (write && (READ_ONCE(s->withdrawn) ||
				READ_ONCE(s->stopping))));
}

/*
 * A write of the mount starts, unless it was expelled or withdrew (§15.5);
 * its withdraw waits for tess_write_exit.
 */
static bool tess_write_enter(struct tess_sb *s)
{
	atomic_inc(&s->writes);
	/* Counted before the flags are read: tess_withdraw_work reads them
	 * the other way round. */
	smp_mb__after_atomic();
	if (likely(!io_stopped(s, true)))
		return true;
	atomic_dec(&s->writes);
	return false;
}

static void tess_write_exit(struct tess_sb *s)
{
	smp_mb__before_atomic();
	atomic_dec(&s->writes);
}

/*
 * Errors of a remote member that pass: its server is restarting, moving
 * to a new epoch, reconnecting or recovering. Retried until it answers,
 * TESS_MEMBER_RETRY_MS pass or the member is declared down.
 */
static bool nsd_transient(int err)
{
	return err == -EAGAIN || err == -ENODEV || err == -ETIMEDOUT ||
	       err == -ENOTCONN || err == -ECONNRESET || err == -ECONNREFUSED ||
	       err == -EHOSTUNREACH || err == -ENETUNREACH ||
	       err == TESS_ERECOVERING;
}

/*
 * Remote write `xid` got no answer: its server may still run it, over what
 * this node or the next holder of its token writes there meanwhile. Wait
 * until it has ended or never will (§13.5), until `until` at most
 * (-EAGAIN). `expels`: tm.expels before the write was sent; once this node
 * was expelled the servers drain what it sent, and a server that left the
 * view has lost its own lease.
 */
static int nsd_settle(u32 server, const u8 nsd_id[16], u64 xid, u64 expels,
		      unsigned long until)
{
	bool member, asked = false;
	int err = 0;

	for (;;) {
		/* Not tess_view_is_member: that has connected members only. */
		mutex_lock(&tm.lock);
		member = tess_node_is_member(tm.node, server);
		mutex_unlock(&tm.lock);
		switch (tess_settle_step((u64)atomic64_read(&tm.expels) != expels,
					 !member, asked, err,
					 time_after(jiffies, until))) {
		case TESS_SETTLE_DONE:
			return 0;
		case TESS_SETTLE_LATER:
			return -EAGAIN;
		}
		if (asked)
			msleep(100);
		err = tess_nsd_call_once(server, nsd_id, TESS_SERVE_SETTLE, xid,
					 NULL, 0, NULL);
		asked = true;
	}
}

struct tess_unsettled {
	struct delayed_work work;
	struct tess_sb *s;
	u32 server;
	u8 nsd_id[16];
	u64 xid, expels;
};

static void unsettled_work(struct work_struct *w)
{
	struct tess_unsettled *u = container_of(to_delayed_work(w),
						struct tess_unsettled, work);

	if (nsd_settle(u->server, u->nsd_id, u->xid, u->expels, jiffies)) {
		queue_delayed_work(tm.settle_wq, &u->work, HZ);
		return;
	}
	tess_write_exit(u->s);
	kfree(u);
}

/*
 * Settle a write of the mount, or, if its server does not answer in time,
 * leave it counted as under way (tess_writes_drain) and go on asking.
 * The caller has entered a write itself.
 */
static int nsd_settle_or_defer(struct tess_sb *s, struct tess_member *m,
			       u64 xid, u64 expels)
{
	struct tess_unsettled *u;
	int err = nsd_settle(m->server, m->nsd_id, xid, expels,
			     jiffies + msecs_to_jiffies(TESS_MEMBER_RETRY_MS));

	if (!err || !s)
		return err;
	pr_warn_ratelimited("tessera: NSD %16phN on node %u: a write without an answer is not settled yet\n",
			    m->nsd_id, m->server);
	u = kmalloc(sizeof(*u), GFP_NOIO | __GFP_NOFAIL);
	INIT_DELAYED_WORK(&u->work, unsettled_work);
	u->s = s;
	u->server = m->server;
	memcpy(u->nsd_id, m->nsd_id, 16);
	u->xid = xid;
	u->expels = expels;
	atomic_inc(&s->writes);
	/* Dedicated workqueue so a dead/partitioned peer's unbounded settle
	 * retries never starve copy_wq, maint_wq, or job_wq. */
	queue_delayed_work(tm.settle_wq, &u->work, HZ);
	return err;
}

/* Wait until every write the mount started has ended. */
void tess_writes_drain(struct tess_sb *s)
{
	smp_mb();
	while (atomic_read(&s->writes))
		msleep(20);
}

static int nsd_rw(struct tess_sb *s, struct tess_member *m, u64 off,
		  void *buf, size_t len, bool write)
{
	u8 *p = buf;

	while (len) {
		size_t n = min_t(size_t, len, TESS_NSD_MAX);
		/*
		 * The limit is wall time: each try may itself wait for the
		 * call timeout (60 s), and counting only the sleeps between
		 * tries made a member that never answered hold its caller
		 * for hours (release6: every node waited in one NSD call
		 * after a daemon kill, the mount lock held).
		 */
		unsigned long until = jiffies + msecs_to_jiffies(TESS_MEMBER_RETRY_MS);
		unsigned int tries = 0;
		int err;

		for (;;) {
			u64 expels = (u64)atomic64_read(&tm.expels);
			u64 unsure = 0;

			/*
			 * A mount expelled meanwhile writes nothing more: once
			 * this node rejoined (a new incarnation the servers
			 * accept), a retry would land an old write over what
			 * the others wrote since (chaos: a network cut).
			 */
			if (io_stopped(s, write))
				return -EIO;
			if (write)
				err = tess_nsd_write_once(m->server, m->nsd_id,
							  off, p, n, &unsure);
			else
				err = tess_nsd_call_once(m->server, m->nsd_id,
							 TESS_SERVE_READ, off,
							 p, n, NULL);
			if (unsure &&
			    nsd_settle_or_defer(s, m, unsure, expels))
				return err;
			if (!nsd_transient(err) || time_after(jiffies, until) ||
			    (s && member_state(s, m) == TESS_DISK_DOWN))
				break;
			if (++tries == 1 || err == -ETIMEDOUT)
				pr_warn_ratelimited("tessera: NSD %16phN on node %u: %s at %llu: %d, retrying\n",
						    m->nsd_id, m->server,
						    write ? "write" : "read", off, err);
			msleep(100);
		}
		if (err)
			return err;
		p += n;
		off += n;
		len -= n;
	}
	return 0;
}

/*
 * Synchronous I/O on sector-aligned ranges of kernel memory (linear or
 * vmalloc), split into bios of at most BIO_MAX_VECS pages. Writes are
 * flagged as direct I/O's are (REQ_SYNC | REQ_IDLE): the caller waits for
 * each, and REQ_SYNC alone counts as background writeback, which the
 * block layer's writeback throttling (wbt) holds to a few in flight
 * (NSD servers' writes waited in wbt_wait: two-copy writes at a third of
 * the disks' rate).
 */
int tess_bdev_rw(struct block_device *bdev, u64 off, void *buf, size_t len,
		 bool write)
{
	u8 *p = buf;

	if ((off | len) & (SECTOR_SIZE - 1))
		return -EINVAL;
	while (len) {
		struct bio *bio;
		size_t done = 0;
		int err;

		bio = bio_alloc(bdev, BIO_MAX_VECS,
				write ? REQ_OP_WRITE | REQ_SYNC | REQ_IDLE
				      : REQ_OP_READ,
				GFP_NOIO);
		bio->bi_iter.bi_sector = off >> SECTOR_SHIFT;
		while (done < len) {
			void *v = p + done;
			size_t n = min_t(size_t, len - done,
					 PAGE_SIZE - offset_in_page(v));
			struct page *pg = is_vmalloc_addr(v) ? vmalloc_to_page(v)
							     : virt_to_page(v);

			if (bio_add_page(bio, pg, n, offset_in_page(v)) != n)
				break;
			done += n;
		}
		err = submit_bio_wait(bio);
		bio_put(bio);
		if (err)
			return err;
		p += done;
		off += done;
		len -= done;
	}
	return 0;
}

/*
 * Discard (UNMAP/TRIM) `len` bytes starting at `off` on a local block device.
 * Devices without discard support are treated as a no-op (§13.5, §18.2).
 */
int tess_bdev_discard(struct block_device *bdev, u64 off, u64 len)
{
	u64 nr;
	int err;

	if (!len || ((off | len) & (SECTOR_SIZE - 1)))
		return -EINVAL;
	nr = bdev_nr_bytes(bdev);
	if (off > nr || len > nr - off)
		return -EINVAL;
	if (!bdev_max_discard_sectors(bdev))
		return 0;
	err = blkdev_issue_discard(bdev, off >> SECTOR_SHIFT,
				   len >> SECTOR_SHIFT, GFP_NOIO);
	return err == -EOPNOTSUPP ? 0 : err;
}

static int nsd_discard(struct tess_sb *s, struct tess_member *m, u64 off,
		       u64 len)
{
	if (!tess_write_enter(s))
		return -EIO;
	while (len) {
		size_t n = min_t(u64, len, TESS_DISCARD_MAX);
		unsigned long until =
			jiffies + msecs_to_jiffies(TESS_MEMBER_RETRY_MS);
		int err;

		for (;;) {
			u64 expels = (u64)atomic64_read(&tm.expels);
			u64 unsure = 0;

			if (io_stopped(s, true)) {
				tess_write_exit(s);
				return -EIO;
			}
			if (member_state(s, m) != TESS_DISK_UP) {
				tess_write_exit(s);
				return 0;
			}
			err = tess_nsd_discard_once(m->server, m->nsd_id, off,
						    n, &unsure);
			if (unsure &&
			    nsd_settle_or_defer(s, m, unsure, expels)) {
				tess_write_exit(s);
				return err;
			}
			if (!nsd_transient(err) || time_after(jiffies, until) ||
			    member_state(s, m) != TESS_DISK_UP)
				break;
			msleep(100);
		}
		if (err) {
			tess_write_exit(s);
			return member_state(s, m) != TESS_DISK_UP ? 0 : err;
		}
		off += n;
		len -= n;
	}
	tess_write_exit(s);
	return 0;
}

/*
 * The local device of `m`, held (fput) for one I/O: a disk removed while
 * mounted is closed once nobody has it (tess_disks_close_removed). NULL: it is
 * closed. Not to be kept while waiting for a lease.
 */
static struct file *member_file(struct tess_member *m)
{
	return get_file_active(&m->bdev_file);
}

/*
 * Discard `len` bytes at `off` on disk `disk` (1-based) of mount `s` (§18.2).
 * Only `Up` opened members are discarded; down or removed disks are skipped.
 */
int tess_disk_discard(struct tess_sb *s, u32 disk, u64 off, u64 len)
{
	struct tess_disk *d;
	u32 i;
	int err = 0;

	if (!disk || disk > smp_load_acquire(&s->n_disks))
		return -EINVAL;
	d = &s->disks[disk - 1];
	for (i = 0; i < smp_load_acquire(&d->n); i++) {
		struct tess_member *m = &d->m[i];

		if (member_state(s, m) != TESS_DISK_UP ||
		    !READ_ONCE(m->opened))
			continue;
		if (READ_ONCE(m->bdev_file)) {
			for (;;) {
				if (io_stopped(s, true))
					return -EIO;
				if (tess_local_io_enter()) {
					struct file *f = member_file(m);

					err = 0;
					if (f) {
						err = tess_bdev_discard(
							file_bdev(f), off, len);
						fput(f);
					}
					tess_local_io_exit();
					break;
				}
				err = tess_lease_wait();
				if (err)
					return err;
			}
		} else {
			err = nsd_discard(s, m, off, len);
		}
		if (err)
			return err;
	}
	return 0;
}

void tess_report_failing(const u8 *nsd_id)
{
	unsigned long now = jiffies;
	int i, slot = -1;

	spin_lock(&tm.failing_lock);
	for (i = 0; i < TESS_FAILING_MAX; i++) {
		bool old = time_after(now, tm.failing_at[i] +
					   msecs_to_jiffies(TESS_FAILING_MS));

		if (!old && !memcmp(tm.failing[i], nsd_id, 16)) {
			slot = i;
			break;
		}
		if (slot < 0 && (old || !tm.failing_at[i]))
			slot = i;
	}
	if (slot >= 0) {
		memcpy(tm.failing[slot], nsd_id, 16);
		tm.failing_at[slot] = now ?: 1;
	}
	spin_unlock(&tm.failing_lock);
}

/*
 * One member's I/O. A device error (EIO, from the local device or the
 * NSD's server) reports the NSD failing: tesserad declares it down, its
 * copies are then skipped (§6.4, GPFS: a disk with I/O errors is stopped).
 */
static int member_rw_s(struct tess_sb *s, struct tess_member *m, u64 off,
		       void *buf, size_t len, bool write)
{
	int err;

	if (READ_ONCE(m->bdev_file)) {
		for (;;) {
			if (io_stopped(s, write))
				return -EIO;
			if (tess_local_io_enter()) {
				struct file *f = member_file(m);

				err = -ENODEV;	/* removed just now */
				if (f) {
					err = tess_bdev_rw(file_bdev(f), off,
							   buf, len, write);
					fput(f);
				}
				tess_local_io_exit();
				break;
			}
			err = tess_lease_wait();
			if (err)
				return err;
		}
	} else if (READ_ONCE(m->state0) == TESS_DISK_REMOVED) {
		return -ENODEV;
	} else {
		err = nsd_rw(s, m, off, buf, len, write);
	}
	if (err == -EIO && !io_stopped(s, write)) {
		pr_warn_ratelimited("tessera: NSD %16phN: I/O error, reporting it failing\n",
				    m->nsd_id);
		tess_report_failing(m->nsd_id);
	}
	return err;
}

static int member_rw(struct tess_member *m, u64 off, void *buf, size_t len,
		     bool write)
{
	return member_rw_s(NULL, m, off, buf, len, write);
}

static int open_member(struct tess_sb *s, struct tess_disk *d, u32 i,
		       char *path, bool reopen);

/* A member that is up or recovering but not opened yet (it was down at
 * mount time): open it now. */
static void reopen_member(struct tess_sb *s, struct tess_disk *d, u32 i)
{
	char *path;

	if (READ_ONCE(d->m[i].opened) ||
	    member_state(s, &d->m[i]) == TESS_DISK_REMOVED)
		return;
	path = kmalloc(PATH_MAX, GFP_NOIO);
	if (!path)
		return;
	mutex_lock(&s->open_lock);
	if (!d->m[i].opened &&
	    READ_ONCE(d->m[i].state0) != TESS_DISK_REMOVED &&
	    !open_member(s, d, i, path, true))
		pr_info("tessera: disk %u member %u is back\n", d->index, i);
	mutex_unlock(&s->open_lock);
	kfree(path);
}

/*
 * I/O on logical disk `disk` (§12). Reads go to the first up member,
 * then to the others on failure. A write must reach every member that is
 * not down: the copies stay identical, so any of them can be read. A
 * member that cannot take it (server unreachable, not opened) is retried
 * until it does or the cluster declares it down (its server failed, or
 * `tess nsd stop`); after TESS_MEMBER_RETRY_MS the write fails. A down
 * member is resynchronized before it is up again (§12.7). An I/O disk
 * number with a member selector (labels) addresses one member only.
 */
static int disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf,
		   size_t len, bool write, enum tess_wcls cls);
static int disk_write(struct tess_sb *s, struct tess_disk *d, u64 off,
		      void *buf, size_t len);

/* Counted I/O on a logical disk (§21.1); see disk_rw. A write is of
 * class `cls` (what flushes must cover it). */
int tess_disk_rw_cls(struct tess_sb *s, u32 disk, u64 off, void *buf,
		     size_t len, bool write, enum tess_wcls cls)
{
	u64 t0 = ktime_get_ns();
	int err = disk_rw(s, disk, off, buf, len, write, cls);

	atomic64_add(ktime_get_ns() - t0, &s->cnt.io_ns);
	if (err) {
		atomic64_inc(&s->cnt.io_errors);
	} else if (write) {
		atomic64_inc(&s->cnt.write_ops);
		atomic64_add(len, &s->cnt.write_bytes);
	} else {
		atomic64_inc(&s->cnt.read_ops);
		atomic64_add(len, &s->cnt.read_bytes);
	}
	return err;
}

int tess_disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf, size_t len,
		 bool write)
{
	return tess_disk_rw_cls(s, disk, off, buf, len, write, TESS_W_FILE);
}

static void disk_flush_work(struct work_struct *w)
{
	struct tess_disk *d = container_of(w, struct tess_disk, flush_work);

	/* A failure is left to the fsync or commit that needs the flush:
	 * `flushed` moves only when it succeeds. */
	tess_disk_flush(d->sb, d->index);
	clear_bit(0, &d->flushing);
}

static void disk_flush_init(struct tess_sb *s, struct tess_disk *d)
{
	d->sb = s;
	INIT_WORK(&d->flush_work, disk_flush_work);
	mutex_init(&d->flush_lock);
}

/* A write of `len` bytes completed on `d`: count it, and queue a
 * background flush every TESS_FLUSH_AHEAD bytes. */
static void disk_written(struct tess_disk *d, size_t len, enum tess_wcls cls)
{
	/* File data first: a flush that sees `written` counted sees it. */
	if (cls == TESS_W_UNWRITTEN) {
		atomic64_inc(&d->uwritten);
	} else {
		if (cls == TESS_W_FILE)
			atomic64_inc(&d->fwritten);
		atomic64_inc(&d->written);
	}
	if (atomic64_add_return(len, &d->ahead) >= TESS_FLUSH_AHEAD &&
	    !test_and_set_bit(0, &d->flushing)) {
		atomic64_set(&d->ahead, 0);
		queue_work(tm.copy_wq, &d->flush_work);
	}
}

static int disk_rw_run(struct tess_sb *s, u32 disk, u64 off, void *buf,
		       size_t len, bool write, enum tess_wcls cls)
{
	struct tess_disk *d;
	int sel, err, first_err = -EIO;
	u32 i, n;

	d = get_disk(s, tess_split_disk(disk, &sel));
	if (!d)
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	/* Expelled while it waited for a lease: the lease it got is the
	 * next incarnation's. */
	if (READ_ONCE(s->expelled))
		return -EIO;
	/* Copies are appended while mounted (tess_disks_members). */
	n = smp_load_acquire(&d->n);
	if (sel >= 0) {
		if (sel >= n)
			return -ENODEV;
		return member_rw(&d->m[sel], off, buf, len, write);
	}
	if (write) {
		err = disk_write(s, d, off, buf, len);
		if (!err)
			disk_written(d, len, cls);
		return err;
	}
	for (i = 0; i < n; i++) {
		struct tess_member *m = &d->m[i];

		if (member_state(s, m) != TESS_DISK_UP)
			continue;
		reopen_member(s, d, i);
		if (!READ_ONCE(m->opened))
			continue;
		err = member_rw_s(s, m, off, buf, len, false);
		if (!err)
			return 0;
		pr_warn_ratelimited("tessera: disk %u member %u: read at %llu failed: %d\n",
				    d->index, i, off, err);
		if (first_err == -EIO)
			first_err = err;
	}
	return first_err;
}

static int disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf,
		   size_t len, bool write, enum tess_wcls cls)
{
	int err;

	if (!write)
		return disk_rw_run(s, disk, off, buf, len, false, cls);
	if (!tess_write_enter(s))
		return -EIO;
	err = disk_rw_run(s, disk, off, buf, len, true, cls);
	tess_write_exit(s);
	return err;
}

/* A write to every member of `d` that is not down (see disk_rw). */
static int disk_write(struct tess_sb *s, struct tess_disk *d, u64 off,
		      void *buf, size_t len)
{
	unsigned long pending = 0;
	/* Wall time, as in nsd_rw: each try may wait for a call timeout. */
	unsigned long t0 = jiffies;
	u32 n = smp_load_acquire(&d->n);
	bool any = false, wrote = false, up = false;
	int err = 0;
	u32 i;

	for (i = 0; i < n; i++)
		pending |= BIT(i);
	for (;;) {
		for (i = 0; i < n; i++) {
			struct tess_member *m = &d->m[i];
			u32 st;

			if (!(pending & BIT(i)))
				continue;
			st = member_state(s, m);
			if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED) {
				pending &= ~BIT(i);
				continue;
			}
			up |= st == TESS_DISK_UP;
			reopen_member(s, d, i);
			if (!READ_ONCE(m->opened)) {
				err = -ENXIO;
				continue;
			}
			err = member_rw_s(s, m, off, buf, len,
					  true);
			if (!err) {
				pending &= ~BIT(i);
				wrote = true;
				if (st == TESS_DISK_UP)
					any = true;
				continue;
			}
			pr_warn_ratelimited("tessera: disk %u member %u: write at %llu failed: %d\n",
					    d->index, i, off, err);
		}
		/*
		 * Done once an up member has it; a disk with no member up but
		 * one recovering (block copies being repaired, §12.7) takes
		 * writes there.
		 */
		if (!pending)
			return any || (wrote && !up) ? 0 : -EIO;
		if (io_stopped(s, true))
			return -EIO;
		if (time_after(jiffies, t0 + msecs_to_jiffies(TESS_MEMBER_RETRY_MS))) {
			pr_err_ratelimited("tessera: disk %u: a copy did not take a write at %llu for %u ms (%d): failing it\n",
					   d->index, off, jiffies_to_msecs(jiffies - t0), err);
			return err ? err : -EIO;
		}
		msleep(100);
	}
}

/*
 * State of logical disk `disk` for block copies (§12): UP if a member
 * is up (read and written), RECOVERING if none is up but one is
 * recovering (written, not read: its copies are being repaired), DOWN
 * otherwise (its copies are left; repaired when it comes back).
 */
static u32 disk_state(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n, st, best = TESS_DISK_DOWN;

	if (!d)
		return TESS_DISK_DOWN;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++) {
		st = member_state(s, &d->m[i]);
		if (st == TESS_DISK_UP)
			return TESS_DISK_UP;
		if (st == TESS_DISK_RECOVERING)
			best = TESS_DISK_RECOVERING;
	}
	return best;
}

/*
 * Whether a peer is in a newer view than this node, whose disk states may
 * then be out of date. tm.seen_epoch is raised as a frame arrives, before
 * it is handled.
 */
static bool node_behind(void)
{
	u64 seen = (u64)atomic64_read(&tm.seen_epoch);
	struct tess_net_view *v;
	bool behind;

	rcu_read_lock();
	v = rcu_dereference(tm.view);
	behind = !v || v->epoch < seen;
	rcu_read_unlock();
	if (behind) {
		mutex_lock(&tm.lock);
		behind = tess_node_view_behind(tm.node) ||
			 tess_node_epoch(tm.node) < seen;
		mutex_unlock(&tm.lock);
	}
	/* The view before the disk states looked up after this. */
	smp_rmb();
	return behind;
}

/* disk_state for a write (§12.3): one that is down counts only if the
 * node is not behind, looked at before the state. */
static u32 copy_state(struct tess_sb *s, u32 disk, bool *behind)
{
	u32 st = disk_state(s, disk);

	*behind = false;
	if (likely(st != TESS_DISK_DOWN))
		return st;
	*behind = node_behind();
	return disk_state(s, disk);
}

/* Whether logical disk `disk` has a member on a device of this node. */
static bool disk_is_local(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n;

	if (!d)
		return false;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++)
		if (READ_ONCE(d->m[i].opened) && d->m[i].bdev_file &&
		    member_state(s, &d->m[i]) == TESS_DISK_UP)
			return true;
	return false;
}

/* Whether logical disk `disk` is local or hosted by an online member. */
static bool disk_server_online(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n;

	if (!d)
		return false;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++) {
		if (member_state(s, &d->m[i]) != TESS_DISK_UP)
			continue;
		if (d->m[i].bdev_file || tess_view_is_member(d->m[i].server))
			return true;
	}
	return false;
}

/*
 * Whether every copy of `l` is on a disk of this node that is up: its
 * writes go to local devices only, none through an NSD call (whose CRC
 * is taken before the bytes are copied into the frame: they must not
 * change in between, §11.4).
 */
bool tess_loc_local(struct tess_sb *s, const struct tess_loc *l)
{
	int i;

	for (i = 0; i < 3; i++) {
		u32 disk = i ? l->alt[i - 1].disk : l->disk;

		if (disk && !disk_is_local(s, disk))
			return false;
	}
	return l->disk != 0;
}

/* Report every member of logical disk `disk` failing (tesserad declares
 * the NSDs down where their data stays readable). */
static void report_disk_failing(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n;

	if (!d)
		return;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++)
		tess_report_failing(d->m[i].nsd_id);
}

/* How the copies a write to several copies misses are recorded (§12.4). */
struct copy_miss {
	/* The copy at `disk`/`off`; mount locked. NULL: not at all. */
	void (*record)(struct tess_sb *s, const struct copy_miss *m, u32 disk,
		       u64 off);
	u64 ino, logical;	/* file data: its first block */
	u64 len;
	const struct tess_commit *commit;	/* lists some itself */
	bool locked;	/* the caller holds the mount lock */
	bool rewrite;	/* one copy of a block that has others: may miss */
};

/* The write of one copy of a block: see copies_write. */
struct copy_write {
	struct work_struct work;
	struct tess_sb *s;
	const struct tess_copy *c;
	int i;
	int (*fn)(struct tess_sb *s, u32 disk, u64 off, void *arg);
	void *arg;
	/* Out: 0 done on an up disk, 1 done or missed on a disk not up,
	 * else the error of a disk that would not take it. */
	int res;
	bool missed;
	struct completion done;
};

/* Write a copy, or miss it if its disk is down. tess_copy_next decides, but
 * for the first try of a copy whose disk is not down. */
static void copy_write_one(struct copy_write *w)
{
	struct tess_sb *s = w->s;
	const struct tess_copy *c = w->c;
	struct tess_copy_tries t = {};
	bool tried = false, behind;
	int err = 0, last = -EIO;

	w->missed = false;
	for (;;) {
		u32 st = copy_state(s, c->disk, &behind);
		u32 step = TESS_COPY_WRITE, pause = 0;

		if (unlikely(tried || st == TESS_DISK_DOWN))
			step = tess_copy_next(&t, st, behind, err != 0,
					      io_stopped(s, true),
					      tess_now_ms(),
					      tess_tp.disk_retry_ms,
					      TESS_MEMBER_RETRY_MS, &pause);
		switch (step) {
		case TESS_COPY_WRITE:
			tried = true;
			err = w->fn(s, c->disk, c->off, w->arg);
			if (likely(!err)) {
				w->res = st == TESS_DISK_UP ? 0 : 1;
				return;
			}
			last = err;
			break;
		case TESS_COPY_PAUSE:
			msleep(pause);
			err = 0;
			break;
		case TESS_COPY_REPORT:
			pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) being repaired does not take a write: %d\n",
					    w->i, c->disk, c->off, last);
			report_disk_failing(s, c->disk);
			break;
		case TESS_COPY_MISSED:
			if (tried)
				pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) missed a write, its disk is down\n",
						    w->i, c->disk, c->off);
			w->res = 1;
			w->missed = true;
			return;
		default:
			w->res = last;
			return;
		}
	}
}

static void copy_write_fn(struct work_struct *work)
{
	struct copy_write *w = container_of(work, struct copy_write, work);

	copy_write_one(w);
	complete(&w->done);
}

/*
 * Take the mount lock to record misses (§12.4), the barrier held from then on
 * until it is let go. A commit's I/O holds the barrier all along: its revoke
 * waits for the commit.
 */
static noinline int miss_lock(struct tess_sb *s, const struct tess_commit *c)
{
	tess_lock(s);
	return c ? 0 : TESS_RUN(s, tess_fs_miss_begin(s->fs));
}

/*
 * The end of a write that missed the copies `missed` of `c`: they are
 * recorded, or those whose disk is not down any more returned, to be
 * written after all. In one step under the mount lock and the barrier: the
 * barrier's revoke of a repair commits the miss, or this node has heard of the
 * repair's view, and the disk is not down here. `*failed`: recorded anyway, the
 * write ends (`*err`: why, if it is known here only).
 */
static u32 copies_missed(struct tess_sb *s, const struct tess_copy *c,
			 u32 missed, bool *failed, int *err,
			 const struct copy_miss *m)
{
	bool record = false, behind;
	u32 back = 0;
	int i;

	/* What a commit lists itself is in its group, which that revoke waits
	 * for: nothing to record. */
	for (i = 0; i < 3; i++)
		if ((missed & BIT(i)) && m->record &&
		    !(m->commit && tess_commit_lists(m->commit, c[i].disk)))
			record = true;
	if (record && !m->locked) {
		int e = miss_lock(s, m->commit);

		if (e && !*failed) {
			*failed = true;
			*err = e;
		}
	}
	for (i = 0; i < 3 && !*failed; i++) {
		u32 st;

		if (!(missed & BIT(i)))
			continue;
		st = copy_state(s, c[i].disk, &behind);
		if (!tess_miss_stands(st, behind))
			back |= BIT(i);
	}
	for (i = 0; i < 3 && record && !back; i++)
		if ((missed & BIT(i)) &&
		    !(m->commit && tess_commit_lists(m->commit, c[i].disk)))
			m->record(s, m, c[i].disk, c[i].off);
	if (record && !m->locked)
		tess_unlock(s);
	return back;
}

/*
 * A write to every copy of a block (§12.3): `disk`/`off` and `alt`. `fn`
 * writes one copy, on a disk that is up or recovering (its other copies
 * being repaired); the write ends well once an up disk has it and every other
 * copy has it too or its disk is down now, the miss recorded (`m`).
 *
 * The copies are written at once: the first here, the others on tm.copy_wq
 * (one after the other, a write took the sum of its copies' latencies; with
 * two copies most of a small random write's time).
 *
 * The mount lock may be held (m->locked): neither the report of a failing
 * disk nor the view that has it down needs it, and a revoke waiting for it
 * tells its requester that it is busy (§9.3).
 */
static int copies_write(struct tess_sb *s, u32 disk, u64 off,
			const struct tess_copy *alt,
			int (*fn)(struct tess_sb *s, u32 disk, u64 off, void *arg),
			void *arg, const struct copy_miss *m)
{
	struct tess_copy c[1 + 2] = { { .disk = disk, .off = off } };
	bool alone = !alt || (!alt[0].disk && !alt[1].disk);
	struct copy_write w[3];
	int i, first = -1, err = -EIO;
	bool done = false, failed = false;
	u32 missed = 0, todo = 0;

	/* A block in one place: written there, or the write fails. */
	if (alone && !m->rewrite)
		return fn(s, disk, off, arg);
	if (!alone) {
		c[1] = alt[0];
		c[2] = alt[1];
	}
	for (i = 0; i < 3; i++) {
		w[i] = (struct copy_write){ .s = s, .c = &c[i], .i = i,
					    .fn = fn, .arg = arg };
		if (!c[i].disk)
			continue;
		todo |= BIT(i);
		if (first < 0) {
			first = i;
			continue;
		}
		init_completion(&w[i].done);
		INIT_WORK_ONSTACK(&w[i].work, copy_write_fn);
		queue_work(tm.copy_wq, &w[i].work);
	}
	if (first >= 0)
		copy_write_one(&w[first]);
	for (i = 0; i < 3; i++) {
		if (!(todo & BIT(i)) || i == first)
			continue;
		wait_for_completion(&w[i].done);
		destroy_work_on_stack(&w[i].work);
	}
	for (;;) {
		for (i = 0; i < 3; i++) {
			if (!(todo & BIT(i)))
				continue;
			if (w[i].missed)
				missed |= BIT(i);
			if (w[i].res == 0)
				done = true;
			else if (w[i].res < 0 && !failed) {
				failed = true;
				err = w[i].res;
			}
		}
		if (likely(!missed))
			break;
		todo = copies_missed(s, c, missed, &failed, &err, m);
		if (!todo)
			break;
		missed &= ~todo;
		for (i = 0; i < 3; i++)
			if (todo & BIT(i))
				copy_write_one(&w[i]);
	}
	if (failed)
		return err;
	return done || alone ? 0 : -EIO;
}

struct rw_arg {
	void *buf;
	size_t len;
	bool write;
	enum tess_wcls cls;	/* of a write; TESS_W_FILE (0) by default */
};

static int rw_one(struct tess_sb *s, u32 disk, u64 off, void *arg)
{
	struct rw_arg *a = arg;

	return tess_disk_rw_cls(s, disk, off, a->buf, a->len, a->write,
				a->cls);
}

/*
 * A read of a block (§12): from the first copy, `disk`/`off` or one of `alt`,
 * on a disk that is up and answers. Local copies first (unless
 * readReplicaPolicy is `first`), then remote copies on online members spread
 * by (ino, logical_block) hash (§12.5, C11), then any remaining up copy
 * (e.g., a single-copy-meta disk whose server is temporarily offline while a
 * replicated journal copy lives on a survivor, §8). `*bad` (if given) gets
 * bit i for each copy the read failed on: the caller has it marked stale or
 * rewritten (§12.7).
 */
static int copies_read_hint(struct tess_sb *s, u32 disk, u64 off,
			    const struct tess_copy *alt, struct rw_arg *a,
			    u32 *bad, u64 hint_ino, u64 hint_blk)
{
	struct tess_copy c[1 + 2] = { { .disk = disk, .off = off } };
	bool first = READ_ONCE(s->read_first);
	int i, err, pass, first_err = -EIO;

	if (bad)
		*bad = 0;
	if (!alt || (!alt[0].disk && !alt[1].disk))
		return rw_one(s, disk, off, a);
	c[1] = alt[0];
	c[2] = alt[1];
	for (pass = 0; pass < 3; pass++) {
		int cand[3], nc = 0, start = 0, k;

		for (i = 0; i < 3; i++) {
			bool local, online;
			int tier;

			if (!c[i].disk ||
			    disk_state(s, c[i].disk) != TESS_DISK_UP)
				continue;
			local = disk_is_local(s, c[i].disk);
			online = local || disk_server_online(s, c[i].disk);
			if (first)
				tier = online ? 0 : 2;
			else
				tier = local ? 0 : (online ? 1 : 2);
			if (tier == pass)
				cand[nc++] = i;
		}
		if (!first && pass == 1 && nc > 1)
			start = tess_read_replica_start(hint_ino, hint_blk,
							(u32)nc);
		for (k = 0; k < nc; k++) {
			i = cand[(start + k) % nc];
			err = rw_one(s, c[i].disk, c[i].off, a);
			if (!err)
				return 0;
			pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) unreadable: %d, trying another\n",
					    i, c[i].disk, c[i].off, err);
			if (bad && err == -EIO)
				*bad |= BIT(i);
			first_err = err;
		}
	}
	return first_err;
}

static int copies_read(struct tess_sb *s, u32 disk, u64 off,
		       const struct tess_copy *alt, struct rw_arg *a, u32 *bad)
{
	return copies_read_hint(s, disk, off, alt, a, bad, (u64)disk,
				off >> 16);
}

/* The copy `i` of `disk`/`off`/`alt` (0: the first). */
static void copy_at(u32 disk, u64 off, const struct tess_copy *alt, int i,
		    u32 *d, u64 *o)
{
	if (!i) {
		*d = disk;
		*o = off;
	} else {
		*d = alt[i - 1].disk;
		*o = alt[i - 1].off;
	}
}

/*
 * A metadata read found copies `bad` unreadable and read another: they
 * are rewritten with what it read (§12.7, GPFS: a bad replica is
 * rewritten from a good one). Under s->lock with the block's token held,
 * so no write to it can be in flight; a copy that fails again stays as it
 * is (its disk is reported failing).
 */
static void heal(struct tess_sb *s, const struct tess_io *io, void *buf,
		 u32 bad)
{
	int i;

	for (i = 0; i < 3; i++) {
		u32 d;
		u64 o;

		if (!(bad & BIT(i)))
			continue;
		copy_at(io->disk, io->off, io->alt, i, &d, &o);
		if (!tess_disk_rw(s, d, o, buf, io->len, true))
			pr_info("tessera: disk %u at %llu: unreadable metadata copy rewritten\n",
				d, o);
	}
}

/* copy_miss.record of metadata: the owners of what the write held are
 * listed. */
static void miss_meta(struct tess_sb *s, const struct copy_miss *m, u32 disk,
		      u64 off)
{
	tess_fs_missed_meta(s->fs, disk, off, m->len);
}

/* Of the zero or copy write tess_fs_pop_io gave last. */
static void miss_popped(struct tess_sb *s, const struct copy_miss *m, u32 disk,
			u64 off)
{
	tess_fs_missed_copy(s->fs, disk, off, m->len);
}

/* Of file data: the copies are stale from the next commit (§12.7). */
static void miss_data(struct tess_sb *s, const struct copy_miss *m, u32 disk,
		      u64 off)
{
	u64 bs = s->block_size, b, nb = max_t(u64, 1, m->len / bs);

	for (b = 0; b < nb; b++)
		tess_fs_missed_data(s->fs, m->ino, m->logical + b, disk,
				    off + b * bs);
}

/*
 * Debugging aid (module parameter trace_meta): every metadata block a
 * mount reads, writes home or replays is logged with its version
 * (§7.3) to the trace buffer, and a read of an older version than the
 * node saw before is logged as STALE to the kernel log.
 */
static bool trace_meta;
module_param(trace_meta, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(trace_meta, "trace metadata block versions (debugging)");

static void meta_trace(struct tess_sb *s)
{
	struct tess_meta_event ev[32];
	bool on = READ_ONCE(trace_meta);
	u32 n, i;

	if (on != s->meta_trace) {
		s->meta_trace = on;
		tess_fs_set_meta_trace(s->fs, on);
	}
	if (!on)
		return;
	while ((n = tess_fs_take_meta_events(s->fs, ev, ARRAY_SIZE(ev)))) {
		for (i = 0; i < n; i++) {
			const struct tess_meta_event *e = &ev[i];

			if (e->what == 3) {
				pr_warn("tessera: STALE read: type %u owner %llu logical %llu at %u/%llu version %llu, saw %llu\n",
					e->block_type, e->owner, e->logical,
					e->disk, e->off, e->base, e->lsn);
				/* Keep the history that led here. */
				if (tracing_is_on()) {
					tracing_off();
					pr_warn("tessera: trace buffer frozen at the first STALE read\n");
				}
			}
			trace_printk("tessera meta %u t%u o%llu l%llu %u/%llu %llu->%llu\n",
				     e->what, e->block_type, e->owner,
				     e->logical, e->disk, e->off, e->base,
				     e->lsn);
		}
	}
}

/*
 * Debugging aid (module parameter check_copies): after a metadata read,
 * read every other copy whose disk is up and log the ones that differ
 * (a copy that missed a write without being repaired).
 */
static bool check_copies;
module_param(check_copies, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(check_copies, "compare every copy of each metadata block read (debugging)");

static void compare_copies(struct tess_sb *s, const struct tess_io *io,
			   const void *buf)
{
	struct tess_copy c[3] = { { .disk = io->disk, .off = io->off },
				  io->alt[0], io->alt[1] };
	void *tmp;
	int i;

	if (!io->alt[0].disk && !io->alt[1].disk)
		return;
	tmp = tess_buf_alloc(io->len, GFP_NOIO);
	if (!tmp)
		return;
	for (i = 0; i < 3; i++) {
		size_t at, b, ndiff = 0, k;
		const u8 *x = buf, *y = tmp;

		if (!c[i].disk || disk_state(s, c[i].disk) != TESS_DISK_UP)
			continue;
		if (tess_disk_rw(s, c[i].disk, c[i].off, tmp, io->len, false))
			continue;
		if (!memcmp(tmp, buf, io->len))
			continue;
		for (at = 0; at < io->len && x[at] == y[at]; at++)
			;
		for (k = at; k < io->len; k++)
			ndiff += x[k] != y[k];
		/* The 64 KiB block holding it, header fields (§7.4). */
		b = at & ~(size_t)0xffff;
		/*
		 * Only directory blocks: a read merged with its neighbours
		 * (256 KiB) also covers blocks other nodes are writing under
		 * their tokens (allocation maps), which differ in passing.
		 */
		if (memcmp(x + b, "TEDR", 4))
			continue;
		pr_warn("tessera: CHECK unit %u/%llu len %llu read_first %d: copy %d (disk %u at %llu) differs at byte %zu, %zu bytes; block at %zu: magic %.4s owner %llu logical %llu / magic %.4s owner %llu logical %llu\n",
			io->disk, io->off, io->len, READ_ONCE(s->read_first), i,
			c[i].disk, c[i].off, at, ndiff, b, (const char *)x + b,
			*(const u64 *)(x + b + 16), *(const u64 *)(x + b + 32),
			(const char *)y + b, *(const u64 *)(y + b + 16),
			*(const u64 *)(y + b + 32));
	}
	tess_buf_free(tmp, io->len);
}

/*
 * Read or write file data at every copy of `l` (copies_read, copies_write):
 * one block, or a run of `len / block size` blocks that follow each other in
 * the file and on every copy's disk (writeback merges them into one I/O).
 * `commit`: metadata, a write of its group. A block with several copies
 * always has one or the other to record a miss with. Mount not locked.
 */
static int loc_rw(struct tess_sb *s, const struct tess_loc *l, void *buf,
		  size_t len, bool write, enum tess_wcls cls,
		  const struct tess_commit *commit)
{
	struct rw_arg a = { .buf = buf, .len = len, .write = write,
			    .cls = cls };
	struct copy_miss m = { .ino = l->ino, .logical = l->logical,
			       .len = len, .commit = commit };
	u32 bad = 0;
	int err, i;

	if (l->ino)
		m.record = miss_data;
	else if (commit)
		m.record = miss_meta;
	if (write)
		return copies_write(s, l->disk, l->off, l->alt, rw_one, &a, &m);
	err = copies_read_hint(s, l->disk, l->off, l->alt, &a, &bad,
			       l->ino ? l->ino : (u64)l->disk,
			       l->ino ? l->logical : (l->off >> 16));
	if (!bad || !l->ino || err)
		return err;
	/* A copy a read failed on is stale too: `tess fs restripe
	 * --replicate` rewrites it. */
	err = miss_lock(s, NULL);
	for (i = 0; i < 3 && !err; i++) {
		u32 d;
		u64 o;

		if (!(bad & BIT(i)))
			continue;
		copy_at(l->disk, l->off, l->alt, i, &d, &o);
		miss_data(s, &m, d, o);
	}
	tess_unlock(s);
	return 0;
}

int tess_loc_rw(struct tess_sb *s, const struct tess_loc *l, void *buf,
		size_t len, bool write)
{
	return loc_rw(s, l, buf, len, write, TESS_W_FILE, NULL);
}

int tess_loc_write_piece(struct tess_sb *s, const struct tess_loc *l,
			 void *buf, size_t len)
{
	return loc_rw(s, l, buf, len, true, TESS_W_PIECE, NULL);
}

int tess_loc_write_unwritten(struct tess_sb *s, const struct tess_loc *l,
			     void *buf, size_t len)
{
	return loc_rw(s, l, buf, len, true, TESS_W_UNWRITTEN, NULL);
}

/* ---- several data I/Os in flight (§11.4) -------------------------------- */

/*
 * One piece of a tess_rw_many / tess_rw_submit I/O on one member: a chain
 * of bios on a local device, or one NSD call (at most TESS_NSD_MAX) to its
 * server.
 */
struct tess_rwpiece {
	struct tess_rw_async *a;
	struct tess_rw *rw;
	struct tess_member *m;
	struct tess_disk *d;
	u64 off;
	u8 *p;
	size_t len;
	struct file *file;	/* local device, held; NULL: remote */
	bool remote;
	int err;
	struct tess_call call;
};

static void rw_piece_put(struct tess_rw_async *a)
{
	if (!atomic_dec_and_test(&a->pending))
		return;
	/* Its writes end in tess_rw_complete: some may need settling. */
	a->end(a);
}

static void rw_bio_end(struct bio *bio)
{
	struct tess_rwpiece *pc = bio->bi_private;
	struct tess_rw_async *a = pc->a;

	tess_local_io_exit();
	if (bio->bi_status)
		WRITE_ONCE(pc->err, blk_status_to_errno(bio->bi_status));
	bio_put(bio);
	rw_piece_put(a);
}

static void rw_call_end(struct tess_call *c)
{
	struct tess_rwpiece *pc = c->priv;

	if (c->status)
		WRITE_ONCE(pc->err, c->status);
	rw_piece_put(pc->a);
}

/* Submit the bios of local piece `pc`; they end in rw_bio_end. */
static void rw_submit_local(struct tess_rwpiece *pc)
{
	struct block_device *bdev = file_bdev(pc->file);
	u8 *p = pc->p;
	u64 off = pc->off;
	size_t len = pc->len;

	while (len) {
		struct bio *bio = bio_alloc(bdev, BIO_MAX_VECS,
					    pc->rw->write ?
						    REQ_OP_WRITE | REQ_SYNC | REQ_IDLE :
						    REQ_OP_READ,
					    GFP_NOIO);
		size_t done = 0;

		bio->bi_iter.bi_sector = off >> SECTOR_SHIFT;
		bio->bi_private = pc;
		bio->bi_end_io = rw_bio_end;
		while (done < len) {
			void *v = p + done;
			size_t n = min_t(size_t, len - done,
					 PAGE_SIZE - offset_in_page(v));
			struct page *pg = is_vmalloc_addr(v) ? vmalloc_to_page(v)
							     : virt_to_page(v);

			if (bio_add_page(bio, pg, n, offset_in_page(v)) != n)
				break;
			done += n;
		}
		if (!tess_local_io_enter()) {
			bio_put(bio);
			WRITE_ONCE(pc->err, -EAGAIN);
			break;
		}
		atomic_inc(&pc->a->pending);
		submit_bio(bio);
		p += done;
		off += done;
		len -= done;
	}
}

/*
 * The member of logical disk `disk` an I/O goes to without waiting: one
 * up and opened (TESS_MAX_MIRRORS is 1). NULL: the I/O takes the slow
 * path (tess_loc_rw), which waits, retries and fails over.
 */
static struct tess_member *rw_member(struct tess_sb *s, u32 disk,
				     struct tess_disk **dp)
{
	struct tess_disk *d = get_disk(s, disk);
	struct tess_member *m;

	if (!d || smp_load_acquire(&d->n) != 1)
		return NULL;
	m = &d->m[0];
	if (!READ_ONCE(m->opened) || member_state(s, m) != TESS_DISK_UP)
		return NULL;
	*dp = d;
	return m;
}

/*
 * The copies an I/O of `rw` goes to, as copies_read picks them: a read
 * one copy (on a disk of this node first, unless the file system reads
 * the first copy), a write every copy, all of them up: it then misses
 * none. Returns how many
 * (0: the slow path).
 */
static int rw_targets(struct tess_sb *s, const struct tess_rw *rw,
		      struct tess_member **m, struct tess_disk **d, u64 *off)
{
	struct tess_copy c[3] = { { .disk = rw->l.disk, .off = rw->l.off },
				  rw->l.alt[0], rw->l.alt[1] };
	int i, pass, n = 0;

	if (rw->write) {
		for (i = 0; i < 3; i++) {
			if (!c[i].disk)
				continue;
			m[n] = rw_member(s, c[i].disk, &d[n]);
			if (!m[n])
				return 0;
			off[n++] = c[i].off;
		}
		return n;
	}
	for (pass = READ_ONCE(s->read_first) ? 1 : 0; pass < 2; pass++) {
		for (i = 0; i < 3; i++) {
			if (!c[i].disk ||
			    (!pass && !disk_is_local(s, c[i].disk)))
				continue;
			m[0] = rw_member(s, c[i].disk, &d[0]);
			if (m[0]) {
				off[0] = c[i].off;
				return 1;
			}
		}
	}
	return 0;
}

void tess_rw_submit(struct tess_sb *s, struct tess_rw *v, int n,
		    struct tess_rw_async *a,
		    void (*end)(struct tess_rw_async *a))
{
	struct tess_rwpiece *pc;
	int i, j, k, np = 0, cap = 0;
	bool write = false;

	*a = (struct tess_rw_async){
		.s = s, .v = v, .n = n, .t0 = ktime_get_ns(), .end = end,
		.expels = (u64)atomic64_read(&tm.expels),
	};
	atomic_set(&a->pending, 1);
	if (n <= 0) {
		rw_piece_put(a);
		return;
	}
	for (i = 0; i < n; i++) {
		cap += 3 * DIV_ROUND_UP(v[i].len, TESS_NSD_MAX);
		write |= v[i].write;
	}
	pc = kvcalloc(cap, sizeof(*pc), GFP_NOIO);
	if (pc && write)
		a->writes = tess_write_enter(s);
	if (!pc || (write && !a->writes) || READ_ONCE(s->expelled) ||
	    tess_lease_wait() || READ_ONCE(s->expelled)) {
		/* tess_rw_complete runs the slow path one at a time. */
		kvfree(pc);
		rw_piece_put(a);
		return;
	}
	a->pc = pc;
	a->fast = true;
	/* Pieces: each copy an I/O goes to, NSD calls cut at TESS_NSD_MAX. */
	for (i = 0; i < n; i++) {
		struct tess_member *m[3];
		struct tess_disk *d[3];
		u64 off[3];
		int nt = rw_targets(s, &v[i], m, d, off);

		v[i].err = nt ? 0 : -EAGAIN;
		for (j = 0; j < nt; j++) {
			/* Held until tess_rw_complete: one piece has it. */
			struct file *f = member_file(m[j]);
			size_t at = 0;

			do {
				size_t len = v[i].len - at;

				if (!f)
					len = min_t(size_t, len, TESS_NSD_MAX);
				pc[np++] = (struct tess_rwpiece){
					.a = a, .rw = &v[i], .m = m[j],
					.d = d[j], .off = off[j] + at,
					.p = (u8 *)v[i].buf + at, .len = len,
					.file = f, .remote = !f };
				at += len;
			} while (at < v[i].len);
		}
	}
	a->np = np;
	/* Remote calls first (they wait on the network), then local bios. */
	for (k = 0; k < np; k++) {
		int err;

		if (!pc[k].remote)
			continue;
		atomic_inc(&a->pending);
		err = tess_nsd_call_async(&pc[k].call, pc[k].m->server,
					  pc[k].m->nsd_id,
					  pc[k].rw->write ? TESS_SERVE_WRITE :
							    TESS_SERVE_READ,
					  pc[k].off, pc[k].p, pc[k].len,
					  rw_call_end, &pc[k]);
		if (err) {
			WRITE_ONCE(pc[k].err, err);
			atomic_dec(&a->pending);
		}
	}
	for (k = 0; k < np; k++)
		if (!pc[k].remote)
			rw_submit_local(&pc[k]);
	rw_piece_put(a);
}

int tess_rw_complete(struct tess_rw_async *a)
{
	struct tess_sb *s = a->s;
	struct tess_rw *v = a->v;
	struct tess_rwpiece *pc = a->pc;
	int i, k, err = 0;

	if (a->n <= 0)
		return 0;
	if (a->fast) {
		for (k = 0; k < a->np; k++) {
			struct tess_rw *rw = pc[k].rw;

			if (pc[k].file)
				fput(pc[k].file);
			if (READ_ONCE(pc[k].err)) {
				if (rw->write && pc[k].remote &&
				    pc[k].call.unsure &&
				    nsd_settle_or_defer(s, pc[k].m,
							pc[k].call.xid,
							a->expels)) {
					rw->err = -EIO;
					continue;
				}
				if (!rw->err)
					rw->err = -EAGAIN;
				continue;
			}
			if (rw->write)
				disk_written(pc[k].d, pc[k].len, rw->cls);
			atomic64_inc(rw->write ? &s->cnt.write_ops :
						 &s->cnt.read_ops);
			atomic64_add(pc[k].len,
				     rw->write ? &s->cnt.write_bytes :
						 &s->cnt.read_bytes);
		}
		atomic64_add(ktime_get_ns() - a->t0, &s->cnt.io_ns);
		kvfree(pc);
		a->pc = NULL;
	}
	/*
	 * What could not go straight to an up copy, or failed there: the
	 * slow path, which waits for a server coming back, retries, reads
	 * another copy, reports a failing disk and the copies a write
	 * missed. Writes are whole: done again on every copy.
	 */
	for (i = 0; i < a->n; i++) {
		if (a->fast && v[i].err != -EAGAIN)
			goto next;
		v[i].err = loc_rw(s, &v[i].l, v[i].buf, v[i].len, v[i].write,
				  v[i].cls, v[i].commit);
next:
		if (v[i].err && !err)
			err = v[i].err;
	}
	if (a->writes)
		tess_write_exit(s);
	return err;
}

struct rw_sync {
	struct tess_rw_async a;
	struct completion done;
};

static void rw_sync_end(struct tess_rw_async *a)
{
	struct rw_sync *w = container_of(a, struct rw_sync, a);

	complete(&w->done);
}

int tess_rw_many(struct tess_sb *s, struct tess_rw *v, int n)
{
	struct rw_sync w;

	if (n <= 0)
		return 0;
	init_completion(&w.done);
	tess_rw_submit(s, v, n, &w.a, rw_sync_end);
	wait_for_completion(&w.done);
	return tess_rw_complete(&w.a);
}

static int disk_zero(struct tess_sb *s, u32 disk, u64 off, u64 len);

static int zero_one(struct tess_sb *s, u32 disk, u64 off, void *arg)
{
	return disk_zero(s, disk, off, *(u64 *)arg);
}

static int disk_zero(struct tess_sb *s, u32 disk, u64 off, u64 len)
{
	u64 start = round_down(off, SECTOR_SIZE);
	u64 end = round_up(off + len, SECTOR_SIZE);
	u8 *buf;
	int err = 0;

	if (!get_disk(s, disk))
		return -ENODEV;
	if (start == off && end == off + len) {
		/* Zeroes in bounded pieces. */
		u64 step = min_t(u64, len, TESS_NSD_MAX);

		buf = kvzalloc(step, GFP_NOIO);
		if (!buf)
			return -ENOMEM;
		for (; !err && start < end; start += step) {
			step = min_t(u64, step, end - start);
			err = tess_disk_rw(s, disk, start, buf, step, true);
		}
		kvfree(buf);
		return err;
	}
	/* Unaligned (truncation inside a block): read-modify-write. */
	buf = kvmalloc(end - start, GFP_NOIO);
	if (!buf)
		return -ENOMEM;
	err = tess_disk_rw(s, disk, start, buf, end - start, false);
	if (!err) {
		memset(buf + (off - start), 0, len);
		err = tess_disk_rw(s, disk, start, buf, end - start, true);
	}
	kvfree(buf);
	return err;
}

/*
 * Zero a range inside a block that is not sector aligned (the tail of a
 * block at a new EOF): read the sectors around it from any readable copy,
 * zero the range, write them to every copy. Each copy reading itself
 * failed on a copy being repaired (not readable) and declared its disk
 * down again (chaos: a truncate during a repair).
 */
static int zero_unaligned(struct tess_sb *s, const struct tess_io *io,
			  const struct copy_miss *m)
{
	u64 start = round_down(io->off, SECTOR_SIZE);
	u64 end = round_up(io->off + io->len, SECTOR_SIZE);
	u64 shift = io->off - start;
	struct tess_copy alt[2];
	struct rw_arg a = { .len = end - start };
	int i, e;

	a.buf = kvmalloc(end - start, GFP_NOIO);
	if (!a.buf)
		return -ENOMEM;
	for (i = 0; i < 2; i++) {
		alt[i] = io->alt[i];
		if (alt[i].disk)
			alt[i].off -= shift;
	}
	e = copies_read(s, io->disk, start, alt, &a, NULL);
	if (!e) {
		memset(a.buf + shift, 0, io->len);
		a.write = true;
		e = copies_write(s, io->disk, start, alt, rw_one, &a, m);
	}
	kvfree(a.buf);
	return e;
}

static int disk_flush(struct tess_sb *s, u32 disk);

/* Make the writes completed on `disk` durable (and count them flushed). */
static int tess_disk_flush_to(struct tess_sb *s, u32 disk, s64 tw, s64 tfw,
			      s64 tuw, bool force)
{
	struct tess_disk *d = get_disk(s, tess_split_disk(disk, &(int){ 0 }));
	s64 gen0, w, fw, uw, f;
	int err;

	if (!d)
		return -ENODEV;
	gen0 = atomic64_read(&d->flush_gen);
	mutex_lock(&d->flush_lock);
	/*
	 * Coalesce concurrent flushes (§8.2): if a flush that snapshotted
	 * at least `(tw, tfw, tuw)` already finished, our writes are durable;
	 * for an explicit `force` flush with unchanged counters, two full
	 * generations mean a flush started strictly after we entered.
	 */
	if (force ? atomic64_read(&d->flush_gen) >= gen0 + 2 :
		    (atomic64_read(&d->flushed) >= tw &&
		     atomic64_read(&d->fflushed) >= tfw &&
		     atomic64_read(&d->uflushed) >= tuw)) {
		mutex_unlock(&d->flush_lock);
		return 0;
	}
	/* What completed before the flush is issued is what it covers. */
	uw = atomic64_read(&d->uwritten);
	fw = atomic64_read(&d->fwritten);
	w = atomic64_read(&d->written);
	err = disk_flush(s, disk);
	if (!err) {
		f = atomic64_read(&d->flushed);
		while (f < w && !atomic64_try_cmpxchg(&d->flushed, &f, w))
			;
		f = atomic64_read(&d->fflushed);
		while (f < fw && !atomic64_try_cmpxchg(&d->fflushed, &f, fw))
			;
		f = atomic64_read(&d->uflushed);
		while (f < uw && !atomic64_try_cmpxchg(&d->uflushed, &f, uw))
			;
		atomic64_inc(&d->flush_gen);
	}
	mutex_unlock(&d->flush_lock);
	return err;
}

int tess_disk_flush(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, tess_split_disk(disk, &(int){ 0 }));

	if (!d)
		return -ENODEV;
	return tess_disk_flush_to(s, disk, atomic64_read(&d->written),
				  atomic64_read(&d->fwritten),
				  atomic64_read(&d->uwritten), true);
}

int tess_disks_flush(struct tess_sb *s)
{
	u32 i, n = smp_load_acquire(&s->n_disks);
	int err = 0;

	for (i = 1; !err && i <= n; i++) {
		struct tess_disk *d = get_disk(s, i);
		s64 w;

		if (!d)
			continue;
		w = atomic64_read(&d->written);
		if (w > atomic64_read(&d->flushed))
			err = tess_disk_flush_to(s, i, w, 0, 0, false);
	}
	return err;
}

int tess_disks_flush_files(struct tess_sb *s)
{
	u32 i, n = smp_load_acquire(&s->n_disks);
	int err = 0;

	for (i = 1; !err && i <= n; i++) {
		struct tess_disk *d = get_disk(s, i);
		s64 fw;

		if (!d)
			continue;
		fw = atomic64_read(&d->fwritten);
		if (fw > atomic64_read(&d->fflushed))
			err = tess_disk_flush_to(s, i, 0, fw, 0, false);
	}
	return err;
}

int tess_disks_flush_unwritten(struct tess_sb *s)
{
	u32 i, n = smp_load_acquire(&s->n_disks);
	int err = 0;

	for (i = 1; !err && i <= n; i++) {
		struct tess_disk *d = get_disk(s, i);
		s64 uw;

		if (!d)
			continue;
		uw = atomic64_read(&d->uwritten);
		if (uw > atomic64_read(&d->uflushed))
			err = tess_disk_flush_to(s, i, 0, 0, uw, false);
	}
	return err;
}

int tess_loc_flush_unwritten(struct tess_sb *s, const struct tess_loc *l)
{
	int i, err = 0;

	for (i = 0; !err && i < 3; i++) {
		u32 disk = i == 0 ? l->disk : l->alt[i - 1].disk;
		struct tess_disk *d;
		s64 uw;

		if (!disk)
			continue;
		d = get_disk(s, disk);
		if (!d)
			continue;
		uw = atomic64_read(&d->uwritten);
		if (uw > atomic64_read(&d->uflushed))
			err = tess_disk_flush_to(s, disk, 0, 0, uw, false);
	}
	return err;
}

/*
 * Flush every distinct disk referenced by `l[0..n]` once, snapshotting each
 * disk's `uwritten` counter before waiting on `flush_lock` so multi-block
 * unwritten DIOs coalesce onto one disk flush instead of re-reading a moving
 * `uwritten` counter per block (§11.6).
 */
int tess_locs_flush_unwritten(struct tess_sb *s, const struct tess_loc *l,
			      u32 n)
{
	struct {
		u32 disk;
		s64 uw;
	} seen[16];
	u32 n_seen = 0, i, j;
	int k, err = 0;

	for (i = 0; i < n; i++) {
		for (k = 0; k < 3; k++) {
			u32 disk = k == 0 ? l[i].disk : l[i].alt[k - 1].disk;
			struct tess_disk *d;
			bool dup = false;

			if (!disk)
				continue;
			for (j = 0; j < n_seen; j++) {
				if (seen[j].disk == disk) {
					dup = true;
					break;
				}
			}
			if (dup)
				continue;
			if (n_seen == ARRAY_SIZE(seen))
				return tess_disks_flush_unwritten(s);
			d = get_disk(s, disk);
			if (!d)
				continue;
			seen[n_seen].disk = disk;
			seen[n_seen].uw = atomic64_read(&d->uwritten);
			n_seen++;
		}
	}
	for (j = 0; !err && j < n_seen; j++) {
		struct tess_disk *d = get_disk(s, seen[j].disk);

		if (d && seen[j].uw > atomic64_read(&d->uflushed))
			err = tess_disk_flush_to(s, seen[j].disk, 0, 0,
						 seen[j].uw, false);
	}
	return err;
}

static int disk_flush(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, tess_split_disk(disk, &(int){ 0 }));
	bool done = false, up = false, rec = false, live = false;
	int err, first_err = -EIO;
	u32 i, nlive = 0, gone = 0;

	if (!d)
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	/* Expelled while it waited for a lease: the lease it got is the
	 * next incarnation's. */
	if (READ_ONCE(s->expelled))
		return -EIO;
	for (i = 0; i < smp_load_acquire(&d->n); i++) {
		struct tess_member *m = &d->m[i];
		u32 st = member_state(s, m);

		if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED)
			continue;
		live = true;
		nlive++;
		if (!READ_ONCE(m->opened))
			continue;
		up |= st == TESS_DISK_UP;
		if (READ_ONCE(m->bdev_file)) {
			for (;;) {
				if (READ_ONCE(s->expelled))
					return -EIO;
				if (tess_local_io_enter()) {
					struct file *f = member_file(m);

					err = -ENODEV;
					if (f) {
						err = blkdev_issue_flush(
							file_bdev(f));
						fput(f);
					}
					tess_local_io_exit();
					break;
				}
				err = tess_lease_wait();
				if (err)
					return err;
			}
		} else {
			unsigned int waited = 0;

			/* Like nsd_rw: a server that is restarting is waited
			 * for, one declared down meanwhile no longer. */
			for (;;) {
				if (READ_ONCE(s->expelled))
					return -EIO;
				err = tess_nsd_call_once(m->server, m->nsd_id,
							 TESS_SERVE_FLUSH, 0,
							 NULL, 0, NULL);
				if (!nsd_transient(err) ||
				    waited >= TESS_MEMBER_RETRY_MS)
					break;
				st = member_state(s, m);
				if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED)
					break;
				msleep(100);
				waited += 100;
			}
		}
		if (err && (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED ||
			    READ_ONCE(m->state0) == TESS_DISK_REMOVED)) {
			/* Down now: like one skipped above. */
			gone++;
			continue;
		}
		if (!err && st == TESS_DISK_UP)
			done = true;
		else if (!err)
			rec = true;
		else if (first_err == -EIO)
			first_err = err;
	}
	/*
	 * A disk being repaired (no member up, §12.7): its flush counts. A
	 * disk that is down took none of the writes (block copies skip it,
	 * the others failed): nothing to flush.
	 */
	if (!live || gone == nlive)
		return 0;
	return done || (!up && rec) ? 0 : first_err;
}

/*
 * An operation must wait for a commit (TESS_NEED_COMMIT): for the one
 * whose I/O runs, or, when none does, for one started here, its I/O
 * without the mount lock as well. The operations used to commit under
 * the lock then (the core's sync, drained by TESS_RUN): after a 10 GiB
 * write a commit's data flush took 15 s, and every stat, lookup and
 * readdir of the mount waited for the lock with it.
 */
int tess_commit_wait(struct tess_sb *s)
{
	struct task_struct *starter = READ_ONCE(s->commit_starter);
	u32 step = tess_room_step(READ_ONCE(s->committing), starter != NULL,
				  starter == current);

	if (step == TESS_ROOM_COMMIT) {
		/* Its I/O runs without the lock, which holds the caller's
		 * NOFS scope (tess_lock): a scope of its own. */
		unsigned int nofs = memalloc_nofs_save();
		int err;

		WRITE_ONCE(s->commit_starter, current);
		err = tess_commit_unlocked(s, false);
		WRITE_ONCE(s->commit_starter, NULL);
		wake_up_all(&s->commit_wq);
		memalloc_nofs_restore(nofs);
		return err < 0 ? err : 0;
	}
	tess_unlock(s);
	if (step == TESS_ROOM_WAIT)
		tess_wait_event(TESS_WORK_LOG, s->commit_wq,
				!READ_ONCE(s->committing));
	else
		tess_wait_event(starter ? TESS_WORK_COMMIT : TESS_WORK_LOG,
				s->commit_wq,
				!READ_ONCE(s->committing) &&
				!READ_ONCE(s->commit_starter));
	tess_lock(s);
	return 0;
}

int tess_data_drain(struct tess_sb *s)
{
	int seen = atomic_read(&s->data_retires);

	tess_unlock(s);
	/* The pieces are written home by workers that need nothing held
	 * here but the mount lock (tess_piece_home). */
	tess_waits(TESS_WORK_PIECE);
	wait_event_timeout(s->data_wq,
			   tess_drained(seen, atomic_read(&s->data_retires),
					atomic_read(&s->data_pending)), HZ);
	tess_goes(TESS_WORK_PIECE);
	tess_lock(s);
	return 0;
}

/*
 * A commit's I/O in order (journal pages, a flush, the units home, a
 * flush), without the mount lock. Consecutive writes before any flush
 * barrier are submitted in parallel via tess_rw_many (§8.1). After a
 * failure the rest is not run.
 */
#define TESS_COMMIT_BATCH 64

int tess_commit_run_flushed(struct tess_sb *s, struct tess_commit *c,
			    bool *flushed_files)
{
	struct tess_io *ios;
	struct tess_rw *rws;
	struct tess_io io;
	int e = 0;

	if (flushed_files)
		*flushed_files = false;
	ios = kmalloc_array(TESS_COMMIT_BATCH, sizeof(*ios), GFP_NOIO);
	rws = kmalloc_array(TESS_COMMIT_BATCH, sizeof(*rws), GFP_NOIO);
	while (!e) {
		if (ios && rws) {
			u32 n = tess_commit_pop_writes(c, ios,
						       TESS_COMMIT_BATCH);

			if (n > 0) {
				u32 i;

				for (i = 0; i < n; i++) {
					rws[i] = (struct tess_rw){
						.l = {
							.disk = ios[i].disk,
							.off = ios[i].off,
							.len = ios[i].len,
							.alt = {
								ios[i].alt[0],
								ios[i].alt[1],
							},
						},
						.buf = (void *)ios[i].data,
						.len = ios[i].len,
						.write = true,
						.cls = TESS_W_META,
						.commit = c,
					};
				}
				e = tess_rw_many(s, rws, (int)n);
				if (e)
					pr_err("tessera: commit write batch (%u) failed: %d\n",
					       n, e);
				continue;
			}
		}
		if (!tess_commit_pop_io(c, &io))
			break;
		switch (io.kind) {
		case TESS_IO_WRITE: {
			struct rw_arg a = { .buf = (void *)io.data, .len = io.len,
					    .write = true, .cls = TESS_W_META };
			struct copy_miss m = { .record = miss_meta,
					       .len = io.len, .commit = c };

			e = copies_write(s, io.disk, io.off, io.alt, rw_one,
					 &a, &m);
			break;
		}
		case TESS_IO_FLUSH:
			e = tess_disk_flush(s, io.disk);
			break;
		case TESS_IO_FLUSH_DATA:
			e = tess_disks_flush(s);
			if (!e && flushed_files)
				*flushed_files = true;
			break;
		case TESS_IO_FLUSH_FILES:
			e = tess_disks_flush_files(s);
			if (!e && flushed_files)
				*flushed_files = true;
			break;
		default:
			e = -EINVAL;
		}
		if (e)
			pr_err("tessera: commit I/O %u on disk %u at %llu failed: %d\n",
			       io.kind, io.disk, io.off, e);
	}
	kfree(rws);
	kfree(ios);
	return e ? -EIO : 0;
}

int tess_commit_run(struct tess_sb *s, struct tess_commit *c)
{
	return tess_commit_run_flushed(s, c, NULL);
}

/* Execute queued I/O in order. After a failure the rest is discarded. */
int tess_drain(struct tess_sb *s)
{
	struct tess_io io;
	int err = 0;

	lockdep_assert_held_write(&s->meta_rwsem);
	meta_trace(s);
	while (tess_fs_pop_io(s->fs, &io)) {
		struct copy_miss m = { .record = miss_popped, .len = io.len,
				       .locked = true };
		int e = 0;

		if (err)
			continue;
		switch (io.kind) {
		case TESS_IO_READ: {
			void *buf = tess_buf_alloc(io.len, GFP_NOIO);
			struct rw_arg a = { .len = io.len };

			if (!buf) {
				e = -ENOMEM;
				break;
			}
			u32 bad = 0;

			a.buf = buf;
			e = copies_read(s, io.disk, io.off, io.alt, &a, &bad);
			if (!e && bad)
				heal(s, &io, buf, bad);
			if (!e && READ_ONCE(check_copies))
				compare_copies(s, &io, buf);
			if (!e)
				tess_fs_fill(s->fs, io.disk, io.off, buf, io.len);
			/* A descriptor copy unreadable: missing, the quorum of
			 * the others decides (§7.2). */
			else if (e != -ENOMEM &&
				 tess_fs_read_failed(s->fs, io.disk, io.off, io.len))
				e = 0;
			tess_buf_free(buf, io.len);
			break;
		}
		case TESS_IO_WRITE: {
			struct rw_arg a = { .buf = (void *)io.data, .len = io.len,
					    .write = true, .cls = TESS_W_META };

			m.record = miss_meta;
			e = copies_write(s, io.disk, io.off, io.alt, rw_one,
					 &a, &m);
			break;
		}
		case TESS_IO_ZERO:
			if ((io.off | io.len) & (SECTOR_SIZE - 1))
				e = zero_unaligned(s, &io, &m);
			else
				e = copies_write(s, io.disk, io.off, io.alt,
						 zero_one, &io.len, &m);
			break;
		case TESS_IO_FLUSH:
			e = tess_disk_flush(s, io.disk);
			break;
		case TESS_IO_FLUSH_DATA:
			e = tess_disks_flush(s);
			break;
		case TESS_IO_FLUSH_FILES:
			e = tess_disks_flush_files(s);
			break;
		case TESS_IO_COPY: {
			/* Copy-on-write of a block shared with a snapshot. */
			void *buf = kvmalloc(io.len, GFP_NOIO);

			if (!buf) {
				e = -ENOMEM;
				break;
			}
			{
				struct rw_arg a = { .buf = buf, .len = io.len };

				e = copies_read(s, io.src_disk, io.src_off,
						io.src_alt, &a, NULL);
				a.write = true;
				/* One whose disk is down again (a repair's
				 * rewrite): missed, not a mount error. */
				m.rewrite = io.spare;
				if (!e)
					e = copies_write(s, io.disk, io.off,
							 io.alt, rw_one, &a, &m);
			}
			kvfree(buf);
			break;
		}
		default:
			e = -EINVAL;
		}
		if (e) {
			pr_err("tessera: I/O %u on disk %u at %llu failed: %d\n",
			       io.kind, io.disk, io.off, e);
			tess_fs_io_error(s->fs);
			tess_check_errors(s);
			err = -EIO;
		}
	}
	return err;
}

/* Reads taken off the queue at once by tess_drain_reads (at most 4 MiB:
 * a read merges units up to 256 KiB). */
#define TESS_RD_BATCH 16
#define TESS_RD_ROUNDS 64

struct tess_rd {
	struct tess_io io;
	u64 id;
	void *buf;
	int err;
	u32 bad;
};

/*
 * One batch of tess_drain_reads: up to TESS_RD_BATCH reads from the head
 * of the queue, read without the mount lock, ended under it. Returns how
 * many it took (0: the next I/O is not a read), *stale set if one was
 * dropped, or -EIO.
 */
static int drain_read_batch(struct tess_sb *s, struct tess_rd *r, int *stale)
{
	unsigned int nofs;
	int i, n = 0, err = 0;

	while (n < TESS_RD_BATCH &&
	       tess_fs_read_begin(s->fs, &r[n].io, &r[n].id))
		n++;
	if (!n)
		return 0;
	tess_unlock(s);
	/* Reclaim must not re-enter the file system here either: the caller
	 * may hold VFS locks a writeback of ours would wait for. */
	nofs = memalloc_nofs_save();
	for (i = 0; i < n; i++) {
		struct rw_arg a = { .len = r[i].io.len };

		r[i].bad = 0;
		r[i].buf = tess_buf_alloc(r[i].io.len, GFP_NOIO);
		if (!r[i].buf) {
			r[i].err = -ENOMEM;
			continue;
		}
		a.buf = r[i].buf;
		r[i].err = copies_read(s, r[i].io.disk, r[i].io.off,
				       r[i].io.alt, &a, &r[i].bad);
	}
	memalloc_nofs_restore(nofs);
	tess_lock(s);
	for (i = 0; i < n; i++) {
		struct tess_io *io = &r[i].io;
		int e = r[i].err;

		if (e == -ENOMEM) {
			tess_fs_read_drop(s->fs, r[i].id);
		} else {
			switch (tess_fs_read_end(s->fs, r[i].id,
						 e ? NULL : r[i].buf,
						 e ? 0 : io->len)) {
			case TESS_READ_STALE:
				*stale = 1;
				e = 0;
				break;
			case TESS_READ_INSTALLED:
				/* Read, or a descriptor copy missing (§7.2:
				 * the quorum of the others decides). */
				if (!e && r[i].bad)
					heal(s, io, r[i].buf, r[i].bad);
				if (!e && READ_ONCE(check_copies))
					compare_copies(s, io, r[i].buf);
				e = 0;
				break;
			}
		}
		if (r[i].buf)
			tess_buf_free(r[i].buf, io->len);
		if (e && !err) {
			pr_err("tessera: I/O %u on disk %u at %llu failed: %d\n",
			       io->kind, io->disk, io->off, e);
			tess_fs_io_error(s->fs);
			tess_check_errors(s);
			err = -EIO;
		}
	}
	/* A revoke may wait for these reads (revoke_wait_reads). */
	atomic_inc(&s->rd_gen);
	wake_up_all(&s->rd_wq);
	return err ? err : n;
}

/*
 * tess_drain for an operation that needs metadata read (TESS_RUN_RD,
 * §8.1): the reads at the head of the queue run without the mount lock.
 * A cold lookup, stat or create used to read its blocks one after the
 * other under the lock, and every other operation of the mount waited
 * for those reads. Back under the lock, each read is installed unless a
 * unit it read changed meanwhile (Fs::read_end: written here, dropped
 * with its token, freed or moved); the operation then reads it again.
 * Bad copies are rewritten (heal) only from a read that was installed:
 * nothing was written to the block since it was read. The rest of the
 * queue runs as tess_drain. Returns 1 when a read was stale, so the
 * caller's next round reads under the lock and always gets on.
 */
int tess_drain_reads(struct tess_sb *s)
{
	struct tess_rd *r;
	int b, k = 0, err, stale = 0;

	lockdep_assert_held_write(&s->meta_rwsem);
	if (!READ_ONCE(s->mounted))
		return tess_drain(s);
	r = kmalloc_array(TESS_RD_BATCH, sizeof(*r), GFP_NOIO | __GFP_NOWARN);
	if (!r)
		return tess_drain(s);
	meta_trace(s);
	/* Bounded: reads other operations left queued are taken too. */
	for (b = 0; b < TESS_RD_ROUNDS; b++) {
		k = drain_read_batch(s, r, &stale);
		if (k <= 0)
			break;
	}
	kfree(r);
	if (k < 0) {
		struct tess_io io;

		/* As tess_drain after a failure: the rest is discarded. */
		while (tess_fs_pop_io(s->fs, &io))
			;
		return k;
	}
	err = tess_drain(s);
	return err ? err : stale;
}

struct tess_op_rd {
	struct tess_io io;
	struct tess_op_read *rd;
	void *buf;
	int err;
	u32 bad;
};

static void op_report_io_error(struct tess_sb *s, unsigned int *nofsp)
{
	tess_rd_unlock(s, *nofsp);
	tess_lock(s);
	tess_fs_io_error(s->fs);
	tess_check_errors(s);
	tess_unlock(s);
	*nofsp = tess_rd_lock(s);
}

static int drain_op_read_batch(struct tess_sb *s, struct tess_op *op,
			       struct tess_op_rd *r, int cap,
			       unsigned int *nofsp)
{
	unsigned int io_nofs;
	int i, n = 0, err = 0;

	while (n < cap &&
	       tess_op_read_begin(s->fs, op, &r[n].io, &r[n].rd))
		n++;
	if (!n)
		return 0;
	tess_rd_unlock(s, *nofsp);
	io_nofs = memalloc_nofs_save();
	for (i = 0; i < n; i++) {
		struct rw_arg a = { .len = r[i].io.len };

		r[i].bad = 0;
		r[i].buf = tess_buf_alloc(r[i].io.len, GFP_NOIO);
		if (!r[i].buf) {
			r[i].err = -ENOMEM;
			continue;
		}
		a.buf = r[i].buf;
		r[i].err = copies_read(s, r[i].io.disk, r[i].io.off,
				       r[i].io.alt, &a, &r[i].bad);
	}
	memalloc_nofs_restore(io_nofs);
	*nofsp = tess_rd_lock(s);
	for (i = 0; i < n; i++) {
		struct tess_io *io = &r[i].io;
		int e = r[i].err;

		if (e == -ENOMEM) {
			tess_op_read_drop(s->fs, r[i].rd);
		} else {
			switch (tess_op_read_end(s->fs, r[i].rd,
						 e ? NULL : r[i].buf,
						 e ? 0 : io->len)) {
			case TESS_READ_STALE:
				e = 0;
				break;
			case TESS_READ_INSTALLED:
				if (!e && r[i].bad)
					heal(s, io, r[i].buf, r[i].bad);
				if (!e && READ_ONCE(check_copies))
					compare_copies(s, io, r[i].buf);
				e = 0;
				break;
			}
		}
		if (r[i].buf)
			tess_buf_free(r[i].buf, io->len);
		if (e && !err) {
			pr_err("tessera: I/O %u on disk %u at %llu failed: %d\n",
			       io->kind, io->disk, io->off, e);
			op_report_io_error(s, nofsp);
			err = -EIO;
		}
	}
	atomic_inc(&s->rd_gen);
	wake_up_all(&s->rd_wq);
	return err ? err : n;
}

/*
 * Drain I/O queued on caller-local `op` under shared `meta_rwsem` read lock
 * (§11.2): reads, zeros, COW copies, and data writes all run unlocked without
 * ever taking `meta_rwsem` for write.
 */
int tess_drain_op(struct tess_sb *s, struct tess_op *op, unsigned int *nofsp)
{
	struct tess_op_rd *r, one;
	struct tess_io io;
	int cap, k = 0, err = 0;

	lockdep_assert_held_read(&s->meta_rwsem);
	if (!tess_op_has_io(op))
		return 0;
	r = kmalloc_array(TESS_RD_BATCH, sizeof(*r), GFP_NOIO | __GFP_NOWARN);
	cap = r ? TESS_RD_BATCH : 1;
	for (;;) {
		while (!err) {
			k = drain_op_read_batch(s, op, r ? r : &one, cap,
						nofsp);
			if (k <= 0)
				break;
		}
		if (k < 0) {
			while (tess_op_pop_io(op, &io))
				;
			err = k;
			break;
		}
		if (!tess_op_pop_io(op, &io))
			break;
		{
			u64 owner_ino = 0, owner_logical = 0;
			bool has_owner = tess_op_io_owner(op, &owner_ino,
							  &owner_logical) != 0;
			unsigned int io_nofs;
			struct copy_miss m = {
				.record = has_owner ? miss_data : miss_meta,
				.ino = owner_ino, .logical = owner_logical,
				.len = io.len };
			int e = 0;

			if (err)
				continue;
			tess_rd_unlock(s, *nofsp);
			io_nofs = memalloc_nofs_save();
			switch (io.kind) {
			case TESS_IO_WRITE: {
				struct rw_arg a = { .buf = (void *)io.data,
						    .len = io.len,
						    .write = true,
						    .cls = TESS_W_META };

				e = copies_write(s, io.disk, io.off, io.alt,
						 rw_one, &a, &m);
				break;
			}
			case TESS_IO_ZERO:
				if ((io.off | io.len) & (SECTOR_SIZE - 1))
					e = zero_unaligned(s, &io, &m);
				else
					e = copies_write(s, io.disk, io.off,
							 io.alt, zero_one,
							 &io.len, &m);
				break;
			case TESS_IO_FLUSH:
				e = tess_disk_flush(s, io.disk);
				break;
			case TESS_IO_FLUSH_DATA:
				e = tess_disks_flush(s);
				break;
			case TESS_IO_FLUSH_FILES:
				e = tess_disks_flush_files(s);
				break;
			case TESS_IO_COPY: {
				void *buf = kvmalloc(io.len, GFP_NOIO);

				if (!buf) {
					e = -ENOMEM;
					break;
				}
				{
					struct rw_arg a = { .buf = buf,
							    .len = io.len };

					e = copies_read(s, io.src_disk,
							io.src_off, io.src_alt,
							&a, NULL);
					a.write = true;
					m.rewrite = io.spare;
					if (!e)
						e = copies_write(s, io.disk,
								 io.off, io.alt,
								 rw_one, &a, &m);
				}
				kvfree(buf);
				break;
			}
			default:
				e = -EINVAL;
			}
			memalloc_nofs_restore(io_nofs);
			*nofsp = tess_rd_lock(s);
			if (e) {
				pr_err("tessera: I/O %u on disk %u at %llu failed: %d\n",
				       io.kind, io.disk, io.off, e);
				op_report_io_error(s, nofsp);
				err = -EIO;
			}
		}
	}
	kfree(r);
	return err;
}

int tess_disks_grow_concurrent(struct tess_sb *s, unsigned int *nofsp)
{
	int err;

	tess_rd_unlock(s, *nofsp);
	tess_lock(s);
	err = tess_disks_grow(s);
	tess_unlock(s);
	*nofsp = tess_rd_lock(s);
	return err;
}

int tess_commit_wait_concurrent(struct tess_sb *s, unsigned int *nofsp)
{
	int err;

	tess_rd_unlock(s, *nofsp);
	tess_lock(s);
	err = tess_commit_wait(s);
	tess_unlock(s);
	*nofsp = tess_rd_lock(s);
	return err;
}

int tess_data_drain_concurrent(struct tess_sb *s, unsigned int *nofsp)
{
	int err;

	tess_rd_unlock(s, *nofsp);
	tess_lock(s);
	err = tess_data_drain(s);
	tess_unlock(s);
	*nofsp = tess_rd_lock(s);
	return err;
}

int tess_alloc_sync_concurrent(struct tess_sb *s, unsigned int *nofsp)
{
	tess_rd_unlock(s, *nofsp);
	if (!READ_ONCE(s->expelled))
		tess_alloc_sync_coalesced(s);
	*nofsp = tess_rd_lock(s);
	return READ_ONCE(s->expelled) ? -EIO : 0;
}

/* Read both label copies of member `i` of `d` and check them. */
static int member_check_label(struct tess_sb *s, struct tess_disk *d, u32 i,
			      u64 size, bool reopen)
{
	struct tess_member *m = &d->m[i];
	u64 offs[2], ds;
	u8 *lab;
	int err;

	err = tess_label_offsets(size, offs);
	if (err)
		return err;
	lab = kmalloc(2 * TESS_LABEL_SIZE, reopen ? GFP_NOIO : GFP_KERNEL);
	if (!lab)
		return -ENOMEM;
	err = member_rw(m, offs[0], lab, TESS_LABEL_SIZE, false);
	if (!err)
		err = member_rw(m, offs[1], lab + TESS_LABEL_SIZE,
				TESS_LABEL_SIZE, false);
	/*
	 * Reopening an existing member from an I/O path (`reopen`) may run
	 * with `s->meta_rwsem` already held (e.g. `tess_fill_super` ->
	 * `tess_drain` before `s->mounted_once` is set) and inside
	 * `s->open_lock`: always verify purely against `s->fs_id` without
	 * touching `s->meta_rwsem` or `s->fs`.
	 */
	if (!err && (reopen || (s->mounted_once &&
				!(s->adding && d->index == s->n_disks + 1)))) {
		err = tess_label_verify(lab, lab + TESS_LABEL_SIZE, m->nsd_id,
					s->fs_id, d->index, &ds);
		if (!err)
			d->data_start = ds;
	} else if (!err) {
		tess_lock(s);
		err = tess_fs_disk_label(s->fs, d->index, i, lab,
					 lab + TESS_LABEL_SIZE);
		tess_unlock(s);
	}
	kfree(lab);
	if (err)
		pr_err("tessera: label of disk %u member %u does not match: %d\n",
		       d->index, i, err);
	return err;
}

static int open_member(struct tess_sb *s, struct tess_disk *d, u32 i,
		       char *path, bool reopen)
{
	struct tess_member *m = &d->m[i];
	struct file *bf;
	u64 size;
	int n, err;

	n = tess_fs_disk_path(s->fs, d->index, i, path, PATH_MAX - 1);
	if (n < 0)
		return n;
	if (n == 0) {
		/*
		 * Remote: the NSD protocol to the disk's server (§13.5),
		 * transient errors retried as for I/O. A server serves a new
		 * NSD once its configuration names it: a disk another node
		 * just added was asked for a moment too early and its open
		 * failed (-EAGAIN), and with it the add-disk that opened it.
		 */
		unsigned long until = jiffies +
				      msecs_to_jiffies(TESS_MEMBER_RETRY_MS);

		for (;;) {
			err = tess_nsd_call_once(m->server, m->nsd_id,
						 TESS_SERVE_INFO, 0, NULL, 0,
						 &size);
			if (!err || !nsd_transient(err) ||
			    time_after(jiffies, until) ||
			    READ_ONCE(s->expelled) ||
			    member_state(s, m) == TESS_DISK_DOWN)
				break;
			msleep(100);
		}
		if (err) {
			pr_err("tessera: disk %u member %u: server %u: %d\n",
			       d->index, i, m->server, err);
			return err;
		}
		err = member_check_label(s, d, i, size, reopen);
	} else {
		path[n] = 0;
		/* One holder for every mount and recovery handle of this
		 * module. */
		bf = bdev_file_open_by_path(path,
					    BLK_OPEN_READ | BLK_OPEN_WRITE,
					    &tm, NULL);
		if (IS_ERR(bf) && PTR_ERR(bf) == -ENOENT) {
			dev_t dev = tess_served_dev(path);

			if (dev)
				bf = bdev_file_open_by_dev(dev,
					BLK_OPEN_READ | BLK_OPEN_WRITE,
					&tm, NULL);
		}
		if (IS_ERR(bf)) {
			pr_err("tessera: cannot open %s: %ld\n", path,
			       PTR_ERR(bf));
			return PTR_ERR(bf);
		}
		m->bdev_file = bf;
		err = member_check_label(s, d, i,
					 bdev_nr_bytes(file_bdev(bf)), reopen);
		if (err) {
			bdev_fput(bf);
			m->bdev_file = NULL;
		}
	}
	if (!err)
		WRITE_ONCE(m->opened, true);
	return err;
}

/*
 * Open every member of every disk. A member that is down, or cannot be
 * opened while another member of its disk is up and opened, is skipped:
 * the disk works on its other copies.
 */
/*
 * Disks the file system gained while mounted (§18.2, `tess fs add-disk`
 * on a node that mounts it): open the ones this mount does not have yet
 * and hand them to the core. Their members' labels are checked against
 * the file system. Mount lock held; it is dropped while the disks are
 * opened (a remote one is a round trip), and the array is swapped in
 * under it (I/O on the old one runs under the mount lock or holds a
 * reference: blocks never move between disks of the array).
 */
int tess_disks_grow(struct tess_sb *s)
{
	u32 n = tess_fs_n_disks(s->fs), old = s->n_disks, i, j;
	unsigned int waited = 0;
	char *path;
	int err = 0;

	/*
	 * The disk table has it but its mount request is still on the way
	 * (the adder updates the configuration after the disk is in):
	 * wait for it, the mount lock dropped.
	 */
	while (n <= old && !s->adding) {
		if (waited >= 60000 || READ_ONCE(s->expelled)) {
			pr_err("tessera: %16phN has a disk not in its configuration\n",
			       s->fs_id);
			return -EIO;
		}
		tess_unlock(s);
		msleep(100);
		waited += 100;
		tess_lock(s);
		n = tess_fs_n_disks(s->fs);
	}
	if (n <= old)
		return -EIO;
	/* In place: I/O workers read the array without the mount lock, so
	 * it never moves (it was allocated with room to grow). */
	if (n > s->disks_cap) {
		pr_err("tessera: %16phN: more than %u disks while mounted, remount\n",
		       s->fs_id, s->disks_cap);
		return -EIO;
	}
	path = kmalloc(PATH_MAX, GFP_NOFS);
	if (!path)
		return -ENOMEM;
	for (i = old; i < n; i++) {
		struct tess_disk *d = &s->disks[i];

		memset(d, 0, sizeof(*d));
		disk_flush_init(s, d);
		d->index = i + 1;
		d->n = min_t(u32, tess_fs_n_members(s->fs, d->index),
			     TESS_MAX_MIRRORS);
		for (j = 0; j < d->n; j++) {
			tess_fs_disk_nsd(s->fs, d->index, j, d->m[j].nsd_id);
			d->m[j].server = tess_fs_disk_server(s->fs, d->index, j);
			d->m[j].state0 = tess_fs_member_state(s->fs, d->index, j);
		}
	}
	tess_unlock(s);
	/*
	 * Slots `old..n` are not visible to I/O paths until `s->n_disks` is
	 * published below; open them outside `s->open_lock` so `open_member` ->
	 * `member_check_label` -> `tess_lock(s)` never inverts against
	 * `tess_drain` (`s->meta_rwsem` -> `s->open_lock`).
	 */
	for (i = old; i < n && !err; i++) {
		struct tess_disk *d = &s->disks[i];
		bool any = false;

		for (j = 0; j < d->n; j++)
			if (!open_member(s, d, j, path, false))
				any = true;
		if (!any) {
			pr_err("tessera: added disk %u: no copy can be opened\n",
			       d->index);
			err = -EIO;
		}
	}
	kfree(path);
	tess_lock(s);
	if (err) {
		for (i = old; i < n; i++)
			for (j = 0; j < s->disks[i].n; j++)
				if (s->disks[i].m[j].bdev_file) {
					bdev_fput(s->disks[i].m[j].bdev_file);
					s->disks[i].m[j].bdev_file = NULL;
				}
		return err;
	}
	/* The entries are complete before anyone may index them. */
	smp_store_release(&s->n_disks, n);
	/* The adder's core takes its new disk in tess_fs_add_disk. */
	for (i = old; i < n && !s->adding; i++) {
		err = tess_fs_disk_join(s->fs, i + 1, s->disks[i].data_start);
		if (err)
			break;
		pr_info("tessera: disk %u joined %16phN\n", i + 1, s->fs_id);
	}
	return err;
}

int tess_disks_open(struct tess_sb *s)
{
	char *path;
	u32 i, j;
	int err = 0;

	s->n_disks = tess_fs_n_disks(s->fs);
	/* Room for disks added while mounted (tess_disks_grow). */
	s->disks_cap = max_t(u32, s->n_disks, TESS_MAX_DISKS_MOUNTED);
	s->disks = kvcalloc(s->disks_cap, sizeof(*s->disks), GFP_KERNEL);
	path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!s->disks || !path) {
		kfree(path);
		return -ENOMEM;
	}
	if (!s->open_lock_init) {
		mutex_init(&s->open_lock);
		s->open_lock_init = true;
	}
	for (i = 0; i < s->disks_cap; i++)
		disk_flush_init(s, &s->disks[i]);
	for (i = 0; i < s->n_disks && !err; i++) {
		struct tess_disk *d = &s->disks[i];
		bool any = false, all_down = true;

		d->index = i + 1;
		d->n = min_t(u32, tess_fs_n_members(s->fs, d->index),
			     TESS_MAX_MIRRORS);
		for (j = 0; j < d->n; j++) {
			struct tess_member *m = &d->m[j];

			tess_fs_disk_nsd(s->fs, d->index, j, m->nsd_id);
			m->server = tess_fs_disk_server(s->fs, d->index, j);
			m->state0 = tess_fs_member_state(s->fs, d->index, j);
		}
		/* A removed disk holds nothing and is never opened. */
		if (d->n && member_state(s, &d->m[0]) == TESS_DISK_REMOVED)
			continue;
		for (j = 0; j < d->n; j++) {
			u32 st = member_state(s, &d->m[j]);

			if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED)
				continue;
			all_down = false;
			if (!open_member(s, d, j, path, false) &&
			    (st == TESS_DISK_UP || st == TESS_DISK_RECOVERING))
				any = true;
		}
		/*
		 * A disk declared down is skipped: its block copies are read
		 * from other disks (§12), and without copies its blocks fail
		 * when used. A disk that should work but cannot be opened is
		 * an error.
		 */
		if (!any && all_down && d->n) {
			pr_warn("tessera: disk %u is down, using the other copies\n",
				d->index);
		} else if (!any) {
			pr_err("tessera: disk %u has no usable copy\n",
			       d->index);
			err = -EIO;
		}
	}
	kfree(path);
	return err;
}

/*
 * Close the disks past the first `n`: an add that failed after opening
 * its disk (§18.3). The mount has the disks it had again, so the next
 * add, or the disk another node adds at that index, is the next one.
 * Mount lock held; only the add used the disk (its writes waited).
 */
void tess_disks_shrink(struct tess_sb *s, u32 n)
{
	u32 i, j, old = s->n_disks;

	if (n >= old)
		return;
	smp_store_release(&s->n_disks, n);
	for (i = n; i < old; i++) {
		struct tess_disk *d = &s->disks[i];

		cancel_work_sync(&d->flush_work);
		for (j = 0; j < d->n; j++) {
			if (d->m[j].bdev_file) {
				bdev_fput(d->m[j].bdev_file);
				d->m[j].bdev_file = NULL;
			}
			WRITE_ONCE(d->m[j].opened, false);
		}
	}
}

/*
 * Close local block device handles of disks that became TESS_DISK_REMOVED
 * while mounted (§6.1, §18.3) so the underlying device can be reclaimed or
 * destroyed online after `tess fs remove-disk` and `tess nsd delete`.
 */
void tess_disks_close_removed(struct tess_sb *s)
{
	u32 i, j, nd;

	if (!s->disks)
		return;
	nd = smp_load_acquire(&s->n_disks);
	for (i = 0; i < nd; i++) {
		struct tess_disk *d = &s->disks[i];
		u32 nm = smp_load_acquire(&d->n);

		for (j = 0; j < nm; j++) {
			struct tess_member *m = &d->m[j];
			struct file *bf = NULL;

			if (READ_ONCE(m->state0) != TESS_DISK_REMOVED)
				continue;
			mutex_lock(&s->open_lock);
			WRITE_ONCE(m->opened, false);
			bf = m->bdev_file;
			WRITE_ONCE(m->bdev_file, NULL);
			mutex_unlock(&s->open_lock);
			if (!bf)
				continue;
			/* Nobody takes it any more; wait for the I/O of those
			 * who did (member_file). Not for the writes of the
			 * mount: there may always be some on other disks. */
			synchronize_rcu();
			while (file_count(bf) > 1)
				msleep(20);
			bdev_fput(bf);
			pr_info("tessera: disk %u member %u removed, closed local device\n",
				d->index, j);
		}
	}
}

void tess_disks_close(struct tess_sb *s)
{
	u32 i, j;

	tess_writes_drain(s);
	for (i = 0; s->disks && i < s->n_disks; i++)
		cancel_work_sync(&s->disks[i].flush_work);
	for (i = 0; s->disks && i < s->n_disks; i++)
		for (j = 0; j < s->disks[i].n; j++)
			if (s->disks[i].m[j].bdev_file)
				bdev_fput(s->disks[i].m[j].bdev_file);
	kvfree(s->disks);
	s->disks = NULL;
}
