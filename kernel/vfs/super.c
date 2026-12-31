// SPDX-License-Identifier: GPL-2.0-only
/*
 * Super block (§11.2): `mount -t tessera <fsname> <dir>`. The file system
 * must have been prepared by tesserad (MOUNT_PREPARE); the mount opens its
 * disks, replays the journal if needed and reads the root directory.
 */
#include <linux/backing-dev.h>
#include <linux/delay.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/seq_file.h>
#include <linux/module.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/uaccess.h>

#include "../tessera.h"

/* Mount options. */
struct tess_fc {
	bool errors_shutdown;
};

/* Commit dirty metadata at least this often. */
#define TESS_SYNC_INTERVAL (5 * HZ)

static struct kmem_cache *tess_inode_cachep;

static struct inode *tess_alloc_inode(struct super_block *sb)
{
	struct tess_inode *ti = alloc_inode_sb(sb, tess_inode_cachep, GFP_NOFS);

	if (!ti)
		return NULL;
	ti->size_valid = false;
	ti->size_fresh = false;
	ti->freed = false;
	ti->dead = false;
	ti->tmpfile = false;
	ti->no_xattr = false;
	ti->xattr_unit = 0;
	ti->xattr_rec_base = 0;
	ti->fmeta = 0;
	spin_lock_init(&ti->open_lock);
	INIT_HLIST_NODE(&ti->open_node);
	ti->open_cached = false;
	ti->open_wanted = false;
	atomic_set(&ti->opens, 0);
	INIT_HLIST_NODE(&ti->range_ro_node);
	ti->range_ro_cached = false;
	ti->range_ro_draining = false;
	atomic_set(&ti->range_ro_refs, 0);
	atomic_set(&ti->unw_tail_busy, 0);
	ti->unw_tail_blk = U64_MAX;
	ti->iflags = 0;
	ti->rec_unit = 0;
	atomic_long_set(&ti->local_attr_gen, 0);
	ti->attr_gen = 0;
	ti->range_ok_gen = 0;
	atomic_long_set(&ti->dgen, 0);
	atomic64_set(&ti->unres_blocks, 0);
	ti->last_unres_blk = U64_MAX;
	RCU_INIT_POINTER(ti->dircache, NULL);
	atomic_long_set(&ti->dc_gen, 0);
	ti->dc_skip_gen = ULONG_MAX;
	atomic64_set(&ti->fdata_seq, 0);
	atomic64_set(&ti->fdata_flushed, 0);
	INIT_LIST_HEAD(&ti->uw_dios);
	atomic_set(&ti->uncached_read, 0);
	ti->heat_at = 0;
	ti->sf_prev_ino = 0;
	ti->sf_cursor = 0;
	ti->sf_batches = 0;
	init_rwsem(&ti->ext_rwsem);
	ti->exts = NULL;
	ti->n_exts = 0;
	ti->cap_exts = 0;
	ti->ext_gen = 0;
	atomic_long_set(&ti->local_ext_gen, 0);
	return &ti->vfs;
}

static void tess_free_inode(struct inode *inode)
{
	tess_dircache_drop(inode);
	tess_extcache_free(inode);
	kmem_cache_free(tess_inode_cachep, TESS_I(inode));
}

/*
 * An inode free by the inode map was allocated from a record that was not
 * a free one with an empty tail (§7.5): a record this node should not
 * have had, a copy of its unit older than the free or what the block held
 * before it was the inode file's. The allocation made it free; the log
 * says so. Mount locked.
 */
static void log_stale_recs(struct tess_sb *s)
{
	u64 ino;

	while ((ino = tess_fs_take_stale_rec(s->fs)))
		pr_err("tessera: inode %llu was allocated from a record that was not free (cleared)\n",
		       ino);
}

/*
 * Commit every dirty unit, its I/O run without the mount lock: writers,
 * writeback, lookups and the pieces' home writes go on meanwhile (the
 * core keeps the committed units cached and its freed blocks unused
 * until it ends, §9.5). Called with the mount lock held, returns with it
 * held (dropped meanwhile). `full`: the periodic commit's group, else an
 * fsync's, which may be lazy (§8.6).
 */
/*
 * Commit every dirty unit with GPFS-style Group Commit (§8.1, §9.5):
 * concurrent durability callers piggyback onto an in-flight or next leader
 * group so N parallel fsyncs coalesce into one journal commit group, while
 * commit I/O runs without s->meta_rwsem.
 */
static int commit_unlocked_flushed(struct tess_sb *s, bool full,
				   bool for_revoke, bool *flushed_files)
{
	struct tess_commit *c = NULL;
	s64 want = atomic64_inc_return(&s->jnl_seq);
	s64 batch;
	bool group_flushed = false;
	int err, ioerr;

	log_stale_recs(s);
	if (flushed_files)
		*flushed_files = false;
	while (tess_commit_waits(READ_ONCE(s->committing),
				 s->commit_starter == current)) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		tess_unlock(s);
		tess_wait_event(TESS_WORK_LOG, s->jnl_wq,
				!READ_ONCE(s->committing) ||
				READ_ONCE(s->expelled));
		tess_lock(s);
		if (READ_ONCE(s->expelled))
			return -EIO;
		if (tess_commit_covers(full, for_revoke,
				       tess_fs_has_missed(s->fs),
				       atomic64_read(&s->jnl_committed),
				       want)) {
			if (flushed_files)
				*flushed_files =
					atomic64_read(&s->jnl_flushed_seq) >=
					want;
			return 0;
		}
	}
	batch = atomic64_read(&s->jnl_seq);
	err = TESS_RUN(s, for_revoke ?
		       tess_fs_sync_begin_revoke(s->fs, &c) :
		       tess_fs_sync_begin(s->fs, full, &c));
	if (!c) {
		if (!err && atomic64_read(&s->jnl_committed) < batch) {
			atomic64_set(&s->jnl_committed, batch);
			wake_up_all(&s->jnl_wq);
		}
		return err;
	}
	WRITE_ONCE(s->committing, true);
	tess_unlock(s);
	ioerr = tess_commit_run_flushed(s, c, &group_flushed);
	tess_lock(s);
	tess_fs_sync_end(s->fs, c, !ioerr);
	if (ioerr) {
		tess_fs_io_error(s->fs);
		tess_check_errors(s);
		err = ioerr;
	} else {
		if (group_flushed &&
		    atomic64_read(&s->jnl_flushed_seq) < batch)
			atomic64_set(&s->jnl_flushed_seq, batch);
		if (atomic64_read(&s->jnl_committed) < batch)
			atomic64_set(&s->jnl_committed, batch);
		if (flushed_files)
			*flushed_files = group_flushed;
	}
	WRITE_ONCE(s->committing, false);
	wake_up_all(&s->commit_wq);
	wake_up_all(&s->jnl_wq);
	tess_data_committed(s);
	return err;
}

int tess_commit_unlocked_flushed(struct tess_sb *s, bool full,
				 bool *flushed_files)
{
	return commit_unlocked_flushed(s, full, false, flushed_files);
}

int tess_commit_unlocked(struct tess_sb *s, bool full)
{
	return commit_unlocked_flushed(s, full, false, NULL);
}

int tess_commit_revoke_unlocked(struct tess_sb *s)
{
	return commit_unlocked_flushed(s, false, true, NULL);
}

/*
 * Write a journal checkpoint whose disk writes and flushes run without
 * holding s->meta_rwsem (§9.5). Called with tess_lock(s) held, returns
 * with tess_lock(s) held.
 */
int tess_checkpoint_unlocked(struct tess_sb *s)
{
	struct tess_commit *c = NULL;
	int err, ioerr;

	while (tess_commit_waits(READ_ONCE(s->committing),
				 s->commit_starter == current)) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		tess_unlock(s);
		tess_wait_event(TESS_WORK_LOG, s->jnl_wq,
				!READ_ONCE(s->committing) ||
				READ_ONCE(s->expelled));
		tess_lock(s);
		if (READ_ONCE(s->expelled))
			return -EIO;
	}
	err = TESS_RUN(s, tess_fs_checkpoint_begin(s->fs, &c));
	if (!c)
		return err;
	WRITE_ONCE(s->committing, true);
	tess_unlock(s);
	ioerr = tess_commit_run(s, c);
	tess_lock(s);
	tess_fs_sync_end(s->fs, c, !ioerr);
	if (ioerr) {
		tess_fs_io_error(s->fs);
		tess_check_errors(s);
		err = ioerr;
	}
	WRITE_ONCE(s->committing, false);
	wake_up_all(&s->commit_wq);
	wake_up_all(&s->jnl_wq);
	return err;
}

void tess_commit_work(struct work_struct *w)
{
	struct tess_sb *s = container_of(w, struct tess_sb, commit_work);
	int err = 0;

	tess_lock(s);
	if (tess_mount_commit_now(tess_mount_state(s),
				  tess_fs_has_missed(s->fs),
				  READ_ONCE(s->committing),
				  tess_fs_commit_due(s->fs)))
		err = tess_commit_unlocked(s, false);
	tess_unlock(s);
	if (err && !READ_ONCE(s->expelled) && !tess_fs_failed(s->fs))
		pr_err_ratelimited("tessera: commit failed: %d\n", err);
}

TESS_WORKER(commit_worker, tess_commit_work, TESS_WORK_COMMIT)
TESS_WORKER(ioend_worker, tess_ioend_work, TESS_WORK_MARK)

static void tess_sync_work(struct work_struct *w)
{
	struct tess_sb *s = container_of(to_delayed_work(w), struct tess_sb,
					 sync_work);
	int err;

	tess_lock(s);
	/* The previous epoch's data writes are done: its write intents
	 * close (§12.4a) and leave with this sync's group. */
	if (!atomic_read(&s->wr_inflight[(s->wr_epoch - 1) & 1])) {
		u32 e = tess_fs_intent_rotate(s->fs);

		if (e)
			WRITE_ONCE(s->wr_epoch, e);
	}
	err = tess_commit_unlocked(s, true);
	tess_unlock(s);
	if (err && !READ_ONCE(s->expelled) && !tess_fs_failed(s->fs))
		pr_err_ratelimited("tessera: periodic sync failed: %d\n", err);
	if (READ_ONCE(s->mounted))
		queue_delayed_work(tm.io_wq, &s->sync_work, TESS_SYNC_INTERVAL);
}

/* Buffers of an allocation report and of the manager's summary. */
#define TESS_ALLOC_REP_MAX (256 << 10)
#define TESS_ALLOC_SUM_MAX (1 << 20)
/* Reports sent back to back at most (seed pages, a backlog). */
#define TESS_ALLOC_ROUNDS 16

/*
 * Report this node's allocation changes to the allocation manager (the
 * token server, §10.7) and take its cluster-wide counts: statfs, the
 * ENOSPC reserve and the regions worth reading come from them. Not under
 * the mount lock while the call waits. With `recount` false, never scans
 * maps from disk (for low-space TESS_NEED_ALLOC, syncfs, and region revokes).
 */
static void tess_alloc_sync_ext(struct tess_sb *s, bool recount, bool coalesce)
{
	unsigned int nofs;
	s64 seen;
	int i;

	if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
		return;
	seen = atomic64_read(&s->alloc_sync_gen);
	nofs = memalloc_nofs_save();
	mutex_lock(&s->alloc_lock);
	if (coalesce && !recount && atomic64_read(&s->alloc_sync_gen) != seen) {
		mutex_unlock(&s->alloc_lock);
		memalloc_nofs_restore(nofs);
		return;
	}
	WRITE_ONCE(s->alloc_running, true);
	if (!s->alloc_rep)
		s->alloc_rep = kvmalloc(TESS_ALLOC_REP_MAX, GFP_NOFS);
	if (!s->alloc_sum)
		s->alloc_sum = kvmalloc(TESS_ALLOC_SUM_MAX, GFP_NOFS);
	for (i = 0; s->alloc_rep && s->alloc_sum && i < TESS_ALLOC_ROUNDS; i++) {
		size_t len = 0;
		bool again, use_excl = false;
		u64 id = 0;
		int n, err;

		if (!READ_ONCE(s->mounted) || READ_ONCE(s->expelled) ||
		    READ_ONCE(s->withdrawn))
			break;
		if (recount) {
			unsigned int rd_nofs = tess_rd_lock(s);

			use_excl = tess_fs_alloc_needs_recount(s->fs) != 0;
			tess_rd_unlock(s, rd_nofs);
		}
		if (use_excl) {
			tess_lock(s);
			n = TESS_RUN(s, tess_fs_alloc_report(s->fs,
							     s->alloc_rep,
							     TESS_ALLOC_REP_MAX,
							     &id));
			tess_unlock(s);
		} else {
			unsigned int rd_nofs = tess_rd_lock(s);

			n = tess_fs_alloc_report_quick(s->fs, s->alloc_rep,
						       TESS_ALLOC_REP_MAX, &id);
			tess_rd_unlock(s, rd_nofs);
		}
		if (n <= 0)
			break;
		err = tess_alloc_report_call(s->fs_id, s->alloc_rep, n,
					     s->alloc_sum, TESS_ALLOC_SUM_MAX,
					     &len);
		if (use_excl) {
			tess_lock(s);
			tess_fs_alloc_summary(s->fs, id,
					      err ? NULL : s->alloc_sum, len);
			again = tess_fs_alloc_report_due(s->fs);
			tess_unlock(s);
		} else {
			unsigned int rd_nofs = tess_rd_lock(s);

			tess_fs_alloc_summary(s->fs, id,
					      err ? NULL : s->alloc_sum, len);
			again = recount && tess_fs_alloc_report_due(s->fs);
			tess_rd_unlock(s, rd_nofs);
		}
		if (!err)
			atomic64_inc(&s->alloc_sync_gen);
		if (err || !again)
			break;
	}
	WRITE_ONCE(s->alloc_running, false);
	mutex_unlock(&s->alloc_lock);
	memalloc_nofs_restore(nofs);
}

void tess_alloc_sync(struct tess_sb *s, bool recount)
{
	tess_alloc_sync_ext(s, recount, false);
}

void tess_alloc_sync_coalesced(struct tess_sb *s)
{
	tess_alloc_sync_ext(s, false, true);
}

/* TESS_NEED_ALLOC handler: mount locked on entry and exit. */
int tess_alloc_sync_locked(struct tess_sb *s)
{
	if (READ_ONCE(s->expelled))
		return -EIO;
	tess_unlock(s);
	tess_alloc_sync_coalesced(s);
	tess_lock(s);
	return READ_ONCE(s->expelled) ? -EIO : 0;
}

static void tess_alloc_work(struct work_struct *w)
{
	struct tess_sb *s = container_of(to_delayed_work(w), struct tess_sb,
					 alloc_work);

	tess_alloc_sync(s, true);
	if (READ_ONCE(s->mounted))
		mod_delayed_work(tm.io_wq, &s->alloc_work, TESS_SYNC_INTERVAL);
}

static int tess_sync_fs(struct super_block *sb, int wait)
{
	struct tess_sb *s = TESS_SB(sb);
	int err;

	if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
		return -EIO;
	/* Flush any coalesced UNWRITTEN completions before syncfs finishes. */
	tess_ioend_kick(s, true);
	if (wait)
		flush_delayed_work(&s->ioend_work);
	/* Data the VFS wrote back for syncfs is durable (§8.2). */
	err = tess_disks_flush_files(s);
	if (err)
		return err;
	/* And the operations shipped to metanodes (§9.8): first, so the
	 * record units of the inodes they unlinked for this node are back
	 * at the token server (tess_shed) when the reap below frees them. */
	err = tess_dir_commit(s);
	if (err)
		return err;
	/* Unlinked inodes queued so far are freed (their space is back),
	 * remote writer nodes commit their reaps (§10.4), and that is
	 * durable and reported to the allocation manager. */
	if (wait) {
		tess_reap_flush(s);
		err = tess_reap_commit(s);
		if (err)
			return err;
	}
	/* The commit's I/O without the mount lock: its data flush is as
	 * long as the data written since the last one (seconds after a
	 * large write to a slow disk), and lookups go on meanwhile. */
	tess_lock(s);
	err = tess_commit_unlocked(s, false);
	tess_unlock(s);
	if (!err && wait)
		tess_alloc_sync(s, false);
	return err;
}

static int tess_statfs(struct dentry *d, struct kstatfs *buf)
{
	struct tess_sb *s = TESS_SB(d->d_sb);
	struct tess_statfs st;
	int err;

	unsigned int nofs;

	/* Inodes unlinked so far count as free (tess_reap waits for a
	 * pause in the unlinks), as XFS's statfs flushes its inode GC,
	 * bounded so statfs/fstatfs never stalls behind a bulk rm -rf. */
	tess_reap_flush_statfs(s);
	nofs = tess_rd_lock(s);
	err = tess_fs_statfs(s->fs, &st);
	tess_rd_unlock(s, nofs);
	if (err)
		return err;
	buf->f_type = TESSERA_MAGIC;
	buf->f_bsize = st.block_size;
	buf->f_frsize = st.block_size;
	buf->f_blocks = st.blocks;
	buf->f_bfree = st.free_blocks;
	buf->f_bavail = st.avail_blocks;
	buf->f_files = st.files;
	buf->f_ffree = st.free_files;
	buf->f_namelen = 255;
	return 0;
}

static void tess_leave(struct tess_sb *s, bool unclean, bool locks);

static void tess_sb_free(struct tess_sb *s)
{
	if (!s)
		return;
	if (!list_empty(&s->list)) {
		/* None given back while a write it covers may still land. */
		tess_writes_drain(s);
		tess_mount_unregister(s);
		/* Withdrawn since the unmount looked: only from here on does
		 * nothing find the mount that could make it withdraw. */
		if (!s->left)
			tess_leave(s, false, false);
		tess_tok_attach_all(s);
		/* Give back every token (the TS forgets this node's holds);
		 * an expelled mount has none left. */
		tess_ctl_lock();
		tess_fs_tok_release_all(s->fs, tm.node);
		tess_run_actions();
		tess_ctl_unlock();
	} else {
		tess_tok_attach_all(s);
	}
	/* An unlock or a failure that saw the mount still up may have queued
	 * them. */
	cancel_work_sync(&s->commit_work);
	cancel_delayed_work_sync(&s->alloc_work);
	cancel_delayed_work_sync(&s->withdraw_work);
	cancel_delayed_work_sync(&s->plock_work);
	tess_disks_close(s);
	if (s->fs)
		tess_fs_set_lock_ctx(s->fs, NULL);
	tess_fs_free(s->fs);
	tess_bufs_free(s);
	kvfree(s->alloc_rep);
	kvfree(s->alloc_sum);
	/* No operation shipped here runs: each holds a mount reference. */
	tess_dirs_free(s);
	tess_reap_drop(s);
	xa_destroy(&s->open_wanted);
	tess_sb_destroy_locks(s);
	kfree(s->name);
	kfree(s);
}

/*
 * A bounce buffer of one file system block. Kept and reused: allocating
 * 64 KiB (16 zeroed pages) for every readahead and writeback batch was a
 * tenth of the CPU time of reads and writes.
 */
void *tess_buf_get(struct tess_sb *s)
{
	void *b = NULL;

	spin_lock(&s->bufs_lock);
	if (s->n_bufs)
		b = s->bufs[--s->n_bufs];
	spin_unlock(&s->bufs_lock);
	return b ? b : kvmalloc(s->block_size, GFP_NOFS);
}

void tess_buf_put(struct tess_sb *s, void *buf)
{
	if (!buf)
		return;
	spin_lock(&s->bufs_lock);
	if (s->n_bufs < TESS_BUF_POOL) {
		s->bufs[s->n_bufs++] = buf;
		buf = NULL;
	}
	spin_unlock(&s->bufs_lock);
	kvfree(buf);
}

void *tess_runbuf_get(struct tess_sb *s)
{
	void *b = NULL;

	spin_lock(&s->runbufs_lock);
	if (s->n_runbufs)
		b = s->runbufs[--s->n_runbufs];
	spin_unlock(&s->runbufs_lock);
	return b ? b : kvmalloc(TESS_WB_RUN * s->block_size, GFP_NOFS);
}

void tess_runbuf_put(struct tess_sb *s, void *buf)
{
	if (!buf)
		return;
	spin_lock(&s->runbufs_lock);
	if (s->n_runbufs < TESS_RUNBUF_POOL) {
		s->runbufs[s->n_runbufs++] = buf;
		buf = NULL;
	}
	spin_unlock(&s->runbufs_lock);
	kvfree(buf);
}

void tess_bufs_free(struct tess_sb *s)
{
	while (s->n_bufs)
		kvfree(s->bufs[--s->n_bufs]);
	while (s->n_runbufs)
		kvfree(s->runbufs[--s->n_runbufs]);
}

/*
 * The mount withdraws (§15.5): no write starts from here on, and revokes are
 * refused until the token server took it. With `expel` every operation
 * fails. The core learns it first: a revoke that finds no mount would be
 * answered "nothing held", the journal not replayed yet.
 */
static void tess_withdraw_mark(struct tess_sb *s, bool expel)
{
	tess_ctl_lock();
	if (!READ_ONCE(s->withdrawn)) {
		tess_node_withdraw_begin(tm.node, s->fs_id);
		WRITE_ONCE(s->withdrawn, true);
	}
	if (expel)
		WRITE_ONCE(s->expelled, true);
	tess_ctl_unlock();
}

/*
 * A mount goes away. If it withdrew, or its journal may name what is not home
 * (`unclean`), or a lock home may keep a lock for it (`locks`), another node
 * replays that, and this one goes on with the
 * withdraw.
 */
static void tess_leave(struct tess_sb *s, bool unclean, bool locks)
{
	if (!tess_mount_leaves_withdrawn(tess_mount_state(s), unclean,
					 locks))
		return;
	s->left = true;
	tess_withdraw_mark(s, false);
	if (tess_withdrawn_unacked(s)) {
		/* None is to be given back, the journal not replayed. */
		tess_lock(s);
		tess_tok_all_lock(s);
		tess_fs_withdraw(s->fs);
		tess_tok_all_unlock(s);
		tess_unlock(s);
	}
	tess_writes_drain(s);
	mutex_lock(&tm.lock);
	tess_node_withdraw_acked(tm.node, s->fs_id, true);
	mutex_unlock(&tm.lock);
}

/* How long the unmount of a withdrawn mount waits for its lock homes. */
#define PLOCK_WITHDRAWN_MS 5000

static void tess_put_super(struct super_block *sb)
{
	struct tess_sb *s = TESS_SB(sb);
	bool settled;
	int err;

	flush_workqueue(tm.wb_wq);
	tess_ioend_kick(s, true);
	flush_delayed_work(&s->ioend_work);
	WRITE_ONCE(s->mounted, false);
	cancel_delayed_work_sync(&s->sync_work);
	cancel_work_sync(&s->commit_work);
	cancel_delayed_work_sync(&s->ioend_work);
	cancel_delayed_work_sync(&s->alloc_work);
	cancel_delayed_work_sync(&s->withdraw_work);
	/* For good: a recovery that has the mount may still queue it. */
	disable_work_sync(&s->orphan_work);
	/* Prefetch reads hold folios of evicted inodes no longer, but may
	 * still be finishing. */
	flush_workqueue(tm.ra_wq);
	/* Operations shipped here (§9.8) started before `mounted` went
	 * false end before the last commit; later ones are refused. */
	flush_workqueue(tm.reap_wq);
	flush_workqueue(tm.dir_wq);
	/* Unlinked inodes the last evictions queued are freed now. */
	tess_reap_flush(s);
	cancel_delayed_work_sync(&s->reap_work);
	/* The tokens go back with the rest (tess_sb_free). */
	cancel_delayed_work_sync(&s->shed_work);
	cancel_work_sync(&s->reclaim_work);
	cancel_delayed_work_sync(&s->plock_work);
	if (READ_ONCE(s->withdrawn)) {
		/* What the home keeps goes with the recovery, but for a request
		 * that came late: not worth a long wait. */
		tess_plock_settle_all(s, PLOCK_WITHDRAWN_MS);
		/* Another node replays (or replayed) its journal. */
		if (!READ_ONCE(s->retired))
			tess_leave(s, false, false);
		pr_info("tessera: withdrawn file system %16phN unmounted\n",
			s->fs_id);
		tess_sb_free(s);
		sb->s_fs_info = NULL;
		return;
	}
	/* Marking the log slot clean changes the journal table. Not while the
	 * home may keep a lock for this mount: recovery drops those. */
	settled = tess_plock_settle_all(s, tess_tp.plock_retry_ms);
	err = settled ? tess_meta_begin(s, TESS_MODE_XW) : -ETIMEDOUT;
	if (!err) {
		err = TESS_RUN(s, tess_fs_unmount(s->fs, tess_now()));
		tess_meta_end(s);
	}
	if (err) {
		pr_err("tessera: unmount failed, its journal has to be replayed: %d\n",
		       err);
		/* A shutdown leaves the locks too, and has no other
		 * recovery. */
		tess_leave(s, true, !settled);
	} else {
		pr_info("tessera: unmounted cleanly\n");
	}
	tess_sb_free(s);
	sb->s_fs_info = NULL;
}

/*
 * FS_IOC_SHUTDOWN (§15.7): stop the file system as if the node crashed.
 * DEFAULT writes back data and commits metadata first, LOGFLUSH commits
 * metadata only, NOLOGFLUSH drops what is not committed. Afterwards every
 * operation fails with -EIO (the mount behaves as an expelled one) until
 * it is unmounted; the next mount sees the last commit.
 */
int tess_shutdown(struct super_block *sb, u32 flags)
{
	struct tess_sb *s = TESS_SB(sb);
	int err;

	if (flags > FS_SHUTDOWN_FLAGS_NOLOGFLUSH)
		return -EINVAL;
	if (READ_ONCE(s->expelled))
		return 0;
	if (flags == FS_SHUTDOWN_FLAGS_DEFAULT) {
		down_read(&sb->s_umount);
		sync_filesystem(sb);
		up_read(&sb->s_umount);
	}
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_shutdown(s->fs,
					   flags != FS_SHUTDOWN_FLAGS_NOLOGFLUSH));
	if (err) {
		/* The journal may name what is not written home: another
		 * node has to replay it before the tokens go. */
		tess_withdraw_mark(s, true);
		tess_tok_all_lock(s);
		tess_fs_withdraw(s->fs);
		tess_tok_all_unlock(s);
		queue_delayed_work(tm.wq, &s->withdraw_work, 0);
	}
	/* Under the lock: nobody takes the failed file system for an I/O
	 * error (tess_check_errors). */
	WRITE_ONCE(s->stopping, true);
	tess_unlock(s);
	/* An expelled mount answers revokes with "nothing held": not while a
	 * write that a token covers may still land. */
	tess_writes_drain(s);
	WRITE_ONCE(s->expelled, true);
	wake_up_all(&s->jnl_wq);
	wake_up_all(&s->reap_wq);
	/* No recovery follows that would drop the locks. */
	if (READ_ONCE(s->mounted))
		queue_delayed_work(tm.io_wq, &s->plock_work, 0);
	pr_warn("tessera: file system %16phN shut down (flags %u): %d\n",
		s->fs_id, flags, err);
	return 0;
}

long tess_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct super_block *sb = file_inode(file)->i_sb;
	u32 flags;

	switch (cmd) {
	case TESS_IOC_PREFETCH:
		return tess_prefetch_ioctl(file, (void __user *)arg);
	case TESS_IOC_DONATE_BLOCKS:
		return tess_donate_ioctl(file, (void __user *)arg);
	case FS_IOC_SHUTDOWN:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (get_user(flags, (u32 __user *)arg))
			return -EFAULT;
		return tess_shutdown(sb, flags);
	default:
		return -ENOTTY;
	}
}

static void tess_sops_shutdown(struct super_block *sb)
{
	tess_shutdown(sb, FS_SHUTDOWN_FLAGS_NOLOGFLUSH);
}

/*
 * Drop the clean page cache of every file: once this node's journal is
 * recovered, others change any file without revoking from this node.
 */
static void tess_drop_pages(struct super_block *sb)
{
	struct inode *inode, *toput = NULL;

	spin_lock(&sb->s_inode_list_lock);
	list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
		spin_lock(&inode->i_lock);
		if ((inode_state_read(inode) & (I_FREEING | I_WILL_FREE | I_NEW)) ||
		    !inode->i_mapping->nrpages) {
			spin_unlock(&inode->i_lock);
			continue;
		}
		__iget(inode);
		spin_unlock(&inode->i_lock);
		spin_unlock(&sb->s_inode_list_lock);
		invalidate_mapping_pages(inode->i_mapping, 0, -1);
		iput(toput);
		toput = inode;
		cond_resched();
		spin_lock(&sb->s_inode_list_lock);
	}
	spin_unlock(&sb->s_inode_list_lock);
	iput(toput);
}

/*
 * Tell the token server this mount withdrew (§15.5): it has another
 * node replay this node's journal and then frees its tokens. Repeated
 * every second until acknowledged.
 */
static void tess_withdraw_work(struct work_struct *w)
{
	struct tess_sb *s = container_of(to_delayed_work(w), struct tess_sb,
					 withdraw_work);
	bool acked;

	/* Not before the last write ended: `withdrawn` lets none start. */
	if (atomic_read(&s->writes)) {
		if (READ_ONCE(s->mounted))
			queue_delayed_work(tm.wq, &s->withdraw_work, HZ / 20);
		return;
	}
	smp_mb();
	tess_ctl_lock();
	/* Under the lock: the new mount's journal must not be replayed. */
	if (READ_ONCE(s->retired)) {
		tess_ctl_unlock();
		return;
	}
	acked = tess_node_withdraw_acked(tm.node, s->fs_id, false);
	if (!acked) {
		tess_node_tok_withdraw(tm.node, s->fs_id);
		tess_run_actions();
	}
	tess_ctl_unlock();
	if (acked) {
		pr_warn("tessera: file system %16phN withdrawn: another node recovers its journal\n",
			s->fs_id);
		tess_meta_gen_bump(s);
		tess_drop_pages(s->sb);
		if (READ_ONCE(s->mounted))
			queue_delayed_work(tm.io_wq, &s->plock_work, 0);
		return;
	}
	if (READ_ONCE(s->mounted))
		queue_delayed_work(tm.wq, &s->withdraw_work, HZ);
}

/* Whether this mount withdrew and its token server has not taken it yet:
 * revokes are refused meanwhile (it must not say it holds nothing). */
bool tess_withdrawn_unacked(struct tess_sb *s)
{
	bool acked;

	if (!READ_ONCE(s->withdrawn))
		return false;
	mutex_lock(&tm.lock);
	acked = tess_node_withdraw_acked(tm.node, s->fs_id, false);
	mutex_unlock(&tm.lock);
	return !acked;
}

/*
 * After an I/O error the core refuses changes. With errors=remount-ro
 * (the default) the mount goes read-only and keeps serving reads; with
 * errors=shutdown every operation fails. Either way the mount withdraws
 * from the cluster (GPFS: a file system panic on the node): its tokens are
 * forgotten and another node replays its journal, so the other nodes go
 * on. Caller holds the mount lock.
 */
void tess_check_errors(struct tess_sb *s)
{
	struct super_block *sb = s->sb;
	int failed = tess_fs_failed(s->fs);
	u32 todo;

	if (!sb || !failed)
		return;
	todo = tess_mount_failure(tess_mount_state(s), failed == 1);
	if ((todo & TESS_FAIL_READ_ONLY) && !sb_rdonly(sb)) {
		sb->s_flags |= SB_RDONLY;
		pr_crit("tessera: I/O error, file system %16phN is read-only now (errors=remount-ro)\n",
			s->fs_id);
	}
	if (!(todo & TESS_FAIL_WITHDRAW))
		return;
	tess_withdraw_mark(s, false);
	wake_up_all(&s->reap_wq);
	tess_meta_gen_bump(s);
	tess_tok_all_lock(s);
	tess_fs_withdraw(s->fs);
	tess_tok_all_unlock(s);
	pr_crit("tessera: file system %16phN withdraws after an I/O error\n",
		s->fs_id);
	if (todo & TESS_FAIL_TELL)
		queue_delayed_work(tm.wq, &s->withdraw_work, 0);
}

/*
 * Withdraw a single mounted file system (`WITHDRAW_FS`, §15.5) without
 * expelling the node or stopping its other mounts or NSD servers.
 * Marks the mount withdrawn+expelled immediately so in-flight I/O stops and
 * queues `TokWithdraw` to the FSM; if the mount lock is free, drops local
 * tokens synchronously without blocking on a stuck holder.
 */
int tess_withdraw_fs(const u8 fs_id[16])
{
	struct tess_sb *s = tess_mount_get(fs_id);

	if (!s)
		return -ENOENT;
	tess_withdraw_mark(s, true);
	wake_up_all(&s->jnl_wq);
	wake_up_all(&s->reap_wq);
	tess_meta_gen_bump(s);
	if (down_write_trylock(&s->meta_rwsem)) {
		tess_tok_all_lock(s);
		tess_fs_withdraw(s->fs);
		tess_tok_all_unlock(s);
		up_write(&s->meta_rwsem);
	}
	pr_warn("tessera: file system %16phN withdrawn on cluster request (node stays up)\n",
		s->fs_id);
	queue_delayed_work(tm.wq, &s->withdraw_work, 0);
	tess_mount_put(s);
	return 0;
}

static int tess_show_options(struct seq_file *m, struct dentry *root)
{
	struct tess_sb *s = TESS_SB(root->d_sb);

	if (s->errors_shutdown)
		seq_puts(m, ",errors=shutdown");
	return 0;
}

static const struct super_operations tess_sops = {
	.alloc_inode = tess_alloc_inode,
	.free_inode = tess_free_inode,
	.write_inode = tess_write_inode,
	.evict_inode = tess_evict_inode,
	.put_super = tess_put_super,
	.sync_fs = tess_sync_fs,
	.statfs = tess_statfs,
	.shutdown = tess_sops_shutdown,
	.show_options = tess_show_options,
};

/*
 * Wait for the token server to take a withdraw of `fs_id`, its mount gone or
 * not, before a fresh mount registers (§15.5), then detach the withdrawn
 * mount a lazy unmount left behind while files stay open. That one reports
 * its withdraw until then.
 */
static int tess_retire_withdrawn(const u8 fs_id[16])
{
	struct tess_sb *old;
	bool pending;

	for (;;) {
		mutex_lock(&tm.mounts_lock);
		tess_ctl_lock();
		pending = tess_node_withdraw_pending(tm.node, fs_id);
		if (!pending) {
			list_for_each_entry(old, &tm.mounts, list) {
				if (memcmp(old->fs_id, fs_id, 16) ||
				    !READ_ONCE(old->withdrawn))
					continue;
				WRITE_ONCE(old->retired, true);
				list_del_init(&old->list);
				break;
			}
			tess_node_withdraw_acked(tm.node, fs_id, true);
		}
		tess_ctl_unlock();
		mutex_unlock(&tm.mounts_lock);
		if (!pending)
			return 0;
		if (msleep_interruptible(200))
			return -ERESTARTSYS;
	}
}

static int tess_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct tess_sb *s;
	struct tess_attr root;
	struct inode *inode;
	unsigned int i;
	int err;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	err = tess_sb_init_locks(s);
	if (err) {
		kfree(s);
		return err;
	}
	spin_lock_init(&s->bufs_lock);
	spin_lock_init(&s->runbufs_lock);
	INIT_DELAYED_WORK(&s->sync_work, tess_sync_work);
	INIT_WORK(&s->commit_work, commit_worker);
	init_waitqueue_head(&s->commit_wq);
	init_waitqueue_head(&s->data_wq);
	spin_lock_init(&s->ioend_lock);
	INIT_LIST_HEAD(&s->ioends);
	INIT_LIST_HEAD(&s->tail_ioends);
	INIT_DELAYED_WORK(&s->ioend_work, ioend_worker);
	atomic_set(&s->ioend_blocks, 0);
	atomic_set(&s->ioend_sync_waiters, 0);
	atomic_set(&s->wb_inflight, 0);
	init_waitqueue_head(&s->wb_wq);
	atomic_set(&s->ra_dir_active, 0);
	atomic_long_set(&s->rec_all, 1);
	atomic_long_set(&s->obj_all, 1);
	init_waitqueue_head(&s->ioend_wq);
	mutex_init(&s->alloc_lock);
	atomic64_set(&s->alloc_sync_gen, 0);
	INIT_DELAYED_WORK(&s->alloc_work, tess_alloc_work);
	spin_lock_init(&s->reap_lock);
	INIT_LIST_HEAD(&s->reaps);
	init_waitqueue_head(&s->reap_wq);
	INIT_DELAYED_WORK(&s->reap_work, tess_reap_work);
	INIT_DELAYED_WORK(&s->shed_work, tess_shed_work);
	atomic_set(&s->tok_cached, 0);
	atomic_set(&s->reclaim_want, 0);
	spin_lock_init(&s->evict_lock);
	INIT_WORK(&s->reclaim_work, tess_tok_reclaim_work);
	INIT_WORK(&s->orphan_work, tess_orphan_work);
	s->reclaim_after = jiffies;
	s->wr_epoch = 1;	/* the core's first write epoch */
	INIT_DELAYED_WORK(&s->withdraw_work, tess_withdraw_work);
	INIT_DELAYED_WORK(&s->plock_work, tess_plock_work);
	for (i = 0; i < ARRAY_SIZE(s->plock_turns); i++) {
		spin_lock_init(&s->plock_turns[i].lock);
		INIT_LIST_HEAD(&s->plock_turns[i].busy);
		init_waitqueue_head(&s->plock_turns[i].wq);
	}
	s->expels = (u64)atomic64_read(&tm.expels);
	INIT_LIST_HEAD(&s->list);
	INIT_LIST_HEAD(&s->toksets);
	init_waitqueue_head(&s->refs_wq);
	xa_init(&s->open_wanted);
	hash_init(s->open_cached);
	hash_init(s->range_ro_cached);
	init_waitqueue_head(&s->ro_read_wq);
	s->sb = sb;
	s->name = kstrdup(fc->source, GFP_KERNEL);
	if (!s->name || tess_dirs_init(s)) {
		tess_sb_destroy_locks(s);
		kfree(s->name);
		kfree(s);
		return -ENOMEM;
	}
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	mutex_lock(&tm.lock);
	s->fs = tess_fs_open(tm.node, fc->source, strlen(fc->source));
	mutex_unlock(&tm.lock);
	if (!s->fs) {
		pr_err("tessera: file system %s was not prepared by tesserad\n",
		       fc->source);
		tess_dirs_free(s);
		tess_sb_destroy_locks(s);
		kfree(s->name);
		kfree(s);
		return -ENODEV;
	}
	tess_tok_detach_all(s);
	tess_fs_set_cache_bytes(s->fs, tess_meta_cache_bytes());
	s->token_server = tess_fs_ids(s->fs, s->fs_id);
	err = tess_retire_withdrawn(s->fs_id);
	if (err) {
		tess_sb_free(s);
		return err;
	}
	/* Registered before taking any token so revokes can find it. */
	tess_mount_register(s);
	/* Every metadata unit is read and changed under its token. */
	tess_fs_set_locking(s->fs, true);
	s->errors_shutdown = ((struct tess_fc *)fc->fs_private)->errors_shutdown;
	tess_fs_set_errors(s->fs, s->errors_shutdown);
	tess_fs_set_lock_ctx(s->fs, &s->meta_rwsem);
	err = tess_disks_open(s);
	if (!err)
		/* Mount replays the journal and marks the slot dirty. */
		err = tess_meta_begin(s, TESS_MODE_XW);
	if (!err) {
		err = TESS_RUN(s, tess_fs_mount(s->fs, tess_now()));
		if (!err && tess_fs_wants_tiering(s->fs))
			err = TESS_RUN(s, tess_fs_enable_tiering(s->fs));
		if (!err && tess_fs_wants_subblocks(s->fs))
			err = TESS_RUN(s, tess_fs_enable_subblocks(s->fs));
		if (!err && tess_fs_wants_dir_inline(s->fs))
			err = TESS_RUN(s, tess_fs_enable_dir_inline(s->fs));
		if (!err && tess_fs_wants_logical_log(s->fs))
			err = TESS_RUN(s, tess_fs_enable_logical_log(s->fs));
		if (!err)
			err = TESS_RUN(s, tess_fs_getattr(s->fs, TESS_ROOT_INO,
							  &root));
		s->block_size = tess_fs_block_size(s->fs);
		s->sys_block_size = tess_fs_sys_block_size(s->fs);
		s->sub_size = tess_fs_sub_size(s->fs);
		s->data_csum = tess_fs_has_data_csum(s->fs) != 0;
		{
			u64 ru = 0;

			if (tess_fs_rec_unit_of(s->fs, 65536, &ru) && ru > 0)
				WRITE_ONCE(s->rec_per_unit, (u32)(65536 / ru));
		}
		WRITE_ONCE(s->read_first, tess_fs_read_first(s->fs));
		WRITE_ONCE(s->write_cache, tess_fs_write_cache(s->fs));
		WRITE_ONCE(s->dir_ship, tess_fs_dir_ship(s->fs));
		WRITE_ONCE(s->attr_probe, tess_fs_attr_probe(s->fs));
		WRITE_ONCE(s->file_ship, tess_fs_file_ship(s->fs));
		WRITE_ONCE(s->heat_on, tess_fs_heat_enabled(s->fs) != 0);
		tess_meta_end(s);
	}
	if (err) {
		pr_err("tessera: mount of %s failed: %d\n", fc->source, err);
		/* The journal was open. */
		tess_leave(s, tess_fs_failed(s->fs), false);
		tess_sb_free(s);
		return err;
	}
	sb->s_fs_info = s;
	sb->s_magic = TESSERA_MAGIC;
	sb->s_op = &tess_sops;
	sb->s_maxbytes = min_t(u64, MAX_LFS_FILESIZE,
			       tess_fs_max_file_size(s->fs));
	sb->s_time_gran = 1;
	sb->s_xattr = tess_xattr_handlers;
	sb->s_export_op = &tess_export_ops;
	sb->s_flags |= SB_POSIXACL;
	/* The allocation unit (FIGETBSZ, FIBMAP units); the page cache does
	 * not depend on it (no buffer heads). */
	sb->s_blocksize = s->block_size;
	sb->s_blocksize_bits = ilog2(s->block_size);
	set_default_d_op(sb, &tess_dops);
	/*
	 * A nodev super block starts on noop_backing_dev_info, which never
	 * writes anything back: give it a real one so dirty folios and
	 * inodes reach writepages/write_inode.
	 */
	err = super_setup_bdi(sb);
	if (err)
		return err;
	/* Readahead window (§11.5): up to prefetchMax, here 2 × the stripe
	 * width (all disks × block size), at least 16 MiB and 4 blocks, at
	 * most 256 MiB; super_setup_bdi leaves it at 0. Each block is one
	 * disk read, blocks are read in parallel (tess_readahead). The
	 * 16 MiB floor: with 2 × stripe alone (384 KiB on three disks of
	 * 64 KiB blocks) a node reading its own file kept too few reads in
	 * flight, 916 MiB/s on three nodes against 1036 with 16 MiB. */
	sb->s_bdi->ra_pages = min_t(u64, max3(2ULL * s->n_disks * s->block_size,
					    4ULL * s->block_size, (u64)SZ_16M),
				    SZ_256M) / PAGE_SIZE;
	sb->s_bdi->io_pages = sb->s_bdi->ra_pages;
	inode = tess_iget(sb, &root);
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	sb->s_root = d_make_root(inode);
	if (!sb->s_root)
		return -ENOMEM;
	/* From here an operation never commits under the mount lock
	 * (tess_commit_wait), and one that changes nothing never waits
	 * for a commit. */
	tess_lock(s);
	tess_fs_set_defer_commit(s->fs, true);
	/* Under the lock: a failure from here on tells the file system
	 * manager in the background, one before (a revoke's commit) is told
	 * of as the mount ends (tess_check_errors). */
	err = tess_mount_refuses(s, TESS_WANT_CHANGE);
	if (!err)
		s->mounted = true;
	tess_unlock(s);
	if (err)
		return err;
	/* Members opened from now on are checked against the file system
	 * only (the core has verified the labels). */
	WRITE_ONCE(s->mounted_once, true);
	queue_delayed_work(tm.io_wq, &s->sync_work, TESS_SYNC_INTERVAL);
	queue_delayed_work(tm.io_wq, &s->alloc_work, 0);
	tess_reclaim_orphans(s);
	tess_finish_shifts(s);
	pr_info("tessera: mounted %s, block size %llu, %u disks\n", fc->source,
		s->block_size, s->n_disks);
	return 0;
}

/* One super block per file system and node: a second mount shares it. */
static int tess_test_super(struct super_block *sb, struct fs_context *fc)
{
	struct tess_sb *s = TESS_SB(sb);

	/* Never a mount that failed for good: a new mount starts afresh. */
	return s && s->name && !READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
	       !strcmp(s->name, fc->source);
}

/* A mount in progress: its super block is not found by name yet. */
struct tess_mounting {
	struct list_head list;
	const char *name;
};

static LIST_HEAD(tess_mountings);
static DEFINE_SPINLOCK(tess_mountings_lock);
static DECLARE_WAIT_QUEUE_HEAD(tess_mountings_wq);

static bool tess_mounting_begin(struct tess_mounting *m)
{
	struct tess_mounting *o;
	bool ok = true;

	spin_lock(&tess_mountings_lock);
	list_for_each_entry(o, &tess_mountings, list) {
		if (!strcmp(o->name, m->name)) {
			ok = false;
			break;
		}
	}
	if (ok)
		list_add(&m->list, &tess_mountings);
	spin_unlock(&tess_mountings_lock);
	return ok;
}

static void tess_mounting_end(struct tess_mounting *m)
{
	spin_lock(&tess_mountings_lock);
	list_del(&m->list);
	spin_unlock(&tess_mountings_lock);
	wake_up_all(&tess_mountings_wq);
}

static int tess_get_tree_one(struct fs_context *fc)
{
	struct super_block *sb;
	int err;

	sb = sget_fc(fc, tess_test_super, set_anon_super_fc);
	if (IS_ERR(sb))
		return PTR_ERR(sb);
	if (!sb->s_root) {
		err = tess_fill_super(sb, fc);
		if (err) {
			deactivate_locked_super(sb);
			return err;
		}
		sb->s_flags |= SB_ACTIVE;
	}
	fc->root = dget(sb->s_root);
	return 0;
}

static int tess_get_tree(struct fs_context *fc)
{
	struct tess_mounting m;
	int err;

	if (!fc->source)
		return invalfc(fc, "file system name required");
	/* One at a time: two super blocks of a file system would write the
	 * same log slot and answer for each other's tokens. */
	m.name = fc->source;
	err = wait_event_killable(tess_mountings_wq, tess_mounting_begin(&m));
	if (err)
		return err;
	err = tess_get_tree_one(fc);
	tess_mounting_end(&m);
	return err;
}

enum { Opt_errors };
enum { Opt_errors_ro, Opt_errors_shutdown };

static const struct constant_table tess_param_errors[] = {
	{ "remount-ro", Opt_errors_ro },
	{ "shutdown", Opt_errors_shutdown },
	{}
};

static const struct fs_parameter_spec tess_fs_parameters[] = {
	fsparam_enum("errors", Opt_errors, tess_param_errors),
	{}
};

static int tess_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct tess_fc *ctx = fc->fs_private;
	struct fs_parse_result result;
	int opt;

	opt = fs_parse(fc, tess_fs_parameters, param, &result);
	if (opt < 0)
		return opt;
	if (opt == Opt_errors)
		ctx->errors_shutdown = result.uint_32 == Opt_errors_shutdown;
	return 0;
}

static int tess_reconfigure(struct fs_context *fc)
{
	struct super_block *sb = fc->root->d_sb;
	struct tess_sb *s = TESS_SB(sb);
	struct tess_fc *ctx = fc->fs_private;

	sync_filesystem(sb);
	/* A mount that failed cannot be made writable again: unmount it. */
	if (!(fc->sb_flags & SB_RDONLY) && tess_fs_failed(s->fs))
		return invalfc(fc, "file system failed after an I/O error; unmount it");
	tess_lock(s);
	s->errors_shutdown = ctx->errors_shutdown;
	tess_fs_set_errors(s->fs, s->errors_shutdown);
	tess_unlock(s);
	return 0;
}

static void tess_free_fc(struct fs_context *fc)
{
	kfree(fc->fs_private);
}

static const struct fs_context_operations tess_fc_ops = {
	.parse_param = tess_parse_param,
	.get_tree = tess_get_tree,
	.reconfigure = tess_reconfigure,
	.free = tess_free_fc,
};

static int tess_init_fs_context(struct fs_context *fc)
{
	struct tess_fc *ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);

	if (!ctx)
		return -ENOMEM;
	/* A remount keeps the current setting unless it names one. */
	if (fc->purpose == FS_CONTEXT_FOR_RECONFIGURE && fc->root)
		ctx->errors_shutdown = TESS_SB(fc->root->d_sb)->errors_shutdown;
	fc->fs_private = ctx;
	fc->ops = &tess_fc_ops;
	return 0;
}

/* put_super runs only once s_root exists; free a half-built mount here. */
static void tess_kill_sb(struct super_block *sb)
{
	struct tess_sb *s;

	kill_anon_super(sb);
	/* NULL if put_super ran and freed it. */
	s = TESS_SB(sb);
	if (s) {
		flush_workqueue(tm.wb_wq);
		WRITE_ONCE(s->mounted, false);
		cancel_delayed_work_sync(&s->sync_work);
		cancel_work_sync(&s->commit_work);
		cancel_delayed_work_sync(&s->ioend_work);
		cancel_delayed_work_sync(&s->alloc_work);
		cancel_delayed_work_sync(&s->withdraw_work);
		cancel_delayed_work_sync(&s->plock_work);
		cancel_delayed_work_sync(&s->shed_work);
		cancel_work_sync(&s->reclaim_work);
		disable_work_sync(&s->orphan_work);
		tess_leave(s, tess_fs_failed(s->fs), false);
		tess_sb_free(s);
	}
}

struct file_system_type tess_fs_type = {
	.owner = THIS_MODULE,
	.name = "tessera",
	.init_fs_context = tess_init_fs_context,
	.parameters = tess_fs_parameters,
	.kill_sb = tess_kill_sb,
	/* Idmapped mounts: ids are mapped at the VFS boundary. */
	.fs_flags = FS_ALLOW_IDMAP,
};

static void tess_inode_init_once(void *p)
{
	struct tess_inode *ti = p;

	inode_init_once(&ti->vfs);
	xa_init(&ti->pieces);
}

int tess_fs_register(void)
{
	int err;

	tess_inode_cachep = kmem_cache_create("tessera_inode",
					      sizeof(struct tess_inode), 0,
					      SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT,
					      tess_inode_init_once);
	if (!tess_inode_cachep)
		return -ENOMEM;
	err = register_filesystem(&tess_fs_type);
	if (err)
		kmem_cache_destroy(tess_inode_cachep);
	return err;
}

void tess_fs_unregister(void)
{
	unregister_filesystem(&tess_fs_type);
	rcu_barrier();
	kmem_cache_destroy(tess_inode_cachep);
}
