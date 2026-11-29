// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tokens of a mount (§9): pinning for local operations, acquisition from
 * the token server, and revoke handling (§9.4).
 *
 * Two kinds of token are used. Metadata tokens cover metadata cache
 * units (§9.1): an inode record unit, the blocks owned by an inode
 * (directory and indirect blocks), an allocation region, an inode
 * allocation region, the journal table. The core asks for them while it
 * runs an operation (TESS_NEED_TOK): TESS_RUN then drops the mount lock,
 * acquires the token and retries the operation from the start. The tokens
 * an operation asked for stay pinned, in key order, until it ends (see
 * struct tess_tokset); a revoke waits for them. A token granted a moment
 * ago and not pinned yet is left alone briefly as well.
 *
 * A file's range token (TESS_KEY_RANGE) covers its data and its in-memory
 * size and mtime: RO to read, XW to write, over byte ranges (§9.2). The
 * bytes a VFS operation uses are pinned for its duration, taken before
 * the mount lock.
 *
 * A revoke makes the covered state durable (data writeback, journal
 * commit and checkpoint) and drops what the remaining mode may not cache
 * before it answers.
 */
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/writeback.h>
#include <linux/sched/debug.h>

#include "../tessera.h"

/* A token event: a pin dropped, or a revoke ended (under the mount lock). */
static void tok_event(struct tess_sb *s)
{
	atomic_long_inc(&s->tok_ev);
	/* Pairs with the waiter's barrier in prepare_to_wait. */
	if (wq_has_sleeper(&s->tok_wq))
		wake_up_all(&s->tok_wq);
}

/*
 * Wait (the mount lock dropped) for a token event after `ev`, read under
 * the lock, or 1 ms at most: a contended token held a moment after its
 * grant (HOLD_MS) frees without one.
 */
static void tok_wait(struct tess_sb *s, long ev)
{
	wait_event_timeout(s->tok_wq, atomic_long_read(&s->tok_ev) != ev,
			   msecs_to_jiffies(1));
}

/* A just-granted token is left alone this long so its requester can use it
 * once (anti-livelock), then revoked regardless. */
#define TESS_REVOKE_GRACE_MS 100

/*
 * Token requests in flight (s->tok_inflight) count from before the request
 * is sent until its grant is installed under the mount lock (or it failed):
 * a revoke answered meanwhile must not say this node holds nothing and
 * waits for nothing (NOTHING_HELD). The server forgets a grant on that
 * answer; a grant installed after it had two nodes holding a token in XW
 * (wi9: a directory block changed by two nodes at once, entries lost).
 * The callers below wrap each request in tok_inflight_begin/end.
 */
static inline void tok_inflight_begin(struct tess_sb *s)
{
	atomic_inc(&s->tok_inflight);
}

static inline void tok_inflight_end(struct tess_sb *s)
{
	atomic_dec(&s->tok_inflight);
}

/* A request; tok_inflight is held by the caller until it is installed. */
int tess_tok_acquire_counted(struct tess_sb *s, u32 key_type, u64 ino,
			     u32 mode, const struct tess_brange *want, u32 *got,
			     u64 *seq, struct tess_brange *granted)
{
	u64 t0 = ktime_get_ns();
	int err;

	err = tess_tok_acquire(0, s->fs_id, key_type, ino, mode, want, got, seq,
			       granted);
	/*
	 * Given up after the recovery wait (TESS_RECOVERY_RETRY_MS): an I/O
	 * error to the caller, not the transport's code (mkdir returned
	 * EINPROGRESS, release2, while a failed node's recovery waited for
	 * its disk).
	 */
	if (err == TESS_ERECOVERING || err == -EAGAIN || err == -ETIMEDOUT ||
	    err == -ENOTCONN || err == -ECONNRESET)
		err = -EIO;
	atomic64_inc(&s->cnt.tok_acquires);
	atomic64_add(ktime_get_ns() - t0, &s->cnt.tok_acquire_ns);
	return err;
}

/*
 * Acquire with extra keys (x, may be NULL): one round trip for the main
 * key and those of the next few operations. A main key that is not
 * granted at once goes through the usual retries, alone.
 */
static int tok_acquire_x(struct tess_sb *s, u32 key_type, u64 ino, u32 mode,
			 struct tess_tok_extra *x, u32 *got, u64 *seq)
{
	u64 t0;
	int err;

	if (!x || !x->n) {
		if (x)
			x->n = 0;
		return tess_tok_acquire_counted(s, key_type, ino, mode, NULL,
						got, seq, NULL);
	}
	t0 = ktime_get_ns();
	err = tess_tok_acquire_with_once(0, s->fs_id, key_type, ino, mode, x,
					 got, seq);
	atomic64_inc(&s->cnt.tok_acquires);
	atomic64_add(ktime_get_ns() - t0, &s->cnt.tok_acquire_ns);
	if (err == -EAGAIN || err == -EBUSY || err == TESS_ERECOVERING ||
	    err == -ETIMEDOUT || err == -ENOTCONN || err == -ECONNRESET)
		err = tess_tok_acquire_counted(s, key_type, ino, mode, NULL,
					       got, seq, NULL);
	return err;
}

/*
 * Install a grant of the bytes `r` of file `ino`'s range token (§9.2);
 * mount locked. `*added` gets the span of bytes newly held (end 0: none).
 */
static void range_install(struct tess_sb *s, u64 ino, u32 got,
			  struct tess_brange r, u64 seq, struct tess_brange *added)
{
	added->start = 0;
	added->end = 0;
	if (!tess_fs_tok_granted_range(s->fs, ino, got, r.start, r.end, seq,
				       tess_now_ms(), &added->start, &added->end))
		added->end = 0;
}

static int test_ino(struct inode *inode, void *data);

/*
 * Inode `ino` with a reference if cached and neither being set up nor freed,
 * else NULL; never waits for one. ilookup5 and ilookup5_nowait both wait for an
 * inode being freed, and a revoke must not: the eviction waits for the
 * inode's writeback, which may need the very token being revoked (a file
 * metanode's FMAP, §9.9; seen in a soak as a cluster-wide hang). Inodes are
 * freed after an RCU grace period (.free_inode), so igrab under RCU is safe.
 */
struct inode *tess_icached(struct tess_sb *s, u64 ino)
{
	struct inode *inode;

	rcu_read_lock();
	inode = find_inode_rcu(s->sb, ino, test_ino, &ino);
	if (inode)
		inode = igrab(inode);
	rcu_read_unlock();
	if (inode && (inode_state_read_once(inode) & I_NEW)) {
		iput(inode);
		inode = NULL;
	}
	return inode;
}

/*
 * Bytes of file `ino` newly held (range_install): pages cached there are
 * dropped, as they may be older than another node's writes (readahead
 * past the bytes held reads pages it does not cover), and the size is
 * read again. Mount unlocked: invalidation waits for folio locks, which
 * writeback holds while it waits for the mount lock. A folio locked for
 * a read issued before the grant is waited for and dropped.
 */
static void range_added(struct tess_sb *s, u64 ino, const struct tess_brange *a)
{
	struct inode *inode;
	loff_t lo, hi;

	if (!a->end)
		return;
	tess_range_gone_ino(s, ino);
	/* Not waiting for an inode being set up or freed (nothing cached
	 * worth keeping; an unlink's own eviction may be what holds it). */
	inode = tess_icached(s, ino);
	if (!inode)
		return;
	lo = min_t(u64, a->start, LLONG_MAX);
	hi = min_t(u64, a->end, LLONG_MAX) - 1;
	WRITE_ONCE(TESS_I(inode)->size_fresh, false);
	if (lo <= hi &&
	    invalidate_inode_pages2_range(inode->i_mapping, lo >> PAGE_SHIFT,
					  hi >> PAGE_SHIFT))
		pr_warn_ratelimited("tessera: inode %llu: cached pages of bytes newly held not dropped\n",
				    ino);
	iput(inode);
}

void tess_range_granted(struct tess_sb *s, u64 ino, u32 got, u64 seq)
{
	struct tess_brange added;

	tess_lock(s);
	range_install(s, ino, got, TESS_BRANGE_FULL, seq, &added);
	tess_unlock(s);
	range_added(s, ino, &added);
}

/* Install the extras granted with an acquire; mount locked. */
static void tok_install_extras(struct tess_sb *s, struct tess_tok_extra *x)
{
	u32 i;

	for (i = 0; x && i < x->n; i++)
		tess_fs_tok_granted_extra(s->fs, x->type[i], x->ino[i],
					  x->mode[i], x->seq[i],
					  &x->added[i].start,
					  &x->added[i].end);
}

/* Drop stale page-cache pages for newly-granted Range extras; mount unlocked. */
static void tok_extras_added(struct tess_sb *s, const struct tess_tok_extra *x,
			     u32 n)
{
	u32 i;

	for (i = 0; x && i < n; i++) {
		if (x->type[i] == TESS_KEY_RANGE && x->added[i].end)
			range_added(s, x->ino[i], &x->added[i]);
	}
}

/* Tokens of the next creates asked for with one (§9.3). */
#define TESS_TOK_PREFETCH 60

int tess_tok_get_with(struct tess_sb *s, u32 key_type, u64 ino, u32 mode,
		      struct tess_tok_extra *x)
{
	for (;;) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		u32 got;
		u64 seq;
		long ev;
		int r, err;

		tess_lock(s);
		r = tess_fs_tok_pin(s->fs, key_type, ino, mode);
		ev = atomic_long_read(&s->tok_ev);
		tess_unlock(s);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait(s, ev);
			continue;
		}
		{
			u32 xn = 0;

			tok_inflight_begin(s);
			err = tok_acquire_x(s, key_type, ino, mode, x, &got,
					    &seq);
			tess_lock(s);
			tok_install_extras(s, x);
			if (x) {
				xn = x->n;
				x->n = 0;	/* asked once */
			}
			if (!err && key_type == TESS_KEY_RANGE) {
				struct tess_brange added = { 0, 0 };

				range_install(s, ino, got, TESS_BRANGE_FULL,
					      seq, &added);
				tok_inflight_end(s);
				tess_unlock(s);
				tok_extras_added(s, x, xn);
				range_added(s, ino, &added);
				continue;
			}
			if (!err)
				tess_fs_tok_granted(s->fs, key_type, ino, got,
						    seq, tess_now_ms());
			tok_inflight_end(s);
			tess_unlock(s);
			tok_extras_added(s, x, xn);
			if (err)
				return err;
		}
	}
}

int tess_tok_get(struct tess_sb *s, u32 key_type, u64 ino, u32 mode)
{
	if (key_type == TESS_KEY_RANGE) {
		struct tess_brange added;

		return tess_range_tok_get(s, ino, mode, 0, U64_MAX, &added);
	}
	for (;;) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		u32 got;
		u64 seq;
		long ev;
		int r, err;

		tess_lock(s);
		r = tess_fs_tok_pin(s->fs, key_type, ino, mode);
		ev = atomic_long_read(&s->tok_ev);
		tess_unlock(s);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait(s, ev);
			continue;
		}
		/* Server 0: the file system's current token server. */
		tok_inflight_begin(s);
		err = tess_tok_acquire_counted(s, key_type, ino, mode, NULL,
					       &got, &seq, NULL);
		if (err) {
			tok_inflight_end(s);
			return err;
		}
		tess_lock(s);
		tess_fs_tok_granted(s->fs, key_type, ino, got, seq,
				    tess_now_ms());
		tok_inflight_end(s);
		tess_unlock(s);
	}
}

int tess_range_tok_get(struct tess_sb *s, u64 ino, u32 mode, u64 start,
		       u64 end, struct tess_brange *added)
{
	struct tess_brange want = { start, end }, got_r, gained;

	added->start = 0;
	added->end = 0;
	for (;;) {
		u32 got;
		u64 seq;
		long ev;
		int r, err;

		if (READ_ONCE(s->expelled))
			return -EIO;
		tess_lock(s);
		if (mode == TESS_MODE_XW)
			tess_range_ro_drop_ino_locked(s, ino);
		r = tess_fs_tok_pin_range(s->fs, ino, mode, start, end);
		ev = atomic_long_read(&s->tok_ev);
		tess_unlock(s);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait(s, ev);
			continue;
		}
		tok_inflight_begin(s);
		err = tess_tok_acquire_counted(s, TESS_KEY_RANGE, ino, mode, &want,
					       &got, &seq, &got_r);
		if (err) {
			tok_inflight_end(s);
			return err;
		}
		tess_lock(s);
		gained.end = 0;
		range_install(s, ino, got, got_r, seq, &gained);
		tok_inflight_end(s);
		tess_unlock(s);
		range_added(s, ino, &gained);
		/* The span of all bytes newly held. */
		if (gained.end) {
			if (added->end == 0) {
				*added = gained;
			} else {
				added->start = min(added->start, gained.start);
				added->end = max(added->end, gained.end);
			}
		}
	}
}

/*
 * tess_range_tok_get of all of file `ino` in RO for a stat, unless a
 * single other node holds part of it in XW: then 1 with that node, the
 * file's writer, in *node and nothing pinned, so the stat asks the
 * writer for the size and times it has in memory (§9.2) instead of
 * revoking it, which writes its data back first. 0 when pinned (put it
 * with tess_range_tok_put). Mount unlocked.
 */
int tess_range_tok_get_or_ship(struct tess_sb *s, u64 ino, u32 *node)
{
	for (;;) {
		struct tess_brange got_r = TESS_BRANGE_FULL, gained;
		u32 got = 0;
		u64 seq = 0;
		long ev;
		int r, err;

		if (READ_ONCE(s->expelled))
			return -EIO;
		tess_lock(s);
		r = tess_fs_tok_pin_range(s->fs, ino, TESS_MODE_RO, 0, U64_MAX);
		ev = atomic_long_read(&s->tok_ev);
		tess_unlock(s);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait(s, ev);
			continue;
		}
		tok_inflight_begin(s);
		err = tess_tok_acquire_ship(s->fs_id, TESS_KEY_RANGE, ino,
					    TESS_MODE_RO, &got, &seq, &got_r);
		if (err) {
			tok_inflight_end(s);
			if (err == TESS_ESHIP) {
				*node = (u32)seq;
				return 1;
			}
			if (err == TESS_ERECOVERING || err == -EAGAIN ||
			    err == -ETIMEDOUT || err == -ENOTCONN ||
			    err == -ECONNRESET)
				err = -EIO;
			return err;
		}
		tess_lock(s);
		gained.end = 0;
		range_install(s, ino, got, got_r, seq, &gained);
		tok_inflight_end(s);
		tess_unlock(s);
		range_added(s, ino, &gained);
	}
}

void tess_range_tok_put(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			u64 end)
{
	tess_lock(s);
	tess_fs_tok_unpin_range(s->fs, ino, mode, start, end);
	tok_event(s);
	tess_unlock(s);
}

void tess_tok_put(struct tess_sb *s, u32 key_type, u64 ino)
{
	tess_lock(s);
	tess_fs_tok_unpin(s->fs, key_type, ino);
	tok_event(s);
	tess_unlock(s);
}

void tess_tok_put_mode(struct tess_sb *s, u32 key_type, u64 ino, u32 mode)
{
	tess_lock(s);
	tess_fs_tok_unpin_mode(s->fs, key_type, ino, mode);
	tok_event(s);
	tess_unlock(s);
}

/*
 * The metadata tokens of one operation (TESS_RUN). The core asks for them
 * one at a time and the operation restarts after each. They are kept
 * sorted by key, and the pinned ones are always a prefix: a key that sorts
 * before a pinned one unpins everything after it, and the tail is taken
 * again in order. A node therefore only ever waits for a key while
 * pinning smaller ones, so pins never form a cycle between nodes, and a
 * pinned token is not revoked before the operation that uses it ends.
 */
#define TESS_TOKSET_MAX 64

struct tess_tokent {
	u64 ino;
	u32 key_type;
	u8 mode;
	bool pinned;
};

struct tess_tokset {
	struct list_head link;		/* in tess_sb.toksets */
	struct task_struct *task;	/* the operation's */
	unsigned long since;		/* jiffies, its first key */
	int n;
	struct tess_tokent e[TESS_TOKSET_MAX];
};

static int tokent_cmp(const struct tess_tokent *e, u32 key_type, u64 ino)
{
	if (e->key_type != key_type)
		return e->key_type < key_type ? -1 : 1;
	if (e->ino != ino)
		return e->ino < ino ? -1 : 1;
	return 0;
}

/*
 * Acquire a token from the token server; mount locked, dropped meanwhile.
 * An inode record unit comes with those of the next free inodes of this
 * node's regions (creates ask for one per new inode, a round trip each),
 * and the keys of those files, except on a metanode running another
 * node's operation (§9.8): that node uses the file.
 */
static int tok_fetch(struct tess_sb *s, u32 key_type, u64 ino, u32 mode)
{
	struct tess_tok_extra *x = NULL;
	u32 got;
	u64 seq;
	int err;

	if (key_type == TESS_KEY_INOREC) {
		x = kmalloc(sizeof(*x), GFP_NOFS);
		if (x)
			x->n = mode == TESS_MODE_RO ?
				tess_fs_tok_prefetch_ro_inorec(
					s->fs, ino, x->type, x->ino, x->mode,
					TESS_TOK_PREFETCH) :
				tess_fs_tok_prefetch(
					s->fs, x->type, x->ino, x->mode,
					TESS_TOK_PREFETCH,
					!tess_dir_serving());
	}
	tok_inflight_begin(s);
	tess_unlock(s);
	if (READ_ONCE(s->expelled)) {
		err = -EIO;
		if (x)
			x->n = 0;
	} else {
		err = tok_acquire_x(s, key_type, ino, mode, x, &got, &seq);
	}
	tess_lock(s);
	tok_install_extras(s, x);
	kfree(x);
	if (!err)
		tess_fs_tok_granted(s->fs, key_type, ino, got, seq,
				    tess_now_ms());
	tok_inflight_end(s);
	return err;
}

/*
 * One request for file `ino`'s Open token (tess_pin_held; mount unlocked,
 * the caller installs the grant). The first open of a file its metanode
 * just made for this node (§9.8) asks with it for the keys of that file
 * and of the next ones (tess_fs_tok_prefetch_shipped), installed here:
 * the next shipped creates, their stat and unlink find them held, as
 * after a create here.
 */
int tess_tok_open_once(struct tess_sb *s, u64 ino, u32 mode, u32 *got,
		       u64 *seq)
{
	struct tess_tok_extra *x = NULL;
	int err;

	if (ino == READ_ONCE(s->ship_ino))
		x = kmalloc(sizeof(*x), GFP_NOFS);
	if (!x)
		return tess_tok_acquire_once(0, s->fs_id, TESS_KEY_OPEN, ino,
					     mode, NULL, got, seq, NULL);
	tess_lock(s);
	x->n = tess_fs_tok_prefetch_shipped(s->fs, ino, x->type, x->ino,
					    x->mode, TESS_TOK_PREFETCH);
	tok_inflight_begin(s);
	tess_unlock(s);
	err = tess_tok_acquire_with_once(0, s->fs_id, TESS_KEY_OPEN, ino, mode,
					 x, got, seq);
	tess_lock(s);
	tok_install_extras(s, x);
	tok_inflight_end(s);
	tess_unlock(s);
	kfree(x);
	return err;
}

int tess_tok_open_ro_once(struct tess_sb *s, u64 dir_ino, u64 ino, u32 *got,
			  u64 *seq)
{
	struct tess_tok_extra *x;
	u32 xn;
	int err;

	if (ino == READ_ONCE(s->ship_ino))
		return tess_tok_open_once(s, ino, TESS_MODE_RO, got, seq);
	x = kmalloc(sizeof(*x), GFP_NOFS);
	if (!x)
		return tess_tok_acquire_once(0, s->fs_id, TESS_KEY_OPEN, ino,
					     TESS_MODE_RO, NULL, got, seq,
					     NULL);
	tess_lock(s);
	x->n = tess_fs_tok_prefetch_ro_open(s->fs, dir_ino, ino, x->type,
					    x->ino, x->mode,
					    TESS_TOK_PREFETCH);
	tok_inflight_begin(s);
	tess_unlock(s);
	err = tess_tok_acquire_with_once(0, s->fs_id, TESS_KEY_OPEN, ino,
					 TESS_MODE_RO, x, got, seq);
	tess_lock(s);
	tok_install_extras(s, x);
	xn = x->n;
	tok_inflight_end(s);
	tess_unlock(s);
	tok_extras_added(s, x, xn);
	kfree(x);
	return err;
}

/*
 * Acquire InodeObj{dir} in `mode` for an operation in directory `dir`,
 * unless a single other node holds it in a conflicting mode: then 1 with
 * that node, the directory's metanode, in *node (§9.8). 0 when held here
 * (granted or already). Mount unlocked.
 */
int tess_tok_get_or_ship(struct tess_sb *s, u64 dir, u32 mode, u32 *node)
{
	u32 got = 0;
	u64 seq = 0;
	int err;

	tess_lock(s);
	if (tess_fs_tok_mode(s->fs, TESS_KEY_INOOBJ, dir) >= mode) {
		tess_unlock(s);
		return 0;
	}
	tok_inflight_begin(s);
	tess_unlock(s);
	if (READ_ONCE(s->expelled))
		err = -EIO;
	else
		err = tess_tok_acquire_ship(s->fs_id, TESS_KEY_INOOBJ, dir, mode,
					    &got, &seq, NULL);
	tess_lock(s);
	if (!err)
		tess_fs_tok_granted(s->fs, TESS_KEY_INOOBJ, dir, got, seq,
				    tess_now_ms());
	tok_inflight_end(s);
	tess_unlock(s);
	if (err == TESS_ESHIP) {
		*node = (u32)seq;
		return 1;
	}
	return err;
}

/* Pin a token in `mode`, acquiring it first if needed; mount locked. */
static int tok_pin(struct tess_sb *s, const struct tess_tokent *e)
{
	for (;;) {
		int r;

		if (READ_ONCE(s->expelled))
			return -EIO;
		if (READ_ONCE(s->withdrawn) &&
		    (e->mode == TESS_MODE_XW || s->errors_shutdown))
			return s->errors_shutdown ? -EIO : -EROFS;
		r = tess_fs_tok_pin(s->fs, e->key_type, e->ino, e->mode);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			long ev = atomic_long_read(&s->tok_ev);

			tess_unlock(s);
			tok_wait(s, ev);
			tess_lock(s);
			continue;
		}
		r = tok_fetch(s, e->key_type, e->ino, e->mode);
		if (r)
			return r;
	}
}

int tess_tok_need(struct tess_sb *s, struct tess_tokset **tsp)
{
	struct tess_tokset *ts = *tsp;
	struct tess_tokent *e;
	u32 key_type, mode;
	u64 ino;
	int i, j, c = 1, err;

	if (!tess_fs_want_tok(s->fs, &key_type, &ino, &mode))
		return -EIO;
	if (!ts) {
		ts = kzalloc(sizeof(*ts), GFP_NOFS);
		if (ts) {
			ts->task = current;
			ts->since = jiffies;
			list_add(&ts->link, &s->toksets);
		}
		*tsp = ts;
	}
	for (i = 0; ts && i < ts->n; i++) {
		c = tokent_cmp(&ts->e[i], key_type, ino);
		if (c >= 0)
			break;
	}
	/* No memory or too many keys: take this one unpinned. */
	if (!ts || (c && ts->n == TESS_TOKSET_MAX))
		return tok_fetch(s, key_type, ino, mode);
	e = &ts->e[i];
	if (c) {
		memmove(e + 1, e, (ts->n - i) * sizeof(*e));
		ts->n++;
		*e = (struct tess_tokent){ .key_type = key_type, .ino = ino };
	}
	/* Asked again for a pinned key: an upgrade (or the core lost track
	 * of it, which pinning again repairs). */
	if (e->pinned) {
		tess_fs_tok_unpin(s->fs, e->key_type, e->ino);
		e->pinned = false;
	}
	e->mode = max_t(u8, e->mode, mode);
	for (j = i + 1; j < ts->n; j++) {
		if (ts->e[j].pinned) {
			tess_fs_tok_unpin(s->fs, ts->e[j].key_type, ts->e[j].ino);
			ts->e[j].pinned = false;
		}
	}
	for (j = i; j < ts->n; j++) {
		err = tok_pin(s, &ts->e[j]);
		if (err)
			return err;
		ts->e[j].pinned = true;
	}
	return 0;
}

void tess_tokset_done(struct tess_sb *s, struct tess_tokset *ts)
{
	int i;

	for (i = 0; i < ts->n; i++)
		if (ts->e[i].pinned)
			tess_fs_tok_unpin(s->fs, ts->e[i].key_type,
					  ts->e[i].ino);
	tok_event(s);
	list_del(&ts->link);
	kfree(ts);
}

void tess_pins_report(struct tess_sb *s, u32 key_type, u64 ino)
{
	struct tess_tokset *ts;
	int i;

	list_for_each_entry(ts, &s->toksets, link) {
		for (i = 0; i < ts->n; i++)
			if (ts->e[i].pinned && !tokent_cmp(&ts->e[i], key_type, ino))
				break;
		if (i == ts->n)
			continue;
		/* The task is in its operation: it unlinks the set (under
		 * the mount lock, held here) before it can exit. */
		pr_warn("tessera: key %u/%llu pinned by pid %d (%s) for %u ms, %d keys:\n",
			key_type, ino, task_pid_nr(ts->task), ts->task->comm,
			jiffies_to_msecs(jiffies - ts->since), ts->n);
		sched_show_task(ts->task);
	}
}

/* Start a metadata operation: lock the mount (tokens come on demand). */
int tess_meta_begin(struct tess_sb *s, u32 mode)
{
	if (READ_ONCE(s->expelled))
		return -EIO;
	if (READ_ONCE(s->withdrawn) &&
	    (mode == TESS_MODE_XW || s->errors_shutdown))
		return s->errors_shutdown ? -EIO : -EROFS;
	tess_lock(s);
	return 0;
}

void tess_meta_end(struct tess_sb *s)
{
	tess_unlock(s);
}

void tess_mount_register(struct tess_sb *s)
{
	mutex_lock(&tm.mounts_lock);
	list_add(&s->list, &tm.mounts);
	mutex_unlock(&tm.mounts_lock);
}

/* Remove from the registry and wait for revoke handlers to finish with it. */
void tess_mount_unregister(struct tess_sb *s)
{
	mutex_lock(&tm.mounts_lock);
	list_del_init(&s->list);
	mutex_unlock(&tm.mounts_lock);
	wait_event(s->refs_wq, atomic_read(&s->refs) == 0);
}

struct tess_sb *tess_mount_get(const u8 fs_id[16])
{
	struct tess_sb *s, *found = NULL;

	mutex_lock(&tm.mounts_lock);
	list_for_each_entry(s, &tm.mounts, list) {
		if (!READ_ONCE(s->expelled) && !memcmp(s->fs_id, fs_id, 16)) {
			atomic_inc(&s->refs);
			found = s;
			break;
		}
	}
	mutex_unlock(&tm.mounts_lock);
	return found;
}

/* A mounted file system by name (its prepare request names it). */
struct tess_sb *tess_mount_get_by_name(const char *name, size_t len)
{
	struct tess_sb *s, *found = NULL;

	mutex_lock(&tm.mounts_lock);
	list_for_each_entry(s, &tm.mounts, list) {
		if (!READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
		    tess_fs_name_is(s->fs, (const u8 *)name, len)) {
			atomic_inc(&s->refs);
			found = s;
			break;
		}
	}
	mutex_unlock(&tm.mounts_lock);
	return found;
}

void tess_mount_put(struct tess_sb *s)
{
	if (atomic_dec_and_test(&s->refs))
		wake_up(&s->refs_wq);
}

static int test_ino(struct inode *inode, void *data)
{
	return inode->i_ino == *(u64 *)data;
}

/* The mode a holder of `held` keeps when asked to go down to `want`. */
static u32 kept_mode(u32 held, u32 want)
{
	return held < want ? held : want;
}

/*
 * Wait until the token (a range key: the bytes the request names, §9.2)
 * may be revoked and mark it revoking; returns the mode held (over those
 * bytes) with the mount locked.
 */
static u32 begin_revoke(struct tess_sb *s, const struct tess_revoke_req *q)
{
	u32 key_type = q->key_type;
	u64 ino = q->key_ino;
	unsigned long start = jiffies;
	bool reported = false;
	char why[48];

	for (;;) {
		bool force = time_after(jiffies, start +
					msecs_to_jiffies(TESS_REVOKE_GRACE_MS));
		long ev;
		int r;

		/* Kept waiting for the mount lock: say by whom, while there
		 * is still time before the revoke deadline (45 s). */
		if (reported) {
			tess_lock(s);
		} else {
			snprintf(why, sizeof(why), "revoke of key %u/%llu",
				 key_type, ino);
			tess_lock_reporting(s, why, start + 20 * HZ);
			reported = time_after_eq(jiffies, start + 20 * HZ);
		}
		if (key_type == TESS_KEY_RANGE) {
			tess_range_ro_drop_ino_locked(s, ino);
			r = tess_fs_tok_begin_revoke_range(s->fs, ino, q->rstart,
							   q->rend, force,
							   tess_now_ms());
		} else {
			r = tess_fs_tok_begin_revoke(s->fs, key_type, ino, force,
						      tess_now_ms());
		}
		if (r >= 0)
			return r;
		/*
		 * Kept waiting for the token's users (pins): say which, while
		 * there is still time before the revoke deadline.
		 */
		if (!reported && time_after(jiffies, start + 20 * HZ)) {
			pr_warn("tessera: revoke of key %u/%llu waits 20 s for its users\n",
				key_type, ino);
			tess_fs_tok_dump(s->fs);
			tess_pins_report(s, key_type, ino);
			reported = true;
		}
		ev = atomic_long_read(&s->tok_ev);
		tess_unlock(s);
		tok_wait(s, ev);
	}
}

void tess_handle_revoke(struct tess_sb *s, struct tess_revoke_req *q,
			u32 *kept, u64 *seq)
{
	u32 held, keep;
	bool forget = false;
	int err = 0;

	if (q->key_type == TESS_KEY_FLOCK || q->key_type == TESS_KEY_OPEN) {
		tess_revoke_at(q, "flock or open token");
		tess_lock(s);
		tess_flock_revoke(s, q, kept, seq);
		tess_unlock(s);
		return;
	}
	atomic64_inc(&s->cnt.tok_revokes);
	tess_revoke_at(q, "waiting for the mount lock or the token's users");
	held = begin_revoke(s, q);
	keep = kept_mode(held, q->mode);

	if (tess_key_is_meta(q->key_type)) {
		/* Make every metadata change durable (others may change it
		 * now); a checkpoint makes sure replaying our journal later
		 * never reverts their changes. Ending the revoke drops the
		 * units of the key from the cache. */
		/* The barrier's next holder may change anything: every
		 * holder commits and checkpoints (§18.2). Another key only
		 * when its units are dirty or in our journal's replay: a
		 * clean one (a file's record the metanode made, read by
		 * the node using the file) goes at once. */
		if ((held == TESS_MODE_XW &&
		     (q->key_type == TESS_KEY_META ||
		      tess_fs_revoke_needs_commit(s->fs, q->key_type,
						  q->key_ino))) ||
		    (q->key_type == TESS_KEY_META && held != TESS_MODE_NL)) {
			bool done = false;

			tess_revoke_at(q, "committing the journal");
			/*
			 * The commit's I/O without the mount lock (the token
			 * is marked revoking: nobody uses its units): its
			 * data flush took seconds under the lock after a
			 * large write, once per token another node asked
			 * for, and every operation of the mount waited. What
			 * others dirtied meanwhile stays for the next commit:
			 * the checkpoint is for this key (its units are
			 * clean now), as GPFS flushes what a token covers
			 * when it is revoked, not the node's whole cache.
			 * The barrier, or a key not settled so (a dirty unit
			 * without a token, §9.3): everything is committed
			 * here, as before.
			 */
			err = tess_commit_unlocked(s, false);
			if (!err && q->key_type != TESS_KEY_META) {
				tess_revoke_at(q, "checkpointing");
				err = TESS_RUN(s, tess_fs_checkpoint_key(s->fs,
									 q->key_type,
									 q->key_ino,
									 &done));
			}
			if (!err && !done) {
				err = TESS_RUN(s, tess_fs_sync(s->fs));
				tess_revoke_at(q, "checkpointing");
				if (!err)
					err = TESS_RUN(s, tess_fs_checkpoint(s->fs));
			}
		}
		/* Report committed segment/inode counts of an allocation
		 * region before giving up XW (§10.7): once XW is gone, the
		 * allocation manager ignores late reports of the region. */
		if (!err && held == TESS_MODE_XW && keep != TESS_MODE_XW &&
		    (q->key_type == TESS_KEY_ALLOC ||
		     q->key_type == TESS_KEY_INOALLOC) &&
		    tess_fs_alloc_region_dirty(s->fs, q->key_type,
					       q->key_ino)) {
			tess_revoke_at(q, "reporting region counts");
			tess_unlock(s);
			tess_alloc_sync(s, false);
			tess_lock(s);
		}
		/* Cached ACLs are dropped, and names looked up again when
		 * directory blocks went (InodeObj): a name and the inode it
		 * names change only with them. Not for an inode record:
		 * attributes are read again under it (tess_refresh), and a
		 * directory's metanode changes its record with every
		 * operation (§9.8), so each loss would look every name up
		 * again and take the record back. */
		if (keep == TESS_MODE_NL && held != TESS_MODE_NL &&
		    (q->key_type == TESS_KEY_INOOBJ ||
		     q->key_type == TESS_KEY_INOREC))
			/* After unlocking (a last iput evicts, which locks)
			 * and before answering: nobody changes the blocks
			 * until then. */
			forget = true;
	} else {
		struct inode *inode;
		u64 ino = q->key_ino;

		/* The bytes given up (§9.2), as page cache offsets. */
		loff_t lo = min_t(u64, q->rstart, LLONG_MAX);
		loff_t hi = min_t(u64, q->rend, LLONG_MAX) - 1;

		if (keep == TESS_MODE_NL && held != TESS_MODE_NL)
			tess_range_gone_ino(s, ino);
		/* Writeback needs the mount lock and the metadata token. */
		tess_unlock(s);
		tess_revoke_at(q, "writing back the bytes given up");
		inode = ilookup5(s->sb, ino, test_ino, &ino);
		if (inode && lo <= hi) {
			if (held == TESS_MODE_XW) {
				err = filemap_write_and_wait_range(inode->i_mapping,
								   lo, hi);
				/* Size and times published (only growing:
				 * other nodes may hold other bytes), at
				 * once: sync_inode_metadata would wait for
				 * a writeback of the inode under way, all of
				 * the file's other ranges, which the bytes
				 * given up do not need. A clean inode, not
				 * being written back, has nothing to publish:
				 * writing it would take its record back from
				 * the node that has it (a directory's
				 * metanode that made the file, §9.8). */
				if (!err && (inode_state_read_once(inode) &
					     (I_DIRTY_ALL | I_SYNC))) {
					struct writeback_control wbc = {
						.sync_mode = WB_SYNC_ALL,
					};

					tess_revoke_at(q, "writing the inode");
					err = tess_write_inode(inode, &wbc);
				}
				/* Others may change the size from now on. */
				WRITE_ONCE(TESS_I(inode)->size_valid, false);
			}
			/* Another node changes these bytes, maybe the size. */
			WRITE_ONCE(TESS_I(inode)->size_fresh, false);
			tess_revoke_at(q, "dropping the cached pages");
			if (!err && keep == TESS_MODE_NL)
				err = invalidate_inode_pages2_range(inode->i_mapping,
								    lo >> PAGE_SHIFT,
								    hi >> PAGE_SHIFT);
		}
		if (inode)
			iput(inode);
		tess_revoke_at(q, "committing the write cache's retirement");
		tess_lock(s);
		/* The write cache's pieces of the file are home now (their
		 * writeback ended): their retirement is logged before another
		 * node may write there, so a replay of our journal never
		 * writes them over its data (§8.6). */
		if (!err && tess_fs_data_in_log(s->fs))
			err = TESS_RUN(s, tess_fs_sync(s->fs));
		/* A lazy commit does not log them (§8.6): a full group. */
		if (!err && tess_fs_data_in_log(s->fs)) {
			tess_revoke_at(q, "checkpointing the write cache");
			err = TESS_RUN(s, tess_fs_checkpoint(s->fs));
		}
	}
	if (err)
		/* The token is given up anyway: holding it would block the
		 * cluster. The failed state is reported here; the core
		 * refuses further changes after an I/O error. */
		pr_err("tessera: revoke of key %u/%llu: %d\n", q->key_type,
		       q->key_ino, err);
	/* Nothing held and nothing asked for: a grant it never got (its
	 * request timed out) is forgotten by the server. */
	if (q->key_type == TESS_KEY_RANGE) {
		if (keep == TESS_MODE_NL && held != TESS_MODE_NL)
			tess_range_gone_ino(s, q->key_ino);
		tess_fs_tok_end_revoke_range(s->fs, q->key_ino, q->rstart, q->rend,
					     keep, !atomic_read(&s->tok_inflight),
					     q->ticket, seq);
	} else {
		if (q->key_type == TESS_KEY_INOREC && keep == TESS_MODE_NL &&
		    held != TESS_MODE_NL)
			tess_rec_gone_unit(s, q->key_ino);
		tess_fs_tok_end_revoke(s->fs, q->key_type, q->key_ino, keep,
				       !atomic_read(&s->tok_inflight),
				       q->ticket, seq);
		tess_check_errors(s);
	}
	/* Operations waiting for the token go on (to ask for it again). */
	tok_event(s);
	tess_unlock(s);
	if (q->key_type == TESS_KEY_META && keep == TESS_MODE_NL &&
	    held != TESS_MODE_NL)
		atomic_long_inc(&s->meta_gen);
	if (forget && q->key_type == TESS_KEY_INOOBJ)
		tess_dir_names_gone(s, q->key_ino);
	if (forget)
		tess_forget_acls(s, q->key_type, q->key_ino);
	*kept = keep;
}

/* ---- dentries --------------------------------------------------------- */

/* The names of directory `dir` may have changed (its dentries are looked
 * up again): no-op unless its inode is cached, as are those of its
 * dentries. */
void tess_dir_names_gone(struct tess_sb *s, u64 dir)
{
	struct inode *inode = tess_icached(s, dir);

	if (inode) {
		atomic_long_inc_return(&TESS_I(inode)->dgen);
		tess_dircache_drop(inode);
		iput(inode);
	}
}

/*
 * A dentry stays valid until this node loses the token on its directory's
 * blocks (InodeObj{dir}) or, as the directory's metanode, runs another
 * node's change there (§9.8): the directory's dgen moves on, and the name
 * is looked up again under fresh tokens. Other directories' dentries stay.
 */
static noinline int tess_d_revalidate_slow(struct inode *dir,
					   const struct qstr *name,
					   struct dentry *d,
					   unsigned int flags)
{
	struct tess_sb *s = TESS_SB(d->d_sb);
	struct inode *inode;
	struct tess_attr a;
	unsigned long gen;
	bool valid;
	u32 node;
	int err;

	if (flags & LOOKUP_RCU)
		return -ECHILD;
	if (tess_is_snapdir_name(dir, name))
		return d_inode(d) != NULL;
	if (tess_is_snapdir_ino(dir->i_ino))
		return tess_snapdir_revalidate(dir, name, d);
	if (READ_ONCE(d->d_time) == tess_dentry_gen(dir))
		return 1;
	/* The directory's metanode looks the name up (§9.8). When this
	 * node holds the token on the inode's record, the inode number
	 * alone: its generation is checked here, under that token, as the
	 * metanode reading the record would take it from this node (the
	 * one that made a directory through the metanode and now fills it,
	 * for every create while the dentry is revalidated through the
	 * metanode). Otherwise the metanode reads the record (it often
	 * holds it: it made the file) and this node takes no token. */
	node = tess_dir_gate(s, dir, TESS_MODE_RO);
	if (node) {
		struct tess_dirop *op = tess_dirop_new(dir, TESS_DIROP_LOOKUP,
						       name);
		struct tess_dir_reply r;
		u64 unit;
		bool by_ino;

		if (!op)
			return -ENOMEM;
		inode = d_inode(d);
		tess_lock(s);
		by_ino = !inode ||
			 tess_fs_rec_key(s->fs, inode->i_ino, &unit) >=
				 TESS_MODE_RO;
		tess_unlock(s);
		if (by_ino)
			op->flags = TESS_DIRF_NAME;
		err = tess_dir_ship(s, node, op, &r);
		kfree(op);
		if (err > 0) {
			inode = d_inode(d);
			if (r.err == -ENOENT)
				return !inode;
			if (r.err)
				return r.err;
			if (!inode || inode->i_ino != r.attr.ino)
				return 0;
			if (!by_ino) {
				if (inode->i_generation != r.attr.generation)
					return 0;
				tess_inode_set_attr(inode, &r.attr);
			} else {
				err = tess_refresh(inode);
				if (err == -ENOENT || err == -ESTALE)
					return 0;
				if (err)
					return err;
			}
			WRITE_ONCE(d->d_time, TESS_DENTRY_SHIPPED);
			return 1;
		}
		if (err < 0)
			return err;
	}
	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return err;
	gen = tess_dentry_gen(dir);
	err = TESS_RUN_RD(s, tess_fs_lookup(s->fs, dir->i_ino, name->name,
					    name->len, &a));
	tess_meta_end(s);
	inode = d_inode(d);
	if (err == -ENOENT)
		valid = !inode;
	else if (err)
		return err;
	else
		valid = inode && inode->i_ino == a.ino &&
			inode->i_generation == a.generation;
	if (valid)
		WRITE_ONCE(d->d_time, gen);
	return valid;
}

static int tess_d_revalidate(struct inode *dir, const struct qstr *name,
			     struct dentry *d, unsigned int flags)
{
	struct inode *inode;

	if (likely(dir && READ_ONCE(d->d_time) == tess_dentry_gen(dir) &&
		   !tess_is_snapdir_ino(dir->i_ino) &&
		   (name->len != sizeof(TESS_SNAPDIR_NAME) - 1 ||
		    memcmp(name->name, TESS_SNAPDIR_NAME,
			   sizeof(TESS_SNAPDIR_NAME) - 1))))
		return 1;
	inode = d_inode_rcu(d);
	if (unlikely(inode && tess_is_snapdir_ino(inode->i_ino)))
		return 1;
	return tess_d_revalidate_slow(dir, name, d, flags);
}

/* An unlinked inode is not kept in the dcache: its last dput evicts it. */
static int tess_d_delete(const struct dentry *d)
{
	struct inode *inode = d_inode(d);

	return inode && !inode->i_nlink;
}

const struct dentry_operations tess_dops = {
	.d_revalidate = tess_d_revalidate,
	.d_delete = tess_d_delete,
};
