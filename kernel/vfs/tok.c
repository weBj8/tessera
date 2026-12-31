// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tokens of a mount (§9, §11.2): pinning for local operations, acquisition
 * from the token server, and revoke handling (§9.4).
 *
 * The mount's local token table is sharded across TESS_LOCAL_TOK_BUCKETS (64)
 * independent buckets (`s->tok_buckets[b]`, guarded by `s->tok_rwsem` read +
 * `s->tok_lock[b]`). Non-metadata tokens (`Range`, `Open`, `Flock`) never
 * acquire `s->meta_rwsem`; metadata tokens synchronize with `Fs`'s lock table
 * under `s->meta_rwsem` write. Rare multi-bucket operations (`TokReport`,
 * `release_all`, `dump`, `prefetch`, `shed`, `expel`, `withdraw`) take
 * `down_write(&s->tok_rwsem)` and temporarily re-attach all 64 buckets.
 */
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/writeback.h>
#include <linux/sched/debug.h>

#include "../tessera.h"

/* ---- 64-bucket local token table management (§11.2) -------------------- */

static inline int tok_bucket_idx(u32 kt, u64 ino)
{
	int b = tess_fs_tok_bucket_of(kt, ino);

	if (unlikely(b < 0 || b >= TESS_LOCAL_TOK_BUCKETS))
		return -EINVAL;
	return b;
}

static inline void tok_event_b(struct tess_sb *s, int b)
{
	atomic_long_inc(&s->tok_ev[b]);
	if (wq_has_sleeper(&s->tok_wq[b]))
		wake_up_all(&s->tok_wq[b]);
}

static void tok_wait_b(struct tess_sb *s, int b, long ev)
{
	wait_event_timeout(s->tok_wq[b], atomic_long_read(&s->tok_ev[b]) != ev,
			   msecs_to_jiffies(tess_tp.revoke_wait_ms));
}

void tess_tok_detach_all(struct tess_sb *s)
{
	int i;

	if (!s->fs || !s->percpu_locks_init || s->tok_detached)
		return;
	down_write(&s->tok_rwsem);
	for (i = 0; i < TESS_LOCAL_TOK_BUCKETS; i++)
		s->tok_buckets[i] = tess_fs_tok_take_bucket(s->fs, i);
	s->tok_detached = true;
	up_write(&s->tok_rwsem);
}

void tess_tok_attach_all(struct tess_sb *s)
{
	int i;

	if (!s->fs || !s->percpu_locks_init || !s->tok_detached)
		return;
	down_write(&s->tok_rwsem);
	for (i = 0; i < TESS_LOCAL_TOK_BUCKETS; i++) {
		if (s->tok_buckets[i]) {
			tess_fs_tok_put_bucket(s->fs, i, s->tok_buckets[i]);
			s->tok_buckets[i] = NULL;
		}
	}
	s->tok_detached = false;
	up_write(&s->tok_rwsem);
}

void tess_tok_all_lock(struct tess_sb *s)
{
	int i;

	if (!s->percpu_locks_init)
		return;
	down_write(&s->tok_rwsem);
	if (s->tok_detached && s->fs) {
		for (i = 0; i < TESS_LOCAL_TOK_BUCKETS; i++) {
			if (s->tok_buckets[i]) {
				tess_fs_tok_put_bucket(s->fs, i,
						       s->tok_buckets[i]);
				s->tok_buckets[i] = NULL;
			}
		}
	}
}

void tess_tok_all_unlock(struct tess_sb *s)
{
	int i;

	if (!s->percpu_locks_init)
		return;
	if (s->tok_detached && s->fs) {
		for (i = 0; i < TESS_LOCAL_TOK_BUCKETS; i++)
			s->tok_buckets[i] = tess_fs_tok_take_bucket(s->fs, i);
	}
	up_write(&s->tok_rwsem);
}

int tess_tok_pin_key(struct tess_sb *s, u32 kt, u64 ino, u32 mode, long *ev)
{
	int b = tok_bucket_idx(kt, ino);
	int r;

	if (b < 0)
		return b;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	r = tess_tb_pin(s->tok_buckets[b], kt, ino, mode);
	if (ev)
		*ev = atomic_long_read(&s->tok_ev[b]);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return r;
}

int tess_tok_pin_range_key(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			   u64 end, long *ev)
{
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);
	int r;

	if (b < 0)
		return b;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	r = tess_tb_pin_range(s->tok_buckets[b], ino, mode, start, end);
	if (ev)
		*ev = atomic_long_read(&s->tok_ev[b]);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return r;
}

void tess_tok_unpin_key(struct tess_sb *s, u32 kt, u64 ino)
{
	int b = tok_bucket_idx(kt, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_unpin(s->tok_buckets[b], kt, ino);
	tok_event_b(s, b);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

void tess_tok_unpin_mode_key(struct tess_sb *s, u32 kt, u64 ino, u32 mode)
{
	int b = tok_bucket_idx(kt, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_unpin_mode(s->tok_buckets[b], kt, ino, mode);
	tok_event_b(s, b);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

void tess_tok_unpin_range_key(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			      u64 end)
{
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_unpin_range(s->tok_buckets[b], ino, mode, start, end);
	tok_event_b(s, b);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

u32 tess_tok_mode_key(struct tess_sb *s, u32 kt, u64 ino)
{
	int b = tok_bucket_idx(kt, ino);
	u32 m;

	if (b < 0)
		return 0;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	m = tess_tb_mode(s->tok_buckets[b], kt, ino);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return m;
}

u32 tess_tok_pins_key(struct tess_sb *s, u32 kt, u64 ino)
{
	int b = tok_bucket_idx(kt, ino);
	u32 p;

	if (b < 0)
		return 0;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	p = tess_tb_pins(s->tok_buckets[b], kt, ino);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return p;
}

u32 tess_tok_xpins_key(struct tess_sb *s, u32 kt, u64 ino)
{
	int b = tok_bucket_idx(kt, ino);
	u32 p;

	if (b < 0)
		return 0;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	p = tess_tb_xpins(s->tok_buckets[b], kt, ino);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return p;
}

void tess_tok_lower_key(struct tess_sb *s, u32 kt, u64 ino, u32 mode)
{
	int b = tok_bucket_idx(kt, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_lower(s->tok_buckets[b], kt, ino, mode);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

void tess_tok_seq_key(struct tess_sb *s, u32 kt, u64 ino, u64 *seq)
{
	int b = tok_bucket_idx(kt, ino);

	if (b < 0) {
		*seq = 0;
		return;
	}
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_seq(s->tok_buckets[b], kt, ino, seq);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

void tess_tok_answered_key(struct tess_sb *s, u32 kt, u64 ino, u64 ticket)
{
	int b = tok_bucket_idx(kt, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_answered(s->tok_buckets[b], kt, ino, ticket);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

u32 tess_tok_granted_key(struct tess_sb *s, u32 kt, u64 ino, u32 got, u64 seq,
			 u64 now_ms)
{
	int b = tok_bucket_idx(kt, ino);
	u32 held;

	if (b < 0)
		return 0;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	held = tess_tb_granted(s->tok_buckets[b], kt, ino, got, seq, now_ms);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	if (held)
		tess_tok_maybe_reclaim(s, 1);
	return held;
}

bool tess_tok_granted_range_key(struct tess_sb *s, u64 ino, u32 got, u64 start,
				u64 end, u64 seq, u64 now_ms,
				struct tess_brange *added)
{
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);
	u8 ok;

	added->start = 0;
	added->end = 0;
	if (b < 0)
		return false;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	ok = tess_tb_granted_range(s->tok_buckets[b], ino, got, start, end, seq,
				   now_ms, &added->start, &added->end);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	if (!ok)
		added->end = 0;
	else
		tess_tok_maybe_reclaim(s, 1);
	return ok != 0;
}

u32 tess_tok_granted_extra_key(struct tess_sb *s, u32 kt, u64 ino, u32 got,
			       u64 seq, struct tess_brange *added)
{
	int b = tok_bucket_idx(kt, ino);
	u32 held;

	added->start = 0;
	added->end = 0;
	if (b < 0)
		return 0;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	held = tess_tb_granted_extra(s->tok_buckets[b], kt, ino, got, seq,
				     &added->start, &added->end);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	if (held)
		tess_tok_maybe_reclaim(s, 1);
	return held;
}

int tess_tok_begin_revoke_key(struct tess_sb *s, u32 kt, u64 ino, bool force,
			      u64 now_ms, long *ev)
{
	int b = tok_bucket_idx(kt, ino);
	int r;

	if (b < 0)
		return b;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	r = tess_tb_begin_revoke(s->tok_buckets[b], kt, ino, force ? 1 : 0,
				 now_ms);
	if (ev)
		*ev = atomic_long_read(&s->tok_ev[b]);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return r;
}

int tess_tok_begin_revoke_range_key(struct tess_sb *s, u64 ino, u64 start,
				    u64 end, bool force, u64 now_ms, long *ev)
{
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);
	int r;

	if (b < 0)
		return b;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	r = tess_tb_begin_revoke_range(s->tok_buckets[b], ino, start, end,
				       force ? 1 : 0, now_ms);
	if (ev)
		*ev = atomic_long_read(&s->tok_ev[b]);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	return r;
}

void tess_tok_end_revoke_key(struct tess_sb *s, u32 kt, u64 ino, u32 kept,
			     bool idle, u64 ticket, u64 *seq)
{
	int b = tok_bucket_idx(kt, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_end_revoke(s->tok_buckets[b], kt, ino, kept, idle ? 1 : 0,
			   ticket, seq);
	tok_event_b(s, b);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

void tess_tok_end_revoke_range_key(struct tess_sb *s, u64 ino, u64 start,
				   u64 end, u32 kept, bool idle, u64 ticket,
				   u64 *seq)
{
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);

	if (b < 0)
		return;
	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	tess_tb_end_revoke_range(s->tok_buckets[b], ino, start, end, kept,
				 idle ? 1 : 0, ticket, seq);
	tok_event_b(s, b);
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
}

u32 tess_tok_rec_key(struct tess_sb *s, u64 ino, u64 *unit)
{
	u32 rpu = READ_ONCE(s->rec_per_unit);
	u64 u;

	if (!rpu)
		return 0;
	u = ino / rpu;
	if (unit)
		*unit = u;
	return tess_tok_mode_key(s, TESS_KEY_INOREC, u);
}

/*
 * Check statCache usability for `ino` (bit 0: InodeRec usable >= RO;
 * bit 1: full-file Range usable >= RO) without taking s->meta_rwsem.
 */
u8 tess_tok_stat_usable_fast(struct tess_sb *s, u64 ino, u64 *unit)
{
	u32 rpu = READ_ONCE(s->rec_per_unit);
	u64 u;
	u8 bits = 0;
	int br, bq;

	if (!rpu)
		return 0;
	u = ino / rpu;
	if (unit)
		*unit = u;
	br = tok_bucket_idx(TESS_KEY_INOREC, u);
	if (br >= 0) {
		down_read(&s->tok_rwsem);
		mutex_lock(&s->tok_lock[br]);
		if (tess_tb_usable(s->tok_buckets[br], TESS_KEY_INOREC, u,
				   TESS_MODE_RO))
			bits |= 1;
		mutex_unlock(&s->tok_lock[br]);
		up_read(&s->tok_rwsem);
	}
	bq = tok_bucket_idx(TESS_KEY_RANGE, ino);
	if (bq >= 0) {
		down_read(&s->tok_rwsem);
		mutex_lock(&s->tok_lock[bq]);
		if (tess_tb_usable_range(s->tok_buckets[bq], ino, TESS_MODE_RO,
					 0, U64_MAX))
			bits |= 2;
		mutex_unlock(&s->tok_lock[bq]);
		up_read(&s->tok_rwsem);
	}
	return bits;
}

/* A just-granted token is left alone this long so its requester can use it
 * once (anti-livelock), then revoked regardless. */
#define TESS_REVOKE_GRACE_MS (tess_tp.revoke_grace_ms)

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
	if (err != -EBUSY && tess_err_passes(err))
		err = -EIO;
	atomic64_inc(&s->cnt.tok_acquires);
	atomic64_add(ktime_get_ns() - t0, &s->cnt.tok_acquire_ns);
	if (!err && key_type == TESS_KEY_META && mode == TESS_MODE_XW)
		atomic64_inc(&s->cnt.barrier_xw);
	return err;
}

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
	if (!err && key_type == TESS_KEY_META && mode == TESS_MODE_XW)
		atomic64_inc(&s->cnt.barrier_xw);
	if (tess_err_passes(err))
		err = tess_tok_acquire_counted(s, key_type, ino, mode, NULL,
					       got, seq, NULL);
	return err;
}

static int test_ino(struct inode *inode, void *data);

struct ino_gen_key {
	u64 ino;
	u32 gen;
};

static int test_ino_gen(struct inode *inode, void *data)
{
	const struct ino_gen_key *k = data;

	return inode->i_ino == k->ino && inode->i_generation == k->gen;
}

/*
 * Never matches: leaves in `w->best` the inode with the highest generation
 * below those visited.
 */
static int test_ino_best(struct inode *inode, void *data)
{
	struct tess_ino_walk *w = data;

	if (inode->i_ino == w->ino &&
	    (!w->started || inode->i_generation < w->gen) &&
	    (!w->best || inode->i_generation > w->best_gen)) {
		w->best = inode;
		w->best_gen = inode->i_generation;
	}
	return 0;
}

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

struct inode *tess_icached_gen(struct tess_sb *s, u64 ino, u32 gen)
{
	struct ino_gen_key k = { .ino = ino, .gen = gen };
	struct inode *inode;

	rcu_read_lock();
	inode = find_inode_rcu(s->sb, ino, test_ino_gen, &k);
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
 * Next cached inode of number `w->ino`, or NULL: every one there is, the
 * newest generation first. An old unlinked inode and a new one that reused
 * its number can coexist in the inode cache (§10.4). Waits for one that is
 * being freed (ilookup5).
 */
struct inode *tess_icached_next(struct tess_sb *s, struct tess_ino_walk *w)
{
	for (;;) {
		struct ino_gen_key k = { .ino = w->ino };
		struct inode *inode;

		w->best = NULL;
		ilookup5(s->sb, w->ino, test_ino_best, w);
		if (!w->best)
			return NULL;
		w->started = true;
		k.gen = w->gen = w->best_gen;
		inode = ilookup5(s->sb, w->ino, test_ino_gen, &k);
		if (inode)
			return inode;
	}
}

/* tess_icached_next that never sleeps: skips inodes being made or freed. */
struct inode *tess_icached_rcu_next(struct tess_sb *s, struct tess_ino_walk *w)
{
	for (;;) {
		struct inode *inode;

		rcu_read_lock();
		w->best = NULL;
		find_inode_rcu(s->sb, w->ino, test_ino_best, w);
		if (!w->best) {
			rcu_read_unlock();
			return NULL;
		}
		w->started = true;
		w->gen = w->best_gen;
		inode = igrab(w->best);
		rcu_read_unlock();
		if (!inode)
			continue;
		if (!(inode_state_read_once(inode) & I_NEW))
			return inode;
		iput(inode);
	}
}

static void range_added(struct tess_sb *s, u64 ino, const struct tess_brange *a)
{
	struct tess_ino_walk w = { .ino = ino };
	struct inode *inode;
	loff_t lo, hi;

	if (!a->end)
		return;
	tess_range_gone_ino(s, ino);
	lo = min_t(u64, a->start, LLONG_MAX);
	hi = min_t(u64, a->end, LLONG_MAX) - 1;
	while ((inode = tess_icached_rcu_next(s, &w))) {
		WRITE_ONCE(TESS_I(inode)->size_fresh, false);
		if (lo <= hi &&
		    invalidate_inode_pages2_range(inode->i_mapping,
						  lo >> PAGE_SHIFT,
						  hi >> PAGE_SHIFT))
			pr_warn_ratelimited("tessera: inode %llu: cached pages of bytes newly held not dropped\n",
					    ino);
		iput(inode);
	}
}

void tess_range_granted(struct tess_sb *s, u64 ino, u32 got, u64 seq)
{
	struct tess_brange added;

	tess_tok_granted_range_key(s, ino, got, 0, U64_MAX, seq, tess_now_ms(),
				   &added);
	range_added(s, ino, &added);
}

static inline bool tess_key_is_barrier(u32 key_type, u64 ino)
{
	return key_type == TESS_KEY_META;
}

/* Filter out candidate prefetch keys already held locally (per-bucket lock). */
static void tok_filter_extras(struct tess_sb *s, struct tess_tok_extra *x,
			      u32 min_mode)
{
	u32 i, out = 0;

	for (i = 0; x && i < x->n; i++) {
		if (tess_tok_mode_key(s, x->type[i], x->ino[i]) >= min_mode)
			continue;
		if (out != i) {
			x->type[out] = x->type[i];
			x->ino[out] = x->ino[i];
			x->mode[out] = x->mode[i];
		}
		out++;
	}
	if (x)
		x->n = out;
}

/* Install extras granted with an acquire; caller holds s->meta_rwsem write. */
static void tok_install_extras_locked(struct tess_sb *s,
				      struct tess_tok_extra *x)
{
	u32 i;

	for (i = 0; x && i < x->n; i++) {
		u32 held = tess_tok_granted_extra_key(s, x->type[i], x->ino[i],
						      x->mode[i], x->seq[i],
						      &x->added[i]);
		if (tess_key_is_meta(x->type[i]))
			tess_fs_meta_tok_changed(s->fs, x->type[i], x->ino[i],
						 held);
	}
}

/* Install non-barrier extras granted with an acquire under shared meta_rwsem. */
static void tok_install_extras_rd(struct tess_sb *s,
				  struct tess_tok_extra *x)
{
	u32 i;

	for (i = 0; x && i < x->n; i++) {
		u32 held = tess_tok_granted_extra_key(s, x->type[i], x->ino[i],
						      x->mode[i], x->seq[i],
						      &x->added[i]);
		if (tess_key_is_meta(x->type[i]) &&
		    !tess_key_is_barrier(x->type[i], x->ino[i]))
			tess_fs_meta_tok_grant_c(s->fs, x->type[i], x->ino[i],
						 held);
	}
}

/* Drop stale page-cache pages for newly-granted Range extras; unlocked. */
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
	int b = tok_bucket_idx(key_type, ino);
	bool meta = tess_key_is_meta(key_type) != 0;
	bool barrier = tess_key_is_barrier(key_type, ino);
	u32 i;

	if (b < 0)
		return b;
	for (i = 0; x && i < x->n && !barrier; i++)
		if (tess_key_is_barrier(x->type[i], x->ino[i]))
			barrier = true;
	for (;;) {
		u32 got;
		u64 seq;
		long ev;
		int r, err;

		if (READ_ONCE(s->expelled))
			return -EIO;
		if (meta && barrier) {
			tess_lock(s);
			r = tess_tok_pin_key(s, key_type, ino, mode, &ev);
			if (r == TESS_TOK_PINNED) {
				u32 held = tess_tok_mode_key(s, key_type, ino);

				tess_fs_meta_tok_changed(s->fs, key_type, ino,
							 held);
			}
			tess_unlock(s);
		} else if (meta) {
			unsigned int nofs = tess_rd_lock(s);

			r = tess_tok_pin_key(s, key_type, ino, mode, &ev);
			if (r == TESS_TOK_PINNED) {
				u32 held = tess_tok_mode_key(s, key_type, ino);

				tess_fs_meta_tok_grant_c(s->fs, key_type, ino,
							 held);
			}
			tess_rd_unlock(s, nofs);
		} else {
			r = tess_tok_pin_key(s, key_type, ino, mode, &ev);
		}
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait_b(s, b, ev);
			continue;
		}
		{
			u32 xn = 0;

			tok_inflight_begin(s);
			err = tok_acquire_x(s, key_type, ino, mode, x, &got,
					    &seq);
			if (meta || (x && x->n)) {
				unsigned int nofs = 0;

				if (barrier) {
					tess_lock(s);
					tok_install_extras_locked(s, x);
				} else {
					nofs = tess_rd_lock(s);
					tok_install_extras_rd(s, x);
				}
				if (x) {
					xn = x->n;
					x->n = 0;
				}
				if (!err && key_type == TESS_KEY_RANGE) {
					struct tess_brange added = { 0, 0 };

					tess_tok_granted_range_key(
						s, ino, got, 0, U64_MAX, seq,
						tess_now_ms(), &added);
					tok_inflight_end(s);
					if (barrier)
						tess_unlock(s);
					else
						tess_rd_unlock(s, nofs);
					tok_extras_added(s, x, xn);
					range_added(s, ino, &added);
					continue;
				}
				if (!err) {
					u32 held = tess_tok_granted_key(
						s, key_type, ino, got, seq,
						tess_now_ms());
					if (meta) {
						if (barrier)
							tess_fs_meta_tok_changed(
								s->fs, key_type,
								ino, held);
						else
							tess_fs_meta_tok_grant_c(
								s->fs, key_type,
								ino, held);
					}
				}
				tok_inflight_end(s);
				if (barrier)
					tess_unlock(s);
				else
					tess_rd_unlock(s, nofs);
				tok_extras_added(s, x, xn);
			} else {
				if (!err && key_type == TESS_KEY_RANGE) {
					struct tess_brange added = { 0, 0 };

					tess_tok_granted_range_key(
						s, ino, got, 0, U64_MAX, seq,
						tess_now_ms(), &added);
					tok_inflight_end(s);
					range_added(s, ino, &added);
					continue;
				}
				if (!err)
					tess_tok_granted_key(s, key_type, ino,
							     got, seq,
							     tess_now_ms());
				tok_inflight_end(s);
			}
			if (err)
				return err;
		}
	}
}

int tess_tok_get(struct tess_sb *s, u32 key_type, u64 ino, u32 mode)
{
	int b;
	bool meta, barrier;

	if (key_type == TESS_KEY_RANGE) {
		struct tess_brange added;

		return tess_range_tok_get(s, ino, mode, 0, U64_MAX, &added);
	}
	b = tok_bucket_idx(key_type, ino);
	if (b < 0)
		return b;
	meta = tess_key_is_meta(key_type) != 0;
	barrier = tess_key_is_barrier(key_type, ino);
	for (;;) {
		u32 got;
		u64 seq;
		long ev;
		int r, err;

		if (READ_ONCE(s->expelled))
			return -EIO;
		if (meta && barrier) {
			tess_lock(s);
			r = tess_tok_pin_key(s, key_type, ino, mode, &ev);
			if (r == TESS_TOK_PINNED) {
				u32 held = tess_tok_mode_key(s, key_type, ino);

				tess_fs_meta_tok_changed(s->fs, key_type, ino,
							 held);
			}
			tess_unlock(s);
		} else if (meta) {
			unsigned int nofs = tess_rd_lock(s);

			r = tess_tok_pin_key(s, key_type, ino, mode, &ev);
			if (r == TESS_TOK_PINNED) {
				u32 held = tess_tok_mode_key(s, key_type, ino);

				tess_fs_meta_tok_grant_c(s->fs, key_type, ino,
							 held);
			}
			tess_rd_unlock(s, nofs);
		} else {
			r = tess_tok_pin_key(s, key_type, ino, mode, &ev);
		}
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait_b(s, b, ev);
			continue;
		}
		tok_inflight_begin(s);
		err = tess_tok_acquire_counted(s, key_type, ino, mode, NULL,
					       &got, &seq, NULL);
		if (err) {
			tok_inflight_end(s);
			return err;
		}
		if (meta && barrier) {
			u32 held;

			tess_lock(s);
			held = tess_tok_granted_key(s, key_type, ino, got, seq,
						    tess_now_ms());
			tess_fs_meta_tok_changed(s->fs, key_type, ino, held);
			tok_inflight_end(s);
			tess_unlock(s);
		} else if (meta) {
			unsigned int nofs = tess_rd_lock(s);
			u32 held;

			held = tess_tok_granted_key(s, key_type, ino, got, seq,
						    tess_now_ms());
			tess_fs_meta_tok_grant_c(s->fs, key_type, ino, held);
			tok_inflight_end(s);
			tess_rd_unlock(s, nofs);
		} else {
			tess_tok_granted_key(s, key_type, ino, got, seq,
					     tess_now_ms());
			tok_inflight_end(s);
		}
	}
}

/* Zero-meta_rwsem Range token acquire/pin (§11.2). */
int tess_range_tok_get(struct tess_sb *s, u64 ino, u32 mode, u64 start,
		       u64 end, struct tess_brange *added)
{
	struct tess_brange want = { start, end }, got_r, gained;
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);

	added->start = 0;
	added->end = 0;
	if (b < 0)
		return b;
	for (;;) {
		u32 got;
		u64 seq;
		long ev;
		int r, err;

		if (READ_ONCE(s->expelled))
			return -EIO;
		if (mode == TESS_MODE_XW)
			tess_range_ro_drop_ino(s, ino);
		r = tess_tok_pin_range_key(s, ino, mode, start, end, &ev);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait_b(s, b, ev);
			continue;
		}
		tok_inflight_begin(s);
		err = tess_tok_acquire_counted(s, TESS_KEY_RANGE, ino, mode,
					       &want, &got, &seq, &got_r);
		if (err) {
			tok_inflight_end(s);
			return err;
		}
		gained.end = 0;
		tess_tok_granted_range_key(s, ino, got, got_r.start, got_r.end,
					   seq, tess_now_ms(), &gained);
		tok_inflight_end(s);
		range_added(s, ino, &gained);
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

int tess_range_tok_get_or_ship(struct tess_sb *s, u64 ino, u32 *node)
{
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);

	if (b < 0)
		return b;
	for (;;) {
		struct tess_brange got_r = TESS_BRANGE_FULL, gained;
		u32 got = 0;
		u64 seq = 0;
		long ev;
		int r, err;

		if (READ_ONCE(s->expelled))
			return -EIO;
		r = tess_tok_pin_range_key(s, ino, TESS_MODE_RO, 0, U64_MAX,
					   &ev);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tok_wait_b(s, b, ev);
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
			if (err != -EBUSY && tess_err_passes(err))
				err = -EIO;
			return err;
		}
		gained.end = 0;
		tess_tok_granted_range_key(s, ino, got, got_r.start, got_r.end,
					   seq, tess_now_ms(), &gained);
		tok_inflight_end(s);
		range_added(s, ino, &gained);
	}
}

void tess_range_tok_put(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			u64 end)
{
	tess_tok_unpin_range_key(s, ino, mode, start, end);
}

void tess_tok_put(struct tess_sb *s, u32 key_type, u64 ino)
{
	tess_tok_unpin_key(s, key_type, ino);
}

void tess_tok_put_mode(struct tess_sb *s, u32 key_type, u64 ino, u32 mode)
{
	tess_tok_unpin_mode_key(s, key_type, ino, mode);
}

/* ---- per-operation metadata token sets (TESS_RUN) ---------------------- */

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

void tess_tokset_used(struct tess_sb *s, struct tess_tokset *ts)
{
	int i;

	for (i = 0; ts && i < ts->n; i++) {
		int b = tok_bucket_idx(ts->e[i].key_type, ts->e[i].ino);

		if (b < 0)
			continue;
		down_read(&s->tok_rwsem);
		mutex_lock(&s->tok_lock[b]);
		tess_tb_touch(s->tok_buckets[b], ts->e[i].key_type,
			      ts->e[i].ino);
		mutex_unlock(&s->tok_lock[b]);
		up_read(&s->tok_rwsem);
	}
}

/* Acquire a metadata token; caller holds s->meta_rwsem write (dropped while waiting). */
static int tok_fetch(struct tess_sb *s, u32 key_type, u64 ino, u32 mode)
{
	struct tess_tok_extra *x = NULL;
	u32 got, held;
	u64 seq;
	int err;

	if (key_type == TESS_KEY_INOREC) {
		x = kmalloc(sizeof(*x), GFP_NOFS);
		if (x) {
			x->n = mode == TESS_MODE_RO ?
				tess_fs_tok_prefetch_ro_inorec(
					s->fs, ino, x->type, x->ino, x->mode,
					TESS_TOK_PREFETCH) :
				tess_fs_tok_prefetch(
					s->fs, ino, x->type, x->ino, x->mode,
					TESS_TOK_PREFETCH,
					!tess_dir_serving());
			tok_filter_extras(s, x, mode);
		}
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
	tok_install_extras_locked(s, x);
	kfree(x);
	if (!err) {
		held = tess_tok_granted_key(s, key_type, ino, got, seq,
					    tess_now_ms());
		if (tess_key_is_meta(key_type))
			tess_fs_meta_tok_changed(s->fs, key_type, ino, held);
	}
	tok_inflight_end(s);
	return err;
}

/* Acquire a non-barrier metadata token; caller holds s->meta_rwsem read. */
static int tok_fetch_rd(struct tess_sb *s, u32 key_type, u64 ino, u32 mode,
			unsigned int *nofsp)
{
	struct tess_tok_extra *x = NULL;
	u32 got, held;
	u64 seq;
	int err;

	if (key_type == TESS_KEY_INOREC) {
		x = kmalloc(sizeof(*x), GFP_NOFS);
		if (x) {
			x->n = mode == TESS_MODE_RO ?
				tess_fs_tok_prefetch_ro_inorec(
					s->fs, ino, x->type, x->ino, x->mode,
					TESS_TOK_PREFETCH) :
				tess_fs_tok_prefetch(
					s->fs, ino, x->type, x->ino, x->mode,
					TESS_TOK_PREFETCH,
					!tess_dir_serving());
			tok_filter_extras(s, x, mode);
		}
	}
	tok_inflight_begin(s);
	tess_rd_unlock(s, *nofsp);
	if (READ_ONCE(s->expelled)) {
		err = -EIO;
		if (x)
			x->n = 0;
	} else {
		err = tok_acquire_x(s, key_type, ino, mode, x, &got, &seq);
	}
	*nofsp = tess_rd_lock(s);
	tok_install_extras_rd(s, x);
	kfree(x);
	if (!err) {
		held = tess_tok_granted_key(s, key_type, ino, got, seq,
					    tess_now_ms());
		if (tess_key_is_meta(key_type))
			tess_fs_meta_tok_grant_c(s->fs, key_type, ino, held);
	}
	tok_inflight_end(s);
	return err;
}

int tess_tok_open_once(struct tess_sb *s, u64 ino, u32 mode, u32 *got,
		       u64 *seq)
{
	struct tess_tok_extra *x = NULL;
	unsigned int nofs;
	int err;

	if (ino == READ_ONCE(s->ship_ino))
		x = kmalloc(sizeof(*x), GFP_NOFS);
	if (!x)
		return tess_tok_acquire_once(0, s->fs_id, TESS_KEY_OPEN, ino,
					     mode, NULL, got, seq, NULL);
	nofs = tess_rd_lock(s);
	x->n = tess_fs_tok_prefetch_shipped(s->fs, ino, x->type, x->ino,
					    x->mode, TESS_TOK_PREFETCH);
	tok_filter_extras(s, x, TESS_MODE_RO);
	tok_inflight_begin(s);
	tess_rd_unlock(s, nofs);
	err = tess_tok_acquire_with_once(0, s->fs_id, TESS_KEY_OPEN, ino, mode,
					 x, got, seq);
	nofs = tess_rd_lock(s);
	tok_install_extras_rd(s, x);
	tok_inflight_end(s);
	tess_rd_unlock(s, nofs);
	kfree(x);
	return err;
}

int tess_tok_open_ro_once(struct tess_sb *s, u64 dir_ino, u64 ino, u32 *got,
			  u64 *seq)
{
	struct tess_tok_extra *x;
	unsigned int nofs;
	u32 xn;
	int err;

	if (ino == READ_ONCE(s->ship_ino))
		return tess_tok_open_once(s, ino, TESS_MODE_RO, got, seq);
	x = kmalloc(sizeof(*x), GFP_NOFS);
	if (!x)
		return tess_tok_acquire_once(0, s->fs_id, TESS_KEY_OPEN, ino,
					     TESS_MODE_RO, NULL, got, seq,
					     NULL);
	nofs = tess_rd_lock(s);
	x->n = tess_fs_tok_prefetch_ro_open(s->fs, dir_ino, ino, x->type,
					    x->ino, x->mode,
					    TESS_TOK_PREFETCH);
	tok_filter_extras(s, x, TESS_MODE_RO);
	tok_inflight_begin(s);
	tess_rd_unlock(s, nofs);
	err = tess_tok_acquire_with_once(0, s->fs_id, TESS_KEY_OPEN, ino,
					 TESS_MODE_RO, x, got, seq);
	nofs = tess_rd_lock(s);
	tok_install_extras_rd(s, x);
	xn = x->n;
	tok_inflight_end(s);
	tess_rd_unlock(s, nofs);
	tok_extras_added(s, x, xn);
	kfree(x);
	return err;
}

int tess_tok_get_or_ship(struct tess_sb *s, u64 dir, u32 mode, u32 *node)
{
	u32 got = 0;
	u64 seq = 0;
	int err;

	if (tess_tok_mode_key(s, TESS_KEY_INOOBJ, dir) >= mode)
		return 0;
	tok_inflight_begin(s);
	if (READ_ONCE(s->expelled))
		err = -EIO;
	else
		err = tess_tok_acquire_ship(s->fs_id, TESS_KEY_INOOBJ, dir, mode,
					    &got, &seq, NULL);
	if (!err) {
		unsigned int nofs = tess_rd_lock(s);
		u32 held;

		held = tess_tok_granted_key(s, TESS_KEY_INOOBJ, dir, got, seq,
					    tess_now_ms());
		tess_fs_meta_tok_grant_c(s->fs, TESS_KEY_INOOBJ, dir, held);
		tok_inflight_end(s);
		tess_rd_unlock(s, nofs);
	} else {
		tok_inflight_end(s);
	}
	if (err == TESS_ESHIP) {
		*node = (u32)seq;
		return 1;
	}
	return err;
}

/* Pin a metadata token in `mode`, acquiring it first if needed; mount locked. */
static int tok_pin(struct tess_sb *s, const struct tess_tokent *e)
{
	int b = tok_bucket_idx(e->key_type, e->ino);

	if (b < 0)
		return b;
	for (;;) {
		long ev;
		int r;

		r = tess_mount_refuses(s, tess_want(e->mode));
		if (r)
			return r;
		r = tess_tok_pin_key(s, e->key_type, e->ino, e->mode, &ev);
		if (r == TESS_TOK_PINNED) {
			if (tess_key_is_meta(e->key_type)) {
				u32 held = tess_tok_mode_key(s, e->key_type,
							     e->ino);
				tess_fs_meta_tok_changed(s->fs, e->key_type,
							 e->ino, held);
			}
			return 0;
		}
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tess_unlock(s);
			tok_wait_b(s, b, ev);
			tess_lock(s);
			continue;
		}
		r = tok_fetch(s, e->key_type, e->ino, e->mode);
		if (r)
			return r;
	}
}

static int tess_tok_need_key(struct tess_sb *s, struct tess_tokset **tsp,
			     u32 key_type, u64 ino, u32 mode)
{
	struct tess_tokset *ts = *tsp;
	struct tess_tokent *e;
	int i, j, c = 1, err;

	if (!ts) {
		ts = kzalloc(sizeof(*ts), GFP_NOFS);
		if (ts) {
			ts->task = current;
			ts->since = jiffies;
			spin_lock(&s->toksets_lock);
			list_add(&ts->link, &s->toksets);
			spin_unlock(&s->toksets_lock);
		}
		*tsp = ts;
	}
	for (i = 0; ts && i < ts->n; i++) {
		c = tokent_cmp(&ts->e[i], key_type, ino);
		if (c >= 0)
			break;
	}
	if (!ts || (c && ts->n == TESS_TOKSET_MAX)) {
		struct tess_tokent tmp = {
			.ino = ino,
			.key_type = key_type,
			.mode = mode,
		};

		err = tok_pin(s, &tmp);
		if (!err)
			tess_tok_unpin_key(s, key_type, ino);
		return err;
	}
	e = &ts->e[i];
	if (c) {
		memmove(e + 1, e, (ts->n - i) * sizeof(*e));
		ts->n++;
		*e = (struct tess_tokent){ .key_type = key_type, .ino = ino };
	}
	if (e->pinned) {
		tess_tok_unpin_key(s, e->key_type, e->ino);
		e->pinned = false;
	}
	e->mode = max_t(u8, e->mode, mode);
	for (j = i + 1; j < ts->n; j++) {
		if (ts->e[j].pinned) {
			tess_tok_unpin_key(s, ts->e[j].key_type, ts->e[j].ino);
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

int tess_tok_need(struct tess_sb *s, struct tess_tokset **tsp)
{
	u32 key_type, mode;
	u64 ino;

	if (!tess_fs_want_tok(s->fs, &key_type, &ino, &mode))
		return -EIO;
	return tess_tok_need_key(s, tsp, key_type, ino, mode);
}

/* Pin a metadata token under shared s->meta_rwsem (falls back to write for barrier). */
static int tok_pin_rd(struct tess_sb *s, const struct tess_tokent *e,
		      unsigned int *nofsp)
{
	int b = tok_bucket_idx(e->key_type, e->ino);

	if (b < 0)
		return b;
	if (tess_key_is_barrier(e->key_type, e->ino)) {
		int err;

		tess_rd_unlock(s, *nofsp);
		tess_lock(s);
		err = tok_pin(s, e);
		tess_unlock(s);
		*nofsp = tess_rd_lock(s);
		return err;
	}
	for (;;) {
		long ev;
		int r;

		r = tess_mount_refuses(s, tess_want(e->mode));
		if (r)
			return r;
		r = tess_tok_pin_key(s, e->key_type, e->ino, e->mode, &ev);
		if (r == TESS_TOK_PINNED) {
			if (tess_key_is_meta(e->key_type)) {
				u32 held = tess_tok_mode_key(s, e->key_type,
							     e->ino);
				tess_fs_meta_tok_grant_c(s->fs, e->key_type,
							 e->ino, held);
			}
			return 0;
		}
		if (r < 0)
			return r;
		if (r == TESS_TOK_REVOKING) {
			tess_rd_unlock(s, *nofsp);
			tok_wait_b(s, b, ev);
			*nofsp = tess_rd_lock(s);
			continue;
		}
		r = tok_fetch_rd(s, e->key_type, e->ino, e->mode, nofsp);
		if (r)
			return r;
	}
}

static int tess_tok_need_key_rd(struct tess_sb *s, struct tess_tokset **tsp,
				u32 key_type, u64 ino, u32 mode,
				unsigned int *nofsp)
{
	struct tess_tokset *ts = *tsp;
	struct tess_tokent *e;
	int i, j, c = 1, err;

	if (!ts) {
		ts = kzalloc(sizeof(*ts), GFP_NOFS);
		if (ts) {
			ts->task = current;
			ts->since = jiffies;
			spin_lock(&s->toksets_lock);
			list_add(&ts->link, &s->toksets);
			spin_unlock(&s->toksets_lock);
		}
		*tsp = ts;
	}
	for (i = 0; ts && i < ts->n; i++) {
		c = tokent_cmp(&ts->e[i], key_type, ino);
		if (c >= 0)
			break;
	}
	if (!ts || (c && ts->n == TESS_TOKSET_MAX)) {
		struct tess_tokent tmp = {
			.ino = ino,
			.key_type = key_type,
			.mode = mode,
		};

		err = tok_pin_rd(s, &tmp, nofsp);
		if (!err)
			tess_tok_unpin_key(s, key_type, ino);
		return err;
	}
	e = &ts->e[i];
	if (c) {
		memmove(e + 1, e, (ts->n - i) * sizeof(*e));
		ts->n++;
		*e = (struct tess_tokent){ .key_type = key_type, .ino = ino };
	}
	if (e->pinned) {
		tess_tok_unpin_key(s, e->key_type, e->ino);
		e->pinned = false;
	}
	e->mode = max_t(u8, e->mode, mode);
	for (j = i + 1; j < ts->n; j++) {
		if (ts->e[j].pinned) {
			tess_tok_unpin_key(s, ts->e[j].key_type, ts->e[j].ino);
			ts->e[j].pinned = false;
		}
	}
	for (j = i; j < ts->n; j++) {
		err = tok_pin_rd(s, &ts->e[j], nofsp);
		if (err)
			return err;
		ts->e[j].pinned = true;
	}
	return 0;
}

int tess_tok_need_op(struct tess_sb *s, struct tess_op *op,
		     struct tess_tokset **tsp, unsigned int *nofsp)
{
	u32 key_type, mode;
	u64 ino;

	if (!tess_op_want_tok(op, &key_type, &ino, &mode))
		return -EIO;
	return tess_tok_need_key_rd(s, tsp, key_type, ino, mode, nofsp);
}

void tess_tokset_done(struct tess_sb *s, struct tess_tokset *ts)
{
	int i;

	for (i = 0; i < ts->n; i++)
		if (ts->e[i].pinned)
			tess_tok_unpin_key(s, ts->e[i].key_type, ts->e[i].ino);
	spin_lock(&s->toksets_lock);
	list_del(&ts->link);
	spin_unlock(&s->toksets_lock);
	kfree(ts);
}

void tess_pins_report(struct tess_sb *s, u32 key_type, u64 ino)
{
	struct tess_tokset *ts;
	int i;

	spin_lock(&s->toksets_lock);
	list_for_each_entry(ts, &s->toksets, link) {
		for (i = 0; i < ts->n; i++)
			if (ts->e[i].pinned && !tokent_cmp(&ts->e[i], key_type, ino))
				break;
		if (i == ts->n)
			continue;
		pr_warn("tessera: key %u/%llu pinned by pid %d (%s) for %u ms, %d keys:\n",
			key_type, ino, task_pid_nr(ts->task), ts->task->comm,
			jiffies_to_msecs(jiffies - ts->since), ts->n);
		sched_show_task(ts->task);
	}
	spin_unlock(&s->toksets_lock);
}

int tess_meta_begin(struct tess_sb *s, u32 mode)
{
	int err = tess_mount_refuses(s, tess_want(mode));

	if (err)
		return err;
	tess_lock(s);
	return 0;
}

void tess_meta_end(struct tess_sb *s)
{
	tess_unlock(s);
}

int tess_meta_begin_concurrent(struct tess_sb *s, u32 mode, unsigned int *nofsp)
{
	int err = tess_mount_refuses(s, tess_want(mode));

	if (err)
		return err;
	*nofsp = tess_rd_lock(s);
	return 0;
}

void tess_meta_end_concurrent(struct tess_sb *s, unsigned int nofs)
{
	tess_rd_unlock(s, nofs);
}

void tess_mount_register(struct tess_sb *s)
{
	mutex_lock(&tm.mounts_lock);
	list_add(&s->list, &tm.mounts);
	mutex_unlock(&tm.mounts_lock);
}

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

/*
 * Wait until a Range token's bytes may be revoked and mark it revoking on its
 * local bucket WITHOUT taking s->meta_rwsem (§11.2).
 */
static u32 begin_revoke_range(struct tess_sb *s, const struct tess_revoke_req *q)
{
	u64 ino = q->key_ino;
	int b = tok_bucket_idx(TESS_KEY_RANGE, ino);
	unsigned long start = jiffies;
	bool reported = false;

	if (b < 0)
		return TESS_MODE_NL;
	for (;;) {
		bool force = time_after(jiffies, start +
					msecs_to_jiffies(TESS_REVOKE_GRACE_MS));
		long ev;
		int r;

		tess_range_ro_drop_ino(s, ino);
		r = tess_tok_begin_revoke_range_key(s, ino, q->rstart, q->rend,
						    force, tess_now_ms(), &ev);
		if (r >= 0)
			return r;
		if (!reported && time_after(jiffies, start + 20 * HZ)) {
			pr_warn("tessera: revoke of range %llu waits 20 s for its users\n",
				ino);
			reported = true;
		}
		tok_wait_b(s, b, ev);
	}
}

/*
 * A metadata token is given up only when no read asked for under it is
 * queued or running (§9.4): a unit in the cache implies its token, and a
 * read that ended after the token went would install a unit no token
 * covers. The queued reads run here, under the mount lock; those running
 * without it (tess_drain_reads) are waited for. Mount locked, dropped
 * while it waits.
 */
static int revoke_wait_reads(struct tess_sb *s, struct tess_revoke_req *q)
{
	int err = 0;

	while (!READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
	       tess_fs_tok_reads_pending(s->fs, q->key_type, q->key_ino)) {
		int gen;

		err = tess_drain(s);
		if (err || !tess_fs_tok_reads_pending(s->fs, q->key_type,
						      q->key_ino))
			break;
		tess_revoke_at(q, "waiting for metadata reads under the token");
		gen = atomic_read(&s->rd_gen);
		tess_unlock(s);
		wait_event_timeout(s->rd_wq,
				   atomic_read(&s->rd_gen) != gen ||
				   READ_ONCE(s->expelled) ||
				   READ_ONCE(s->withdrawn), HZ);
		tess_lock(s);
	}
	return err;
}

/*
 * Wait until a metadata token may be revoked and mark it revoking; returns
 * the held mode with s->meta_rwsem held for write.
 */
static u32 begin_revoke_meta(struct tess_sb *s, const struct tess_revoke_req *q)
{
	u32 key_type = q->key_type;
	u64 ino = q->key_ino;
	int b = tok_bucket_idx(key_type, ino);
	unsigned long start = jiffies;
	bool reported = false;
	char why[48];
	int r;

	if (b < 0) {
		tess_lock(s);
		return TESS_MODE_NL;
	}
	/*
	 * Wait for the key's bucket state (pins / fresh / hold / active
	 * revoke) under `s->tok_lock[b]` ONLY — without taking `s->meta_rwsem`
	 * on every retry. Once ready, take `s->meta_rwsem` write ONCE to
	 * serialize against concurrent metadata grants (`tok_fetch`) and drain
	 * shared `&Fs` readers:
	 *  - If the key was absent (`TESS_MODE_NL`) outside `s->meta_rwsem`,
	 *    no `revoking` flag was set in bucket `b`, so re-run
	 *    `tess_tok_begin_revoke_key` under `s->meta_rwsem` write in case a
	 *    concurrent `tok_fetch` installed a grant while we waited.
	 *  - If the key was held (`RO`/`XW`), `revoking` is already set in
	 *    bucket `b`, but a concurrent `tok_fetch` holding `s->meta_rwsem`
	 *    could have upgraded `RO -> XW` right before we took `s->meta_rwsem`:
	 *    re-read the live mode under `s->meta_rwsem` write so an `XW`
	 *    upgrade is never misclassified as `RO` and skipped from commit.
	 */
	for (;;) {
		bool force = time_after(jiffies, start +
					msecs_to_jiffies(TESS_REVOKE_GRACE_MS));
		long ev;

		r = tess_tok_begin_revoke_key(s, key_type, ino, force,
					      tess_now_ms(), &ev);
		if (r < 0) {
			if (!reported && time_after(jiffies, start + 20 * HZ)) {
				pr_warn("tessera: revoke of key %u/%llu waits 20 s for its users\n",
					key_type, ino);
				tess_lock(s);
				tess_tok_all_lock(s);
				tess_fs_tok_dump(s->fs);
				tess_tok_all_unlock(s);
				tess_pins_report(s, key_type, ino);
				tess_unlock(s);
				reported = true;
			}
			tok_wait_b(s, b, ev);
			continue;
		}
		if (reported) {
			tess_lock(s);
		} else {
			snprintf(why, sizeof(why), "revoke of key %u/%llu",
				 key_type, ino);
			tess_lock_reporting(s, why, start + 20 * HZ);
		}
		if (r == TESS_MODE_NL) {
			r = tess_tok_begin_revoke_key(s, key_type, ino, force,
						      tess_now_ms(), &ev);
			if (r < 0) {
				tess_unlock(s);
				tok_wait_b(s, b, ev);
				continue;
			}
		} else {
			u32 live = tess_tok_mode_key(s, key_type, ino);

			if (live > (u32)r)
				r = (int)live;
		}
		tess_fs_meta_tok_revoking(s->fs, key_type, ino);
		return (u32)r;
	}
}

void tess_handle_revoke(struct tess_sb *s, struct tess_revoke_req *q,
			u32 *kept, u64 *seq)
{
	u32 held, keep;
	bool forget = false;

	if (q->key_type == TESS_KEY_FLOCK || q->key_type == TESS_KEY_OPEN) {
		tess_revoke_at(q, "flock or open token");
		tess_flock_revoke(s, q, kept, seq);
		return;
	}
	atomic64_inc(&s->cnt.tok_revokes);

	if (tess_key_is_meta(q->key_type)) {
		struct tess_meta_revoke_sm sm;
		struct tess_meta_revoke_input inp = {};
		struct tess_meta_revoke_action act = {};
		bool locked = false;

		tess_revoke_sm_init(&sm, q->key_type, q->mode);
		if (q->key_type == TESS_KEY_META && !READ_ONCE(s->expelled)) {
			tess_lock(s);
			inp.has_missed = tess_fs_has_missed(s->fs) &&
				tess_tok_mode_key(s, TESS_KEY_META, 0) !=
					TESS_MODE_NL;
			tess_unlock(s);
		}
		for (;;) {
			inp.expelled = READ_ONCE(s->expelled) ? 1 : 0;
			inp.withdrawn = READ_ONCE(s->withdrawn) ? 1 : 0;
			inp.committing_other = (READ_ONCE(s->committing) &&
						s->commit_starter != current) ? 1 : 0;
			if (locked) {
				inp.needs_commit = tess_fs_revoke_needs_commit(
					s->fs, q->key_type, q->key_ino) ? 1 : 0;
				inp.alloc_dirty =
					(q->key_type == TESS_KEY_ALLOC ||
					 q->key_type == TESS_KEY_INOALLOC) &&
					tess_fs_alloc_region_dirty(
						s->fs, q->key_type, q->key_ino)
					? 1 : 0;
			}
			tess_revoke_sm_next(&sm, &inp, &act);
			inp.last_err = 0;
			inp.checkpoint_done = 0;

			switch (act.step) {
			case TESS_REV_DRAIN_MISSED:
				tess_revoke_at(q, "draining missed-copy marks");
				tess_queue(TESS_WORK_COMMIT, &s->commit_work);
				tess_waits(TESS_WORK_COMMIT);
				flush_work(&s->commit_work);
				tess_goes(TESS_WORK_COMMIT);
				break;
			case TESS_REV_BEGIN:
				tess_revoke_at(q, "waiting for meta_rwsem or the token's users");
				held = begin_revoke_meta(s, q);
				locked = true;
				inp.held = held;
				break;
			case TESS_REV_WAIT_COMMIT:
			case TESS_REV_RETRY_WAIT_COMMIT:
				tess_revoke_at(q, "waiting for in-flight commit");
				tess_unlock(s);
				tess_wait_event(TESS_WORK_LOG, s->jnl_wq,
						!READ_ONCE(s->committing) ||
						READ_ONCE(s->expelled));
				tess_lock(s);
				break;
			case TESS_REV_CHECKPOINT_KEY: {
				bool done = false;

				tess_revoke_at(q, "checkpointing");
				inp.last_err = TESS_RUN(
					s, tess_fs_checkpoint_key(s->fs,
								  q->key_type,
								  q->key_ino,
								  &done));
				inp.checkpoint_done = done ? 1 : 0;
				break;
			}
			case TESS_REV_COMMIT_UNLOCKED:
				tess_revoke_at(q, "committing the journal");
				inp.last_err = tess_commit_revoke_unlocked(s);
				break;
			case TESS_REV_SYNC_CHECKPOINT:
				inp.last_err = TESS_RUN(
					s, tess_fs_sync_revoke(s->fs));
				tess_revoke_at(q, "checkpointing");
				if (!inp.last_err)
					inp.last_err = TESS_RUN(
						s, tess_fs_checkpoint(s->fs));
				break;
			case TESS_REV_REPORT_ALLOC:
				tess_revoke_at(q, "reporting region counts");
				tess_unlock(s);
				tess_alloc_sync(s, false);
				tess_lock(s);
				break;
			case TESS_REV_WAIT_READS:
				inp.last_err = revoke_wait_reads(s, q);
				break;
			case TESS_REV_END_REVOKE:
				if (act.err)
					pr_err("tessera: revoke of key %u/%llu: %d\n",
					       q->key_type, q->key_ino, act.err);
				if (q->key_type == TESS_KEY_INOREC &&
				    act.keep == TESS_MODE_NL &&
				    held != TESS_MODE_NL)
					tess_rec_gone_unit(s, q->key_ino);
				if (q->key_type == TESS_KEY_INOOBJ &&
				    act.keep == TESS_MODE_NL &&
				    held != TESS_MODE_NL)
					tess_obj_gone_ino(s, q->key_ino);
				inp.last_err = tess_fs_meta_tok_end_revoke(
					s->fs, q->key_type, q->key_ino,
					act.keep);
				if (inp.last_err && !READ_ONCE(s->expelled) &&
				    !READ_ONCE(s->withdrawn))
					pr_err("tessera: meta_tok_end_revoke key %u/%llu held=%u keep=%u failed (%d); forcing sync+checkpoint\n",
					       q->key_type, q->key_ino, held,
					       act.keep, inp.last_err);
				break;
			case TESS_REV_RETRY_FORCE_SYNC:
				if (!READ_ONCE(s->expelled)) {
					int er;

					TESS_RUN(s, tess_fs_sync_revoke(s->fs));
					TESS_RUN(s, tess_fs_checkpoint(s->fs));
					er = tess_fs_meta_tok_end_revoke(
						s->fs, q->key_type, q->key_ino,
						act.keep);
					if (er)
						pr_err("tessera: meta_tok_end_revoke key %u/%llu retry failed: %d\n",
						       q->key_type, q->key_ino,
						       er);
				}
				break;
			case TESS_REV_FINISH:
				keep = act.keep;
				forget = act.forget_acls != 0;
				if (act.bump_meta_gen)
					tess_meta_gen_bump(s);
				if (act.forget_dir)
					tess_dir_names_gone(s, q->key_ino);
				tess_tok_end_revoke_key(
					s, q->key_type, q->key_ino, keep,
					!atomic_read(&s->tok_inflight),
					q->ticket, seq);
				tess_check_errors(s);
				tess_unlock(s);
				if (forget)
					tess_forget_acls(s, q->key_type,
							 q->key_ino);
				*kept = keep;
				return;
			}
		}
	}

	/* Range token revoke: runs without s->meta_rwsem unless write-cache
	 * retirement must be committed (§11.2). Visits every cached inode of
	 * `ino` (an old unlinked inode and a new one reusing its number may
	 * coexist with different generations, §10.4). */
	{
		struct tess_ino_walk w = { .ino = q->key_ino };
		struct tess_range_revoke r;
		struct inode *inode;
		u64 ino = q->key_ino;
		loff_t lo = min_t(u64, q->rstart, LLONG_MAX);
		loff_t hi = min_t(u64, q->rend, LLONG_MAX) - 1;
		int err = 0;
		u32 step;

		tess_revoke_at(q, "waiting for range token users");
		r = tess_range_revoke_begin(begin_revoke_range(s, q), q->mode);
		if (r.gone)
			tess_range_gone_ino(s, ino);
		tess_revoke_at(q, "writing back the bytes given up");
		while ((inode = tess_icached_next(s, &w))) {
			struct tess_inode *ti = TESS_I(inode);
			u32 step = tess_range_visit(READ_ONCE(ti->dead), r.held,
						    r.keep);
			int ie = 0;

			if (step == TESS_VISIT_WRITE && lo <= hi) {
				bool stale;

				tess_ioend_kick(s, true);
				tess_waits(TESS_WORK_MAP);
				ie = filemap_write_and_wait_range(
					inode->i_mapping, lo, hi);
				tess_goes(TESS_WORK_MAP);
				if (!ie && (inode_state_read_once(inode) &
					    (I_DIRTY_ALL | I_SYNC))) {
					struct writeback_control wbc = {
						.sync_mode = WB_SYNC_ALL,
					};

					tess_revoke_at(q, "writing the inode");
					ie = tess_write_inode(inode, &wbc);
				}
				/* Writeback marks it, or tells. */
				stale = ie == -ESTALE || READ_ONCE(ti->dead);
				if (!stale)
					WRITE_ONCE(ti->size_valid, false);
				step = tess_range_visit_written(stale, r.keep);
			}
			if (step == TESS_VISIT_DISCARD) {
				WRITE_ONCE(ti->dead, true);
				truncate_inode_pages(inode->i_mapping, 0);
				iput(inode);
				continue;
			}
			if (lo <= hi) {
				WRITE_ONCE(ti->size_fresh, false);
				tess_revoke_at(q, "dropping the cached pages");
			}
			if (step == TESS_VISIT_DROP && lo <= hi) {
				int tries, inv = 0;

				for (tries = 0; tries < 16; tries++) {
					inv = invalidate_inode_pages2_range(
						inode->i_mapping,
						lo >> PAGE_SHIFT,
						hi >> PAGE_SHIFT);
					if (inv != -EBUSY)
						break;
					cond_resched();
					if (tries >= 4)
						msleep(1);
				}
				if (!ie && inv)
					ie = inv;
			}
			tess_range_revoke_done(&r, ie);
			iput(inode);
		}
		if (s->write_cache &&
		    (atomic_read(&s->data_pending) > 0 ||
		     atomic_read(&s->data_retires) > 0)) {
			tess_revoke_at(q, "committing the write cache's retirement");
			tess_lock(s);
			while ((step = tess_range_revoke_next(
					&r, tess_fs_data_in_log(s->fs), err)) !=
			       TESS_RANGE_END)
				err = step == TESS_RANGE_COMMIT ?
					TESS_RUN(s, tess_fs_sync_revoke(s->fs)) :
					TESS_RUN(s, tess_fs_checkpoint(s->fs));
			tess_unlock(s);
		}
		if (r.err)
			pr_err("tessera: revoke of range %llu: %d\n", ino, r.err);
		if (r.gone)
			tess_range_gone_ino(s, ino);
		tess_tok_end_revoke_range_key(s, ino, q->rstart, q->rend, r.keep,
					      !atomic_read(&s->tok_inflight),
					      q->ticket, seq);
		*kept = r.keep;
	}
}

/* ---- dentries --------------------------------------------------------- */

static int dir_names_gone_cb(struct inode *inode, void *data)
{
	if (inode->i_ino == *(u64 *)data) {
		atomic_long_inc_return(&TESS_I(inode)->dgen);
		tess_dircache_drop(inode);
	}
	return 0;
}

void tess_dir_names_gone(struct tess_sb *s, u64 dir)
{
	if (!s || !s->sb)
		return;
	rcu_read_lock();
	find_inode_rcu(s->sb, dir, dir_names_gone_cb, &dir);
	rcu_read_unlock();
}

void tess_dir_mut_begin(struct tess_sb *s, u64 dir)
{
	atomic_inc_return(&s->dir_mut_busy[dir & (TESS_DIR_BUSY_BUCKETS - 1)]);
	tess_dir_names_gone(s, dir);
}

void tess_dir_mut_end(struct tess_sb *s, u64 dir)
{
	tess_dir_names_gone(s, dir);
	atomic_dec_return(&s->dir_mut_busy[dir & (TESS_DIR_BUSY_BUCKETS - 1)]);
}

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
	if (!tess_dir_mut_busy(dir) &&
	    READ_ONCE(d->d_time) == tess_dentry_gen(dir))
		return 1;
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
		by_ino = !inode ||
			 tess_tok_rec_key(s, inode->i_ino, &unit) >=
				 TESS_MODE_RO;
		if (by_ino)
			op->flags = TESS_DIRF_NAME;
		err = tess_dir_ship(s, node, op, &r);
		kfree(op);
		if (err > 0) {
			inode = d_inode(d);
			if (r.err == -ENOENT) {
				if (!inode)
					WRITE_ONCE(d->d_time,
						   TESS_DENTRY_SHIPPED);
				return !inode;
			}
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
	/* Shared-read (&Fs) fast path before falling back to write-locked TESS_RUN_RD. */
	if (!tess_mount_refuses(s, TESS_WANT_READ)) {
		unsigned int nofs = tess_rd_lock(s);

		gen = tess_dentry_gen(dir);
		err = tess_fs_lookup_ro(s->fs, dir->i_ino, name->name,
					name->len, &a);
		tess_rd_unlock(s, nofs);
		if (err != TESS_RO_MISS)
			goto got_lookup;
	}
	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return err;
	gen = tess_dentry_gen(dir);
	err = TESS_RUN_RD(s, tess_fs_lookup(s->fs, dir->i_ino, name->name,
					    name->len, &a));
	tess_meta_end(s);
got_lookup:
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

	if (likely(dir && !tess_dir_mut_busy(dir) &&
		   READ_ONCE(d->d_time) == tess_dentry_gen(dir) &&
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

static int tess_d_delete(const struct dentry *d)
{
	struct inode *inode = d_inode(d);

	return inode && !inode->i_nlink;
}

const struct dentry_operations tess_dops = {
	.d_revalidate = tess_d_revalidate,
	.d_delete = tess_d_delete,
};
