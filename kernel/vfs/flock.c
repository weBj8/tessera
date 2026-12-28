// SPDX-License-Identifier: GPL-2.0-only
/*
 * Cluster-wide flock(2) (§11.9). A held lock is a `Flock{ino}` token
 * pinned in RO (LOCK_SH) or XW (LOCK_EX) on top of the local VFS flock,
 * which orders the processes of this node. A revoke of a pinned Flock
 * token is answered at once with the mode kept, so another node's
 * request fails with -EBUSY and is retried (blocking) or reported as
 * EWOULDBLOCK (LOCK_NB). An unpinned (released) token is given up like
 * any other. A node that fails loses its locks with its tokens (§15).
 *
 * The mode pinned by a file is kept in its flock slot (tess_flock_slot:
 * `struct tess_file` of a regular file, `private_data` of a directory).
 *
 * `Open{ino}` tokens (open files, orphan reclaim) use the same revoke
 * rule: a pinned token is kept. See tess_file_open() in vfs/file.c.
 */
#include <linux/delay.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/sched/signal.h>
#include <linux/unaligned.h>

#include "../tessera.h"

#define FLOCK_RETRY_MS 20

static uintptr_t held_mode(struct file *file)
{
	return READ_ONCE(*tess_flock_slot(file));
}

static void unpin(struct tess_sb *s, struct file *file)
{
	if (held_mode(file)) {
		tess_tok_put_mode(s, TESS_KEY_FLOCK, file_inode(file)->i_ino,
				  held_mode(file) - 1);
		WRITE_ONCE(*tess_flock_slot(file), 0);
	}
}

/*
 * Pin the `kt` (Flock or Open) token of `ino` in `mode`, acquiring it if
 * needed. Without `wait`, a holder that keeps it fails the call with
 * -EWOULDBLOCK.
 */
int tess_pin_held(struct tess_sb *s, u32 kt, u64 ino, u32 mode, bool wait)
{
	u64 seq;
	u32 got;
	int r, err;

	for (;;) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		if (kt == TESS_KEY_OPEN && mode == TESS_MODE_XW)
			tess_drop_idle_open_ino(s, ino, false);
		r = tess_tok_pin_key(s, kt, ino, mode, NULL);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r != TESS_TOK_REVOKING) {
			err = kt == TESS_KEY_OPEN ?
				tess_tok_open_once(s, ino, mode, &got, &seq) :
				tess_tok_acquire_once(0, s->fs_id, kt, ino,
						      mode, NULL, &got, &seq,
						      NULL);
			if (!err && kt == TESS_KEY_RANGE) {
				tess_range_granted(s, ino, got, seq);
				continue;
			}
			if (!err) {
				tess_tok_granted_key(s, kt, ino, got, seq, 0);
				continue;
			}
			if (!tess_err_passes(err))
				return err;
			if (!wait && err == -EBUSY)
				return -EWOULDBLOCK;
		}
		if (msleep_interruptible(FLOCK_RETRY_MS) ||
		    fatal_signal_pending(current) || signal_pending(current))
			return -ERESTARTSYS;
	}
}

int tess_pin_open(struct tess_sb *s, u64 dir_ino, u64 ino, bool ro_data)
{
	u64 seq;
	u32 got;
	int r, err;

	if (!ro_data)
		return tess_pin_held(s, TESS_KEY_OPEN, ino, TESS_MODE_RO, true);
	for (;;) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		r = tess_tok_pin_key(s, TESS_KEY_OPEN, ino, TESS_MODE_RO, NULL);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r != TESS_TOK_REVOKING) {
			err = tess_tok_open_ro_once(s, dir_ino, ino, &got, &seq);
			if (!err) {
				tess_tok_granted_key(s, TESS_KEY_OPEN, ino,
						     got, seq, 0);
				continue;
			}
			if (!tess_err_passes(err))
				return err;
		}
		if (msleep_interruptible(FLOCK_RETRY_MS) ||
		    fatal_signal_pending(current) || signal_pending(current))
			return -ERESTARTSYS;
	}
}

int tess_flock(struct file *file, int cmd, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	bool wait = fl->c.flc_flags & FL_SLEEP;
	u32 mode;
	int err;

	if (!(fl->c.flc_flags & FL_FLOCK))
		return -ENOLCK;
	if (lock_is_unlock(fl)) {
		unpin(s, file);
		return locks_lock_file_wait(file, fl);
	}
	mode = lock_is_write(fl) ? TESS_MODE_XW : TESS_MODE_RO;
	/* Local first: orders this node's processes, and a conversion
	 * drops the old lock as the VFS does. */
	err = locks_lock_file_wait(file, fl);
	if (err)
		return err;
	if (held_mode(file) == mode + 1)
		return 0;
	unpin(s, file);
	err = tess_pin_held(s, TESS_KEY_FLOCK, inode->i_ino, mode, wait);
	if (err) {
		/* A fresh request: a copy of `fl` would share its wait
		 * queue and list heads, which corrupts them. */
		struct file_lock un;

		locks_init_lock(&un);
		un.c.flc_flags = FL_FLOCK;
		un.c.flc_type = F_UNLCK;
		un.c.flc_file = file;
		un.c.flc_owner = fl->c.flc_owner;
		un.c.flc_pid = fl->c.flc_pid;
		un.fl_start = 0;
		un.fl_end = OFFSET_MAX;
		locks_lock_file_wait(file, &un);
		return err;
	}
	WRITE_ONCE(*tess_flock_slot(file), mode + 1);
	return 0;
}

/*
 * A revoke of this node's Flock/Open token: runs without s->meta_rwsem
 * under its local token bucket lock (§11.2).
 */
void tess_flock_revoke(struct tess_sb *s, const struct tess_revoke_req *q,
		       u32 *kept, u64 *seq)
{
	u32 kt = q->key_type;
	struct tess_held_reply r;
	int b = tess_fs_tok_bucket_of(kt, q->key_ino);

	if (b < 0 || b >= TESS_LOCAL_TOK_BUCKETS) {
		*kept = TESS_MODE_NL;
		*seq = 0;
		return;
	}
	if (kt == TESS_KEY_OPEN && q->mode == TESS_MODE_NL)
		tess_drop_idle_open_ino(s, q->key_ino, true);

	down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	r = tess_tb_answer_held(s->tok_buckets[b], kt, q->key_ino, q->mode,
				q->ticket);
	/* Under the lock: the last close unpins under it, then looks here. */
	if (r.in_use && kt == TESS_KEY_OPEN && q->mode == TESS_MODE_NL &&
	    xa_err(xa_store(&s->open_wanted, q->key_ino, xa_mk_value(1),
			    GFP_KERNEL)))
		pr_warn_ratelimited("tessera: no memory to note that inode %llu was unlinked elsewhere; it is freed at the next mount\n",
				    q->key_ino);
	if (r.given_up) {
		atomic_long_inc(&s->tok_ev[b]);
		if (wq_has_sleeper(&s->tok_wq[b]))
			wake_up_all(&s->tok_wq[b]);
	}
	mutex_unlock(&s->tok_lock[b]);
	up_read(&s->tok_rwsem);
	*kept = r.kept;
	*seq = r.seq;
}

/*
 * Cluster-wide POSIX byte-range locks (fcntl F_SETLK/F_SETLKW/F_GETLK and
 * the OFD variants, §11.9). The lock home is the file system's token
 * server: it keeps every node's locks with their owners and ranges and
 * refuses conflicting ones. A granted lock is also set in the local VFS
 * lists, so close() and exit release it through this handler. Unlocks go
 * local first, so the local lists never hold a lock the home has not
 * granted. Blocked F_SETLKW waiters retry every FLOCK_RETRY_MS.
 * What to do after each try is tess_plock_failed()'s to say; if no answer
 * told what became of a request, plock_work tells the home what is held.
 * A node that fails loses its locks when its journal is recovered.
 */
#define TESS_PLOCK_UNLOCK 0
#define TESS_PLOCK_READ 1
#define TESS_PLOCK_WRITE 2
#define TESS_PLOCK_SET 0
#define TESS_PLOCK_TEST 1
/* Pid sent for an OFD lock (reported as -1, as locally). */
#define TESS_PLOCK_OFD_PID U32_MAX
/* How long a lock request waits for an unreachable or recovering home. */
#define TESS_PLOCK_RETRY_MS (tess_tp.plock_retry_ms)

/* How often the home is told again of locks it may have wrong. */
#define PLOCK_SETTLE_RETRY (HZ)

/* One request of a lock owner at a time: the home and the table of locks held
 * here take them in the same order. Others do not wait for it: its home may
 * say nothing for long. */
struct plock_turn {
	struct list_head list;
	u64 ino, owner;
};

static bool plock_turn_try(struct tess_plock_turns *b, struct plock_turn *t)
{
	struct plock_turn *x;
	bool free = true;

	spin_lock(&b->lock);
	list_for_each_entry(x, &b->busy, list) {
		if (x->ino == t->ino && x->owner == t->owner) {
			free = false;
			break;
		}
	}
	if (free)
		list_add(&t->list, &b->busy);
	spin_unlock(&b->lock);
	return free;
}

static struct tess_plock_turns *plock_turns(struct tess_sb *s,
					    const struct plock_turn *t)
{
	return &s->plock_turns[hash_64(t->ino ^ hash_64(t->owner, 64),
				       TESS_PLOCK_TURN_BITS)];
}

/* 0, or -ERESTARTSYS if `intr` and a signal came first. */
static int plock_turn_take(struct tess_sb *s, struct plock_turn *t, bool intr)
{
	struct tess_plock_turns *b = plock_turns(s, t);

	if (intr)
		return wait_event_interruptible(b->wq, plock_turn_try(b, t));
	wait_event(b->wq, plock_turn_try(b, t));
	return 0;
}

static void plock_turn_end(struct tess_sb *s, struct plock_turn *t)
{
	struct tess_plock_turns *b = plock_turns(s, t);

	spin_lock(&b->lock);
	list_del(&t->list);
	spin_unlock(&b->lock);
	wake_up_all(&b->wq);
}

static bool plock_node_expelled(struct tess_sb *s)
{
	return (u64)atomic64_read(&tm.expels) != s->expels;
}

/* One try. 0 with `*done` false: granted by a home that does not count. It is
 * the owner's turn. */
static int plock_try(struct tess_sb *s, u32 op, const struct tess_plock *l,
		     u8 *conflict, bool *found, bool *done)
{
	u64 view = 0;
	int err = tess_plock_call(s->fs_id, op, l, conflict, found, &view);

	*done = !err;
	if (!err && op == TESS_PLOCK_SET) {
		tess_lock(s);
		*done = tess_fs_plock_held(s->fs, view, l);
		tess_unlock(s);
	}
	return err;
}

static int plock_home(struct tess_sb *s, u32 op, const struct tess_plock *l,
		      bool wait, bool intr, u8 *conflict, bool *found)
{
	struct plock_turn turn = { .ino = l->ino, .owner = l->owner };
	bool test = op == TESS_PLOCK_TEST;
	struct tess_plock_tries t = {};
	unsigned long last = jiffies, now;
	bool settle, done, stop;
	u32 next;
	int err;

	for (;;) {
		next = tess_plock_start(plock_node_expelled(s),
					READ_ONCE(s->expelled),
					READ_ONCE(s->withdrawn), test, l->kind);
		if (next != TESS_PLOCK_ASK) {
			err = -EIO;
			break;
		}
		/* A test changes nothing at the home: always free to go. */
		stop = intr && (test ||
				tess_plock_may_stop(&t, l->kind,
						    fatal_signal_pending(current)));
		if (!test) {
			err = plock_turn_take(s, &turn, stop);
			if (err)
				break;
		}
		err = plock_try(s, op, l, conflict, found, &done);
		if (!test)
			plock_turn_end(s, &turn);
		if (done)
			return 0;
		now = jiffies;
		next = tess_plock_failed(&t, err, wait,
					 jiffies_to_msecs(now - last),
					 TESS_PLOCK_RETRY_MS);
		last = now;
		if (next == TESS_PLOCK_CONFLICT)
			return -EAGAIN;
		if (next != TESS_PLOCK_AGAIN) {
			pr_warn_ratelimited("tessera: lock home of inode %llu: %d after %u ms\n",
					    l->ino, err, t.silent_ms);
			if (!err)
				err = -ETIMEDOUT;
			break;
		}
		if (intr && (test ||
			     tess_plock_may_stop(&t, l->kind,
						 fatal_signal_pending(current)))) {
			if (msleep_interruptible(FLOCK_RETRY_MS) ||
			    signal_pending(current)) {
				err = -ERESTARTSYS;
				break;
			}
		} else {
			msleep(FLOCK_RETRY_MS);
		}
	}
	if (test)
		return err;
	tess_lock(s);
	settle = tess_fs_plock_gave_up(s->fs, l, &t);
	tess_unlock(s);
	/* Not on tm.wq: it waits for replies, which that queue delivers. */
	if (settle)
		queue_delayed_work(tm.io_wq, &s->plock_work, 0);
	/* An unlock is done here, and the home will be told. */
	return l->kind == TESS_PLOCK_UNLOCK ? 0 : err;
}

/*
 * Tell the home what is held where it may have it wrong (§11.9). False: some
 * of it is left. An unmount (`closing`) stops at `end`; the work stops when
 * the mount goes away, which then does the rest itself.
 */
static bool plock_settle(struct tess_sb *s, bool closing, unsigned long end)
{
	u8 c[TESS_PLOCK_CONFLICT_LEN];
	bool found, done, more, all = true;
	struct plock_turn t = {};
	u8 first = 1;

	tess_lock(s);
	more = tess_fs_plock_settles(s->fs, plock_node_expelled(s),
				     READ_ONCE(s->expelled),
				     READ_ONCE(s->withdrawn));
	tess_unlock(s);
	if (!more)
		return true;
	for (;; first = 0) {
		struct tess_plock l;

		tess_lock(s);
		more = tess_fs_plock_next_unsure(s->fs, first, &t.ino, &t.owner);
		tess_unlock(s);
		if (!more)
			return all;
		plock_turn_take(s, &t, false);
		for (;;) {
			if (plock_node_expelled(s)) {
				plock_turn_end(s, &t);
				return true;
			}
			if (closing ? time_after(jiffies, end) :
				      !READ_ONCE(s->mounted)) {
				plock_turn_end(s, &t);
				return false;
			}
			tess_lock(s);
			more = tess_fs_plock_to_settle(s->fs, t.ino, t.owner, &l);
			tess_unlock(s);
			if (!more)
				break;
			plock_try(s, TESS_PLOCK_SET, &l, c, &found, &done);
			if (!done) {
				all = false;
				break;
			}
		}
		plock_turn_end(s, &t);
	}
}

void tess_plock_work(struct work_struct *work)
{
	struct tess_sb *s = container_of(to_delayed_work(work), struct tess_sb,
					 plock_work);

	if (!plock_settle(s, false, 0) && READ_ONCE(s->mounted))
		queue_delayed_work(tm.io_wq, &s->plock_work, PLOCK_SETTLE_RETRY);
}

/* The mount goes away, and no lock is asked for any more. False: the home may
 * keep one for it. */
bool tess_plock_settle_all(struct tess_sb *s, u32 limit_ms)
{
	unsigned long end = jiffies + msecs_to_jiffies(limit_ms);

	cancel_delayed_work_sync(&s->plock_work);
	while (!plock_settle(s, true, end)) {
		if (time_after(jiffies, end))
			return false;
		msleep(FLOCK_RETRY_MS);
	}
	return true;
}

int tess_posix_lock(struct file *file, int cmd, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u8 c[TESS_PLOCK_CONFLICT_LEN];
	struct tess_plock r;
	bool found = false;
	int err;

	if (!(fl->c.flc_flags & FL_POSIX))
		return -ENOLCK;
	r.ino = inode->i_ino;
	r.owner = (u64)(uintptr_t)fl->c.flc_owner;
	r.pid = (fl->c.flc_flags & FL_OFDLCK) ? TESS_PLOCK_OFD_PID :
						 (u32)fl->c.flc_pid;
	r.start = fl->fl_start;
	r.end = fl->fl_end;
	r.kind = fl->c.flc_type == F_WRLCK ? TESS_PLOCK_WRITE :
		 fl->c.flc_type == F_RDLCK ? TESS_PLOCK_READ :
					     TESS_PLOCK_UNLOCK;

	if (IS_GETLK(cmd)) {
		err = plock_home(s, TESS_PLOCK_TEST, &r, false, true, c, &found);
		if (err)
			return err;
		if (!found) {
			fl->c.flc_type = F_UNLCK;
			return 0;
		}
		{
			u32 node = get_unaligned_le32(c);
			u32 kind = get_unaligned_le32(c + 4);
			u32 pid = get_unaligned_le32(c + 8);

			fl->c.flc_type = kind == TESS_PLOCK_WRITE ? F_WRLCK :
								    F_RDLCK;
			fl->fl_start = get_unaligned_le64(c + 16);
			fl->fl_end = get_unaligned_le64(c + 24);
			fl->c.flc_flags &= ~FL_OFDLCK;
			if (pid == TESS_PLOCK_OFD_PID) {
				fl->c.flc_flags |= FL_OFDLCK;
				fl->c.flc_pid = -1;
			} else {
				/* Another node's pid: negative, as remote
				 * locks are reported (locks_translate_pid). */
				fl->c.flc_pid = node ? -(pid_t)pid : (pid_t)pid;
			}
		}
		return 0;
	}
	if (!IS_SETLK(cmd) && !IS_SETLKW(cmd))
		return -EINVAL;

	if (r.kind == TESS_PLOCK_UNLOCK) {
		err = locks_lock_file_wait(file, fl);
		if (err)
			return err;
		/* Must reach the home, even for a process being killed. */
		return plock_home(s, TESS_PLOCK_SET, &r, false, false, c, &found);
	}
	err = plock_home(s, TESS_PLOCK_SET, &r, IS_SETLKW(cmd), true, c,
			 &found);
	if (err)
		return err;
	err = locks_lock_file_wait(file, fl);
	if (err) {
		/* Give the home's grant back. Locks of this owner merged
		 * into it over the range go too (rare: local refusals are
		 * deadlock detection and allocation failures). */
		r.kind = TESS_PLOCK_UNLOCK;
		plock_home(s, TESS_PLOCK_SET, &r, false, false, c, &found);
	}
	return err;
}
