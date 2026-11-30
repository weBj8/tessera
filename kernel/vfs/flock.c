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
			if (err != -EBUSY && err != -EAGAIN &&
			    err != TESS_ERECOVERING && err != -ETIMEDOUT)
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
			if (err != -EBUSY && err != -EAGAIN &&
			    err != TESS_ERECOVERING && err != -ETIMEDOUT)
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
	u32 held;
	int b = tess_fs_tok_bucket_of(kt, q->key_ino);

	if (b < 0 || b >= TESS_LOCAL_TOK_BUCKETS) {
		*kept = TESS_MODE_NL;
		*seq = 0;
		return;
	}
	if (kt == TESS_KEY_OPEN && q->mode == TESS_MODE_NL)
		tess_drop_idle_open_ino(s, q->key_ino, true);

	percpu_down_read(&s->tok_rwsem);
	mutex_lock(&s->tok_lock[b]);
	held = tess_tb_mode(s->tok_buckets[b], kt, q->key_ino);
	if (tess_tb_pins(s->tok_buckets[b], kt, q->key_ino)) {
		if (kt == TESS_KEY_OPEN && q->mode == TESS_MODE_NL &&
		    xa_err(xa_store(&s->open_wanted, q->key_ino, xa_mk_value(1),
				    GFP_KERNEL)))
			pr_warn_ratelimited("tessera: no memory to note that inode %llu was unlinked elsewhere; it is freed at the next mount\n",
					    q->key_ino);
		*kept = held;
		if (q->mode == TESS_MODE_RO && held != TESS_MODE_NL &&
		    !tess_tb_xpins(s->tok_buckets[b], kt, q->key_ino)) {
			*kept = TESS_MODE_RO;
			tess_tb_lower(s->tok_buckets[b], kt, q->key_ino, *kept);
		}
		tess_tb_seq(s->tok_buckets[b], kt, q->key_ino, seq);
		tess_tb_answered(s->tok_buckets[b], kt, q->key_ino, q->ticket);
		mutex_unlock(&s->tok_lock[b]);
		percpu_up_read(&s->tok_rwsem);
		return;
	}
	if (tess_tb_begin_revoke(s->tok_buckets[b], kt, q->key_ino, 1, 0) < 0) {
		*kept = held;
		tess_tb_seq(s->tok_buckets[b], kt, q->key_ino, seq);
		tess_tb_answered(s->tok_buckets[b], kt, q->key_ino, q->ticket);
		mutex_unlock(&s->tok_lock[b]);
		percpu_up_read(&s->tok_rwsem);
		return;
	}
	*kept = TESS_MODE_NL;
	tess_tb_end_revoke(s->tok_buckets[b], kt, q->key_ino, *kept, 0,
			   q->ticket, seq);
	atomic_long_inc(&s->tok_ev[b]);
	if (wq_has_sleeper(&s->tok_wq[b]))
		wake_up_all(&s->tok_wq[b]);
	mutex_unlock(&s->tok_lock[b]);
	percpu_up_read(&s->tok_rwsem);
}

/*
 * Cluster-wide POSIX byte-range locks (fcntl F_SETLK/F_SETLKW/F_GETLK and
 * the OFD variants, §11.9). The lock home is the file system's token
 * server: it keeps every node's locks with their owners and ranges and
 * refuses conflicting ones. A granted lock is also set in the local VFS
 * lists, so close() and exit release it through this handler. Unlocks go
 * local first, so the local lists never hold a lock the home has not
 * granted. Blocked F_SETLKW waiters retry every FLOCK_RETRY_MS.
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
#define TESS_PLOCK_RETRY_MS 180000

struct plock_req {
	u64 ino, owner, start, end;
	u32 pid, kind;
};

static int plock_home(struct tess_sb *s, u32 op, const struct plock_req *r,
		      bool wait, bool intr, u8 *conflict, bool *found)
{
	unsigned int waited = 0;
	int err;

	for (;;) {
		if (READ_ONCE(s->expelled))
			return -EIO;
		err = tess_plock_call(s->fs_id, op, r->ino, r->owner, r->pid,
				      r->start, r->end, r->kind, conflict,
				      found);
		if (!err)
			return 0;
		if (err == -EBUSY) {
			if (!wait)
				return -EAGAIN;
		} else if (err != -EAGAIN && err != TESS_ERECOVERING &&
			   err != -ETIMEDOUT) {
			return err;
		} else if (waited >= TESS_PLOCK_RETRY_MS) {
			pr_warn_ratelimited("tessera: lock home of inode %llu: %d after %u ms\n",
					    r->ino, err, waited);
			return err;
		}
		if (intr) {
			if (msleep_interruptible(FLOCK_RETRY_MS) ||
			    signal_pending(current))
				return -ERESTARTSYS;
		} else {
			msleep(FLOCK_RETRY_MS);
		}
		waited += FLOCK_RETRY_MS;
	}
}

static void plock_held(struct tess_sb *s, const struct plock_req *r)
{
	tess_lock(s);
	tess_fs_plock_held(s->fs, r->ino, r->owner, r->pid, r->start, r->end,
			   r->kind);
	tess_unlock(s);
}

int tess_posix_lock(struct file *file, int cmd, struct file_lock *fl)
{
	struct inode *inode = file_inode(file);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u8 c[TESS_PLOCK_CONFLICT_LEN];
	struct plock_req r;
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
		err = plock_home(s, TESS_PLOCK_SET, &r, false, false, c, &found);
		if (!err)
			plock_held(s, &r);
		return err;
	}
	err = plock_home(s, TESS_PLOCK_SET, &r, IS_SETLKW(cmd), true, c,
			 &found);
	if (err)
		return err;
	plock_held(s, &r);
	err = locks_lock_file_wait(file, fl);
	if (err) {
		/* Give the home's grant back. Locks of this owner merged
		 * into it over the range go too (rare: local refusals are
		 * deadlock detection and allocation failures). */
		r.kind = TESS_PLOCK_UNLOCK;
		if (!plock_home(s, TESS_PLOCK_SET, &r, false, false, c, &found))
			plock_held(s, &r);
	}
	return err;
}
