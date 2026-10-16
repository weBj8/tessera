// SPDX-License-Identifier: GPL-2.0-only
/*
 * Cluster-wide flock(2) (§10.10). A held lock is a `Flock{ino}` token
 * pinned in RO (LOCK_SH) or XW (LOCK_EX) on top of the local VFS flock,
 * which orders the processes of this node. A revoke of a pinned Flock
 * token is answered at once with the mode kept, so another node's
 * request fails with -EBUSY and is retried (blocking) or reported as
 * EWOULDBLOCK (LOCK_NB). An unpinned (released) token is given up like
 * any other. A node that fails loses its locks with its tokens (§13).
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
		tess_lock(s);
		r = tess_fs_tok_pin(s->fs, kt, ino, mode);
		tess_unlock(s);
		if (r == TESS_TOK_PINNED)
			return 0;
		if (r < 0)
			return r;
		if (r != TESS_TOK_REVOKING) {
			err = tess_tok_acquire_once(0, s->fs_id, kt, ino,
						    mode, &got, &seq);
			if (!err) {
				tess_lock(s);
				tess_fs_tok_granted(s->fs, kt, ino, got, seq);
				tess_unlock(s);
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
 * A revoke of this node's Flock token: a held (pinned) lock is kept and the
 * requester is told so; a released one is given up at once (nothing is
 * cached under it). Decided under the mount lock, so no lock is taken in
 * between.
 */
void tess_flock_revoke(struct tess_sb *s, const struct tess_revoke_req *q,
		       u32 *kept, u64 *seq)
{
	u32 kt = q->key_type;
	u32 held = tess_fs_tok_mode(s->fs, kt, q->key_ino);

	if (tess_fs_tok_pins(s->fs, kt, q->key_ino)) {
		/*
		 * Shared users may stay when the requester wants RO too. A
		 * token held in XW but pinned only in RO (an earlier
		 * exclusive use cached it) is lowered to RO.
		 */
		*kept = held;
		if (q->mode == TESS_MODE_RO && held != TESS_MODE_NL &&
		    !tess_fs_tok_xpins(s->fs, kt, q->key_ino)) {
			*kept = TESS_MODE_RO;
			tess_fs_tok_lower(s->fs, kt, q->key_ino, *kept);
		}
		tess_fs_tok_seq(s->fs, kt, q->key_ino, seq);
		return;
	}
	if (tess_fs_tok_begin_revoke(s->fs, kt, q->key_ino, true) < 0) {
		*kept = held;
		tess_fs_tok_seq(s->fs, kt, q->key_ino, seq);
		return;
	}
	*kept = TESS_MODE_NL;
	tess_fs_tok_end_revoke(s->fs, kt, q->key_ino, *kept, seq);
}
