// SPDX-License-Identifier: GPL-2.0-only
/*
 * Inodes and directories (§11.2): lookup, create, mkdir, mknod, unlink,
 * rmdir, setattr, getattr, readdir. Each operation pins the tokens it needs
 * (vfs/tok.c), then makes one call into the Rust core under the mount
 * lock; the core keeps the change in its journaled metadata cache.
 */
#include <linux/fs.h>
#include <linux/fileattr.h>
#include <linux/fs_struct.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/writeback.h>
#include <linux/version.h>

#include <linux/posix_acl.h>

#include "../tessera.h"

static struct timespec64 ts64(struct tess_ts t)
{
	return (struct timespec64){ .tv_sec = t.sec, .tv_nsec = t.nsec };
}

static struct tess_ts tts(struct timespec64 t)
{
	return (struct tess_ts){ .sec = t.tv_sec, .nsec = t.tv_nsec };
}

bool tess_no_xattr_valid(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 unit;

	if (!READ_ONCE(ti->no_xattr))
		return false;
	if (tess_is_snap_ino(inode->i_ino))
		return true;
	smp_rmb();
	unit = READ_ONCE(ti->xattr_unit);
	if (tess_rec_base_gen(s, unit) != READ_ONCE(ti->xattr_rec_base))
		return false;
	return tess_tok_mode_key(s, TESS_KEY_INOREC, unit) >= TESS_MODE_RO;
}

void tess_no_xattr_clear(struct inode *inode)
{
	WRITE_ONCE(TESS_I(inode)->no_xattr, false);
	if (inode->i_flags & S_NOSEC)
		inode->i_flags &= ~S_NOSEC;
}

/*
 * Install attributes read from the core. While `size_valid` is set the
 * node holds bytes of the file's range token in XW and its in-memory size
 * and mtime may be ahead of the core's (buffered writes not published
 * yet): the larger size and later times are kept, as other nodes holding
 * other bytes may have made it longer meanwhile (§9.2); so is a ctime
 * newer than the core's (writes change it too).
 */
void tess_inode_set_attr(struct inode *inode, const struct tess_attr *a)
{
	struct timespec64 ct = ts64(a->ctime);

	tess_statcache_invalidate(inode);
	if (a->blocks != inode->i_blocks || a->size != (u64)i_size_read(inode))
		tess_extcache_invalidate(inode);
	inode->i_mode = a->mode;
	set_nlink(inode, a->nlink);
	i_uid_write(inode, a->uid);
	i_gid_write(inode, a->gid);
	inode->i_generation = a->generation;
	inode->i_blocks = a->blocks;
	TESS_I(inode)->iflags = a->flags & ~TESS_IFL_NO_XATTR;
	if (a->flags & TESS_IFL_NO_XATTR) {
		struct tess_sb *s = TESS_SB(inode->i_sb);
		struct tess_inode *ti = TESS_I(inode);
		u64 unit = 0;

		if (!S_ISLNK(inode->i_mode))
			cache_no_acl(inode);
		if (tess_is_snap_ino(inode->i_ino) ||
		    tess_tok_rec_key(s, inode->i_ino, &unit) >= TESS_MODE_RO) {
			WRITE_ONCE(ti->xattr_unit, unit);
			WRITE_ONCE(ti->xattr_rec_base,
				   tess_rec_base_gen(s, unit));
			smp_wmb();
			WRITE_ONCE(ti->no_xattr, true);
			if (inode->i_mode & (S_ISUID | S_ISGID))
				inode->i_flags &= ~S_NOSEC;
			else
				inode_has_no_xattr(inode);
		} else {
			tess_no_xattr_clear(inode);
		}
	} else {
		tess_no_xattr_clear(inode);
	}
	/* Snapshot files keep their read-only flags (tess_iget). */
	if (!tess_is_snap_ino(inode->i_ino)) {
		unsigned int fl = 0;

		if (a->flags & TESS_IFL_IMMUTABLE)
			fl |= S_IMMUTABLE;
		if (a->flags & TESS_IFL_APPEND)
			fl |= S_APPEND;
		if (a->flags & TESS_IFL_NOATIME)
			fl |= S_NOATIME;
		if (a->flags & TESS_IFL_SYNC)
			fl |= S_SYNC;
		inode_set_flags(inode, fl,
				S_IMMUTABLE | S_APPEND | S_NOATIME | S_SYNC);
	}
	inode_set_atime_to_ts(inode, ts64(a->atime));
	if (!READ_ONCE(TESS_I(inode)->size_valid)) {
		i_size_write(inode, a->size);
		inode_set_mtime_to_ts(inode, ts64(a->mtime));
		inode_set_ctime_to_ts(inode, ct);
	} else {
		struct timespec64 old = inode_get_ctime(inode);
		struct timespec64 mt = ts64(a->mtime), om = inode_get_mtime(inode);

		if (a->size > i_size_read(inode))
			i_size_write(inode, a->size);
		if (timespec64_compare(&mt, &om) > 0)
			inode_set_mtime_to_ts(inode, mt);
		if (timespec64_compare(&ct, &old) > 0)
			inode_set_ctime_to_ts(inode, ct);
	}
}

/*
 * Timestamp updates: modification times stay in memory until inode
 * writeback publishes them (tess_write_inode), but an access time goes to
 * the core at once, since only regular files under a range token are
 * written back and other nodes read atime from the core.
 */
static int tess_update_time(struct inode *inode, enum fs_update_time type,
			    unsigned int flags)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_setattr sa = {
		.valid = TESS_SET_ATIME,
		.expected_gen = inode->i_generation,
	};
	struct tess_attr a;
	int err;

	if (tess_is_snap_ino(inode->i_ino))
		return 0;	/* read-only: no access times either */
	if (type != FS_UPD_ATIME)
		return generic_update_time(inode, type, flags);
	if (flags & IOCB_NOWAIT)
		return -EAGAIN;
	err = inode_update_time(inode, type, flags);
	if (err <= 0)
		return err;
	sa.atime = tts(inode_get_atime(inode));
	if (S_ISREG(inode->i_mode) && READ_ONCE(s->heat_on)) {
		struct tess_inode *ti = TESS_I(inode);
		unsigned long now_j = jiffies, prev = READ_ONCE(ti->heat_at);

		if ((!prev || time_after_eq(now_j, prev + TESS_HEAT_INTERVAL)) &&
		    atomic_xchg(&ti->uncached_read, 0)) {
			WRITE_ONCE(ti->heat_at, now_j ? now_j : 1);
			sa.valid |= TESS_SET_HEAT;
		}
	}
	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_setattr_c(s->fs, op, inode->i_ino,
							   &sa, tess_now(), &a),
					 tess_fs_setattr(s->fs, inode->i_ino,
							 &sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (!err)
		tess_inode_set_attr(inode, &a);
	return err;
}

static int iget_test(struct inode *inode, void *data)
{
	const struct tess_attr *a = data;

	return inode->i_ino == a->ino && inode->i_generation == a->generation;
}

static int iget_set(struct inode *inode, void *data)
{
	const struct tess_attr *a = data;

	inode->i_ino = a->ino;
	inode->i_generation = a->generation;
	return 0;
}

void tess_arm_statcache(struct inode *inode, u64 unit, u8 usable,
			unsigned long rec_base, unsigned long local_gen,
			unsigned long rgen)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);

	if (!usable || tess_is_snap_ino(inode->i_ino))
		return;
	WRITE_ONCE(ti->rec_unit, unit);
	if (usable & 2)
		WRITE_ONCE(ti->size_fresh, true);
	smp_wmb();
	if ((usable & 1) && tess_rec_base_gen(s, unit) == rec_base &&
	    atomic_long_read(&ti->local_attr_gen) == local_gen)
		WRITE_ONCE(ti->attr_gen, (rec_base + local_gen) ?: 1);
	if ((usable & 2) && tess_range_gen(s, inode->i_ino) == rgen)
		WRITE_ONCE(ti->range_ok_gen, rgen);
}

/* In-core inodes are keyed by (ino, generation): a number reused by
 * another node after an unlink names a different inode. */
struct inode *tess_iget_stat(struct super_block *sb, const struct tess_attr *a,
			     u64 unit, u8 usable, unsigned long rec_base,
			     unsigned long rgen)
{
	struct inode *inode = iget5_locked(sb, a->ino, iget_test, iget_set,
					   (void *)a);
	unsigned long local_before;

	if (!inode)
		return ERR_PTR(-ENOMEM);
	local_before = atomic_long_read(&TESS_I(inode)->local_attr_gen);
	if (!(inode_state_read_once(inode) & I_NEW)) {
		tess_inode_set_attr(inode, a);
		tess_arm_statcache(inode, unit, usable, rec_base,
				   local_before + 1, rgen);
		return inode;
	}
	tess_inode_set_attr(inode, a);
	/* Snapshot files are read-only (§16.1). */
	if (tess_is_snap_ino(a->ino))
		inode->i_flags |= S_IMMUTABLE | S_NOATIME | S_NOCMTIME;
	switch (a->mode & S_IFMT) {
	case S_IFDIR:
		inode->i_op = &tess_dir_iops;
		inode->i_fop = &tess_dir_fops;
		break;
	case S_IFREG:
		inode->i_op = &tess_file_iops;
		inode->i_fop = &tess_file_fops;
		inode->i_mapping->a_ops = &tess_aops;
		/* Folios up to one file system block: they never span two
		 * blocks (folios are aligned to their size). */
		mapping_set_folio_order_range(inode->i_mapping, 0,
			min_t(unsigned int,
			      ilog2(TESS_SB(sb)->block_size >> PAGE_SHIFT),
			      MAX_PAGECACHE_ORDER));
		break;
	case S_IFLNK:
		inode->i_op = &tess_symlink_iops;
		break;
	default:
		inode->i_op = &tess_special_iops;
		init_special_inode(inode, inode->i_mode,
				   new_decode_dev(a->rdev));
		break;
	}
	tess_arm_statcache(inode, unit, usable, rec_base, local_before + 1,
			   rgen);
	unlock_new_inode(inode);
	return inode;
}

struct inode *tess_iget(struct super_block *sb, const struct tess_attr *a)
{
	return tess_iget_stat(sb, a, 0, 0, 0, 0);
}

/* New attributes of an inode this node may have cached (a metanode's
 * operation for another node changed it, §9.8); `freed`: and it was
 * freed (no links left). */
void tess_iupdate(struct super_block *sb, const struct tess_attr *a,
		  bool freed)
{
	struct inode *inode = ilookup5(sb, a->ino, iget_test, (void *)a);

	if (inode) {
		tess_inode_set_attr(inode, a);
		tess_extcache_invalidate(inode);
		if (!a->nlink)
			tess_open_cache_drop(inode);
		if (freed)
			tess_mark_freed(inode);
		iput(inode);
	}
}

/* Re-read the attributes of `inode` from the core. */
int tess_refresh(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	unsigned long local_before =
		atomic_long_read(&TESS_I(inode)->local_attr_gen);
	unsigned long rec_base = 0, rgen = 0;
	struct tess_attr a;
	u64 unit = 0;
	u8 usable = 0;
	int err = TESS_RO_MISS;

	/* Shared-read (&Fs) fast path (§11.2): runs in parallel across CPUs. */
	if (!tess_mount_refuses(s, TESS_WANT_READ)) {
		unsigned int nofs = tess_rd_lock(s);

		err = tess_fs_getattr_ro(s->fs, inode->i_ino, &a);
		if (!err) {
			usable = tess_tok_stat_usable_fast(s, inode->i_ino,
							   &unit);
			if (usable & 1)
				rec_base = tess_rec_base_gen(s, unit);
			if (usable & 2)
				rgen = tess_range_gen(s, inode->i_ino);
		}
		tess_rd_unlock(s, nofs);
	}
	if (err == TESS_RO_MISS) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (err) {
			tess_op_free(op);
			return err;
		}
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_getattr_c(s->fs, op, inode->i_ino, &a),
				 tess_fs_getattr(s->fs, inode->i_ino, &a));
		if (!err) {
			usable = tess_tok_stat_usable_fast(s, inode->i_ino,
							   &unit);
			if (usable & 1)
				rec_base = tess_rec_base_gen(s, unit);
			if (usable & 2)
				rgen = tess_range_gen(s, inode->i_ino);
		}
		tess_meta_end_concurrent(s, nofs);
		tess_op_free(op);
	}
	if (!err && a.generation != inode->i_generation)
		err = -ESTALE;
	if (!err) {
		tess_inode_set_attr(inode, &a);
		tess_arm_statcache(inode, unit, usable, rec_base,
				   local_before + 1, rgen);
	}
	return err;
}

static void tess_dircache_put(struct tess_dircache *dc)
{
	if (dc && refcount_dec_and_test(&dc->ref))
		kvfree_rcu(dc, rcu);
}

void tess_dircache_drop(struct inode *inode)
{
	struct tess_dircache *dc;

	dc = unrcu_pointer(xchg(&TESS_I(inode)->dircache,
				RCU_INITIALIZER((struct tess_dircache *)NULL)));
	tess_dircache_put(dc);
}

static inline void tess_dircache_invalidate(struct inode *dir)
{
	atomic_long_inc_return(&TESS_I(dir)->dc_gen);
	tess_dircache_drop(dir);
}

static int invalidate_ino_cb(struct inode *inode, void *data)
{
	if (inode->i_ino == *(u64 *)data)
		tess_dircache_invalidate(inode);
	return 0;
}

void tess_dircache_invalidate_ino(struct tess_sb *s, u64 dir)
{
	if (!s || !s->sb)
		return;
	rcu_read_lock();
	find_inode_rcu(s->sb, dir, invalidate_ino_cb, &dir);
	rcu_read_unlock();
}

static void set_dentry_gen(struct dentry *d, unsigned long gen)
{
	WRITE_ONCE(d->d_time, gen);
}

/*
 * Ship `op` (freed) to `node`, the metanode of `dir` (§9.8): 1 with the
 * answer in *r, 0 to run the operation here, or an error. A changing
 * operation's directory takes the metanode's attributes, and a
 * `dirsync` directory has it committed before the call returns.
 */
static int ship(struct inode *dir, u32 node, struct tess_dirop *op,
		struct tess_dir_reply *r)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	bool mutating = op->op != TESS_DIROP_LOOKUP;
	int err = tess_dir_ship(s, node, op, r);

	if (mutating && err != 0)
		tess_dircache_invalidate(dir);
	/* r->dir is filled only by an operation that changed the
	 * directory (not a lookup, not an open that found the file). */
	if (err > 0 && !r->err && r->dir.ino == dir->i_ino &&
	    r->dir.generation == dir->i_generation) {
		tess_inode_set_attr(dir, &r->dir);
		if (IS_DIRSYNC(dir)) {
			int c = tess_dir_commit(s);

			if (c)
				r->err = c;
		}
	}
	kfree(op);
	return err;
}

/* The inode of a metanode's answer for dentry `d` (in lookup or
 * negative): looked up on every use while the metanode holds the
 * directory (TESS_DENTRY_SHIPPED). */
static struct dentry *shipped_dentry(struct inode *dir, struct dentry *d,
				     const struct tess_dir_reply *r)
{
	struct inode *inode = NULL;

	if (r->err && r->err != -ENOENT)
		return ERR_PTR(r->err);
	if (!r->err) {
		inode = tess_iget(dir->i_sb, &r->attr);
		if (IS_ERR(inode))
			return ERR_CAST(inode);
	}
	set_dentry_gen(d, TESS_DENTRY_SHIPPED);
	if (d_in_lookup(d))
		return d_splice_alias(inode, d);
	if (inode)
		d_instantiate(d, inode);
	return NULL;
}

/* Look `d` up on the metanode of `dir`, if it has one: 1 done (*res the
 * dentry to use, NULL for `d`), 0 to look it up here, or an error. */
static int ship_lookup(struct inode *dir, struct dentry *d, struct dentry **res)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	u32 node = tess_dir_gate(s, dir, TESS_MODE_RO);
	struct tess_dirop *op;
	struct tess_dir_reply r;
	int err;

	if (!node)
		return 0;
	op = tess_dirop_new(dir, TESS_DIROP_LOOKUP, &d->d_name);
	if (!op)
		return -ENOMEM;
	err = ship(dir, node, op, &r);
	if (err <= 0)
		return err;
	*res = shipped_dentry(dir, d, &r);
	return IS_ERR(*res) ? PTR_ERR(*res) : 1;
}

/* The caller's umask for a create the metanode runs: with POSIX ACLs the
 * VFS leaves it to the file system (the directory's default ACL wins). */
static u32 ship_umask(struct inode *dir)
{
	return IS_POSIXACL(dir) ? current_umask() : 0;
}

static struct dentry *tess_lookup(struct inode *dir, struct dentry *d,
				  unsigned int flags)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	unsigned long gen, rec_base = 0, rgen = 0;
	struct tess_attr a;
	struct inode *inode = NULL;
	u64 unit = 0;
	u8 usable = 0;
	int err;
	tess_fg_touch();

	if (d->d_name.len > 255)
		return ERR_PTR(-ENAMETOOLONG);
	if (tess_is_snapdir(dir, d))
		return tess_snapdir_lookup(dir, d);
	if (likely(!tess_is_snap_ino(dir->i_ino) &&
		   !READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
		   !tess_dir_mut_busy(dir))) {
		struct tess_dircache *dc;
		unsigned long dgen, dcgen;
		u64 found_ino = 0;
		bool dc_hit = false;

		rcu_read_lock();
		dc = rcu_dereference(TESS_I(dir)->dircache);
		smp_rmb();
		dgen = tess_dentry_gen(dir);
		dcgen = dgen + atomic_long_read(&TESS_I(dir)->dc_gen);
		if (dc && dc->gen == dcgen && !tess_dir_mut_busy(dir)) {
			const char *names = (const char *)&dc->ents[dc->n_ents];
			const char *qname = d->d_name.name;
			const u8 nlen = (u8)d->d_name.len;
			const u32 h = full_name_hash(NULL, qname, nlen);
			u32 i;

			dc_hit = true;
			for (i = 0; i < dc->n_ents; i++) {
				const struct tess_dircache_ent *ent =
					&dc->ents[i];

				if (ent->name_hash == h &&
				    ent->name_len == nlen &&
				    !memcmp(names + ent->name_off, qname,
					    nlen)) {
					found_ino = ent->ino;
					break;
				}
			}
		}
		rcu_read_unlock();
		if (dc_hit) {
			if (!found_ino) {
				set_dentry_gen(d, dgen);
				return d_splice_alias(NULL, d);
			}
			{
				struct tess_ino_walk w = { .ino = found_ino };
				struct inode *cand = tess_icached_rcu_next(s, &w);
				struct inode *dup = cand ?
					tess_icached_rcu_next(s, &w) : NULL;

				if (dup) {
					/* Multiple generations cached: let core
					 * lookup select the live one. */
					iput(dup);
					iput(cand);
				} else if (cand) {
					if (cand->i_nlink > 0 &&
					    !READ_ONCE(TESS_I(cand)->dead) &&
					    tess_statcache_attr_valid(cand)) {
						set_dentry_gen(d, dgen);
						return d_splice_alias(cand, d);
					}
					iput(cand);
				}
			}
		}
	}
	{
		struct dentry *res = NULL;

		err = ship_lookup(dir, d, &res);
		if (err)
			return err < 0 ? ERR_PTR(err) : res;
	}
	/* Shared-read (&Fs) lookup fast path (§11.2). */
	err = TESS_RO_MISS;
	if (!tess_mount_refuses(s, TESS_WANT_READ)) {
		unsigned int nofs = tess_rd_lock(s);

		gen = tess_dentry_gen(dir);
		err = tess_fs_lookup_ro(s->fs, dir->i_ino, d->d_name.name,
					d->d_name.len, &a);
		if (!err) {
			usable = tess_tok_stat_usable_fast(s, a.ino, &unit);
			if (usable & 1)
				rec_base = tess_rec_base_gen(s, unit);
			if (usable & 2)
				rgen = tess_range_gen(s, a.ino);
		}
		tess_rd_unlock(s, nofs);
	}
	if (err == TESS_RO_MISS) {
		struct tess_op *op = tess_op_new(dir->i_ino);
		unsigned int nofs;

		if (!op)
			return ERR_PTR(-ENOMEM);
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (err) {
			tess_op_free(op);
			return ERR_PTR(err);
		}
		gen = tess_dentry_gen(dir);
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_lookup_c(s->fs, op, dir->i_ino,
						  d->d_name.name, d->d_name.len,
						  &a),
				 tess_fs_lookup(s->fs, dir->i_ino,
						d->d_name.name, d->d_name.len,
						&a));
		if (!err) {
			usable = tess_tok_stat_usable_fast(s, a.ino, &unit);
			if (usable & 1)
				rec_base = tess_rec_base_gen(s, unit);
			if (usable & 2)
				rgen = tess_range_gen(s, a.ino);
		}
		tess_meta_end_concurrent(s, nofs);
		tess_op_free(op);
	}
	if (!err) {
		inode = tess_iget_stat(dir->i_sb, &a, unit, usable, rec_base,
				       rgen);
		tess_dir_prefetch_meta(dir);
	}
	else if (err != -ENOENT)
		return ERR_PTR(err);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	set_dentry_gen(d, gen);
	return d_splice_alias(inode, d);
}

/*
 * `dirsync` / `sync` mounts and `chattr +S` directories: a namespace
 * change is committed before the call returns. Returns `err` unchanged
 * when it is already an error.
 */
int tess_dirsync(struct inode *dir, int err)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);

	if (err || !IS_DIRSYNC(dir))
		return err;
	tess_lock(s);
	err = tess_commit_unlocked(s, false);
	tess_unlock(s);
	return err;
}

/*
 * Namespace operations on inode numbers: the VFS's below and those a
 * directory's metanode runs for other nodes (§9.8, vfs/dir.c). `pa`:
 * the directory after the operation. A caller making a dentry reads
 * tess_dentry_gen(dir) before (a change it misses then only makes the
 * dentry be looked up again).
 */
int tess_ns_create(struct tess_sb *s, u64 dir, const struct qstr *name,
		   umode_t mode, u32 uid, u32 gid, u32 rdev, u32 for_node,
		   struct tess_ts now, const struct tess_dirop_tag *dedup,
		   struct tess_attr *a, struct tess_attr *pa)
{
	struct tess_op *op = tess_op_new(dir);
	unsigned int nofs;
	int err;

	if (!op)
		return -ENOMEM;
	tess_op_set_dedup(op, dedup);
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (err) {
		tess_op_free(op);
		return err;
	}
	err = TESS_RUN_C(s, op, nofs,
			 tess_fs_create_c(s->fs, op, dir, name->name, name->len,
					  mode, uid, gid, rdev, for_node, now, a),
			 tess_fs_create(s->fs, dir, name->name, name->len,
					mode, uid, gid, rdev, for_node, now,
					dedup, a));
	if (!err) {
		tess_dircache_invalidate_ino(s, dir);
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_getattr_c(s->fs, op, dir, pa),
				 tess_fs_getattr(s->fs, dir, pa));
	}
	tess_meta_end_concurrent(s, nofs);
	tess_op_free(op);
	return err;
}

int tess_ns_symlink(struct tess_sb *s, u64 dir, const struct qstr *name,
		    const char *target, size_t tlen, u32 uid, u32 gid,
		    u32 for_node, struct tess_ts now,
		    const struct tess_dirop_tag *dedup, struct tess_attr *a,
		    struct tess_attr *pa)
{
	struct tess_op *op = tess_op_new(dir);
	unsigned int nofs;
	int err;

	if (!op)
		return -ENOMEM;
	tess_op_set_dedup(op, dedup);
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (err) {
		tess_op_free(op);
		return err;
	}
	err = TESS_RUN_C(s, op, nofs,
			 tess_fs_symlink_c(s->fs, op, dir, name->name, name->len,
					   target, tlen, uid, gid, for_node, now, a),
			 tess_fs_symlink(s->fs, dir, name->name, name->len,
					 target, tlen, uid, gid, for_node, now,
					 dedup, a));
	if (!err) {
		tess_dircache_invalidate_ino(s, dir);
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_getattr_c(s->fs, op, dir, pa),
				 tess_fs_getattr(s->fs, dir, pa));
	}
	tess_meta_end_concurrent(s, nofs);
	tess_op_free(op);
	return err;
}

/* Link inode `ino` as `name` in `dir`; *a: the inode after. */
int tess_ns_link(struct tess_sb *s, u64 ino, u64 dir, const struct qstr *name,
		 struct tess_ts now, const struct tess_dirop_tag *dedup,
		 struct tess_attr *a, struct tess_attr *pa)
{
	struct tess_op *op = tess_op_new(dir);
	unsigned int nofs;
	int err;

	if (!op)
		return -ENOMEM;
	tess_op_set_dedup(op, dedup);
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (err) {
		tess_op_free(op);
		return err;
	}
	err = TESS_RUN_C(s, op, nofs,
			 tess_fs_link_c(s->fs, op, ino, dir, name->name,
					name->len, now, a),
			 tess_fs_link(s->fs, ino, dir, name->name,
				      name->len, now, dedup, a));
	if (!err) {
		tess_dircache_invalidate_ino(s, dir);
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_getattr_c(s->fs, op, dir, pa),
				 tess_fs_getattr(s->fs, dir, pa));
	}
	tess_meta_end_concurrent(s, nofs);
	tess_op_free(op);
	return err;
}

/* Whether `name` in `dir` still names inode `ino` (0: no inode); in a
 * metadata session. The name alone is looked up: reading the inode would
 * take its record unit's token from the node holding it, only for the
 * change to take it again in XW (§9.8). */
static int tess_ns_check(struct tess_sb *s, u64 dir, const struct qstr *name,
			 u64 ino)
{
	u64 found = 0;
	int err = TESS_RUN(s, tess_fs_lookup_ino(s->fs, dir, name->name,
						 name->len, &found));

	if (err == -ENOENT)
		return ino ? -ESTALE : 0;
	if (err)
		return err;
	return found == ino ? 0 : -ESTALE;
}

/*
 * Unlink (or rmdir) `name`, inode `ino`, from `dir`; *a: the inode after
 * (its link count), *pa the directory. `check`: fail with -ESTALE unless
 * `name` still names `ino` (a metanode runs what another node saw). The
 * file's data is left alone until orphan reaping takes its Range token in
 * XW (§10.4).
 */
int tess_ns_remove(struct tess_sb *s, u64 dir, const struct qstr *name,
		   u64 ino, bool rmdir, bool check,
		   struct tess_ts now, const struct tess_dirop_tag *dedup,
		   struct tess_attr *a, struct tess_attr *pa)
{
	int err;

	/* Local unlinks run concurrently on `&Fs` under shared `meta_rwsem`
	 * read lock (§11.2); shipped metanode checks stay in one write hold. */
	if (!check) {
		struct tess_op *op = tess_op_new(dir);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		tess_op_set_dedup(op, dedup);
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_unlink_c(s->fs, op, dir,
							  name->name, name->len,
							  rmdir, now, a),
					 tess_fs_unlink(s->fs, dir, name->name,
							name->len, rmdir, now,
							dedup, a));
			if (!err) {
				tess_dircache_invalidate_ino(s, dir);
				if (rmdir && ino)
					tess_dircache_invalidate_ino(s, ino);
				err = TESS_RUN_C(s, op, nofs,
						 tess_fs_getattr_c(s->fs, op, dir, pa),
						 tess_fs_getattr(s->fs, dir, pa));
			}
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
		return err;
	}
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (!err) {
		err = tess_ns_check(s, dir, name, ino);
		if (!err)
			err = TESS_RUN(s, tess_fs_unlink(s->fs, dir, name->name,
							 name->len, rmdir, now,
							 dedup, a));
		if (!err) {
			tess_dircache_invalidate_ino(s, dir);
			if (rmdir && ino)
				tess_dircache_invalidate_ino(s, ino);
			err = TESS_RUN(s, tess_fs_getattr(s->fs, dir, pa));
		}
		tess_meta_end(s);
	}
	return err;
}

/*
 * Rename `oname` in `odir` (inode `moved`) to `nname` in `ndir`, replacing
 * or exchanging with inode `victim` (0: none). `check` as for
 * tess_ns_remove, for both names. The attributes after: r->va the replaced
 * inode (TESS_RENAME_REPLACED returned), r->odir, r->ndir, r->moved, and
 * r->victim when exchanged.
 *
 * As with tess_ns_remove, a replaced regular file's Range token is not
 * taken here: freeing its blocks later in orphan reaping takes Range(XW)
 * first (§10.4). Taking Range(XW) here would make shipped renames (Work::Op
 * on tm.dir_wq) wait on Work::RevokeRange, closing an Op -> RevokeRange ->
 * Map/Block -> Op cycle (§11.10).
 */
int tess_ns_rename(struct tess_sb *s, u64 odir, const struct qstr *oname,
		   u64 ndir, const struct qstr *nname, unsigned int flags,
		   u64 moved, u64 victim, bool check,
		   struct tess_ts now, const struct tess_dirop_tag *dedup,
		   struct tess_ns_renamed *r)
{
	int err, ret = 0;

	if (!check) {
		struct tess_op *op = tess_op_new(odir ^ ndir);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		tess_op_set_dedup(op, dedup);
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (err) {
			tess_op_free(op);
			return err;
		}
		ret = TESS_RUN_C(s, op, nofs,
				 tess_fs_rename_c(s->fs, op, odir, oname->name,
						  oname->len, ndir, nname->name,
						  nname->len, flags, now, &r->va),
				 tess_fs_rename(s->fs, odir, oname->name,
						oname->len, ndir, nname->name,
						nname->len, flags, now, dedup,
						&r->va));
		err = ret < 0 ? ret : 0;
		if (!err) {
			tess_dircache_invalidate_ino(s, odir);
			if (ndir != odir)
				tess_dircache_invalidate_ino(s, ndir);
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op, odir, &r->odir),
					 tess_fs_getattr(s->fs, odir, &r->odir));
		}
		if (!err && ndir != odir)
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op, ndir, &r->ndir),
					 tess_fs_getattr(s->fs, ndir, &r->ndir));
		if (!err)
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op, moved, &r->moved),
					 tess_fs_getattr(s->fs, moved, &r->moved));
		if (!err && victim && (flags & RENAME_EXCHANGE))
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op, victim, &r->victim),
					 tess_fs_getattr(s->fs, victim, &r->victim));
		tess_meta_end_concurrent(s, nofs);
		tess_op_free(op);
		return err ? err : ret;
	}
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (err)
		return err;
	err = tess_ns_check(s, odir, oname, moved);
	if (!err)
		err = tess_ns_check(s, ndir, nname, victim);
	/* A metanode's checks and change stay in one lock hold. */
	if (!err) {
		ret = TESS_RUN(s, tess_fs_rename(s->fs, odir, oname->name,
						 oname->len, ndir, nname->name,
						 nname->len, flags, now, dedup,
						 &r->va));
		err = ret < 0 ? ret : 0;
	}
	if (!err) {
		tess_dircache_invalidate_ino(s, odir);
		if (ndir != odir)
			tess_dircache_invalidate_ino(s, ndir);
		err = TESS_RUN(s, tess_fs_getattr(s->fs, odir, &r->odir));
	}
	if (!err && ndir != odir)
		err = TESS_RUN(s, tess_fs_getattr(s->fs, ndir, &r->ndir));
	if (!err)
		err = TESS_RUN(s, tess_fs_getattr(s->fs, moved, &r->moved));
	if (!err && victim && (flags & RENAME_EXCHANGE))
		err = TESS_RUN(s, tess_fs_getattr(s->fs, victim, &r->victim));
	tess_meta_end(s);
	return err ? err : ret;
}

/*
 * Ship create/mkdir/mknod to `dir`'s metanode (`noinline` so `struct
 * tess_dir_reply` stays off the local-metanode stack). Returns >0 if done
 * (with `*errp` set), 0 to run locally, or <0 on error.
 */
static noinline int ship_new(struct inode *dir, struct dentry *d, u32 node,
			     umode_t mode, kuid_t uid, kgid_t gid, dev_t rdev,
			     int *errp)
{
	/* The metanode applies the SGID bit and default ACL. */
	struct tess_dirop *op = tess_dirop_new(dir, TESS_DIROP_CREATE,
					       &d->d_name);
	struct tess_dir_reply r;
	int err;

	if (!op)
		return -ENOMEM;
	op->mode = mode;
	op->umask = ship_umask(dir);
	op->uid = from_kuid(&init_user_ns, uid);
	op->gid = from_kgid(&init_user_ns, gid);
	op->rdev = new_encode_dev(rdev);
	err = ship(dir, node, op, &r);
	if (err > 0) {
		if (r.err == -EEXIST)
			set_dentry_gen(d, TESS_DENTRY_SHIPPED);
		*errp = r.err ? r.err : PTR_ERR_OR_ZERO(shipped_dentry(dir, d, &r));
		return 1;
	}
	return err;
}

static int tess_new(struct mnt_idmap *idmap, struct inode *dir,
		    struct dentry *d, umode_t mode, dev_t rdev)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct posix_acl *dflt = NULL, *acl = NULL;
	struct tess_attr a, pa;
	struct inode *inode;
	/* The caller's ids as seen through an idmapped mount. */
	kuid_t uid = mapped_fsuid(idmap, i_user_ns(dir));
	kgid_t gid = mapped_fsgid(idmap, i_user_ns(dir));
	unsigned long gen;
	u32 node;
	int err;

	node = tess_dir_gate(s, dir, TESS_MODE_XW);
	if (node) {
		int serr = 0;

		err = ship_new(dir, d, node, mode, uid, gid, rdev, &serr);
		if (err > 0)
			return serr;
		if (err < 0)
			return err;
	}
	if (dir->i_mode & S_ISGID) {
		gid = dir->i_gid;
		if (S_ISDIR(mode))
			mode |= S_ISGID;
	}
	/* The parent's default ACL shapes the mode and ACLs (§16.5). */
	err = tess_acl_create(dir, &mode, &dflt, &acl);
	if (err)
		return err;
	gen = tess_dentry_gen(dir);
	err = tess_ns_create(s, dir->i_ino, &d->d_name, mode,
			     from_kuid(&init_user_ns, uid),
			     from_kgid(&init_user_ns, gid), new_encode_dev(rdev),
			     0, tess_now(), NULL, &a, &pa);
	if (err) {
		if (err == -EEXIST)
			set_dentry_gen(d, TESS_DENTRY_SHIPPED);
		goto release;
	}
	tess_inode_set_attr(dir, &pa);
	inode = tess_iget(dir->i_sb, &a);
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		goto release;
	}
	if (S_ISREG(mode))
		WRITE_ONCE(s->ship_ino, inode->i_ino);
	err = tess_acl_init(inode, dflt, acl);
	dflt = acl = NULL;
	set_dentry_gen(d, gen);
	d_instantiate(d, inode);
	return tess_dirsync(dir, err);
release:
	posix_acl_release(dflt);
	posix_acl_release(acl);
	return err;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
static int tess_create(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *d, umode_t mode)
#else
static int tess_create(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *d, umode_t mode, bool excl)
#endif
{
	int err = tess_new(idmap, dir, d, (mode & ~S_IFMT) | S_IFREG, 0);

	if (err == -EEXIST)
		d_drop(d);
	return err;
}

/* Ship O_CREAT atomic_open to `dir`'s metanode (`noinline`: keeps `r` off
 * the local-metanode stack). Returns >0 if done (`*errp`), 0 to run locally,
 * or <0 on error. */
static noinline int ship_atomic_open(struct inode *dir, struct dentry *d,
				     struct file *file, u32 node,
				     unsigned int flags, umode_t mode,
				     int *errp)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_dirop *op = tess_dirop_new(dir, TESS_DIROP_CREATE,
					       &d->d_name);
	struct tess_dir_reply r;
	struct dentry *res;
	int err;

	if (!op)
		return -ENOMEM;
	op->flags = flags & O_EXCL ? 0 : TESS_DIRF_OPEN;
	op->mode = (mode & ~S_IFMT) | S_IFREG;
	op->umask = ship_umask(dir);
	op->uid = from_kuid(&init_user_ns,
			    mapped_fsuid(file_mnt_idmap(file), i_user_ns(dir)));
	op->gid = from_kgid(&init_user_ns,
			    mapped_fsgid(file_mnt_idmap(file), i_user_ns(dir)));
	err = ship(dir, node, op, &r);
	if (err <= 0)
		return err;
	if (r.err) {
		*errp = r.err;
		return 1;
	}
	res = shipped_dentry(dir, d, &r);
	if (IS_ERR(res)) {
		*errp = PTR_ERR(res);
		return 1;
	}
	if (r.flags & TESS_DIRR_CREATED || (flags & O_EXCL)) {
		file->f_mode |= FMODE_CREATED;
		WRITE_ONCE(s->ship_ino, r.attr.ino);
	}
	*errp = finish_no_open(file, res);
	return 1;
}

/*
 * open(2) of a name not cached as positive here (§9.8): in a directory
 * another node is the metanode of, the lookup and an O_CREAT create are
 * one call to it; else the name is looked up and created here. The file
 * itself is opened by the VFS (finish_no_open).
 */
int tess_atomic_open(struct inode *dir, struct dentry *d, struct file *file,
		     unsigned int flags, umode_t mode)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct dentry *res = NULL;
	u32 node;
	int err;

	if (!(flags & O_CREAT)) {
		if (d_in_lookup(d))
			res = tess_lookup(dir, d, 0);
		return IS_ERR(res) ? PTR_ERR(res) : finish_no_open(file, res);
	}
	node = tess_dir_gate(s, dir, TESS_MODE_XW);
	if (node && !tess_is_snapdir(dir, d)) {
		int serr = 0;

		err = ship_atomic_open(dir, d, file, node, flags, mode, &serr);
		if (err > 0)
			return serr;
		if (err < 0)
			return err;
	}
	if (d_in_lookup(d)) {
		res = tess_lookup(dir, d, 0);
		if (IS_ERR(res))
			return PTR_ERR(res);
		if (res)
			d = res;
	}
	if (d_really_is_negative(d)) {
		int tries;

		for (tries = 0; tries < 8; tries++) {
			struct tess_attr a;
			struct inode *inode;
			struct tess_op *op;
			unsigned long gen;
			unsigned int nofs;

			err = tess_new(file_mnt_idmap(file), dir, d,
				       (mode & ~S_IFMT) | S_IFREG, 0);
			if (!err) {
				file->f_mode |= FMODE_CREATED;
				break;
			}
			if (err != -EEXIST || (flags & O_EXCL)) {
				if (err == -EEXIST && d_really_is_negative(d) &&
				    !d_in_lookup(d))
					d_drop(d);
				dput(res);
				return err;
			}
			/* Another node created the name between lookup and
			 * create without O_EXCL: look it up and open it, or
			 * retry if it was unlinked again meanwhile. */
			op = tess_op_new(dir->i_ino);
			if (!op) {
				dput(res);
				return -ENOMEM;
			}
			err = tess_meta_begin_concurrent(s, TESS_MODE_RO,
							 &nofs);
			if (!err) {
				gen = tess_dentry_gen(dir);
				err = TESS_RUN_C(s, op, nofs,
						 tess_fs_lookup_c(s->fs, op,
								  dir->i_ino,
								  d->d_name.name,
								  d->d_name.len,
								  &a),
						 tess_fs_lookup(s->fs,
								dir->i_ino,
								d->d_name.name,
								d->d_name.len,
								&a));
				tess_meta_end_concurrent(s, nofs);
			}
			tess_op_free(op);
			if (err == -ENOENT)
				continue;
			if (err) {
				dput(res);
				return err;
			}
			inode = tess_iget(dir->i_sb, &a);
			if (IS_ERR(inode)) {
				dput(res);
				return PTR_ERR(inode);
			}
			set_dentry_gen(d, gen);
			d_instantiate(d, inode);
			err = 0;
			break;
		}
		if (err) {
			dput(res);
			return err;
		}
	} else if (flags & O_EXCL) {
		dput(res);
		return -EEXIST;
	}
	return finish_no_open(file, res);
}

static struct dentry *tess_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				 struct dentry *d, umode_t mode)
{
	int err = tess_new(idmap, dir, d, (mode & ~S_IFMT) | S_IFDIR, 0);

	if (err == -EEXIST)
		d_drop(d);
	return ERR_PTR(err);
}

static int tess_mknod(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *d, umode_t mode, dev_t rdev)
{
	int err = tess_new(idmap, dir, d, mode, rdev);

	if (err == -EEXIST)
		d_drop(d);
	return err;
}

/*
 * O_TMPFILE: an unnamed regular file with link count 0 in the core. It is
 * freed by evict_inode when closed, unless linkat(2) names it first.
 */
static int tess_tmpfile(struct mnt_idmap *idmap, struct inode *dir,
			struct file *file, umode_t mode)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct posix_acl *dflt = NULL, *acl = NULL;
	struct tess_attr a;
	struct inode *inode;
	kgid_t gid = mapped_fsgid(idmap, i_user_ns(dir));
	int err;

	mode = (mode & ~S_IFMT) | S_IFREG;
	if (dir->i_mode & S_ISGID)
		gid = dir->i_gid;
	err = tess_acl_create(dir, &mode, &dflt, &acl);
	if (err)
		return err;
	{
		struct tess_op *op = tess_op_new(dir->i_ino);
		u32 uid = from_kuid(&init_user_ns,
				    mapped_fsuid(idmap, i_user_ns(dir)));
		u32 kg = from_kgid(&init_user_ns, gid);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
			goto release;
		}
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_create_tmp_c(s->fs, op,
							      dir->i_ino, mode,
							      uid, kg,
							      tess_now(), &a),
					 tess_fs_create_tmp(s->fs, dir->i_ino,
							    mode, uid, kg,
							    tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (err)
		goto release;
	inode = tess_iget(dir->i_sb, &a);
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		goto release;
	}
	if (S_ISREG(mode))
		WRITE_ONCE(s->ship_ino, inode->i_ino);
	err = tess_acl_init(inode, dflt, acl);
	dflt = acl = NULL;
	WRITE_ONCE(TESS_I(inode)->tmpfile, true);
	/* d_tmpfile drops the link the VFS expects a new inode to have. */
	set_nlink(inode, 1);
	d_tmpfile(file, inode);
	if (err)
		return err;
	return finish_open_simple(file, 0);
release:
	posix_acl_release(dflt);
	posix_acl_release(acl);
	return err;
}

/*
 * Give up the record unit of `inode`, whose removal ships to its
 * directory's metanode (§9.8): the metanode takes it to change the link
 * count and finds it free, where it revoked it from here, a round trip
 * per unlink. Only when a revoke would give it up without a commit.
 */
static void give_rec(struct tess_sb *s, struct inode *inode)
{
	u64 unit;

	tess_lock(s);
	tess_ctl_lock();
	tess_tok_all_lock(s);
	unit = tess_fs_tok_give_rec(s->fs, tm.node, inode->i_ino,
				    !atomic_read(&s->tok_inflight));
	if (unit != U64_MAX)
		tess_rec_gone_unit(s, unit);
	tess_tok_all_unlock(s);
	tess_unlock(s);
	tess_run_actions();
	tess_ctl_unlock();
	if (unit != U64_MAX)
		tess_forget_acls(s, TESS_KEY_INOREC, unit);
}

#define TESS_UNLINK_AHEAD 16

static void prefetch_dir_unlinks(struct tess_sb *s, u64 dir, u64 victim_ino)
{
	u64 unit[TESS_UNLINK_AHEAD];
	u64 u0 = 0;
	unsigned int nofs;
	u32 n, i;

	if (tess_tok_rec_key(s, victim_ino, &u0) >= TESS_MODE_XW)
		return;
	nofs = tess_rd_lock(s);
	n = tess_fs_dir_unlink_ahead(s->fs, dir, victim_ino, unit,
				     TESS_UNLINK_AHEAD);
	tess_rd_unlock(s, nofs);
	if (n > 1) {
		struct tess_tok_extra *x = kmalloc(sizeof(*x), GFP_NOFS);

		if (!x)
			return;
		x->n = 0;
		for (i = 1; i < n && x->n < TESS_TOK_EXTRA_MAX; i++) {
			x->type[x->n] = TESS_KEY_INOREC;
			x->ino[x->n] = unit[i];
			x->mode[x->n] = TESS_MODE_XW;
			x->n++;
		}
		if (!tess_tok_get_with(s, TESS_KEY_INOREC, unit[0],
				       TESS_MODE_XW, x))
			tess_tok_put(s, TESS_KEY_INOREC, unit[0]);
		kfree(x);
	}
}

static noinline int ship_remove(struct inode *dir, struct dentry *d, u32 node,
				bool rmdir, int *errp)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct inode *inode = d_inode(d);
	struct tess_dirop *op = tess_dirop_new(dir, rmdir ?
					       TESS_DIROP_RMDIR :
					       TESS_DIROP_UNLINK,
					       &d->d_name);
	struct tess_dir_reply r;
	int err;

	if (!op)
		return -ENOMEM;
	op->ino = inode->i_ino;
	give_rec(s, inode);
	err = ship(dir, node, op, &r);
	if (err > 0) {
		if (r.err) {
			if (r.err == -ENOENT || r.err == -ESTALE)
				set_dentry_gen(d, TESS_DENTRY_SHIPPED);
			*errp = r.err;
			return 1;
		}
		set_nlink(inode, r.attr.nlink);
		inode_set_ctime_to_ts(inode, ts64(r.attr.ctime));
		tess_statcache_invalidate(inode);
		set_dentry_gen(d, TESS_DENTRY_SHIPPED);
		if (!inode->i_nlink)
			tess_open_cache_drop(inode);
		if (r.flags & TESS_DIRR_FREED)
			tess_mark_freed(inode);
		*errp = 0;
		return 1;
	}
	return err;
}

static int tess_remove(struct inode *dir, struct dentry *d, bool rmdir)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct inode *inode = d_inode(d);
	struct tess_attr a, pa;
	u32 node = tess_dir_gate(s, dir, TESS_MODE_XW);
	int err;

	if (node) {
		int serr = 0;

		err = ship_remove(dir, d, node, rmdir, &serr);
		if (err > 0)
			return serr;
		if (err < 0)
			return err;
	}
	prefetch_dir_unlinks(s, dir->i_ino, inode->i_ino);
	err = tess_ns_remove(s, dir->i_ino, &d->d_name, inode->i_ino, rmdir,
			     false, tess_now(), NULL, &a, &pa);
	if (err) {
		if (err == -ENOENT || err == -ESTALE)
			set_dentry_gen(d, TESS_DENTRY_SHIPPED);
		return err;
	}
	tess_inode_set_attr(dir, &pa);
	/* The inode is freed by evict_inode once it is no longer in use. */
	set_nlink(inode, a.nlink);
	inode_set_ctime_to_ts(inode, ts64(a.ctime));
	tess_statcache_invalidate(inode);
	if (!inode->i_nlink)
		tess_open_cache_drop(inode);
	return tess_dirsync(dir, 0);
}

static int tess_unlink(struct inode *dir, struct dentry *d)
{
	return tess_remove(dir, d, false);
}

static int tess_rmdir(struct inode *dir, struct dentry *d)
{
	return tess_remove(dir, d, true);
}

/* A rename within `dir` on its metanode: 1 done, 0 to run it here, or an
 * error. `noinline` keeps `struct tess_dir_reply` off `tess_rename`'s stack. */
static noinline int ship_rename(struct inode *dir, struct dentry *od,
				struct dentry *nd, unsigned int flags)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct inode *victim = d_inode(nd);
	struct inode *moved = d_inode(od);
	u32 node = tess_dir_gate(s, dir, TESS_MODE_XW);
	struct tess_dirop *op;
	struct tess_dir_reply r;
	int err;

	if (!node)
		return 0;
	op = tess_dirop_new(dir, TESS_DIROP_RENAME, &od->d_name);
	if (!op)
		return -ENOMEM;
	memcpy(op->name2, nd->d_name.name, nd->d_name.len);
	op->name2_len = nd->d_name.len;
	op->ino = moved->i_ino;
	op->flags = flags << TESS_DIRF_RENAME_SHIFT;
	err = ship(dir, node, op, &r);
	if (err <= 0)
		return err;
	if (r.err) {
		if (r.err == -ENOENT || r.err == -ESTALE || r.err == -EEXIST) {
			set_dentry_gen(od, TESS_DENTRY_SHIPPED);
			set_dentry_gen(nd, TESS_DENTRY_SHIPPED);
			if (r.err == -EEXIST && d_really_is_negative(nd))
				d_drop(nd);
		}
		return r.err;
	}
	tess_inode_set_attr(moved, &r.attr);
	if (victim && (r.flags & TESS_DIRR_OTHER) &&
	    victim->i_ino == r.other.ino) {
		if (flags & RENAME_EXCHANGE) {
			tess_inode_set_attr(victim, &r.other);
		} else {
			/* Freed by evict_inode once no longer in use,
			 * unless the metanode did. */
			set_nlink(victim, r.other.nlink);
			inode_set_ctime_to_ts(victim, ts64(r.other.ctime));
			tess_statcache_invalidate(victim);
			if (!victim->i_nlink)
				tess_open_cache_drop(victim);
			if (r.flags & TESS_DIRR_FREED)
				tess_mark_freed(victim);
		}
	}
	/* The VFS moves the dentries: both looked up again on use. */
	set_dentry_gen(od, TESS_DENTRY_SHIPPED);
	set_dentry_gen(nd, TESS_DENTRY_SHIPPED);
	return 1;
}

/*
 * rename (§11.2). The metadata token in XW makes the whole operation,
 * including the check that a directory is not moved below itself, atomic
 * cluster-wide. A replaced regular file's data is left alone until orphan
 * reaping takes its Range token in XW (§10.4).
 */
static int tess_rename(struct mnt_idmap *idmap, struct inode *odir,
		       struct dentry *od, struct inode *ndir, struct dentry *nd,
		       unsigned int flags)
{
	struct tess_sb *s = TESS_SB(odir->i_sb);
	struct inode *victim = d_inode(nd);
	struct inode *moved = d_inode(od);
	struct tess_ns_renamed r;
	unsigned long ogen, ngen;
	int err;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
		return -EINVAL;
	/* Within one directory: its metanode does it (§9.8). */
	if (odir == ndir) {
		err = ship_rename(odir, od, nd, flags);
		if (err)
			return err < 0 ? err : 0;
	}
	ogen = tess_dentry_gen(odir);
	ngen = tess_dentry_gen(ndir);
	err = tess_ns_rename(s, odir->i_ino, &od->d_name, ndir->i_ino,
			     &nd->d_name, flags, moved->i_ino,
			     victim ? victim->i_ino : 0, false,
			     tess_now(), NULL, &r);
	if (err < 0) {
		if (err == -ENOENT || err == -ESTALE || err == -EEXIST) {
			set_dentry_gen(od, TESS_DENTRY_SHIPPED);
			set_dentry_gen(nd, TESS_DENTRY_SHIPPED);
			if (err == -EEXIST && d_really_is_negative(nd))
				d_drop(nd);
		}
		return err;
	}
	set_dentry_gen(od, ngen);
	if (flags & RENAME_EXCHANGE)
		set_dentry_gen(nd, ogen);
	tess_inode_set_attr(odir, &r.odir);
	if (ndir != odir)
		tess_inode_set_attr(ndir, &r.ndir);
	tess_inode_set_attr(moved, &r.moved);
	if (victim && (flags & RENAME_EXCHANGE))
		tess_inode_set_attr(victim, &r.victim);
	if (err == TESS_RENAME_REPLACED && victim) {
		/* Freed by evict_inode once it is no longer in use. */
		set_nlink(victim, r.va.nlink);
		inode_set_ctime_to_ts(victim, ts64(r.va.ctime));
		tess_statcache_invalidate(victim);
		if (!victim->i_nlink)
			tess_open_cache_drop(victim);
	}
	return tess_dirsync(odir, 0);
}

static noinline int ship_link(struct inode *dir, struct dentry *d,
			      struct inode *inode, u32 node, int *errp)
{
	struct tess_dirop *op = tess_dirop_new(dir, TESS_DIROP_LINK,
					       &d->d_name);
	struct tess_dir_reply r;
	int err;

	if (!op)
		return -ENOMEM;
	op->ino = inode->i_ino;
	err = ship(dir, node, op, &r);
	if (err > 0) {
		if (r.err) {
			if (r.err == -EEXIST) {
				set_dentry_gen(d, TESS_DENTRY_SHIPPED);
				d_drop(d);
			}
			*errp = r.err;
			return 1;
		}
		tess_inode_set_attr(inode, &r.attr);
		WRITE_ONCE(TESS_I(inode)->tmpfile, false);
		ihold(inode);
		set_dentry_gen(d, TESS_DENTRY_SHIPPED);
		d_instantiate(d, inode);
		*errp = 0;
		return 1;
	}
	return err;
}

static int tess_link(struct dentry *old, struct inode *dir, struct dentry *d)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct inode *inode = d_inode(old);
	struct tess_attr a, pa;
	unsigned long gen;
	u32 node = tess_dir_gate(s, dir, TESS_MODE_XW);
	int err;

	if (node) {
		int serr = 0;

		err = ship_link(dir, d, inode, node, &serr);
		if (err > 0)
			return serr;
		if (err < 0)
			return err;
	}
	gen = tess_dentry_gen(dir);
	err = tess_ns_link(s, inode->i_ino, dir->i_ino, &d->d_name, tess_now(),
			   NULL, &a, &pa);
	if (err) {
		if (err == -EEXIST) {
			set_dentry_gen(d, TESS_DENTRY_SHIPPED);
			d_drop(d);
		}
		return err;
	}
	tess_inode_set_attr(dir, &pa);
	tess_inode_set_attr(inode, &a);
	WRITE_ONCE(TESS_I(inode)->tmpfile, false);
	ihold(inode);
	set_dentry_gen(d, gen);
	d_instantiate(d, inode);
	return tess_dirsync(dir, 0);
}

static noinline int ship_symlink(struct mnt_idmap *idmap, struct inode *dir,
				 struct dentry *d, const char *target,
				 size_t tlen, u32 node, int *errp)
{
	struct tess_dirop *op = tess_dirop_new(dir, TESS_DIROP_SYMLINK,
					       &d->d_name);
	struct tess_dir_reply r;
	int err;

	if (!op)
		return -ENOMEM;
	op->target_len = tlen;
	memcpy(op->target, target, tlen);
	op->uid = from_kuid(&init_user_ns,
			    mapped_fsuid(idmap, i_user_ns(dir)));
	op->gid = from_kgid(&init_user_ns,
			    mapped_fsgid(idmap, i_user_ns(dir)));
	err = ship(dir, node, op, &r);
	if (err > 0) {
		if (r.err == -EEXIST) {
			set_dentry_gen(d, TESS_DENTRY_SHIPPED);
			d_drop(d);
		}
		*errp = r.err ? r.err : PTR_ERR_OR_ZERO(shipped_dentry(dir, d, &r));
		return 1;
	}
	return err;
}

static int tess_symlink(struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *d, const char *target)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_attr a, pa;
	struct inode *inode;
	unsigned long gen;
	size_t tlen = strlen(target);
	u32 node = tess_dir_gate(s, dir, TESS_MODE_XW);
	int err;

	if (node && tlen <= TESS_DIR_TARGET_MAX) {
		int serr = 0;

		err = ship_symlink(idmap, dir, d, target, tlen, node, &serr);
		if (err > 0)
			return serr;
		if (err < 0)
			return err;
	}
	gen = tess_dentry_gen(dir);
	err = tess_ns_symlink(s, dir->i_ino, &d->d_name, target, tlen,
			      from_kuid(&init_user_ns,
					mapped_fsuid(idmap, i_user_ns(dir))),
			      from_kgid(&init_user_ns,
					mapped_fsgid(idmap, i_user_ns(dir))),
			      0, tess_now(), NULL, &a, &pa);
	if (err) {
		if (err == -EEXIST) {
			set_dentry_gen(d, TESS_DENTRY_SHIPPED);
			d_drop(d);
		}
		return err;
	}
	tess_inode_set_attr(dir, &pa);
	inode = tess_iget(dir->i_sb, &a);
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	set_dentry_gen(d, gen);
	d_instantiate(d, inode);
	return tess_dirsync(dir, 0);
}

static const char *tess_get_link(struct dentry *d, struct inode *inode,
				 struct delayed_call *done)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	size_t len = 0;
	char *buf;
	int n;

	if (!d)
		return ERR_PTR(-ECHILD);	/* RCU walk: reading may sleep */
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return ERR_PTR(-ENOMEM);
	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			kfree(buf);
			return ERR_PTR(-ENOMEM);
		}
		n = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (!n) {
			n = TESS_RUN_C(s, op, nofs,
				       tess_fs_readlink_c(s->fs, op,
							  inode->i_ino, buf,
							  PATH_MAX - 1, &len),
				       tess_fs_readlink(s->fs, inode->i_ino,
							buf, PATH_MAX - 1,
							&len));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (n < 0) {
		kfree(buf);
		return ERR_PTR(n);
	}
	buf[len] = 0;
	set_delayed_call(done, kfree_link, buf);
	return buf;
}

/* Data blocks freed per transaction when a file shrinks or goes. */
#define TESS_TRIM_BUDGET 1024

/*
 * Free the blocks of `ino` at or past logical block `from` a bounded
 * number per transaction, so that truncating or deleting a huge file never
 * builds one transaction bigger than the journal. Called with the mount
 * locked (tess_meta_begin); the lock is dropped between steps.
 */
static int tess_trim_concurrent(struct tess_sb *s, struct tess_op *op,
				unsigned int *nofsp, u64 ino, u32 gen, u64 from)
{
	u8 done_u8 = 0;
	bool done_b = false;
	int err = 0;

	while (!err && !done_u8 && !done_b) {
		err = TESS_RUN_C(s, op, *nofsp,
				 tess_fs_trim_c(s->fs, op, ino, gen, from,
						TESS_TRIM_BUDGET, &done_u8),
				 tess_fs_trim(s->fs, ino, gen, from,
					      TESS_TRIM_BUDGET, &done_b));
		tess_obj_gone_ino(s, ino);
		if (!err && !done_u8 && !done_b) {
			tess_meta_end_concurrent(s, *nofsp);
			cond_resched();
			err = tess_meta_begin_concurrent(s, TESS_MODE_XW, nofsp);
			if (err)
				return err;
		}
	}
	return err;
}

static int tess_setattr(struct mnt_idmap *idmap, struct dentry *d,
			struct iattr *ia)
{
	struct inode *inode = d_inode(d);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_setattr sa = { .expected_gen = inode->i_generation };
	struct tess_attr a;
	bool range = (ia->ia_valid & ATTR_SIZE) && S_ISREG(inode->i_mode);
	bool shrink = false;
	int err;

	err = setattr_prepare(idmap, d, ia);
	if (err)
		return err;
	if (range) {
		err = tess_tok_get(s, TESS_KEY_RANGE, inode->i_ino, TESS_MODE_XW);
		if (err)
			return err;
		inode_dio_wait(inode);
		/* Write back dirty data first so it cannot land past the new end. */
		tess_ioend_kick(s, true);
		err = filemap_write_and_wait(inode->i_mapping);
		if (!err && !READ_ONCE(TESS_I(inode)->size_fresh))
			err = tess_refresh(inode);
		if (err)
			goto out;
		/* Truncating to the size or below frees every block past
		 * it, preallocated ones too; growing keeps them (as ext4 and
		 * XFS: generic/092). */
		shrink = ia->ia_size <= i_size_read(inode);
		/* truncate(2) changing the size updates the times too
		 * (ftruncate passes them). */
		if (ia->ia_size != i_size_read(inode) &&
		    !(ia->ia_valid & ATTR_MTIME)) {
			ia->ia_ctime = inode_set_ctime_current(inode);
			ia->ia_mtime = ia->ia_ctime;
			ia->ia_valid |= ATTR_MTIME | ATTR_CTIME;
		}
		sa.valid |= TESS_SET_SIZE | (shrink ? TESS_SET_TRUNC : 0);
		sa.size = ia->ia_size;
	}
	if (ia->ia_valid & ATTR_MODE) {
		sa.valid |= TESS_SET_MODE;
		sa.mode = ia->ia_mode;
	}
	if (ia->ia_valid & ATTR_UID) {
		sa.valid |= TESS_SET_UID;
		sa.uid = from_kuid(&init_user_ns,
				   from_vfsuid(idmap, i_user_ns(inode),
					       ia->ia_vfsuid));
	}
	if (ia->ia_valid & ATTR_GID) {
		sa.valid |= TESS_SET_GID;
		sa.gid = from_kgid(&init_user_ns,
				   from_vfsgid(idmap, i_user_ns(inode),
					       ia->ia_vfsgid));
	}
	if (ia->ia_valid & ATTR_ATIME) {
		sa.valid |= TESS_SET_ATIME;
		sa.atime = tts(ia->ia_atime);
	}
	if (ia->ia_valid & ATTR_MTIME) {
		sa.valid |= TESS_SET_MTIME;
		sa.mtime = tts(ia->ia_mtime);
	}
	if (ia->ia_valid & ATTR_CTIME) {
		sa.valid |= TESS_SET_CTIME;
		sa.ctime = tts(ia->ia_ctime);
	}
	if (!shrink) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
			goto out;
		}
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_setattr_c(s->fs, op,
							   inode->i_ino, &sa,
							   tess_now(), &a),
					 tess_fs_setattr(s->fs, inode->i_ino,
							 &sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	} else {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
			goto out;
		}
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			/* Shrinking: free the blocks past the new end in
			 * bounded steps first (a crash meanwhile leaves holes
			 * inside the old size). */
			err = tess_trim_concurrent(
				s, op, &nofs, inode->i_ino, inode->i_generation,
				DIV_ROUND_UP(ia->ia_size, s->block_size));
			if (!err)
				err = TESS_RUN_C(
					s, op, nofs,
					tess_fs_setattr_c(s->fs, op,
							  inode->i_ino, &sa,
							  tess_now(), &a),
					tess_fs_setattr(s->fs, inode->i_ino,
							&sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (err)
		goto out;
	if (range) {
		tess_extcache_invalidate(inode);
		truncate_setsize(inode, ia->ia_size);
		if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY))
			tess_dirty_release_inode(inode, 0, true);
		inode_set_mtime_to_ts(inode, ts64(a.mtime));
	}
	tess_inode_set_attr(inode, &a);
	/* Times set explicitly win over the in-memory ones (size_valid). */
	if (ia->ia_valid & ATTR_MTIME)
		inode_set_mtime_to_ts(inode, ia->ia_mtime);
	if (ia->ia_valid & ATTR_CTIME)
		inode_set_ctime_to_ts(inode, ia->ia_ctime);
	/* The access ACL follows a mode change (§16.5). */
	if (ia->ia_valid & ATTR_MODE)
		err = posix_acl_chmod(idmap, d, inode->i_mode);
out:
	if (range)
		tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
	return err;
}

/* Change the mode only (set_acl): no ACL update loop. */
int tess_set_mode(struct inode *inode, struct iattr *ia)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_setattr sa = {
		.valid = TESS_SET_MODE | TESS_SET_CTIME,
		.mode = ia->ia_mode,
		.ctime = tts(ia->ia_ctime),
		.expected_gen = inode->i_generation,
	};
	struct tess_attr a;
	int err;

	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_setattr_c(s->fs, op, inode->i_ino,
							   &sa, tess_now(), &a),
					 tess_fs_setattr(s->fs, inode->i_ino,
							 &sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (!err)
		tess_inode_set_attr(inode, &a);
	return err;
}

static int tess_getattr(struct mnt_idmap *idmap, const struct path *path,
			struct kstat *stat, u32 mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	int err;
	tess_fg_touch();

	/* Another node may have changed it, or be writing it (its size and
	 * times, §9.2); skip only if asked to. */
	if (!(flags & AT_STATX_DONT_SYNC)) {
		if (!(flags & AT_STATX_FORCE_SYNC) &&
		    tess_statcache_valid(inode, mask)) {
			err = 0;
		} else if (mask & (STATX_SIZE | STATX_BLOCKS | STATX_MTIME |
				   STATX_CTIME)) {
			err = tess_refresh_sized(inode);
		} else {
			err = tess_refresh(inode);
		}
		if (err)
			return err;
	}
	generic_fillattr(idmap, mask, inode, stat);
	/* Dirty or in-writeback cached pages not yet allocated on disk:
	 * estimate st_blocks as delayed allocation does instead of forcing
	 * synchronous writeback inside stat(2) (§11.2). */
	if (S_ISREG(inode->i_mode) &&
	    (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
	     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))) {
		u64 sz = (u64)i_size_read(inode);

		if (sz > TESS_INLINE_MAX) {
			struct tess_sb *s = TESS_SB(inode->i_sb);
			u64 bs = s->block_size;
			u64 sub = s->rec_per_unit ?
				  (u64)s->rec_per_unit * 1024 : bs;
			u64 unit = sz < bs ? min_t(u64, sub, bs) : bs;
			u64 cached = (u64)inode->i_mapping->nrpages << PAGE_SHIFT;
			u64 est = min(roundup(sz, unit) >> 9,
				      stat->blocks + (roundup(cached, unit) >> 9));

			if (est > stat->blocks)
				stat->blocks = est;
		}
	}
	/* chattr flags (statx attributes). */
	{
		u32 fl = TESS_I(inode)->iflags;

		if (fl & TESS_IFL_IMMUTABLE)
			stat->attributes |= STATX_ATTR_IMMUTABLE;
		if (fl & TESS_IFL_APPEND)
			stat->attributes |= STATX_ATTR_APPEND;
		if (fl & TESS_IFL_NODUMP)
			stat->attributes |= STATX_ATTR_NODUMP;
		stat->attributes_mask |= STATX_ATTR_IMMUTABLE |
					 STATX_ATTR_APPEND | STATX_ATTR_NODUMP;
	}
	/* The allocation unit: whole-block I/O is cheapest (§11.2). */
	stat->blksize = TESS_SB(inode->i_sb)->block_size;
	return 0;
}

/* Persist the in-memory size and times (buffered writes change them). */
static int tess_write_inode_live(struct tess_sb *s, struct inode *inode,
				 struct writeback_control *wbc)
{
	/* Only growing: other nodes may hold other bytes of the file
	 * (§9.2) and have made it longer, or changed it later. */
	struct tess_setattr sa = {
		.valid = TESS_SET_SIZE | TESS_SET_MTIME | TESS_SET_CTIME |
			 TESS_SET_GROW,
		.size = i_size_read(inode),
		.mtime = tts(inode_get_mtime(inode)),
		.ctime = tts(inode_get_ctime(inode)),
		.expected_gen = inode->i_generation,
	};
	u32 meta = READ_ONCE(TESS_I(inode)->fmeta);
	struct tess_attr a;
	int err;

	/* Only a node holding bytes of the file in XW may publish size and
	 * mtime; an unlinked file has nobody to see them, but an O_TMPFILE
	 * file not named yet may be linked after this (its fsync wrote them:
	 * skipped, they were lost, and the inode left clean). */
	if (!S_ISREG(inode->i_mode) ||
	    (!inode->i_nlink && !READ_ONCE(TESS_I(inode)->tmpfile)) ||
	    !READ_ONCE(TESS_I(inode)->size_valid) ||
	    READ_ONCE(TESS_I(inode)->dead))
		return 0;
	/* Its metanode mapped its blocks (§9.9): it publishes them there,
	 * the inode record staying with it. */
	if (meta && READ_ONCE(s->file_ship)) {
		err = tess_file_call(s, meta, TESS_DIROP_FSIZE, inode->i_ino,
				     inode->i_generation, 0, 0, sa.size,
				     sa.mtime, sa.ctime,
				     wbc->sync_mode == WB_SYNC_ALL, &a);
		if (!err) {
			inode->i_blocks = a.blocks;
			return 0;
		}
		if (err == -ESTALE) {
			WRITE_ONCE(TESS_I(inode)->dead, true);
			return 0;
		}
		/* Not (reachable as) its metanode any more: here from now. */
		cmpxchg(&TESS_I(inode)->fmeta, meta, 0);
	}
	if (wbc->sync_mode != WB_SYNC_ALL) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		/* Freed while this waited: the number may be another file's. */
		if (!err && READ_ONCE(TESS_I(inode)->dead)) {
			tess_meta_end_concurrent(s, nofs);
			tess_op_free(op);
			return 0;
		}
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_setattr_c(s->fs, op,
							   inode->i_ino, &sa,
							   tess_now(), &a),
					 tess_fs_setattr(s->fs, inode->i_ino,
							 &sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
		if (err == -ESTALE) {
			WRITE_ONCE(TESS_I(inode)->dead, true);
			return 0;
		}
		if (!err)
			inode->i_blocks = a.blocks;
		return err;
	}
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (err)
		return err;
	if (READ_ONCE(TESS_I(inode)->dead)) {
		tess_meta_end(s);
		return 0;
	}
	err = TESS_RUN(s, tess_fs_setattr(s->fs, inode->i_ino, &sa, tess_now(),
					  &a));
	if (err == -ESTALE) {
		tess_meta_end(s);
		WRITE_ONCE(TESS_I(inode)->dead, true);
		return 0;
	}
	/* The commit's I/O without the mount lock (a flush of the data
	 * disks under it held every other operation for its seconds). */
	if (!err && wbc->sync_mode == WB_SYNC_ALL)
		err = tess_commit_unlocked(s, false);
	tess_meta_end(s);
	if (!err)
		inode->i_blocks = a.blocks;
	return err;
}

int tess_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);

	if (tess_is_snap_ino(inode->i_ino))
		return 0;
	return tess_write_inode_live(s, inode, wbc);
}


/*
 * This node is about to free the file of `inode`, an orphan nobody has
 * open: drop its pages and wait for those being written (§10.4). The
 * tokens freeing takes make the other nodes do so, not this one. False if
 * it is open here after all. Called without the mount lock: the writes
 * waited for take it.
 */
static bool drop_freed(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);

	spin_lock(&ti->open_lock);
	if (atomic_read(&ti->opens)) {
		spin_unlock(&ti->open_lock);
		return false;
	}
	WRITE_ONCE(ti->dead, true);
	spin_unlock(&ti->open_lock);
	tess_statcache_invalidate(inode);
	truncate_inode_pages(inode->i_mapping, 0);
	tess_dirty_release_inode(inode, 0, true);
	return true;
}

/*
 * Free orphan `ino` of generation `gen` (0: any) if no node has it open:
 * the Open token in XW, taken without waiting, says so. Otherwise the
 * last node to close it frees it. Called without the mount lock; returns
 * 1 if it freed the inode.
 */
int tess_free_orphan(struct tess_sb *s, u64 ino, u32 gen)
{
	struct tess_attr a;
	struct inode *inode = NULL;
	struct tess_op *op;
	unsigned int nofs;
	bool dropped = false;
	u32 step = TESS_FREE_LEAVE;
	int err;

	err = tess_pin_held(s, TESS_KEY_OPEN, ino, TESS_MODE_XW, false);
	if (err == -EWOULDBLOCK)
		return 0;
	if (err)
		return err;
	op = tess_op_new(ino);
	if (!op) {
		err = -ENOMEM;
		goto unpin;
	}
again:
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (err)
		goto free_op;
	/* Free it only if this is still the unlinked inode. */
	err = TESS_RUN_C(s, op, nofs,
			 tess_fs_getattr_for_change_c(s->fs, op, ino, &a),
			 tess_fs_getattr_for_change(s->fs, ino, &a));
	if (!err)
		step = tess_free_step(gen, a.generation, a.nlink, dropped);
	if (!err && step != TESS_FREE_LEAVE) {
		if (step == TESS_FREE_DROP_PAGES) {
			/* Look up this node's cached copy of exact (ino, gen)
			 * outside meta_rwsem before freeing any block or record
			 * so its dirty pages cannot land on a reused inode. */
			tess_meta_end_concurrent(s, nofs);
			inode = ilookup5(s->sb, ino, iget_test, &a);
			if (inode && !drop_freed(inode))
				goto free_op;	/* its last close frees it */
			dropped = true;
			goto again;
		}
		if (S_ISREG(a.mode))
			err = tess_trim_concurrent(s, op, &nofs, ino,
						   a.generation, 0);
		if (!err)
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_free_inode_c(s->fs, op, ino,
							      a.generation),
					 tess_fs_free_inode(s->fs, ino,
							    a.generation));
		if (!err)
			err = 1;
	} else if (err == -ESTALE) {
		err = 0;	/* already freed */
	}
	tess_meta_end_concurrent(s, nofs);
free_op:
	tess_op_free(op);
unpin:
	tess_tok_put_mode(s, TESS_KEY_OPEN, ino, TESS_MODE_XW);
	if (inode)
		iput(inode);
	return err;
}

/*
 * Unlinked inodes no node has open are freed in the background, as
 * CephFS's purge queue and XFS's inode GC do: an unlink (or the last
 * close of an unlinked file) returns once the name is gone and the inode
 * is an orphan (§10.3), which is durable; freeing its blocks and record
 * takes the file's range, inode-object and open tokens and runs here.
 * syncfs and unmount wait for it; a crash leaves orphans that the next
 * mount (or recovery) frees.
 */
struct tess_reap {
	struct list_head list;
	u64 seq;
	u64 ino;
	u32 gen;
	bool reg;
	bool blocks;	/* had blocks when evicted: worth freeing where
			 * they were allocated (reap_send) */
	bool here;	/* sent here by another node: not sent on */
};

/*
 * Have `node`, which holds the file's InodeObj token (it wrote the file,
 * so its blocks are mostly in its allocation regions), free orphan
 * `r->ino` (DirOp REAP, §10.4): true when it did (or found it freed or
 * open). Freed here, the allocation-map tokens of the regions came here
 * one at a time while that node allocated from them (GPFS routes a
 * deallocation to the node using the region likewise, FAST '02 §3.5).
 */
static bool reap_send(struct tess_sb *s, u32 node, const struct tess_reap *r)
{
	struct tess_dirop *op = kzalloc(sizeof(*op), GFP_NOFS);
	struct tess_dir_reply rep;
	int err;

	if (!op)
		return false;
	op->op = TESS_DIROP_REAP;
	op->ino = r->ino;
	op->mode = r->gen;
	op->now = tess_now();
	err = tess_dir_call(node, s->fs_id, op, &rep);
	kfree(op);
	if (!err && !rep.err && !(rep.flags & TESS_DIRR_NOT_METANODE)) {
		if (node < 256) {
			spin_lock(&s->reap_lock);
			__set_bit(node, s->reap_nodes);
			spin_unlock(&s->reap_lock);
		}
		return true;
	}
	return false;
}

static int reap_one(struct tess_sb *s, const struct tess_reap *r)
{
	struct tess_tok_extra *x;
	int err;

	if (!r->reg)
		return tess_free_orphan(s, r->ino, r->gen);
	/* An empty file has no blocks to free where they were allocated:
	 * asking who holds it would only add a round trip per file (a
	 * shared directory's unlinks free thousands at their syncfs). */
	if (r->blocks && !r->here && READ_ONCE(s->dir_ship)) {
		u32 held, node = 0;

		held = tess_tok_mode_key(s, TESS_KEY_INOOBJ, r->ino);
		/* Held by one other node (get_or_ship never names this
		 * one): that node frees it; held by several, or by
		 * nobody: taken here, freed here. */
		if (held < TESS_MODE_XW &&
		    tess_tok_get_or_ship(s, r->ino, TESS_MODE_XW, &node) == 1 &&
		    node && reap_send(s, node, r))
			return 0;
	}
	/* Other nodes write back and drop the file's data first. The
	 * tokens freeing takes (its blocks, its open token) come in the
	 * same round trip where nobody holds them. */
	x = kmalloc(sizeof(*x), GFP_NOFS);
	if (x) {
		x->n = 2;
		x->type[0] = TESS_KEY_INOOBJ;
		x->type[1] = TESS_KEY_OPEN;
		x->ino[0] = x->ino[1] = r->ino;
		x->mode[0] = x->mode[1] = TESS_MODE_XW;
	}
	err = tess_tok_get_with(s, TESS_KEY_RANGE, r->ino, TESS_MODE_XW, x);
	kfree(x);
	if (err)
		return err;
	err = tess_free_orphan(s, r->ino, r->gen);
	tess_tok_put(s, TESS_KEY_RANGE, r->ino);
	return err;
}

/* Ask for the record units of the orphans in `todo` this node does not
 * hold XW, up to 1 + TESS_TOK_EXTRA_MAX per round trip: the first as
 * the token asked for, the rest as extras, granted where nobody holds
 * them. Orphans unlinked for this node by a metanode have their units
 * back at the token server (tess_shed at the COMMIT before the reap),
 * and freeing them one by one would fetch each unit in its own round
 * trip (§10.4). A unit not granted here is fetched by the free itself. */
static void reap_fetch_units(struct tess_sb *s, struct list_head *todo)
{
	struct tess_tok_extra *x;
	struct tess_reap *r;
	u64 first = 0, last = 0;
	bool have = false;

	x = kmalloc(sizeof(*x), GFP_NOFS);
	if (!x)
		return;
	x->n = 0;
	list_for_each_entry(r, todo, list) {
		u64 unit = 0;
		u32 held;

		held = tess_tok_rec_key(s, r->ino, &unit);
		if (held >= TESS_MODE_XW || (have && unit == last))
			continue;
		last = unit;
		if (!have) {
			first = unit;
			have = true;
			continue;
		}
		x->type[x->n] = TESS_KEY_INOREC;
		x->ino[x->n] = unit;
		x->mode[x->n] = TESS_MODE_XW;
		if (++x->n < TESS_TOK_EXTRA_MAX)
			continue;
		if (!tess_tok_get_with(s, TESS_KEY_INOREC, first, TESS_MODE_XW,
				       x))
			tess_tok_put(s, TESS_KEY_INOREC, first);
		x->n = 0;
		have = false;
	}
	if (have && !tess_tok_get_with(s, TESS_KEY_INOREC, first,
				       TESS_MODE_XW, x))
		tess_tok_put(s, TESS_KEY_INOREC, first);
	kfree(x);
}

#define TESS_REAP_STEP (TESS_TOK_EXTRA_MAX + 1)

void tess_reap_work(struct work_struct *work)
{
	struct tess_sb *s = container_of(to_delayed_work(work), struct tess_sb,
					 reap_work);
	struct tess_reap *r, *n;
	LIST_HEAD(todo);
	u64 last_seq = 0;
	unsigned int count = 0;
	bool more;
	int err;

	spin_lock(&s->reap_lock);
	list_for_each_entry_safe(r, n, &s->reaps, list) {
		list_move_tail(&r->list, &todo);
		last_seq = r->seq;
		s->n_reaps--;
		if (++count >= TESS_REAP_STEP)
			break;
	}
	if (list_empty(&todo)) {
		WRITE_ONCE(s->reap_done, s->reap_seq);
		spin_unlock(&s->reap_lock);
		wake_up_all(&s->reap_wq);
		return;
	}
	spin_unlock(&s->reap_lock);

	if (!READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn))
		reap_fetch_units(s, &todo);
	list_for_each_entry_safe(r, n, &todo, list) {
		list_del(&r->list);
		/* Expelled or withdrawn: another node's recovery, or
		 * the next mount, frees the orphan. */
		if (!READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn)) {
			err = reap_one(s, r);
			if (err < 0)
				pr_err("tessera: freeing inode %llu failed: %d\n",
				       r->ino, err);
		}
		kfree(r);
		cond_resched();
	}

	spin_lock(&s->reap_lock);
	if (last_seq > s->reap_done)
		WRITE_ONCE(s->reap_done, last_seq);
	more = !list_empty(&s->reaps);
	if (!more)
		WRITE_ONCE(s->reap_done, s->reap_seq);
	spin_unlock(&s->reap_lock);
	wake_up_all(&s->reap_wq);

	if (more && !READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn))
		mod_delayed_work(tm.maint_wq, &s->reap_work, 0);
	else if (READ_ONCE(s->mounted))
		mod_delayed_work(tm.maint_wq, &s->shed_work, 2 * HZ);
}

/*
 * Free unlinked inode `ino` (generation `gen`; `reg`: a regular file)
 * in the background, unless an open somewhere keeps it. The reaper waits
 * for a pause in this node's unlinks (TESS_REAP_*): a free changes the
 * inode's map block, which a metanode unlinking this node's files (§9.8)
 * changes too, to mark each an orphan. Freed while the unlinks went on,
 * the map block's token went back and forth every few files; once they
 * pause, the metanode no longer changes it.
 */
void tess_reap(struct tess_sb *s, u64 ino, u32 gen, bool reg, bool blocks)
{
	struct tess_reap *r = kmalloc(sizeof(*r), GFP_NOFS);
	unsigned long delay;
	long left;

	if (!r) {
		/* Not here: reaping waits for the file's inodes to leave the
		 * cache, and the caller may be evicting one. */
		pr_warn_ratelimited("tessera: no memory to free inode %llu; it is freed at the next mount\n",
				    ino);
		return;
	}
	r->ino = ino;
	r->gen = gen;
	r->reg = reg;
	r->blocks = blocks;
	r->here = false;
	spin_lock(&s->reap_lock);
	r->seq = ++s->reap_seq;
	list_add_tail(&r->list, &s->reaps);
	if (!s->n_reaps++)
		s->reap_since = jiffies;
	left = (long)(s->reap_since + msecs_to_jiffies(TESS_REAP_MAX_MS) -
		      jiffies);
	delay = s->n_reaps >= TESS_REAP_BATCH || left <= 0 ? 0 :
		min_t(unsigned long, left,
		      msecs_to_jiffies(TESS_REAP_QUIET_MS));
	spin_unlock(&s->reap_lock);
	mod_delayed_work(tm.maint_wq, &s->reap_work, delay);
}

/*
 * Free orphan `ino` of generation `gen` (0: any), a regular file another
 * node sent here (DirOp REAP): 0 freed or left (open, gone), or an error.
 * Runs on the DIR workqueue; the sender's reaper waits for it, so its
 * syncfs still finds the file freed.
 */
int tess_reap_here(struct tess_sb *s, u64 ino, u32 gen)
{
	struct tess_reap r = { .ino = ino, .gen = gen, .reg = true,
			       .here = true };
	int err;

	/* Open here: noted, as a revoke of its Open token in XW would be
	 * (tess_flock_revoke), so its last close here frees it. Checked and
	 * noted under the mount lock, which tess_file_release unpins under
	 * before it looks for the note. */
	tess_drop_idle_open_ino(s, ino, true);
	err = tess_tok_pins_key(s, TESS_KEY_OPEN, ino) > 0;
	if (err && xa_err(xa_store(&s->open_wanted, ino, xa_mk_value(1),
				   GFP_NOFS)))
		pr_warn_ratelimited("tessera: no memory to note that inode %llu was unlinked elsewhere; it is freed at the next mount\n",
				    ino);
	if (err)
		return 0;
	err = reap_one(s, &r);
	return err < 0 ? err : 0;
}

static void reap_flush_until(struct tess_sb *s, unsigned long timeout)
{
	u64 target;
	bool done;

	if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
		return;
	spin_lock(&s->reap_lock);
	target = s->reap_seq;
	done = READ_ONCE(s->reap_done) >= target;
	spin_unlock(&s->reap_lock);
	if (done)
		return;
	mod_delayed_work(tm.maint_wq, &s->reap_work, 0);
	if (timeout) {
		wait_event_timeout(s->reap_wq,
				   READ_ONCE(s->reap_done) >= target ||
				   READ_ONCE(s->expelled) ||
				   READ_ONCE(s->withdrawn),
				   timeout);
	} else {
		wait_event(s->reap_wq,
			   READ_ONCE(s->reap_done) >= target ||
			   READ_ONCE(s->expelled) ||
			   READ_ONCE(s->withdrawn));
	}
}

/* Whether unlinked inodes are queued for reaping on this mount. */
bool tess_reap_pending(struct tess_sb *s)
{
	bool pending;

	if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
		return false;
	spin_lock(&s->reap_lock);
	pending = READ_ONCE(s->reap_done) < s->reap_seq;
	spin_unlock(&s->reap_lock);
	return pending;
}

/*
 * Prompt queued orphan reaping on this mount without waiting (safe from
 * Work::Op without forming a Work::Op -> maint_wq -> RevokeRange -> Op
 * queue cycle). Snapshots s->reap_seq into *out_target when target == 0,
 * returning -EAGAIN while s->reap_done < target and 0 once drained.
 */
int tess_reap_kick(struct tess_sb *s, u64 target, u64 *out_target)
{
	bool done, queued;

	if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn)) {
		if (out_target)
			*out_target = target;
		return 0;
	}
	spin_lock(&s->reap_lock);
	if (!target)
		target = s->reap_seq;
	done = READ_ONCE(s->reap_done) >= target;
	queued = !done && !list_empty(&s->reaps);
	spin_unlock(&s->reap_lock);
	if (out_target)
		*out_target = target;
	if (queued)
		mod_delayed_work(tm.maint_wq, &s->reap_work, 0);
	return done ? 0 : -EAGAIN;
}

/* Free the inodes queued so far now (syncfs, unmount, low space). */
void tess_reap_flush(struct tess_sb *s)
{
	reap_flush_until(s, 0);
}

/* Bounded reap flush for statfs/fstatfs so callers (e.g. xfs_io) never
 * stall for minutes behind a concurrent bulk rm -rf. */
void tess_reap_flush_statfs(struct tess_sb *s)
{
	reap_flush_until(s, 2 * HZ);
}

/* Commit remote nodes that reaped files for this mount so their freed blocks
 * leave quarantine and reach the allocation manager before syncfs returns. */
int tess_reap_commit(struct tess_sb *s)
{
	DECLARE_BITMAP(nodes, 256);
	unsigned int node;

	spin_lock(&s->reap_lock);
	bitmap_copy(nodes, s->reap_nodes, 256);
	bitmap_zero(s->reap_nodes, 256);
	spin_unlock(&s->reap_lock);
	for_each_set_bit(node, nodes, 256) {
		int e = tess_dir_commit_node(s, node);

		if (e && !tess_err_passes(e))
			return e;
	}
	return 0;
}

/* Shed what can go now; mount locked, returned unlocked (the actions
 * the relinquish leaves run without it). */
#define TESS_SHED_REC_MAX 256

static u32 shed_now(struct tess_sb *s, u32 *wait)
{
	u64 *rec_units = kmalloc_array(TESS_SHED_REC_MAX, sizeof(*rec_units),
				       GFP_NOFS);
	u32 n_rec = 0, went, i;

	tess_ctl_lock();
	tess_tok_all_lock(s);
	went = tess_fs_tok_shed(s->fs, tm.node, wait, rec_units,
				rec_units ? TESS_SHED_REC_MAX : 0, &n_rec);
	if (went) {
		if (rec_units && n_rec <= TESS_SHED_REC_MAX) {
			for (i = 0; i < n_rec; i++)
				tess_rec_gone_unit(s, rec_units[i]);
		} else {
			atomic_long_inc(&s->rec_all);
			atomic_long_inc(&s->obj_all);
			tess_meta_gen_bump(s);
		}
	}
	tess_tok_all_unlock(s);
	tess_unlock(s);
	tess_run_actions();
	tess_ctl_unlock();
	kfree(rec_units);
	return went;
}

/*
 * Give back the tokens of the inode record units every record of which
 * this node freed (§9.8): kept, the next node to make inodes there (the
 * metanode making this node's files) revoked them one at a time; given
 * back, its first request takes a run of them (prefetch takes free keys
 * only). A metanode likewise gives back the units of the inodes it
 * unlinked for the nodes that free them (serve_free), at their COMMIT. Units a replay of this journal could still write wait for one
 * commit and checkpoint for them all (a revoke pays one each), as a
 * revoke's would.
 */
void tess_shed(struct tess_sb *s)
{
	u32 wait = 0;
	int err;

	tess_lock(s);
	if (tess_mount_refuses(s, TESS_WANT_BACKGROUND)) {
		tess_unlock(s);
		return;
	}
	shed_now(s, &wait);
	if (!wait)
		return;
	tess_lock(s);
	err = tess_commit_unlocked(s, true);
	if (!err)
		err = tess_checkpoint_unlocked(s);
	if (err) {
		tess_unlock(s);
		return;
	}
	shed_now(s, &wait);
}

void tess_shed_work(struct work_struct *work)
{
	tess_shed(container_of(to_delayed_work(work), struct tess_sb,
			       shed_work));
}

void tess_tok_maybe_reclaim(struct tess_sb *s, int delta)
{
	int cur = atomic_add_return(delta, &s->tok_cached);
	unsigned int soft;

	if (cur < 0) {
		atomic_set(&s->tok_cached, 0);
		return;
	}
	if (delta <= 0 || !READ_ONCE(s->mounted) || !tm.maint_wq)
		return;
	soft = tess_max_tokens() * 7 / 8;
	if (cur > (int)soft && (cur & 63) == 0 && !tess_tok_reclaim_paused(s))
		queue_work(tm.maint_wq, &s->reclaim_work);
}

/* An inode of the number that may have pages: one evicted (I_CLEAR) has
 * none left. Under the inode hash lock. */
static int match_with_pages(struct inode *inode, u64 ino, void *found)
{
	if (inode->i_ino != ino ||
	    (inode_state_read_once(inode) & I_CLEAR))
		return 0;
	*(bool *)found = true;
	return -1;
}

static void drain_evict_ring(struct tess_sb *s)
{
	u64 batch[64];
	u8 cached[64];
	u32 n;

	for (;;) {
		unsigned long flags;
		u32 i;

		spin_lock_irqsave(&s->evict_lock, flags);
		n = min_t(u32, s->evict_count, ARRAY_SIZE(batch));
		for (i = 0; i < n; i++) {
			batch[i] = s->evict_ring[s->evict_head];
			s->evict_head = (s->evict_head + 1) %
					ARRAY_SIZE(s->evict_ring);
		}
		s->evict_count -= n;
		spin_unlock_irqrestore(&s->evict_lock, flags);
		if (!n)
			break;
		tess_tok_all_lock(s);
		for (i = 0; i < n; i++) {
			bool found = false;

			find_inode_nowait(s->sb, batch[i], match_with_pages,
					  &found);
			cached[i] = found;
		}
		tess_fs_tok_note_evicted(s->fs, batch, cached, n);
		tess_tok_all_unlock(s);
	}
}

/* One pass, bounded in what it looks at and gives up; `*next`: what to do
 * then (TESS_RECLAIM_*). Mount locked on entry, not on return. */
static u32 reclaim_now(struct tess_sb *s, u32 max_drop, u32 *next)
{
	u64 *rec_units = NULL, *obj_inos = NULL, *xattr_inos = NULL;
	u32 n_rec = 0, n_obj = 0, n_xattr = 0, pause = 0, went, i;
	u32 cap = min_t(u32, max_drop, TESS_RECLAIM_BATCH);
	u8 idle = !atomic_read(&s->tok_inflight);

	rec_units = kmalloc_array(cap, sizeof(*rec_units), GFP_NOFS);
	obj_inos = kmalloc_array(cap, sizeof(*obj_inos), GFP_NOFS);
	xattr_inos = kmalloc_array(cap, sizeof(*xattr_inos), GFP_NOFS);
	tess_ctl_lock();
	tess_tok_all_lock(s);
	went = tess_fs_tok_reclaim(s->fs, tm.node, cap, tess_now_ms(), idle,
				   next, &pause,
				   rec_units, rec_units ? cap : 0, &n_rec,
				   obj_inos, obj_inos ? cap : 0, &n_obj,
				   xattr_inos, xattr_inos ? cap : 0, &n_xattr);
	WRITE_ONCE(s->reclaim_after, jiffies + msecs_to_jiffies(pause));
	atomic_set(&s->tok_cached, tess_fs_tok_cached(s->fs));
	if (went) {
		if (rec_units && n_rec <= cap) {
			for (i = 0; i < n_rec; i++)
				tess_rec_gone_unit(s, rec_units[i]);
		} else if (n_rec > 0) {
			atomic_long_inc(&s->rec_all);
		}
		if (obj_inos && n_obj <= cap) {
			for (i = 0; i < n_obj; i++) {
				tess_obj_gone_ino(s, obj_inos[i]);
				tess_dir_names_gone(s, obj_inos[i]);
			}
		} else if (n_obj > 0) {
			atomic_long_inc(&s->obj_all);
			tess_meta_gen_bump(s);
		}
	}
	tess_tok_all_unlock(s);
	tess_unlock(s);
	tess_run_actions();
	tess_ctl_unlock();
	if (obj_inos) {
		u32 lim = min_t(u32, n_obj, cap);

		for (i = 0; i < lim; i++)
			tess_forget_acls(s, TESS_KEY_INOOBJ, obj_inos[i]);
	}
	for (i = 0; i < n_xattr; i++)
		tess_forget_acls(s, TESS_KEY_INOOBJ, xattr_inos[i]);
	kfree(rec_units);
	kfree(obj_inos);
	kfree(xattr_inos);
	return went;
}

/*
 * Bounded token cache reclamation (§9.5): drains VFS-evicted inode hints,
 * relinquishes excess user-scope tokens down to 3/4 of max_tokens (or
 * shrinker demand), committing and checkpointing at most once per turn
 * through the tokens for dirty XW keys. A pass holds the mount lock, the node
 * lock and every token bucket, which all operations of the mount need: it is
 * short whatever the number of tokens, and the next one is queued.
 */
void tess_tok_reclaim_work(struct work_struct *work)
{
	struct tess_sb *s = container_of(work, struct tess_sb, reclaim_work);
	unsigned int cap = tess_max_tokens();
	unsigned int soft = cap * 7 / 8;
	unsigned int target = cap * 3 / 4;
	unsigned int floor = max_t(unsigned int, 1024U, cap / 8);
	u32 cached, want, drop, next = TESS_RECLAIM_PAUSE, went;
	bool more;

	tess_lock(s);
	if (tess_mount_refuses(s, TESS_WANT_BACKGROUND)) {
		tess_unlock(s);
		return;
	}
	drain_evict_ring(s);
	tess_tok_all_lock(s);
	cached = tess_fs_tok_cached(s->fs);
	if (s->reclaim_cap != cap) {
		s->reclaim_cap = cap;
		tess_fs_tok_reclaim_reset(s->fs);
		WRITE_ONCE(s->reclaim_after, jiffies);
	}
	tess_tok_all_unlock(s);
	atomic_set(&s->tok_cached, cached);

	want = (u32)max(0, atomic_xchg(&s->reclaim_want, 0));
	more = s->reclaim_active;
	s->reclaim_active = false;
	if (cached <= soft && want == 0 && !more) {
		tess_unlock(s);
		return;
	}
	if (want > 0) {
		u32 shrink_tgt = cached > want ? cached - want : 0;

		target = min_t(unsigned int, target, max_t(u32, shrink_tgt, floor));
	}
	if (cached <= target) {
		tess_unlock(s);
		return;
	}
	drop = min_t(u32, cached - target, TESS_RECLAIM_BATCH);
	went = reclaim_now(s, drop, &next);
	if (next == TESS_RECLAIM_PAUSE ||
	    tess_mount_refuses(s, TESS_WANT_BACKGROUND))
		return;
	if (next == TESS_RECLAIM_COMMIT) {
		int err;

		tess_lock(s);
		err = tess_commit_unlocked(s, true);
		if (!err)
			err = tess_checkpoint_unlocked(s);
		tess_unlock(s);
		if (err)
			return;
	}
	/* What the shrinker asked for beyond this pass. */
	if (want > went)
		atomic_add(want - went, &s->reclaim_want);
	if (atomic_read(&s->tok_cached) > (int)target) {
		s->reclaim_active = true;
		queue_work(tm.maint_wq, &s->reclaim_work);
	}
}

/* Forget the queue (a withdrawn or failed mount): orphans stay orphans. */
void tess_reap_drop(struct tess_sb *s)
{
	struct tess_reap *r, *n;
	LIST_HEAD(drop);

	cancel_delayed_work_sync(&s->reap_work);
	spin_lock(&s->reap_lock);
	list_splice_init(&s->reaps, &drop);
	s->n_reaps = 0;
	WRITE_ONCE(s->reap_done, s->reap_seq);
	spin_unlock(&s->reap_lock);
	wake_up_all(&s->reap_wq);
	list_for_each_entry_safe(r, n, &drop, list) {
		list_del(&r->list);
		kfree(r);
	}
}

/*
 * The metanode frees `inode` (it unlinked its last name): its eviction
 * here leaves it, unless it is open here (an open racing with the
 * unlink). Paired with tess_file_open(): either the open sees `freed`
 * and clears it, or this sees the open.
 */
void tess_mark_freed(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);

	WRITE_ONCE(ti->freed, true);
	smp_mb();
	if (atomic_read(&ti->opens))
		WRITE_ONCE(ti->freed, false);
}

void tess_open_cache_drop(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	bool drop = false;

	if (!s || !READ_ONCE(ti->open_cached))
		return;
	spin_lock(&s->open_cached_lock);
	spin_lock(&ti->open_lock);
	if (!atomic_read(&ti->opens) && ti->open_cached) {
		ti->open_cached = false;
		ti->open_wanted = false;
		hash_del(&ti->open_node);
		drop = true;
	}
	spin_unlock(&ti->open_lock);
	spin_unlock(&s->open_cached_lock);
	if (drop)
		tess_tok_unpin_key(s, TESS_KEY_OPEN, inode->i_ino);
}

bool tess_drop_idle_open_ino(struct tess_sb *s, u64 ino, bool mark_wanted)
{
	struct tess_inode *ti;
	struct hlist_node *tmp;
	u32 unpins = 0;

	if (!s || !s->sb)
		return false;
	spin_lock(&s->open_cached_lock);
	hash_for_each_possible_safe(s->open_cached, ti, tmp, open_node, ino) {
		if (ti->vfs.i_ino != ino)
			continue;
		spin_lock(&ti->open_lock);
		if (!atomic_read(&ti->opens) && ti->open_cached) {
			ti->open_cached = false;
			ti->open_wanted = false;
			hash_del(&ti->open_node);
			unpins++;
		} else if (atomic_read(&ti->opens) > 0 && mark_wanted) {
			WRITE_ONCE(ti->open_wanted, true);
		}
		spin_unlock(&ti->open_lock);
	}
	bool dropped = unpins > 0;

	spin_unlock(&s->open_cached_lock);
	while (unpins--)
		tess_tok_unpin_key(s, TESS_KEY_OPEN, ino);
	return dropped;
}

/*
 * Drop one inode's cached full-file Range(RO) pin (§11.2) without taking
 * s->meta_rwsem: detaches under s->range_ro_lock, waits for active lockless
 * readers to drain, then unpins Range(RO) on its local token bucket.
 */
static void range_ro_drop_ti(struct tess_sb *s, struct tess_inode *ti)
{
	u64 ino = ti->vfs.i_ino;
	struct inode *pin = NULL;
	bool unpin = false;

	spin_lock(&s->range_ro_lock);
	if (!ti->range_ro_cached) {
		spin_unlock(&s->range_ro_lock);
		return;
	}
	WRITE_ONCE(ti->range_ro_draining, true);
	smp_mb();
	ti->range_ro_cached = false;
	hash_del(&ti->range_ro_node);
	if (atomic_dec_and_test(&ti->range_ro_refs)) {
		unpin = true;
	} else {
		pin = igrab(&ti->vfs);
	}
	spin_unlock(&s->range_ro_lock);

	if (!unpin)
		wait_event(s->ro_read_wq, atomic_read(&ti->range_ro_refs) == 0);
	tess_tok_unpin_range_key(s, ino, TESS_MODE_RO, 0, U64_MAX);
	WRITE_ONCE(ti->range_ro_draining, false);
	wake_up_all(&s->ro_read_wq);
	if (pin)
		iput(pin);
}

void tess_range_ro_drop_inode(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);

	if (!s || !READ_ONCE(ti->range_ro_cached))
		return;
	range_ro_drop_ti(s, ti);
}

void tess_range_ro_drop_ino(struct tess_sb *s, u64 ino)
{
	struct tess_inode *ti;
	struct hlist_node *tmp;

	if (!s || !s->sb)
		return;
	for (;;) {
		struct inode *pin = NULL;
		bool fast_unpin = false;
		struct tess_inode *target = NULL;

		spin_lock(&s->range_ro_lock);
		hash_for_each_possible_safe(s->range_ro_cached, ti, tmp,
					    range_ro_node, ino) {
			if (ti->vfs.i_ino != ino || !ti->range_ro_cached)
				continue;
			WRITE_ONCE(ti->range_ro_draining, true);
			smp_mb();
			ti->range_ro_cached = false;
			hash_del(&ti->range_ro_node);
			target = ti;
			if (atomic_dec_and_test(&ti->range_ro_refs))
				fast_unpin = true;
			else
				pin = igrab(&ti->vfs);
			break;
		}
		spin_unlock(&s->range_ro_lock);
		if (!target)
			return;
		if (!fast_unpin)
			wait_event(s->ro_read_wq,
				   atomic_read(&target->range_ro_refs) == 0);
		tess_tok_unpin_range_key(s, ino, TESS_MODE_RO, 0, U64_MAX);
		WRITE_ONCE(target->range_ro_draining, false);
		wake_up_all(&s->ro_read_wq);
		if (pin)
			iput(pin);
	}
}

/* ---- Per-inode Extent Cache (§11.2) ------------------------------------ */

void tess_extcache_free(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);

	kvfree(ti->exts);
	ti->exts = NULL;
	ti->n_exts = 0;
	ti->cap_exts = 0;
	ti->ext_gen = 0;
}

bool tess_extcache_lookup(struct inode *inode, u64 blk, struct tess_loc *out)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	unsigned long gen;
	u32 lo, hi;
	bool hit = false;

	if (!s || tess_is_snap_ino(inode->i_ino) ||
	    READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
		return false;
	if (!READ_ONCE(ti->ext_gen))
		return false;
	down_read(&ti->ext_rwsem);
	gen = tess_inode_ext_gen(inode);
	if (!ti->n_exts || ti->ext_gen != gen)
		goto out;
	lo = 0;
	hi = ti->n_exts;
	while (lo < hi) {
		u32 mid = lo + ((hi - lo) >> 1);
		const struct tess_ext_run *r = &ti->exts[mid];

		if (blk < r->logical) {
			hi = mid;
		} else if (blk >= r->logical + r->count) {
			lo = mid + 1;
		} else {
			u64 delta = (blk - r->logical) * s->block_size;

			memset(out, 0, sizeof(*out));
			out->disk = r->disk;
			out->len = r->len;
			out->off = r->disk ? r->off + delta : 0;
			out->ino = inode->i_ino;
			out->logical = blk;
			if (r->disk) {
				int k;

				for (k = 0; k < 2; k++) {
					out->alt[k].disk = r->alt[k].disk;
					out->alt[k].off = r->alt[k].disk ?
						r->alt[k].off + delta : 0;
				}
			}
			hit = true;
			break;
		}
	}
out:
	up_read(&ti->ext_rwsem);
	return hit;
}

static bool ext_can_merge_after(const struct tess_ext_run *r, u64 blk,
				const struct tess_loc *loc, u64 bs)
{
	u64 delta;

	if (r->logical + r->count != blk)
		return false;
	if (r->disk != loc->disk)
		return false;
	if (r->disk == 0)
		return true;
	if (r->len != bs || loc->len != bs)
		return false;
	delta = (u64)r->count * bs;
	if (r->off + delta != loc->off)
		return false;
	if (r->alt[0].disk != loc->alt[0].disk ||
	    r->alt[1].disk != loc->alt[1].disk)
		return false;
	if (r->alt[0].disk && r->alt[0].off + delta != loc->alt[0].off)
		return false;
	if (r->alt[1].disk && r->alt[1].off + delta != loc->alt[1].off)
		return false;
	return r->count < U32_MAX;
}

static bool ext_matches_blk(const struct tess_ext_run *r, u64 blk,
			    const struct tess_loc *loc, u64 bs)
{
	u64 delta = (blk - r->logical) * bs;

	if (r->disk != loc->disk || r->len != loc->len)
		return false;
	if (!r->disk)
		return true;
	if (r->off + delta != loc->off)
		return false;
	if (r->alt[0].disk != loc->alt[0].disk ||
	    r->alt[1].disk != loc->alt[1].disk)
		return false;
	if (r->alt[0].disk && r->alt[0].off + delta != loc->alt[0].off)
		return false;
	if (r->alt[1].disk && r->alt[1].off + delta != loc->alt[1].off)
		return false;
	return true;
}

static void extcache_put(struct inode *inode, u64 blk,
			 const struct tess_loc *loc, unsigned long gen,
			 bool replace)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	u64 bs = s->block_size;
	u32 lo, hi;

	if (!gen || tess_is_snap_ino(inode->i_ino) ||
	    READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
		return;
	if (gen != tess_inode_ext_gen(inode)) {
		if (replace)
			tess_extcache_invalidate(inode);
		return;
	}
	down_write(&ti->ext_rwsem);
	if (gen != tess_inode_ext_gen(inode)) {
		if (replace)
			tess_extcache_invalidate(inode);
		goto out;
	}
	if (ti->ext_gen != gen) {
		ti->n_exts = 0;
		ti->ext_gen = gen;
	}
	lo = 0;
	hi = ti->n_exts;
	while (lo < hi) {
		u32 mid = lo + ((hi - lo) >> 1);
		const struct tess_ext_run *r = &ti->exts[mid];

		if (blk < r->logical) {
			hi = mid;
		} else if (blk >= r->logical + r->count) {
			lo = mid + 1;
		} else {
			if (!replace || ext_matches_blk(r, blk, loc, bs))
				goto out;
			/* Mapping changed (e.g. hole allocated or subblock grew):
			 * bump generation and reset so no stale reader survives. */
			atomic_long_inc(&ti->local_ext_gen);
			ti->n_exts = 0;
			ti->ext_gen = tess_inode_ext_gen(inode);
			lo = 0;
			break;
		}
	}
	/* Coalesce with preceding run if contiguous. */
	if (lo > 0 && ext_can_merge_after(&ti->exts[lo - 1], blk, loc, bs)) {
		ti->exts[lo - 1].count++;
		goto out;
	}
	if (ti->n_exts >= TESS_EXT_CACHE_MAX) {
		/* Simple bounded eviction: drop oldest half to stay O(1) amortized. */
		u32 drop = ti->n_exts / 2;

		memmove(ti->exts, ti->exts + drop,
			(ti->n_exts - drop) * sizeof(*ti->exts));
		ti->n_exts -= drop;
		lo = lo > drop ? lo - drop : 0;
	}
	if (ti->n_exts == ti->cap_exts) {
		u32 ncap = ti->cap_exts ? min_t(u32, ti->cap_exts * 2,
						TESS_EXT_CACHE_MAX) : 16;
		struct tess_ext_run *ne = kvcalloc(ncap, sizeof(*ne),
						   GFP_NOFS | __GFP_NOWARN);
		if (!ne)
			goto out;
		if (ti->n_exts)
			memcpy(ne, ti->exts, ti->n_exts * sizeof(*ne));
		kvfree(ti->exts);
		ti->exts = ne;
		ti->cap_exts = ncap;
	}
	if (lo < ti->n_exts)
		memmove(&ti->exts[lo + 1], &ti->exts[lo],
			(ti->n_exts - lo) * sizeof(*ti->exts));
	ti->exts[lo] = (struct tess_ext_run){
		.logical = blk,
		.count = 1,
		.len = loc->len,
		.disk = loc->disk,
		.off = loc->disk ? loc->off : 0,
		.alt = { loc->alt[0], loc->alt[1] },
	};
	ti->n_exts++;
out:
	up_write(&ti->ext_rwsem);
}

void tess_extcache_insert(struct inode *inode, u64 blk,
			  const struct tess_loc *loc, unsigned long gen)
{
	extcache_put(inode, blk, loc, gen, false);
}

void tess_extcache_upsert(struct inode *inode, u64 blk,
			  const struct tess_loc *loc, unsigned long gen)
{
	extcache_put(inode, blk, loc, gen, true);
}

void tess_evict_inode(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);

	truncate_inode_pages_final(&inode->i_data);
	if (s && !tess_is_snap_ino(inode->i_ino))
		tess_dirty_release_inode(inode, 0, true);
	clear_inode(inode);
	tess_dircache_drop(inode);
	tess_extcache_free(inode);
	if (s) {
		tess_range_ro_drop_inode(inode);
		tess_open_cache_drop(inode);
		if (!tess_is_snap_ino(inode->i_ino) && READ_ONCE(s->mounted)) {
			unsigned long flags;
			u32 cnt;

			spin_lock_irqsave(&s->evict_lock, flags);
			if (s->evict_count < ARRAY_SIZE(s->evict_ring)) {
				u32 tail = (s->evict_head + s->evict_count) %
					   ARRAY_SIZE(s->evict_ring);

				s->evict_ring[tail] = inode->i_ino;
				s->evict_count++;
			}
			cnt = s->evict_count;
			spin_unlock_irqrestore(&s->evict_lock, flags);
			if (tm.maint_wq &&
			    (cnt >= ARRAY_SIZE(s->evict_ring) / 2 ||
			     (!tess_tok_reclaim_paused(s) &&
			      atomic_read(&s->tok_cached) >
				(int)(tess_max_tokens() * 7 / 8))))
				queue_work(tm.maint_wq, &s->reclaim_work);
		}
	}
	/* `freed`: the metanode that unlinked it frees it (§9.8). */
	if (inode->i_nlink || !s || READ_ONCE(s->expelled) ||
	    tess_is_snap_ino(inode->i_ino) || READ_ONCE(TESS_I(inode)->freed))
		return;
	tess_reap(s, inode->i_ino, inode->i_generation,
		  S_ISREG(inode->i_mode), inode->i_blocks != 0);
}

#define TESS_ORPHAN_BATCH 64

/* Whether a file of this node has `ino` open (pins its Open token). */
static bool tess_inode_open_here(struct tess_sb *s, u64 ino)
{
	tess_drop_idle_open_ino(s, ino, false);
	return tess_tok_pins_key(s, TESS_KEY_OPEN, ino) > 0;
}

/*
 * Free the orphans nobody has open: left by a crash, or unlinked while
 * open on a node that went away (§10.3, I.10). Runs at mount.
 */
void tess_reclaim_orphans(struct tess_sb *s)
{
	u64 *v = kmalloc_array(TESS_ORPHAN_BATCH, sizeof(*v), GFP_KERNEL);
	u64 from = 0, next = 0, freed = 0;
	u8 done = 0;
	u32 n, i;
	int err;

	if (!v)
		return;
	do {
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			break;
		err = TESS_RUN(s, tess_fs_orphans(s->fs, from, &next, &done, v,
						  TESS_ORPHAN_BATCH, &n));
		tess_meta_end(s);
		for (i = 0; !err && i < n; i++) {
			/* Not ours to free while open here. */
			if (tess_inode_open_here(s, v[i]))
				continue;
			/* Take Range in XW first so other nodes write back and
			 * drop their cached pages before the number is reused
			 * (§10.4), matching reap_one's lock order. */
			err = tess_tok_get(s, TESS_KEY_RANGE, v[i],
					   TESS_MODE_XW);
			if (err)
				break;
			err = tess_free_orphan(s, v[i], 0);
			tess_tok_put(s, TESS_KEY_RANGE, v[i]);
			if (err > 0) {
				freed++;
				err = 0;
			}
		}
		from = next;
	} while (!err && !done);
	kfree(v);
	if (err)
		pr_warn("tessera: orphan reclaim: %d\n", err);
	else if (freed)
		pr_info("tessera: reclaimed %llu orphans\n", freed);
}

void tess_orphan_work(struct work_struct *w)
{
	struct tess_sb *s = container_of(w, struct tess_sb, orphan_work);

	if (!tess_mount_refuses(s, TESS_WANT_BACKGROUND))
		tess_reclaim_orphans(s);
}

#define TESS_READDIR_BATCH 32

struct tess_dc_build {
	struct tess_dircache_ent *ents;
	char *names;
	u32 n_ents, cap_ents;
	u32 names_len, cap_names;
	u64 last_next;
	unsigned long gen;
	bool active;
	bool gen_set;
};

static void dc_build_free(struct tess_dc_build *b)
{
	kvfree(b->ents);
	kvfree(b->names);
	b->ents = NULL;
	b->names = NULL;
	b->active = false;
}

static void dc_build_add(struct inode *dir, struct tess_dc_build *b,
			 const struct tess_dirent *e, u32 n)
{
	u32 i, batch_names = 0;
	size_t total_bytes;

	if (!b->active || !n)
		return;
	if (b->n_ents + n > TESS_DIRCACHE_MAX_ENTS) {
		if (b->gen_set)
			WRITE_ONCE(TESS_I(dir)->dc_skip_gen, b->gen);
		dc_build_free(b);
		return;
	}
	for (i = 0; i < n; i++) {
		u64 prev = i ? e[i - 1].next : b->last_next;

		if (!e[i].name_len || e[i].name_len > 255 || e[i].next <= prev) {
			dc_build_free(b);
			return;
		}
		batch_names += e[i].name_len;
	}
	total_bytes = struct_size((struct tess_dircache *)NULL, ents,
				  b->n_ents + n) + b->names_len + batch_names;
	if (total_bytes > TESS_DIRCACHE_MAX_BYTES) {
		if (b->gen_set)
			WRITE_ONCE(TESS_I(dir)->dc_skip_gen, b->gen);
		dc_build_free(b);
		return;
	}
	if (b->n_ents + n > b->cap_ents) {
		u32 ncap = max_t(u32, 32, b->cap_ents ? b->cap_ents * 2 : 32);
		struct tess_dircache_ent *ne;

		while (ncap < b->n_ents + n)
			ncap *= 2;
		if (ncap > TESS_DIRCACHE_MAX_ENTS)
			ncap = TESS_DIRCACHE_MAX_ENTS;
		ne = kvmalloc_array(ncap, sizeof(*ne), GFP_KERNEL);
		if (!ne) {
			dc_build_free(b);
			return;
		}
		if (b->n_ents)
			memcpy(ne, b->ents, b->n_ents * sizeof(*ne));
		kvfree(b->ents);
		b->ents = ne;
		b->cap_ents = ncap;
	}
	if (b->names_len + batch_names > b->cap_names) {
		u32 ncap = max_t(u32, 512,
				 b->cap_names ? b->cap_names * 2 : 512);
		char *nn;

		while (ncap < b->names_len + batch_names)
			ncap *= 2;
		if (ncap > TESS_DIRCACHE_MAX_BYTES)
			ncap = TESS_DIRCACHE_MAX_BYTES;
		nn = kvmalloc(ncap, GFP_KERNEL);
		if (!nn) {
			dc_build_free(b);
			return;
		}
		if (b->names_len)
			memcpy(nn, b->names, b->names_len);
		kvfree(b->names);
		b->names = nn;
		b->cap_names = ncap;
	}
	for (i = 0; i < n; i++) {
		struct tess_dircache_ent *dst = &b->ents[b->n_ents++];

		dst->next = e[i].next;
		dst->ino = e[i].ino;
		dst->name_off = b->names_len;
		dst->name_len = (u8)e[i].name_len;
		dst->ftype = e[i].ftype;
		dst->name_hash = full_name_hash(NULL, e[i].name, e[i].name_len);
		memcpy(b->names + b->names_len, e[i].name, e[i].name_len);
		b->names_len += e[i].name_len;
	}
	b->last_next = e[n - 1].next;
}

static void dc_build_install(struct inode *dir, struct tess_dc_build *b)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_dircache *dc, *old = NULL;
	size_t hdr_ents, total;
	bool ok;

	if (!b->active || !b->gen_set)
		return;
	hdr_ents = struct_size(dc, ents, b->n_ents);
	total = hdr_ents + b->names_len;
	if (total > TESS_DIRCACHE_MAX_BYTES)
		return;
	dc = kvmalloc(total, GFP_KERNEL);
	if (!dc)
		return;
	refcount_set(&dc->ref, 1);
	dc->gen = b->gen;
	dc->eof_pos = b->last_next;
	dc->n_ents = b->n_ents;
	if (b->n_ents) {
		memcpy(dc->ents, b->ents, b->n_ents * sizeof(b->ents[0]));
		memcpy((char *)dc + hdr_ents, b->names, b->names_len);
	}
	ok = !READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
	     !tess_dir_mut_busy(dir) &&
	     tess_dircache_gen(dir) == b->gen &&
	     tess_tok_mode_key(s, TESS_KEY_INOOBJ, dir->i_ino) >=
		     TESS_MODE_RO;
	if (ok)
		old = unrcu_pointer(xchg(&TESS_I(dir)->dircache,
					 RCU_INITIALIZER(dc)));
	if (ok)
		tess_dircache_put(old);
	else
		kvfree(dc);
}

static void tess_dircache_emit(const struct tess_dircache *dc,
			       struct dir_context *ctx)
{
	const char *names = (const char *)&dc->ents[dc->n_ents];
	u64 pos = ctx->pos;
	u32 lo = 0, hi = dc->n_ents, i;

	if (pos > 2) {
		while (lo < hi) {
			u32 mid = lo + ((hi - lo) >> 1);

			if (dc->ents[mid].next <= pos)
				lo = mid + 1;
			else
				hi = mid;
		}
	}
	for (i = lo; i < dc->n_ents; i++) {
		const struct tess_dircache_ent *ent = &dc->ents[i];

		if (!dir_emit(ctx, names + ent->name_off, ent->name_len,
			      ent->ino, ent->ftype))
			return;
		ctx->pos = ent->next;
	}
}

static int tess_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_dc_build b = { .last_next = 2 };
	struct tess_dirent *e;
	u64 fetch_pos;
	bool emit_done = false;
	int err = 0;

	tess_fg_touch();
	err = tess_mount_refuses(s, TESS_WANT_READ);
	if (err)
		return err;
	if (!dir_emit_dots(file, ctx))
		return 0;
	if (likely(!tess_is_snap_ino(dir->i_ino) &&
		   !READ_ONCE(s->withdrawn) && !tess_dir_mut_busy(dir))) {
		struct tess_dircache *dc;
		unsigned long gen;

		rcu_read_lock();
		dc = rcu_dereference(TESS_I(dir)->dircache);
		smp_rmb();
		gen = tess_dircache_gen(dir);
		if (dc && dc->gen == gen && !tess_dir_mut_busy(dir)) {
			if ((u64)ctx->pos >= (u64)dc->eof_pos) {
				rcu_read_unlock();
				return 0;
			}
			if (refcount_inc_not_zero(&dc->ref)) {
				rcu_read_unlock();
				tess_dircache_emit(dc, ctx);
				tess_dircache_put(dc);
				return 0;
			}
		}
		rcu_read_unlock();
		if (ctx->pos == 2 &&
		    READ_ONCE(TESS_I(dir)->dc_skip_gen) != gen)
			b.active = true;
	}
	/* A batch per core call: each finds its place in the directory
	 * again, which costs about as much as reading a block. */
	e = kmalloc_array(TESS_READDIR_BATCH, sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;
	fetch_pos = ctx->pos;
	for (;;) {
		u32 i, n = 0;

		{
			struct tess_op *op = tess_op_new(dir->i_ino);
			unsigned int nofs;

			if (!op) {
				dc_build_free(&b);
				err = emit_done ? 0 : -ENOMEM;
				break;
			}
			err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
			if (err) {
				tess_op_free(op);
				dc_build_free(&b);
				if (emit_done)
					err = 0;
				break;
			}
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_readdir_c(s->fs, op,
							   dir->i_ino, fetch_pos,
							   e, TESS_READDIR_BATCH,
							   &n),
					 tess_fs_readdir(s->fs, dir->i_ino,
							 fetch_pos, e,
							 TESS_READDIR_BATCH,
							 &n));
			if (b.active) {
				unsigned long cur_gen = tess_dircache_gen(dir);

				if (READ_ONCE(s->withdrawn) ||
				    READ_ONCE(s->expelled) ||
				    tess_tok_mode_key(s, TESS_KEY_INOOBJ,
						      dir->i_ino) < TESS_MODE_RO) {
					dc_build_free(&b);
				} else if (!b.gen_set) {
					b.gen = cur_gen;
					b.gen_set = true;
				} else if (cur_gen != b.gen) {
					dc_build_free(&b);
				}
			}
			tess_meta_end_concurrent(s, nofs);
			tess_op_free(op);
		}
		if (err) {
			if (err == -ENOENT && b.active)
				dc_build_install(dir, &b);
			if (emit_done)
				err = 0;
			break;
		}
		if (!emit_done && n >= 2)
			tess_dir_prefetch_meta(dir);
		if (b.active)
			dc_build_add(dir, &b, e, n);
		fetch_pos = e[n - 1].next;
		if (!emit_done) {
			for (i = 0; i < n; i++) {
				if (!dir_emit(ctx, e[i].name, e[i].name_len,
					      e[i].ino, e[i].ftype)) {
					emit_done = true;
					break;
				}
				ctx->pos = e[i].next;
			}
		}
		if (emit_done && !b.active)
			break;
	}
	dc_build_free(&b);
	kfree(e);
	return err == -ENOENT ? 0 : err;
}

static int tess_fileattr_get(struct dentry *d, struct file_kattr *fa);
static int tess_fileattr_set(struct mnt_idmap *idmap, struct dentry *d,
			     struct file_kattr *fa);

const struct inode_operations tess_dir_iops = {
	.lookup = tess_lookup,
	.create = tess_create,
	.atomic_open = tess_atomic_open,
	.mkdir = tess_mkdir,
	.mknod = tess_mknod,
	.tmpfile = tess_tmpfile,
	.unlink = tess_unlink,
	.rmdir = tess_rmdir,
	.rename = tess_rename,
	.link = tess_link,
	.symlink = tess_symlink,
	.listxattr = tess_listxattr,
	.get_inode_acl = tess_get_inode_acl,
	.set_acl = tess_set_acl,
	.setattr = tess_setattr,
	.getattr = tess_getattr,
	.update_time = tess_update_time,
	.fileattr_get = tess_fileattr_get,
	.fileattr_set = tess_fileattr_set,
};

/* chattr flags (FS_IOC_GETFLAGS/SETFLAGS, FS_IOC_FSGETXATTR). */
static const struct {
	u32 fs, tess;
} tess_fl_map[] = {
	{ FS_IMMUTABLE_FL, TESS_IFL_IMMUTABLE },
	{ FS_APPEND_FL, TESS_IFL_APPEND },
	{ FS_NODUMP_FL, TESS_IFL_NODUMP },
	{ FS_NOATIME_FL, TESS_IFL_NOATIME },
	{ FS_SYNC_FL, TESS_IFL_SYNC },
};

static int tess_fileattr_get(struct dentry *d, struct file_kattr *fa)
{
	struct inode *inode = d_inode(d);
	u32 fl = 0, i;
	int err;

	err = tess_refresh(inode);
	if (err)
		return err;
	for (i = 0; i < ARRAY_SIZE(tess_fl_map); i++)
		if (TESS_I(inode)->iflags & tess_fl_map[i].tess)
			fl |= tess_fl_map[i].fs;
	if (tess_is_snap_ino(inode->i_ino))
		fl |= FS_IMMUTABLE_FL;
	fileattr_fill_flags(fa, fl);
	return 0;
}

static int tess_fileattr_set(struct mnt_idmap *idmap, struct dentry *d,
			     struct file_kattr *fa)
{
	struct inode *inode = d_inode(d);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_setattr sa = {
		.valid = TESS_SET_FLAGS | TESS_SET_CTIME,
		.expected_gen = inode->i_generation,
	};
	struct tess_attr a;
	u32 i, fl = fa->flags;
	int err;

	if (tess_is_snap_ino(inode->i_ino))
		return -EROFS;
	if (fileattr_has_fsx(fa))
		return -EOPNOTSUPP;
	for (i = 0; i < ARRAY_SIZE(tess_fl_map); i++) {
		if (fl & tess_fl_map[i].fs) {
			sa.flags |= tess_fl_map[i].tess;
			fl &= ~tess_fl_map[i].fs;
		}
	}
	if (fl)
		return -EOPNOTSUPP;
	sa.ctime = tts(inode_set_ctime_current(inode));
	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_setattr_c(s->fs, op, inode->i_ino,
							   &sa, tess_now(), &a),
					 tess_fs_setattr(s->fs, inode->i_ino,
							 &sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (!err)
		tess_inode_set_attr(inode, &a);
	return err;
}

const struct inode_operations tess_file_iops = {
	.fileattr_get = tess_fileattr_get,
	.fileattr_set = tess_fileattr_set,
	.setattr = tess_setattr,
	.getattr = tess_getattr,
	.update_time = tess_update_time,
	.fiemap = tess_fiemap,
	.listxattr = tess_listxattr,
	.get_inode_acl = tess_get_inode_acl,
	.set_acl = tess_set_acl,
};

const struct inode_operations tess_symlink_iops = {
	.get_link = tess_get_link,
	.setattr = tess_setattr,
	.getattr = tess_getattr,
	.update_time = tess_update_time,
	.listxattr = tess_listxattr,
};

const struct inode_operations tess_special_iops = {
	.setattr = tess_setattr,
	.getattr = tess_getattr,
	.update_time = tess_update_time,
	.listxattr = tess_listxattr,
	.get_inode_acl = tess_get_inode_acl,
	.set_acl = tess_set_acl,
};

/*
 * Directory offsets are 63-bit hash cookies (§7.8), above s_maxbytes:
 * any offset a readdir returned must be accepted by lseek.
 */
static loff_t tess_dir_llseek(struct file *file, loff_t offset, int whence)
{
	return generic_file_llseek_size(file, offset, whence, LLONG_MAX,
					i_size_read(file_inode(file)));
}

const struct file_operations tess_dir_fops = {
	.llseek = tess_dir_llseek,
	.unlocked_ioctl = tess_ioctl,
	.read = generic_read_dir,
	.iterate_shared = tess_readdir,
	.flock = tess_flock,
	.fsync = tess_fsync,
};
