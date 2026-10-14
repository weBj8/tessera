// SPDX-License-Identifier: GPL-2.0-only
/*
 * Inodes and directories (§10.2): lookup, create, mkdir, mknod, unlink,
 * rmdir, setattr, readdir. Each operation is one call into the Rust core
 * under the mount lock; the core keeps the change in its journaled
 * metadata cache.
 */
#include <linux/fs.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/writeback.h>

#include "../tessera.h"

static struct timespec64 ts64(struct tess_ts t)
{
	return (struct timespec64){ .tv_sec = t.sec, .tv_nsec = t.nsec };
}

static struct tess_ts tts(struct timespec64 t)
{
	return (struct tess_ts){ .sec = t.tv_sec, .nsec = t.tv_nsec };
}

void tess_inode_set_attr(struct inode *inode, const struct tess_attr *a)
{
	inode->i_mode = a->mode;
	set_nlink(inode, a->nlink);
	i_uid_write(inode, a->uid);
	i_gid_write(inode, a->gid);
	inode->i_generation = a->generation;
	i_size_write(inode, a->size);
	inode->i_blocks = a->blocks;
	inode_set_atime_to_ts(inode, ts64(a->atime));
	inode_set_mtime_to_ts(inode, ts64(a->mtime));
	inode_set_ctime_to_ts(inode, ts64(a->ctime));
}

struct inode *tess_iget(struct super_block *sb, const struct tess_attr *a)
{
	struct inode *inode = iget_locked(sb, a->ino);

	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(inode_state_read_once(inode) & I_NEW))
		return inode;
	tess_inode_set_attr(inode, a);
	switch (a->mode & S_IFMT) {
	case S_IFDIR:
		inode->i_op = &tess_dir_iops;
		inode->i_fop = &tess_dir_fops;
		break;
	case S_IFREG:
		inode->i_op = &tess_file_iops;
		inode->i_fop = &tess_file_fops;
		inode->i_mapping->a_ops = &tess_aops;
		break;
	default:
		inode->i_op = &tess_special_iops;
		init_special_inode(inode, inode->i_mode,
				   new_decode_dev(a->rdev));
		break;
	}
	unlock_new_inode(inode);
	return inode;
}

static struct dentry *tess_lookup(struct inode *dir, struct dentry *d,
				  unsigned int flags)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_attr a;
	struct inode *inode = NULL;
	int err;

	if (d->d_name.len > 255)
		return ERR_PTR(-ENAMETOOLONG);
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_lookup(s->fs, dir->i_ino, d->d_name.name,
					 d->d_name.len, &a));
	tess_unlock(s);
	if (!err)
		inode = tess_iget(dir->i_sb, &a);
	else if (err != -ENOENT)
		return ERR_PTR(err);
	return d_splice_alias(inode, d);
}

static int tess_new(struct mnt_idmap *idmap, struct inode *dir,
		    struct dentry *d, umode_t mode, dev_t rdev)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_attr a, pa;
	struct inode *inode;
	kuid_t uid = current_fsuid();
	kgid_t gid = current_fsgid();
	int err;

	if (dir->i_mode & S_ISGID) {
		gid = dir->i_gid;
		if (S_ISDIR(mode))
			mode |= S_ISGID;
	}
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_create(s->fs, dir->i_ino, d->d_name.name,
					 d->d_name.len, mode,
					 from_kuid(&init_user_ns, uid),
					 from_kgid(&init_user_ns, gid),
					 new_encode_dev(rdev), tess_now(), &a));
	if (!err)
		err = TESS_RUN(s, tess_fs_getattr(s->fs, dir->i_ino, &pa));
	tess_unlock(s);
	if (err)
		return err;
	tess_inode_set_attr(dir, &pa);
	inode = tess_iget(dir->i_sb, &a);
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	d_instantiate(d, inode);
	return 0;
}

static int tess_create(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *d, umode_t mode, bool excl)
{
	return tess_new(idmap, dir, d, (mode & ~S_IFMT) | S_IFREG, 0);
}

static struct dentry *tess_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				 struct dentry *d, umode_t mode)
{
	return ERR_PTR(tess_new(idmap, dir, d, (mode & ~S_IFMT) | S_IFDIR, 0));
}

static int tess_mknod(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *d, umode_t mode, dev_t rdev)
{
	return tess_new(idmap, dir, d, mode, rdev);
}

static int tess_remove(struct inode *dir, struct dentry *d, bool rmdir)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct inode *inode = d_inode(d);
	struct tess_attr a, pa;
	int err;

	tess_lock(s);
	err = TESS_RUN(s, tess_fs_unlink(s->fs, dir->i_ino, d->d_name.name,
					 d->d_name.len, rmdir, tess_now(), &a));
	if (!err)
		err = TESS_RUN(s, tess_fs_getattr(s->fs, dir->i_ino, &pa));
	tess_unlock(s);
	if (err)
		return err;
	tess_inode_set_attr(dir, &pa);
	/* The inode is freed by evict_inode once it is no longer in use. */
	set_nlink(inode, a.nlink);
	inode_set_ctime_to_ts(inode, ts64(a.ctime));
	return 0;
}

static int tess_unlink(struct inode *dir, struct dentry *d)
{
	return tess_remove(dir, d, false);
}

static int tess_rmdir(struct inode *dir, struct dentry *d)
{
	return tess_remove(dir, d, true);
}

static int tess_setattr(struct mnt_idmap *idmap, struct dentry *d,
			struct iattr *ia)
{
	struct inode *inode = d_inode(d);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_setattr sa = { 0 };
	struct tess_attr a;
	int err;

	err = setattr_prepare(idmap, d, ia);
	if (err)
		return err;
	if (ia->ia_valid & ATTR_SIZE) {
		/* Write back dirty data first so it cannot land past the new end. */
		err = filemap_write_and_wait(inode->i_mapping);
		if (err)
			return err;
		sa.valid |= TESS_SET_SIZE;
		sa.size = ia->ia_size;
	}
	if (ia->ia_valid & ATTR_MODE) {
		sa.valid |= TESS_SET_MODE;
		sa.mode = ia->ia_mode;
	}
	if (ia->ia_valid & ATTR_UID) {
		sa.valid |= TESS_SET_UID;
		sa.uid = from_kuid(&init_user_ns, ia->ia_uid);
	}
	if (ia->ia_valid & ATTR_GID) {
		sa.valid |= TESS_SET_GID;
		sa.gid = from_kgid(&init_user_ns, ia->ia_gid);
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
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_setattr(s->fs, inode->i_ino, &sa, tess_now(),
					  &a));
	tess_unlock(s);
	if (err)
		return err;
	if (ia->ia_valid & ATTR_SIZE)
		truncate_setsize(inode, ia->ia_size);
	tess_inode_set_attr(inode, &a);
	return 0;
}

/* Persist the in-memory size and times (buffered writes change them). */
int tess_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_setattr sa = {
		.valid = TESS_SET_SIZE | TESS_SET_MTIME | TESS_SET_CTIME,
		.size = i_size_read(inode),
		.mtime = tts(inode_get_mtime(inode)),
		.ctime = tts(inode_get_ctime(inode)),
	};
	struct tess_attr a;
	int err;

	if (!S_ISREG(inode->i_mode))
		return 0;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_setattr(s->fs, inode->i_ino, &sa, tess_now(),
					  &a));
	if (!err && wbc->sync_mode == WB_SYNC_ALL)
		err = TESS_RUN(s, tess_fs_sync(s->fs));
	tess_unlock(s);
	if (!err)
		inode->i_blocks = a.blocks;
	return err;
}

void tess_evict_inode(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	int err;

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	if (inode->i_nlink || !s)
		return;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_free_inode(s->fs, inode->i_ino));
	tess_unlock(s);
	if (err)
		pr_err("tessera: freeing inode %llu failed: %d\n",
		       (u64)inode->i_ino, err);
}

static int tess_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_dirent *e;
	u64 parent;
	int err = 0;

	if (ctx->pos == 0) {
		if (!dir_emit_dot(file, ctx))
			return 0;
		ctx->pos = 1;
	}
	if (ctx->pos == 1) {
		tess_lock(s);
		err = TESS_RUN(s, tess_fs_parent(s->fs, dir->i_ino, &parent));
		tess_unlock(s);
		if (err)
			return err;
		if (!dir_emit(ctx, "..", 2, parent, DT_DIR))
			return 0;
		ctx->pos = 2;
	}
	e = kmalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;
	for (;;) {
		tess_lock(s);
		err = TESS_RUN(s, tess_fs_readdir(s->fs, dir->i_ino, ctx->pos, e));
		tess_unlock(s);
		if (err)
			break;
		if (!dir_emit(ctx, e->name, e->name_len, e->ino, e->ftype))
			break;
		ctx->pos = e->next;
	}
	kfree(e);
	return err == -ENOENT ? 0 : err;
}

const struct inode_operations tess_dir_iops = {
	.lookup = tess_lookup,
	.create = tess_create,
	.mkdir = tess_mkdir,
	.mknod = tess_mknod,
	.unlink = tess_unlink,
	.rmdir = tess_rmdir,
	.setattr = tess_setattr,
};

const struct inode_operations tess_file_iops = {
	.setattr = tess_setattr,
};

const struct inode_operations tess_special_iops = {
	.setattr = tess_setattr,
};

const struct file_operations tess_dir_fops = {
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
	.iterate_shared = tess_readdir,
	.fsync = tess_fsync,
};
