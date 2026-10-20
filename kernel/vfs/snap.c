// SPDX-License-Identifier: GPL-2.0-only
/*
 * Snapshots in the namespace (§16.1): `<mount>/.snapshots/<name>/...` is
 * the file system as it was when snapshot <name> was taken, read-only.
 *
 * `.snapshots` is a synthetic directory (inode TESS_SNAPDIR_INO) found by
 * name in the root directory and not listed there. Its entries are the
 * snapshots' root directories. Inodes below carry the snapshot id in
 * their inode number (`id << 48 | ino`, see tess-kabi): the core
 * resolves them through that snapshot.
 */
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/slab.h>

#include "../tessera.h"

#define TESS_SNAPDIR_NAME ".snapshots"

/* Inode number of `.snapshots`: outside every user and snapshot range. */
#define TESS_SNAPDIR_INO (~0ULL >> 1)

bool tess_is_snap_ino(u64 ino)
{
	return ino >> TESS_SNAP_SHIFT || ino == TESS_SNAPDIR_INO;
}

bool tess_is_snapdir_ino(u64 ino)
{
	return ino == TESS_SNAPDIR_INO;
}

static struct dentry *snapdir_lookup(struct inode *dir, struct dentry *d,
				     unsigned int flags)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_attr a;
	struct inode *inode = NULL;
	u64 ino;
	int err;

	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return ERR_PTR(err);
	err = TESS_RUN(s, tess_fs_snapshot_root(s->fs, d->d_name.name,
						d->d_name.len, &ino));
	if (!err)
		err = TESS_RUN(s, tess_fs_getattr(s->fs, ino, &a));
	tess_meta_end(s);
	if (!err)
		inode = tess_iget(dir->i_sb, &a);
	else if (err != -ENOENT)
		return ERR_PTR(err);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	/* Snapshots come and go: never cache a miss or a hit for long. */
	d->d_time = 0;
	return d_splice_alias(inode, d);
}

static int snapdir_readdir(struct file *file, struct dir_context *ctx)
{
	struct tess_sb *s = TESS_SB(file_inode(file)->i_sb);
	char name[64];
	size_t len;
	u64 ino;
	int err;

	if (!dir_emit_dots(file, ctx))
		return 0;
	for (;;) {
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			return err;
		err = TESS_RUN(s, tess_fs_snapshot_at(s->fs, ctx->pos - 2,
						      (u8 *)name, &len, &ino));
		tess_meta_end(s);
		if (err)
			return err == -ENOENT ? 0 : err;
		if (!dir_emit(ctx, name, len, ino, DT_DIR))
			return 0;
		ctx->pos++;
	}
}

static const struct inode_operations snapdir_iops = {
	.lookup = snapdir_lookup,
};

static const struct file_operations snapdir_fops = {
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
	.iterate_shared = snapdir_readdir,
};

/* The `.snapshots` directory of `sb`. */
static struct inode *tess_snapdir_inode(struct super_block *sb)
{
	struct inode *inode = iget_locked(sb, TESS_SNAPDIR_INO);

	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(inode_state_read_once(inode) & I_NEW))
		return inode;
	inode->i_mode = S_IFDIR | 0555;
	set_nlink(inode, 2);
	inode->i_op = &snapdir_iops;
	inode->i_fop = &snapdir_fops;
	simple_inode_init_ts(inode);
	unlock_new_inode(inode);
	return inode;
}

/* Whether `d` in `dir` is `.snapshots` of the live root directory. */
bool tess_is_snapdir(struct inode *dir, struct dentry *d)
{
	return dir->i_ino == TESS_ROOT_INO &&
	       d->d_name.len == sizeof(TESS_SNAPDIR_NAME) - 1 &&
	       !memcmp(d->d_name.name, TESS_SNAPDIR_NAME, d->d_name.len);
}

/* An entry of `.snapshots`: valid while the snapshot exists. */
int tess_snapdir_revalidate(struct inode *dir, const struct qstr *name,
			    struct dentry *d)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct inode *inode = d_inode(d);
	u64 ino;
	int err;

	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_snapshot_root(s->fs, name->name, name->len,
						&ino));
	tess_meta_end(s);
	if (err == -ENOENT)
		return !inode;
	if (err)
		return err;
	return inode && inode->i_ino == ino;
}

/* Look up `.snapshots` (tess_is_snapdir() holds), as ->lookup does. */
struct dentry *tess_snapdir_lookup(struct inode *dir, struct dentry *d)
{
	struct inode *inode;

	inode = tess_snapdir_inode(dir->i_sb);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	return d_splice_alias(inode, d);
}

/*
 * SNAPSHOT genetlink command: create, delete or list the snapshots of the
 * file system mounted at a path. Creating or deleting takes the barrier
 * token in XW: every node commits and re-reads the snapshot table.
 */
int tess_snapshot_op(struct tess_sb *s, u32 op, const u8 *name, size_t len,
		     u8 *out, size_t cap, u32 *n)
{
	bool done = false;
	u64 id;
	int err;

	switch (op) {
	case TESS_SNAP_CREATE:
		/* Dirty pages and attributes belong in the snapshot. */
		down_read(&s->sb->s_umount);
		err = sync_filesystem(s->sb);
		up_read(&s->sb->s_umount);
		if (err)
			return err;
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (err)
			return err;
		err = TESS_RUN(s, tess_fs_snapshot_create(s->fs, name, len,
							  tess_now(), &id));
		tess_meta_end(s);
		if (err)
			return err;
		pr_info("tessera: snapshot %.*s created (id %llu)\n", (int)len,
			name, id);
		break;
	case TESS_SNAP_DELETE:
		while (!done) {
			if (fatal_signal_pending(current))
				return -EINTR;
			err = tess_meta_begin(s, TESS_MODE_XW);
			if (err)
				return err;
			err = TESS_RUN(s, tess_fs_snapshot_delete_step(s->fs, name,
								       len,
								       &done));
			tess_meta_end(s);
			if (err)
				return err;
			cond_resched();
		}
		/* Cached inodes of the snapshot go stale (ids never return). */
		shrink_dcache_sb(s->sb);
		pr_info("tessera: snapshot %.*s deleted\n", (int)len, name);
		break;
	case TESS_SNAP_LIST:
		break;
	default:
		return -EINVAL;
	}
	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_snapshot_list(s->fs, out, cap, n));
	tess_meta_end(s);
	return err;
}
