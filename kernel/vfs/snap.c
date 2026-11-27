// SPDX-License-Identifier: GPL-2.0-only
/*
 * Snapshots in the namespace (§16.1): `<mount>/.snapshots/<name>/...` is
 * the file system as it was when global snapshot <name> was taken, and
 * `<fileset root>/.snapshots/<name>/...` the independent fileset as it was
 * when its fileset snapshot <name> was taken; read-only.
 *
 * `.snapshots` is a synthetic directory found by name in the root
 * directory (inode space 0) and in the root of each independent fileset
 * (its space), and not listed there; its inode number is TESS_SNAPDIR_INO
 * minus the space. Its entries are the space's snapshots' root
 * directories. Inodes below carry the snapshot id in their inode number
 * (`id << 40 | ino`, see tess-kabi): the core resolves them through that
 * snapshot.
 */
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/slab.h>

#include "../tessera.h"

/* Inode number of the root directory's `.snapshots`; an independent
 * fileset's is this minus its fileset id. Above every user and snapshot
 * inode (ids below 2^22: below 2^62). */
#define TESS_SNAPDIR_INO (~0ULL >> 1)
#define TESS_SNAPDIR_SPACES (1ULL << 32)

bool tess_is_snapdir_ino(u64 ino)
{
	return ino <= TESS_SNAPDIR_INO &&
	       ino > TESS_SNAPDIR_INO - TESS_SNAPDIR_SPACES;
}

bool tess_is_snap_ino(u64 ino)
{
	return ino >> TESS_SNAP_SHIFT || tess_is_snapdir_ino(ino);
}

/* The inode space of `.snapshots` directory `dir`. */
static u32 snapdir_space(struct inode *dir)
{
	return (u32)(TESS_SNAPDIR_INO - dir->i_ino);
}

/*
 * The inode space whose `.snapshots` live directory `dir` holds: 0 for
 * the root directory, the fileset's for the root of an independent
 * fileset; -ENOENT for another directory.
 */
static int dir_snap_space(struct inode *dir, u32 *space)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	int err;

	if (dir->i_ino == TESS_ROOT_INO) {
		*space = 0;
		return 0;
	}
	if (tess_is_snap_ino(dir->i_ino))
		return -ENOENT;
	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_snapdir_space(s->fs, dir->i_ino, space));
	tess_meta_end(s);
	return err;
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
	err = TESS_RUN(s, tess_fs_snapshot_root(s->fs, snapdir_space(dir),
						d->d_name.name, d->d_name.len,
						&ino));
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
	u32 space = snapdir_space(file_inode(file));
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
		err = TESS_RUN(s, tess_fs_snapshot_at(s->fs, space,
						      ctx->pos - 2, (u8 *)name,
						      &len, &ino));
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

/* The `.snapshots` directory of inode space `space` of `sb`. */
static struct inode *tess_snapdir_inode(struct super_block *sb, u32 space)
{
	struct inode *inode = iget_locked(sb, TESS_SNAPDIR_INO - space);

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

/* Whether `name` in `dir` is `.snapshots` of the live root directory or of
 * the root of an independent fileset. May sleep (`dir_snap_space`). */
bool tess_is_snapdir_name(struct inode *dir, const struct qstr *name)
{
	u32 space;

	return dir && name->len == sizeof(TESS_SNAPDIR_NAME) - 1 &&
	       !memcmp(name->name, TESS_SNAPDIR_NAME, name->len) &&
	       !dir_snap_space(dir, &space);
}

/* Whether `d` in `dir` is `.snapshots` of the live root directory or of
 * the root of an independent fileset. */
bool tess_is_snapdir(struct inode *dir, struct dentry *d)
{
	return tess_is_snapdir_name(dir, &d->d_name);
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
	err = TESS_RUN(s, tess_fs_snapshot_root(s->fs, snapdir_space(dir),
						name->name, name->len, &ino));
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
	u32 space;
	int err;

	err = dir_snap_space(dir, &space);
	if (err)
		return ERR_PTR(err);
	inode = tess_snapdir_inode(dir->i_sb, space);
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
		     const u8 *fset, size_t fset_len, bool ext, u8 *out,
		     size_t cap, u32 *n)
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
							  fset, fset_len, ext,
							  tess_now(), &id));
		tess_meta_end(s);
		if (err)
			return err;
		if (fset_len)
			pr_info("tessera: snapshot %.*s of fileset %.*s created (id %llu)\n",
				(int)len, name, (int)fset_len, fset, id);
		else
			pr_info("tessera: snapshot %.*s created (id %llu)\n",
				(int)len, name, id);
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
