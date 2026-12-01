// SPDX-License-Identifier: GPL-2.0-only
/*
 * NFS export (§11.9, M6): file handles are (inode number, generation),
 * with the parent's appended when the handle must be connectable. A
 * handle names one incarnation of an inode: a number reused after an
 * unlink has another generation and the handle goes stale.
 */
#include <linux/exportfs.h>
#include <linux/fs.h>

#include "../tessera.h"

/* Handle type: 64-bit inode numbers with 32-bit generations. */
#define TESS_FILEID_INO64_GEN 0x81
#define TESS_FILEID_INO64_GEN_PARENT 0x82
#define TESS_FH_WORDS 3

struct tess_fid {
	u32 ino_lo, ino_hi, gen;
};

static void put_fid(u32 *fh, u64 ino, u32 gen)
{
	fh[0] = lower_32_bits(ino);
	fh[1] = upper_32_bits(ino);
	fh[2] = gen;
}

static int tess_encode_fh(struct inode *inode, u32 *fh, int *max_len,
			  struct inode *parent)
{
	int need = parent ? 2 * TESS_FH_WORDS : TESS_FH_WORDS;

	if (*max_len < need) {
		*max_len = need;
		return FILEID_INVALID;
	}
	put_fid(fh, inode->i_ino, inode->i_generation);
	*max_len = need;
	if (!parent)
		return TESS_FILEID_INO64_GEN;
	put_fid(fh + TESS_FH_WORDS, parent->i_ino, parent->i_generation);
	return TESS_FILEID_INO64_GEN_PARENT;
}

/* The inode `ino` if it still has generation `gen`. */
static struct inode *tess_export_iget(struct super_block *sb, u64 ino, u32 gen)
{
	struct tess_sb *s = TESS_SB(sb);
	struct tess_attr a;
	u8 unlinked = 0;
	int err;

	if (ino < TESS_ROOT_INO)
		return ERR_PTR(-ESTALE);
	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return ERR_PTR(err);
	err = TESS_RUN(s, tess_fs_getattr(s->fs, ino, &a));
	if (!err)
		err = TESS_RUN(s, tess_fs_is_unlinked_ino(s->fs, ino, &unlinked));
	tess_meta_end(s);
	if (!err && unlinked)
		return ERR_PTR(-ESTALE);
	if (err == -ENOENT || err == -EINVAL || err == -EUCLEAN)
		err = -ESTALE;
	if (err)
		return ERR_PTR(err);
	/* Gone (generation 0: any incarnation, from a handle without one). */
	if (gen && a.generation != gen)
		return ERR_PTR(-ESTALE);
	/* Unlinked: still valid while open here (an orphan, §10.3). Being
	 * in the inode cache is not enough: a handle opened a moment before
	 * the unlink leaves the inode cached with no file open, and it must
	 * now be stale like on every other node. */
	if (!a.nlink) {
		struct inode *inode = ilookup(sb, ino);

		if (inode && inode->i_generation == a.generation &&
		    atomic_read(&TESS_I(inode)->opens) > 0 &&
		    !(inode_state_read_once(inode) & (I_FREEING | I_WILL_FREE)))
			return inode;
		iput(inode);
		return ERR_PTR(-ESTALE);
	}
	return tess_iget(sb, &a);
}

static struct dentry *fid_dentry(struct super_block *sb, const u32 *fh)
{
	u64 ino = (u64)fh[1] << 32 | fh[0];

	return d_obtain_alias(tess_export_iget(sb, ino, fh[2]));
}

static struct dentry *tess_fh_to_dentry(struct super_block *sb,
					struct fid *fid, int len, int type)
{
	if ((type != TESS_FILEID_INO64_GEN &&
	     type != TESS_FILEID_INO64_GEN_PARENT) || len < TESS_FH_WORDS)
		return NULL;
	return fid_dentry(sb, fid->raw);
}

static struct dentry *tess_fh_to_parent(struct super_block *sb,
					struct fid *fid, int len, int type)
{
	if (type != TESS_FILEID_INO64_GEN_PARENT || len < 2 * TESS_FH_WORDS)
		return NULL;
	return fid_dentry(sb, fid->raw + TESS_FH_WORDS);
}

static struct dentry *tess_get_parent(struct dentry *child)
{
	struct inode *dir = d_inode(child);
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_op *op = tess_op_new(dir->i_ino);
	unsigned int nofs;
	u64 parent;
	int err;

	if (!op)
		return ERR_PTR(-ENOMEM);
	err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_parent_c(s->fs, op, dir->i_ino,
						  &parent),
				 tess_fs_parent(s->fs, dir->i_ino, &parent));
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	if (err)
		return ERR_PTR(err);
	return d_obtain_alias(tess_export_iget(dir->i_sb, parent, 0));
}

const struct export_operations tess_export_ops = {
	.encode_fh = tess_encode_fh,
	.fh_to_dentry = tess_fh_to_dentry,
	.fh_to_parent = tess_fh_to_parent,
	.get_parent = tess_get_parent,
};
