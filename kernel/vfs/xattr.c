// SPDX-License-Identifier: GPL-2.0-only
/*
 * Extended attributes and POSIX ACLs (§16.4). Attributes are stored by the
 * core under their full name (`user.x`, `system.posix_acl_access`); the
 * handlers here only map VFS calls to it. Reads and writes go through
 * the inode's metadata tokens like any other metadata.
 *
 * ACLs are cached by the VFS in the inode. Another node may change them:
 * when this node loses the token of an inode's record or blocks, the
 * cached ACLs of the affected inodes are dropped (tess_forget_acls).
 */
#include <linux/fs.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/slab.h>
#include <linux/xattr.h>

#include "../tessera.h"

/* `prefix` + `name` into a fresh buffer. */
static char *full_name(const char *prefix, const char *name, size_t *len)
{
	char *n = kasprintf(GFP_NOFS, "%s%s", prefix, name);

	if (n)
		*len = strlen(n);
	return n;
}

int tess_xattr_get(struct inode *inode, const char *name, void *buf,
		   size_t size)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_op *op;
	size_t nlen;
	size_t len = 0;
	unsigned int nofs;
	int err;

	if (tess_no_xattr_valid(inode))
		return -ENODATA;
	op = tess_op_new(inode->i_ino);
	nlen = strlen(name);
	if (!op)
		return -ENOMEM;
	err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_getxattr_c(s->fs, op, inode->i_ino,
						    name, nlen,
						    size ? buf : NULL, size,
						    &len),
				 tess_fs_getxattr(s->fs, inode->i_ino, name,
						  nlen, size ? buf : NULL, size,
						  &len));
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	return err ? err : len;
}

int tess_xattr_set(struct inode *inode, const char *name, const void *value,
		   size_t size, int flags)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_op *op = tess_op_new(inode->i_ino);
	size_t nlen = strlen(name);
	struct tess_attr a;
	unsigned int nofs;
	int err;

	if (!op)
		return -ENOMEM;
	tess_no_xattr_clear(inode);
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_setxattr_c(s->fs, op, inode->i_ino,
						    name, nlen, value, size,
						    value != NULL, flags,
						    tess_now()),
				 tess_fs_setxattr(s->fs, inode->i_ino, name,
						  nlen, value, size,
						  value != NULL, flags,
						  tess_now()));
		if (!err)
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op,
							   inode->i_ino, &a),
					 tess_fs_getattr(s->fs, inode->i_ino,
							 &a));
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	if (!err)
		tess_inode_set_attr(inode, &a);
	return err;
}

static int tess_xattr_handler_get(const struct xattr_handler *h,
				  struct dentry *d, struct inode *inode,
				  const char *name, void *buf, size_t size)
{
	size_t len;
	char *n;
	int err;

	if (tess_no_xattr_valid(inode))
		return -ENODATA;
	n = full_name(h->prefix, name, &len);
	if (!n)
		return -ENOMEM;
	err = tess_xattr_get(inode, n, buf, size);
	kfree(n);
	return err;
}

static int tess_xattr_handler_set(const struct xattr_handler *h,
				  struct mnt_idmap *idmap, struct dentry *d,
				  struct inode *inode, const char *name,
				  const void *value, size_t size, int flags)
{
	size_t len;
	char *n = full_name(h->prefix, name, &len);
	int err;

	if (!n)
		return -ENOMEM;
	err = tess_xattr_set(inode, n, value, size, flags);
	kfree(n);
	return err;
}

static const struct xattr_handler tess_user_xattr = {
	.prefix = XATTR_USER_PREFIX,
	.get = tess_xattr_handler_get,
	.set = tess_xattr_handler_set,
};

static const struct xattr_handler tess_trusted_xattr = {
	.prefix = XATTR_TRUSTED_PREFIX,
	.get = tess_xattr_handler_get,
	.set = tess_xattr_handler_set,
};

static const struct xattr_handler tess_security_xattr = {
	.prefix = XATTR_SECURITY_PREFIX,
	.get = tess_xattr_handler_get,
	.set = tess_xattr_handler_set,
};

const struct xattr_handler *const tess_xattr_handlers[] = {
	&tess_user_xattr,
	&tess_trusted_xattr,
	&tess_security_xattr,
	NULL,
};

ssize_t tess_listxattr(struct dentry *d, char *buf, size_t size)
{
	struct inode *inode = d_inode(d);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	size_t len = 0, i, out = 0;
	char *all = NULL;
	int err;

	if (tess_no_xattr_valid(inode))
		return 0;

	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_listxattr_c(s->fs, op,
							     inode->i_ino, NULL,
							     0, &len),
					 tess_fs_listxattr(s->fs, inode->i_ino,
							   NULL, 0, &len));
			if (!err && len) {
				all = kvmalloc(len, GFP_NOFS);
				err = all ?
					TESS_RUN_C(s, op, nofs,
						   tess_fs_listxattr_c(s->fs, op,
								       inode->i_ino,
								       all, len,
								       &len),
						   tess_fs_listxattr(s->fs,
								     inode->i_ino,
								     all, len,
								     &len)) :
					-ENOMEM;
			}
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (err)
		goto out;
	/* trusted.* only for CAP_SYS_ADMIN, as everywhere. */
	for (i = 0; i < len;) {
		size_t n = strlen(all + i) + 1;

		if (strncmp(all + i, XATTR_TRUSTED_PREFIX,
			    XATTR_TRUSTED_PREFIX_LEN) ||
		    capable(CAP_SYS_ADMIN)) {
			if (size) {
				if (out + n > size) {
					err = -ERANGE;
					goto out;
				}
				memcpy(buf + out, all + i, n);
			}
			out += n;
		}
		i += n;
	}
out:
	kvfree(all);
	return err ? err : out;
}

/* ---- POSIX ACLs (§16.5) ------------------------------------------------- */

struct posix_acl *tess_get_inode_acl(struct inode *inode, int type, bool rcu)
{
	const char *name = posix_acl_xattr_name(type);
	struct posix_acl *acl;
	void *buf;
	int n;

	if (rcu)
		return ERR_PTR(-ECHILD);
	n = tess_xattr_get(inode, name, NULL, 0);
	if (n == -ENODATA)
		return NULL;
	if (n < 0)
		return ERR_PTR(n);
	buf = kvmalloc(n, GFP_NOFS);
	if (!buf)
		return ERR_PTR(-ENOMEM);
	n = tess_xattr_get(inode, name, buf, n);
	if (n == -ENODATA)
		acl = NULL;
	else if (n < 0)
		acl = ERR_PTR(n);
	else
		acl = posix_acl_from_xattr(&init_user_ns, buf, n);
	kvfree(buf);
	return acl;
}

/* Store `acl` (NULL removes it). */
static int store_acl(struct inode *inode, struct posix_acl *acl, int type)
{
	const char *name = posix_acl_xattr_name(type);
	size_t size = 0;
	void *value = NULL;
	int err;

	if (acl) {
		value = posix_acl_to_xattr(&init_user_ns, acl, &size, GFP_NOFS);
		if (!value)
			return -ENOMEM;
	}
	err = tess_xattr_set(inode, name, value, size, 0);
	kfree(value);
	if (err == -ENODATA && !acl)
		err = 0;
	if (!err)
		set_cached_acl(inode, type, acl);
	return err;
}

int tess_set_acl(struct mnt_idmap *idmap, struct dentry *d,
		 struct posix_acl *acl, int type)
{
	struct inode *inode = d_inode(d);
	umode_t mode = inode->i_mode;
	int err;

	if (type == ACL_TYPE_ACCESS && acl) {
		err = posix_acl_update_mode(idmap, inode, &mode, &acl);
		if (err)
			return err;
	}
	/* The ACL first: storing it may fail (ENOSPC), and then the mode
	 * must not have changed (generic/449). */
	err = store_acl(inode, acl, type);
	if (err || mode == inode->i_mode)
		return err;
	{
		struct iattr ia = {
			.ia_valid = ATTR_MODE | ATTR_CTIME,
			.ia_mode = mode,
			.ia_ctime = current_time(inode),
		};

		return tess_set_mode(inode, &ia);
	}
}

/*
 * Inherit the parent's default ACL (§16.5): called with the mode about to
 * be created; adjusts it and returns the ACLs to store on the new inode.
 */
int tess_acl_create(struct inode *dir, umode_t *mode,
		    struct posix_acl **dflt, struct posix_acl **acl)
{
	return posix_acl_create(dir, mode, dflt, acl);
}

int tess_acl_init(struct inode *inode, struct posix_acl *dflt,
		  struct posix_acl *acl)
{
	int err = 0;

	if (dflt) {
		err = store_acl(inode, dflt, ACL_TYPE_DEFAULT);
		posix_acl_release(dflt);
	}
	if (acl) {
		if (!err)
			err = store_acl(inode, acl, ACL_TYPE_ACCESS);
		posix_acl_release(acl);
	}
	return err;
}

/* The token covering `key_type`/`id` was lost: drop cached ACLs. */
void tess_forget_acls(struct tess_sb *s, u32 key_type, u64 id)
{
	u64 first = id, n = 1, ino;

	if (key_type == TESS_KEY_INOREC)
		tess_fs_unit_inodes(s->fs, id, &first, &n);
	else if (key_type != TESS_KEY_INOOBJ)
		return;
	for (ino = first; ino < first + n; ino++) {
		/* Not waiting for an inode being freed: its ACLs go with it,
		 * and its eviction may wait for a revoke calling here. */
		struct tess_ino_walk w = { .ino = ino };
		struct inode *inode;

		while ((inode = tess_icached_rcu_next(s, &w))) {
			forget_all_cached_acls(inode);
			tess_no_xattr_clear(inode);
			iput(inode);
		}
	}
}
