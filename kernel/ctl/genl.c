// SPDX-License-Identifier: GPL-2.0-only
/*
 * Daemon–module control channel (§14.6): generic netlink family
 * "tessera". Each command carries one TESS_A_BLOB attribute with a
 * Wire-encoded body from tess-proto::ctl; the C side never parses it.
 * Commands need CAP_SYS_ADMIN in the initial user namespace.
 */
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <net/genetlink.h>
#include <linux/sched/signal.h>

#include "../tessera.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
static inline struct dentry *tess_path_create(const char *name,
					      struct path *path)
{
	return start_creating_path(AT_FDCWD, name, path, LOOKUP_DIRECTORY);
}

static inline void tess_path_create_done(const struct path *path,
					 struct dentry *dentry)
{
	end_creating_path(path, dentry);
}
#else
static inline struct dentry *tess_path_create(const char *name,
					      struct path *path)
{
	return kern_path_create(AT_FDCWD, name, path, LOOKUP_DIRECTORY);
}

static inline void tess_path_create_done(struct path *path,
					 struct dentry *dentry)
{
	done_path_create(path, dentry);
}
#endif

#define TESS_GENL_VERSION 1
#define TESS_STATUS_MAX (64 * 1024)

enum {
	TESS_CMD_UNSPEC,
	TESS_CMD_SET_MEMBERSHIP,
	TESS_CMD_STATS_GET,
	TESS_CMD_MOUNT_PREPARE,
	TESS_CMD_MKFS,
	TESS_CMD_SET_NSDS,
	TESS_CMD_SET_LEASE,
	TESS_CMD_EXPEL,
	TESS_CMD_UNUSED_8,	/* was RESYNC (mirror groups, gone) */
	TESS_CMD_FSCK,
	TESS_CMD_QUOTA,
	TESS_CMD_POOL,
	TESS_CMD_ADD_DISK,
	TESS_CMD_SCRUB,
	TESS_CMD_METRICS,
	TESS_CMD_JOB_STEP,
	TESS_CMD_DISK_STATE,
	TESS_CMD_FILESET,
	TESS_CMD_SNAPSHOT,
	TESS_CMD_ADD_SLOTS,
	TESS_CMD_ISCAN,
	TESS_CMD_SET_MAX_INODES,
	TESS_CMD_DSCAN,
	TESS_CMD_WITHDRAW_FS,
};

enum {
	TESS_A_UNSPEC,
	TESS_A_BLOB,
	TESS_A_COUNT,
};

static const struct nla_policy tess_policy[TESS_A_COUNT] = {
	[TESS_A_BLOB] = { .type = NLA_BINARY, .len = U16_MAX - NLA_HDRLEN },
};

static struct genl_family tess_family;

static int tess_set_membership(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	u32 rem[64];
	u32 n_rem = 0;
	u64 new_epoch = 0;
	int err;

	if (!a)
		return -EINVAL;
	tess_ctl_lock();
	err = tess_node_set_membership(tm.node, nla_data(a), nla_len(a),
				       ktime_get_ns());
	tess_run_actions();
	tess_view_refresh();
	if (!err) {
		new_epoch = tess_node_epoch(tm.node);
		n_rem = tess_node_take_removed(tm.node, rem, ARRAY_SIZE(rem));
		tess_fence_view(new_epoch, n_rem != 0);
	}
	tess_ctl_unlock();
	if (!err)
		tess_recoveries_recheck();
	/* More than fit: every node's requests are waited for. */
	if (!err && n_rem)
		tess_fence_drain(rem, n_rem <= ARRAY_SIZE(rem) ? n_rem : 0);
	return err;
}

static int tess_mount_prepare(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	int err;

	bool was_down[TESS_FAILING_MAX];
	int i;

	if (!a)
		return -EINVAL;
	tess_ctl_lock();
	spin_lock(&tm.failing_lock);
	for (i = 0; i < TESS_FAILING_MAX; i++)
		was_down[i] = tm.failing_at[i] &&
			      tess_node_nsd_down(tm.node, tm.failing[i]);
	spin_unlock(&tm.failing_lock);
	err = tess_node_mount_prepare(tm.node, nla_data(a), nla_len(a));
	if (!err)
		atomic_inc_return_release(&tm.prep_gen);
	/*
	 * Errors an NSD had before it was declared down led to that; once
	 * it is started again (recovering, §12.7) they are history, not a
	 * reason to declare it down again. Errors after that count.
	 */
	if (!err) {
		spin_lock(&tm.failing_lock);
		for (i = 0; i < TESS_FAILING_MAX; i++)
			if (was_down[i] && tm.failing_at[i] &&
			    !tess_node_nsd_down(tm.node, tm.failing[i]))
				tm.failing_at[i] = 0;
		spin_unlock(&tm.failing_lock);
	}
	tess_ctl_unlock();
	if (!err)
		tess_prepare_changed(nla_data(a), nla_len(a));
	return err;
}

static int tess_set_nsds(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	int err;

	if (!a)
		return -EINVAL;
	tess_ctl_lock();
	err = tess_node_set_nsds(tm.node, nla_data(a), nla_len(a));
	tess_view_refresh();
	tess_ctl_unlock();
	return err ? err : tess_served_reopen();
}

static int tess_set_lease_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	u32 valid, lease;
	u64 epoch = 0;
	int err;

	if (!a)
		return -EINVAL;
	err = tess_lease_parse(nla_data(a), nla_len(a), &valid, &lease, &epoch);
	if (err)
		return err;
	WRITE_ONCE(tm.lease_ms, lease);
	/*
	 * No time left: the view `epoch` follows, its disk states first
	 * (§14.4). I/O under way is not waited for: it may hang on the very
	 * disk that is down in that view, and would keep the view out.
	 */
	if (!valid) {
		bool coming;

		tess_ctl_lock();
		coming = tess_node_view_coming(tm.node, epoch) != 0;
		if (coming)
			tess_view_seen(epoch);
		tess_ctl_unlock();
		if (coming)
			return 0;
	}
	tess_set_lease(valid, epoch);
	return 0;
}

static int tess_expel_cmd(struct sk_buff *skb, struct genl_info *info)
{
	tess_expel();
	return 0;
}

static int tess_withdraw_fs_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	u8 fs_id[16];
	int err;

	if (!a)
		return -EINVAL;
	err = tess_withdraw_fs_parse(nla_data(a), nla_len(a), fs_id);
	if (err)
		return err;
	return tess_withdraw_fs(fs_id);
}

/* Reply to `info` with blob `out` of `n` bytes (`n` < 0: an error). */
static int reply_blob(struct genl_info *info, u8 cmd, const u8 *out, int n)
{
	struct sk_buff *msg;
	void *hdr;

	if (n < 0)
		return n;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		return -ENOMEM;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, cmd);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, out)) {
		nlmsg_free(msg);
		return -ENOMEM;
	}
	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

/* One chunk of a parallel admin job on a file system mounted here. */
static int tess_job_step_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char name[TESS_MAX_FS_NAME];
	struct tess_job_req q;
	u64 inodes = 0, moved = 0, max_ino;
	struct tess_sb *s;
	size_t name_len;
	u8 out[64];
	int err;

	if (!a)
		return -EINVAL;
	err = tess_job_step_parse(nla_data(a), nla_len(a), name, sizeof(name),
				  &name_len, &q);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (!s)
		return -ENOENT;
	err = tess_job_run(s, &q, &inodes, &moved);
	tess_lock(s);
	max_ino = q.kind == TESS_JOB_TRIM ?
			  tess_fs_trim_units(s->fs, q.arg) :
			  tess_fs_max_ino(s->fs);
	tess_unlock(s);
	tess_mount_put(s);
	if (err)
		return err;
	return reply_blob(info, TESS_CMD_JOB_STEP, out,
			  tess_job_step_done(inodes, moved, max_ino, out,
					     sizeof(out)));
}

/*
 * Change a disk's state (§18.2) on a file system mounted here: under the
 * barrier token in XW, so every node re-reads the disk table first.
 */
static int tess_disk_state_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char name[TESS_MAX_FS_NAME];
	u32 index, status;
	struct tess_sb *s;
	size_t name_len;
	u64 used = 0;
	u8 out[32];
	int err;

	if (!a)
		return -EINVAL;
	err = tess_disk_state_parse(nla_data(a), nla_len(a), name,
				    sizeof(name), &name_len, &index, &status);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (!s)
		return -ENOENT;
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (!err) {
		err = TESS_RUN(s, tess_fs_set_disk_status(s->fs, index, status,
							  &used));
		tess_meta_end(s);
	}
	tess_mount_put(s);
	pr_info("tessera: disk %u state %u: %d, %llu blocks in use\n", index,
		status, err, used);
	if (err)
		return err;
	return reply_blob(info, TESS_CMD_DISK_STATE, out,
			  tess_disk_state_done(used, out, sizeof(out)));
}

/*
 * Filesets (§16.2) of a file system mounted here, named by a path in it.
 * Creating one turns the empty directory `path` into its root.
 */
static bool in_view(u32 node)
{
	struct tess_net_view *v;
	bool in;

	rcu_read_lock();
	v = rcu_dereference(tm.view);
	in = v && tess_view_peer(v, node);
	rcu_read_unlock();
	return in;
}

/* Whether another node uses the fileset (`drop`: tell them it is gone). One
 * that does not answer may use it as long as it is in the view. */
static int tess_fset_check_peers(struct tess_sb *s, u64 root_ino, u32 fset_id,
				 bool drop)
{
	struct tess_dirop *op = NULL;
	u32 *peers = NULL;
	u32 i, np, cap = 0;
	int err = 0;

	for (;;) {
		tess_lock(s);
		np = tess_fs_peer_nodes(s->fs, peers, cap);
		tess_unlock(s);
		if (np <= cap)
			break;
		kvfree(peers);
		cap = np;
		peers = kvmalloc_array(cap, sizeof(*peers), GFP_KERNEL);
		if (!peers)
			return -ENOMEM;
	}
	if (!np)
		goto out;
	op = kzalloc(sizeof(*op), GFP_KERNEL);
	if (!op) {
		err = -ENOMEM;
		goto out;
	}
	op->op = TESS_DIROP_FSET_CHECK;
	op->dir = root_ino;
	op->mode = fset_id;
	op->uid = drop ? 1 : 0;
	for (i = 0; i < np; i++) {
		struct tess_dir_reply r = {};
		int c = tess_dir_call(peers[i], s->fs_id, op, &r);

		if (drop)
			continue;
		if (c)
			err = in_view(peers[i]) ? -EBUSY : 0;
		else if (!(r.flags & TESS_DIRR_NOT_METANODE))
			err = r.err;
		if (err)
			break;
	}
out:
	kfree(op);
	kvfree(peers);
	return err;
}

/*
 * Kick queued orphan reaping on every peer mount and wait until the orphans
 * queued so far are freed. Each peer runs non-blocking tess_reap_kick() on
 * Work::Op and answers -EAGAIN with its target reap_seq while reaping runs on
 * maint_wq, so no peer worker ever waits on maint_wq or RevokeRange (§11.10).
 */
static int tess_fset_reap_peers(struct tess_sb *s)
{
	struct tess_dirop *op = NULL;
	u32 *peers = NULL;
	u64 *targets = NULL;
	bool *done = NULL;
	u32 i, np, cap = 0;
	unsigned int delay_ms = 10;
	int err = 0;

	for (;;) {
		tess_lock(s);
		np = tess_fs_peer_nodes(s->fs, peers, cap);
		tess_unlock(s);
		if (np <= cap)
			break;
		kvfree(peers);
		cap = np;
		peers = kvmalloc_array(cap, sizeof(*peers), GFP_KERNEL);
		if (!peers)
			return -ENOMEM;
	}
	if (!np)
		goto out;
	op = kzalloc(sizeof(*op), GFP_KERNEL);
	targets = kvcalloc(np, sizeof(*targets), GFP_KERNEL);
	done = kvcalloc(np, sizeof(*done), GFP_KERNEL);
	if (!op || !targets || !done) {
		err = -ENOMEM;
		goto out;
	}
	op->op = TESS_DIROP_FSET_CHECK;
	for (;;) {
		bool any = false;

		if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn))
			break;
		if (signal_pending(current)) {
			err = -EINTR;
			break;
		}
		for (i = 0; i < np; i++) {
			struct tess_dir_reply r = {};
			int c;

			if (done[i])
				continue;
			op->ino = targets[i];
			c = tess_dir_call(peers[i], s->fs_id, op, &r);
			if (c || (r.flags & TESS_DIRR_NOT_METANODE)) {
				done[i] = true;
				continue;
			}
			if (r.err == -EAGAIN) {
				if (!targets[i])
					targets[i] = r.attr.ino;
				any = true;
			} else {
				done[i] = true;
			}
		}
		if (!any)
			break;
		if (msleep_interruptible(delay_ms)) {
			err = -EINTR;
			break;
		}
		delay_ms = min(delay_ms * 2, 100U);
	}
out:
	kfree(op);
	kvfree(targets);
	kvfree(done);
	kvfree(peers);
	return err;
}

static int tess_fileset_activate(struct tess_sb *s,
				 const struct tess_fileset_req *req)
{
	u8 done = 0;

	while (!done) {
		int err;

		if (signal_pending(current))
			return -EINTR;
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (err)
			return err;
		err = TESS_RUN(s, tess_fs_fileset_activate_step(s->fs, req,
								&done));
		tess_meta_end(s);
		if (err)
			return err;
		cond_resched();
	}
	return 0;
}

static int tess_fileset_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct tess_fileset_req *req = NULL;
	char *path_s = NULL;
	struct path path;
	struct dentry *dentry = NULL;
	struct inode *inode;
	struct tess_sb *s;
	u32 n = 0;
	u8 *out = NULL;
	int err;

	if (!a)
		return -EINVAL;
	path_s = kmalloc(TESS_MAX_POOL_PATH + 1, GFP_KERNEL);
	out = kmalloc(TESS_STATUS_MAX, GFP_KERNEL);
	req = kmalloc(sizeof(*req), GFP_KERNEL);
	if (!path_s || !out || !req) {
		err = -ENOMEM;
		goto free;
	}
	err = tess_fileset_parse(nla_data(a), nla_len(a), path_s,
				 TESS_MAX_POOL_PATH + 1, req);
	if (err)
		goto free;
	if (req->op == TESS_FSET_CREATE_AT || req->op == TESS_FSET_LINK) {
		dentry = tess_path_create(path_s, &path);
		if (IS_ERR(dentry)) {
			err = PTR_ERR(dentry);
			goto free;
		}
		inode = d_inode(path.dentry);
		if (inode->i_sb->s_type != &tess_fs_type) {
			err = -EXDEV;
			goto done_create;
		}
		if (tess_is_snap_ino(inode->i_ino)) {
			err = -EROFS;
			goto done_create;
		}
		s = TESS_SB(inode->i_sb);
		err = tess_fileset_activate(s, req);
		if (err)
			goto done_create;
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(s, tess_fs_fileset(s->fs, req,
							  inode->i_ino,
							  dentry->d_name.name,
							  dentry->d_name.len,
							  tess_now(), out,
							  TESS_STATUS_MAX, &n));
			if (!err) {
				tess_dir_names_gone(s, inode->i_ino);
				tess_meta_gen_bump(s);
			}
			tess_meta_end(s);
		}
		if (!err)
			d_drop(dentry);
done_create:
		tess_path_create_done(&path, dentry);
		if (!err)
			err = reply_blob(info, TESS_CMD_FILESET, out, n);
		goto free;
	}
	err = kern_path(path_s, LOOKUP_FOLLOW, &path);
	if (err)
		goto free;
	inode = d_inode(path.dentry);
	if (inode->i_sb->s_type != &tess_fs_type) {
		err = -EXDEV;
		goto put;
	}
	s = TESS_SB(inode->i_sb);
	if ((req->op == TESS_FSET_CREATE ||
	     req->op == TESS_FSET_CREATE_UNLINKED) &&
	    !S_ISDIR(inode->i_mode)) {
		err = -ENOTDIR;
		goto put;
	}
	if (req->op == TESS_FSET_UNLINK) {
		u64 pdir = 0, root_ino = 0;
		u32 fset_id = 0;

		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			goto put;
		err = TESS_RUN(s, tess_fs_fileset_unlink_target(s->fs,
								req->name,
								req->name_len,
								&fset_id, &pdir,
								&root_ino));
		tess_meta_end(s);
		if (err)
			goto put;
		if (!req->force) {
			err = tess_fset_check_local(s, root_ino, false);
			if (!err)
				err = tess_fset_check_peers(s, root_ino,
							    fset_id, false);
			if (err)
				goto put;
		}
		err = tess_fileset_activate(s, req);
		if (err)
			goto put;
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (err)
			goto put;
		err = TESS_RUN(s, tess_fs_fileset(s->fs, req, inode->i_ino,
						  NULL, 0, tess_now(), out,
						  TESS_STATUS_MAX, &n));
		if (!err) {
			tess_dir_names_gone(s, pdir);
			tess_meta_gen_bump(s);
		}
		tess_meta_end(s);
		if (!err) {
			tess_fset_check_local(s, root_ino, true);
			tess_fset_check_peers(s, root_ino, fset_id, true);
			err = reply_blob(info, TESS_CMD_FILESET, out, n);
		}
		goto put;
	}
	if (req->op == TESS_FSET_DELETE) {
		u8 done = 0;

		/* Flush queued background orphan reaps locally and on peer
		 * mounts (without holding any mount lock or Range pin) so a
		 * linked fileset emptied by rm -rf does not fail with EBUSY
		 * behind delayed reaping (§16.2). */
		tess_reap_flush(s);
		err = tess_fset_reap_peers(s);
		if (err)
			goto put;
		while (!done) {
			if (signal_pending(current)) {
				err = -EINTR;
				goto put;
			}
			err = tess_meta_begin(s, TESS_MODE_XW);
			if (err)
				goto put;
			err = TESS_RUN(s, tess_fs_fileset_delete_step(
						  s->fs, req->name,
						  req->name_len, &done));
			if (!err && done)
				tess_meta_gen_bump(s);
			tess_meta_end(s);
			if (err)
				goto put;
			cond_resched();
		}
		req->op = TESS_FSET_LIST;
	}
	if (req->op != TESS_FSET_LIST && req->op != TESS_FSET_OF) {
		err = tess_fileset_activate(s, req);
		if (err)
			goto put;
	}
	err = tess_meta_begin(s, (req->op == TESS_FSET_LIST ||
				  req->op == TESS_FSET_OF) ?
				 TESS_MODE_RO : TESS_MODE_XW);
	if (err)
		goto put;
	err = TESS_RUN(s, tess_fs_fileset(s->fs, req, inode->i_ino, NULL, 0,
					  tess_now(), out, TESS_STATUS_MAX,
					  &n));
	/* Cached attributes (the fileset of the root) are checked again. */
	if (!err && req->op != TESS_FSET_LIST && req->op != TESS_FSET_OF)
		tess_meta_gen_bump(s);
	tess_meta_end(s);
	if (!err)
		err = reply_blob(info, TESS_CMD_FILESET, out, n);
put:
	path_put(&path);
free:
	kfree(req);
	kfree(out);
	kfree(path_s);
	return err;
}

/* Snapshots (§16.1) of the file system mounted at a path. */
static int tess_snapshot_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char *path_s, name[64], fset[64];
	struct path path;
	struct inode *inode;
	size_t name_len, fset_len = 0;
	u8 ext = 0;
	u32 op, n = 0;
	u8 *out;
	int err;

	if (!a)
		return -EINVAL;
	path_s = kmalloc(TESS_MAX_POOL_PATH + 1, GFP_KERNEL);
	out = kmalloc(TESS_STATUS_MAX, GFP_KERNEL);
	if (!path_s || !out) {
		err = -ENOMEM;
		goto free;
	}
	err = tess_snap_parse(nla_data(a), nla_len(a), path_s,
			      TESS_MAX_POOL_PATH + 1, name, &name_len, &op,
			      fset, &fset_len, &ext);
	if (!err)
		err = kern_path(path_s, LOOKUP_FOLLOW, &path);
	if (err)
		goto free;
	inode = d_inode(path.dentry);
	if (inode->i_sb->s_type != &tess_fs_type) {
		err = -EXDEV;
		goto put;
	}
	err = tess_snapshot_op(TESS_SB(inode->i_sb), op, (u8 *)name, name_len,
			       (u8 *)fset, fset_len, ext, out,
			       TESS_STATUS_MAX, &n);
	if (!err)
		err = reply_blob(info, TESS_CMD_SNAPSHOT, out, n);
put:
	path_put(&path);
free:
	kfree(out);
	kfree(path_s);
	return err;
}

/* Scrub a file system mounted here (§18.5). */
static int tess_scrub_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct tess_scrub_stats st = { };
	char name[TESS_MAX_FS_NAME];
	struct sk_buff *msg;
	struct tess_sb *s;
	size_t name_len;
	struct tess_scrub_req req = { };
	u8 out[64];
	void *hdr;
	int err, n;

	if (!a)
		return -EINVAL;
	err = tess_scrub_parse(nla_data(a), nla_len(a), name, sizeof(name),
			       &name_len, &req);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (!s)
		return -ENOENT;	/* mount the file system here first */
	err = tess_scrub(s, &req, &st);
	tess_mount_put(s);
	pr_info("tessera: scrub: %llu bytes, %llu unreadable, %llu differing, %llu repaired: %d\n",
		st.scanned, st.read_errors, st.mismatches, st.repaired, err);
	if (err)
		return err;
	n = tess_scrub_done(&st, out, sizeof(out));
	if (n < 0)
		return n;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		return -ENOMEM;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_SCRUB);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, out)) {
		nlmsg_free(msg);
		return -ENOMEM;
	}
	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

/*
 * Offline check (§18.5) through this node's disk access paths: a private
 * handle of the prepared file system, refused while any other log slot is
 * in use (mounted somewhere). Synchronous.
 */
#define TESS_FSCK_REPLY (256 * 1024)

static int tess_fsck_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char name[TESS_MAX_FS_NAME];
	struct sk_buff *msg = NULL;
	struct tess_sb *s;
	size_t name_len;
	u32 dirty = 0;
	bool repair;
	void *hdr, *out = NULL;
	int err, n;

	if (!a)
		return -EINVAL;
	err = tess_fsck_parse(nla_data(a), nla_len(a), name, sizeof(name),
			      &name_len, &repair);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (s) {
		tess_mount_put(s);
		return -EBUSY;	/* mounted here */
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	tess_sb_init_temp_locks(s);
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	INIT_LIST_HEAD(&s->list);
	mutex_lock(&tm.lock);
	s->fs = tess_fs_open(tm.node, name, name_len);
	mutex_unlock(&tm.lock);
	if (!s->fs) {
		kfree(s);
		return -ENOENT;
	}
	s->token_server = tess_fs_ids(s->fs, s->fs_id);
	err = tess_disks_open(s);
	if (err)
		goto free;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_mount(s->fs, tess_now()));
	if (!err)
		err = TESS_RUN(s, tess_fs_dirty_slots(s->fs, &dirty));
	if (!err && dirty)
		err = -EBUSY;
	/* The check reads every metadata block: `kill` stops it. */
	while (!err) {
		int r = tess_fs_fsck(s->fs, repair);

		err = tess_drain(s);
		if (!err && r != TESS_NEED_IO)
			err = r;
		if (!err && r == TESS_NEED_IO && fatal_signal_pending(current))
			err = -EINTR;
		if (!err && r != TESS_NEED_IO)
			break;
	}
	/* Leave our slot clean whatever happened. */
	TESS_RUN(s, tess_fs_unmount(s->fs, tess_now()));
	tess_unlock(s);
	if (err)
		goto free;
	out = kvmalloc(TESS_FSCK_REPLY, GFP_KERNEL);
	err = -ENOMEM;
	if (!out)
		goto free;
	n = tess_fs_fsck_report(s->fs, out, TESS_FSCK_REPLY);
	if (n < 0) {
		err = n;
		goto free;
	}
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto free;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_FSCK);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, out)) {
		nlmsg_free(msg);
		goto free;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
free:
	kvfree(out);
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
	return err;
}

/* Quota limits and usage (§16.3) through a mount of the file system here. */
static int tess_quota_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char name[TESS_MAX_FS_NAME];
	struct sk_buff *msg;
	struct tess_sb *s;
	size_t name_len;
	void *hdr, *out;
	int err, n;

	if (!a)
		return -EINVAL;
	err = tess_quota_fs_name(nla_data(a), nla_len(a), name, sizeof(name),
				 &name_len);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (!s)
		return -ENOENT;	/* mount the file system here first */
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (!err) {
		err = TESS_RUN(s, tess_fs_quota(s->fs, nla_data(a), nla_len(a),
						tess_now()));
		n = err ? 0 : tess_fs_take_reply(s->fs, NULL, 0);
		out = n > 0 ? kvmalloc(n, GFP_KERNEL) : NULL;
		if (!err && n > 0 && out)
			tess_fs_take_reply(s->fs, out, n);
		else if (!err)
			err = -ENOMEM;
		tess_meta_end(s);
	}
	tess_mount_put(s);
	if (err)
		return err;
	err = -ENOMEM;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto out;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_QUOTA);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, out)) {
		nlmsg_free(msg);
		goto out;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
out:
	kvfree(out);
	return err;
}

/*
 * Storage pool of a file, pool space, or moving a file's data to another
 * pool (§10.1, §17.3). The file is named by path; its file system must be
 * mounted here.
 */
static int tess_pool_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct inode *inode, *target = NULL;
	struct tess_pool_req q;
	struct sk_buff *msg;
	struct path path;
	struct tess_sb *s;
	u8 out[96], ill_placed = 0;
	u32 pool = 0, copies = 1, fast_blocks = 0, heat = 0;
	u64 blocks = 0, free_b = 0, moved = 0;
	char *name;
	void *hdr;
	int err, n;

	if (!a)
		return -EINVAL;
	name = kmalloc(TESS_MAX_POOL_PATH + 1, GFP_KERNEL);
	if (!name)
		return -ENOMEM;
	err = tess_pool_parse(nla_data(a), nla_len(a), name,
			      TESS_MAX_POOL_PATH + 1, &q);
	if (!err)
		err = kern_path(name, LOOKUP_FOLLOW, &path);
	kfree(name);
	if (err)
		return err;
	inode = d_inode(path.dentry);
	if (inode->i_sb->s_type != &tess_fs_type) {
		err = -EXDEV;
		goto put;
	}
	s = TESS_SB(inode->i_sb);
	if (q.op == TESS_POOL_MIGRATE_INO) {
		struct tess_attr ga;

		err = tess_meta_begin(s, TESS_MODE_RO);
		if (!err) {
			err = TESS_RUN(s, tess_fs_check_generation(s->fs, q.ino,
								   q.generation,
								   &ga));
			tess_meta_end(s);
		}
		if (err)
			goto put;
		target = tess_iget(s->sb, &ga);
		if (IS_ERR(target)) {
			err = PTR_ERR(target);
			target = NULL;
			goto put;
		}
		inode = target;
		if (q.set_fast) {
			err = tess_meta_begin(s, TESS_MODE_XW);
			if (!err) {
				err = TESS_RUN(s, tess_fs_set_fast_range(s->fs,
									 inode->i_ino,
									 q.fast_blocks));
				tess_meta_end(s);
				if (!err)
					tess_statcache_invalidate(inode);
			}
			if (err)
				goto put;
		}
		err = tess_migrate(inode, q.pool, &moved);
		if (err)
			goto put;
	} else if (q.op == TESS_POOL_MIGRATE) {
		err = tess_migrate(inode, q.pool, &moved);
		if (err)
			goto put;
	} else if (q.op == TESS_POOL_FAST_RANGE) {
		if (!S_ISREG(inode->i_mode)) {
			err = -EINVAL;
			goto put;
		}
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(s, tess_fs_set_fast_range(s->fs,
								 inode->i_ino,
								 q.fast_blocks));
			tess_meta_end(s);
			if (!err)
				tess_statcache_invalidate(inode);
		}
		if (!err) {
			err = tess_meta_begin(s, TESS_MODE_RO);
			if (!err) {
				err = TESS_RUN_RD(s, tess_fs_pool_of(s->fs,
								     inode->i_ino,
								     &pool));
				tess_meta_end(s);
			}
		}
		if (!err)
			err = tess_migrate(inode, pool, &moved);
		if (err)
			goto put;
	} else if (q.op == TESS_POOL_COPIES) {
		/* New blocks get them; the existing ones are copied now. */
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(s, tess_fs_set_copies(s->fs, inode->i_ino,
							     q.pool));
			tess_meta_end(s);
			if (!err)
				tess_statcache_invalidate(inode);
		}
		if (!err)
			err = tess_move(inode, TESS_JOB_REPLICATE, 0, &moved);
		if (err)
			goto put;
	}
	if (q.op == TESS_POOL_STAT || !READ_ONCE(s->pool_sync_at) ||
	    time_after_eq(jiffies, READ_ONCE(s->pool_sync_at) + HZ / 4)) {
		WRITE_ONCE(s->pool_sync_at, jiffies ?: 1);
		tess_alloc_sync(s, false);
	}
	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		goto put;
	if (q.op == TESS_POOL_STAT)
		pool = q.pool;
	else
		err = TESS_RUN_RD(s, tess_fs_file_tier_info(s->fs, inode->i_ino,
							    tess_now().sec,
							    &pool, &copies,
							    &fast_blocks,
							    &ill_placed,
							    &heat));
	if (!err)
		err = TESS_RUN_RD(s, tess_fs_pool_stats(s->fs, pool, &blocks,
							&free_b));
	tess_meta_end(s);
	if (err)
		goto put;
	n = tess_pool_reply(pool, s->sys_block_size ? s->sys_block_size : s->block_size,
			    blocks, free_b, moved, copies,
			    fast_blocks, ill_placed, heat, out, sizeof(out));
	if (n < 0) {
		err = n;
		goto put;
	}
	err = -ENOMEM;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto put;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_POOL);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, out)) {
		nlmsg_free(msg);
		goto put;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
put:
	iput(target);
	path_put(&path);
	return err;
}

/*
 * Sequential batch scan of allocated regular inodes (`ISCAN`, §17.3).
 */
static int tess_iscan_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct tess_iscan *it = NULL;
	struct sk_buff *msg;
	struct path path;
	struct inode *inode;
	struct tess_sb *s;
	u64 from_ino = 0;
	u32 max = 0;
	char *name;
	void *hdr, *buf = NULL;
	int err, n;

	if (!a)
		return -EINVAL;
	name = kmalloc(TESS_MAX_POOL_PATH + 1, GFP_KERNEL);
	if (!name)
		return -ENOMEM;
	err = tess_iscan_parse(nla_data(a), nla_len(a), name,
			       TESS_MAX_POOL_PATH + 1, &from_ino, &max);
	if (!err)
		err = kern_path(name, LOOKUP_FOLLOW, &path);
	kfree(name);
	if (err)
		return err;
	inode = d_inode(path.dentry);
	if (inode->i_sb->s_type != &tess_fs_type) {
		err = -EXDEV;
		goto put;
	}
	s = TESS_SB(inode->i_sb);
	buf = kvmalloc(TESS_STATUS_MAX, GFP_KERNEL);
	if (!buf) {
		err = -ENOMEM;
		goto put;
	}
	it = tess_iscan_new(from_ino, max);
	while (!tess_iscan_full(it)) {
		if (fatal_signal_pending(current)) {
			err = -EINTR;
			goto put;
		}
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			goto put;
		err = TESS_RUN_RD(s, tess_fs_iscan_step(s->fs, it,
							tess_now().sec));
		tess_meta_end(s);
		if (err)
			goto put;
		if (!tess_iscan_full(it) && tess_fg_active()) {
			usleep_range(500, 1000);
			break;
		}
		cond_resched();
	}
	tess_lock(s);
	tess_ctl_lock();
	tess_tok_all_lock(s);
	tess_fs_iscan_shed(s->fs, tm.node, it, !atomic_read(&s->tok_inflight));
	tess_tok_all_unlock(s);
	tess_unlock(s);
	atomic_long_inc(&s->rec_all);
	atomic_long_inc(&s->obj_all);
	tess_run_actions();
	tess_ctl_unlock();
	n = tess_iscan_finish(it, buf, TESS_STATUS_MAX);
	it = NULL;
	if (n < 0) {
		err = n;
		goto put;
	}
	err = -ENOMEM;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto put;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_ISCAN);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, buf)) {
		nlmsg_free(msg);
		goto put;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
put:
	if (it) {
		tess_lock(s);
		tess_ctl_lock();
		tess_tok_all_lock(s);
		tess_fs_iscan_shed(s->fs, tm.node, it,
				   !atomic_read(&s->tok_inflight));
		tess_tok_all_unlock(s);
		tess_unlock(s);
		atomic_long_inc(&s->rec_all);
		atomic_long_inc(&s->obj_all);
		tess_run_actions();
		tess_ctl_unlock();
		tess_iscan_free(it);
	}
	kvfree(buf);
	path_put(&path);
	return err;
}

/*
 * Stateless sequential batch scan of allocated directories (`DSCAN`, §17.3).
 */
static int tess_dscan_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct tess_dscan *it = NULL;
	struct sk_buff *msg;
	struct path path;
	struct inode *inode;
	struct tess_sb *s = NULL;
	u64 from_ino = 0, from_pos = 0;
	u32 max = 0;
	char *name;
	void *hdr, *buf = NULL;
	int err, n;

	if (!a)
		return -EINVAL;
	name = kmalloc(TESS_MAX_POOL_PATH + 1, GFP_KERNEL);
	if (!name)
		return -ENOMEM;
	err = tess_dscan_parse(nla_data(a), nla_len(a), name,
			       TESS_MAX_POOL_PATH + 1, &from_ino, &from_pos,
			       &max);
	if (!err)
		err = kern_path(name, LOOKUP_FOLLOW, &path);
	kfree(name);
	if (err)
		return err;
	inode = d_inode(path.dentry);
	if (inode->i_sb->s_type != &tess_fs_type) {
		err = -EXDEV;
		goto put;
	}
	s = TESS_SB(inode->i_sb);
	buf = kvmalloc(TESS_STATUS_MAX, GFP_KERNEL);
	if (!buf) {
		err = -ENOMEM;
		goto put;
	}
	it = tess_dscan_new(from_ino, from_pos, max);
	while (!tess_dscan_full(it)) {
		if (fatal_signal_pending(current)) {
			err = -EINTR;
			goto put;
		}
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			goto put;
		err = TESS_RUN_RD(s, tess_fs_dscan_step(s->fs, it));
		tess_meta_end(s);
		if (err)
			goto put;
		if (!tess_dscan_full(it) && tess_fg_active()) {
			usleep_range(500, 1000);
			break;
		}
		cond_resched();
	}
	tess_lock(s);
	tess_ctl_lock();
	tess_fs_dscan_shed(s->fs, tm.node, it, !atomic_read(&s->tok_inflight));
	tess_unlock(s);
	atomic_long_inc(&s->rec_all);
	tess_run_actions();
	tess_ctl_unlock();
	n = tess_dscan_finish(it, buf, TESS_STATUS_MAX);
	it = NULL;
	if (n < 0) {
		err = n;
		goto put;
	}
	err = -ENOMEM;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto put;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_DSCAN);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, buf)) {
		nlmsg_free(msg);
		goto put;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
put:
	if (it && s) {
		tess_lock(s);
		tess_ctl_lock();
		tess_fs_dscan_shed(s->fs, tm.node, it,
				   !atomic_read(&s->tok_inflight));
		tess_unlock(s);
		atomic_long_inc(&s->rec_all);
		tess_run_actions();
		tess_ctl_unlock();
	}
	tess_dscan_free(it);
	kvfree(buf);
	path_put(&path);
	return err;
}

/*
 * Add a disk to a file system unmounted everywhere (§18): like fsck,
 * mount it alone (slot clean everywhere), extend it, unmount.
 */
/*
 * Add a disk to a file system mounted here (§18.2): the other nodes may
 * have it mounted too. The new disk is opened on this mount, the core
 * extends the file system under the barrier token in XW (every node
 * syncs and stops, then re-reads the disk table and opens the disk once
 * its mount request names it).
 */
static int tess_add_disk_mounted(struct tess_sb *s, const void *blob, size_t len)
{
	unsigned int waited = 0;
	int err;

	tess_lock(s);
	for (;;) {
		/*
		 * Disks other nodes added that this mount has not opened (it
		 * opens one when an operation needs it): opened and joined
		 * first, so the new disk is the next one (tess_disks_grow
		 * checks it as the disk being added). Opened under the add,
		 * one was taken for the new disk, whose fresh label then
		 * failed the check of a disk of the file system (copies step:
		 * x8 added on one node seconds after x9 on another).
		 */
		err = 0;
		if (tess_fs_n_disks(s->fs) > s->n_disks)
			err = tess_disks_grow(s);
		if (!err)
			err = tess_fs_add_begin(s->fs, blob, len);
		/* The request names a disk this mount's configuration does
		 * not yet (another node added it a moment ago): wait for it,
		 * as other nodes wait for a disk the table names (§18.3). */
		if (err != -EXDEV || waited >= 60000 || READ_ONCE(s->expelled))
			break;
		tess_unlock(s);
		msleep(100);
		waited += 100;
		tess_lock(s);
	}
	if (!err) {
		s->adding = true;
		err = tess_disks_grow(s);
	}
	if (!err)
		err = TESS_RUN(s, tess_fs_add_disk(s->fs, tess_now()));
	if (!err)
		err = TESS_RUN(s, tess_fs_sync(s->fs));
	s->adding = false;
	tess_fs_add_end(s->fs);
	/* Failed: the mount's disks are those before the add again (the
	 * core restored them, tess_fs_add_end too). */
	if (err)
		tess_disks_shrink(s, tess_fs_n_disks(s->fs));
	tess_unlock(s);
	if (!err)
		pr_info("tessera: added disk %u to mounted %16phN\n", s->n_disks,
			s->fs_id);
	else
		pr_warn("tessera: adding a disk to mounted %16phN failed: %d\n",
			s->fs_id, err);
	return err;
}

static int tess_add_disk_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct tess_sb *s;
	u32 dirty = 0;
	int err;

	if (!a)
		return -EINVAL;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	tess_sb_init_temp_locks(s);
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	INIT_LIST_HEAD(&s->list);
	s->fs = tess_fs_open_add_disk(nla_data(a), nla_len(a));
	if (!s->fs) {
		pr_warn("tessera: add disk: bad request\n");
		kfree(s);
		return -EINVAL;
	}
	s->token_server = tess_fs_ids(s->fs, s->fs_id);
	{
		struct tess_sb *m = tess_mount_get(s->fs_id);

		if (m) {
			tess_fs_free(s->fs);
			kfree(s);
			err = tess_add_disk_mounted(m, nla_data(a), nla_len(a));
			tess_mount_put(m);
			return err;
		}
	}
	err = tess_disks_open(s);
	if (err)
		goto free;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_mount(s->fs, tess_now()));
	if (!err)
		err = TESS_RUN(s, tess_fs_dirty_slots(s->fs, &dirty));
	if (!err && dirty)
		err = -EBUSY;
	if (!err)
		err = TESS_RUN(s, tess_fs_add_disk(s->fs, tess_now()));
	/* Leave our slot clean whatever happened. */
	TESS_RUN(s, tess_fs_unmount(s->fs, tess_now()));
	tess_unlock(s);
	if (!err)
		pr_info("tessera: added disk %u to %16phN\n", s->n_disks,
			s->fs_id);
free:
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
	return err;
}

/*
 * Grow a file system's log slots (§18.3): through its mount here (other
 * nodes may have it mounted too: the core works under the barrier), or,
 * unmounted here, alone like fsck, refused while any other slot is in
 * use. The reply is the count on disk.
 */
static int tess_add_slots_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char name[TESS_MAX_FS_NAME];
	struct tess_sb *s;
	size_t name_len;
	u32 target = 0, n = 0, dirty = 0;
	__le32 out;
	int err;

	if (!a)
		return -EINVAL;
	err = tess_add_slots_parse(nla_data(a), nla_len(a), name, sizeof(name),
				   &name_len, &target);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (s) {
		tess_lock(s);
		err = TESS_RUN(s, tess_fs_add_slots(s->fs, target, tess_now(), &n));
		if (!err)
			err = TESS_RUN(s, tess_fs_sync(s->fs));
		tess_unlock(s);
		if (!err)
			pr_info("tessera: %16phN has %u log slots\n", s->fs_id, n);
		tess_mount_put(s);
		goto reply;
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	tess_sb_init_temp_locks(s);
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	INIT_LIST_HEAD(&s->list);
	mutex_lock(&tm.lock);
	s->fs = tess_fs_open(tm.node, name, name_len);
	mutex_unlock(&tm.lock);
	if (!s->fs) {
		kfree(s);
		return -ENOENT;
	}
	s->token_server = tess_fs_ids(s->fs, s->fs_id);
	err = tess_disks_open(s);
	if (err)
		goto free;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_mount(s->fs, tess_now()));
	if (!err)
		err = TESS_RUN(s, tess_fs_dirty_slots(s->fs, &dirty));
	if (!err && dirty)
		err = -EBUSY;
	if (!err)
		err = TESS_RUN(s, tess_fs_add_slots(s->fs, target, tess_now(), &n));
	/* Leave our slot clean whatever happened. */
	TESS_RUN(s, tess_fs_unmount(s->fs, tess_now()));
	tess_unlock(s);
	if (!err)
		pr_info("tessera: %16phN has %u log slots\n", s->fs_id, n);
free:
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
reply:
	if (err)
		return err;
	out = cpu_to_le32(n);
	return reply_blob(info, TESS_CMD_ADD_SLOTS, (const u8 *)&out, sizeof(out));
}

/*
 * Raise a file system's maximum inodes (n_ino_regions, §18.3, GPFS
 * mmchfs --inode-limit), through its mount on this node or alone while it is
 * unmounted everywhere.
 */
static int tess_set_max_inodes_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	char name[TESS_MAX_FS_NAME];
	struct tess_sb *s;
	size_t name_len;
	u32 target = 0, cursor = 0, n = 0, dirty = 0;
	u8 done = 0;
	__le32 out;
	int err = 0;

	if (!a)
		return -EINVAL;
	err = tess_set_max_inodes_parse(nla_data(a), nla_len(a), name,
					sizeof(name), &name_len, &target);
	if (err)
		return err;
	s = tess_mount_get_by_name(name, name_len);
	if (s) {
		while (!done) {
			if (signal_pending(current)) {
				err = -EINTR;
				break;
			}
			tess_lock(s);
			err = TESS_RUN(s, tess_fs_set_max_inodes(s->fs, target,
								 &cursor, &n,
								 &done));
			if (!err && done)
				err = TESS_RUN(s, tess_fs_sync(s->fs));
			tess_unlock(s);
			if (err)
				break;
			cond_resched();
		}
		if (!err)
			pr_info("tessera: %16phN has %u inode regions\n",
				s->fs_id, n);
		tess_mount_put(s);
		goto reply;
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	tess_sb_init_temp_locks(s);
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	INIT_LIST_HEAD(&s->list);
	mutex_lock(&tm.lock);
	s->fs = tess_fs_open(tm.node, name, name_len);
	mutex_unlock(&tm.lock);
	if (!s->fs) {
		kfree(s);
		return -ENOENT;
	}
	s->token_server = tess_fs_ids(s->fs, s->fs_id);
	err = tess_disks_open(s);
	if (err)
		goto free;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_mount(s->fs, tess_now()));
	if (!err)
		err = TESS_RUN(s, tess_fs_dirty_slots(s->fs, &dirty));
	if (!err && dirty)
		err = -EBUSY;
	while (!err && !done) {
		if (signal_pending(current)) {
			err = -EINTR;
			break;
		}
		err = TESS_RUN(s, tess_fs_set_max_inodes(s->fs, target,
							 &cursor, &n, &done));
		cond_resched();
	}
	TESS_RUN(s, tess_fs_unmount(s->fs, tess_now()));
	tess_unlock(s);
	if (!err)
		pr_info("tessera: %16phN has %u inode regions\n", s->fs_id, n);
free:
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
reply:
	if (err)
		return err;
	out = cpu_to_le32(n);
	return reply_blob(info, TESS_CMD_SET_MAX_INODES, (const u8 *)&out,
			  sizeof(out));
}

/* Format a file system through this node's disk access paths. */
static int tess_mkfs(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	struct tess_sb *s;
	int err;

	if (!a)
		return -EINVAL;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	tess_sb_init_temp_locks(s);
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	s->fs = tess_fs_open_mkfs(nla_data(a), nla_len(a));
	if (!s->fs) {
		kfree(s);
		return -EINVAL;
	}
	err = tess_disks_open(s);
	if (!err) {
		tess_lock(s);
		err = TESS_RUN(s, tess_fs_mkfs(s->fs));
		tess_unlock(s);
	}
	if (err)
		pr_err("tessera: mkfs failed: %d\n", err);
	else
		pr_info("tessera: created file system on %u disks\n", s->n_disks);
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
	return err;
}

static int tess_stats_get(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *msg;
	void *hdr, *buf;
	int n, err;

	buf = kvmalloc(TESS_STATUS_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	tess_ctl_lock();
	n = tess_node_status(tm.node, (u64)atomic64_read(&tm.svc_hb),
			     buf, TESS_STATUS_MAX);
	tess_ctl_unlock();
	if (n < 0) {
		err = n;
		goto out;
	}
	err = -ENOMEM;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto out;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_STATS_GET);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, buf)) {
		nlmsg_free(msg);
		goto out;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
out:
	kvfree(buf);
	return err;
}

/* Counters of the node and of every mount (§21.1). */
static int tess_metrics_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct tess_metrics *m;
	struct sk_buff *msg;
	struct tess_sb *s;
	u64 epoch, until, now = ktime_get_boottime_ns();
	void *hdr, *buf;
	int n, err;

	buf = kvmalloc(TESS_STATUS_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	mutex_lock(&tm.lock);
	epoch = tess_node_epoch(tm.node);
	mutex_unlock(&tm.lock);
	until = atomic64_read(&tm.lease_until);
	m = tess_metrics_new(epoch, until > now ? until - now : 0,
			     atomic64_read(&tm.rpc_calls),
			     atomic64_read(&tm.rpc_errors));
	mutex_lock(&tm.lock);
	tess_metrics_node(m, tm.node);
	mutex_unlock(&tm.lock);
	/*
	 * Nor for the list: whoever holds it may wait for a mount whose writer
	 * waits for a failing disk to be declared down, which tesserad does by
	 * this very reply.
	 */
	if (!mutex_trylock(&tm.mounts_lock))
		goto failing;
	list_for_each_entry(s, &tm.mounts, list) {
		struct tess_counters c = {
			.read_ops = atomic64_read(&s->cnt.read_ops),
			.read_bytes = atomic64_read(&s->cnt.read_bytes),
			.write_ops = atomic64_read(&s->cnt.write_ops),
			.write_bytes = atomic64_read(&s->cnt.write_bytes),
			.io_errors = atomic64_read(&s->cnt.io_errors),
			.io_ns = atomic64_read(&s->cnt.io_ns),
			.tok_acquires = atomic64_read(&s->cnt.tok_acquires),
			.tok_acquire_ns = atomic64_read(&s->cnt.tok_acquire_ns),
			.tok_revokes = atomic64_read(&s->cnt.tok_revokes),
			.barrier_xw = atomic64_read(&s->cnt.barrier_xw),
			.prefetch_ios = atomic64_read(&s->cnt.prefetch_ios),
			.prefetch_ranges = atomic64_read(&s->cnt.prefetch_ranges),
			.op_retries = {
				atomic64_read(&s->cnt.op_retries[0]),
				atomic64_read(&s->cnt.op_retries[1]),
				atomic64_read(&s->cnt.op_retries[2]),
				atomic64_read(&s->cnt.op_retries[3]),
				atomic64_read(&s->cnt.op_retries[4]),
				atomic64_read(&s->cnt.op_retries[5]),
			},
			.flags = (READ_ONCE(s->withdrawn) ? 1U : 0U) |
				 (READ_ONCE(s->expelled) ? 2U : 0U),
		};

		/*
		 * Never wait for a mount here: its lock may be held by I/O
		 * that waits for this node's expel, which needs mounts_lock
		 * (tesserad polls metrics every second). A busy mount is left
		 * out of this reply.
		 */
		if (!tess_trylock(s))
			continue;
		tess_tok_all_lock(s);
		tess_metrics_add(m, s->fs, &c);
		tess_tok_all_unlock(s);
		tess_unlock(s);
	}
	mutex_unlock(&tm.mounts_lock);
failing:
	{
		unsigned long t = jiffies;
		int i;

		spin_lock(&tm.failing_lock);
		for (i = 0; i < TESS_FAILING_MAX; i++)
			if (tm.failing_at[i] &&
			    !time_after(t, tm.failing_at[i] +
					   msecs_to_jiffies(TESS_FAILING_MS)))
				tess_metrics_failing(m, tm.failing[i]);
		spin_unlock(&tm.failing_lock);
	}
	n = tess_metrics_finish(m, buf, TESS_STATUS_MAX);
	if (n < 0) {
		err = n;
		goto out;
	}
	err = -ENOMEM;
	msg = genlmsg_new(nla_total_size(n), GFP_KERNEL);
	if (!msg)
		goto out;
	hdr = genlmsg_put_reply(msg, info, &tess_family, 0, TESS_CMD_METRICS);
	if (!hdr || nla_put(msg, TESS_A_BLOB, n, buf)) {
		nlmsg_free(msg);
		goto out;
	}
	genlmsg_end(msg, hdr);
	err = genlmsg_reply(msg, info);
out:
	kvfree(buf);
	return err;
}

static const struct genl_small_ops tess_ops[] = {
	{
		.cmd = TESS_CMD_SET_MEMBERSHIP,
		.doit = tess_set_membership,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_STATS_GET,
		.doit = tess_stats_get,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_MOUNT_PREPARE,
		.doit = tess_mount_prepare,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_MKFS,
		.doit = tess_mkfs,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_SET_NSDS,
		.doit = tess_set_nsds,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_SET_LEASE,
		.doit = tess_set_lease_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_EXPEL,
		.doit = tess_expel_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_FSCK,
		.doit = tess_fsck_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_QUOTA,
		.doit = tess_quota_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_POOL,
		.doit = tess_pool_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_ADD_DISK,
		.doit = tess_add_disk_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_SCRUB,
		.doit = tess_scrub_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_METRICS,
		.doit = tess_metrics_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_JOB_STEP,
		.doit = tess_job_step_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_DISK_STATE,
		.doit = tess_disk_state_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_FILESET,
		.doit = tess_fileset_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_SNAPSHOT,
		.doit = tess_snapshot_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_ADD_SLOTS,
		.doit = tess_add_slots_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_ISCAN,
		.doit = tess_iscan_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_SET_MAX_INODES,
		.doit = tess_set_max_inodes_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_DSCAN,
		.doit = tess_dscan_cmd,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = TESS_CMD_WITHDRAW_FS,
		.doit = tess_withdraw_fs_cmd,
		.flags = GENL_ADMIN_PERM,
	},
};

/*
 * A poisoned module (§15.6) runs no Rust code: every command fails with
 * ENOTRECOVERABLE, which tesserad takes as "have this node declared
 * failed".
 */
static int tess_pre_doit(const struct genl_split_ops *ops, struct sk_buff *skb,
			 struct genl_info *info)
{
	return READ_ONCE(tm.poisoned) ? -ENOTRECOVERABLE : 0;
}

static struct genl_family tess_family = {
	.name = "tessera",
	.pre_doit = tess_pre_doit,
	.version = TESS_GENL_VERSION,
	.maxattr = TESS_A_COUNT - 1,
	.policy = tess_policy,
	.module = THIS_MODULE,
	/* Each command takes the locks it needs. Long commands (fsck,
	 * resync, mkfs) must not hold up lease renewals: a lease that
	 * runs out fails their own I/O. */
	.parallel_ops = true,
	.small_ops = tess_ops,
	.n_small_ops = ARRAY_SIZE(tess_ops),
	.resv_start_op = TESS_CMD_SNAPSHOT + 1,
};

int tess_genl_init(void)
{
	return genl_register_family(&tess_family);
}

void tess_genl_exit(void)
{
	genl_unregister_family(&tess_family);
}
