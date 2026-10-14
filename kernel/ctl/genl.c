// SPDX-License-Identifier: GPL-2.0-only
/*
 * Daemon–module control channel (§12.8): generic netlink family
 * "tessera". Each command carries one TESS_A_BLOB attribute with a
 * Wire-encoded body from tess-proto::ctl; the C side never parses it.
 * Commands need CAP_SYS_ADMIN in the initial user namespace.
 */
#include <linux/ktime.h>
#include <linux/slab.h>
#include <net/genetlink.h>

#include "../tessera.h"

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
};

enum {
	TESS_A_UNSPEC,
	TESS_A_BLOB,
	__TESS_A_MAX,
};

static const struct nla_policy tess_policy[__TESS_A_MAX] = {
	[TESS_A_BLOB] = { .type = NLA_BINARY, .len = U16_MAX - NLA_HDRLEN },
};

static struct genl_family tess_family;

static int tess_set_membership(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	int err;

	if (!a)
		return -EINVAL;
	mutex_lock(&tm.lock);
	err = tess_node_set_membership(tm.node, nla_data(a), nla_len(a),
				       ktime_get_ns());
	tess_run_actions();
	mutex_unlock(&tm.lock);
	return err;
}

static int tess_mount_prepare(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	int err;

	if (!a)
		return -EINVAL;
	mutex_lock(&tm.lock);
	err = tess_node_mount_prepare(tm.node, nla_data(a), nla_len(a));
	mutex_unlock(&tm.lock);
	return err;
}

static int tess_set_nsds(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	int err;

	if (!a)
		return -EINVAL;
	mutex_lock(&tm.lock);
	err = tess_node_set_nsds(tm.node, nla_data(a), nla_len(a));
	mutex_unlock(&tm.lock);
	return err ? err : tess_served_reopen();
}

static int tess_set_lease_cmd(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a = info->attrs[TESS_A_BLOB];
	u32 valid, lease;
	int err;

	if (!a)
		return -EINVAL;
	err = tess_lease_parse(nla_data(a), nla_len(a), &valid, &lease);
	if (err)
		return err;
	WRITE_ONCE(tm.lease_ms, lease);
	tess_set_lease(valid);
	return 0;
}

static int tess_expel_cmd(struct sk_buff *skb, struct genl_info *info)
{
	tess_expel();
	return 0;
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
	mutex_init(&s->lock);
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
	mutex_lock(&tm.lock);
	n = tess_node_status(tm.node, buf, TESS_STATUS_MAX);
	mutex_unlock(&tm.lock);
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
};

static struct genl_family tess_family = {
	.name = "tessera",
	.version = TESS_GENL_VERSION,
	.maxattr = __TESS_A_MAX - 1,
	.policy = tess_policy,
	.module = THIS_MODULE,
	.small_ops = tess_ops,
	.n_small_ops = ARRAY_SIZE(tess_ops),
	.resv_start_op = TESS_CMD_EXPEL + 1,
};

int tess_genl_init(void)
{
	return genl_register_family(&tess_family);
}

void tess_genl_exit(void)
{
	genl_unregister_family(&tess_family);
}
