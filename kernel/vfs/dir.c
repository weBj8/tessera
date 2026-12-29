// SPDX-License-Identifier: GPL-2.0-only
/*
 * Directory metanodes (§9.8). A namespace operation in a directory whose
 * token (InodeObj{dir}) one other node holds is shipped to that node, the
 * directory's metanode, which runs it as its own: the token stays where
 * it is instead of moving for every create of a shared directory.
 *
 * Requester side: tess_dir_gate says where an operation runs (asking the
 * token server with the SHIP flag when the token is not held here) and
 * remembers the metanode; tess_dir_ship sends the operation, going back to
 * the token server when the node is no longer the metanode, and running
 * it here when that keeps failing. A metanode that has not changed the
 * directory lately, nor run a change of another node than the requester,
 * says so (IDLE); once it has said so for a second of the requester's
 * changes, the requester's next change takes the token instead. A lookup
 * is answered IDLE when nobody changed the directory for TESS_DIR_QUIET,
 * and the requester's next lookup takes the token in RO (unless it shipped
 * a change itself that recently): readers share RO, so a directory nobody
 * changes is read where it is used, not through the metanode for every
 * path walk. Its metanode stays known: the readers' next change ships
 * there, and the metanode takes XW back from them.
 * Operations shipped and not committed yet are committed by the next
 * fsync or syncfs of this node (tess_dir_commit).
 *
 * Metanode side: tess_queue_dirop runs each operation on tm.dir_wq with
 * the namespace helpers of vfs/inode.c, taking whatever other tokens it
 * needs as for an operation of its own.
 */
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/posix_acl.h>
#include <linux/slab.h>
#include <linux/xarray.h>

#include <linux/unaligned.h>
#include "../tessera.h"

/* A metanode that changed a directory, or ran a change of a node other
 * than the requester, this recently is not idle. */
#define TESS_DIR_BUSY (1 * HZ)
/* A directory nobody changed this long is idle for lookups: a reader
 * taking RO costs the next change one revoke round, at most every
 * TESS_DIR_QUIET, while a lookup shipped costs a round trip each. */
#define TESS_DIR_QUIET (HZ / 10)
/* Entries kept before unused ones are dropped, and how long unused. */
#define TESS_DIRS_KEEP 4096
#define TESS_DIRS_UNUSED (60 * HZ)
/* Shipping attempts before the operation runs here. */
#define TESS_DIR_TRIES 3
/* A COMMIT to a metanode is retried this long over transient failures;
 * then the outcomes are checked (dir_verify). */
#define TESS_DIR_COMMIT_MS (tess_tp.dir_commit_ms)
/* Outcomes kept per metanode between commits; past that, a metanode
 * that fails makes the next fsync fail. */
#define TESS_DIR_CHECKS 1024
#define TESS_DIR_RETRY_MS (tess_tp.dir_retry_ms)

/* What this node knows about one directory. */
struct tess_dirm {
	u32 node;		/* its metanode (0: none known) */
	bool take;		/* the metanode is idle: take the token */
	bool take_ro;		/* it was idle for a lookup: take it in RO */
	/* As a requester: the metanode made this directory for this node;
	 * its first answer here says whether to take the token (IDLE). */
	bool made;
	/* As its metanode: the node this directory was made for, while
	 * nobody else changed it (0: none). */
	u32 made_for;
	unsigned long local;	/* jiffies of the last operation run here */
	unsigned long shipped;	/* jiffies of the last change shipped from here */
	unsigned long used;	/* jiffies of the last use of the entry */
	/* As a requester: the metanode has answered IDLE to every operation
	 * since idle_from, the last at idle_last (jiffies). */
	bool idling;
	unsigned long idle_from, idle_last;
	/* As its metanode: the last two distinct nodes whose changes ran
	 * here, most recent first, and when (jiffies). */
	u32 by[2];
	unsigned long at[2];
	/* As a requester: concurrent mutating ops for this directory coalesce
	 * into a DirOpBatch while one RPC is in flight (§9.8). */
	bool batch_inflight;
	struct list_head batch_q;
};

struct tess_dir_batch_wait {
	struct list_head list;
	u32 node;
	const struct tess_dirop *op;
	struct tess_dir_reply *reply;
	int rpc_err;
	struct completion done;
};

/* What an operation shipped and not committed yet left in a directory:
 * `name` names inode ino/gen (present), or not inode ino. */
struct tess_dir_check {
	struct list_head list;
	u64 dir, ino;
	u32 gen;
	bool present;
	u8 len;
	u8 name[TESS_DIR_NAME_MAX];
};

/* The operations shipped to one node and not committed yet. */
struct tess_dirp {
	struct list_head checks;
	u32 n;
	bool unchecked;		/* some not recorded (TESS_DIR_CHECKS) */
};

struct tess_dirs {
	struct mutex lock;	/* the two arrays */
	struct xarray dirs;	/* ino -> struct tess_dirm */
	unsigned long n;
	/* Nodes with operations shipped and not committed yet: node ->
	 * struct tess_dirp. */
	struct xarray pend;
	struct mutex commit;	/* one tess_dir_commit at a time */
};

int tess_dirs_init(struct tess_sb *s)
{
	struct tess_dirs *ds = kzalloc(sizeof(*ds), GFP_KERNEL);

	if (!ds)
		return -ENOMEM;
	mutex_init(&ds->lock);
	xa_init(&ds->dirs);
	xa_init(&ds->pend);
	mutex_init(&ds->commit);
	s->dirs = ds;
	return 0;
}

static void dirp_free(struct tess_dirp *p)
{
	struct tess_dir_check *c, *t;

	if (!p)
		return;
	list_for_each_entry_safe(c, t, &p->checks, list)
		kfree(c);
	kfree(p);
}

void tess_dirs_free(struct tess_sb *s)
{
	struct tess_dirs *ds = s->dirs;
	struct tess_dirm *m;
	struct tess_dirp *p;
	unsigned long i;

	if (!ds)
		return;
	xa_for_each(&ds->dirs, i, m)
		kfree(m);
	xa_for_each(&ds->pend, i, p)
		dirp_free(p);
	xa_destroy(&ds->dirs);
	xa_destroy(&ds->pend);
	kfree(ds);
	s->dirs = NULL;
}

/* Drop entries unused for a while; ds->lock held. */
static void dirs_prune(struct tess_dirs *ds)
{
	struct tess_dirm *m;
	unsigned long i;

	xa_for_each(&ds->dirs, i, m) {
		if (m->batch_inflight || !list_empty(&m->batch_q))
			continue;
		if (time_before(jiffies, m->used + TESS_DIRS_UNUSED))
			continue;
		xa_erase(&ds->dirs, i);
		kfree(m);
		ds->n--;
	}
}

/* The entry of `dir`, made if missing (NULL without memory); ds->lock
 * held. */
static struct tess_dirm *dirm_get(struct tess_dirs *ds, u64 dir)
{
	struct tess_dirm *m = xa_load(&ds->dirs, dir);

	if (m)
		goto out;
	if (ds->n >= TESS_DIRS_KEEP)
		dirs_prune(ds);
	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!m)
		return NULL;
	INIT_LIST_HEAD(&m->batch_q);
	/* Just seen: as a metanode, this node is not idle for a while
	 * (serve), nor told so before its own first operation here. */
	m->local = jiffies;
	if (xa_err(xa_store(&ds->dirs, dir, m, GFP_KERNEL))) {
		kfree(m);
		return NULL;
	}
	ds->n++;
out:
	m->used = jiffies;
	return m;
}

/* An operation in `dir` needing `mode` runs here. One changing it (XW)
 * keeps this node busy as its metanode; lookups do not: a node holding a
 * directory in XW that it only reads lets the next requester take it.
 * `held` is the mode this node holds the directory's token in now: a
 * take of it in that mode is done. Holding it in XW, this node is the
 * metanode; holding it in RO, a reader, it still ships its changes to
 * the metanode it knows. */
static void dir_ran_here(struct tess_dirs *ds, u64 dir, u32 mode, u32 held)
{
	struct tess_dirm *m;

	mutex_lock(&ds->lock);
	m = dirm_get(ds, dir);
	if (m) {
		if (mode == TESS_MODE_XW)
			m->local = jiffies;
		/* Used here: no longer only its maker's (serve). */
		m->made_for = 0;
		if (held == TESS_MODE_XW) {
			m->take = false;
			m->node = 0;
			m->made = false;
		}
		if (held >= TESS_MODE_RO)
			m->take_ro = false;
	}
	mutex_unlock(&ds->lock);
}

/* Where an operation in `dir` needing InodeObj{dir} in `mode` runs: its
 * metanode, or 0 for here. */
static u32 dir_route(struct tess_sb *s, u64 dir, u32 mode)
{
	struct tess_dirs *ds = s->dirs;
	struct tess_dirm *m;
	u32 node = 0, cur;
	bool take = false;
	int r;

	if (!ds || !READ_ONCE(s->dir_ship) || tess_is_snap_ino(dir) ||
	    tess_is_snapdir_ino(dir) || READ_ONCE(s->expelled))
		return 0;
	cur = tess_tok_mode_key(s, TESS_KEY_INOOBJ, dir);
	if (cur < mode) {
		mutex_lock(&ds->lock);
		m = dirm_get(ds, dir);
		if (m && m->take &&
		    (mode == TESS_MODE_XW ||
		     time_after(jiffies, m->shipped + TESS_DIR_BUSY))) {
			/* A node changing the directory takes an idle
			 * metanode's token with its next change: a lookup
			 * taking it in RO would only take XW from the node
			 * running its shipped changes. The take stands
			 * until the token is here in XW: one open(O_CREAT)
			 * asks here three times (create, its lookup, the
			 * create again) before its first token request. */
			take = true;
		} else if (m && m->take_ro && mode == TESS_MODE_RO &&
			   time_after(jiffies, m->shipped + TESS_DIR_QUIET)) {
			/* Idle for a lookup: lookups take it in RO, which
			 * other readers share. A change does not: once the
			 * readers of a shared directory all held it in RO,
			 * each one's first change took it in XW from the
			 * others, and they handed it round instead of
			 * shipping to the first one to have it. */
			take = true;
		} else if (m) {
			node = m->node;
		}
		mutex_unlock(&ds->lock);
	}
	if (cur >= mode || take) {
		/* Here; an idle metanode's token is taken by the operation
		 * (no SHIP flag: it is revoked). */
		dir_ran_here(ds, dir, mode, cur);
		return 0;
	}
	if (node)
		return node;
	/* Not known: ask. A single other holder gets the operation shipped
	 * (it is the metanode then, in XW to run it); several readers in RO
	 * are revoked and this node is the metanode, which the others then
	 * find alone in XW and ship to. (Taking XW here without asking,
	 * every reader of a directory none of them knew a metanode of took
	 * it from the others in turn.) */
	r = tess_tok_get_or_ship(s, dir, mode, &node);
	if (r != 1) {
		/* Granted, or an error the operation meets again here. */
		dir_ran_here(ds, dir, mode, r ? TESS_MODE_NL : mode);
		return 0;
	}
	mutex_lock(&ds->lock);
	m = dirm_get(ds, dir);
	if (m && m->node != node) {
		m->node = node;
		m->made = false;
	}
	mutex_unlock(&ds->lock);
	return node;
}

u32 tess_dir_gate(struct tess_sb *s, struct inode *dir, u32 mode)
{
	tess_fg_touch();
	return dir_route(s, dir->i_ino, mode);
}

/* Whether `op`, answered `r`, changed the directory: not a lookup, nor
 * an open (O_CREAT) that found the file (r->dir is not filled then). */
static bool dir_changed(const struct tess_dirop *op,
			const struct tess_dir_reply *r)
{
	if (op->op == TESS_DIROP_LOOKUP)
		return false;
	return op->op != TESS_DIROP_CREATE || !(op->flags & TESS_DIRF_OPEN) ||
	       (r->flags & TESS_DIRR_CREATED);
}

/* Record in `p` that `name` of `dir` names inode `a` (present) or not
 * inode `a`; ds->lock held. */
static void dirp_add(struct tess_dirp *p, u64 dir, const u8 *name, u32 len,
		     const struct tess_attr *a, bool present)
{
	struct tess_dir_check *c;

	if (p->unchecked)
		return;
	c = p->n < TESS_DIR_CHECKS ? kmalloc(sizeof(*c), GFP_KERNEL) : NULL;
	if (!c) {
		p->unchecked = true;
		return;
	}
	c->dir = dir;
	c->ino = a->ino;
	c->gen = a->generation;
	c->present = present;
	c->len = len;
	memcpy(c->name, name, len);
	list_add_tail(&c->list, &p->checks);
	p->n++;
}

/* `p` gets what `op`, answered `r`, left in its directory; ds->lock
 * held. */
static void dirp_record(struct tess_dirp *p, const struct tess_dirop *op,
			const struct tess_dir_reply *r)
{
	unsigned int rflags = op->flags >> TESS_DIRF_RENAME_SHIFT;

	switch (op->op) {
	case TESS_DIROP_CREATE:
	case TESS_DIROP_SYMLINK:
	case TESS_DIROP_LINK:
		dirp_add(p, op->dir, op->name, op->name_len, &r->attr, true);
		break;
	case TESS_DIROP_UNLINK:
	case TESS_DIROP_RMDIR:
		dirp_add(p, op->dir, op->name, op->name_len, &r->attr, false);
		break;
	case TESS_DIROP_RENAME:
		dirp_add(p, op->dir, op->name2, op->name2_len, &r->attr, true);
		if ((rflags & RENAME_EXCHANGE) && (r->flags & TESS_DIRR_OTHER))
			dirp_add(p, op->dir, op->name, op->name_len, &r->other,
				 true);
		else
			dirp_add(p, op->dir, op->name, op->name_len, &r->attr,
				 false);
		break;
	default:
		p->unchecked = true;
	}
}

/* Put `p` (taken out by tess_dir_commit) back for `node`, with what was
 * shipped there meanwhile; ds->lock held. */
static void dirp_put_back(struct tess_dirs *ds, u32 node, struct tess_dirp *p)
{
	struct tess_dirp *q = xa_load(&ds->pend, node);

	if (q) {
		list_splice_init(&q->checks, &p->checks);
		p->n += q->n;
		p->unchecked |= q->unchecked;
		xa_erase(&ds->pend, node);
		kfree(q);
	}
	if (xa_err(xa_store(&ds->pend, node, p, GFP_KERNEL))) {
		/* Not checked again: the next fsync does not see it. */
		dirp_free(p);
	}
}

/* `node` answered `op` in its directory with `r`. */
static void dir_answered(struct tess_sb *s, const struct tess_dirop *op,
			 u32 node, const struct tess_dir_reply *r)
{
	struct tess_dirs *ds = s->dirs;
	struct tess_dirm *m;
	struct tess_dirp *p;

	mutex_lock(&ds->lock);
	m = dirm_get(ds, op->dir);
	if (m && m->node == node && m->made) {
		/* The first answer in a directory the metanode made for this
		 * node: IDLE when nobody else changed it since, and this node
		 * takes it with its next operation, as if it had made it
		 * itself (its maker is its likely user). Not IDLE: others
		 * use it already, and taking it would move it under them. */
		m->made = false;
		if (r->flags & TESS_DIRR_IDLE)
			m->take = true;
	} else if (m && m->node == node && op->op == TESS_DIROP_LOOKUP) {
		/* Nobody changed the directory lately: lookups take it in
		 * RO from now on. Lookups say nothing about the changes'
		 * idle period below. */
		if (r->flags & TESS_DIRR_IDLE)
			m->take_ro = true;
	} else if (m && m->node == node && !(r->flags & TESS_DIRR_IDLE)) {
		m->idling = false;
	} else if (m && m->node == node && (r->flags & TESS_DIRR_RO_IDLE)) {
		m->take = true;
	} else if (m && m->node == node) {
		/* Taken when the metanode has been idle for a whole busy
		 * period of this node's shipping, not at its first IDLE:
		 * at the start of a phase all nodes run at once, the first
		 * to ship finds the metanode idle only because its own
		 * operations and the other nodes' have not started yet. */
		if (!m->idling ||
		    time_after(jiffies, m->idle_last + TESS_DIR_BUSY)) {
			m->idling = true;
			m->idle_from = jiffies;
		}
		m->idle_last = jiffies;
		if (time_after_eq(jiffies, m->idle_from + TESS_DIR_BUSY))
			m->take = true;
	}
	if (m && dir_changed(op, r))
		m->shipped = jiffies;
	if (!r->err && op->op == TESS_DIROP_CREATE && S_ISDIR(r->attr.mode)) {
		/* A directory the metanode made for this node: the metanode
		 * says with its first answer in it whether this node takes
		 * it (§9.8). */
		struct tess_dirm *n = dirm_get(ds, r->attr.ino);

		if (n) {
			n->node = node;
			n->made = true;
		}
	}
	if (!r->err && dir_changed(op, r)) {
		p = xa_load(&ds->pend, node);
		if (!p) {
			p = kzalloc(sizeof(*p), GFP_KERNEL);
			if (p) {
				INIT_LIST_HEAD(&p->checks);
				if (xa_err(xa_store(&ds->pend, node, p,
						    GFP_KERNEL))) {
					kfree(p);
					p = NULL;
				}
			}
		}
		if (p)
			dirp_record(p, op, r);
		else
			pr_warn_ratelimited("tessera: no memory to remember a shipped operation; an fsync may not make it durable\n");
	}
	mutex_unlock(&ds->lock);
}

/* `node` is not (or no longer reachable as) the metanode of `dir`. */
static void dir_forget(struct tess_sb *s, u64 dir, u32 node)
{
	struct tess_dirs *ds = s->dirs;
	struct tess_dirm *m;

	mutex_lock(&ds->lock);
	m = xa_load(&ds->dirs, dir);
	if (m && m->node == node)
		m->node = 0;
	mutex_unlock(&ds->lock);
}

struct tess_dirop *tess_dirop_new(struct inode *dir, u32 op,
				  const struct qstr *name)
{
	struct tess_dirop *o;

	if (name && name->len > TESS_DIR_NAME_MAX)
		return NULL;
	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return NULL;
	o->op = op;
	o->dir = dir ? dir->i_ino : 0;
	o->uid = from_kuid(&init_user_ns, current_fsuid());
	o->gid = from_kgid(&init_user_ns, current_fsgid());
	o->now = tess_now();
	if (name) {
		memcpy(o->name, name->name, name->len);
		o->name_len = name->len;
	}
	return o;
}

static bool dir_is_mutating(u32 op)
{
	switch (op) {
	case TESS_DIROP_CREATE:
	case TESS_DIROP_SYMLINK:
	case TESS_DIROP_LINK:
	case TESS_DIROP_UNLINK:
	case TESS_DIROP_RMDIR:
	case TESS_DIROP_RENAME:
		return true;
	default:
		return false;
	}
}

/* Hydrate a `tess_dir_reply` from a durable `DirDedup` hit (§9.8). */
static void dir_hydrate_dedup(struct tess_sb *s,
			      const struct tess_dirop_dedup *hit,
			      struct tess_dir_reply *r)
{
	memset(r, 0, sizeof(*r));
	r->err = -(int)hit->err;
	r->flags = hit->flags;
	if (r->err)
		return;
	if (hit->ino) {
		if (!tess_meta_begin(s, TESS_MODE_RO)) {
			if (TESS_RUN(s, tess_fs_getattr(s->fs, hit->ino,
							&r->attr)))
				r->attr.ino = hit->ino;
			tess_meta_end(s);
		} else {
			r->attr.ino = hit->ino;
		}
	}
	if (hit->dir && !tess_meta_begin(s, TESS_MODE_RO)) {
		TESS_RUN(s, tess_fs_getattr(s->fs, hit->dir, &r->dir));
		tess_meta_end(s);
	}
	if (hit->other_ino && !tess_meta_begin(s, TESS_MODE_RO)) {
		if (TESS_RUN(s, tess_fs_getattr(s->fs, hit->other_ino,
						&r->other)))
			r->other.ino = hit->other_ino;
		tess_meta_end(s);
	}
}

static int dir_dedup_check(struct tess_sb *s, const struct tess_dirop *op,
			   u8 scan_all, struct tess_dirop_dedup *hit)
{
	u8 found = 0;
	int err;

	if (!dir_is_mutating(op->op) || !op->req_seq || !op->req_node)
		return 0;
	if (tess_meta_begin(s, TESS_MODE_RO))
		return 0;
	err = TESS_RUN(s, tess_fs_dirop_lookup(s->fs, op->req_node,
					       op->req_inc, op->req_seq,
					       scan_all, &found, hit));
	tess_meta_end(s);
	return !err && found ? 1 : 0;
}

/*
 * Send a mutating DirOp to `node`, coalescing concurrent threads targeting
 * the same directory into a single DirOpBatch RPC (§9.8). An uncontended
 * caller sends immediately with no batching delay.
 */
static int dir_call_batched(struct tess_sb *s, u32 node,
			    const struct tess_dirop *op,
			    struct tess_dir_reply *r)
{
	struct tess_dirs *ds = s->dirs;
	struct tess_dirm *m;
	int err;

	if (!ds || !dir_is_mutating(op->op) || !op->dir)
		return tess_dir_call(node, s->fs_id, op, r);

	mutex_lock(&ds->lock);
	m = dirm_get(ds, op->dir);
	if (!m) {
		mutex_unlock(&ds->lock);
		return tess_dir_call(node, s->fs_id, op, r);
	}
	if (m->batch_inflight) {
		struct tess_dir_batch_wait w = {
			.node = node,
			.op = op,
			.reply = r,
		};

		init_completion(&w.done);
		list_add_tail(&w.list, &m->batch_q);
		mutex_unlock(&ds->lock);
		wait_for_completion(&w.done);
		return w.rpc_err;
	}
	m->batch_inflight = true;
	mutex_unlock(&ds->lock);

	err = tess_dir_call(node, s->fs_id, op, r);

	for (;;) {
		struct tess_dir_batch_wait *waiters[TESS_DIROP_BATCH_MAX];
		const struct tess_dirop *ops[TESS_DIROP_BATCH_MAX];
		struct tess_dir_batch_wait *w, *tmp;
		u32 target_node = 0, n = 0, i;

		mutex_lock(&ds->lock);
		list_for_each_entry_safe(w, tmp, &m->batch_q, list) {
			if (!n)
				target_node = w->node;
			else if (w->node != target_node)
				continue;
			list_del_init(&w->list);
			waiters[n] = w;
			ops[n] = w->op;
			n++;
			if (n >= TESS_DIROP_BATCH_MAX)
				break;
		}
		if (!n) {
			m->batch_inflight = false;
			mutex_unlock(&ds->lock);
			break;
		}
		mutex_unlock(&ds->lock);

		if (n == 1) {
			waiters[0]->rpc_err = tess_dir_call(target_node,
							    s->fs_id, ops[0],
							    waiters[0]->reply);
			complete(&waiters[0]->done);
		} else {
			struct tess_dir_reply *reps;
			int berr;

			reps = kvmalloc_array(n, sizeof(*reps), GFP_NOFS);
			if (!reps) {
				for (i = 0; i < n; i++) {
					waiters[i]->rpc_err = tess_dir_call(
						target_node, s->fs_id, ops[i],
						waiters[i]->reply);
					complete(&waiters[i]->done);
				}
				continue;
			}
			berr = tess_dir_batch_call(target_node, s->fs_id, ops,
						   n, reps);
			for (i = 0; i < n; i++) {
				waiters[i]->rpc_err = berr;
				if (!berr)
					*waiters[i]->reply = reps[i];
				complete(&waiters[i]->done);
			}
			kvfree(reps);
		}
	}
	return err;
}

/*
 * Run `op` on `node`, the metanode of op->dir: 1 with the answer in `r`
 * (r->err the operation's), 0 to run it here instead, or an error. A node
 * that is not the metanode any more, or cannot be reached, sends the
 * operation back to the token server; after TESS_DIR_TRIES it runs here,
 * taking the token. Mutating operations carry `(req_node, req_inc, req_seq)`
 * so retries after a metanode crash between commit and reply execute
 * exactly once (§9.8).
 */
int tess_dir_ship(struct tess_sb *s, u32 node, struct tess_dirop *op,
		  struct tess_dir_reply *r)
{
	u32 mode = op->op == TESS_DIROP_LOOKUP ? TESS_MODE_RO : TESS_MODE_XW;
	int i, err;

	if (dir_is_mutating(op->op) && !op->req_seq) {
		tess_ctl_lock();
		tess_node_local_id(tm.node, &op->req_node, &op->req_inc);
		tess_ctl_unlock();
		if (op->req_node)
			op->req_seq = (u64)atomic64_inc_return(&tm.dir_req_seq);
	}
	for (i = 0; node && i < TESS_DIR_TRIES; i++) {
		if (i > 0)
			op->req_retry = 1;
		err = dir_call_batched(s, node, op, r);
		if (!err && !(r->flags & TESS_DIRR_NOT_METANODE)) {
			dir_answered(s, op, node, r);
			return 1;
		}
		dir_forget(s, op->dir, node);
		if (err && !tess_err_passes(err))
			return err;
		if (err)
			msleep(TESS_DIR_RETRY_MS);
		node = dir_route(s, op->dir, mode);
	}
	/* If we retried after a metanode failure and fell back to local
	 * execution, check whether the crashed metanode already committed it. */
	if (i > 0 && op->req_seq && op->req_node) {
		struct tess_dirop_dedup hit;

		if (dir_dedup_check(s, op, 1, &hit)) {
			dir_hydrate_dedup(s, &hit, r);
			return 1;
		}
	}
	return 0;
}

/* Make what `node` ran for this node durable (DirOp COMMIT): 0, or a
 * transient error if the node did not answer. */
int tess_dir_commit_node(struct tess_sb *s, u32 node)
{
	struct tess_dirop *op = tess_dirop_new(NULL, TESS_DIROP_COMMIT, NULL);
	struct tess_dir_reply r;
	unsigned int waited = 0;
	int err;

	if (!op)
		return -ENOMEM;
	for (;;) {
		err = tess_dir_call(node, s->fs_id, op, &r);
		if (!err)
			err = r.err;
		if (!tess_err_passes(err) || waited >= TESS_DIR_COMMIT_MS)
			break;
		msleep(TESS_DIR_RETRY_MS);
		waited += TESS_DIR_RETRY_MS;
	}
	kfree(op);
	return err;
}

/*
 * A metanode did not answer a COMMIT: look at what its operations left,
 * here, under the directory tokens. Taking them either has the metanode
 * commit and checkpoint (its revoke) or waits until it is expelled and
 * its journal replayed (§15.2); either way what is found is on disk.
 * 0 if every operation is there, -EIO if one is not (lost with the
 * metanode), or the error of a lookup (checked again next time).
 */
static int dir_verify(struct tess_sb *s, struct tess_dirp *p, bool *lost)
{
	struct tess_dir_check *c;
	struct tess_attr a;
	bool found, ok;
	int err;

	*lost = p->unchecked;
	if (p->unchecked)
		return -EIO;
	list_for_each_entry(c, &p->checks, list) {
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			return err;
		err = TESS_RUN(s, tess_fs_lookup(s->fs, c->dir, c->name,
						 c->len, &a));
		tess_meta_end(s);
		if (err == -ENOENT || err == -ESTALE)
			found = false;	/* gone, or its directory is */
		else if (err)
			return err;
		else
			found = true;
		ok = c->present ? found && a.ino == c->ino &&
					  a.generation == c->gen
				: !found || a.ino != c->ino;
		if (!ok) {
			pr_err("tessera: an operation on '%.*s' in directory %llu shipped to a node that failed was lost\n",
			       c->len, c->name, c->dir);
			*lost = true;
			return -EIO;
		}
	}
	return 0;
}

/*
 * Commit the operations this node shipped (fsync, syncfs, dirsync). One
 * at a time: an fsync finding nothing pending waits for the commit that
 * took its operations.
 */
int tess_dir_commit(struct tess_sb *s)
{
	struct tess_dirs *ds = s->dirs;
	struct tess_dirp *p;
	unsigned long node;
	bool lost;
	int err = 0, e;

	if (!ds)
		return 0;
	mutex_lock(&ds->commit);
	for (;;) {
		unsigned long from = 0;

		mutex_lock(&ds->lock);
		p = xa_find(&ds->pend, &from, ULONG_MAX, XA_PRESENT);
		node = from;
		if (p)
			xa_erase(&ds->pend, node);
		mutex_unlock(&ds->lock);
		if (!p)
			break;
		e = tess_dir_commit_node(s, node);
		lost = false;
		if (e && tess_err_passes(e))
			e = dir_verify(s, p, &lost);
		if (!e || lost) {
			/* Durable, or lost and said so once. */
			dirp_free(p);
		} else {
			/* Asked again by the next fsync. */
			mutex_lock(&ds->lock);
			dirp_put_back(ds, node, p);
			mutex_unlock(&ds->lock);
		}
		if (e) {
			err = e;
			break;
		}
	}
	mutex_unlock(&ds->commit);
	return err;
}

/* ---- metanode side ------------------------------------------------------ */

struct tess_dir_work {
	struct work_struct work;
	u32 from;
	u64 xid;
	u8 fs_id[16];
	struct tess_dirop op;
};

static void dir_reply(u32 from, u64 xid, const struct tess_dir_reply *r)
{
	tess_ctl_lock();
	tess_node_dir_reply(tm.node, from, xid, r);
	tess_run_actions();
	tess_ctl_unlock();
}

static struct qstr dir_name(const u8 *name, u32 len)
{
	return (struct qstr)QSTR_INIT((const char *)name, len);
}

static int serve_lookup(struct tess_sb *s, u64 dir, const struct qstr *name,
			struct tess_attr *a)
{
	struct tess_op *op = tess_op_new(dir);
	unsigned int nofs;
	int err;

	if (!op)
		return -ENOMEM;
	err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_lookup_c(s->fs, op, dir, name->name,
						  name->len, a),
				 tess_fs_lookup(s->fs, dir, name->name,
						name->len, a));
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	return err;
}

/* The inode number alone (TESS_DIRF_NAME): the inode's record and its
 * token stay with the node changing it. */
static int serve_lookup_ino(struct tess_sb *s, u64 dir,
			    const struct qstr *name, struct tess_attr *a)
{
	struct tess_op *op = tess_op_new(dir);
	unsigned int nofs;
	int err;

	if (!op)
		return -ENOMEM;
	memset(a, 0, sizeof(*a));
	err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_lookup_ino_c(s->fs, op, dir,
						      name->name, name->len,
						      &a->ino),
				 tess_fs_lookup_ino(s->fs, dir, name->name,
						    name->len, &a->ino));
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	return err;
}

/*
 * The directory's VFS inode here (its SGID bit and default ACL): the one
 * cached, as a create of this node's own would use it, else read.
 */
static struct inode *serve_dir_inode(struct tess_sb *s, u64 dir)
{
	struct tess_ino_walk w = { .ino = dir };
	struct inode *inode;
	struct tess_attr a;
	int err;

	while ((inode = tess_icached_next(s, &w))) {
		if (!READ_ONCE(TESS_I(inode)->freed) &&
		    !READ_ONCE(TESS_I(inode)->dead) &&
		    inode->i_nlink && !is_bad_inode(inode))
			return inode;
		iput(inode);
	}
	{
		struct tess_op *op = tess_op_new(dir);
		unsigned int nofs;

		if (!op)
			return ERR_PTR(-ENOMEM);
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op, dir, &a),
					 tess_fs_getattr(s->fs, dir, &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (err)
		return ERR_PTR(err);
	return tess_iget(s->sb, &a);
}

/*
 * Create (CREATE) as tess_new on the requester would: the directory's
 * SGID bit and default ACL apply, the requester's umask where it has
 * none (with POSIX ACLs the VFS leaves the umask to the file system).
 */
static int serve_create(struct tess_sb *s, u32 from,
			const struct tess_dirop *op,
			const struct qstr *name, struct tess_dir_reply *r)
{
	struct posix_acl *dflt = NULL, *acl = NULL;
	umode_t mode = op->mode;
	u32 gid = op->gid;
	struct inode *dir, *inode;
	int err;

	/* An open (O_CREAT) of a name taken is told by the create (EEXIST)
	 * and looked up then: no lookup first for the usual new name. */
	dir = serve_dir_inode(s, op->dir);
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	if (dir->i_mode & S_ISGID) {
		gid = from_kgid(&init_user_ns, dir->i_gid);
		if (S_ISDIR(mode))
			mode |= S_ISGID;
	}
	if (IS_POSIXACL(dir)) {
		struct posix_acl *p = get_inode_acl(dir, ACL_TYPE_DEFAULT);

		if (IS_ERR(p)) {
			err = PTR_ERR(p);
			goto out;
		}
		if (p) {
			posix_acl_release(p);
			err = tess_acl_create(dir, &mode, &dflt, &acl);
			if (err)
				goto out;
		} else {
			mode &= ~op->umask;
		}
	}
	{
		struct tess_dirop_tag tag = {
			.req_node = op->req_node,
			.req_inc = op->req_inc,
			.req_seq = op->req_seq,
			.flags = (op->flags & TESS_DIRF_OPEN) ?
				 TESS_DIRR_CREATED : 0,
		};
		const struct tess_dirop_tag *dedup =
			(op->req_node && op->req_seq) ? &tag : NULL;
		int tries;

		for (tries = 0; tries < TESS_DIR_TRIES; tries++) {
			err = tess_ns_create(s, op->dir, name, mode, op->uid,
					     gid, op->rdev, from, op->now,
					     dedup, &r->attr, &r->dir);
			if (err != -EEXIST || !(op->flags & TESS_DIRF_OPEN))
				break;
			/* Created meanwhile: open it, or retry if unlinked
			 * again before the lookup. */
			err = serve_lookup(s, op->dir, name, &r->attr);
			if (err != -ENOENT)
				goto out;
		}
	}
	if (err)
		goto out;
	if (op->flags & TESS_DIRF_OPEN)
		r->flags |= TESS_DIRR_CREATED;
	if (dflt || acl) {
		inode = tess_iget(s->sb, &r->attr);
		if (IS_ERR(inode)) {
			err = PTR_ERR(inode);
			goto out;
		}
		err = tess_acl_init(inode, dflt, acl);
		dflt = acl = NULL;
		r->attr.flags &= ~TESS_IFL_NO_XATTR;
		iput(inode);
	}
out:
	posix_acl_release(dflt);
	posix_acl_release(acl);
	iput(dir);
	return err;
}

/* Inode `a`, left without links by an operation run here for another
 * node, is freed by that node, as by its own unlink: its eviction there
 * reaps it (tess_reap), from its inode regions and with the file's range,
 * inode-object and open tokens it holds (§9.8). Here a copy cached is
 * left alone at eviction, unless it is open here (an open racing with the
 * unlink): the requester's reap then finds the open token held and leaves
 * it, and the last close here frees it. TESS_DIRR_FREED (the metanode
 * freed it) is no longer set: a requester without it frees the inode.
 * The inode's record unit, held here in XW since the unlink, goes back to
 * the token server at the requester's COMMIT (tess_shed, after one commit
 * and checkpoint for all), before that node's syncfs reaps: kept, its
 * reap revoked the units from here one at a time, a commit and checkpoint
 * each (500 of them, 0.5 s, per 1,000 files). */
static void serve_free(struct tess_sb *s, const struct tess_attr *a)
{
	bool open;

	if (a->nlink)
		return;
	tess_drop_idle_open_ino(s, a->ino, false);
	open = tess_tok_pins_key(s, TESS_KEY_OPEN, a->ino) > 0;
	if (!open) {
		tess_lock(s);
		tess_fs_give_back(s->fs, a->ino);
		tess_unlock(s);
		tess_iupdate(s->sb, a, true);
	}
}

static int serve_remove(struct tess_sb *s, const struct tess_dirop *op,
			const struct qstr *name, struct tess_dir_reply *r)
{
	struct tess_dirop_tag tag = {
		.req_node = op->req_node,
		.req_inc = op->req_inc,
		.req_seq = op->req_seq,
	};
	const struct tess_dirop_tag *dedup =
		(op->req_node && op->req_seq) ? &tag : NULL;
	int err;

	/* tess_ns_remove checks the name still names op->ino (-ESTALE:
	 * the requester looks it up again). */
	err = tess_ns_remove(s, op->dir, name, op->ino,
			     op->op == TESS_DIROP_RMDIR, true, op->now,
			     dedup, &r->attr, &r->dir);
	if (!err)
		serve_free(s, &r->attr);
	return err;
}

/* RENAME within op->dir: `name` (inode op->ino) to `name2`. */
static int serve_rename(struct tess_sb *s, const struct tess_dirop *op,
			const struct qstr *name, const struct qstr *name2,
			struct tess_dir_reply *r)
{
	unsigned int flags = op->flags >> TESS_DIRF_RENAME_SHIFT;
	struct tess_dirop_tag tag = {
		.req_node = op->req_node,
		.req_inc = op->req_inc,
		.req_seq = op->req_seq,
	};
	const struct tess_dirop_tag *dedup =
		(op->req_node && op->req_seq) ? &tag : NULL;
	struct tess_ns_renamed *rn = kmalloc(sizeof(*rn), GFP_KERNEL);
	struct tess_attr v;
	int err, i;

	if (!rn)
		return -ENOMEM;
	/* The replaced name may change between its lookup and the rename:
	 * looked up again then. */
	for (i = 0; i < TESS_DIR_TRIES; i++) {
		err = serve_lookup(s, op->dir, name2, &v);
		if (err == -ENOENT)
			v.ino = 0;
		else if (err)
			break;
		err = tess_ns_rename(s, op->dir, name, op->dir, name2, flags,
				     op->ino, v.ino, true, op->now, dedup, rn);
		if (err != -ESTALE)
			break;
	}
	if (err >= 0) {
		r->attr = rn->moved;
		r->dir = rn->odir;
		if (err == TESS_RENAME_REPLACED) {
			r->other = rn->va;
			r->flags |= TESS_DIRR_OTHER;
			serve_free(s, &rn->va);
		} else if (v.ino && (flags & RENAME_EXCHANGE)) {
			r->other = rn->victim;
			r->flags |= TESS_DIRR_OTHER;
		}
		err = 0;
	}
	kfree(rn);
	return err;
}

/* Run `op` for another node; this node holds InodeObj{op->dir}. */
static int serve_op(struct tess_sb *s, u32 from, const struct tess_dirop *op,
		    struct tess_dir_reply *r)
{
	struct qstr name = dir_name(op->name, op->name_len);
	struct qstr name2 = dir_name(op->name2, op->name2_len);
	struct tess_dirop_tag tag = {
		.req_node = op->req_node,
		.req_inc = op->req_inc,
		.req_seq = op->req_seq,
	};
	const struct tess_dirop_tag *dedup =
		(op->req_node && op->req_seq) ? &tag : NULL;

	switch (op->op) {
	case TESS_DIROP_LOOKUP:
		if (op->flags & TESS_DIRF_NAME)
			return serve_lookup_ino(s, op->dir, &name, &r->attr);
		return serve_lookup(s, op->dir, &name, &r->attr);
	case TESS_DIROP_CREATE:
		return serve_create(s, from, op, &name, r);
	case TESS_DIROP_SYMLINK:
		return tess_ns_symlink(s, op->dir, &name, (const char *)op->target,
				       op->target_len, op->uid, op->gid, from,
				       op->now, dedup, &r->attr, &r->dir);
	case TESS_DIROP_LINK:
		return tess_ns_link(s, op->ino, op->dir, &name, op->now,
				    dedup, &r->attr, &r->dir);
	case TESS_DIROP_UNLINK:
	case TESS_DIROP_RMDIR:
		return serve_remove(s, op, &name, r);
	case TESS_DIROP_RENAME:
		return serve_rename(s, op, &name, &name2, r);
	}
	return -EINVAL;
}

/* This node's view after an operation it ran for another: its cached
 * inodes take the new attributes, its dentries are looked up again. */
static void serve_changed(struct tess_sb *s, const struct tess_dir_reply *r)
{
	tess_iupdate(s->sb, &r->dir, false);
	tess_iupdate(s->sb, &r->attr, r->flags & TESS_DIRR_FREED);
	if (r->flags & TESS_DIRR_OTHER)
		tess_iupdate(s->sb, &r->other, r->flags & TESS_DIRR_FREED);
	tess_dir_names_gone(s, r->dir.ino);
}

/* Whether a node other than `from` had a change run here lately. */
static bool others_busy(const struct tess_dirm *m, u32 from)
{
	int i;

	for (i = 0; i < 2; i++)
		if (m->by[i] && m->by[i] != from &&
		    time_before(jiffies, m->at[i] + TESS_DIR_BUSY))
			return true;
	return false;
}

/* A change of `from` ran here: the last two distinct nodes stay. */
static void served_change(struct tess_dirs *ds, u64 dir, u32 from)
{
	struct tess_dirm *m;

	mutex_lock(&ds->lock);
	m = dirm_get(ds, dir);
	if (m) {
		if (m->by[0] != from) {
			m->by[1] = m->by[0];
			m->at[1] = m->at[0];
			m->by[0] = from;
		}
		m->at[0] = jiffies;
	}
	mutex_unlock(&ds->lock);
}

/*
 * Run `op` of node `from`. The metanode is idle for it (the requester
 * takes the token next) when nobody else changes the directory: moving
 * the metanode while another node ships changes here would only make
 * that node ship to the new one, and cost the revokes of the move.
 */
/*
 * A stat's attribute probe (§9.2): file `ino`'s size, blocks and times as
 * this node, holding its range token in XW, has them in memory (buffered
 * writes not yet written back included). Not held in XW (`size_valid`
 * clear), not cached or another generation: an error, and the asker
 * takes its token as before (revoking this node's XW).
 */
static int serve_attr(struct tess_sb *s, u64 ino, u32 gen,
		      struct tess_attr *a)
{
	/* An inode being freed answers -ENOENT at once: its eviction may wait
	 * for a writeback that waits for this node (an FMAP). */
	struct inode *inode = gen ? tess_icached_gen(s, ino, gen) :
				    tess_icached(s, ino);
	struct tess_inode *ti;
	int err = -ENOENT;

	if (!inode)
		return -ENOENT;
	ti = TESS_I(inode);
	tess_lock(s);
	if (S_ISREG(inode->i_mode) && !is_bad_inode(inode) &&
	    !READ_ONCE(ti->freed) && !READ_ONCE(ti->dead) &&
	    READ_ONCE(ti->size_valid) &&
	    (!gen || inode->i_generation == gen)) {
		struct timespec64 m = inode_get_mtime(inode);
		struct timespec64 c = inode_get_ctime(inode);

		a->ino = ino;
		a->generation = inode->i_generation;
		a->size = i_size_read(inode);
		a->blocks = inode->i_blocks;
		a->mtime = (struct tess_ts){ .sec = m.tv_sec, .nsec = m.tv_nsec };
		a->ctime = (struct tess_ts){ .sec = c.tv_sec, .nsec = c.tv_nsec };
		err = 0;
	}
	tess_unlock(s);
	iput(inode);
	return err;
}

static void serve(struct tess_sb *s, u32 from, const struct tess_dirop *op,
		  struct tess_dir_reply *r)
{
	struct tess_dirm *m;
	bool idle;
	u32 held;

	if (op->op == TESS_DIROP_COMMIT) {
		tess_lock(s);
		r->err = tess_commit_unlocked(s, false);
		tess_unlock(s);
		if (!r->err) {
			tess_shed(s);
			tess_alloc_sync(s, false);
		}
		return;
	}
	if (op->op == TESS_DIROP_REAP) {
		r->err = tess_reap_here(s, op->ino, op->mode);
		return;
	}
	if (op->op == TESS_DIROP_ATTR) {
		r->err = serve_attr(s, op->ino, op->mode, &r->attr);
		return;
	}
	if (op->op == TESS_DIROP_FSET_CHECK) {
		if (!op->dir && !op->uid)
			r->err = tess_reap_kick(s, op->ino, &r->attr.ino);
		else
			r->err = tess_fset_check_local(s, op->dir, op->uid != 0);
		return;
	}
	held = tess_tok_mode_key(s, TESS_KEY_INOOBJ, op->dir);
	if (held == TESS_MODE_NL) {
		r->flags = TESS_DIRR_NOT_METANODE;
		return;
	}
	mutex_lock(&s->dirs->lock);
	/* A directory an XW metanode only now learns of is not idle yet: its
	 * operations here may be about to start (a new directory, or a
	 * node's first change shipped in before its own first create). A
	 * holder only in RO with no record was a passive reader, not a fresh
	 * writer (§9.8). For a lookup, idle is unchanged by anyone for
	 * TESS_DIR_QUIET. A directory made here for `from` that nobody else
	 * used since is idle for it at once: its maker takes it. */
	{
		bool had_m = xa_load(&s->dirs->dirs, op->dir) != NULL;

		m = dirm_get(s->dirs, op->dir);
		if (!had_m && held == TESS_MODE_RO && m)
			m->local = jiffies - TESS_DIR_BUSY - 1;
	}
	if (m && m->made_for && m->made_for != from)
		m->made_for = 0;
	if (m && m->made_for)
		idle = true;
	else if (op->op == TESS_DIROP_LOOKUP)
		idle = m && time_after(jiffies, m->local + TESS_DIR_QUIET) &&
		       (!m->by[0] ||
			time_after(jiffies, m->at[0] + TESS_DIR_QUIET));
	else
		idle = m && time_after(jiffies, m->local + TESS_DIR_BUSY) &&
		       !others_busy(m, from);
	mutex_unlock(&s->dirs->lock);
	if (op->req_retry) {
		struct tess_dirop_dedup hit;

		if (dir_dedup_check(s, op, 1, &hit)) {
			dir_hydrate_dedup(s, &hit, r);
			if (idle) {
				r->flags |= TESS_DIRR_IDLE;
				if (op->op != TESS_DIROP_LOOKUP &&
				    held == TESS_MODE_RO)
					r->flags |= TESS_DIRR_RO_IDLE;
			}
			return;
		}
	}
	{
		bool mut = op->op != TESS_DIROP_LOOKUP;

		if (mut)
			tess_dir_mut_begin(s, op->dir);
		r->err = serve_op(s, from, op, r);
		if (mut)
			tess_dir_mut_end(s, op->dir);
	}
	if (idle) {
		r->flags |= TESS_DIRR_IDLE;
		if (op->op != TESS_DIROP_LOOKUP && held == TESS_MODE_RO)
			r->flags |= TESS_DIRR_RO_IDLE;
	}
	if (!r->err && dir_changed(op, r)) {
		if (op->op == TESS_DIROP_RMDIR)
			tess_dir_names_gone(s, op->ino);
		served_change(s->dirs, op->dir, from);
		serve_changed(s, r);
	}
	if (!r->err && op->op == TESS_DIROP_CREATE && S_ISDIR(r->attr.mode)) {
		/* Made for `from`: idle for it until another node uses it. */
		mutex_lock(&s->dirs->lock);
		m = dirm_get(s->dirs, r->attr.ino);
		if (m)
			m->made_for = from;
		mutex_unlock(&s->dirs->lock);
	}
}

static void dirop_worker(struct work_struct *w);
static void dirop_batch_worker(struct work_struct *w);

/*
 * Check whether the junction subtree rooted at `root_ino` is actively in use
 * on this mount (`!drop`, returning -EBUSY if open files or referenced
 * descendant dentries remain after shrinking unused dentries) or detach its
 * cached junction dentry (`drop`).
 */
int tess_fset_check_local(struct tess_sb *s, u64 root_ino, bool drop)
{
	struct inode *inode = tess_icached(s, root_ino);
	struct dentry *d;
	int err = 0;

	if (!inode) {
		if (drop)
			tess_meta_gen_bump(s);
		return 0;
	}
	if (!drop && atomic_read(&TESS_I(inode)->opens) > 0) {
		iput(inode);
		return -EBUSY;
	}
	d = d_find_any_alias(inode);
	if (d) {
		shrink_dcache_parent(d);
		if (!drop) {
			if (d_count(d) > 1)
				err = -EBUSY;
		} else {
			d_invalidate(d);
			d_drop(d);
		}
		dput(d);
	}
	iput(inode);
	if (drop)
		tess_meta_gen_bump(s);
	return err;
}

/* Whether this task runs an operation shipped here by another node. */
bool tess_dir_serving(void)
{
	struct work_struct *w = current_work();

	return w && (w->func == dirop_worker ||
		     w->func == dirop_batch_worker);
}

/*
 * Send an FWRITTEN (blocks first..first + n) or FSIZE (size, mtime, ctime;
 * durable if `sync`) of file `ino` to its metanode `node` (§9.9). 0 when
 * the metanode did it, with the inode's attributes in `a` for an FSIZE;
 * otherwise the caller does it here.
 */
int tess_file_call(struct tess_sb *s, u32 node, u32 opc, u64 ino, u32 gen,
		   u64 first, u32 n, u64 size, struct tess_ts mtime,
		   struct tess_ts ctime, bool sync, struct tess_attr *a)
{
	struct tess_dir_reply r;
	struct tess_dirop *op = kzalloc(sizeof(*op), GFP_NOFS);
	int err;

	if (!op)
		return -ENOMEM;
	op->op = opc;
	op->dir = ino;
	op->ino = first;
	op->mode = n;
	op->umask = gen;
	op->rdev = size;
	op->now = mtime;
	if (opc == TESS_DIROP_FSIZE) {
		put_unaligned_le64(ctime.sec, op->target);
		put_unaligned_le32(ctime.nsec, op->target + 8);
		op->target_len = 12;
		if (sync)
			op->flags = TESS_DIRF_SYNC;
	}
	err = tess_dir_call(node, s->fs_id, op, &r);
	kfree(op);
	if (err)
		return err;
	if (r.flags & TESS_DIRR_NOT_METANODE)
		return -EAGAIN;
	if (r.err)
		return r.err;
	if (a)
		*a = r.attr;
	return 0;
}

static bool file_op(u32 op)
{
	return op == TESS_DIROP_FMAP || op == TESS_DIROP_FWRITTEN ||
	       op == TESS_DIROP_FSIZE;
}

/*
 * An FMAP, FWRITTEN or FSIZE of another node writing file op->dir, whose
 * block map and inode record this node holds as its metanode (§9.9): map
 * its blocks (the new ones committed before the answer, as the writer
 * writes them at once), clear their unwritten flags, or publish its size
 * and times as its own inode writeback would. Not holding the file's
 * inode-object token in XW, NOT_METANODE: the writer takes it. The
 * blocks mapped go in loc[..*cnt].
 */
static void serve_file(struct tess_sb *s, const struct tess_dirop *op,
		       struct tess_dir_reply *r, struct tess_loc *loc,
		       bool *unwritten, u32 *cnt)
{
	bool commit = false;
	u32 held, i;
	int err;

	held = tess_tok_mode_key(s, TESS_KEY_INOOBJ, op->dir);
	if (held != TESS_MODE_XW) {
		r->flags = TESS_DIRR_NOT_METANODE;
		return;
	}
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (err) {
		r->err = err;
		return;
	}
	if (op->op == TESS_DIROP_FMAP) {
		err = TESS_RUN(s, tess_fs_map_range_for_other(s->fs, op->dir,
							      op->umask,
							      op->ino, op->mode,
							      loc, unwritten));
		if (!err) {
			u64 u = 0;

			tess_tok_rec_key(s, op->dir, &u);
			tess_rec_gone_unit(s, u);
		}
		for (i = 0; !err && i < op->mode; i++)
			commit |= unwritten[i];
		if (!err)
			*cnt = op->mode;
	} else if (op->op == TESS_DIROP_FWRITTEN) {
		err = TESS_RUN(s, tess_fs_written_range(s->fs, op->dir,
							op->umask, op->ino,
							op->mode));
	} else {
		struct tess_setattr sa = {
			.valid = TESS_SET_SIZE | TESS_SET_MTIME |
				 TESS_SET_CTIME | TESS_SET_GROW,
			.size = op->rdev,
			.mtime = op->now,
			.ctime = op->now,
			.expected_gen = op->umask,
		};

		if (op->target_len == 12) {
			sa.ctime.sec = get_unaligned_le64(op->target);
			sa.ctime.nsec = get_unaligned_le32(op->target + 8);
		}
		err = TESS_RUN(s, tess_fs_setattr(s->fs, op->dir, &sa,
						  tess_now(), &r->attr));
		if (!err) {
			u64 u = 0;

			tess_tok_rec_key(s, op->dir, &u);
			tess_rec_gone_unit(s, u);
		}
		commit = op->flags & TESS_DIRF_SYNC;
	}
	tess_meta_end(s);
	if (!err && commit) {
		tess_lock(s);
		err = tess_commit_unlocked(s, false);
		tess_unlock(s);
	}
	r->err = err;
}

/* serve_file for a work item; answers it (with the locations of an
 * FMAP). */
static void dirop_file(struct tess_sb *s, struct tess_dir_work *w)
{
	struct tess_dir_reply r = {};
	struct tess_loc *loc = NULL;
	bool *unw = NULL;
	u32 cnt = 0;

	if (w->op.op == TESS_DIROP_FMAP) {
		loc = kcalloc(TESS_FILE_MAP_MAX, sizeof(*loc), GFP_NOFS);
		unw = kcalloc(TESS_FILE_MAP_MAX, sizeof(*unw), GFP_NOFS);
		if (!loc || !unw)
			r.err = -ENOMEM;
	}
	if (!r.err)
		serve_file(s, &w->op, &r, loc, unw, &cnt);
	tess_ctl_lock();
	if (cnt && !r.err && !r.flags)
		tess_node_dir_reply_locs(tm.node, w->from, w->xid, &r, loc,
					 unw, cnt);
	else
		tess_node_dir_reply(tm.node, w->from, w->xid, &r);
	tess_run_actions();
	tess_ctl_unlock();
	kfree(loc);
	kfree(unw);
}

static void tess_dirop_work(struct work_struct *work)
{
	struct tess_dir_work *w = container_of(work, struct tess_dir_work,
					       work);
	struct tess_dir_reply r = {};
	struct tess_sb *s = tess_mount_get(w->fs_id);

	if (s && !tess_mount_refuses(s, TESS_WANT_BACKGROUND) &&
	    file_op(w->op.op)) {
		dirop_file(s, w);
		tess_mount_put(s);
		kfree(w);
		return;
	}

	if (!s || !READ_ONCE(s->mounted)) {
		/* Unmounted (or unmounting, whose last commit takes what
		 * ran here): a COMMIT finds everything committed. */
		if (w->op.op != TESS_DIROP_COMMIT)
			r.flags = TESS_DIRR_NOT_METANODE;
	} else if (READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn)) {
		if (w->op.op == TESS_DIROP_COMMIT)
			r.err = -EIO;
		else
			r.flags = TESS_DIRR_NOT_METANODE;
	} else {
		serve(s, w->from, &w->op, &r);
	}
	if (s)
		tess_mount_put(s);
	dir_reply(w->from, w->xid, &r);
	kfree(w);
}

TESS_WORKER(dirop_worker, tess_dirop_work,
	    tess_work_of_op(container_of(w, struct tess_dir_work, work)->op.op))

void tess_queue_dirop(const struct tess_action *a)
{
	struct tess_dir_work *w = kmalloc(sizeof(*w), GFP_NOFS);
	struct tess_dir_reply r = {};

	lockdep_assert_held(&tm.lock);
	if (!w) {
		r.err = -ENOMEM;
		tess_node_dir_reply(tm.node, a->from, a->xid, &r);
		return;
	}
	if (tess_dirop_decode(a->data, a->len, &w->op)) {
		kfree(w);
		r.err = -EIO;
		tess_node_dir_reply(tm.node, a->from, a->xid, &r);
		return;
	}
	INIT_WORK(&w->work, dirop_worker);
	w->from = a->from;
	w->xid = a->xid;
	memcpy(w->fs_id, a->fs_id, 16);
	tess_queue(tess_work_of_op(w->op.op), &w->work);
}

struct tess_dir_batch_work {
	struct work_struct work;
	u32 from;
	u64 xid;
	u8 fs_id[16];
	u8 *data;
	size_t len;
};

static void tess_dirop_batch_work(struct work_struct *work)
{
	struct tess_dir_batch_work *w = container_of(work,
						     struct tess_dir_batch_work,
						     work);
	struct tess_dirop *ops;
	struct tess_dir_reply *reps;
	struct tess_sb *s;
	int n, i;

	ops = kvmalloc_array(TESS_DIROP_BATCH_MAX, sizeof(*ops), GFP_NOFS);
	reps = kvmalloc_array(TESS_DIROP_BATCH_MAX, sizeof(*reps), GFP_NOFS);
	if (!ops || !reps) {
		tess_ctl_lock();
		tess_node_dir_batch_reply_err(tm.node, w->from, w->xid,
					      -ENOMEM);
		tess_run_actions();
		tess_ctl_unlock();
		kvfree(ops);
		kvfree(reps);
		kvfree(w->data);
		kfree(w);
		return;
	}
	n = tess_dirop_batch_decode(w->data, w->len, ops, TESS_DIROP_BATCH_MAX);
	kvfree(w->data);
	w->data = NULL;
	if (n <= 0) {
		tess_ctl_lock();
		tess_node_dir_batch_reply_err(tm.node, w->from, w->xid, -EIO);
		tess_run_actions();
		tess_ctl_unlock();
		kvfree(ops);
		kvfree(reps);
		kfree(w);
		return;
	}
	memset(reps, 0, (size_t)n * sizeof(*reps));
	s = tess_mount_get(w->fs_id);
	if (!s || tess_mount_refuses(s, TESS_WANT_BACKGROUND)) {
		for (i = 0; i < n; i++)
			reps[i].flags = TESS_DIRR_NOT_METANODE;
	} else {
		bool lost = false;

		for (i = 0; i < n; i++) {
			if (lost) {
				reps[i].flags = TESS_DIRR_NOT_METANODE;
				continue;
			}
			serve(s, w->from, &ops[i], &reps[i]);
			if (reps[i].flags & TESS_DIRR_NOT_METANODE)
				lost = true;
		}
	}
	if (s)
		tess_mount_put(s);
	tess_ctl_lock();
	tess_node_dir_batch_reply(tm.node, w->from, w->xid, reps, (u32)n);
	tess_run_actions();
	tess_ctl_unlock();
	kvfree(ops);
	kvfree(reps);
	kfree(w);
}

TESS_WORKER(dirop_batch_worker, tess_dirop_batch_work, TESS_WORK_OP)

void tess_queue_dirop_batch(const struct tess_action *a)
{
	struct tess_dir_batch_work *w = kmalloc(sizeof(*w), GFP_NOFS);

	lockdep_assert_held(&tm.lock);
	if (!w) {
		tess_node_dir_batch_reply_err(tm.node, a->from, a->xid,
					      -ENOMEM);
		return;
	}
	w->data = kvmalloc(a->len, GFP_NOFS);
	if (!w->data) {
		kfree(w);
		tess_node_dir_batch_reply_err(tm.node, a->from, a->xid,
					      -ENOMEM);
		return;
	}
	memcpy(w->data, a->data, a->len);
	w->len = a->len;
	INIT_WORK(&w->work, dirop_batch_worker);
	w->from = a->from;
	w->xid = a->xid;
	memcpy(w->fs_id, a->fs_id, 16);
	tess_queue(TESS_WORK_OP, &w->work);
}
