// SPDX-License-Identifier: GPL-2.0-only
/*
 * Calls into cluster services (§9.3, §13.5): waiters for NSD and token
 * calls, and the work items that serve NSD requests and handle token
 * revokes coming from peers.
 *
 * A caller registers a struct tess_call on tm.calls, starts the call and
 * sleeps on its completion; the action pump completes it when the
 * matching TESS_ACT_*_DONE comes out of the core. Serve and revoke
 * requests run on tm.svc_wq because they sleep on disk I/O and mount
 * locks, which must never happen under tm.lock.
 */
#include <linux/blkdev.h>
#include <linux/delay.h>
#include <linux/sched/debug.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "../tessera.h"

#define TESS_CALL_TIMEOUT (60 * HZ)
/* An acquire waits for revokes; their holders may say they are busy for up
 * to 150 s (REVOKE_BUSY_MAX_NS, §9.3): cancelling it before would start
 * the revokes over. */
#define TESS_ACQUIRE_TIMEOUT (170 * HZ)
/* Transient failures (peer down, epoch change) are retried this long. */
#define TESS_RETRY_MS (tess_tp.call_retry_ms)
/* A token held by a failed node is free once the node is declared failed
 * (failure_ms), its lease ran out (lease_ms) and its journal is replayed:
 * wait that long. */
#define TESS_RECOVERY_RETRY_MS (tess_tp.recovery_retry_ms)
#define TESS_RETRY_STEP_MS (tess_tp.retry_step_ms)

static inline struct tess_call_bucket *call_bucket(u64 cookie)
{
	return &tm.calls_ht[hash_64(cookie, TESS_CALL_BITS)];
}

static void call_init(struct tess_call *c, void *buf, size_t len)
{
	memset(c, 0, sizeof(*c));
	INIT_HLIST_NODE(&c->hnode);
	atomic_set(&c->refs, 1);
	init_completion(&c->done);
	c->cookie = atomic64_inc_return(&tm.next_cookie);
	c->buf = buf;
	c->buf_len = len;
	c->timeout = TESS_CALL_TIMEOUT;
}

void tess_call_put(struct tess_call *c)
{
	if (!atomic_dec_and_test(&c->refs))
		return;
	if (c->end)
		c->end(c);
	else
		complete(&c->done);
}

struct tess_call *tess_call_rx_get(u64 cookie, size_t len,
				   struct tess_call **slot)
{
	struct tess_call_bucket *b;
	struct tess_call *c, *hit = NULL;

	if (!cookie) {
		if (slot)
			WRITE_ONCE(*slot, NULL);
		return NULL;
	}
	b = call_bucket(cookie);
	spin_lock(&b->lock);
	hlist_for_each_entry(c, &b->head, hnode) {
		if (c->cookie != cookie)
			continue;
		if (c->buf && c->buf_len == len) {
			atomic_inc(&c->refs);
			hit = c;
		}
		break;
	}
	if (slot)
		WRITE_ONCE(*slot, hit);
	spin_unlock(&b->lock);
	return hit;
}

static void call_add(struct tess_call *c)
{
	struct tess_call_bucket *b = call_bucket(c->cookie);

	spin_lock(&b->lock);
	hlist_add_head(&c->hnode, &b->head);
	spin_unlock(&b->lock);
}

static bool call_del(struct tess_call *c)
{
	struct tess_call_bucket *b = call_bucket(c->cookie);
	bool removed = false;

	spin_lock(&b->lock);
	if (!hlist_unhashed(&c->hnode)) {
		hlist_del_init(&c->hnode);
		removed = true;
	}
	spin_unlock(&b->lock);
	return removed;
}

static int call_wait(struct tess_call *c)
{
	atomic64_inc(&tm.rpc_calls);
	if (!wait_for_completion_timeout(&c->done, c->timeout)) {
		bool removed = call_del(c);

		tess_ctl_lock();
		if (removed) {
			c->status = -ETIMEDOUT;
			c->unsure = c->xid != 0;
			if (!c->fast_conn)
				tess_node_cancel(tm.node, c->cookie);
		}
		tess_tcp_cancel_call(c);
		tess_ctl_unlock();
		if (removed)
			tess_call_put(c);
		wait_for_completion(&c->done);
	}
	if (c->held) {
		/* The copy of a read reply is made here, not under tm.lock,
		 * where it would hold up every other reply and request. */
		memcpy(c->buf, c->held, c->held_len);
		tess_kfree(c->held, c->held_cap);
		c->held = NULL;
	}
	if (c->status)
		atomic64_inc(&tm.rpc_errors);
	return c->status;
}

/* Complete a fast-path NSD call outside tm.lock (O(1) calls_ht lookup). */
void tess_call_complete_fast(u64 cookie, int status, u64 size, u8 *data,
			     size_t data_len, size_t data_cap)
{
	struct tess_call_bucket *b = call_bucket(cookie);
	struct tess_call *c, *found = NULL;

	spin_lock(&b->lock);
	hlist_for_each_entry(c, &b->head, hnode) {
		if (c->cookie == cookie) {
			hlist_del_init(&c->hnode);
			found = c;
			break;
		}
	}
	spin_unlock(&b->lock);
	if (!found) {
		if (data)
			tess_kfree(data, data_cap);
		return;
	}
	c = found;
	c->status = status;
	c->size = size;
	if (!c->status && c->buf && data && data_len) {
		if (data_len == c->buf_len ||
		    (c->var_len && data_len <= c->buf_len)) {
			if (!c->end) {
				c->held = data;
				c->held_cap = data_cap;
				c->held_len = data_len;
				data = NULL;
			} else {
				memcpy(c->buf, data, data_len);
			}
			if (c->var_len)
				c->size = data_len;
		} else {
			c->status = -EIO;
		}
	}
	if (data)
		tess_kfree(data, data_cap);
	if (c->end) {
		atomic64_inc(&tm.rpc_calls);
		if (c->status)
			atomic64_inc(&tm.rpc_errors);
	}
	tess_call_put(c);
}

/* Fail every pending fast-path call sent over dropped connection `conn_id`. */
void tess_call_fail_conn(u64 conn_id)
{
	unsigned int i;

	if (!conn_id)
		return;
	for (i = 0; i < TESS_CALL_BUCKETS; i++) {
		struct tess_call_bucket *b = &tm.calls_ht[i];

		for (;;) {
			struct tess_call *c, *found = NULL;

			spin_lock(&b->lock);
			hlist_for_each_entry(c, &b->head, hnode) {
				if (c->fast_conn == conn_id) {
					hlist_del_init(&c->hnode);
					found = c;
					break;
				}
			}
			spin_unlock(&b->lock);
			if (!found)
				break;
			found->status = -EAGAIN;
			found->unsure = found->xid != 0;
			if (found->end) {
				atomic64_inc(&tm.rpc_calls);
				atomic64_inc(&tm.rpc_errors);
			}
			tess_call_put(found);
		}
	}
}

/* Complete the waiter of a TESS_ACT_NSD_DONE or TESS_ACT_TOK_DONE. */
void tess_call_done(const struct tess_action *a)
{
	struct tess_call_bucket *b = call_bucket(a->cookie);
	struct tess_call *c, *found = NULL;

	lockdep_assert_held(&tm.lock);
	spin_lock(&b->lock);
	hlist_for_each_entry(c, &b->head, hnode) {
		if (c->cookie == a->cookie) {
			hlist_del_init(&c->hnode);
			found = c;
			break;
		}
	}
	spin_unlock(&b->lock);
	if (!found)
		return;
	c = found;
	c->status = a->status;
	/* A lost connection, or a refusal: not told apart here. */
	c->unsure = c->xid && a->status == -EAGAIN;
	c->mode = a->mode;
	c->seq = a->seq;
	c->range.start = a->range_start;
	c->range.end = a->range_end;
	c->size = a->size;
	if (!c->status && c->buf) {
		if (!a->len && !c->var_len && a->size == c->buf_len) {
			/* Direct socket RX already filled c->buf. */
		} else if (a->len == c->buf_len ||
			   (c->var_len && a->len <= c->buf_len)) {
			size_t cap = 0;
			u8 *p = a->len ?
				tess_node_take_held(tm.node, &cap) :
				NULL;

			if (!c->end && p && p == a->data) {
				c->held = p;
				c->held_cap = cap;
				c->held_len = a->len;
			} else {
				memcpy(c->buf, a->data, a->len);
				if (p)
					tess_kfree(p, cap);
			}
			if (c->var_len)
				c->size = a->len;
		} else {
			c->status = -EIO;
		}
	}
	if (c->end) {
		atomic64_inc(&tm.rpc_calls);
		if (c->status)
			atomic64_inc(&tm.rpc_errors);
	}
	tess_call_put(c);
}

/* Pick a fast-ready NSD connection to `server` from the RCU view snapshot. */
static u64 pick_fast_nsd_conn(u32 server, u64 *epoch_out)
{
	struct tess_net_view *v;
	u64 conn = 0;
	u32 i;

	rcu_read_lock();
	v = rcu_dereference(tm.view);
	if (v && server != v->local) {
		*epoch_out = v->epoch;
		for (i = 0; i < v->n_peers; i++) {
			struct tess_peer_entry *p = &v->peers[i];

			if (p->node != server)
				continue;
			if (p->n_aux) {
				u32 idx = (u32)atomic_inc_return(&p->rr) %
					  p->n_aux;
				conn = p->aux[idx];
			} else {
				conn = p->primary;
			}
			break;
		}
	}
	rcu_read_unlock();
	return conn;
}

/*
 * Start an NSD call: if `end` is set, `end(c)` runs asynchronously once the
 * call (and any zero-copy socket borrow) finishes; else wait with
 * tess_nsd_call_finish(c). Remote NSD calls to fast-ready peers run 100%
 * outside tm.lock via RCU view + per-connection TX cipher (§11.10, §13.5).
 */
int tess_nsd_call_async(struct tess_call *c, u32 server, const u8 nsd_id[16],
			u32 op, u64 off, void *buf, size_t len,
			void (*end)(struct tess_call *c), void *priv)
{
	bool read = op == TESS_SERVE_READ;
	bool write = op == TESS_SERVE_WRITE;
	u64 epoch = 0, fast_conn;
	u32 crc;
	int err;

	call_init(c, read ? buf : NULL, read ? len : 0);
	c->end = end;
	c->priv = priv;
	c->wbuf = write ? buf : NULL;
	c->wbuf_len = write ? len : 0;

	/* Fast path: zero tm.lock for remote NSD calls on fast-ready connections.
	 * Fast-path writes defer CRC32C + BLAKE2s + sealing to per-connection
	 * TX workers so single-threaded submitters scale across aux connections. */
	fast_conn = pick_fast_nsd_conn(server, &epoch);
	if (fast_conn) {
		u64 xid = TESS_FAST_XID_BIT | c->cookie;

		c->fast_conn = fast_conn;
		c->xid = (write || op == TESS_SERVE_DISCARD) ? xid : 0;
		call_add(c);
		err = tess_tcp_send_fast_nsd_req(fast_conn, xid, epoch, op,
						 nsd_id, off, c, (u32)len, 0);
		if (!err)
			return 0;
		/* If conn_kill() already removed and failed `c`, its completion
		 * callback has taken ownership: do not touch `c` or retry here. */
		if (!call_del(c))
			return 0;
		c->fast_conn = 0;
		c->xid = 0;
		if (err != -EAGAIN)
			return err;
	}

	/* Slow path: local loopback or peer still completing handshake. */
	{
		struct tess_action_ctx ctx = {
			.write_tx_call = write ? c : NULL,
		};

		crc = write && len ? tess_crc_castagnoli(buf, len) : 0;
		call_add(c);
		tess_ctl_lock();
		err = tess_node_nsd_call(tm.node, c->cookie, server, nsd_id, op,
					 off, read ? NULL : buf, len, crc,
					 &c->xid);
		if (err)
			call_del(c);
		else
			tess_run_actions_ctx(&ctx);
		tess_ctl_unlock();
		return err;
	}
}

int tess_nsd_call_start(struct tess_call *c, u32 server, const u8 nsd_id[16],
			u32 op, u64 off, void *buf, size_t len)
{
	return tess_nsd_call_async(c, server, nsd_id, op, off, buf, len, NULL,
				   NULL);
}

int tess_nsd_call_finish(struct tess_call *c)
{
	return call_wait(c);
}

int tess_nsd_call_once(u32 server, const u8 nsd_id[16], u32 op, u64 off,
		       void *buf, size_t len, u64 *size)
{
	struct tess_call c;
	int err;

	err = tess_nsd_call_async(&c, server, nsd_id, op, off, buf, len, NULL,
				  NULL);
	if (err)
		return err;
	err = call_wait(&c);
	if (!err && size)
		*size = c.size;
	return err;
}

/* A write; `unsure` gets its xid if its outcome is not known, else 0. */
int tess_nsd_write_once(u32 server, const u8 nsd_id[16], u64 off, void *buf,
			size_t len, u64 *unsure)
{
	struct tess_call c;
	int err;

	*unsure = 0;
	err = tess_nsd_call_async(&c, server, nsd_id, TESS_SERVE_WRITE, off,
				  buf, len, NULL, NULL);
	if (err)
		return err;
	err = call_wait(&c);
	if (err && c.unsure)
		*unsure = c.xid;
	return err;
}

/* A discard; `unsure` gets its xid if its outcome is not known, else 0. */
int tess_nsd_discard_once(u32 server, const u8 nsd_id[16], u64 off, size_t len,
			  u64 *unsure)
{
	struct tess_call c;
	int err;

	*unsure = 0;
	err = tess_nsd_call_async(&c, server, nsd_id, TESS_SERVE_DISCARD, off,
				  NULL, len, NULL, NULL);
	if (err)
		return err;
	err = call_wait(&c);
	if (err && c.unsure)
		*unsure = c.xid;
	return err;
}

int tess_alloc_report_call(const u8 fs_id[16], const void *rep, size_t rep_len,
			   void *buf, size_t cap, size_t *len)
{
	struct tess_call c;
	int err;

	call_init(&c, buf, cap);
	c.var_len = true;
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_alloc_report(tm.node, c.cookie, fs_id, rep, rep_len);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	if (!err)
		*len = c.size;
	return err;
}

int tess_nsd_call(u32 server, const u8 nsd_id[16], u32 op, u64 off, void *buf,
		  size_t len, u64 *size)
{
	unsigned int waited = 0;
	int err;

	for (;;) {
		err = tess_nsd_call_once(server, nsd_id, op, off, buf, len,
					 size);
		if (err != -EAGAIN || waited >= TESS_RETRY_MS)
			return err;
		msleep(TESS_RETRY_STEP_MS);
		waited += TESS_RETRY_STEP_MS;
	}
}

int tess_tok_acquire_once(u32 server, const u8 fs_id[16], u32 key_type,
			  u64 key_ino, u32 mode, const struct tess_brange *want,
			  u32 *got, u64 *seq, struct tess_brange *granted)
{
	struct tess_brange req = want ? *want : TESS_BRANGE_FULL;
	struct tess_call c;
	int err;

	call_init(&c, NULL, 0);
	c.timeout = TESS_ACQUIRE_TIMEOUT;
	call_add(&c);
	tess_ctl_lock();
	/* Required: `want`; desired: from its start on (§9.2). */
	err = tess_node_tok_acquire(tm.node, c.cookie, server, fs_id, key_type,
				    key_ino, mode, req.start, req.end, req.start,
				    U64_MAX);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	if (!err) {
		*got = c.mode;
		*seq = c.seq;
		if (granted)
			*granted = c.range;
	}
	return err;
}

int tess_tok_acquire_with_once(u32 server, const u8 fs_id[16], u32 key_type,
			       u64 key_ino, u32 mode, struct tess_tok_extra *x,
			       u32 *got, u64 *seq)
{
	struct tess_call c;
	u32 req_n = x->n;
	int err;

	call_init(&c, NULL, 0);
	c.timeout = TESS_ACQUIRE_TIMEOUT;
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_tok_acquire_with(tm.node, c.cookie, server, fs_id,
					 key_type, key_ino, mode, x->type,
					 x->ino, x->mode, x->n);
	x->n = 0;
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	/* The extras granted (none if none were requested or call failed). */
	if (req_n) {
		tess_ctl_lock();
		x->n = tess_node_tok_extras(tm.node, c.cookie, x->type, x->ino,
					    x->mode, x->seq,
					    TESS_TOK_EXTRA_MAX);
		tess_ctl_unlock();
	}
	if (!err) {
		*got = c.mode;
		*seq = c.seq;
	}
	return err;
}

int tess_tok_acquire(u32 server, const u8 fs_id[16], u32 key_type,
		     u64 key_ino, u32 mode, const struct tess_brange *want,
		     u32 *got, u64 *seq, struct tess_brange *granted)
{
	/* Short waits first: a writer revoking the key is done in ms. */
	unsigned int waited = 0, step = 1;
	int err;

	for (;;) {
		err = tess_tok_acquire_once(server, fs_id, key_type, key_ino,
					    mode, want, got, seq, granted);
		if (!err)
			return 0;
		/* A server that failed or timed out answers again once
		 * the role moved and the holders were recovered (§15). */
		if (err != -EAGAIN && err != -EBUSY && err != TESS_ERECOVERING &&
		    err != -ETIMEDOUT && err != -ENOTCONN && err != -ECONNRESET)
			return err;
		if (waited >= TESS_RECOVERY_RETRY_MS ||
		    (err == -EBUSY && waited >= TESS_RETRY_MS)) {
			pr_warn_ratelimited("tessera: token %u/%llu mode %u from server %u: %d after %u ms\n",
					    key_type, key_ino, mode, server, err,
					    waited);
			return err;
		}
		msleep(step);
		waited += step;
		step = min(step * 2, TESS_RETRY_STEP_MS);
	}
}

static int tok_acquire_ship_once(const u8 fs_id[16], u32 key_type, u64 ino,
				 u32 mode, u32 *got, u64 *seq,
				 struct tess_brange *granted)
{
	struct tess_call c;
	int err;

	call_init(&c, NULL, 0);
	c.timeout = TESS_ACQUIRE_TIMEOUT;
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_tok_acquire_ship(tm.node, c.cookie, 0, fs_id, key_type,
					 ino, mode);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	if (!err || err == TESS_ESHIP) {
		*got = c.mode;
		*seq = c.seq;
		if (granted)
			*granted = c.range;
	}
	return err;
}

/*
 * Key key_type/ino for an operation that may ship to the key's single
 * conflicting holder: a directory's InodeObj to its metanode (§9.8), a
 * file's whole Range in RO for a stat to its writer (§9.2). 0 (granted,
 * the bytes in *granted if not NULL), TESS_ESHIP with the holder in
 * *seq, or an error. Transient failures are retried as by
 * tess_tok_acquire.
 */
int tess_tok_acquire_ship(const u8 fs_id[16], u32 key_type, u64 ino,
			  u32 mode, u32 *got, u64 *seq,
			  struct tess_brange *granted)
{
	unsigned int waited = 0, step = 1;
	int err;

	for (;;) {
		err = tok_acquire_ship_once(fs_id, key_type, ino, mode, got, seq,
					    granted);
		if (!err || err == TESS_ESHIP)
			return err;
		if (err != -EAGAIN && err != -EBUSY && err != TESS_ERECOVERING &&
		    err != -ETIMEDOUT && err != -ENOTCONN && err != -ECONNRESET)
			return err;
		if (waited >= TESS_RECOVERY_RETRY_MS ||
		    (err == -EBUSY && waited >= TESS_RETRY_MS))
			return err;
		msleep(step);
		waited += step;
		step = min(step * 2, TESS_RETRY_STEP_MS);
	}
}

/* Encoded DirOpReply: three attribute sets and a little more. */
#define TESS_DIR_REPLY_MAX 512

/*
 * Ship namespace operation `op` to `node`, the directory's metanode, and
 * wait for its answer (§9.8). 0 with the answer in `r`, or the call's
 * error (-ETIMEDOUT, -EAGAIN for a peer down, ...).
 */
int tess_dir_call(u32 node, const u8 fs_id[16], const struct tess_dirop *op,
		  struct tess_dir_reply *r)
{
	u8 buf[TESS_DIR_REPLY_MAX];
	struct tess_call c;
	int err;

	call_init(&c, buf, sizeof(buf));
	c.var_len = true;
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_dir_call(tm.node, c.cookie, node, fs_id, op);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	if (!err)
		err = tess_dir_reply_decode(buf, c.size, r);
	return err;
}

/*
 * Ship a batch of `count` same-directory namespace operations to `node` in one
 * DirOpBatch RPC (§9.8). 0 with all `count` answers in `replies[0..count]`,
 * or a negative error.
 */
int tess_dir_batch_call(u32 node, const u8 fs_id[16],
			const struct tess_dirop *const *ops, u32 count,
			struct tess_dir_reply *replies)
{
	size_t cap;
	u8 *buf;
	struct tess_call c;
	int err, dec;

	if (!count || count > TESS_DIROP_BATCH_MAX)
		return -EINVAL;
	cap = (size_t)count * TESS_DIR_REPLY_MAX + 32;
	buf = kvmalloc(cap, GFP_NOFS);
	if (!buf)
		return -ENOMEM;
	call_init(&c, buf, cap);
	c.var_len = true;
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_dir_batch_call(tm.node, c.cookie, node, fs_id, ops,
				       count);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	if (!err) {
		dec = tess_dir_batch_reply_decode(buf, c.size, replies, count);
		if (dec < 0)
			err = dec;
		else if ((u32)dec != count)
			err = -EIO;
	}
	kvfree(buf);
	return err;
}

/* An FMAP reply: the answer and up to TESS_FILE_MAP_MAX locations of
 * about 40 bytes each. */
#define TESS_FMAP_REPLY_MAX (TESS_DIR_REPLY_MAX + 40 * TESS_FILE_MAP_MAX)

/*
 * Ask `node`, a file's metanode, to map blocks for a writeback of this
 * node (FMAP, §9.9). The number of locations decoded into loc[..max] and
 * unwritten[..max] with the answer in `r`, or the call's error.
 */
int tess_dir_call_locs(u32 node, const u8 fs_id[16],
		       const struct tess_dirop *op, struct tess_dir_reply *r,
		       struct tess_loc *loc, bool *unwritten, u32 max)
{
	u8 *buf = kmalloc(TESS_FMAP_REPLY_MAX, GFP_NOFS);
	struct tess_call c;
	int err;

	if (!buf)
		return -ENOMEM;
	call_init(&c, buf, TESS_FMAP_REPLY_MAX);
	c.var_len = true;
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_dir_call(tm.node, c.cookie, node, fs_id, op);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	if (!err)
		err = tess_dir_reply_decode_locs(buf, c.size, r, loc, unwritten,
						 max);
	kfree(buf);
	return err;
}

/*
 * One POSIX lock request to the lock home of `fs_id` (§11.9). 0, -EBUSY
 * (a set conflicts) or an error; `conflict` and `found` describe the
 * conflicting lock (tess_node_plock).
 */
int tess_plock_call(const u8 fs_id[16], u32 op, u64 ino, u64 owner, u32 pid,
		    u64 start, u64 end, u32 kind,
		    u8 conflict[TESS_PLOCK_CONFLICT_LEN], bool *found)
{
	struct tess_call c;
	int err;

	call_init(&c, conflict, TESS_PLOCK_CONFLICT_LEN);
	call_add(&c);
	tess_ctl_lock();
	err = tess_node_plock(tm.node, c.cookie, fs_id, op, ino, owner, pid,
			      start, end, kind);
	if (err)
		call_del(&c);
	else
		tess_run_actions();
	tess_ctl_unlock();
	if (!err)
		err = call_wait(&c);
	*found = c.size != 0;
	return err;
}

/* ---- serving local disks to peers (§13.5) ------------------------------- */

struct tess_serve {
	struct work_struct work;
	struct list_head active;	/* tm.active_serves, under tm.serve_lock */
	u64 gen;
	u64 req_epoch;
	u32 from;
	u64 xid;
	u64 reply_conn;		/* non-zero: fast-path reply connection */
	u32 op;
	u32 nsd;
	u64 off;
	u64 size;
	void *data;		/* a write's bytes, taken from the core or RX */
	size_t len, cap;
	bool buf_pooled;	/* true: tess_buf_free; false: tess_kfree */
};

/*
 * Writes their senders settled (NsdSettle, §13.5): one that comes in later
 * is refused. Kept far longer than a frame stays in a connection's buffers,
 * which a silent connection does not outlive. Under tm.serve_lock.
 */
#define TESS_REFUSED_BUCKETS 64
#define TESS_REFUSED_KEEP (600 * HZ)

struct tess_refused {
	struct hlist_node node;
	u32 from;
	u64 xid;
	unsigned long at;
};

static struct hlist_head refused[TESS_REFUSED_BUCKETS];

static struct tess_refused *refused_find(u32 from, u64 xid)
{
	struct tess_refused *t;

	hlist_for_each_entry(t, &refused[hash_64(xid, 6)], node)
		if (t->from == from && t->xid == xid)
			return t;
	return NULL;
}

void tess_refused_free(void)
{
	struct tess_refused *t;
	struct hlist_node *tmp;
	u32 i;

	for (i = 0; i < TESS_REFUSED_BUCKETS; i++)
		hlist_for_each_entry_safe(t, tmp, &refused[i], node) {
			hlist_del(&t->node);
			kfree(t);
		}
}

static inline bool serve_mutating(u32 op)
{
	return op == TESS_SERVE_WRITE || op == TESS_SERVE_DISCARD;
}

/* False: a write or discard that is not to start any more. */
static bool serve_track_begin(struct tess_serve *r)
{
	bool ok;

	r->gen = (u64)atomic64_inc_return(&tm.serve_gen);
	spin_lock(&tm.serve_lock);
	ok = !serve_mutating(r->op) || !refused_find(r->from, r->xid);
	if (ok)
		list_add_tail(&r->active, &tm.active_serves);
	spin_unlock(&tm.serve_lock);
	return ok;
}

static bool write_active(u32 from, u64 xid)
{
	struct tess_serve *s;
	bool found = false;

	spin_lock(&tm.serve_lock);
	list_for_each_entry(s, &tm.active_serves, active)
		if (serve_mutating(s->op) && s->from == from &&
		    s->xid == xid) {
			found = true;
			break;
		}
	spin_unlock(&tm.serve_lock);
	return found;
}

/* Settle write `xid` of `from`: ended, or never to start, if this is 0. */
static int serve_settle(u32 from, u64 xid)
{
	struct tess_refused *n = kmalloc(sizeof(*n), GFP_NOIO), *t;
	struct hlist_head *h = &refused[hash_64(xid, 6)];
	struct hlist_node *tmp;
	HLIST_HEAD(old);

	if (!n)
		return -EAGAIN;
	n->from = from;
	n->xid = xid;
	n->at = jiffies;
	spin_lock(&tm.serve_lock);
	hlist_for_each_entry_safe(t, tmp, h, node)
		if ((t->from == from && t->xid == xid) ||
		    time_after(jiffies, t->at + TESS_REFUSED_KEEP)) {
			hlist_del(&t->node);
			hlist_add_head(&t->node, &old);
		}
	hlist_add_head(&n->node, h);
	spin_unlock(&tm.serve_lock);
	hlist_for_each_entry_safe(t, tmp, &old, node)
		kfree(t);
	/* The sender asks again if it takes longer. */
	return wait_event_timeout(tm.serve_wq, !write_active(from, xid),
				  20 * HZ) ? 0 : -EAGAIN;
}

static void serve_track_end(struct tess_serve *r)
{
	spin_lock(&tm.serve_lock);
	if (!list_empty(&r->active))
		list_del_init(&r->active);
	spin_unlock(&tm.serve_lock);
	wake_up_all(&tm.serve_wq);
}

static void advance_fenced_epoch(u64 epoch)
{
	s64 cur = atomic64_read(&tm.fenced_epoch);

	while ((s64)epoch > cur) {
		if (atomic64_try_cmpxchg(&tm.fenced_epoch, &cur, (s64)epoch))
			break;
	}
	wake_up_all(&tm.serve_wq);
}

static bool has_active_serves(const u32 *removed, u32 n_removed, u64 max_gen)
{
	struct tess_serve *s;
	bool found = false;

	spin_lock(&tm.serve_lock);
	list_for_each_entry(s, &tm.active_serves, active) {
		u32 i;

		if (s->gen > max_gen)
			continue;
		if (!n_removed) {
			found = true;
			break;
		}
		for (i = 0; i < n_removed; i++) {
			if (s->from == removed[i]) {
				found = true;
				break;
			}
		}
		if (found)
			break;
	}
	spin_unlock(&tm.serve_lock);
	return found;
}

struct tess_fence_drain {
	struct work_struct work;
	u64 epoch;
	u32 n_removed;
	u32 removed[];
};

static void tess_fence_drain_work(struct work_struct *w)
{
	struct tess_fence_drain *d =
		container_of(w, struct tess_fence_drain, work);
	u64 barrier_gen;

	mutex_lock(&tm.fence_drain_lock);
	/* Wait for any concurrent lockless RCU fast-path RX that read the
	 * old tm.view to either queue onto active_serves or finish. */
	synchronize_rcu();
	barrier_gen = (u64)atomic64_read(&tm.serve_gen);
	wait_event(tm.serve_wq,
		   !has_active_serves(d->removed, d->n_removed, barrier_gen));
	advance_fenced_epoch(d->epoch);
	mutex_unlock(&tm.fence_drain_lock);
	kfree(d);
}

/*
 * After installing membership view `epoch`, drain all in-flight NSD serves
 * from `removed[..n_removed]` before advertising `fenced_epoch >= epoch` to
 * recovering file system managers (§14.4).
 */
void tess_fence_after_view(u64 epoch, const u32 *removed, u32 n_removed)
{
	struct tess_fence_drain *d;

	if (!n_removed) {
		/* No member left or changed incarnation: once any earlier
		 * drain finishes, advance fenced_epoch. */
		if (mutex_trylock(&tm.fence_drain_lock)) {
			advance_fenced_epoch(epoch);
			mutex_unlock(&tm.fence_drain_lock);
			return;
		}
	}
	d = kmalloc(struct_size(d, removed, n_removed), GFP_KERNEL);
	if (!d) {
		/* Synchronous fallback if allocation fails. */
		mutex_lock(&tm.fence_drain_lock);
		synchronize_rcu();
		wait_event(tm.serve_wq,
			   !has_active_serves(removed, n_removed,
					      (u64)atomic64_read(&tm.serve_gen)));
		advance_fenced_epoch(epoch);
		mutex_unlock(&tm.fence_drain_lock);
		return;
	}
	INIT_WORK(&d->work, tess_fence_drain_work);
	d->epoch = epoch;
	d->n_removed = n_removed;
	if (n_removed)
		memcpy(d->removed, removed, n_removed * sizeof(u32));
	queue_work(tm.svc_wq, &d->work);
}

static bool view_is_member(u32 node, u64 *epoch_out)
{
	struct tess_net_view *v;
	bool found = false;
	u32 i;

	rcu_read_lock();
	v = rcu_dereference(tm.view);
	if (v) {
		if (epoch_out)
			*epoch_out = v->epoch;
		if (node == v->local) {
			found = true;
		} else {
			for (i = 0; i < v->n_peers; i++) {
				if (v->peers[i].node == node) {
					found = true;
					break;
				}
			}
		}
	}
	rcu_read_unlock();
	return found;
}

bool tess_view_is_member(u32 node)
{
	return view_is_member(node, NULL);
}

static void tess_serve_work(struct work_struct *w)
{
	struct tess_serve *r = container_of(w, struct tess_serve, work);
	struct block_device *bdev = NULL;
	void *buf = NULL;
	size_t buf_len = 0;
	u64 size = 0, epoch = 0;
	u32 crc = 0;
	bool member;
	int err = 0;

	/* NSD-server fencing (§14.5): lockless RCU membership check on fast path. */
	if (r->reply_conn) {
		member = view_is_member(r->from, &epoch);
	} else {
		mutex_lock(&tm.lock);
		member = tess_node_is_member(tm.node, r->from);
		epoch = tess_node_epoch(tm.node);
		mutex_unlock(&tm.lock);
	}
	if (!member) {
		err = -EACCES;
		goto reply;
	}
	if (r->req_epoch && r->req_epoch < epoch) {
		err = -EAGAIN;
		goto reply;
	}
	if (r->op == TESS_SERVE_SETTLE) {
		err = serve_settle(r->from, r->off);
		goto reply;
	}
	down_read(&tm.served_sem);
	if (r->nsd < tm.n_served && tm.served[r->nsd])
		bdev = file_bdev(tm.served[r->nsd]);
	if (!bdev) {
		err = -ENODEV;
		goto out;
	}
	switch (r->op) {
	case TESS_SERVE_READ:
		buf = tess_buf_alloc(r->size, GFP_NOIO);
		if (!buf) {
			err = -ENOMEM;
			break;
		}
		buf_len = r->size;
		err = tess_bdev_rw(bdev, r->off, buf, buf_len, false);
		/* The checksum outside the module lock. */
		if (!err)
			crc = tess_crc_castagnoli(buf, buf_len);
		break;
	case TESS_SERVE_WRITE:
		/* Disk lease stops writes once this server leaves the view
		 * or sees a newer epoch (§13.5, §14.4). */
		if (!tess_local_io_enter()) {
			err = -EAGAIN;
			break;
		}
		err = tess_bdev_rw(bdev, r->off, r->data, r->len, true);
		tess_local_io_exit();
		/* The reply reports the sectors written. */
		buf = r->data;
		buf_len = r->len;
		break;
	case TESS_SERVE_FLUSH:
		if (!tess_local_io_enter()) {
			err = -EAGAIN;
			break;
		}
		err = blkdev_issue_flush(bdev);
		tess_local_io_exit();
		break;
	case TESS_SERVE_DISCARD:
		if (!tess_local_io_enter()) {
			err = -EAGAIN;
			break;
		}
		err = tess_bdev_discard(bdev, r->off, r->size);
		tess_local_io_exit();
		break;
	case TESS_SERVE_INFO:
		if (r->req_epoch > (u64)atomic64_read(&tm.fenced_epoch)) {
			err = -ESTALE;
			break;
		}
		size = bdev_nr_bytes(bdev);
		break;
	default:
		err = -EINVAL;
	}
out:
	up_read(&tm.served_sem);
reply:
	serve_track_end(r);
	if (r->reply_conn) {
		int serr = tess_tcp_send_fast_nsd_reply(
			r->reply_conn, r->xid, epoch, r->op, err,
			(!err && r->op == TESS_SERVE_READ) ? buf : NULL,
			err ? 0 : (u32)buf_len, size, crc);
		if (!serr) {
			if (!err && r->op == TESS_SERVE_READ && buf_len)
				buf = NULL;
			goto free_done;
		}
	}
	{
		struct tess_action_ctx ctx = {
			.serve_tx_buf = (!err && r->op == TESS_SERVE_READ &&
					 buf_len) ? buf : NULL,
			.serve_tx_cap = (!err && r->op == TESS_SERVE_READ &&
					 buf_len) ? buf_len : 0,
		};

		tess_ctl_lock();
		tess_node_serve_reply(tm.node, r->from, r->xid, r->op, err, buf,
				      err ? 0 : buf_len, size, crc);
		tess_run_actions_ctx(&ctx);
		tess_ctl_unlock();
		if (!err && r->op == TESS_SERVE_READ && buf_len)
			buf = ctx.serve_tx_buf;
	}
free_done:
	if (buf == r->data)
		buf = NULL;
	else if (r->op == TESS_SERVE_READ)
		tess_buf_free(buf, buf_len);
	else
		kvfree(buf);
	if (r->data) {
		if (r->buf_pooled)
			tess_buf_free(r->data, r->cap);
		else
			tess_kfree(r->data, r->cap);
	}
	kfree(r);
}

/* NSD requests of at most this many bytes go to the small queue. */
#define TESS_NSD_SMALL (64 << 10)

/* Lockless fast-path NSD serve dispatch (called from conn_rx outside tm.lock). */
void tess_queue_serve_fast(u32 from, u64 xid, u64 reply_conn, u64 req_epoch,
			   u32 op, u32 nsd_idx, u64 off, u64 size, u8 *data,
			   size_t len, size_t cap)
{
	struct tess_serve *r = kzalloc(sizeof(*r), GFP_NOFS);
	struct workqueue_struct *wq = tm.svc_wq;

	if (!r) {
		if (data)
			tess_buf_free(data, cap);
		tess_tcp_send_fast_nsd_reply(reply_conn, xid, 0, op, -ENOMEM,
					     NULL, 0, 0, 0);
		return;
	}
	INIT_WORK(&r->work, tess_serve_work);
	INIT_LIST_HEAD(&r->active);
	r->req_epoch = req_epoch;
	r->from = from;
	r->xid = xid;
	r->reply_conn = reply_conn;
	r->op = op;
	r->nsd = nsd_idx;
	r->off = off;
	r->size = size;
	r->data = data;
	r->len = len;
	r->cap = cap;
	r->buf_pooled = (len == cap && len > 0);
	if (!serve_track_begin(r)) {
		if (data && r->buf_pooled)
			tess_buf_free(data, cap);
		else if (data)
			tess_kfree(data, cap);
		tess_tcp_send_fast_nsd_reply(reply_conn, xid, 0, op, -EAGAIN,
					     NULL, 0, 0, 0);
		kfree(r);
		return;
	}
	if (r->op == TESS_SERVE_READ || r->op == TESS_SERVE_WRITE)
		wq = max_t(u64, r->size, r->len) <= TESS_NSD_SMALL ?
			     tm.nsd_small_wq : tm.nsd_large_wq;
	else if (r->op == TESS_SERVE_DISCARD)
		wq = tm.nsd_large_wq;
	queue_work(wq, &r->work);
}

/*
 * Serve an NSD request from a peer (§13.5). A write's bytes are taken
 * from the core or direct socket receive, not copied: a 1 MiB copy under
 * tm.lock held up every other reply and request of the node. Reads and
 * writes go to the NSD queues, apart from revokes (svc_wq), small ones
 * apart from large ones (GPFS nsdMultiQueue: a 4 KiB read never waits
 * behind 1 MiB streams).
 */
void tess_queue_serve(const struct tess_action *a, struct tess_action_ctx *ctx)
{
	struct tess_serve *r = kzalloc(sizeof(*r), GFP_NOFS);
	struct workqueue_struct *wq = tm.svc_wq;
	size_t wlen = a->len;

	lockdep_assert_held(&tm.lock);
	if (r && a->serve_op == TESS_SERVE_WRITE && a->size && !a->len &&
	    ctx && ctx->rx_serve_buf) {
		r->data = ctx->rx_serve_buf;
		r->cap = ctx->rx_serve_cap;
		wlen = a->size;
		ctx->rx_serve_buf = NULL;
		ctx->rx_serve_cap = 0;
	} else if (r && a->len) {
		size_t cap = 0;
		u8 *p = tess_node_take_held(tm.node, &cap);

		if (p && p == a->data) {
			r->data = p;
			r->cap = cap;
		} else {
			if (p)
				tess_kfree(p, cap);
			kfree(r);
			r = NULL;
		}
	}
	if (!r) {
		/* The requester retries or fails the I/O. */
		tess_node_serve_reply(tm.node, a->from, a->xid, a->serve_op,
				      -ENOMEM, NULL, 0, 0, 0);
		return;
	}
	INIT_WORK(&r->work, tess_serve_work);
	INIT_LIST_HEAD(&r->active);
	r->req_epoch = a->seq;
	r->from = a->from;
	r->xid = a->xid;
	r->op = a->serve_op;
	r->nsd = a->nsd;
	r->off = a->off;
	r->size = a->size;
	r->len = wlen;
	if (!serve_track_begin(r)) {
		tess_node_serve_reply(tm.node, r->from, r->xid, r->op, -EAGAIN,
				      NULL, 0, 0, 0);
		if (r->data)
			tess_kfree(r->data, r->cap);
		kfree(r);
		return;
	}
	if (r->op == TESS_SERVE_READ || r->op == TESS_SERVE_WRITE)
		wq = max_t(u64, r->size, r->len) <= TESS_NSD_SMALL ?
			     tm.nsd_small_wq : tm.nsd_large_wq;
	else if (r->op == TESS_SERVE_DISCARD)
		wq = tm.nsd_large_wq;
	queue_work(wq, &r->work);
}

/* Whether served disk `i` (opened as `f`) carries its NSD's label: 0 if so. */
static int served_label_ok(struct file *f, u32 i)
{
	struct block_device *bdev = file_bdev(f);
	u64 offs[2];
	u8 *lab;
	int err;

	err = tess_label_offsets(bdev_nr_bytes(bdev), offs);
	if (err)
		return err;
	lab = kmalloc(2 * TESS_LABEL_SIZE, GFP_KERNEL);
	if (!lab)
		return -ENOMEM;
	err = tess_bdev_rw(bdev, offs[0], lab, TESS_LABEL_SIZE, false);
	if (!err)
		err = tess_bdev_rw(bdev, offs[1], lab + TESS_LABEL_SIZE,
				   TESS_LABEL_SIZE, false);
	if (!err) {
		mutex_lock(&tm.lock);
		err = tess_node_nsd_label_ok(tm.node, i, lab,
					     lab + TESS_LABEL_SIZE);
		mutex_unlock(&tm.lock);
	}
	kfree(lab);
	return err;
}

/* Replace the served disks; called with the new list installed in the core. */
int tess_served_reopen(void)
{
	struct file **files = NULL;
	char *path;
	u32 i, n;
	int err = 0;

	path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!path)
		return -ENOMEM;
	down_write(&tm.served_sem);
	for (i = 0; i < tm.n_served; i++)
		if (tm.served[i])
			bdev_fput(tm.served[i]);
	kfree(tm.served);
	tm.served = NULL;
	tm.n_served = 0;
	mutex_lock(&tm.lock);
	n = tess_node_n_nsds(tm.node);
	mutex_unlock(&tm.lock);
	if (n)
		files = kcalloc(n, sizeof(*files), GFP_KERNEL);
	if (n && !files) {
		err = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++) {
		struct file *f;
		int len;

		mutex_lock(&tm.lock);
		len = tess_node_nsd_path(tm.node, i, path, PATH_MAX - 1);
		mutex_unlock(&tm.lock);
		if (len <= 0)
			continue;
		path[len] = 0;
		/* Exclusive: only this module (mounts share the holder). */
		f = bdev_file_open_by_path(path, BLK_OPEN_READ | BLK_OPEN_WRITE,
					   &tm, NULL);
		if (IS_ERR(f)) {
			pr_err("tessera: cannot serve %s: %ld\n", path, PTR_ERR(f));
			continue;
		}
		if (served_label_ok(f, i)) {
			pr_err("tessera: %s does not carry the label of its NSD, not serving it\n",
			       path);
			bdev_fput(f);
			continue;
		}
		files[i] = f;
		pr_info("tessera: serving %s\n", path);
	}
	tm.served = files;
	tm.n_served = n;
out:
	up_write(&tm.served_sem);
	kfree(path);
	return err;
}

void tess_served_close(void)
{
	u32 i;

	down_write(&tm.served_sem);
	for (i = 0; i < tm.n_served; i++)
		if (tm.served[i])
			bdev_fput(tm.served[i]);
	kfree(tm.served);
	tm.served = NULL;
	tm.n_served = 0;
	up_write(&tm.served_sem);
}

/*
 * Device number of a local NSD already opened in `tm.served` (0 if not found).
 * Kernel workqueue threads inherit initramfs as `current->fs->root` after
 * `switch_root`, so path lookup of `/dev/disk/by-id/...` returns `-ENOENT` in
 * background recovery and online disk-change workers even though `tesserad`
 * already opened the device here via `tess_served_reopen`.
 */
dev_t tess_served_dev(const char *want)
{
	dev_t dev = 0;
	char *p;
	u32 i;

	p = kmalloc(PATH_MAX, GFP_NOFS);
	if (!p)
		return 0;
	down_read(&tm.served_sem);
	for (i = 0; i < tm.n_served; i++) {
		int len;

		if (!tm.served[i])
			continue;
		mutex_lock(&tm.lock);
		len = tess_node_nsd_path(tm.node, i, p, PATH_MAX - 1);
		mutex_unlock(&tm.lock);
		if (len <= 0)
			continue;
		p[len] = 0;
		if (strcmp(p, want) == 0) {
			dev = file_bdev(tm.served[i])->bd_dev;
			break;
		}
	}
	up_read(&tm.served_sem);
	kfree(p);
	return dev;
}

/* ---- token revokes from peers (§9.4) ----------------------------------- */

struct tess_revoke {
	struct work_struct work;
	/* Every 10 s until answered: tell the requester (busy). */
	struct timer_list watch;
	struct work_struct busy;
	unsigned int ticks;
	struct tess_revoke_req req;
};

#define TESS_REVOKE_BUSY_EVERY (10 * HZ)

/* Tell the requester the revoke is still being worked on (§9.3). */
static void revoke_busy(struct work_struct *w)
{
	struct tess_revoke *r = container_of(w, struct tess_revoke, busy);

	tess_ctl_lock();
	tess_node_tok_revoke_busy(tm.node, r->req.from, r->req.xid);
	tess_run_actions();
	tess_ctl_unlock();
}

/*
 * Every 10 s a revoke is not answered: the requester hears it is busy, so
 * that a holder slowed down by its disks (a checkpoint's flush waited
 * behind the writes of a saturated pool for over 45 s, release13) is not
 * taken for one that stopped answering and declared failed. At 20 s it
 * logs what it is doing and the stack of its worker.
 */
static void revoke_watch(struct timer_list *t)
{
	struct tess_revoke *r = timer_container_of(r, t, watch);
	struct tess_revoke_req *q = &r->req;

	queue_work(tm.wq, &r->busy);
	if (++r->ticks == 2) {
		const char *phase = READ_ONCE(q->phase);
		struct task_struct *task = READ_ONCE(q->task);

		pr_warn("tessera: revoke of key %u/%llu for node %u not answered after 20 s: %s\n",
			q->key_type, q->key_ino, q->from,
			phase ?: "queued, no worker has taken it");
		/* The worker stays until the timer is shut down. */
		if (task)
			sched_show_task(task);
	}
	mod_timer(&r->watch, jiffies + TESS_REVOKE_BUSY_EVERY);
}

static void revoke_free(struct tess_revoke *r)
{
	timer_shutdown_sync(&r->watch);
	cancel_work_sync(&r->busy);
	kfree(r);
}

static void tess_revoke_work(struct work_struct *w)
{
	struct tess_revoke *r = container_of(w, struct tess_revoke, work);
	struct tess_revoke_req *q = &r->req;
	struct tess_sb *s;
	u32 kept = TESS_MODE_NL;
	u64 seq = 0;

	WRITE_ONCE(q->task, current);
	tess_revoke_at(q, "finding the mount");
	s = tess_mount_get(q->fs_id);
	if (s && READ_ONCE(s->withdrawn)) {
		/* Withdrawn (§15.5): it holds nothing, but until its token
		 * server took the withdraw it must not say so. */
		bool refuse = tess_withdrawn_unacked(s);

		tess_mount_put(s);
		tess_revoke_at(q, "answering (node lock)");
		tess_ctl_lock();
		if (refuse)
			tess_node_tok_revoke_refuse(tm.node, q->from, q->xid);
		else
			tess_node_tok_revoke_reply(tm.node, q->from, q->xid,
						   q->ticket, q->key_type,
						   q->key_ino, TESS_MODE_NL, 0);
		tess_run_actions();
		tess_ctl_unlock();
		revoke_free(r);
		return;
	}
	if (s) {
		tess_handle_revoke(s, q, &kept, &seq);
		tess_mount_put(s);
	}
	tess_revoke_at(q, "answering (node lock)");
	tess_ctl_lock();
	tess_node_tok_revoke_reply(tm.node, q->from, q->xid, q->ticket,
				   q->key_type, q->key_ino, kept, seq);
	tess_run_actions();
	tess_ctl_unlock();
	revoke_free(r);
}

void tess_queue_revoke(const struct tess_action *a)
{
	struct tess_revoke *r = kzalloc(sizeof(*r), GFP_NOFS | __GFP_NOFAIL);

	INIT_WORK(&r->work, tess_revoke_work);
	r->req.from = a->from;
	r->req.xid = a->xid;
	memcpy(r->req.fs_id, a->fs_id, 16);
	r->req.key_type = a->key_type;
	r->req.key_ino = a->key_ino;
	r->req.mode = a->mode;
	r->req.ticket = a->ticket;
	r->req.rstart = a->range_start;
	r->req.rend = a->range_end;
	INIT_WORK(&r->busy, revoke_busy);
	timer_setup(&r->watch, revoke_watch, 0);
	mod_timer(&r->watch, jiffies + TESS_REVOKE_BUSY_EVERY);
	queue_work(tm.svc_wq, &r->work);
}

/* ---- recovery of a failed node's journal (§15.1, §8.4) ------------------ */

struct tess_recover {
	struct work_struct work;
	u8 fs_id[16];
	u32 node;
	bool rebooted;
};

static bool recover_wanted(const u8 fs_id[16], u32 node)
{
	bool wanted;

	mutex_lock(&tm.lock);
	wanted = tess_node_recover_wanted(tm.node, fs_id, node);
	mutex_unlock(&tm.lock);
	return wanted;
}

static int recover_once(const u8 fs_id[16], u32 node)
{
	struct tess_sb *s;
	int err;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	tess_sb_init_temp_locks(s);
	mutex_init(&s->open_lock);
	s->open_lock_init = true;
	INIT_LIST_HEAD(&s->list);
	mutex_lock(&tm.lock);
	s->fs = tess_fs_open_recovery(tm.node, fs_id, node);
	mutex_unlock(&tm.lock);
	if (!s->fs) {
		kfree(s);
		return -ENODEV;
	}
	memcpy(s->fs_id, fs_id, 16);
	s->recovers = node;
	mutex_lock(&tm.recoveries_lock);
	list_add_tail(&s->list, &tm.recoveries);
	mutex_unlock(&tm.recoveries_lock);
	/* The view may have changed before it was on the list. */
	if (!recover_wanted(fs_id, node))
		WRITE_ONCE(s->expelled, true);
	err = tess_disks_open(s);
	if (!err) {
		tess_lock(s);
		err = TESS_RUN(s, tess_fs_mount(s->fs, tess_now()));
		tess_unlock(s);
	}
	if (!err) {
		u64 st[5] = { };

		tess_fs_intent_stats(s->fs, st);
		if (st[2])
			pr_info("tessera: node %u had %llu write intents: copies of %llu blocks made to agree%s\n",
				node, st[2], st[3],
				st[4] ? "; some unresolved, run tess fs scrub" : "");
	}
	mutex_lock(&tm.recoveries_lock);
	list_del(&s->list);
	mutex_unlock(&tm.recoveries_lock);
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
	return err;
}

/*
 * A new view was installed: replays this node is not to go on with (it
 * lost the file system manager role, §15.2) write nothing more, like an
 * expelled mount.
 */
void tess_recoveries_recheck(void)
{
	struct tess_sb *s;

	mutex_lock(&tm.recoveries_lock);
	list_for_each_entry(s, &tm.recoveries, list)
		if (!recover_wanted(s->fs_id, s->recovers))
			WRITE_ONCE(s->expelled, true);
	mutex_unlock(&tm.recoveries_lock);
	wake_up_all(&tm.lease_wq);
}

/*
 * Fence before journal replay (§14.4): wait for every reachable NSD server
 * hosting a non-down disk of `fs_id` to confirm that it installed the current
 * view and drained in-flight requests from removed members. Fall back to the
 * fixed `lease_ms + 4 s` wait only when a non-down disk's server is
 * unreachable (e.g., a single-copy disk kept up on the failed node).
 */
static void wait_nsd_fence(const u8 fs_id[16], u32 failed_node)
{
	struct tess_fs_server *srvs;
	unsigned long start = jiffies;
	u32 lease = READ_ONCE(tm.lease_ms);
	u32 fallback_ms = (lease ? lease : 10000) + 4000;
	u32 local = 0, n, i;
	u64 rec_epoch = 0;

	srvs = kmalloc_array(64, sizeof(*srvs), GFP_KERNEL);
	if (!srvs) {
		msleep(fallback_ms);
		return;
	}
	pr_info("tessera: node %u failed, waiting for NSD servers of %16phN to confirm view drain\n",
		failed_node, fs_id);
	for (;;) {
		bool all_reachable_ok = true;
		bool any_unreachable = false;

		if (READ_ONCE(tm.stopping) ||
		    !recover_wanted(fs_id, failed_node))
			break;
		mutex_lock(&tm.lock);
		n = tess_node_fs_nsd_servers(tm.node, fs_id, srvs, 64,
					     &local, &rec_epoch);
		mutex_unlock(&tm.lock);
		if (!n) {
			unsigned long elapsed = jiffies_to_msecs(jiffies - start);

			if (elapsed < fallback_ms)
				msleep(fallback_ms - elapsed);
			break;
		}
		for (i = 0; i < n; i++) {
			if (!srvs[i].reachable) {
				any_unreachable = true;
				continue;
			}
			if (srvs[i].node == local) {
				if ((u64)atomic64_read(&tm.fenced_epoch) < rec_epoch) {
					wait_event_timeout(
						tm.serve_wq,
						(u64)atomic64_read(&tm.fenced_epoch) >= rec_epoch ||
							READ_ONCE(tm.stopping),
						msecs_to_jiffies(tess_tp.call_backoff_ms));
					if ((u64)atomic64_read(&tm.fenced_epoch) < rec_epoch)
						all_reachable_ok = false;
				}
			} else {
				u64 sz = 0;
				int err = tess_nsd_call_once(srvs[i].node,
							     srvs[i].nsd_id,
							     TESS_SERVE_INFO,
							     0, NULL, 0, &sz);
				if (err)
					all_reachable_ok = false;
			}
		}
		if (all_reachable_ok) {
			if (any_unreachable) {
				unsigned long elapsed =
					jiffies_to_msecs(jiffies - start);
				if (elapsed < fallback_ms) {
					pr_info("tessera: node %u recovery in %16phN: unreachable NSD server, waiting %lu ms\n",
						failed_node, fs_id,
						fallback_ms - elapsed);
					msleep(fallback_ms - elapsed);
				}
			}
			break;
		}
		msleep(100);
	}
	kfree(srvs);
}

static void tess_recover_work(struct work_struct *w)
{
	struct tess_recover *r = container_of(w, struct tess_recover, work);
	unsigned int tries = 0;
	bool has_slot;
	int err;

	mutex_lock(&tm.lock);
	has_slot = tess_node_has_slot(tm.node, r->fs_id, r->node);
	mutex_unlock(&tm.lock);
	if (!has_slot) {
		/* No journal: nothing to replay. */
		err = 0;
		goto done;
	}
	if (!r->rebooted)
		wait_nsd_fence(r->fs_id, r->node);
	/*
	 * Until it works: a disk its journal needs may be up but unreachable
	 * (its server failed too, and declaring it down would have left
	 * blocks without a copy, §12.6). It answers once its node is back.
	 */
	for (;;) {
		if (!recover_wanted(r->fs_id, r->node)) {
			/* The next manager starts once this one stopped. */
			pr_info("tessera: recovery of node %u in %16phN left to the new file system manager\n",
				r->node, r->fs_id);
			tess_ctl_lock();
			tess_node_recover_stopped(tm.node, r->fs_id, r->node);
			tess_run_actions();
			tess_ctl_unlock();
			kfree(r);
			return;
		}
		err = recover_once(r->fs_id, r->node);
		if (!recover_wanted(r->fs_id, r->node))
			continue;
		if (!err || READ_ONCE(tm.stopping))
			break;
		++tries;
		if (tries <= 3 || tries % 60 == 0)
			pr_warn("tessera: recovery of node %u failed (%d), retrying (try %u)\n",
				r->node, err, tries);
		msleep(1000);
	}
	if (err) {
		/* Its tokens stay held: better blocked than corrupt. */
		pr_err("tessera: recovery of node %u in %16phN failed: %d\n",
		       r->node, r->fs_id, err);
		kfree(r);
		return;
	}
	pr_info("tessera: journal of node %u in %16phN replayed, its tokens are released\n",
		r->node, r->fs_id);
done:
	tess_ctl_lock();
	tess_node_recovered(tm.node, r->fs_id, r->node);
	tess_run_actions();
	tess_ctl_unlock();
	/*
	 * Files the failed node had open after they were deleted are orphans
	 * nobody will close: free them now if this node mounts the file
	 * system (orphans still open elsewhere are skipped).
	 */
	if (has_slot) {
		struct tess_sb *s = tess_mount_get(r->fs_id);

		if (s) {
			tess_reclaim_orphans(s);
			tess_mount_put(s);
		}
	}
	kfree(r);
}

void tess_queue_recover(const struct tess_action *a)
{
	struct tess_recover *r = kzalloc(sizeof(*r), GFP_NOFS | __GFP_NOFAIL);

	lockdep_assert_held(&tm.lock);
	INIT_WORK(&r->work, tess_recover_work);
	memcpy(r->fs_id, a->fs_id, 16);
	r->node = a->from;
	r->rebooted = a->mode != 0;
	queue_work(tm.svc_wq, &r->work);
}

/* ---- token reports for a new token server (§15.2) ------------------------ */

struct tess_report {
	struct work_struct work;
	u32 from;
	u64 xid;
	u64 cursor;	/* the page asked for (§15.2) */
	u8 fs_id[16];
};

static void tess_report_work(struct work_struct *w)
{
	struct tess_report *r = container_of(w, struct tess_report, work);
	struct tess_sb *s = tess_mount_get(r->fs_id);

	if (s) {
		/* Mount lock before tm.lock, as everywhere. */
		tess_lock(s);
		tess_ctl_lock();
		tess_tok_all_lock(s);
		tess_fs_tok_report(s->fs, tm.node, r->from, r->xid, r->cursor);
		tess_tok_all_unlock(s);
		tess_run_actions();
		tess_ctl_unlock();
		tess_unlock(s);
		tess_mount_put(s);
	} else {
		tess_ctl_lock();
		tess_node_tok_report_none(tm.node, r->from, r->xid);
		tess_run_actions();
		tess_ctl_unlock();
	}
	kfree(r);
}

void tess_queue_report(const struct tess_action *a)
{
	struct tess_report *r = kzalloc(sizeof(*r), GFP_NOFS | __GFP_NOFAIL);

	lockdep_assert_held(&tm.lock);
	INIT_WORK(&r->work, tess_report_work);
	r->from = a->from;
	r->xid = a->xid;
	r->cursor = a->off;
	memcpy(r->fs_id, a->fs_id, 16);
	queue_work(tm.svc_wq, &r->work);
}
