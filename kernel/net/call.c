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
#define TESS_RETRY_MS 30000
/* A token held by a failed node is free once the node is declared failed
 * (failure_ms), its lease ran out (lease_ms) and its journal is replayed:
 * wait that long. */
#define TESS_RECOVERY_RETRY_MS 180000
#define TESS_RETRY_STEP_MS 100

static void call_init(struct tess_call *c, void *buf, size_t len)
{
	memset(c, 0, sizeof(*c));
	INIT_LIST_HEAD(&c->list);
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

struct tess_call *tess_call_rx_get(u64 cookie, size_t len)
{
	struct tess_call *c;

	lockdep_assert_held(&tm.lock);
	if (!cookie)
		return NULL;
	list_for_each_entry(c, &tm.calls, list) {
		if (c->cookie != cookie)
			continue;
		if (!c->buf || c->buf_len != len)
			return NULL;
		atomic_inc(&c->refs);
		return c;
	}
	return NULL;
}

/* Caller holds tm.lock. */
static void call_add(struct tess_call *c)
{
	lockdep_assert_held(&tm.lock);
	list_add_tail(&c->list, &tm.calls);
}

static int call_wait(struct tess_call *c)
{
	atomic64_inc(&tm.rpc_calls);
	if (!wait_for_completion_timeout(&c->done, c->timeout)) {
		mutex_lock(&tm.lock);
		if (!list_empty(&c->list)) {
			list_del_init(&c->list);
			c->status = -ETIMEDOUT;
			tess_node_cancel(tm.node, c->cookie);
			tess_tcp_cancel_call(c);
			tess_call_put(c);
		} else {
			tess_tcp_cancel_call(c);
		}
		mutex_unlock(&tm.lock);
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

/* Complete the waiter of a TESS_ACT_NSD_DONE or TESS_ACT_TOK_DONE. */
void tess_call_done(const struct tess_action *a)
{
	struct tess_call *c;

	lockdep_assert_held(&tm.lock);
	list_for_each_entry(c, &tm.calls, list) {
		if (c->cookie != a->cookie)
			continue;
		list_del_init(&c->list);
		c->status = a->status;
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
		return;
	}
}

/*
 * Start an NSD call: if `end` is set, `end(c)` runs asynchronously once the
 * call (and any zero-copy socket borrow) finishes; else wait with
 * tess_nsd_call_finish(c). Write CRC32C is computed outside tm.lock.
 */
int tess_nsd_call_async(struct tess_call *c, u32 server, const u8 nsd_id[16],
			u32 op, u64 off, void *buf, size_t len,
			void (*end)(struct tess_call *c), void *priv)
{
	bool read = op == TESS_SERVE_READ;
	bool write = op == TESS_SERVE_WRITE;
	u32 crc = write && len ? tess_crc_castagnoli(buf, len) : 0;
	int err;

	call_init(c, read ? buf : NULL, read ? len : 0);
	c->end = end;
	c->priv = priv;
	c->wbuf = write ? buf : NULL;
	c->wbuf_len = write ? len : 0;
	mutex_lock(&tm.lock);
	call_add(c);
	tm.write_tx_call = write ? c : NULL;
	err = tess_node_nsd_call(tm.node, c->cookie, server, nsd_id, op, off,
				 read ? NULL : buf, len, crc);
	if (err)
		list_del_init(&c->list);
	else
		tess_run_actions();
	tm.write_tx_call = NULL;
	mutex_unlock(&tm.lock);
	return err;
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

int tess_alloc_report_call(const u8 fs_id[16], const void *rep, size_t rep_len,
			   void *buf, size_t cap, size_t *len)
{
	struct tess_call c;
	int err;

	call_init(&c, buf, cap);
	c.var_len = true;
	mutex_lock(&tm.lock);
	call_add(&c);
	err = tess_node_alloc_report(tm.node, c.cookie, fs_id, rep, rep_len);
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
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
	mutex_lock(&tm.lock);
	call_add(&c);
	/* Required: `want`; desired: from its start on (§9.2). */
	err = tess_node_tok_acquire(tm.node, c.cookie, server, fs_id, key_type,
				    key_ino, mode, req.start, req.end, req.start,
				    U64_MAX);
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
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
	int err;

	call_init(&c, NULL, 0);
	c.timeout = TESS_ACQUIRE_TIMEOUT;
	mutex_lock(&tm.lock);
	call_add(&c);
	err = tess_node_tok_acquire_with(tm.node, c.cookie, server, fs_id,
					 key_type, key_ino, mode, x->type,
					 x->ino, x->mode, x->n);
	x->n = 0;
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
	if (!err)
		err = call_wait(&c);
	/* The extras granted (none if the call was cancelled). */
	mutex_lock(&tm.lock);
	x->n = tess_node_tok_extras(tm.node, c.cookie, x->type, x->ino,
				    x->mode, x->seq, TESS_TOK_EXTRA_MAX);
	mutex_unlock(&tm.lock);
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
	mutex_lock(&tm.lock);
	call_add(&c);
	err = tess_node_tok_acquire_ship(tm.node, c.cookie, 0, fs_id, key_type,
					 ino, mode);
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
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
	mutex_lock(&tm.lock);
	call_add(&c);
	err = tess_node_dir_call(tm.node, c.cookie, node, fs_id, op);
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
	if (!err)
		err = call_wait(&c);
	if (!err)
		err = tess_dir_reply_decode(buf, c.size, r);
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
	mutex_lock(&tm.lock);
	call_add(&c);
	err = tess_node_dir_call(tm.node, c.cookie, node, fs_id, op);
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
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
	mutex_lock(&tm.lock);
	call_add(&c);
	err = tess_node_plock(tm.node, c.cookie, fs_id, op, ino, owner, pid,
			      start, end, kind);
	if (err)
		list_del_init(&c.list);
	else
		tess_run_actions();
	mutex_unlock(&tm.lock);
	if (!err)
		err = call_wait(&c);
	*found = c.size != 0;
	return err;
}

/* ---- serving local disks to peers (§13.5) ------------------------------- */

struct tess_serve {
	struct work_struct work;
	u32 from;
	u64 xid;
	u32 op;
	u32 nsd;
	u64 off;
	u64 size;
	void *data;		/* a write's bytes, taken from the core */
	size_t len, cap;
};

static void tess_serve_work(struct work_struct *w)
{
	struct tess_serve *r = container_of(w, struct tess_serve, work);
	struct block_device *bdev = NULL;
	void *buf = NULL;
	size_t buf_len = 0;
	u64 size = 0;
	u32 crc = 0;
	bool member;
	int err = 0;

	/* NSD-server fencing (§14.5): nothing from a node that left the
	 * membership, even if its request was queued before. */
	mutex_lock(&tm.lock);
	member = tess_node_is_member(tm.node, r->from);
	mutex_unlock(&tm.lock);
	if (!member) {
		err = -EACCES;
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
		err = tess_bdev_rw(bdev, r->off, r->data, r->len, true);
		/* The reply reports the sectors written. */
		buf = r->data;
		buf_len = r->len;
		break;
	case TESS_SERVE_FLUSH:
		err = blkdev_issue_flush(bdev);
		break;
	case TESS_SERVE_INFO:
		size = bdev_nr_bytes(bdev);
		break;
	default:
		err = -EINVAL;
	}
out:
	up_read(&tm.served_sem);
reply:
	mutex_lock(&tm.lock);
	if (!err && r->op == TESS_SERVE_READ && buf_len) {
		tm.serve_tx_buf = buf;
		tm.serve_tx_cap = buf_len;
	}
	tess_node_serve_reply(tm.node, r->from, r->xid, r->op, err, buf,
			      err ? 0 : buf_len, size, crc);
	tess_run_actions();
	if (!err && r->op == TESS_SERVE_READ && buf_len) {
		buf = tm.serve_tx_buf;
		tm.serve_tx_buf = NULL;
		tm.serve_tx_cap = 0;
	}
	mutex_unlock(&tm.lock);
	if (buf == r->data)
		buf = NULL;
	else if (r->op == TESS_SERVE_READ)
		tess_buf_free(buf, buf_len);
	else
		kvfree(buf);
	if (r->data)
		tess_kfree(r->data, r->cap);
	kfree(r);
}

/* NSD requests of at most this many bytes go to the small queue. */
#define TESS_NSD_SMALL (64 << 10)

/*
 * Serve an NSD request from a peer (§13.5). A write's bytes are taken
 * from the core or direct socket receive, not copied: a 1 MiB copy under
 * tm.lock held up every other reply and request of the node. Reads and
 * writes go to the NSD queues, apart from revokes (svc_wq), small ones
 * apart from large ones (GPFS nsdMultiQueue: a 4 KiB read never waits
 * behind 1 MiB streams).
 */
void tess_queue_serve(const struct tess_action *a)
{
	struct tess_serve *r = kzalloc(sizeof(*r), GFP_NOFS);
	struct workqueue_struct *wq = tm.svc_wq;
	size_t wlen = a->len;

	lockdep_assert_held(&tm.lock);
	if (r && a->serve_op == TESS_SERVE_WRITE && a->size && !a->len &&
	    tm.rx_serve_buf) {
		r->data = tm.rx_serve_buf;
		r->cap = tm.rx_serve_cap;
		wlen = a->size;
		tm.rx_serve_buf = NULL;
		tm.rx_serve_cap = 0;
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
	r->from = a->from;
	r->xid = a->xid;
	r->op = a->serve_op;
	r->nsd = a->nsd;
	r->off = a->off;
	r->size = a->size;
	r->len = wlen;
	if (r->op == TESS_SERVE_READ || r->op == TESS_SERVE_WRITE)
		wq = max_t(u64, r->size, r->len) <= TESS_NSD_SMALL ?
			     tm.nsd_small_wq : tm.nsd_large_wq;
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

	mutex_lock(&tm.lock);
	tess_node_tok_revoke_busy(tm.node, r->req.from, r->req.xid);
	tess_run_actions();
	mutex_unlock(&tm.lock);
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
		mutex_lock(&tm.lock);
		if (refuse)
			tess_node_tok_revoke_refuse(tm.node, q->from, q->xid);
		else
			tess_node_tok_revoke_reply(tm.node, q->from, q->xid,
						   q->ticket, q->key_type,
						   q->key_ino, TESS_MODE_NL, 0);
		tess_run_actions();
		mutex_unlock(&tm.lock);
		revoke_free(r);
		return;
	}
	if (s) {
		tess_handle_revoke(s, q, &kept, &seq);
		tess_mount_put(s);
	}
	tess_revoke_at(q, "answering (node lock)");
	mutex_lock(&tm.lock);
	tess_node_tok_revoke_reply(tm.node, q->from, q->xid, q->ticket,
				   q->key_type, q->key_ino, kept, seq);
	tess_run_actions();
	mutex_unlock(&tm.lock);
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

static int recover_once(const u8 fs_id[16], u32 node)
{
	struct tess_sb *s;
	int err;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	mutex_init(&s->lock);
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
	tess_disks_close(s);
	tess_fs_free(s->fs);
	kfree(s);
	return err;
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
	if (!r->rebooted) {
		/* Fence (§14.4): the failed node may write until its lease
		 * runs out; add the longest leader overlap and I/O time. */
		u32 wait = READ_ONCE(tm.lease_ms);

		wait = (wait ? wait : 10000) + 4000;

		pr_info("tessera: node %u failed, recovering file system %16phN in %u ms\n",
			r->node, r->fs_id, wait);
		msleep(wait);
	}
	/*
	 * Until it works: a disk its journal needs may be up but unreachable
	 * (its server failed too, and declaring it down would have left
	 * blocks without a copy, §12.6). It answers once its node is back.
	 */
	while ((err = recover_once(r->fs_id, r->node)) && !READ_ONCE(tm.stopping)) {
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
	mutex_lock(&tm.lock);
	tess_node_recovered(tm.node, r->fs_id, r->node);
	tess_run_actions();
	mutex_unlock(&tm.lock);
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
		mutex_lock(&tm.lock);
		tess_fs_tok_report(s->fs, tm.node, r->from, r->xid, r->cursor);
		tess_run_actions();
		mutex_unlock(&tm.lock);
		tess_unlock(s);
		tess_mount_put(s);
	} else {
		mutex_lock(&tm.lock);
		tess_node_tok_report_none(tm.node, r->from, r->xid);
		tess_run_actions();
		mutex_unlock(&tm.lock);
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
