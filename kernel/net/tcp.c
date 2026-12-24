// SPDX-License-Identifier: GPL-2.0-only
/*
 * TCP transport (§13.2): kernel sockets executing the Rust core's
 * CONNECT/SEND/CLOSE actions and feeding received bytes back.
 *
 * Each connection has a connect, rx, tx and release work on tm.wq. Socket
 * callbacks only queue rx work. `dead` is set under tm.lock exactly once;
 * whoever sets it removes the connection from tm.conns and queues the
 * release work, which waits for the other works, flushes queued sends
 * (so a final Goodbye goes out), then frees the socket.
 */
#include <crypto/blake2s.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <linux/version.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/ipv6.h>

#include "../tessera.h"

/* Architecture-accelerated BLAKE2s-256 bulk digest (§20.2). */
static void tcp_hash_bulk(const void *buf, size_t len, u8 out[32])
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	struct blake2s_ctx ctx;
#else
	struct blake2s_state ctx;
#endif

	blake2s_init(&ctx, BLAKE2S_HASH_SIZE);
	blake2s_update(&ctx, buf, len);
	blake2s_final(&ctx, out);
}

#define TESS_RX_BUF (256 * 1024)
/* Frame-mode socket read size: batches pipelined small RPCs while leaving
 * almost all of a 1 MiB NSD bulk payload in socket buffers for direct RX. */
#define TESS_RX_HEAD (16 * 1024)
/*
 * Bytes queued for one peer beyond which it is treated as stuck: the
 * connection is closed (calls to the peer fail and are retried after the
 * reconnect) instead of queueing without bound.
 */
#define TESS_TXQ_MAX (256 << 20)
#define TESS_CONNECT_TIMEOUT (2 * HZ)

struct tess_txbuf {
	struct list_head list;
	size_t len;			/* left to send, from off */
	size_t off;
	u8 *data;			/* contiguous owned: tess_kfree(data, cap) */
	size_t data_len;		/* valid bytes in `data` (before optional tail) */
	size_t cap;
	/* Scatter-gather split frame (when !data): head, bulk, tail.
	 * When `data` is set and `tail_len > 0`, `tail[..tail_len]` carries
	 * the per-connection 16-byte MAC appended outside tm.lock. */
	u8 head[128];
	u8 tail[20];
	u16 head_len, tail_len;
	const u8 *bulk;
	size_t bulk_len, bulk_cap;
	struct tess_call *wcall;	/* borrowed write buffer, else owned bulk */
	/* Deferred fast-path NSD write sealing in `conn_tx` (§11.10, §20.2). */
	u64 prep_xid;
	u64 prep_epoch;
	u64 prep_off;
	u32 prep_op;
	u32 prep_len;
	u8 prep_nsd_id[16];
};

static void txbuf_free(struct tess_txbuf *b)
{
	if (b->data)
		tess_kfree(b->data, b->cap);
	else if (b->wcall)
		tess_call_put(b->wcall);
	else if (b->bulk)
		tess_buf_free((void *)b->bulk, b->bulk_cap);
	kfree(b);
}

struct tess_conn {
	struct hlist_node hnode;	/* tm.conns_ht, RCU-protected */
	struct rcu_head rcu;
	refcount_t refs;		/* 1 (conns_ht) + temporary lookups */
	u64 id;
	bool dead;			/* under tm.conns_lock */
	struct socket *sock;
	struct sockaddr_storage peer;	/* outgoing only (IPv4 or IPv6) */
	int peer_len;
	/* Per-connection framing & BLAKE2s TX MAC lock (§11.10): guarantees
	 * tx_seq order matches c->txq insertion order without tm.lock. */
	struct mutex tx_proto_lock;
	struct tess_tx_cipher *tx_cipher;
	bool has_auth;			/* set before tx_cipher/rx_cipher */
	/* Owned exclusively by rx_work once post-handshake ciphers detach. */
	struct tess_rx_cipher *rx_cipher;
	u64 last_recv_ns;		/* synced to tm.node on tick */
	spinlock_t txlock;
	struct list_head txq;		/* struct tess_txbuf, under txlock */
	struct list_head prep_q;	/* unsealed fast-path writes, under txlock */
	struct tess_call *prep_call;	/* call currently being hashed in conn_tx */
	size_t txq_bytes;		/* under txlock (txq + prep_q) */
	bool overflow;			/* TESS_TXQ_MAX hit: rx work fails it */
	struct work_struct connect_work, rx_work, tx_work, release_work;
	void (*old_data_ready)(struct sock *sk);
	void (*old_state_change)(struct sock *sk);
	void (*old_write_space)(struct sock *sk);
	u8 *rxbuf;
	size_t rx_off, rx_len;
	/* Direct socket-to-buffer bulk RX state (owned by rx_work). */
	u32 bulk_kind;
	bool bulk_fast;
	struct tess_call *rx_call;
	u8 *rx_srv_buf;
	u8 *rx_dst;
	struct tess_bulk_hasher *rx_hasher;
	size_t bulk_len, bulk_got;
	size_t tail_len, tail_got;
	u8 tailbuf[20];
};

static void (*listener_old_data_ready[TESS_MAX_LISTENERS])(struct sock *sk);

static void conn_put(struct tess_conn *c)
{
	if (refcount_dec_and_test(&c->refs))
		queue_work(tm.wq, &c->release_work);
}

/* Lockless RCU lookup returning a referenced connection (caller calls conn_put). */
static struct tess_conn *conn_find_get(u64 id)
{
	struct hlist_head *head = &tm.conns_ht[hash_64(id, TESS_CONN_BITS)];
	struct tess_conn *c;

	rcu_read_lock();
	hlist_for_each_entry_rcu(c, head, hnode) {
		if (c->id == id) {
			if (!refcount_inc_not_zero(&c->refs))
				c = NULL;
			rcu_read_unlock();
			return c;
		}
	}
	rcu_read_unlock();
	return NULL;
}

static bool conn_kill(struct tess_conn *c)
{
	bool killed = false;

	spin_lock(&tm.conns_lock);
	if (!c->dead) {
		c->dead = true;
		hlist_del_rcu(&c->hnode);
		killed = true;
	}
	spin_unlock(&tm.conns_lock);
	if (killed) {
		/*
		 * Barrier with fast-path senders (`tess_tcp_send_fast_nsd_req`):
		 * every caller that saw `!c->dead` already ran `call_add()`, so
		 * failing `c->id` here catches every fast-path NSD call on `c`.
		 */
		mutex_lock(&c->tx_proto_lock);
		mutex_unlock(&c->tx_proto_lock);
		spin_lock(&c->txlock);
		spin_unlock(&c->txlock);
		tess_call_fail_conn(c->id);
		conn_put(c);
	}
	return killed;
}

static void tess_sk_data_ready(struct sock *sk)
{
	struct tess_conn *c;

	read_lock_bh(&sk->sk_callback_lock);
	c = sk->sk_user_data;
	if (c)
		queue_work(tm.wq, &c->rx_work);
	read_unlock_bh(&sk->sk_callback_lock);
}

static void tess_sk_state_change(struct sock *sk)
{
	struct tess_conn *c;
	void (*old)(struct sock *sk) = NULL;

	read_lock_bh(&sk->sk_callback_lock);
	c = sk->sk_user_data;
	if (c) {
		old = c->old_state_change;
		/* rx work notices EOF/reset through recvmsg. */
		queue_work(tm.wq, &c->rx_work);
	}
	read_unlock_bh(&sk->sk_callback_lock);
	if (old)
		old(sk);
}

static void tess_sk_write_space(struct sock *sk)
{
	struct tess_conn *c;
	void (*old)(struct sock *sk) = NULL;

	read_lock_bh(&sk->sk_callback_lock);
	c = sk->sk_user_data;
	if (c) {
		old = c->old_write_space;
		queue_work(tm.wq, &c->tx_work);
	}
	read_unlock_bh(&sk->sk_callback_lock);
	if (old)
		old(sk);
}

static void conn_hook(struct tess_conn *c)
{
	struct sock *sk = c->sock->sk;

	sk->sk_allocation = GFP_NOFS;
	tcp_sock_set_nodelay(sk);
	write_lock_bh(&sk->sk_callback_lock);
	c->old_data_ready = sk->sk_data_ready;
	c->old_state_change = sk->sk_state_change;
	c->old_write_space = sk->sk_write_space;
	sk->sk_user_data = c;
	sk->sk_data_ready = tess_sk_data_ready;
	sk->sk_state_change = tess_sk_state_change;
	sk->sk_write_space = tess_sk_write_space;
	write_unlock_bh(&sk->sk_callback_lock);
}

static void conn_unhook(struct tess_conn *c)
{
	struct sock *sk = c->sock->sk;

	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_user_data == c) {
		sk->sk_user_data = NULL;
		sk->sk_data_ready = c->old_data_ready;
		sk->sk_state_change = c->old_state_change;
		sk->sk_write_space = c->old_write_space;
	}
	write_unlock_bh(&sk->sk_callback_lock);
}

/* The connection broke: tell the core unless we closed it ourselves. */
static void conn_failed(struct tess_conn *c)
{
	tess_ctl_lock();
	if (conn_kill(c)) {
		tess_node_closed(tm.node, c->id, ktime_get_ns());
		tess_run_actions();
		tess_view_refresh();
	}
	tess_ctl_unlock();
}

/* Detach post-handshake per-connection ciphers (under tm.lock). */
static void conn_try_detach_ciphers(struct tess_conn *c)
{
	struct tess_tx_cipher *tx = NULL;
	struct tess_rx_cipher *rx = NULL;

	lockdep_assert_held(&tm.lock);
	if (READ_ONCE(c->dead) || READ_ONCE(c->rx_cipher))
		return;
	if (!tess_node_detach_ciphers(tm.node, c->id, &tx, &rx))
		return;
	WRITE_ONCE(c->has_auth, tess_tx_cipher_has_auth(tx) != 0);
	mutex_lock(&c->tx_proto_lock);
	smp_store_release(&c->tx_cipher, tx);
	mutex_unlock(&c->tx_proto_lock);
	smp_store_release(&c->rx_cipher, rx);
	tess_view_refresh();
}

/* Enqueue an already-encoded & sealed frame onto `c` under `tx_proto_lock`. */
static int conn_enqueue_buf(struct tess_conn *c, u8 *data, size_t len,
			    size_t cap, const u8 *tail, size_t tail_len)
{
	size_t total = len + tail_len;
	struct tess_txbuf *b;

	if (READ_ONCE(c->txq_bytes) + total > TESS_TXQ_MAX) {
		if (!READ_ONCE(c->overflow)) {
			pr_warn("tessera: connection %llu: %zu bytes queued, peer not reading: closing it\n",
				c->id, READ_ONCE(c->txq_bytes));
			WRITE_ONCE(c->overflow, true);
			queue_work(tm.wq, &c->rx_work);
		}
		tess_kfree(data, cap);
		return -ENOBUFS;
	}
	b = kzalloc(sizeof(*b), GFP_NOFS);
	if (!b) {
		tess_kfree(data, cap);
		return -ENOMEM;
	}
	b->len = total;
	b->off = 0;
	b->data = data;
	b->data_len = len;
	b->cap = cap;
	if (tail_len) {
		memcpy(b->tail, tail, tail_len);
		b->tail_len = tail_len;
	}
	spin_lock(&c->txlock);
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += total;
	spin_unlock(&c->txlock);
	if (smp_load_acquire(&c->sock))
		queue_work(tm.wq, &c->tx_work);
	return 0;
}

/* Look up locally served NSD index in RCU view snapshot. Returns -ENOENT if absent. */
static int view_lookup_nsd(const u8 nsd_id[16], u64 req_epoch, u64 *view_epoch)
{
	struct tess_net_view *v;
	u32 i;
	int idx = -ENOENT;

	rcu_read_lock();
	v = rcu_dereference(tm.view);
	if (!v) {
		rcu_read_unlock();
		return -EAGAIN;
	}
	if (view_epoch)
		*view_epoch = v->epoch;
	if (req_epoch < v->epoch) {
		rcu_read_unlock();
		return -EAGAIN;
	}
	for (i = 0; i < v->n_served; i++) {
		if (!memcmp(v->served[i].nsd_id, nsd_id, 16)) {
			idx = (int)v->served[i].idx;
			break;
		}
	}
	rcu_read_unlock();
	return idx;
}

/* Send a fast-path reply frame sealed on `c->tx_cipher` (zero tm.lock). */
static void conn_send_fast_reply(struct tess_conn *c, u16 svc, u16 op,
				 u16 status, u64 xid, u64 epoch,
				 const u8 *body, size_t body_len)
{
	u8 *buf = NULL;
	size_t len = 0, cap = 0;
	int err;

	mutex_lock(&c->tx_proto_lock);
	if (c->tx_cipher) {
		err = tess_tx_cipher_build_frame(c->tx_cipher, 2, svc, op,
						 status, xid, epoch, body,
						 body_len, &buf, &len, &cap);
		if (!err && buf)
			conn_enqueue_buf(c, buf, len, cap, NULL, 0);
	}
	mutex_unlock(&c->tx_proto_lock);
}

/*
 * Dispatch a verified frame received on `c->rx_cipher` outside tm.lock:
 *   1. Fast-XID NSD reply -> O(1) calls_ht completion (0 tm.lock)
 *   2. NSD request        -> RCU view lookup + NSD workqueue (0 tm.lock)
 *   3. Single-shard Tok   -> percpu_down_read + tok_lock[shard] (0 tm.lock)
 *   4. Everything else    -> slow-path tess_ctl_lock() + tess_node_dispatch_verified
 */
static void conn_dispatch_fast(struct tess_conn *c, struct tess_fast_frame *f)
{
	u64 now_ns = ktime_get_ns();
	u64 v_epoch = 0;

	WRITE_ONCE(c->last_recv_ns, now_ns);
	tess_lease_self_fence(f->mem_epoch, true);

	/* 1. Fast-path NSD reply (NsdRead/Write/Flush/Info). */
	if (f->kind == 2 && f->service == 6 &&
	    (f->xid & TESS_FAST_XID_BIT) != 0) {
		u64 size = 0;
		int err = tess_nsd_decode_fast_reply(f->op, f->status, f->body,
						     f->body_len,
						     (u32)f->bulk_len, &size);
		u64 cookie = f->xid & ~TESS_FAST_XID_BIT;

		if (f->bulk) {
			tess_call_complete_fast(cookie, err, size, f->bulk,
						f->bulk_len, f->bulk_cap);
			f->bulk = NULL;
		} else {
			tess_call_complete_fast(cookie, err, size, NULL, 0, 0);
		}
		goto free_frame;
	}

	/* 2. Fast-path NSD request (Read/Write/Flush/Info). */
	if (f->kind == 1 && f->service == 6) {
		struct tess_fast_nsd_req nr;
		int err, nsd_idx;

		err = tess_nsd_decode_fast_req(f->op, f->body, f->body_len,
					       (u32)f->bulk_len, &nr);
		if (!err && nr.serve_op == TESS_SERVE_WRITE) {
			u32 crc = f->bulk_len ?
				  tess_crc_castagnoli(f->bulk, f->bulk_len) : 0;
			if (crc != nr.data_crc)
				err = -EIO;
		}
		if (!err) {
			nsd_idx = view_lookup_nsd(nr.nsd_id, f->mem_epoch,
						  &v_epoch);
			if (nsd_idx >= 0) {
				u8 *data = f->bulk;
				size_t dlen = f->bulk_len;
				size_t dcap = f->bulk_cap;

				f->bulk = NULL;
				tess_queue_serve_fast(f->src, f->xid, c->id,
						      f->mem_epoch,
						      nr.serve_op,
						      (u32)nsd_idx, nr.off,
						      nr.size, data, dlen,
						      dcap);
				goto free_frame;
			}
			if (nsd_idx == -ENOENT) {
				tess_tcp_send_fast_nsd_reply(c->id, f->xid,
							     v_epoch,
							     nr.serve_op,
							     -ENODEV, NULL, 0,
							     0, 0);
				goto free_frame;
			}
			/* StaleEpoch or no view yet: fall through to slow path. */
		}
	}

	/* 3. Fast-path 65-shard Token Server (TokAcquire / TokRelinquish / Plock). */
	if (f->kind == 1 && f->service == 2 &&
	    !READ_ONCE(tess_trace_tok_ino)) {
		int sid;
		bool epoch_ok = false;

		rcu_read_lock();
		{
			struct tess_net_view *v = rcu_dereference(tm.view);

			/* Fast path requires exact epoch match (a newer epoch
			 * means this node is view-behind and must not grant
			 * tokens on the fast path, §15.2) and a current view
			 * member as sender. */
			if (v && f->mem_epoch == v->epoch &&
			    (u64)atomic64_read(&tm.seen_epoch) <= v->epoch) {
				bool member = f->src == v->local;
				u32 i;

				for (i = 0; !member && i < v->n_peers; i++)
					if (v->peers[i].node == f->src)
						member = true;
				if (member) {
					v_epoch = v->epoch;
					epoch_ok = true;
				}
			}
		}
		rcu_read_unlock();

		if (epoch_ok) {
			sid = tess_tok_classify_fast(f->op, f->body,
						     f->body_len);
			if (sid >= 0 && sid < TESS_TOK_SHARDS) {
				u8 *rbuf = NULL;
				size_t rlen = 0, rcap = 0;
				u16 st;
				bool handled = false;

				down_read(&tm.tok_ctl_sem);
				mutex_lock(&tm.tok_lock[sid]);
				if (tm.tok_shards[sid]) {
					st = tess_tok_shard_handle_fast(
						tm.tok_shards[sid], f->op,
						f->src, v_epoch, f->body,
						f->body_len, &rbuf, &rlen,
						&rcap);
					handled = true;
				}
				mutex_unlock(&tm.tok_lock[sid]);
				up_read(&tm.tok_ctl_sem);

				if (handled) {
					conn_send_fast_reply(c, 2, f->op, st,
							     f->xid, v_epoch,
							     rbuf, rlen);
					if (rbuf)
						tess_kfree(rbuf, rcap);
					goto free_frame;
				}
			}
		}
	}

	/* 4. Control / slow path (Ping, Goodbye, Revoke, DirOp, StaleEpoch, etc.). */
	tess_ctl_lock();
	if (!READ_ONCE(c->dead)) {
		tess_node_dispatch_verified(tm.node, c->id, f, now_ns);
		tess_run_actions();
	}
	tess_ctl_unlock();

free_frame:
	if (f->body)
		tess_kfree(f->body, f->body_cap);
	if (f->bulk)
		tess_kfree(f->bulk, f->bulk_cap);
}

/*
 * Receive the bulk + trailer of an NSD read reply or write request straight
 * into `c->rx_dst` outside tm.lock, then compute hardware CRC32C outside
 * tm.lock and complete the frame in the core or directly on the fast path.
 * Returns 0 when finished, 1 on -EAGAIN, or negative when the connection died.
 */
static int conn_rx_bulk(struct tess_conn *c)
{
	struct tess_call *call;
	u8 *srv_buf;
	u8 digest[32];
	const u8 *digest_p = NULL;
	size_t blen, tlen, take;
	bool has_buf, fast;
	u32 crc;

	if (c->bulk_got < c->bulk_len && c->rx_len) {
		take = min(c->rx_len, c->bulk_len - c->bulk_got);
		if (c->rx_dst)
			memcpy(c->rx_dst + c->bulk_got, c->rxbuf + c->rx_off,
			       take);
		else if (c->rx_hasher)
			tess_bulk_hasher_update(c->rx_hasher,
						c->rxbuf + c->rx_off, take);
		c->bulk_got += take;
		c->rx_off += take;
		c->rx_len -= take;
	}
	if (c->bulk_got == c->bulk_len && c->tail_got < c->tail_len &&
	    c->rx_len) {
		take = min(c->rx_len, c->tail_len - c->tail_got);
		memcpy(c->tailbuf + c->tail_got, c->rxbuf + c->rx_off, take);
		c->tail_got += take;
		c->rx_off += take;
		c->rx_len -= take;
	}

	while (c->bulk_got < c->bulk_len || c->tail_got < c->tail_len) {
		struct kvec iov[2];
		struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
		size_t want;
		int niov = 0, n;

		if (!c->sock || READ_ONCE(c->dead))
			return -ESHUTDOWN;
		if (READ_ONCE(c->overflow) || READ_ONCE(tm.poisoned)) {
			conn_failed(c);
			return -ESHUTDOWN;
		}
		if (c->bulk_got < c->bulk_len) {
			if (c->rx_dst) {
				iov[niov++] = (struct kvec){
					.iov_base = c->rx_dst + c->bulk_got,
					.iov_len = c->bulk_len - c->bulk_got,
				};
				want = iov[0].iov_len;
				if (c->tail_len) {
					iov[niov++] = (struct kvec){
						.iov_base = c->tailbuf,
						.iov_len = c->tail_len,
					};
					want += c->tail_len;
				}
			} else {
				want = min_t(size_t, c->bulk_len - c->bulk_got,
					     TESS_RX_BUF);
				iov[niov++] = (struct kvec){
					.iov_base = c->rxbuf,
					.iov_len = want,
				};
			}
		} else {
			want = c->tail_len - c->tail_got;
			iov[niov++] = (struct kvec){
				.iov_base = c->tailbuf + c->tail_got,
				.iov_len = want,
			};
		}
		n = kernel_recvmsg(c->sock, &msg, iov, niov, want, MSG_DONTWAIT);
		if (n == -EAGAIN)
			return 1;
		if (n <= 0) {
			conn_failed(c);
			return -ESHUTDOWN;
		}
		take = min_t(size_t, n, c->bulk_len - c->bulk_got);
		if (!c->rx_dst && take && c->rx_hasher)
			tess_bulk_hasher_update(c->rx_hasher, c->rxbuf, take);
		c->bulk_got += take;
		c->tail_got += (size_t)n - take;
	}

	/* Checksum and bulk MAC digest outside tm.lock (§20.2). */
	crc = c->rx_dst ? tess_crc_castagnoli(c->rx_dst, c->bulk_len) : 0;
	if (c->rx_dst && c->bulk_len &&
	    (!c->bulk_fast || READ_ONCE(c->has_auth))) {
		tcp_hash_bulk(c->rx_dst, c->bulk_len, digest);
		digest_p = digest;
	} else if (c->rx_hasher) {
		tess_bulk_hasher_finish(c->rx_hasher, digest);
		c->rx_hasher = NULL;
		digest_p = digest;
	}
	call = c->rx_call;
	srv_buf = c->rx_srv_buf;
	has_buf = c->rx_dst != NULL;
	blen = c->bulk_len;
	tlen = c->tail_len;
	fast = c->bulk_fast;
	WRITE_ONCE(c->rx_call, NULL);
	c->rx_srv_buf = NULL;
	c->rx_dst = NULL;
	c->bulk_kind = TESS_RX_NONE;
	c->bulk_fast = false;

	if (fast) {
		struct tess_fast_bulk_done bd;
		int err;

		err = tess_rx_cipher_finish_bulk(c->rx_cipher, crc,
						 has_buf ? 1 : 0, digest_p,
						 c->tailbuf, tlen, &bd);
		if (err) {
			if (srv_buf)
				tess_buf_free(srv_buf, blen);
			if (call)
				tess_call_put(call);
			conn_failed(c);
			return -ESHUTDOWN;
		}
		WRITE_ONCE(c->last_recv_ns, ktime_get_ns());
		tess_lease_self_fence(bd.mem_epoch, true);
		if (bd.kind == 1) {
			u64 cookie = bd.xid & ~TESS_FAST_XID_BIT;

			tess_call_complete_fast(cookie, bd.status, bd.size,
						NULL, 0, 0);
		} else if (bd.kind == 2) {
			u64 v_epoch = 0;

			if (bd.status) {
				tess_tcp_send_fast_nsd_reply(c->id, bd.xid, 0,
							     TESS_SERVE_WRITE,
							     bd.status, NULL, 0,
							     0, 0);
			} else {
				int nsd_idx = view_lookup_nsd(bd.nsd_id,
							      bd.mem_epoch,
							      &v_epoch);
				if (nsd_idx >= 0) {
					tess_queue_serve_fast(bd.from, bd.xid,
							      c->id,
							      bd.mem_epoch,
							      TESS_SERVE_WRITE,
							      (u32)nsd_idx,
							      bd.off, bd.size,
							      srv_buf, blen,
							      blen);
					srv_buf = NULL;
				} else {
					tess_tcp_send_fast_nsd_reply(
						c->id, bd.xid, v_epoch,
						TESS_SERVE_WRITE,
						nsd_idx == -ENOENT ? -ENODEV :
								     -EAGAIN,
						NULL, 0, 0, 0);
				}
			}
		}
		if (srv_buf)
			tess_buf_free(srv_buf, blen);
		if (call)
			tess_call_put(call);
		return 0;
	}

	tess_ctl_lock();
	if (!READ_ONCE(c->dead)) {
		struct tess_action_ctx ctx = {
			.rx_serve_buf = srv_buf,
			.rx_serve_cap = srv_buf ? blen : 0,
		};

		srv_buf = NULL;
		tess_node_recv_finish_bulk(tm.node, c->id, crc,
					   has_buf ? 1 : 0, digest_p,
					   c->tailbuf, tlen, ktime_get_ns());
		tess_run_actions_ctx(&ctx);
		conn_try_detach_ciphers(c);
		srv_buf = ctx.rx_serve_buf;
	}
	tess_ctl_unlock();

	if (srv_buf)
		tess_buf_free(srv_buf, blen);
	if (call)
		tess_call_put(call);
	return 0;
}

static void conn_rx(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, rx_work);

	for (;;) {
		struct tess_rx_direct dir = { .kind = TESS_RX_NONE };
		struct tess_rx_cipher *rx_c;
		size_t used;
		bool fast_dir = false;

		if (!c->sock || READ_ONCE(c->dead))
			return;
		/* Poisoned (§15.6): no message reaches the Rust core. */
		if (READ_ONCE(c->overflow) || READ_ONCE(tm.poisoned)) {
			conn_failed(c);
			return;
		}
		if (c->bulk_kind != TESS_RX_NONE) {
			if (conn_rx_bulk(c))
				return;
			continue;
		}
		if (!c->rx_len) {
			struct kvec iov = { .iov_base = c->rxbuf,
					    .iov_len = TESS_RX_HEAD };
			struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
			int n;

			n = kernel_recvmsg(c->sock, &msg, &iov, 1, iov.iov_len,
					   MSG_DONTWAIT);
			if (n == -EAGAIN)
				return;
			if (n <= 0) {
				conn_failed(c);
				return;
			}
			c->rx_off = 0;
			c->rx_len = n;
		}
		rx_c = smp_load_acquire(&c->rx_cipher);
		if (rx_c) {
			struct tess_fast_frame f;
			u64 v_epoch = 0;
			ssize_t r;

			rcu_read_lock();
			{
				struct tess_net_view *v = rcu_dereference(tm.view);

				if (v)
					v_epoch = v->epoch;
			}
			rcu_read_unlock();

			r = tess_rx_cipher_step(rx_c, c->rxbuf + c->rx_off,
						c->rx_len, v_epoch,
						TESS_FAST_XID_BIT, &f, &dir);
			if (r < 0) {
				conn_failed(c);
				return;
			}
			used = (size_t)r;
			if (used >= c->rx_len) {
				c->rx_off = 0;
				c->rx_len = 0;
			} else {
				c->rx_off += used;
				c->rx_len -= used;
			}
			if (f.step == TESS_FAST_FRAME) {
				conn_dispatch_fast(c, &f);
				continue;
			}
			if (f.step == TESS_FAST_DIRECT) {
				fast_dir = true;
				goto start_direct;
			}
			continue;
		}

		tess_ctl_lock();
		if (READ_ONCE(c->dead)) {
			tess_ctl_unlock();
			return;
		}
		used = tess_node_recv_step(tm.node, c->id,
					   c->rxbuf + c->rx_off, c->rx_len,
					   ktime_get_ns(), &dir);
		tess_run_actions();
		conn_try_detach_ciphers(c);
		tess_ctl_unlock();

		if (used >= c->rx_len) {
			c->rx_off = 0;
			c->rx_len = 0;
		} else {
			c->rx_off += used;
			c->rx_len -= used;
		}

start_direct:
		if (!READ_ONCE(c->dead) && dir.kind == TESS_RX_CALL) {
			struct tess_call *call = tess_call_rx_get(dir.cookie,
								  dir.bulk_len,
								  &c->rx_call);

			c->rx_dst = call ? call->buf : NULL;
		}
		if (dir.kind != TESS_RX_NONE) {
			if (dir.kind == TESS_RX_SERVE) {
				c->rx_srv_buf = tess_buf_alloc(dir.bulk_len,
							       GFP_NOFS);
				c->rx_dst = c->rx_srv_buf;
			}
			if (!c->rx_dst && dir.bulk_len)
				c->rx_hasher = tess_bulk_hasher_new();
			c->bulk_kind = dir.kind;
			c->bulk_fast = fast_dir;
			c->bulk_len = dir.bulk_len;
			c->bulk_got = 0;
			c->tail_len = dir.tail_len;
			c->tail_got = 0;
			if (conn_rx_bulk(c))
				return;
		}
	}
}

/*
 * Send queued buffers; returns 0 when `txq` is empty, 1 on -EAGAIN (socket
 * send buffer full), or -1 if the socket failed.
 */
static int conn_flush(struct tess_conn *c, bool block)
{
	for (;;) {
		struct tess_txbuf *b;
		struct kvec iov[3];
		struct msghdr msg = { .msg_flags = block ? 0 : MSG_DONTWAIT };
		int niov = 0, n;

		spin_lock(&c->txlock);
		b = list_first_entry_or_null(&c->txq, struct tess_txbuf, list);
		spin_unlock(&c->txlock);
		if (!b)
			return 0;
		if (b->data) {
			size_t pos = b->off;

			if (pos < b->data_len) {
				iov[niov++] = (struct kvec){
					.iov_base = b->data + pos,
					.iov_len = b->data_len - pos,
				};
				pos = 0;
			} else {
				pos -= b->data_len;
			}
			if (pos < b->tail_len) {
				iov[niov++] = (struct kvec){
					.iov_base = b->tail + pos,
					.iov_len = b->tail_len - pos,
				};
			}
		} else {
			size_t pos = b->off;

			if (pos < b->head_len) {
				iov[niov++] = (struct kvec){
					.iov_base = b->head + pos,
					.iov_len = b->head_len - pos,
				};
				pos = 0;
			} else {
				pos -= b->head_len;
			}
			if (pos < b->bulk_len) {
				iov[niov++] = (struct kvec){
					.iov_base = (void *)(b->bulk + pos),
					.iov_len = b->bulk_len - pos,
				};
				pos = 0;
			} else {
				pos -= b->bulk_len;
			}
			if (pos < b->tail_len) {
				iov[niov++] = (struct kvec){
					.iov_base = b->tail + pos,
					.iov_len = b->tail_len - pos,
				};
			}
		}
		n = kernel_sendmsg(c->sock, &msg, iov, niov, b->len);
		if (n == -EAGAIN)
			return 1;	/* write_space requeues us */
		if (n < 0)
			return -1;
		if (n < b->len) {
			b->off += n;
			b->len -= n;
			spin_lock(&c->txlock);
			c->txq_bytes -= n;
			spin_unlock(&c->txlock);
			continue;
		}
		spin_lock(&c->txlock);
		list_del(&b->list);
		c->txq_bytes -= b->len;
		spin_unlock(&c->txlock);
		txbuf_free(b);
	}
}

/*
 * Pop one deferred fast-path NSD write from `c->prep_q`, compute its CRC32C
 * and BLAKE2s-256 bulk digest outside all locks, seal it under `tx_proto_lock`,
 * and append it to `c->txq`. Returns 1 if one buffer was queued, 0 if `prep_q`
 * was empty, or -1 on error / dead connection.
 */
static int conn_prep_one(struct tess_conn *c)
{
	struct tess_txbuf *b;
	u8 digest[32];
	const u8 *digest_p = NULL;
	size_t hlen = 0, tlen = 0;
	u32 crc;
	int r;

	spin_lock(&c->txlock);
	b = list_first_entry_or_null(&c->prep_q, struct tess_txbuf, list);
	if (b) {
		list_del_init(&b->list);
		c->prep_call = b->wcall;
	}
	spin_unlock(&c->txlock);
	if (!b)
		return 0;

	crc = tess_crc_castagnoli(b->bulk, b->prep_len);
	if (READ_ONCE(c->has_auth)) {
		tcp_hash_bulk(b->bulk, b->prep_len, digest);
		digest_p = digest;
	}

	mutex_lock(&c->tx_proto_lock);
	if (READ_ONCE(c->dead) || !c->tx_cipher) {
		mutex_unlock(&c->tx_proto_lock);
		goto abort;
	}
	if (!digest_p && tess_tx_cipher_has_auth(c->tx_cipher)) {
		tcp_hash_bulk(b->bulk, b->prep_len, digest);
		digest_p = digest;
	}
	r = tess_tx_cipher_build_nsd_req(c->tx_cipher, b->prep_xid,
					 b->prep_epoch, b->prep_op,
					 b->prep_nsd_id, b->prep_off,
					 b->prep_len, crc, digest_p, b->head,
					 &hlen, b->tail, &tlen);
	if (r < 0) {
		mutex_unlock(&c->tx_proto_lock);
		goto abort;
	}
	b->head_len = hlen;
	b->tail_len = tlen;
	b->len = hlen + b->bulk_len + tlen;
	spin_lock(&c->txlock);
	c->prep_call = NULL;
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += hlen + tlen;
	spin_unlock(&c->txlock);
	mutex_unlock(&c->tx_proto_lock);
	return 1;

abort:
	spin_lock(&c->txlock);
	c->prep_call = NULL;
	c->txq_bytes -= b->prep_len;
	spin_unlock(&c->txlock);
	txbuf_free(b);
	return -1;
}

static void conn_tx(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, tx_work);

	for (;;) {
		int r;

		if (!c->sock || READ_ONCE(c->dead))
			return;
		r = conn_flush(c, false);
		if (r < 0) {
			conn_failed(c);
			return;
		}
		if (r > 0)
			return;
		r = conn_prep_one(c);
		if (r == 0)
			return;
		if (r < 0) {
			if (!READ_ONCE(c->dead))
				conn_failed(c);
			return;
		}
	}
}

static void conn_connect(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, connect_work);
	struct socket *sock;
	int err;

	err = sock_create_kern(&init_net, c->peer.ss_family, SOCK_STREAM,
			       IPPROTO_TCP, &sock);
	if (err) {
		conn_failed(c);
		return;
	}
	sock->sk->sk_sndtimeo = TESS_CONNECT_TIMEOUT;
	err = kernel_connect(sock, (struct sockaddr_unsized *)&c->peer,
			     c->peer_len, 0);
	if (err) {
		sock_release(sock);
		conn_failed(c);
		return;
	}
	sock->sk->sk_sndtimeo = MAX_SCHEDULE_TIMEOUT;
	tess_ctl_lock();
	smp_store_release(&c->sock, sock);
	if (!READ_ONCE(c->dead)) {
		conn_hook(c);
		tess_node_connected(tm.node, c->id, ktime_get_ns());
		tess_run_actions();
	}
	tess_ctl_unlock();
	queue_work(tm.wq, &c->rx_work);
	queue_work(tm.wq, &c->tx_work);
}

static void conn_release(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, release_work);
	struct tess_txbuf *b, *tmp;

	cancel_work_sync(&c->connect_work);
	if (c->sock)
		conn_unhook(c);
	cancel_work_sync(&c->rx_work);
	cancel_work_sync(&c->tx_work);
	if (c->sock) {
		/* Best effort: a pending Goodbye should reach the peer, unless
		 * the peer wedged or a borrowed call timed out. */
		if (!READ_ONCE(c->overflow)) {
			c->sock->sk->sk_sndtimeo = HZ;
			conn_flush(c, true);
		}
		kernel_sock_shutdown(c->sock, SHUT_RDWR);
		sock_release(c->sock);
	}
	if (c->rx_srv_buf)
		tess_buf_free(c->rx_srv_buf, c->bulk_len);
	if (c->rx_call)
		tess_call_put(c->rx_call);
	tess_bulk_hasher_free(c->rx_hasher);
	tess_tx_cipher_free(c->tx_cipher);
	tess_rx_cipher_free(c->rx_cipher);
	list_for_each_entry_safe(b, tmp, &c->txq, list)
		txbuf_free(b);
	list_for_each_entry_safe(b, tmp, &c->prep_q, list)
		txbuf_free(b);
	kvfree(c->rxbuf);
	kfree_rcu(c, rcu);
}

static struct tess_conn *conn_alloc(u64 id)
{
	struct tess_conn *c = kzalloc(sizeof(*c), GFP_KERNEL);

	if (!c)
		return NULL;
	c->rxbuf = kvmalloc(TESS_RX_BUF, GFP_KERNEL);
	if (!c->rxbuf) {
		kfree(c);
		return NULL;
	}
	INIT_HLIST_NODE(&c->hnode);
	refcount_set(&c->refs, 1);
	c->id = id;
	mutex_init(&c->tx_proto_lock);
	spin_lock_init(&c->txlock);
	INIT_LIST_HEAD(&c->txq);
	INIT_LIST_HEAD(&c->prep_q);
	INIT_WORK(&c->connect_work, conn_connect);
	INIT_WORK(&c->rx_work, conn_rx);
	INIT_WORK(&c->tx_work, conn_tx);
	INIT_WORK(&c->release_work, conn_release);
	return c;
}

static void conn_insert(struct tess_conn *c)
{
	spin_lock(&tm.conns_lock);
	hlist_add_head_rcu(&c->hnode,
			   &tm.conns_ht[hash_64(c->id, TESS_CONN_BITS)]);
	spin_unlock(&tm.conns_lock);
}

int tess_tcp_connect(u64 id, u8 family, const u8 addr[16], u16 port)
{
	struct tess_conn *c = conn_alloc(id);

	if (!c)
		return -ENOMEM;
	memset(&c->peer, 0, sizeof(c->peer));
	if (family == 6) {
		struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&c->peer;

		a6->sin6_family = AF_INET6;
		a6->sin6_port = htons(port);
		memcpy(&a6->sin6_addr, addr, 16);
		c->peer_len = sizeof(*a6);
	} else {
		struct sockaddr_in *a4 = (struct sockaddr_in *)&c->peer;

		a4->sin_family = AF_INET;
		a4->sin_port = htons(port);
		memcpy(&a4->sin_addr.s_addr, addr, 4);
		c->peer_len = sizeof(*a4);
	}
	conn_insert(c);
	queue_work(tm.wq, &c->connect_work);
	return 0;
}

int tess_tcp_send(u64 id, u8 *data, size_t len, size_t cap)
{
	struct tess_conn *c = conn_find_get(id);
	u8 mac[16];
	size_t tail_len = 0;
	int err;

	if (!c) {
		tess_kfree(data, cap);
		return -ENOTCONN;
	}
	mutex_lock(&c->tx_proto_lock);
	if (c->tx_cipher) {
		int r = tess_tx_cipher_seal_raw(c->tx_cipher, data, len, mac);

		if (r < 0) {
			mutex_unlock(&c->tx_proto_lock);
			conn_put(c);
			tess_kfree(data, cap);
			return r;
		}
		if (r == 1)
			tail_len = sizeof(mac);
	}
	err = conn_enqueue_buf(c, data, len, cap, mac, tail_len);
	mutex_unlock(&c->tx_proto_lock);
	conn_put(c);
	return err;
}

int tess_tcp_send_split(u64 id, const u8 *head, size_t head_len,
			const void *bulk, size_t bulk_len, size_t bulk_cap,
			struct tess_call *wcall, const u8 *tail,
			size_t tail_len)
{
	struct tess_conn *c = conn_find_get(id);
	struct tess_txbuf *b;
	u8 digest[32];
	const u8 *digest_p = NULL;
	size_t total;

	if (!c || head_len > sizeof(b->head) || tail_len > sizeof(b->tail)) {
		if (c)
			conn_put(c);
		if (!wcall && bulk)
			tess_buf_free((void *)bulk, bulk_cap);
		return c ? -EINVAL : -ENOTCONN;
	}
	b = kzalloc(sizeof(*b), GFP_NOFS);
	if (!b) {
		conn_put(c);
		if (!wcall && bulk)
			tess_buf_free((void *)bulk, bulk_cap);
		return -ENOMEM;
	}
	memcpy(b->head, head, head_len);
	if (tail_len)
		memcpy(b->tail, tail, tail_len);
	b->head_len = head_len;
	b->bulk = bulk;
	b->bulk_len = bulk_len;
	b->bulk_cap = bulk_cap;
	b->wcall = wcall;

	if (bulk && bulk_len && READ_ONCE(c->has_auth)) {
		tcp_hash_bulk(bulk, bulk_len, digest);
		digest_p = digest;
	}

	mutex_lock(&c->tx_proto_lock);
	if (c->tx_cipher) {
		size_t tl = tail_len;
		int r;

		if (!digest_p && bulk && bulk_len &&
		    tess_tx_cipher_has_auth(c->tx_cipher)) {
			tcp_hash_bulk(bulk, bulk_len, digest);
			digest_p = digest;
		}
		r = tess_tx_cipher_seal_split(c->tx_cipher, b->head, head_len,
					      digest_p, b->tail, &tl);
		if (r < 0) {
			mutex_unlock(&c->tx_proto_lock);
			kfree(b);
			conn_put(c);
			if (!wcall && bulk)
				tess_buf_free((void *)bulk, bulk_cap);
			return r;
		}
		tail_len = tl;
	}
	total = head_len + bulk_len + tail_len;
	if (READ_ONCE(c->txq_bytes) + total > TESS_TXQ_MAX) {
		mutex_unlock(&c->tx_proto_lock);
		if (!READ_ONCE(c->overflow)) {
			pr_warn("tessera: connection %llu: %zu bytes queued, peer not reading: closing it\n",
				id, READ_ONCE(c->txq_bytes));
			WRITE_ONCE(c->overflow, true);
			queue_work(tm.wq, &c->rx_work);
		}
		kfree(b);
		conn_put(c);
		if (!wcall && bulk)
			tess_buf_free((void *)bulk, bulk_cap);
		return -ENOBUFS;
	}
	b->tail_len = tail_len;
	b->len = total;
	if (wcall)
		atomic_inc(&wcall->refs);
	spin_lock(&c->txlock);
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += total;
	spin_unlock(&c->txlock);
	mutex_unlock(&c->tx_proto_lock);
	if (smp_load_acquire(&c->sock))
		queue_work(tm.wq, &c->tx_work);
	conn_put(c);
	return 0;
}

/*
 * Fast-path lockless NSD request send (zero tm.lock, §11.10, §13.5).
 * Returns 0 on success, -EAGAIN if the connection is not fast-ready (caller
 * falls back to slow path), or another negative errno.
 */
int tess_tcp_send_fast_nsd_req(u64 conn_id, u64 xid, u64 epoch, u32 op,
			       const u8 nsd_id[16], u64 off,
			       struct tess_call *call, u32 len, u32 crc)
{
	struct tess_conn *c = conn_find_get(conn_id);
	struct tess_txbuf *b;
	size_t hlen = 0, tlen = 0, blen = 0, total;
	int r;

	if (!c)
		return -EAGAIN;
	b = kzalloc(sizeof(*b), GFP_NOFS);
	if (!b) {
		conn_put(c);
		return -ENOMEM;
	}
	if (op == TESS_SERVE_WRITE && call && call->wbuf && len) {
		/* Defer CRC32C, BLAKE2s bulk digest, and sealing to `conn_tx`
		 * so single-threaded submitters scale across aux connections. */
		b->bulk = call->wbuf;
		b->bulk_len = len;
		b->wcall = call;
		b->prep_xid = xid;
		b->prep_epoch = epoch;
		b->prep_off = off;
		b->prep_op = op;
		b->prep_len = len;
		memcpy(b->prep_nsd_id, nsd_id, 16);

		spin_lock(&c->txlock);
		if (READ_ONCE(c->dead) || !smp_load_acquire(&c->tx_cipher)) {
			spin_unlock(&c->txlock);
			kfree(b);
			conn_put(c);
			return -EAGAIN;
		}
		if (c->txq_bytes + len > TESS_TXQ_MAX) {
			spin_unlock(&c->txlock);
			if (!READ_ONCE(c->overflow)) {
				WRITE_ONCE(c->overflow, true);
				queue_work(tm.wq, &c->rx_work);
			}
			kfree(b);
			conn_put(c);
			return -ENOBUFS;
		}
		atomic_inc(&call->refs);
		list_add_tail(&b->list, &c->prep_q);
		c->txq_bytes += len;
		spin_unlock(&c->txlock);
		if (smp_load_acquire(&c->sock))
			queue_work(tm.wq, &c->tx_work);
		conn_put(c);
		return 0;
	}
	mutex_lock(&c->tx_proto_lock);
	if (READ_ONCE(c->dead) || !c->tx_cipher) {
		mutex_unlock(&c->tx_proto_lock);
		kfree(b);
		conn_put(c);
		return -EAGAIN;
	}
	r = tess_tx_cipher_build_nsd_req(c->tx_cipher, xid, epoch, op, nsd_id,
					 off, len, crc, NULL, b->head,
					 &hlen, b->tail, &tlen);
	if (r < 0) {
		mutex_unlock(&c->tx_proto_lock);
		kfree(b);
		conn_put(c);
		return r;
	}
	if (r == 1 && call && call->wbuf && len) {
		b->bulk = call->wbuf;
		b->bulk_len = len;
		b->wcall = call;
		blen = len;
	}
	total = hlen + blen + tlen;
	if (READ_ONCE(c->txq_bytes) + total > TESS_TXQ_MAX) {
		mutex_unlock(&c->tx_proto_lock);
		if (!READ_ONCE(c->overflow)) {
			WRITE_ONCE(c->overflow, true);
			queue_work(tm.wq, &c->rx_work);
		}
		kfree(b);
		conn_put(c);
		return -ENOBUFS;
	}
	b->head_len = hlen;
	b->tail_len = tlen;
	b->len = total;
	if (b->wcall)
		atomic_inc(&b->wcall->refs);
	spin_lock(&c->txlock);
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += total;
	spin_unlock(&c->txlock);
	mutex_unlock(&c->tx_proto_lock);
	if (smp_load_acquire(&c->sock))
		queue_work(tm.wq, &c->tx_work);
	conn_put(c);
	return 0;
}

/*
 * Fast-path lockless NSD serve reply send (zero tm.lock, §11.10, §13.5).
 * On success (`0`), ownership of `buf` (for TESS_SERVE_READ with len > 0 and
 * status == 0) transfers to the TX queue; on failure (`< 0`), caller retains it.
 */
int tess_tcp_send_fast_nsd_reply(u64 conn_id, u64 xid, u64 epoch, u32 op,
				 int status, void *buf, u32 len, u64 size,
				 u32 crc)
{
	struct tess_conn *c = conn_find_get(conn_id);
	struct tess_txbuf *b;
	u8 digest[32];
	const u8 *digest_p = NULL;
	size_t hlen = 0, tlen = 0, blen = 0, total;
	int r;

	if (!c)
		return -EAGAIN;
	b = kzalloc(sizeof(*b), GFP_NOFS);
	if (!b) {
		conn_put(c);
		return -ENOMEM;
	}
	if (status == 0 && op == TESS_SERVE_READ && buf && len &&
	    READ_ONCE(c->has_auth)) {
		tcp_hash_bulk(buf, len, digest);
		digest_p = digest;
	}
	mutex_lock(&c->tx_proto_lock);
	if (READ_ONCE(c->dead) || !c->tx_cipher) {
		mutex_unlock(&c->tx_proto_lock);
		kfree(b);
		conn_put(c);
		return -EAGAIN;
	}
	if (!digest_p && status == 0 && op == TESS_SERVE_READ && buf && len &&
	    tess_tx_cipher_has_auth(c->tx_cipher)) {
		tcp_hash_bulk(buf, len, digest);
		digest_p = digest;
	}
	r = tess_tx_cipher_build_nsd_reply(c->tx_cipher, xid, epoch, op, status,
					   len, size, crc, digest_p, b->head,
					   &hlen, b->tail, &tlen);
	if (r < 0) {
		mutex_unlock(&c->tx_proto_lock);
		kfree(b);
		conn_put(c);
		return r;
	}
	if (r == 1 && buf && len) {
		b->bulk = buf;
		b->bulk_len = len;
		b->bulk_cap = len;
		blen = len;
	}
	total = hlen + blen + tlen;
	if (READ_ONCE(c->txq_bytes) + total > TESS_TXQ_MAX) {
		mutex_unlock(&c->tx_proto_lock);
		if (!READ_ONCE(c->overflow)) {
			WRITE_ONCE(c->overflow, true);
			queue_work(tm.wq, &c->rx_work);
		}
		kfree(b);
		conn_put(c);
		return -ENOBUFS;
	}
	b->head_len = hlen;
	b->tail_len = tlen;
	b->len = total;
	spin_lock(&c->txlock);
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += total;
	spin_unlock(&c->txlock);
	mutex_unlock(&c->tx_proto_lock);
	if (smp_load_acquire(&c->sock))
		queue_work(tm.wq, &c->tx_work);
	conn_put(c);
	return 0;
}

/* Sync fast-path RX liveness timestamps and seen_epoch into tm.node on tick. */
void tess_tcp_sync_liveness(void)
{
	u64 seen = (u64)atomic64_read(&tm.seen_epoch);
	unsigned int i;

	lockdep_assert_held(&tm.lock);
	rcu_read_lock();
	for (i = 0; i < TESS_CONN_BUCKETS; i++) {
		struct tess_conn *c;

		hlist_for_each_entry_rcu(c, &tm.conns_ht[i], hnode) {
			u64 ts = READ_ONCE(c->last_recv_ns);

			if (ts)
				tess_node_touch_conn(tm.node, c->id, ts, seen);
		}
	}
	rcu_read_unlock();
}

/*
 * A call timed out while a connection may still borrow its buffer (rx_call
 * or a queued wcall): close that connection so conn_release drops the ref.
 */
void tess_tcp_cancel_call(struct tess_call *call)
{
	unsigned int i;

	lockdep_assert_held(&tm.lock);
	for (i = 0; i < TESS_CONN_BUCKETS; i++) {
		for (;;) {
			struct tess_conn *c, *found = NULL;

			rcu_read_lock();
			hlist_for_each_entry_rcu(c, &tm.conns_ht[i], hnode) {
				struct tess_txbuf *b;
				bool hit = READ_ONCE(c->rx_call) == call;

				if (!hit) {
					spin_lock(&c->txlock);
					if (c->prep_call == call)
						hit = true;
					if (!hit) {
						list_for_each_entry(b, &c->prep_q, list) {
							if (b->wcall == call) {
								hit = true;
								break;
							}
						}
					}
					if (!hit) {
						list_for_each_entry(b, &c->txq, list) {
							if (b->wcall == call) {
								hit = true;
								break;
							}
						}
					}
					spin_unlock(&c->txlock);
				}
				if (hit && refcount_inc_not_zero(&c->refs)) {
					found = c;
					break;
				}
			}
			rcu_read_unlock();
			if (!found)
				break;
			WRITE_ONCE(found->overflow, true);
			if (conn_kill(found)) {
				tess_node_closed(tm.node, found->id,
						 ktime_get_ns());
				tess_run_actions();
				tess_view_refresh();
			}
			conn_put(found);
		}
	}
}

void tess_tcp_close(u64 id)
{
	struct tess_conn *c = conn_find_get(id);

	if (c) {
		if (conn_kill(c))
			tess_view_refresh();
		conn_put(c);
	}
}

void tess_tcp_close_all(void)
{
	unsigned int i;

	for (i = 0; i < TESS_CONN_BUCKETS; i++) {
		for (;;) {
			struct tess_conn *c = NULL;

			spin_lock(&tm.conns_lock);
			if (!hlist_empty(&tm.conns_ht[i])) {
				c = hlist_entry(tm.conns_ht[i].first,
						struct tess_conn, hnode);
				c->dead = true;
				hlist_del_rcu(&c->hnode);
			}
			spin_unlock(&tm.conns_lock);
			if (!c)
				break;
			mutex_lock(&c->tx_proto_lock);
			mutex_unlock(&c->tx_proto_lock);
			tess_call_fail_conn(c->id);
			conn_put(c);
		}
	}
}

/* ---- listener ------------------------------------------------------------ */

static void tess_listen_data_ready(struct sock *sk)
{
	read_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_user_data)
		queue_work(tm.wq, &tm.accept_work);
	read_unlock_bh(&sk->sk_callback_lock);
}

static void tess_accept(struct work_struct *w)
{
	u32 i;

	mutex_lock(&tm.lock);
	for (i = 0; i < tm.n_listeners; i++) {
		while (tm.listeners[i]) {
			struct socket *ns;
			struct tess_conn *c;

			if (kernel_accept(tm.listeners[i], &ns, O_NONBLOCK))
				break;
			c = conn_alloc(tess_node_accepted(tm.node, ktime_get_ns()));
			if (!c) {
				sock_release(ns);
				/* The core expires the half-open id after HELLO_TIMEOUT. */
				continue;
			}
			c->sock = ns;
			conn_insert(c);
			conn_hook(c);
			queue_work(tm.wq, &c->rx_work);
		}
	}
	mutex_unlock(&tm.lock);
}

void tess_tcp_init(void)
{
	INIT_WORK(&tm.accept_work, tess_accept);
}

static int listen_one(const struct tess_listen_ep *ep, u32 idx)
{
	struct sockaddr_storage ss;
	struct socket *s;
	int af, slen, err;

	if (!ep->port)
		return 0;
	memset(&ss, 0, sizeof(ss));
	if (ep->family == 6) {
		struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;

		af = AF_INET6;
		a6->sin6_family = AF_INET6;
		a6->sin6_port = htons(ep->port);
		memcpy(&a6->sin6_addr, ep->addr, 16);
		slen = sizeof(*a6);
	} else {
		struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;

		af = AF_INET;
		a4->sin_family = AF_INET;
		a4->sin_port = htons(ep->port);
		memcpy(&a4->sin_addr.s_addr, ep->addr, 4);
		slen = sizeof(*a4);
	}
	err = sock_create_kern(&init_net, af, SOCK_STREAM, IPPROTO_TCP, &s);
	if (err)
		return err;
	sock_set_reuseaddr(s->sk);
	if (af == AF_INET6)
		ip6_sock_set_v6only(s->sk);
	err = kernel_bind(s, (struct sockaddr_unsized *)&ss, slen);
	if (!err)
		err = kernel_listen(s, 64);
	if (err) {
		sock_release(s);
		return err;
	}
	write_lock_bh(&s->sk->sk_callback_lock);
	listener_old_data_ready[idx] = s->sk->sk_data_ready;
	s->sk->sk_user_data = &tm;
	s->sk->sk_data_ready = tess_listen_data_ready;
	write_unlock_bh(&s->sk->sk_callback_lock);
	tm.listeners[idx] = s;
	tm.listen_eps[idx] = *ep;
	if (af == AF_INET6)
		pr_info("tessera: listening on [%pI6c]:%u\n", ep->addr,
			ep->port);
	else
		pr_info("tessera: listening on %pI4:%u\n", ep->addr, ep->port);
	return 0;
}

int tess_tcp_listen_multi(const struct tess_listen_ep *eps, u32 n)
{
	u32 i;
	int err = 0;

	lockdep_assert_held(&tm.lock);
	n = min_t(u32, n, TESS_MAX_LISTENERS);
	for (i = 0; i < n; i++) {
		err = listen_one(&eps[i], i);
		if (err) {
			tm.n_listeners = i;
			tess_tcp_stop_listen();
			return err;
		}
	}
	tm.n_listeners = n;
	if (n)
		queue_work(tm.wq, &tm.accept_work);
	return 0;
}

void tess_tcp_stop_listen(void)
{
	u32 i;

	lockdep_assert_held(&tm.lock);
	for (i = 0; i < tm.n_listeners && i < TESS_MAX_LISTENERS; i++) {
		struct socket *s = tm.listeners[i];

		if (!s)
			continue;
		write_lock_bh(&s->sk->sk_callback_lock);
		s->sk->sk_user_data = NULL;
		s->sk->sk_data_ready = listener_old_data_ready[i];
		write_unlock_bh(&s->sk->sk_callback_lock);
		tm.listeners[i] = NULL;
		memset(&tm.listen_eps[i], 0, sizeof(tm.listen_eps[i]));
		sock_release(s);
	}
	tm.n_listeners = 0;
}
