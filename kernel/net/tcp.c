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
#include <linux/in.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <net/sock.h>
#include <net/tcp.h>

#include "../tessera.h"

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
	size_t cap;
	/* Scatter-gather split frame (when !data): head, bulk, tail. */
	u8 head[128];
	u8 tail[20];
	u16 head_len, tail_len;
	const u8 *bulk;
	size_t bulk_len, bulk_cap;
	struct tess_call *wcall;	/* borrowed write buffer, else owned bulk */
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
	struct list_head list;		/* tm.conns, under tm.lock */
	u64 id;
	bool dead;			/* under tm.lock */
	struct socket *sock;
	struct sockaddr_in peer;	/* outgoing only */
	spinlock_t txlock;
	struct list_head txq;		/* struct tess_txbuf, under txlock */
	size_t txq_bytes;		/* under txlock */
	bool overflow;			/* TESS_TXQ_MAX hit: rx work fails it */
	struct work_struct connect_work, rx_work, tx_work, release_work;
	void (*old_data_ready)(struct sock *sk);
	void (*old_state_change)(struct sock *sk);
	void (*old_write_space)(struct sock *sk);
	u8 *rxbuf;
	size_t rx_off, rx_len;
	/* Direct socket-to-buffer bulk RX state (owned by rx_work). */
	u32 bulk_kind;
	struct tess_call *rx_call;
	u8 *rx_srv_buf;
	u8 *rx_dst;
	size_t bulk_len, bulk_got;
	size_t tail_len, tail_got;
	u8 tailbuf[20];
};

static void (*listener_old_data_ready)(struct sock *sk);

static struct tess_conn *conn_find(u64 id)
{
	struct tess_conn *c;

	lockdep_assert_held(&tm.lock);
	list_for_each_entry(c, &tm.conns, list)
		if (c->id == id)
			return c;
	return NULL;
}

/* Caller holds tm.lock. */
static void conn_kill(struct tess_conn *c)
{
	if (c->dead)
		return;
	c->dead = true;
	list_del(&c->list);
	queue_work(tm.wq, &c->release_work);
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
	mutex_lock(&tm.lock);
	if (!c->dead) {
		conn_kill(c);
		tess_node_closed(tm.node, c->id, ktime_get_ns());
		tess_run_actions();
	}
	mutex_unlock(&tm.lock);
}

/*
 * Receive the bulk + trailer of an NSD read reply or write request straight
 * into `c->rx_dst` outside tm.lock, then compute hardware CRC32C outside
 * tm.lock and complete the frame in the core. Returns 0 when finished, 1 on
 * -EAGAIN (sk_data_ready resumes us), or negative when the connection died.
 */
static int conn_rx_bulk(struct tess_conn *c)
{
	struct tess_call *call;
	u8 *srv_buf;
	size_t blen, tlen, take;
	bool has_buf;
	u32 crc;

	if (c->bulk_got < c->bulk_len && c->rx_len) {
		take = min(c->rx_len, c->bulk_len - c->bulk_got);
		if (c->rx_dst)
			memcpy(c->rx_dst + c->bulk_got, c->rxbuf + c->rx_off,
			       take);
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
		c->bulk_got += take;
		c->tail_got += (size_t)n - take;
	}

	/* Checksum outside tm.lock. */
	crc = c->rx_dst ? tess_crc_castagnoli(c->rx_dst, c->bulk_len) : 0;
	call = c->rx_call;
	srv_buf = c->rx_srv_buf;
	has_buf = c->rx_dst != NULL;
	blen = c->bulk_len;
	tlen = c->tail_len;
	WRITE_ONCE(c->rx_call, NULL);
	c->rx_srv_buf = NULL;
	c->rx_dst = NULL;
	c->bulk_kind = TESS_RX_NONE;

	mutex_lock(&tm.lock);
	if (!c->dead) {
		if (srv_buf) {
			tm.rx_serve_buf = srv_buf;
			tm.rx_serve_cap = blen;
			srv_buf = NULL;
		}
		tess_node_recv_finish_bulk(tm.node, c->id, crc,
					   has_buf ? 1 : 0, c->tailbuf, tlen,
					   ktime_get_ns());
		tess_run_actions();
		if (tm.rx_serve_buf) {
			srv_buf = tm.rx_serve_buf;
			tm.rx_serve_buf = NULL;
			tm.rx_serve_cap = 0;
		}
	}
	mutex_unlock(&tm.lock);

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
		size_t used;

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
		mutex_lock(&tm.lock);
		if (c->dead) {
			mutex_unlock(&tm.lock);
			return;
		}
		used = tess_node_recv_step(tm.node, c->id,
					   c->rxbuf + c->rx_off, c->rx_len,
					   ktime_get_ns(), &dir);
		tess_run_actions();
		if (!c->dead && dir.kind == TESS_RX_CALL) {
			struct tess_call *call = tess_call_rx_get(dir.cookie,
								  dir.bulk_len);

			WRITE_ONCE(c->rx_call, call);
			c->rx_dst = call ? call->buf : NULL;
		}
		mutex_unlock(&tm.lock);

		if (used >= c->rx_len) {
			c->rx_off = 0;
			c->rx_len = 0;
		} else {
			c->rx_off += used;
			c->rx_len -= used;
		}
		if (dir.kind != TESS_RX_NONE) {
			if (dir.kind == TESS_RX_SERVE) {
				c->rx_srv_buf = tess_buf_alloc(dir.bulk_len,
							       GFP_NOFS);
				c->rx_dst = c->rx_srv_buf;
			}
			c->bulk_kind = dir.kind;
			c->bulk_len = dir.bulk_len;
			c->bulk_got = 0;
			c->tail_len = dir.tail_len;
			c->tail_got = 0;
			if (conn_rx_bulk(c))
				return;
		}
	}
}

/* Send queued buffers; returns false if the socket failed. */
static bool conn_flush(struct tess_conn *c, bool block)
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
			return true;
		if (b->data) {
			iov[niov++] = (struct kvec){
				.iov_base = b->data + b->off,
				.iov_len = b->len,
			};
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
			return true;	/* write_space requeues us */
		if (n < 0)
			return false;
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

static void conn_tx(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, tx_work);

	if (!c->sock || READ_ONCE(c->dead))
		return;
	if (!conn_flush(c, false))
		conn_failed(c);
}

static void conn_connect(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, connect_work);
	struct socket *sock;
	int err;

	err = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &sock);
	if (err) {
		conn_failed(c);
		return;
	}
	sock->sk->sk_sndtimeo = TESS_CONNECT_TIMEOUT;
	err = kernel_connect(sock, (struct sockaddr_unsized *)&c->peer,
			     sizeof(c->peer), 0);
	if (err) {
		sock_release(sock);
		conn_failed(c);
		return;
	}
	sock->sk->sk_sndtimeo = MAX_SCHEDULE_TIMEOUT;
	mutex_lock(&tm.lock);
	c->sock = sock;
	if (!c->dead) {
		conn_hook(c);
		tess_node_connected(tm.node, c->id, ktime_get_ns());
		tess_run_actions();
	}
	mutex_unlock(&tm.lock);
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
	list_for_each_entry_safe(b, tmp, &c->txq, list)
		txbuf_free(b);
	kvfree(c->rxbuf);
	kfree(c);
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
	c->id = id;
	spin_lock_init(&c->txlock);
	INIT_LIST_HEAD(&c->txq);
	INIT_WORK(&c->connect_work, conn_connect);
	INIT_WORK(&c->rx_work, conn_rx);
	INIT_WORK(&c->tx_work, conn_tx);
	INIT_WORK(&c->release_work, conn_release);
	return c;
}

int tess_tcp_connect(u64 id, const u8 ipv4[4], u16 port)
{
	struct tess_conn *c = conn_alloc(id);

	lockdep_assert_held(&tm.lock);
	if (!c)
		return -ENOMEM;
	c->peer.sin_family = AF_INET;
	c->peer.sin_port = htons(port);
	memcpy(&c->peer.sin_addr.s_addr, ipv4, 4);
	list_add_tail(&c->list, &tm.conns);
	queue_work(tm.wq, &c->connect_work);
	return 0;
}

int tess_tcp_send(u64 id, u8 *data, size_t len, size_t cap)
{
	struct tess_conn *c = conn_find(id);
	struct tess_txbuf *b;

	if (!c) {
		tess_kfree(data, cap);
		return -ENOTCONN;
	}
	if (READ_ONCE(c->txq_bytes) + len > TESS_TXQ_MAX) {
		/* Failed from the rx work: the core hears of it there,
		 * not from inside its own action loop. */
		if (!READ_ONCE(c->overflow)) {
			pr_warn("tessera: connection %llu: %zu bytes queued, peer not reading: closing it\n",
				id, READ_ONCE(c->txq_bytes));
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
	b->len = len;
	b->off = 0;
	b->data = data;
	b->cap = cap;
	spin_lock(&c->txlock);
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += len;
	spin_unlock(&c->txlock);
	if (c->sock)
		queue_work(tm.wq, &c->tx_work);
	return 0;
}

int tess_tcp_send_split(u64 id, const u8 *head, size_t head_len,
			const void *bulk, size_t bulk_len, size_t bulk_cap,
			struct tess_call *wcall, const u8 *tail,
			size_t tail_len)
{
	struct tess_conn *c = conn_find(id);
	size_t total = head_len + bulk_len + tail_len;
	struct tess_txbuf *b;

	if (!c || head_len > sizeof(b->head) || tail_len > sizeof(b->tail)) {
		if (!wcall && bulk)
			tess_buf_free((void *)bulk, bulk_cap);
		return c ? -EINVAL : -ENOTCONN;
	}
	if (READ_ONCE(c->txq_bytes) + total > TESS_TXQ_MAX) {
		if (!READ_ONCE(c->overflow)) {
			pr_warn("tessera: connection %llu: %zu bytes queued, peer not reading: closing it\n",
				id, READ_ONCE(c->txq_bytes));
			WRITE_ONCE(c->overflow, true);
			queue_work(tm.wq, &c->rx_work);
		}
		if (!wcall && bulk)
			tess_buf_free((void *)bulk, bulk_cap);
		return -ENOBUFS;
	}
	b = kzalloc(sizeof(*b), GFP_NOFS);
	if (!b) {
		if (!wcall && bulk)
			tess_buf_free((void *)bulk, bulk_cap);
		return -ENOMEM;
	}
	memcpy(b->head, head, head_len);
	if (tail_len)
		memcpy(b->tail, tail, tail_len);
	b->head_len = head_len;
	b->tail_len = tail_len;
	b->bulk = bulk;
	b->bulk_len = bulk_len;
	b->bulk_cap = bulk_cap;
	b->wcall = wcall;
	b->len = total;
	if (wcall)
		atomic_inc(&wcall->refs);
	spin_lock(&c->txlock);
	list_add_tail(&b->list, &c->txq);
	c->txq_bytes += total;
	spin_unlock(&c->txlock);
	if (c->sock)
		queue_work(tm.wq, &c->tx_work);
	return 0;
}

/*
 * A call timed out while a connection may still borrow its buffer (rx_call
 * or a queued wcall): close that connection so conn_release drops the ref.
 */
void tess_tcp_cancel_call(struct tess_call *call)
{
	struct tess_conn *c, *tmp;

	lockdep_assert_held(&tm.lock);
	list_for_each_entry_safe(c, tmp, &tm.conns, list) {
		struct tess_txbuf *b;
		bool hit = READ_ONCE(c->rx_call) == call;

		if (!hit) {
			spin_lock(&c->txlock);
			list_for_each_entry(b, &c->txq, list) {
				if (b->wcall == call) {
					hit = true;
					break;
				}
			}
			spin_unlock(&c->txlock);
		}
		if (hit) {
			WRITE_ONCE(c->overflow, true);
			conn_kill(c);
			tess_node_closed(tm.node, c->id, ktime_get_ns());
			tess_run_actions();
		}
	}
}

void tess_tcp_close(u64 id)
{
	struct tess_conn *c = conn_find(id);

	if (c)
		conn_kill(c);
}

void tess_tcp_close_all(void)
{
	struct tess_conn *c, *tmp;

	lockdep_assert_held(&tm.lock);
	list_for_each_entry_safe(c, tmp, &tm.conns, list)
		conn_kill(c);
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
	mutex_lock(&tm.lock);
	while (tm.listener) {
		struct socket *ns;
		struct tess_conn *c;

		if (kernel_accept(tm.listener, &ns, O_NONBLOCK))
			break;
		c = conn_alloc(tess_node_accepted(tm.node, ktime_get_ns()));
		if (!c) {
			sock_release(ns);
			/* The core expires the half-open id after HELLO_TIMEOUT. */
			continue;
		}
		c->sock = ns;
		list_add_tail(&c->list, &tm.conns);
		conn_hook(c);
		queue_work(tm.wq, &c->rx_work);
	}
	mutex_unlock(&tm.lock);
}

void tess_tcp_init(void)
{
	INIT_WORK(&tm.accept_work, tess_accept);
}

int tess_tcp_listen(__be32 ip, u16 port)
{
	struct sockaddr_in a = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = ip,
	};
	struct socket *s;
	int err;

	lockdep_assert_held(&tm.lock);
	if (!port)
		return 0;
	err = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &s);
	if (err)
		return err;
	sock_set_reuseaddr(s->sk);
	err = kernel_bind(s, (struct sockaddr_unsized *)&a, sizeof(a));
	if (!err)
		err = kernel_listen(s, 64);
	if (err) {
		sock_release(s);
		return err;
	}
	write_lock_bh(&s->sk->sk_callback_lock);
	listener_old_data_ready = s->sk->sk_data_ready;
	s->sk->sk_user_data = &tm;
	s->sk->sk_data_ready = tess_listen_data_ready;
	write_unlock_bh(&s->sk->sk_callback_lock);
	tm.listener = s;
	tm.listen_port = port;
	tm.listen_ip = (__force u32)ip;
	pr_info("tessera: listening on %pI4:%u\n", &ip, port);
	queue_work(tm.wq, &tm.accept_work);
	return 0;
}

void tess_tcp_stop_listen(void)
{
	struct socket *s = tm.listener;

	lockdep_assert_held(&tm.lock);
	if (!s)
		return;
	write_lock_bh(&s->sk->sk_callback_lock);
	s->sk->sk_user_data = NULL;
	s->sk->sk_data_ready = listener_old_data_ready;
	write_unlock_bh(&s->sk->sk_callback_lock);
	tm.listener = NULL;
	tm.listen_port = 0;
	tm.listen_ip = 0;
	sock_release(s);
}
