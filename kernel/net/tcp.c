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
/*
 * Bytes queued for one peer beyond which it is treated as stuck: the
 * connection is closed (calls to the peer fail and are retried after the
 * reconnect) instead of queueing without bound.
 */
#define TESS_TXQ_MAX (256 << 20)
#define TESS_CONNECT_TIMEOUT (2 * HZ)

struct tess_txbuf {
	struct list_head list;
	size_t len;			/* left to send, from data + off */
	size_t off;
	u8 *data;			/* owned: tess_kfree(data, cap) */
	size_t cap;
};

static void txbuf_free(struct tess_txbuf *b)
{
	tess_kfree(b->data, b->cap);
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

static void conn_rx(struct work_struct *w)
{
	struct tess_conn *c = container_of(w, struct tess_conn, rx_work);

	for (;;) {
		struct kvec iov = { .iov_base = c->rxbuf, .iov_len = TESS_RX_BUF };
		struct msghdr msg = { .msg_flags = MSG_DONTWAIT };
		int n;

		if (!c->sock || READ_ONCE(c->dead))
			return;
		/* Poisoned (§15.6): no message reaches the Rust core. */
		if (READ_ONCE(c->overflow) || READ_ONCE(tm.poisoned)) {
			conn_failed(c);
			return;
		}
		n = kernel_recvmsg(c->sock, &msg, &iov, 1, iov.iov_len, MSG_DONTWAIT);
		if (n == -EAGAIN)
			return;
		if (n <= 0) {
			conn_failed(c);
			return;
		}
		mutex_lock(&tm.lock);
		if (!c->dead) {
			tess_node_recv(tm.node, c->id, c->rxbuf, n, ktime_get_ns());
			tess_run_actions();
		}
		mutex_unlock(&tm.lock);
	}
}

/* Send queued buffers; returns false if the socket failed. */
static bool conn_flush(struct tess_conn *c, bool block)
{
	for (;;) {
		struct tess_txbuf *b;
		struct kvec iov;
		struct msghdr msg = { .msg_flags = block ? 0 : MSG_DONTWAIT };
		int n;

		spin_lock(&c->txlock);
		b = list_first_entry_or_null(&c->txq, struct tess_txbuf, list);
		spin_unlock(&c->txlock);
		if (!b)
			return true;
		iov.iov_base = b->data + b->off;
		iov.iov_len = b->len;
		n = kernel_sendmsg(c->sock, &msg, &iov, 1, b->len);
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
		/* Best effort: a pending Goodbye should reach the peer. */
		c->sock->sk->sk_sndtimeo = HZ;
		conn_flush(c, true);
		kernel_sock_shutdown(c->sock, SHUT_RDWR);
		sock_release(c->sock);
	}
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
	b = kmalloc(sizeof(*b), GFP_NOFS);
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
