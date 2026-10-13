/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Tessera kernel module: shared declarations of the C glue (§10.1).
 *
 * Locking: `tm.lock` (a mutex) serialises every call into the Rust core
 * (`struct tess_node`) and protects the connection list. Socket callbacks
 * only queue work; all socket I/O runs on `tm.wq` without `tm.lock` held,
 * so a slow peer can never stall the core.
 */
#ifndef TESSERA_H
#define TESSERA_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#define TESS_KERNEL
#include "include/tess_kabi.h"

#define TESS_TICK_MS 100

struct tess_module {
	struct mutex lock;
	struct tess_node *node;
	struct workqueue_struct *wq;
	struct delayed_work tick;
	struct list_head conns;		/* struct tess_conn, under lock */
	struct socket *listener;	/* under lock */
	u16 listen_port;
	struct work_struct accept_work;
	bool stopping;
};

extern struct tess_module tm;

/* tessera.c */
void tess_run_actions(void);	/* caller holds tm.lock */

/* net/tcp.c */
void tess_tcp_init(void);
int tess_tcp_listen(u16 port);	/* caller holds tm.lock */
void tess_tcp_stop_listen(void);	/* caller holds tm.lock */
int tess_tcp_connect(u64 id, const u8 ipv4[4], u16 port);
int tess_tcp_send(u64 id, const u8 *data, size_t len);
void tess_tcp_close(u64 id);
void tess_tcp_close_all(void);	/* caller holds tm.lock */

/* ctl/genl.c */
int tess_genl_init(void);
void tess_genl_exit(void);

#endif /* TESSERA_H */
