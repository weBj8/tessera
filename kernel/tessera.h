/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Tessera kernel module: shared declarations of the C glue (§11.1).
 *
 * Locking: `tm.lock` (a mutex) serialises every call into the Rust core
 * (`struct tess_node`) and protects the connection and call lists. Socket
 * callbacks only queue work; all socket I/O runs on `tm.wq` without
 * `tm.lock` held, so a slow peer can never stall the core.
 *
 * Lock order: mount lock (`tess_sb.lock`) before `tm.lock`. Nothing waits
 * for a token or a peer while holding `tm.lock`; token waits happen with
 * no lock held (a revoke handler on another node may need its own mount
 * lock to answer).
 */
#ifndef TESSERA_H
#define TESSERA_H

#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/percpu-rwsem.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/stat.h>
#include <linux/wait.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>

#define TESS_KERNEL
#include "include/tess_kabi.h"
#include "trace.h"

/* Centralized timing policy populated at module init from tess-core (§9.5). */
extern struct tess_timing_policy tess_tp;

#define TESS_TICK_MS (tess_tp.tick_ms)

#define TESS_FAILING_MAX 16
/* A failing report is kept this long (tesserad reads it every second). */
#define TESS_FAILING_MS (tess_tp.failing_ms)

/* Sharded hash tables for pending RPC calls and active TCP connections (§11.10). */
#define TESS_CALL_BITS 6
#define TESS_CALL_BUCKETS (1U << TESS_CALL_BITS)
#define TESS_CONN_BITS 6
#define TESS_CONN_BUCKETS (1U << TESS_CONN_BITS)
#define TESS_FAST_XID_BIT (1ULL << 62)

struct tess_peer_entry {
	u32 node;
	u32 n_aux;
	u64 primary;
	u64 aux[16];
	atomic_t rr;
};

/* A disk served to peers. */
struct tess_served {
	struct file *file;	/* NULL: could not be opened */
	char *path;
	u8 nsd_id[16];
};

/* RCU-published read-only cluster snapshot for the lockless data plane. */
struct tess_net_view {
	struct rcu_head rcu;
	u64 epoch;
	u32 local;
	u32 n_peers;
	struct tess_peer_entry peers[];	/* by ascending node */
};

/* The entry of `node`, NULL if it is not connected. */
static inline struct tess_peer_entry *tess_view_peer(struct tess_net_view *v,
						     u32 node)
{
	u32 lo = 0, hi = v->n_peers;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (v->peers[mid].node == node)
			return &v->peers[mid];
		if (v->peers[mid].node < node)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

#define TESS_MAX_LISTENERS 4

struct tess_listen_ep {
	u8 family;
	u8 addr[16];
	u16 port;
};

struct tess_call_bucket {
	spinlock_t lock;
	struct hlist_head head;
};

/* Stack-local zero-copy bulk context handed to tess_run_actions_ctx(). */
struct tess_action_ctx {
	void *serve_tx_buf;
	size_t serve_tx_cap;
	struct tess_call *write_tx_call;
	void *rx_serve_buf;
	size_t rx_serve_cap;
};

struct tess_module {
	struct mutex lock;
	struct tess_node *node;
	/* 65 independent token server shards (64 HRW partitions + 1 FSM, §9.7):
	 * fast-path acquires/relinquishes/plocks take down_read(&tok_ctl_sem)
	 * plus tok_lock[shard] without touching tm.lock. */
	struct rw_semaphore tok_ctl_sem;
	struct mutex tok_lock[TESS_TOK_SHARDS];
	struct tess_tok_shard *tok_shards[TESS_TOK_SHARDS];
	bool tok_shards_detached;
	struct tess_net_view __rcu *view;
	atomic64_t seen_epoch;
	/* A Rust panic poisoned the module (§15.6): no Rust code runs,
	 * no I/O is issued, tesserad has the node declared failed. */
	bool poisoned;
	struct workqueue_struct *wq;
	struct delayed_work tick;
	/* Monotonic heartbeat incremented on tm.svc_wq so tesserad detects
	 * a wedged service workqueue within failure_ms (§14.3). */
	atomic64_t svc_hb;
	struct work_struct svc_hb_work;
	spinlock_t conns_lock;
	struct hlist_head conns_ht[TESS_CONN_BUCKETS]; /* RCU-protected */
	struct socket *listeners[TESS_MAX_LISTENERS];	/* under lock */
	struct tess_listen_ep listen_eps[TESS_MAX_LISTENERS];
	u32 n_listeners;
	struct work_struct accept_work;
	bool stopping;
	struct tess_call_bucket calls_ht[TESS_CALL_BUCKETS];
	atomic64_t next_cookie;
	/*
	 * Which work goes where: tess_queue() (tess_core::queues, §11.10). A
	 * work never waits for one that may be behind it.
	 */
	struct workqueue_struct *svc_wq;	/* metadata revokes, fences */
	struct workqueue_struct *range_wq;	/* revokes of a file's bytes */
	struct workqueue_struct *flush_wq;	/* disks flushed for others */
	struct workqueue_struct *reap_wq;	/* files freed for others */
	struct workqueue_struct *recover_wq;	/* journals replayed */
	/* NSD reads and writes served (§13.5): small and large apart. */
	struct workqueue_struct *nsd_small_wq;
	struct workqueue_struct *nsd_large_wq;
	/* Namespace operations shipped here (§9.8): not on svc_wq, whose
	 * revokes they may wait for. */
	struct workqueue_struct *dir_wq;
	struct workqueue_struct *ra_wq;		/* prefetch reads (§11.5) */
	struct workqueue_struct *dio_wq;	/* async O_DIRECT completion (§11.6) */
	struct workqueue_struct *wb_wq;		/* parallel writeback */
	/* Mount background I/O (commits, ioends, periodic sync, alloc reports):
	 * sleeps on RPC replies, so never on tm.wq. */
	struct workqueue_struct *io_wq;
	struct workqueue_struct *copy_wq;	/* a write's other copies */
	struct workqueue_struct *maint_wq;	/* mount maintenance (reap, shrinker, prep) */
	struct workqueue_struct *settle_wq;	/* unsettled NSD write retries */
	struct workqueue_struct *job_wq;	/* files a job moves at once */
	struct rw_semaphore served_sem;	/* served, n_served */
	struct tess_served *served;	/* disks served to peers */
	u32 n_served;
	struct mutex mounts_lock;
	struct list_head mounts;	/* struct tess_sb, under mounts_lock */
	/* Never waits for a mount or I/O, unlike mounts_lock. */
	struct mutex recoveries_lock;
	struct list_head recoveries;	/* tess_sb of replays */
	/* Disk lease (§14.4): no disk or NSD I/O at or after this time
	 * (ktime_get_boottime_ns). Set by tesserad with SET_LEASE and bound
	 * to lease_epoch. */
	atomic64_t lease_until;
	atomic64_t lease_epoch;
	/* In-flight local client bios/flushes drained on peer-triggered
	 * self-fencing (§14.5). */
	atomic_t local_io_inflight;
	wait_queue_head_t local_io_wq;
	/* Active NSD server requests drained on member removal before
	 * advancing fenced_epoch (§14.4). */
	spinlock_t serve_lock;
	struct tess_serving *serving;	/* under serve_lock */
	wait_queue_head_t serve_wq;
	/* Times this node was expelled: a write sent before is drained by
	 * the servers' views, not settled (§13.5). */
	atomic64_t expels;
	atomic64_t fenced_epoch;
	/* RPC calls waited for, and those that failed (§21.1). */
	atomic64_t rpc_calls, rpc_errors;
	wait_queue_head_t lease_wq;
	u32 lease_ms;			/* cluster lease duration */
	/* NSDs whose I/O failed with a device error lately (§6.4): tesserad
	 * reads them with METRICS and declares them down. */
	spinlock_t failing_lock;
	u8 failing[TESS_FAILING_MAX][16];
	unsigned long failing_at[TESS_FAILING_MAX];	/* jiffies */
	/* Bumped (release) after every MOUNT_PREPARE is installed: member
	 * states cached under an older value are looked up again. */
	atomic_t prep_gen;
	/* Jiffies of the last foreground VFS operation on this node (§18.2). */
	unsigned long fg_last_jiffies;
	/* Monotonic sequence counter for forwarded mutating DirOp retries
	 * (§9.8); module-wide and seeded with a random upper half at load so
	 * remounts and module reloads never collide with persisted DirDedup
	 * entries under the same node membership incarnation. */
	atomic64_t dir_req_seq;
};

/* Report NSD `nsd_id` failing (a device error on it). */
void tess_report_failing(const u8 *nsd_id);

/* A caller waiting for an NSD or token call (net/call.c). */
/* Bytes [start, end) of a file's range token (§9.2). */
struct tess_brange {
	u64 start, end;
};
#define TESS_BRANGE_FULL ((struct tess_brange){ 0, U64_MAX })

struct tess_call {
	struct hlist_node hnode;	/* tm.calls_ht[h], under bucket lock */
	u64 cookie;
	u64 fast_conn;			/* fast-path NSD connection id, or 0 */
	u64 xid;			/* an NSD write's on the wire, 0: not sent */
	/* The write was sent and not answered: its server may still run it
	 * (tess_nsd_settle_once, §13.5). */
	bool unsure;
	atomic_t refs;			/* 1 (calls_ht) + borrowed TX/RX */
	struct completion done;
	void (*end)(struct tess_call *c);
	void *priv;
	int status;
	u32 mode;
	u64 seq;
	struct tess_brange range;	/* bytes granted (range keys) */
	u64 size;
	void *buf;			/* read destination */
	size_t buf_len;
	const void *wbuf;		/* zero-copy write source */
	size_t wbuf_len;
	bool var_len;			/* reply up to buf_len, its length in size */
	/* The reply's buffer, taken from the core in tess_call_done and
	 * copied to buf by the waiter, outside tm.lock. */
	u8 *held;
	size_t held_cap, held_len;
	unsigned long timeout;		/* jiffies; then cancelled, -ETIMEDOUT */
	u32 on;				/* TESS_WORK_* the other node does, or 0 */
};

/* A token revoke from a peer. */
struct tess_revoke_req {
	u32 from;
	u64 xid;
	u8 fs_id[16];
	u32 key_type;
	u64 key_ino;
	u32 mode;			/* mode the holder may keep */
	u64 ticket;
	/* The bytes [rstart, rend) of a range key given up (§9.2). */
	u64 rstart, rend;
	/* What the revoke is doing (a string literal; NULL: queued) and the
	 * worker doing it: logged, with its stack, when the revoke is not
	 * answered 20 s after it came in (the deadline is 45 s, §9.3). */
	const char *phase;
	struct task_struct *task;
};

static inline void tess_revoke_at(struct tess_revoke_req *q, const char *phase)
{
	WRITE_ONCE(q->phase, phase);
}

extern struct tess_module tm;

/* ---- works and their queues (§11.10) ------------------------------------- */

struct workqueue_struct *tess_wq(u32 work);

/* This thread waits for a `work` (TESS_WORK_*), here or on another node. */
static inline void tess_waits(u32 work)
{
	trace_tessera_work(TESS_DID_WAIT, work, 0, 0);
}

static inline void tess_goes(u32 work)
{
	trace_tessera_work(TESS_DID_GO, work, 0, 0);
}

/* wait_event() for a `work`. */
#define tess_wait_event(work, wq, cond) do {				\
	tess_waits(work);						\
	wait_event(wq, cond);						\
	tess_goes(work);						\
} while (0)

/* Queue `w`, a `work`, where it belongs. */
static inline void tess_queue(u32 work, struct work_struct *w)
{
	u64 id = (unsigned long)w;	/* may be gone once queued */

	if (queue_work(tess_wq(work), w))
		trace_tessera_work(TESS_DID_QUEUE, work, tess_queue_of(work), id);
}

/* Queue `w`, or bring it forward. */
static inline void tess_queue_in(u32 work, struct delayed_work *w,
				 unsigned long delay)
{
	u64 id = (unsigned long)&w->work;

	if (!mod_delayed_work(tess_wq(work), w, delay))
		trace_tessera_work(TESS_DID_QUEUE, work, tess_queue_of(work), id);
}

/* Queue `w` after `delay` jiffies without pushing an already-armed timer out,
 * or bring it forward immediately when `delay == 0`. */
static inline void tess_queue_delayed(u32 work, struct delayed_work *w,
				      unsigned long delay)
{
	u64 id = (unsigned long)&w->work;
	bool queued = delay ? queue_delayed_work(tess_wq(work), w, delay) :
			      !mod_delayed_work(tess_wq(work), w, 0);

	if (queued)
		trace_tessera_work(TESS_DID_QUEUE, work, tess_queue_of(work), id);
}

/* The work function `fn`: `run`, reported as a `kind` (of `w`). */
#define TESS_WORKER(fn, run, kind)					\
static void fn(struct work_struct *w)					\
{									\
	u64 id = (unsigned long)w;					\
	u32 k = (kind);							\
									\
	trace_tessera_work(TESS_DID_START, k, 0, id);			\
	run(w);								\
	trace_tessera_work(TESS_DID_END, k, 0, id);			\
}

/* main.c */
extern ulong tess_trace_tok_ino;
void tess_ctl_lock(void);
void tess_ctl_unlock(void);
void tess_view_refresh(void);		/* caller holds tm.lock */
void tess_run_actions_ctx(struct tess_action_ctx *ctx);	/* caller holds tm.lock */
static inline void tess_run_actions(void)
{
	tess_run_actions_ctx(NULL);
}

/* net/tcp.c */
void tess_tcp_init(void);
int tess_tcp_listen_multi(const struct tess_listen_ep *eps, u32 n); /* caller holds tm.lock */
void tess_tcp_stop_listen(void);	/* caller holds tm.lock */
int tess_tcp_connect(u64 id, u8 family, const u8 addr[16], u16 port);
/* Queues `data` (len bytes) and owns it: freed with tess_kfree(data, cap). */
int tess_tcp_send(u64 id, u8 *data, size_t len, size_t cap);
/* Scatter-gather send: head[..head_len], bulk[..bulk_len], tail[..tail_len].
 * If `wcall` is set, `bulk` is borrowed from it (refs incremented); else
 * `bulk` is owned and freed with tess_buf_free(bulk, bulk_cap). */
int tess_tcp_send_split(u64 id, const u8 *head, size_t head_len,
			const void *bulk, size_t bulk_len, size_t bulk_cap,
			struct tess_call *wcall, const u8 *tail,
			size_t tail_len);
int tess_tcp_send_fast_nsd_req(u64 conn_id, u64 xid, u64 epoch, u32 op,
			       const u8 nsd_id[16], u64 off,
			       struct tess_call *c, u32 len, u32 crc);
int tess_tcp_send_fast_nsd_reply(u64 conn_id, u64 xid, u64 epoch, u32 op,
				 int status, void *buf, u32 len, u64 size,
				 u32 crc);
void tess_tcp_sync_liveness(void);	/* caller holds tm.lock */
void tess_tcp_cancel_call(struct tess_call *c);	/* caller holds tm.lock */
void tess_tcp_close(u64 id);
void tess_tcp_close_all(void);	/* caller holds tm.lock */

/* Wait (bounded) for a valid disk lease; 0 or -EIO. */
int tess_lease_wait(void);
void tess_set_lease(u32 valid_ms, u64 epoch);
void tess_view_seen(u64 epoch);
void tess_lease_self_fence(u64 epoch, bool verified);
bool tess_local_io_enter(void);
void tess_local_io_exit(void);
/* The node was declared failed: fail every mount (§15.5). */
void tess_expel(void);
/* Withdraw a single mounted file system without expelling the node (§15.5). */
int tess_withdraw_fs(const u8 fs_id[16]);

/* net/call.c */
void tess_call_put(struct tess_call *c);
struct tess_call *tess_call_rx_get(u64 cookie, size_t len,
				   struct tess_call **slot);
void tess_call_done(const struct tess_action *a);	/* under tm.lock */
void tess_call_complete_fast(u64 cookie, int status, u64 size, u8 *data,
			     size_t data_len, size_t data_cap);
void tess_call_fail_conn(u64 conn_id);
void tess_queue_serve(const struct tess_action *a,
		      struct tess_action_ctx *ctx);	/* under tm.lock */
void tess_queue_serve_fast(u32 from, u64 xid, u64 reply_conn, u64 req_epoch,
			   u32 op, const u8 nsd_id[16], u64 off, u64 size,
			   u8 *data, size_t len, size_t cap);
void tess_fence_view(u64 epoch, bool removes);
void tess_fence_drain(const u32 *removed, u32 n_removed);
bool tess_view_is_member(u32 node);
void tess_queue_revoke(const struct tess_action *a);	/* under tm.lock */
void tess_queue_dirop(const struct tess_action *a);	/* under tm.lock */
void tess_queue_dirop_batch(const struct tess_action *a); /* under tm.lock */
void tess_queue_recover(const struct tess_action *a);	/* under tm.lock */
void tess_recoveries_recheck(void);
void tess_queue_report(const struct tess_action *a);	/* under tm.lock */
/* One NSD call without retries (-EAGAIN: transient). `buf` holds write
 * data or receives read data (`len` bytes). */
int tess_nsd_call_async(struct tess_call *c, u32 server, const u8 nsd_id[16],
			u32 op, u64 off, void *buf, size_t len,
			void (*end)(struct tess_call *c), void *priv);
int tess_nsd_call_start(struct tess_call *c, u32 server, const u8 nsd_id[16],
			u32 op, u64 off, void *buf, size_t len);
int tess_nsd_call_finish(struct tess_call *c);
int tess_nsd_call_once(u32 server, const u8 nsd_id[16], u32 op, u64 off,
		       void *buf, size_t len, u64 *size);
int tess_nsd_write_once(u32 server, const u8 nsd_id[16], u64 off, void *buf,
			size_t len, u64 *unsure);
int tess_nsd_discard_once(u32 server, const u8 nsd_id[16], u64 off, size_t len,
			  u64 *unsure);
int tess_nsd_call(u32 server, const u8 nsd_id[16], u32 op, u64 off, void *buf,
		  size_t len, u64 *size);
/* One attempt: -EBUSY if a holder refused (a held flock). */
/*
 * Extra tokens of one acquire (tess_tok_acquire_with_once): in, the keys
 * to ask for besides the main one; out, those granted (with their seq),
 * which the caller installs (tess_fs_tok_granted_extra) whatever happened
 * to the main key: the server counts them held.
 */
struct tess_tok_extra {
	u32 n;
	u32 type[TESS_TOK_EXTRA_MAX];
	u64 ino[TESS_TOK_EXTRA_MAX];
	u32 mode[TESS_TOK_EXTRA_MAX];
	u64 seq[TESS_TOK_EXTRA_MAX];
	struct tess_brange added[TESS_TOK_EXTRA_MAX];
};
void *tess_buf_alloc(size_t size, gfp_t gfp);
void tess_buf_free(void *p, size_t size);
int tess_tok_acquire_with_once(u32 server, const u8 fs_id[16], u32 key_type,
			       u64 key_ino, u32 mode, struct tess_tok_extra *x,
			       u32 *got, u64 *seq);
/* `want`: the bytes required and desired of a range key (NULL: all);
 * `*granted` (may be NULL) gets the bytes granted. */
int tess_tok_acquire_once(u32 server, const u8 fs_id[16], u32 key_type,
			  u64 key_ino, u32 mode, const struct tess_brange *want,
			  u32 *got, u64 *seq, struct tess_brange *granted);
int tess_tok_acquire_ship(const u8 fs_id[16], u32 key_type, u64 ino,
			  u32 mode, u32 *got, u64 *seq,
			  struct tess_brange *granted);
int tess_dir_call(u32 node, const u8 fs_id[16], const struct tess_dirop *op,
		  struct tess_dir_reply *r);
int tess_dir_batch_call(u32 node, const u8 fs_id[16],
			const struct tess_dirop *const *ops, u32 count,
			struct tess_dir_reply *replies);
/* FWRITTEN or FSIZE to a file's metanode (§9.9); 0 if it did it. */
struct tess_sb;
int tess_file_call(struct tess_sb *s, u32 node, u32 opc, u64 ino, u32 gen,
		   u64 first, u32 n, u64 size, struct tess_ts mtime,
		   struct tess_ts ctime, bool sync, struct tess_attr *a);
/* An FMAP to `node`: the number of locations in loc[..max], or an error. */
int tess_dir_call_locs(u32 node, const u8 fs_id[16],
		       const struct tess_dirop *op, struct tess_dir_reply *r,
		       struct tess_loc *loc, bool *unwritten, u32 max);
int tess_tok_acquire(u32 server, const u8 fs_id[16], u32 key_type,
		     u64 key_ino, u32 mode, const struct tess_brange *want,
		     u32 *got, u64 *seq, struct tess_brange *granted);
/* Send an allocation report (§10.7) of `fs_id`; the summary goes to
 * buf[..cap], its length in *len. */
int tess_alloc_report_call(const u8 fs_id[16], const void *rep, size_t rep_len,
			   void *buf, size_t cap, size_t *len);
int tess_served_reopen(void);
void tess_served_close(void);
dev_t tess_served_dev(const char *want);

/* ctl/genl.c */
int tess_genl_init(void);
void tess_genl_exit(void);

/* ---- file system (vfs/, blk/) ------------------------------------------- */

#define TESSERA_MAGIC 0x54455353	/* "TESS" */
#define TESS_ROOT_INO 2

/* The NSD of a disk of a mounted file system and its access path. */
struct tess_member {
	u8 nsd_id[16];
	struct file *bdev_file;		/* local path, or NULL */
	u32 server;			/* NSD server when not local */
	bool local;			/* has a device path on this node */
	bool opened;			/* label verified, usable */
	u32 state0;			/* state when the handle was made */
	/* (prep_gen << 32) | state, cached by member_state(); 0 = none. */
	u64 st_cache;
};

/* Disks a mount has room for (added while mounted: tess_disks_grow). */
#define TESS_MAX_DISKS_MOUNTED 256

/* A disk of the file system: one NSD (TESS_MAX_MIRRORS is 1; block
 * copies replicate, §12). */
struct tess_disk {
	u32 index;
	u32 n;
	u64 data_start;
	struct tess_member m[TESS_MAX_MIRRORS];
	/* Writes completed on the disk, and how many of them a completed
	 * flush covers: fsync and commit groups flush what is ahead (§8.2
	 * rule 2; a write is durable only once a flush issued after it
	 * completes). */
	atomic64_t written, flushed;
	/* The same for file data writes only: not the units the core wrote
	 * home, nor the write cache's pieces (both in the journal, §8.6).
	 * fsync and lazy commit groups flush what is ahead of these. */
	atomic64_t fwritten, fflushed;
	/* Whole-block writes into UNWRITTEN extents: flushed in the background
	 * before clearing UNWRITTEN, never blocking unrelated commits/fsyncs. */
	atomic64_t uwritten, uflushed;
	atomic64_t flush_gen;
	struct mutex flush_lock;
	/* Bytes written since the last background flush was queued; once
	 * TESS_FLUSH_AHEAD are, one is (`flushing` while it runs), so a
	 * disk's volatile cache never holds much that an fsync or a commit
	 * then waits for (§8.2 rule 2). */
	atomic64_t ahead;
	unsigned long flushing;
	struct work_struct flush_work;
	struct tess_sb *sb;
};

/* Bytes written to a disk between two background flushes. */
#define TESS_FLUSH_AHEAD (64ULL << 20)
/* The orphan reaper (tess_reap, §10.4) runs once unlinks pause for
 * TESS_REAP_QUIET_MS, at the latest TESS_REAP_MAX_MS after the first one
 * queued or once TESS_REAP_BATCH are queued; statfs, syncfs, unmount,
 * fallocate and a write low on space run it at once. The pause is the
 * metanode's busy window (TESS_DIR_BUSY): shorter, a shipped unlink
 * waiting out a token's hold window (up to 100 ms) looked like one. */
#define TESS_REAP_QUIET_MS (tess_tp.reap_quiet_ms)
#define TESS_REAP_MAX_MS (tess_tp.reap_max_ms)
#define TESS_REAP_BATCH 16384

/* Prefetch reads in flight per node (prefetchThreads, §11.5). */
#define TESS_PREFETCH_THREADS 64

/* Counters of one mount (§21.1); updated with atomic64 ops. */
struct tess_mount_counters {
	atomic64_t read_ops, read_bytes, write_ops, write_bytes, io_errors,
		io_ns, tok_acquires, tok_acquire_ns, tok_revokes, barrier_xw,
		prefetch_ios, prefetch_ranges;
	/* Retry-count distribution buckets: 0, 1, 2, 3, 4..7, 8+ (§9.5). */
	atomic64_t op_retries[6];
};

/*
 * Per-mount state. `lock` serialises every call into the Rust `tess_fs`
 * and the execution of the I/O it queues (§1.5 rule 3).
 */
/* Bounce buffers a mount keeps (tess_buf_get). */
#define TESS_BUF_POOL 16
/* Contiguous blocks coalesced into one writeback I/O (1 MiB of 64 KiB). */
#define TESS_WB_RUN 16

#define TESS_PLOCK_TURN_BITS 6

/* The lock owners whose turn it is (kernel/vfs/flock.c). */
struct tess_plock_turns {
	spinlock_t lock;
	struct list_head busy;
	wait_queue_head_t wq;
};

struct tess_sb {
	/* Free bytes at `free_at` (jiffies), for tess_write_space. */
	atomic64_t free_est;
	unsigned long free_at;
	/* Cluster dirty-data budget exhaustion cooldown (§10.6). */
	bool dirty_exhausted;
	unsigned long dirty_sync_at;
	/* Mount-wide structural barrier (§11.2): normal ops take read (per-CPU
	 * fast path), structural barrier ops (add-disk, remount, withdraw,
	 * expel, shutdown) take write. */
	struct percpu_rw_semaphore barrier_rwsem;
	/* Metadata core rwsem (§11.2): shared read (`tess_rd_lock`) for pure
	 * `&Fs` cache-hit fast paths; exclusive write (`tess_lock`) for cache
	 * mutations, allocations, and I/O drains. */
	struct rw_semaphore meta_rwsem;
	unsigned int nofs;		/* memalloc_nofs_save() cookie, under write */
	/* Who holds `meta_rwsem` for write and since when (jiffies). */
	pid_t lock_pid;
	unsigned long lock_at;
	/* 64-bucket sharded local token table (§11.2): single-key ops take
	 * down_read(&tok_rwsem) + tok_lock[b]; multi-bucket ops (TokReport,
	 * release_all, dump, prefetch, shed, expel, withdraw) take
	 * down_write(&tok_rwsem) and temporarily re-attach. */
	struct rw_semaphore tok_rwsem;
	bool percpu_locks_init;
	bool tok_detached;
	struct mutex tok_lock[TESS_LOCAL_TOK_BUCKETS];
	struct tess_tok_bucket *tok_buckets[TESS_LOCAL_TOK_BUCKETS];
	/* Group Commit coordinator (§8.1): batches concurrent durability
	 * waiters into a single journal commit group. */
	struct mutex jnl_lock;
	atomic64_t jnl_seq;
	atomic64_t jnl_committed;
	atomic64_t jnl_flushed_seq;
	wait_queue_head_t jnl_wq;
	/* Metadata reads run without the mount lock (tess_drain_reads):
	 * `rd_gen` counts their batches as they end, under the mount lock,
	 * and wakes `rd_wq`. A revoke waits there for the reads asked for
	 * under the token it gives up (§9.4). */
	wait_queue_head_t rd_wq;
	atomic_t rd_gen;
	/* The running operations' token sets (struct tess_tokset), protected by
	 * `toksets_lock` so concurrent `&Fs` operations can track/unpin sets. */
	spinlock_t toksets_lock;
	struct list_head toksets;
	struct tess_fs *fs;
	struct super_block *sb;
	u32 n_disks;
	struct tess_disk *disks;	/* index - 1; never moves */
	u32 disks_cap;			/* entries allocated */
	struct mutex open_lock;		/* opening members after the mount */
	bool open_lock_init;
	bool mounted_once;		/* labels checked by the core */
	bool adding;			/* tess fs add-disk on this mount */
	char *name;			/* file system name (mount source) */
	u64 block_size;
	u64 sys_block_size;
	u64 sub_size;
	bool data_csum;			/* INCOMPAT_DATA_CSUM (§7.6) */
	u32 rec_per_unit;		/* sub_size / inode_size, constant */
	struct delayed_work sync_work;
	/* A commit started early, dirty metadata half way to the journal's
	 * limit (tess_unlock, tess_commit_work). */
	struct work_struct commit_work;
	/* The periodic commit's I/O runs without the mount lock (§9.5):
	 * calls that write the journal meanwhile wait on commit_wq. */
	bool committing;
	/* tess_commit_wait task starting a commit (under `lock`): a call of
	 * that commit asked to wait for one never starts another, while other
	 * tasks wait on commit_wq instead of spinning until s->committing. */
	struct task_struct *commit_starter;
	wait_queue_head_t commit_wq;
	/* Reports to the allocation manager (§10.7), and their buffers. */
	struct mutex alloc_lock;
	struct delayed_work alloc_work;
	void *alloc_rep, *alloc_sum;
	bool alloc_running;
	atomic64_t alloc_sync_gen;
	bool mounted;
	u8 fs_id[16];
	u32 token_server;
	struct list_head list;		/* tm.mounts */
	atomic_t refs;			/* revoke handlers using it */
	wait_queue_head_t refs_wq;
	/* Token events per local token bucket (pin dropped, revoke ended). */
	atomic_long_t tok_ev[TESS_LOCAL_TOK_BUCKETS];
	wait_queue_head_t tok_wq[TESS_LOCAL_TOK_BUCKETS];
	/* Bumped whenever the metadata token is lost: cached dentries and
	 * attributes from before are revalidated (d_time holds the value). */
	atomic_long_t meta_gen;
	/* Active shipped mutations per directory hash bucket (§9.8, §11.2):
	 * non-zero while a metanode runs a remote namespace change on a
	 * directory in this bucket, forcing dentry/dircache revalidation
	 * across the [commit, dgen-bump] window under shared meta_rwsem. */
#define TESS_DIR_BUSY_BUCKETS 64
	atomic_t dir_mut_busy[TESS_DIR_BUSY_BUCKETS];
	/* statCache & extCache generations (§11.2): rec_all/obj_all grow when
	 * bulk tokens are shed; per-bucket counters grow when an InodeRec,
	 * InodeObj, or Range token leaves >= RO. */
#define TESS_STAT_BUCKETS 256
	atomic_long_t rec_all;
	atomic_long_t rec_bucket[TESS_STAT_BUCKETS];
	atomic_long_t range_bucket[TESS_STAT_BUCKETS];
	atomic_long_t obj_all;
	atomic_long_t obj_bucket[TESS_STAT_BUCKETS];
	/* The node was expelled: every operation fails with -EIO. */
	bool expelled;
	/* Shut down (FS_IOC_SHUTDOWN): no write starts any more; expelled once
	 * the last one ended. */
	bool stopping;
	/* The node whose journal this handle replays (tm.recoveries). */
	u32 recovers;
	/* Withdrawn after a metadata I/O error (§15.5): tokens forgotten,
	 * the token server has another node replay this node's journal. */
	bool withdrawn;
	/* Writes started and not ended: a withdraw is reported once there
	 * are none, else one could land after the journal was replayed and
	 * others changed the block (tess_write_enter). */
	atomic_t writes;
	/* Detached by a newer mount while lazy-unmounted. */
	bool retired;
	/* The node goes on with the withdraw by itself (tess_leave). */
	bool left;
	struct delayed_work withdraw_work;
	u64 expels;			/* tm.expels when mounted */
	/* POSIX locks (§11.9): the owners with a request to the home under
	 * way, hashed; and the work that tells the home what is held when it may
	 * have it wrong. */
	struct tess_plock_turns plock_turns[1 << TESS_PLOCK_TURN_BITS];
	struct delayed_work plock_work;
	bool errors_shutdown;		/* errors=shutdown */
	bool read_first;		/* readReplicaPolicy=first (§12) */
	/* The write cache (§8.6): an fsync logs at most this many bytes of a
	 * block in the journal (0: off); pieces logged and not home yet,
	 * pieces retired and commits (counted), and the home writes and
	 * drains waiting for them. */
	u32 write_cache;
	/* Namespace operations ship to a directory's metanode (§9.8): the
	 * committed feature level is 3 or more. */
	bool dir_ship;
	/* A stat asks a file's XW holder for its size and times (DIR ATTR,
	 * §9.2): the committed feature level is 4 or more. */
	bool attr_probe;
	/* A writer of a file another node holds the block map of asks it to
	 * map its blocks and publish its size (FMAP/FWRITTEN/FSIZE, §9.9):
	 * the committed feature level is 5 or more. */
	bool file_ship;
	bool heat_on;			/* FILE_HEAT tracking active (§17.4) */
	atomic_t data_pending;
	atomic_t data_retires;
	atomic_t data_commits;		/* commits that may have made pieces durable */
	wait_queue_head_t data_wq;
	/* Completed UNWRITTEN writeback groups and tail subblocks waiting for
	 * a data flush before clearing UNWRITTEN (§8.2, §11.4). */
	spinlock_t ioend_lock;
	struct list_head ioends;
	struct list_head tail_ioends;
	struct delayed_work ioend_work;
	atomic_t ioend_blocks;
	atomic_t ioend_sync_waiters;
	wait_queue_head_t ioend_wq;
	/* Mount-wide in-flight writeback batches across async WB_SYNC_NONE
	 * passes (§11.4). */
	atomic_t wb_inflight;
	wait_queue_head_t wb_wq;
	bool meta_trace;		/* trace_meta applied to this mount */
	/* Token requests to the server in flight (a revoke of a key this
	 * node does not hold says whether it may still get it). */
	atomic_t tok_inflight;
	/*
	 * Write intents (§12.4a): data writes in flight per write epoch
	 * (parity of the epoch), counted when mapped under the mount lock.
	 * The periodic sync closes the intents of an epoch once its writes
	 * are done. wr_epoch changes under the mount lock only.
	 */
	u32 wr_epoch;
	atomic_t wr_inflight[2];
	/* Directory metanodes (§9.8), vfs/dir.c. */
	struct tess_dirs *dirs;
	/* The last file a metanode created for this node: the Open token of
	 * its first open here prefetches the keys of the next ones (tok.c). */
	u64 ship_ino;
	/* Unlinked inodes to free in the background (tess_reap, §10.4):
	 * struct tess_reap items under reap_lock, n_reaps of them, the
	 * first queued at reap_since; reap_work frees them in batches. */
	spinlock_t reap_lock;
	struct list_head reaps;
	unsigned int n_reaps;
	unsigned long reap_since;
	u64 reap_seq;
	u64 reap_done;
	wait_queue_head_t reap_wq;
	DECLARE_BITMAP(reap_nodes, 256);
	struct delayed_work reap_work;
	/* Gives back the tokens of inode record units freed here
	 * (tess_shed_work, §9.8); coalesced via delayed work after reaps. */
	struct delayed_work shed_work;
	/* Bounded token cache reclamation (§9.5): tracks approximate cached
	 * token count, shrinker demand, VFS-evicted user inodes, and background
	 * reclaim work. */
	atomic_t tok_cached;
	atomic_t reclaim_want;
	spinlock_t evict_lock;
	u64 evict_ring[256];
	u32 evict_head;
	u32 evict_count;
	struct work_struct reclaim_work;
	/* Frees what failed nodes had open after it was deleted. */
	struct work_struct orphan_work;
	/* Token reclaim is left alone until then (jiffies): it went through
	 * every token and found next to nothing to give up. */
	unsigned long reclaim_after;
	/* reclaim_work's: the cap of its last pass, and that it goes on
	 * down to its target. */
	unsigned int reclaim_cap;
	bool reclaim_active;
	/* Inodes open here whose Open token another node asked for in XW
	 * (to free it, unlinked there): their last close here looks at the
	 * link count again (tess_file_release). */
	struct xarray open_wanted;
	/* Inodes holding a cached Open(RO) pin on this mount, indexed by
	 * i_ino under open_cached_lock (nests outside ti->open_lock). */
	spinlock_t open_cached_lock;
	DECLARE_HASHTABLE(open_cached, 8);
	/* Inodes holding a cached full-file Range(RO) [0, U64_MAX) pin for
	 * lockless buffered reads (§11.2), indexed by i_ino under range_ro_lock. */
	spinlock_t range_ro_lock;
	DECLARE_HASHTABLE(range_ro_cached, 8);
	wait_queue_head_t ro_read_wq;
	/* Counters (§21.1, METRICS). */
	struct tess_mount_counters cnt;
	/* Block-sized bounce buffers kept for reuse (tess_buf_get). */
	spinlock_t bufs_lock;
	int n_bufs;
	void *bufs[TESS_BUF_POOL];
	/* Multi-block (1 MiB) remote NSD writeback run buffers kept for reuse
	 * (tess_runbuf_get, §11.4). */
#define TESS_RUNBUF_POOL 16
	spinlock_t runbufs_lock;
	int n_runbufs;
	void *runbufs[TESS_RUNBUF_POOL];
	/* In-flight directory metadata / small-file prefetch items on ra_wq. */
	atomic_t ra_dir_active;
	unsigned long pool_sync_at;
};

/* Decoded directory entry cache (§11.2): bounded per VFS directory inode. */
#define TESS_DIRCACHE_MAX_ENTS	2048
#define TESS_DIRCACHE_MAX_BYTES	(64U * 1024U)

struct tess_dircache_ent {
	u64 next;	/* cookie after this entry */
	u64 ino;
	u16 name_off;	/* byte offset into packed names[] table */
	u8 name_len;
	u8 ftype;	/* DT_* */
	u32 name_hash;	/* full_name_hash(NULL, name, name_len) */
};

struct tess_dircache {
	struct rcu_head rcu;
	refcount_t ref;
	unsigned long gen;	/* valid iff gen == tess_dircache_gen(dir) */
	loff_t eof_pos;		/* terminal ctx->pos at EOF */
	u32 n_ents;
	struct tess_dircache_ent ents[];	/* followed by packed char names[] */
};

/* Per-inode Extent Cache run (§11.2): maps contiguous logical blocks to
 * contiguous physical disk locations, invalidated on InodeRec/InodeObj
 * revoke or local block-map mutations. */
#define TESS_EXT_CACHE_MAX 1024

struct tess_ext_run {
	u64 logical;			/* first logical block */
	u32 count;			/* contiguous blocks (>= 1) */
	u32 len;			/* byte length per block (bs if count > 1) */
	u32 disk;			/* primary disk (0 = hole) */
	u64 off;			/* primary byte offset of `logical` */
	struct tess_copy alt[2];	/* mirror copies of `logical` */
};

/* In-core inode. */
struct tess_inode {
	struct inode vfs;
	/*
	 * The node holds the file's range token in XW: the in-memory size
	 * and mtime are authoritative (buffered writes may not have reached
	 * the core yet). Cleared when the token is revoked.
	 */
	bool size_valid;
	/*
	 * The node holds the range token (RO or XW) and read the size since
	 * it got it: reads need not ask the core again (nobody else can
	 * change the size meanwhile). Cleared when the token goes.
	 */
	bool size_fresh;
	/* The metanode that unlinked it frees it (§9.8): evict leaves it.
	 * Set with tess_mark_freed(), cleared by an open (tess_file_open). */
	bool freed;
	/* This node freed it (tess_free_orphan, §10.4) or saw it freed
	 * elsewhere (-ESTALE): its number may be another file's from then on,
	 * so nothing of it is written. */
	bool dead;
	/* An O_TMPFILE file linkat(2) has not named yet: link count 0, but
	 * its size and times are published as a named file's are, since a
	 * link may name it after its fsync (and an fsync must keep them). */
	bool tmpfile;
	/* The node that mapped this file's last writeback group for it
	 * (FMAP, §9.9; 0: none): its inode writeback publishes the size
	 * there (FSIZE) instead of taking the inode record token. */
	u32 fmeta;
	/* Open files of this inode on this node, and one shared Open{ino} RO
	 * pin retained across closes until unlinked or revoked (§11.2). */
	spinlock_t open_lock;
	struct hlist_node open_node;
	bool open_cached;
	bool open_wanted;
	atomic_t opens;
	/* Cached full-file Range(RO) [0, U64_MAX) pin for lockless buffered
	 * reads (§11.2): range_ro_refs is 0 when unpinned, 1 when idle-pinned,
	 * and 1 + N with N active readers. List/flags under mount lock. */
	struct hlist_node range_ro_node;
	bool range_ro_cached;
	bool range_ro_draining;
	atomic_t range_ro_refs;
	/* In-flight UNWRITTEN tail subblock writeback (§11.4): modifying maps
	 * of `unw_tail_blk` wait on s->ioend_wq until cleared. */
	atomic_t unw_tail_busy;
	u64 unw_tail_blk;
	/* chattr flags (TESS_IFL_*) as last read from the core. */
	u32 iflags;
	/* Fast no-xattr cache (§16.5): true when xattr_len == 0 && xattr_blk
	 * is a hole, validated against InodeRec token generation and mode. */
	bool no_xattr;
	u64 xattr_unit;
	unsigned long xattr_rec_base;
	/* statCache (§11.2): InodeRec unit id and generations at which the
	 * VFS inode's attributes and full-file Range(RO) were verified. */
	u64 rec_unit;
	atomic_long_t local_attr_gen;
	unsigned long attr_gen;
	unsigned long range_ok_gen;
	/* A directory's names may have changed without this node seeing
	 * it: raised when its InodeObj token goes or, on its metanode, when
	 * another node's change runs here (§9.8). Its dentries are valid
	 * while their d_time is tess_dentry_gen(dir). */
	atomic_long_t dgen;
	/* Decoded directory entry stream (§11.2): valid while its gen
	 * equals tess_dircache_gen(dir) (meta_gen + dgen + dc_gen). */
	struct tess_dircache __rcu *dircache;
	atomic_long_t dc_gen;
	unsigned long dc_skip_gen;
	/* Folios under writeback as write cache pieces, by index (§8.6):
	 * durable in the journal, so an fsync does not wait for their home
	 * writes. Empty when the inode goes (their writeback pins it). */
	struct xarray pieces;
	/* Non-piece file data writes completed on this inode, and how many a
	 * completed fsync flush covers (§11.4). */
	atomic64_t fdata_seq, fdata_flushed;
	/* In-flight UNWRITTEN async O_DIRECT block ranges, under vfs.i_lock. */
	struct list_head uw_dios;
	/* Uncached disk read seen since last FILE_HEAT bump (§17.4). */
	atomic_t uncached_read;
	unsigned long heat_at;
	/* Directory small-file sibling readahead state (§11.5). */
	u64 sf_prev_ino;
	u64 sf_cursor;
	u32 sf_batches;
	/* Per-inode Extent Cache (§11.2): maps logical blocks to disk locations
	 * without taking s->meta_rwsem. Protected by ext_rwsem. */
	struct rw_semaphore ext_rwsem;
	struct tess_ext_run *exts;
	u32 n_exts;
	u32 cap_exts;
	unsigned long ext_gen;
	atomic_long_t local_ext_gen;
	/* Unreserved buffered-write blocks accounted to this inode (§10.6). */
	atomic64_t unres_blocks;
	u64 last_unres_blk;
};

/* Minimum interval between FILE_HEAT updates per inode per node (§17.4). */
#define TESS_HEAT_INTERVAL (60 * HZ)

/*
 * Access pattern of one open regular file (§11.5): the last accesses
 * (offset, length), classified on each read.
 */
#define TESS_PAT_HIST 8

struct tess_pattern {
	spinlock_t lock;
	u32 n;				/* accesses recorded, up to HIST */
	u64 off[TESS_PAT_HIST], len[TESS_PAT_HIST];
	u64 prefetched;			/* end of the last strided prefetch */
};

/* Per open regular file (`file->private_data`). */
struct tess_file {
	/* Flock mode pinned + 1 (0: none), see vfs/flock.c. */
	uintptr_t flock_mode;
	struct tess_pattern pat;
};

/* Regular files always have a `struct tess_file` (tess_file_open). */
static inline uintptr_t *tess_flock_slot(struct file *file)
{
	if (S_ISREG(file_inode(file)->i_mode))
		return &((struct tess_file *)file->private_data)->flock_mode;
	return (uintptr_t *)&file->private_data;
}

/*
 * Hinted prefetch (§11.5): `ioctl(fd, TESS_IOC_PREFETCH, &p)` reads the
 * given ranges of a regular file ahead, in parallel.
 */
#define TESS_PREFETCH_RANGES 16

struct tess_prefetch {
	__u32 n;
	__u32 flags;		/* 0 */
	struct {
		__u64 off, len;
	} r[TESS_PREFETCH_RANGES];
};

#define TESS_IOC_PREFETCH _IOW('T', 0x10, struct tess_prefetch)

long tess_prefetch_ioctl(struct file *file, void __user *arg);

/*
 * Zero-copy block donation (§18a.4): `ioctl(dst_fd, TESS_IOC_DONATE_BLOCKS, &d)`
 * moves whole-block aligned private pointers from `src_fd` into `dst_fd`.
 */
struct tess_donate_req {
	__s32 src_fd;
	__u32 flags;		/* 0 */
	__u64 src_off;
	__u64 dst_off;
	__u64 len;
	__u64 donated;		/* bytes donated (output) */
};

#define TESS_IOC_DONATE_BLOCKS _IOWR('T', 0x11, struct tess_donate_req)

long tess_donate_ioctl(struct file *file, void __user *arg);

static inline struct tess_inode *TESS_I(struct inode *inode)
{
	return container_of(inode, struct tess_inode, vfs);
}

static inline struct tess_sb *TESS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

static inline void tess_meta_gen_bump(struct tess_sb *s)
{
	atomic_long_inc_return(&s->meta_gen);
}

static inline bool tess_dir_mut_busy(struct inode *dir)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);

	return atomic_read_acquire(
		       &s->dir_mut_busy[dir->i_ino & (TESS_DIR_BUSY_BUCKETS - 1)]) !=
	       0;
}

/* What a dentry of `dir` looked up now is valid for: the mount's
 * meta_gen (raised by a withdraw) plus the directory's dgen. Both only
 * grow, so the sum moves on when either does. */
static inline unsigned long tess_dentry_gen(struct inode *dir)
{
	return atomic_long_read(&TESS_SB(dir->i_sb)->meta_gen) +
	       atomic_long_read(&TESS_I(dir)->dgen);
}

static inline unsigned long tess_dircache_gen(struct inode *dir)
{
	return tess_dentry_gen(dir) + atomic_long_read(&TESS_I(dir)->dc_gen);
}

static inline unsigned long tess_rec_base_gen(struct tess_sb *s, u64 unit)
{
	unsigned long g = atomic_long_read(&s->meta_gen) +
			  atomic_long_read(&s->rec_all) +
			  atomic_long_read(&s->rec_bucket[unit & (TESS_STAT_BUCKETS - 1)]);

	return g ?: 1;
}

static inline unsigned long tess_inode_attr_gen(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);
	unsigned long g = tess_rec_base_gen(TESS_SB(inode->i_sb),
					    READ_ONCE(ti->rec_unit)) +
			  atomic_long_read(&ti->local_attr_gen);

	return g ?: 1;
}

static inline unsigned long tess_range_gen(struct tess_sb *s, u64 ino)
{
	unsigned long g = atomic_long_read(&s->meta_gen) +
			  atomic_long_read(&s->range_bucket[ino & (TESS_STAT_BUCKETS - 1)]);

	return g ?: 1;
}

static inline void tess_rec_gone_unit(struct tess_sb *s, u64 unit)
{
	atomic_long_inc(&s->rec_bucket[unit & (TESS_STAT_BUCKETS - 1)]);
}

static inline void tess_range_gone_ino(struct tess_sb *s, u64 ino)
{
	atomic_long_inc(&s->range_bucket[ino & (TESS_STAT_BUCKETS - 1)]);
}

static inline void tess_obj_gone_ino(struct tess_sb *s, u64 ino)
{
	atomic_long_inc(&s->obj_bucket[ino & (TESS_STAT_BUCKETS - 1)]);
}

static inline unsigned long tess_inode_ext_gen(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	unsigned long g = tess_rec_base_gen(s, READ_ONCE(ti->rec_unit)) +
			  atomic_long_read(&s->obj_all) +
			  atomic_long_read(&s->obj_bucket[inode->i_ino & (TESS_STAT_BUCKETS - 1)]) +
			  atomic_long_read(&ti->local_ext_gen);

	return g ?: 1;
}

static inline void tess_extcache_invalidate(struct inode *inode)
{
	atomic_long_inc(&TESS_I(inode)->local_ext_gen);
}

void tess_extcache_free(struct inode *inode);
bool tess_extcache_lookup(struct inode *inode, u64 blk, struct tess_loc *out);
void tess_extcache_insert(struct inode *inode, u64 blk,
			  const struct tess_loc *loc, unsigned long gen);
void tess_extcache_upsert(struct inode *inode, u64 blk,
			  const struct tess_loc *loc, unsigned long gen);

static inline void tess_statcache_invalidate(struct inode *inode)
{
	atomic_long_inc(&TESS_I(inode)->local_attr_gen);
	WRITE_ONCE(TESS_I(inode)->attr_gen, 0);
}

/* Inode number of the root directory's `.snapshots`; an independent
 * fileset's is this minus its fileset id. Above every user and snapshot
 * inode (ids below 2^22: below 2^62). Inlined for tess_d_revalidate. */
#define TESS_SNAPDIR_INO (~0ULL >> 1)
#define TESS_SNAPDIR_SPACES (1ULL << 32)

static inline bool tess_is_snapdir_ino(u64 ino)
{
	return ino <= TESS_SNAPDIR_INO &&
	       ino > TESS_SNAPDIR_INO - TESS_SNAPDIR_SPACES;
}

static inline bool tess_is_snap_ino(u64 ino)
{
	return (ino >> TESS_SNAP_SHIFT) || tess_is_snapdir_ino(ino);
}

/* The mount's state for tess_core::mount (TESS_MOUNT_*). */
static inline u32 tess_mount_state(struct tess_sb *s)
{
	return (READ_ONCE(s->mounted) ? TESS_MOUNT_UP : 0) |
	       (READ_ONCE(s->stopping) ? TESS_MOUNT_STOPPING : 0) |
	       (READ_ONCE(s->expelled) ? TESS_MOUNT_EXPELLED : 0) |
	       (READ_ONCE(s->withdrawn) ? TESS_MOUNT_WITHDRAWN : 0) |
	       (s->errors_shutdown ? TESS_MOUNT_ERRORS_SHUTDOWN : 0);
}

/* What an operation that takes its tokens in `mode` wants (TESS_WANT_*). */
static inline u32 tess_want(u32 mode)
{
	return mode == TESS_MODE_XW ? TESS_WANT_CHANGE : TESS_WANT_READ;
}

/* 0 if the mount lets `want` (TESS_WANT_*) start, else the error it gets
 * (§15.5). A mount in good order is not worth a call. */
static inline int tess_mount_refuses(struct tess_sb *s, u32 want)
{
	if (likely(!READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
		   (want != TESS_WANT_BACKGROUND || READ_ONCE(s->mounted))))
		return 0;
	return tess_mount_refusal(tess_mount_state(s), want);
}

static inline bool tess_range_ro_try_get(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);
	struct tess_sb *s = TESS_SB(inode->i_sb);

	if (READ_ONCE(s->expelled) || READ_ONCE(ti->range_ro_draining))
		return false;
	return atomic_inc_not_zero(&ti->range_ro_refs);
}

static inline void tess_range_ro_put(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);

	if (atomic_dec_and_test(&ti->range_ro_refs))
		wake_up_all(&TESS_SB(inode->i_sb)->ro_read_wq);
}

void tess_range_ro_drop_inode(struct inode *inode);
void tess_range_ro_drop_ino(struct tess_sb *s, u64 ino);

static inline bool tess_statcache_attr_valid(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	unsigned long ag = READ_ONCE(ti->attr_gen);

	if (!ag || tess_is_snap_ino(inode->i_ino) ||
	    READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn) ||
	    READ_ONCE(ti->freed))
		return false;
	smp_rmb();
	return ag == tess_inode_attr_gen(inode);
}

static inline bool tess_statcache_valid(struct inode *inode, u32 mask)
{
	if (!tess_statcache_attr_valid(inode))
		return false;
	if (S_ISREG(inode->i_mode) &&
	    (mask & (STATX_SIZE | STATX_BLOCKS | STATX_MTIME | STATX_CTIME))) {
		struct tess_sb *s = TESS_SB(inode->i_sb);
		struct tess_inode *ti = TESS_I(inode);
		unsigned long rg = READ_ONCE(ti->range_ok_gen);

		if (!rg || !READ_ONCE(ti->size_fresh))
			return false;
		smp_rmb();
		if (rg != tess_range_gen(s, inode->i_ino))
			return false;
	}
	return true;
}

void tess_sb_init_temp_locks(struct tess_sb *s);
int tess_sb_init_locks(struct tess_sb *s);
void tess_sb_destroy_locks(struct tess_sb *s);
void tess_tok_detach_all(struct tess_sb *s);
void tess_tok_attach_all(struct tess_sb *s);
void tess_tok_all_lock(struct tess_sb *s);
void tess_tok_all_unlock(struct tess_sb *s);
void tess_lock(struct tess_sb *s);
bool tess_trylock(struct tess_sb *s);
void tess_unlock(struct tess_sb *s);
unsigned int tess_rd_lock(struct tess_sb *s);
void tess_rd_unlock(struct tess_sb *s, unsigned int nofs);
void tess_barrier_write_lock(struct tess_sb *s);
void tess_barrier_write_unlock(struct tess_sb *s);
void tess_lock_report(struct tess_sb *s, const char *why);
void tess_lock_reporting(struct tess_sb *s, const char *why,
			 unsigned long report_at);
/* Sharded local token bucket ops (§11.2): never take s->meta_rwsem. */
int tess_tok_pin_key(struct tess_sb *s, u32 kt, u64 ino, u32 mode, long *ev);
int tess_tok_pin_range_key(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			   u64 end, long *ev);
void tess_tok_unpin_key(struct tess_sb *s, u32 kt, u64 ino);
void tess_tok_unpin_mode_key(struct tess_sb *s, u32 kt, u64 ino, u32 mode);
void tess_tok_unpin_range_key(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			      u64 end);
u32 tess_tok_mode_key(struct tess_sb *s, u32 kt, u64 ino);
u32 tess_tok_pins_key(struct tess_sb *s, u32 kt, u64 ino);
u32 tess_tok_xpins_key(struct tess_sb *s, u32 kt, u64 ino);
void tess_tok_lower_key(struct tess_sb *s, u32 kt, u64 ino, u32 mode);
void tess_tok_seq_key(struct tess_sb *s, u32 kt, u64 ino, u64 *seq);
void tess_tok_answered_key(struct tess_sb *s, u32 kt, u64 ino, u64 ticket);
u32 tess_tok_granted_key(struct tess_sb *s, u32 kt, u64 ino, u32 got, u64 seq,
			 u64 now_ms);
bool tess_tok_granted_range_key(struct tess_sb *s, u64 ino, u32 got, u64 start,
				u64 end, u64 seq, u64 now_ms,
				struct tess_brange *added);
u32 tess_tok_granted_extra_key(struct tess_sb *s, u32 kt, u64 ino, u32 got,
			       u64 seq, struct tess_brange *added);
int tess_tok_begin_revoke_key(struct tess_sb *s, u32 kt, u64 ino, bool force,
			      u64 now_ms, long *ev);
int tess_tok_begin_revoke_range_key(struct tess_sb *s, u64 ino, u64 start,
				    u64 end, bool force, u64 now_ms, long *ev);
void tess_tok_end_revoke_key(struct tess_sb *s, u32 kt, u64 ino, u32 kept,
			     bool idle, u64 ticket, u64 *seq);
void tess_tok_end_revoke_range_key(struct tess_sb *s, u64 ino, u64 start,
				   u64 end, u32 kept, bool idle, u64 ticket,
				   u64 *seq);
u32 tess_tok_rec_key(struct tess_sb *s, u64 ino, u64 *unit);
u8 tess_tok_stat_usable_fast(struct tess_sb *s, u64 ino, u64 *unit);
struct tess_tokset;
void tess_tokset_used(struct tess_sb *s, struct tess_tokset *ts);

/*
 * Run a tess_fs_* call until it no longer needs I/O, executing the queued
 * I/O in between. Caller holds the mount lock. Evaluates to 0 or -errno.
 */
#define TESS_MAX_RETRIES 100000
/*
 * Run a core call to completion with the mount locked: perform the I/O it
 * queues and retry while it needs reads, and acquire the metadata tokens
 * it needs (tess_tok_need drops the mount lock while it waits). The tokens
 * an operation needed stay pinned until it ends (struct tess_tokset).
 *
 * TESS_RUN_RD also reads the metadata a round needs without the mount
 * lock (tess_drain_reads, §8.1), so other operations of the mount go on
 * meanwhile: for operations that may see the mount change between their
 * rounds, as they do while a token is acquired (lookups, attributes,
 * readdir, and namespace changes the VFS serializes itself). A round
 * whose read was overtaken by a change reads under the lock next time.
 */
#define TESS_MAX_TOK_ROUNDS 1000
#define TESS_RUN(s, call) TESS_RUN_HOW(s, call, false)
#define TESS_RUN_RD(s, call) TESS_RUN_HOW(s, call, true)
#define TESS_RUN_HOW(s, call, rd) ({					\
	struct tess_tokset *__ts = NULL;				\
	int __r, __e, __n = 0, __t = 0;					\
	bool __locked = !(rd);						\
	for (;;) {							\
		__r = (call);						\
		if (__r == TESS_NEED_IO && !__locked) {			\
			__e = tess_drain_reads(s);			\
			__locked = __e > 0;				\
			if (__e > 0)					\
				__e = 0;				\
		} else {						\
			__e = tess_drain(s);				\
			__locked = !(rd);				\
		}							\
		if (__e) {						\
			__r = __e;					\
			break;						\
		}							\
		if (__r == TESS_NEED_DISK) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
							: tess_disks_grow(s); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_COMMIT) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
							: tess_commit_wait(s); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_DRAIN) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
							: tess_data_drain(s); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_ALLOC) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
							: tess_alloc_sync_locked(s); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_TOK) {				\
			__e = ++__t > TESS_MAX_TOK_ROUNDS ? -EDEADLK	\
							  : tess_tok_need(s, &__ts); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r != TESS_NEED_IO) {				\
			if (__t && __ts)				\
				tess_tokset_used((s), __ts);		\
			break;						\
		}							\
		if (++__n > TESS_MAX_RETRIES) {				\
			__r = -EIO;					\
			break;						\
		}							\
	}								\
	if (__ts)							\
		tess_tokset_done(s, __ts);				\
	tess_note_op_retries((s), __n + __t);				\
	__r;								\
})

static inline void tess_note_op_retries(struct tess_sb *s, int retries)
{
	int b = retries <= 3 ? retries : (retries <= 7 ? 4 : 5);

	if (b >= 0)
		atomic64_inc(&s->cnt.op_retries[b]);
}

/*
 * Run a concurrent `&Fs` operation under shared `meta_rwsem` read lock
 * (`tess_rd_lock` / `tess_meta_begin_concurrent`) with a caller-local
 * `struct tess_op *` (§11.2, §11.10).
 *
 * Hot cache/token hits and concurrent sharded mutations execute in parallel
 * across all CPUs without ever acquiring `meta_rwsem` for write. Rare cold
 * token misses, journal-threshold waits, and structural-reload fallbacks
 * (`TESS_NEED_EXCL`) transiently upgrade or fall back to `call_excl`.
 */
#define TESS_RUN_C(s, op, nofs, call_c, call_excl) ({			\
	struct tess_tokset *__ts = NULL;				\
	int __r, __e, __n = 0, __t = 0;					\
	for (;;) {							\
		__r = (call_c);						\
		__e = tess_drain_op((s), (op), &(nofs));		\
		if (__e < 0) {						\
			__r = __e;					\
			break;						\
		}							\
		if (__r == TESS_NEED_EXCL) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			tess_rd_unlock((s), (nofs));			\
			tess_lock((s));					\
			__r = TESS_RUN_RD((s), (call_excl));		\
			tess_unlock((s));				\
			(nofs) = tess_rd_lock((s));			\
			break;						\
		}							\
		if (__r == TESS_NEED_DISK) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
				: tess_disks_grow_concurrent((s), &(nofs)); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_COMMIT) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
				: tess_commit_wait_concurrent((s), &(nofs)); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_DRAIN) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
				: tess_data_drain_concurrent((s), &(nofs)); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_ALLOC) {				\
			if (__ts) {					\
				tess_tokset_done((s), __ts);		\
				__ts = NULL;				\
			}						\
			__e = ++__n > TESS_MAX_RETRIES ? -EIO		\
				: tess_alloc_sync_concurrent((s), &(nofs)); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r == TESS_NEED_TOK) {				\
			__e = ++__t > TESS_MAX_TOK_ROUNDS ? -EDEADLK	\
				: tess_tok_need_op((s), (op), &__ts, &(nofs)); \
			if (__e) {					\
				__r = __e;				\
				break;					\
			}						\
			continue;					\
		}							\
		if (__r != TESS_NEED_IO) {				\
			if (__t && __ts)				\
				tess_tokset_used((s), __ts);		\
			break;						\
		}							\
		if (++__n > TESS_MAX_RETRIES) {				\
			__r = -EIO;					\
			break;						\
		}							\
	}								\
	if (__ts)							\
		tess_tokset_done((s), __ts);				\
	tess_note_op_retries((s), __n + __t);				\
	__r;								\
})

/*
 * The time of a change: the coarse clock, as current_time() of the VFS
 * (file_update_time, chmod's ctime), so times set here and there are in
 * order.
 */
static inline struct tess_ts tess_now(void)
{
	struct timespec64 t;

	ktime_get_coarse_real_ts64(&t);
	return (struct tess_ts){ .sec = t.tv_sec, .nsec = t.tv_nsec };
}

/* vfs/tok.c: tokens of a mount (§9). Get/put pin a token in at least
 * `mode`, acquiring it first; no lock may be held. */
/* Milliseconds for token hold windows (never 0). */
static inline u64 tess_now_ms(void)
{
	return div_u64(ktime_get_ns(), NSEC_PER_MSEC) + 1;
}

int tess_tok_open_once(struct tess_sb *s, u64 ino, u32 mode, u32 *got,
		       u64 *seq);
int tess_tok_open_ro_once(struct tess_sb *s, u64 dir_ino, u64 ino, u32 *got,
			  u64 *seq);
int tess_tok_get_or_ship(struct tess_sb *s, u64 dir, u32 mode, u32 *node);
int tess_tok_get(struct tess_sb *s, u32 key_type, u64 ino, u32 mode);
struct tess_tok_extra;
int tess_tok_get_with(struct tess_sb *s, u32 key_type, u64 ino, u32 mode,
		      struct tess_tok_extra *x);
void tess_tok_put(struct tess_sb *s, u32 key_type, u64 ino);
/* tess_tok_acquire from the current token server, counted (§21.1). */
int tess_tok_acquire_counted(struct tess_sb *s, u32 key_type, u64 ino,
			     u32 mode, const struct tess_brange *want, u32 *got,
			     u64 *seq, struct tess_brange *granted);
/* Pin the bytes [start, end) of file `ino`'s range token in `mode`,
 * acquiring them (and as far on as nobody else holds, §9.2) if needed.
 * `*added`: the span of bytes newly held (end 0: none), whose cached
 * pages may be older than another node's writes. */
int tess_range_tok_get(struct tess_sb *s, u64 ino, u32 mode, u64 start,
		       u64 end, struct tess_brange *added);
int tess_range_tok_get_or_ship(struct tess_sb *s, u64 ino, u32 *node);
void tess_range_tok_put(struct tess_sb *s, u64 ino, u32 mode, u64 start,
			u64 end);
/* A grant of all of file `ino`'s range token acquired by hand: installed,
 * cached pages of bytes newly held dropped. Mount unlocked. */
void tess_range_granted(struct tess_sb *s, u64 ino, u32 got, u64 seq);
/* Release a Flock/Open pin taken in `mode` by tess_pin_held(). */
void tess_tok_put_mode(struct tess_sb *s, u32 key_type, u64 ino, u32 mode);
/* Pin a Flock/Open token; a holder that keeps it fails it without wait. */
int tess_pin_held(struct tess_sb *s, u32 kt, u64 ino, u32 mode, bool wait);
int tess_pin_open(struct tess_sb *s, u64 dir_ino, u64 ino, bool ro_data);
/* A new MOUNT_PREPARE: live mounts of its file system take its policy. */
void tess_prepare_changed(const void *blob, size_t len);
/* Snapshots in the namespace (vfs/snap.c, §16.1). */
#define TESS_SNAPDIR_NAME ".snapshots"
bool tess_is_snapdir_name(struct inode *dir, const struct qstr *name);
bool tess_is_snapdir(struct inode *dir, struct dentry *d);
int tess_snapdir_revalidate(struct inode *dir, const struct qstr *name,
			    struct dentry *d);
struct dentry *tess_snapdir_lookup(struct inode *dir, struct dentry *d);
int tess_snapshot_op(struct tess_sb *s, u32 op, const u8 *name, size_t len,
		     const u8 *fset, size_t fset_len, bool ext, u8 *out,
		     size_t cap, u32 *n);
/* Free orphans nobody has open (mount, §10.3). */
void tess_reclaim_orphans(struct tess_sb *s);
void tess_orphan_work(struct work_struct *w);
void tess_finish_shifts(struct tess_sb *s);
/* Metadata token pinned and the mount locked, or an error. */
/*
 * Acquire the metadata token the last core call asked for; called with the
 * mount locked, drops the lock while waiting. `*ts` collects the tokens of
 * one operation (allocated on first use): they are pinned in key order and
 * stay pinned until tess_tokset_done, so the operation cannot lose one
 * while it waits for the next, and two operations never wait for each
 * other in a cycle.
 */
struct tess_tokset;
int tess_tok_need(struct tess_sb *s, struct tess_tokset **ts);
int tess_tok_need_op(struct tess_sb *s, struct tess_op *op,
		     struct tess_tokset **tsp, unsigned int *nofsp);
int tess_meta_begin(struct tess_sb *s, u32 mode);
void tess_meta_end(struct tess_sb *s);
int tess_meta_begin_concurrent(struct tess_sb *s, u32 mode,
			       unsigned int *nofsp);
void tess_meta_end_concurrent(struct tess_sb *s, unsigned int nofs);
int tess_drain_op(struct tess_sb *s, struct tess_op *op, unsigned int *nofsp);
int tess_disks_grow_concurrent(struct tess_sb *s, unsigned int *nofsp);
int tess_commit_wait_concurrent(struct tess_sb *s, unsigned int *nofsp);
int tess_data_drain_concurrent(struct tess_sb *s, unsigned int *nofsp);
int tess_alloc_sync_concurrent(struct tess_sb *s, unsigned int *nofsp);
/* Unpin and free an operation's tokens; called with the mount locked. */
void tess_tokset_done(struct tess_sb *s, struct tess_tokset *ts);
/* Log the operations pinning a key and their stacks; mount locked. */
void tess_pins_report(struct tess_sb *s, u32 key_type, u64 ino);

/* vfs/flock.c */
int tess_flock(struct file *file, int cmd, struct file_lock *fl);
void tess_check_errors(struct tess_sb *s);
bool tess_withdrawn_unacked(struct tess_sb *s);
int tess_posix_lock(struct file *file, int cmd, struct file_lock *fl);
void tess_plock_work(struct work_struct *work);
bool tess_plock_settle_all(struct tess_sb *s, u32 limit_ms);
int tess_plock_call(const u8 fs_id[16], u32 op, const struct tess_plock *l,
		    u8 conflict[TESS_PLOCK_CONFLICT_LEN], bool *found, u64 *view);
/* Answer a revoke of a Flock token; called with the mount locked. */
void tess_flock_revoke(struct tess_sb *s, const struct tess_revoke_req *q,
		       u32 *kept, u64 *seq);

/* vfs/xattr.c */
struct posix_acl;
extern const struct xattr_handler *const tess_xattr_handlers[];
int tess_xattr_get(struct inode *inode, const char *name, void *buf,
		   size_t size);
bool tess_no_xattr_valid(struct inode *inode);
void tess_no_xattr_clear(struct inode *inode);
int tess_xattr_set(struct inode *inode, const char *name, const void *value,
		   size_t size, int flags);
ssize_t tess_listxattr(struct dentry *d, char *buf, size_t size);
struct posix_acl *tess_get_inode_acl(struct inode *inode, int type, bool rcu);
int tess_set_acl(struct mnt_idmap *idmap, struct dentry *d,
		 struct posix_acl *acl, int type);
int tess_acl_create(struct inode *dir, umode_t *mode,
		    struct posix_acl **dflt, struct posix_acl **acl);
int tess_acl_init(struct inode *inode, struct posix_acl *dflt,
		  struct posix_acl *acl);
void tess_forget_acls(struct tess_sb *s, u32 key_type, u64 id);
/* A walk over the cached inodes of one number; set `ino` only. */
struct tess_ino_walk {
	u64 ino;
	bool started;
	u32 gen;		/* the last one visited */
	struct inode *best;	/* the next one, only while it is looked for */
	u32 best_gen;
};

struct inode *tess_icached(struct tess_sb *s, u64 ino);
struct inode *tess_icached_gen(struct tess_sb *s, u64 ino, u32 gen);
struct inode *tess_icached_next(struct tess_sb *s, struct tess_ino_walk *w);
struct inode *tess_icached_rcu_next(struct tess_sb *s, struct tess_ino_walk *w);
void tess_dir_names_gone(struct tess_sb *s, u64 dir);
void tess_dir_mut_begin(struct tess_sb *s, u64 dir);
void tess_dir_mut_end(struct tess_sb *s, u64 dir);
void tess_dircache_drop(struct inode *inode);
void tess_dircache_invalidate_ino(struct tess_sb *s, u64 dir);
/* vfs/inode.c */
int tess_set_mode(struct inode *inode, struct iattr *ia);
int tess_meta_begin(struct tess_sb *s, u32 mode);
void tess_meta_end(struct tess_sb *s);
void tess_mount_register(struct tess_sb *s);
void tess_mount_unregister(struct tess_sb *s);
struct tess_sb *tess_mount_get(const u8 fs_id[16]);
struct tess_sb *tess_mount_get_by_name(const char *name, size_t len);
void tess_mount_put(struct tess_sb *s);
void tess_handle_revoke(struct tess_sb *s, struct tess_revoke_req *q,
			u32 *kept, u64 *seq);
extern const struct dentry_operations tess_dops;
extern const struct export_operations tess_export_ops;

/* blk/disk.c */
int tess_bdev_rw(struct block_device *bdev, u64 off, void *buf, size_t len,
		 bool write);
int tess_bdev_discard(struct block_device *bdev, u64 off, u64 len);
int tess_disk_discard(struct tess_sb *s, u32 disk, u64 off, u64 len);
int tess_disks_open(struct tess_sb *s);
int tess_disks_grow(struct tess_sb *s);
void tess_disks_shrink(struct tess_sb *s, u32 n);
/* Copy what differs to member `member` of disk `index` (§12.7). */
void tess_disks_close(struct tess_sb *s);
void tess_disks_close_removed(struct tess_sb *s);
void tess_writes_drain(struct tess_sb *s);
int tess_loc_rw(struct tess_sb *s, const struct tess_loc *l, void *buf,
		size_t len, bool write);
/* A write cache piece written home (§8.6). */
int tess_loc_write_piece(struct tess_sb *s, const struct tess_loc *l,
			 void *buf, size_t len);
/* A whole-block write into an UNWRITTEN extent (§8.2, §11.4). */
int tess_loc_write_unwritten(struct tess_sb *s, const struct tess_loc *l,
			     void *buf, size_t len);
int tess_loc_flush_unwritten(struct tess_sb *s, const struct tess_loc *l);
int tess_locs_flush_unwritten(struct tess_sb *s, const struct tess_loc *l,
			      u32 n);
bool tess_loc_local(struct tess_sb *s, const struct tess_loc *l);

/* The same copies `delta` bytes further on (inside their block/fragment). */
static inline void tess_loc_shift(struct tess_loc *l, u64 delta)
{
	int i;

	if (delta >= l->len) {
		*l = (struct tess_loc){};
		return;
	}
	l->len -= delta;
	l->off += delta;
	for (i = 0; i < 2; i++)
		if (l->alt[i].disk)
			l->alt[i].off += delta;
}

int tess_disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf, size_t len,
		 bool write);
/* What a write is, for the flushes that must cover it (§8.6). */
enum tess_wcls { TESS_W_FILE, TESS_W_META, TESS_W_PIECE, TESS_W_UNWRITTEN };
int tess_disk_rw_cls(struct tess_sb *s, u32 disk, u64 off, void *buf,
		     size_t len, bool write, enum tess_wcls cls);
int tess_disk_flush(struct tess_sb *s, u32 disk);
/* Flush every disk with writes that no completed flush covers yet. */
int tess_disks_flush(struct tess_sb *s);
/* The same for file data writes only (TESS_W_FILE). */
int tess_disks_flush_files(struct tess_sb *s);
/* The same for UNWRITTEN whole-block writes (TESS_W_UNWRITTEN). */
int tess_disks_flush_unwritten(struct tess_sb *s);
/* Data writes in flight, for write intents (§12.4a). */
static inline u32 tess_wr_begin(struct tess_sb *s)
{
	u32 e = READ_ONCE(s->wr_epoch);

	atomic_inc(&s->wr_inflight[e & 1]);
	return e;
}

static inline void tess_wr_end(struct tess_sb *s, u32 epoch)
{
	atomic_dec(&s->wr_inflight[epoch & 1]);
}

int tess_scrub(struct tess_sb *s, const struct tess_scrub_req *req,
	       struct tess_scrub_stats *st);
int tess_drain(struct tess_sb *s);	/* caller holds s->lock */
/* One data I/O of tess_rw_many: `len` bytes at every copy of `l`
 * (writes) or one of them (reads), as tess_loc_rw. */
struct tess_rw {
	struct tess_loc l;
	void *buf;		/* kernel memory, linear or vmalloc */
	size_t len;
	bool write;
	enum tess_wcls cls;
	const struct tess_commit *commit;	/* a write of its group */
	int err;		/* out */
};
struct tess_rwpiece;
struct tess_rw_async {
	struct tess_sb *s;
	struct tess_rw *v;
	int n;
	struct tess_rwpiece *pc;
	int np;
	u64 t0;
	bool fast;
	bool writes;			/* counted in s->writes */
	u64 expels;			/* tm.expels at the start */
	atomic_t pending;
	void (*end)(struct tess_rw_async *a);
};

/* Submit `v[0..n)` asynchronously (`end(a)` runs when every local bio and
 * remote NSD call has finished); tess_rw_complete() finishes accounting and
 * retries any piece that needed the slow path (process context). */
void tess_rw_submit(struct tess_sb *s, struct tess_rw *v, int n,
		    struct tess_rw_async *a,
		    void (*end)(struct tess_rw_async *a));
int tess_rw_complete(struct tess_rw_async *a);
/* The I/Os of `v` at once (§11.4): the first error, else 0. */
int tess_rw_many(struct tess_sb *s, struct tess_rw *v, int n);
/* fn(arg, i) for i in [0, n) at once on `wq` (i = 0 here), all waited
 * for: the first error, else 0. One after the other without memory. */
int tess_parallel(struct workqueue_struct *wq, int n,
		  int (*fn)(void *arg, int i), void *arg);
/* Block copy jobs (§18.2, module parameters): files moved at once per
 * node, and the node's cap on their I/O in MiB/s (0: none). */
extern unsigned int tess_job_workers;
extern bool tess_data_csum_read;
size_t tess_meta_cache_bytes(void);
unsigned int tess_max_tokens(void);
int tess_job_throttle(size_t bytes, u64 start_ns);
bool tess_fg_active(void);
static inline void tess_fg_touch(void)
{
	unsigned long j = jiffies;

	if (unlikely(READ_ONCE(tm.fg_last_jiffies) != j))
		WRITE_ONCE(tm.fg_last_jiffies, j);
}
/* tess_drain, its leading reads without s->lock: 1 if one was stale. */
int tess_drain_reads(struct tess_sb *s);
/* Run a commit's I/O without the mount lock (it takes it only to report
 * copies a write missed); 0 when it is durable. */
int tess_commit_run(struct tess_sb *s, struct tess_commit *c);
int tess_commit_run_flushed(struct tess_sb *s, struct tess_commit *c,
			    bool *flushed_files);
int tess_commit_unlocked(struct tess_sb *s, bool full);
int tess_commit_revoke_unlocked(struct tess_sb *s);
int tess_commit_unlocked_flushed(struct tess_sb *s, bool full,
				 bool *flushed_files);
int tess_checkpoint_unlocked(struct tess_sb *s);
void tess_commit_work(struct work_struct *w);
/* With the mount lock: wait until the periodic commit's I/O ended
 * (TESS_NEED_COMMIT); the lock is dropped meanwhile. */
int tess_commit_wait(struct tess_sb *s);
/* With the mount lock: wait until the write cache wrote a piece home, or
 * a second passed (TESS_NEED_DRAIN); the lock is dropped meanwhile. */
int tess_data_drain(struct tess_sb *s);
/* A commit is done: the write cache's home writes waiting for their
 * group check again (§8.6). */
static inline void tess_data_committed(struct tess_sb *s)
{
	atomic_inc(&s->data_commits);
	wake_up_all(&s->data_wq);
}

/* vfs/super.c */
int tess_fs_register(void);
void tess_fs_unregister(void);
void tess_ioend_work(struct work_struct *w);
void tess_ioend_kick(struct tess_sb *s, bool immediate);
void tess_alloc_sync(struct tess_sb *s, bool recount);
void tess_alloc_sync_coalesced(struct tess_sb *s);
int tess_alloc_sync_locked(struct tess_sb *s);
void tess_dirty_release_inode(struct inode *inode, u64 blocks, bool drain_all);

/* vfs/inode.c */
extern const struct inode_operations tess_dir_iops;
extern const struct inode_operations tess_file_iops;
extern const struct inode_operations tess_special_iops;
extern const struct inode_operations tess_symlink_iops;
extern const struct file_operations tess_dir_fops;
struct inode *tess_iget(struct super_block *sb, const struct tess_attr *a);
struct inode *tess_iget_stat(struct super_block *sb, const struct tess_attr *a,
			     u64 unit, u8 usable, unsigned long rec_base,
			     unsigned long rgen);
void tess_arm_statcache(struct inode *inode, u64 unit, u8 usable,
			unsigned long rec_base, unsigned long local_gen,
			unsigned long rgen);
void tess_open_cache_drop(struct inode *inode);
bool tess_drop_idle_open_ino(struct tess_sb *s, u64 ino, bool mark_wanted);
void tess_iupdate(struct super_block *sb, const struct tess_attr *a,
		  bool freed);
void tess_dir_prefetch_meta(struct inode *dir);

/* Namespace operations on inode numbers (vfs/inode.c), for the VFS and a
 * directory's metanode (§9.8). */
struct tess_ns_renamed {
	struct tess_attr va, odir, ndir, moved, victim;
};
int tess_ns_create(struct tess_sb *s, u64 dir, const struct qstr *name,
		   umode_t mode, u32 uid, u32 gid, u32 rdev, u32 for_node,
		   struct tess_ts now, const struct tess_dirop_tag *dedup,
		   struct tess_attr *a, struct tess_attr *pa);
int tess_ns_symlink(struct tess_sb *s, u64 dir, const struct qstr *name,
		    const char *target, size_t tlen, u32 uid, u32 gid,
		    u32 for_node, struct tess_ts now,
		    const struct tess_dirop_tag *dedup, struct tess_attr *a,
		    struct tess_attr *pa);
int tess_ns_link(struct tess_sb *s, u64 ino, u64 dir, const struct qstr *name,
		 struct tess_ts now, const struct tess_dirop_tag *dedup,
		 struct tess_attr *a, struct tess_attr *pa);
int tess_ns_remove(struct tess_sb *s, u64 dir, const struct qstr *name,
		   u64 ino, bool rmdir, bool check,
		   struct tess_ts now, const struct tess_dirop_tag *dedup,
		   struct tess_attr *a, struct tess_attr *pa);
int tess_ns_rename(struct tess_sb *s, u64 odir, const struct qstr *oname,
		   u64 ndir, const struct qstr *nname, unsigned int flags,
		   u64 moved, u64 victim, bool check,
		   struct tess_ts now, const struct tess_dirop_tag *dedup,
		   struct tess_ns_renamed *r);
int tess_free_orphan(struct tess_sb *s, u64 ino, u32 gen);
void tess_reap(struct tess_sb *s, u64 ino, u32 gen, bool reg, bool blocks);
int tess_reap_here(struct tess_sb *s, u64 ino, u32 gen);
void tess_reap_work(struct work_struct *work);
void tess_shed(struct tess_sb *s);
void tess_shed_work(struct work_struct *work);
void tess_tok_reclaim_work(struct work_struct *work);
void tess_tok_maybe_reclaim(struct tess_sb *s, int delta);
static inline bool tess_tok_reclaim_paused(struct tess_sb *s)
{
	return time_before(jiffies, READ_ONCE(s->reclaim_after));
}
bool tess_reap_pending(struct tess_sb *s);
int tess_reap_kick(struct tess_sb *s, u64 target, u64 *out_target);
void tess_reap_flush(struct tess_sb *s);
void tess_reap_flush_statfs(struct tess_sb *s);
int tess_reap_commit(struct tess_sb *s);
void tess_reap_drop(struct tess_sb *s);
void tess_mark_freed(struct inode *inode);
int tess_dirsync(struct inode *dir, int err);
int tess_atomic_open(struct inode *dir, struct dentry *d, struct file *file,
		     unsigned int flags, umode_t mode);

/*
 * vfs/dir.c: directory metanodes (§9.8). A namespace operation in a
 * directory another node holds the tokens of runs there: tess_dir_gate
 * says where (0: here), tess_dir_ship sends it.
 */
int tess_dirs_init(struct tess_sb *s);
void tess_dirs_free(struct tess_sb *s);
u32 tess_dir_gate(struct tess_sb *s, struct inode *dir, u32 mode);
int tess_dir_ship(struct tess_sb *s, u32 node, struct tess_dirop *op,
		  struct tess_dir_reply *r);
struct tess_dirop *tess_dirop_new(struct inode *dir, u32 op,
				  const struct qstr *name);
int tess_dir_commit(struct tess_sb *s);
int tess_dir_commit_node(struct tess_sb *s, u32 node);
bool tess_dir_serving(void);
int tess_fset_check_local(struct tess_sb *s, u64 root_ino, bool drop);
/* d_time of a dentry got from a metanode: always looked up again. */
#define TESS_DENTRY_SHIPPED ((unsigned long)-1)
void tess_inode_set_attr(struct inode *inode, const struct tess_attr *a);
int tess_write_inode(struct inode *inode, struct writeback_control *wbc);
void tess_evict_inode(struct inode *inode);

/* vfs/file.c */
extern const struct file_operations tess_file_fops;
extern const struct address_space_operations tess_aops;
long tess_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
int tess_shutdown(struct super_block *sb, u32 flags);
extern struct file_system_type tess_fs_type;
/* Move a regular file's data to pool `pool` (§17.3). */
int tess_migrate(struct inode *inode, u32 pool, u64 *moved);
/* Move a regular file's data blocks (`kind` as a JobStep, §18.2). */
int tess_move(struct inode *inode, u32 kind, u32 arg, u64 *moved);
/* One chunk of a parallel admin job (§18.2). */
int tess_job_run(struct tess_sb *s, const struct tess_job_req *q,
		 u64 *inodes, u64 *moved);
int tess_fiemap(struct inode *inode, struct fiemap_extent_info *fi, u64 start,
		u64 len);
int tess_fsync(struct file *file, loff_t start, loff_t end, int datasync);
int tess_refresh(struct inode *inode);
int tess_refresh_sized(struct inode *inode);
void *tess_buf_get(struct tess_sb *s);
void tess_buf_put(struct tess_sb *s, void *buf);
void *tess_runbuf_get(struct tess_sb *s);
void tess_runbuf_put(struct tess_sb *s, void *buf);
void tess_bufs_free(struct tess_sb *s);

#endif /* TESSERA_H */
