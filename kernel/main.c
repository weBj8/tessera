// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tessera kernel module entry (§11.1): module init/exit, the Rust runtime
 * hooks (allocator, panic) and the action pump that executes what the
 * Rust core asks for.
 */
#include <linux/bug.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/sched/signal.h>
#include <linux/shrinker.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include "tessera.h"

#define CREATE_TRACE_POINTS
#include "trace.h"

struct tess_module tm;
struct tess_timing_policy tess_tp;

/* ---- Rust runtime hooks (tess-kabi/src/kernel.rs) ---------------------- */

/*
 * Large buffers (frames, block payloads) are kept for reuse instead of
 * freed: every new page is zeroed (init_on_alloc), which was a tenth of
 * the CPU time of serving reads, under the module lock. Power-of-two
 * classes from 8 KiB to 1 MiB (TESS_NSD_MAX), TESS_POOL_KEEP of each at most.
 */
#define TESS_POOL_MIN_SHIFT 13
#define TESS_POOL_MAX_SHIFT 20
#define TESS_POOL_KEEP 32

static struct {
	spinlock_t lock;
	void *head;
	unsigned int n;
} tess_pool[TESS_POOL_MAX_SHIFT - TESS_POOL_MIN_SHIFT + 1];

static int pool_class(size_t size)
{
	int shift;

	if (size <= PAGE_SIZE)
		return -1;
	shift = max_t(int, order_base_2(size), TESS_POOL_MIN_SHIFT);
	return shift > TESS_POOL_MAX_SHIFT ? -1 : shift - TESS_POOL_MIN_SHIFT;
}

void *tess_buf_alloc(size_t size, gfp_t gfp)
{
	int c = pool_class(size);
	void *p;

	if (c < 0)
		return kvmalloc(size, gfp);
	spin_lock(&tess_pool[c].lock);
	p = tess_pool[c].head;
	if (p) {
		tess_pool[c].head = *(void **)p;
		tess_pool[c].n--;
	}
	spin_unlock(&tess_pool[c].lock);
	return p ? p : kvmalloc(1UL << (c + TESS_POOL_MIN_SHIFT), gfp);
}

void tess_buf_free(void *p, size_t size)
{
	int c = pool_class(size);

	if (!p)
		return;
	if (c >= 0) {
		spin_lock(&tess_pool[c].lock);
		if (tess_pool[c].n < TESS_POOL_KEEP) {
			*(void **)p = tess_pool[c].head;
			tess_pool[c].head = p;
			tess_pool[c].n++;
			p = NULL;
		}
		spin_unlock(&tess_pool[c].lock);
	}
	kvfree(p);
}

static void tess_pool_init(void)
{
	int c;

	for (c = 0; c < ARRAY_SIZE(tess_pool); c++)
		spin_lock_init(&tess_pool[c].lock);
}

static void tess_pool_drain(void)
{
	int c;

	for (c = 0; c < ARRAY_SIZE(tess_pool); c++) {
		while (tess_pool[c].head) {
			void *p = tess_pool[c].head;

			tess_pool[c].head = *(void **)p;
			kvfree(p);
		}
		tess_pool[c].n = 0;
	}
}

uint8_t *tess_kmalloc(size_t size, size_t align)
{
	if (align > PAGE_SIZE)
		return NULL;
	if (size == 0)
		size = 1;
	/* kmalloc aligns power-of-two sizes naturally; vmalloc and the
	 * pool's buffers (over PAGE_SIZE) are page aligned. */
	if (align > ARCH_KMALLOC_MINALIGN && size <= PAGE_SIZE)
		size = roundup_pow_of_two(max(size, align));
	return tess_buf_alloc(size, GFP_NOFS);
}

void tess_kfree(uint8_t *p, size_t size)
{
	if (size == 0)
		size = 1;
	tess_buf_free(p, size);
}

void tess_rust_log(const uint8_t *msg, size_t len)
{
	pr_warn("%.*s\n", (int)len, msg);
}

/*
 * A Rust panic (§15.6): the module's state can't be trusted any more and
 * the panicking call holds its locks. Fence this node (no lease, so no
 * disk I/O; NSD requests and peer messages are refused below), let
 * tesserad have it declared failed, and park this task for good: the
 * host keeps running, the cluster recovers the node as if it crashed.
 */
void tess_rust_panic(const uint8_t *msg, size_t len)
{
	WRITE_ONCE(tm.poisoned, true);
	atomic64_set(&tm.lease_until, 0);
	pr_emerg("tessera: internal error (Rust panic) at %.*s: Tessera stops on this node; reboot it\n",
		 (int)len, msg);
	dump_stack();
	wake_up_all(&tm.lease_wq);
	/* Can't sleep here (never expected: Rust runs in process context). */
	if (!preemptible() && in_atomic())
		BUG();
	for (;;) {
		/* Idle: not a hung task, not load. */
		set_current_state(TASK_IDLE);
		schedule();
	}
}

/* ---- Rust sleeping-lock hooks (tess-kabi/src/sync.rs, §11.10) ----------- */

#ifdef CONFIG_LOCKDEP
static struct lock_class_key tess_kmutex_keys[16];
static struct lock_class_key tess_krwsem_keys[16];
#endif

void *tess_kmutex_alloc(uint32_t class_id)
{
	struct mutex *m = kmalloc(sizeof(*m), GFP_NOFS);

	if (!m)
		return NULL;
	mutex_init(m);
#ifdef CONFIG_LOCKDEP
	lockdep_set_class(m, &tess_kmutex_keys[class_id & 15]);
#endif
	return m;
}

void tess_kmutex_free(void *p)
{
	struct mutex *m = p;

	if (!m)
		return;
	mutex_destroy(m);
	kfree(m);
}

void tess_kmutex_lock_nested(void *p, uint32_t subclass)
{
	mutex_lock_nested((struct mutex *)p, subclass);
}

void tess_kmutex_unlock(void *p)
{
	mutex_unlock((struct mutex *)p);
}

void *tess_krwsem_alloc(uint32_t class_id)
{
	struct rw_semaphore *r = kmalloc(sizeof(*r), GFP_NOFS);

	if (!r)
		return NULL;
	init_rwsem(r);
#ifdef CONFIG_LOCKDEP
	lockdep_set_class(r, &tess_krwsem_keys[class_id & 15]);
#endif
	return r;
}

void tess_krwsem_free(void *p)
{
	kfree(p);
}

void tess_krwsem_rd_lock(void *p)
{
	down_read((struct rw_semaphore *)p);
}

void tess_krwsem_rd_unlock(void *p)
{
	up_read((struct rw_semaphore *)p);
}

void tess_krwsem_wr_lock(void *p)
{
	down_write((struct rw_semaphore *)p);
}

void tess_krwsem_wr_unlock(void *p)
{
	up_write((struct rw_semaphore *)p);
}

/*
 * Test hook (§15.6): writing the magic value to the `inject_panic`
 * parameter panics in Rust, as an internal error would.
 */
static int inject_panic_set(const char *val, const struct kernel_param *kp)
{
	if (strcmp(strim((char *)val), "tessera-panic"))
		return -EINVAL;
	tess_debug_panic();
	return 0;
}

static const struct kernel_param_ops inject_panic_ops = {
	.set = inject_panic_set,
};
module_param_cb(inject_panic, &inject_panic_ops, NULL, S_IWUSR);
MODULE_PARM_DESC(inject_panic, "write tessera-panic to make the module hit an internal error (testing)");

/*
 * Debugging aid (module parameter trace_tok_ino): the token server's
 * decisions on the keys of this inode go to the trace buffer.
 */
ulong tess_trace_tok_ino;
module_param_named(trace_tok_ino, tess_trace_tok_ino, ulong, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(trace_tok_ino, "trace token server decisions on one inode (debugging)");

static void shards_detach_locked(void)
{
	unsigned int i;

	if (tm.tok_shards_detached || !tm.node)
		return;
	for (i = 0; i < TESS_TOK_SHARDS; i++)
		tm.tok_shards[i] = tess_node_take_tok_shard(tm.node, i);
	tm.tok_shards_detached = true;
}

static void shards_attach_locked(void)
{
	unsigned int i;

	if (!tm.tok_shards_detached || !tm.node)
		return;
	for (i = 0; i < TESS_TOK_SHARDS; i++) {
		if (tm.tok_shards[i]) {
			tess_node_put_tok_shard(tm.node, i, tm.tok_shards[i]);
			tm.tok_shards[i] = NULL;
		}
	}
	tm.tok_shards_detached = false;
}

/*
 * Acquire the control-plane mutex and temporarily re-attach all 65 token
 * shards into `tm.node` so multi-shard control operations (membership,
 * role updates, recovery, status, slow-path RPCs) see a complete TokServer.
 * Fast-path NSD I/O and single-shard token RPCs never take this lock (§9.7, §11.10).
 */
void tess_ctl_lock(void)
{
	mutex_lock(&tm.lock);
	down_write(&tm.tok_ctl_sem);
	shards_attach_locked();
}

void tess_ctl_unlock(void)
{
	shards_detach_locked();
	up_write(&tm.tok_ctl_sem);
	mutex_unlock(&tm.lock);
}

/*
 * Publish an immutable RCU snapshot of active fast-ready peer connections and
 * locally served NSDs for lockless NSD data-plane dispatch (§11.10, §13.5).
 */
void tess_view_refresh(void)
{
	struct tess_net_view *v, *old;
	struct tess_peer_snap *ps;
	u32 np, cap, i, j;

	lockdep_assert_held(&tm.lock);
	if (!tm.node)
		return;
	old = rcu_dereference_protected(tm.view, lockdep_is_held(&tm.lock));
	cap = (old ? old->n_peers : 0) + 8;
	for (;;) {
		v = kvzalloc(struct_size(v, peers, cap), GFP_NOFS);
		ps = kvcalloc(cap, sizeof(*ps), GFP_NOFS);
		if (!v || !ps) {
			kvfree(v);
			kvfree(ps);
			return;
		}
		np = tess_node_peer_snap(tm.node, &v->epoch, &v->local, ps, cap);
		if (np <= cap)
			break;
		cap = np;
		kvfree(v);
		kvfree(ps);
	}
	v->n_peers = np;
	for (i = 0; i < np; i++) {
		v->peers[i].node = ps[i].node;
		v->peers[i].n_aux = min_t(u32, ps[i].n_aux, 16);
		v->peers[i].primary = ps[i].primary;
		for (j = 0; j < v->peers[i].n_aux; j++)
			v->peers[i].aux[j] = ps[i].aux[j];
		atomic_set(&v->peers[i].rr, 0);
	}
	kvfree(ps);
	old = rcu_replace_pointer(tm.view, v, lockdep_is_held(&tm.lock));
	if (old)
		kvfree_rcu(old, rcu);
}

/* ---- parallel work and block copy jobs (§18.2) ------------------------- */

/*
 * Files a node moves at once in a block copy job (repair, replicate,
 * restripe, migrate; GPFS pitWorkerThreadsPerNode), and the node's cap on
 * their I/O (GPFS QoS, the maintenance class), MiB/s, 0 for none. Node
 * settings, as GPFS's are per node; changed at run time through
 * /sys/module/tessera/parameters.
 */
unsigned int tess_job_workers = 4;
module_param_named(job_workers, tess_job_workers, uint, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(job_workers, "files a block copy job moves at once on this node (1-64)");
static unsigned int job_mibps;
module_param(job_mibps, uint, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(job_mibps, "cap on this node's block copy job I/O, MiB/s (0: none)");
static bool job_qos = true;
module_param(job_qos, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(job_qos, "scale job I/O and scans back while foreground VFS ops are active");
bool tess_data_csum_read;
module_param_named(data_csum_read, tess_data_csum_read, bool, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(data_csum_read, "verify stored data block CRC32C on read (off by default)");
static unsigned int tcp_conns = 4;
module_param(tcp_conns, uint, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(tcp_conns, "TCP connections per peer pair (1-16)");
static unsigned int meta_cache_mb;

size_t tess_meta_cache_bytes(void)
{
	unsigned int mb = READ_ONCE(meta_cache_mb);
	u64 eff_mb;

	if (!mb) {
		u64 ram_mb = ((u64)totalram_pages() * PAGE_SIZE) >> 20;

		eff_mb = clamp_t(u64, ram_mb / 64, 64ULL, 2048ULL);
	} else {
		eff_mb = clamp_t(u64, mb, 16ULL, 16384ULL);
	}
	return (size_t)(eff_mb << 20);
}

static int meta_cache_mb_set(const char *val, const struct kernel_param *kp)
{
	unsigned int mb;
	size_t bytes;
	int err;

	err = kstrtouint(val, 0, &mb);
	if (err)
		return err;
	if (mb != 0 && (mb < 16 || mb > 16384))
		return -EINVAL;
	WRITE_ONCE(meta_cache_mb, mb);
	bytes = tess_meta_cache_bytes();
	if (tm.node) {
		struct tess_sb *s;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			tess_lock(s);
			tess_fs_set_cache_bytes(s->fs, bytes);
			tess_unlock(s);
		}
		mutex_unlock(&tm.mounts_lock);
	}
	return 0;
}

static const struct kernel_param_ops meta_cache_mb_ops = {
	.set = meta_cache_mb_set,
	.get = param_get_uint,
};
module_param_cb(meta_cache_mb, &meta_cache_mb_ops, &meta_cache_mb,
		S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(meta_cache_mb, "metadata cache per mount in MiB (0: auto 1/64 RAM clamped to 64..2048)");

static unsigned int max_tokens;

unsigned int tess_max_tokens(void)
{
	unsigned int cap = READ_ONCE(max_tokens);

	if (!cap) {
		u64 ram_bytes = (u64)totalram_pages() * PAGE_SIZE;

		/* ~32 KiB RAM per cached token key -> 131,072 keys on 4 GiB. */
		return (unsigned int)clamp_t(u64, ram_bytes >> 15, 16384ULL, 2097152ULL);
	}
	return clamp_t(unsigned int, cap, 1024U, 4194304U);
}

static int max_tokens_set(const char *val, const struct kernel_param *kp)
{
	unsigned int cap;
	int err;

	err = kstrtouint(val, 0, &cap);
	if (err)
		return err;
	if (cap != 0 && (cap < 1024 || cap > 4194304))
		return -EINVAL;
	WRITE_ONCE(max_tokens, cap);
	if (tm.node && tm.maint_wq) {
		struct tess_sb *s;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			if (READ_ONCE(s->mounted))
				queue_work(tm.maint_wq, &s->reclaim_work);
		}
		mutex_unlock(&tm.mounts_lock);
	}
	return 0;
}

static const struct kernel_param_ops max_tokens_ops = {
	.set = max_tokens_set,
	.get = param_get_uint,
};
module_param_cb(max_tokens, &max_tokens_ops, &max_tokens, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(max_tokens, "cached token cap per mount (0: auto from RAM, 16384..2097152)");

static struct shrinker *tess_tok_shrinker;

static unsigned long tess_tok_shrink_count(struct shrinker *sh,
					   struct shrink_control *sc)
{
	unsigned long total = 0;
	unsigned int floor = max_t(unsigned int, 1024U, tess_max_tokens() / 8);
	struct tess_sb *s;

	if (!mutex_trylock(&tm.mounts_lock))
		return 0;
	list_for_each_entry(s, &tm.mounts, list) {
		int c;

		if (!READ_ONCE(s->mounted))
			continue;
		c = atomic_read(&s->tok_cached);
		if (c > (int)floor)
			total += (unsigned long)(c - (int)floor);
	}
	mutex_unlock(&tm.mounts_lock);
	return total;
}

static unsigned long tess_tok_shrink_scan(struct shrinker *sh,
					  struct shrink_control *sc)
{
	unsigned int floor = max_t(unsigned int, 1024U, tess_max_tokens() / 8);
	unsigned long want = sc->nr_to_scan ? sc->nr_to_scan : 256;
	struct tess_sb *s;

	if (!tm.maint_wq || !mutex_trylock(&tm.mounts_lock))
		return SHRINK_STOP;
	list_for_each_entry(s, &tm.mounts, list) {
		int c;

		if (!READ_ONCE(s->mounted))
			continue;
		c = atomic_read(&s->tok_cached);
		if (c > (int)floor) {
			atomic_add((int)min_t(unsigned long, want, 4096UL),
				   &s->reclaim_want);
			queue_work(tm.maint_wq, &s->reclaim_work);
		}
	}
	mutex_unlock(&tm.mounts_lock);
	/* Reclamation performs network/journal I/O asynchronously on maint_wq to
	 * avoid direct-reclaim lock inversions. */
	return SHRINK_STOP;
}

static DEFINE_SPINLOCK(job_tb_lock);
static u64 job_tb_next;		/* ktime_get_ns when the cap has room again */

/*
 * Pace a job's completed I/O of `bytes` (started at `start_ns`) to job_mibps,
 * called with no VFS or mount locks held so foreground operations and token
 * revokes never wait behind the sleep. Killable so Ctrl+C / SIGTERM / SIGKILL
 * stops a migration at the current batch boundary.
 */
/* Whether foreground VFS operations ran on this node within the last 250 ms. */
bool tess_fg_active(void)
{
	return READ_ONCE(job_qos) &&
	       time_before_eq(jiffies, READ_ONCE(tm.fg_last_jiffies) + HZ / 4);
}

int tess_job_throttle(size_t bytes, u64 start_ns)
{
	unsigned int r = READ_ONCE(job_mibps);
	u64 now, base, end, cost, wait_ns;

	if (fatal_signal_pending(current))
		return -EINTR;
	if (!bytes)
		return 0;
	if (tess_fg_active())
		r = r ? max(r / 4U, 4U) : 64U;
	if (!r)
		return 0;
	cost = div64_u64((u64)bytes * NSEC_PER_SEC, (u64)r << 20);
	spin_lock(&job_tb_lock);
	now = ktime_get_ns();
	base = max(job_tb_next, start_ns);
	end = base + cost < now ? now : base + cost;
	job_tb_next = end;
	spin_unlock(&job_tb_lock);
	if (end > now) {
		wait_ns = end - now;
		if (wait_ns >= TICK_NSEC) {
			if (schedule_timeout_killable(nsecs_to_jiffies(wait_ns)) &&
			    fatal_signal_pending(current))
				return -EINTR;
		} else {
			fsleep(div_u64(wait_ns, NSEC_PER_USEC));
		}
	}
	return fatal_signal_pending(current) ? -EINTR : 0;
}

struct tess_pwork {
	struct work_struct work;
	int (*fn)(void *arg, int i);
	void *arg;
	int i;
	int res;
	atomic_t *left;
	struct completion *done;
};

static void tess_pwork_fn(struct work_struct *w)
{
	struct tess_pwork *p = container_of(w, struct tess_pwork, work);

	p->res = p->fn(p->arg, p->i);
	if (atomic_dec_and_test(p->left))
		complete(p->done);
}

int tess_parallel(struct workqueue_struct *wq, int n,
		  int (*fn)(void *arg, int i), void *arg)
{
	DECLARE_COMPLETION_ONSTACK(done);
	struct tess_pwork *p;
	atomic_t left;
	int i, err = 0, first;

	if (n <= 0)
		return 0;
	p = n > 1 ? kcalloc(n - 1, sizeof(*p), GFP_KERNEL | __GFP_NOWARN) : NULL;
	if (!p) {
		for (i = 0; i < n; i++) {
			int e = fn(arg, i);

			if (e && !err)
				err = e;
		}
		return err;
	}
	atomic_set(&left, n - 1);
	for (i = 1; i < n; i++) {
		struct tess_pwork *q = &p[i - 1];

		*q = (struct tess_pwork){ .fn = fn, .arg = arg, .i = i,
					  .left = &left, .done = &done };
		INIT_WORK(&q->work, tess_pwork_fn);
		queue_work(wq, &q->work);
	}
	first = fn(arg, 0);
	wait_for_completion(&done);
	err = first;
	for (i = 1; i < n && !err; i++)
		err = p[i - 1].res;
	kfree(p);
	return err;
}

/* ---- action pump --------------------------------------------------------- */

/*
 * trace_printk() copies a string argument whole (strlen, not the
 * precision) and drops events past its buffer: each line goes out in
 * NUL-terminated pieces, continuations marked "tessera tok+".
 */
#define TOK_TRACE_PIECE 384

static void tok_trace(void)
{
	static u8 line[4096];
	static char piece[TOK_TRACE_PIECE + 1];
	size_t n, off, k;

	tess_node_set_trace_ino(tm.node, READ_ONCE(tess_trace_tok_ino));
	while ((n = tess_node_take_trace(tm.node, line, sizeof(line)))) {
		for (off = 0; off < n; off += k) {
			k = min_t(size_t, n - off, TOK_TRACE_PIECE);
			memcpy(piece, line + off, k);
			piece[k] = 0;
			trace_printk("tessera tok%s %s\n", off ? "+" : "", piece);
		}
	}
}

void tess_run_actions_ctx(struct tess_action_ctx *ctx)
{
	struct tess_action a;

	lockdep_assert_held(&tm.lock);
	tess_node_set_conns(tm.node, clamp_t(unsigned int, READ_ONCE(tcp_conns),
					     1, 16));
	tok_trace();
	while (tess_node_pop_action(tm.node, &a)) {
		switch (a.kind) {
		case TESS_ACT_CONNECT:
			if (tess_tcp_connect(a.conn, a.family, a.addr, a.port))
				tess_node_closed(tm.node, a.conn, ktime_get_ns());
			break;
		case TESS_ACT_SEND:
		{
			/* The frame's buffer goes to the send queue as it is. */
			size_t cap = 0;
			u8 *p = tess_node_take_held(tm.node, &cap);

			if (!p || tess_tcp_send(a.conn, p, a.len, cap))
				pr_warn("tessera: send on conn %llu failed\n", a.conn);
		}
			break;
		case TESS_ACT_SEND_SPLIT:
		{
			const void *bulk = NULL;
			size_t bcap = 0;
			struct tess_call *wc = NULL;

			if (ctx) {
				if (!a.cookie) {
					bulk = ctx->serve_tx_buf;
					bcap = ctx->serve_tx_cap;
					ctx->serve_tx_buf = NULL;
					ctx->serve_tx_cap = 0;
				} else if (ctx->write_tx_call &&
					   ctx->write_tx_call->cookie == a.cookie) {
					wc = ctx->write_tx_call;
					bulk = wc->wbuf;
				}
			}
			if (!bulk || tess_tcp_send_split(a.conn, a.data, a.len,
							 bulk, a.size, bcap, wc,
							 a.tail, a.tail_len))
				pr_warn("tessera: split send on conn %llu failed\n",
					a.conn);
		}
			break;
		case TESS_ACT_CLOSE:
			tess_tcp_close(a.conn);
			break;
		case TESS_ACT_LOG:
			pr_info("tessera: %.*s\n", (int)a.len, a.data);
			break;
		case TESS_ACT_NSD_DONE:
		case TESS_ACT_TOK_DONE:
			tess_call_done(&a);
			break;
		case TESS_ACT_SERVE:
			tess_queue_serve(&a, ctx);
			break;
		case TESS_ACT_REVOKE:
			tess_queue_revoke(&a);
			break;
		case TESS_ACT_RECOVER:
			tess_queue_recover(&a);
			break;
		case TESS_ACT_REPORT:
			tess_queue_report(&a);
			break;
		case TESS_ACT_DIROP:
			tess_queue_dirop(&a);
			break;
		case TESS_ACT_DIROP_BATCH:
			tess_queue_dirop_batch(&a);
			break;
		case TESS_ACT_SELF_FENCE:
			tess_lease_self_fence(a.seq, a.mode != 0);
			break;
		}
	}
	/* Listeners follow this node's configured data endpoints in the view:
	 * bind each configured IPv4/IPv6 address, not every interface (§13.1). */
	if (!tm.stopping) {
		struct tess_listen_ep want[TESS_MAX_LISTENERS];
		u32 n = min_t(u32, tess_node_listen_count(tm.node),
			      TESS_MAX_LISTENERS);
		bool changed = (n != tm.n_listeners);
		u32 i;

		memset(want, 0, sizeof(want));
		for (i = 0; i < n; i++) {
			tess_node_listen_at(tm.node, i, &want[i].family,
					    want[i].addr, &want[i].port);
			if (!changed &&
			    memcmp(&want[i], &tm.listen_eps[i],
				   sizeof(want[i])) != 0)
				changed = true;
		}
		if (changed) {
			tess_tcp_stop_listen();
			if (n && tess_tcp_listen_multi(want, n))
				pr_err("tessera: failed to bind data listeners\n");
		}
	}
}

/* ---- disk lease (§14.4) ------------------------------------------------- */

/* I/O waits this long for a lease renewal before it fails. */
#define TESS_LEASE_WAIT (30 * HZ)

static bool lease_valid(void)
{
	u64 until = (u64)atomic64_read(&tm.lease_until);
	u64 l_ep;

	if (READ_ONCE(tm.poisoned) || ktime_get_boottime_ns() >= until)
		return false;
	smp_rmb();
	l_ep = (u64)atomic64_read(&tm.lease_epoch);
	return (u64)atomic64_read(&tm.seen_epoch) <= l_ep;
}

bool tess_local_io_enter(void)
{
	atomic_inc(&tm.local_io_inflight);
	smp_mb__after_atomic();
	if (likely(lease_valid()))
		return true;
	if (atomic_dec_and_test(&tm.local_io_inflight))
		wake_up_all(&tm.local_io_wq);
	return false;
}

void tess_local_io_exit(void)
{
	if (atomic_dec_and_test(&tm.local_io_inflight))
		wake_up_all(&tm.local_io_wq);
}

/* There is a view `epoch`: no I/O starts before a lease of it (lease_valid). */
void tess_view_seen(u64 epoch)
{
	s64 cur = atomic64_read(&tm.seen_epoch);

	while ((s64)epoch > cur) {
		if (atomic64_try_cmpxchg(&tm.seen_epoch, &cur, (s64)epoch))
			break;
	}
}

void tess_lease_self_fence(u64 epoch, bool verified)
{
	u64 l_ep;

	if (!verified)
		return;
	tess_view_seen(epoch);
	l_ep = (u64)atomic64_read(&tm.lease_epoch);
	if (epoch > l_ep && atomic64_read(&tm.lease_until) != 0) {
		atomic64_set(&tm.lease_until, 0);
		smp_mb();
		wait_event(tm.local_io_wq,
			   atomic_read(&tm.local_io_inflight) == 0);
	}
}

int tess_lease_wait(void)
{
	if (likely(lease_valid()))
		return 0;
	if (READ_ONCE(tm.poisoned))
		return -EIO;
	wait_event_timeout(tm.lease_wq, lease_valid() || READ_ONCE(tm.poisoned),
			   TESS_LEASE_WAIT);
	if (lease_valid())
		return 0;
	pr_err_ratelimited("tessera: no disk lease, failing I/O\n");
	return -EIO;
}

void tess_set_lease(u32 valid_ms, u64 epoch)
{
	if (READ_ONCE(tm.poisoned) ||
	    epoch < (u64)atomic64_read(&tm.seen_epoch))
		return;
	atomic64_set(&tm.lease_epoch, (s64)epoch);
	smp_wmb();
	atomic64_set(&tm.lease_until,
		     ktime_get_boottime_ns() + (u64)valid_ms * NSEC_PER_MSEC);
	wake_up_all(&tm.lease_wq);
}

void tess_expel(void)
{
	struct tess_sb *s;

	/* No I/O from here on until tesserad grants a new lease. */
	atomic64_set(&tm.lease_until, 0);
	atomic64_inc(&tm.expels);
	/* Before any mount is marked: a revoke that finds none would be
	 * answered "nothing held", the journal not replayed yet (§14.5). */
	mutex_lock(&tm.lock);
	tess_node_expel(tm.node);
	mutex_unlock(&tm.lock);
	/* Any journal replay this node was running stops writing at once (§15.2). */
	tess_recoveries_recheck();
	mutex_lock(&tm.mounts_lock);
	/* Every mount first: I/O retrying under one mount's lock sees it
	 * and gives up, so the locks below come free. */
	list_for_each_entry(s, &tm.mounts, list) {
		WRITE_ONCE(s->expelled, true);
		tess_meta_gen_bump(s);
		wake_up_all(&s->jnl_wq);
		wake_up_all(&s->reap_wq);
	}
	wake_up_all(&tm.lease_wq);
	list_for_each_entry(s, &tm.mounts, list) {
		tess_barrier_write_lock(s);
		tess_tok_all_lock(s);
		tess_fs_expel(s->fs);
		tess_tok_all_unlock(s);
		tess_barrier_write_unlock(s);
		pr_err("tessera: node expelled, file system %16phN fails all operations\n",
		       s->fs_id);
	}
	mutex_unlock(&tm.mounts_lock);
	wake_up_all(&tm.lease_wq);
}

/* A new mount request: live mounts of its file system take its policy. */
struct tess_prep_work {
	struct work_struct work;
	size_t len;
	u8 blob[];
};

static void tess_prep_work_fn(struct work_struct *w)
{
	struct tess_prep_work *pw = container_of(w, struct tess_prep_work, work);
	struct tess_sb *s, *move = NULL;

	mutex_lock(&tm.mounts_lock);
	list_for_each_entry(s, &tm.mounts, list) {
		tess_lock(s);
		tess_fs_prepare_changed(s->fs, pw->blob, pw->len);
		WRITE_ONCE(s->read_first, tess_fs_read_first(s->fs));
		WRITE_ONCE(s->write_cache, tess_fs_write_cache(s->fs));
		WRITE_ONCE(s->dir_ship, tess_fs_dir_ship(s->fs));
		WRITE_ONCE(s->attr_probe, tess_fs_attr_probe(s->fs));
		WRITE_ONCE(s->file_ship, tess_fs_file_ship(s->fs));
		WRITE_ONCE(s->heat_on, tess_fs_heat_enabled(s->fs) != 0);
		/* Mark disks newly removed so handles can be closed below. */
		if (s->disks) {
			u32 di, dj, nd = smp_load_acquire(&s->n_disks);

			for (di = 0; di < nd; di++) {
				struct tess_disk *d = &s->disks[di];
				u32 nm = smp_load_acquire(&d->n);

				for (dj = 0; dj < nm; dj++) {
					struct tess_member *m = &d->m[dj];

					if (tess_fs_member_state(s->fs,
								 d->index,
								 dj) !=
					    TESS_DISK_REMOVED)
						continue;
					WRITE_ONCE(m->state0,
						   TESS_DISK_REMOVED);
					WRITE_ONCE(m->st_cache, 0);
				}
			}
		}
		/* A disk of the descriptor set went down (§7.2): move it. */
		if (!move && !READ_ONCE(s->expelled) && !READ_ONCE(s->withdrawn) &&
		    tess_fs_desc_wants_move(s->fs)) {
			atomic_inc(&s->refs);
			move = s;
		}
		tess_unlock(s);
	}
	mutex_unlock(&tm.mounts_lock);
	kfree(pw);
	for (;;) {
		struct tess_sb *close_rem = NULL;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			u32 di, dj, nd;

			if (!s->disks)
				continue;
			nd = smp_load_acquire(&s->n_disks);
			for (di = 0; di < nd && !close_rem; di++) {
				struct tess_disk *d = &s->disks[di];
				u32 nm = smp_load_acquire(&d->n);

				for (dj = 0; dj < nm; dj++) {
					struct tess_member *m = &d->m[dj];

					if (READ_ONCE(m->state0) ==
						    TESS_DISK_REMOVED &&
					    (READ_ONCE(m->opened) ||
					     READ_ONCE(m->bdev_file))) {
						atomic_inc(&s->refs);
						close_rem = s;
						break;
					}
				}
			}
			if (close_rem)
				break;
		}
		mutex_unlock(&tm.mounts_lock);
		if (!close_rem)
			break;
		tess_disks_close_removed(close_rem);
		tess_mount_put(close_rem);
	}
	if (move) {
		/* Outside mounts_lock: the barrier's revokes take it. */
		bool moved = false;
		int err = tess_meta_begin(move, TESS_MODE_XW);

		if (!err) {
			err = TESS_RUN(move, tess_fs_move_descriptor(move->fs,
								     &moved));
			tess_meta_end(move);
		}
		if (err)
			pr_warn("tessera: moving the descriptor of %16phN off a down disk: %d\n",
				move->fs_id, err);
		else if (moved)
			pr_info("tessera: descriptor of %16phN moved off a down disk\n",
				move->fs_id);
		tess_mount_put(move);
	}
	for (;;) {
		struct tess_sb *tier = NULL;
		int err;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			tess_lock(s);
			WRITE_ONCE(s->heat_on,
				   tess_fs_heat_enabled(s->fs) != 0);
			if (!tier && !READ_ONCE(s->expelled) &&
			    !READ_ONCE(s->withdrawn) &&
			    tess_fs_wants_tiering(s->fs)) {
				atomic_inc(&s->refs);
				tier = s;
			}
			tess_unlock(s);
		}
		mutex_unlock(&tm.mounts_lock);
		if (!tier)
			break;
		err = tess_meta_begin(tier, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(tier, tess_fs_enable_tiering(tier->fs));
			WRITE_ONCE(tier->heat_on,
				   tess_fs_heat_enabled(tier->fs) != 0);
			tess_meta_end(tier);
		}
		if (err) {
			pr_warn("tessera: enabling tiering on %16phN: %d\n",
				tier->fs_id, err);
			tess_mount_put(tier);
			break;
		}
		tess_mount_put(tier);
	}
	for (;;) {
		struct tess_sb *sub = NULL;
		int err;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			tess_lock(s);
			if (!sub && !READ_ONCE(s->expelled) &&
			    !READ_ONCE(s->withdrawn) &&
			    tess_fs_wants_subblocks(s->fs)) {
				atomic_inc(&s->refs);
				sub = s;
			}
			tess_unlock(s);
		}
		mutex_unlock(&tm.mounts_lock);
		if (!sub)
			break;
		err = tess_meta_begin(sub, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(sub, tess_fs_enable_subblocks(sub->fs));
			tess_meta_end(sub);
		}
		if (err) {
			pr_warn("tessera: enabling subblocks on %16phN: %d\n",
				sub->fs_id, err);
			tess_mount_put(sub);
			break;
		}
		tess_mount_put(sub);
	}
	for (;;) {
		struct tess_sb *di = NULL;
		int err;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			tess_lock(s);
			if (!di && !READ_ONCE(s->expelled) &&
			    !READ_ONCE(s->withdrawn) &&
			    tess_fs_wants_dir_inline(s->fs)) {
				atomic_inc(&s->refs);
				di = s;
			}
			tess_unlock(s);
		}
		mutex_unlock(&tm.mounts_lock);
		if (!di)
			break;
		err = tess_meta_begin(di, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(di, tess_fs_enable_dir_inline(di->fs));
			tess_meta_end(di);
		}
		if (err) {
			pr_warn("tessera: enabling dir_inline on %16phN: %d\n",
				di->fs_id, err);
			tess_mount_put(di);
			break;
		}
		tess_mount_put(di);
	}
	for (;;) {
		struct tess_sb *ll = NULL;
		int err;

		mutex_lock(&tm.mounts_lock);
		list_for_each_entry(s, &tm.mounts, list) {
			tess_lock(s);
			if (!ll && !READ_ONCE(s->expelled) &&
			    !READ_ONCE(s->withdrawn) &&
			    tess_fs_wants_logical_log(s->fs)) {
				atomic_inc(&s->refs);
				ll = s;
			}
			tess_unlock(s);
		}
		mutex_unlock(&tm.mounts_lock);
		if (!ll)
			break;
		err = tess_meta_begin(ll, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(ll, tess_fs_enable_logical_log(ll->fs));
			tess_meta_end(ll);
		}
		if (err) {
			pr_warn("tessera: enabling logical_log on %16phN: %d\n",
				ll->fs_id, err);
			tess_mount_put(ll);
			break;
		}
		tess_mount_put(ll);
	}
}

/*
 * Applied asynchronously: a mount may hold its lock while it waits for a
 * disk server that already runs the next membership epoch, which this
 * node only installs after the mount requests (tesserad's order).
 * Waiting for the mount lock here held the epoch back until that I/O
 * timed out. Queued on tm.maint_wq, never tm.svc_wq: tess_prep_work_fn()
 * runs barrier and metadata transactions whose revokes run on tm.svc_wq.
 */
void tess_prepare_changed(const void *blob, size_t len)
{
	struct tess_prep_work *pw = kmalloc(struct_size(pw, blob, len),
					    GFP_KERNEL);

	if (!pw)
		return;
	INIT_WORK(&pw->work, tess_prep_work_fn);
	pw->len = len;
	memcpy(pw->blob, blob, len);
	queue_work(tm.maint_wq, &pw->work);
}

static void tess_svc_hb_fn(struct work_struct *w)
{
	atomic64_inc(&tm.svc_hb);
}

static void tess_tick(struct work_struct *w)
{
	tess_ctl_lock();
	tess_tcp_sync_liveness();
	tess_node_tick(tm.node, ktime_get_ns());
	tess_run_actions();
	tess_ctl_unlock();
	if (!READ_ONCE(tm.stopping)) {
		queue_work(tm.svc_wq, &tm.svc_hb_work);
		queue_delayed_work(tm.wq, &tm.tick, msecs_to_jiffies(TESS_TICK_MS));
	}
}


struct workqueue_struct *tess_wq(u32 work)
{
	switch (tess_queue_of(work)) {
	case TESS_QUEUE_WRITEBACK:
		return tm.wb_wq;
	case TESS_QUEUE_IO:
		return tm.io_wq;
	case TESS_QUEUE_OP:
		return tm.dir_wq;
	case TESS_QUEUE_REAP:
		return tm.reap_wq;
	case TESS_QUEUE_RANGE:
		return tm.range_wq;
	case TESS_QUEUE_FLUSH:
		return tm.flush_wq;
	case TESS_QUEUE_NSD_SMALL:
		return tm.nsd_small_wq;
	case TESS_QUEUE_NSD_LARGE:
		return tm.nsd_large_wq;
	case TESS_QUEUE_RECOVERY:
		return tm.recover_wq;
	default:
		return tm.svc_wq;
	}
}

/* The serving queues (any of them may be NULL). */
static void svc_wqs_destroy(void)
{
	struct workqueue_struct *wqs[] = {
		tm.recover_wq, tm.reap_wq, tm.range_wq, tm.nsd_large_wq,
		tm.nsd_small_wq, tm.flush_wq, tm.svc_wq,
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(wqs); i++)
		if (wqs[i])
			destroy_workqueue(wqs[i]);
	/* No request is served any more (tessera_exit). */
	tess_serving_free(tm.serving);
	tm.serving = NULL;
}

static int __init tessera_init(void)
{
	u8 boot_id[16];
	unsigned int i;
	int err;

	tess_pool_init();
	mutex_init(&tm.lock);
	init_rwsem(&tm.tok_ctl_sem);
	for (i = 0; i < TESS_TOK_SHARDS; i++)
		mutex_init(&tm.tok_lock[i]);
	atomic64_set(&tm.seen_epoch, 0);
	RCU_INIT_POINTER(tm.view, NULL);
	spin_lock_init(&tm.failing_lock);
	spin_lock_init(&tm.conns_lock);
	for (i = 0; i < TESS_CONN_BUCKETS; i++)
		INIT_HLIST_HEAD(&tm.conns_ht[i]);
	for (i = 0; i < TESS_CALL_BUCKETS; i++) {
		spin_lock_init(&tm.calls_ht[i].lock);
		INIT_HLIST_HEAD(&tm.calls_ht[i].head);
	}
	atomic64_set(&tm.next_cookie, 0);
	tess_timing_policy(&tess_tp);
	init_rwsem(&tm.served_sem);
	mutex_init(&tm.mounts_lock);
	INIT_LIST_HEAD(&tm.mounts);
	mutex_init(&tm.recoveries_lock);
	INIT_LIST_HEAD(&tm.recoveries);
	atomic64_set(&tm.lease_until, 0);
	atomic64_set(&tm.lease_epoch, 0);
	atomic_set(&tm.local_io_inflight, 0);
	init_waitqueue_head(&tm.local_io_wq);
	spin_lock_init(&tm.serve_lock);
	init_waitqueue_head(&tm.serve_wq);
	atomic64_set(&tm.expels, 0);
	atomic64_set(&tm.fenced_epoch, 0);
	init_waitqueue_head(&tm.lease_wq);
	atomic64_set(&tm.svc_hb, 0);
	INIT_WORK(&tm.svc_hb_work, tess_svc_hb_fn);
	INIT_DELAYED_WORK(&tm.tick, tess_tick);
	tess_tcp_init();
	tm.fg_last_jiffies = jiffies - HZ;
	get_random_bytes(boot_id, sizeof(boot_id));
	{
		u32 seq_hi = 0;

		get_random_bytes(&seq_hi, sizeof(seq_hi));
		atomic64_set(&tm.dir_req_seq, (u64)(seq_hi | 1U) << 32);
	}
	tm.node = tess_node_new(boot_id);
	if (!tm.node)
		return -ENOMEM;
	mutex_lock(&tm.lock);
	shards_detach_locked();
	tess_view_refresh();
	mutex_unlock(&tm.lock);
	tm.wq = alloc_workqueue("tessera", WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	if (!tm.wq) {
		err = -ENOMEM;
		goto free_node;
	}
	tm.serving = tess_serving_new();
	/* Serving and revokes sleep on disks and mounts: never on tm.wq,
	 * which must keep delivering replies. */
	tm.svc_wq = alloc_workqueue("tessera_svc",
				    WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_HIGHPRI,
				    tess_queue_workers(TESS_QUEUE_SERVICE));
	/* Apart from what they wait for, or what waits for them (§11.10). */
	tm.range_wq = alloc_workqueue("tessera_range",
				      WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_HIGHPRI,
				      tess_queue_workers(TESS_QUEUE_RANGE));
	tm.flush_wq = alloc_workqueue("tessera_flush",
				      WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_HIGHPRI,
				      tess_queue_workers(TESS_QUEUE_FLUSH));
	tm.reap_wq = alloc_workqueue("tessera_reap",
				     WQ_MEM_RECLAIM | WQ_UNBOUND,
				     tess_queue_workers(TESS_QUEUE_REAP));
	tm.recover_wq = alloc_workqueue("tessera_recover",
					WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_HIGHPRI,
					tess_queue_workers(TESS_QUEUE_RECOVERY));
	/* NSD reads and writes served, apart from revokes (GPFS
	 * nsdMultiQueue): small ones with more threads than large ones. */
	tm.nsd_small_wq = alloc_workqueue("tessera_nsd_s",
					  WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_HIGHPRI,
					  tess_queue_workers(TESS_QUEUE_NSD_SMALL));
	tm.nsd_large_wq = alloc_workqueue("tessera_nsd_l",
					  WQ_MEM_RECLAIM | WQ_UNBOUND,
					  tess_queue_workers(TESS_QUEUE_NSD_LARGE));
	if (!tm.svc_wq || !tm.range_wq || !tm.flush_wq || !tm.reap_wq ||
	    !tm.recover_wq || !tm.nsd_small_wq || !tm.nsd_large_wq) {
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Shipped namespace operations (§9.8) wait for tokens: their
	 * revokes run on svc_wq. */
	tm.dir_wq = alloc_workqueue("tessera_dir", WQ_MEM_RECLAIM | WQ_UNBOUND,
				    tess_queue_workers(TESS_QUEUE_OP));
	if (!tm.dir_wq) {
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Prefetch reads: up to prefetchThreads in flight (§11.5). */
	tm.ra_wq = alloc_workqueue("tessera_ra", WQ_UNBOUND, TESS_PREFETCH_THREADS);
	if (!tm.ra_wq) {
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Asynchronous O_DIRECT completion (§11.6). */
	tm.dio_wq = alloc_workqueue("tessera_dio",
				    WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_HIGHPRI, 0);
	if (!tm.dio_wq) {
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Writeback batches: in the reclaim path, never waiting on tm.wq. */
	tm.wb_wq = alloc_workqueue("tessera_wb", WQ_MEM_RECLAIM | WQ_UNBOUND,
				   tess_queue_workers(TESS_QUEUE_WRITEBACK));
	if (!tm.wb_wq) {
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Mount background I/O (commits, ioends, periodic sync, alloc): sleeps
	 * on RPC replies, so kept off tm.wq and above copy_wq in the DAG. */
	tm.io_wq = alloc_workqueue("tessera_io", WQ_MEM_RECLAIM | WQ_UNBOUND,
				   tess_queue_workers(TESS_QUEUE_IO));
	if (!tm.io_wq) {
		destroy_workqueue(tm.wb_wq);
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* The copies of one write after the first, written at once (§12):
	 * waited for by writeback and by the mount lock's holder. */
	tm.copy_wq = alloc_workqueue("tessera_copy", WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	if (!tm.copy_wq) {
		destroy_workqueue(tm.io_wq);
		destroy_workqueue(tm.wb_wq);
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Bounded reclaim-path mount maintenance (reap, shed, token shrinker,
	 * orphan reclaim, mount preparation): WQ_MEM_RECLAIM, isolated from
	 * heavy migration jobs and unbounded NSD settle retries. */
	tm.maint_wq = alloc_workqueue("tessera_maint",
				      WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	if (!tm.maint_wq) {
		destroy_workqueue(tm.copy_wq);
		destroy_workqueue(tm.io_wq);
		destroy_workqueue(tm.wb_wq);
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Unbounded unsettled NSD write settle retries (§13.5): isolated so a
	 * dead/partitioned peer cannot starve copy_wq, maint_wq, or job_wq. */
	tm.settle_wq = alloc_workqueue("tessera_settle", WQ_UNBOUND, 0);
	if (!tm.settle_wq) {
		destroy_workqueue(tm.maint_wq);
		destroy_workqueue(tm.copy_wq);
		destroy_workqueue(tm.io_wq);
		destroy_workqueue(tm.wb_wq);
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	/* Block copy jobs: their own queues (§18.2), off the reclaim path. */
	tm.job_wq = alloc_workqueue("tessera_job", WQ_UNBOUND, 0);
	if (!tm.job_wq) {
		destroy_workqueue(tm.settle_wq);
		destroy_workqueue(tm.maint_wq);
		destroy_workqueue(tm.copy_wq);
		destroy_workqueue(tm.io_wq);
		destroy_workqueue(tm.wb_wq);
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		err = -ENOMEM;
		goto free_wq;
	}
	err = tess_genl_init();
	if (err) {
		destroy_workqueue(tm.job_wq);
		destroy_workqueue(tm.settle_wq);
		destroy_workqueue(tm.maint_wq);
		destroy_workqueue(tm.copy_wq);
		destroy_workqueue(tm.io_wq);
		destroy_workqueue(tm.wb_wq);
		destroy_workqueue(tm.dio_wq);
		destroy_workqueue(tm.ra_wq);
		destroy_workqueue(tm.dir_wq);
		svc_wqs_destroy();
		goto free_wq;
	}
	err = tess_fs_register();
	if (err)
		goto genl_exit;
	tess_tok_shrinker = shrinker_alloc(0, "tessera-tok");
	if (tess_tok_shrinker) {
		tess_tok_shrinker->count_objects = tess_tok_shrink_count;
		tess_tok_shrinker->scan_objects = tess_tok_shrink_scan;
		shrinker_register(tess_tok_shrinker);
	}
	queue_delayed_work(tm.wq, &tm.tick, msecs_to_jiffies(TESS_TICK_MS));
	pr_info("tessera: loaded, boot id %16phN\n", boot_id);
	return 0;

genl_exit:
	tess_genl_exit();
	destroy_workqueue(tm.job_wq);
	destroy_workqueue(tm.settle_wq);
	destroy_workqueue(tm.maint_wq);
	destroy_workqueue(tm.copy_wq);
	destroy_workqueue(tm.io_wq);
	destroy_workqueue(tm.wb_wq);
	destroy_workqueue(tm.dio_wq);
	destroy_workqueue(tm.ra_wq);
	destroy_workqueue(tm.dir_wq);
	svc_wqs_destroy();
free_wq:
	destroy_workqueue(tm.wq);
free_node:
	mutex_lock(&tm.lock);
	shards_attach_locked();
	{
		struct tess_net_view *old = rcu_replace_pointer(tm.view, NULL, 1);

		kvfree(old);
	}
	mutex_unlock(&tm.lock);
	tess_node_free(tm.node);
	return err;
}

static void __exit tessera_exit(void)
{
	struct tess_net_view *old;

	/* No mounts exist: the module is pinned while one does. */
	if (tess_tok_shrinker) {
		shrinker_free(tess_tok_shrinker);
		tess_tok_shrinker = NULL;
	}
	tess_fs_unregister();
	tess_genl_exit();
	WRITE_ONCE(tm.stopping, true);
	cancel_delayed_work_sync(&tm.tick);
	tess_ctl_lock();
	tess_node_shutdown(tm.node);
	tess_run_actions();
	tess_tcp_stop_listen();
	tess_tcp_close_all();
	old = rcu_replace_pointer(tm.view, NULL, lockdep_is_held(&tm.lock));
	tess_ctl_unlock();
	if (old)
		kvfree_rcu(old, rcu);
	/* A frame being received may still have a request served: it saw the
	 * view, or the node before its shutdown. None does so from now on. */
	synchronize_rcu();
	flush_workqueue(tm.wq);
	/* Requests still queued answer to a node that is shutting down. */
	drain_workqueue(tm.recover_wq);
	drain_workqueue(tm.reap_wq);
	drain_workqueue(tm.dir_wq);
	destroy_workqueue(tm.dir_wq);
	drain_workqueue(tm.range_wq);
	drain_workqueue(tm.nsd_small_wq);
	drain_workqueue(tm.nsd_large_wq);
	drain_workqueue(tm.flush_wq);
	drain_workqueue(tm.svc_wq);
	svc_wqs_destroy();
	destroy_workqueue(tm.dio_wq);
	destroy_workqueue(tm.ra_wq);
	destroy_workqueue(tm.job_wq);
	destroy_workqueue(tm.maint_wq);
	destroy_workqueue(tm.settle_wq);
	destroy_workqueue(tm.wb_wq);
	destroy_workqueue(tm.io_wq);
	destroy_workqueue(tm.copy_wq);
	tess_served_close();
	/* Connection release works drain queued Goodbyes, then free sockets. */
	drain_workqueue(tm.wq);
	destroy_workqueue(tm.wq);
	rcu_barrier();
	mutex_lock(&tm.lock);
	shards_attach_locked();
	mutex_unlock(&tm.lock);
	tess_node_free(tm.node);
	tess_pool_drain();
	pr_info("tessera: unloaded\n");
}

module_init(tessera_init);
module_exit(tessera_exit);

MODULE_LICENSE("GPL");
#ifdef TESS_VERSION
MODULE_VERSION(TESS_VERSION);
#endif
MODULE_DESCRIPTION("Tessera parallel cluster file system");
MODULE_AUTHOR("Tessera developers");
