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

#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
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

/* main.c */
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

/* ---- file system (vfs/, blk/) ------------------------------------------- */

#define TESSERA_MAGIC 0x54455353	/* "TESS" */
#define TESS_ROOT_INO 2

/* One disk of a mounted file system and its access path. */
struct tess_disk {
	u32 index;
	u8 nsd_id[16];
	struct file *bdev_file;		/* local path, or NULL */
};

/*
 * Per-mount state. `lock` serialises every call into the Rust `tess_fs`
 * and the execution of the I/O it queues (§E.3 rule 3).
 */
struct tess_sb {
	struct mutex lock;
	unsigned int nofs;		/* memalloc_nofs_save() cookie, under lock */
	struct tess_fs *fs;
	struct super_block *sb;
	u32 n_disks;
	struct tess_disk *disks;	/* index - 1 */
	u64 block_size;
	struct delayed_work sync_work;
	bool mounted;
};

static inline struct tess_sb *TESS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

void tess_lock(struct tess_sb *s);
void tess_unlock(struct tess_sb *s);

/*
 * Run a tess_fs_* call until it no longer needs I/O, executing the queued
 * I/O in between. Caller holds the mount lock. Evaluates to 0 or -errno.
 */
#define TESS_MAX_RETRIES 100000
#define TESS_RUN(s, call) ({						\
	int __r, __e, __n = 0;						\
	for (;;) {							\
		__r = (call);						\
		__e = tess_drain(s);					\
		if (__e) {						\
			__r = __e;					\
			break;						\
		}							\
		if (__r != TESS_NEED_IO)				\
			break;						\
		if (++__n > TESS_MAX_RETRIES) {				\
			__r = -EIO;					\
			break;						\
		}							\
	}								\
	__r;								\
})

static inline struct tess_ts tess_now(void)
{
	struct timespec64 t;

	ktime_get_real_ts64(&t);
	return (struct tess_ts){ .sec = t.tv_sec, .nsec = t.tv_nsec };
}

/* blk/disk.c */
int tess_disks_open(struct tess_sb *s);
void tess_disks_close(struct tess_sb *s);
int tess_disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf, size_t len,
		 bool write);
int tess_drain(struct tess_sb *s);	/* caller holds s->lock */

/* vfs/super.c */
int tess_fs_register(void);
void tess_fs_unregister(void);

/* vfs/inode.c */
extern const struct inode_operations tess_dir_iops;
extern const struct inode_operations tess_file_iops;
extern const struct inode_operations tess_special_iops;
extern const struct file_operations tess_dir_fops;
struct inode *tess_iget(struct super_block *sb, const struct tess_attr *a);
void tess_inode_set_attr(struct inode *inode, const struct tess_attr *a);
int tess_write_inode(struct inode *inode, struct writeback_control *wbc);
void tess_evict_inode(struct inode *inode);

/* vfs/file.c */
extern const struct file_operations tess_file_fops;
extern const struct address_space_operations tess_aops;
int tess_fsync(struct file *file, loff_t start, loff_t end, int datasync);

#endif /* TESSERA_H */
