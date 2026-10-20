// SPDX-License-Identifier: GPL-2.0-only
/*
 * Disk access for a mount (§6.1, §11.5): opens each NSD of the file system
 * through its access path (a local block device, or the NSD protocol to
 * the disk's server) and executes the I/O queued by the Rust core. A disk
 * of the file system is a mirror group of 1 to 3 NSDs (§10.6): writes go
 * to every member that is up or recovering, reads to the first up one.
 *
 * Metadata I/O is synchronous and runs under the mount lock; it is small
 * and the core batches it per operation. Remote requests are split into
 * pieces of at most TESS_NSD_MAX bytes.
 */
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "../tessera.h"

void tess_lock(struct tess_sb *s)
{
	mutex_lock(&s->lock);
	/* Reclaim must never re-enter the file system while we hold it. */
	s->nofs = memalloc_nofs_save();
}

/* tess_lock if the mount lock is free now. */
bool tess_trylock(struct tess_sb *s)
{
	if (!mutex_trylock(&s->lock))
		return false;
	s->nofs = memalloc_nofs_save();
	return true;
}

void tess_unlock(struct tess_sb *s)
{
	memalloc_nofs_restore(s->nofs);
	mutex_unlock(&s->lock);
}


#define TESS_NSD_MAX (1 << 20)

static struct tess_disk *get_disk(struct tess_sb *s, u32 disk)
{
	/* Pairs with tess_disks_grow's release: a disk counted is complete. */
	if (disk == 0 || disk > smp_load_acquire(&s->n_disks))
		return NULL;
	return &s->disks[disk - 1];
}

/* Current state of a member (follows MOUNT_PREPARE after the mount). */
static u32 member_state(struct tess_sb *s, struct tess_member *m)
{
	u32 st;

	mutex_lock(&tm.lock);
	st = tess_node_nsd_state(tm.node, s->fs_id, m->nsd_id);
	mutex_unlock(&tm.lock);
	/* A mirror dropped from the configuration (tess fs set-mirrors) is
	 * down. A member not in the configuration yet (a disk being added)
	 * and a handle not prepared (mkfs) keep their own state. */
	if (READ_ONCE(m->gone))
		return TESS_DISK_DOWN;
	return st == TESS_STATE_UNKNOWN ? m->state0 : st;
}

/* Transient failures of a member's server are retried this long, unless
 * the member is declared down meanwhile (its mirrors carry on). */
#define TESS_MEMBER_RETRY_MS 30000

/*
 * Errors of a remote member that pass: its server is restarting, moving
 * to a new epoch, reconnecting or recovering. Retried until it answers,
 * TESS_MEMBER_RETRY_MS pass or the member is declared down.
 */
static bool nsd_transient(int err)
{
	return err == -EAGAIN || err == -ENODEV || err == -ETIMEDOUT ||
	       err == -ENOTCONN || err == -ECONNRESET || err == -ECONNREFUSED ||
	       err == -EHOSTUNREACH || err == -ENETUNREACH ||
	       err == TESS_ERECOVERING;
}

static int nsd_rw(struct tess_sb *s, struct tess_member *m, u64 off,
		  void *buf, size_t len, bool write)
{
	u8 *p = buf;

	while (len) {
		size_t n = min_t(size_t, len, TESS_NSD_MAX);
		unsigned int waited = 0;
		int err;

		for (;;) {
			/*
			 * A mount expelled meanwhile writes nothing more: once
			 * this node rejoined (a new incarnation the servers
			 * accept), a retry would land an old write over what
			 * the others wrote since (chaos: a network cut).
			 */
			if (s && READ_ONCE(s->expelled))
				return -EIO;
			err = tess_nsd_call_once(m->server, m->nsd_id,
						 write ? TESS_SERVE_WRITE :
							 TESS_SERVE_READ,
						 off, p, n, NULL);
			if (!nsd_transient(err) || waited >= TESS_MEMBER_RETRY_MS ||
			    (s && member_state(s, m) == TESS_DISK_DOWN))
				break;
			msleep(100);
			waited += 100;
		}
		if (err)
			return err;
		p += n;
		off += n;
		len -= n;
	}
	return 0;
}

/*
 * Synchronous I/O on sector-aligned ranges of kernel memory (linear or
 * vmalloc), split into bios of at most BIO_MAX_VECS pages.
 */
int tess_bdev_rw(struct block_device *bdev, u64 off, void *buf, size_t len,
		 bool write)
{
	u8 *p = buf;

	if ((off | len) & (SECTOR_SIZE - 1))
		return -EINVAL;
	while (len) {
		struct bio *bio;
		size_t done = 0;
		int err;

		bio = bio_alloc(bdev, BIO_MAX_VECS,
				write ? REQ_OP_WRITE | REQ_SYNC : REQ_OP_READ,
				GFP_NOIO);
		bio->bi_iter.bi_sector = off >> SECTOR_SHIFT;
		while (done < len) {
			void *v = p + done;
			size_t n = min_t(size_t, len - done,
					 PAGE_SIZE - offset_in_page(v));
			struct page *pg = is_vmalloc_addr(v) ? vmalloc_to_page(v)
							     : virt_to_page(v);

			if (bio_add_page(bio, pg, n, offset_in_page(v)) != n)
				break;
			done += n;
		}
		err = submit_bio_wait(bio);
		bio_put(bio);
		if (err)
			return err;
		p += done;
		off += done;
		len -= done;
	}
	return 0;
}

void tess_report_failing(const u8 *nsd_id)
{
	unsigned long now = jiffies;
	int i, slot = -1;

	spin_lock(&tm.failing_lock);
	for (i = 0; i < TESS_FAILING_MAX; i++) {
		bool old = time_after(now, tm.failing_at[i] +
					   msecs_to_jiffies(TESS_FAILING_MS));

		if (!old && !memcmp(tm.failing[i], nsd_id, 16)) {
			slot = i;
			break;
		}
		if (slot < 0 && (old || !tm.failing_at[i]))
			slot = i;
	}
	if (slot >= 0) {
		memcpy(tm.failing[slot], nsd_id, 16);
		tm.failing_at[slot] = now ?: 1;
	}
	spin_unlock(&tm.failing_lock);
}

/*
 * One member's I/O. A device error (EIO, from the local device or the
 * NSD's server) reports the NSD failing: tesserad declares it down, its
 * copies are then skipped (§6.4, GPFS: a disk with I/O errors is stopped).
 */
static int member_rw_s(struct tess_sb *s, struct tess_member *m, u64 off,
		       void *buf, size_t len, bool write)
{
	int err;

	if (m->bdev_file)
		err = tess_bdev_rw(file_bdev(m->bdev_file), off, buf, len,
				   write);
	else
		err = nsd_rw(s, m, off, buf, len, write);
	if (err == -EIO && !(s && READ_ONCE(s->expelled))) {
		pr_warn_ratelimited("tessera: NSD %16phN: I/O error, reporting it failing\n",
				    m->nsd_id);
		tess_report_failing(m->nsd_id);
	}
	return err;
}

static int member_rw(struct tess_member *m, u64 off, void *buf, size_t len,
		     bool write)
{
	return member_rw_s(NULL, m, off, buf, len, write);
}

static int open_member(struct tess_sb *s, struct tess_disk *d, u32 i,
		       char *path);

/* A member that is up or recovering but not opened yet (it was down at
 * mount time): open it now. */
static void reopen_member(struct tess_sb *s, struct tess_disk *d, u32 i)
{
	char *path;

	if (READ_ONCE(d->m[i].opened))
		return;
	path = kmalloc(PATH_MAX, GFP_NOIO);
	if (!path)
		return;
	mutex_lock(&s->open_lock);
	if (!d->m[i].opened && !open_member(s, d, i, path))
		pr_info("tessera: disk %u member %u is back\n", d->index, i);
	mutex_unlock(&s->open_lock);
	kfree(path);
}

/*
 * I/O on logical disk `disk` (§10.6). Reads go to the first up member,
 * then to the others on failure. A write must reach every member that is
 * not down: the copies stay identical, so any of them can be read. A
 * member that cannot take it (server unreachable, not opened) is retried
 * until it does or the cluster declares it down (its server failed, or
 * `tess nsd stop`); after TESS_MEMBER_RETRY_MS the write fails. A down
 * member is resynchronized before it is up again (§14.2). An I/O disk
 * number with a member selector (labels) addresses one member only.
 */
static int disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf,
		   size_t len, bool write);
static int disk_write(struct tess_sb *s, struct tess_disk *d, u64 off,
		      void *buf, size_t len);

/* Counted I/O on a logical disk (§21.1); see disk_rw. */
int tess_disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf, size_t len,
		 bool write)
{
	u64 t0 = ktime_get_ns();
	int err = disk_rw(s, disk, off, buf, len, write);

	atomic64_add(ktime_get_ns() - t0, &s->cnt.io_ns);
	if (err) {
		atomic64_inc(&s->cnt.io_errors);
	} else if (write) {
		atomic64_inc(&s->cnt.write_ops);
		atomic64_add(len, &s->cnt.write_bytes);
	} else {
		atomic64_inc(&s->cnt.read_ops);
		atomic64_add(len, &s->cnt.read_bytes);
	}
	return err;
}

static int disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf,
		   size_t len, bool write)
{
	struct tess_disk *d;
	int sel, err, first_err = -EIO;
	u32 i, n;

	d = get_disk(s, tess_split_disk(disk, &sel));
	if (!d)
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	/* Expelled while it waited for a lease: the lease it got is the
	 * next incarnation's. */
	if (READ_ONCE(s->expelled))
		return -EIO;
	/* Copies are appended while mounted (tess_disks_members). */
	n = smp_load_acquire(&d->n);
	if (sel >= 0) {
		if (sel >= n)
			return -ENODEV;
		return member_rw(&d->m[sel], off, buf, len, write);
	}
	if (write)
		return disk_write(s, d, off, buf, len);
	for (i = 0; i < n; i++) {
		struct tess_member *m = &d->m[i];

		if (member_state(s, m) != TESS_DISK_UP)
			continue;
		reopen_member(s, d, i);
		if (!READ_ONCE(m->opened))
			continue;
		err = member_rw_s(n > 1 ? s : NULL, m, off, buf, len, false);
		if (!err)
			return 0;
		pr_warn_ratelimited("tessera: disk %u member %u: read at %llu failed: %d\n",
				    d->index, i, off, err);
		if (first_err == -EIO)
			first_err = err;
	}
	return first_err;
}

/* A write to every member of `d` that is not down (see disk_rw). */
static int disk_write(struct tess_sb *s, struct tess_disk *d, u64 off,
		      void *buf, size_t len)
{
	unsigned long pending = 0;
	unsigned int waited = 0;
	u32 n = smp_load_acquire(&d->n);
	bool any = false, wrote = false, up = false;
	int err = 0;
	u32 i;

	for (i = 0; i < n; i++)
		pending |= BIT(i);
	for (;;) {
		for (i = 0; i < n; i++) {
			struct tess_member *m = &d->m[i];
			u32 st;

			if (!(pending & BIT(i)))
				continue;
			st = member_state(s, m);
			if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED) {
				pending &= ~BIT(i);
				continue;
			}
			up |= st == TESS_DISK_UP;
			reopen_member(s, d, i);
			if (!READ_ONCE(m->opened)) {
				err = -ENXIO;
				continue;
			}
			err = member_rw_s(n > 1 ? s : NULL, m, off, buf, len,
					  true);
			if (!err) {
				pending &= ~BIT(i);
				wrote = true;
				if (st == TESS_DISK_UP)
					any = true;
				continue;
			}
			pr_warn_ratelimited("tessera: disk %u member %u: write at %llu failed: %d\n",
					    d->index, i, off, err);
		}
		/*
		 * Done once an up member has it; a disk with no member up but
		 * one recovering (block copies being repaired, §14.2) takes
		 * writes there.
		 */
		if (!pending)
			return any || (wrote && !up) ? 0 : -EIO;
		if (READ_ONCE(s->expelled))
			return -EIO;
		if (waited >= TESS_MEMBER_RETRY_MS) {
			pr_err_ratelimited("tessera: disk %u: a copy did not take a write at %llu for %u ms (%d): failing it\n",
					   d->index, off, waited, err);
			return err ? err : -EIO;
		}
		msleep(100);
		waited += 100;
	}
}

/*
 * State of logical disk `disk` for block copies (§10.6): UP if a member
 * is up (read and written), RECOVERING if none is up but one is
 * recovering (written, not read: its copies are being repaired), DOWN
 * otherwise (its copies are left; repaired when it comes back).
 */
static u32 disk_state(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n, st, best = TESS_DISK_DOWN;

	if (!d)
		return TESS_DISK_DOWN;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++) {
		st = member_state(s, &d->m[i]);
		if (st == TESS_DISK_UP)
			return TESS_DISK_UP;
		if (st == TESS_DISK_RECOVERING)
			best = TESS_DISK_RECOVERING;
	}
	return best;
}

/* Whether logical disk `disk` has a member on a device of this node. */
static bool disk_is_local(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n;

	if (!d)
		return false;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++)
		if (READ_ONCE(d->m[i].opened) && d->m[i].bdev_file &&
		    member_state(s, &d->m[i]) == TESS_DISK_UP)
			return true;
	return false;
}

/* Report every member of logical disk `disk` failing (tesserad declares
 * the NSDs down where their data stays readable). */
static void report_disk_failing(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	u32 i, n;

	if (!d)
		return;
	n = smp_load_acquire(&d->n);
	for (i = 0; i < n; i++)
		tess_report_failing(d->m[i].nsd_id);
}

/*
 * I/O on every copy of a block (§10.6): `disk`/`off` and `alt`. A read
 * goes to the first copy on a disk that is up and answers. A write goes
 * to every copy on a disk that is not down (a recovering disk takes it,
 * its other copies being repaired); it succeeds once a copy on an up disk
 * has it. A copy on an up disk that fails a write is retried until it
 * takes it or its disk is declared down (its errors were reported:
 * tesserad stops it), then it is missed; after TESS_MEMBER_RETRY_MS the
 * write fails. `fn` does one copy. `*missed` (if given) gets bit i for
 * each copy a write missed (skipped, failed on a recovering disk, or its
 * disk went down) or a read failed on: the caller has it marked stale or
 * rewritten (§14.2).
 */
static int copies_io(struct tess_sb *s, u32 disk, u64 off,
		     const struct tess_copy *alt, bool write,
		     int (*fn)(struct tess_sb *s, u32 disk, u64 off, void *arg),
		     void *arg, u32 *missed)
{
	struct tess_copy c[1 + 2] = { { .disk = disk, .off = off } };
	int i, err, first_err = -EIO;
	bool done = false;

	if (missed)
		*missed = 0;
	if (!alt || (!alt[0].disk && !alt[1].disk))
		return fn(s, disk, off, arg);
	c[1] = alt[0];
	c[2] = alt[1];
	/*
	 * A write that would skip a copy whose disk is down here: if a peer
	 * is in a newer view already, that disk may be back (recovering,
	 * its copies being repaired); skipping it now would leave a copy
	 * the repair already rewrote out of date, unrecorded (metadata has
	 * no stale bits). Wait for the new view first.
	 */
	if (write) {
		bool skips = false;
		unsigned int waited = 0;

		for (i = 0; i < 3; i++)
			if (c[i].disk && disk_state(s, c[i].disk) == TESS_DISK_DOWN)
				skips = true;
		while (skips && waited < TESS_MEMBER_RETRY_MS &&
		       !READ_ONCE(s->expelled)) {
			bool behind;

			mutex_lock(&tm.lock);
			behind = tess_node_view_behind(tm.node);
			mutex_unlock(&tm.lock);
			if (!behind)
				break;
			msleep(20);
			waited += 20;
		}
	}
	/*
	 * Reads: a copy on a disk attached to this node first, unless the
	 * file system reads the first copy (readReplicaPolicy, §10.6).
	 */
	if (!write && !READ_ONCE(s->read_first)) {
		int pass;

		for (pass = 0; pass < 2; pass++) {
			for (i = 0; i < 3; i++) {
				if (!c[i].disk ||
				    disk_is_local(s, c[i].disk) != !pass ||
				    disk_state(s, c[i].disk) != TESS_DISK_UP)
					continue;
				err = fn(s, c[i].disk, c[i].off, arg);
				if (!err)
					return 0;
				pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) unreadable: %d, trying another\n",
						    i, c[i].disk, c[i].off, err);
				if (missed && err == -EIO)
					*missed |= BIT(i);
				first_err = err;
			}
		}
		return first_err;
	}
	for (i = 0; i < 3; i++) {
		u32 st;

		if (!c[i].disk)
			continue;
		st = disk_state(s, c[i].disk);
		if (!write) {
			if (st != TESS_DISK_UP)
				continue;
			err = fn(s, c[i].disk, c[i].off, arg);
			if (!err)
				return 0;
			pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) unreadable: %d, trying another\n",
					    i, c[i].disk, c[i].off, err);
			if (missed && err == -EIO)
				*missed |= BIT(i);
			first_err = err;
			continue;
		}
		if (st == TESS_DISK_DOWN) {
			if (missed)
				*missed |= BIT(i);
			continue;
		}
		err = fn(s, c[i].disk, c[i].off, arg);
		if (err && st == TESS_DISK_RECOVERING) {
			unsigned int waited = 0;

			/*
			 * A copy being repaired takes every write like one that
			 * is up: metadata has no stale bit, so one it misses
			 * would stay behind once the disk is up (chaos: its
			 * server had just come back). Retried a few seconds (a
			 * long wait under the mount lock would hold up revokes
			 * past their deadline); one that still fails is
			 * reported failing: declared down again, its repair is
			 * run again.
			 */
			while (err && waited < 5000 &&
			       !READ_ONCE(s->expelled)) {
				msleep(100);
				waited += 100;
				st = disk_state(s, c[i].disk);
				if (st != TESS_DISK_RECOVERING && st != TESS_DISK_UP)
					break;
				err = fn(s, c[i].disk, c[i].off, arg);
			}
			if (err) {
				pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) being repaired missed a write: %d\n",
						    i, c[i].disk, c[i].off, err);
				report_disk_failing(s, c[i].disk);
				if (missed)
					*missed |= BIT(i);
			}
			continue;
		}
		if (st == TESS_DISK_RECOVERING)
			continue;
		if (err) {
			unsigned int waited = 0;

			/* Until it takes the write or its disk goes down. */
			while (err && waited < TESS_MEMBER_RETRY_MS &&
			       !READ_ONCE(s->expelled)) {
				msleep(100);
				waited += 100;
				st = disk_state(s, c[i].disk);
				if (st != TESS_DISK_UP)
					break;
				err = fn(s, c[i].disk, c[i].off, arg);
			}
			if (err && st == TESS_DISK_UP)
				return err;
			if (err) {
				pr_warn_ratelimited("tessera: copy %d of a block (disk %u at %llu) missed a write, its disk is down\n",
						    i, c[i].disk, c[i].off);
				if (missed)
					*missed |= BIT(i);
				continue;
			}
		}
		done = true;
	}
	return done ? 0 : first_err;
}

/* The copy `i` of `disk`/`off`/`alt` (0: the first). */
static void copy_at(u32 disk, u64 off, const struct tess_copy *alt, int i,
		    u32 *d, u64 *o)
{
	if (!i) {
		*d = disk;
		*o = off;
	} else {
		*d = alt[i - 1].disk;
		*o = alt[i - 1].off;
	}
}

/*
 * A metadata read found copies `bad` unreadable and read another: they
 * are rewritten with what it read (§14.2, GPFS: a bad replica is
 * rewritten from a good one). Under s->lock with the block's token held,
 * so no write to it can be in flight; a copy that fails again stays as it
 * is (its disk is reported failing).
 */
static void heal(struct tess_sb *s, const struct tess_io *io, void *buf,
		 u32 bad)
{
	int i;

	for (i = 0; i < 3; i++) {
		u32 d;
		u64 o;

		if (!(bad & BIT(i)))
			continue;
		copy_at(io->disk, io->off, io->alt, i, &d, &o);
		if (!tess_disk_rw(s, d, o, buf, io->len, true))
			pr_info("tessera: disk %u at %llu: unreadable metadata copy rewritten\n",
				d, o);
	}
}

/* Report the copies a queued zero or copy write missed (under s->lock). */
static void report_missed(struct tess_sb *s, u32 disk, u64 off,
			  const struct tess_copy *alt, u32 missed)
{
	int i;

	for (i = 0; i < 3; i++) {
		u32 d;
		u64 o;

		if (!(missed & BIT(i)))
			continue;
		copy_at(disk, off, alt, i, &d, &o);
		tess_fs_missed_copy(s->fs, d, o);
	}
}

struct rw_arg {
	void *buf;
	size_t len;
	bool write;
};

static int rw_one(struct tess_sb *s, u32 disk, u64 off, void *arg)
{
	struct rw_arg *a = arg;

	return tess_disk_rw(s, disk, off, a->buf, a->len, a->write);
}

/*
 * Debugging aid (module parameter check_copies): after a metadata read,
 * read every other copy whose disk is up and log the ones that differ
 * (a copy that missed a write without being repaired).
 */
static bool check_copies;
module_param(check_copies, bool, 0644);
MODULE_PARM_DESC(check_copies, "compare every copy of each metadata block read (debugging)");

static void compare_copies(struct tess_sb *s, const struct tess_io *io,
			   const void *buf)
{
	struct tess_copy c[3] = { { .disk = io->disk, .off = io->off },
				  io->alt[0], io->alt[1] };
	void *tmp;
	int i;

	if (!io->alt[0].disk && !io->alt[1].disk)
		return;
	tmp = tess_buf_alloc(io->len, GFP_NOIO);
	if (!tmp)
		return;
	for (i = 0; i < 3; i++) {
		size_t at, b, ndiff = 0, k;
		const u8 *x = buf, *y = tmp;

		if (!c[i].disk || disk_state(s, c[i].disk) != TESS_DISK_UP)
			continue;
		if (tess_disk_rw(s, c[i].disk, c[i].off, tmp, io->len, false))
			continue;
		if (!memcmp(tmp, buf, io->len))
			continue;
		for (at = 0; at < io->len && x[at] == y[at]; at++)
			;
		for (k = at; k < io->len; k++)
			ndiff += x[k] != y[k];
		/* The 64 KiB block holding it, header fields (§I.2). */
		b = at & ~(size_t)0xffff;
		/*
		 * Only directory blocks: a read merged with its neighbours
		 * (256 KiB) also covers blocks other nodes are writing under
		 * their tokens (allocation maps), which differ in passing.
		 */
		if (memcmp(x + b, "TEDR", 4))
			continue;
		pr_warn("tessera: CHECK unit %u/%llu len %llu read_first %d: copy %d (disk %u at %llu) differs at byte %zu, %zu bytes; block at %zu: magic %.4s owner %llu logical %llu / magic %.4s owner %llu logical %llu\n",
			io->disk, io->off, io->len, READ_ONCE(s->read_first), i,
			c[i].disk, c[i].off, at, ndiff, b, (const char *)x + b,
			*(const u64 *)(x + b + 16), *(const u64 *)(x + b + 32),
			(const char *)y + b, *(const u64 *)(y + b + 16),
			*(const u64 *)(y + b + 32));
	}
	tess_buf_free(tmp, io->len);
}

/* Read or write a block of file data at every copy of `l` (copies_io). */
int tess_loc_rw(struct tess_sb *s, const struct tess_loc *l, void *buf,
		size_t len, bool write)
{
	struct rw_arg a = { .buf = buf, .len = len, .write = write };
	u32 missed = 0;
	int err, i;

	err = copies_io(s, l->disk, l->off, l->alt, write, rw_one, &a,
			&missed);
	/* A copy a read failed on is stale too: `tess fs restripe
	 * --replicate` rewrites it. */
	if (!missed || !l->ino || (!write && err))
		return err;
	/* Copies this write missed are stale from the next commit (§14.2). */
	tess_lock(s);
	for (i = 0; i < 3; i++) {
		u32 d;
		u64 o;

		if (!(missed & BIT(i)))
			continue;
		copy_at(l->disk, l->off, l->alt, i, &d, &o);
		tess_fs_missed_data(s->fs, l->ino, l->logical, d, o);
	}
	tess_unlock(s);
	return err;
}

static int disk_zero(struct tess_sb *s, u32 disk, u64 off, u64 len);

static int zero_one(struct tess_sb *s, u32 disk, u64 off, void *arg)
{
	return disk_zero(s, disk, off, *(u64 *)arg);
}

static int disk_zero(struct tess_sb *s, u32 disk, u64 off, u64 len)
{
	u64 start = round_down(off, SECTOR_SIZE);
	u64 end = round_up(off + len, SECTOR_SIZE);
	u8 *buf;
	int err = 0;

	if (!get_disk(s, disk))
		return -ENODEV;
	if (start == off && end == off + len) {
		/* Zeroes in bounded pieces, through every mirror. */
		u64 step = min_t(u64, len, TESS_NSD_MAX);

		buf = kvzalloc(step, GFP_NOIO);
		if (!buf)
			return -ENOMEM;
		for (; !err && start < end; start += step) {
			step = min_t(u64, step, end - start);
			err = tess_disk_rw(s, disk, start, buf, step, true);
		}
		kvfree(buf);
		return err;
	}
	/* Unaligned (truncation inside a block): read-modify-write. */
	buf = kvmalloc(end - start, GFP_NOIO);
	if (!buf)
		return -ENOMEM;
	err = tess_disk_rw(s, disk, start, buf, end - start, false);
	if (!err) {
		memset(buf + (off - start), 0, len);
		err = tess_disk_rw(s, disk, start, buf, end - start, true);
	}
	kvfree(buf);
	return err;
}

int tess_disk_flush(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, tess_split_disk(disk, &(int){ 0 }));
	bool done = false, up = false, rec = false, live = false;
	int err, first_err = -EIO;
	u32 i, nlive = 0, gone = 0;

	if (!d)
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	/* Expelled while it waited for a lease: the lease it got is the
	 * next incarnation's. */
	if (READ_ONCE(s->expelled))
		return -EIO;
	for (i = 0; i < smp_load_acquire(&d->n); i++) {
		struct tess_member *m = &d->m[i];
		u32 st = member_state(s, m);

		if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED)
			continue;
		live = true;
		nlive++;
		if (!READ_ONCE(m->opened))
			continue;
		up |= st == TESS_DISK_UP;
		if (m->bdev_file) {
			err = blkdev_issue_flush(file_bdev(m->bdev_file));
		} else {
			unsigned int waited = 0;

			/* Like nsd_rw: a server that is restarting is waited
			 * for, one declared down meanwhile no longer. */
			for (;;) {
				if (READ_ONCE(s->expelled))
					return -EIO;
				err = tess_nsd_call_once(m->server, m->nsd_id,
							 TESS_SERVE_FLUSH, 0,
							 NULL, 0, NULL);
				if (!nsd_transient(err) ||
				    waited >= TESS_MEMBER_RETRY_MS)
					break;
				st = member_state(s, m);
				if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED)
					break;
				msleep(100);
				waited += 100;
			}
			if (err && (st == TESS_DISK_DOWN ||
				    st == TESS_DISK_REMOVED)) {
				/* Down now: like one skipped above. */
				gone++;
				continue;
			}
		}
		if (!err && st == TESS_DISK_UP)
			done = true;
		else if (!err)
			rec = true;
		else if (first_err == -EIO)
			first_err = err;
	}
	/*
	 * A disk being repaired (no member up, §14.2): its flush counts. A
	 * disk that is down took none of the writes (block copies skip it,
	 * the others failed): nothing to flush.
	 */
	if (!live || gone == nlive)
		return 0;
	return done || (!up && rec) ? 0 : first_err;
}

/* Execute queued I/O in order. After a failure the rest is discarded. */
int tess_drain(struct tess_sb *s)
{
	struct tess_io io;
	int err = 0;

	lockdep_assert_held(&s->lock);
	while (tess_fs_pop_io(s->fs, &io)) {
		int e = 0;

		if (err)
			continue;
		switch (io.kind) {
		case TESS_IO_READ: {
			void *buf = tess_buf_alloc(io.len, GFP_NOIO);
			struct rw_arg a = { .len = io.len };

			if (!buf) {
				e = -ENOMEM;
				break;
			}
			u32 bad = 0;

			a.buf = buf;
			e = copies_io(s, io.disk, io.off, io.alt, false, rw_one,
				      &a, &bad);
			if (!e && bad)
				heal(s, &io, buf, bad);
			if (!e && READ_ONCE(check_copies))
				compare_copies(s, &io, buf);
			if (!e)
				tess_fs_fill(s->fs, io.disk, io.off, buf, io.len);
			tess_buf_free(buf, io.len);
			break;
		}
		case TESS_IO_WRITE: {
			struct rw_arg a = { .buf = (void *)io.data, .len = io.len,
					    .write = true };
			u32 missed;

			e = copies_io(s, io.disk, io.off, io.alt, true, rw_one,
				      &a, &missed);
			if (!e && missed)
				report_missed(s, io.disk, io.off, io.alt, missed);
			break;
		}
		case TESS_IO_ZERO: {
			u32 missed;

			e = copies_io(s, io.disk, io.off, io.alt, true, zero_one,
				      &io.len, &missed);
			if (!e && missed)
				report_missed(s, io.disk, io.off, io.alt, missed);
			break;
		}
		case TESS_IO_FLUSH:
			e = tess_disk_flush(s, io.disk);
			break;
		case TESS_IO_COPY: {
			/* Copy-on-write of a block shared with a snapshot. */
			void *buf = kvmalloc(io.len, GFP_NOIO);

			if (!buf) {
				e = -ENOMEM;
				break;
			}
			{
				struct rw_arg a = { .buf = buf, .len = io.len };

				u32 missed = 0;

				e = copies_io(s, io.src_disk, io.src_off,
					      io.src_alt, false, rw_one, &a, NULL);
				a.write = true;
				if (!e)
					e = copies_io(s, io.disk, io.off, io.alt,
						      true, rw_one, &a, &missed);
				if (!e && missed)
					report_missed(s, io.disk, io.off,
						      io.alt, missed);
			}
			kvfree(buf);
			break;
		}
		default:
			e = -EINVAL;
		}
		if (e) {
			pr_err("tessera: I/O %u on disk %u at %llu failed: %d\n",
			       io.kind, io.disk, io.off, e);
			tess_fs_io_error(s->fs);
			tess_check_errors(s);
			err = -EIO;
		}
	}
	return err;
}

/* Read both label copies of member `i` of `d` and check them. */
static int member_check_label(struct tess_sb *s, struct tess_disk *d, u32 i,
			      u64 size)
{
	struct tess_member *m = &d->m[i];
	u64 offs[2], ds;
	u8 *lab;
	int err;

	err = tess_label_offsets(size, offs);
	if (err)
		return err;
	lab = kmalloc(2 * TESS_LABEL_SIZE, GFP_KERNEL);
	if (!lab)
		return -ENOMEM;
	err = member_rw(m, offs[0], lab, TESS_LABEL_SIZE, false);
	if (!err)
		err = member_rw(m, offs[1], lab + TESS_LABEL_SIZE,
				TESS_LABEL_SIZE, false);
	if (!err && s->mounted_once && !(s->adding && d->index == s->n_disks + 1)) {
		/* After the mount: check against the file system only. */
		err = tess_label_verify(lab, lab + TESS_LABEL_SIZE, m->nsd_id,
					s->fs_id, d->index, &ds);
		if (!err)
			d->data_start = ds;
	} else if (!err)
		err = tess_fs_disk_label(s->fs, d->index, i, lab,
					 lab + TESS_LABEL_SIZE);
	kfree(lab);
	if (err)
		pr_err("tessera: label of disk %u member %u does not match: %d\n",
		       d->index, i, err);
	return err;
}

static int open_member(struct tess_sb *s, struct tess_disk *d, u32 i,
		       char *path)
{
	struct tess_member *m = &d->m[i];
	struct file *bf;
	u64 size;
	int n, err;

	n = tess_fs_disk_path(s->fs, d->index, i, path, PATH_MAX - 1);
	if (n < 0)
		return n;
	if (n == 0) {
		/* Remote: the NSD protocol to the disk's server (§11.5). */
		err = tess_nsd_call_once(m->server, m->nsd_id, TESS_SERVE_INFO,
					 0, NULL, 0, &size);
		if (err) {
			pr_err("tessera: disk %u member %u: server %u: %d\n",
			       d->index, i, m->server, err);
			return err;
		}
		err = member_check_label(s, d, i, size);
	} else {
		path[n] = 0;
		/* One holder for every mount and recovery handle of this
		 * module. */
		bf = bdev_file_open_by_path(path,
					    BLK_OPEN_READ | BLK_OPEN_WRITE,
					    &tm, NULL);
		if (IS_ERR(bf)) {
			pr_err("tessera: cannot open %s: %ld\n", path,
			       PTR_ERR(bf));
			return PTR_ERR(bf);
		}
		m->bdev_file = bf;
		err = member_check_label(s, d, i,
					 bdev_nr_bytes(file_bdev(bf)));
		if (err) {
			bdev_fput(bf);
			m->bdev_file = NULL;
		}
	}
	if (!err)
		WRITE_ONCE(m->opened, true);
	return err;
}

/*
 * Open every member of every disk. A member that is down, or cannot be
 * opened while another member of its disk is up and opened, is skipped:
 * the disk works on its other copies.
 */
/*
 * Copies appended to disks of the mounted file system (tess fs
 * set-copies): take the new members (opened on their first I/O, their
 * label checked against the file system), written while recovering and
 * read once up. Mount lock held. Members are only appended, and a member
 * is complete before the count that publishes it.
 */
void tess_disks_members(struct tess_sb *s)
{
	u32 i, j, n = READ_ONCE(s->n_disks);

	for (i = 0; i < n; i++) {
		struct tess_disk *d = &s->disks[i];
		u32 nm = min_t(u32, tess_fs_n_members(s->fs, d->index),
			       TESS_MAX_MIRRORS);
		u8 id[16];

		/* A dropped mirror keeps its slot, down: a different NSD in
		 * it needs a remount (I/O reads the slots without a lock). */
		for (j = 0; j < d->n; j++) {
			bool gone = j >= nm;

			if (!gone) {
				tess_fs_disk_nsd(s->fs, d->index, j, id);
				if (memcmp(id, d->m[j].nsd_id, 16)) {
					pr_warn_ratelimited("tessera: disk %u mirror %u changed while mounted: remount to use it\n",
							    d->index, j);
					gone = true;
				}
			}
			WRITE_ONCE(d->m[j].gone, gone);
		}
		if (nm <= d->n)
			continue;
		for (j = d->n; j < nm; j++) {
			struct tess_member *m = &d->m[j];

			memset(m, 0, sizeof(*m));
			tess_fs_disk_nsd(s->fs, d->index, j, m->nsd_id);
			m->server = tess_fs_disk_server(s->fs, d->index, j);
			m->state0 = tess_fs_member_state(s->fs, d->index, j);
		}
		smp_store_release(&d->n, nm);
		pr_info("tessera: disk %u has %u copies\n", d->index, nm);
	}
}

/*
 * Disks the file system gained while mounted (§19.3, `tess fs add-disk`
 * on a node that mounts it): open the ones this mount does not have yet
 * and hand them to the core. Their members' labels are checked against
 * the file system. Mount lock held; it is dropped while the disks are
 * opened (a remote one is a round trip), and the array is swapped in
 * under it (I/O on the old one runs under the mount lock or holds a
 * reference: blocks never move between disks of the array).
 */
int tess_disks_grow(struct tess_sb *s)
{
	u32 n = tess_fs_n_disks(s->fs), old = s->n_disks, i, j;
	unsigned int waited = 0;
	char *path;
	int err = 0;

	/*
	 * The disk table has it but its mount request is still on the way
	 * (the adder updates the configuration after the disk is in):
	 * wait for it, the mount lock dropped.
	 */
	while (n <= old && !s->adding) {
		if (waited >= 60000 || READ_ONCE(s->expelled)) {
			pr_err("tessera: %16phN has a disk not in its configuration\n",
			       s->fs_id);
			return -EIO;
		}
		tess_unlock(s);
		msleep(100);
		waited += 100;
		tess_lock(s);
		n = tess_fs_n_disks(s->fs);
	}
	if (n <= old)
		return -EIO;
	/* In place: I/O workers read the array without the mount lock, so
	 * it never moves (it was allocated with room to grow). */
	if (n > s->disks_cap) {
		pr_err("tessera: %16phN: more than %u disks while mounted, remount\n",
		       s->fs_id, s->disks_cap);
		return -EIO;
	}
	path = kmalloc(PATH_MAX, GFP_NOFS);
	if (!path)
		return -ENOMEM;
	for (i = old; i < n; i++) {
		struct tess_disk *d = &s->disks[i];

		memset(d, 0, sizeof(*d));
		d->index = i + 1;
		d->n = min_t(u32, tess_fs_n_members(s->fs, d->index),
			     TESS_MAX_MIRRORS);
		for (j = 0; j < d->n; j++) {
			tess_fs_disk_nsd(s->fs, d->index, j, d->m[j].nsd_id);
			d->m[j].server = tess_fs_disk_server(s->fs, d->index, j);
			d->m[j].state0 = tess_fs_member_state(s->fs, d->index, j);
		}
	}
	tess_unlock(s);
	mutex_lock(&s->open_lock);
	for (i = old; i < n && !err; i++) {
		struct tess_disk *d = &s->disks[i];
		bool any = false;

		for (j = 0; j < d->n; j++)
			if (!open_member(s, d, j, path))
				any = true;
		if (!any) {
			pr_err("tessera: added disk %u: no copy can be opened\n",
			       d->index);
			err = -EIO;
		}
	}
	mutex_unlock(&s->open_lock);
	kfree(path);
	tess_lock(s);
	if (err) {
		for (i = old; i < n; i++)
			for (j = 0; j < s->disks[i].n; j++)
				if (s->disks[i].m[j].bdev_file) {
					bdev_fput(s->disks[i].m[j].bdev_file);
					s->disks[i].m[j].bdev_file = NULL;
				}
		return err;
	}
	/* The entries are complete before anyone may index them. */
	smp_store_release(&s->n_disks, n);
	/* The adder's core takes its new disk in tess_fs_add_disk. */
	for (i = old; i < n && !s->adding; i++) {
		err = tess_fs_disk_join(s->fs, i + 1, s->disks[i].data_start);
		if (err)
			break;
		pr_info("tessera: disk %u joined %16phN\n", i + 1, s->fs_id);
	}
	return err;
}

int tess_disks_open(struct tess_sb *s)
{
	char *path;
	u32 i, j;
	int err = 0;

	s->n_disks = tess_fs_n_disks(s->fs);
	/* Room for disks added while mounted (tess_disks_grow). */
	s->disks_cap = max_t(u32, s->n_disks, TESS_MAX_DISKS_MOUNTED);
	s->disks = kvcalloc(s->disks_cap, sizeof(*s->disks), GFP_KERNEL);
	path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!s->disks || !path) {
		kfree(path);
		return -ENOMEM;
	}
	if (!s->open_lock_init) {
		mutex_init(&s->open_lock);
		s->open_lock_init = true;
	}
	for (i = 0; i < s->n_disks && !err; i++) {
		struct tess_disk *d = &s->disks[i];
		bool any = false, all_down = true;

		d->index = i + 1;
		d->n = min_t(u32, tess_fs_n_members(s->fs, d->index),
			     TESS_MAX_MIRRORS);
		for (j = 0; j < d->n; j++) {
			struct tess_member *m = &d->m[j];

			tess_fs_disk_nsd(s->fs, d->index, j, m->nsd_id);
			m->server = tess_fs_disk_server(s->fs, d->index, j);
			m->state0 = tess_fs_member_state(s->fs, d->index, j);
		}
		/* A removed disk holds nothing and is never opened. */
		if (d->n && member_state(s, &d->m[0]) == TESS_DISK_REMOVED)
			continue;
		for (j = 0; j < d->n; j++) {
			u32 st = member_state(s, &d->m[j]);

			if (st == TESS_DISK_DOWN || st == TESS_DISK_REMOVED)
				continue;
			all_down = false;
			if (!open_member(s, d, j, path) &&
			    (st == TESS_DISK_UP || st == TESS_DISK_RECOVERING))
				any = true;
		}
		/*
		 * A disk declared down is skipped: its block copies are read
		 * from other disks (§10.6), and without copies its blocks fail
		 * when used. A disk that should work but cannot be opened is
		 * an error.
		 */
		if (!any && all_down && d->n) {
			pr_warn("tessera: disk %u is down, using the other copies\n",
				d->index);
		} else if (!any) {
			pr_err("tessera: disk %u has no usable copy\n",
			       d->index);
			err = -EIO;
		}
	}
	kfree(path);
	return err;
}

void tess_disks_close(struct tess_sb *s)
{
	u32 i, j;

	for (i = 0; s->disks && i < s->n_disks; i++)
		for (j = 0; j < s->disks[i].n; j++)
			if (s->disks[i].m[j].bdev_file)
				bdev_fput(s->disks[i].m[j].bdev_file);
	kvfree(s->disks);
	s->disks = NULL;
}

/* ---- mirror resync (§14.2) ---------------------------------------------- */

#define TESS_RESYNC_STEP (1 << 20)
/* Passes over the chunks copied by the pass before (tess_resync). */
#define TESS_RESYNC_PASSES 20

static int member_sums(struct tess_member *m, u64 off, u8 *data, size_t len,
		       u8 *sums)
{
	s64 n;
	int err;

	if (!m->bdev_file)
		return tess_nsd_call(m->server, m->nsd_id, TESS_SERVE_SUM,
				     off, sums, len, NULL);
	err = tess_bdev_rw(file_bdev(m->bdev_file), off, data, len, false);
	if (err)
		return err;
	n = tess_block_sums(data, len, sums,
			    DIV_ROUND_UP(len, TESS_SUM_CHUNK) * 8);
	return n < 0 ? n : 0;
}

/* The used extents of disk `index` (pairs of u64 offset, length). */
static int used_extents(struct tess_sb *s, u32 index, u64 **ext, u32 *n)
{
	int err, len;

	err = tess_meta_begin(s, TESS_MODE_RO);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_used_extents(s->fs, index));
	len = err ? 0 : tess_fs_take_reply(s->fs, NULL, 0);
	*ext = len > 0 ? kvmalloc(len, GFP_KERNEL) : NULL;
	if (!err && len > 0 && *ext)
		tess_fs_take_reply(s->fs, (u8 *)*ext, len);
	else if (!err && len > 0)
		err = -ENOMEM;
	tess_meta_end(s);
	*n = err ? 0 : len / 16;
	return err;
}

/* Copy the chunks of `[off, off + len)` whose checksums differ. */
/* Chunks copied in one resync pass, checked again by the next. */
struct resync_list {
	u64 *off;
	u32 n, cap;
};

static int resync_note(struct resync_list *l, u64 off)
{
	if (l->n == l->cap) {
		u32 cap = l->cap ? 2 * l->cap : 1024;
		u64 *p = kvmalloc_array(cap, sizeof(*p), GFP_KERNEL);

		if (!p)
			return -ENOMEM;
		if (l->n)
			memcpy(p, l->off, l->n * sizeof(*p));
		kvfree(l->off);
		l->off = p;
		l->cap = cap;
	}
	l->off[l->n++] = off;
	return 0;
}

/*
 * Copy the chunk at `o` (`n` bytes) from src to dst and note it: a write
 * racing with the copy can leave the old content on dst, the next pass
 * checks the chunk again.
 */
static int resync_copy(struct tess_member *src, struct tess_member *dst,
		       u64 o, size_t n, u8 *a, u64 *copied,
		       struct resync_list *next)
{
	int err = member_rw(src, o, a, n, false);

	if (!err)
		err = member_rw(dst, o, a, n, true);
	if (!err)
		err = resync_note(next, o);
	*copied += n;
	return err;
}

static int resync_range(struct tess_member *src, struct tess_member *dst,
			u64 off, size_t len, u8 *a, u8 *b, u8 *sa, u8 *sb,
			u64 *copied, struct resync_list *next)
{
	size_t c, nc = DIV_ROUND_UP(len, TESS_SUM_CHUNK);
	int err;

	err = tess_lease_wait();
	if (!err)
		err = member_sums(src, off, a, len, sa);
	if (!err)
		err = member_sums(dst, off, b, len, sb);
	for (c = 0; c < nc && !err; c++) {
		u64 o = off + c * TESS_SUM_CHUNK;
		size_t n = min_t(u64, TESS_SUM_CHUNK, off + len - o);

		if (!memcmp(sa + c * 8, sb + c * 8, 8))
			continue;
		err = resync_copy(src, dst, o, n, a, copied, next);
	}
	return err;
}

/*
 * Check a chunk copied by the last pass. A write lands on the copies one
 * after the other, so the sums can differ for a moment while it is in
 * flight: they must differ on a few reads apart before the chunk counts
 * (and is copied again).
 */
static int resync_recheck(struct tess_member *src, struct tess_member *dst,
			  u64 o, u64 end, u8 *a, u8 *b, u8 *sa, u8 *sb,
			  u64 *copied, struct resync_list *next)
{
	size_t n = min_t(u64, TESS_SUM_CHUNK, end - o);
	int i, err;

	for (i = 0; i < 4; i++) {
		if (i)
			msleep(20);
		err = tess_lease_wait();
		if (!err)
			err = member_sums(src, o, a, n, sa);
		if (!err)
			err = member_sums(dst, o, b, n, sb);
		if (err)
			return err;
		if (!memcmp(sa, sb, 8))
			return 0;
	}
	return resync_copy(src, dst, o, n, a, copied, next);
}

/*
 * Make member `member` of disk `index` equal to an up member, for the
 * blocks the allocation map marks used (free blocks hold nothing). Writers
 * already write to it (it is `recovering`), so a chunk copied here can
 * only be changed afterwards by a write that also reaches it. Chunks are
 * compared by checksum first. The first pass scans every used extent;
 * later passes check only the chunks the pass before copied, until none
 * is copied (TESS_RESYNC_PASSES at most: under writes, every pass of a
 * full rescan found chunks in flight and the resync never ended).
 */
int tess_resync(struct tess_sb *s, u32 index, u32 member, u64 *scanned,
		u64 *copied)
{
	struct tess_disk *d = get_disk(s, index);
	struct tess_member *src = NULL, *dst;
	u8 *a = NULL, *b = NULL, *sa = NULL, *sb = NULL;
	struct resync_list cur = {}, next = {};
	u64 *ext = NULL, size = 0;
	u32 n_ext = 0, e;
	int pass, err = 0;
	u32 i;

	if (!d || member >= d->n)
		return -EINVAL;
	if (READ_ONCE(d->m[member].gone)) {
		pr_err("tessera: resync: disk %u mirror %u changed while mounted: remount first\n",
		       index, member);
		return -ESTALE;
	}
	dst = &d->m[member];
	reopen_member(s, d, member);
	if (!dst->opened) {
		pr_err("tessera: resync: disk %u member %u cannot be opened\n",
		       index, member);
		return -EIO;
	}
	for (i = 0; i < d->n && !src; i++)
		if (i != member && d->m[i].opened &&
		    member_state(s, &d->m[i]) == TESS_DISK_UP)
			src = &d->m[i];
	if (!src) {
		pr_err("tessera: resync: disk %u has no up member to copy from\n",
		       index);
		return -EIO;
	}
	a = kvmalloc(TESS_RESYNC_STEP, GFP_KERNEL);
	b = kvmalloc(TESS_RESYNC_STEP, GFP_KERNEL);
	sa = kmalloc(TESS_RESYNC_STEP / TESS_SUM_CHUNK * 8, GFP_KERNEL);
	sb = kmalloc(TESS_RESYNC_STEP / TESS_SUM_CHUNK * 8, GFP_KERNEL);
	if (!a || !b || !sa || !sb) {
		err = -ENOMEM;
		goto out;
	}
	*scanned = *copied = 0;
	/* Blocks allocated after this are written to dst as well. */
	err = used_extents(s, index, &ext, &n_ext);
	for (e = 0; e < n_ext && !err; e++) {
		u64 off = ext[2 * e], end = off + ext[2 * e + 1];

		size = max(size, end);
		for (; off < end && !err; off += TESS_RESYNC_STEP) {
			size_t len = min_t(u64, TESS_RESYNC_STEP, end - off);

			if (fatal_signal_pending(current))
				err = -EINTR;
			else
				err = resync_range(src, dst, off, len, a, b, sa,
						   sb, copied, &next);
			*scanned += len;
		}
	}
	for (pass = 1; !err && next.n; pass++) {
		if (pass > TESS_RESYNC_PASSES) {
			pr_err("tessera: resync of disk %u member %u: %u chunks still differ after %d passes\n",
			       index, member, next.n, TESS_RESYNC_PASSES);
			err = -EAGAIN;
			break;
		}
		swap(cur, next);
		next.n = 0;
		for (e = 0; e < cur.n && !err; e++) {
			if (fatal_signal_pending(current))
				err = -EINTR;
			else
				err = resync_recheck(src, dst, cur.off[e], size,
						     a, b, sa, sb, copied, &next);
		}
	}
out:
	kvfree(cur.off);
	kvfree(next.off);
	kvfree(ext);
	kvfree(a);
	kvfree(b);
	kfree(sa);
	kfree(sb);
	return err;
}

/* ---- scrub (§19.7) ------------------------------------------------------ */

/*
 * Compare one step of disk `d` across its copies. `ok[i]` tells whether
 * copy i was read; chunks that differ from the reference copy are read
 * again (a write may have been in flight) before they count.
 */
static int scrub_step(struct tess_disk *d, u64 off, size_t len, bool repair,
		      u8 *buf, u8 **sums, struct tess_scrub_stats *st)
{
	size_t c, nc = DIV_ROUND_UP(len, TESS_SUM_CHUNK);
	bool ok[TESS_MAX_MIRRORS] = { };
	int ref = -1, err;
	u32 i;

	err = tess_lease_wait();
	if (err)
		return err;
	for (i = 0; i < d->n; i++) {
		struct tess_member *m = &d->m[i];

		if (!READ_ONCE(m->opened))
			continue;
		if (member_sums(m, off, buf, len, sums[i])) {
			st->read_errors += len;
			continue;
		}
		ok[i] = true;
		if (ref < 0)
			ref = i;
	}
	if (ref < 0)
		return 0;	/* nothing readable: counted above */
	for (i = 0; i < d->n; i++) {
		struct tess_member *m = &d->m[i];

		if (!READ_ONCE(m->opened) || (int)i == ref)
			continue;
		if (!ok[i]) {
			/* Unreadable copy: rewrite it from the reference. */
			if (repair && !member_rw(&d->m[ref], off, buf, len, false) &&
			    !member_rw(m, off, buf, len, true))
				st->repaired += len;
			continue;
		}
		for (c = 0; c < nc; c++) {
			u64 o = off + c * TESS_SUM_CHUNK;
			size_t n = min_t(u64, TESS_SUM_CHUNK, off + len - o);
			u8 x[8], y[8];

			if (!memcmp(sums[ref] + c * 8, sums[i] + c * 8, 8))
				continue;
			if (member_sums(&d->m[ref], o, buf, n, x) ||
			    member_sums(m, o, buf, n, y) || !memcmp(x, y, 8))
				continue;
			st->mismatches += n;
			if (repair && !member_rw(&d->m[ref], o, buf, n, false) &&
			    !member_rw(m, o, buf, n, true))
				st->repaired += n;
		}
	}
	return 0;
}

/*
 * Read every used block of every copy of every disk of a mounted file
 * system, compare the copies of mirrored disks, and with `repair` rewrite
 * unreadable or differing copies from the first good one.
 */
int tess_scrub(struct tess_sb *s, bool repair, struct tess_scrub_stats *st)
{
	u8 *buf, *sums[TESS_MAX_MIRRORS] = { };
	u64 *ext = NULL;
	u32 n_ext, e, i, k;
	int err = 0;

	buf = kvmalloc(TESS_RESYNC_STEP, GFP_KERNEL);
	for (i = 0; i < TESS_MAX_MIRRORS; i++)
		sums[i] = kmalloc(TESS_RESYNC_STEP / TESS_SUM_CHUNK * 8,
				  GFP_KERNEL);
	for (i = 0; i < TESS_MAX_MIRRORS; i++)
		if (!sums[i])
			err = -ENOMEM;
	if (!buf)
		err = -ENOMEM;
	for (k = 0; !err && k < s->n_disks; k++) {
		struct tess_disk *d = &s->disks[k];

		err = used_extents(s, d->index, &ext, &n_ext);
		for (e = 0; !err && e < n_ext; e++) {
			u64 off = ext[2 * e], end = off + ext[2 * e + 1];

			for (; off < end && !err; off += TESS_RESYNC_STEP) {
				size_t len = min_t(u64, TESS_RESYNC_STEP,
						   end - off);

				if (fatal_signal_pending(current)) {
					err = -EINTR;
					break;
				}
				err = scrub_step(d, off, len, repair, buf, sums,
						 st);
				st->scanned += len;
				cond_resched();
			}
		}
		kvfree(ext);
		ext = NULL;
	}
	for (i = 0; i < TESS_MAX_MIRRORS; i++)
		kfree(sums[i]);
	kvfree(buf);
	return err;
}
