// SPDX-License-Identifier: GPL-2.0-only
/*
 * Disk access for a mount (§6.1, §11.5): opens each NSD of the file system
 * through its access path (a local block device, or the NSD protocol to
 * the disk's server) and executes the I/O queued by the Rust core.
 *
 * Metadata I/O is synchronous and runs under the mount lock; it is small
 * and the core batches it per operation. Remote requests are split into
 * pieces of at most TESS_NSD_MAX bytes.
 */
#include <linux/bio.h>
#include <linux/blkdev.h>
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

void tess_unlock(struct tess_sb *s)
{
	memalloc_nofs_restore(s->nofs);
	mutex_unlock(&s->lock);
}

#define TESS_NSD_MAX (1 << 20)

static struct tess_disk *get_disk(struct tess_sb *s, u32 disk)
{
	if (disk == 0 || disk > s->n_disks)
		return NULL;
	return &s->disks[disk - 1];
}

static struct block_device *disk_bdev(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);

	return d && d->bdev_file ? file_bdev(d->bdev_file) : NULL;
}

static int nsd_rw(struct tess_disk *d, u64 off, void *buf, size_t len,
		  bool write)
{
	u8 *p = buf;

	while (len) {
		size_t n = min_t(size_t, len, TESS_NSD_MAX);
		int err = tess_nsd_call(d->server, d->nsd_id,
					write ? TESS_SERVE_WRITE : TESS_SERVE_READ,
					off, p, n, NULL);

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

int tess_disk_rw(struct tess_sb *s, u32 disk, u64 off, void *buf, size_t len,
		 bool write)
{
	struct tess_disk *d = get_disk(s, disk);
	int err;

	if (!d)
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	if (!d->bdev_file)
		return nsd_rw(d, off, buf, len, write);
	return tess_bdev_rw(file_bdev(d->bdev_file), off, buf, len, write);
}

static int disk_zero(struct tess_sb *s, u32 disk, u64 off, u64 len)
{
	struct block_device *bdev = disk_bdev(s, disk);
	u64 start = round_down(off, SECTOR_SIZE);
	u64 end = round_up(off + len, SECTOR_SIZE);
	u8 *buf;
	int err = 0;

	if (!get_disk(s, disk))
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	if (bdev && start == off && end == off + len)
		return blkdev_issue_zeroout(bdev, off >> SECTOR_SHIFT,
					    len >> SECTOR_SHIFT, GFP_NOIO, 0);
	if (start == off && end == off + len) {
		/* Remote: write zeroes in bounded pieces. */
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

static int disk_flush(struct tess_sb *s, u32 disk)
{
	struct tess_disk *d = get_disk(s, disk);
	int err;

	if (!d)
		return -ENODEV;
	if (READ_ONCE(s->expelled))
		return -EIO;
	err = tess_lease_wait();
	if (err)
		return err;
	if (!d->bdev_file)
		return tess_nsd_call(d->server, d->nsd_id, TESS_SERVE_FLUSH, 0,
				     NULL, 0, NULL);
	return blkdev_issue_flush(file_bdev(d->bdev_file));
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
			void *buf = kvmalloc(io.len, GFP_NOIO);

			if (!buf) {
				e = -ENOMEM;
				break;
			}
			e = tess_disk_rw(s, io.disk, io.off, buf, io.len, false);
			if (!e)
				tess_fs_fill(s->fs, io.disk, io.off, buf, io.len);
			kvfree(buf);
			break;
		}
		case TESS_IO_WRITE:
			e = tess_disk_rw(s, io.disk, io.off, (void *)io.data,
					 io.len, true);
			break;
		case TESS_IO_ZERO:
			e = disk_zero(s, io.disk, io.off, io.len);
			break;
		case TESS_IO_FLUSH:
			e = disk_flush(s, io.disk);
			break;
		default:
			e = -EINVAL;
		}
		if (e) {
			pr_err("tessera: I/O %u on disk %u at %llu failed: %d\n",
			       io.kind, io.disk, io.off, e);
			tess_fs_io_error(s->fs);
			err = -EIO;
		}
	}
	return err;
}

/* Read both label copies of disk `d` and check them against the request. */
static int disk_check_label(struct tess_sb *s, struct tess_disk *d, u64 size)
{
	u64 offs[2];
	u8 *lab;
	int err;

	err = tess_label_offsets(size, offs);
	if (err)
		return err;
	lab = kmalloc(2 * TESS_LABEL_SIZE, GFP_KERNEL);
	if (!lab)
		return -ENOMEM;
	err = tess_disk_rw(s, d->index, offs[0], lab, TESS_LABEL_SIZE, false);
	if (!err)
		err = tess_disk_rw(s, d->index, offs[1], lab + TESS_LABEL_SIZE,
				   TESS_LABEL_SIZE, false);
	if (!err)
		err = tess_fs_disk_label(s->fs, d->index, lab,
					 lab + TESS_LABEL_SIZE);
	kfree(lab);
	if (err)
		pr_err("tessera: label of disk %u does not match: %d\n",
		       d->index, err);
	return err;
}

static int disk_open(struct tess_sb *s, struct tess_disk *d, char *path)
{
	struct file *bf;
	u64 size;
	int n, err;

	d->server = tess_fs_disk_server(s->fs, d->index);
	n = tess_fs_disk_path(s->fs, d->index, path, PATH_MAX - 1);
	if (n < 0)
		return n;
	if (n == 0) {
		/* Remote: the NSD protocol to the disk's server (§11.5). */
		err = tess_nsd_call(d->server, d->nsd_id, TESS_SERVE_INFO, 0,
				    NULL, 0, &size);
		if (err) {
			pr_err("tessera: disk %u: server %u: %d\n", d->index,
			       d->server, err);
			return err;
		}
		return disk_check_label(s, d, size);
	}
	path[n] = 0;
	/* One holder for every mount and recovery handle of this module. */
	bf = bdev_file_open_by_path(path, BLK_OPEN_READ | BLK_OPEN_WRITE, &tm,
				    NULL);
	if (IS_ERR(bf)) {
		pr_err("tessera: cannot open %s: %ld\n", path, PTR_ERR(bf));
		return PTR_ERR(bf);
	}
	d->bdev_file = bf;
	return disk_check_label(s, d, bdev_nr_bytes(file_bdev(bf)));
}

int tess_disks_open(struct tess_sb *s)
{
	char *path;
	u32 i;
	int err = 0;

	s->n_disks = tess_fs_n_disks(s->fs);
	s->disks = kcalloc(s->n_disks, sizeof(*s->disks), GFP_KERNEL);
	path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!s->disks || !path) {
		kfree(path);
		return -ENOMEM;
	}
	for (i = 0; i < s->n_disks && !err; i++) {
		struct tess_disk *d = &s->disks[i];

		d->index = i + 1;
		tess_fs_disk_nsd(s->fs, d->index, d->nsd_id);
		err = disk_open(s, d, path);
	}
	kfree(path);
	return err;
}

void tess_disks_close(struct tess_sb *s)
{
	u32 i;

	for (i = 0; s->disks && i < s->n_disks; i++)
		if (s->disks[i].bdev_file)
			bdev_fput(s->disks[i].bdev_file);
	kfree(s->disks);
	s->disks = NULL;
}
