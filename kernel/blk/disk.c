// SPDX-License-Identifier: GPL-2.0-only
/*
 * Disk access for a mount (§6.1, §11.5): opens each NSD of the file system
 * through its access path and executes the I/O queued by the Rust core.
 *
 * Metadata I/O is synchronous and runs under the mount lock; it is small
 * and the core batches it per operation.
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

static struct block_device *disk_bdev(struct tess_sb *s, u32 disk)
{
	if (disk == 0 || disk > s->n_disks || !s->disks[disk - 1].bdev_file)
		return NULL;
	return file_bdev(s->disks[disk - 1].bdev_file);
}

/*
 * Synchronous I/O on sector-aligned ranges of kernel memory (linear or
 * vmalloc), split into bios of at most BIO_MAX_VECS pages.
 */
static int bdev_rw(struct block_device *bdev, u64 off, void *buf, size_t len,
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
	struct block_device *bdev = disk_bdev(s, disk);

	if (!bdev)
		return -ENODEV;
	return bdev_rw(bdev, off, buf, len, write);
}

static int disk_zero(struct tess_sb *s, u32 disk, u64 off, u64 len)
{
	struct block_device *bdev = disk_bdev(s, disk);
	u64 start = round_down(off, SECTOR_SIZE);
	u64 end = round_up(off + len, SECTOR_SIZE);
	u8 *buf;
	int err;

	if (!bdev)
		return -ENODEV;
	if (start == off && end == off + len)
		return blkdev_issue_zeroout(bdev, off >> SECTOR_SHIFT,
					    len >> SECTOR_SHIFT, GFP_NOIO, 0);
	/* Unaligned (truncation inside a block): read-modify-write. */
	buf = kvmalloc(end - start, GFP_NOIO);
	if (!buf)
		return -ENOMEM;
	err = bdev_rw(bdev, start, buf, end - start, false);
	if (!err) {
		memset(buf + (off - start), 0, len);
		err = bdev_rw(bdev, start, buf, end - start, true);
	}
	kvfree(buf);
	return err;
}

static int disk_flush(struct tess_sb *s, u32 disk)
{
	struct block_device *bdev = disk_bdev(s, disk);

	return bdev ? blkdev_issue_flush(bdev) : -ENODEV;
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

/* Open a local NSD and verify its label against the file system. */
static int disk_open_local(struct tess_sb *s, struct tess_disk *d,
			   const char *path)
{
	struct file *bf;
	u64 offs[2];
	u8 *lab;
	int err;

	bf = bdev_file_open_by_path(path, BLK_OPEN_READ | BLK_OPEN_WRITE, s,
				    NULL);
	if (IS_ERR(bf))
		return PTR_ERR(bf);
	d->bdev_file = bf;
	err = tess_label_offsets(bdev_nr_bytes(file_bdev(bf)), offs);
	if (err)
		return err;
	lab = kmalloc(2 * TESS_LABEL_SIZE, GFP_KERNEL);
	if (!lab)
		return -ENOMEM;
	err = bdev_rw(file_bdev(bf), offs[0], lab, TESS_LABEL_SIZE, false);
	if (!err)
		err = bdev_rw(file_bdev(bf), offs[1], lab + TESS_LABEL_SIZE,
			      TESS_LABEL_SIZE, false);
	if (!err)
		err = tess_fs_disk_label(s->fs, d->index, lab,
					 lab + TESS_LABEL_SIZE);
	kfree(lab);
	if (err)
		pr_err("tessera: %s: label does not match disk %u: %d\n", path,
		       d->index, err);
	return err;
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
		int n;

		d->index = i + 1;
		tess_fs_disk_nsd(s->fs, d->index, d->nsd_id);
		n = tess_fs_disk_path(s->fs, d->index, path, PATH_MAX - 1);
		if (n < 0) {
			err = n;
		} else if (n == 0) {
			pr_err("tessera: disk %u is not local\n", d->index);
			err = -ENODEV;
		} else {
			path[n] = 0;
			err = disk_open_local(s, d, path);
		}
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
