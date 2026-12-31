// SPDX-License-Identifier: GPL-2.0-only
/*
 * Regular files (§11.3, §11.4): buffered I/O through the page cache.
 *
 * Folios are up to one file system block large (large folios) and always
 * lie inside one block. The core maps a logical block to a disk location
 * (allocating on writeback); data I/O then goes straight to the disk
 * without the mount lock held. Readahead reads blocks in parallel on a
 * prefetch workqueue (§11.5).
 *
 * Reads hold the bytes they read of the file's range token in RO and
 * writes those they write in XW for the whole system call (§9.2, byte
 * ranges rounded to blocks). Cached folios of bytes held are valid; a
 * revoke writes back and drops those of the bytes it takes, and a grant
 * drops those of bytes newly held.
 */
#include <linux/delay.h>
#include <linux/fiemap.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fadvise.h>
#include <linux/falloc.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/pagemap.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/folio_batch.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/writeback.h>

#include "../tessera.h"

static struct tess_ts tess_tts(struct timespec64 t)
{
	return (struct tess_ts){ .sec = t.tv_sec, .nsec = t.tv_nsec };
}

/*
 * Disk location of file offset `pos` (every copy of its block, §12);
 * l->disk == 0 for a hole. `how`: TESS_MAP_READ, TESS_MAP_WRITE (a hole
 * gets a block, zeroed by TESS_RUN before we write into it) or
 * TESS_MAP_WHOLE (the caller writes the whole block: no zeroing;
 * *unwritten says tess_fs_written must follow). A write (`ep` set) is
 * counted in the current write epoch, under the mount lock (§12.4a):
 * the caller calls tess_wr_end(s, *ep) once the data is written or
 * failed. The map has written the journal group with the block's write
 * intent if it was new.
 */
static u32 tess_block_need_bytes(u64 bs, u64 blk, u64 end_pos)
{
	u64 base = blk * bs;

	if (end_pos <= base)
		return 1;
	if (end_pos - base >= bs)
		return bs;
	return (u32)(end_pos - base);
}

void tess_ioend_kick(struct tess_sb *s, bool immediate)
{
	int pending = atomic_read(&s->ioend_blocks);
	u32 ms;
	unsigned long delay;

	if (immediate && pending == 0)
		return;
	ms = tess_wb_ioend_delay_ms(pending > 0 ? (u32)pending : 0,
				    immediate ||
				    atomic_read(&s->ioend_sync_waiters) > 0);
	delay = ms ? msecs_to_jiffies(ms) : 0;
	tess_queue_delayed(TESS_WORK_MARK, &s->ioend_work, delay);
}

static void tess_unw_tail_wait(struct inode *inode, u64 blk)
{
	struct tess_inode *ti = TESS_I(inode);
	struct tess_sb *s = TESS_SB(inode->i_sb);

	if (likely(!atomic_read(&ti->unw_tail_busy)))
		return;
	tess_ioend_kick(s, true);
	tess_wait_event(TESS_WORK_MARK, s->ioend_wq,
			!atomic_read(&ti->unw_tail_busy) ||
			READ_ONCE(ti->unw_tail_blk) != blk);
}

static void tess_unw_tail_wait_any(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);
	struct tess_sb *s = TESS_SB(inode->i_sb);

	if (likely(!atomic_read(&ti->unw_tail_busy)))
		return;
	tess_ioend_kick(s, true);
	tess_wait_event(TESS_WORK_MARK, s->ioend_wq,
			!atomic_read(&ti->unw_tail_busy));
}

static bool tess_unw_tail_try_begin(struct inode *inode, u64 blk)
{
	struct tess_inode *ti = TESS_I(inode);

	if (atomic_cmpxchg(&ti->unw_tail_busy, 0, 1) != 0)
		return false;
	WRITE_ONCE(ti->unw_tail_blk, blk);
	smp_wmb();
	return true;
}

static void tess_unw_tail_end(struct inode *inode)
{
	struct tess_inode *ti = TESS_I(inode);
	struct tess_sb *s = TESS_SB(inode->i_sb);

	WRITE_ONCE(ti->unw_tail_blk, U64_MAX);
	atomic_set_release(&ti->unw_tail_busy, 0);
	wake_up_all(&s->ioend_wq);
}

static int tess_map_how_bytes_raw(struct inode *inode, loff_t pos,
				  u32 need_bytes, u32 how, struct tess_loc *l,
				  bool *unwritten, u32 *ep, bool skip_unw_wait)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	u64 bs = s->block_size;
	u64 blk = pos / bs;
	u8 uw = 0;
	int err;

	if (how != TESS_MAP_READ && !skip_unw_wait)
		tess_unw_tail_wait(inode, blk);

	/* Per-inode Extent Cache fast path for reads (§11.2): ~20 ns, no mount lock. */
	if (how == TESS_MAP_READ && !ep) {
		if (tess_extcache_lookup(inode, blk, l)) {
			if (unwritten)
				*unwritten = false;
			if (l->disk)
				tess_loc_shift(l, pos % bs);
			return 0;
		}
		/* Shared-read (&Fs) fast path before taking meta_rwsem write. */
		if (!tess_mount_refuses(s, TESS_WANT_READ) &&
		    !tess_is_snap_ino(inode->i_ino)) {
			unsigned int nofs = tess_rd_lock(s);
			unsigned long gen;

			if (!READ_ONCE(ti->rec_unit) && READ_ONCE(s->rec_per_unit))
				WRITE_ONCE(ti->rec_unit,
					   inode->i_ino / READ_ONCE(s->rec_per_unit));
			gen = tess_inode_ext_gen(inode);
			err = tess_fs_map_read_ro(s->fs, inode->i_ino,
						  inode->i_generation, blk, l);
			tess_rd_unlock(s, nofs);
			if (err != TESS_RO_MISS) {
				if (!err) {
					tess_extcache_insert(inode, blk, l, gen);
					if (unwritten)
						*unwritten = false;
					if (l->disk)
						tess_loc_shift(l, pos % bs);
				}
				return err;
			}
		}
	}

	/* Per-inode Extent Cache fast path for single-copy overwrites (§11.2, §11.6). */
	if (how != TESS_MAP_READ && !s->data_csum && !tess_fs_has_snaps(s->fs) &&
	    !tess_mount_refuses(s, TESS_WANT_READ) &&
	    !tess_is_snap_ino(inode->i_ino)) {
		if (tess_extcache_lookup(inode, blk, l) &&
		    l->disk && l->len == bs && !l->alt[0].disk) {
			if (unwritten)
				*unwritten = false;
			if (ep)
				*ep = tess_wr_begin(s);
			tess_loc_shift(l, pos % bs);
			return 0;
		}
	}

	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;
		unsigned long gen;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, how == TESS_MAP_READ ?
						    TESS_MODE_RO : TESS_MODE_XW,
						 &nofs);
		if (err) {
			tess_op_free(op);
			return err;
		}
		if (!READ_ONCE(ti->rec_unit) && READ_ONCE(s->rec_per_unit))
			WRITE_ONCE(ti->rec_unit,
				   inode->i_ino / READ_ONCE(s->rec_per_unit));
		gen = tess_is_snap_ino(inode->i_ino) ? 0 :
						       tess_inode_ext_gen(inode);
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_map_bytes_c(s->fs, op, inode->i_ino,
						     inode->i_generation, blk,
						     need_bytes, how, l, &uw),
				 tess_fs_map_bytes(s->fs, inode->i_ino,
						   inode->i_generation, blk,
						   need_bytes, how, l, &uw));
		if (!err && how != TESS_MAP_READ) {
			tess_statcache_invalidate(inode);
			if (!uw && l->disk && !tess_is_snap_ino(inode->i_ino))
				tess_extcache_upsert(inode, blk, l, gen);
			else
				tess_extcache_invalidate(inode);
		}
		if (!err && how == TESS_MAP_READ && !uw &&
		    !tess_is_snap_ino(inode->i_ino))
			tess_extcache_insert(inode, blk, l, gen);
		if (!err && unwritten)
			*unwritten = uw != 0;
		if (!err && ep)
			*ep = tess_wr_begin(s);
		tess_meta_end_concurrent(s, nofs);
		tess_op_free(op);
	}
	if (!err && l->disk)
		tess_loc_shift(l, pos % bs);
	return err;
}

static int tess_map_how_bytes(struct inode *inode, loff_t pos, u32 need_bytes,
			      u32 how, struct tess_loc *l, bool *unwritten,
			      u32 *ep)
{
	return tess_map_how_bytes_raw(inode, pos, need_bytes, how, l, unwritten,
				      ep, false);
}

static int tess_map_how(struct inode *inode, loff_t pos, u32 how,
			struct tess_loc *l, bool *unwritten, u32 *ep)
{
	return tess_map_how_bytes(inode, pos, 0, how, l, unwritten, ep);
}

static int tess_map(struct inode *inode, loff_t pos, bool create,
		    struct tess_loc *l, u32 *ep)
{
	bool fresh;

	return tess_map_how(inode, pos, create ? TESS_MAP_WRITE : TESS_MAP_READ,
			    l, &fresh, ep);
}

static int tess_try_read_inline(struct inode *inode, u8 *dst, size_t cap,
				size_t *out_len, bool *is_inline)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u8 inl = 0;
	int err = TESS_RO_MISS;

	*is_inline = false;
	*out_len = 0;
	if (!tess_mount_refuses(s, TESS_WANT_READ) &&
	    !tess_is_snap_ino(inode->i_ino)) {
		unsigned int nofs = tess_rd_lock(s);

		err = tess_fs_read_inline_ro(s->fs, inode->i_ino,
					     inode->i_generation, dst, cap,
					     out_len, &inl);
		tess_rd_unlock(s, nofs);
	}
	if (err == TESS_RO_MISS) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_read_inline_c(s->fs, op,
							       inode->i_ino,
							       inode->i_generation,
							       dst, cap,
							       out_len, &inl),
					 tess_fs_read_inline(s->fs,
							     inode->i_ino,
							     inode->i_generation,
							     dst, cap, out_len,
							     &inl));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	*is_inline = inl != 0;
	return err;
}

static int tess_try_write_inline(struct inode *inode, const void *data,
				 size_t dlen, u64 new_size, bool *did)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_op *op = tess_op_new(inode->i_ino);
	struct tess_ts mt = tess_tts(inode_get_mtime(inode));
	struct tess_ts ct = tess_tts(inode_get_ctime(inode));
	unsigned int nofs;
	u8 ok = 0;
	int err;

	*did = false;
	if (!op)
		return -ENOMEM;
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_write_inline_c(s->fs, op, inode->i_ino,
							inode->i_generation, 0,
							data, dlen, new_size,
							mt, ct, tess_now(),
							&ok),
				 tess_fs_write_inline(s->fs, inode->i_ino,
						      inode->i_generation, 0,
						      data, dlen, new_size, mt,
						      ct, tess_now(), &ok));
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	if (!err && ok) {
		tess_statcache_invalidate(inode);
		tess_extcache_invalidate(inode);
		*did = true;
	}
	return err;
}

/* Maximum folios coalesced into one write-cache piece (64 KiB / 4 KiB). */
#define TESS_WC_FOLIOS 16

/*
 * Write-cache piece (§8.6): see tess_piece_home. Declared early so read
 * and write paths can wait for a hole-allocating piece in the same block.
 */
struct tess_piece {
	struct delayed_work work;
	/* On s->data_wq while its group is not durable: `seen` commits were
	 * done when it looked. */
	struct wait_queue_entry wait;
	int seen;
	struct tess_sb *s;
	struct folio *folios[TESS_WC_FOLIOS];
	u32 n_folios;
	struct tess_loc loc;
	void *buf;
	size_t len;
	u64 id;
	u32 ep;
	bool new_block;
};

static bool piece_has_folio(const struct tess_piece *p, const struct folio *f)
{
	u32 k;

	for (k = 0; k < p->n_folios; k++)
		if (p->folios[k] == f)
			return true;
	return false;
}

static bool block_has_new_piece(struct inode *inode, u64 blk)
{
	struct xarray *pieces = &TESS_I(inode)->pieces;
	u64 bs = TESS_SB(inode->i_sb)->block_size;
	unsigned long idx = (blk * bs) >> PAGE_SHIFT;
	unsigned long max = ((blk + 1) * bs - 1) >> PAGE_SHIFT;
	struct tess_piece *p;
	bool found = false;

	if (likely(xa_empty(pieces)))
		return false;
	xa_lock(pieces);
	xa_for_each_range(pieces, idx, p, idx, max) {
		if (READ_ONCE(p->new_block)) {
			found = true;
			break;
		}
	}
	xa_unlock(pieces);
	return found;
}

static void tess_piece_wait_block(struct inode *inode, u64 blk)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);

	if (unlikely(block_has_new_piece(inode, blk)))
		tess_wait_event(TESS_WORK_PIECE, s->data_wq,
				!block_has_new_piece(inode, blk));
}

static int tess_read_page(struct inode *inode, struct folio *folio)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	loff_t pos = folio_pos(folio);
	loff_t size = i_size_read(inode);
	size_t len = folio_size(folio);
	struct tess_loc l;
	void *p;
	int err;

	if (pos >= size) {
		folio_zero_range(folio, 0, len);
		return 0;
	}
	if (pos == 0 && size <= TESS_INLINE_MAX) {
		u8 *ibuf = kmalloc(TESS_INLINE_MAX, GFP_NOFS);
		size_t ilen = 0;
		bool is_inl = false;

		if (!ibuf)
			return -ENOMEM;
		err = tess_try_read_inline(inode, ibuf, TESS_INLINE_MAX, &ilen,
					   &is_inl);
		if (err || is_inl) {
			if (!err) {
				size_t cp = min_t(size_t, ilen, min_t(u64, len, size));

				memcpy_to_folio(folio, 0, ibuf, cp);
				if (cp < len)
					folio_zero_range(folio, cp, len - cp);
			}
			kfree(ibuf);
			return err;
		}
		kfree(ibuf);
	}
	err = tess_map(inode, pos, false, &l, NULL);
	if (err)
		return err;
	if (!l.disk) {
		folio_zero_range(folio, 0, len);
		return 0;
	}
	tess_piece_wait_block(inode, pos / s->block_size);
	{
		size_t io_len = min_t(size_t, len, l.len);

		p = kmap_local_folio(folio, 0);
		err = tess_loc_rw(s, &l, p, io_len, false);
		if (!err) {
			atomic_set(&TESS_I(inode)->uncached_read, 1);
			if (io_len < len)
				memset(p + io_len, 0, len - io_len);
			if (pos + len > size)
				memset(p + (size - pos), 0, pos + len - size);
		}
		kunmap_local(p);
	}
	return err;
}

/* Folios gathered for one block-sized I/O (64 KiB of 4 KiB pages). */
#define TESS_BATCH 32

/*
 * The bytes of folios f[0..n) (`len`, contiguous in the file) as one
 * kernel range, for I/O straight to and from the page cache (§11.4): a
 * folio's own address when it is the only one, else its pages mapped
 * (*np of them, for folios_unmap). NULL when they can't be mapped; the
 * caller copies through a buffer then.
 */
static void *folios_map(struct folio *const *f, int n, size_t len, u32 *np)
{
	struct page **pages;
	unsigned int nofs;
	u32 i, j, k = 0;
	void *va;

	*np = 0;
	if (n == 1 && !folio_test_highmem(f[0]))
		return folio_address(f[0]);
	if (len & ~PAGE_MASK)
		return NULL;
	pages = kmalloc_array(len >> PAGE_SHIFT, sizeof(*pages),
			      GFP_NOFS | __GFP_NOWARN);
	if (!pages)
		return NULL;
	for (i = 0; i < n; i++)
		for (j = 0; j < folio_nr_pages(f[i]) && k < len >> PAGE_SHIFT; j++)
			pages[k++] = folio_page(f[i], j);
	/* Writeback and reads hold folios: reclaim must not come back. */
	nofs = memalloc_nofs_save();
	va = k == len >> PAGE_SHIFT ? vm_map_ram(pages, k, NUMA_NO_NODE) : NULL;
	memalloc_nofs_restore(nofs);
	kfree(pages);
	if (va)
		*np = k;
	return va;
}

static void folios_unmap(void *va, u32 np)
{
	if (np)
		vm_unmap_ram(va, np);
}

/*
 * Read `n` folios that are contiguous in the file and lie in one file
 * system block directly into the mapped folios (§11.3, C11), falling back to
 * a lazily allocated bounce buffer only when direct mapping is unavailable.
 * The block was mapped once by the caller (`l->disk` 0: a hole).
 */
/*
 * Optional read-time data CRC32C verification (off by default, §7.6):
 * when `data_csum_read` is enabled on a `--data-csum` file system, check
 * `dst[..io_len]` against the pointer's stored CRC32C and fall back to any
 * other replica whose bytes match.
 */
static int verify_read_data_csum(struct inode *inode, const struct tess_loc *l,
				 u64 logical, void *dst, size_t io_len)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_op *op;
	unsigned int nofs;
	u32 want = 0, got;
	u8 has = 0;
	int err, j;

	if (io_len != s->block_size || tess_is_snap_ino(inode->i_ino))
		return 0;
	op = tess_op_new(inode->i_ino);
	if (!op)
		return 0;
	err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
	if (!err) {
		err = TESS_RUN_C(s, op, nofs,
				 tess_fs_data_block_csum_c(s->fs, op,
							   inode->i_ino,
							   logical, &want,
							   &has),
				 0);
		tess_meta_end_concurrent(s, nofs);
	}
	tess_op_free(op);
	if (err || !has)
		return 0;
	got = tess_crc_castagnoli(dst, io_len);
	if (likely(got == want))
		return 0;
	pr_warn_ratelimited("tessera: data csum mismatch on ino %llu blk %llu (got 0x%08x want 0x%08x), trying other replicas\n",
			    (unsigned long long)inode->i_ino,
			    (unsigned long long)logical, got, want);
	for (j = 0; j < 3; j++) {
		u32 d = j == 0 ? l->disk : l->alt[j - 1].disk;
		u64 o = j == 0 ? l->off : l->alt[j - 1].off;

		if (!d)
			continue;
		if (!tess_disk_rw(s, d, o, dst, io_len, false) &&
		    tess_crc_castagnoli(dst, io_len) == want)
			return 0;
	}
	return -EIO;
}

static void read_batch(struct inode *inode, struct folio **f, int n,
		       const struct tess_loc *l, void *buf)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	loff_t size = i_size_read(inode), pos = folio_pos(f[0]);
	size_t len = 0, done = 0;
	void *va = NULL, *own_buf = NULL;
	u32 np = 0;
	int i, err = 0;

	for (i = 0; i < n; i++)
		len += folio_size(f[i]);
	if (l->disk) {
		size_t io_len = min_t(size_t, len, l->len);
		void *dst;

		tess_piece_wait_block(inode, pos / s->block_size);
		/* Straight into the folios (locked, not uptodate: nobody
		 * else writes them), skipping bounce allocation & memcpy. */
		va = folios_map(f, n, len, &np);
		if (va) {
			dst = va;
		} else {
			if (!buf) {
				own_buf = tess_buf_get(s);
				buf = own_buf;
			}
			dst = buf;
		}
		if (!dst) {
			err = -ENOMEM;
		} else {
			err = tess_loc_rw(s, l, dst, io_len, false);
			if (!err && unlikely(s->data_csum &&
					     READ_ONCE(tess_data_csum_read)))
				err = verify_read_data_csum(inode, l,
							    pos / s->block_size,
							    dst, io_len);
			if (!err) {
				if (io_len < len)
					memset(dst + io_len, 0, len - io_len);
				atomic_set(&TESS_I(inode)->uncached_read, 1);
			}
		}
		folios_unmap(va, np);
	}
	for (i = 0; i < n; i++) {
		size_t fl = folio_size(f[i]);

		if (!err) {
			if (l->disk && !va)
				memcpy_to_folio(f[i], 0, buf + done, fl);
			else if (!l->disk)
				folio_zero_range(f[i], 0, fl);
			if (pos + done + fl > size)
				folio_zero_segment(f[i],
						   max_t(loff_t, size - pos - done, 0),
						   fl);
		}
		folio_end_read(f[i], err == 0);
		done += fl;
	}
	if (own_buf)
		tess_buf_put(s, own_buf);
}

/*
 * One block of readahead, read on the prefetch workqueue (§11.5): the
 * folios stay locked until read, so readers wait for them, and eviction
 * and invalidation (a revoke) wait as well.
 */
struct tess_ra_work {
	struct work_struct work;
	struct inode *inode;
	struct folio *f[TESS_BATCH];
	int n;
	struct tess_loc loc;
};

static void tess_ra_work_fn(struct work_struct *w)
{
	struct tess_ra_work *rw = container_of(w, struct tess_ra_work, work);
	struct tess_sb *s = TESS_SB(rw->inode->i_sb);

	read_batch(rw->inode, rw->f, rw->n, &rw->loc, NULL);
	atomic64_inc(&s->cnt.prefetch_ios);
	kfree(rw);
}

/*
 * Queue the read of `n` folios of one block (mapped at `l`); without
 * memory for the work item, read them here.
 */
static void ra_submit(struct inode *inode, struct folio **f, int n,
		      const struct tess_loc *l, void *buf)
{
	struct tess_ra_work *rw;

	if (!l->disk || n == 0) {
		/* A hole: nothing to read. */
		read_batch(inode, f, n, l, buf);
		return;
	}
	rw = kmalloc(sizeof(*rw), GFP_NOFS | __GFP_NOWARN);
	if (!rw) {
		read_batch(inode, f, n, l, buf);
		return;
	}
	INIT_WORK(&rw->work, tess_ra_work_fn);
	rw->inode = inode;
	memcpy(rw->f, f, n * sizeof(*f));
	rw->n = n;
	rw->loc = *l;
	queue_work(tm.ra_wq, &rw->work);
}

/*
 * Readahead: the folios of each file system block are read with one map
 * and one disk I/O, the blocks of a window in parallel on the
 * prefetch workqueue (§11.5). The caller holds the range token (read_iter,
 * fault, fadvise), so the data read is covered by it; a revoke waits for
 * the locked folios before it invalidates them.
 */
static void tess_readahead(struct readahead_control *rac)
{
	struct inode *inode = rac->mapping->host;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size, blk = U64_MAX;
	struct folio *f[TESS_BATCH], *folio;
	loff_t size = i_size_read(inode);
	struct tess_loc loc = {};
	int n = 0;

	while ((folio = readahead_folio(rac))) {
		loff_t pos = folio_pos(folio);
		bool fits;

		if (pos >= size || (pos == 0 && size <= TESS_INLINE_MAX)) {
			/* Inline file or past EOF: one folio at a time. */
			int err = pos >= size ? 0 : tess_read_page(inode, folio);

			if (pos >= size)
				folio_zero_range(folio, 0, folio_size(folio));
			folio_end_read(folio, err == 0);
			continue;
		}
		fits = n > 0 && pos / bs == blk && n < TESS_BATCH &&
		       folio_pos(f[n - 1]) + folio_size(f[n - 1]) == pos;
		if (!fits && n) {
			ra_submit(inode, f, n, &loc, NULL);
			n = 0;
		}
		if (!n) {
			if (tess_map(inode, pos, false, &loc, NULL)) {
				folio_end_read(folio, false);
				continue;
			}
			blk = pos / bs;
		}
		f[n++] = folio;
	}
	if (n)
		ra_submit(inode, f, n, &loc, NULL);
}

static int tess_read_folio(struct file *file, struct folio *folio)
{
	int err = tess_read_page(folio->mapping->host, folio);

	folio_end_read(folio, err == 0);
	return err;
}

static int tess_write_folio(struct inode *inode, struct folio *folio)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	loff_t size = i_size_read(inode);
	loff_t pos = folio_pos(folio);
	size_t len = folio_size(folio);
	struct tess_loc l;
	u32 ep;
	void *p;
	int err;

	if (pos >= size || READ_ONCE(TESS_I(inode)->dead))
		return 0;	/* truncated or freed while dirty */
	if (pos == 0 && size <= TESS_INLINE_MAX) {
		u8 *ibuf = kmalloc(TESS_INLINE_MAX, GFP_NOFS);

		if (ibuf) {
			bool did = false;

			memcpy_from_folio(ibuf, folio, 0, size);
			err = tess_try_write_inline(inode, ibuf, size, size,
						    &did);
			kfree(ibuf);
			if (err == -ESTALE) {
				WRITE_ONCE(TESS_I(inode)->dead, true);
				return 0;
			}
			if (err || did)
				return err;
		}
	}
	err = tess_map_how_bytes(inode, pos,
				 tess_block_need_bytes(s->block_size,
						       pos / s->block_size,
						       max_t(u64, size, pos + 1)),
				 TESS_MAP_WRITE, &l, NULL, &ep);
	if (err == -ESTALE) {
		WRITE_ONCE(TESS_I(inode)->dead, true);
		return 0;
	}
	if (err)
		return err;
	/*
	 * Bytes past EOF go out as they are: the folio is not locked during
	 * writeback, so zeroing them here could wipe a write that is
	 * extending the file right now. Every read zeroes past EOF.
	 */
	tess_piece_wait_block(inode, pos / s->block_size);
	atomic64_inc(&TESS_I(inode)->fdata_seq);
	p = kmap_local_folio(folio, 0);
	err = tess_loc_rw(s, &l, p, min_t(size_t, len, l.len), true);
	kunmap_local(p);
	tess_wr_end(s, ep);
	return err;
}

/*
 * Write `n` folios, contiguous in the file and in one file system block,
 * with one map and one disk write through `buf`. When they cover the
 * whole block, a new block is not zeroed first:
 * it is written whole and stays unwritten until the write is done, so it
 * goes out once (it went out twice, as zeroes and then the data).
 */
struct tess_tail_ioend {
	struct list_head list;
	struct inode *inode;
	u64 blk;
	int n;
	struct folio *f[TESS_BATCH];
};

static int write_batch(struct inode *inode, struct folio **f, int n, void *buf)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	loff_t size = i_size_read(inode), pos = folio_pos(f[0]);
	u64 bs = s->block_size;
	bool whole, tail_whole = false, unwritten = false;
	struct tess_loc l;
	size_t len = 0, at;
	void *va = NULL, *data;
	u32 ep, np = 0, csum = 0, need_bytes;
	bool has_csum = false;
	int i, err;

	for (i = 0; i < n; i++)
		len += folio_size(f[i]);
	if (pos >= size || READ_ONCE(TESS_I(inode)->dead)) {
		err = 0;
		goto end_wb;
	}
	if (pos == 0 && size <= TESS_INLINE_MAX) {
		bool did = false;

		memcpy_from_folio(buf, f[0], 0, size);
		err = tess_try_write_inline(inode, buf, size, size, &did);
		if (err == -ESTALE) {
			WRITE_ONCE(TESS_I(inode)->dead, true);
			err = 0;
			goto end_wb;
		}
		if (err || did)
			goto end_wb;
	}
	/*
	 * Whole blocks and tail subblock fragments covering from the start of
	 * the tail block through EOF map as UNWRITTEN without synchronous
	 * zeroing (§11.4). Tail fragments hold `ti->unw_tail_busy` so any
	 * concurrent modifying map of the same block waits until ioend_work
	 * flushes and clears UNWRITTEN.
	 */
	whole = pos % bs == 0 && len == bs;
	need_bytes = whole ? bs :
		tess_block_need_bytes(bs, pos / bs, max_t(u64, size, pos + 1));
	tail_whole = !whole && pos % bs == 0 && pos + len >= size &&
		     need_bytes > 0 && need_bytes < bs &&
		     tess_unw_tail_try_begin(inode, pos / bs);
	err = tess_map_how_bytes_raw(inode, pos, need_bytes,
				     (whole || tail_whole) ? TESS_MAP_WHOLE :
							     TESS_MAP_WRITE,
				     &l, &unwritten, &ep, tail_whole);
	if (err == -ESTALE) {
		if (tail_whole) {
			tess_unw_tail_end(inode);
			tail_whole = false;
		}
		WRITE_ONCE(TESS_I(inode)->dead, true);
		err = 0;
		goto end_wb;
	}
	if (tail_whole && (err || !unwritten)) {
		tess_unw_tail_end(inode);
		tail_whole = false;
	}
	if (!err) {
		size_t io_len = (tail_whole && unwritten) ? l.len :
				min_t(size_t, len, l.len);

		tess_piece_wait_block(inode, pos / bs);
		/*
		 * Straight from the folios when every copy is on a local disk,
		 * the mapped fragment covers the full batch, and nothing is
		 * past EOF (§11.4): a folio changed while it is written is
		 * dirty again and goes out once more. An NSD write takes its
		 * CRC before it copies the bytes, so they must not change:
		 * those go through `buf`.
		 */
		if (io_len == len && pos + len <= size && tess_loc_local(s, &l))
			va = folios_map(f, n, len, &np);
		for (i = 0, at = 0; !va && i < n; i++) {
			size_t fl = folio_size(f[i]);

			memcpy_from_folio(buf + at, f[i], 0, fl);
			/*
			 * Bytes past EOF go out as zeroes: zeroed in the copy,
			 * never in the folio. It is not locked during
			 * writeback, and a write extending the file may have
			 * put its data there already (and moves i_size after
			 * this read of it; the folio is dirty again then and
			 * goes out once more).
			 */
			if (pos + at + fl > size) {
				size_t z = max_t(loff_t, size - pos - at, 0);

				memset(buf + at + z, 0, fl - z);
			}
			at += fl;
		}
		if (!va && io_len > at)
			memset(buf + at, 0, io_len - at);
		data = va ?: buf;
		if ((whole || tail_whole) && unwritten) {
			if (s->data_csum && io_len == bs) {
				csum = tess_crc_castagnoli(data, io_len);
				has_csum = true;
			}
			err = tess_loc_write_unwritten(s, &l, data, io_len);
		} else {
			atomic64_inc(&TESS_I(inode)->fdata_seq);
			err = tess_loc_rw(s, &l, data, io_len, true);
		}
		folios_unmap(va, np);
		tess_wr_end(s, ep);
	}
	if (!err && tail_whole && unwritten) {
		struct tess_tail_ioend *te;

		te = kmalloc(sizeof(*te), GFP_NOFS | __GFP_NOWARN);
		if (te) {
			te->inode = inode;
			te->blk = pos / bs;
			te->n = n;
			memcpy(te->f, f, n * sizeof(*f));
			atomic_inc(&s->ioend_blocks);
			spin_lock(&s->ioend_lock);
			list_add_tail(&te->list, &s->tail_ioends);
			spin_unlock(&s->ioend_lock);
			tess_ioend_kick(s, false);
			return 0;
		}
	}
	if (!err && (whole || tail_whole) && unwritten) {
		err = tess_loc_flush_unwritten(s, &l);
		if (!err) {
			struct tess_op *op = tess_op_new(inode->i_ino);
			unsigned int nofs;

			if (!op) {
				err = -ENOMEM;
			} else {
				err = tess_meta_begin_concurrent(s, TESS_MODE_XW,
								 &nofs);
				if (!err) {
					if (has_csum)
						err = TESS_RUN_C(s, op, nofs,
								 tess_fs_written_csum_c(s->fs,
											op,
											inode->i_ino,
											inode->i_generation,
											pos / bs,
											csum),
								 tess_fs_written_csum(s->fs,
										      inode->i_ino,
										      inode->i_generation,
										      pos / bs,
										      csum));
					else
						err = TESS_RUN_C(s, op, nofs,
								 tess_fs_written_c(s->fs,
										   op,
										   inode->i_ino,
										   inode->i_generation,
										   pos / bs),
								 tess_fs_written(s->fs,
										 inode->i_ino,
										 inode->i_generation,
										 pos / bs));
					tess_meta_end_concurrent(s, nofs);
					if (err == -ESTALE) {
						WRITE_ONCE(TESS_I(inode)->dead,
							   true);
						err = 0;
					} else if (!err) {
						tess_extcache_invalidate(inode);
					}
				}
				tess_op_free(op);
			}
		}
	}
end_wb:
	if (tail_whole)
		tess_unw_tail_end(inode);
	tess_dirty_release_inode(inode, 1,
				 !mapping_tagged(inode->i_mapping,
						 PAGECACHE_TAG_DIRTY));
	for (i = 0; i < n; i++) {
		if (err)
			mapping_set_error(inode->i_mapping, err);
		folio_end_writeback(f[i]);
	}
	return err;
}

/*
 * Parallel writeback. Dirty folios are gathered per file system block
 * (a batch). Batches that cover a whole block and follow each other in
 * the file form a group of up to TESS_WB_GROUP blocks: the group is
 * mapped in one transaction (tess_fs_map_range: a new block is allocated
 * unwritten, not zeroed), its blocks are written by workers at once, and
 * the last one to finish marks the group written (one transaction) and
 * only then ends the folios' writeback: a folio dropped from the cache
 * before that would read the still unwritten block as zeroes. A batch
 * that covers part of a block maps and writes alone (write_batch). When a
 * group goes out and when a pass waits, tess_wb_step says. One map and one written transaction
 * per block, each taking the mount lock, left the workers waiting on it
 * (most of a sequential write's CPU time). A group is 256 blocks (16 MiB
 * of 64 KiB blocks, one write intent's span): mapping and marking written
 * take the file's block map and inode record tokens in XW, so nodes
 * writing their own parts of one shared file hand those tokens to each
 * other per group (each handoff waits out the holder's 50 ms hold and its
 * commit); groups of 32 made that a third of a 3-node shared-file write.
 */
#define TESS_WB_GROUP TESS_MAP_RANGE_MAX

/*
 * One writeback pass: its blocks in flight. Allocated, with a reference
 * per block in flight and one for the pass, so a worker's wake-up never
 * touches it after the pass returned (it was on the pass's stack, and a
 * waiter could see the last decrement and return before the wake-up).
 */
struct tess_wb {
	struct tess_sb *s;
	atomic_t pending;
	refcount_t ref;
	int err;
	wait_queue_head_t wq;
};

static void tess_wb_put(struct tess_wb *wb)
{
	if (refcount_dec_and_test(&wb->ref))
		kfree(wb);
}

/* One more block in flight in this writeback pass. */
static void tess_wb_get(struct tess_wb *wb)
{
	refcount_inc(&wb->ref);
	atomic_inc(&wb->pending);
}

struct tess_wb_group;

struct tess_wb_work {
	struct work_struct work;
	struct inode *inode;
	struct tess_wb *wb;
	struct tess_wb_group *g;	/* NULL: a batch written alone */
	struct folio *f[TESS_BATCH];
	int n;
	struct tess_loc loc;		/* mapped by the group */
	int idx;			/* in the group */
	int run;			/* blocks it writes from idx (0: in another's run) */
	int err;
};

struct tess_wb_group {
	atomic_t left;
	u64 first;			/* logical block of works[0] */
	int n;
	u32 ep;				/* write epoch counted in (§12.4a) */
	u32 meta;			/* mapped by this metanode (FMAP), 0: here */
	u32 tail_bytes;			/* >0: works[n-1] is a trailing tail subblock */
	bool tail_held;			/* holds ti->unw_tail_busy for works[n-1] */
	struct inode *inode;		/* wb_group_work's */
	struct work_struct work;	/* wb_group_work */
	struct list_head ioend;		/* s->ioends */
	struct tess_wb_work *works[TESS_WB_GROUP];
	bool unwritten[TESS_WB_GROUP];
	u32 csum[TESS_WB_GROUP];
};

/* A block is done. Every decrement wakes the pass, whatever it waits for
 * (waking at zero only deadlocked fsync). */
static void wb_done(struct tess_wb *wb, int err)
{
	struct tess_sb *s = wb->s;

	if (err)
		WRITE_ONCE(wb->err, err);
	atomic_dec(&wb->pending);
	smp_mb__after_atomic();
	wake_up(&wb->wq);
	if (atomic_dec_return(&s->wb_inflight) < TESS_WB_OUT)
		wake_up(&s->wb_wq);
	tess_wb_put(wb);
}

/* The last block of a group is written: mark it written, end writeback. */
static void wb_group_done(struct tess_wb_group *g, struct inode *inode,
			  int flush_err)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	int i, j, err = flush_err, lo = 0, k;
	bool flushed = false;

	tess_wr_end(s, g->ep);
	for (i = 0; i < g->n; i++)
		if (g->works[i]->err)
			err = g->works[i]->err;
	/* Runs of unwritten blocks whose writes and flush went through. */
	for (i = 0; !flush_err && i <= g->n; i++) {
		bool on = i < g->n && g->unwritten[i] && !g->works[i]->err;

		if (on && (i == 0 || !(g->unwritten[i - 1] && !g->works[i - 1]->err)))
			lo = i;
		if (!on && i > 0 && g->unwritten[i - 1] && !g->works[i - 1]->err) {
			/* Mapped by the metanode (§9.9): its commit flushes
			 * only its own writes, so the data written here goes
			 * to the disks before it marks the blocks written. */
			if (g->meta && !flushed) {
				k = tess_disks_flush_files(s);
				if (k) {
					err = k;
					continue;
				}
				flushed = true;
			}
			if (g->meta) {
				k = tess_file_call(s, g->meta,
						   TESS_DIROP_FWRITTEN,
						   inode->i_ino,
						   inode->i_generation,
						   g->first + lo, i - lo, 0,
						   (struct tess_ts){},
						   (struct tess_ts){}, false,
						   NULL);
				if (!k)
					continue;
				if (k == -ESTALE) {
					WRITE_ONCE(TESS_I(inode)->dead, true);
					continue;
				}
			}
			{
				struct tess_op *op = tess_op_new(inode->i_ino);
				unsigned int nofs;

				if (!op) {
					k = -ENOMEM;
				} else {
					k = tess_meta_begin_concurrent(s, TESS_MODE_XW,
								       &nofs);
					if (!k) {
						if (s->data_csum)
							k = TESS_RUN_C(s, op, nofs,
								       tess_fs_written_range_csum_c(s->fs,
												    op,
												    inode->i_ino,
												    inode->i_generation,
												    g->first + lo,
												    i - lo,
												    &g->csum[lo]),
								       tess_fs_written_range_csum(s->fs,
												  inode->i_ino,
												  inode->i_generation,
												  g->first + lo,
												  i - lo,
												  &g->csum[lo]));
						else
							k = TESS_RUN_C(s, op, nofs,
								       tess_fs_written_range_c(s->fs,
											       op,
											       inode->i_ino,
											       inode->i_generation,
											       g->first + lo,
											       i - lo),
								       tess_fs_written_range(s->fs,
											     inode->i_ino,
											     inode->i_generation,
											     g->first + lo,
											     i - lo));
						tess_meta_end_concurrent(s, nofs);
						if (k == -ESTALE) {
							WRITE_ONCE(TESS_I(inode)->dead,
								   true);
							k = 0;
						} else if (!k) {
							tess_extcache_invalidate(inode);
						}
					}
					tess_op_free(op);
				}
			}
			if (k)
				err = k;
		}
	}
	if (g->tail_held) {
		tess_unw_tail_end(inode);
		g->tail_held = false;
	}
	tess_dirty_release_inode(inode, g->n,
				 !mapping_tagged(inode->i_mapping,
						 PAGECACHE_TAG_DIRTY));
	for (i = 0; i < g->n; i++) {
		struct tess_wb_work *ww = g->works[i];
		struct tess_wb *wb = ww->wb;

		for (j = 0; j < ww->n; j++) {
			if (err)
				mapping_set_error(inode->i_mapping, err);
			folio_end_writeback(ww->f[j]);
		}
		kfree(ww);
		if (wb)
			wb_done(wb, err);
	}
	kfree(g);
}

static void wb_group_finish(struct tess_wb_group *g, struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	bool has_err = false, has_unw = false;
	int i;

	for (i = 0; i < g->n; i++) {
		if (g->works[i]->err)
			has_err = true;
		if (g->unwritten[i])
			has_unw = true;
	}
	if (tess_wb_ends_here(has_err, g->meta != 0, has_unw)) {
		wb_group_done(g, inode, 0);
		return;
	}
	/*
	 * Release writepages throttling now so the next group streams on;
	 * ioend_work flushes the unwritten data disks before marking the
	 * blocks written and ending the folios' writeback (§8.2, §11.4).
	 */
	for (i = 0; i < g->n; i++) {
		wb_done(g->works[i]->wb, 0);
		g->works[i]->wb = NULL;
	}
	g->inode = inode;
	atomic_add(g->n, &s->ioend_blocks);
	spin_lock(&s->ioend_lock);
	list_add_tail(&g->ioend, &s->ioends);
	spin_unlock(&s->ioend_lock);
	tess_ioend_kick(s, false);
}

static void tess_tail_ioend_done(struct tess_sb *s, struct tess_tail_ioend *te,
				 int flush_err)
{
	struct inode *inode = te->inode;
	int err = flush_err, i;

	if (!err) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
		} else {
			err = tess_meta_begin_concurrent(s, TESS_MODE_XW,
							 &nofs);
			if (!err) {
				err = TESS_RUN_C(s, op, nofs,
						 tess_fs_written_c(s->fs, op,
								   inode->i_ino,
								   inode->i_generation,
								   te->blk),
						 tess_fs_written(s->fs,
								 inode->i_ino,
								 inode->i_generation,
								 te->blk));
				tess_meta_end_concurrent(s, nofs);
				if (err == -ESTALE) {
					WRITE_ONCE(TESS_I(inode)->dead, true);
					err = 0;
				} else if (!err) {
					tess_extcache_invalidate(inode);
				}
			}
			tess_op_free(op);
		}
	}
	tess_unw_tail_end(inode);
	tess_dirty_release_inode(inode, 1,
				 !mapping_tagged(inode->i_mapping,
						 PAGECACHE_TAG_DIRTY));
	for (i = 0; i < te->n; i++) {
		if (err)
			mapping_set_error(inode->i_mapping, err);
		folio_end_writeback(te->f[i]);
	}
	kfree(te);
}

void tess_ioend_work(struct work_struct *w)
{
	struct tess_sb *s = container_of(to_delayed_work(w), struct tess_sb,
					 ioend_work);

	for (;;) {
		LIST_HEAD(batch);
		LIST_HEAD(tail_batch);
		struct tess_wb_group *g, *tmp;
		struct tess_tail_ioend *te, *te_tmp;
		int err;

		spin_lock(&s->ioend_lock);
		list_splice_init(&s->ioends, &batch);
		list_splice_init(&s->tail_ioends, &tail_batch);
		spin_unlock(&s->ioend_lock);
		if (list_empty(&batch) && list_empty(&tail_batch))
			break;
		err = tess_disks_flush_unwritten(s);
		list_for_each_entry_safe(g, tmp, &batch, ioend) {
			int n = g->n;

			list_del_init(&g->ioend);
			wb_group_done(g, g->inode, err);
			atomic_sub(n, &s->ioend_blocks);
		}
		list_for_each_entry_safe(te, te_tmp, &tail_batch, list) {
			list_del_init(&te->list);
			tess_tail_ioend_done(s, te, err);
			atomic_dec(&s->ioend_blocks);
		}
		wake_up_all(&s->ioend_wq);
	}
}

/*
 * The folios of blocks idx..idx+k-1 of group `g`, written as one run,
 * mapped as one range (folios_map); NULL if they can't be.
 */
static void *run_map(struct tess_wb_group *g, int idx, int k, u64 bs, u32 *np)
{
	struct folio **f;
	int i, j, n = 0;
	void *va;

	if (k == 1)
		return folios_map(g->works[idx]->f, g->works[idx]->n, bs, np);
	f = kmalloc_array(k * TESS_BATCH, sizeof(*f), GFP_NOFS | __GFP_NOWARN);
	if (!f)
		return NULL;
	for (j = 0; j < k; j++)
		for (i = 0; i < g->works[idx + j]->n; i++)
			f[n++] = g->works[idx + j]->f[i];
	va = folios_map(f, n, k * bs, np);
	kfree(f);
	return va;
}

static void tess_wb_work_fn(struct work_struct *w)
{
	struct tess_wb_work *ww = container_of(w, struct tess_wb_work, work);
	struct inode *inode = ww->inode;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_wb *wb = ww->wb;
	struct tess_wb_group *g = ww->g;
	void *buf = tess_buf_get(s);
	int err = 0, i;

	if (g) {
		int k = max(ww->run, 1), j;
		bool is_tail = g->tail_bytes > 0 && k == 1 &&
			       ww->idx == g->n - 1;
		size_t len = 0;
		void *rbuf = buf;
		void *va = NULL;
		u32 np = 0;

		/*
		 * A run of blocks, one write: straight from its folios when
		 * every copy is local (as write_batch), else through one
		 * pooled buffer (runbuf for multi-block runs). Trailing tail
		 * subblocks always go through `buf` so past-EOF bytes are
		 * zeroed in the copy, never in the folio.
		 */
		if (!is_tail && tess_loc_local(s, &ww->loc))
			va = run_map(g, ww->idx, k, s->block_size, &np);
		if (!va && k > 1) {
			rbuf = tess_runbuf_get(s);
			if (!rbuf) {
				k = 1;	/* each block of the run alone, below */
				rbuf = buf;
			}
		}
		if (!va && !rbuf) {
			err = -ENOMEM;
		} else if (is_tail) {
			loff_t size = i_size_read(inode);
			loff_t pos = folio_pos(ww->f[0]);
			size_t io_len;

			tess_piece_wait_block(inode, g->first + ww->idx);
			for (i = 0; i < ww->n; i++) {
				size_t fl = folio_size(ww->f[i]);

				memcpy_from_folio(rbuf + len, ww->f[i], 0, fl);
				if (pos + (loff_t)(len + fl) > size) {
					size_t z = max_t(loff_t,
							 size - pos - (loff_t)len,
							 0);

					memset(rbuf + len + z, 0, fl - z);
				}
				len += fl;
			}
			io_len = g->unwritten[ww->idx] ? ww->loc.len :
				 min_t(size_t, len, ww->loc.len);
			if (io_len > len)
				memset(rbuf + len, 0, io_len - len);
			if (g->unwritten[ww->idx] && !g->meta) {
				if (s->data_csum && io_len == s->block_size)
					g->csum[ww->idx] =
						tess_crc_castagnoli((const u8 *)rbuf,
								    s->block_size);
				err = tess_loc_write_unwritten(s, &ww->loc,
							       rbuf, io_len);
			} else {
				atomic64_inc(&TESS_I(inode)->fdata_seq);
				err = tess_loc_rw(s, &ww->loc, rbuf, io_len,
						  true);
			}
		} else {
			bool all_unw = true;

			for (j = 0; j < k; j++) {
				struct tess_wb_work *x = g->works[ww->idx + j];
				size_t blk_start = len;

				if (!g->unwritten[ww->idx + j])
					all_unw = false;
				tess_piece_wait_block(inode, g->first + ww->idx + j);
				for (i = 0; i < x->n; i++) {
					if (!va)
						memcpy_from_folio(rbuf + len, x->f[i], 0,
								  folio_size(x->f[i]));
					len += folio_size(x->f[i]);
				}
				if (s->data_csum && g->unwritten[ww->idx + j] &&
				    len - blk_start == s->block_size)
					g->csum[ww->idx + j] =
						tess_crc_castagnoli((const u8 *)(va ?: rbuf) + blk_start,
							    s->block_size);
			}
			if (all_unw && !g->meta) {
				err = tess_loc_write_unwritten(s, &ww->loc,
							       va ?: rbuf, len);
			} else {
				atomic64_inc(&TESS_I(inode)->fdata_seq);
				err = tess_loc_rw(s, &ww->loc, va ?: rbuf, len,
						  true);
			}
		}
		folios_unmap(va, np);
		if (rbuf && rbuf != buf)
			tess_runbuf_put(s, rbuf);
		tess_buf_put(s, buf);
		for (j = 0; j < k; j++)
			g->works[ww->idx + j]->err = err;
		/* A run that could not get its buffer: the rest one by one. */
		if (k < ww->run)
			for (j = 1; j < ww->run; j++) {
				struct tess_wb_work *x = g->works[ww->idx + j];

				x->run = 1;
				tess_queue(TESS_WORK_BLOCK, &x->work);
			}
		if (atomic_sub_and_test(k, &g->left))
			wb_group_finish(g, inode);
		return;
	}
	if (buf) {
		err = write_batch(inode, ww->f, ww->n, buf);
	} else {
		for (i = 0; i < ww->n; i++) {
			int e = tess_write_folio(inode, ww->f[i]);

			if (e) {
				mapping_set_error(inode->i_mapping, e);
				err = e;
			}
			folio_end_writeback(ww->f[i]);
		}
	}
	tess_buf_put(s, buf);
	kfree(ww);
	wb_done(wb, err);
}

TESS_WORKER(wb_block_worker, tess_wb_work_fn, TESS_WORK_BLOCK)

static struct tess_wb_work *wb_work(struct inode *inode, struct tess_wb *wb,
				    struct folio **f, int n)
{
	struct tess_wb_work *ww = kzalloc(sizeof(*ww), GFP_NOFS | __GFP_NOWARN);

	if (!ww)
		return NULL;
	INIT_WORK(&ww->work, wb_block_worker);
	ww->inode = inode;
	ww->wb = wb;
	memcpy(ww->f, f, n * sizeof(*f));
	ww->n = n;
	return ww;
}

/* Write a batch alone on a worker (here when there is no memory); it
 * counts as `count` blocks of the mount. */
static void wb_submit(struct inode *inode, struct tess_wb *wb,
		      struct folio **f, int n, void *buf, u32 count)
{
	struct tess_wb_work *ww = wb_work(inode, wb, f, n);
	int err;

	if (!ww) {
		err = write_batch(inode, f, n, buf);
		if (err)
			WRITE_ONCE(wb->err, err);
		return;
	}
	tess_wb_get(wb);
	atomic_add(count, &wb->s->wb_inflight);
	tess_queue(TESS_WORK_BLOCK, &ww->work);
}

/* Whether block `b` follows block `a` on the disk of every copy. */
static bool loc_follows(const struct tess_loc *a, const struct tess_loc *b,
			u64 bs)
{
	int j;

	if (a->len != bs || b->len != bs)
		return false;
	if (b->disk != a->disk || b->off != a->off + bs)
		return false;
	for (j = 0; j < ARRAY_SIZE(a->alt); j++) {
		if (b->alt[j].disk != a->alt[j].disk)
			return false;
		if (a->alt[j].disk && b->alt[j].off != a->alt[j].off + bs)
			return false;
	}
	return true;
}

/*
 * Have the file's metanode map group `g` (FMAP, §9.9): another node holds
 * its inode-object token, which taking would hand the block map back and
 * forth between the writers of the file. 1 with the locations in `loc`,
 * the write intents journaled here and the write epoch begun; 0 to map
 * here (the token is held here now, or the metanode would not); or an
 * error.
 */
static int wb_group_ship(struct tess_sb *s, struct inode *inode,
			 struct tess_wb_group *g, struct tess_loc *loc)
{
	struct tess_dir_reply r;
	struct tess_dirop *op;
	u32 node = 0;
	int i, n, err;

	if (!READ_ONCE(s->file_ship))
		return 0;
	err = tess_tok_get_or_ship(s, inode->i_ino, TESS_MODE_XW, &node);
	if (err <= 0) {
		WRITE_ONCE(TESS_I(inode)->fmeta, 0);
		return err;
	}
	op = kzalloc(sizeof(*op), GFP_NOFS);
	if (!op)
		return 0;
	op->op = TESS_DIROP_FMAP;
	op->dir = inode->i_ino;
	op->ino = g->first;
	op->mode = g->n;
	op->umask = inode->i_generation;
	op->now = tess_now();
	n = tess_dir_call_locs(node, s->fs_id, op, &r, loc, g->unwritten,
			       g->n);
	kfree(op);
	if (r.err == -ESTALE)
		return -ESTALE;
	if (n != g->n || r.err || (r.flags & TESS_DIRR_NOT_METANODE))
		return 0;
	for (i = 0; i < n; i++) {
		loc[i].len = s->block_size;
		loc[i].ino = inode->i_ino;
		loc[i].logical = g->first + i;
	}
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_note_write_intents(s->fs, inode->i_ino,
						     g->first, g->n, loc,
						     g->unwritten));
	if (!err)
		g->ep = tess_wr_begin(s);
	tess_meta_end(s);
	if (err)
		return err;
	g->meta = node;
	WRITE_ONCE(TESS_I(inode)->fmeta, node);
	return 1;
}

/* Map a group in one transaction and queue its blocks' writes. */
static void wb_group_map(struct inode *inode, struct tess_wb_group *g)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_loc *loc;
	int i, err;

	if (READ_ONCE(TESS_I(inode)->dead)) {
		err = -ESTALE;
		loc = NULL;
		goto mapped;
	}
	/* When this group holds `unw_tail_busy` for its own trailing tail
	 * subblock, no other tail is active on `inode`. */
	if (!g->tail_held)
		tess_unw_tail_wait_any(inode);
	loc = kmalloc_array(TESS_WB_GROUP, sizeof(*loc), GFP_NOFS);
	err = !loc ? -ENOMEM :
	      g->tail_bytes ? 0 : wb_group_ship(s, inode, g, loc);
	if (err == 1) {
		err = 0;
	} else if (!err) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
			goto mapped;
		}
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (err) {
			tess_op_free(op);
			goto mapped;
		}
		if (g->tail_bytes)
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_map_range_tail_c(s->fs, op,
								  inode->i_ino,
								  inode->i_generation,
								  g->first, g->n,
								  g->tail_bytes,
								  loc,
								  g->unwritten),
					 tess_fs_map_range_tail(s->fs,
								inode->i_ino,
								inode->i_generation,
								g->first, g->n,
								g->tail_bytes,
								loc,
								g->unwritten));
		else
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_map_range_c(s->fs, op,
							     inode->i_ino,
							     inode->i_generation,
							     g->first, g->n,
							     loc,
							     g->unwritten),
					 tess_fs_map_range(s->fs, inode->i_ino,
							   inode->i_generation,
							   g->first, g->n, loc,
							   g->unwritten));
		if (!err)
			g->ep = tess_wr_begin(s);
		tess_meta_end_concurrent(s, nofs);
		tess_op_free(op);
	}
mapped:
	if (g->tail_held && (err || !g->unwritten[g->n - 1])) {
		tess_unw_tail_end(inode);
		g->tail_held = false;
	}
	if (err == -ESTALE) {
		int j;

		WRITE_ONCE(TESS_I(inode)->dead, true);
		kfree(loc);
		tess_dirty_release_inode(inode, g->n,
					 !mapping_tagged(inode->i_mapping,
							 PAGECACHE_TAG_DIRTY));
		for (i = 0; i < g->n; i++) {
			struct tess_wb_work *ww = g->works[i];
			struct tess_wb *wb = ww->wb;

			for (j = 0; j < ww->n; j++)
				folio_end_writeback(ww->f[j]);
			kfree(ww);
			if (wb)
				wb_done(wb, 0);
		}
		kfree(g);
		return;
	}
	if (err) {
		kfree(loc);
		/* Each block on its own (maps it, or reports the error). */
		for (i = 0; i < g->n; i++)
			tess_queue(TESS_WORK_BLOCK, &g->works[i]->work);
		kfree(g);
		return;
	}
	tess_statcache_invalidate(inode);
	tess_extcache_invalidate(inode);
	atomic_set(&g->left, g->n);
	for (i = 0; i < g->n; i++) {
		g->works[i]->g = g;
		g->works[i]->loc = loc[i];
		g->works[i]->idx = i;
		g->works[i]->run = 0;
	}
	/* Runs of blocks that follow each other on every copy. */
	for (i = 0; i < g->n;) {
		int k = 1;

		while (i + k < g->n && k < TESS_WB_RUN &&
		       loc_follows(&loc[i + k - 1], &loc[i + k], s->block_size))
			k++;
		g->works[i]->run = k;
		i += k;
	}
	kfree(loc);
	for (i = 0; i < g->n; i++)
		if (g->works[i]->run)
			tess_queue(TESS_WORK_BLOCK, &g->works[i]->work);
}

static void wb_group_work(struct work_struct *w)
{
	struct tess_wb_group *g = container_of(w, struct tess_wb_group, work);

	wb_group_map(g->inode, g);
}

TESS_WORKER(wb_group_worker, wb_group_work, TESS_WORK_MAP)

/*
 * Submit a group; `count` blocks of the mount are out with it. With file
 * metanodes (§9.9) its mapping may be an FMAP
 * to another node, answered after the metanode's commit: the groups of
 * one writeback go out from workers, their FMAPs at once, so that the
 * metanode commits them together (one commit for the groups that came
 * in during the one before) instead of one commit each, in turn. The
 * groups' blocks are counted in flight (wb_work), so writepages waits
 * for them, and the inode stays.
 */
static void wb_group_submit(struct inode *inode, struct tess_wb_group *g,
			    u32 count)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);

	atomic_add(count, &s->wb_inflight);
	if (tess_wb_map_apart(READ_ONCE(s->file_ship))) {
		g->inode = inode;
		INIT_WORK(&g->work, wb_group_worker);
		tess_queue(TESS_WORK_MAP, &g->work);
		return;
	}
	wb_group_map(inode, g);
}

/* Wait until at most `left` batches of `wb` are in flight. */
static void wb_wait(struct tess_wb *wb, int left)
{
	tess_wait_event(TESS_WORK_BLOCK, wb->wq,
			atomic_read(&wb->pending) <= left);
}

/*
 * Place the batch of `n` folios of one block, or, with `n` 0, end the pass:
 * tess_wb_step says what happens to it and to the open group. The folios of
 * both are under writeback already, and others may wait for them.
 */
static void wb_batch(struct inode *inode, struct tess_wb *wb,
		     struct tess_wb_group **gp, struct folio **f, int n,
		     void *buf)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size, pos = n ? folio_pos(f[0]) : 0, len = 0;
	struct tess_wb_work *ww;
	u32 batch = TESS_WB_END, tail_need = 0;
	int i;

	for (i = 0; i < n; i++)
		len += folio_size(f[i]);
	if (n) {
		if (pos % bs == 0 && len == bs) {
			batch = *gp && !(*gp)->tail_bytes &&
				(*gp)->first + (*gp)->n == pos / bs ?
				TESS_WB_FOLLOWS : TESS_WB_BLOCK;
		} else {
			loff_t size = i_size_read(inode);
			u32 nb = tess_block_need_bytes(bs, pos / bs,
						       max_t(u64, size, pos + 1));

			if (*gp && !(*gp)->tail_bytes &&
			    !READ_ONCE(TESS_I(inode)->fmeta) &&
			    (*gp)->first + (*gp)->n == pos / bs &&
			    pos % bs == 0 && pos + len >= size &&
			    nb > 0 && nb < bs) {
				batch = TESS_WB_TAIL;
				tail_need = nb;
			} else {
				batch = TESS_WB_PART;
			}
		}
	}
	for (;;) {
		struct tess_wb_group *g = *gp;
		struct tess_wb_next next =
			tess_wb_step(batch, g ? g->n : 0,
				     atomic_read(&wb->pending),
				     atomic_read(&s->wb_inflight),
				     atomic_read(&s->ioend_blocks));

		switch (next.act) {
		case TESS_WB_SUBMIT:
			*gp = NULL;
			wb_group_submit(inode, g, next.count);
			continue;
		case TESS_WB_WAIT_PASS:
			wb_wait(wb, TESS_WB_OUT - 1);
			continue;
		case TESS_WB_WAIT_MOUNT:
			tess_wait_event(TESS_WORK_BLOCK, s->wb_wq,
					atomic_read(&s->wb_inflight) <
						TESS_WB_OUT);
			continue;
		case TESS_WB_WAIT_MARKS:
			tess_ioend_kick(s, true);
			tess_wait_event(TESS_WORK_MARK, s->ioend_wq,
					atomic_read(&s->ioend_blocks) <
						TESS_WB_MARKS);
			continue;
		case TESS_WB_ALONE:
			wb_submit(inode, wb, f, n, buf, next.count);
			return;
		case TESS_WB_JOIN:
			if (batch == TESS_WB_TAIL) {
				if (!g || !tess_unw_tail_try_begin(inode, pos / bs)) {
					batch = TESS_WB_PART;
					continue;
				}
				ww = wb_work(inode, wb, f, n);
				if (!ww) {
					tess_unw_tail_end(inode);
					batch = TESS_WB_PART;
					continue;
				}
				g->tail_bytes = tail_need;
				g->tail_held = true;
				tess_wb_get(wb);
				g->works[g->n++] = ww;
				return;
			}
			ww = wb_work(inode, wb, f, n);
			if (ww && !g) {
				g = kzalloc(sizeof(*g),
					    GFP_NOFS | __GFP_NOWARN);
				if (g)
					g->first = pos / bs;
				*gp = g;
			}
			if (!ww || !g) {
				/* No memory: by itself, after the group. */
				kfree(ww);
				batch = TESS_WB_PART;
				continue;
			}
			tess_wb_get(wb);
			g->works[g->n++] = ww;
			return;
		default:
			return;
		}
	}
}

/*
 * Writeback: dirty folios of one file system block go out with one disk
 * write, groups of whole blocks mapped together, TESS_WB_OUT blocks
 * at once; without memory for the bounce buffer, one folio at a time.
 */
static int tess_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	struct inode *inode = mapping->host;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size, blk = U64_MAX;
	struct folio *f[TESS_BATCH], *folio = NULL;
	struct tess_wb_group *g = NULL;
	void *buf = tess_buf_get(s);
	struct tess_wb *wb = kzalloc(sizeof(*wb), GFP_NOFS);
	int err = 0, n = 0;

	if (!wb) {
		tess_buf_put(s, buf);
		buf = NULL;	/* one folio at a time, below */
	} else {
		wb->s = s;
		refcount_set(&wb->ref, 1);
		init_waitqueue_head(&wb->wq);
	}
	while ((folio = writeback_iter(mapping, wbc, folio, &err))) {
		loff_t pos = folio_pos(folio);
		bool fits;
		int e;

		folio_start_writeback(folio);
		folio_unlock(folio);
		if (READ_ONCE(TESS_I(inode)->dead)) {
			folio_end_writeback(folio);
			continue;
		}
		if (!buf || pos >= i_size_read(inode)) {
			/* Truncated while dirty, or no bounce buffer. */
			e = buf ? 0 : tess_write_folio(inode, folio);
			if (e) {
				mapping_set_error(mapping, e);
				err = e;
			}
			folio_end_writeback(folio);
			continue;
		}
		fits = n > 0 && pos / bs == blk && n < TESS_BATCH &&
		       folio_pos(f[n - 1]) + folio_size(f[n - 1]) == pos;
		if (!fits && n) {
			wb_batch(inode, wb, &g, f, n, buf);
			n = 0;
		}
		if (!n)
			blk = pos / bs;
		f[n++] = folio;
	}
	if (wb) {
		if (n)
			wb_batch(inode, wb, &g, f, n, buf);
		wb_batch(inode, wb, &g, NULL, 0, buf);
		if (wbc->sync_mode == WB_SYNC_ALL) {
			atomic_inc(&s->ioend_sync_waiters);
			tess_ioend_kick(s, true);
			wb_wait(wb, 0);
			tess_ioend_kick(s, true);
			atomic_dec(&s->ioend_sync_waiters);
			if (READ_ONCE(wb->err))
				err = wb->err;
		}
		tess_wb_put(wb);
	}
	tess_buf_put(s, buf);
	return err;
}

static int tess_write_begin(const struct kiocb *iocb,
			    struct address_space *mapping, loff_t pos,
			    unsigned int len, struct folio **foliop,
			    void **fsdata)
{
	struct folio *folio;
	int err;

	folio = __filemap_get_folio(mapping, pos >> PAGE_SHIFT,
				    FGP_WRITEBEGIN | fgf_set_order(len),
				    mapping_gfp_mask(mapping));
	if (IS_ERR(folio))
		return PTR_ERR(folio);
	if (!folio_test_uptodate(folio) && len != folio_size(folio)) {
		err = tess_read_page(mapping->host, folio);
		if (err) {
			folio_unlock(folio);
			folio_put(folio);
			return err;
		}
		folio_mark_uptodate(folio);
	}
	*foliop = folio;
	return 0;
}

static int tess_write_end(const struct kiocb *iocb,
			  struct address_space *mapping, loff_t pos,
			  unsigned int len, unsigned int copied,
			  struct folio *folio, void *fsdata)
{
	struct inode *inode = mapping->host;

	if (!folio_test_uptodate(folio)) {
		if (copied < len) {
			/* Short copy into a full-page write: retry it. */
			copied = 0;
			goto out;
		}
		folio_mark_uptodate(folio);
	}
	if (pos + copied > inode->i_size) {
		i_size_write(inode, pos + copied);
		mark_inode_dirty(inode);
	}
	folio_mark_dirty(folio);
out:
	folio_unlock(folio);
	folio_put(folio);
	return copied;
}

/*
 * Take the bytes [start, end) of the file's range token (§9.2; rounded
 * out to whole blocks: a block is written back whole). Bytes newly held
 * may have been written by another node, and the size changed: it is read
 * again then (range_added clears size_fresh), and when the token was
 * revoked meanwhile. Once per change, not per call (a read of every
 * read(2) was a third of the CPU time of small random reads).
 */
static int range_get_bytes(struct inode *inode, u32 mode, u64 start, u64 end)
{
	/* Snapshot data never changes: no token. */
	if (tess_is_snap_ino(inode->i_ino))
		return mode == TESS_MODE_RO ? 0 : -EROFS;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_brange added;
	int err;

	err = tess_range_tok_get(s, inode->i_ino, mode, start, end, &added);
	if (err)
		return err;
	if (!READ_ONCE(TESS_I(inode)->size_fresh) ||
	    (mode == TESS_MODE_XW && !READ_ONCE(TESS_I(inode)->size_valid))) {
		err = tess_refresh(inode);
		if (!err)
			WRITE_ONCE(TESS_I(inode)->size_fresh, true);
		if (!err && mode == TESS_MODE_XW)
			WRITE_ONCE(TESS_I(inode)->size_valid, true);
	}
	if (err)
		tess_range_tok_put(s, inode->i_ino, mode, start, end);
	return err;
}

/*
 * Attributes for stat (§9.2): the whole file's range token in RO first, so
 * that a node holding bytes of it in XW writes them back and publishes its
 * size and times (its revoke) before they are read. Held already (this
 * node read, wrote or created the file and nobody wrote since), it costs
 * nothing; otherwise a token request, and each writer's revoke.
 */
/*
 * Ask `node`, the one holding the file's range token in XW, for its size,
 * blocks and times (§9.2): it answers from memory, no write-back, no
 * revoke. They are as of a moment within the call, as a revoke's would
 * be; read on top of the core's (refresh), a larger size or a later time
 * of the writer's wins. 0: done; else the token as before.
 */
static int refresh_asked(struct tess_sb *s, struct inode *inode, u32 node)
{
	struct tess_dirop *op = kzalloc(sizeof(*op), GFP_NOFS);
	struct tess_dir_reply *rep = kzalloc(sizeof(*rep), GFP_NOFS);
	struct timespec64 t, old;
	int err = -ENOMEM;

	if (!op || !rep)
		goto out;
	op->op = TESS_DIROP_ATTR;
	op->ino = inode->i_ino;
	op->mode = inode->i_generation;
	op->now = tess_now();
	err = tess_dir_call(node, s->fs_id, op, rep);
	if (!err)
		err = rep->err;
	if (err)
		goto out;
	err = tess_refresh(inode);
	if (err)
		goto out;
	tess_lock(s);
	if (rep->attr.size > i_size_read(inode))
		i_size_write(inode, rep->attr.size);
	if (rep->attr.blocks > inode->i_blocks)
		inode->i_blocks = rep->attr.blocks;
	t = (struct timespec64){ .tv_sec = rep->attr.mtime.sec,
				 .tv_nsec = rep->attr.mtime.nsec };
	old = inode_get_mtime(inode);
	if (timespec64_compare(&t, &old) > 0)
		inode_set_mtime_to_ts(inode, t);
	t = (struct timespec64){ .tv_sec = rep->attr.ctime.sec,
				 .tv_nsec = rep->attr.ctime.nsec };
	old = inode_get_ctime(inode);
	if (timespec64_compare(&t, &old) > 0)
		inode_set_ctime_to_ts(inode, t);
	WRITE_ONCE(TESS_I(inode)->range_ok_gen, 0);
	tess_statcache_invalidate(inode);
	tess_unlock(s);
out:
	kfree(op);
	kfree(rep);
	return err;
}

int tess_refresh_sized(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_brange added;
	int err;

	if (!S_ISREG(inode->i_mode) || tess_is_snap_ino(inode->i_ino))
		return tess_refresh(inode);
	if (READ_ONCE(s->attr_probe)) {
		u32 node = 0;

		err = tess_range_tok_get_or_ship(s, inode->i_ino, &node);
		if (err < 0)
			return err;
		if (err == 1 && !refresh_asked(s, inode, node))
			return 0;
		if (err == 0)
			goto held;
	}
	err = tess_range_tok_get(s, inode->i_ino, TESS_MODE_RO, 0, U64_MAX,
				 &added);
	if (err)
		return err;
held:
	err = tess_refresh(inode);
	if (!err)
		WRITE_ONCE(TESS_I(inode)->size_fresh, true);
	tess_range_tok_put(s, inode->i_ino, TESS_MODE_RO, 0, U64_MAX);
	return err;
}

/* The whole file's range token. */
static int range_get(struct inode *inode, u32 mode)
{
	return range_get_bytes(inode, mode, 0, U64_MAX);
}

/* The bytes of [pos, pos + len) rounded out to the file's blocks. */
static void range_of(struct inode *inode, loff_t pos, size_t len, u64 *start,
		     u64 *end)
{
	u64 bs = TESS_SB(inode->i_sb)->block_size;
	u64 last = (u64)pos + max_t(size_t, len, 1);

	*start = round_down((u64)pos, bs);
	*end = last > U64_MAX - bs ? U64_MAX : round_up(last, bs);
}

static void range_put_bytes(struct inode *inode, u32 mode, u64 start, u64 end)
{
	if (!tess_is_snap_ino(inode->i_ino))
		tess_range_tok_put(TESS_SB(inode->i_sb), inode->i_ino, mode,
				   start, end);
}

/* Alignment of direct I/O offsets, lengths and buffers. */
#define TESS_DIO_ALIGN 512
/* Bytes of user memory a synchronous direct I/O maps at once. */
#define TESS_DIO_CHUNK (4 << 20)
/* Maximum bytes an asynchronous direct I/O maps and submits in one shot. */
#define TESS_DIO_ASYNC_MAX (64 << 20)
#define TESS_DIO_PAGES (TESS_DIO_CHUNK / PAGE_SIZE + 1)
/* The block pieces of a chunk, at most (it is cut to TESS_DIO_RW - 1
 * blocks, so a chunk not starting on a block boundary fits too). */
#define TESS_DIO_RW 66

/* Block range [b_lo, b_hi] of an in-flight UNWRITTEN async direct write. */
struct tess_uw_range {
	struct list_head list;
	u64 b_lo, b_hi;
};

static void tess_uw_wait(struct inode *inode, loff_t pos, size_t len)
{
	struct tess_inode *ti = TESS_I(inode);
	u64 bs = TESS_SB(inode->i_sb)->block_size;
	u64 lo, hi;
	struct tess_uw_range *u;
	bool hit = false;

	if (!len || list_empty_careful(&ti->uw_dios))
		return;
	lo = (u64)pos / bs;
	hi = ((u64)pos + len - 1) / bs;
	spin_lock(&inode->i_lock);
	list_for_each_entry(u, &ti->uw_dios, list) {
		if (u->b_lo <= hi && lo <= u->b_hi) {
			hit = true;
			break;
		}
	}
	spin_unlock(&inode->i_lock);
	if (hit)
		inode_dio_wait(inode);
}

/* Asynchronous O_DIRECT request (§11.6): dynamically sized to the I/O. */
struct tess_dio_req {
	struct work_struct work;
	struct tess_rw_async io;
	struct kiocb *iocb;
	struct inode *inode;
	void *va;
	size_t bytes;
	loff_t start_pos;
	u64 tok_start, tok_end;
	u32 tok_mode;
	u32 np, nr, ne, n_uw;
	bool write, pin;
	struct tess_uw_range uw_rng;
	struct page **pages;
	u32 *ep;
	struct tess_rw *rw;
	struct tess_loc *uw;
};

static struct tess_dio_req *tess_dio_alloc(size_t len, u64 bs, u32 *np_cap,
					   u32 *nr_cap)
{
	u32 np = (len >> PAGE_SHIFT) + 2;
	u32 nr = DIV_ROUND_UP(len, bs) + 2;
	size_t off_pages = ALIGN(sizeof(struct tess_dio_req), sizeof(void *));
	size_t off_ep = ALIGN(off_pages + (size_t)np * sizeof(struct page *),
			      __alignof__(u32));
	size_t off_rw = ALIGN(off_ep + (size_t)nr * sizeof(u32),
			      __alignof__(struct tess_rw));
	size_t off_uw = ALIGN(off_rw + (size_t)nr * sizeof(struct tess_rw),
			      __alignof__(struct tess_loc));
	size_t total = off_uw + (size_t)nr * sizeof(struct tess_loc);
	struct tess_dio_req *d = kvzalloc(total, GFP_KERNEL);
	u8 *base = (u8 *)d;

	if (!d)
		return NULL;
	d->pages = (struct page **)(base + off_pages);
	d->ep = (u32 *)(base + off_ep);
	d->rw = (struct tess_rw *)(base + off_rw);
	d->uw = (struct tess_loc *)(base + off_uw);
	*np_cap = np;
	*nr_cap = nr;
	return d;
}

static void tess_dio_rw_end(struct tess_rw_async *io)
{
	struct tess_dio_req *dio = container_of(io, struct tess_dio_req, io);

	queue_work(tm.dio_wq, &dio->work);
}

static int tess_dio_mark_written(struct inode *inode,
				 const struct tess_loc *uw, u32 n_uw)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_op *op;
	unsigned int nofs;
	u32 i = 0;
	int err;

	if (!n_uw)
		return 0;
	op = tess_op_new(inode->i_ino);
	if (!op)
		return -ENOMEM;
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (!err) {
		while (!err && i < n_uw) {
			u64 first = uw[i].logical;
			u32 run = 1;

			while (i + run < n_uw && run < TESS_MAP_RANGE_MAX &&
			       uw[i + run].logical == first + run)
				run++;
			if (run == 1)
				err = TESS_RUN_C(s, op, nofs,
						 tess_fs_written_c(s->fs, op,
								   inode->i_ino,
								   inode->i_generation,
								   first),
						 tess_fs_written(s->fs,
								 inode->i_ino,
								 inode->i_generation,
								 first));
			else
				err = TESS_RUN_C(s, op, nofs,
						 tess_fs_written_range_c(s->fs,
									 op,
									 inode->i_ino,
									 inode->i_generation,
									 first,
									 run),
						 tess_fs_written_range(s->fs,
								       inode->i_ino,
								       inode->i_generation,
								       first,
								       run));
			i += run;
		}
		tess_meta_end_concurrent(s, nofs);
		if (!err)
			tess_extcache_invalidate(inode);
	}
	tess_op_free(op);
	return err;
}

static void tess_dio_complete_work(struct work_struct *w)
{
	struct tess_dio_req *dio = container_of(w, struct tess_dio_req, work);
	struct inode *inode = dio->inode;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct kiocb *iocb = dio->iocb;
	ssize_t res;
	int err = 0;
	u32 i;

	if (dio->nr)
		err = tess_rw_complete(&dio->io);
	for (i = 0; i < dio->ne; i++)
		tess_wr_end(s, dio->ep[i]);
	if (!err && dio->n_uw)
		err = tess_locs_flush_unwritten(s, dio->uw, dio->n_uw);
	if (!err && dio->n_uw)
		err = tess_dio_mark_written(inode, dio->uw, dio->n_uw);
	if (!list_empty(&dio->uw_rng.list)) {
		spin_lock(&inode->i_lock);
		list_del_init(&dio->uw_rng.list);
		spin_unlock(&inode->i_lock);
	}
	vm_unmap_ram(dio->va, dio->np);
	if (dio->pin) {
		if (!dio->write && !err)
			unpin_user_pages_dirty_lock(dio->pages, dio->np, true);
		else
			unpin_user_pages(dio->pages, dio->np);
	}
	res = err ? err : (ssize_t)dio->bytes;
	if (dio->write && res > 0) {
		loff_t end_pos = dio->start_pos + res;

		if (inode->i_mapping->nrpages)
			invalidate_inode_pages2_range(inode->i_mapping,
						      dio->start_pos >> PAGE_SHIFT,
						      (end_pos - 1) >> PAGE_SHIFT);
		spin_lock(&inode->i_lock);
		if (end_pos > i_size_read(inode))
			i_size_write(inode, end_pos);
		spin_unlock(&inode->i_lock);
		mark_inode_dirty(inode);
	}
	inode_dio_end(inode);
	if (dio->write && res > 0)
		res = generic_write_sync(iocb, res);
	range_put_bytes(inode, dio->tok_mode, dio->tok_start, dio->tok_end);
	kvfree(dio);
	iocb->ki_complete(iocb, res);
}

/*
 * Resolve an already-mapped full single-copy block for an in-place O_DIRECT
 * overwrite under `inode_lock_shared` (§11.6): hits `extcache` or the shared
 * RO map path without mutating metadata. Returns 0 on hit, -EAGAIN to retry
 * under exclusive `inode_lock`, or a real negative errno.
 */
static int tess_map_overwrite_shared(struct inode *inode, loff_t pos,
				     struct tess_loc *l, u32 *ep)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	u64 bs = s->block_size;
	u64 blk = pos / bs;
	unsigned int nofs;
	unsigned long gen;
	int err;

	if (s->data_csum || tess_fs_has_snaps(s->fs) ||
	    tess_mount_refuses(s, TESS_WANT_READ) ||
	    tess_is_snap_ino(inode->i_ino))
		return -EAGAIN;
	if (tess_extcache_lookup(inode, blk, l)) {
		if (!l->disk || l->len != bs || l->alt[0].disk)
			return -EAGAIN;
		*ep = tess_wr_begin(s);
		tess_loc_shift(l, pos % bs);
		return 0;
	}
	nofs = tess_rd_lock(s);
	if (!READ_ONCE(ti->rec_unit) && READ_ONCE(s->rec_per_unit))
		WRITE_ONCE(ti->rec_unit,
			   inode->i_ino / READ_ONCE(s->rec_per_unit));
	gen = tess_inode_ext_gen(inode);
	err = tess_fs_map_read_ro(s->fs, inode->i_ino, inode->i_generation,
				  blk, l);
	tess_rd_unlock(s, nofs);
	if (err == TESS_RO_MISS)
		return -EAGAIN;
	if (err)
		return err;
	if (!l->disk || l->len != bs || l->alt[0].disk)
		return -EAGAIN;
	tess_extcache_insert(inode, blk, l, gen);
	*ep = tess_wr_begin(s);
	tess_loc_shift(l, pos % bs);
	return 0;
}

/*
 * Map `n` contiguous whole blocks (`n >= 2`) for an exclusive-locked O_DIRECT
 * write in one range transaction (§11.6). Returns 0 on success with `locs[0..n]`
 * and `uws[0..n]` filled and `*ep` entered.
 */
static int tess_map_whole_batch(struct inode *inode, u64 first, u32 n,
				struct tess_loc *locs, bool *uws, u32 *ep)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	struct tess_op *op = tess_op_new(inode->i_ino);
	unsigned int nofs;
	unsigned long gen;
	bool any_uw = false;
	u32 j;
	int err;

	if (!op)
		return -ENOMEM;
	err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
	if (err) {
		tess_op_free(op);
		return err;
	}
	if (!READ_ONCE(ti->rec_unit) && READ_ONCE(s->rec_per_unit))
		WRITE_ONCE(ti->rec_unit,
			   inode->i_ino / READ_ONCE(s->rec_per_unit));
	gen = tess_is_snap_ino(inode->i_ino) ? 0 : tess_inode_ext_gen(inode);
	err = TESS_RUN_C(s, op, nofs,
			 tess_fs_map_range_c(s->fs, op, inode->i_ino,
					     inode->i_generation, first, n,
					     locs, uws),
			 tess_fs_map_range(s->fs, inode->i_ino,
					   inode->i_generation, first, n, locs,
					   uws));
	if (!err) {
		tess_statcache_invalidate(inode);
		for (j = 0; j < n; j++)
			if (uws[j])
				any_uw = true;
		if (any_uw || tess_is_snap_ino(inode->i_ino)) {
			tess_extcache_invalidate(inode);
		} else {
			for (j = 0; j < n; j++)
				if (locs[j].disk)
					tess_extcache_upsert(inode, first + j,
							     &locs[j], gen);
		}
		*ep = tess_wr_begin(s);
	}
	tess_meta_end_concurrent(s, nofs);
	tess_op_free(op);
	return err;
}

/*
 * Submit an asynchronous O_DIRECT kiocb without blocking on data I/O (§11.6):
 * sets `*done = true` when handled (returning `-EIOCBQUEUED` with ownership
 * of the range token pin transferred to `tess_dio_complete_work`, or a
 * synchronous 0/error where the caller still drops the range pin); sets
 * `*done = false` when the request needs the synchronous `tess_dio` fallback
 * (or exclusive `inode_lock` when `shared_lock` is true).
 */
static ssize_t tess_dio_async(struct kiocb *iocb, struct iov_iter *it,
			      bool write, u64 tok_start, u64 tok_end,
			      bool shared_lock, bool *done)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct address_space *mapping = inode->i_mapping;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size;
	loff_t pos = iocb->ki_pos, size;
	size_t count = iov_iter_count(it), off0 = 0, at = 0;
	struct tess_dio_req *dio;
	struct page **pages;
	u32 np_cap, nr_cap, np, nr = 0, ne = 0, i;
	unsigned int nofs;
	ssize_t got;
	bool pin;
	void *va;
	int err = 0;

	*done = false;
	if (is_sync_kiocb(iocb) || (write && (iocb->ki_flags & IOCB_APPEND)))
		return 0;
	if ((pos | count | iov_iter_alignment(it)) & (TESS_DIO_ALIGN - 1)) {
		*done = true;
		return -EINVAL;
	}
	if (!count) {
		*done = true;
		return 0;
	}
	size = i_size_read(inode);
	if (!write) {
		if (pos >= size) {
			*done = true;
			return 0;
		}
		if (size <= TESS_INLINE_MAX)
			return 0;
		count = min_t(u64, count, size - pos);
	}
	if ((count & (TESS_DIO_ALIGN - 1)) || count > TESS_DIO_ASYNC_MAX)
		return 0;
	tess_ioend_kick(s, true);
	err = filemap_write_and_wait_range(mapping, pos, pos + count - 1);
	if (err) {
		*done = true;
		return err;
	}
	if (write && mapping->nrpages)
		invalidate_inode_pages2_range(mapping, pos >> PAGE_SHIFT,
					      (pos + count - 1) >> PAGE_SHIFT);
	if (write)
		tess_uw_wait(inode, pos, count);

	dio = tess_dio_alloc(count, bs, &np_cap, &nr_cap);
	if (!dio)
		return 0;
	pages = dio->pages;
	pin = iov_iter_extract_will_pin(it);
	got = iov_iter_extract_pages(it, &pages, count, np_cap, 0, &off0);
	if (got != (ssize_t)count) {
		if (got > 0) {
			iov_iter_revert(it, got);
			if (pin)
				unpin_user_pages(dio->pages,
						 DIV_ROUND_UP(off0 + got,
							      PAGE_SIZE));
		}
		kvfree(dio);
		return 0;
	}
	np = DIV_ROUND_UP(off0 + count, PAGE_SIZE);
	nofs = memalloc_nofs_save();
	va = vm_map_ram(dio->pages, np, NUMA_NO_NODE);
	memalloc_nofs_restore(nofs);
	if (!va) {
		iov_iter_revert(it, count);
		if (pin)
			unpin_user_pages(dio->pages, np);
		kvfree(dio);
		return 0;
	}

	while (at < count) {
		u64 in = (pos + at) % bs, n = min_t(u64, bs - in, count - at);
		struct tess_rw *prev = nr ? &dio->rw[nr - 1] : NULL;
		bool whole = write && in == 0 && n == bs, unwritten = false;
		enum tess_wcls cls = TESS_W_FILE;
		struct tess_loc l;
		size_t io_len;
		u32 need = 0;

		if (shared_lock) {
			err = tess_map_overwrite_shared(inode, pos + at, &l,
							&dio->ep[ne]);
			if (err)
				break;
			ne++;
		} else if (whole && count - at >= 2 * bs &&
			   (s->data_csum || tess_fs_has_snaps(s->fs) ||
			    !tess_extcache_lookup(inode, (pos + at) / bs, &l) ||
			    !l.disk || l.len != bs || l.alt[0].disk)) {
			u32 batch = min_t(u64, (count - at) / bs,
					  TESS_MAP_RANGE_MAX);
			struct tess_loc *locs;
			bool *uws;
			u32 j;

			locs = kmalloc_array(batch, sizeof(*locs), GFP_KERNEL);
			uws = kmalloc_array(batch, sizeof(*uws), GFP_KERNEL);
			if (locs && uws) {
				err = tess_map_whole_batch(inode,
							   (pos + at) / bs,
							   batch, locs, uws,
							   &dio->ep[ne]);
				if (!err) {
					ne++;
					for (j = 0; j < batch; j++) {
						enum tess_wcls c = uws[j] ?
							TESS_W_UNWRITTEN :
							TESS_W_FILE;
						struct tess_rw *p = nr ?
							&dio->rw[nr - 1] : NULL;

						if (uws[j]) {
							dio->uw[dio->n_uw] = locs[j];
							dio->uw[dio->n_uw++].logical =
								(pos + at) / bs + j;
						}
						tess_piece_wait_block(inode,
								      (pos + at) / bs + j);
						if (p &&
						    p->buf + p->len == va + off0 + at + (u64)j * bs &&
						    p->cls == c &&
						    p->l.disk == locs[j].disk &&
						    p->l.off + p->len == locs[j].off &&
						    !p->l.alt[0].disk &&
						    !locs[j].alt[0].disk) {
							p->len += bs;
						} else {
							dio->rw[nr++] = (struct tess_rw){
								.l = locs[j],
								.buf = va + off0 + at + (u64)j * bs,
								.len = bs,
								.write = true,
								.cls = c,
							};
						}
					}
					at += (u64)batch * bs;
					kfree(uws);
					kfree(locs);
					continue;
				}
				kfree(uws);
				kfree(locs);
				break;
			}
			kfree(uws);
			kfree(locs);
			/* Fall through to single-block map on OOM. */
			need = bs;
			err = tess_map_how_bytes(inode, pos + at, need,
						 TESS_MAP_WHOLE, &l, &unwritten,
						 &dio->ep[ne]);
			if (err)
				break;
			ne++;
		} else {
			if (write)
				need = whole ? bs :
				       tess_block_need_bytes(bs, (pos + at) / bs,
							     max_t(u64, size, pos + count));
			err = tess_map_how_bytes(inode, pos + at, need,
						 whole ? TESS_MAP_WHOLE :
						 write ? TESS_MAP_WRITE :
							 TESS_MAP_READ,
						 &l, &unwritten,
						 write ? &dio->ep[ne] : NULL);
			if (err)
				break;
			if (write)
				ne++;
		}
		if (whole && unwritten) {
			cls = TESS_W_UNWRITTEN;
			dio->uw[dio->n_uw] = l;
			dio->uw[dio->n_uw++].logical = (pos + at) / bs;
		}
		if (!l.disk) {
			memset(va + off0 + at, 0, n);
			at += n;
			continue;
		}
		io_len = write ? n : min_t(size_t, n, l.len);
		if (io_len < n)
			memset(va + off0 + at + io_len, 0, n - io_len);
		tess_piece_wait_block(inode, (pos + at) / bs);
		if (io_len == n && prev &&
		    prev->buf + prev->len == va + off0 + at &&
		    prev->cls == cls && prev->l.disk == l.disk &&
		    prev->l.off + prev->len == l.off &&
		    !prev->l.alt[0].disk && !l.alt[0].disk) {
			prev->len += n;
		} else {
			dio->rw[nr++] = (struct tess_rw){
				.l = l, .buf = va + off0 + at, .len = io_len,
				.write = write, .cls = cls };
		}
		at += n;
	}
	if (err) {
		for (i = 0; i < ne; i++)
			tess_wr_end(s, dio->ep[i]);
		vm_unmap_ram(va, np);
		iov_iter_revert(it, count);
		if (pin)
			unpin_user_pages(dio->pages, np);
		kvfree(dio);
		if (shared_lock && err == -EAGAIN)
			return 0;
		*done = true;
		return err;
	}

	if (shared_lock)
		tess_statcache_invalidate(inode);

	if (write && nr)
		atomic64_inc(&TESS_I(inode)->fdata_seq);
	INIT_WORK(&dio->work, tess_dio_complete_work);
	INIT_LIST_HEAD(&dio->uw_rng.list);
	dio->iocb = iocb;
	dio->inode = inode;
	dio->va = va;
	dio->bytes = count;
	dio->start_pos = pos;
	dio->tok_start = tok_start;
	dio->tok_end = tok_end;
	dio->tok_mode = write ? TESS_MODE_XW : TESS_MODE_RO;
	dio->np = np;
	dio->nr = nr;
	dio->ne = ne;
	dio->write = write;
	dio->pin = pin;
	if (dio->n_uw) {
		dio->uw_rng.b_lo = (u64)pos / bs;
		dio->uw_rng.b_hi = ((u64)pos + count - 1) / bs;
		spin_lock(&inode->i_lock);
		list_add_tail(&dio->uw_rng.list, &TESS_I(inode)->uw_dios);
		spin_unlock(&inode->i_lock);
	}
	inode_dio_begin(inode);
	iocb->ki_pos = pos + count;
	if (!write)
		file_accessed(iocb->ki_filp);
	*done = true;
	tess_rw_submit(s, dio->rw, nr, &dio->io, tess_dio_rw_end);
	return -EIOCBQUEUED;
}

/* A chunk of a direct I/O: its pages, mapped, and its I/Os; the new
 * blocks it writes whole, unwritten until written (§11.6). */
struct tess_dio_chunk {
	struct page *pages[TESS_DIO_PAGES];
	u32 ep[TESS_DIO_RW];
	struct tess_rw rw[TESS_DIO_RW];
	struct tess_loc uw[TESS_DIO_RW];
	u32 n_uw;
};

/*
 * Up to TESS_DIO_CHUNK bytes of a direct I/O straight between the user's
 * pages and the disks (GPFS: direct I/O bypasses the pagepool): the
 * pages are pinned and mapped in one kernel range, each block piece is
 * mapped, and the pieces go at once (tess_rw_many), pieces next to each
 * other on disk as one I/O. `max` bytes at most; returns the bytes done,
 * 0 when the user memory can't be taken this way (the caller copies).
 */
static ssize_t dio_chunk(struct inode *inode, struct iov_iter *it, loff_t pos,
			 size_t max, bool write, struct tess_dio_chunk *c)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size;
	struct page **pages = c->pages;
	size_t off0 = 0, at = 0;
	ssize_t got;
	bool pin = iov_iter_extract_will_pin(it);
	u32 np, nr = 0, ne = 0, i;
	void *va;
	int err = 0;

	c->n_uw = 0;
	max = min_t(size_t, max, min_t(u64, TESS_DIO_CHUNK, (TESS_DIO_RW - 1) * bs));
	got = iov_iter_extract_pages(it, &pages, max, TESS_DIO_PAGES, 0, &off0);
	if (got <= 0)
		return got;
	np = DIV_ROUND_UP(off0 + got, PAGE_SIZE);
	va = NULL;
	if (!(got & (TESS_DIO_ALIGN - 1))) {
		/* The range token is held: reclaim must not come back. */
		unsigned int nofs = memalloc_nofs_save();

		va = vm_map_ram(pages, np, NUMA_NO_NODE);
		memalloc_nofs_restore(nofs);
	}
	if (!va) {
		/* Not mappable (or a piece not in whole sectors): put the
		 * memory back and let the caller copy. */
		iov_iter_revert(it, got);
		got = 0;
		goto unpin;
	}
	while (at < (size_t)got) {
		u64 in = (pos + at) % bs, n = min_t(u64, bs - in, got - at);
		struct tess_rw *prev = nr ? &c->rw[nr - 1] : NULL;
		bool whole = write && in == 0 && n == bs, unwritten = false;
		enum tess_wcls cls = TESS_W_FILE;
		struct tess_loc l;
		size_t io_len;
		u32 need = 0;

		if (write)
			need = whole ? bs :
			       tess_block_need_bytes(bs, (pos + at) / bs,
						     max_t(u64, i_size_read(inode),
							   pos + got));
		/* A whole block is not zeroed first: a new one stays
		 * unwritten until its data is on disk. */
		err = tess_map_how_bytes(inode, pos + at, need,
					 whole ? TESS_MAP_WHOLE :
					 write ? TESS_MAP_WRITE : TESS_MAP_READ,
					 &l, &unwritten,
					 write ? &c->ep[ne] : NULL);
		if (err)
			break;
		if (write)
			ne++;
		if (whole && unwritten) {
			cls = TESS_W_UNWRITTEN;
			c->uw[c->n_uw] = l;
			c->uw[c->n_uw++].logical = (pos + at) / bs;
		}
		if (!l.disk) {
			/* A hole read reads zeroes. */
			memset(va + off0 + at, 0, n);
			at += n;
			continue;
		}
		io_len = write ? n : min_t(size_t, n, l.len);
		if (io_len < n)
			memset(va + off0 + at + io_len, 0, n - io_len);
		tess_piece_wait_block(inode, (pos + at) / bs);
		if (io_len == n && prev &&
		    prev->buf + prev->len == va + off0 + at &&
		    prev->cls == cls && prev->l.disk == l.disk &&
		    prev->l.off + prev->len == l.off &&
		    !prev->l.alt[0].disk && !l.alt[0].disk) {
			prev->len += n;
		} else {
			c->rw[nr++] = (struct tess_rw){
				.l = l, .buf = va + off0 + at, .len = io_len,
				.write = write, .cls = cls };
		}
		at += n;
	}
	if (write && nr)
		atomic64_inc(&TESS_I(inode)->fdata_seq);
	if (!err)
		err = tess_rw_many(s, c->rw, nr);
	for (i = 0; i < ne; i++)
		tess_wr_end(s, c->ep[i]);
	/* New blocks written whole: durable, then marked written. */
	if (!err && c->n_uw)
		err = tess_locs_flush_unwritten(s, c->uw, c->n_uw);
	if (!err && c->n_uw)
		err = tess_dio_mark_written(inode, c->uw, c->n_uw);
	vm_unmap_ram(va, np);
	if (err) {
		iov_iter_revert(it, got);
		got = err;
	}
unpin:
	if (pin) {
		if (!write && got > 0)
			unpin_user_pages_dirty_lock(pages, np, true);
		else
			unpin_user_pages(pages, np);
	}
	return got;
}

/*
 * Direct I/O (O_DIRECT): bypasses the page cache. Whole sectors go
 * straight between the user's memory and the disks, several blocks at
 * once (dio_chunk); what can't (a read cut at EOF inside a sector, user
 * memory that can't be mapped) goes one block at a time through a bounce
 * buffer. Cached pages of the range are written back first (and dropped
 * after a write), so buffered and direct I/O stay coherent. Called with
 * the range token and the inode lock held.
 */
static ssize_t tess_dio(struct kiocb *iocb, struct iov_iter *it, bool write)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct address_space *mapping = inode->i_mapping;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size;
	loff_t pos = iocb->ki_pos, start = pos, size, end;
	size_t count = iov_iter_count(it), done = 0, whole;
	struct tess_dio_chunk *c = NULL;
	void *buf = NULL;
	int err = 0;

	if ((pos | count | iov_iter_alignment(it)) & (TESS_DIO_ALIGN - 1))
		return -EINVAL;
	if (!count)
		return 0;
	size = i_size_read(inode);
	if (!write) {
		if (pos >= size)
			return 0;
		count = min_t(u64, count, size - pos);
	}
	end = pos + count;
	tess_ioend_kick(s, true);
	err = filemap_write_and_wait_range(mapping, pos, end - 1);
	if (err)
		return err;
	if (write)
		tess_uw_wait(inode, pos, count);
	if (!write && size <= TESS_INLINE_MAX) {
		u8 *ibuf = kzalloc(TESS_INLINE_MAX, GFP_KERNEL);
		size_t ilen = 0;
		bool is_inl = false;

		if (!ibuf)
			return -ENOMEM;
		err = tess_try_read_inline(inode, ibuf, TESS_INLINE_MAX, &ilen,
					   &is_inl);
		if (err || is_inl) {
			if (!err) {
				size_t avail = pos < ilen ? ilen - pos : 0;
				size_t cp = min_t(size_t, count, avail);

				if (cp && copy_to_iter(ibuf + pos, cp, it) != cp)
					err = -EFAULT;
				if (!err && cp < count &&
				    iov_iter_zero(count - cp, it) != count - cp)
					err = -EFAULT;
				if (!err) {
					iocb->ki_pos = pos + count;
					done = count;
				}
			}
			kfree(ibuf);
			return done ? done : err;
		}
		kfree(ibuf);
	}
	/* Whole sectors: all of it but a read's end cut at EOF. */
	whole = round_down(count, TESS_DIO_ALIGN);
	if (whole)
		c = kvmalloc(sizeof(*c), GFP_KERNEL);
	while (c && done < whole) {
		ssize_t r = dio_chunk(inode, it, pos, whole - done, write, c);

		if (r <= 0) {
			err = r;
			break;
		}
		pos += r;
		done += r;
	}
	kvfree(c);
	while (!err && done < count) {
		u64 in = pos % bs, n = min_t(u64, bs - in, count - done);
		struct tess_loc l;
		size_t cp;
		u32 ep;

		if (!buf) {
			buf = kvmalloc(bs, GFP_KERNEL);
			if (!buf) {
				err = -ENOMEM;
				break;
			}
		}
		err = tess_map_how_bytes(inode, pos,
					 write ? tess_block_need_bytes(bs, pos / bs,
								       max_t(u64, size, end)) : 0,
					 write ? TESS_MAP_WRITE : TESS_MAP_READ,
					 &l, NULL, write ? &ep : NULL);
		if (err)
			break;
		if (write) {
			tess_piece_wait_block(inode, pos / bs);
			cp = copy_from_iter(buf, n, it);
			if (cp == n) {
				atomic64_inc(&TESS_I(inode)->fdata_seq);
				err = tess_loc_rw(s, &l, buf, n, true);
			} else {
				err = -EFAULT;
			}
			tess_wr_end(s, ep);
			if (err)
				break;
		} else if (!l.disk) {
			cp = iov_iter_zero(n, it);
			if (cp != n)
				err = -EFAULT;
		} else {
			/* The end of a read cut at EOF may not be sector
			 * aligned: read whole sectors up to the mapped
			 * fragment length, copy what is asked. */
			size_t rlen = round_up(n, TESS_DIO_ALIGN);
			size_t io_len = min_t(size_t, rlen, l.len);

			tess_piece_wait_block(inode, pos / bs);
			err = tess_loc_rw(s, &l, buf, io_len, false);
			if (!err && io_len < rlen)
				memset(buf + io_len, 0, rlen - io_len);
			if (!err && copy_to_iter(buf, n, it) != n)
				err = -EFAULT;
		}
		if (err)
			break;
		pos += n;
		done += n;
	}
	kvfree(buf);
	if (write && done) {
		invalidate_inode_pages2_range(mapping, start >> PAGE_SHIFT,
					      (start + done - 1) >> PAGE_SHIFT);
		if (pos > i_size_read(inode))
			i_size_write(inode, pos);
		mark_inode_dirty(inode);
	}
	iocb->ki_pos = pos;
	return done ? done : err;
}

/* ---- access patterns and prefetch (§11.5) -------------------------- */

/* Records prefetched ahead of a strided reader. */
#define TESS_STRIDE_AHEAD 16

static void prefetch_range(struct file *file, loff_t off, loff_t len)
{
	loff_t size = i_size_read(file_inode(file));
	loff_t window = (loff_t)file->f_ra.ra_pages << PAGE_SHIFT;

	if (off < 0) {
		len += off;
		off = 0;
	}
	if (len <= 0 || off >= size)
		return;
	atomic64_inc(&TESS_SB(file_inode(file)->i_sb)->cnt.prefetch_ranges);
	len = min(len, size - off);
	/* WILLNEED reads at most one readahead window per call. */
	while (len > 0) {
		loff_t n = min_t(loff_t, len, max_t(loff_t, window, PAGE_SIZE));

		generic_fadvise(file, off, n, POSIX_FADV_WILLNEED);
		off += n;
		len -= n;
		if (fatal_signal_pending(current))
			break;
	}
}

/*
 * Record a buffered read of `len` bytes at `off` and prefetch what its
 * pattern predicts (§11.5). Sequential forward reading is the kernel's
 * readahead (window up to prefetchMax); this adds backward sequential and
 * strided access. Called with the range token held.
 */
static void tess_pattern_read(struct file *file, loff_t off, size_t len)
{
	struct tess_file *tf = file->private_data;
	struct tess_pattern *p = &tf->pat;
	u64 bs = TESS_SB(file_inode(file)->i_sb)->block_size;
	u64 window = (u64)file->f_ra.ra_pages << PAGE_SHIFT;
	loff_t pf_off = 0, pf_len = 0, stride;
	int i, k;

	spin_lock(&p->lock);
	memmove(&p->off[1], &p->off[0], (TESS_PAT_HIST - 1) * sizeof(u64));
	memmove(&p->len[1], &p->len[0], (TESS_PAT_HIST - 1) * sizeof(u64));
	p->off[0] = off;
	p->len[0] = len;
	if (p->n < TESS_PAT_HIST)
		p->n++;
	if (p->n >= 4) {
		bool back = true, strided = true;

		stride = (loff_t)p->off[0] - (loff_t)p->off[1];
		for (i = 0; i < 3; i++) {
			loff_t d = (loff_t)p->off[i] - (loff_t)p->off[i + 1];

			/* Backward: this access ends where the older one
			 * starts (within a block). */
			if (abs((loff_t)(p->off[i] + p->len[i]) -
				(loff_t)p->off[i + 1]) > bs || d >= 0)
				back = false;
			/* Strided: a constant step bigger than a block
			 * past the record. */
			if (d != stride || abs(stride) <= (loff_t)(p->len[i] + bs))
				strided = false;
		}
		if (back) {
			pf_len = max_t(u64, 2 * bs, window);
			pf_off = off - pf_len;
		} else if (strided) {
			/* The next records not prefetched yet. */
			for (k = 1; k <= TESS_STRIDE_AHEAD; k++) {
				loff_t o = off + k * stride;

				if (stride > 0 && o < (loff_t)p->prefetched)
					continue;
				if (!pf_len)
					pf_off = o;
				pf_len = k;
			}
			if (pf_len)
				p->prefetched = off + pf_len * stride + 1;
			pf_len = -pf_len;	/* record count */
		}
	}
	spin_unlock(&p->lock);
	if (pf_len > 0) {
		prefetch_range(file, pf_off, pf_len);
	} else if (pf_len < 0) {
		for (k = 0; k < -pf_len; k++)
			prefetch_range(file, pf_off + k * stride, len);
	}
}

/* Zero-copy block donation: TESS_IOC_DONATE_BLOCKS (§18a.4). */
long tess_donate_ioctl(struct file *file, void __user *arg)
{
	struct inode *dst = file_inode(file);
	struct tess_sb *s = TESS_SB(dst->i_sb);
	struct tess_donate_req req;
	struct file *src_file;
	struct inode *src;
	u64 bs = s->block_size, src_end, dst_end, total_blks, done_blks = 0;
	int err = 0;

	if (!S_ISREG(dst->i_mode) || !(file->f_mode & FMODE_WRITE) ||
	    tess_is_snap_ino(dst->i_ino))
		return -EINVAL;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (req.flags || !req.len || (req.src_off % bs) || (req.dst_off % bs) ||
	    (req.len % bs))
		return -EINVAL;
	if (check_add_overflow(req.src_off, req.len, &src_end) ||
	    check_add_overflow(req.dst_off, req.len, &dst_end) ||
	    src_end > (u64)LLONG_MAX || dst_end > (u64)LLONG_MAX)
		return -EINVAL;
	if (dst_end > (u64)dst->i_sb->s_maxbytes)
		return -EFBIG;
	src_file = fget(req.src_fd);
	if (!src_file)
		return -EBADF;
	src = file_inode(src_file);
	if (!S_ISREG(src->i_mode) || !(src_file->f_mode & FMODE_WRITE) ||
	    src->i_sb != dst->i_sb || src == dst || tess_is_snap_ino(src->i_ino)) {
		err = -EINVAL;
		goto out_fput;
	}
	err = mnt_want_write_file(file);
	if (err)
		goto out_fput;
	if (src_file->f_path.mnt != file->f_path.mnt &&
	    __mnt_is_readonly(src_file->f_path.mnt)) {
		err = -EROFS;
		goto out_drop_write;
	}
	lock_two_nondirectories(dst, src);
	if (IS_IMMUTABLE(dst) || IS_APPEND(dst) ||
	    IS_IMMUTABLE(src) || IS_APPEND(src)) {
		err = -EPERM;
		goto out_unlock_inodes;
	}
	inode_dio_wait(dst);
	inode_dio_wait(src);
	filemap_invalidate_lock_two(dst->i_mapping, src->i_mapping);
	err = filemap_write_and_wait_range(src->i_mapping, req.src_off,
					   src_end - 1);
	if (!err)
		err = filemap_write_and_wait_range(dst->i_mapping, req.dst_off,
						   dst_end - 1);
	if (!err) {
		struct inode *first_i = src->i_ino < dst->i_ino ? src : dst;
		struct inode *second_i = first_i == src ? dst : src;
		u64 first_off = first_i == src ? req.src_off : req.dst_off;
		u64 first_end = first_i == src ? src_end : dst_end;
		u64 second_off = second_i == src ? req.src_off : req.dst_off;
		u64 second_end = second_i == src ? src_end : dst_end;

		err = range_get_bytes(first_i, TESS_MODE_XW, first_off,
				      first_end);
		if (!err) {
			err = range_get_bytes(second_i, TESS_MODE_XW,
					      second_off, second_end);
			if (err)
				range_put_bytes(first_i, TESS_MODE_XW,
						first_off, first_end);
		}
		if (!err) {
			total_blks = req.len / bs;
			while (done_blks < total_blks) {
				u64 step = 0;

				err = tess_meta_begin(s, TESS_MODE_XW);
				if (err)
					break;
				err = TESS_RUN(s, tess_fs_donate_blocks(
							  s->fs, dst->i_ino,
							  (req.dst_off / bs) + done_blks,
							  src->i_ino,
							  (req.src_off / bs) + done_blks,
							  total_blks - done_blks,
							  tess_now(), &step));
				tess_meta_end(s);
				if (err || step == 0)
					break;
				done_blks += step;
			}
			if (done_blks > 0) {
				u64 bytes = done_blks * bs;

				tess_statcache_invalidate(src);
				tess_statcache_invalidate(dst);
				tess_extcache_invalidate(src);
				tess_extcache_invalidate(dst);
				truncate_inode_pages_range(src->i_mapping,
							   req.src_off,
							   req.src_off + bytes - 1);
				truncate_inode_pages_range(dst->i_mapping,
							   req.dst_off,
							   req.dst_off + bytes - 1);
				if (req.dst_off + bytes > i_size_read(dst))
					i_size_write(dst, req.dst_off + bytes);
				tess_refresh(src);
				tess_refresh(dst);
				err = 0;
			}
			range_put_bytes(second_i, TESS_MODE_XW, second_off,
					second_end);
			range_put_bytes(first_i, TESS_MODE_XW, first_off,
					first_end);
		}
	}
	filemap_invalidate_unlock_two(dst->i_mapping, src->i_mapping);
out_unlock_inodes:
	unlock_two_nondirectories(dst, src);
out_drop_write:
	mnt_drop_write_file(file);
out_fput:
	fput(src_file);
	req.donated = done_blks * bs;
	if (!err && copy_to_user(arg, &req, sizeof(req)))
		return -EFAULT;
	return err;
}

/* Hinted prefetch: TESS_IOC_PREFETCH (§11.5). */
long tess_prefetch_ioctl(struct file *file, void __user *arg)
{
	struct inode *inode = file_inode(file);
	struct tess_prefetch p;
	u32 i;
	int err;

	if (!S_ISREG(inode->i_mode))
		return -EINVAL;
	if (copy_from_user(&p, arg, sizeof(p)))
		return -EFAULT;
	if (p.flags || p.n > TESS_PREFETCH_RANGES)
		return -EINVAL;
	err = range_get(inode, TESS_MODE_RO);
	if (err)
		return err;
	for (i = 0; i < p.n; i++)
		if (p.r[i].len && p.r[i].off <= LLONG_MAX &&
		    p.r[i].len <= LLONG_MAX)
			prefetch_range(file, p.r[i].off, p.r[i].len);
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	return 0;
}

/* posix_fadvise: WILLNEED reads ahead under the range token. */
static int tess_fadvise(struct file *file, loff_t off, loff_t len, int advice)
{
	struct inode *inode = file_inode(file);
	int err;

	if (advice != POSIX_FADV_WILLNEED)
		return generic_fadvise(file, off, len, advice);
	if (off < 0 || len < 0)
		return -EINVAL;
	err = range_get(inode, TESS_MODE_RO);
	if (err)
		return err;
	/* len 0: to the end of the file. */
	prefetch_range(file, off, len ? len : LLONG_MAX - off);
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	return 0;
}

static void tess_maybe_bump_heat(struct inode *inode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	struct tess_setattr sa = {
		.valid = TESS_SET_HEAT,
		.expected_gen = inode->i_generation,
	};
	unsigned long now_j, prev;
	struct tess_attr a;

	if (!READ_ONCE(s->heat_on) || sb_rdonly(inode->i_sb) ||
	    tess_is_snap_ino(inode->i_ino) || !atomic_read(&ti->uncached_read))
		return;
	now_j = jiffies;
	prev = READ_ONCE(ti->heat_at);
	if (prev && !time_after_eq(now_j, prev + TESS_HEAT_INTERVAL))
		return;
	if (!atomic_xchg(&ti->uncached_read, 0))
		return;
	WRITE_ONCE(ti->heat_at, now_j ? now_j : 1);
	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return;
		if (!tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs)) {
			TESS_RUN_C(s, op, nofs,
				   tess_fs_setattr_c(s->fs, op, inode->i_ino,
						     &sa, tess_now(), &a),
				   tess_fs_setattr(s->fs, inode->i_ino, &sa,
						   tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
}

/*
 * Directory prefetch (DirPrefetch, §11.5):
 * 1) tess_dir_prefetch_meta: background InodeRec strip prefetch for uncached
 *    entries of a directory being scanned or looked up.
 * 2) tess_small_file_ra: once >= 2 small regular files (<= 256 KiB) in the
 *    same directory are read, prefetch up to 16 sibling small files into the
 *    page cache in parallel via tess_rw_many.
 */
#define TESS_DIR_RA_MAX_ACTIVE	8
#define TESS_DIR_PF_UNITS	32
#define TESS_SMALL_RA_MAX	(256U * 1024U)
#define TESS_SF_FILES		16
#define TESS_SF_BLOCKS		32
#define TESS_SF_PAGES_PER_BLK	TESS_BATCH

struct tess_dir_pf_work {
	struct work_struct work;
	struct tess_sb *s;
	u32 n;
	u64 inos[TESS_DIR_PF_UNITS];
};

static void tess_dir_pf_work_fn(struct work_struct *wk)
{
	struct tess_dir_pf_work *w =
		container_of(wk, struct tess_dir_pf_work, work);
	struct tess_sb *s = w->s;
	struct tess_attr a;
	struct tess_op *op;
	unsigned int nofs;
	u32 i;

	op = tess_op_new(w->n ? w->inos[0] : 0);
	if (op && !tess_mount_refuses(s, TESS_WANT_BACKGROUND) &&
	    !tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs)) {
		for (i = 0; i < w->n; i++) {
			if (tess_mount_refuses(s, TESS_WANT_BACKGROUND))
				break;
			TESS_RUN_C(s, op, nofs,
				   tess_fs_getattr_c(s->fs, op, w->inos[i], &a),
				   tess_fs_getattr(s->fs, w->inos[i], &a));
		}
		tess_meta_end_concurrent(s, nofs);
		atomic64_inc(&s->cnt.prefetch_ios);
	}
	tess_op_free(op);
	atomic_dec(&s->ra_dir_active);
	kfree(w);
}

void tess_dir_prefetch_meta(struct inode *dir)
{
	struct tess_sb *s = TESS_SB(dir->i_sb);
	struct tess_dir_pf_work *w;

	if (tess_mount_refuses(s, TESS_WANT_BACKGROUND) ||
	    tess_is_snap_ino(dir->i_ino) ||
	    atomic_read(&s->ra_dir_active) >= TESS_DIR_RA_MAX_ACTIVE)
		return;
	w = kmalloc(sizeof(*w), GFP_NOFS | __GFP_NOWARN);
	if (!w)
		return;
	{
		unsigned int nofs = tess_rd_lock(s);

		w->n = tess_fs_dir_uncached_inos(s->fs, dir->i_ino, w->inos,
						 TESS_DIR_PF_UNITS);
		tess_rd_unlock(s, nofs);
	}
	if (!w->n || atomic_inc_return(&s->ra_dir_active) >
		     TESS_DIR_RA_MAX_ACTIVE) {
		if (w->n)
			atomic_dec(&s->ra_dir_active);
		kfree(w);
		return;
	}
	INIT_WORK(&w->work, tess_dir_pf_work_fn);
	w->s = s;
	queue_work(tm.ra_wq, &w->work);
}

struct tess_sf_ra_work {
	struct work_struct work;
	struct tess_sb *s;
	u32 n;
	u64 inos[TESS_SF_FILES];
};

struct tess_sf_item {
	struct inode *inode;
	struct folio *f[TESS_SF_PAGES_PER_BLK];
	int nf;
	loff_t pos;
	struct tess_loc loc;
	void *buf;
};

struct tess_sf_batch {
	struct {
		struct inode *inode;
		u64 end;
	} held[TESS_SF_FILES];
	int nh;
	struct tess_sf_item items[TESS_SF_BLOCKS];
	int nb;
	struct tess_rw rw[TESS_SF_BLOCKS];
	u32 nr;
};

static bool sf_inode_cached(struct super_block *sb, u64 ino)
{
	struct inode *inode = ilookup(sb, ino);
	struct folio *f0;
	bool up = false;

	if (!inode)
		return false;
	f0 = filemap_get_folio(inode->i_mapping, 0);
	if (!IS_ERR(f0)) {
		up = folio_test_uptodate(f0);
		folio_put(f0);
	}
	iput(inode);
	return up;
}

static void sf_queue_blocks(struct tess_sb *s, struct inode *inode, u64 size,
			    struct tess_sf_batch *b)
{
	u64 bs = s->block_size, nblk = DIV_ROUND_UP_ULL(size, bs), blk;

	for (blk = 0; blk < nblk && b->nb < TESS_SF_BLOCKS; blk++) {
		pgoff_t p0 = (blk * bs) >> PAGE_SHIFT;
		pgoff_t p1 = min_t(pgoff_t, DIV_ROUND_UP_ULL(size, PAGE_SIZE),
				   ((blk + 1) * bs) >> PAGE_SHIFT);
		struct tess_sf_item *it = &b->items[b->nb];
		bool inl = false, skip = false;
		pgoff_t p;
		int j;

		if (p0 >= p1 ||
		    tess_map_how_bytes(inode, blk * bs, 0, TESS_MAP_READ,
				       &it->loc, &inl, NULL) || inl)
			break;
		it->buf = tess_buf_get(s);
		if (!it->buf)
			break;
		it->inode = inode;
		it->pos = blk * bs;
		it->nf = 0;
		for (p = p0; p < p1 && it->nf < TESS_SF_PAGES_PER_BLK; p++) {
			struct folio *fl = __filemap_get_folio(
				inode->i_mapping, p,
				FGP_LOCK | FGP_CREAT | FGP_NOWAIT, GFP_NOFS);

			if (IS_ERR(fl)) {
				skip = true;
				break;
			}
			if (folio_test_uptodate(fl) ||
			    folio_nr_pages(fl) != 1) {
				folio_unlock(fl);
				folio_put(fl);
				skip = true;
				break;
			}
			it->f[it->nf++] = fl;
		}
		if (skip || !it->nf) {
			for (j = 0; j < it->nf; j++) {
				folio_unlock(it->f[j]);
				folio_put(it->f[j]);
			}
			tess_buf_put(s, it->buf);
			continue;
		}
		if (it->loc.disk) {
			size_t len = (size_t)it->nf << PAGE_SHIFT;
			size_t io_len = min_t(size_t, len, it->loc.len);

			tess_piece_wait_block(inode, blk);
			b->rw[b->nr++] = (struct tess_rw){
				.l = it->loc,
				.buf = it->buf,
				.len = io_len,
			};
		}
		b->nb++;
	}
}

static void tess_sf_ra_work_fn(struct work_struct *wk)
{
	struct tess_sf_ra_work *w =
		container_of(wk, struct tess_sf_ra_work, work);
	struct tess_sb *s = w->s;
	struct tess_sf_batch *b;
	int i, j, err;

	if (tess_mount_refuses(s, TESS_WANT_BACKGROUND) ||
	    !down_read_trylock(&s->sb->s_umount))
		goto out_dec;
	b = kvzalloc(sizeof(*b), GFP_NOFS | __GFP_NOWARN);
	if (!b)
		goto out_umount;
	for (i = 0; i < w->n && b->nb < TESS_SF_BLOCKS; i++) {
		struct tess_attr a;
		struct inode *inode;
		u64 end;

		if (tess_mount_refuses(s, TESS_WANT_BACKGROUND))
			break;
		if (sf_inode_cached(s->sb, w->inos[i]))
			continue;
		unsigned long rec_base = 0, rgen = 0;
		u64 unit = 0;
		u8 usable = 0;
		unsigned int nofs;

		nofs = tess_rd_lock(s);
		err = tess_fs_getattr_ro(s->fs, w->inos[i], &a);
		if (!err) {
			usable = tess_tok_stat_usable_fast(s, a.ino, &unit);
			if (usable & 1)
				rec_base = tess_rec_base_gen(s, unit);
			if (usable & 2)
				rgen = tess_range_gen(s, a.ino);
		}
		tess_rd_unlock(s, nofs);
		if (err == TESS_RO_MISS) {
			struct tess_op *op = tess_op_new(w->inos[i]);

			if (!op)
				break;
			if (tess_meta_begin_concurrent(s, TESS_MODE_RO,
						       &nofs)) {
				tess_op_free(op);
				break;
			}
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_getattr_c(s->fs, op,
							   w->inos[i], &a),
					 tess_fs_getattr(s->fs, w->inos[i],
							 &a));
			if (!err) {
				usable = tess_tok_stat_usable_fast(s, a.ino,
								   &unit);
				if (usable & 1)
					rec_base = tess_rec_base_gen(s, unit);
				if (usable & 2)
					rgen = tess_range_gen(s, a.ino);
			}
			tess_meta_end_concurrent(s, nofs);
			tess_op_free(op);
		}
		if (err || !S_ISREG(a.mode) || !a.size ||
		    a.size > TESS_SMALL_RA_MAX)
			continue;
		inode = tess_iget_stat(s->sb, &a, unit, usable, rec_base, rgen);
		if (IS_ERR(inode))
			continue;
		end = round_up(a.size, s->block_size);
		if (range_get_bytes(inode, TESS_MODE_RO, 0, end)) {
			iput(inode);
			continue;
		}
		b->held[b->nh].inode = inode;
		b->held[b->nh].end = end;
		b->nh++;
		if (a.size <= TESS_INLINE_MAX) {
			struct folio *f0 = __filemap_get_folio(
				inode->i_mapping, 0,
				FGP_LOCK | FGP_CREAT | FGP_NOWAIT, GFP_NOFS);

			if (!IS_ERR(f0)) {
				if (!folio_test_uptodate(f0) &&
				    !tess_read_page(inode, f0))
					folio_mark_uptodate(f0);
				folio_unlock(f0);
				folio_put(f0);
			}
		} else {
			sf_queue_blocks(s, inode, a.size, b);
		}
	}
	err = b->nr ? tess_rw_many(s, b->rw, b->nr) : 0;
	if (!err && b->nr)
		atomic64_add(b->nr, &s->cnt.prefetch_ios);
	for (i = 0; i < b->nb; i++) {
		struct tess_sf_item *it = &b->items[i];
		loff_t size = i_size_read(it->inode);
		size_t total = (size_t)it->nf << PAGE_SHIFT;
		size_t io_len = it->loc.disk ? min_t(size_t, total, it->loc.len) : 0;

		if (!err && it->loc.disk)
			atomic_set(&TESS_I(it->inode)->uncached_read, 1);
		if (!err && it->loc.disk && io_len < total)
			memset(it->buf + io_len, 0, total - io_len);
		for (j = 0; j < it->nf; j++) {
			loff_t fpos = it->pos + ((loff_t)j << PAGE_SHIFT);

			if (!err) {
				if (it->loc.disk)
					memcpy_to_folio(
						it->f[j], 0,
						it->buf + ((size_t)j << PAGE_SHIFT),
						PAGE_SIZE);
				else
					folio_zero_range(it->f[j], 0, PAGE_SIZE);
				if (fpos + PAGE_SIZE > size)
					folio_zero_segment(
						it->f[j],
						max_t(loff_t, size - fpos, 0),
						PAGE_SIZE);
				folio_mark_uptodate(it->f[j]);
			}
			folio_unlock(it->f[j]);
			folio_put(it->f[j]);
		}
		tess_buf_put(s, it->buf);
	}
	for (i = 0; i < b->nh; i++) {
		range_put_bytes(b->held[i].inode, TESS_MODE_RO, 0,
				b->held[i].end);
		iput(b->held[i].inode);
	}
	kvfree(b);
out_umount:
	up_read(&s->sb->s_umount);
out_dec:
	atomic_dec(&s->ra_dir_active);
	kfree(w);
}

static void tess_small_file_ra(struct file *file)
{
	struct inode *inode = file_inode(file);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	loff_t size = i_size_read(inode);
	struct dentry *parent;
	struct inode *dir;
	struct tess_inode *dti;
	struct tess_sf_ra_work *w;
	u64 prev, cur_after;

	if (size <= 0 || size > TESS_SMALL_RA_MAX ||
	    tess_is_snap_ino(inode->i_ino) ||
	    tess_mount_refuses(s, TESS_WANT_BACKGROUND) ||
	    atomic_read(&s->ra_dir_active) >= TESS_DIR_RA_MAX_ACTIVE)
		return;
	parent = dget_parent(file_dentry(file));
	dir = d_inode(parent);
	if (!dir || dir->i_sb != inode->i_sb) {
		dput(parent);
		return;
	}
	dti = TESS_I(dir);
	prev = xchg(&dti->sf_prev_ino, inode->i_ino);
	cur_after = READ_ONCE(dti->sf_cursor);
	if (!prev || prev == inode->i_ino || READ_ONCE(dti->sf_batches) >= 16 ||
	    (cur_after && cur_after != inode->i_ino && cur_after != prev)) {
		dput(parent);
		return;
	}
	w = kmalloc(sizeof(*w), GFP_NOFS | __GFP_NOWARN);
	if (!w) {
		dput(parent);
		return;
	}
	{
		unsigned int nofs = tess_rd_lock(s);

		w->n = tess_fs_dir_small_siblings(s->fs, dir->i_ino,
						  cur_after ?: inode->i_ino,
						  TESS_SMALL_RA_MAX, w->inos,
						  TESS_SF_FILES);
		tess_rd_unlock(s, nofs);
	}
	if (w->n && atomic_inc_return(&s->ra_dir_active) <=
		    TESS_DIR_RA_MAX_ACTIVE) {
		WRITE_ONCE(dti->sf_cursor, w->inos[w->n - 1]);
		WRITE_ONCE(dti->sf_batches, READ_ONCE(dti->sf_batches) + 1);
		INIT_WORK(&w->work, tess_sf_ra_work_fn);
		w->s = s;
		queue_work(tm.ra_wq, &w->work);
	} else {
		if (w->n)
			atomic_dec(&s->ra_dir_active);
		kfree(w);
	}
	dput(parent);
}

/*
 * Release the read's temporary Range(RO) pin on [start, end) and, when the
 * node already holds the whole file [0, U64_MAX) in at least RO with fresh
 * size, retain one shared cached Range(RO) pin on the VFS inode so later
 * buffered reads run locklessly without touching tess_lock(s) (§11.2).
 */
static void range_put_and_arm_ro(struct inode *inode, u64 start, u64 end)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);

	if (tess_is_snap_ino(inode->i_ino))
		return;
	tess_tok_unpin_range_key(s, inode->i_ino, TESS_MODE_RO, start, end);
	if (!READ_ONCE(ti->range_ro_cached) &&
	    !READ_ONCE(ti->range_ro_draining) &&
	    READ_ONCE(ti->size_fresh) && !READ_ONCE(s->expelled) &&
	    !READ_ONCE(ti->freed) && S_ISREG(inode->i_mode) &&
	    tess_tok_pin_range_key(s, inode->i_ino, TESS_MODE_RO, 0, U64_MAX,
				   NULL) == TESS_TOK_PINNED) {
		bool armed = false;

		spin_lock(&s->range_ro_lock);
		if (!ti->range_ro_cached && !READ_ONCE(ti->range_ro_draining) &&
		    READ_ONCE(ti->size_fresh) && !READ_ONCE(s->expelled) &&
		    !READ_ONCE(ti->freed)) {
			ti->range_ro_cached = true;
			hash_add(s->range_ro_cached, &ti->range_ro_node,
				 inode->i_ino);
			smp_wmb();
			atomic_set(&ti->range_ro_refs, 1);
			armed = true;
		}
		spin_unlock(&s->range_ro_lock);
		if (!armed)
			tess_tok_unpin_range_key(s, inode->i_ino, TESS_MODE_RO,
						 0, U64_MAX);
	}
}

static ssize_t tess_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	u64 start, end;
	ssize_t ret;
	tess_fg_touch();

	/* Lockless GPFS-style buffered read fast path (§11.2): when this node
	 * holds a cached full-file Range(RO) pin and fresh size, serve from
	 * the page cache under a per-inode atomic reader count without taking
	 * the mount lock. */
	if (!(iocb->ki_flags & IOCB_DIRECT)) {
		bool snap = tess_is_snap_ino(inode->i_ino);

		if (snap || (READ_ONCE(TESS_I(inode)->size_fresh) &&
			     tess_range_ro_try_get(inode))) {
			loff_t pos = iocb->ki_pos;

			ret = generic_file_read_iter(iocb, to);
			if (ret > 0) {
				tess_pattern_read(iocb->ki_filp, pos, ret);
				if (pos == 0)
					tess_small_file_ra(iocb->ki_filp);
			}
			if (!snap)
				tess_range_ro_put(inode);
			if (ret > 0 && !(iocb->ki_flags & IOCB_NOWAIT))
				tess_maybe_bump_heat(inode);
			return ret;
		}
	}

	/* The bytes read (§9.2): others may write elsewhere meanwhile. */
	range_of(inode, iocb->ki_pos, iov_iter_count(to), &start, &end);
	ret = range_get_bytes(inode, TESS_MODE_RO, start, end);
	if (ret)
		return ret;
	if (iocb->ki_flags & IOCB_DIRECT) {
		bool done = false;

		inode_lock_shared(inode);
		ret = tess_dio_async(iocb, to, false, start, end, false, &done);
		if (!done) {
			ret = tess_dio(iocb, to, false);
			inode_unlock_shared(inode);
			if (ret > 0)
				atomic_set(&TESS_I(inode)->uncached_read, 1);
			file_accessed(iocb->ki_filp);
		} else {
			inode_unlock_shared(inode);
			if (ret == -EIOCBQUEUED)
				return ret;
			if (ret > 0)
				atomic_set(&TESS_I(inode)->uncached_read, 1);
			file_accessed(iocb->ki_filp);
		}
		range_put_bytes(inode, TESS_MODE_RO, start, end);
	} else {
		loff_t pos = iocb->ki_pos;

		ret = generic_file_read_iter(iocb, to);
		/* Read ahead past the bytes held: dropped before they are
		 * used (range_added). */
		if (ret > 0) {
			tess_pattern_read(iocb->ki_filp, pos, ret);
			if (pos == 0)
				tess_small_file_ra(iocb->ki_filp);
		}
		range_put_and_arm_ro(inode, start, end);
	}
	if (ret > 0 && !(iocb->ki_flags & IOCB_NOWAIT))
		tess_maybe_bump_heat(inode);
	return ret;
}

/* Blocks per core call of a range operation (bounds one transaction). */
#define TESS_RANGE_CHUNK 64

/* Release unreserved buffered-write blocks accounted to `inode` (§10.6). */
void tess_dirty_release_inode(struct inode *inode, u64 blocks, bool drain_all)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	u64 rel = 0;

	if (!s || !s->fs)
		return;
	WRITE_ONCE(ti->last_unres_blk, U64_MAX);
	if (drain_all) {
		rel = (u64)atomic64_xchg(&ti->unres_blocks, 0);
	} else if (blocks > 0) {
		s64 cur = atomic64_read(&ti->unres_blocks);

		while (cur > 0) {
			u64 take = min_t(u64, blocks, (u64)cur);

			if (atomic64_try_cmpxchg(&ti->unres_blocks, &cur,
						 cur - (s64)take)) {
				rel = take;
				break;
			}
		}
	}
	if (rel > 0) {
		unsigned int nofs = tess_rd_lock(s);

		tess_fs_dirty_release(s->fs, rel);
		tess_rd_unlock(s, nofs);
	}
}

/*
 * Synchronously flush all dirty inodes on `sb` so buffered pages covered by
 * the node's unreserved dirty-data budget materialize on disk before a
 * preallocation or direct write can consume their promised free blocks (§10.6).
 * Uses `down_read_trylock(&sb->s_umount)` to respect `s_umount -> sb_writers`
 * lock ordering; callers must drop `inode_lock` and `Range` pins first.
 */
static void tess_flush_dirty_sb(struct super_block *sb)
{
	if (down_read_trylock(&sb->s_umount)) {
		sync_inodes_sb(sb);
		up_read(&sb->s_umount);
	}
}

static bool tess_dirty_used_any(struct tess_sb *s)
{
	unsigned int nofs = tess_rd_lock(s);
	u64 used = tess_fs_dirty_used(s->fs);

	tess_rd_unlock(s, nofs);
	return used > 0;
}

/*
 * Space for a buffered write (or mmap store) of [pos, pos + len). Blocks
 * are allocated at writeback, which cannot report ENOSPC to the writer:
 * unreserved buffered writes draw against this node's cluster-coordinated
 * dirty-data budget granted by the allocation manager (§10.6, §10.7). When
 * the budget cannot cover the write even after a quick budget top-up, the
 * write's holes are allocated now (as preallocated blocks, which writeback
 * fills) so ENOSPC is returned to the writer. Returns the bytes from pos
 * that have space (len, or less at ENOSPC), or an error.
 *
 * Called with the inode locked (for write_iter) and its range token pinned in
 * XW. Never waits for the orphan reaper or superblock writeback while Range is
 * pinned (§9.5, §10.4, §10.6): sets `*need_reap` or `*need_sync` and returns 0
 * so the caller drops its locks/pin, flushes, and retries.
 */
static ssize_t tess_write_space(struct inode *inode, loff_t pos, size_t len,
				bool reaped, bool *need_reap,
				bool synced_dirty, bool *need_sync)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	u64 bs = s->block_size, first, last, need, b, n;
	u64 ram_blks = ((u64)totalram_pages() << PAGE_SHIFT) / bs;
	bool single = false, ok;
	int err = 0;

	if (!len)
		return 0;
	first = pos / bs;
	last = DIV_ROUND_UP(pos + len, bs);
	need = last - first;
	if (first == READ_ONCE(ti->last_unres_blk) && need > 0)
		need--;
	if (!need)
		return len;

	{
		unsigned int nofs = tess_rd_lock(s);

		ok = tess_fs_dirty_take(s->fs, need, ram_blks) != 0;
		tess_rd_unlock(s, nofs);
	}
	if (!ok && (!READ_ONCE(s->dirty_exhausted) ||
		    time_after(jiffies, READ_ONCE(s->dirty_sync_at) + HZ / 4))) {
		unsigned int nofs;

		if (READ_ONCE(s->dirty_exhausted) &&
		    tess_reap_unpin(tess_reap_pending(s), reaped)) {
			*need_reap = true;
			return 0;
		}
		tess_alloc_sync(s, false);
		nofs = tess_rd_lock(s);
		ok = tess_fs_dirty_take(s->fs, need, ram_blks) != 0;
		tess_rd_unlock(s, nofs);
		if (!ok) {
			WRITE_ONCE(s->dirty_exhausted, true);
			WRITE_ONCE(s->dirty_sync_at, jiffies);
		}
	}
	if (ok) {
		WRITE_ONCE(s->dirty_exhausted, false);
		atomic64_add(need, &ti->unres_blocks);
		WRITE_ONCE(ti->last_unres_blk, last - 1);
		return len;
	}

	/*
	 * Flush this inode's unreserved dirty pages before synchronously
	 * preallocating new blocks: otherwise `tess_fs_alloc_range` would
	 * consume the free blocks promised to those dirty pages (§10.6),
	 * causing writeback / `syncfs` to hit ENOSPC later.
	 */
	if (atomic64_read(&ti->unres_blocks) > 0) {
		tess_ioend_kick(s, true);
		err = filemap_write_and_wait(inode->i_mapping);
		if (err)
			return err;
		if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY))
			tess_dirty_release_inode(inode, 0, true);
	}

	/*
	 * Flush any other inodes' unreserved dirty pages on this mount before
	 * synchronously preallocating new blocks, so preallocation cannot steal
	 * free blocks promised to another dirty inode (§10.6).
	 */
	if (!synced_dirty && tess_dirty_used_any(s)) {
		*need_sync = true;
		return 0;
	}

	if (tess_reap_unpin(tess_reap_pending(s), reaped)) {
		*need_reap = true;
		return 0;
	}
	for (b = first; b < last;) {
		n = single ? 1 : min_t(u64, last - b, TESS_RANGE_CHUNK);
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (err)
			break;
		err = TESS_RUN(s, tess_fs_alloc_range(s->fs, inode->i_ino, b, n));
		if (!err) {
			tess_statcache_invalidate(inode);
			tess_extcache_invalidate(inode);
		}
		tess_meta_end(s);
		if (err == -ENOSPC && n > 1) {
			/* Block by block for the part that fits. */
			single = true;
			continue;
		}
		if (err)
			break;
		b += n;
	}
	if (b * bs > (u64)pos)
		return min_t(u64, len, b * bs - pos);
	return err ? err : -ENOSPC;
}

static ssize_t tess_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 start, end;
	bool reaped = false, synced_dirty = false;
	ssize_t ret;
	tess_fg_touch();

again:
	start = 0;
	end = U64_MAX;
	/* The bytes written (§9.2); an append, from wherever the end is
	 * by then: all of them. */
	if (!(iocb->ki_flags & IOCB_APPEND))
		range_of(inode, iocb->ki_pos, iov_iter_count(from), &start, &end);
	ret = range_get_bytes(inode, TESS_MODE_XW, start, end);
	if (ret)
		return ret;
	/*
	 * Shared-lock fast path for aligned, non-extending async O_DIRECT
	 * overwrites of already-mapped single-copy blocks (§11.6): lets
	 * concurrent writers proceed in parallel without serializing on the
	 * exclusive inode lock.
	 */
	if ((iocb->ki_flags & IOCB_DIRECT) &&
	    !(iocb->ki_flags & IOCB_APPEND) &&
	    !is_sync_kiocb(iocb)) {
		loff_t pos = iocb->ki_pos;
		size_t cnt = iov_iter_count(from);

		if (cnt > 0 && cnt <= TESS_DIO_ASYNC_MAX &&
		    !((pos | cnt | iov_iter_alignment(from)) &
		      (TESS_DIO_ALIGN - 1))) {
			bool done = false;

			inode_lock_shared(inode);
			if (pos + (loff_t)cnt <= i_size_read(inode) &&
			    !inode->i_mapping->nrpages && IS_NOSEC(inode) &&
			    tess_no_xattr_valid(inode)) {
				ret = generic_write_checks(iocb, from);
				if (ret <= 0) {
					inode_unlock_shared(inode);
					range_put_bytes(inode, TESS_MODE_XW,
							start, end);
					return ret;
				}
				ret = file_update_time(iocb->ki_filp);
				if (!ret)
					ret = tess_dio_async(iocb, from, true,
							     start, end, true,
							     &done);
				else
					done = true;
				inode_unlock_shared(inode);
				if (done) {
					if (ret == -EIOCBQUEUED)
						return ret;
					if (ret > 0)
						ret = generic_write_sync(iocb,
									 ret);
					range_put_bytes(inode, TESS_MODE_XW,
							start, end);
					return ret;
				}
			} else {
				inode_unlock_shared(inode);
			}
		}
	}
	inode_lock(inode);
	ret = generic_write_checks(iocb, from);
	/* Nothing to write (generic_perform_write would say EFAULT). */
	if (ret <= 0) {
		inode_unlock(inode);
		range_put_bytes(inode, TESS_MODE_XW, start, end);
		return ret;
	}
	if (IS_NOSEC(inode) && !tess_no_xattr_valid(inode))
		inode->i_flags &= ~S_NOSEC;
	ret = file_remove_privs(iocb->ki_filp);
	if (!ret)
		ret = file_update_time(iocb->ki_filp);
	if (!ret && !(iocb->ki_flags & IOCB_DIRECT)) {
		bool need_reap = false, need_sync = false;
		ssize_t room = tess_write_space(inode, iocb->ki_pos,
						iov_iter_count(from), reaped,
						&need_reap, synced_dirty,
						&need_sync);

		if (need_sync) {
			inode_unlock(inode);
			range_put_bytes(inode, TESS_MODE_XW, start, end);
			tess_flush_dirty_sb(inode->i_sb);
			synced_dirty = true;
			goto again;
		}
		if (need_reap) {
			inode_unlock(inode);
			range_put_bytes(inode, TESS_MODE_XW, start, end);
			tess_reap_flush(s);
			reaped = true;
			goto again;
		}
		if (room < 0)
			ret = room;
		else
			iov_iter_truncate(from, room);
	}
	if (!ret && (iocb->ki_flags & IOCB_DIRECT)) {
		bool done = false;

		ret = tess_dio_async(iocb, from, true, start, end, false,
				     &done);
		if (!done)
			ret = tess_dio(iocb, from, true);
		if (ret == -ENOSPC) {
			if (!synced_dirty && tess_dirty_used_any(s)) {
				inode_unlock(inode);
				range_put_bytes(inode, TESS_MODE_XW, start, end);
				tess_flush_dirty_sb(inode->i_sb);
				synced_dirty = true;
				goto again;
			}
			if (tess_reap_unpin(tess_reap_pending(s), reaped)) {
				inode_unlock(inode);
				range_put_bytes(inode, TESS_MODE_XW, start, end);
				tess_reap_flush(s);
				reaped = true;
				goto again;
			}
		}
		inode_unlock(inode);
		if (ret == -EIOCBQUEUED)
			return ret;
		if (ret > 0)
			ret = generic_write_sync(iocb, ret);
		range_put_bytes(inode, TESS_MODE_XW, start, end);
		return ret;
	}
	if (!ret)
		ret = generic_perform_write(iocb, from);
	inode_unlock(inode);
	if (ret > 0)
		ret = generic_write_sync(iocb, ret);
	range_put_bytes(inode, TESS_MODE_XW, start, end);
	return ret;
}

/*
 * Shared mappings (§11.7). A read fault holds the range token in RO while
 * it brings the folio into the page cache; a write fault holds it in XW
 * while it dirties the folio. Mapped folios stay valid while the token is
 * cached: a revoke writes them back, which write-protects their PTEs (the
 * next store faults again and needs XW), and invalidation for NL unmaps
 * them.
 */
static vm_fault_t tess_fault(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	vm_fault_t ret;
	int err;

	err = range_get(inode, TESS_MODE_RO);
	if (err)
		return vmf_error(err);
	ret = filemap_fault(vmf);
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	return ret;
}

static vm_fault_t tess_page_mkwrite(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	bool reaped = false, synced_dirty = false;
	vm_fault_t ret;
	int err;

again:
	err = range_get(inode, TESS_MODE_XW);
	if (err)
		return vmf_error(err);
	{
		bool need_reap = false, need_sync = false;
		ssize_t room = tess_write_space(
			inode, folio_pos(page_folio(vmf->page)),
			folio_size(page_folio(vmf->page)), reaped, &need_reap,
			synced_dirty, &need_sync);

		if (need_sync) {
			tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
			tess_flush_dirty_sb(inode->i_sb);
			synced_dirty = true;
			goto again;
		}
		if (need_reap) {
			tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
			tess_reap_flush(s);
			reaped = true;
			goto again;
		}
		if (room <= 0) {
			tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
			return vmf_error(room ? room : -ENOSPC);
		}
	}
	ret = filemap_page_mkwrite(vmf);
	tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
	return ret;
}

static const struct vm_operations_struct tess_file_vm_ops = {
	.fault = tess_fault,
	.page_mkwrite = tess_page_mkwrite,
};

static int tess_mmap_prepare(struct vm_area_desc *desc)
{
	int err = generic_file_mmap_prepare(desc);

	if (!err)
		desc->vm_ops = &tess_file_vm_ops;
	return err;
}

/*
 * The write cache (§8.6, GPFS's highly available write cache): a piece of
 * a block an fsync logs in the journal instead of writing it home. Its
 * folio is taken for writeback (clean, so not written again meanwhile;
 * not dropped, so never read back from home before the piece is there)
 * and stays so until tess_piece_home has written it home, once the group
 * that logged it is durable. The home write is queued as soon as the
 * piece is logged and waits for that group itself: it never depends on
 * the fsync that logged it getting on (which may wait for tokens). It
 * waits off the worker: a commit may need older pieces home first, and
 * those need workers.
 */
/* struct tess_piece is declared near the top of this file. */

/* Pieces one fsync logs at most. */
#define TESS_WC_MAX 64
/* Dirty folios one fsync looks at for pieces. */
#define TESS_WC_SCAN (4 * TESS_WC_MAX)

/* A commit is done: look again. Under s->data_wq.lock. */
static int piece_wake(struct wait_queue_entry *we, unsigned int mode,
		      int flags, void *key)
{
	struct tess_piece *p = container_of(we, struct tess_piece, wait);

	if (atomic_read(&p->s->data_commits) != p->seen) {
		list_del_init(&we->entry);
		tess_queue_in(TESS_WORK_PIECE, &p->work, 0);
	}
	return 0;
}

static void tess_piece_home(struct work_struct *w)
{
	struct tess_piece *p = container_of(to_delayed_work(w),
					    struct tess_piece, work);
	struct tess_sb *s = p->s;
	struct folio *folios[TESS_WC_FOLIOS];
	u32 k, nf = p->n_folios;
	struct inode *inode = p->folios[0]->mapping->host;
	int r, err = 0;
	u32 step;

	/* No more wake-ups, nor one that came just now: `p` may go. */
	remove_wait_queue(&s->data_wq, &p->wait);
	INIT_LIST_HEAD(&p->wait.entry);
	cancel_delayed_work(&p->work);
	/* Its group durable first (the fsync's commit, or any other). */
	p->seen = atomic_read(&s->data_commits);
	tess_lock(s);
	r = tess_fs_piece_durable(s->fs, p->id);
	tess_unlock(s);
	step = tess_piece_step(r);
	if (step == TESS_PIECE_LEAVE) {
		/* A failed mount commits nothing any more: look now and then.
		 * The next run begins after this one, `p` stays till then. */
		trace_tessera_work(TESS_DID_LEAVE, TESS_WORK_PIECE, 0,
				   (unsigned long)w);
		tess_queue_in(TESS_WORK_PIECE, &p->work, HZ / 10);
		add_wait_queue(&s->data_wq, &p->wait);
		if (atomic_read(&s->data_commits) != p->seen)
			tess_queue_in(TESS_WORK_PIECE, &p->work, 0);
		return;
	}
	if (step == TESS_PIECE_LOST)
		err = r;	/* the mount failed: the replay writes it */
	else
		err = tess_loc_write_piece(s, &p->loc, p->buf, p->len);
	tess_wr_end(s, p->ep);
	tess_lock(s);
	if (err && step == TESS_PIECE_HOME) {
		/* Not home: the mount fails, the journal keeps it for the
		 * replay. */
		tess_fs_io_error(s->fs);
		tess_check_errors(s);
	} else if (!err) {
		tess_fs_data_retired(s->fs, p->id);
	}
	tess_unlock(s);
	atomic_dec(&s->data_pending);
	atomic_inc(&s->data_retires);
	for (k = 0; k < nf; k++) {
		folios[k] = p->folios[k];
		xa_erase(&TESS_I(inode)->pieces, folios[k]->index);
	}
	wake_up_all(&s->data_wq);
	if (err)
		mapping_set_error(inode->i_mapping, err);
	tess_buf_put(s, p->buf);
	kfree(p);
	/* Last: the inode, and the mount, may go once all folios end writeback. */
	for (k = 0; k < nf; k++)
		folio_end_writeback(folios[k]);
}

TESS_WORKER(piece_worker, tess_piece_home, TESS_WORK_PIECE)

/*
 * tess_fs_log_data until it is done, without waiting for a token: one the
 * node does not hold (as a whole operation would) is not waited for while
 * the folio is under writeback, the piece is written home as usual
 * instead (*id stays 0). Mount locked.
 */
static int tess_wc_log_once(struct tess_sb *s, u64 ino, u32 gen, loff_t pos,
			    void *buf, size_t len, struct tess_loc *loc,
			    u64 *id, u8 *new_block, u8 *zero_rest)
{
	int r, e, n = 0;

	for (;;) {
		r = tess_fs_log_data(s->fs, ino, gen, pos, buf, len, loc, id,
				     new_block, zero_rest);
		e = tess_drain(s);
		if (e)
			return e;
		if (r == TESS_NEED_IO && ++n < TESS_MAX_RETRIES)
			continue;
		if (r == TESS_NEED_COMMIT) {
			tess_commit_wait(s);
			continue;
		}
		if (r == TESS_NEED_DRAIN) {
			tess_data_drain(s);
			continue;
		}
		if (r == TESS_NEED_TOK || r == TESS_NEED_DISK || r == TESS_NEED_IO) {
			*id = 0;
			return 0;
		}
		return r;
	}
}

/*
 * Log a contiguous run of dirty folios `fv[0..nf)` inside one block (§8.6):
 * taken for writeback, logged as one piece and its home write queued; or
 * written home here via write_batch (unwritten block, snapshot CoW, token not
 * held, cache full). Returns whether the run was logged as a piece.
 */
static bool tess_wc_take(struct inode *inode, struct folio **fv, int nf,
			 int *errp)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct xarray *pieces = &TESS_I(inode)->pieces;
	u64 bs = s->block_size, sub = s->sub_size;
	loff_t pos, size;
	size_t span = 0, len, valid, off, cur;
	struct tess_piece *p = NULL;
	u8 new_blk = 0, zero_rest = 0;
	void *buf = NULL;
	int taken = 0, stored = 0, err = 0, k, i;

	for (k = 0; k < nf && k < TESS_WC_FOLIOS; k++) {
		if (folio_test_writeback(fv[k])) {
			struct tess_piece *old;
			bool is_piece;

			xa_lock(pieces);
			old = xa_load(pieces, fv[k]->index);
			is_piece = old && piece_has_folio(old, fv[k]);
			xa_unlock(pieces);
			if (is_piece)
				folio_wait_writeback(fv[k]);
		}
	}
	for (k = 0; k < nf && taken < TESS_WC_FOLIOS; k++) {
		folio_lock(fv[k]);
		if (fv[k]->mapping != inode->i_mapping ||
		    folio_test_writeback(fv[k]) ||
		    !folio_clear_dirty_for_io(fv[k])) {
			folio_unlock(fv[k]);
			break;
		}
		folio_start_writeback(fv[k]);
		folio_unlock(fv[k]);
		span += folio_size(fv[k]);
		taken++;
	}
	if (!taken)
		return false;
	pos = folio_pos(fv[0]);
	off = pos % bs;
	size = i_size_read(inode);
	if (pos >= size || READ_ONCE(TESS_I(inode)->dead)) {
		for (k = 0; k < taken; k++)
			folio_end_writeback(fv[k]);
		return false;
	}
	valid = min_t(u64, span, (u64)(size - pos));
	if (valid < span)
		len = sub ? round_up((u64)valid, sub) : span;
	else
		len = span;
	/*
	 * Stay inline for small files (in case size shrank after tess_wc_log),
	 * and require subblock alignment within the taken folio span.
	 */
	if ((pos == 0 && size <= TESS_INLINE_MAX) ||
	    !sub || (off & (sub - 1)) || len > span || (len & (sub - 1))) {
		buf = tess_buf_get(s);
		goto write;
	}
	tess_piece_wait_block(inode, pos / bs);
	tess_unw_tail_wait(inode, pos / bs);
	p = kzalloc(sizeof(*p), GFP_NOFS);
	buf = tess_buf_get(s);
	if (!p || !buf) {
		kfree(p);
		goto write;
	}
	p->n_folios = taken;
	for (k = 0; k < taken; k++) {
		p->folios[k] = fv[k];
		if (xa_err(xa_store(pieces, fv[k]->index, p, GFP_NOFS))) {
			for (i = 0; i < stored; i++)
				xa_erase(pieces, fv[i]->index);
			kfree(p);
			goto write;
		}
		stored++;
	}
	cur = 0;
	for (k = 0; k < taken && cur < valid; k++) {
		size_t fl = min_t(size_t, folio_size(fv[k]), valid - cur);

		memcpy_from_folio(buf + off + cur, fv[k], 0, fl);
		cur += fl;
	}
	/* Bytes past EOF go out as zeroes, as in write_batch. */
	if (len > valid)
		memset(buf + off + valid, 0, len - valid);
	tess_lock(s);
	err = tess_wc_log_once(s, inode->i_ino, inode->i_generation, pos,
			       buf + off, len, &p->loc, &p->id, &new_blk,
			       &zero_rest);
	if (!err && p->id) {
		if (new_blk)
			tess_statcache_invalidate(inode);
		tess_extcache_invalidate(inode);
		p->ep = tess_wr_begin(s);
		atomic_inc(&s->data_pending);
	}
	tess_unlock(s);
	if (err || !p->id) {
		for (k = 0; k < stored; k++)
			xa_erase(pieces, fv[k]->index);
		kfree(p);
		goto write;
	}
	tess_dirty_release_inode(inode, 1,
				 !mapping_tagged(inode->i_mapping,
						 PAGECACHE_TAG_DIRTY));
	if (new_blk) {
		xa_lock(pieces);
		WRITE_ONCE(p->new_block, true);
		xa_unlock(pieces);
	}
	if (zero_rest) {
		/* Newly allocated whole 64 KiB block: write zero-padded block. */
		if (off)
			memset(buf, 0, off);
		if (off + len < bs)
			memset(buf + off + len, 0, bs - (off + len));
		p->loc.off -= off;
		for (i = 0; i < 2; i++)
			if (p->loc.alt[i].disk)
				p->loc.alt[i].off -= off;
		p->len = bs;
	} else {
		if (off)
			memmove(buf, buf + off, len);
		p->len = len;
	}
	p->s = s;
	p->buf = buf;		/* back to the pool once home */
	INIT_DELAYED_WORK(&p->work, piece_worker);
	init_waitqueue_func_entry(&p->wait, piece_wake);
	INIT_LIST_HEAD(&p->wait.entry);
	tess_queue_in(TESS_WORK_PIECE, &p->work, 0);
	return true;
write:
	/* As writeback would: write_batch ends every folio's writeback. */
	if (buf) {
		err = write_batch(inode, fv, taken, buf);
		tess_buf_put(s, buf);
	} else {
		for (k = 0; k < taken; k++) {
			int werr = tess_write_folio(inode, fv[k]);

			if (werr) {
				mapping_set_error(inode->i_mapping, werr);
				if (!err)
					err = werr;
			}
			folio_end_writeback(fv[k]);
		}
	}
	if (err && !*errp)
		*errp = err;
	return false;
}

/*
 * Contiguous dirty runs in [start, end] of blocks with at most `wc` dirty
 * bytes, not whole blocks, become pieces (§8.6). Returns how many pieces were
 * logged; runs written home instead are done.
 */
static int tess_wc_log(struct inode *inode, loff_t start, loff_t end, u32 wc,
		       int *errp)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	pgoff_t index = start >> PAGE_SHIFT, last = end >> PAGE_SHIFT;
	u64 bs = s->block_size;
	struct folio_batch fbatch;
	struct folio **fv;
	int nf = 0, np = 0, i, j, k;

	fv = kmalloc_array(TESS_WC_SCAN, sizeof(*fv), GFP_NOFS);
	if (!fv)
		return 0;
	folio_batch_init(&fbatch);
	while (nf < TESS_WC_SCAN &&
	       filemap_get_folios_tag(inode->i_mapping, &index, last,
				      PAGECACHE_TAG_DIRTY, &fbatch)) {
		for (i = 0; i < folio_batch_count(&fbatch); i++) {
			if (nf == TESS_WC_SCAN)
				break;
			folio_get(fbatch.folios[i]);
			fv[nf++] = fbatch.folios[i];
		}
		folio_batch_release(&fbatch);
	}
	/* Runs of folios of one block: coalesce contiguous runs into one piece. */
	for (i = 0; i < nf; i = j) {
		u64 b = folio_pos(fv[i]) / bs, dirty = 0;
		bool contig = true;

		for (j = i; j < nf && folio_pos(fv[j]) / bs == b; j++) {
			if (j > i &&
			    folio_pos(fv[j]) !=
				    folio_pos(fv[j - 1]) + folio_size(fv[j - 1]))
				contig = false;
			dirty += folio_size(fv[j]);
		}
		if (b == 0 && i_size_read(inode) <= TESS_INLINE_MAX)
			continue;
		if (dirty > wc || dirty >= bs || np >= TESS_WC_MAX)
			continue;
		if (!contig || j - i > TESS_WC_FOLIOS)
			continue;
		if (tess_wc_take(inode, &fv[i], j - i, errp))
			np++;
	}
	for (k = 0; k < nf; k++)
		folio_put(fv[k]);
	kfree(fv);
	return np;
}

/*
 * file_write_and_wait_range without waiting for the folios under
 * writeback as pieces, this fsync's or an earlier one's (their writeback
 * ends when they are home; the commit below, or an earlier one, makes
 * them durable). A piece's folio dirty again is written by
 * filemap_fdatawrite_range only once that home write is done.
 */
static int tess_write_and_wait_but(struct file *file, loff_t start, loff_t end)
{
	struct address_space *mapping = file->f_mapping;
	struct xarray *pieces = &TESS_I(mapping->host)->pieces;
	pgoff_t index = start >> PAGE_SHIFT, last = end >> PAGE_SHIFT;
	struct folio_batch fbatch;
	int err, err2, i;

	err = filemap_fdatawrite_range(mapping, start, end);
	folio_batch_init(&fbatch);
	while (filemap_get_folios_tag(mapping, &index, last,
				      PAGECACHE_TAG_WRITEBACK, &fbatch)) {
		for (i = 0; i < folio_batch_count(&fbatch); i++) {
			struct folio *f = fbatch.folios[i];
			struct tess_piece *p;
			bool is_piece;

			xa_lock(pieces);
			p = xa_load(pieces, f->index);
			is_piece = p && piece_has_folio(p, f);
			xa_unlock(pieces);
			if (!is_piece)
				folio_wait_writeback(f);
		}
		folio_batch_release(&fbatch);
		cond_resched();
	}
	err2 = file_check_and_advance_wb_err(file);
	return err ? err : err2;
}

int tess_fsync(struct file *file, loff_t start, loff_t end,
	       int datasync)
{
	struct inode *inode = file_inode(file);
	struct tess_inode *ti = TESS_I(inode);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u32 wc = READ_ONCE(s->write_cache);
	bool pieces, need_flush, flushed_files = false;
	s64 fseq, prev;
	u32 meta;
	int err = 0;
	tess_fg_touch();

	/* Small pieces first: logged, durable with the commit below (or an
	 * earlier one), written home behind the fsync (§8.6). */
	if (wc)
		tess_wc_log(inode, start, end, wc, &err);
	if (err)
		return err;
	pieces = !xa_empty(&ti->pieces);
	atomic_inc(&s->ioend_sync_waiters);
	tess_ioend_kick(s, true);
	err = pieces ? tess_write_and_wait_but(file, start, end) :
		       file_write_and_wait_range(file, start, end);
	atomic_dec(&s->ioend_sync_waiters);
	if (err)
		return err;
	fseq = atomic64_read(&ti->fdata_seq);
	need_flush = fseq > atomic64_read(&ti->fdata_flushed);
	/* Its metanode mapped its blocks (§9.9): size and times go there,
	 * durably with the unwritten flags it cleared. Not its metanode any
	 * more, it committed them giving the token up; failing, it may have
	 * lost them. */
	meta = READ_ONCE(ti->fmeta);
	if (meta && READ_ONCE(s->file_ship) && S_ISREG(inode->i_mode) &&
	    (inode->i_nlink || READ_ONCE(ti->tmpfile)) &&
	    READ_ONCE(ti->size_valid)) {
		struct tess_attr a;

		if (need_flush) {
			err = tess_disks_flush_files(s);
			if (err)
				return err;
			need_flush = false;
		}
		err = tess_file_call(s, meta, TESS_DIROP_FSIZE, inode->i_ino,
				     inode->i_generation, 0, 0,
				     i_size_read(inode),
				     tess_tts(inode_get_mtime(inode)),
				     tess_tts(inode_get_ctime(inode)), true, &a);
		if (!err) {
			inode->i_blocks = a.blocks;
		} else {
			/* Size and times go here from now on (the inode
			 * writeback below takes the record token). */
			cmpxchg(&ti->fmeta, meta, 0);
			if (err != -EAGAIN)
				return -EIO;
		}
	}
	if (pieces) {
		/* Size and times into the commit below, without waiting for
		 * the inode's pages (sync_inode_metadata would wait for the
		 * pieces, whose home writes may wait for that commit). */
		struct writeback_control wbc = { .sync_mode = WB_SYNC_NONE };

		err = tess_write_inode(inode, &wbc);
	} else {
		err = sync_inode_metadata(inode, 1);
	}
	if (err)
		return err;
	/* The commit's I/O without the mount lock: its leading FlushFiles /
	 * FlushData covers non-piece file data written above without a
	 * duplicate flush before the commit; only when the commit did not
	 * flush file data (nothing dirty, or pieces only) do we flush here. */
	tess_lock(s);
	err = tess_commit_unlocked_flushed(s, false, &flushed_files);
	tess_unlock(s);
	if (!err && need_flush && !flushed_files)
		err = tess_disks_flush_files(s);
	if (!err) {
		prev = atomic64_read(&ti->fdata_flushed);
		while (prev < fseq &&
		       !atomic64_try_cmpxchg(&ti->fdata_flushed, &prev, fseq))
			;
	}
	/* Namespace operations this node shipped to metanodes (§9.8): the
	 * file's name may be one. */
	return err ? err : tess_dir_commit(s);
}

/*
 * fallocate (§7.5): preallocation (zeroed blocks), PUNCH_HOLE and
 * ZERO_RANGE. Dirty data of a punched range is written back first; the
 * core frees whole blocks and zeroes the covered parts of partial ones on
 * disk, then the page cache of the range is dropped.
 */
/*
 * Run the shift recorded in `ino` to its end (§10.5), a few blocks per
 * transaction; each step records its progress in the inode, so a crash
 * leaves it to tess_finish_shifts at the next mount.
 */
static int tess_shift_run(struct tess_sb *s, u64 ino)
{
	bool done = false;
	int err = 0;

	while (!err && !done) {
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (err)
			break;
		err = TESS_RUN(s, tess_fs_shift_step(s->fs, ino, TESS_RANGE_CHUNK,
						     &done));
		tess_obj_gone_ino(s, ino);
		tess_meta_end(s);
		cond_resched();
	}
	return err;
}

/*
 * FALLOC_FL_COLLAPSE_RANGE / INSERT_RANGE (§10.5): whole blocks only. The
 * blocks past the range move by its length (their pointers, not their
 * data). Called with the range token in XW, the inode locked and the
 * mapping's invalidate lock held.
 */
static int tess_shift_range(struct inode *inode, int mode, loff_t off,
			    loff_t len)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size;
	loff_t size = i_size_read(inode), nsize;
	struct tess_setattr sa = { .expected_gen = inode->i_generation };
	struct tess_attr a;
	bool collapse = mode & FALLOC_FL_COLLAPSE_RANGE;
	int err;

	if (off % bs || len % bs || !len)
		return -EINVAL;
	if (collapse ? off + len >= size : off >= size)
		return -EINVAL;
	if (!collapse && (len > inode->i_sb->s_maxbytes ||
			  size > inode->i_sb->s_maxbytes - len))
		return -EFBIG;
	tess_ioend_kick(s, true);
	err = filemap_write_and_wait_range(inode->i_mapping, off, LLONG_MAX);
	if (err)
		return err;
	truncate_pagecache(inode, off);
	/* The inode's size must be on record before the shift changes it. */
	err = write_inode_now(inode, 1);
	if (err)
		return err;
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_shift_begin(s->fs, inode->i_ino, collapse,
					      off / bs, len / bs));
	tess_meta_end(s);
	tess_extcache_invalidate(inode);
	if (!err)
		err = tess_shift_run(s, inode->i_ino);
	tess_extcache_invalidate(inode);
	if (err)
		return err;
	nsize = collapse ? size - len : size + len;
	sa.valid = TESS_SET_MTIME | TESS_SET_CTIME;
	{
		struct timespec64 now = inode_set_ctime_current(inode);

		sa.mtime.sec = now.tv_sec;
		sa.mtime.nsec = now.tv_nsec;
		sa.ctime = sa.mtime;
	}
	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op)
			return -ENOMEM;
		err = tess_meta_begin_concurrent(s, TESS_MODE_XW, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_setattr_c(s->fs, op,
							   inode->i_ino, &sa,
							   tess_now(), &a),
					 tess_fs_setattr(s->fs, inode->i_ino,
							 &sa, tess_now(), &a));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (err)
		return err;
	i_size_write(inode, nsize);
	inode_set_mtime_to_ts(inode, inode_get_ctime(inode));
	tess_inode_set_attr(inode, &a);
	return 0;
}

/*
 * Finish the collapse and insert ranges a crash left unfinished (§10.5),
 * at mount, under each file's range token.
 */
void tess_finish_shifts(struct tess_sb *s)
{
	u64 v[16], from = 0, next = 0;
	u8 done = 0;
	u32 n, i;
	int err;

	do {
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			break;
		err = TESS_RUN(s, tess_fs_shifts(s->fs, from, &next, &done, v,
						 ARRAY_SIZE(v), &n));
		tess_meta_end(s);
		for (i = 0; !err && i < n; i++) {
			err = tess_pin_held(s, TESS_KEY_RANGE, v[i], TESS_MODE_XW,
					    true);
			if (err)
				break;
			err = tess_shift_run(s, v[i]);
			tess_tok_put_mode(s, TESS_KEY_RANGE, v[i], TESS_MODE_XW);
			if (!err)
				pr_info("tessera: finished the collapse/insert range of inode %llu\n",
					v[i]);
		}
		from = next;
	} while (!err && !done);
	if (err)
		pr_warn("tessera: finishing collapse/insert ranges: %d\n", err);
}

static long tess_fallocate(struct file *file, int mode, loff_t off,
			   loff_t len)
{
	struct inode *inode = file_inode(file);
	struct address_space *mapping = inode->i_mapping;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size, b, last, n;
	loff_t end, pos, next;
	bool reaped = false, synced_dirty = false;
	int err;

	if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE |
		     FALLOC_FL_ZERO_RANGE | FALLOC_FL_COLLAPSE_RANGE |
		     FALLOC_FL_INSERT_RANGE))
		return -EOPNOTSUPP;
	if ((mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)) &&
	    (mode & ~(FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)))
		return -EINVAL;
	if (!S_ISREG(inode->i_mode))
		return -ENODEV;
	if (check_add_overflow(off, len, &end) || end > inode->i_sb->s_maxbytes)
		return -EFBIG;
	/* RLIMIT_FSIZE (SIGXFSZ) when the size would grow. */
	if (!(mode & (FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE |
		      FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE))) {
		err = inode_newsize_ok(inode, end);
		if (err)
			return err;
	}
again:
	err = range_get(inode, TESS_MODE_XW);
	if (err)
		return err;
	inode_lock(inode);
	inode_dio_wait(inode);
	err = file_modified(file);
	if (err)
		goto out;
	filemap_invalidate_lock(mapping);
	tess_unw_tail_wait_any(inode);
	if (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)) {
		if (mode & FALLOC_FL_INSERT_RANGE) {
			err = inode_newsize_ok(inode, i_size_read(inode) + len);
			if (err)
				goto unlock;
		}
		err = tess_shift_range(inode, mode, off, len);
		goto unlock;
	}
	if (!(mode & FALLOC_FL_PUNCH_HOLE)) {
		struct tess_statfs st;
		u64 need_blks, have_blks;

		last = DIV_ROUND_UP(end, bs);
		need_blks = last - off / bs;
		have_blks = inode->i_blocks >> (inode->i_blkbits - 9);

		/*
		 * Check free space before mutating blocks (including
		 * FALLOC_FL_ZERO_RANGE punch) so a reap retry never leaves
		 * partial mutations behind or double-punches across a lock
		 * drop. Never wait on the orphan reaper while holding
		 * Range(XW) or inode_lock (§9.5, §10.4).
		 */
		tess_lock(s);
		err = tess_fs_statfs(s->fs, &st);
		tess_unlock(s);
		if (!err && need_blks > st.free_blocks + have_blks) {
			if (!synced_dirty && tess_dirty_used_any(s)) {
				filemap_invalidate_unlock(mapping);
				inode_unlock(inode);
				tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
				tess_flush_dirty_sb(inode->i_sb);
				synced_dirty = true;
				goto again;
			}
			if (tess_reap_unpin(tess_reap_pending(s), reaped)) {
				filemap_invalidate_unlock(mapping);
				inode_unlock(inode);
				tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
				tess_reap_flush(s);
				reaped = true;
				goto again;
			}
			err = -ENOSPC;
		}
		if (err)
			goto unlock;
	}
	if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) {
		err = filemap_write_and_wait_range(mapping, off, end - 1);
		for (pos = off; !err && pos < end; pos = next) {
			next = min_t(loff_t, end,
				     round_down(pos, bs) + TESS_RANGE_CHUNK * bs);
			err = tess_meta_begin(s, TESS_MODE_XW);
			if (err)
				break;
			err = TESS_RUN(s, tess_fs_punch(s->fs, inode->i_ino,
							inode->i_generation,
							pos, next - pos));
			tess_meta_end(s);
			tess_extcache_invalidate(inode);
		}
		truncate_pagecache_range(inode, off, end - 1);
	}
	if (!err && !(mode & FALLOC_FL_PUNCH_HOLE)) {
		for (b = off / bs; !err && b < last; b += n) {
			n = min_t(u64, last - b, TESS_RANGE_CHUNK);
			err = tess_meta_begin(s, TESS_MODE_XW);
			if (err)
				break;
			err = TESS_RUN(s, tess_fs_alloc_range(s->fs, inode->i_ino,
							      b, n));
			tess_meta_end(s);
			tess_extcache_invalidate(inode);
		}
		if (!err && !(mode & FALLOC_FL_KEEP_SIZE) &&
		    end > i_size_read(inode))
			i_size_write(inode, end);
	}
unlock:
	tess_statcache_invalidate(inode);
	tess_extcache_invalidate(inode);
	filemap_invalidate_unlock(mapping);
	mark_inode_dirty(inode);
out:
	inode_unlock(inode);
	tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
	return err;
}

/* SEEK_DATA / SEEK_HOLE over the block map (dirty data written first). */
static loff_t tess_llseek(struct file *file, loff_t offset, int whence)
{
	struct inode *inode = file->f_mapping->host;
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size, b = 0;
	loff_t size, pos;
	int err;

	if (whence != SEEK_DATA && whence != SEEK_HOLE)
		return generic_file_llseek(file, offset, whence);
	err = range_get(inode, TESS_MODE_RO);
	if (err)
		return err;
	inode_lock_shared(inode);
	size = i_size_read(inode);
	if (offset < 0 || offset >= size) {
		err = -ENXIO;
		goto out;
	}
	err = filemap_write_and_wait(inode->i_mapping);
	if (err)
		goto out;
	{
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
			goto out;
		}
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_seek_block_c(s->fs, op,
							      inode->i_ino,
							      offset / bs,
							      whence == SEEK_DATA,
							      &b),
					 tess_fs_seek_block(s->fs, inode->i_ino,
							    offset / bs,
							    whence == SEEK_DATA,
							    &b));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
	}
	if (err)
		goto out;
	pos = max_t(loff_t, offset, b * bs);
	if (whence == SEEK_DATA && pos >= size)
		err = -ENXIO;
	else
		pos = min(pos, size);
out:
	inode_unlock_shared(inode);
	tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
	if (err)
		return err;
	return vfs_setpos(file, pos, inode->i_sb->s_maxbytes);
}

#define TESS_FIEMAP_BATCH 16

/* fiemap: mapped blocks, merged where contiguous on one disk. */
int tess_fiemap(struct inode *inode, struct fiemap_extent_info *fi, u64 start,
		u64 len)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_extent *ex;
	u64 bs = s->block_size, b, end;
	u32 i, n = 0;
	int err;

	err = fiemap_prep(inode, fi, start, &len, 0);
	if (err)
		return err;
	ex = kmalloc_array(TESS_FIEMAP_BATCH, sizeof(*ex), GFP_KERNEL);
	if (!ex)
		return -ENOMEM;
	err = range_get(inode, TESS_MODE_RO);
	if (err)
		goto free;
	inode_lock_shared(inode);
	err = filemap_write_and_wait(inode->i_mapping);
	end = start + len;
	for (b = start / bs; !err && b * bs < end;) {
		struct tess_op *op = tess_op_new(inode->i_ino);
		unsigned int nofs;

		if (!op) {
			err = -ENOMEM;
			break;
		}
		err = tess_meta_begin_concurrent(s, TESS_MODE_RO, &nofs);
		if (!err) {
			err = TESS_RUN_C(s, op, nofs,
					 tess_fs_extents_c(s->fs, op,
							   inode->i_ino, b, ex,
							   TESS_FIEMAP_BATCH,
							   &n),
					 tess_fs_extents(s->fs, inode->i_ino, b,
							 ex, TESS_FIEMAP_BATCH,
							 &n));
			tess_meta_end_concurrent(s, nofs);
		}
		tess_op_free(op);
		if (err || !n)
			break;
		for (i = 0; i < n && !err; i++) {
			u64 l = ex[i].logical * bs;
			u64 phys = ex[i].inline_data ? 0 :
				   ((u64)ex[i].disk << 48 | ex[i].off);
			u32 fl = 0;

			if (l >= end)
				goto done;
			/* The last extent of the file. */
			if (n < TESS_FIEMAP_BATCH && i == n - 1)
				fl = FIEMAP_EXTENT_LAST;
			if (ex[i].unwritten)
				fl |= FIEMAP_EXTENT_UNWRITTEN;
			if (ex[i].inline_data)
				fl |= FIEMAP_EXTENT_DATA_INLINE |
				      FIEMAP_EXTENT_NOT_ALIGNED;
			/* Physical address: disk << 48 | byte offset
			 * (§10.5). */
			err = fiemap_fill_next_extent(fi, l, phys, ex[i].len,
						      fl);
			if (err == 1) {
				err = 0;
				goto done;
			}
		}
		if (ex[n - 1].inline_data)
			break;
		b = ex[n - 1].logical + DIV_ROUND_UP(ex[n - 1].len, bs);
	}
done:
	inode_unlock_shared(inode);
	tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
free:
	kfree(ex);
	return err < 0 ? err : 0;
}

/*
 * FIBMAP: the "physical block" of logical block `block` (in i_blkbits
 * units), from the fiemap address disk << 48 | byte offset; 0 for a hole
 * or a preallocated block (it reads as zeroes).
 */
static sector_t tess_bmap(struct address_space *mapping, sector_t block)
{
	struct inode *inode = mapping->host;
	loff_t pos = (loff_t)block << inode->i_blkbits;
	struct tess_loc l = {};

	if (pos >= i_size_read(inode) || range_get(inode, TESS_MODE_RO))
		return 0;
	if (filemap_write_and_wait(mapping) || tess_map(inode, pos, false, &l, NULL))
		l.disk = 0;
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	if (!l.disk)
		return 0;
	/*
	 * FIBMAP's block number is an int: report the block on its disk
	 * (meaningless across disks, as FIBMAP on any multi-device file
	 * system), never 0, which means a hole.
	 */
	return clamp_t(u64, l.off >> inode->i_blkbits, 1, INT_MAX);
}

const struct address_space_operations tess_aops = {
	.bmap = tess_bmap,
	.read_folio = tess_read_folio,
	.readahead = tess_readahead,
	.writepages = tess_writepages,
	.dirty_folio = filemap_dirty_folio,
	.write_begin = tess_write_begin,
	.write_end = tess_write_end,
	.migrate_folio = filemap_migrate_folio,
};

/*
 * Opening pins the file's Open token in RO until the release: a node
 * that unlinks the last name frees the file only when no node has it
 * open (§10.3); the last node to close it does otherwise.
 */
static int tess_file_open(struct inode *inode, struct file *file)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	struct tess_file *tf;
	int err;

	file->f_mode |= FMODE_CAN_ODIRECT;
	err = generic_file_open(inode, file);
	if (err)
		return err;
	tf = kzalloc(sizeof(*tf), GFP_KERNEL);
	if (!tf)
		return -ENOMEM;
	spin_lock_init(&tf->pat.lock);
	/* Snapshot files are never freed: no Open token. */
	if (tess_is_snap_ino(inode->i_ino)) {
		atomic_inc(&ti->opens);
		goto opened;
	}
	spin_lock(&ti->open_lock);
	if (READ_ONCE(ti->dead)) {
		spin_unlock(&ti->open_lock);
		kfree(tf);
		return -ESTALE;
	}
	if (ti->open_cached && !READ_ONCE(s->expelled) &&
	    !READ_ONCE(s->withdrawn)) {
		atomic_inc(&ti->opens);
		spin_unlock(&ti->open_lock);
		goto opened;
	}
	spin_unlock(&ti->open_lock);
	{
		struct dentry *parent = dget_parent(file_dentry(file));
		u64 dir_ino = d_inode(parent) ? d_inode(parent)->i_ino : 0;

		dput(parent);
		err = tess_pin_open(s, dir_ino, inode->i_ino,
				    !(file->f_mode & FMODE_WRITE));
	}
	if (err) {
		kfree(tf);
		return err;
	}
	{
		bool unpin_dup = false, dead = false;

		spin_lock(&s->open_cached_lock);
		spin_lock(&ti->open_lock);
		if (READ_ONCE(ti->dead)) {
			dead = true;
		} else if (!ti->open_cached) {
			ti->open_cached = true;
			hash_add(s->open_cached, &ti->open_node, inode->i_ino);
			atomic_inc(&ti->opens);
		} else {
			atomic_inc(&ti->opens);
			unpin_dup = true;
		}
		spin_unlock(&ti->open_lock);
		spin_unlock(&s->open_cached_lock);
		if (dead) {
			tess_tok_unpin_key(s, TESS_KEY_OPEN, inode->i_ino);
			kfree(tf);
			return -ESTALE;
		}
		if (unpin_dup)
			tess_tok_unpin_key(s, TESS_KEY_OPEN, inode->i_ino);
	}
opened:
	file->private_data = tf;
	/* Open while its unlink ran elsewhere: its last close here frees
	 * it, not the metanode (tess_mark_freed). */
	smp_mb__after_atomic();
	if (READ_ONCE(ti->freed))
		WRITE_ONCE(ti->freed, false);
	return 0;
}

/*
 * The last close on this node of a file unlinked elsewhere: drop the
 * stale link count, so the dentry goes (tess_dops.d_delete) and
 * evict_inode frees the file unless another node still has it open.
 * Unlinked elsewhere, a node tried to free it, asking for its Open token
 * in XW while it was open here (tess_flock_revoke noted it): only then is
 * the link count read again, not at every close (each read would take
 * the inode record back from the node that created the file, §9.8).
 * Linked files with no pending revoke retain one shared Open(RO) pin on
 * the VFS inode across closes (§11.2).
 */
static int tess_file_release(struct inode *inode, struct file *file)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_inode *ti = TESS_I(inode);
	bool drop_pin = false, wanted = false;

	kfree(file->private_data);
	file->private_data = NULL;
	if (tess_is_snap_ino(inode->i_ino)) {
		atomic_dec(&ti->opens);
		return 0;
	}
	spin_lock(&ti->open_lock);
	if (atomic_dec_and_test(&ti->opens) &&
	    (!inode->i_nlink || READ_ONCE(ti->open_wanted) ||
	     !xa_empty(&s->open_wanted) ||
	     READ_ONCE(s->expelled) || READ_ONCE(s->withdrawn)))
		drop_pin = ti->open_cached;
	spin_unlock(&ti->open_lock);
	if (drop_pin) {
		bool unpinned = false;

		spin_lock(&s->open_cached_lock);
		spin_lock(&ti->open_lock);
		if (!atomic_read(&ti->opens) && ti->open_cached) {
			ti->open_cached = false;
			wanted = ti->open_wanted;
			ti->open_wanted = false;
			hash_del(&ti->open_node);
			unpinned = true;
		}
		spin_unlock(&ti->open_lock);
		spin_unlock(&s->open_cached_lock);
		if (unpinned) {
			tess_tok_unpin_key(s, TESS_KEY_OPEN, inode->i_ino);
			if (xa_erase(&s->open_wanted, inode->i_ino) != NULL)
				wanted = true;
		}
	}
	if (wanted && inode->i_nlink && !READ_ONCE(s->expelled) &&
	    tess_refresh(inode) == -ESTALE)
		clear_nlink(inode);
	return 0;
}

/* Blocks a file's move maps at once (4 MiB of 64 KiB blocks), and the
 * most one copy I/O of them carries (1 MiB). */
#define TESS_MIGRATE_BATCH 64
#define TESS_MOVE_MERGE 16

/* A batch of a file's move: the reads, then the writes, of its runs of
 * items (one I/O each); one buffer block per item. */
struct tess_move_batch {
	struct tess_rw rd[TESS_MIGRATE_BATCH];
	struct tess_rw wr[TESS_MIGRATE_BATCH];
};

/* Item `b` continues the run ending at item `a` (one read, one write). */
static bool move_follows(const struct tess_migrate *a,
			 const struct tess_migrate *b, u64 bs)
{
	return b->how != TESS_MOVE_LOST && a->len == bs && b->len == bs &&
	       a->from_disk == b->from_disk &&
	       a->from_off + bs == b->from_off && a->to_disk == b->to_disk &&
	       a->to_off + bs == b->to_off;
}

/*
 * Copy the `n` items of `v` (TESS_MIGRATE_BATCH at most) and make the
 * copies durable. GPFS restripes with many block copies in flight per
 * node; one block read and written at a time, a repair ran at 28 MiB/s
 * on disks that take 150. Items next to each other on both sides go as
 * one I/O; the batch's reads go at once (from where each item says: a
 * repair reads another copy of the block), then its writes.
 */
static int move_copy(struct tess_sb *s, u64 ino,
		     const struct tess_migrate *v, u32 n, u8 *buf,
		     size_t *copied, u64 *start_ns)
{
	struct tess_move_batch *b;
	u64 bs = s->block_size;
	u32 i, j, nr = 0, disks[TESS_MIGRATE_BATCH], nd = 0;
	size_t bytes = 0;
	int err;

	*copied = 0;
	*start_ns = ktime_get_ns();
	b = kvzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	for (i = 0; i < n; i++) {
		struct tess_rw *r = nr ? &b->rd[nr - 1] : NULL;
		size_t ilen = v[i].len ? v[i].len : bs;

		/* No good copy left (a lost disk removed): a hole. */
		if (v[i].how == TESS_MOVE_LOST) {
			pr_warn("tessera: inode %llu block %llu: no good copy left, lost (now a hole)\n",
				ino, v[i].logical);
			continue;
		}
		if (r && r->buf + r->len == buf + i * bs &&
		    r->len < TESS_MOVE_MERGE * bs &&
		    move_follows(&v[i - 1], &v[i], bs)) {
			r->len += bs;
			b->wr[nr - 1].len += bs;
		} else {
			b->rd[nr] = (struct tess_rw){
				.l = { .disk = v[i].from_disk, .len = ilen,
				       .off = v[i].from_off },
				.buf = buf + i * bs, .len = ilen };
			b->wr[nr] = (struct tess_rw){
				.l = { .disk = v[i].to_disk, .len = ilen,
				       .off = v[i].to_off },
				.buf = buf + i * bs, .len = ilen, .write = true,
				.cls = TESS_W_FILE };
			nr++;
		}
		bytes += ilen;
		for (j = 0; j < nd && disks[j] != v[i].to_disk; j++)
			;
		if (j == nd)
			disks[nd++] = v[i].to_disk;
	}
	err = tess_rw_many(s, b->rd, nr);
	if (!err)
		err = tess_rw_many(s, b->wr, nr);
	/* The copies are durable before anything points at them. */
	for (j = 0; !err && j < nd; j++)
		err = tess_disk_flush(s, disks[j]);
	if (!err)
		*copied = bytes;
	kvfree(b);
	return err;
}

static int tess_move_compact_inline(struct tess_sb *s, struct inode *inode,
				    u8 *buf, u64 *moved, bool *done)
{
	loff_t size = i_size_read(inode);
	size_t ilen = 0;
	bool is_inl = false;
	u8 did = 0;
	int err;

	*done = false;
	if (size > TESS_INLINE_MAX)
		return 0;
	err = tess_try_read_inline(inode, buf, 0, &ilen, &is_inl);
	if (err || is_inl) {
		*done = is_inl;
		return err;
	}
	if (size > 0) {
		struct tess_loc l = {};

		err = tess_map(inode, 0, false, &l, NULL);
		if (err)
			return err;
		if (!l.disk) {
			memset(buf, 0, size);
		} else {
			size_t rlen = round_up((size_t)size, TESS_DIO_ALIGN);
			size_t io_len = min_t(size_t, rlen, l.len);

			tess_piece_wait_block(inode, 0);
			err = tess_loc_rw(s, &l, buf, io_len, false);
			if (err)
				return err;
			if (io_len < (size_t)size)
				memset(buf + io_len, 0, (size_t)size - io_len);
		}
	}
	err = tess_meta_begin(s, TESS_MODE_XW);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_compact_inline(s->fs, inode->i_ino, buf, size,
						 tess_now(), &did));
	tess_meta_end(s);
	if (!err && did) {
		tess_statcache_invalidate(inode);
		tess_extcache_invalidate(inode);
		invalidate_inode_pages2(inode->i_mapping);
		*moved += 1;
		*done = true;
	}
	return err;
}

/*
 * Move a regular file's data blocks (§17.3, §18.2): `kind`/`arg` as a
 * JobStep (pool migration, emptying a disk, restripe). Under the file's
 * range token in XW with its dirty pages written back, blocks are copied
 * in batches, made durable, then switched over in the block map.
 */
/* Logical blocks scanned per move_alloc window (matches Fs::move_alloc). */
#define TESS_MOVE_WIN 2048ULL

int tess_move(struct inode *inode, u32 kind, u32 arg, u64 *moved)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	struct tess_migrate *v;
	u64 bs = s->block_size, first = 0, next;
	void *buf;
	bool more = true;
	u32 n;
	int err = 0;

	if (!S_ISREG(inode->i_mode))
		return -EINVAL;
	v = kcalloc(TESS_MIGRATE_BATCH, sizeof(*v), GFP_KERNEL);
	buf = kvmalloc(TESS_MIGRATE_BATCH * bs, GFP_KERNEL);
	if (!v || !buf) {
		err = -ENOMEM;
		goto free;
	}
	if ((kind == TESS_JOB_RESTRIPE || kind == TESS_JOB_MIGRATE) &&
	    i_size_read(inode) <= TESS_INLINE_MAX) {
		bool inline_done = false;

		err = range_get(inode, TESS_MODE_XW);
		if (err)
			goto free;
		inode_lock(inode);
		inode_dio_wait(inode);
		filemap_invalidate_lock(inode->i_mapping);
		err = filemap_write_and_wait(inode->i_mapping);
		if (!err)
			err = tess_move_compact_inline(s, inode, buf, moved,
						       &inline_done);
		filemap_invalidate_unlock(inode->i_mapping);
		inode_unlock(inode);
		tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
		if (err || inline_done)
			goto done;
	}
	while (!err && more) {
		u64 max_blk = div64_u64(U64_MAX, bs);
		u64 rstart, rend, start_ns = 0;
		size_t copied = 0;
		loff_t lo, hi;

		if (fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}
		if (first > max_blk)
			break;
		rstart = first * bs;
		rend = first + TESS_MOVE_WIN > max_blk ?
			U64_MAX : (first + TESS_MOVE_WIN) * bs;
		err = range_get_bytes(inode, TESS_MODE_XW, rstart, rend);
		if (err)
			break;
		inode_lock(inode);
		inode_dio_wait(inode);
		filemap_invalidate_lock(inode->i_mapping);
		lo = min_t(u64, rstart, LLONG_MAX);
		hi = min_t(u64, rend, LLONG_MAX) - 1;
		if (lo <= hi)
			err = filemap_write_and_wait_range(inode->i_mapping,
							   lo, hi);
		if (!err) {
			err = tess_meta_begin(s, TESS_MODE_XW);
			if (!err) {
				err = TESS_RUN(s, tess_fs_move_alloc(s->fs,
								     inode->i_ino,
								     first,
								     kind, arg, v,
								     TESS_MIGRATE_BATCH,
								     &n, &next,
								     &more));
				tess_meta_end(s);
			}
		}
		if (!err && n) {
			err = move_copy(s, inode->i_ino, v, n, buf, &copied,
					&start_ns);
			if (!err) {
				err = tess_meta_begin(s, TESS_MODE_XW);
				if (!err) {
					err = TESS_RUN(s, tess_fs_move_switch(
							      s->fs,
							      inode->i_ino,
							      kind == TESS_JOB_MIGRATE && more ?
								      TESS_JOB_RESTRIPE : kind,
							      arg, v, n));
					tess_meta_end(s);
					tess_extcache_invalidate(inode);
				}
			} else if (!tess_meta_begin(s, TESS_MODE_XW)) {
				TESS_RUN(s, tess_fs_move_abort(s->fs,
							       inode->i_ino,
							       v, n));
				tess_meta_end(s);
			}
			if (!err)
				*moved += n;
		}
		filemap_invalidate_unlock(inode->i_mapping);
		inode_unlock(inode);
		range_put_bytes(inode, TESS_MODE_XW, rstart, rend);
		if (!err && copied)
			err = tess_job_throttle(copied, start_ns);
		first = next;
		cond_resched();
	}
	if (!err && kind == TESS_JOB_MIGRATE) {
		/* Nothing left outside the pool: it becomes the file's. */
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(s, tess_fs_move_switch(s->fs,
							      inode->i_ino,
							      kind, arg, v, 0));
			tess_meta_end(s);
			tess_extcache_invalidate(inode);
		}
	}
done:
	if (!err)
		err = tess_refresh(inode);
free:
	kvfree(buf);
	kfree(v);
	return err;
}

/*
 * Relocate snapshot-only (or non-regular live with regular snapshot versions)
 * data blocks of `ino` off disk `victim` during `TESS_JOB_EMPTY_DISK` (§18.3).
 */
static int tess_move_snap_ino(struct tess_sb *s, u64 ino, u32 victim,
			      u64 *moved)
{
	struct tess_migrate *v;
	u64 bs = s->block_size, first = 0, next;
	void *buf = NULL;
	bool more = true;
	u32 n;
	int err = 0;

	v = kcalloc(TESS_MIGRATE_BATCH, sizeof(*v), GFP_KERNEL);
	if (!v)
		return -ENOMEM;
	while (!err && more) {
		size_t copied = 0;
		u64 start_ns = 0;

		if (fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}
		n = 0;
		next = first;
		err = tess_meta_begin(s, TESS_MODE_XW);
		if (!err) {
			err = TESS_RUN(s, tess_fs_move_alloc(s->fs, ino, first,
							     TESS_JOB_EMPTY_DISK,
							     victim, v,
							     TESS_MIGRATE_BATCH,
							     &n, &next, &more));
			tess_meta_end(s);
		}
		if (!err && n) {
			if (!buf) {
				buf = kvmalloc(TESS_MIGRATE_BATCH * bs,
					       GFP_KERNEL);
				if (!buf) {
					err = -ENOMEM;
					if (!tess_meta_begin(s, TESS_MODE_XW)) {
						TESS_RUN(s, tess_fs_move_abort(
								s->fs, ino,
								v, n));
						tess_meta_end(s);
					}
					break;
				}
			}
			err = move_copy(s, ino, v, n, buf, &copied, &start_ns);
			if (!err) {
				err = tess_meta_begin(s, TESS_MODE_XW);
				if (!err) {
					err = TESS_RUN(s, tess_fs_move_switch(
							      s->fs, ino,
							      TESS_JOB_EMPTY_DISK,
							      victim, v, n));
					tess_meta_end(s);
				}
			} else if (!tess_meta_begin(s, TESS_MODE_XW)) {
				TESS_RUN(s, tess_fs_move_abort(s->fs, ino,
							       v, n));
				tess_meta_end(s);
			}
			if (!err)
				*moved += n;
		}
		if (!err && copied)
			err = tess_job_throttle(copied, start_ns);
		first = next;
		cond_resched();
	}
	kvfree(buf);
	kfree(v);
	return err;
}

int tess_migrate(struct inode *inode, u32 pool, u64 *moved)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	int err = tess_move(inode, TESS_JOB_MIGRATE, pool, moved);

	if (!err && *moved) {
		tess_lock(s);
		err = tess_commit_unlocked(s, false);
		tess_unlock(s);
		if (!err)
			tess_alloc_sync(s, false);
	}
	return err;
}

#define TESS_JOB_BATCH 64
#define TESS_JOB_WORKERS_MAX 64

/*
 * Files of a job chunk gathered (TESS_JOB_BATCH at most) and moved by
 * tess_job_workers workers, each taking the next one as soon as it is done
 * with one (§18.2). Moved in turns of `workers` files, a turn waited for
 * its slowest file, its writer's revoke and commit, and the other workers
 * idled meanwhile.
 */
struct tess_job_files {
	struct inode *inode[TESS_JOB_BATCH];
	u64 moved[TESS_JOB_BATCH];
	atomic_t next;
	u32 n, kind, arg;
};

static int job_move_worker(void *arg, int w)
{
	struct tess_job_files *f = arg;
	int err = 0;

	for (;;) {
		int i = atomic_inc_return(&f->next) - 1;
		int e;

		if (i >= (int)f->n)
			return err;
		e = tess_move(f->inode[i], f->kind, f->arg, &f->moved[i]);
		if (e && e != -ESTALE && !err)
			err = e;
	}
}

/* Move the files gathered in `f` with `workers` workers; drop them. */
static int job_move_files(struct tess_job_files *f, u32 workers, u64 *moved)
{
	int err;
	u32 i;

	atomic_set(&f->next, 0);
	err = tess_parallel(tm.job_wq, min(workers, f->n), job_move_worker, f);
	for (i = 0; i < f->n; i++) {
		*moved += f->moved[i];
		f->moved[i] = 0;
		iput(f->inode[i]);
	}
	f->n = 0;
	return err;
}

/* Inodes of a repair's scope whose tokens are fetched ahead of its steps
 * (§18.2). */
#define TESS_REPAIR_AHEAD 16

struct tess_job_ahead {
	struct tess_sb *s;
	u64 ino[TESS_REPAIR_AHEAD];
};

/*
 * Fetch the object and record tokens of an inode a repair visits next:
 * its step finds them held, unless a revoke took them back meanwhile and
 * the step fetches them again. Taken and released at once (one pin at a
 * time, so pins form no cycle); a failure is the step's to see.
 */
static int job_ahead_one(void *arg, int i)
{
	struct tess_job_ahead *a = arg;
	struct tess_sb *s = a->s;
	u64 ino = a->ino[i], unit = 0;
	u32 held;

	if (!tess_tok_get(s, TESS_KEY_INOOBJ, ino, TESS_MODE_RO))
		tess_tok_put(s, TESS_KEY_INOOBJ, ino);
	held = tess_tok_rec_key(s, ino, &unit);
	if (held < TESS_MODE_RO &&
	    !tess_tok_get(s, TESS_KEY_INOREC, unit, TESS_MODE_RO))
		tess_tok_put(s, TESS_KEY_INOREC, unit);
	return 0;
}

/*
 * Fetch ahead the tokens of the scope's next inodes from `from` (below
 * `to`), all at once: a step costs a token round trip, and its holder's
 * commit when another node was writing the inode (about 20 ms under
 * load), one after another; fetched together, the holders' commits
 * overlap. Returns where the next fetch starts (U64_MAX: none left).
 */
static u64 job_fetch_ahead(struct tess_sb *s, struct tess_job_ahead *a,
			   u32 disk, u64 from, u64 to)
{
	u64 next = U64_MAX;
	u32 n = 0;
	int err;

	if (from >= to || tess_meta_begin(s, TESS_MODE_RO))
		return U64_MAX;
	err = TESS_RUN(s, tess_fs_repair_inodes_from(s->fs, disk, from, to,
						     a->ino, TESS_REPAIR_AHEAD,
						     &n, &next));
	tess_meta_end(s);
	if (err)
		return U64_MAX;
	if (n)
		tess_parallel(tm.job_wq, n, job_ahead_one, a);
	return next;
}

#define TESS_TRIM_BATCH 64
#define TESS_TRIM_MAX_BLOCKS 4096	/* 256 MiB per region-pin batch (§18.2) */

/*
 * One chunk of a cluster space reclamation job (`TESS_JOB_TRIM`, §18.2):
 * `q->from_ino..q->to_ino` names 0-based `(pool, region)` units; `*regions`
 * counts regions scanned and `*trimmed` counts 64 KiB blocks discarded.
 */
static int tess_job_trim(struct tess_sb *s, const struct tess_job_req *q,
			 u64 *regions, u64 *trimmed)
{
	struct tess_trim_span *spans =
		kmalloc_array(TESS_TRIM_BATCH, sizeof(*spans), GFP_KERNEL);
	u64 unit;
	int err = 0;

	if (!spans)
		return -ENOMEM;
	for (unit = q->from_ino; !err && unit < q->to_ino; unit++) {
		u16 pool = 0;
		u32 region = 0, disk_pos = 0;
		u64 from_blk = 0, key_ino;
		u8 valid = 0, more = 1;

		if (fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			break;
		valid = tess_fs_trim_unit_target(s->fs, q->arg, unit, &pool,
						 &region);
		tess_meta_end(s);
		if (!valid)
			break;
		key_ino = ((u64)pool << 32) | region;
		while (!err && more) {
			u32 n = 0, i;
			size_t batch_bytes = 0;

			if (fatal_signal_pending(current)) {
				err = -EINTR;
				break;
			}
			err = tess_tok_get(s, TESS_KEY_ALLOC, key_ino,
					   TESS_MODE_XW);
			if (err)
				break;
			err = tess_meta_begin(s, TESS_MODE_RO);
			if (!err) {
				err = TESS_RUN(s, tess_fs_trim_next(
						      s->fs, pool, region,
						      disk_pos, from_blk,
						      spans, TESS_TRIM_BATCH,
						      TESS_TRIM_MAX_BLOCKS, &n,
						      &disk_pos, &from_blk,
						      &more));
				tess_meta_end(s);
			}
			if (!err && n) {
				for (i = 0; i < n; i++) {
					int derr = tess_disk_discard(
						s, spans[i].disk,
						spans[i].byte_off,
						spans[i].byte_len);

					if (derr) {
						err = derr;
						break;
					}
					batch_bytes += spans[i].byte_len;
					*trimmed += spans[i].n_blocks;
				}
				tess_fs_trim_release(s->fs, spans, n);
			}
			tess_tok_put(s, TESS_KEY_ALLOC, key_ino);
			/*
			 * NsdDiscard transfers no data bytes, so do not apply
			 * byte-rate job_mibps sleeps; yield briefly between
			 * 256 MiB batches when foreground I/O is active (§18.2).
			 */
			if (!err && batch_bytes && tess_fg_active())
				usleep_range(1000, 2000);
			cond_resched();
		}
		if (!err)
			(*regions)++;
	}
	kfree(spans);
	return err;
}

/*
 * One chunk of a parallel admin job (§18.2): move the data of every
 * allocated inode in from..to (orphans too) as `kind` says.
 */
int tess_job_run(struct tess_sb *s, const struct tess_job_req *q,
		 u64 *inodes, u64 *moved)
{
	u64 *v;
	struct tess_job_files *files;
	u32 workers;
	u64 from;
	u32 n, i;
	int err = 0;

	if (q->kind == TESS_JOB_TRIM)
		return tess_job_trim(s, q, inodes, moved);
	v = kmalloc_array(TESS_JOB_BATCH, sizeof(*v), GFP_KERNEL);
	files = kzalloc(sizeof(*files), GFP_KERNEL);
	workers = clamp_t(u32, READ_ONCE(tess_job_workers), 1,
			  TESS_JOB_WORKERS_MAX);
	from = q->from_ino;

	if (!v || !files) {
		kfree(v);
		kfree(files);
		return -ENOMEM;
	}
	files->kind = q->kind;
	files->arg = q->arg;
	if (q->kind == TESS_JOB_REPAIR || q->kind == TESS_JOB_REPLICATE_META ||
	    q->kind == TESS_JOB_EMPTY_DISK) {
		/*
		 * Metadata copies on the disk first (§12.7), every block's
		 * metadata copies (REPLICATE_META, arg 0), or every metadata
		 * copy off the disk (EMPTY_DISK, §18.2): every inode of the
		 * chunk, system ones too, under the barrier (others pause).
		 */
		u64 at = q->from_ino, c = 0;
		u32 disk = q->arg & ~TESS_REPAIR_ALL;
		bool more = true;

		if (q->kind == TESS_JOB_EMPTY_DISK)
			disk |= TESS_META_OFF;
		/* A repair visits the inodes on the missed-update lists. */
		if (q->kind == TESS_JOB_REPAIR) {
			bool full;

			err = tess_meta_begin(s, TESS_MODE_XW);
			if (!err) {
				err = TESS_RUN(s, tess_fs_load_repair_scope(s->fs,
									    q->arg,
									    &full));
				tess_meta_end(s);
			}
		}

		/*
		 * Repair, metadata copy-count changes, and moving metadata off
		 * a disk all run per inode on shared mounts (§9.6, §18.2): each
		 * turn locks the mount for a single inode/window so revokes
		 * never wait behind 10 s barrier turns.
		 */
		u32 step = 1;
		struct tess_job_ahead *ahead = kmalloc(sizeof(*ahead), GFP_KERNEL);
		u64 ahead_to = 0;	/* the next fetch ahead starts there */

		if (ahead)
			ahead->s = s;
		while (!err && more) {
			if (fatal_signal_pending(current)) {
				err = -EINTR;
				break;
			}
			if (ahead && ahead_to != U64_MAX && at >= ahead_to)
				ahead_to = job_fetch_ahead(s, ahead, disk & ~TESS_META_OFF,
							   max(at, ahead_to),
							   q->to_ino);

			err = tess_meta_begin(s, TESS_MODE_XW);
			if (err)
				break;
			c = 0;
			err = TESS_RUN(s, tess_fs_repair_meta(s->fs, disk,
							      at, q->to_ino,
							      step, &c, &at,
							      &more));
			*moved += c;
			tess_meta_end(s);
			cond_resched();
		}
		kfree(ahead);
		if (q->kind == TESS_JOB_REPLICATE_META) {
			kfree(v);
			kfree(files);
			return err;
		}
	}
	while (!err && from != U64_MAX && from < q->to_ino) {
		u64 next = U64_MAX;

		if (fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			break;
		if (q->kind == TESS_JOB_REPAIR && !(q->arg & TESS_REPAIR_ALL))
			err = TESS_RUN(s, tess_fs_repair_inodes_from(s->fs,
					q->arg & ~TESS_REPAIR_ALL, from,
					q->to_ino, v, TESS_JOB_BATCH, &n,
					&next));
		else if (q->kind == TESS_JOB_EMPTY_DISK)
			err = TESS_RUN(s, tess_fs_empty_inodes_from(s->fs, from,
								    q->to_ino,
								    v,
								    TESS_JOB_BATCH,
								    &n, &next));
		else
			err = TESS_RUN(s, tess_fs_inodes_from(s->fs, from,
							      q->to_ino, v,
							      TESS_JOB_BATCH,
							      &n, &next));
		tess_meta_end(s);
		for (i = 0; !err && i < n && v[i] < q->to_ino; i++) {
			struct tess_attr a;
			struct inode *inode;

			if (fatal_signal_pending(current)) {
				err = -EINTR;
				break;
			}
			err = tess_meta_begin(s, TESS_MODE_RO);
			if (err)
				break;
			err = TESS_RUN(s, tess_fs_getattr(s->fs, v[i], &a));
			tess_meta_end(s);
			if (err == -ESTALE || err == -ENOENT) {
				err = 0;
				if (q->kind == TESS_JOB_EMPTY_DISK) {
					(*inodes)++;
					err = tess_move_snap_ino(s, v[i],
								 q->arg, moved);
				}
				continue;
			}
			if (err)
				break;
			(*inodes)++;
			if (!S_ISREG(a.mode) && q->kind == TESS_JOB_EMPTY_DISK) {
				err = tess_move_snap_ino(s, v[i], q->arg,
							 moved);
				if (err)
					break;
			}
			if (S_ISDIR(a.mode) && q->kind == TESS_JOB_RESTRIPE &&
			    a.blocks > 0) {
				u8 did = 0;

				err = tess_meta_begin(s, TESS_MODE_XW);
				if (!err) {
					err = TESS_RUN(s,
						tess_fs_compact_dir_inline(
							s->fs, v[i], tess_now(),
							&did));
					if (!err && did) {
						u64 u = 0;

						tess_tok_rec_key(s, v[i], &u);
						tess_rec_gone_unit(s, u);
					}
					tess_meta_end(s);
				}
				if (err == -ESTALE || err == -ENOENT)
					err = 0;
				else if (!err && did)
					(*moved)++;
				if (err)
					break;
				continue;
			}
			if (!S_ISREG(a.mode))
				continue;
			inode = tess_iget(s->sb, &a);
			if (IS_ERR(inode)) {
				err = PTR_ERR(inode);
				break;
			}
			/* Gathered, then moved by `workers` workers (GPFS
			 * restripes with pitWorkerThreadsPerNode threads per
			 * node). */
			files->inode[files->n++] = inode;
			if (files->n == TESS_JOB_BATCH)
				err = job_move_files(files, workers, moved);
			cond_resched();
		}
		if (!err)
			from = next;
		cond_resched();
	}
	if (!err) {
		err = job_move_files(files, workers, moved);
	} else {
		/* Failed: the files gathered are not moved. */
		for (i = 0; i < files->n; i++)
			iput(files->inode[i]);
	}
	/* The stale bits it cleared are durable before the chunk is done: the
	 * repair ends then, and nobody visits the block again (§12.7). */
	if (!err && q->kind == TESS_JOB_REPAIR) {
		tess_lock(s);
		err = tess_commit_unlocked(s, false);
		tess_unlock(s);
	}
	kfree(v);
	kfree(files);
	return err;
}

const struct file_operations tess_file_fops = {
	.open = tess_file_open,
	.release = tess_file_release,
	.unlocked_ioctl = tess_ioctl,
	.llseek = tess_llseek,
	.fallocate = tess_fallocate,
	.fadvise = tess_fadvise,
	.read_iter = tess_read_iter,
	.write_iter = tess_write_iter,
	.mmap_prepare = tess_mmap_prepare,
	.fsync = tess_fsync,
	.flock = tess_flock,
	.lock = tess_posix_lock,
	.splice_read = copy_splice_read,
	.splice_write = iter_file_splice_write,
};

/* ---- replica compare (§18.5, GPFS mmrestripefs --check-conflicting-
 * replicas) ------------------------------------------------------------- */

#define TESS_SCRUB_ITEMS 64

/*
 * Read every copy of item `it` and compare them with the first one that
 * reads. With `req->repair`, differing or unreadable copies are rewritten
 * from a reference copy (§12.8): for metadata the newest version (§7.3)
 * whose checksum holds; for data, which has nothing to tell a good copy
 * from a bad one, the first readable copy on a disk the operator did not
 * exclude (GPFS diskReadExclusionList). Without exclusions differing data
 * is only reported; unreadable data copies are rewritten when the
 * readable ones agree.
 */
static bool scrub_excluded(const struct tess_scrub_req *req, u32 disk)
{
	u32 i;

	for (i = 0; i < req->n_exclude && i < ARRAY_SIZE(req->exclude); i++)
		if (req->exclude[i] == disk)
			return true;
	return false;
}

static int scrub_item(struct tess_sb *s, const struct tess_replica_item *it,
		      const struct tess_scrub_req *req, void *ref, void *buf,
		      struct tess_scrub_stats *st)
{
	struct tess_scrub_copy c[3] = { };
	int i, r = -1, err;
	size_t len = it->len;

	for (i = 0; i < it->n; i++) {
		void *b = r < 0 ? ref : buf;

		err = tess_disk_rw(s, it->c[i].disk, it->c[i].off, b, len,
				   false);
		st->scanned += len;
		c[i].excluded = scrub_excluded(req, it->c[i].disk);
		if (err) {
			st->read_errors += len;
			pr_warn("tessera: scrub: inode %llu block %lld: copy %d (disk %u at %llu) unreadable: %d\n",
				it->ino, (long long)it->logical, i,
				it->c[i].disk, it->c[i].off, err);
			continue;
		}
		c[i].readable = 1;
		c[i].sum_ok = 1;
		if (it->meta) {
			c[i].sum_ok = !tess_block_bad_crc(b, len);
			c[i].version = tess_block_version(b, len);
		} else if (it->has_csum) {
			c[i].sum_ok = tess_crc_castagnoli(b, len) == it->csum;
		}
		if (r < 0)
			r = i;
		c[i].same = r == i || !memcmp(ref, buf, len);
	}
	for (i = 0; i < it->n; i++) {
		if (!c[i].readable || (c[i].same && c[i].sum_ok))
			continue;
		st->mismatches += len;
		if (!c[i].sum_ok)
			pr_warn("tessera: scrub: inode %llu block %lld: copy %d (disk %u at %llu) does not match its checksum%s\n",
				it->ino, (long long)it->logical, i,
				it->c[i].disk, it->c[i].off,
				it->meta ? " (metadata)" : "");
		if (c[i].same)
			continue;
		pr_warn("tessera: scrub: inode %llu block %lld: copy %d (disk %u at %llu, version %llu) differs from copy %d (disk %u at %llu, version %llu)%s\n",
			it->ino, (long long)it->logical, i, it->c[i].disk,
			it->c[i].off, c[i].version, r, it->c[r].disk,
			it->c[r].off, c[r].version,
			it->meta ? " (metadata)" : "");
	}
	if (!req->repair)
		return 0;
	r = tess_scrub_repair(it->meta, it->has_csum, req->n_exclude != 0, c,
			      it->n);
	switch (r) {
	case TESS_SCRUB_NOTHING:
		return 0;
	case TESS_SCRUB_NONE_VALID:
		if (it->meta)
			pr_err("tessera: scrub: inode %llu: no copy of a metadata block passes its checksum: run tess fs fsck\n",
			       it->ino);
		else
			pr_err("tessera: scrub: inode %llu block %lld: no data copy matches stored CRC32C 0x%08x\n",
			       it->ino, (long long)it->logical, it->csum);
		return 0;
	case TESS_SCRUB_UNDECIDED:
		pr_warn("tessera: scrub: inode %llu block %lld: data copies differ; left as they are (repair with --exclude NSD naming the disk to distrust)\n",
			it->ino, (long long)it->logical);
		return 0;
	case TESS_SCRUB_ALL_EXCLUDED:
		pr_warn("tessera: scrub: inode %llu block %lld: every readable copy is on an excluded disk\n",
			it->ino, (long long)it->logical);
		return 0;
	}
	err = tess_disk_rw(s, it->c[r].disk, it->c[r].off, ref, len, false);
	if (err)
		return 0;
	for (i = 0; i < it->n; i++) {
		if (i == r)
			continue;
		if (c[i].readable && c[i].sum_ok) {
			err = tess_disk_rw(s, it->c[i].disk, it->c[i].off, buf,
					   len, false);
			if (!err && !memcmp(ref, buf, len))
				continue;
		}
		err = tess_disk_rw(s, it->c[i].disk, it->c[i].off, ref, len,
				   true);
		if (!err)
			err = tess_disk_flush(s, it->c[i].disk);
		if (err)
			return err;
		st->repaired += len;
	}
	return 0;
}

/* Items of `ino` (`meta` or data from `from`) into a growing array. */
static int scrub_items(struct tess_sb *s, u64 ino, bool meta, u64 from,
		       struct tess_replica_item **v, u32 *cap, u32 *n,
		       u64 *next)
{
	int err;

	for (;;) {
		err = TESS_RUN(s, tess_fs_replica_items(s->fs, ino, meta, from,
							 TESS_SCRUB_ITEMS, *v,
							 *cap, n, next));
		if (err || *n <= *cap)
			return err;
		kvfree(*v);
		*cap = *n;
		*v = kvmalloc_array(*cap, sizeof(**v), GFP_KERNEL);
		if (!*v)
			return -ENOMEM;
	}
}

/*
 * Compare the copies of every replicated block of the file system (§18.5,
 * GPFS `mmrestripefs --check-conflicting-replicas`); `repair` rewrites
 * differing or unreadable copies. Metadata is compared under the barrier
 * (every node has committed and pauses meanwhile), a few seconds at a
 * time; file data under the file's range token (writers write back and
 * wait).
 */
int tess_scrub(struct tess_sb *s, const struct tess_scrub_req *req,
	       struct tess_scrub_stats *st)
{
	struct tess_replica_item *v;
	u64 *inos, from = 1, next;
	u32 cap = 256, n, k, i, j;
	void *ref, *buf;
	int err = 0;

	v = kvmalloc_array(cap, sizeof(*v), GFP_KERNEL);
	inos = kmalloc_array(TESS_JOB_BATCH, sizeof(*inos), GFP_KERNEL);
	ref = kvmalloc(s->block_size, GFP_KERNEL);
	buf = kvmalloc(s->block_size, GFP_KERNEL);
	if (!v || !inos || !ref || !buf) {
		err = -ENOMEM;
		goto out;
	}
	while (from != U64_MAX) {
		u64 scan_next = U64_MAX;

		if (fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}
		err = tess_meta_begin(s, TESS_MODE_RO);
		if (err)
			break;
		err = TESS_RUN(s, tess_fs_inodes_any_from(s->fs, from, U64_MAX,
							  inos, TESS_JOB_BATCH,
							  &k, &scan_next));
		tess_meta_end(s);
		if (err)
			break;
		/*
		 * Metadata of the batch, under the barrier, a window of
		 * TESS_SCRUB_ITEMS logical blocks of one inode at a time:
		 * the mount is locked for one window (an inode file of
		 * thousands of blocks compared whole, its copies read over
		 * the network, held it past the revoke deadline, wi16).
		 */
		for (i = 0; !err && i < k; i++) {
			u64 at = 0;
			bool more = true;

			while (!err && more) {
				if (fatal_signal_pending(current)) {
					err = -EINTR;
					break;
				}
				err = tess_meta_begin(s, req->repair ?
						      TESS_MODE_XW :
						      TESS_MODE_RO);
				if (err)
					goto out;
				err = scrub_items(s, inos[i], true, at, &v, &cap,
						  &n, &next);
				if (err == -ESTALE || err == -ENOENT) {
					tess_meta_end(s);
					err = 0;
					break;
				}
				for (j = 0; !err && j < n; j++)
					err = scrub_item(s, &v[j], req, ref, buf,
							 st);
				tess_meta_end(s);
				more = next != U64_MAX && next > at;
				at = next;
				cond_resched();
			}
		}
		/* Data of the regular files of the batch. */
		for (i = 0; !err && i < k; i++) {
			struct tess_attr a;
			struct inode *inode;
			u64 at = 0;

			if (fatal_signal_pending(current)) {
				err = -EINTR;
				break;
			}
			err = tess_meta_begin(s, TESS_MODE_RO);
			if (err)
				break;
			err = TESS_RUN(s, tess_fs_getattr(s->fs, inos[i], &a));
			tess_meta_end(s);
			if (err == -ESTALE || err == -ENOENT) {
				err = 0;
				continue;
			}
			if (err)
				break;
			if (!S_ISREG(a.mode))
				continue;
			inode = tess_iget(s->sb, &a);
			if (IS_ERR(inode)) {
				err = PTR_ERR(inode);
				break;
			}
			err = range_get(inode, TESS_MODE_RO);
			if (err) {
				iput(inode);
				break;
			}
			/* No writes here either while its copies are read. */
			inode_lock(inode);
			inode_dio_wait(inode);
			filemap_invalidate_lock(inode->i_mapping);
			err = filemap_write_and_wait(inode->i_mapping);
			while (!err && at != U64_MAX) {
				err = tess_meta_begin(s, TESS_MODE_RO);
				if (err)
					break;
				err = scrub_items(s, inos[i], false, at, &v, &cap,
						  &n, &next);
				tess_meta_end(s);
				for (j = 0; !err && j < n; j++)
					err = scrub_item(s, &v[j], req, ref,
							 buf, st);
				at = next;
				cond_resched();
			}
			if (err == -ESTALE)
				err = 0;
			filemap_invalidate_unlock(inode->i_mapping);
			inode_unlock(inode);
			tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
			iput(inode);
		}
		if (err)
			break;
		from = scan_next;
		cond_resched();
	}
out:
	kvfree(buf);
	kvfree(ref);
	kfree(inos);
	kvfree(v);
	return err;
}
