// SPDX-License-Identifier: GPL-2.0-only
/*
 * Regular files (§10.3, §10.4): buffered I/O through the page cache.
 *
 * Folios are PAGE_SIZE and always lie inside one file system block. The
 * core maps a logical block to a disk location (allocating on writeback);
 * data I/O then goes straight to the disk without the mount lock held.
 *
 * Reads hold the file's range token in RO and writes in XW for the whole
 * system call (§8.4, whole-file ranges in this build). Cached folios are
 * valid while the token is held; a revoke writes them back and drops them.
 */
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/writeback.h>

#include "../tessera.h"

/* Disk location of the page at file offset `pos`; *disk == 0 for a hole. */
static int tess_map(struct inode *inode, loff_t pos, bool create, u32 *disk,
		    u64 *off)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	u64 bs = s->block_size;
	bool fresh;
	int err;

	/* TESS_RUN also zeroes a fresh block before we write into it. */
	err = tess_meta_begin(s, create ? TESS_MODE_XW : TESS_MODE_RO);
	if (err)
		return err;
	err = TESS_RUN(s, tess_fs_map(s->fs, inode->i_ino, pos / bs, create,
				      disk, off, &fresh));
	tess_meta_end(s);
	if (!err && *disk)
		*off += pos % bs;
	return err;
}

static int tess_read_page(struct inode *inode, struct folio *folio)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	loff_t pos = folio_pos(folio);
	loff_t size = i_size_read(inode);
	size_t len = folio_size(folio);
	u32 disk;
	u64 off;
	void *p;
	int err;

	if (pos >= size) {
		folio_zero_range(folio, 0, len);
		return 0;
	}
	err = tess_map(inode, pos, false, &disk, &off);
	if (err)
		return err;
	if (!disk) {
		folio_zero_range(folio, 0, len);
		return 0;
	}
	p = kmap_local_folio(folio, 0);
	err = tess_disk_rw(s, disk, off, p, len, false);
	if (!err && pos + len > size)
		memset(p + (size - pos), 0, pos + len - size);
	kunmap_local(p);
	return err;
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
	u32 disk;
	u64 off;
	void *p;
	int err;

	if (pos >= size)
		return 0;	/* truncated while dirty */
	err = tess_map(inode, pos, true, &disk, &off);
	if (err)
		return err;
	if (pos + len > size)
		folio_zero_segment(folio, size - pos, len);
	p = kmap_local_folio(folio, 0);
	err = tess_disk_rw(s, disk, off, p, len, true);
	kunmap_local(p);
	return err;
}

static int tess_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	struct inode *inode = mapping->host;
	struct folio *folio = NULL;
	int err = 0;

	while ((folio = writeback_iter(mapping, wbc, folio, &err))) {
		int e;

		folio_start_writeback(folio);
		folio_unlock(folio);
		e = tess_write_folio(inode, folio);
		if (e)
			mapping_set_error(mapping, e);
		folio_end_writeback(folio);
		if (e)
			err = e;
	}
	return err;
}

static int tess_write_begin(const struct kiocb *iocb,
			    struct address_space *mapping, loff_t pos,
			    unsigned int len, struct folio **foliop,
			    void **fsdata)
{
	struct folio *folio;
	int err;

	folio = __filemap_get_folio(mapping, pos >> PAGE_SHIFT, FGP_WRITEBEGIN,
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
 * Take the file's range token. Without it held in XW before, the size may
 * have been changed by another node: refresh it from the core.
 */
static int range_get(struct inode *inode, u32 mode)
{
	struct tess_sb *s = TESS_SB(inode->i_sb);
	int err;

	err = tess_tok_get(s, TESS_KEY_RANGE, inode->i_ino, mode);
	if (err)
		return err;
	if (!READ_ONCE(TESS_I(inode)->size_valid)) {
		err = tess_refresh(inode);
		if (!err && mode == TESS_MODE_XW)
			WRITE_ONCE(TESS_I(inode)->size_valid, true);
	}
	if (err)
		tess_tok_put(s, TESS_KEY_RANGE, inode->i_ino);
	return err;
}

static ssize_t tess_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	ssize_t ret;

	ret = range_get(inode, TESS_MODE_RO);
	if (ret)
		return ret;
	ret = generic_file_read_iter(iocb, to);
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	return ret;
}

static ssize_t tess_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	ssize_t ret;

	ret = range_get(inode, TESS_MODE_XW);
	if (ret)
		return ret;
	inode_lock(inode);
	ret = generic_write_checks(iocb, from);
	if (ret > 0)
		ret = file_remove_privs(iocb->ki_filp);
	if (!ret)
		ret = file_update_time(iocb->ki_filp);
	if (!ret)
		ret = generic_perform_write(iocb, from);
	inode_unlock(inode);
	if (ret > 0)
		ret = generic_write_sync(iocb, ret);
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	return ret;
}

/*
 * Shared mappings (§10.8). A read fault holds the range token in RO while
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
	vm_fault_t ret;
	int err;

	err = range_get(inode, TESS_MODE_XW);
	if (err)
		return vmf_error(err);
	ret = filemap_page_mkwrite(vmf);
	tess_tok_put(TESS_SB(inode->i_sb), TESS_KEY_RANGE, inode->i_ino);
	return ret;
}

static const struct vm_operations_struct tess_file_vm_ops = {
	.fault = tess_fault,
	.map_pages = filemap_map_pages,
	.page_mkwrite = tess_page_mkwrite,
};

static int tess_mmap_prepare(struct vm_area_desc *desc)
{
	int err = generic_file_mmap_prepare(desc);

	if (!err)
		desc->vm_ops = &tess_file_vm_ops;
	return err;
}

int tess_fsync(struct file *file, loff_t start, loff_t end,
		      int datasync)
{
	struct inode *inode = file_inode(file);
	struct tess_sb *s = TESS_SB(inode->i_sb);
	int err;

	err = file_write_and_wait_range(file, start, end);
	if (err)
		return err;
	err = sync_inode_metadata(inode, 1);
	if (err)
		return err;
	tess_lock(s);
	err = TESS_RUN(s, tess_fs_sync(s->fs));
	tess_unlock(s);
	return err;
}

const struct address_space_operations tess_aops = {
	.read_folio = tess_read_folio,
	.writepages = tess_writepages,
	.dirty_folio = filemap_dirty_folio,
	.write_begin = tess_write_begin,
	.write_end = tess_write_end,
	.migrate_folio = filemap_migrate_folio,
};

const struct file_operations tess_file_fops = {
	.llseek = generic_file_llseek,
	.read_iter = tess_read_iter,
	.write_iter = tess_write_iter,
	.mmap_prepare = tess_mmap_prepare,
	.fsync = tess_fsync,
	.flock = tess_flock,
	.splice_read = copy_splice_read,
	.splice_write = iter_file_splice_write,
};
