// SPDX-License-Identifier: GPL-2.0-only
/*
 * VFS features the shell cannot reach (harness single and cluster steps):
 *   vfsx handle PATH          print PATH's file handle (NFS export) as hex
 *   vfsx open MOUNT HANDLE    open a handle under MOUNT, print the start of
 *                             the file, or the error (ESTALE for a deleted
 *                             file)
 *   vfsx whiteout OLD NEW     rename with RENAME_WHITEOUT, then print what
 *                             took OLD's place
 *   vfsx prefetch FILE OFF LEN
 *                             TESS_IOC_PREFETCH of one range
 *   vfsx backward FILE BS     read FILE backwards in BS-byte records and
 *                             print a checksum of the bytes in file order
 *   vfsx strided FILE REC STRIDE N
 *                             read N records of REC bytes STRIDE apart and
 *                             print their checksum
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* kernel/tessera.h */
struct tess_prefetch {
	uint32_t n, flags;
	struct {
		uint64_t off, len;
	} r[16];
};
#define TESS_IOC_PREFETCH _IOW('T', 0x10, struct tess_prefetch)

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
	while (n--)
		h = (h ^ *p++) * 0x100000001b3ULL;
	return h;
}

static int prefetch(const char *path, const char *off, const char *len)
{
	struct tess_prefetch p = { .n = 1 };
	int fd = open(path, O_RDONLY);

	if (fd < 0) {
		perror(path);
		return 1;
	}
	p.r[0].off = strtoull(off, NULL, 0);
	p.r[0].len = strtoull(len, NULL, 0);
	if (ioctl(fd, TESS_IOC_PREFETCH, &p)) {
		perror("TESS_IOC_PREFETCH");
		return 1;
	}
	return 0;
}

/* Checksum of the file's bytes in file order, read back to front. */
static int backward(const char *path, const char *bs_s)
{
	size_t bs = strtoull(bs_s, NULL, 0);
	int fd = open(path, O_RDONLY);
	struct stat st;
	unsigned char *buf;
	uint64_t *sums, h = 0xcbf29ce484222325ULL;
	off_t n, i;

	if (fd < 0 || fstat(fd, &st)) {
		perror(path);
		return 1;
	}
	n = (st.st_size + bs - 1) / bs;
	buf = malloc(bs);
	sums = calloc(n ? n : 1, sizeof(*sums));
	for (i = n - 1; i >= 0; i--) {
		ssize_t r = pread(fd, buf, bs, i * bs);

		if (r < 0) {
			perror("pread");
			return 1;
		}
		sums[i] = fnv(0xcbf29ce484222325ULL, buf, r);
	}
	for (i = 0; i < n; i++)
		h = fnv(h, (unsigned char *)&sums[i], sizeof(sums[i]));
	printf("%016llx\n", (unsigned long long)h);
	return 0;
}

static int strided(const char *path, const char *rec_s, const char *stride_s,
		   const char *n_s)
{
	size_t rec = strtoull(rec_s, NULL, 0);
	off_t stride = strtoll(stride_s, NULL, 0);
	long n = strtol(n_s, NULL, 0), i;
	unsigned char *buf = malloc(rec);
	uint64_t h = 0xcbf29ce484222325ULL;
	int fd = open(path, O_RDONLY);

	if (fd < 0) {
		perror(path);
		return 1;
	}
	for (i = 0; i < n; i++) {
		ssize_t r = pread(fd, buf, rec, i * stride);

		if (r < 0) {
			perror("pread");
			return 1;
		}
		h = fnv(h, buf, r);
	}
	printf("%016llx\n", (unsigned long long)h);
	return 0;
}

#define MAX_HANDLE 128

static int handle(const char *path)
{
	struct file_handle *fh = malloc(sizeof(*fh) + MAX_HANDLE);
	int mnt;
	unsigned i;

	fh->handle_bytes = MAX_HANDLE;
	if (name_to_handle_at(AT_FDCWD, path, fh, &mnt, 0)) {
		perror("name_to_handle_at");
		return 1;
	}
	printf("%08x:", fh->handle_type);
	for (i = 0; i < fh->handle_bytes; i++)
		printf("%02x", fh->f_handle[i]);
	printf("\n");
	return 0;
}

static int open_handle(const char *mount, const char *hex)
{
	struct file_handle *fh = malloc(sizeof(*fh) + MAX_HANDLE);
	unsigned type, i, n = 0;
	char buf[64];
	ssize_t r;
	int mfd, fd;

	if (sscanf(hex, "%x:", &type) != 1 || !strchr(hex, ':'))
		return 2;
	hex = strchr(hex, ':') + 1;
	while (n < MAX_HANDLE && sscanf(hex + 2 * n, "%2x", &i) == 1)
		fh->f_handle[n++] = i;
	fh->handle_type = type;
	fh->handle_bytes = n;
	mfd = open(mount, O_RDONLY | O_DIRECTORY);
	if (mfd < 0) {
		perror(mount);
		return 1;
	}
	fd = open_by_handle_at(mfd, fh, O_RDONLY);
	if (fd < 0) {
		printf("%s\n", errno == ESTALE ? "ESTALE" : strerror(errno));
		return 0;
	}
	r = read(fd, buf, sizeof(buf) - 1);
	buf[r > 0 ? r : 0] = 0;
	printf("%s\n", buf);
	return 0;
}

static int whiteout(const char *old, const char *new)
{
	struct stat st;

	if (renameat2(AT_FDCWD, old, AT_FDCWD, new, RENAME_WHITEOUT)) {
		perror("renameat2");
		return 1;
	}
	if (lstat(old, &st)) {
		perror(old);
		return 1;
	}
	printf("%s %u:%u\n", S_ISCHR(st.st_mode) ? "chr" : "other",
	       major(st.st_rdev), minor(st.st_rdev));
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "handle"))
		return handle(argv[2]);
	if (argc == 4 && !strcmp(argv[1], "open"))
		return open_handle(argv[2], argv[3]);
	if (argc == 4 && !strcmp(argv[1], "whiteout"))
		return whiteout(argv[2], argv[3]);
	if (argc == 5 && !strcmp(argv[1], "prefetch"))
		return prefetch(argv[2], argv[3], argv[4]);
	if (argc == 4 && !strcmp(argv[1], "backward"))
		return backward(argv[2], argv[3]);
	if (argc == 6 && !strcmp(argv[1], "strided"))
		return strided(argv[2], argv[3], argv[4], argv[5]);
	fprintf(stderr, "usage: vfsx handle PATH | open MOUNT HANDLE | whiteout OLD NEW | prefetch FILE OFF LEN | backward FILE BS | strided FILE REC STRIDE N\n");
	return 2;
}
