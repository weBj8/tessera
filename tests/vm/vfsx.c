// SPDX-License-Identifier: GPL-2.0-only
/*
 * VFS features the shell cannot reach (harness single and cluster steps):
 *   vfsx handle PATH          print PATH's file handle (NFS export) as hex
 *   vfsx open MOUNT HANDLE    open a handle under MOUNT, print the start of
 *                             the file, or the error (ESTALE for a deleted
 *                             file)
 *   vfsx whiteout OLD NEW     rename with RENAME_WHITEOUT, then print what
 *                             took OLD's place
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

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
	fprintf(stderr, "usage: vfsx handle PATH | open MOUNT HANDLE | whiteout OLD NEW\n");
	return 2;
}
