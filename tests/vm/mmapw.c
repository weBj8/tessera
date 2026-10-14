// SPDX-License-Identifier: GPL-2.0-only
/*
 * Shared-mapping coherence probe for tests/vm/harness.sh.
 *
 * Usage: mmapw FILE OFF TEXT [SLEEP OFF2 LEN]
 *   Map FILE shared and writable, store TEXT at OFF through the mapping
 *   (no msync). With SLEEP, wait that many seconds and then print LEN
 *   bytes at OFF2 read through the same mapping.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct stat st;
	char *p;
	int fd;

	if (argc != 4 && argc != 7) {
		fprintf(stderr, "usage: %s FILE OFF TEXT [SLEEP OFF2 LEN]\n", argv[0]);
		return 2;
	}
	fd = open(argv[1], O_RDWR);
	if (fd < 0 || fstat(fd, &st)) {
		perror(argv[1]);
		return 1;
	}
	p = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	memcpy(p + atol(argv[2]), argv[3], strlen(argv[3]));
	if (argc == 7) {
		sleep(atoi(argv[4]));
		fwrite(p + atol(argv[5]), 1, atol(argv[6]), stdout);
		putchar('\n');
	}
	munmap(p, st.st_size);
	close(fd);
	return 0;
}
