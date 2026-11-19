#!/usr/bin/env python3
"""O_TMPFILE files named with linkat(2), checked on another node.

tmpfile.py write DIR   write the files tmp-VARIANT in DIR
tmpfile.py check DIR   check every one is whole (size and content)

Each file is written unnamed (O_TMPFILE), then linked. The variants:
a stat between the write and the fsync (stat writes the dirty pages home,
so the fsync went the inode-writeback way, which skipped unlinked inodes:
the size never reached the inode record, and other nodes read nothing),
the fsync alone, no fsync, and tess-s3d's order (stat, xattr, fsync, link
under a temporary name, rename).
"""

import hashlib
import os
import sys

SIZE = 100_000  # not a whole number of blocks: a partial last block
VARIANTS = ["stat-fsync", "fsync", "nofsync", "s3d"]


def data(v):
    d = hashlib.sha256(v.encode()).digest()
    return (d * (SIZE // len(d) + 1))[:SIZE]


def write(d):
    os.makedirs(d, exist_ok=True)
    for v in VARIANTS:
        fd = os.open(d, os.O_TMPFILE | os.O_WRONLY, 0o644)
        os.write(fd, data(v))
        if v in ("stat-fsync", "s3d"):
            os.fstat(fd)
        if v == "s3d":
            os.setxattr(fd, "user.s3", b"etag: x\n" * 20)
        if v != "nofsync":
            os.fsync(fd)
        name = os.path.join(d, "tmp-" + v)
        target = name + ".tmp" if v == "s3d" else name
        os.link(f"/proc/self/fd/{fd}", target, follow_symlinks=True)
        if v == "s3d":
            os.rename(target, name)
        os.close(fd)


def check(d):
    bad = 0
    for v in VARIANTS:
        p = os.path.join(d, "tmp-" + v)
        got = open(p, "rb").read()
        size = os.stat(p).st_size
        if got != data(v) or size != SIZE:
            print(f"FAIL tmpfile {v}: size {size}, read {len(got)} bytes", flush=True)
            bad += 1
    if bad:
        sys.exit(1)
    print(f"tmpfile: {len(VARIANTS)} files whole", flush=True)


{"write": write, "check": check}[sys.argv[1]](sys.argv[2])
