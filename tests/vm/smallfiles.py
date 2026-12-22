#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small files as package managers write them, for harness.sh tokcap.

  smallfiles.py fill DIR N      N files, written and read back (cached)
  smallfiles.py replace DIR N   replace N files: write a new one, set its
                                mode and times, rename it over the old one;
                                prints the files replaced per second
"""
import os
import sys
import time

DATA = b"x" * 2048


def path(d, i):
    return f"{d}/{i % 100}/{i}"


def write(p):
    fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, DATA)
    os.fchmod(fd, 0o644)
    os.close(fd)


def main():
    how, d, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
    for i in range(100):
        os.makedirs(f"{d}/{i}", exist_ok=True)
    for i in range(n):
        if not os.path.lexists(path(d, i)):
            write(path(d, i))
    if how == "fill":
        for i in range(n):
            with open(path(d, i), "rb") as f:
                assert f.read() == DATA
        return
    t = time.monotonic()
    for i in range(n):
        p = path(d, i)
        write(p + ".new")
        os.utime(p + ".new", (1, 1))
        os.rename(p + ".new", p)
    print(int(n / (time.monotonic() - t)))


main()
