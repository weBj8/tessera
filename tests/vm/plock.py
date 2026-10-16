#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# POSIX byte-range lock helper for the VM harness (fcntl, §10.10).
#   plock.py hold FILE START LEN SECONDS   write-lock a range, hold it
#   plock.py try FILE START LEN [r|w]      non-blocking set; exit 1 if refused
#   plock.py wait FILE START LEN           blocking write lock (F_SETLKW)
#   plock.py test FILE START LEN           F_GETLK: "free" or "TYPE START END PID"
import fcntl
import os
import struct
import sys
import time

op, path, start, length = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
if op == "hold":
    fcntl.lockf(fd, fcntl.LOCK_EX, length, start)
    print("locked", flush=True)
    time.sleep(float(sys.argv[5]))
elif op == "try":
    kind = fcntl.LOCK_SH if len(sys.argv) > 5 and sys.argv[5] == "r" else fcntl.LOCK_EX
    try:
        fcntl.lockf(fd, kind | fcntl.LOCK_NB, length, start)
    except OSError:
        sys.exit(1)
elif op == "wait":
    fcntl.lockf(fd, fcntl.LOCK_EX, length, start)
elif op == "test":
    # struct flock: l_type, l_whence (short), l_start, l_len (off_t), l_pid
    req = struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, start, length, 0)
    t, _, s, ln, pid = struct.unpack("hhqqi", fcntl.fcntl(fd, fcntl.F_GETLK, req))
    if t == fcntl.F_UNLCK:
        print("free")
    else:
        kind = "w" if t == fcntl.F_WRLCK else "r"
        print(kind, s, s + ln - 1 if ln else "eof", pid)
else:
    sys.exit(2)
