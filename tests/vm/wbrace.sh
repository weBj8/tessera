#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# wbrace.sh MNT [N]: a file is appended in 512-byte writes while another
# process fsyncs it in a loop; its content must come out right, from the
# page cache and from disk (writeback zeroed past an old EOF in the folio
# and wiped an extending write).
m=$1 n=${2:-20} bad=0
for k in $(seq "$n"); do
	f=$m/wbrace.$k
	rm -f "$f"
	python3 -c "import os,sys,time
while not os.path.exists(sys.argv[1]): time.sleep(0.001)
fd=os.open(sys.argv[1],os.O_RDONLY)
while not os.path.exists(sys.argv[1]+\".done\"): os.fsync(fd)" "$f" &
	yes "wbrace.$k" | head -c 400000 | dd of="$f" bs=512 status=none
	touch "$f.done"
	wait
	yes "wbrace.$k" | head -c 400000 | cmp -s - "$f" || { echo "BAD $f"; bad=$((bad + 1)); }
	echo 3 >/proc/sys/vm/drop_caches
	yes "wbrace.$k" | head -c 400000 | cmp -s - "$f" || { echo "BAD on disk $f"; bad=$((bad + 1)); }
	rm -f "$f" "$f.done"
done
echo "$bad bad"
[ "$bad" = 0 ]
