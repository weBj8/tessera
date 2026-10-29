#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Chaos workload on one node (harness.sh chaos):
#   chaosw.sh MNT TAG
# Writes files and syncs them, and appends "NAME SIZE" to /root/acked only
# once the file is durable: written with fsync, or (every fifth) written
# to a temporary name, fsynced, renamed and its directory fsynced, or
# (every third) written as zeroes with fsync and then overwritten in
# synchronous 4 KiB writes (O_SYNC: the write cache's pieces, §8.6, when
# it is on). Runs fsstress beside it. Stops at the first error (the node
# was cut off).
#
# fsstress cleans its directory after each loop of 5000 operations (-c),
# and the directories of this node's earlier runs (left by a kill) are
# removed meanwhile: without, a long run filled the file system (release8:
# 60 GiB of fsstress trees, ENOSPC after six hours).
m=$1 tag=$2
mkdir -p "$m/w" "$m/s/$tag" || exit 1
# A power cut may have torn the last line of /root/acked: end it, so the
# next one starts a line of its own (the check skips the torn one).
if [ -s /root/acked ] && [ "$(tail -c 1 /root/acked | od -An -c | tr -d ' ')" != '\n' ]; then
	echo >>/root/acked
fi
for d in "$m/s/${tag%-r*}"-r*; do
	[ "$d" = "$m/s/$tag" ] || [ ! -d "$d" ] || rm -rf "$d" 2>/dev/null &
done
/root/fsstress -d "$m/s/$tag" -n 5000 -l 0 -c -p 2 -s "$(od -An -N2 -tu2 /dev/urandom)" \
	>"/root/fsstress-$tag.log" 2>&1 &
i=0
while :; do
	i=$((i + 1))
	f=$m/w/$tag.$i
	n=$(((i * 7919) % 300000 + 1))
	if [ $((i % 5)) = 0 ]; then
		yes "$tag.$i" | head -c $n | dd of="$f.tmp" conv=fsync status=none &&
			mv "$f.tmp" "$f" && xfs_io -c fsync "$m/w" || break
	elif [ $((i % 3)) = 0 ]; then
		head -c $n /dev/zero | dd of="$f" conv=fsync status=none &&
			yes "$tag.$i" | head -c $n | dd of="$f" bs=4096 iflag=fullblock oflag=sync conv=notrunc status=none || break
	else
		yes "$tag.$i" | head -c $n | dd of="$f" conv=fsync status=none || break
	fi
	echo "$tag.$i $n" >>/root/acked
done
