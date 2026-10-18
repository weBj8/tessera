#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Where three nodes' metadata time goes: tessera striped over the three
# data disks and mounted on every VM (as bench.sh's tess3 case); every node
# creates PROFILE_FILES (3000) files in its own directory at once, then
# removes them. Per node: wall time and the counters that changed (tokens
# acquired and revoked, journal commits, disk I/O), and which token keys
# (type) each node asked for and gave up (kprobes); perf on tessera-1.
#
#   tests/vm/harness.sh deploy && tests/vm/profile3.sh
#
# Output: $LOGS/profile/meta3.txt.
set -euo pipefail

HOST=${TESS_HOST:-root@10.4.0.5}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGS=${TESS_LOGS:-$ROOT/target/vm-logs}
VMS=(tessera-1 tessera-2 tessera-3)
M=/mnt/bench
N=${PROFILE_FILES:-3000}

vm() {
	local n=$1
	shift
	if [ "$HOST" = local ]; then
		incus exec -T "$n" -- bash -c "$*" </dev/null
	else
		ssh -o BatchMode=yes "$HOST" incus exec -T "$n" -- bash -c "$(printf '%q' "$*")" </dev/null
	fi
}

mkdir -p "$LOGS/profile"
out=$LOGS/profile/meta3.txt
"$ROOT/tests/vm/harness.sh" up >/dev/null
"$ROOT/tests/vm/harness.sh" check >/dev/null
for i in "${!VMS[@]}"; do
	vm "${VMS[i]}" "tess nsd create d$((i + 1)) --device /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_$(printf %s "${VMS[i]}" | sed 's/-/--/g')--data --force >/dev/null"
done
sleep 2
vm "${VMS[0]}" "tess fs create fsb --nsd d1 --nsd d2 --nsd d3 --slots 3 >/dev/null"
sleep 2
for v in "${VMS[@]}"; do
	vm "$v" "tess fs mount fsb $M >/dev/null && mkdir -p $M/$v"
done
vm "${VMS[0]}" "command -v perf >/dev/null || pacman -Sy --noconfirm --needed perf >/dev/null 2>&1"

PY="import os, sys, time
d, n, what = sys.argv[1], int(sys.argv[2]), sys.argv[3]
t = time.time()
for i in range(n):
    p = f'{d}/f{i}'
    if what == 'create':
        os.close(os.open(p, os.O_CREAT | os.O_WRONLY, 0o644))
    else:
        os.unlink(p)
os.sync()
print(f'{what} {n / (time.time() - t):.0f} ops/s')"

{
	for what in create unlink; do
		echo "### every node: $what $N files in its own directory"
		for v in "${VMS[@]}"; do
			vm "$v" "tess metrics >/tmp/m0; cd /sys/kernel/tracing; echo 0 >tracing_on
				echo 0 >events/kprobes/enable 2>/dev/null; echo >kprobe_events
				echo 'p:acq tess_tok_acquire_once key=%dx:u32 ino=%cx:u64' >>kprobe_events
				echo 'p:acqx tess_tok_acquire_with_once key=%dx:u32 ino=%cx:u64' >>kprobe_events
				echo 'p:rev tess_handle_revoke key=+32(%si):u32 ino=+40(%si):u64' >>kprobe_events
				echo >trace; echo 1 >events/kprobes/enable; echo 1 >tracing_on"
		done
		vm "${VMS[0]}" "perf record -q -a -g -F 1999 -o /tmp/p3.data -- sleep 8 >/dev/null 2>&1" &
		perf=$!
		pids=()
		for v in "${VMS[@]}"; do
			vm "$v" "python3 -c \"$PY\" $M/$v $N $what" | sed "s/^/$v: /" &
			pids+=($!)
		done
		for p in "${pids[@]}"; do wait "$p" || true; done
		wait "$perf" || true
		for v in "${VMS[@]}"; do
			echo "## $v token keys asked for (acq, acqx: with extras) and revoked (rev), by key type"
			vm "$v" "cd /sys/kernel/tracing; echo 0 >tracing_on; echo 0 >events/kprobes/enable
				grep -oE ' (acq|acqx|rev): .*key=[0-9]+ ino=[0-9]+' trace | awk '{print \$1, \$(NF-1)}' | sort | uniq -c
				echo '# keys asked or revoked most often'
				grep -oE ' (acq|acqx|rev): .*key=[0-9]+ ino=[0-9]+' trace | awk '{print \$1, \$(NF-1), \$NF}' | sort | uniq -c | sort -rn | head -6"
			echo "## $v counters (after - before)"
			vm "$v" "tess metrics >/tmp/m1; paste -d' ' /tmp/m0 /tmp/m1" | awk '
				NF >= 4 && $1 == $3 && $2 ~ /^[0-9.]+$/ && $4 ~ /^[0-9.]+$/ && $4 - $2 >= 10 { printf "%-64s %s\n", $1, $4 - $2 }'
		done
		echo "## tessera-1 perf (8 s from the start), by own time"
		vm "${VMS[0]}" "perf report -i /tmp/p3.data --no-children --sort sym -q --stdio -g none --percent-limit 1 2>/dev/null | head -25"
		echo "## tessera-1 perf, tessera functions with callees"
		vm "${VMS[0]}" "perf report -i /tmp/p3.data --children --sort sym -q --stdio -g none --percent-limit 2 2>/dev/null | grep -E 'tess|msleep|schedule|wait' | head -40"
	done
	# Sequential reads: each node reads its own file, striped over the
	# three disks (two thirds come from the other nodes), then tessera-2
	# alone (what one node gets from the cluster).
	echo "### sequential read: every node its own ${SEQ_MB:=1024} MiB file, cold cache"
	for v in "${VMS[@]}"; do
		vm "$v" "dd if=/dev/zero of=$M/$v/seq bs=1M count=$SEQ_MB conv=fsync status=none"
	done
	for what in all one; do
		for v in "${VMS[@]}"; do vm "$v" "sync; echo 3 >/proc/sys/vm/drop_caches; tess metrics >/tmp/m0"; done
		vm "${VMS[0]}" "perf record -q -a -g -F 1999 -o /tmp/p3r.data -- sleep 5 >/dev/null 2>/tmp/p3r.err" &
		perf=$!
		pids=()
		if [ $what = all ]; then readers=("${VMS[@]}"); else readers=("${VMS[1]}"); fi
		for v in "${readers[@]}"; do
			vm "$v" "dd if=$M/$v/seq of=/dev/null bs=1M 2>&1 | tail -n 1" | sed "s/^/$what $v: /" &
			pids+=($!)
		done
		for p in "${pids[@]}"; do wait "$p" || true; done
		wait "$perf" || true
		for v in "${VMS[@]}"; do
			echo "## $what: $v counters (after - before)"
			vm "$v" "tess metrics >/tmp/m1; paste -d' ' /tmp/m0 /tmp/m1" | awk '
				NF >= 4 && $1 == $3 && $2 ~ /^[0-9.]+$/ && $4 ~ /^[0-9.]+$/ && $4 - $2 >= 10 { printf "%-64s %s\n", $1, $4 - $2 }'
		done
		echo "## $what: tessera-1 perf (5 s), by own time"
		vm "${VMS[0]}" "cat /tmp/p3r.err | head -3; perf report -i /tmp/p3r.data --no-children --sort sym -q --stdio -g none --percent-limit 0.8 2>&1 | head -40"
		echo "## $what: tessera-1 perf, with callees"
		vm "${VMS[0]}" "perf report -i /tmp/p3r.data --children --sort sym -q --stdio -g none --percent-limit 2 2>&1 | head -50"
	done
} 2>&1 | tee "$out"
for v in "${VMS[@]}"; do vm "$v" "umount $M"; done
