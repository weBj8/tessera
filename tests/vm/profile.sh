#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Where the time of a workload goes, on one node (tessera-1) of the VM
# cluster: tessera on its data disk (as bench.sh's tess1 case), the
# workload run once, and for it
#   - the node's counters (tess metrics) before and after, as deltas;
#   - the kernel function profile (ftrace) of the tessera module and of
#     the kernel functions it waits in: calls, total and average time
#     (wall time, children and sleep included).
#
#   tests/vm/harness.sh deploy
#   tests/vm/profile.sh create            # a workload below, or a command:
#   tests/vm/profile.sh 'cd /mnt/bench && dd if=/dev/zero of=f bs=1M count=512 conv=fsync'
#
# Workloads: create, stat, unlink (PROFILE_FILES, 2000, files in one
# directory), seqwrite, seqread (512 MiB in 1 MiB requests), randread.
# Output: $LOGS/profile/NAME.txt.
set -euo pipefail

HOST=${TESS_HOST:-root@10.4.0.5}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGS=${TESS_LOGS:-$ROOT/target/vm-logs}
V=tessera-1
M=/mnt/bench
N=${PROFILE_FILES:-2000}
T=/sys/kernel/tracing

vm() {
	if [ "$HOST" = local ]; then
		incus exec -T "$V" -- bash -c "$*" </dev/null
	else
		ssh -o BatchMode=yes "$HOST" incus exec -T "$V" -- bash -c "$(printf '%q' "$*")" </dev/null
	fi
}

log() { echo "== $*" >&2; }

PY='import os, sys
d, n, what = sys.argv[1], int(sys.argv[2]), sys.argv[3]
os.makedirs(d, exist_ok=True)
for i in range(n):
    p = f"{d}/f{i}"
    if what == "create":
        os.close(os.open(p, os.O_CREAT | os.O_WRONLY, 0o644))
    elif what == "stat":
        os.stat(p)
    elif what == "unlink":
        os.unlink(p)
'

case ${1:?workload} in
create | stat | unlink)
	name=$1
	work="python3 -c '$PY' $M/meta $N $1 && sync"
	;;
seqwrite)
	name=$1
	work="dd if=/dev/zero of=$M/seq bs=1M count=512 conv=fsync status=none"
	;;
seqread)
	name=$1
	work="dd if=$M/seq of=/dev/null bs=1M status=none"
	;;
randread)
	name=$1
	work="fio --name=r --filename=$M/seq --rw=randread --bs=4k --size=512M --runtime=15 --time_based --output-format=terse >/dev/null"
	;;
*)
	name=custom
	work=$1
	;;
esac
mkdir -p "$LOGS/profile"
out=$LOGS/profile/$name.txt

# A fresh file system, unless one is mounted already (several workloads
# in a row: create, then stat, then unlink).
if ! vm "grep -q ' $M tessera ' /proc/mounts"; then
	"$ROOT/tests/vm/harness.sh" up >/dev/null
	"$ROOT/tests/vm/harness.sh" check >/dev/null
	log "tessera on $V's data disk"
	vm "tess nsd create d1 --device /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_tessera--1--data --force >/dev/null
		tess fs create fsb --nsd d1 --slots 3 >/dev/null && tess fs mount fsb $M >/dev/null"
fi
case $name in
stat | seqread | randread) vm "sync; echo 3 >/proc/sys/vm/drop_caches" ;;
esac

log "profiling: $work"
vm "tess metrics >/tmp/m0
	echo 0 >$T/function_profile_enabled; echo nop >$T/current_tracer
	echo ':mod:tessera' >$T/set_ftrace_filter
	for f in submit_bio_wait wait_for_completion wait_for_completion_timeout wait_for_completion_interruptible msleep schedule_timeout kernel_sendmsg kernel_recvmsg tcp_sendmsg filemap_write_and_wait_range filemap_fdatawrite_wbc folio_wait_bit_common; do echo \$f >>$T/set_ftrace_filter 2>/dev/null || true; done
	echo 1 >$T/function_profile_enabled
	t0=\$(date +%s.%N)
	$work
	t1=\$(date +%s.%N)
	echo 0 >$T/function_profile_enabled
	tess metrics >/tmp/m1
	echo \"\$t0 \$t1\" | awk '{printf \"wall %.2f s\\n\", \$2 - \$1}' >/tmp/wall"
{
	echo "# $name: $work"
	vm "cat /tmp/wall"
	echo
	echo "## counters (after - before)"
	vm "paste -d' ' /tmp/m0 /tmp/m1" | awk '
		NF >= 4 && $1 == $3 && $2 ~ /^[0-9.]+$/ && $4 ~ /^[0-9.]+$/ && $4 != $2 { printf "%-60s %s\n", $1, $4 - $2 }'
	echo
	echo "## functions by total time (all CPUs)"
	vm "cat $T/trace_stat/function* 2>/dev/null" | awk '
		$1 != "Function" && $1 !~ /^-/ && NF >= 3 {
			c[$1] += $2; t[$1] += $3 * ($4 == "s" ? 1e6 : ($4 == "ms" ? 1e3 : ($4 == "us" ? 1 : 1e-3)))
		}
		END { for (f in t) printf "%12.0f us %9d calls %10.1f us/call  %s\n", t[f], c[f], t[f] / c[f], f }' |
		sort -rn | head -n "${PROFILE_TOP:-50}"
} | tee "$out"
vm "echo >$T/set_ftrace_filter"
