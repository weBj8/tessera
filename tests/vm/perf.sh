#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# CPU profile (perf, all CPUs, call graphs) of one workload on tessera-1,
# tessera mounted on its data disk (as profile.sh). perf is installed on
# the VM if missing.
#
#   tests/vm/perf.sh create|seqwrite|randread|'COMMAND'
#
# Output: $LOGS/profile/perf-NAME.txt: the top symbols by own time, and
# by time including callees.
set -euo pipefail

HOST=${TESS_HOST:-root@10.4.0.5}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGS=${TESS_LOGS:-$ROOT/target/vm-logs}
V=tessera-1
M=/mnt/bench

vm() {
	if [ "$HOST" = local ]; then
		incus exec -T "$V" -- bash -c "$*" </dev/null
	else
		ssh -o BatchMode=yes "$HOST" incus exec -T "$V" -- bash -c "$(printf '%q' "$*")" </dev/null
	fi
}

case ${1:?workload} in
create)
	name=create
	work="mkdir -p $M/pc && python3 -c 'import os
for i in range(4000): os.close(os.open(\"$M/pc/f%d\" % i, os.O_CREAT | os.O_WRONLY, 0o644))' && sync && rm -rf $M/pc"
	;;
seqwrite)
	name=seqwrite
	work="dd if=/dev/zero of=$M/ps bs=1M count=512 conv=fsync status=none && rm -f $M/ps"
	;;
randread)
	name=randread
	work="dd if=/dev/zero of=$M/pr bs=1M count=512 conv=fsync status=none && echo 3 >/proc/sys/vm/drop_caches &&
		fio --name=r --filename=$M/pr --rw=randread --bs=4k --size=512M --numjobs=4 --runtime=15 --time_based --output-format=terse >/dev/null && rm -f $M/pr"
	;;
*)
	name=custom
	work=$1
	;;
esac
mkdir -p "$LOGS/profile"
vm "command -v perf >/dev/null || pacman -Sy --noconfirm --needed perf >/dev/null 2>&1"
if ! vm "grep -q ' $M tessera ' /proc/mounts"; then
	"$ROOT/tests/vm/harness.sh" up >/dev/null
	"$ROOT/tests/vm/harness.sh" check >/dev/null
	vm "tess nsd create d1 --device /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_tessera--1--data --force >/dev/null
		tess fs create fsb --nsd d1 --slots 3 >/dev/null && tess fs mount fsb $M >/dev/null"
fi
{
	echo "# $name: $work"
	# The workload as a script: it has quotes of its own.
	vm "echo $(printf '%s\n' "$work" | base64 -w0) | base64 -d >/tmp/perf-work.sh"
	vm "t0=\$(date +%s.%N); perf record -q -a -g -F 2999 -o /tmp/perf.data -- sh /tmp/perf-work.sh >/dev/null 2>&1
		echo \"\$t0 \$(date +%s.%N)\" | awk '{printf \"wall %.2f s\\n\", \$2 - \$1}'"
	echo "## self"
	vm "perf report -i /tmp/perf.data --no-children --sort sym -q --stdio -g none --percent-limit 0.7 2>/dev/null | head -40"
	echo "## children"
	vm "perf report -i /tmp/perf.data --children --sort sym -q --stdio -g none --percent-limit 3 2>/dev/null | head -60"
} | sed -E 's/_R[A-Za-z0-9_]*(tess_[a-z]+)[0-9]*([A-Za-z0-9_]*)/\1::\2/' | tee "$LOGS/profile/perf-$name.txt"
