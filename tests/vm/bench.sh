#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Performance benchmark on the VM cluster, apart from the harness (which is
# a correctness smoke test). Compares, on the same virtual disks:
#   xfs     XFS on tessera-1's data disk (the baseline)
#   tess1   tessera on that one disk, mounted on tessera-1 only
#   tess3   tessera striped over the three data disks, mounted on every VM
#
#   tests/vm/harness.sh deploy             # the build to measure
#   tests/vm/bench.sh [CASE...]            # all cases by default
#   tests/vm/vault.sh start bench 'tests/vm/bench.sh'   # on the host, in tmux
#
# Cases: xfs tess1 tess3 tess3c2 ceph1 ceph3 ceph3c2 (c2: two copies of
# every block, GPFS -m 2 -r 2 against Ceph pools of size 2). Every case discards the data disks (fresh_disk; Ceph: OSDs made again) and wipes the cluster
# (harness `up`). Results: $LOGS/bench/results.txt (one "CASE TEST VALUE
# UNIT" per line) and results.md (a table). BENCH_SIZE (2G) is the size of
# the sequential files, BENCH_TIME (30) the seconds of each random test,
# BENCH_FILES (5000) the files of each metadata test. The tessera cases
# run with the write cache (§8.6) at BENCH_WRITE_CACHE (64K; 0: off), as
# CephFS's BlueStore defers small writes through its own log by default.
# BENCH_TESTS (all) runs only the listed groups of tests (comma-separated:
# seq rand dio meta meta-shared shared-file jobs; meta-shared and
# shared-file are three-node only, jobs tessera three-node only), for a
# short run of a few rows. seq also gives the kernel CPU time per GiB of
# the one-node sequential write and read (system, irq and softirq time of
# the VM: what the file system spends besides the copy into user memory).
# dio: O_DIRECT, 16 I/Os in flight (libaio), 1 MiB sequential and 4 KiB
# random. jobs: the background block copy jobs (§12.7): replicate (one
# copy of every block of $SIZE added, tess3), scrub and repair (tess3c2).
# BENCH_REPEAT (3) rounds, each running every case once: the table shows
# each test's median (results.txt has every run), as one run on these VMs
# can be half or twice another (the host's ZFS pool behind every disk,
# shared with other VMs). Rounds, not a case's runs back to back, so that
# a slow stretch of the pool hits every case alike (release11 measured
# tess3 seq-write at 0.56x ceph3 run after run; the next session, 1.32x).
# Every run first caps each VM's disks, link and CPUs (tests/vm/limits.sh;
# BENCH_LIMITS=0 skips it), so that a VM is one node with its own
# hardware instead of the whole host, and three nodes have three times as
# much: tess3/tess1 then measures how tessera scales (3.00 is linear).
set -euo pipefail
export WORK_TRACE=0 # nothing recorded while it measures

HOST=${TESS_HOST:-root@10.4.0.5}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGS=${TESS_LOGS:-$ROOT/target/vm-logs}
OUT=$LOGS/bench
VMS=(tessera-1 tessera-2 tessera-3)
CEPH_VMS=(ceph-1 ceph-2 ceph-3)
SIZE=${BENCH_SIZE:-2G}
SECS=${BENCH_TIME:-30}
FILES=${BENCH_FILES:-5000}
WRITE_CACHE=${BENCH_WRITE_CACHE:-64K}
REPEAT=${BENCH_REPEAT:-3}
TESTS=${BENCH_TESTS:-seq,rand,dio,meta,meta-shared,shared-file,jobs}
M=/mnt/bench

log() { echo "== $*" >&2; }

# want GROUP: GROUP is one of BENCH_TESTS.
want() { case ",$TESTS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

vm() {
	local n=$1
	shift
	if [ "$HOST" = local ]; then
		# -T: never interactive (tmux gives the run a tty).
		incus exec -T "$n" -- bash -c "$*" </dev/null
	else
		ssh -o BatchMode=yes "$HOST" incus exec "$n" -- bash -c "$(printf '%q' "$*")"
	fi
}

# quiet VM...: wait (up to 10 minutes) until each running VM uses under
# half a host CPU over 5 s. The VMs not being measured share the measured
# ones' CPUs (ceph-N is pinned to tessera-N's, limits.sh): just booted, the
# ceph VMs spend 3-4 host CPUs each for about 3 minutes (their guests near
# idle), which halved every tessera row of the round run then.
QUIET_PY='
import json, subprocess, sys, time
def use(v):
    try:
        o = subprocess.run(["incus", "query", f"/1.0/instances/{v}/state"], capture_output=True, text=True, check=True).stdout
    except subprocess.CalledProcessError:
        return None
    s = json.loads(o)
    return s["cpu"]["usage"] if s.get("status") == "Running" else None
end = time.time() + 600
while True:
    a = {v: use(v) for v in sys.argv[1:]}
    time.sleep(5)
    busy = {v: (use(v) - u) / 5e9 for v, u in a.items() if u is not None}
    busy = {v: b for v, b in busy.items() if b >= 0.5}
    if not busy or time.time() > end:
        print(" ".join(f"{v}={b:.1f}" for v, b in busy.items()) or "quiet")
        break
'
quiet() {
	local r
	if [ "$HOST" = local ]; then
		r=$(python3 -c "$QUIET_PY" "$@")
	else
		r=$(ssh -o BatchMode=yes "$HOST" python3 -c "$(printf '%q' "$QUIET_PY")" "$@")
	fi
	[ "$r" = quiet ] || log "VMs still busy (host CPUs): $r"
}

data_disk() {
	printf '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_%s--data' "$(printf %s "$1" | sed 's/-/--/g')"
}

result() {
	echo "$1 $2 $3 $4" | tee -a "$OUT/results.txt" >&2
}

# fresh_disk VM: discard VM's data disk, as every case's disks start:
# what an earlier run left on a zvol changes the speed of small writes
# (a 4 KiB write into a 16 KiB record holding data reads the rest from the
# pool's disks first; tessera-1's held incompressible data and did a
# third of the others' random writes).
fresh_disk() {
	vm "$1" "blkdiscard -f $(data_disk "$1") 2>/dev/null"
}

# drop_caches VM...: a cold cache on each VM, then on the host: `zpool sync`
# waits until the pool has written (compressed, zstd-6) what the VMs just
# synced. Without it a read test ran while the host still compressed the
# write test's 6 GiB: its ZFS write threads took the CPUs of the VMs
# reading for up to 15 s, and tess3 seq-read swung 608-1074 MiB/s with the
# zvols far under their read cap (ts.sh, 4 rounds: the round whose read
# found the host's z_wr_iss threads idle read 1074, those that met them at
# 40 host CPUs 608 and 763). Every case, tessera or CephFS, waits alike.
drop_caches() {
	local v
	for v in "$@"; do
		vm "$v" "sync; echo 3 >/proc/sys/vm/drop_caches"
	done
	if [ "$HOST" = local ]; then
		zpool sync
	else
		ssh -o BatchMode=yes "$HOST" zpool sync
	fi
}

# fio_run VM NAME ARGS...: one fio job on VM; prints "MiB/s IOPS".
fio_run() {
	local v=$1 name=$2
	shift 2
	vm "$v" "timeout 900 fio --name=$name --output-format=json $* 2>/dev/null" |
		python3 -c '
import json, sys
j = json.load(sys.stdin)["jobs"]
bw = sum(x["read"]["bw_bytes"] + x["write"]["bw_bytes"] for x in j) / 2**20
io = sum(x["read"]["iops"] + x["write"]["iops"] for x in j)
print(f"{bw:.1f} {io:.0f}")'
}

# cpu_ms VM: kernel CPU time of VM so far (system + irq + softirq, all
# CPUs), in ms.
cpu_ms() {
	vm "$1" "awk '/^cpu / { print (\$4 + \$7 + \$8) * 10 }' /proc/stat"
}

# per_gib MS0 MS1: kernel ms per GiB of $SIZE between two cpu_ms readings.
per_gib() {
	awk -v a="$1" -v b="$2" -v s="$SIZE" 'BEGIN {
		n = s + 0; u = substr(s, length(s));
		g = (u == "G") ? n : (u == "M") ? n / 1024 : (u == "T") ? n * 1024 : n / 2^30;
		printf "%.0f", (b - a) / g }'
}

# dio_tests CASE RUN: O_DIRECT rows of CASE, RUN FN NAME ARGS running a
# fio job (one VM, or every VM at once and summed).
dio_tests() {
	local c=$1 run=$2 r
	log "$c: O_DIRECT sequential write, 1 MiB, 16 in flight"
	r=$($run dwrite --rw=write --bs=1M)
	result "$c" dio-write "${r% *}" MiB/s
	drop_caches "${VMS[@]}"
	log "$c: O_DIRECT sequential read, 1 MiB, 16 in flight"
	r=$($run dread --rw=read --bs=1M)
	result "$c" dio-read "${r% *}" MiB/s
	log "$c: O_DIRECT random 4 KiB reads, 16 in flight, ${SECS} s"
	r=$($run drandread --rw=randread --bs=4k --time_based --runtime="$SECS")
	result "$c" dio-randread-4k "${r#* }" IOPS
	log "$c: O_DIRECT random 4 KiB writes, 16 in flight, ${SECS} s"
	r=$($run drandwrite --rw=randwrite --bs=4k --time_based --runtime="$SECS")
	result "$c" dio-randwrite-4k "${r#* }" IOPS
}

DIO_ARGS="--direct=1 --ioengine=libaio --iodepth=16 --size=$SIZE"
# One VM: dio_one NAME ARGS (the file $M/dio).
dio_one() {
	local name=$1
	shift
	fio_run "${VMS[0]}" "$name" --filename=$M/dio $DIO_ARGS "$@"
}
# Every VM at once, each its own file: p_dio VM I NAME ARGS.
p_dio() {
	local v=$1 i=$2 name=$3
	shift 3
	fio_run "$v" "$name" --filename=$M/dio.$i $DIO_ARGS "$@"
}
dio_all() {
	local name=$1 out
	shift
	out=$(parallel_args p_dio "$name" "$@")
	log "  per node: $(echo "$out" | awk '{printf "%s/%s ", $1, $2}')"
	echo "$out" | awk '{ b += $1; i += $2 } END { printf "%.1f %.0f\n", b, i }'
}

# meta VM DIR [N [PREFIX]]: create, stat (cold cache) and unlink N
# (FILES) files PREFIX* in DIR; prints "creates/s stats/s unlinks/s".
META_PY='
import os, sys, time
d, n = sys.argv[1], int(sys.argv[2])
p = sys.argv[3] if len(sys.argv) > 3 else "f"
os.makedirs(d, exist_ok=True)
t = time.time()
for i in range(n):
    os.close(os.open(f"{d}/{p}{i}", os.O_CREAT | os.O_WRONLY, 0o644))
os.sync()
c = n / (time.time() - t)
open("/proc/sys/vm/drop_caches", "w").write("3")
t = time.time()
for i in range(n):
    os.stat(f"{d}/{p}{i}")
s = n / (time.time() - t)
t = time.time()
for i in range(n):
    os.unlink(f"{d}/{p}{i}")
os.sync()
u = n / (time.time() - t)
print(f"{c:.0f} {s:.0f} {u:.0f}")
'
meta() {
	vm "$1" "timeout 900 python3 -c '$META_PY' $2 ${3:-$FILES} ${4:-f}"
}

# Single-node tests on VM, file system mounted on $M. Case name $1.
single_node() {
	local c=$1 v=${VMS[0]} r
	local t0 t1
	if want seq || want rand; then
		log "$c: sequential write, $SIZE in 1 MiB writes, fsync at the end"
		t0=$(cpu_ms "$v")
		r=$(fio_run "$v" seqwrite --filename=$M/seq --rw=write --bs=1M --size="$SIZE" --end_fsync=1)
		t1=$(cpu_ms "$v")
		! want seq || result "$c" seq-write "${r% *}" MiB/s
		! want seq || result "$c" seq-write-cpu "$(per_gib "$t0" "$t1")" ms/GiB
	fi
	if want seq; then
		drop_caches "$v"
		log "$c: sequential read, cold cache"
		t0=$(cpu_ms "$v")
		r=$(fio_run "$v" seqread --filename=$M/seq --rw=read --bs=1M --size="$SIZE")
		t1=$(cpu_ms "$v")
		result "$c" seq-read "${r% *}" MiB/s
		result "$c" seq-read-cpu "$(per_gib "$t0" "$t1")" ms/GiB
	fi
	if want rand; then
		drop_caches "$v"
		log "$c: random 4 KiB reads, 4 threads, cold cache, ${SECS} s"
		r=$(fio_run "$v" randread --filename=$M/seq --rw=randread --bs=4k --size="$SIZE" \
			--numjobs=4 --time_based --runtime="$SECS" --group_reporting)
		result "$c" rand-read-4k "${r#* }" IOPS
		log "$c: random 4 KiB writes, fsync every 32, ${SECS} s"
		r=$(fio_run "$v" randwrite --filename=$M/seq --rw=randwrite --bs=4k --size="$SIZE" \
			--fsync=32 --time_based --runtime="$SECS")
		result "$c" rand-write-4k "${r#* }" IOPS
	fi
	vm "$v" "rm -f $M/seq"
	if want dio; then
		dio_tests "$c" dio_one
		vm "$v" "rm -f $M/dio"
	fi
	if want meta; then
		log "$c: metadata, $FILES files in one directory"
		r=$(meta "$v" "$M/meta")
		read -r cr st ul <<<"$r"
		result "$c" create "$cr" ops/s
		result "$c" stat-cold "$st" ops/s
		result "$c" unlink "$ul" ops/s
	fi
}

case_xfs() {
	local v=${VMS[0]} d
	d=$(data_disk "$v")
	"$ROOT/tests/vm/harness.sh" up >/dev/null
	relimit
	log "xfs: mkfs.xfs on $v's data disk"
	fresh_disk "$v"
	vm "$v" "umount $M 2>/dev/null; mkfs.xfs -qf $d && mkdir -p $M && mount $d $M"
	single_node xfs
	vm "$v" "umount $M; wipefs -qa $d"
}

case_tess1() {
	local v=${VMS[0]}
	"$ROOT/tests/vm/harness.sh" up >/dev/null
	relimit
	"$ROOT/tests/vm/harness.sh" check >/dev/null
	log "tess1: tessera on $v's data disk"
	fresh_disk "$v"
	vm "$v" "tess nsd create d1 --device $(data_disk "$v") --force >/dev/null
		tess fs create fsb --nsd d1 --slots 3 >/dev/null && tess fs set-write-cache fsb $WRITE_CACHE >/dev/null &&
		tess fs mount fsb $M >/dev/null"
	single_node tess1
	vm "$v" "umount $M"
}

# Three nodes at once: each runs the same job on its own file or
# directory; results are the sums.
parallel() {
	local tmp i
	tmp=$(mktemp -d)
	for i in "${!VMS[@]}"; do
		"$@" "${VMS[i]}" "$i" >"$tmp/$i" &
	done
	wait
	cat "$tmp"/*
	rm -rf "$tmp"
}

# parallel_args FN ARGS...: as parallel, FN VM I ARGS.
parallel_args() {
	local fn=$1 tmp i
	shift
	tmp=$(mktemp -d)
	for i in "${!VMS[@]}"; do
		"$fn" "${VMS[i]}" "$i" "$@" >"$tmp/$i" &
	done
	wait
	cat "$tmp"/*
	rm -rf "$tmp"
}

p_seqwrite() { fio_run "$1" seqwrite --filename=$M/seq.$2 --rw=write --bs=1M --size="$SIZE" --end_fsync=1; }
p_seqread() { fio_run "$1" seqread --filename=$M/seq.$2 --rw=read --bs=1M --size="$SIZE"; }
p_randwrite() {
	fio_run "$1" randwrite --filename=$M/seq.$2 --rw=randwrite --bs=4k --size="$SIZE" \
		--fsync=32 --time_based --runtime="$SECS"
}
p_randread() {
	fio_run "$1" randread --filename=$M/seq.$2 --rw=randread --bs=4k --size="$SIZE" \
		--numjobs=4 --time_based --runtime="$SECS" --group_reporting
}
p_meta_private() { meta "$1" "$M/meta.$2"; }
# One directory for all: a fifth of the files each (they contend).
p_meta_shared() { meta "$1" "$M/shared" $((FILES / 5)) "n$2."; }
# Disjoint 64 MiB ranges of one shared file, 1 MiB writes, fsync. The
# file is made first, sparse and of its full size: fio lays out a file it
# finds missing or short with O_EXCL, and the nodes racing to make it
# then failed with EEXIST (a run of 0 MiB/s, on any file system).
p_sharedfile() {
	fio_run "$1" shared --filename=$M/shared.dat --rw=write --bs=1M --size=64M \
		--offset=$(($2 * 64))M --end_fsync=1
}

sum() { awk -v k="$1" '{s += $k} END {printf "%.0f", s}'; }

# psum K FN: run FN on every VM at once, log each node's column K (an
# uneven split is what tells a slow node from a slow file system), print
# the sum.
psum() {
	local k=$1 out
	shift
	out=$(parallel "$@")
	log "  per node: $(echo "$out" | awk -v k="$k" '{printf "%s ", $k}')"
	echo "$out" | sum "$k"
}

# pmeta FN: run the metadata FN on every VM at once, log each node's
# "creates/s stats/s unlinks/s", print the outputs (a shared-directory
# round 3-8x below the others needs to say which node stalled).
pmeta() {
	local out
	out=$(parallel "$@")
	log "  per node: $(echo "$out" | paste -sd '|' | sed 's/|/ | /g')"
	echo "$out"
}

# The three-node tests, the file system mounted on $M on every VM. Case $1.
multi_node() {
	local c=$1 r
	if want seq || want rand; then
		log "$c: sequential write, $SIZE per node at once"
		r=$(psum 1 p_seqwrite)
		! want seq || result $c seq-write "$r" MiB/s
	fi
	if want seq; then
		drop_caches "${VMS[@]}"
		log "$c: sequential read, each node its own file, cold cache"
		r=$(psum 1 p_seqread)
		result $c seq-read "$r" MiB/s
	fi
	if want rand; then
		drop_caches "${VMS[@]}"
		log "$c: random 4 KiB reads, 4 threads per node, cold cache"
		r=$(psum 2 p_randread)
		result $c rand-read-4k "$r" IOPS
		log "$c: random 4 KiB writes, fsync every 32, each node its own file"
		r=$(psum 2 p_randwrite)
		result $c rand-write-4k "$r" IOPS
	fi
	vm "${VMS[0]}" "rm -f $M/seq.*"
	if want dio; then
		dio_tests "$c" dio_all
		vm "${VMS[0]}" "rm -f $M/dio.*"
	fi
	if want meta; then
		log "$c: metadata, each node in its own directory"
		r=$(pmeta p_meta_private)
		result $c create "$(sum 1 <<<"$r")" ops/s
		result $c stat-cold "$(sum 2 <<<"$r")" ops/s
		result $c unlink "$(sum 3 <<<"$r")" ops/s
	fi
	if want meta-shared; then
		log "$c: metadata, every node in one shared directory"
		vm "${VMS[0]}" "mkdir -p $M/shared"
		r=$(pmeta p_meta_shared)
		result $c create-shared-dir "$(sum 1 <<<"$r")" ops/s
		result $c stat-cold-shared-dir "$(sum 2 <<<"$r")" ops/s
		result $c unlink-shared-dir "$(sum 3 <<<"$r")" ops/s
	fi
	if want shared-file; then
		log "$c: every node writes its own range of one shared file"
		vm "${VMS[0]}" "truncate -s $((${#VMS[@]} * 64))M $M/shared.dat && sync"
		r=$(psum 1 p_sharedfile)
		result $c shared-file-write "$r" MiB/s
	fi
}

case_tess3() { tess_multi tess3 1; }

# tess3c2: as tess3 with two copies of every data and metadata block, each
# disk its own failure group (GPFS -m 2 -r 2); compare with ceph3c2.
case_tess3c2() { tess_multi tess3c2 2; }

# tess_multi CASE COPIES
tess_multi() {
	local i case=$1 copies=$2
	"$ROOT/tests/vm/harness.sh" up >/dev/null
	relimit
	"$ROOT/tests/vm/harness.sh" check >/dev/null
	log "$case: tessera striped over three data disks, $copies cop(ies), mounted on every VM"
	for i in "${!VMS[@]}"; do
		fresh_disk "${VMS[i]}"
		vm "${VMS[i]}" "tess nsd create d$((i + 1)) --device $(data_disk "${VMS[i]}") --fg $((i + 1)) --force >/dev/null"
	done
	sleep 2
	vm "${VMS[0]}" "tess fs create fsb --nsd d1 --nsd d2 --nsd d3 --slots 3 --copies $copies --meta-copies $copies >/dev/null &&
		tess fs set-write-cache fsb $WRITE_CACHE >/dev/null"
	sleep 2
	for i in "${VMS[@]}"; do
		vm "$i" "tess fs mount fsb $M >/dev/null"
	done
	multi_node "$case"
	if want jobs; then
		if [ "$copies" -lt 2 ]; then
			replicate_job "$case"
		else
			copies_jobs "$case"
		fi
	fi
	for i in "${VMS[@]}"; do
		vm "$i" "umount $M"
	done
}

# job_mib OUT: MiB per second of a job's output (`job N: ..., B blocks
# moved` lines of 64 KiB blocks, then "secs S").
job_mib() {
	awk '/blocks moved/ { for (i = 1; i <= NF; i++) if ($(i + 1) == "blocks") n = $i }
		/^secs / { s = $2 } END { printf "%.0f", n * 64 / 1024 / s }' <<<"$1"
}

# replicate_job CASE: one copy of every block of $SIZE of data added (the
# file system made with one copy of each, up to three): `tess fs
# set-copies 2` runs a replicate job (GPFS mmrestripefs -R), MiB of copies
# written per second.
replicate_job() {
	local c=$1 out
	vm "${VMS[0]}" "rm -rf $M/*; mkdir -p $M/jobs"
	fio_run "${VMS[0]}" jobs --filename=$M/jobs/data --rw=write --bs=1M --size="$SIZE" --end_fsync=1 >/dev/null
	log "$c: replicate: a second copy of every block of $SIZE"
	out=$(vm "${VMS[0]}" "s=\$(date +%s.%N); tess fs set-copies fsb 2; echo secs \$(echo \"\$(date +%s.%N) - \$s\" | bc)")
	result "$c" replicate "$(job_mib "$out")" MiB/s
	vm "${VMS[0]}" "tess fs set-copies fsb 1 >/dev/null; rm -rf $M/jobs"
}

# copies_jobs CASE: the background work of block copies (§12.7). scrub:
# every copy of $SIZE of data read and compared (`tess fs scrub`, MiB of
# data per second). repair: d3 stopped while that data is overwritten,
# then started: the repair job rewrites the copies it missed (MiB of copies
# rewritten per second, from the job's blocks moved, of 64 KiB, the one
# block size, and its time).
copies_jobs() {
	local c=$1 out mib secs
	vm "${VMS[0]}" "rm -rf $M/*; mkdir -p $M/jobs"
	fio_run "${VMS[0]}" jobs --filename=$M/jobs/data --rw=write --bs=1M --size="$SIZE" --end_fsync=1 >/dev/null
	log "$c: scrub of $SIZE, two copies compared"
	out=$(vm "${VMS[0]}" "s=\$(date +%s.%N); tess fs scrub fsb; echo secs \$(echo \"\$(date +%s.%N) - \$s\" | bc)")
	mib=$(awk '/^scrubbed / { v = $2; u = $3; sub(/:$/, "", u); m = (u == "GiB") ? 1024 : (u == "MiB") ? 1 : (u == "KiB") ? 1 / 1024 : 1 / 1048576; print v * m }' <<<"$out")
	secs=$(awk '/^secs / { print $2 }' <<<"$out")
	result "$c" scrub "$(awk -v m="$mib" -v s="$secs" 'BEGIN { printf "%.0f", m / s }')" MiB/s
	# Overwritten, not new: new blocks go to the disks that are up and
	# leave nothing to repair.
	log "$c: repair: d3 stopped while the $SIZE is overwritten, then started"
	vm "${VMS[0]}" "tess nsd stop d3 >/dev/null"
	fio_run "${VMS[0]}" jobs --filename=$M/jobs/data --rw=write --bs=1M --size="$SIZE" --overwrite=1 --end_fsync=1 >/dev/null
	out=$(vm "${VMS[0]}" "tess nsd start d3")
	mib=$(awk '/blocks moved/ { for (i = 1; i <= NF; i++) if ($(i + 1) == "blocks") n = $i } END { print n * 64 / 1024 }' <<<"$out")
	secs=$(awk '/^repaired d3 / { print $(NF - 1) }' <<<"$out")
	result "$c" repair "$(awk -v m="$mib" -v s="$secs" 'BEGIN { printf "%.0f", m / s }')" MiB/s
}

# CephFS on the ceph VMs (tests/vm/ceph.sh create first): ceph1, one OSD
# (ceph-1's data disk) and the client on ceph-1, like tess1; ceph3, an OSD
# on each VM, pools of one copy over all three (like tess3, striped
# without mirrors), mounted on every VM. The MDS runs on ceph-1.
case_ceph1() {
	local VMS=("${CEPH_VMS[@]}")
	"$ROOT/tests/vm/ceph.sh" osd --fresh ceph-1 >/dev/null
	log "ceph1: CephFS on ceph-1's OSD, mounted on ceph-1"
	"$ROOT/tests/vm/ceph.sh" fs cfs1 0 >/dev/null
	"$ROOT/tests/vm/ceph.sh" mount cfs1 ceph-1
	"$ROOT/tests/vm/ceph.sh" unlag start
	single_node ceph1
	"$ROOT/tests/vm/ceph.sh" unlag stop
	"$ROOT/tests/vm/ceph.sh" umount ceph-1
}

case_ceph3() { ceph_multi ceph3 1; }

# ceph3c2: pools of size 2 (min_size 1), one copy per OSD host.
case_ceph3c2() { ceph_multi ceph3c2 2; }

ceph_multi() {
	local VMS=("${CEPH_VMS[@]}") case=$1 size=$2
	"$ROOT/tests/vm/ceph.sh" osd --fresh "${VMS[@]}" >/dev/null
	log "$case: CephFS over three OSDs, pools of size $size, mounted on every VM"
	CEPH_SIZE=$size "$ROOT/tests/vm/ceph.sh" fs cfs3 0 1 2 >/dev/null
	"$ROOT/tests/vm/ceph.sh" mount cfs3 "${VMS[@]}"
	"$ROOT/tests/vm/ceph.sh" unlag start
	multi_node "$case"
	"$ROOT/tests/vm/ceph.sh" unlag stop
	"$ROOT/tests/vm/ceph.sh" umount "${VMS[@]}"
}

# Disk caps again: `harness.sh up` restarts a VM whose module is stuck,
# and a restart drops its caps.
relimit() {
	[ "${BENCH_LIMITS:-1}" = 0 ] || "$ROOT/tests/vm/limits.sh" apply >/dev/null
}

table() {
	python3 - "$OUT/results.txt" <<'PY'
import statistics, sys
runs, cases = {}, []
for line in open(sys.argv[1]):
    c, t, v, u = line.split()
    if c not in cases:
        cases.append(c)
    runs.setdefault((t, u), {}).setdefault(c, []).append(float(v))
# The median of a case's runs (BENCH_REPEAT).
rows = {k: {c: statistics.median(v) for c, v in r.items()} for k, r in runs.items()}
# tess1/xfs: one node against XFS on the same (capped) disk. tess3/tess1:
# three nodes against one; 3.00 is linear scaling (each node has its own
# capped disk, link and CPUs, see limits.sh).
ratios = [(a, b) for a, b in (("tess1", "xfs"), ("tess3", "tess1"), ("tess1", "ceph1"), ("tess3", "ceph3"), ("tess3c2", "ceph3c2"))
          if a in cases and b in cases]
print("| test | unit | " + " | ".join(cases) + "".join(f" | {a}/{b}" for a, b in ratios) + " |")
print("|---|---|" + "---|" * (len(cases) + len(ratios)))
for (t, u), r in rows.items():
    cells = [f"{r[c]:.0f}" if c in r else "" for c in cases]
    cells += [f"{r[a] / r[b]:.2f}" if r.get(b) and a in r else "" for a, b in ratios]
    print(f"| {t} | {u} | " + " | ".join(cells) + " |")
n = max(len(v) for r in runs.values() for v in r.values())
print(f"\nMedians of up to {n} runs; every run, lowest-highest:\n")
print("| test | " + " | ".join(cases) + " |")
print("|---|" + "---|" * len(cases))
for (t, u), r in runs.items():
    print(f"| {t} | " + " | ".join(f"{min(r[c]):.0f}-{max(r[c]):.0f}" if c in r else "" for c in cases) + " |")
PY
}

mkdir -p "$OUT"
# Each VM its own disk, link and CPUs (limits.sh); BENCH_LIMITS=0: none.
# Results of earlier runs are kept with BENCH_APPEND=1.
[ "${BENCH_APPEND:-0}" = 1 ] || : >"$OUT/results.txt"
if [ "${BENCH_LIMITS:-1}" != 0 ]; then
	: >"$OUT/limits.txt"
	case " ${*:-xfs} " in *" xfs"* | *" tess"*) "$ROOT/tests/vm/limits.sh" apply >>"$OUT/limits.txt" ;; esac
	case " $* " in *" ceph"*) LIMIT_VMS="${CEPH_VMS[*]}" "$ROOT/tests/vm/limits.sh" apply >>"$OUT/limits.txt" ;; esac
	cat "$OUT/limits.txt" >&2
else
	echo "no limits" >"$OUT/limits.txt"
fi
for ((i = 1; i <= REPEAT; i++)); do
	for c in "${@:-xfs tess1 tess3}"; do
		for k in $c; do
			# A VM restart (harness up, a stuck module) drops its disk caps.
			if [ "${BENCH_LIMITS:-1}" != 0 ]; then
				case $k in
				ceph*) LIMIT_VMS="${CEPH_VMS[*]}" "$ROOT/tests/vm/limits.sh" apply >/dev/null ;;
				*) "$ROOT/tests/vm/limits.sh" apply >/dev/null ;;
				esac
			fi
			case $k in
			ceph*) quiet "${VMS[@]}" ;;
			*) quiet "${CEPH_VMS[@]}" ;;
			esac
			log "$k: round $i/$REPEAT"
			"case_$k"
		done
	done
done
{
	table
	echo
	echo "Limits:"
	sed 's/^/    /' "$OUT/limits.txt"
} | tee "$OUT/results.md"
