#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# The release check: everything a release must pass, in one command, with
# one report. Runs from the committed tree (HEAD) and installs the release
# packages, not a development deploy.
#
#   tests/vm/release-check.sh [STAGE...]
#   tests/vm/release-check.sh --prepare      (here, then:)
#   tests/vm/vault.sh start --stall 60 --max 2880 release 'tests/vm/release-check.sh package harness chaos pjdfstest bench'
#
# --prepare runs the local stage and makes the source tarball (the release
# packages' source, HEAD only) into dist/prebuilt, which a copy of the tree
# without .git (vault.sh) builds the packages from.
#
# Stages, in order (all by default):
#   local     cargo fmt --check, clippy -D warnings, the workspace tests,
#             the generated header up to date
#   package   release packages built and installed on every VM (DKMS)
#   harness   single cluster stress failover slots panic copies pools upgrade
#   chaos     CHAOS_RUNS (3) chaos runs of CHAOS_ROUNDS (6) rounds, each on
#             freshly restarted VMs, every one clean
#   pjdfstest the pjdfstest POSIX compliance suite (238 test files, ~8800
#             assertions) on a mounted cluster file system, then offline fsck
#   bench     tests/vm/bench.sh: XFS, one and three nodes, three nodes with
#             two copies, and CephFS the same way on the ceph VMs (made by
#             tests/vm/ceph.sh create; BENCH_CEPH=0 skips Ceph), in rounds
#             of every case
#
# The VMs are restarted before each stage. A failed stage is recorded and
# the next one runs (each starts from a clean cluster); the exit status is
# 0 only if every stage passed. Report: target/vm-logs/release/report.md
# (stage, result, time, the lines that say why); each stage's full output
# in target/vm-logs/release/STAGE.log.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
H=$ROOT/tests/vm/harness.sh
OUT=$ROOT/target/vm-logs/release
CHAOS_RUNS=${CHAOS_RUNS:-3}
CHAOS_ROUNDS=${CHAOS_ROUNDS:-6}
STAGES=${*:-local package harness chaos pjdfstest bench}
mkdir -p "$OUT"
REPORT=$OUT/report.md
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)
if [ "${1:-}" = --prepare ]; then
	mkdir -p "$ROOT/dist/prebuilt"
	rm -f "$ROOT/dist/prebuilt/"*
	(cd "$ROOT" && cargo fmt --all -- --check && cargo clippy --workspace --all-targets --quiet -- -D warnings &&
		cargo test --workspace --quiet && tests/vm/harness.sh check_header) || exit 1
	"$ROOT/dist/package.sh" "$ROOT/dist/prebuilt" >/dev/null || exit 1
	echo "$(git -C "$ROOT" rev-parse --short HEAD) $(date -u '+%F %T UTC'), local checks passed" >"$ROOT/dist/prebuilt/REVISION"
	ls -la "$ROOT/dist/prebuilt"
	exit 0
fi
rev=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || cat "$ROOT/dist/prebuilt/REVISION" 2>/dev/null)
dirty=$(git -C "$ROOT" status --porcelain --untracked-files=no 2>/dev/null | wc -l)
failed=0

{
	echo "# Release check: tessera $ver ($rev)"
	echo
	echo "Started $(date -u '+%F %T UTC')."
	[ "$dirty" = 0 ] || echo "**Working tree has $dirty uncommitted changes**: the packages hold HEAD only; local checks see the working tree."
	echo
	echo "| Stage | Result | Time | Notes |"
	echo "|---|---|---|---|"
} >"$REPORT"

# stage NAME CMD...: run, log, add a report row (notes: the lines that
# matter from the log).
stage() {
	local name=$1 t0=$SECONDS rc notes
	shift
	echo "== stage $name: $(date '+%T')"
	"$@" >"$OUT/$name.log" 2>&1
	rc=$?
	notes=$(grep -aE '^== (PASS|FAIL)|^######## |FAIL:|LOST|Failures:|Passed all|All tests successful|Files=[0-9]+, Tests=[0-9]+|problems' "$OUT/$name.log" |
		grep -avE 'PASS: 3 nodes, membership' | tail -n 6 | sed 's/|/\\|/g' | tr '\n' ';' | sed 's/;$//; s/;/<br>/g')
	if [ $rc = 0 ]; then
		echo "| $name | PASS | $(((SECONDS - t0) / 60)) min | $notes |" >>"$REPORT"
		echo "== stage $name: PASS"
	else
		failed=$((failed + 1))
		echo "| $name | **FAIL** ($rc) | $(((SECONDS - t0) / 60)) min | $notes |" >>"$REPORT"
		echo "== stage $name: FAIL ($rc); log: $OUT/$name.log"
	fi
}

# A command on the VM host (locally when run there, TESS_HOST=local).
host() {
	if [ "${TESS_HOST:-root@10.4.0.5}" = local ]; then
		sh -c "$1"
	else
		ssh "${TESS_HOST:-root@10.4.0.5}" "$1"
	fi
}

local_checks() {
	cd "$ROOT" || return 1
	cargo fmt --all -- --check &&
		cargo clippy --workspace --all-targets --quiet -- -D warnings &&
		cargo test --workspace --quiet &&
		"$H" check_header
}

# Every step, each from a cleanup (a failed one does not hide the rest).
harness_steps() {
	local s rc=0
	"$H" restart || return 1
	for s in single cluster stress failover slots panic copies pools upgrade; do
		echo "######## $s"
		if timeout 3600 "$H" "$s"; then
			echo "######## $s PASS"
		else
			echo "######## $s FAIL"
			"$H" evidence "$OUT/evidence-$s"
			"$H" restart
			rc=1
		fi
	done
	return $rc
}

chaos_runs() {
	local i rc=0
	for i in $(seq "$CHAOS_RUNS"); do
		"$H" restart || return 1
		echo "######## chaos run $i/$CHAOS_RUNS"
		if CHAOS_ROUNDS=$CHAOS_ROUNDS timeout 14400 "$H" chaos; then
			echo "######## chaos run $i PASS"
		else
			echo "######## chaos run $i FAIL"
			"$H" evidence "$OUT/evidence-chaos-$i"
			rc=1
		fi
		cp "$ROOT/target/vm-logs/step.chaos" "$OUT/chaos-$i.step" 2>/dev/null || true
	done
	return $rc
}

pjdfstest_run() {
	local rc=0
	"$H" restart || return 1
	if timeout 3600 "$H" pjdfstest; then
		echo "######## pjdfstest PASS"
	else
		echo "######## pjdfstest FAIL"
		"$H" evidence "$OUT/evidence-pjdfstest"
		rc=1
	fi
	cp -r "$ROOT/target/vm-logs/pjdfstest" "$OUT/pjdfstest" 2>/dev/null || true
	return $rc
}

xfstests_all() {
	local b rc=0 n=${XFSTESTS_BATCHES:-33}
	"$H" restart || return 1
	for ((b = 1; b <= n; b += 3)); do
		echo "######## xfstests batches $b-$((b + 2))"
		if XFSTESTS_BATCH=$b timeout 7200 "$H" xfstests; then
			echo "######## batches $b PASS"
		else
			echo "######## batches $b FAIL"
			rc=1
		fi
		cp -r "$ROOT/target/vm-logs/xfstests" "$OUT/xfstests-$b" 2>/dev/null || true
	done
	return $rc
}

bench_run() {
	local v rc cases="xfs tess1 tess3 tess3c2"
	"$H" restart || return 1
	if [ "${BENCH_CEPH:-1}" != 0 ]; then
		# One bench of both, round after round (bench.sh), so that the
		# host's pool treats them alike: the ceph VMs up beside the
		# tessera ones (ceph-N pinned to tessera-N's CPUs, limits.sh;
		# the cluster not being measured is idle: bench.sh waits for it).
		for v in ceph-1 ceph-2 ceph-3; do host "incus start $v" 2>/dev/null || true; done
		cases="$cases ceph1 ceph3 ceph3c2"
	fi
	# shellcheck disable=SC2086 # the case list
	"$ROOT/tests/vm/bench.sh" $cases
	rc=$?
	if [ "${BENCH_CEPH:-1}" != 0 ]; then
		for v in ceph-1 ceph-2 ceph-3; do host "incus stop --force $v" || true; done
	fi
	[ $rc = 0 ] || return 1
	cp "$ROOT/target/vm-logs/bench/results.md" "$OUT/bench.md"
}

for s in $STAGES; do
	case $s in
	local) stage local local_checks ;;
	package) stage package sh -c "'$H' restart && '$H' package" ;;
	harness) stage harness harness_steps ;;
	chaos) stage chaos chaos_runs ;;
	pjdfstest) stage pjdfstest pjdfstest_run ;;
	xfstests) stage xfstests xfstests_all ;;
	bench) stage bench bench_run ;;
	*)
		echo "unknown stage $s" >&2
		exit 2
		;;
	esac
done

{
	echo
	echo "Finished $(date -u '+%F %T UTC'): $failed failed stage(s)."
	[ -f "$OUT/bench.md" ] && { echo; echo "## Benchmark"; echo; cat "$OUT/bench.md"; }
} >>"$REPORT"
cat "$REPORT"
[ "$failed" = 0 ]
