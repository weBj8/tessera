#!/usr/bin/env bash
# Checks the Quint specs and replays them on the real code (docs/development.md,
# "Protocol models"). Needs `quint` (npm install -g @informalsystems/quint) and
# Java 17 or later in PATH; the first exhaustive check downloads Apalache
# (190 MB; behind a proxy set NODE_USE_ENV_PROXY=1, and no_proxy=localhost).
#
#   check.sh            every step, side by side
#   check.sh STEP...    anchors | simulate | exhaust | exhaust_handover |
#                       exhaust_recovery | exhaust_nsd_settle |
#                       exhaust_inode_reuse | exhaust_plocks |
#                       exhaust_plock_failures | exhaust_plock_order |
#                       exhaust_writeback | exhaust_queues |
#                       exhaust_queues_barrier | exhaust_queues_recovery |
#                       exhaust_repair | rules | replay |
#                       exhaust_long (many minutes, not part of "every step")
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
export no_proxy="${no_proxy:+$no_proxy,}localhost,127.0.0.1"

specs=(tokens handover recovery nsd_settle inode_reuse plocks plock_failures plock_order writeback queues queues_barrier queues_recovery repair)
# The module to check where it is not named as the file: an instance.
declare -A main=([repair]=repairData)

# The kernel C a model writes down by hand is still what it was compared with.
anchors() { python3 "$root/specs/quint/anchors.py" check; }
simulate() {
	local s
	for s in "${specs[@]}"; do
		quint run "$s.qnt" --main="${main[$s]:-$s}" --invariant=safe --max-steps=60 \
			--max-samples="${TESS_SPEC_SAMPLES:-400000}" --n-threads="$(($(nproc) / 4 + 1))"
	done
}
# Every state of an instance small enough.
verify() { # SPEC STEP PORT [MODULE]
	local d rc=0
	d=$(mktemp -d)
	(cd "$d" && quint verify "$root/specs/quint/$1.qnt" --main="${4:-$1}" --step="$2" \
		--invariant=safe --backend=tlc --server-endpoint="localhost:$3") || rc=$?
	rm -rf "$d"
	return $rc
}
# Three requests: 1.2 million states, about 20 s.
exhaust() { verify tokens stepFew 8871; }
# Three views.
exhaust_handover() { verify handover stepFewer 8872; }
# Three views, nodes failing, expelled or withdrawing, a manager at most once:
# 10 million states, about 4 minutes.
exhaust_recovery() { verify recovery stepAll 8874; }
# Remote NSD writes with NsdSettle and lease/view fencing: 14 million states,
# about 80 s.
exhaust_nsd_settle() { verify nsd_settle stepFew 8875; }
# Inode reuse, writes on their way, orphan freeing, Range revokes and evicted
# inodes: 42 million states.
exhaust_inode_reuse() { verify inode_reuse step 8876; }
# POSIX locks moving between two managers, answers lost and requests late:
# 50 million states, about 4 minutes.
exhaust_plocks() { verify plocks stepFew 8877; }
# The lock of a node that fails or withdraws, four views: 22 million states, a
# few minutes.
exhaust_plock_failures() { verify plock_failures stepFew 8881; }
# The requests a lock home remembers: 2.8 million states, about 4 minutes.
exhaust_plock_order() { verify plock_order stepFew 8882; }
# Three writeback passes on two files, their groups and the bounds.
exhaust_writeback() { verify writeback step 8879; }
# A disk down and repaired in up to four changes of its state, two nodes, one
# failing: a data block, then a metadata block. 10 minutes.
exhaust_repair() {
	verify repair step 8883 repairDataCrash && verify repair step 8883 repairMetaCrash
}
# What works wait for on two nodes, files freed for one of them.
exhaust_queues() { verify queues stepFew 8880; }
# Barrier revokes, missed-copy commits, metadata revokes and service queue.
exhaust_queues_barrier() { verify queues_barrier step 8886; }
# Recovery, NSD view-drain fencing, NsdSettle and small/large NSD queues.
exhaust_queues_recovery() { verify queues_recovery step 8887; }
# The models turn on the rules they name: with these switched off, INVARIANT
# has to break.
broken() { # SPEC[:MODULE] INVARIANT PORT RULE...
	local spec=${1%:*} main=${1#*:} inv=$2 port=$3 d rule rc=0
	shift 3
	d=$(mktemp -d)
	cp "$root/specs/quint/$spec.qnt" "$d"
	for rule in "$@"; do
		grep -q "\b$rule = true" "$d/$spec.qnt" || { echo "no rule $rule in $spec"; rc=1; }
		sed -i "s/\b$rule = true/$rule = false/" "$d/$spec.qnt"
	done
	if [ $rc = 0 ]; then
		(cd "$d" && quint verify "$spec.qnt" --main="$main" --step=step --invariant="$inv" \
			--backend=tlc --server-endpoint="localhost:$port") >"$d/out" 2>&1 || true
		grep -q '^\[violation\]' "$d/out" || { rc=1; tail -20 "$d/out"; }
	fi
	[ $rc = 0 ] && echo "ok    $main without $*" || echo "FAIL  $main holds without $*"
	rm -rf "$d"
	return $rc
}
rules() {
	local rule port=8890 rc=0 p pids=()
	for rule in RANGE_FIRST VISIT_ALL VISIT_WAITS OPEN_XW OWN_WAITS MAP_CHECKS NOTE_LOOKS; do
		broken inode_reuse safe $port $rule &
		port=$((port + 1))
		pids+=($!)
	done
	broken writeback live $port COUNT_LATE SUBMIT_FIRST &
	pids+=($!)
	for rule in PIECE_OFF REAPS_APART RANGES_APART FLUSHES_APART REAP_UNPINNED; do
		port=$((port + 1))
		broken queues live $port $rule &
		pids+=($!)
	done
	for rule in REVOKE_SKIPS_COMMIT REVOKE_SKIPS_MISSED BARRIER_ONE_PER_MOUNT NO_SERVICE_BARRIER FLUSHES_APART; do
		port=$((port + 1))
		broken queues_barrier live $port $rule &
		pids+=($!)
	done
	for rule in RECOVER_APART FLUSH_OFF_NSD SERVICE_OFF_NSD ORPHANS_OFF_RECOVER; do
		port=$((port + 1))
		broken queues_recovery live $port $rule &
		pids+=($!)
	done
	for rule in NONE_BEHIND MANAGER_WAITS RECORD_HOLDS BARRIER_LISTS INTENT_PAST_DOWN LISTED_FIRST LISTS_RECOVERING JOB_COMMITS MARKS_EXPIRE MANAGER_FIRST BEGIN_WAITS; do
		port=$((port + 1))
		broken repair:repairDataCrash safe $port $rule &
		pids+=($!)
	done
	for p in "${pids[@]}"; do wait "$p" || rc=1; done
	return $rc
}
# Four views: up to hundreds of millions of states, many minutes. Only when
# named. The last two are of three nodes, none failing.
exhaust_long() {
	verify handover stepFew 8873 && verify nsd_settle step 8878 &&
		verify queues step 8885 &&
		verify repair step 8884 repairDataThree && verify repair step 8884 repairMetaThree
}
replay() {
	# (`quint` keeps every trace in memory.)
	NODE_OPTIONS=--max-old-space-size=16000 cargo test --manifest-path "$root/crates/tess-mbt/Cargo.toml"
}

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
steps=("$@")
[ ${#steps[@]} -gt 0 ] || steps=(anchors simulate exhaust exhaust_handover exhaust_recovery exhaust_nsd_settle exhaust_inode_reuse exhaust_plocks exhaust_plock_failures exhaust_plock_order exhaust_writeback exhaust_queues exhaust_queues_barrier exhaust_queues_recovery exhaust_repair rules replay)
for s in "${specs[@]}"; do quint typecheck "$s.qnt"; done
pids=()
for s in "${steps[@]}"; do
	case $s in anchors | simulate | exhaust | exhaust_handover | exhaust_recovery | exhaust_nsd_settle | exhaust_inode_reuse | exhaust_plocks | exhaust_plock_failures | exhaust_plock_order | exhaust_writeback | exhaust_queues | exhaust_queues_barrier | exhaust_queues_recovery | exhaust_repair | rules | exhaust_long | replay) ;; *) echo "unknown step $s" >&2; exit 2 ;; esac
	("$s") >"$out/$s" 2>&1 &
	pids+=($!)
done
rc=0
for i in "${!steps[@]}"; do
	if wait "${pids[$i]}"; then
		echo "ok    ${steps[$i]}"
	else
		rc=1
		echo "FAIL  ${steps[$i]}"
		tail -60 "$out/${steps[$i]}"
	fi
done
exit $rc
