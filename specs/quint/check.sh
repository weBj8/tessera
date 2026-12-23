#!/usr/bin/env bash
# Checks the Quint specs and replays them on the real code (docs/development.md,
# "Protocol models"). Needs `quint` (npm install -g @informalsystems/quint) and
# Java 17 or later in PATH; the first exhaustive check downloads Apalache
# (190 MB; behind a proxy set NODE_USE_ENV_PROXY=1, and no_proxy=localhost).
#
#   check.sh            every step, side by side
#   check.sh STEP...    simulate | exhaust | exhaust_handover |
#                       exhaust_recovery | replay | exhaust_long (many
#                       minutes, not part of "every step")
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
export no_proxy="${no_proxy:+$no_proxy,}localhost,127.0.0.1"

specs=(tokens handover recovery nsd_settle inode_reuse)

simulate() {
	local s
	for s in "${specs[@]}"; do
		quint run "$s.qnt" --invariant=safe --max-steps=60 \
			--max-samples="${TESS_SPEC_SAMPLES:-400000}" --n-threads="$(($(nproc) / 4 + 1))"
	done
}
# Every state of an instance small enough.
verify() { # SPEC STEP PORT
	local d rc=0
	d=$(mktemp -d)
	(cd "$d" && quint verify "$root/specs/quint/$1.qnt" --step="$2" \
		--invariant=safe --backend=tlc --server-endpoint="localhost:$3") || rc=$?
	rm -rf "$d"
	return $rc
}
# Three requests: 1.2 million states, about 20 s.
exhaust() { verify tokens stepFew 8871; }
# Three views.
exhaust_handover() { verify handover stepFewer 8872; }
# Four views, one node failing: 4.5 million states.
exhaust_recovery() { verify recovery step 8874; }
# Remote NSD writes with NsdSettle and lease/view fencing.
exhaust_nsd_settle() { verify nsd_settle step 8875; }
# Inode reuse, generation checks, orphan freeing and Range revokes.
exhaust_inode_reuse() { verify inode_reuse step 8876; }
# Four views: tens of millions of states, many minutes. Only when named.
exhaust_long() { verify handover stepFew 8873; }
replay() {
	cargo test --manifest-path "$root/crates/tess-mbt/Cargo.toml"
}

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
steps=("$@")
[ ${#steps[@]} -gt 0 ] || steps=(simulate exhaust exhaust_handover exhaust_recovery exhaust_nsd_settle exhaust_inode_reuse replay)
for s in "${specs[@]}"; do quint typecheck "$s.qnt"; done
pids=()
for s in "${steps[@]}"; do
	case $s in simulate | exhaust | exhaust_handover | exhaust_recovery | exhaust_nsd_settle | exhaust_inode_reuse | exhaust_long | replay) ;; *) echo "unknown step $s" >&2; exit 2 ;; esac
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
