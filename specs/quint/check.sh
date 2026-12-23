#!/usr/bin/env bash
# Checks the Quint specs and replays them on the real code (docs/development.md,
# "Protocol models"). Needs `quint` (npm install -g @informalsystems/quint) and
# Java 17 or later in PATH; the first exhaustive check downloads Apalache
# (190 MB; behind a proxy set NODE_USE_ENV_PROXY=1, and no_proxy=localhost).
#
#   check.sh            every step, side by side
#   check.sh STEP...    simulate | exhaust | replay
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
export no_proxy="${no_proxy:+$no_proxy,}localhost,127.0.0.1"

simulate() {
	quint run tokens.qnt --invariant=safe --max-steps=60 \
		--max-samples="${TESS_SPEC_SAMPLES:-400000}" --n-threads="$(($(nproc) / 4 + 1))"
}
# Every state with three requests: 1.2 million, about 20 s.
exhaust() {
	local d
	d=$(mktemp -d)
	(cd "$d" && quint verify "$root/specs/quint/tokens.qnt" --step=stepFew \
		--invariant=safe --backend=tlc --server-endpoint=localhost:8871)
	rm -rf "$d"
}
replay() {
	cargo test --manifest-path "$root/crates/tess-mbt/Cargo.toml"
}

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
steps=("$@")
[ ${#steps[@]} -gt 0 ] || steps=(simulate exhaust replay)
quint typecheck tokens.qnt
pids=()
for s in "${steps[@]}"; do
	case $s in simulate | exhaust | replay) ;; *) echo "unknown step $s" >&2; exit 2 ;; esac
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
