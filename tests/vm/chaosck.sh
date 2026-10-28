#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check every acknowledged file of the chaos workload:
#   chaosck.sh MNT LIST
# LIST has "NAME SIZE" lines (chaosw.sh); each file must exist with exactly
# the content it was written with.
#
# Read by CHAOSCK_JOBS (8) readers at once: each file costs token round
# trips (and revokes from the writers), so one reader checked ~100 files a
# minute while the workload ran and a check of 10 000 files outlasted the
# watchdog's 60 silent minutes (release8). Each reader says how far it got
# every 500 files, which also shows the watchdog the check is moving.
m=$1 list=$2 jobs=${CHAOSCK_JOBS:-8}
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
split -n "l/$jobs" -d "$list" "$tmp/part."
for p in "$tmp"/part.*; do
	(
		bad=0 n=0
		while read -r name size; do
			n=$((n + 1))
			want=$(yes "$name" | head -c "$size" | md5sum)
			got=$(md5sum 2>/dev/null <"$m/w/$name")
			if [ "$want" != "$got" ]; then
				echo "LOST or WRONG: $name ($size bytes)"
				bad=$((bad + 1))
			fi
			[ $((n % 500)) = 0 ] && echo "(${p##*.}: $n checked)"
		done <"$p"
		echo "$n $bad" >"$p.res"
	) &
done
wait
n=0 bad=0
for p in "$tmp"/part.??; do
	read -r a b <"$p.res" 2>/dev/null || {
		echo "reader ${p##*.} did not finish"
		exit 1
	}
	n=$((n + a)) bad=$((bad + b))
done
echo "$n acknowledged files checked, $bad bad"
[ $bad = 0 ]
