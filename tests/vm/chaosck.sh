#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check every acknowledged file of the chaos workload:
#   chaosck.sh MNT LIST
# LIST has "NAME SIZE" lines (chaosw.sh); each file must exist with exactly
# the content it was written with.
m=$1 bad=0 n=0
while read -r name size; do
	n=$((n + 1))
	want=$(yes "$name" | head -c "$size" | md5sum)
	got=$(md5sum <"$m/w/$name" 2>/dev/null)
	if [ "$want" != "$got" ]; then
		echo "LOST or WRONG: $name ($size bytes)"
		bad=$((bad + 1))
	fi
done <"$2"
echo "$n acknowledged files checked, $bad bad"
[ $bad = 0 ]
