#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Small file operations run inside a test VM by tests/vm/harness.sh for the
# shared cluster step. Every command prints a result the harness compares
# across nodes.
#
# Usage: clusterops.sh CMD ARGS...
#   put FILE BYTES          write BYTES random bytes, print sha256
#   sha FILE                print sha256 of FILE
#   append FILE TEXT        append a line
#   cat FILE                print FILE
#   mkmany DIR PREFIX N     create DIR/PREFIX-1..N, each holding its name
#   rmodd DIR PREFIX N      remove the odd-numbered ones
#   check DIR PREFIX N      every even-numbered file holds its name
#   ls DIR                  sorted listing
set -eu

cmd=$1
shift
case $cmd in
put)
	head -c "$2" /dev/urandom >"$1"
	sha256sum <"$1" | cut -d' ' -f1
	;;
sha)
	sha256sum <"$1" | cut -d' ' -f1
	;;
append)
	echo "$2" >>"$1"
	;;
cat)
	cat "$1"
	;;
mkmany)
	mkdir -p "$1"
	i=1
	while [ "$i" -le "$3" ]; do
		echo "$2-$i" >"$1/$2-$i"
		i=$((i + 1))
	done
	;;
rmodd)
	i=1
	while [ "$i" -le "$3" ]; do
		rm "$1/$2-$i"
		i=$((i + 2))
	done
	;;
check)
	i=2
	while [ "$i" -le "$3" ]; do
		test "$(cat "$1/$2-$i")" = "$2-$i"
		i=$((i + 2))
	done
	echo "check $2: ok"
	;;
ls)
	ls "$1" | sort
	;;
*)
	echo "usage: $0 {put|sha|append|cat|mkmany|rmodd|check|ls} ARGS..." >&2
	exit 2
	;;
esac
