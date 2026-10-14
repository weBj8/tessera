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
#   nsops DIR TAG           rename, hard links and symlinks under DIR/TAG
#   dd ARGS...              dd with these arguments
#   tree DIR                every path below DIR with type, link count,
#                           symlink target and content checksum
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
nsops)
	d=$1/$2
	mkdir -p "$d/sub" "$d/empty"
	echo "$2" >"$d/f"
	echo "$2 victim" >"$d/victim"
	ln "$d/f" "$d/hard"
	ln -s f "$d/sym"
	ln -s "$(printf 'long/%.0s' $(seq 600))target" "$d/longsym"
	mv "$d/f" "$d/sub/moved"
	mv "$d/sub" "$d/sub2"
	mv "$d/hard" "$d/victim"
	mv -T "$d/empty" "$d/sub2/empty-moved"
	if mv "$d" "$d/sub2/x" 2>/dev/null; then
		echo "moved a directory below itself" >&2
		exit 1
	fi
	;;
dd)
	dd "$@"
	;;
tree)
	cd "$1"
	find . -mindepth 1 -printf '%P %y %n %l\n' | sort
	find . -type f -exec sha256sum {} + | sort -k2
	;;
*)
	echo "usage: $0 {put|sha|append|cat|mkmany|rmodd|check|ls|nsops|tree} ARGS..." >&2
	exit 2
	;;
esac
