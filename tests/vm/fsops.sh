#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# File operations run inside a test VM by tests/vm/harness.sh.
#
# Usage: fsops.sh PHASE MOUNTPOINT
#   write            create a tree, record checksums in /root/fs.sha
#   verify           check the tree written by `write`
#   unlink           remove most of it again
#   verify-unlinked  check what `unlink` left
set -eu

phase=$1
m=$2
sums=/root/fs.sha

case $phase in
write)
	mkdir "$m/dir"
	echo "hello tessera" >"$m/hello.txt"
	head -c 5000000 /dev/urandom >"$m/dir/big"
	head -c 300000 /dev/urandom >"$m/dir/small"
	i=1
	while [ $i -le 200 ]; do
		echo "file $i" >"$m/dir/f$i"
		i=$((i + 1))
	done
	(cd "$m" && sha256sum hello.txt dir/big dir/small) >$sums
	;;
verify)
	(cd "$m" && sha256sum -c --quiet $sums)
	test "$(ls "$m/dir" | wc -l)" -eq 202
	test "$(cat "$m/dir/f137")" = "file 137"
	echo "verify: ok"
	;;
unlink)
	i=1
	while [ $i -le 200 ]; do
		rm "$m/dir/f$i"
		i=$((i + 1))
	done
	rm "$m/dir/small"
	sed -i '/small/d' $sums
	test "$(ls "$m/dir")" = big
	echo "unlink: ok"
	;;
verify-unlinked)
	(cd "$m" && sha256sum -c --quiet $sums)
	test "$(ls "$m/dir")" = big
	test "$(ls "$m")" = "$(printf 'dir\nhello.txt')"
	echo "verify-unlinked: ok"
	;;
*)
	echo "usage: $0 {write|verify|unlink|verify-unlinked} MOUNTPOINT" >&2
	exit 2
	;;
esac
