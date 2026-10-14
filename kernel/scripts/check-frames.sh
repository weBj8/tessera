#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Fail if a function in OBJECT reserves more than LIMIT bytes of stack.
# The kernel checks C frames with -Wframe-larger-than (CONFIG_FRAME_WARN);
# rustc has no equivalent, so the linked Rust code is checked here. Kernel
# stacks are 16 KiB; a large array on the stack in a deep call chain
# overflows them.
#
# Usage: check-frames.sh OBJDUMP OBJECT LIMIT
set -eu
objdump=$1
obj=$2
limit=$3

"$objdump" -d --no-show-raw-insn "$obj" | awk -v limit="$limit" '
/^[0-9a-f]+ <.*>:$/ { fn = $2; probe = 0; next }
# Frames larger than a page are reserved in page steps (stack probes):
# count them per function.
/sub +\$0x[0-9a-f]+,%rsp$/ {
	v = $NF
	sub(/^\$0x/, "", v)
	sub(/,%rsp$/, "", v)
	n = 0
	for (i = 1; i <= length(v); i++)
		n = n * 16 + index("0123456789abcdef", substr(v, i, 1)) - 1
	frame[fn] += n
}
END {
	bad = 0
	for (f in frame)
		if (frame[f] > limit) {
			printf "%s: stack frame of %d bytes exceeds %d\n", f, frame[f], limit
			bad = 1
		}
	exit bad
}' >&2
