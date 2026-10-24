#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Watch the deepest kernel stack on each VM (ftrace stack tracer) while a
# test runs: every 5 s, each VM whose maximum grew has its call chain
# saved on the host, so a VM that resets on a stack overflow (silently: a
# triple fault prints nothing) still leaves its deepest chain behind.
#
#   tests/vm/stackwatch.sh OUTDIR &     (stops when OUTDIR/stop exists)
set -u
out=$1
VMS=${WATCH_VMS:-tessera-1 tessera-2 tessera-3}
mkdir -p "$out"
declare -A max
while [ ! -e "$out/stop" ]; do
	for v in $VMS; do
		m=$(timeout 10 incus exec "$v" -- bash -c '
			[ "$(cat /proc/sys/kernel/stack_tracer_enabled)" = 1 ] || echo 1 >/proc/sys/kernel/stack_tracer_enabled
			cat /sys/kernel/tracing/stack_max_size' 2>/dev/null) || continue
		if [ -n "$m" ] && [ "$m" -gt "${max[$v]:-0}" ]; then
			max[$v]=$m
			{
				echo "== $v max $m $(date '+%T') up $(timeout 10 incus exec "$v" -- cut -d' ' -f1 /proc/uptime)"
				timeout 10 incus exec "$v" -- cat /sys/kernel/tracing/stack_trace
			} >"$out/$v.stack.$m" 2>&1
			echo "$v $m $(date '+%T')" >>"$out/max.log"
		fi
	done
	sleep 5
done
