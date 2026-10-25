#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Watchdog for a test session on the VM host (started by tests/vm/vault.sh
# next to the session's command): no test may wait forever.
#
#   watchdog.sh SID NAME
#
# SID: the command's session (it runs under setsid). Processes are found
# and stopped by session, not process group: `timeout` puts its child in
# a group of its own, which a group kill missed (release4's chaos run
# kept going after the watchdog and `vault.sh stop`).
#
# Every minute it looks at the session's log ($DIR/NAME.log) and its
# harness logs ($DIR/NAME/target/vm-logs). The command is stopped when
#   - nothing was written to any of them for STALL_MIN minutes (30), or
#   - it has run for MAX_MIN minutes (720).
# Before stopping it, the state that explains the hang is saved to
# $DIR/NAME.stall: the command's process tree (which step, which VM
# command), and for every VM its state, the tessera kernel log, the stacks
# of tasks stuck in tessera, tesserad's log and the cluster's view. Then
# the command's process group gets SIGTERM, SIGKILL 20 s later, and
# $DIR/NAME.stalled holds the reason ("== EXIT 124" in the log).
set -u
pgid=$1 name=$2
DIR=${VAULT_DIR:-/root/tessera-ci}
STALL_MIN=${STALL_MIN:-30}
MAX_MIN=${MAX_MIN:-720}
VMS=${WATCH_VMS:-tessera-1 tessera-2 tessera-3}
log=$DIR/$name.log
logs=$DIR/$name/target/vm-logs
t0=$(date +%s)

# Newest change (epoch seconds) among the session's logs.
newest() {
	find "$log" "$logs" -type f -printf '%T@\n' 2>/dev/null |
		sort -n | tail -n 1 | cut -d. -f1
}

# Run a command in VM $1 with a time limit (a hung VM must not hang us).
in_vm() {
	timeout -k 5 30 incus exec "$1" -- bash -c "$2" 2>&1
}

evidence() {
	echo "== $1"
	echo "== $(date)"
	echo
	echo "### the command's processes (the step and VM command it is in)"
	ps -o pid,etime,stat,args --forest -s "$pgid" 2>&1 | cut -c1-250
	echo
	echo "### VM states"
	timeout 30 incus list -c ns -f csv 2>&1
	for v in $VMS; do
		echo
		echo "######## $v"
		echo "### tessera kernel log (last 80)"
		in_vm "$v" "dmesg | grep -aE 'tessera|BUG|Oops|blocked for more|stack guard|soft lockup|rcu.*(stall|detected)' | tail -n 200"
		echo "### tasks in tessera code (stacks, twice 10 s apart: a running one that moved is looping)"
		for k in 1 2; do
			echo "-- sample $k"
			in_vm "$v" 'for t in /proc/[0-9]*/task/[0-9]*; do
					s=$(cat $t/stack 2>/dev/null) || continue
					case $s in *tess*) echo "-- $(cat $t/comm) ${t#/proc/} $(cut -d" " -f3 $t/stat)"; echo "$s" ;; esac
				done | head -n 300'
			[ $k = 2 ] || sleep 10
		done
		echo "### tessera counters"
		in_vm "$v" "tess metrics 2>/dev/null | grep -E '^tessera_(io|token|disk|nsd)' | head -n 40"
		echo "### tesserad (last 40)"
		in_vm "$v" "journalctl -u tesserad -b --no-pager -o short-monotonic | tail -n 40"
		echo "### cluster view"
		in_vm "$v" "tess cluster status; tess node list; tess nsd list; tess fs list"
		echo "### serial console (oopses, lockups)"
		timeout 30 incus console "$v" --show-log 2>&1 | grep -aiE -B2 -A40 'BUG|Oops|panic|lockup|stack guard|RIP:|Call Trace' | tail -n 120
	done
}

while sleep 60; do
	pgrep -s "$pgid" >/dev/null || exit 0
	now=$(date +%s)
	last=$(newest)
	[ -n "$last" ] || last=$t0
	[ "$last" -ge "$t0" ] || last=$t0
	why=
	if [ $((now - last)) -ge $((STALL_MIN * 60)) ]; then
		why="no progress for $(((now - last) / 60)) min (STALL_MIN=$STALL_MIN): stopped"
	elif [ $((now - t0)) -ge $((MAX_MIN * 60)) ]; then
		why="running for $(((now - t0) / 60)) min (MAX_MIN=$MAX_MIN): stopped"
	fi
	[ -n "$why" ] || continue
	echo "== WATCHDOG: $why; evidence in $DIR/$name.stall"
	evidence "$why" >"$DIR/$name.stall" 2>&1
	echo "$why" >"$DIR/$name.stalled"
	pkill -TERM -s "$pgid" 2>/dev/null
	for _ in 1 2 3 4; do
		sleep 5
		pgrep -s "$pgid" >/dev/null || exit 0
	done
	pkill -KILL -s "$pgid" 2>/dev/null
	exit 0
done
