#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run harness steps on the VM host ("vault") inside tmux, so they keep
# running when this machine or the agent driving it goes away. The tree is
# copied to $VAULT_DIR on the host; edits here do not touch a running test.
#
#   tests/vm/vault.sh start [--after-all] [--stall MIN] [--max MIN] [--mem-min MB] NAME 'CMD'
#   tests/vm/vault.sh wait NAME [MIN]   until NAME ends (at most MIN, 900): summary
#   tests/vm/vault.sh status            sessions and the last lines of each log
#   tests/vm/vault.sh log NAME [N]      the last N (40) lines of NAME's log
#   tests/vm/vault.sh stop NAME
#   tests/vm/vault.sh attach NAME       watch it live (detach: Ctrl-b d)
#
# Each session runs in its own copy of the tree, $VAULT_DIR/NAME (a new
# start never touches the files of a running one; bash reads scripts as it
# runs them). The log is $VAULT_DIR/NAME.log; its last line is
# "== EXIT <status>" when the command ended. Harness logs:
# $VAULT_DIR/NAME/target/vm-logs. Sessions share the VMs: start one after
# the other (`start` waits for running ones with --after-all).
#
# Nothing waits forever: tests/vm/watchdog.sh runs next to the command and
# stops it when its logs show no progress for --stall minutes (30), it
# has run --max minutes (720), or a NUMA node of the host is down to
# --mem-min MB (2048) free or in file cache (the host runs production
# work), saving what explains it to $VAULT_DIR/NAME.stall ("== EXIT
# 124"). `wait` returns when the session
# ends, also when it died without an EXIT line, and fails after MIN
# minutes; its exit status: 0 passed, 1 failed (an EXIT status or a FAIL
# line), 2 stopped by the watchdog, 3 died, 4 still running at MIN.
set -eu
HOST=${TESS_HOST_SSH:-root@10.4.0.5}
DIR=${VAULT_DIR:-/root/tessera/ci}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

# sync_tree NAME: the tree to $DIR/NAME (its target/ kept).
sync_tree() {
	local t=$DIR/$1
	# The header check needs cbindgen, which only this machine has.
	(cd "$ROOT" && tests/vm/harness.sh check_header)
	tar -C "$ROOT" -czf - --exclude=./target --exclude=./fuzz/target --exclude=./.git . |
		ssh "$HOST" "mkdir -p $t && find $t -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} + && tar -C $t -xzf -"
}

case ${1:-status} in
start)
	after='' stall=30 max=720 memmin=2048
	shift
	while :; do
		case $1 in
		--after-all) after=1 ;;
		--stall) stall=$2; shift ;;
		--max) max=$2; shift ;;
		--mem-min) memmin=$2; shift ;;
		*) break ;;
		esac
		shift
	done
	name=$1 cmd=$2
	# The old log too: a wait would read its EXIT line (a reused name).
	rm_old="rm -f $DIR/$name.stall $DIR/$name.stalled $DIR/$name.log $DIR/$name.pgid"
	if ssh "$HOST" "tmux has-session -t tess-$name" 2>/dev/null; then
		echo "tess-$name is running already" >&2
		exit 1
	fi
	sync_tree "$name"
	ssh "$HOST" "$rm_old"
	# The command and its wrapper as files: no quoting through ssh+tmux.
	printf '%s\n' "$cmd" | ssh "$HOST" "cat >$DIR/$name.cmd"
	ssh "$HOST" "cat >$DIR/$name.run" <<RUN
cd $DIR/$name || exit 1
{
	if [ -n "$after" ]; then
		echo "== waiting for the other sessions"
		# Sessions started before this one (a queue: two waiting
		# sessions must not wait for each other).
		me=\$(tmux display -p -t tess-$name '#{session_created}')
		while tmux ls -F '#{session_created} #{session_name}' 2>/dev/null |
			awk -v me="\$me" -v n=tess-$name '\$2 ~ /^tess-/ && \$2 != n && \$1 <= me' | grep -q .; do
			sleep 30
		done
	fi
	echo "== start \$(date)  \$(cat ../$name.cmd)"
	# Its own process group, for the watchdog to stop all of it.
	TESS_HOST=local TESS_SKIP_HEADER_CHECK=1 setsid sh ../$name.cmd </dev/null &
	pid=\$!
	echo \$pid >../$name.pgid
	STALL_MIN=$stall MAX_MIN=$max MEM_MIN_MB=$memmin VAULT_DIR=$DIR bash tests/vm/watchdog.sh \$pid $name &
	wd=\$!
	wait \$pid
	st=\$?
	# Stopped by the watchdog: it may still be taking the evidence.
	if [ -e ../$name.stalled ]; then wait \$wd; else kill \$wd 2>/dev/null; fi
	[ -e ../$name.stalled ] && st=124
	echo "== EXIT \$st  \$(date)"
} 2>&1 | tee ../$name.log
RUN
	ssh "$HOST" "tmux new-session -d -s tess-$name 'sh $DIR/$name.run'"
	echo "started tess-$name on $HOST; log: $DIR/$name.log (watchdog: stall $stall min, max $max min, memory $memmin MB)"
	;;
wait)
	name=$2
	t0=$(date +%s)
	deadline=$((t0 + ${3:-900} * 60))
	misses=0
	while :; do
		# The log's last line, then whether the session still runs.
		if st=$(ssh -o ConnectTimeout=20 "$HOST" "tail -n 1 $DIR/$name.log 2>/dev/null; tmux has-session -t tess-$name 2>/dev/null && echo RUNNING || echo GONE"); then
			misses=0
		else
			misses=$((misses + 1))
			if [ $misses -ge 10 ]; then
				echo "== $HOST unreachable for 10 tries" >&2
				exit 4
			fi
			sleep 60
			continue
		fi
		last=$(printf '%s\n' "$st" | head -n 1)
		state=$(printf '%s\n' "$st" | tail -n 1)
		case $last in "== EXIT "*) break ;; esac
		# Not started yet (a wait issued with its start): a grace minute.
		if [ "$state" = GONE ] && [ "$last" = "$state" ] && [ $(($(date +%s) - t0)) -lt 120 ]; then
			sleep 10
			continue
		fi
		if [ "$state" = GONE ]; then
			echo "== tess-$name ended without an EXIT line (killed, or the host restarted)"
			ssh "$HOST" "tail -n 30 $DIR/$name.log" || true
			exit 3
		fi
		if [ "$(date +%s)" -ge "$deadline" ]; then
			echo "== tess-$name still running after ${3:-900} min"
			ssh "$HOST" "tail -n 30 $DIR/$name.log" || true
			exit 4
		fi
		sleep 60
	done
	# Summary: steps, failures, the watchdog's evidence.
	ssh "$HOST" "grep -E '^######## |^== (FAIL|PASS|WATCHDOG|EXIT)|FAIL:' $DIR/$name.log | cut -c1-250; \
		if [ -e $DIR/$name.stall ]; then echo '--- $DIR/$name.stall'; head -n 150 $DIR/$name.stall | cut -c1-250; fi"
	status=$(echo "$last" | awk '{print $3}')
	if [ "$status" = 124 ]; then
		exit 2
	fi
	if [ "$status" != 0 ] || ssh "$HOST" "grep -qE '^######## .* FAIL|^== FAIL' $DIR/$name.log"; then
		echo "== tess-$name failed; full log: tests/vm/vault.sh log $name 200"
		exit 1
	fi
	echo "== tess-$name passed"
	;;
status)
	ssh "$HOST" "tmux ls 2>/dev/null | grep '^tess-' || echo 'no sessions'; for f in $DIR/*.log; do [ -e \"\$f\" ] || continue; echo \"--- \$f\"; tail -n 3 \"\$f\"; done"
	;;
log)
	ssh "$HOST" "tail -n ${3:-40} $DIR/$2.log"
	;;
stop)
	# The command runs in its own process group (setsid): killing the
	# tmux session alone left it running (release2 kept restarting the
	# VMs under release3). Kill the group, wait for it, then the session.
	# By session (setsid): \`timeout\` gives its child a process group
	# of its own, so a group kill left chaos runs going (release4).
	ssh "$HOST" "sid=\$(cat $DIR/$2.pgid 2>/dev/null)
		if [ -n \"\$sid\" ] && pgrep -s \$sid >/dev/null; then
			pkill -TERM -s \$sid
			for i in 1 2 3 4 5 6; do pgrep -s \$sid >/dev/null || break; sleep 5; done
			pkill -KILL -s \$sid 2>/dev/null
		fi
		tmux kill-session -t tess-$2 2>/dev/null; true"
	;;
attach)
	exec ssh -t "$HOST" "tmux attach -t tess-$2"
	;;
*)
	sed -n '2,28p' "$0"
	exit 2
	;;
esac
