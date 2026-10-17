#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run harness steps on the VM host ("vault") inside tmux, so they keep
# running when this machine or the agent driving it goes away. The tree is
# copied to $VAULT_DIR on the host; edits here do not touch a running test.
#
#   tests/vm/vault.sh start NAME 'CHAOS_ROUNDS=12 tests/vm/harness.sh chaos'
#   tests/vm/vault.sh status            sessions and the last lines of each log
#   tests/vm/vault.sh log NAME [N]      the last N (40) lines of NAME's log
#   tests/vm/vault.sh stop NAME
#   tests/vm/vault.sh attach NAME       watch it live (detach: Ctrl-b d)
#
# The log is $VAULT_DIR/NAME.log; its last line is "== EXIT <status>" when
# the command ended. Harness logs stay in $VAULT_DIR/target/vm-logs.
set -eu
HOST=${TESS_HOST_SSH:-root@10.4.0.5}
DIR=${VAULT_DIR:-/root/tessera-ci}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

sync_tree() {
	# The header check needs cbindgen, which only this machine has.
	(cd "$ROOT" && tests/vm/harness.sh check_header)
	tar -C "$ROOT" -czf - --exclude=./target --exclude=./fuzz/target --exclude=./.git . |
		ssh "$HOST" "mkdir -p $DIR && find $DIR -mindepth 1 -maxdepth 1 ! -name target ! -name '*.log' -exec rm -rf {} + && tar -C $DIR -xzf -"
}

case ${1:-status} in
start)
	name=$2 cmd=$3
	if ssh "$HOST" "tmux has-session -t tess-$name" 2>/dev/null; then
		echo "tess-$name is running already" >&2
		exit 1
	fi
	sync_tree
	# The command and its wrapper as files: no quoting through ssh+tmux.
	printf '%s\n' "$cmd" | ssh "$HOST" "cat >$DIR/$name.cmd"
	ssh "$HOST" "cat >$DIR/$name.run" <<RUN
cd $DIR || exit 1
{
	echo "== start \$(date)  \$(cat $name.cmd)"
	TESS_HOST=local TESS_SKIP_HEADER_CHECK=1 sh $name.cmd
	echo "== EXIT \$?  \$(date)"
} 2>&1 | tee $name.log
RUN
	ssh "$HOST" "tmux new-session -d -s tess-$name 'sh $DIR/$name.run'"
	echo "started tess-$name on $HOST; log: $DIR/$name.log"
	;;
status)
	ssh "$HOST" "tmux ls 2>/dev/null | grep '^tess-' || echo 'no sessions'; for f in $DIR/*.log; do [ -e \"\$f\" ] || continue; echo \"--- \$f\"; tail -n 3 \"\$f\"; done"
	;;
log)
	ssh "$HOST" "tail -n ${3:-40} $DIR/$2.log"
	;;
stop)
	ssh "$HOST" "tmux kill-session -t tess-$2"
	;;
attach)
	exec ssh -t "$HOST" "tmux attach -t tess-$2"
	;;
*)
	sed -n '2,16p' "$0"
	exit 2
	;;
esac
