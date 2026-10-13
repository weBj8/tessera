#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# VM cluster harness (§23.3). Drives the incus VMs on a test host:
# builds tessera.ko and the userspace tools on the first VM, installs them
# on every VM, creates the cluster configuration with `tess`, loads the
# module, starts tesserad and checks that every node sees all peers up.
#
# Usage: tests/vm/harness.sh {deploy|up|check|down|logs|all}
#
# Environment:
#   TESS_HOST  ssh target of the incus host      (default root@10.4.0.5)
#   TESS_VMS   VM names, node id = position      (default tessera-1 tessera-2 tessera-3)
#   TESS_LOGS  directory for captured logs       (default target/vm-logs)
set -euo pipefail

HOST=${TESS_HOST:-root@10.4.0.5}
read -r -a VMS <<<"${TESS_VMS:-tessera-1 tessera-2 tessera-3}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGS=${TESS_LOGS:-$ROOT/target/vm-logs}
SRC=/root/tessera
BUILD_VM=${VMS[0]}

log() { printf '== %s\n' "$*" >&2; }

# Run a shell command in a VM.
vm() {
	local name=$1
	shift
	ssh -o BatchMode=yes "$HOST" incus exec "$name" -- bash -c "$(printf '%q' "$*")"
}

vm_ip() {
	ssh -o BatchMode=yes "$HOST" incus list "$1" -c 4 -f csv | sed 's/ .*//'
}

deploy() {
	log "packing source"
	local tgz
	tgz=$(mktemp --suffix=.tgz)
	tar -C "$ROOT" -czf "$tgz" --exclude=./target --exclude=./fuzz/target \
		--exclude=./.git --exclude=./kernel/rust-target .
	scp -q "$tgz" "$HOST:/tmp/tessera-src.tgz"
	rm -f "$tgz"
	log "building on $BUILD_VM"
	ssh "$HOST" incus file push -q /tmp/tessera-src.tgz "$BUILD_VM/root/tessera-src.tgz"
	vm "$BUILD_VM" "set -e; rm -rf $SRC; mkdir -p $SRC; tar -C $SRC -xzf /root/tessera-src.tgz
		cd $SRC && cargo build --release --quiet -p tess-cli -p tesserad
		make -s -C kernel
		mkdir -p /root/dist && cp kernel/tessera.ko target/release/tess target/release/tesserad /root/dist/
		tar -C /root/dist -czf /root/dist.tgz ."
	ssh "$HOST" "incus file pull -q $BUILD_VM/root/dist.tgz /tmp/tessera-dist.tgz"
	for v in "${VMS[@]}"; do
		log "installing on $v"
		ssh "$HOST" incus file push -q /tmp/tessera-dist.tgz "$v/root/dist.tgz"
		vm "$v" "set -e; mkdir -p /opt/tessera; tar -C /opt/tessera -xzf /root/dist.tgz
			install -m755 /opt/tessera/tess /opt/tessera/tesserad /usr/local/bin/"
	done
}

down() {
	for v in "${VMS[@]}"; do
		vm "$v" "systemctl stop tesserad 2>/dev/null; systemctl reset-failed tesserad 2>/dev/null
			if lsmod | grep -q '^tessera '; then rmmod tessera; fi; true"
	done
}

up() {
	down
	log "creating cluster configuration"
	local cfg=/etc/tessera/cluster.toml i=1
	vm "$BUILD_VM" "tess cluster create harness --force"
	for v in "${VMS[@]}"; do
		vm "$BUILD_VM" "tess node add $v --id $i --data $(vm_ip "$v")"
		i=$((i + 1))
	done
	vm "$BUILD_VM" "cat $cfg" >"$LOGS/cluster.toml"
	for v in "${VMS[@]}"; do
		log "starting $v"
		ssh "$HOST" "incus file push -q --create-dirs /dev/stdin $v$cfg" <"$LOGS/cluster.toml"
		vm "$v" "dmesg -C; insmod /opt/tessera/tessera.ko
			systemd-run --unit tesserad --collect /usr/local/bin/tesserad"
	done
}

# Wait until every node reports all peers up with the current epoch.
check() {
	local n=${#VMS[@]} epoch deadline=$((SECONDS + 30)) ok
	epoch=$(sed -n 's/^epoch = //p' "$LOGS/cluster.toml")
	while :; do
		ok=1
		for v in "${VMS[@]}"; do
			vm "$v" "tess node status" >"$LOGS/$v.status" 2>&1 || ok=0
			grep -q "epoch $epoch " "$LOGS/$v.status" || ok=0
			[ "$(grep -c ' up ' "$LOGS/$v.status")" -eq $((n - 1)) ] || ok=0
		done
		[ $ok = 1 ] && break
		if [ $SECONDS -ge $deadline ]; then
			logs
			log "FAIL: cluster did not converge, see $LOGS"
			return 1
		fi
		sleep 1
	done
	logs
	for v in "${VMS[@]}"; do
		printf -- '--- %s\n' "$v"
		cat "$LOGS/$v.status"
	done
	log "PASS: $n nodes, membership epoch $epoch, full mesh up"
}

logs() {
	for v in "${VMS[@]}"; do
		vm "$v" "dmesg | grep tessera" >"$LOGS/$v.dmesg" || true
		vm "$v" "journalctl -u tesserad -b --no-pager -o cat" >"$LOGS/$v.tesserad" 2>&1 || true
	done
}

mkdir -p "$LOGS"
case ${1:-all} in
deploy) deploy ;;
up) up ;;
check) check ;;
down) down ;;
logs) logs ;;
all) deploy && up && check ;;
*)
	echo "usage: $0 {deploy|up|check|down|logs|all}" >&2
	exit 2
	;;
esac
