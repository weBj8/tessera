#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# VM cluster harness (§23.3). Drives the incus VMs on a test host:
# builds tessera.ko and the userspace tools on the first VM, installs them
# on every VM, creates the cluster configuration with `tess`, loads the
# module, starts tesserad and checks that every node sees all peers up.
#
# Usage: tests/vm/harness.sh {deploy|up|check|single|down|logs|all}
#
#   up/check  step 1: cluster formation, full TCP mesh
#   single    step 2: one file system on the first VM's data disk, mounted
#             there: create/write/read/readdir/unlink; data survives
#             umount + remount and a module reload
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

# kernel/include/tess_kabi.h must match tess-kabi (§E.3 rule 7).
check_header() {
	local cb=${CBINDGEN:-cbindgen} tmp
	command -v "$cb" >/dev/null || cb=$HOME/.cargo/bin/cbindgen
	tmp=$(mktemp)
	(cd "$ROOT" && "$cb" -q --config crates/tess-kabi/cbindgen.toml --crate tess-kabi -o "$tmp")
	if ! cmp -s "$tmp" "$ROOT/kernel/include/tess_kabi.h"; then
		rm -f "$tmp"
		log "FAIL: kernel/include/tess_kabi.h is stale; regenerate it with cbindgen"
		return 1
	fi
	rm -f "$tmp"
}

deploy() {
	local v
	check_header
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
		cd $SRC && cargo build --release --quiet -p tess-cli -p tesserad -p tess-tools
		make -s -C kernel
		mkdir -p /root/dist && cp kernel/tessera.ko target/release/tess target/release/tesserad \
			target/release/tess-tools /root/dist/
		tar -C /root/dist -czf /root/dist.tgz ."
	ssh "$HOST" "incus file pull -q $BUILD_VM/root/dist.tgz /tmp/tessera-dist.tgz"
	for v in "${VMS[@]}"; do
		log "installing on $v"
		ssh "$HOST" incus file push -q /tmp/tessera-dist.tgz "$v/root/dist.tgz"
		vm "$v" "set -e; mkdir -p /opt/tessera; tar -C /opt/tessera -xzf /root/dist.tgz
			install -m755 /opt/tessera/tess /opt/tessera/tesserad /opt/tessera/tess-tools /usr/local/bin/"
	done
}

down() {
	local v
	for v in "${VMS[@]}"; do
		vm "$v" "for m in \$(awk '\$3 == \"tessera\" {print \$2}' /proc/mounts); do umount \$m; done
			systemctl stop tesserad 2>/dev/null; systemctl reset-failed tesserad 2>/dev/null
			if lsmod | grep -q '^tessera '; then rmmod tessera; fi; true"
	done
}

up() {
	local v
	down
	log "creating cluster configuration"
	local i=1
	vm "$BUILD_VM" "tess cluster create harness --force"
	for v in "${VMS[@]}"; do
		vm "$BUILD_VM" "tess node add $v --id $i --data $(vm_ip "$v")"
		i=$((i + 1))
	done
	distribute
	for v in "${VMS[@]}"; do
		log "starting $v"
		vm "$v" "dmesg -C; insmod /opt/tessera/tessera.ko
			systemd-run --unit tesserad --collect /usr/local/bin/tesserad"
	done
}

# Wait until every node reports all peers up with the current epoch.
check() {
	local v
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

# Data disk of a VM, by stable id.
data_disk() {
	printf '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_%s--data' "$(printf %s "$1" | sed 's/-/--/g')"
}

# Copy the cluster configuration from the first VM to all others.
distribute() {
	local cfg=/etc/tessera/cluster.toml v
	vm "$BUILD_VM" "cat $cfg" >"$LOGS/cluster.toml"
	for v in "${VMS[@]:1}"; do
		ssh "$HOST" "incus file push -q --create-dirs /dev/stdin $v$cfg" <"$LOGS/cluster.toml"
	done
}

# Install tests/vm/fsops.sh in a VM and run it: fsops VM ARGS...
fsops() {
	local v=$1
	shift
	ssh "$HOST" "incus file push -q /dev/stdin $v/root/fsops.sh" <"$ROOT/tests/vm/fsops.sh"
	vm "$v" "sh /root/fsops.sh $*"
}

# Step 2: single node file system on the first VM.
single() {
	local v=$BUILD_VM mnt=/mnt/fs1 id
	up
	check >/dev/null
	log "creating NSD and file system on $v"
	vm "$v" "tess nsd create d1 --device $(data_disk "$v") --force && tess fs create fs1 --nsd d1 --slots 3"
	distribute
	log "mounting and writing"
	vm "$v" "tess fs mount fs1 $mnt && df -h $mnt && grep $mnt /proc/mounts"
	fsops "$v" write $mnt
	fsops "$v" verify $mnt
	log "umount + remount"
	vm "$v" "umount $mnt && tess fs mount fs1 $mnt"
	fsops "$v" verify $mnt
	log "unlink"
	fsops "$v" unlink $mnt
	log "module reload + remount"
	vm "$v" "umount $mnt && systemctl stop tesserad && rmmod tessera && insmod /opt/tessera/tessera.ko
		systemd-run --unit tesserad --collect /usr/local/bin/tesserad && sleep 2
		tess fs mount fs1 $mnt"
	fsops "$v" verify-unlinked $mnt
	vm "$v" "ls -la $mnt $mnt/dir && df $mnt && umount $mnt"
	log "offline dump"
	id=$(vm "$v" "tess fs list" | awk '$1 == "fs1" {print $2}')
	vm "$v" "tess-tools dump --fs-id $id $(data_disk "$v")" | tee "$LOGS/single.dump"
	logs
	log "PASS: single node file system"
}

logs() {
	local v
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
single) single ;;
down) down ;;
logs) logs ;;
all) deploy && up && check && single ;;
*)
	echo "usage: $0 {deploy|up|check|single|down|logs|all}" >&2
	exit 2
	;;
esac
