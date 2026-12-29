#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# VM cluster harness (§23.3). Drives the incus VMs on a test host:
# builds tessera.ko and the userspace tools on the first VM, installs them
# on every VM, creates the cluster configuration with `tess`, loads the
# module, starts tesserad and checks that every node sees all peers up.
#
# Usage: tests/vm/harness.sh {deploy|package|restart|up|check|single|cluster|stress|failover|slots|copies|pools|upgrade|chaos|pjdfstest|xfstests|down|logs|all}
#
#   up/check  step 1: cluster formation: config store (Raft) on every
#             node, full TCP mesh
#   single    step 2: one file system on the first VM's data disk, mounted
#             there: create/write/read/readdir/unlink; data survives
#             umount + remount and a module reload
#   cluster   step 3: one file system over every VM's data disk (failure
#             group = VM number), mounted on all VMs at once: data and
#             namespace changes on one node are seen by the others, under
#             concurrent creates/unlinks, renames, hard links and
#             symlinks, and survive umount + remount
#   copies    block copies: disks stop, fail and come back (repaired),
#             copy counts change, a disk is lost, replica compare
#   upgrade   rolling restart of every node under load, then upgrade commit
#   stress    fsx and fsstress on every node at once (xfstests' ltp tools)
#   pools     storage pools, placement and migration rules (M5)
#   pjdfstest pjdfstest POSIX compliance suite on the cluster file system
#   xfstests  xfstests: XFSTESTS_BATCH=N runs quick-group batches N.. on all VMs at once
#   failover  node failure: one VM is frozen holding the metadata token;
#             the others recover its journal and continue; it rejoins
#   slots     a log slot added while mounted for a node without one; it
#             mounts with it, fails, is recovered and rejoins
#   chaos     power cuts, partitions and daemon kills under load on a
#             two copies of every block (CHAOS_ROUNDS, CHAOS_ACTIONS)
#
# Environment:
#   TESS_HOST  ssh target of the incus host      (default root@10.4.0.5)
#   TESS_VMS   VM names, node id = position      (default tessera-1 tessera-2 tessera-3)
#   TESS_LOGS  directory for captured logs       (default target/vm-logs)
set -Eeuo pipefail
# Name the failing command (bare `[ ... ]` checks print nothing).
trap 'echo "== FAIL at ${BASH_SOURCE[0]}:$LINENO: $BASH_COMMAND" >&2' ERR

HOST=${TESS_HOST:-root@10.4.0.5}
read -r -a VMS <<<"${TESS_VMS:-tessera-1 tessera-2 tessera-3}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGS=${TESS_LOGS:-$ROOT/target/vm-logs}
# The chaos workload's processes in a VM (pkill -f): chaosw.sh, its
# fsstress and its removal of earlier runs' fsstress trees.
CHAOS_PROCS='[c]haosw.sh|[f]sstress|[r]m -rf /mnt/fs3/s/'

# TESS_HOST=local: run on the VM host itself (tests/vm/vault.sh). `ssh`
# and `scp` to it become local commands, with ssh's semantics (arguments
# joined, run by a shell), as executables so `timeout ssh` works too.
if [ "$HOST" = local ]; then
	shims=$ROOT/target/local-shims
	mkdir -p "$shims"
	cat >"$shims/ssh" <<'SH'
#!/bin/bash
while [ $# -gt 0 ]; do
	case $1 in
	-[oplieFJ]) shift 2 ;;
	-*) shift ;;
	*) break ;;
	esac
done
shift
# Not exec: `incus exec` forwards SIGTERM to the command in the VM and
# keeps running, so `timeout ssh ...` would never end. Like a real ssh
# client, die on a signal and take the command with it.
# Explicit stdin (a background job would get /dev/null), never a tty:
# incus exec on a tty goes interactive.
[ -t 0 ] && exec </dev/null
bash -c "$*" <&0 &
pid=$!
trap 'kill -KILL $pid 2>/dev/null; pkill -KILL -P $pid 2>/dev/null; exit 143' TERM INT HUP
wait $pid
SH
	cat >"$shims/scp" <<'SH'
#!/bin/bash
a=()
for x; do case $x in -*) ;; *) a+=("${x#*:}") ;; esac; done
exec cp "${a[@]}"
SH
	chmod +x "$shims/ssh" "$shims/scp"
	PATH=$shims:$PATH
fi
SRC=/root/tessera
BUILD_VM=${VMS[0]}

log() { printf '== %s\n' "$*" >&2; }

# Run a shell command in a VM.
vm() {
	local name=$1
	shift
	ssh -o BatchMode=yes "$HOST" incus exec "$name" -- bash -c "$(printf '%q' "$*")"
}

# A long tess command in VM $1 (a repair: tens of minutes) that survives
# a dropped incus exec connection (wi: "read vsock ... connection reset by
# peer" left a repair running and failed the round): run detached in the
# VM, its output in a file, waited for and shown. Exit status: the
# command's.
vm_long() {
	local name=$1 id
	shift
	id=long.$$.$RANDOM
	# (In a subshell: an `exit` in the command still writes the status.)
	vm "$name" "setsid bash -c $(printf '%q' "( $* ); echo \$? >/root/$id.rc") >/root/$id.out 2>&1 </dev/null &"
	local seen=0 n
	until vm "$name" "test -e /root/$id.rc" 2>/dev/null; do
		n=$(vm "$name" "wc -l </root/$id.out" 2>/dev/null) || n=$seen
		if [ "${n:-0}" -gt "$seen" ]; then
			vm "$name" "sed -n '$((seen + 1)),${n}p' /root/$id.out" 2>/dev/null && seen=$n
		fi
		sleep 5
	done
	vm "$name" "sed -n '$((seen + 1)),\$p' /root/$id.out; rc=\$(cat /root/$id.rc); rm -f /root/$id.out /root/$id.rc; exit \$rc"
}

vm_ip() {
	ssh -o BatchMode=yes "$HOST" incus list "$1" -c 4 -f csv | sed 's/ .*//'
}

# kernel/include/tess_kabi.h must match tess-kabi (§1.5 rule 7).
check_header() {
	local cb=${CBINDGEN:-cbindgen} tmp
	# Checked where the tree was synced from (no cbindgen on the host).
	[ -z "${TESS_SKIP_HEADER_CHECK:-}" ] || return 0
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

# Build libtess_kabi.a locally with the kernel's Rust codegen flags (no VM or
# kernel headers needed) and verify every Rust stack frame <= 2048 bytes.
check_frames() {
	local rf out exports
	rf="-Cpanic=abort -Cforce-unwind-tables=n -Crelocation-model=static \
-Ccode-model=kernel -Cno-redzone=y -Ctarget-cpu=x86-64 \
-Ctarget-feature=-sse,-sse2,-sse3,-ssse3,-sse4.1,-sse4.2,-avx,-avx2 \
-Zfunction-sections=y -Cforce-frame-pointers=y -Copt-level=2 \
-Cdebug-assertions=n -Coverflow-checks=y -Cembed-bitcode=n -Clto=n \
-Csymbol-mangling-version=v0 -Zcf-protection=branch -Cjump-tables=n"
	out=$ROOT/target/frame-check
	mkdir -p "$out"
	(cd "$ROOT" && RUSTC_BOOTSTRAP=1 RUSTFLAGS="$rf" \
		cargo build --release --quiet -p tess-kabi \
		-Zbuild-std=core,alloc --target x86_64-unknown-none \
		--target-dir "$out")
	exports=$(grep -o ' \**tess_[a-z_]*(' "$ROOT/kernel/include/tess_kabi.h" | tr -d ' *(')
	# shellcheck disable=SC2046
	ld -r --gc-sections $(for s in $exports; do printf ' -u %s' "$s"; done) \
		"$out/x86_64-unknown-none/release/libtess_kabi.a" -o "$out/tess_rust.o"
	"$ROOT/kernel/scripts/check-frames.sh" objdump "$out/tess_rust.o" "${TESS_MAX_FRAME:-2048}"
}

deploy() {
	# A failed chaos run may have left a VM paused (frozen): resume it.
	local fv
	for fv in "${VMS[@]}"; do
		if ssh "$HOST" "incus list $fv -c s -f csv" | grep -q FROZEN; then
			ssh "$HOST" "incus start $fv"
		fi
	done
	local v
	# A VM just (re)started answers only once its agent runs.
	for v in "${VMS[@]}"; do
		local t=$((SECONDS + 180))
		until vm "$v" true 2>/dev/null; do
			[ $SECONDS -lt $t ] || { log "FAIL: $v's agent did not come up"; return 1; }
			sleep 2
		done
	done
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
		cd $SRC && cargo build --release --quiet -p tess-cli -p tesserad -p tess-tools -p tess-s3d
		make -s -C kernel
		mkdir -p /root/dist && cp kernel/tessera.ko target/release/tess target/release/tesserad \
			target/release/tess-tools target/release/tess-s3d dist/tesserad.service dist/tesserad.openrc \
			dist/tess-s3d.service dist/tess-s3d.openrc dist/install.sh /root/dist/
		tar -C /root/dist -czf /root/dist.tgz ."
	ssh "$HOST" "incus file pull -q $BUILD_VM/root/dist.tgz /tmp/tessera-dist.tgz"
	for v in "${VMS[@]}"; do
		log "installing on $v"
		ssh "$HOST" incus file push -q /tmp/tessera-dist.tgz "$v/root/dist.tgz"
		# What a package step installed goes first: DKMS's module
		# (updates/) is found before ours (extra/), and /usr/bin is on
		# the PATH too (a deploy after a release run kept running the
		# packaged module). The loaded module stays until \`up\`.
		vm "$v" "set -e
			pacman -Rdd --noconfirm tessera tessera-dkms >/dev/null 2>&1 || true
			rm -rf /var/lib/dkms/tessera /usr/src/tessera-*
			rm -f /lib/modules/*/updates/dkms/tessera.ko*
			depmod -a"
		vm "$v" "set -e; rm -rf /opt/tessera; mkdir -p /opt/tessera; tar -C /opt/tessera -xzf /root/dist.tgz
			/opt/tessera/install.sh >/dev/null
			# On disk before a forced restart can drop the page cache
			# (it left empty binaries and a masked unit). syncfs of /
			# only: a tessera mount may be stuck.
			sync -f /opt/tessera/tessera.ko"
	done
}

# Install from the release packages instead of a deploy: the source
# tarball (dist/package.sh, committed files only), packages built with
# makepkg on the build VM (dist/arch/PKGBUILD), installed with pacman on
# every VM; DKMS builds the module for the running kernel. What a deploy
# installed by hand is removed first, so the packaged files are the ones
# that run.
package_step() {
	local ver tgz pkgs v
	ver=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)
	mkdir -p "$LOGS/pkg"
	# Made beforehand where the tree is a git checkout with the VMs'
	# toolchain (dist/prebuilt, tests/vm/release-check.sh --prepare): a
	# copy of the tree (vault.sh) has no .git to archive.
	tgz=$ROOT/dist/prebuilt/tessera-$ver.tar.gz
	if [ -f "$tgz" ]; then
		log "source tarball: prebuilt ($(cat "$ROOT/dist/prebuilt/REVISION" 2>/dev/null))"
	else
		log "source tarball (committed files: HEAD $(git -C "$ROOT" rev-parse --short HEAD))"
		tgz=$("$ROOT/dist/package.sh" "$LOGS/pkg")
	fi
	rev=$(tar -xzOf "$tgz" "tessera-$ver/REVISION")
	sed "s/@VERSION@/$ver/" "$ROOT/dist/arch/PKGBUILD" >"$LOGS/pkg/PKGBUILD"
	scp -q "$tgz" "$LOGS/pkg/PKGBUILD" "$HOST:/tmp/"
	ssh "$HOST" "incus exec $BUILD_VM -- mkdir -p /root/pkg && incus file push -q /tmp/PKGBUILD /tmp/$(basename "$tgz") $BUILD_VM/root/pkg/"
	log "makepkg on $BUILD_VM"
	vm "$BUILD_VM" "set -e
		id builder >/dev/null 2>&1 || useradd -m builder
		rm -rf /home/builder/pkg; cp -r /root/pkg /home/builder/pkg; chown -R builder /home/builder/pkg
		# The builder's toolchain is root's (rustup), read-only: makepkg
		# does not run as root.
		chmod 711 /root
		chmod -R o+rX /root/.rustup
		cd /home/builder/pkg
		su builder -c 'export RUSTUP_HOME=/root/.rustup RUSTUP_TOOLCHAIN=stable CARGO_HOME=/home/builder/.cargo PATH=/root/.cargo/bin:\$PATH; makepkg -f --nodeps --noconfirm' >/root/pkg/makepkg.log 2>&1 ||
			{ tail -n 40 /root/pkg/makepkg.log; exit 1; }
		rm -rf /root/pkg/out; mkdir -p /root/pkg/out; cp /home/builder/pkg/*.pkg.tar.* /root/pkg/out/
		ls /root/pkg/out"
	pkgs=$(vm "$BUILD_VM" "cd /root/pkg/out && ls *.pkg.tar.*" | tr '\n' ' ')
	for p in $pkgs; do
		ssh "$HOST" "incus file pull -q $BUILD_VM/root/pkg/out/$p /tmp/$p"
	done
	for v in "${VMS[@]}"; do
		log "installing the packages on $v"
		for p in $pkgs; do
			ssh "$HOST" "incus file push -q /tmp/$p $v/root/$p"
		done
		vm "$v" "set -e
			systemctl stop tesserad 2>/dev/null || true
			if lsmod | grep -q '^tessera '; then rmmod tessera; fi
			rm -f /usr/local/bin/tess /usr/local/bin/tesserad /usr/local/bin/tess-tools \
				/etc/systemd/system/tesserad.service /lib/modules/*/extra/tessera.ko*
			depmod -a
			# Removed first: the version does not change between builds,
			# and pacman -U --needed skipped the new ones (every run after
			# the first kept its old module and binaries).
			pacman -Rdd --noconfirm tessera tessera-dkms >/dev/null 2>&1 || true
			dkms remove tessera/$ver --all >/dev/null 2>&1 || true
			rm -rf /usr/src/tessera-$ver
			cd /root && pacman -U --noconfirm $pkgs >/root/pacman.log 2>&1 ||
				{ tail -n 40 /root/pacman.log; exit 1; }
			# The tree installed is the one packaged.
			[ \"\$(cat /usr/src/tessera-$ver/REVISION)\" = \"$rev\" ] ||
				{ echo \"installed source is \$(cat /usr/src/tessera-$ver/REVISION 2>&1), not $rev\"; exit 1; }
			systemctl daemon-reload
			dkms status tessera | grep -q \"\$(uname -r).*installed\"
			[ \"\$(modinfo -F version tessera)\" = $ver ]
			# /usr/sbin is /usr/bin on Arch.
			[ \"\$(readlink -f \$(command -v tesserad))\" = /usr/bin/tesserad ]
			tess --version | grep -q $ver
			sync -f /usr/bin/tesserad"
	done
	log "PASS: tessera $ver packages built and installed on ${VMS[*]} (module by DKMS)"
}

# Build only the kernel module on the build VM (fast compile check).
kbuild() {
	local tgz
	check_header
	tgz=$(mktemp --suffix=.tgz)
	tar -C "$ROOT" -czf "$tgz" --exclude=./target --exclude=./fuzz/target \
		--exclude=./.git --exclude=./kernel/rust-target .
	scp -q "$tgz" "$HOST:/tmp/tessera-src.tgz"
	rm -f "$tgz"
	ssh "$HOST" incus file push -q /tmp/tessera-src.tgz "$BUILD_VM/root/tessera-src.tgz"
	vm "$BUILD_VM" "set -e; rm -rf $SRC.k; mkdir -p $SRC.k; tar -C $SRC.k -xzf /root/tessera-src.tgz
		cd $SRC.k && rm -f kernel/tessera.ko && make -s -C kernel 2>&1 | tee /root/kbuild.log
		test -f kernel/tessera.ko
		# The module builds without objtool warnings (release item W1).
		! grep -q 'objtool' /root/kbuild.log"
}

down() {
	local v
	# Unmount everywhere first, while every daemon still runs (stopping
	# them first can leave the others without a quorum, their I/O and
	# unmounts waiting for it). Bounded from here: an unmount stuck in
	# the kernel (D state) ignores the VM's own timeout.
	for v in "${VMS[@]}"; do
		timeout 120 ssh -o BatchMode=yes "$HOST" incus exec "$v" -- bash -c "$(printf '%q' "
			pkill -KILL -f '$CHAOS_PROCS|[f]sx'
			systemctl stop tess-s3d tlsproxy 2>/dev/null
			for m in \$(awk '\$3 == \"tessera\" {print \$2}' /proc/mounts); do timeout 60 umount \$m; done; true")" || true
	done
	for v in "${VMS[@]}"; do
		timeout 120 ssh -o BatchMode=yes "$HOST" incus exec "$v" -- bash -c "$(printf '%q' "
			systemctl stop tesserad 2>/dev/null; systemctl reset-failed tesserad 2>/dev/null; true
			if lsmod | grep -q '^tessera '; then rmmod tessera; fi
			rm -rf /var/lib/tessera /etc/tessera; true")" || true
		# A module that cannot be unloaded (a mount stuck in the kernel)
		# would survive into the next run: restart the VM instead.
		if ! timeout 60 ssh -o BatchMode=yes "$HOST" incus exec "$v" -- true || vm "$v" "lsmod | grep -q '^tessera '"; then
			log "$v: tessera module stuck (or the VM hangs), restarting the VM; console in $LOGS/$v.console"
			save_console "$v"
			timeout 20 ssh -o BatchMode=yes "$HOST" incus exec "$v" -- sync -f / || true
			ssh "$HOST" "incus restart --force $v"
			until vm "$v" true 2>/dev/null; do sleep 2; done
			vm "$v" "rm -rf /var/lib/tessera /etc/tessera"
		fi
	done
}

# Record what the module's workers do (tessera:tessera_work) for work_check,
# from now on; WORK_TRACE=0: not (benchmarks).
WORK_TRACE_DIR=/sys/kernel/tracing/instances/tessera
work_trace() {
	[ "${WORK_TRACE:-1}" != 0 ] || return 0
	# (Up to 1.9.0 the module has no such event: an upgrade begins there.)
	vm "$1" "mkdir -p $WORK_TRACE_DIR && cd $WORK_TRACE_DIR || exit 1
		[ -d events/tessera ] || exit 0
		echo 0 >events/tessera/enable && echo global >trace_clock &&
		echo 16384 >buffer_size_kb && echo >trace &&
		echo 1 >events/tessera/tessera_work/enable"
}

# What they did on every VM, against the rules of tess_core::queues.
work_check() {
	[ "${WORK_TRACE:-1}" != 0 ] || return 0
	local v bad=0
	for v in "${VMS[@]}"; do
		vm "$v" "[ -d $WORK_TRACE_DIR/events/tessera ]" || { log "NOTE: $v has no trace of its workers"; continue; }
		vm "$v" "cd $WORK_TRACE_DIR && echo 0 >tracing_on && cat trace >/root/work.trace; echo 1 >tracing_on
			tess-tools check-trace /root/work.trace" >"$LOGS/work.$v" 2>&1 || {
			log "FAIL: the workers of $v broke the rules of their queues:"
			grep -E 'WRONG|STUCK|tess-tools:|no event' "$LOGS/work.$v" | head -n 20 >&2
			bad=1
		}
	done
	return $bad
}

# Load the module and start tesserad on a VM.
start() {
	vm "$1" "dmesg -C; systemctl start tesserad"
	work_trace "$1"
}

up() {
	local v i=1 key
	down
	for v in "${VMS[@]}"; do
		# A device a failed copies step left offline.
		vm "$v" "for f in /sys/block/sd*/device/state; do echo running >\$f; done"
		log "starting $v"
		start "$v"
	done
	sleep 1
	log "creating the cluster on $BUILD_VM, adding the other nodes"
	vm "$BUILD_VM" "tess cluster create harness --id 1 --data $(vm_ip "$BUILD_VM")"
	# The cluster key goes to each node before it is added (§20.2).
	key=$(vm "$BUILD_VM" "tess cluster key")
	for v in "${VMS[@]:1}"; do
		i=$((i + 1))
		vm "$v" "tess cluster join-key $key"
		vm "$BUILD_VM" "tess node add $v --id $i --quorum --manager --data $(vm_ip "$v")"
	done
	vm "$BUILD_VM" "tess cluster show" >"$LOGS/cluster.toml"
}

# Wait until every node reports all peers up with the current epoch.
check() {
	local v
	local n=${#VMS[@]} epoch deadline=$((SECONDS + 30)) ok
	while :; do
		ok=1
		# Refresh the expected epoch on every pass: a joining node's
		# boot-id registration can advance epoch while nodes converge.
		vm "$BUILD_VM" "tess cluster show" >"$LOGS/cluster.toml" 2>&1 || ok=0
		epoch=$(sed -n 's/^epoch = //p' "$LOGS/cluster.toml")
		[ -n "$epoch" ] || ok=0
		for v in "${VMS[@]}"; do
			vm "$v" "tess cluster status && tess node status" >"$LOGS/$v.status" 2>&1 || ok=0
			grep -qF "voters [$(seq -s ', ' 1 "$n")]" "$LOGS/$v.status" || ok=0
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
	log "PASS: $n nodes, membership epoch $epoch, config store replicated, full mesh up"
}

# Data disk of a VM, by stable id.
data_disk() {
	printf '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_%s--data' "$(printf %s "$1" | sed 's/-/--/g')"
}

# Install tests/vm/fsops.sh in a VM and run it: fsops VM ARGS...
fsops() {
	local v=$1
	shift
	ssh "$HOST" "incus file push -q /dev/stdin $v/root/fsops.sh" <"$ROOT/tests/vm/fsops.sh"
	vm "$v" "sh /root/fsops.sh $*"
}

# More inodes cached than max_tokens has room for (§9.5): their range tokens
# cannot be given up, so reclaim never reaches its target. Replacing small
# files, as a package manager does, must not wait for it.
tokcap() {
	local v=$BUILD_VM mnt=/mnt/fs1 p=/sys/module/tessera/parameters/max_tokens
	local room full i
	up
	check >/dev/null
	log "creating NSD and file system on $v"
	vm "$v" "tess nsd create d1 --device $(data_disk "$v") --force && tess fs create fs1 --nsd d1 --slots 3
		tess fs mount fs1 $mnt"
	ssh "$HOST" "incus file push -q /dev/stdin $v/root/smallfiles.py" <"$ROOT/tests/vm/smallfiles.py"
	log "caching 60000 inodes"
	vm "$v" "echo 4194304 >$p; python3 /root/smallfiles.py fill $mnt/cached 60000"
	for i in 1 2 3; do
		room+=" $(vm "$v" "echo 4194304 >$p; sleep 1; python3 /root/smallfiles.py replace $mnt/pkg 3000")"
		full+=" $(vm "$v" "echo 16384 >$p; sleep 1; python3 /root/smallfiles.py replace $mnt/pkg 3000")"
	done
	vm "$v" "echo 0 >$p; grep tessera_inode /proc/slabinfo; ! dmesg | grep -E 'BUG|WARNING|hung task'"
	log "files/s with room:$room; over the cap:$full"
	median() { printf '%s\n' "$@" | sort -n | sed -n '2p'; }
	# shellcheck disable=SC2086
	[ "$(($(median $full) * 3))" -ge "$(median $room)" ] || {
		log "FAIL: replacing small files is over 3 times slower over max_tokens"
		return 1
	}
	vm "$v" "umount $mnt && tess fs fsck fs1"
	log "PASS: tokcap"
}

# Step 2: single node file system on the first VM.
single() {
	local v=$BUILD_VM mnt=/mnt/fs1 id
	up
	check >/dev/null
	log "creating NSD and file system on $v"
	vm "$v" "tess nsd create d1 --device $(data_disk "$v") --force && tess fs create fs1 --nsd d1 --slots 3"
	log "mounting and writing"
	vm "$v" "tess fs mount fs1 $mnt && df -h $mnt && grep $mnt /proc/mounts"
	fsops "$v" write $mnt
	fsops "$v" verify $mnt
	# fs1 has no quotas: filesets work and show no usage; quota commands
	# say quotas are off (§16.2, §16.3).
	log "filesets without quotas"
	vm "$v" "set -e; mkdir $mnt/fset && tess fileset create fset $mnt/fset
		tess fileset list $mnt | grep -Eq '^ +[0-9]+ +fset +dependent .* - +-\$'
		tess fileset of $mnt/fset | grep -q ' fset '
		tess fileset delete $mnt fset && rmdir $mnt/fset
		tess quota report fs1 2>&1 | grep -q 'quotas are off on fs1'"
	log "preallocation reads zeroes, fiemap reports it unwritten"
	vfsx_build "$v"
	vm "$v" "set -e; fallocate -l 8M $mnt/pre && cmp -n 8388608 $mnt/pre /dev/zero
		filefrag -v $mnt/pre | grep -q unwritten
		printf x | dd of=$mnt/pre bs=1 seek=4096 conv=notrunc status=none && sync
		echo 3 >/proc/sys/vm/drop_caches
		[ \$(dd if=$mnt/pre bs=1 skip=4096 count=1 status=none) = x ]
		cmp -n 4096 $mnt/pre /dev/zero && cmp -i 4097 -n 1000000 $mnt/pre /dev/zero
		rm $mnt/pre"
	log "prefetch: large folios, sequential, backward, strided and hinted reads"
	local pf0 pf1 want
	pf() { vm "$v" "tess metrics" | awk '$1 ~ /^tessera_prefetch_ios_total/ && $1 ~ /fs1/ {print $2}'; }
	pr() { vm "$v" "tess metrics" | awk '$1 ~ /^tessera_prefetch_ranges_total/ && $1 ~ /fs1/ {print $2}'; }
	vm "$v" "dd if=/dev/urandom of=$mnt/big bs=1M count=64 status=none && sync"
	want=$(vm "$v" "sha256sum <$mnt/big")
	# Cold cache: the checksum above read everything.
	vm "$v" "echo 3 >/proc/sys/vm/drop_caches"
	pf0=$(pf)
	[ "$(vm "$v" "dd if=$mnt/big bs=1M status=none | sha256sum")" = "$want" ]
	pf1=$(pf)
	log "sequential read: $((pf1 - pf0)) blocks prefetched"
	[ "$pf1" -gt "$pf0" ]
	want=$(vm "$v" "/root/vfsx backward $mnt/big 65536")
	vm "$v" "echo 3 >/proc/sys/vm/drop_caches"
	pf0=$(pr)
	[ "$(vm "$v" "/root/vfsx backward $mnt/big 65536")" = "$want" ]
	pf1=$(pr)
	log "backward read: $((pf1 - pf0)) ranges prefetched"
	[ "$pf1" -gt $((pf0 + 100)) ]
	want=$(vm "$v" "/root/vfsx strided $mnt/big 4096 1048576 60")
	vm "$v" "echo 3 >/proc/sys/vm/drop_caches"
	pf0=$(pr)
	[ "$(vm "$v" "/root/vfsx strided $mnt/big 4096 1048576 60")" = "$want" ]
	pf1=$(pr)
	log "strided read: $((pf1 - pf0)) records prefetched"
	[ "$pf1" -ge $((pf0 + 40)) ]
	vm "$v" "echo 3 >/proc/sys/vm/drop_caches"
	pf0=$(pf)
	vm "$v" "/root/vfsx prefetch $mnt/big 0 8388608 && sleep 1"
	pf1=$(pf)
	log "hinted prefetch of 8 MiB: $((pf1 - pf0)) blocks"
	[ "$pf1" -ge $((pf0 + 128)) ]
	vm "$v" "xfs_io -c 'fadvise -w 16m 8m' $mnt/big 2>/dev/null || true; rm $mnt/big"
	log "umount + remount"
	vm "$v" "umount $mnt && tess fs mount fs1 $mnt"
	fsops "$v" verify $mnt
	# Two superblocks would write the same log slot (auto-remount against
	# a mount by hand).
	log "mounts at the same time share one superblock"
	vm "$v" "set -e; umount $mnt; mkdir -p /mnt/par1 /mnt/par2 /mnt/par3
		for i in 1 2 3; do mount -i -t tessera fs1 /mnt/par\$i & done; wait
		test \"\$(awk '/ tessera fs1 / {print \$3}' /proc/self/mountinfo | wc -l)\" = 3
		test \"\$(awk '/ tessera fs1 / {print \$3}' /proc/self/mountinfo | sort -u | wc -l)\" = 1
		umount /mnt/par1 /mnt/par2 /mnt/par3; tess fs mount fs1 $mnt"
	log "unlink"
	fsops "$v" unlink $mnt
	log "module reload + remount"
	vm "$v" "umount $mnt && systemctl stop tesserad && rmmod tessera && systemctl start tesserad && sleep 2
		tess fs mount fs1 $mnt"
	fsops "$v" verify-unlinked $mnt
	vm "$v" "ls -la $mnt $mnt/dir && df $mnt"
	log "appends racing writeback keep their data"
	ssh "$HOST" "incus file push -q --mode 0755 /dev/stdin $v/root/wbrace.sh" <"$ROOT/tests/vm/wbrace.sh"
	vm "$v" "/root/wbrace.sh $mnt 20"
	log "dirsync: a create is durable when it returns"
	# -i: not through a mount.tessera helper (xfstests installs one). The
	# shutdown must hit this mount, never the file system under it.
	vm "$v" "set -e; umount $mnt; tess fs prepare fs1; mount -i -t tessera -o dirsync fs1 $mnt
		mountpoint -q $mnt; grep \" $mnt tessera \" /proc/mounts | grep -q dirsync
		touch $mnt/dsync; xfs_io -x -c shutdown $mnt; umount $mnt; tess fs mount fs1 $mnt
		test -e $mnt/dsync; rm $mnt/dsync"
	log "errors=remount-ro: a disk I/O error leaves the mount read-only"
	local dev
	dev=$(vm "$v" "basename \$(readlink -f $(data_disk "$v"))")
	vm "$v" "echo before >$mnt/err-a && sync -f $mnt"
	vm "$v" "echo offline >/sys/block/$dev/device/state
		echo lost >$mnt/err-b; sync -f $mnt 2>/dev/null; sleep 1
		echo running >/sys/block/$dev/device/state"
	vm "$v" "awk '\$2 == \"$mnt\" {print \$4}' /proc/mounts" | grep -q '^ro'
	vm "$v" "dmesg | grep -q 'read-only now'"
	# It withdraws (§15.5): its journal is replayed by the token server
	# (here itself) before its tokens move; reads wait for that.
	vm "$v" "dmesg | grep -q 'withdraws after an I/O error'"
	[ "$(vm "$v" "cat $mnt/err-a")" = before ]
	vm "$v" "dmesg | grep -q 'replayed, its tokens are released'"
	if vm "$v" "touch $mnt/err-c" 2>/dev/null; then
		log "FAIL: a change succeeded on a mount that went read-only"
		return 1
	fi
	vm "$v" "mount -o remount,rw $mnt" 2>/dev/null && { log "FAIL: remounted rw after an I/O error"; return 1; }
	vm "$v" "umount $mnt && tess fs mount fs1 $mnt && test \"\$(cat $mnt/err-a)\" = before && touch $mnt/err-c && rm $mnt/err-* && umount $mnt"
	log "offline dump"
	id=$(vm "$v" "tess fs list" | awk '$1 == "fs1" {print $2}')
	vm "$v" "tess-tools dump --fs-id $id $(data_disk "$v")" | tee "$LOGS/single.dump"
	logs
	log "PASS: single node file system"
}

# Run tests/vm/clusterops.sh in a VM: cops VM ARGS...
cops() {
	local v=$1
	shift
	vm "$v" "sh /root/clusterops.sh $*"
}

# Every VM must print the same output for `cops VM ARGS...`; print it.
same() {
	local v first out
	first=$(cops "${VMS[0]}" "$@")
	for v in "${VMS[@]:1}"; do
		out=$(cops "$v" "$@")
		if [ "$out" != "$first" ]; then
			log "FAIL: '$*' differs on $v"
			printf '%s\n--- %s:\n%s\n' "$first" "$v" "$out" >&2
			return 1
		fi
	done
	printf '%s\n' "$first"
}

# Like `same`, for a plain shell command.
samecmd() {
	local v first out
	first=$(vm "${VMS[0]}" "$*")
	for v in "${VMS[@]:1}"; do
		out=$(vm "$v" "$*")
		if [ "$out" != "$first" ]; then
			log "FAIL: '$*' differs on $v"
			printf '%s\n--- %s:\n%s\n' "$first" "$v" "$out" >&2
			return 1
		fi
	done
	printf '%s\n' "$first"
}

# Step 3: shared file system over all VMs.
# Fresh cluster with file system fs3 over the data disks of the first
# NDISKS VMs, mounted on every VM. Further arguments go to
# `tess cluster set` first.
fs3_up() {
	local v i=1 m=/mnt/fs3 nsds="" ndisks=$1
	shift
	up
	check >/dev/null
	if [ $# -gt 0 ]; then
		vm "$BUILD_VM" "tess cluster set $*"
	fi
	for v in "${VMS[@]:0:$ndisks}"; do
		vm "$v" "tess nsd create d$i --device $(data_disk "$v") --fg $i --force"
		nsds="$nsds --nsd d$i"
		i=$((i + 1))
	done
	sleep 2	# every tesserad pushes SET_NSDS
	log "creating fs3 over$nsds from $BUILD_VM"
	vm "$BUILD_VM" "tess fs create fs3$nsds --slots ${#VMS[@]} --quota ${FS3_TS:+--token-server $FS3_TS} && tess fs list && tess nsd list"
	sleep 2
	for v in "${VMS[@]}"; do
		ssh "$HOST" "incus file push -q /dev/stdin $v/root/clusterops.sh" <"$ROOT/tests/vm/clusterops.sh"
		ssh "$HOST" "incus file push -q /dev/stdin $v/root/mmapw.c" <"$ROOT/tests/vm/mmapw.c"
		vm "$v" "gcc -O2 -Wall -o /root/mmapw /root/mmapw.c"
		vfsx_build "$v"
		vm "$v" "tess fs mount fs3 $m && df $m"
	done
}

# Build tests/vm/vfsx.c (file handles, whiteouts) on VM $1.
vfsx_build() {
	ssh "$HOST" "incus file push -q /dev/stdin $1/root/vfsx.c" <"$ROOT/tests/vm/vfsx.c"
	vm "$1" "gcc -O2 -Wall -o /root/vfsx /root/vfsx.c"
}

# dio_check MOUNT: O_DIRECT data on the file system mounted at MOUNT on
# every VM (§11.6): written by one node with mixed sizes and 16 in flight
# (whole new blocks, partial blocks, runs next to each other on disk),
# verified by another with O_DIRECT reads, read alike buffered and direct
# by a third, rewritten in place at random and verified again; a read
# across an EOF that is not a whole sector returns exactly the file.
dio_check() {
	local m=$1 a=${VMS[0]} b=${VMS[1]} c=${VMS[-1]}
	local job="--name=dio --filename=$m/dio.chk --direct=1 --ioengine=libaio --iodepth=16 --size=192M --verify=crc32c --verify_fatal=1"
	log "O_DIRECT: written on $a (4 KiB-2 MiB, 16 in flight), verified on $b"
	vm "$a" "fio $job --rw=write --bsrange=4k-2m --do_verify=0 --randseed=7 >/root/dio-w.log 2>&1 || { tail -20 /root/dio-w.log; exit 1; }"
	vm "$b" "fio $job --rw=write --bsrange=4k-2m --verify_only --randseed=7 >/root/dio-v.log 2>&1 || { tail -20 /root/dio-v.log; exit 1; }"
	log "O_DIRECT and buffered reads of it agree on $c"
	[ "$(vm "$c" "echo 3 >/proc/sys/vm/drop_caches; sha256sum <$m/dio.chk")" = \
		"$(vm "$c" "dd if=$m/dio.chk iflag=direct bs=1M status=none | sha256sum")" ]
	log "O_DIRECT random rewrites in place on $b, verified on $a"
	vm "$b" "fio $job --rw=randwrite --bsrange=4k-256k --do_verify=0 --randseed=9 >/root/dio-w2.log 2>&1 || { tail -20 /root/dio-w2.log; exit 1; }"
	vm "$a" "fio $job --rw=randwrite --bsrange=4k-256k --verify_only --randseed=9 >/root/dio-v2.log 2>&1 || { tail -20 /root/dio-v2.log; exit 1; }"
	log "O_DIRECT read across an EOF inside a sector"
	vm "$a" "head -c 1000001 /dev/urandom >$m/dio.tail && sync -f $m"
	[ "$(vm "$b" "dd if=$m/dio.tail iflag=direct bs=1M status=none | sha256sum")" = \
		"$(vm "$a" "sha256sum <$m/dio.tail")" ]
	vm "$a" "rm -f $m/dio.chk $m/dio.tail"
}

cluster() {
	local v i=1 m=/mnt/fs3 sha want t
	fs3_up ${#VMS[@]}

	log "every node creates 300 files in its own directory, all at once"
	t=$SECONDS
	i=1
	for v in "${VMS[@]}"; do
		vm "$v" "mkdir -p $m/own$i && cd $m/own$i && for k in \$(seq 300); do : >f\$k; done" &
		i=$((i + 1))
	done
	wait
	log "parallel private creates took $((SECONDS - t)) s"
	i=1
	for v in "${VMS[@]}"; do
		[ "$(same ls $m/own$i | wc -l)" -eq 300 ]
		i=$((i + 1))
	done

	log "data written on ${VMS[0]} is read on all"
	sha=$(cops "${VMS[0]}" put $m/a 3000000)
	[ "$(same sha $m/a)" = "$sha" ]
	log "the file is rewritten on ${VMS[1]}, read on all"
	sha=$(cops "${VMS[1]}" put $m/a 1234567)
	[ "$(same sha $m/a)" = "$sha" ]
	log "each node appends to one shared file in turn"
	for v in "${VMS[@]}" "${VMS[@]}"; do
		cops "$v" append $m/log "line-from-$v"
	done
	same cat $m/log
	[ "$(same cat $m/log | wc -l)" -eq $((2 * ${#VMS[@]})) ]

	log "concurrent creates in one directory from all nodes"
	i=1
	for v in "${VMS[@]}"; do
		cops "$v" mkmany $m/shared n$i 60 &
		i=$((i + 1))
	done
	wait
	want=$((60 * ${#VMS[@]}))
	[ "$(same ls $m/shared | wc -l)" -eq $want ]
	log "concurrent unlinks from all nodes"
	i=1
	for v in "${VMS[@]}"; do
		cops "$v" rmodd $m/shared n$i 60 &
		i=$((i + 1))
	done
	wait
	[ "$(same ls $m/shared | wc -l)" -eq $((want / 2)) ]
	i=1
	for v in "${VMS[@]}"; do
		same check $m/shared n$i 60
		i=$((i + 1))
	done

	log "rename, hard links and symlinks from all nodes at once"
	i=1
	for v in "${VMS[@]}"; do
		cops "$v" nsops $m/ns n$i &
		i=$((i + 1))
	done
	wait
	log "cross-node moves: ${VMS[1]} moves what ${VMS[0]} created"
	vm "${VMS[1]}" "mv $m/ns/n1/sub2 $m/ns/n2/from-n1 && mv $m/ns/n2/victim $m/ns/n1/victim-from-n2"
	vm "${VMS[0]}" "test \"\$(cat $m/ns/n2/from-n1/moved)\" = n1 && test \"\$(readlink $m/ns/n1/sym)\" = f"
	same tree $m/ns >"$LOGS/cluster.tree"

	log "stat sees another node's last write at once (no sync): size and mtime"
	# A: stat on the node that created the file (and holds its directory);
	# B: stat on a third node; C: the stating node had the file cached.
	vm "${VMS[1]}" "mkdir $m/sz && touch $m/sz/a $m/sz/c && stat -c %s $m/sz/c >/dev/null"
	vm "${VMS[2]}" "stat -c %s $m/sz/c >/dev/null"
	vm "${VMS[0]}" "touch -d @1000000000 $m/sz/a $m/sz/c; printf hello-world >$m/sz/a; printf 0123456789abcdef >$m/sz/c"
	w=$(vm "${VMS[0]}" "stat -c '%s %Y' $m/sz/a $m/sz/c")
	case $w in "11 "*$'\n'"16 "*) ;; *)
		log "FAIL: the writer stats '$w'"
		return 1
		;;
	esac
	for v in "${VMS[1]}" "${VMS[2]}"; do
		out=$(vm "$v" "stat -c '%s %Y' $m/sz/a $m/sz/c")
		if [ "$out" != "$w" ]; then
			log "FAIL: $v stats '$out' after ${VMS[0]} wrote, which stats '$w'"
			return 1
		fi
	done
	# Overwriting in place (no size change) moves mtime too.
	vm "${VMS[2]}" "touch -d @1000000000 $m/sz/a"
	vm "${VMS[0]}" "printf HELLO | dd of=$m/sz/a conv=notrunc status=none"
	[ "$(vm "${VMS[1]}" "stat -c %Y $m/sz/a")" -gt 1000000000 ]

	log "xattrs and ACLs set on one node are seen and enforced on the others"
	vm "${VMS[0]}" "mkdir $m/acl && touch $m/acl/f && setfattr -n user.color -v blue $m/acl/f && setfattr -n user.big -v \$(printf %06000d 0) $m/acl/f && setfacl -m u:nobody:r $m/acl/f && setfacl -d -m u:nobody:rwx $m/acl"
	[ "$(samecmd getfattr --only-values -n user.color $m/acl/f)" = blue ]
	[ "$(vm "${VMS[1]}" "getfattr --only-values -n user.big $m/acl/f" | wc -c)" -eq 6000 ]
	vm "${VMS[1]}" "getfacl -p $m/acl/f" | grep -q '^user:nobody:r--'
	vm "${VMS[2]}" "touch $m/acl/inherited && getfacl -p $m/acl/inherited" | grep -q '^user:nobody:rwx'
	vm "${VMS[1]}" "setfattr -x user.color $m/acl/f && setfacl -x u:nobody $m/acl/f"
	if vm "${VMS[2]}" "getfattr -n user.color $m/acl/f" >/dev/null 2>&1; then
		log "FAIL: removed xattr still visible"
		return 1
	fi
	! vm "${VMS[0]}" "getfacl -p $m/acl/f" | grep -q nobody

	log "flock is cluster-wide"
	vm "${VMS[0]}" "touch $m/lockf"
	vm "${VMS[0]}" "flock -x $m/lockf sleep 8" &
	sleep 3
	if vm "${VMS[1]}" "flock -n -x $m/lockf true" 2>/dev/null; then
		log "FAIL: two nodes held an exclusive flock"
		return 1
	fi
	t=$SECONDS
	vm "${VMS[2]}" "flock -x $m/lockf true"
	[ $((SECONDS - t)) -ge 2 ]
	wait
	vm "${VMS[0]}" "flock -s $m/lockf sleep 4" &
	sleep 2
	vm "${VMS[1]}" "flock -n -s $m/lockf true"
	wait

	log "chattr flags hold on every node"
	vm "${VMS[0]}" "echo base >$m/attrf && chattr +i $m/attrf && echo app >$m/appf && chattr +a $m/appf"
	for v in "${VMS[@]:1}"; do
		vm "$v" "lsattr $m/attrf" | grep -q '^----i'
		if vm "$v" "echo x >$m/attrf" 2>/dev/null || vm "$v" "rm -f $m/attrf" 2>/dev/null; then
			log "FAIL: $v changed an immutable file"
			return 1
		fi
		if vm "$v" "echo x >$m/appf" 2>/dev/null; then
			log "FAIL: $v truncated an append-only file"
			return 1
		fi
		vm "$v" "echo $v >>$m/appf"
	done
	[ "$(vm "${VMS[0]}" "wc -l <$m/appf")" = ${#VMS[@]} ]
	vm "${VMS[2]}" "chattr -i $m/attrf && chattr -a $m/appf && rm $m/attrf $m/appf"

	log "POSIX byte-range locks are cluster-wide"
	for v in "${VMS[@]}"; do
		ssh "$HOST" "incus file push -q /dev/stdin $v/root/plock.py" <"$ROOT/tests/vm/plock.py"
	done
	vm "${VMS[0]}" "python3 /root/plock.py hold $m/lockp 0 100 8" &
	sleep 3
	if vm "${VMS[1]}" "python3 /root/plock.py try $m/lockp 50 1"; then
		log "FAIL: two nodes held overlapping write locks"
		return 1
	fi
	vm "${VMS[1]}" "python3 /root/plock.py try $m/lockp 100 100"
	vm "${VMS[2]}" "python3 /root/plock.py test $m/lockp 0 1" | tee "$LOGS/cluster.plock"
	grep -Eq '^w 0 99 -[0-9]+$' "$LOGS/cluster.plock"
	t=$SECONDS
	vm "${VMS[2]}" "python3 /root/plock.py wait $m/lockp 90 20"
	[ $((SECONDS - t)) -ge 2 ]
	wait
	vm "${VMS[1]}" "python3 /root/plock.py test $m/lockp 0 0" | grep -qx free

	log "distributed token shards and live set-manager / node set --manager"
	local psum=0 pcnt
	for v in "${VMS[@]}"; do
		pcnt=$(vm "$v" "tess node status" | sed -n 's/.*parts=\([0-9]*\)\/64.*/\1/p')
		[ -n "$pcnt" ] && [ "$pcnt" -gt 0 ]
		psum=$((psum + pcnt))
	done
	[ "$psum" -eq 64 ]
	vm "${VMS[0]}" "tess fs set-manager fs3 ${VMS[1]}"
	sleep 2
	vm "${VMS[1]}" "tess node status" | grep -q 'fsm=yes'
	vm "${VMS[0]}" "tess node status" | grep -q 'fsm=no'
	vm "${VMS[2]}" "echo moved >$m/mgr-moved && sync -f $m/mgr-moved"
	[ "$(same cat $m/mgr-moved)" = moved ]
	vm "${VMS[0]}" "tess node set ${VMS[2]} --no-manager"
	sleep 2
	[ -z "$(vm "${VMS[2]}" "tess node status" | sed -n 's/.*parts=\([0-9]*\)\/64.*/\1/p')" ]
	vm "${VMS[1]}" "echo rebalanced >$m/mgr-reb && sync -f $m/mgr-reb"
	[ "$(same cat $m/mgr-reb)" = rebalanced ]
	vm "${VMS[0]}" "tess node set ${VMS[2]} --manager && tess fs set-manager fs3 ${VMS[0]}"
	sleep 2
	vm "${VMS[0]}" "tess node status" | grep -q 'fsm=yes'
	vm "${VMS[0]}" "rm -f $m/mgr-moved $m/mgr-reb"

	log "a user quota holds across nodes"
	vm "${VMS[0]}" "mkdir -m 777 $m/q && tess quota set fs3 --user 4242 --bytes 8M --inodes 30"
	for v in "${VMS[@]}"; do
		vm "$v" "cd $m/q && for i in \$(seq 20); do setpriv --reuid 4242 --regid 4242 --clear-groups sh -c \"echo x >$v-\$i\" 2>/dev/null || true; done"
	done
	[ "$(vm "${VMS[1]}" "ls $m/q | wc -l")" -eq 30 ]
	if vm "${VMS[2]}" "cd $m/q && setpriv --reuid 4242 --regid 4242 --clear-groups dd if=/dev/zero of=${VMS[0]}-1 bs=1M count=20 conv=fsync status=none" 2>/dev/null; then
		log "FAIL: wrote past the byte limit"
		return 1
	fi
	vm "${VMS[0]}" "tess quota report fs3" | tee "$LOGS/cluster.quota"
	grep -q '^ *4242 .* 30 ' "$LOGS/cluster.quota"

	log "filesets: usage and limits per subtree, no rename across them"
	vm "${VMS[0]}" "mkdir -m 777 $m/proj && tess fileset create proj $m/proj" | tee "$LOGS/cluster.fileset"
	local fid
	fid=$(awk '$2 == "proj" {print $1}' "$LOGS/cluster.fileset")
	[ -n "$fid" ]
	vm "${VMS[1]}" "tess quota set fs3 --fileset $fid --inodes 40"
	for v in "${VMS[@]}"; do
		vm "$v" "mkdir -p $m/proj/$v 2>/dev/null; for i in \$(seq 20); do echo x >$m/proj/$v/\$i 2>/dev/null || true; done"
	done
	# The limit of 40 inodes (the root included) holds across the nodes.
	[ "$(vm "${VMS[2]}" "find $m/proj | wc -l")" -eq 40 ]
	[ "$(vm "${VMS[1]}" "tess fileset of $m/proj/${VMS[0]}/1" | awk 'NR == 2 {print $2}')" = proj ]
	vm "${VMS[2]}" "tess fileset list $m" | tee -a "$LOGS/cluster.fileset"
	grep -Eq "^ +$fid +proj .* 40\$" "$LOGS/cluster.fileset"
	# rename(2) refuses (EXDEV); mv then copies, as across mounts.
	vm "${VMS[0]}" "echo y >$m/outside && python3 -c 'import os, errno, sys
try:
    os.rename(sys.argv[1], sys.argv[2])
except OSError as e:
    sys.exit(0 if e.errno == errno.EXDEV else 1)
sys.exit(1)' $m/outside $m/proj/outside && rm $m/outside"
	if vm "${VMS[1]}" "rmdir $m/proj" 2>/dev/null; then
		log "FAIL: removed a fileset root"
		return 1
	fi
	log "inline-dir spill under active fileset quota (stack-depth regression)"
	vm "${VMS[1]}" "tess quota set fs3 --fileset $fid --bytes 64M --inodes 2000"
	vm "${VMS[1]}" "for d in \$(seq 1 20); do mkdir -p $m/proj/spill_\$d && for i in \$(seq 1 60); do : >$m/proj/spill_\$d/file_with_medium_long_name_\$i; done; done"
	[ "$(vm "${VMS[1]}" "ls $m/proj/spill_20 | wc -l")" -eq 60 ]
	vm "${VMS[1]}" "rm -rf $m/proj/*"
	vm "${VMS[2]}" "tess fileset delete $m proj && rmdir $m/proj"

	log "snapshots: the old state under .snapshots on every node, read-only"
	local ssha
	vm "${VMS[0]}" "mkdir $m/snapd && dd if=/dev/urandom of=$m/snapd/f bs=1M count=8 status=none && echo keep >$m/snapd/gone && sync"
	ssha=$(vm "${VMS[0]}" "sha256sum <$m/snapd/f")
	vm "${VMS[1]}" "tess snapshot create $m s1"
	vm "${VMS[2]}" "dd if=/dev/urandom of=$m/snapd/f bs=1M count=2 conv=notrunc status=none && rm $m/snapd/gone && echo new >$m/snapd/new && sync"
	for v in "${VMS[@]}"; do
		vm "$v" "ls $m/.snapshots | grep -qx s1"
		[ "$(vm "$v" "sha256sum <$m/.snapshots/s1/snapd/f")" = "$ssha" ]
		[ "$(vm "$v" "cat $m/.snapshots/s1/snapd/gone")" = keep ]
		vm "$v" "! test -e $m/.snapshots/s1/snapd/new"
		[ "$(vm "$v" "sha256sum <$m/snapd/f")" != "$ssha" ]
		if vm "$v" "echo x >>$m/.snapshots/s1/snapd/f" 2>/dev/null; then
			log "FAIL: wrote into a snapshot on $v"
			return 1
		fi
	done
	vm "${VMS[0]}" "tess snapshot list $m" | tee "$LOGS/cluster.snapshots"
	vm "${VMS[2]}" "tess snapshot delete $m s1"
	for v in "${VMS[@]}"; do
		[ -z "$(vm "$v" "ls $m/.snapshots")" ]
	done
	vm "${VMS[0]}" "rm -rf $m/snapd"

	log "fileset snapshots: an independent fileset as it was under its root's .snapshots, the rest written in place (§16.1)"
	local fsha
	vm "${VMS[0]}" "mkdir $m/ind && tess fileset create ind $m/ind --independent"
	vm "${VMS[1]}" "mkdir $m/ind/sub && dd if=/dev/urandom of=$m/ind/sub/f bs=1M count=4 status=none && echo keep >$m/ind/gone && echo outside >$m/plain && sync"
	fsha=$(vm "${VMS[1]}" "sha256sum <$m/ind/sub/f")
	vm "${VMS[2]}" "tess snapshot create $m fs1 --fileset ind"
	vm "${VMS[0]}" "dd if=/dev/urandom of=$m/ind/sub/f bs=1M count=1 conv=notrunc status=none && rm $m/ind/gone && echo new >$m/ind/new && echo changed >$m/plain && sync"
	for v in "${VMS[@]}"; do
		vm "$v" "ls $m/ind/.snapshots | grep -qx fs1"
		vm "$v" "! ls $m/.snapshots | grep -qx fs1"
		[ "$(vm "$v" "sha256sum <$m/ind/.snapshots/fs1/sub/f")" = "$fsha" ]
		[ "$(vm "$v" "cat $m/ind/.snapshots/fs1/gone")" = keep ]
		vm "$v" "! test -e $m/ind/.snapshots/fs1/new"
		if vm "$v" "echo x >>$m/ind/.snapshots/fs1/sub/f" 2>/dev/null; then
			log "FAIL: wrote into a fileset snapshot on $v"
			return 1
		fi
	done
	vm "${VMS[0]}" "tess snapshot list $m" | tee -a "$LOGS/cluster.snapshots"
	grep -q ' fs1 .* ind ' "$LOGS/cluster.snapshots"
	vm "${VMS[1]}" "rm -rf $m/ind/sub $m/ind/new"
	if vm "${VMS[1]}" "tess fileset delete $m ind" 2>/dev/null; then
		log "FAIL: deleted an independent fileset with a snapshot"
		return 1
	fi
	vm "${VMS[2]}" "tess snapshot delete $m fs1"
	vm "${VMS[1]}" "tess fileset delete $m ind && rmdir $m/ind && rm $m/plain"

	log "fileset junctions: unlinked create, sub-filesets, max-inodes, busy check, relocate and non-empty delete (§16.2)"
	vm "${VMS[0]}" "tess fileset create jset --mount $m --independent --max-inodes 6"
	vm "${VMS[0]}" "tess fileset create jsub --mount $m --inode-space jset"
	vm "${VMS[1]}" "tess fileset list $m | grep -Eq ' jset +independent +unlinked '"
	if vm "${VMS[1]}" "tess fileset link jsub -J $m/bad_jsub" 2>/dev/null; then
		log "FAIL: linked dependent sub-fileset outside its inode space"
		return 1
	fi
	vm "${VMS[1]}" "tess fileset link jset -J $m/jset_a"
	vm "${VMS[2]}" "mkdir $m/jset_a/dept && tess fileset link jsub -J $m/jset_a/dept/jsub"
	# Space jset has 3 inodes (jset_a, dept, jsub); 3 more hit --max-inodes 6 (ENOSPC).
	vm "${VMS[0]}" "echo a >$m/jset_a/f1 && echo b >$m/jset_a/dept/jsub/f2 && echo c >$m/jset_a/dept/jsub/f3"
	if vm "${VMS[2]}" "echo over >$m/jset_a/dept/jsub/f4" 2>/dev/null; then
		log "FAIL: created past independent fileset --max-inodes"
		return 1
	fi
	vm "${VMS[1]}" "tess fileset set-max-inodes $m jset 20 && echo ok >$m/jset_a/dept/jsub/f4 && sync"
	# Parent cannot unlink while child sub-fileset is linked inside it.
	if vm "${VMS[0]}" "tess fileset unlink $m jset" 2>/dev/null; then
		log "FAIL: unlinked parent fileset with linked child"
		return 1
	fi
	vm "${VMS[2]}" "tess fileset unlink $m jsub"
	# Remote busy check: VMS[2] holds cwd inside jset_a while VMS[0] tries unlink.
	vm "${VMS[2]}" "sh -c 'cd $m/jset_a && echo \$\$ >/tmp/jset.pid && sleep 30' </dev/null >/dev/null 2>&1 &"
	sleep 1
	if vm "${VMS[0]}" "tess fileset unlink $m jset" 2>/dev/null; then
		log "FAIL: unlinked fileset busy on another node without --force"
		return 1
	fi
	vm "${VMS[2]}" "kill \$(cat /tmp/jset.pid) 2>/dev/null || true; rm -f /tmp/jset.pid"
	sleep 1
	vm "${VMS[0]}" "tess fileset unlink $m jset"
	for v in "${VMS[@]}"; do
		vm "$v" "! test -e $m/jset_a"
	done
	# Relocate jset to a different directory name; every node sees its files.
	vm "${VMS[1]}" "tess fileset link jset -J $m/jset_reloc && tess fileset link jsub -J $m/jset_reloc/dept/jsub_reloc"
	[ "$(same cat $m/jset_reloc/f1)" = a ]
	[ "$(same cat $m/jset_reloc/dept/jsub_reloc/f4)" = ok ]
	# Remounting the file system automatically exposes linked junctions while keeping unlinked filesets hidden.
	vm "${VMS[0]}" "tess fileset unlink $m jsub"
	vm "${VMS[2]}" "umount $m && tess fs mount fs3 $m && test \"\$(cat $m/jset_reloc/f1)\" = a && ! test -e $m/jset_reloc/dept/jsub_reloc"
	# Non-empty unlinked delete reclaims both sub-fileset and parent fileset.
	vm "${VMS[0]}" "tess fileset unlink $m jset"
	vm "${VMS[1]}" "tess fileset delete $m jsub && tess fileset delete $m jset"
	for v in "${VMS[@]}"; do
		vm "$v" "! test -e $m/jset_reloc"
	done

	log "more than 16 snapshots at once (§16.1)"
	local i
	for i in $(seq 1 20); do
		vm "${VMS[$((i % ${#VMS[@]}))]}" "echo v$i >$m/many && sync && tess snapshot create $m m$i >/dev/null"
	done
	[ "$(vm "${VMS[1]}" "ls $m/.snapshots | wc -l")" = 20 ]
	for i in 1 16 17 20; do
		[ "$(vm "${VMS[2]}" "cat $m/.snapshots/m$i/many")" = "v$i" ]
	done
	for i in $(seq 1 20); do
		vm "${VMS[0]}" "tess snapshot delete $m m$i >/dev/null"
	done
	[ -z "$(vm "${VMS[1]}" "ls $m/.snapshots")" ]
	vm "${VMS[0]}" "rm $m/many"

	log "shared writable mappings stay coherent across nodes"
	vm "${VMS[0]}" "truncate -s 1M $m/mapped"
	vm "${VMS[0]}" "/root/mmapw $m/mapped 100 stored-by-n1 6 200 12" >"$LOGS/mmap.out" &
	sleep 3
	[ "$(samecmd dd if=$m/mapped bs=1 skip=100 count=12 status=none)" = stored-by-n1 ]
	vm "${VMS[1]}" "printf stored-by-n2 | dd of=$m/mapped bs=1 seek=200 conv=notrunc status=none"
	wait
	[ "$(cat "$LOGS/mmap.out")" = stored-by-n2 ]
	[ "$(grep -c ' l ' "$LOGS/cluster.tree")" -eq $((2 * ${#VMS[@]})) ]
	same ls $m >"$LOGS/cluster.ls"

	log "file handles (NFS export) made on one node open on the others"
	vm "${VMS[0]}" "echo handle-payload >$m/fh && sync"
	local fh
	fh=$(vm "${VMS[0]}" "/root/vfsx handle $m/fh")
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; /root/vfsx open $m $fh")" = handle-payload ]
	done
	vm "${VMS[1]}" "rm $m/fh"
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "/root/vfsx open $m $fh")" = ESTALE ]
	done
	log "a file unlinked on one node stays readable where it is open, then is freed"
	vm "${VMS[0]}" "dd if=/dev/urandom of=$m/held bs=1M count=64 status=none && sync"
	local hsha
	hsha=$(vm "${VMS[0]}" "sha256sum <$m/held")
	vm "${VMS[0]}" "exec 3<$m/held; touch /root/held.go; while [ -e /root/held.go ]; do sleep 0.2; done; sha256sum <&3 >/root/held.sha" &
	local used0
	sleep 2
	used0=$(vm "${VMS[0]}" "df --output=used $m | tail -1")
	vm "${VMS[1]}" "rm $m/held && sync"
	[ "$(vm "${VMS[2]}" "ls $m/held 2>&1 >/dev/null | grep -c 'No such'")" = 1 ]
	vm "${VMS[0]}" "rm /root/held.go"
	wait
	[ "$(vm "${VMS[0]}" "cat /root/held.sha")" = "$hsha" ]
	# Freed by the last close (tessera-1), not by the unlink.
	for t in $(seq 30); do
		[ "$(vm "${VMS[0]}" "df --output=used $m | tail -1")" -lt $((used0 - 60000)) ] && break
		sleep 1
	done
	[ "$(vm "${VMS[0]}" "df --output=used $m | tail -1")" -lt $((used0 - 60000)) ]

	log "free space and inodes are counted cluster-wide (allocation manager)"
	local u3 i3 t
	# From the same count on both nodes: the held file's blocks freed
	# just now reach node 3 with the next report rounds.
	for t in $(seq 60); do
		[ "$(vm "${VMS[2]}" "df --output=used $m | tail -1")" = "$(vm "${VMS[0]}" "df --output=used $m | tail -1")" ] && break
		sleep 1
	done
	u3=$(vm "${VMS[2]}" "df --output=used $m | tail -1")
	i3=$(vm "${VMS[2]}" "df --output=iused $m | tail -1")
	vm "${VMS[0]}" "mkdir $m/am && dd if=/dev/zero of=$m/am/f bs=1M count=200 status=none && touch $m/am/i{1..50} && sync"
	# Seen on another node within a few report rounds (5 s each).
	for t in $(seq 60); do
		[ "$(vm "${VMS[2]}" "df --output=used $m | tail -1")" -ge $((u3 + 190000)) ] &&
			[ "$(vm "${VMS[2]}" "df --output=iused $m | tail -1")" -ge $((i3 + 51)) ] && break
		sleep 1
	done
	vm "${VMS[2]}" "df $m; df -i $m"
	[ "$(vm "${VMS[2]}" "df --output=used $m | tail -1")" -ge $((u3 + 190000)) ]
	[ "$(vm "${VMS[2]}" "df --output=iused $m | tail -1")" -ge $((i3 + 51)) ]
	vm "${VMS[1]}" "rm -r $m/am && sync"

	log "rename with RENAME_WHITEOUT leaves a whiteout seen everywhere"
	vm "${VMS[2]}" "echo w >$m/wo && /root/vfsx whiteout $m/wo $m/wo2" | grep -qx 'chr 0:0'
	[ "$(samecmd stat -c %F:%t:%T $m/wo)" = "character special file:0:0" ]
	vm "${VMS[0]}" "rm $m/wo $m/wo2"

	log "metrics: tess metrics and tesserad's Prometheus endpoint"
	vm "${VMS[1]}" "tess metrics" >"$LOGS/cluster.metrics"
	grep -q '^tessera_io_bytes_total{fs="fs3",op="write"} [1-9]' "$LOGS/cluster.metrics"
	grep -q '^tessera_token_revokes_total{fs="fs3"} [1-9]' "$LOGS/cluster.metrics"
	vm "${VMS[2]}" "exec 3<>/dev/tcp/127.0.0.1/9273 && printf 'GET /metrics HTTP/1.0\r\n\r\n' >&3 && cat <&3" >"$LOGS/cluster.scrape"
	grep -q '^tessera_membership_epoch [1-9]' "$LOGS/cluster.scrape"
	log "metrics: a bearer token keeps scrapers without it out"
	vm "${VMS[2]}" "echo tok-\$RANDOM >/etc/tessera/metrics.token && echo 'TESSERAD_OPTS=--metrics-token-file /etc/tessera/metrics.token' >/etc/default/tesserad && systemctl restart tesserad && sleep 2"
	vm "${VMS[2]}" "exec 3<>/dev/tcp/127.0.0.1/9273 && printf 'GET /metrics HTTP/1.0\r\n\r\n' >&3 && cat <&3" >"$LOGS/cluster.scrape401"
	grep -q '^HTTP/1.0 401' "$LOGS/cluster.scrape401"
	vm "${VMS[2]}" "exec 3<>/dev/tcp/127.0.0.1/9273 && printf 'GET /metrics HTTP/1.0\r\nAuthorization: Bearer %s\r\n\r\n' \$(cat /etc/tessera/metrics.token) >&3 && cat <&3" >"$LOGS/cluster.scrape"
	grep -q '^tessera_membership_epoch [1-9]' "$LOGS/cluster.scrape"
	vm "${VMS[2]}" "rm -f /etc/default/tesserad /etc/tessera/metrics.token && systemctl restart tesserad && sleep 2"

	log "Issue #1 regression: RCU-walk d_revalidate on .snapshots never sleeps"
	vm "${VMS[0]}" "tess fileset create rcufset -J $m/rcufset --independent && echo rcu-ok >$m/rcufset/f.txt && sync"
	vm "${VMS[0]}" "tess snapshot create $m s_rcu --fileset rcufset && tess snapshot create $m s_glob"
	for v in "${VMS[@]}"; do
		vm "$v" "for i in \$(seq 400); do
			stat $m/rcufset/.snapshots/s_rcu/f.txt $m/.snapshots/s_glob $m/rcufset/no_snap/.snapshots >/dev/null 2>&1 || true
		done" &
	done
	vm "${VMS[1]}" "for i in \$(seq 20); do tess snapshot list $m >/dev/null; done"
	wait
	for v in "${VMS[@]}"; do
		if vm "$v" "dmesg | grep -E 'Voluntary context switch within RCU|suspicious RCU usage'"; then
			log "FAIL: RCU warning on $v"
			return 1
		fi
	done
	vm "${VMS[0]}" "tess snapshot delete $m s_rcu && tess snapshot delete $m s_glob && tess fileset unlink $m rcufset && tess fileset delete $m rcufset"

	log "inline file data (<= 768 B), 2 KiB subblock packing, and online restripe compaction"
	local sha_inl sha_tail
	vm "${VMS[0]}" "mkdir -p $m/subtest && head -c 500 /dev/urandom >$m/subtest/inl.bin && sync"
	sha_inl=$(vm "${VMS[0]}" "sha256sum <$m/subtest/inl.bin | awk '{print \$1}'")
	[ "$(vm "${VMS[0]}" "stat -c %b $m/subtest/inl.bin")" = 0 ]
	[ "$(vm "${VMS[1]}" "stat -c %b $m/subtest/inl.bin")" = 0 ]
	[ "$(same sha $m/subtest/inl.bin)" = "$sha_inl" ]
	# Verify FS_IOC_FIEMAP reports FIEMAP_EXTENT_DATA_INLINE (0x200) and exact 500-byte length.
	vm "${VMS[0]}" "python3 -c '
import fcntl, os, struct
FS_IOC_FIEMAP = 0xC020660B
FIEMAP_EXTENT_DATA_INLINE = 0x00000200
buf = bytearray(32 + 56)
struct.pack_into(\"=QQIIII\", buf, 0, 0, 1 << 20, 0, 0, 1, 0)
fd = os.open(\"$m/subtest/inl.bin\", os.O_RDONLY)
fcntl.ioctl(fd, FS_IOC_FIEMAP, buf)
os.close(fd)
_, _, mapped, _ = struct.unpack_from(\"=IIII\", buf, 16)
log_off, phys_off, length, _, _, flags, _, _ = struct.unpack_from(\"=QQQQQIII\", buf, 32)
assert mapped == 1 and log_off == 0 and length == 500 and (flags & FIEMAP_EXTENT_DATA_INLINE), (mapped, log_off, phys_off, length, hex(flags))
'"
	# Promote inline -> 1 subblock (2 KiB = 4 x 512B sectors) by growing to 1500 B on node 2.
	vm "${VMS[1]}" "head -c 1000 /dev/urandom >>$m/subtest/inl.bin && sync"
	sha_inl=$(vm "${VMS[1]}" "sha256sum <$m/subtest/inl.bin | awk '{print \$1}'")
	[ "$(vm "${VMS[1]}" "stat -c %s:%b $m/subtest/inl.bin")" = "1500:4" ]
	[ "$(same sha $m/subtest/inl.bin)" = "$sha_inl" ]
	# Multi-block tail fragment: 70000 B = 64 KiB (128 sectors) + 6 KiB (12 sectors) = 140 sectors.
	vm "${VMS[2]}" "head -c 70000 /dev/urandom >$m/subtest/tail70k.bin && sync"
	sha_tail=$(vm "${VMS[2]}" "sha256sum <$m/subtest/tail70k.bin | awk '{print \$1}'")
	[ "$(vm "${VMS[2]}" "stat -c %s:%b $m/subtest/tail70k.bin")" = "70000:140" ]
	[ "$(same sha $m/subtest/tail70k.bin)" = "$sha_tail" ]
	# Truncate 1500 B block-mapped file down to 512 B (still 1 subblock = 4 sectors), O_DIRECT read,
	# then online `tess fs restripe` compacts it back into INLINE_DATA (0 sectors)!
	vm "${VMS[0]}" "truncate -s 512 $m/subtest/inl.bin && sync"
	[ "$(vm "${VMS[0]}" "stat -c %s:%b $m/subtest/inl.bin")" = "512:4" ]
	[ "$(vm "${VMS[1]}" "dd if=$m/subtest/inl.bin bs=512 iflag=direct status=none | sha256sum")" = "$(vm "${VMS[0]}" "sha256sum <$m/subtest/inl.bin")" ]
	vm "${VMS[0]}" "tess fs restripe fs3" | grep -q 'Done'
	[ "$(vm "${VMS[0]}" "stat -c %s:%b $m/subtest/inl.bin")" = "512:0" ]
	[ "$(vm "${VMS[2]}" "dd if=$m/subtest/inl.bin bs=512 iflag=direct status=none | sha256sum")" = "$(vm "${VMS[0]}" "sha256sum <$m/subtest/inl.bin")" ]
	# Pack 32 x 2 KiB files on node 0 and verify 4 sectors each + cross-node integrity + mmap.
	vm "${VMS[0]}" "python3 -c '
import mmap, os, hashlib
os.makedirs(\"$m/subtest/pack\", exist_ok=True)
for i in range(32):
    p = f\"$m/subtest/pack/f{i:02d}\"
    data = bytes([(i * 37 + j) & 0xff for j in range(2048)])
    with open(p, \"wb\") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    st = os.stat(p)
    assert st.st_blocks == 4, (i, st.st_blocks)
with open(\"$m/subtest/pack/f07\", \"r+b\") as f:
    mm = mmap.mmap(f.fileno(), 2048)
    assert mm[0] == (7 * 37) & 0xff
    mm[0:4] = b\"MMAP\"
    mm.flush()
    mm.close()
'"
	vm "${VMS[1]}" "python3 -c '
for i in range(32):
    p = f\"$m/subtest/pack/f{i:02d}\"
    got = open(p, \"rb\").read()
    exp = bytearray([(i * 37 + j) & 0xff for j in range(2048)])
    if i == 7:
        exp[0:4] = b\"MMAP\"
    assert got == bytes(exp), i
'"
	vm "${VMS[0]}" "rm -rf $m/subtest && sync"

	log "umount everywhere, remount everywhere"
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fs3 $m"
	done
	[ "$(same sha $m/a)" = "$sha" ]
	[ "$(same ls $m)" = "$(cat "$LOGS/cluster.ls")" ]
	[ "$(same ls $m/shared | wc -l)" -eq $((want / 2)) ]
	[ "$(same tree $m/ns)" = "$(cat "$LOGS/cluster.tree")" ]
	same cat $m/log >/dev/null
	dio_check $m
	log "O_TMPFILE files written, stat-ed, fsynced and linked on ${VMS[0]} are whole on ${VMS[1]}"
	for v in "${VMS[0]}" "${VMS[1]}"; do
		ssh "$HOST" "incus file push -q /dev/stdin $v/root/tmpfile.py" <"$ROOT/tests/vm/tmpfile.py"
	done
	vm "${VMS[0]}" "python3 /root/tmpfile.py write $m/tmpf"
	vm "${VMS[1]}" "python3 /root/tmpfile.py check $m/tmpf"
	vm "${VMS[0]}" "rm -rf $m/tmpf"

	log "RCU dircache: local/cross-node coherence, telldir/seekdir, >2048-entry fallback, and scandir rate"
	vm "${VMS[0]}" "python3 -c '
import ctypes, ctypes.util, os, time
libc = ctypes.CDLL(ctypes.util.find_library(\"c\"), use_errno=True)

class Dirent(ctypes.Structure):
    _fields_ = [(\"d_ino\", ctypes.c_uint64), (\"d_off\", ctypes.c_int64),
                (\"d_reclen\", ctypes.c_uint16), (\"d_type\", ctypes.c_uint8),
                (\"d_name\", ctypes.c_char * 256)]

libc.opendir.argtypes = [ctypes.c_char_p]
libc.opendir.restype = ctypes.c_void_p
libc.readdir64.argtypes = [ctypes.c_void_p]
libc.readdir64.restype = ctypes.POINTER(Dirent)
libc.telldir.argtypes = [ctypes.c_void_p]
libc.telldir.restype = ctypes.c_long
libc.seekdir.argtypes = [ctypes.c_void_p, ctypes.c_long]
libc.rewinddir.argtypes = [ctypes.c_void_p]
libc.closedir.argtypes = [ctypes.c_void_p]

base = \"$m/dctest\"
os.makedirs(f\"{base}/empty\", exist_ok=True)
os.makedirs(f\"{base}/inl\", exist_ok=True)
os.makedirs(f\"{base}/med\", exist_ok=True)
os.makedirs(f\"{base}/big\", exist_ok=True)
for i in range(12):
    open(f\"{base}/inl/f_{i:02d}\", \"w\").close()
for i in range(240):
    open(f\"{base}/med/m_{i:03d}_long_addon_entry_name\", \"w\").close()
for i in range(2500):
    open(f\"{base}/big/b_{i:04d}\", \"w\").close()

def check_seekdir(path, want_n):
    # Warm dircache first
    for _ in range(3):
        assert len(os.listdir(path)) == want_n
    dp = libc.opendir(path.encode())
    assert dp
    items = []
    while True:
        pos = libc.telldir(dp)
        ep = libc.readdir64(dp)
        if not ep:
            eof_pos = libc.telldir(dp)
            break
        nm = ep.contents.d_name.decode()
        items.append((pos, nm, ep.contents.d_ino, ep.contents.d_type))
    names = [x[1] for x in items if x[1] not in (\".\", \"..\")]
    assert len(names) == want_n and len(set(names)) == want_n, (path, len(names), want_n)
    # Seek to EOF cookie -> immediate NULL
    libc.seekdir(dp, eof_pos)
    assert not libc.readdir64(dp)
    # Seek to sampled cookies in reverse order and verify suffix matches
    step = max(1, len(items) // 17)
    for idx in range(len(items) - 1, -1, -step):
        libc.seekdir(dp, items[idx][0])
        got = []
        while True:
            ep = libc.readdir64(dp)
            if not ep:
                break
            got.append((ep.contents.d_name.decode(), ep.contents.d_ino))
        exp = [(x[1], x[2]) for x in items[idx:]]
        assert got == exp, (path, idx, len(got), len(exp))
    libc.rewinddir(dp)
    got_rew = []
    while True:
        ep = libc.readdir64(dp)
        if not ep:
            break
        got_rew.append(ep.contents.d_name.decode())
    assert got_rew == [x[1] for x in items]
    libc.closedir(dp)

    # Small 256-byte getdents64 buffer (SYS_getdents64 = 217 on x86_64)
    SYS_getdents64 = 217
    libc.syscall.restype = ctypes.c_long
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    buf = ctypes.create_string_buffer(256)
    small_names = []
    while True:
        n = libc.syscall(ctypes.c_long(SYS_getdents64), ctypes.c_int(fd), buf, ctypes.c_size_t(256))
        assert n >= 0, os.strerror(ctypes.get_errno())
        if n == 0:
            break
        off = 0
        while off < n:
            reclen = int.from_bytes(buf.raw[off + 16:off + 18], \"little\")
            raw_nm = buf.raw[off + 19:off + reclen].split(b\"\\x00\", 1)[0].decode()
            if raw_nm not in (\".\", \"..\"):
                small_names.append(raw_nm)
            off += reclen
    os.close(fd)
    assert sorted(small_names) == sorted(names), (path, len(small_names), len(names))

check_seekdir(f\"{base}/empty\", 0)
check_seekdir(f\"{base}/inl\", 12)
check_seekdir(f\"{base}/med\", 240)
check_seekdir(f\"{base}/big\", 2500)

t0 = time.perf_counter()
for _ in range(20000):
    with os.scandir(f\"{base}/inl\") as it:
        for _e in it:
            pass
dt = time.perf_counter() - t0
print(f\"scandir_20k={dt:.4f}s ({dt * 1e6 / 20000:.2f} us/call)\")
'" | tee "$LOGS/cluster.dircache"
	# Cross-node coherence: warm dircache on every node, then mutate from each node in turn
	# (create, mkdir, symlink, link, rename, unlink, rmdir, cross-dir rename) and assert
	# immediate exact listdir visibility on all 3 nodes.
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "ls -1 $m/dctest/inl | wc -l")" = 12 ]
		[ "$(vm "$v" "ls -1 $m/dctest/med | wc -l")" = 240 ]
	done
	for r in 1 2 3; do
		local wv=${VMS[$((r - 1))]}
		vm "$wv" "set -e
			touch $m/dctest/inl/new_$r
			mkdir $m/dctest/inl/dir_$r
			ln -s new_$r $m/dctest/inl/sym_$r
			ln $m/dctest/inl/new_$r $m/dctest/inl/hard_$r
			mv $m/dctest/inl/f_0$r $m/dctest/inl/moved_$r"
		[ "$(same ls $m/dctest/inl | wc -l)" -eq 16 ]
		# Let RO readers re-warm dircache across all nodes after TESS_DIR_QUIET
		sleep 0.2
		for v in "${VMS[@]}"; do
			vm "$v" "ls -1 $m/dctest/inl >/dev/null && ls -1 $m/dctest/inl >/dev/null"
		done
		vm "${VMS[$((r % ${#VMS[@]}))]}" "set -e
			rm $m/dctest/inl/sym_$r $m/dctest/inl/hard_$r
			rmdir $m/dctest/inl/dir_$r
			mv $m/dctest/inl/moved_$r $m/dctest/med/from_inl_$r"
		[ "$(same ls $m/dctest/inl | wc -l)" -eq 12 ]
		[ "$(same ls $m/dctest/med | wc -l)" -eq $((240 + r)) ]
	done
	for v in "${VMS[@]}"; do
		if vm "$v" "dmesg | grep -E 'Voluntary context switch within RCU|suspicious RCU usage|refcount_t'"; then
			log "FAIL: RCU/refcount warning on $v"
			return 1
		fi
	done
	vm "${VMS[0]}" "rm -rf $m/dctest"

	log "statCache, cached Open(RO), and dircache negative-lookup coherence + rates"
	vm "${VMS[0]}" "mkdir -p $m/sctest/neg && printf 'hello-statcache' >$m/sctest/f && sync"
	for i in $(seq -w 1 20); do
		vm "${VMS[0]}" "touch $m/sctest/neg/have_$i"
	done
	# Warm statCache on all 3 nodes (twice so both InodeRec and Range(RO) are armed).
	for v in "${VMS[@]}"; do
		vm "$v" "stat $m/sctest $m/sctest/f >/dev/null && stat $m/sctest $m/sctest/f >/dev/null"
	done
	[ "$(samecmd stat -c %a:%u:%g:%h:%s:%b $m/sctest/f)" = "644:0:0:1:15:0" ]
	# Cross-node chmod, chown, hardlink, unlink, grow, shrink, fallocate, restripe -> immediate coherence.
	vm "${VMS[1]}" "chmod 640 $m/sctest/f && chown 1000:1000 $m/sctest/f && ln $m/sctest/f $m/sctest/f_hl"
	[ "$(samecmd stat -c %a:%u:%g:%h:%s:%b $m/sctest/f)" = "640:1000:1000:2:15:0" ]
	for v in "${VMS[@]}"; do
		vm "$v" "stat $m/sctest/f >/dev/null"
	done
	vm "${VMS[2]}" "rm $m/sctest/f_hl && head -c 4096 /dev/zero >>$m/sctest/f && sync"
	[ "$(samecmd stat -c %h:%s:%b $m/sctest/f)" = "1:4111:12" ]
	for v in "${VMS[@]}"; do
		vm "$v" "stat $m/sctest/f >/dev/null"
	done
	vm "${VMS[0]}" "truncate -s 200 $m/sctest/f && sync"
	[ "$(samecmd stat -c %s:%b $m/sctest/f)" = "200:12" ]
	vm "${VMS[1]}" "tess fs restripe fs3" | grep -q 'Done'
	[ "$(samecmd stat -c %s:%b $m/sctest/f)" = "200:0" ]
	vm "${VMS[2]}" "fallocate -l 131072 $m/sctest/f && sync"
	[ "$(samecmd stat -c %s:%b $m/sctest/f)" = "131072:256" ]

	# Cached Open(RO) pins across closes + cross-node unlink + open-while-unlinked orphan reclaim.
	vm "${VMS[0]}" "python3 -c '
import os
os.makedirs(\"$m/sctest/opens\", exist_ok=True)
for i in range(60):
    with open(f\"$m/sctest/opens/o_{i:02d}\", \"wb\") as f:
        f.write(f\"payload-{i}\".encode())
'"
	for v in "${VMS[@]}"; do
		vm "$v" "python3 -c '
import os
for _ in range(3):
    for i in range(60):
        fd = os.open(f\"$m/sctest/opens/o_{i:02d}\", os.O_RDONLY)
        os.close(fd)
'"
	done
	vm "${VMS[1]}" "rm -rf $m/sctest/opens && sync"
	# Open-while-unlinked: held open on VMS[0], unlinked on VMS[2], fstat sees nlink=0, freed on close.
	vm "${VMS[0]}" "printf 'keep-alive-orphan' >$m/sctest/keep && sync"
	vm "${VMS[2]}" "cat $m/sctest/keep >/dev/null"
	vm "${VMS[0]}" "python3 -c '
import os, time
fd = os.open(\"$m/sctest/keep\", os.O_RDONLY)
open(\"/tmp/keep.ready\", \"w\").close()
while not os.path.exists(\"/tmp/keep.unlinked\"):
    time.sleep(0.05)
st = os.fstat(fd)
assert st.st_nlink == 0, st.st_nlink
assert os.pread(fd, 64, 0) == b\"keep-alive-orphan\"
os.close(fd)
'" &
	local keep_pid=$!
	vm "${VMS[0]}" "for _ in \$(seq 100); do [ -f /tmp/keep.ready ] && break; sleep 0.05; done"
	vm "${VMS[2]}" "rm $m/sctest/keep && sync"
	vm "${VMS[0]}" "touch /tmp/keep.unlinked"
	wait "$keep_pid"
	vm "${VMS[0]}" "rm -f /tmp/keep.ready /tmp/keep.unlinked && sync"

	# Cold negative lookup short-circuit via dircache + immediate create visibility + microbenchmarks.
	for v in "${VMS[@]}"; do
		vm "$v" "python3 -c '
import os
assert len(os.listdir(\"$m/sctest/neg\")) == 20
assert len(os.listdir(\"$m/sctest/neg\")) == 20
for i in range(500):
    try:
        os.stat(f\"$m/sctest/neg/cold_miss_{i:04d}\")
        raise AssertionError(\"unexpected file\")
    except FileNotFoundError:
        pass
'"
	done
	vm "${VMS[0]}" "printf 'local' >$m/sctest/neg/cold_miss_0042"
	vm "${VMS[1]}" "printf 'remote' >$m/sctest/neg/cold_miss_0099"
	[ "$(same sha $m/sctest/neg/cold_miss_0042)" = "$(printf 'local' | sha256sum | awk '{print $1}')" ]
	[ "$(same sha $m/sctest/neg/cold_miss_0099)" = "$(printf 'remote' | sha256sum | awk '{print $1}')" ]
	vm "${VMS[0]}" "python3 -c '
import os, time
assert len(os.listdir(\"$m/sctest/neg\")) == 22
assert len(os.listdir(\"$m/sctest/neg\")) == 22
# Warm full-file Range(RO) + cached Range(RO) pin on VMS[0].
with open(\"$m/sctest/f\", \"rb\") as f:
    assert len(f.read(64)) == 64
os.stat(\"$m/sctest/f\")
os.stat(\"$m/sctest/f\")
t0 = time.perf_counter()
for _ in range(50000):
    os.stat(\"$m/sctest/f\")
dt_stat = time.perf_counter() - t0
fd = os.open(\"$m/sctest/f\", os.O_RDONLY)
os.close(fd)
t0 = time.perf_counter()
for _ in range(50000):
    fd = os.open(\"$m/sctest/f\", os.O_RDONLY)
    os.close(fd)
dt_open = time.perf_counter() - t0
fd = os.open(\"$m/sctest/f\", os.O_RDONLY)
t0 = time.perf_counter()
for _ in range(50000):
    os.pread(fd, 64, 0)
dt_read = time.perf_counter() - t0
os.close(fd)
t0 = time.perf_counter()
for i in range(5000):
    try:
        os.stat(f\"$m/sctest/neg/bench_never_{i:05d}\")
    except FileNotFoundError:
        pass
dt_neg = time.perf_counter() - t0
print(f\"stat_50k={dt_stat:.4f}s ({dt_stat*1e6/50000:.2f} us) open_50k={dt_open:.4f}s ({dt_open*1e6/50000:.2f} us) read_50k={dt_read:.4f}s ({dt_read*1e6/50000:.2f} us) cold_neg_5k={dt_neg:.4f}s ({dt_neg*1e6/5000:.2f} us)\")
'" | tee "$LOGS/cluster.statcache"
	# Cached Range(RO) pin must drop cleanly on cross-node write and local write.
	vm "${VMS[1]}" "printf 'cross-node-range-ro-ok' >$m/sctest/f && sync"
	[ "$(vm "${VMS[0]}" "cat $m/sctest/f")" = "cross-node-range-ro-ok" ]
	[ "$(vm "${VMS[0]}" "cat $m/sctest/f")" = "cross-node-range-ro-ok" ]
	vm "${VMS[0]}" "printf 'local-write-after-ro-ok' >$m/sctest/f && sync"
	[ "$(vm "${VMS[2]}" "cat $m/sctest/f")" = "local-write-after-ro-ok" ]
	vm "${VMS[0]}" "rm -rf $m/sctest && sync"
	for v in "${VMS[@]}"; do
		vm "$v" "df $m; umount $m"
	done
	log "offline fsck from ${VMS[1]} (unmounted everywhere)"
	vm "${VMS[1]}" "tess fs fsck fs3" | tee "$LOGS/cluster.fsck"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/cluster.fsck"
	logs
	log "PASS: shared file system on ${#VMS[@]} nodes"
}

# Cut a VM off the network and back (incus exec keeps working over
# vsock): `net_cut VM down|up`.
net_cut() {
	vm "$1" "ip link set \$(ip -o link | awk -F': ' '\$2 != \"lo\" {print \$2; exit}') $2"
}

# chaos_state VM: the STATE column of VM in `tess node list` (asked on a
# node other than VM).
chaos_state() {
	local v q
	for q in "${VMS[@]}"; do
		[ "$q" = "$1" ] && continue
		v=$(timeout 20 ssh -o BatchMode=yes "$HOST" incus exec "$q" -- tess node list 2>/dev/null |
			awk -v n="$1" '$2 == n {print $4}')
		[ -n "$v" ] && { echo "$v"; return 0; }
	done
	return 1
}

# chaos_wait VM STATE SECONDS: until VM's state is STATE.
chaos_wait() {
	local deadline=$((SECONDS + $3))
	until [ "$(chaos_state "$1")" = "$2" ]; do
		[ $SECONDS -lt $deadline ] || { log "FAIL: $1 not $2 after $3 s"; return 1; }
		sleep 1
	done
}

# chaos_start VM ROUND: mount fs3 (retrying while the node rejoins) and
# start the workload.
# CHAOS_TRACE: a large trace buffer (a reboot resets it to the default
# 1.4 MiB per CPU, minutes of events); tracing on again.
chaos_trace_buf() {
	[ -n "${CHAOS_TRACE:-}" ] || return 0
	vm "$1" "echo 65536 >/sys/kernel/tracing/buffer_size_kb; echo 1 >/sys/kernel/tracing/tracing_on" || true
}

chaos_start() {
	local m=/mnt/fs3 deadline=$((SECONDS + 90))
	until vm "$1" "tess fs mount fs3 $m" 2>/dev/null; do
		[ $SECONDS -lt $deadline ] || { log "FAIL: $1 cannot mount fs3"; return 1; }
		sleep 2
	done
	vm "$1" "nohup /root/chaosw.sh $m $1-r$2 >/root/chaosw-r$2.log 2>&1 &"
}

# chaos_check [full]: the files the nodes acknowledged are intact (read on
# the first node). After a round, those acknowledged in the last three
# rounds (losses hit what was written just before; checking everything
# every round made rounds ever longer); with `full`, all of them (but
# those chaos_retire removed).
chaos_check() {
	local v q n from froms=()
	: >"$LOGS/chaos.acked"
	for v in "${VMS[@]}"; do
		vm "$v" "cat /root/acked 2>/dev/null; true" >"$LOGS/chaos.acked.$v"
		n=$(wc -l <"$LOGS/chaos.acked.$v")
		from=$(cat "$LOGS/chaos.retired.$v" 2>/dev/null || echo 0)
		if [ "${1:-}" != full ]; then
			echo "$n" >>"$LOGS/chaos.mark.$v"
			from=$(tail -n 4 "$LOGS/chaos.mark.$v" | head -n 1)
			[ "$(wc -l <"$LOGS/chaos.mark.$v")" -ge 4 ] || from=0
		fi
		froms+=("$from")
		# A power cut can tear the line being appended (a local file
		# of the VM, not tessera): a line that is not "NAME SIZE" was
		# never acknowledged.
		tail -n +"$((from + 1))" "$LOGS/chaos.acked.$v" |
			grep -E '^[^ ]+ [0-9]+$' >>"$LOGS/chaos.acked" || true
	done
	q=${VMS[0]}
	ssh "$HOST" "incus file push -q /dev/stdin $q/root/acked.all" <"$LOGS/chaos.acked"
	if vm "$q" "/root/chaosck.sh /mnt/fs3 /root/acked.all" | tee -a "$LOGS/chaos.check"; then
		[ -z "${CHAOS_HOURS:-}" ] || [ "${1:-}" = full ] || chaos_retire "${froms[@]}"
		return 0
	fi
	chaos_evidence
	return 1
}

# chaos_retire FROM...: (CHAOS_HOURS) the files before each node's window
# of this check (FROM: its first line checked) go: every one was checked
# in the rounds after it was written, and a day of them (some 30 GiB, two
# copies) would fill the file system. The full check at the end starts
# after them (chaos.retired.VM). Their unlinks are workload too.
chaos_retire() {
	local v old to
	: >"$LOGS/chaos.retire"
	for v in "${VMS[@]}"; do
		to=$1
		shift
		old=$(cat "$LOGS/chaos.retired.$v" 2>/dev/null || echo 0)
		[ "$to" -gt "$old" ] || continue
		sed -n "$((old + 1)),${to}p" "$LOGS/chaos.acked.$v" |
			grep -E '^[^ ]+ [0-9]+$' | cut -d ' ' -f 1 >>"$LOGS/chaos.retire" || true
		echo "$to" >"$LOGS/chaos.retired.$v"
	done
	[ -s "$LOGS/chaos.retire" ] || return 0
	ssh "$HOST" "incus file push -q /dev/stdin ${VMS[0]}/root/retire" <"$LOGS/chaos.retire"
	vm "${VMS[0]}" "cd /mnt/fs3/w && xargs rm -f </root/retire; echo \"retired \$(wc -l </root/retire) checked files, \$(df -h --output=used,size /mnt/fs3 | tail -n 1) used\"" ||
		log "retiring checked files failed (they stay)"
}

# After lost files: keep what tells why. The workload stops, every node
# unmounts, and fsck runs (orphaned inodes: entries lost; none: whole
# transactions lost); kernel and daemon logs.
chaos_evidence() {
	local v
	log "lost files: collecting evidence in $LOGS/chaos.evidence"
	{
		grep -E '^LOST' "$LOGS/chaos.check" | head -n 5
		local lost
		lost=$(grep -E '^LOST' "$LOGS/chaos.check" | awk '{print $4}' | head -n 6 | tr '\n' ' ')
		for v in "${VMS[@]}"; do
			# Listed but not found by name: an entry in the wrong bucket;
			# not listed: the entry is gone.
			echo "=== $v: lost files in a listing of w, by name, and the entries around them"
			vm "$v" "ls -f /mnt/fs3/w >/tmp/w.list; wc -l </tmp/w.list
				for f in $lost; do echo \"\$f: listed \$(grep -cx \$f /tmp/w.list) stat \$(stat -c '%i %s' /mnt/fs3/w/\$f 2>&1 | tail -c 60)\"; done
				dmesg | grep -vE 'DBG|freeing inode' | grep tessera | tail -n 30
				echo '--- copies that differed (check_copies), stale reads (trace_meta) and the rounds'
				dmesg | grep -E 'CHECK|STALE|chaos round' | head -n 80
				journalctl -u tesserad --no-pager -o short-precise | tail -n 30" || true
		done
		if [ -n "${CHAOS_TRACE:-}" ]; then
			# Kept in each VM (large); the directory block writes here.
			for v in "${VMS[@]}"; do
				vm "$v" "echo 0 >/sys/kernel/tracing/tracing_on; cat /sys/kernel/tracing/trace >/root/chaos.trace
					grep -E 'meta [23456] t4 |tessera tok |chaos round' /root/chaos.trace | tail -n 40000" >"$LOGS/chaos.trace.$v" 2>&1 || true
			done
		fi
		for v in "${VMS[@]}"; do
			vm "$v" "pkill -f '$CHAOS_PROCS'; sleep 3; pkill -KILL -f '$CHAOS_PROCS'
				for i in \$(seq 20); do umount /mnt/fs3 2>/dev/null && break; sleep 1; done; true" || true
		done
		echo "=== offline fsck of the copy on ${VMS[0]}"
		local id
		id=$(vm "${VMS[0]}" "tess fs list" | awk '$1 == "fs3" {print $2}')
		vm "${VMS[0]}" "systemctl stop tesserad; sleep 1; rmmod tessera
			timeout 1800 tess-tools fsck --fs-id $id $(data_disk "${VMS[0]}") 2>&1 | grep -v '^ *[0-9]* s ' | tail -n 80" || true
	} >"$LOGS/chaos.evidence" 2>&1
	tail -n 80 "$LOGS/chaos.evidence" >&2
}

# Chaos (production readiness, §15, §12): fs3 has two copies of every
# block over one disk per node (three failure groups); every node writes synced files and runs fsstress
# while, round after round, one node is powered off, cut off the network
# or loses its daemon. The others must go on; the victim comes back,
# has its disk repaired and rejoins the workload. After every round
# every acknowledged file must be intact; at the end fsck must be clean.
# CHAOS_ROUNDS (default 6) rounds; CHAOS_ACTIONS (default
# "powercut partition daemonkill") are used in turn, on the VMs in turn
# (CHAOS_VICTIM: always that one). CHAOS_WRITE_CACHE (default 64K, 0:
# off) is the write cache's size. CHAOS_HOURS=H (the soak; may be a
# fraction): rounds go on until H hours passed, and checked files are
# removed (chaos_retire) so a day of them does not fill the file system.
chaos() {
	local m=/mnt/fs3 rounds=${CHAOS_ROUNDS:-6} r v i victim act k t
	local soak_start=$SECONDS soak_end=0 of="/${CHAOS_ROUNDS:-6}"
	if [ -n "${CHAOS_HOURS:-}" ]; then
		soak_end=$((SECONDS + $(awk -v h="$CHAOS_HOURS" 'BEGIN {print int(h * 3600)}')))
		of=" of ${CHAOS_HOURS} h"
	fi
	local actions=(${CHAOS_ACTIONS:-powercut partition daemonkill})
	# CHAOS_CHECK=1: every metadata read compares all copies and logs
	# differing ones (module parameter check_copies, also after reboots).
	# CHAOS_TRACE=1: every metadata block read, written or replayed is
	# traced with its version (trace_meta, §7.3; ftrace buffer, saved with
	# the evidence) and a read older than the node saw is logged STALE.
	for v in "${VMS[@]}"; do
		local opts=""
		[ -n "${CHAOS_CHECK:-}" ] && opts="$opts check_copies=1"
		[ -n "${CHAOS_TRACE:-}" ] && opts="$opts trace_meta=1"
		# CHAOS_TRACE_TOK=INO: the token server's decisions on the
		# keys of inode INO go to the trace buffer too.
		[ -n "${CHAOS_TRACE_TOK:-}" ] && opts="$opts trace_tok_ino=$CHAOS_TRACE_TOK"
		if [ -n "$opts" ]; then
			vm "$v" "echo 'options tessera$opts' >/etc/modprobe.d/tessera-check.conf"
		else
			vm "$v" "rm -f /etc/modprobe.d/tessera-check.conf"
		fi
		if [ -n "${CHAOS_TRACE:-}" ]; then
			chaos_trace_buf "$v"
		fi
	done
	up
	check >/dev/null
	vm "$BUILD_VM" "tess cluster set --lease-ms 5000 --failure-ms 8000 --ping-ms 500 --peer-timeout-ms 3000"
	i=1
	for v in "${VMS[@]}"; do
		vm "$v" "tess nsd create d$i --device $(data_disk "$v") --fg $i --force"
		i=$((i + 1))
	done
	sleep 2
	# Block copies: two of data and metadata over three failure groups
	# (§12, GPFS -m 2 -r 2).
	vm "$BUILD_VM" "tess fs create fs3 --nsd d1 --nsd d2 --nsd d3 --copies 2 --meta-copies 2 --slots ${#VMS[@]} && tess fs list"
	# The write cache (§8.6): the workload's small synchronous writes are
	# logged in the journal, home after the fsync returns.
	vm "$BUILD_VM" "tess fs set-write-cache fs3 ${CHAOS_WRITE_CACHE:-64K}"
	sleep 2
	local src=${VMS[-1]}
	vm "$src" "test -x /root/xfstests/ltp/fsstress"
	ssh "$HOST" "incus file pull $src/root/xfstests/ltp/fsstress /tmp/tess-fsstress"
	for v in "${VMS[@]}"; do
		ssh "$HOST" "incus file push -q --mode 0755 /tmp/tess-fsstress $v/root/fsstress"
		ssh "$HOST" "incus file push -q --mode 0755 /dev/stdin $v/root/chaosw.sh" <"$ROOT/tests/vm/chaosw.sh"
		ssh "$HOST" "incus file push -q --mode 0755 /dev/stdin $v/root/chaosck.sh" <"$ROOT/tests/vm/chaosck.sh"
		vm "$v" "rm -f /root/acked"
		rm -f "$LOGS/chaos.mark.$v" "$LOGS/chaos.retired.$v"
		chaos_start "$v" 0
	done
	: >"$LOGS/chaos.check"
	for ((r = 1; soak_end ? SECONDS < soak_end : r <= rounds; r++)); do
		sleep "${CHAOS_RUN:-20}"
		victim=${CHAOS_VICTIM:-${VMS[$(((r - 1) % ${#VMS[@]}))]}}
		act=${actions[$(((r - 1) % ${#actions[@]}))]}
		k=$(($(printf '%s\n' "${VMS[@]}" | grep -nx "$victim" | cut -d: -f1)))
		if [ "$soak_end" != 0 ]; then
			log "round $r ($(((SECONDS - soak_start) / 60)) min$of): $act $victim"
		else
			log "round $r$of: $act $victim"
		fi
		for v in "${VMS[@]}"; do
			vm "$v" "echo 'tessera: chaos round $r: $act $victim' >/dev/kmsg; echo 'chaos round $r: $act $victim' >/sys/kernel/tracing/trace_marker" 2>/dev/null || true
		done
		t=$SECONDS
		case $act in
		powercut)
			ssh "$HOST" "incus stop --force $victim"
			chaos_wait "$victim" down 60
			;;
		partition)
			net_cut "$victim" down
			chaos_wait "$victim" down 60
			;;
		daemonkill)
			vm "$victim" "systemctl kill -s KILL tesserad"
			;;
		none)
			# No failure: the workload only (a control run).
			;;
		pause)
			ssh "$HOST" "incus pause $victim"
			chaos_wait "$victim" down 60
			;;
		esac
		# The survivors must make progress.
		for v in "${VMS[@]}"; do
			[ "$v" = "$victim" ] && continue
			# One argument for the host's shell: the redirection must
			# happen in the VM.
			if ! ssh -o BatchMode=yes "$HOST" "timeout 120 incus exec $v -- sh -c 'echo $r >$m/w/alive.$v.$r && xfs_io -c fsync $m/w/alive.$v.$r'"; then
				log "FAIL: $v failed after $act of $victim"
				vm "$v" "ls -ld $m/w; sleep 5; echo $r >$m/w/alive.$v.$r.again && echo retry ok; dmesg | tail -n 40" 2>&1 |
					tee "$LOGS/chaos.stuck" || true
				for q in "${VMS[@]}"; do
					echo "### $q"
					vm "$q" "tess cluster status; tess node list; dmesg | grep -i tessera | grep -vE 'serving|write at' | tail -n 25" 2>&1
				done >>"$LOGS/chaos.stuck" || true
				chaos_evidence
				return 1
			fi
		done
		log "survivors went on after $((SECONDS - t)) s"
		case $act in
		powercut)
			sleep 5
			ssh "$HOST" "incus start $victim"
			until vm "$victim" true 2>/dev/null; do sleep 2; done
			vm "$victim" "systemctl start tesserad"
			work_trace "$victim"
			;;
		partition)
			sleep 5
			net_cut "$victim" up
			;;
		pause)
			sleep 5
			ssh "$HOST" "incus resume $victim"
			;;
		esac
		if ! chaos_wait "$victim" up 120; then
			# Why it did not come back: every node's view, its daemon
			# and module logs, the victim's stuck tasks.
			for v in "${VMS[@]}"; do
				echo "### $v"
				vm "$v" "tess node list; tess cluster status; journalctl -u tesserad --no-pager -n 40 -o short-monotonic; dmesg | grep -i tessera | tail -n 30" 2>&1
			done >"$LOGS/chaos.notup" || true
			vm "$victim" "for p in \$(pgrep -f 'tesserad|chaosw|fsstress|tess '); do echo == \$p \$(cat /proc/\$p/comm); cat /proc/\$p/task/*/stack 2>/dev/null | sort | uniq -c | sort -rn | head -12; done" >>"$LOGS/chaos.notup" 2>&1 || true
			return 1
		fi
		if [ "$act" != daemonkill ] && [ "$act" != none ]; then
			# Expelled: its mount fails until it is mounted again.
			# (mountpoint(1) fails on the dead mount: it cannot stat it.)
			vm "$victim" "pkill -f '$CHAOS_PROCS'; sleep 1
				for i in 1 2 3 4 5; do grep -q ' $m tessera ' /proc/mounts || break; umount -l $m; sleep 1; done; true"
		fi
		# The victim's disk was declared down within seconds (its other
		# copies stay up, §12.6): no survivor may keep retrying a write
		# to it until the 30 s limit, holding its mount lock meanwhile
		# (revokes then miss their deadline and expel it, c17).
		case $act in
		powercut | partition | pause)
			for v in "${VMS[@]}"; do
				[ "$v" = "$victim" ] && continue
				if vm "$v" "dmesg | sed -n '/chaos round $r: $act $victim/,\$p' | grep 'tessera: disk $k: a copy did not take a write'"; then
					log "FAIL: $v kept writing d$k after it was declared down"
					logs
					return 1
				fi
			done
			;;
		esac
		# Other nodes the round expelled meanwhile (a revoke not answered
		# in time): logged, mounted again with their workload, as an
		# operator would. Their disks are repaired below.
		for v in "${VMS[@]}"; do
			[ "$v" = "$victim" ] && continue
			if ! vm "$v" "stat -t $m/w >/dev/null 2>&1"; then
				log "collateral: $v's mount failed during the round (expelled), mounting it again"
				vm "$v" "pkill -f '$CHAOS_PROCS'; sleep 1
					for i in 1 2 3 4 5; do grep -q ' $m tessera ' /proc/mounts || break; umount -l $m; sleep 1; done; true"
				chaos_start "$v" "$r.c" || return 1
			fi
		done
		for j in $(seq ${#VMS[@]}); do
			[ "$j" = "$k" ] && continue
			if vm "$BUILD_VM" "tess nsd list" | awk -v n="d$j" '$1 == n {print $4}' | grep -qE 'down|recovering'; then
				log "collateral: d$j went down during the round, repairing it"
				vm_long "${VMS[$((j % ${#VMS[@]}))]}" "for i in 1 2 3 4 5 6; do tess nsd start d$j && break; tess nsd list | awk -v n=d$j '\$1 == n {print \$4}' | grep -qx up && break; sleep 5; done" |
					tee -a "$LOGS/chaos.resync"
			fi
		done
		if vm "$BUILD_VM" "tess nsd list" | awk -v n="d$k" '$1 == n {print $4}' | grep -qE 'down|recovering'; then
			log "repairing d$k"
			for v in "${VMS[@]}"; do
				vm "$v" "echo 'tessera: chaos round $r: repair d$k' >/dev/kmsg; echo 'chaos round $r: repair d$k' >/sys/kernel/tracing/trace_marker" 2>/dev/null || true
			done
			# EAGAIN while the server is still joining: again. If auto_nsd_start
			# already brought d$k up or submitted an AdminOp, wait for it to finish.
			vm_long "${VMS[$(((k) % ${#VMS[@]}))]}" "for i in 1 2 3 4 5 6; do tess nsd start d$k && break; tess nsd list | awk -v n=d$k '\$1 == n {print \$4}' | grep -qx up && break; sleep 5; done" |
				tee -a "$LOGS/chaos.resync"
			# A disk left recovering makes the next round's failure a
			# loss of every copy: the round fails here, not later.
			if ! vm "$BUILD_VM" "tess nsd list" | awk -v n="d$k" '$1 == n {print $4}' | grep -qx up; then
				log "FAIL: d$k was not repaired (repair jobs failed, see chaos.resync)"
				for v in "${VMS[@]}"; do
					vm "$v" "dmesg | grep tessera | grep -vE 'meta_trace|serving' | tail -n 40" >"$LOGS/$v.repairfail" 2>&1 || true
				done
				logs
				return 1
			fi
		fi
		[ "$act" = powercut ] && chaos_trace_buf "$victim"
		[ "$act" = daemonkill ] || [ "$act" = none ] || chaos_start "$victim" "$r"
		chaos_check || { logs; return 1; }
	done
	log "stopping the workload"
	for v in "${VMS[@]}"; do
		# fsstress and dd take a moment to go: wait, then unmount.
		vm "$v" "pkill -f '$CHAOS_PROCS'
			for i in \$(seq 30); do pgrep -f '$CHAOS_PROCS' >/dev/null || break; sleep 1; done
			pkill -KILL -f '$CHAOS_PROCS'; sleep 1
			for i in \$(seq 30); do umount $m && break; sleep 1; done
			! grep -q ' $m tessera ' /proc/mounts"
	done
	# Every acknowledged file survives a clean remount (journals and
	# caches gone), then the copies must all be up and fsck clean.
	vm "${VMS[0]}" "tess fs mount fs3 $m"
	chaos_check full || return 1
	# Every copy of every block agrees: writes in flight when a node died
	# were made consistent by its recovery (write intents, §12.4a).
	vm_long "${VMS[0]}" "tess fs scrub fs3" | tee "$LOGS/chaos.scrub"
	if ! grep -q ' 0.0 B unreadable, 0.0 B differing' "$LOGS/chaos.scrub"; then
		log "FAIL: block copies differ after the chaos rounds"
		return 1
	fi
	vm "${VMS[0]}" "dmesg | grep 'write intents'" | tee "$LOGS/chaos.intents" || true
	vm "${VMS[0]}" "umount $m"
	vm "${VMS[0]}" "tess nsd list" | tee "$LOGS/chaos.nsds"
	if awk 'NR > 1 && $4 != "up"' "$LOGS/chaos.nsds" | grep -q .; then
		log "FAIL: an NSD is not up"
		return 1
	fi
	vm "${VMS[0]}" "tess fs fsck fs3" | tee "$LOGS/chaos.fsck"
	grep -q ' 0 problems' "$LOGS/chaos.fsck"
	logs
	log "PASS: chaos, $((r - 1)) rounds${CHAOS_HOURS:+ in $CHAOS_HOURS h}, $(tail -n 1 "$LOGS/chaos.check")"
}

# Node failure (§15): the last VM, the token server of fs3 and a client
# without disks, is cut off the network while it creates and syncs files
# and holds their metadata tokens. The others must get going again once it
# is declared failed: the token server role moves to the first VM, which
# rebuilds the token table from the survivors' reports and replays the
# failed node's journal after its lease ran out. Every file it synced
# before must survive. When it is back, its mount is expelled (all
# operations fail), it rejoins as a new incarnation and remounts.
failover() {
	local m=/mnt/fs3 last=${VMS[-1]} t0 t1 acked deadline
	FS3_TS=$last fs3_up $((${#VMS[@]} - 1)) --lease-ms 5000 --failure-ms 8000 --ping-ms 500 --peer-timeout-ms 3000
	vm "$last" "mkdir -p $m/fo && rm -f /root/acked"
	# Blocks in use that no file in the tree accounts for (metadata), in
	# file system blocks: the orphan adds 512 until it is freed. Not the
	# free count alone: the failed node's last allocations, never
	# reported, are counted again by the recovery (§10.7).
	unseen() {
		vm "${VMS[0]}" "echo \$(( \$(stat -f -c '%b - %f' $m) - \$(du -s --block-size=64K $m | cut -f1) ))"
	}
	local unseen0
	unseen0=$(unseen)
	log "$last holds open a 32 MiB file that ${VMS[0]} deletes"
	vm "$last" "dd if=/dev/urandom of=$m/fo/orphan bs=1M count=32 status=none && sync -f $m/fo/orphan"
	vm "$last" "nohup sh -c 'exec 3<$m/fo/orphan; sleep 100000' >/dev/null 2>&1 &"
	sleep 1
	vm "${VMS[0]}" "rm $m/fo/orphan"
	log "$last creates and syncs files in a loop"
	vm "$last" "nohup sh -c 'i=0; while :; do i=\$((i+1)); echo \$i >$m/fo/f\$i && sync -f $m/fo/f\$i && echo f\$i >>/root/acked || break; done' >/dev/null 2>&1 &"
	sleep 5
	log "cutting $last off the network"
	net_cut "$last" down
	# The token server role moves to this node.
	t0=$SECONDS
	log "${VMS[0]} creates in the same directory (waits for recovery)"
	vm "${VMS[0]}" "echo survivor >$m/fo/survivor && sync -f $m/fo/survivor"
	t1=$SECONDS
	log "survivors resumed after $((t1 - t0)) s"
	# The orphan the failed node held open is freed by the recovery.
	deadline=$((SECONDS + 30))
	until [ "$(unseen)" -le $((unseen0 + 200)) ]; do
		[ $SECONDS -lt $deadline ] || { log "FAIL: the failed node's orphan was not freed ($(unseen) blocks unseen, $unseen0 before)"; return 1; }
		sleep 1
	done
	vm "${VMS[0]}" "tess node list" | tee "$LOGS/failover.nodes"
	grep "$last" "$LOGS/failover.nodes" | grep -q ' down '
	vm "${VMS[0]}" "tess fs list" | tee "$LOGS/failover.fs"
	grep -q "fs3 .* ${VMS[0]} " "$LOGS/failover.fs"
	vm "${VMS[1]}" "test \"\$(cat $m/fo/survivor)\" = survivor"
	vm "$last" "cat /root/acked" >"$LOGS/failover.acked"
	acked=$(wc -l <"$LOGS/failover.acked")
	log "$last had synced $acked files"
	[ "$acked" -gt 0 ]
	ssh "$HOST" "incus file push -q /dev/stdin ${VMS[0]}/root/acked" <"$LOGS/failover.acked"
	vm "${VMS[0]}" "cd $m/fo && for f in \$(cat /root/acked); do test \"\$(cat \$f)\" = \"\${f#f}\" || { echo lost \$f; exit 1; }; done"
	log "reconnecting $last: it must be expelled and rejoin"
	net_cut "$last" up
	deadline=$((SECONDS + 90))
	until vm "${VMS[0]}" "tess node list" | grep "$last" | grep -q ' up  *1 '; do
		[ $SECONDS -lt $deadline ] || { log "FAIL: $last did not rejoin"; return 1; }
		sleep 1
	done
	if vm "$last" "ls $m/fo >/dev/null" 2>/dev/null; then
		log "FAIL: the expelled mount still works"
		return 1
	fi
	vm "$last" "pkill -f '[s]leep 100000'; umount -l $m; sleep 1; tess fs mount fs3 $m"
	vm "$last" "echo back >$m/fo/back && sync -f $m/fo/back"
	[ "$(same cat $m/fo/back)" = back ]
	same ls $m/fo >"$LOGS/failover.ls"
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	logs
	log "PASS: node failure recovered in $((t1 - t0)) s, $acked synced files kept, node rejoined"
}

# Log slots added while mounted (§14.1, §18.3): fs3 is made with a slot
# fewer than the nodes. The last node joins the cluster all the same (its
# daemon skips fs3) and is refused a mount with a hint; a slot is added
# while the others write, it mounts with it, its synced files survive its
# failure (another node replays its new slot), it rejoins, fsck is clean.
slots() {
	local m=/mnt/fs3 last=${VMS[-1]} n=${#VMS[@]} v i=1 nsds="" acked deadline
	up
	check >/dev/null
	vm "$BUILD_VM" "tess cluster set --lease-ms 5000 --failure-ms 8000 --ping-ms 500 --peer-timeout-ms 3000"
	for v in "${VMS[@]:0:$((n - 1))}"; do
		vm "$v" "tess nsd create d$i --device $(data_disk "$v") --fg $i --force"
		nsds="$nsds --nsd d$i"
		i=$((i + 1))
	done
	sleep 2
	log "creating fs3 with $((n - 1)) log slots for $n nodes"
	vm "$BUILD_VM" "tess fs create fs3$nsds --slots $((n - 1)) --quota && tess fs list"
	sleep 2
	for v in "${VMS[@]:0:$((n - 1))}"; do
		vm "$v" "tess fs mount fs3 $m"
	done
	log "$last is in the cluster without a slot of fs3"
	check >/dev/null
	if vm "$last" "tess fs mount fs3 $m" >"$LOGS/slots.refused" 2>&1; then
		log "FAIL: $last mounted fs3 without a log slot"
		return 1
	fi
	cat "$LOGS/slots.refused"
	grep -q 'no free log slot.*tess fs add-slots fs3' "$LOGS/slots.refused"
	log "the others write while ${VMS[0]} adds a slot"
	for v in "${VMS[@]:0:$((n - 1))}"; do
		vm "$v" "rm -f /root/slots.done; mkdir -p $m/$v; nohup sh -c 'for i in \$(seq 300); do echo \$i >$m/$v/f\$i && sync -f $m/$v/f\$i || exit 1; done; touch /root/slots.done' >/dev/null 2>&1 &"
	done
	sleep 2
	vm "${VMS[0]}" "tess fs add-slots fs3 && tess fs list" | tee "$LOGS/slots.add"
	grep -q "fs3 has $n log slots" "$LOGS/slots.add"
	log "$last mounts with the new slot and writes"
	vm "$last" "rm -f /root/acked; tess fs mount fs3 $m && mkdir -p $m/$last
		for i in \$(seq 100); do echo \$i >$m/$last/g\$i && sync -f $m/$last/g\$i && echo g\$i >>/root/acked || exit 1; done"
	deadline=$((SECONDS + 300))
	for v in "${VMS[@]:0:$((n - 1))}"; do
		until vm "$v" "test -e /root/slots.done"; do
			[ $SECONDS -lt $deadline ] || { log "FAIL: the writer on $v did not finish"; return 1; }
			sleep 2
		done
	done
	for v in "${VMS[@]}"; do
		[ "$(samecmd "ls $m/$v | wc -l")" = "$([ "$v" = "$last" ] && echo 100 || echo 300)" ]
	done
	log "cutting $last off the network: another node replays its slot"
	net_cut "$last" down
	vm "${VMS[0]}" "echo survivor >$m/survivor && sync -f $m/survivor"
	vm "$last" "cat /root/acked" >"$LOGS/slots.acked"
	acked=$(wc -l <"$LOGS/slots.acked")
	[ "$acked" = 100 ]
	vm "${VMS[0]}" "cd $m/$last && for i in \$(seq 100); do test \"\$(cat g\$i)\" = \$i || { echo lost g\$i; exit 1; }; done"
	net_cut "$last" up
	deadline=$((SECONDS + 90))
	until vm "${VMS[0]}" "tess node list" | grep "$last" | grep -q ' up  *1 '; do
		[ $SECONDS -lt $deadline ] || { log "FAIL: $last did not rejoin"; return 1; }
		sleep 1
	done
	vm "$last" "umount -l $m; sleep 1; tess fs mount fs3 $m && test \"\$(cat $m/survivor)\" = survivor"
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	vm "$BUILD_VM" "tess fs fsck fs3" | tee "$LOGS/slots.fsck"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/slots.fsck"
	logs
	log "PASS: log slot added while mounted, a node mounted with it, its slot recovered, fsck clean"
}

# Path of VM $1's second test disk (40 GiB), added to the VM if missing.
scratch_disk() {
	local v=$1 sd
	sd=$(printf %s "$v" | sed 's/-/--/g')
	if ! ssh "$HOST" incus config device show "$v" | grep -q "^$v-scratch:"; then
		log "adding a scratch disk to $v" >&2
		ssh "$HOST" "incus storage volume create default $v-scratch --type=block size=40GiB zfs.blocksize=4KiB && incus config device add $v $v-scratch disk pool=default source=$v-scratch" >&2
		sleep 3
	fi
	printf '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_%s--scratch\n' "$sd"
}

# xfstests (M1 exit criterion): each VM runs xfstests over a test file
# system on its data disk and a scratch file system on a second disk
# (added to the VM if missing); tests/vm/xfstests/exclude lists the tests
# known not to apply, with reasons.
# xfstests_prep VM INDEX: build xfstests in VM, install the helpers, and
# create its NSDs (xdI on the data disk, xsI on the scratch disk) and file
# systems (xtestI, xscratchI).
xfstests_prep() {
	local v=$1 i=$2
	scratch_disk "$v" >/dev/null
	log "building xfstests on $v"
	vm "$v" "test -d /root/xfstests || git clone -q --depth 1 https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git /root/xfstests
		pacman -S --needed --noconfirm autoconf automake libtool make gcc acl attr xfsprogs bc python psmisc quota-tools fio liburing libaio >/dev/null 2>&1
		# A checkout the stress step built partly (no libaio): configure again.
		cd /root/xfstests && { test -x ltp/fsx && test -x src/godown && test -x src/aio-dio-regress/aio-dio-eof-race && src/feature -A ||
			{ rm -f include/builddefs; make -k -j8 >/tmp/xfstests-build.log 2>&1 || true; }; }
		test -x ltp/fsx && test -x src/godown"
	vm "$v" "rm -rf /root/xt && mkdir -p /root/xt"
	for f in setup.sh mkfs.tessera fsck.tessera mount.tessera exclude; do
		ssh "$HOST" "incus file push -q /dev/stdin $v/root/xt/$f" <"$ROOT/tests/vm/xfstests/$f"
	done
	vm "$v" "bash /root/xt/setup.sh $i"
	log "NSDs and file systems for xfstests on $v"
	vm "$v" "umount /mnt/test /mnt/scratch 2>/dev/null; tess nsd create xd$i --device $(data_disk "$v") --force >/dev/null 2>&1 || true
		tess nsd create xs$i --device $(scratch_disk "$v") --force >/dev/null 2>&1 || true
		mkfs.tessera xtest$i >/dev/null && mkfs.tessera xscratch$i >/dev/null"
}

# xfstests_batch N: the tests of batch N (from 1) of the generic quick
# group, in test order, XFSTESTS_BATCH_SIZE (20) each.
xfstests_batch() {
	local size=${XFSTESTS_BATCH_SIZE:-20}
	vm "$BUILD_VM" "cd /root/xfstests/tests && grep -l '^_begin_fstest.*\\bquick\\b' generic/[0-9][0-9][0-9]" |
		sort | sed -n "$((($1 - 1) * size + 1)),$(($1 * size))p" | tr '\n' ' '
}

# xfstests_run VM ARGS OUT: run ./check ARGS in VM, report to OUT/;
# fails on failures or when nothing ran.
xfstests_run() {
	local v=$1 args=$2 out=$3
	mkdir -p "$out"
	log "running xfstests on $v: $args"
	vm "$v" "cd /root/xfstests && rm -rf results && ./check -E /root/xt/exclude $args >/root/xfstests.out 2>&1; tail -n 6 /root/xfstests.out" >"$out/summary"
	vm "$v" "cd /root/xfstests && cat /root/xfstests.out; for f in results/*/*.out.bad; do [ -e \"\$f\" ] && { echo \"=== \$f\"; head -n 40 \"\$f\"; }; done; true" >"$out/report" 2>&1
	sed "s/^/[$v] /" "$out/summary" >&2
	if grep -q '^Failures:' "$out/summary" ||
		! grep -Eq '^(Passed all [1-9][0-9]* tests|Not run:)' "$out/report" ||
		grep -q '^Interrupted' "$out/report"; then
		log "FAIL: xfstests on $v (see $out/report)"
		return 1
	fi
}

# xfstests: run the xfstests generic group on the VMs, each with its own
# test and scratch file systems. XFSTESTS_BATCH=N runs batches N, N+1, ...
# in parallel, one per VM (XFSTESTS_VMS of them, default all);
# XFSTESTS_ARGS runs those tests on the first VM; else -g quick
# (XFSTESTS_GROUP) on the first VM. Reports: $LOGS/xfstests/VM/.
xfstests() {
	local n=${XFSTESTS_VMS:-${#VMS[@]}} k pids=() rc=0 args
	[ -n "${XFSTESTS_BATCH:-}" ] || n=1
	up
	check >/dev/null
	# xfstests shutdown tests (`godown`) manage umount/remount themselves;
	# disable auto_remount so tesserad does not race _scratch_unmount.
	vm "$BUILD_VM" "tess cluster set --auto-remount false >/dev/null"
	rm -rf "$LOGS/xfstests"
	for ((k = 0; k < n; k++)); do
		xfstests_prep "${VMS[k]}" $((k + 1)) &
		pids+=($!)
	done
	for p in "${pids[@]}"; do wait "$p" || rc=1; done
	[ $rc = 0 ] || { log "FAIL: xfstests setup"; return 1; }
	pids=()
	for ((k = 0; k < n; k++)); do
		if [ -n "${XFSTESTS_BATCH:-}" ]; then
			args=$(xfstests_batch $((XFSTESTS_BATCH + k)))
			[ -n "$args" ] || continue
		else
			args=${XFSTESTS_ARGS:-${XFSTESTS_GROUP:--g quick}}
		fi
		xfstests_run "${VMS[k]}" "$args" "$LOGS/xfstests/${VMS[k]}" &
		pids+=($!)
	done
	for p in "${pids[@]}"; do wait "$p" || rc=1; done
	[ $rc = 0 ] || return 1
	log "PASS: xfstests"
}

# pjdfstest: POSIX compliance suite (https://github.com/pjd/pjdfstest,
# 238 test files, ~8800 assertions: open, link, unlink, rename, chmod,
# chown, truncate, utimensat, mkdir, rmdir, symlink, mkfifo, mknod,
# posix_fallocate), run as root by prove(1) on a mounted tessera file
# system over all VMs. PJDFSTEST_ARGS selects a subset (e.g.
# "rename unlink/00.t"). Reports: $LOGS/pjdfstest/.
pjdfstest() {
	local v=$BUILD_VM q m=/mnt/fs3 out=$LOGS/pjdfstest
	local args=${PJDFSTEST_ARGS:-/root/pjdfstest/tests}
	fs3_up ${#VMS[@]}
	rm -rf "$out" && mkdir -p "$out"
	log "building pjdfstest on $v"
	vm "$v" "test -d /root/pjdfstest || git clone -q https://github.com/pjd/pjdfstest.git /root/pjdfstest
		pacman -S --needed --noconfirm autoconf automake make gcc perl >/dev/null 2>&1
		cd /root/pjdfstest && { test -x pjdfstest || { autoreconf -ifs >/dev/null 2>&1 && ./configure >/dev/null && make pjdfstest >/dev/null; }; }
		test -x /root/pjdfstest/pjdfstest"
	log "running pjdfstest on $v: $args"
	vm "$v" "rm -rf $m/pjd && mkdir -p $m/pjd && cd $m/pjd
		set -- $args
		t=()
		for a; do
			case \$a in
			/*) t+=(\"\$a\") ;;
			tests/*) t+=(\"/root/pjdfstest/\$a\") ;;
			*) t+=(\"/root/pjdfstest/tests/\$a\") ;;
			esac
		done
		PATH=/usr/bin/core_perl:\$PATH prove -rv \"\${t[@]}\" >/root/pjdfstest.out 2>&1 || true
		tail -n 6 /root/pjdfstest.out" >"$out/summary"
	vm "$v" "cat /root/pjdfstest.out" >"$out/report"
	sed "s/^/[$v] /" "$out/summary" >&2
	if ! grep -q '^All tests successful\.' "$out/summary" ||
		! grep -q '^Result: PASS$' "$out/summary" ||
		grep -E '^not ok ' "$out/report" | grep -qv '# TODO'; then
		log "FAIL: pjdfstest on $v (see $out/report)"
		return 1
	fi
	for q in "${VMS[@]}"; do
		vm "$q" "umount $m"
	done
	vm "$v" "tess fs fsck fs3" | tee "$out/fsck"
	grep -q ' 0 problems' "$out/fsck"
	logs
	log "PASS: pjdfstest"
}

# Storage pools and policy (§10.1, §17, M5 exit criterion): fs4 has a
# `system` pool (metadata) on the first VM's data disk, a `fast` pool on
# the second's and a `slow` pool on the third's. A placement rule puts
# checkpoints on `fast`, the rest goes to `slow`; a MIGRATE rule moves
# files from `fast` to `slow` while they are open and written on another
# node; data must stay intact everywhere.
# Block copies (§12, GPFS replication `-m 2 -r 2`): three disks of
# three failure groups, each holding metadata and data, two copies of
# every block. A disk stops while all nodes write; reads use the other
# copies; it comes back and its copies are repaired; then another stops
# and everything reads from the repaired one. Files change their copies.
# Descriptor moves off a down disk the nodes have logged (§7.2).
desc_moves() {
	local v n=0
	for v in "${VMS[@]}"; do
		n=$((n + $(vm "$v" "dmesg | grep -c 'moved off a down disk' || true")))
	done
	echo "$n"
}

copies() {
	local m=/mnt/fs5 v sum
	up
	check >/dev/null
	for i in 0 1 2; do
		v=${VMS[$i]}
		vm "$v" "tess nsd create c$i --device $(data_disk "$v") --fg $((i + 1)) --force"
	done
	sleep 2
	vm "$BUILD_VM" "tess fs create fs5 --nsd c0 --nsd c1 --nsd c2 --copies 2 --max-copies 3 --meta-copies 2 --slots ${#VMS[@]} --force"
	sleep 2
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fs5 $m"
	done
	vm "${VMS[0]}" "mkdir -p $m/d && for i in \$(seq 20); do dd if=/dev/urandom of=$m/d/f\$i bs=64K count=17 status=none; done && sync -f $m"
	[ "$(vm "${VMS[1]}" "tess file copies $m/d/f1" | awk '{print $NF}')" = 2 ]
	log "stopping c1 while ${VMS[1]} and ${VMS[2]} write"
	vm "${VMS[0]}" "tess nsd stop c1"
	sleep 2
	vm "${VMS[1]}" "for i in \$(seq 20); do dd if=/dev/urandom of=$m/d/f\$i bs=64K count=9 conv=notrunc status=none; done; sync -f $m" &
	vm "${VMS[2]}" "for i in \$(seq 21 40); do dd if=/dev/urandom of=$m/d/f\$i bs=64K count=11 status=none; done; sync -f $m" &
	wait
	sum=$(vm "${VMS[0]}" "echo 3 >/proc/sys/vm/drop_caches; cat $m/d/f* | sha256sum")
	[ "$(vm "${VMS[2]}" "echo 3 >/proc/sys/vm/drop_caches; cat $m/d/f* | sha256sum")" = "$sum" ]
	log "c1 back: its copies are repaired from c2"
	vm "${VMS[0]}" "tess nsd start c1" | tee "$LOGS/copies.repair"
	grep -q 'repaired c1 in fs5' "$LOGS/copies.repair"
	# Missed-update lists (§12.4): the repair visits only the 40 files
	# written meanwhile and a few system files, not every inode.
	local visited
	visited=$(grep -o 'Done, [0-9]* chunks, [0-9]* inodes' "$LOGS/copies.repair" | tail -n 1 | awk '{print $4}')
	log "the repair visited $visited inodes"
	[ "$visited" -le 45 ] || { log "FAIL: the repair visited $visited inodes, not only those that missed writes"; return 1; }
	log "stopping c0, then c2: everything reads from the repaired c1 and the other"
	for c in c0 c2; do
		vm "${VMS[1]}" "tess nsd stop $c"
		sleep 2
		for v in "${VMS[@]}"; do
			[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; ls $m/d | wc -l; cat $m/d/f* | sha256sum")" = "$(printf '40\n%s' "$sum")" ] ||
				{ log "FAIL: $v reads other data without $c"; return 1; }
		done
		vm "${VMS[1]}" "touch $m/new-$c && tess nsd start $c" | tee -a "$LOGS/copies.repair"
	done
	log "a file with three copies (two failure groups: two), one with one; then all files with one"
	vm "${VMS[1]}" "tess file set-copies $m/d/f1 3 && tess file set-copies $m/d/f2 1 && tess file copies $m/d/f2" | tee "$LOGS/copies.file"
	grep -q 'copies 1' "$LOGS/copies.file"
	vm "${VMS[2]}" "tess fs set-copies fs5 1" | tee -a "$LOGS/copies.file"
	grep -q 'Done' "$LOGS/copies.file"
	[ "$(vm "${VMS[0]}" "echo 3 >/proc/sys/vm/drop_caches; cat $m/d/f* | sha256sum")" = "$sum" ]
	vm "${VMS[2]}" "tess fs set-copies fs5 2" | tee -a "$LOGS/copies.file"
	log "metadata copies 3 while ${VMS[1]} writes, then 2"
	vm "${VMS[1]}" "for i in \$(seq 50); do echo \$i > $m/meta-\$i; done" &
	vm "${VMS[0]}" "tess fs set-copies fs5 3 --meta" | tee "$LOGS/copies.meta"
	wait
	vm "${VMS[2]}" "tess fs set-copies fs5 2 --meta" | tee -a "$LOGS/copies.meta"
	[ "$(grep -c Done "$LOGS/copies.meta")" = 2 ]
	[ "$(vm "${VMS[2]}" "cat $m/meta-* | wc -l")" = 50 ]
	log "remove c0 (metadata, descriptor set) while mounted everywhere and ${VMS[1]} appends"
	vm "${VMS[1]}" "for i in \$(seq 200); do echo \$i >> $m/during-rm.log; sleep 0.05; done" &
	vm "${VMS[2]}" "tess fs remove-disk fs5 c0" | tee "$LOGS/copies.remove"
	wait
	grep -q 'removed c0 from fs5' "$LOGS/copies.remove"
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; ls $m/d | wc -l; cat $m/d/f* | sha256sum")" = "$(printf '40\n%s' "$sum")" ] ||
			{ log "FAIL: $v reads other data after removing c0"; return 1; }
		[ "$(vm "$v" "wc -l <$m/during-rm.log")" = 200 ]
	done
	log "mount again without c0"
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fs5 $m"
	done
	# Three disks again (a file system on two disks loses its descriptor
	# quorum with either, as in GPFS without a descOnly disk): x9 is
	# ${VMS[0]}'s scratch disk, failure group 4.
	log "add x9 while mounted, restripe, replicate"
	vm "${VMS[0]}" "tess nsd create x9 --device $(scratch_disk "${VMS[0]}") --fg 4 --force"
	vm "${VMS[0]}" "tess fs add-disk fs5 x9 && tess fs restripe fs5 && tess fs restripe fs5 --replicate" | tee "$LOGS/copies.lost"
	# A fourth disk in a failure group of its own: when c1 goes down, its
	# descriptor copy has somewhere to go (§7.2; release item F3).
	vm "${VMS[1]}" "tess nsd create x8 --device $(scratch_disk "${VMS[1]}") --fg 5 --force"
	vm "${VMS[1]}" "tess fs add-disk fs5 x8" | tee -a "$LOGS/copies.lost"
	local moves0 moves
	moves0=$(desc_moves)
	log "c1's device fails (offline): I/O errors declare it down, everyone reads the other copies, the descriptor moves off it; back, repaired"
	local dev
	dev=$(vm "${VMS[1]}" "basename \$(readlink -f $(data_disk "${VMS[1]}"))")
	vm "${VMS[1]}" "echo offline > /sys/block/$dev/device/state"
	for v in "${VMS[@]}"; do
		vm "$v" "echo 3 >/proc/sys/vm/drop_caches; cat $m/d/f* >/dev/null; touch $m/err-$v"
	done
	for _ in $(seq 30); do
		vm "${VMS[0]}" "tess nsd list" | grep -q '^c1 .*down' && break
		sleep 1
	done
	vm "${VMS[0]}" "tess nsd list" | tee "$LOGS/copies.ioerr"
	grep -q '^c1 .*down' "$LOGS/copies.ioerr"
	for _ in $(seq 30); do
		moves=$(desc_moves)
		[ "$moves" -gt "$moves0" ] && break
		sleep 1
	done
	[ "$moves" -gt "$moves0" ] || { log "FAIL: the descriptor did not move off c1, down"; return 1; }
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; ls $m/d | wc -l; cat $m/d/f* | sha256sum")" = "$(printf '40\n%s' "$sum")" ] ||
			{ log "FAIL: $v reads other data with c1 failing"; return 1; }
	done
	vm "${VMS[1]}" "echo running > /sys/block/$dev/device/state"
	vm "${VMS[1]}" "tess nsd start c1" | tee -a "$LOGS/copies.ioerr"
	grep -q 'repaired c1 in fs5' "$LOGS/copies.ioerr"
	# Disk numbers map to VMs below (the corrupted copy): x8 goes again.
	vm "${VMS[2]}" "tess fs remove-disk fs5 x8" | tee -a "$LOGS/copies.lost"
	grep -q 'removed x8 from fs5' "$LOGS/copies.lost"
	log "a disk lost for good: x9 wiped and removed with --force"
	vm "${VMS[0]}" "dd if=/dev/urandom of=$m/one bs=64K count=32 status=none && tess file set-copies $m/one 1 && sync -f $m"
	vm "${VMS[1]}" "tess nsd stop x9"
	vm "${VMS[0]}" "dd if=/dev/zero of=$(scratch_disk "${VMS[0]}") bs=1M count=64 oflag=direct status=none"
	vm "${VMS[2]}" "tess fs remove-disk fs5 x9 --force" | tee -a "$LOGS/copies.lost"
	grep -q 'removed x9 from fs5' "$LOGS/copies.lost"
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; ls $m/d | wc -l; cat $m/d/f* | sha256sum")" = "$(printf '40\n%s' "$sum")" ] ||
			{ log "FAIL: $v reads other data after losing x9"; return 1; }
		vm "$v" "cat $m/one >/dev/null"
	done
	dio_check $m
	log "replica compare: the copies agree; a copy corrupted behind tessera's back is found and repaired"
	vm "${VMS[0]}" "sync -f $m && tess fs scrub fs5" | tee "$LOGS/copies.scrub"
	grep -q ' 0.0 B unreadable, 0.0 B differing' "$LOGS/copies.scrub"
	# fiemap's physical address of the first copy: disk << 48 | byte
	# offset on its NSD; disk i + 1 is c<i> on VM i.
	local phys disk victim
	phys=$(vm "${VMS[0]}" "filefrag -v -b1 $m/d/f1" | awk '$1 == "0:" {gsub(/\.\./, " "); print $4; exit}')
	disk=$((phys >> 48))
	victim=${VMS[$((disk - 1))]}
	phys=$((phys & ((1 << 48) - 1)))
	log "corrupting disk $disk on $victim at byte $phys"
	vm "$victim" "dd if=/dev/urandom of=$(data_disk "$victim") bs=64K seek=$((phys / 65536)) count=1 oflag=direct conv=notrunc status=none"
	if vm "${VMS[0]}" "tess fs scrub fs5" | tee -a "$LOGS/copies.scrub" | grep -q ' 0.0 B differing'; then
		log "FAIL: the replica compare missed a corrupted copy"
		return 1
	fi
	# Data copies have nothing to tell the good one: without --exclude a
	# repair leaves them (GPFS: the owner chooses the reference, §12.8).
	vm "${VMS[0]}" "tess fs scrub fs5 --repair" | tee -a "$LOGS/copies.scrub" || true
	if vm "${VMS[0]}" "tess fs scrub fs5" | tee -a "$LOGS/copies.scrub" | grep -q ' 0.0 B differing'; then
		log "FAIL: a repair without --exclude chose a data copy"
		return 1
	fi
	vm "${VMS[0]}" "tess fs scrub fs5 --repair --exclude c$((disk - 1))" | tee -a "$LOGS/copies.scrub"
	vm "${VMS[0]}" "tess fs scrub fs5" | tee -a "$LOGS/copies.scrub" | grep -q ' 0.0 B unreadable, 0.0 B differing'
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; ls $m/d | wc -l; cat $m/d/f* | sha256sum")" = "$(printf '40\n%s' "$sum")" ] ||
			{ log "FAIL: $v reads other data after the repair"; return 1; }
	done
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	vm "${VMS[0]}" "tess fs fsck fs5" | tee "$LOGS/copies.fsck"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/copies.fsck"
	log "PASS: block copies: a disk down while written, repaired, the other copy lost, copies changed, a corrupted copy repaired"
}

pools() {
	local m=/mnt/fs4 v sha
	up
	check >/dev/null
	log "fs4: system pool on ${VMS[0]}, fast on ${VMS[1]}, slow on ${VMS[2]}"
	for i in 0 1 2; do
		v=${VMS[$i]}
		vm "$v" "tess nsd create p$i --device $(data_disk "$v") --force"
	done
	sleep 2
	vm "$BUILD_VM" "tess fs create fs4 --nsd p0 --nsd p1@fast:dataOnly --nsd p2@slow:dataOnly --pool fast --pool slow --default-pool slow --slots ${#VMS[@]} --force"
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'ckpt' SET POOL 'fast' WHERE NAME LIKE '%.chk'\" >/tmp/pol && tess policy set fs4 /tmp/pol && tess policy show fs4"
	sleep 2
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fs4 $m"
	done
	vm "$BUILD_VM" "tess pool list fs4 --mount $m" | tee "$LOGS/pools.list"
	log "placement: *.chk on fast, others on slow, directories on system"
	vm "${VMS[1]}" "mkdir -p $m/run && dd if=/dev/urandom of=$m/run/a.chk bs=1M count=32 status=none && dd if=/dev/urandom of=$m/run/b.dat bs=1M count=8 status=none && sync"
	[ "$(vm "${VMS[2]}" "tess file pool $m/run/a.chk" | awk '{print $3}')" = fast ]
	[ "$(vm "${VMS[0]}" "tess file pool $m/run/b.dat" | awk '{print $3}')" = slow ]
	sha=$(vm "${VMS[1]}" "sha256sum <$m/run/a.chk")
	log "migrate a.chk fast -> slow from ${VMS[0]} while ${VMS[2]} appends to it"
	vm "${VMS[2]}" "for i in \$(seq 20); do printf 'line %03d\n' \$i >>$m/run/a.chk; sleep 0.2; done" &
	sleep 1
	vm "${VMS[0]}" "tess file migrate $m/run/a.chk --pool slow" | tee "$LOGS/pools.migrate"
	wait
	[ "$(vm "${VMS[1]}" "tess file pool $m/run/a.chk" | awk '{print $3}')" = slow ]
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; head -c 33554432 $m/run/a.chk | sha256sum")" = "$sha" ]
		[ "$(vm "$v" "tail -n 1 $m/run/a.chk")" = "line 020" ]
	done
	log "policy run: MIGRATE every *.chk back to fast, LIST the rest"
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'ckpt' SET POOL 'fast' WHERE NAME LIKE '%.chk'\" \"RULE 'up' MIGRATE FROM POOL 'slow' TO POOL 'fast' WEIGHT(FILE_SIZE) WHERE NAME LIKE '%.chk'\" \"RULE 'rest' LIST 'other' WHERE NAME NOT LIKE '%.chk'\" >/tmp/pol && tess policy set fs4 /tmp/pol"
	vm "${VMS[1]}" "tess policy run fs4 $m" | tee "$LOGS/pools.run"
	grep -q "MIGRATE (up) $m/run/a.chk -> fast" "$LOGS/pools.run"
	grep -q "LIST other $m/run/b.dat" "$LOGS/pools.run"
	[ "$(vm "${VMS[0]}" "tess file pool $m/run/a.chk" | awk '{print $3}')" = fast ]
	log "umount everywhere, fsck"
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	vm "${VMS[1]}" "tess fs fsck fs4" | tee "$LOGS/pools.fsck"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/pools.fsck"

	log "add a disk to the slow pool while mounted everywhere and appended to, then use it"
	local before after
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fs4 $m"
	done
	vm "${VMS[0]}" "tess nsd create x0 --device $(scratch_disk "${VMS[0]}") --force"
	sleep 2
	vm "${VMS[2]}" "for i in \$(seq 200); do echo add \$i >>$m/run/during0.log; sleep 0.05; done" &
	vm "${VMS[1]}" "tess fs add-disk fs4 x0@slow:dataOnly" | tee "$LOGS/pools.add"
	wait
	[ "$(vm "${VMS[0]}" "wc -l <$m/run/during0.log")" = 200 ]
	vm "${VMS[2]}" "tess pool list fs4 --mount $m" | tee "$LOGS/pools.list2"
	grep -q 'slow .*disks p2 x0' "$LOGS/pools.list2"
	before=$(awk '$2 == "slow" {print $0}' "$LOGS/pools.list" | grep -o 'of [0-9.]* GiB' | head -1)
	after=$(awk '$2 == "slow" {print $0}' "$LOGS/pools.list2" | grep -o 'of [0-9.]* GiB' | head -1)
	log "slow pool: $before -> $after"
	[ "$before" != "$after" ]
	vm "${VMS[2]}" "dd if=/dev/urandom of=$m/run/big.dat bs=1M count=256 status=none && sync"
	sha=$(vm "${VMS[2]}" "sha256sum <$m/run/big.dat")
	[ "$(vm "${VMS[0]}" "echo 3 >/proc/sys/vm/drop_caches; sha256sum <$m/run/big.dat")" = "$sha" ]

	log "restripe (a job on every node) while another node appends"
	vm "${VMS[1]}" "for i in \$(seq 200); do echo line \$i >>$m/run/during.log; sleep 0.05; done" &
	vm "${VMS[0]}" "tess fs restripe fs4" | tee "$LOGS/pools.restripe"
	wait
	grep -q 'Done' "$LOGS/pools.restripe"
	vm "${VMS[0]}" "tess job list" | tee "$LOGS/pools.jobs"
	[ "$(vm "${VMS[2]}" "echo 3 >/proc/sys/vm/drop_caches; sha256sum <$m/run/big.dat")" = "$sha" ]
	[ "$(vm "${VMS[2]}" "wc -l <$m/run/during.log")" = 200 ]
	# Every disk of the slow pool holds part of big.dat.
	for d in 3 4; do
		vm "${VMS[2]}" "filefrag -v -b65536 $m/run/big.dat | awk '\$1 ~ /^[0-9]+:\$/ {split(\$4, a, \".\"); print int(a[1] / 4294967296)}' | grep -qx $d"
	done

	log "remove the added disk while mounted everywhere"
	vm "${VMS[1]}" "for i in \$(seq 200); do echo more \$i >>$m/run/during2.log; sleep 0.05; done" &
	vm "${VMS[2]}" "tess fs remove-disk fs4 x0" | tee "$LOGS/pools.remove"
	wait
	grep -q 'removed x0 from fs4' "$LOGS/pools.remove"
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "echo 3 >/proc/sys/vm/drop_caches; sha256sum <$m/run/big.dat")" = "$sha" ]
	done
	[ "$(vm "${VMS[0]}" "wc -l <$m/run/during2.log")" = 200 ]
	vm "${VMS[2]}" "filefrag -v -b65536 $m/run/big.dat | awk '\$1 ~ /^[0-9]+:\$/ {split(\$4, a, \".\"); print int(a[1] / 4294967296)}' | sort -u" | tee "$LOGS/pools.disks"
	! grep -qx 4 "$LOGS/pools.disks"
	vm "${VMS[0]}" "tess fs list" | tee "$LOGS/pools.fslist"
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	vm "${VMS[2]}" "tess fs fsck fs4" | tee "$LOGS/pools.fsck2"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/pools.fsck2"
	# Mounts afterwards never touch the removed disk.
	vm "${VMS[0]}" "tess nsd list" | tee "$LOGS/pools.nsds"
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fs4 $m"
	done
	[ "$(vm "${VMS[1]}" "sha256sum <$m/run/big.dat")" = "$sha" ]
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done

	log "hybrid tiering (M1-M5): LIMIT spill, meta reserve, FAST_TIER_RANGE, ISCAN, auto-policy, FILE_HEAT + GROUP POOL"
	local mt=/mnt/tier sha_s1 sha_s2
	up
	check >/dev/null
	for i in 0 1 2; do
		v=${VMS[$i]}
		vm "$v" "tess nsd create t$i --device $(data_disk "$v") --force"
	done
	sleep 2
	vm "$BUILD_VM" "tess cluster set --auto-policy-secs 0 --file-heat-period-mins 1 --file-heat-loss-pct 20"
	vm "$BUILD_VM" "tess fs create fstier --nsd t0 --nsd t1@fast:dataOnly --nsd t2@slow:dataOnly --pool fast --pool slow --default-pool slow --fast-tier fast --size 512M --slots ${#VMS[@]} --force"
	for v in "${VMS[@]}"; do
		vm "$v" "tess fs mount fstier $mt"
	done
	vm "$BUILD_VM" "tess pool list fstier --mount $mt" | tee "$LOGS/tier.pools"
	grep -Eq 'fast +\(fast-tier\)' "$LOGS/tier.pools"
	vm "${VMS[0]}" "mkdir -p $mt/hot && tess fileset create hotset $mt/hot"

	log "M1: SET POOL LIMIT spill + FOR FILESET + system pool metadata reserve"
	vm "$BUILD_VM" "cat >/tmp/tpol <<'POL'
RULE 'hot_fs' SET POOL 'fast' LIMIT(35) FOR FILESET('hotset')
RULE 'spill' SET POOL 'slow'
POL
tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[0]}" "dd if=/dev/urandom of=$mt/outside.bin bs=1M count=4 status=none && sync"
	[ "$(vm "${VMS[1]}" "tess file pool $mt/outside.bin" | awk '{print $3}')" = slow ]
	vm "${VMS[0]}" "dd if=/dev/urandom of=$mt/hot/h1.bin bs=1M count=220 status=none && sync -f $mt"
	[ "$(vm "${VMS[2]}" "tess file pool $mt/hot/h1.bin" | awk '{print $3}')" = fast ]
	sleep 2
	vm "${VMS[1]}" "dd if=/dev/urandom of=$mt/hot/h2.bin bs=1M count=8 status=none && sync"
	[ "$(vm "${VMS[0]}" "tess file pool $mt/hot/h2.bin" | awk '{print $3}')" = slow ]

	# Fill system pool data until ENOSPC; verify metadata reserve still lets new files & dirs succeed on slow!
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'sys' SET POOL 'system'\" >/tmp/tpol && tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[0]}" "dd if=/dev/zero of=$mt/sysfill bs=1M count=500 status=none 2>/dev/null || true; sync -f $mt"
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'slow' SET POOL 'slow'\" >/tmp/tpol && tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[2]}" "mkdir -p $mt/after_full && for i in \$(seq 25); do dd if=/dev/urandom of=$mt/after_full/f\$i bs=64K count=2 status=none; done && sync -f $mt"
	[ "$(vm "${VMS[1]}" "ls $mt/after_full | wc -l")" = 25 ]
	vm "${VMS[0]}" "rm -rf $mt/sysfill $mt/outside.bin $mt/hot/h1.bin $mt/hot/h2.bin $mt/after_full && sleep 3 && sync -f $mt"

	log "M2: FAST_TIER_RANGE split, full-fast-pool overflow without ENOSPC, and set-fast-range"
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'strm' SET POOL 'slow' FAST_TIER_RANGE(512 KiB) WHERE NAME LIKE '%.strm'\" >/tmp/tpol && tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[0]}" "dd if=/dev/urandom of=$mt/s1.strm bs=64K count=24 status=none && sync -f $mt"
	sha_s1=$(vm "${VMS[0]}" "sha256sum <$mt/s1.strm")
	vm "${VMS[1]}" "tess file pool $mt/s1.strm" | tee "$LOGS/tier.s1"
	grep -q 'fast-range 512.0 KiB' "$LOGS/tier.s1"
	# Logical block 0 on disk 2 (fast), logical block 16 on disk 3 (slow).
	[ "$(vm "${VMS[1]}" "filefrag -v -b65536 $mt/s1.strm | awk '/^[[:space:]]*[0-9]+:/ {gsub(/\\.\\.|:/, \" \"); if (\$2 <= 0 && 0 <= \$3) {print int(\$4 / 4294967296); exit}}'")" = 2 ]
	[ "$(vm "${VMS[1]}" "filefrag -v -b65536 $mt/s1.strm | awk '/^[[:space:]]*[0-9]+:/ {gsub(/\\.\\.|:/, \" \"); if (\$2 <= 16 && 16 <= \$3) {print int(\$4 / 4294967296); exit}}'")" = 3 ]

	# Exhaust fast pool, then write s2.strm: spills cleanly to slow with ill-placed instead of ENOSPC!
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'fillfast' SET POOL 'fast'\" >/tmp/tpol && tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[1]}" "dd if=/dev/zero of=$mt/fastfill bs=1M count=520 status=none 2>/dev/null || true; sync -f $mt"
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'strm' SET POOL 'slow' FAST_TIER_RANGE(512 KiB) WHERE NAME LIKE '%.strm'\" >/tmp/tpol && tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[2]}" "dd if=/dev/urandom of=$mt/s2.strm bs=64K count=24 status=none && sync -f $mt"
	sha_s2=$(vm "${VMS[2]}" "sha256sum <$mt/s2.strm")
	vm "${VMS[0]}" "tess file pool $mt/s2.strm" | tee "$LOGS/tier.s2_spilled"
	grep -q 'ill-placed' "$LOGS/tier.s2_spilled"
	vm "${VMS[1]}" "rm -f $mt/fastfill && sleep 3 && sync -f $mt"
	vm "${VMS[0]}" "tess file set-fast-range $mt/s2.strm 1M" | tee "$LOGS/tier.s2_retier"
	! vm "${VMS[1]}" "tess file pool $mt/s2.strm" | grep -q 'ill-placed'
	[ "$(vm "${VMS[0]}" "echo 3 >/proc/sys/vm/drop_caches; sha256sum <$mt/s1.strm")" = "$sha_s1" ]
	[ "$(vm "${VMS[1]}" "echo 3 >/proc/sys/vm/drop_caches; sha256sum <$mt/s2.strm")" = "$sha_s2" ]
	vm "${VMS[0]}" "rm -f $mt/s1.strm $mt/s2.strm && sleep 3 && sync -f $mt"

	log "M3 & M4: THRESHOLD short-circuit, parallel ISCAN migration, and tesserad automatic watermark tiering"
	vm "$BUILD_VM" "cat >/tmp/tpol <<'POL'
RULE 'put_fast' SET POOL 'fast' LIMIT(95)
RULE 'put_slow' SET POOL 'slow'
RULE 'demote' MIGRATE FROM POOL 'fast' THRESHOLD(90, 20) TO POOL 'slow' WEIGHT(FILE_SIZE)
POL
tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[0]}" "for i in \$(seq 8); do dd if=/dev/urandom of=$mt/m\$i.bin bs=1M count=20 status=none; done && sync -f $mt"
	# 160 MiB / 512 MiB (~31%) < 90%: THRESHOLD short-circuits without migrating anything!
	[ -z "$(vm "${VMS[1]}" "tess policy run fstier $mt --workers 4")" ]
	[ "$(vm "${VMS[2]}" "tess file pool $mt/m1.bin" | awk '{print $3}')" = fast ]

	# Enable tesserad auto-policy (every 4s) and lower THRESHOLD to (25, 10) WITHOUT calling tess policy run!
	vm "$BUILD_VM" "cat >/tmp/tpol <<'POL'
RULE 'put_fast' SET POOL 'fast' LIMIT(95)
RULE 'put_slow' SET POOL 'slow'
RULE 'demote' MIGRATE FROM POOL 'fast' THRESHOLD(25, 10) TO POOL 'slow' WEIGHT(FILE_SIZE)
POL
tess policy set fstier /tmp/tpol && tess cluster set --auto-policy-secs 4"
	local auto_ok=0
	for _ in $(seq 15); do
		sleep 2
		if [ "$(vm "${VMS[0]}" "tess file pool $mt/m1.bin" | awk '{print $3}')" = slow ]; then
			auto_ok=1
			break
		fi
	done
	[ "$auto_ok" = 1 ] || { log "FAIL: tesserad auto-policy did not demote files on fast pool"; return 1; }
	vm "$BUILD_VM" "tess cluster set --auto-policy-secs 0"
	vm "${VMS[0]}" "rm -f $mt/m*.bin && sleep 3 && sync -f $mt"

	log "M5: FILE_HEAT uncached-read tracking + GROUP POOL bidirectional repack"
	vm "$BUILD_VM" "printf '%s\n' \"RULE 'f' SET POOL 'fast' WHERE NAME LIKE '%_fast.dat'\" \"RULE 's' SET POOL 'slow'\" >/tmp/tpol && tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[0]}" "dd if=/dev/urandom of=$mt/cold_fast.dat bs=1M count=180 status=none && dd if=/dev/urandom of=$mt/warm_fast.dat bs=1M count=180 status=none && dd if=/dev/urandom of=$mt/hot_slow.dat bs=1M count=180 status=none && sync -f $mt"
	for v in "${VMS[@]}"; do
		vm "$v" "echo 3 >/proc/sys/vm/drop_caches"
	done
	# Uncached read of warm_fast on VMS[0] (1 heat bump); cached re-read on VMS[0] must NOT bump again!
	vm "${VMS[0]}" "cat $mt/warm_fast.dat >/dev/null && cat $mt/warm_fast.dat >/dev/null && sync -f $mt"
	# Uncached reads of hot_slow on BOTH VMS[0] and VMS[1] (2 heat bumps -> hotter than warm_fast!).
	vm "${VMS[0]}" "cat $mt/hot_slow.dat >/dev/null && sync -f $mt"
	vm "${VMS[1]}" "cat $mt/hot_slow.dat >/dev/null && sync -f $mt"
	vm "${VMS[2]}" "tess file pool $mt/cold_fast.dat; tess file pool $mt/warm_fast.dat; tess file pool $mt/hot_slow.dat" | tee "$LOGS/tier.heat"
	! grep 'cold_fast.dat' "$LOGS/tier.heat" | grep -q 'heat'
	grep 'warm_fast.dat' "$LOGS/tier.heat" | grep -q 'heat'
	grep 'hot_slow.dat' "$LOGS/tier.heat" | grep -q 'heat'

	# GROUP POOL with fast LIMIT(75) (~384 MiB -> fits 2 x 180 MiB = 360 MiB, not 3 x 180 MiB = 540 MiB):
	# cold_fast.dat MUST demote to slow FIRST, and hot_slow.dat MUST promote to fast!
	vm "$BUILD_VM" "cat >/tmp/tpol <<'POL'
RULE 'grp' GROUP POOL 'tiers' IS 'fast' LIMIT(75) THEN 'slow'
RULE 'repack' MIGRATE FROM POOL 'tiers' TO POOL 'tiers' WEIGHT(FILE_HEAT) WHERE NAME LIKE '%.dat'
POL
tess policy set fstier /tmp/tpol"
	sleep 2
	vm "${VMS[0]}" "tess policy run fstier $mt --workers 4" | tee "$LOGS/tier.repack"
	[ "$(vm "${VMS[1]}" "tess file pool $mt/cold_fast.dat" | awk '{print $3}')" = slow ]
	[ "$(vm "${VMS[1]}" "tess file pool $mt/warm_fast.dat" | awk '{print $3}')" = fast ]
	[ "$(vm "${VMS[1]}" "tess file pool $mt/hot_slow.dat" | awk '{print $3}')" = fast ]

	log "M6: daemon-routed 'tess policy run <fs>' on FSM + cron-scheduled auto_repack"
	vm "${VMS[0]}" "tess file migrate $mt/warm_fast.dat --pool slow"
	[ "$(vm "${VMS[1]}" "tess file pool $mt/warm_fast.dat" | awk '{print $3}')" = slow ]
	vm "$BUILD_VM" "tess fs set-manager fstier ${VMS[2]}"
	vm "${VMS[0]}" "tess policy run fstier" | tee "$LOGS/tier.daemon_run"
	grep -q 'Done' "$LOGS/tier.daemon_run"
	vm "${VMS[0]}" "tess job list" | grep -q 'policy *done'
	[ "$(vm "${VMS[1]}" "tess file pool $mt/warm_fast.dat" | awk '{print $3}')" = fast ]

	vm "${VMS[0]}" "tess file migrate $mt/warm_fast.dat --pool slow"
	[ "$(vm "${VMS[1]}" "tess file pool $mt/warm_fast.dat" | awk '{print $3}')" = slow ]
	vm "$BUILD_VM" "tess cluster set --auto-repack '* * * * *'"
	local repack_ok=0
	for _ in $(seq 15); do
		sleep 1
		if [ "$(vm "${VMS[1]}" "tess file pool $mt/warm_fast.dat" | awk '{print $3}')" = fast ]; then
			repack_ok=1
			break
		fi
	done
	[ "$repack_ok" = 1 ] || { log "FAIL: auto_repack cron did not repack warm_fast.dat to fast"; return 1; }
	vm "$BUILD_VM" "tess cluster set --auto-repack ''"

	log "Online inode limit expansion (GPFS mmchfs --inode-limit)"
	vm "${VMS[0]}" "tess fs set-max-inodes fstier 64M"
	vm "${VMS[2]}" "touch $mt/after_ino_grow && [ \"\$(df --output=itotal $mt | tail -n1 | tr -d ' ')\" = 67108864 ]"

	for v in "${VMS[@]}"; do
		vm "$v" "umount $mt"
	done
	vm "${VMS[0]}" "tess fs fsck fstier" | tee "$LOGS/tier.fsck"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/tier.fsck"
	log "PASS: storage pools, placement and migration, restripe, disk removal"
}

# Rolling upgrade (§18.4, K.6): every node in turn unmounts, stops
# tesserad, unloads and reloads the module (the "new build") and rejoins
# while another node keeps appending; then the feature level is committed.
upgrade() {
	local m=/mnt/fs3 v w n=0 i
	fs3_up ${#VMS[@]}
	# This build's feature level (§18.4): every node runs it.
	local level
	level=$(sed -n 's/^pub const FEATURE_LEVEL: u32 = \([0-9]*\);/\1/p' "$ROOT/crates/tess-proto/src/lib.rs")
	vm "${VMS[0]}" "tess upgrade status" | tee "$LOGS/upgrade.status"
	for i in $(seq ${#VMS[@]}); do
		grep -Eq "^ +$i +[^ ]+ +[0-9.]+ +$level\$" "$LOGS/upgrade.status"
	done
	for v in "${VMS[@]}"; do
		# The writer runs on the next node.
		n=$((n + 1))
		w=${VMS[$((n % ${#VMS[@]}))]}
		log "rolling restart of $v while $w appends"
		vm "$w" "for i in \$(seq 400); do echo $v \$i >>$m/rolling-$n.log; sleep 0.05; done" &
		sleep 2
		vm "$v" "umount $m && systemctl stop tesserad && rmmod tessera && dmesg -C && systemctl start tesserad"
		work_trace "$v"
		local deadline=$((SECONDS + 60))
		until vm "$v" "tess fs mount fs3 $m" 2>/dev/null; do
			[ $SECONDS -lt $deadline ] || { log "FAIL: $v did not come back"; return 1; }
			sleep 2
		done
		wait
		[ "$(vm "$v" "wc -l <$m/rolling-$n.log")" = 400 ]
	done
	check >/dev/null
	vm "${VMS[1]}" "tess upgrade commit" | tee "$LOGS/upgrade.commit"
	grep -q "committed feature level $level" "$LOGS/upgrade.commit"
	for v in "${VMS[@]}"; do
		[ "$(vm "$v" "cat $m/rolling-*.log | wc -l")" = $((400 * ${#VMS[@]})) ]
		vm "$v" "umount $m"
	done
	vm "${VMS[2]}" "tess fs fsck fs3" | tee "$LOGS/upgrade.fsck"
	grep -q ' 0 problems, 0 repaired, 0 orphans' "$LOGS/upgrade.fsck"
	log "PASS: rolling restart of every node under load, feature level committed"
}

# Stress (M2): fsx on a private file and fsstress in a private directory
# on every node at once, over one file system, then a cross-node listing
# check and a remount. fsx and fsstress come from xfstests, built on the
# last VM (/root/xfstests) and copied to the others.
stress() {
	local m=/mnt/fs3 v i=1 src=${VMS[-1]}
	fs3_up ${#VMS[@]}
	vm "$src" "test -x /root/xfstests/ltp/fsx || { cd /root && git clone -q --depth 1 https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git xfstests && cd xfstests && make configure >/dev/null && ./configure >/dev/null && make -j4 -C lib >/dev/null && make -j4 -C ltp >/dev/null; }"
	for b in fsx fsstress; do
		ssh "$HOST" "incus file pull $src/root/xfstests/ltp/$b /tmp/tess-$b"
		for v in "${VMS[@]}"; do
			ssh "$HOST" "incus file push -q --mode 0755 /tmp/tess-$b $v/root/$b"
		done
	done
	log "fsx and fsstress on every node at once"
	for v in "${VMS[@]}"; do
		vm "$v" "mkdir -p $m/st$i && cd $m/st$i && /root/fsx -q -N ${FSX_OPS:-5000} -S $i -l 2000000 -o 200000 $m/st$i/fsx.f >/root/fsx.log 2>&1 && /root/fsstress -d $m/st$i/ss -n ${FSSTRESS_OPS:-2000} -p 2 -s $i >/root/fsstress.log 2>&1 || { tail -n 30 /root/fsx.log /root/fsstress.log; exit 1; }" &
		i=$((i + 1))
	done
	wait_all || { logs; return 1; }
	i=1
	for v in "${VMS[@]}"; do
		same tree $m/st$i >"$LOGS/stress.$i.tree"
		i=$((i + 1))
	done
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m && tess fs mount fs3 $m"
	done
	i=1
	for v in "${VMS[@]}"; do
		[ "$(same tree $m/st$i)" = "$(cat "$LOGS/stress.$i.tree")" ]
		i=$((i + 1))
	done
	for v in "${VMS[@]}"; do
		vm "$v" "umount $m"
	done
	vm "${VMS[0]}" "tess fs fsck fs3" | tee "$LOGS/stress.fsck"
	grep -q ' 0 problems' "$LOGS/stress.fsck"
	logs
	log "PASS: fsx and fsstress on ${#VMS[@]} nodes, consistent views, survived remount"
}

# Wait for every background job; fail if any failed.
wait_all() {
	local j rc=0
	for j in $(jobs -p); do
		wait "$j" || rc=1
	done
	return $rc
}

# The VM's serial console since its boot (kernel oopses, stack overflows,
# lockups that never reach its log files), before a restart wipes it.
save_console() {
	ssh "$HOST" "incus console $1 --show-log 2>/dev/null | tail -n 400" >"$LOGS/$1.console" 2>&1 || true
}

# Restart every VM (a clean start for a run), keeping each one's console
# from before in $LOGS/NAME.console.prev.
restart_vms() {
	local v
	for v in "${VMS[@]}"; do
		save_console "$v"
		mv -f "$LOGS/$v.console" "$LOGS/$v.console.prev" 2>/dev/null || true
		ssh "$HOST" "incus restart --force $v 2>/dev/null || incus start $v"
	done
	for v in "${VMS[@]}"; do
		until vm "$v" true 2>/dev/null; do sleep 2; done
	done
}

# Everything that explains a failed step, into $1 (default
# $LOGS/evidence), before a cleanup restarts the VMs: per VM its whole
# serial console, the tessera and fault lines of its kernel log, the
# daemon's log, the cluster's view and the stacks of tasks in tessera.
# Every command has a time limit: a VM may hang.
evidence() {
	local d=${1:-$LOGS/evidence} v
	mkdir -p "$d"
	for v in "${VMS[@]}"; do
		timeout 60 ssh "$HOST" "incus console $v --show-log 2>/dev/null" >"$d/$v.console" 2>&1 || true
		timeout 60 ssh "$HOST" "incus list $v -c ns -f csv" >"$d/$v.state" 2>&1 || true
		timeout 90 ssh -o BatchMode=yes "$HOST" incus exec "$v" -- bash -c "$(printf '%q' "
			uptime; echo
			dmesg | grep -aE 'tessera|BUG|Oops|blocked for|lockup|stack guard|Call Trace|RIP:|oom' | grep -v meta_trace | tail -n 3000
			echo; echo '### tesserad'; journalctl -u tesserad -b --no-pager -o short-monotonic | tail -n 400
			echo; echo '### cluster'; timeout 10 tess cluster status; timeout 10 tess node list; timeout 10 tess nsd list; timeout 10 tess fs list; timeout 10 tess job list
			echo; echo '### tasks in tessera'
			for t in /proc/[0-9]*/task/[0-9]*; do
				grep -q tess \$t/stack 2>/dev/null || continue
				echo \"-- \$(cat \$t/comm) \${t#/proc/} \$(cut -d' ' -f3 \$t/stat)\"; head -n 16 \$t/stack
			done 2>/dev/null | head -n 600")" >"$d/$v.txt" 2>&1 || true
	done
	log "evidence in $d"
}

logs() {
	local v
	for v in "${VMS[@]}"; do
		save_console "$v"
		vm "$v" "dmesg | grep tessera" >"$LOGS/$v.dmesg" || true
		vm "$v" "journalctl -u tesserad -b --no-pager -o cat" >"$LOGS/$v.tesserad" 2>&1 || true
	done
}

# An internal error (Rust panic) on one node (§15.6): that node stops
# Tessera and is declared failed, the others recover it and carry on,
# and the host itself keeps running. Restarts the VM afterwards.
panic_step() {
	local m=/mnt/fs3 last=${VMS[-1]} t0 deadline
	FS3_TS=$last fs3_up $((${#VMS[@]} - 1)) --lease-ms 5000 --failure-ms 8000 --ping-ms 500 --peer-timeout-ms 3000
	vm "$last" "mkdir -p $m/pa && for i in 1 2 3 4 5; do echo \$i >$m/pa/f\$i; done && sync -f $m/pa/f5"
	log "$last: injected internal error"
	# The writing task is the one that panics, and it never returns
	# (§15.6): detached, or this step would wait for it forever.
	vm "$last" "setsid sh -c 'echo tessera-panic >/sys/module/tessera/parameters/inject_panic' </dev/null >/dev/null 2>&1 &"
	t0=$SECONDS
	sleep 2
	vm "$last" "dmesg | grep -q 'internal error (Rust panic)'"
	# The host is fine: it runs commands, its other file systems work.
	vm "$last" "echo ok >/root/panic-alive && cat /root/panic-alive" | grep -q ok
	log "${VMS[0]} creates in the same directory (waits for recovery)"
	vm "${VMS[0]}" "echo survivor >$m/pa/survivor && sync -f $m/pa/survivor"
	log "survivors resumed after $((SECONDS - t0)) s (from the panic)"
	deadline=$((SECONDS + 60))
	until vm "${VMS[0]}" "tess node list" | grep "$last" | grep -q ' down '; do
		[ $SECONDS -lt $deadline ] || { log "FAIL: $last was not declared failed"; return 1; }
		sleep 1
	done
	vm "$last" "journalctl -u tesserad -b --no-pager -o cat | grep -q 'internal error: this node is declared failed'"
	for i in 1 2 3 4 5; do
		[ "$(vm "${VMS[1]}" "cat $m/pa/f$i")" = "$i" ]
	done
	for v in "${VMS[@]:0:${#VMS[@]}-1}"; do
		vm "$v" "umount $m"
	done
	logs
	log "$last: rebooting (the documented recovery)"
	ssh "$HOST" "incus restart --force $last"
	until vm "$last" true 2>/dev/null; do sleep 2; done
	log "PASS: an internal error stopped Tessera on $last only; the cluster recovered it"
}

# Run a test script with boto3 on VM $1: through uv where the VM has it,
# else in a virtualenv (the VMs' package databases go stale, so uv isn't
# installed from them: a database refresh alone would be a partial
# upgrade).
s3_py() {
	local v=$1
	shift
	vm "$v" "cd /root && if command -v uv >/dev/null; then py=\"uv run -q --with boto3[crt]\"; else py=/root/.s3venv/bin/python; fi
		env -u http_proxy -u https_proxy NO_PROXY='*' $S3ENV \$py $*"
}

# HTTP status of a GET of $2 from VM $1 (000: no connection).
http_code() {
	vm "$1" "curl -s --noproxy '*' -o /dev/null -m 5 -w '%{http_code}' $2 || true"
}

# Wait until GET $2 from VM $1 answers $3 (30 s).
wait_code() {
	local t=$((SECONDS + 30)) c
	while c=$(http_code "$1" "$2"); [ "$c" != "$3" ]; do
		[ $SECONDS -lt $t ] || { log "FAIL: $2 answers $c, not $3"; return 1; }
		sleep 1
	done
}

# The S3 gateway (§18a): every VM an S3 node over fs3. The boto3 checks
# (tests/vm/s3check.py) written through one node and read, listed and
# completed through the others, files and objects both ways, a second
# account refused, a bucket made and removed through S3, versions,
# tags, bucket policies with the anonymous account, lifecycle rules
# (days of 10 seconds); again through
# a TLS proxy, so boto3 sends aws-chunked bodies with trailing checksums;
# objects owned by the account; a node removed from the S3 nodes stops
# serving, a node without the file system answers 503; a multipart
# upload goes on through another node after one's tess-s3d is killed.
s3_step() {
	local v m=/mnt/fs3 keys ak sk ak2 sk2 eps="" e f ip0 ip1 ip2 last=${VMS[-1]}
	fs3_up ${#VMS[@]}
	for v in "${VMS[@]}"; do
		vm "$v" "command -v uv >/dev/null || [ -x /root/.s3venv/bin/python ] ||
			{ python3 -m venv /root/.s3venv && /root/.s3venv/bin/pip install -q 'boto3[crt]'; }"
		for f in s3check.py s3fail.py tlsproxy.py; do
			ssh "$HOST" "incus file push -q /dev/stdin $v/root/$f" <"$ROOT/tests/vm/$f"
		done
		# Lifecycle days of 10 s, applied every 5 s (§18a.12).
		vm "$v" "echo 'TESS_S3D_OPTS=\"--lifecycle-interval 5 --lifecycle-day 10\"' >/etc/default/tess-s3d; systemctl restart tess-s3d"
		eps="$eps http://$(vm_ip "$v"):6001"
	done
	ip0=$(vm_ip "${VMS[0]}")
	ip1=$(vm_ip "${VMS[1]}")
	ip2=$(vm_ip "$last")
	log "S3: every node an S3 node; accounts alice (uid 4321) and bob (uid 4322)"
	vm "$BUILD_VM" "tess s3 node add ${VMS[*]}"
	vm "${VMS[0]}" "mkdir -p $m/s3/bkt1 $m/s3/new && chown 4321:4321 $m/s3/bkt1 $m/s3/new"
	keys=$(vm "$BUILD_VM" "tess s3 account create alice --uid 4321 --gid 4321 --new-buckets-path $m/s3/new")
	ak=$(sed -n 's/^access key: //p' <<<"$keys")
	sk=$(sed -n 's/^secret key: //p' <<<"$keys")
	keys=$(vm "$BUILD_VM" "tess s3 account create bob --uid 4322 --gid 4322")
	ak2=$(sed -n 's/^access key: //p' <<<"$keys")
	sk2=$(sed -n 's/^secret key: //p' <<<"$keys")
	vm "$BUILD_VM" "tess s3 account create anon --uid 4323 --gid 4323 --anonymous"
	vm "$BUILD_VM" "tess s3 bucket create bkt1 --account alice --path $m/s3/bkt1"
	vm "$BUILD_VM" "tess s3 show; tess s3 account list; tess s3 bucket list" >"$LOGS/s3.config"
	# Every gateway serves and knows the account and the bucket.
	for e in $eps; do
		wait_code "${VMS[0]}" "--aws-sigv4 aws:amz:us-east-1:s3 --user $ak:$sk $e/bkt1?max-keys=1" 200
	done
	log "S3: boto3 checks, written through ${VMS[0]}, read through the others"
	s3_py "${VMS[0]}" "s3check.py --access $ak --secret $sk --bucket bkt1 --posix $m/s3/bkt1 --other $ak2:$sk2 --create s3new --anonymous --lifecycle 120 $eps" >"$LOGS/s3.check" 2>&1 ||
		{ tail -n 30 "$LOGS/s3.check"; log "FAIL: s3check, see $LOGS/s3.check"; return 1; }
	tail -n 1 "$LOGS/s3.check"
	log "S3: through a TLS proxy on $last (aws-chunked bodies with checksum trailers)"
	vm "$last" "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -keyout /root/s3key.pem -out /root/s3cert.pem 2>/dev/null
		systemctl stop tlsproxy 2>/dev/null; systemctl reset-failed tlsproxy 2>/dev/null
		systemd-run -q --unit=tlsproxy python3 /root/tlsproxy.py 6443 127.0.0.1:6001 /root/s3cert.pem /root/s3key.pem"
	sleep 1
	s3_py "$last" "s3check.py --insecure --prefix tls/ --access $ak --secret $sk --bucket bkt1 --posix $m/s3/bkt1 https://localhost:6443 http://$ip0:6001" >"$LOGS/s3.tls" 2>&1 ||
		{ tail -n 30 "$LOGS/s3.tls"; log "FAIL: s3check through TLS, see $LOGS/s3.tls"; return 1; }
	tail -n 1 "$LOGS/s3.tls"
	vm "$last" "systemctl stop tlsproxy"
	log "S3: objects belong to the account's uid and gid, on every node"
	vm "${VMS[0]}" "curl -sf --noproxy '*' --aws-sigv4 aws:amz:us-east-1:s3 --user $ak:$sk -T /etc/hostname http://$ip0:6001/bkt1/owned/by/alice"
	[ "$(vm "$last" "stat -c %u:%g $m/s3/bkt1/owned/by/alice $m/s3/bkt1/owned" | sort -u)" = 4321:4321 ]
	log "S3: a node removed from the S3 nodes stops serving; added back, serves again"
	vm "$BUILD_VM" "tess s3 node remove ${VMS[1]}"
	wait_code "${VMS[0]}" "http://$ip1:6001/" 000
	vm "$BUILD_VM" "tess s3 node add ${VMS[1]}"
	wait_code "${VMS[0]}" "http://$ip1:6001/" 403
	log "S3: a node without the file system mounted answers 503"
	vm "$last" "umount $m"
	[ "$(vm "${VMS[0]}" "curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 --user $ak:$sk http://$ip2:6001/bkt1/owned/by/alice")" = 503 ]
	vm "$last" "tess fs mount fs3 $m"
	log "S3: a multipart upload through ${VMS[0]}; ${VMS[1]}'s tess-s3d killed during a part; finished through $last"
	S3ENV="S3_ACCESS=$ak S3_SECRET=$sk S3_BUCKET=bkt1"
	s3_py "${VMS[0]}" "s3fail.py start http://$ip0:6001 /root/s3fail.json"
	s3_py "${VMS[0]}" "s3fail.py part http://$ip1:6001 /root/s3fail.json" &
	sleep 1.5
	vm "${VMS[1]}" "systemctl kill -s KILL tess-s3d"
	wait
	s3_py "${VMS[0]}" "s3fail.py finish http://$ip2:6001 /root/s3fail.json"
	S3ENV=
	# Restarted by its unit; nothing of the killed requests is visible.
	wait_code "${VMS[0]}" "http://$ip1:6001/" 403
	[ -z "$(vm "${VMS[1]}" "find $m/s3 -name '.tess-s3.tmp*'")" ]
	vm "${VMS[0]}" "curl -s --noproxy '*' localhost:9274/metrics" >"$LOGS/s3.metrics"
	grep -q '^tessera_s3_requests_total{op="PutObject",status="200"} [1-9]' "$LOGS/s3.metrics"
	log "PASS: S3 gateway on ${#VMS[@]} nodes: boto3 checks through every node and through TLS, POSIX both ways, accounts, node changes, a killed gateway"
}
S3ENV=

debug_check() {
	local v bad=0
	for v in "${VMS[@]}"; do
		if vm "$v" "dmesg | grep -E 'possible recursive locking|possible circular locking|inconsistent lock state|INFO: lockdep|BUG: KASAN|BUG: KCSAN|BUG: sleeping function called from invalid context|Voluntary context switch within RCU|suspicious RCU usage'"; then
			log "FAIL: debug kernel diagnostic detected on $v"
			bad=1
		fi
	done
	return "$bad"
}

debug_verify() {
	local v opt missing=0
	for v in "${VMS[@]}"; do
		for opt in CONFIG_PROVE_LOCKING CONFIG_KASAN CONFIG_KCSAN CONFIG_DEBUG_ATOMIC_SLEEP; do
			if ! vm "$v" "(zcat /proc/config.gz 2>/dev/null || cat /boot/config-\$(uname -r) 2>/dev/null) | grep -q '^${opt}=y'"; then
				log "NOTE: $v kernel missing ${opt}=y"
				missing=1
			fi
		done
	done
	if [ "$missing" -ne 0 ] && [ "${TESS_DEBUG_STRICT:-1}" = 1 ]; then
		log "FAIL: debug_verify requires PROVE_LOCKING/KASAN/KCSAN/DEBUG_ATOMIC_SLEEP on all VMs (set TESS_DEBUG_STRICT=0 to override)"
		return 1
	fi
	for step in cluster stress chaos; do
		"$0" "$step" || { log "FAIL: debug_verify step $step"; return 1; }
		debug_check || return 1
	done
	log "PASS: debug_verify (cluster, stress, chaos: 0 lockdep/KASAN/KCSAN/atomic-sleep diagnostics)"
}

mkdir -p "$LOGS"
case ${1:-all} in
deploy) deploy ;;
evidence) evidence "${2:-}" ;;
package) package_step ;;
restart) restart_vms ;;
work_check) work_check ;;
kbuild) kbuild ;;
debug_check) debug_check ;;
debug_verify) debug_verify ;;
up) up ;;
check) check ;;
check_header) check_header ;;
check_frames) check_frames ;;
tokcap) tokcap ;;
single) single ;;
cluster) cluster; work_check ;;
failover) failover; work_check ;;
slots) slots; work_check ;;
panic) panic_step ;;
chaos) chaos; work_check ;;
stress) stress; work_check ;;
upgrade) upgrade; work_check ;;
pools) pools; work_check ;;
copies) copies; work_check ;;
s3) s3_step ;;
pjdfstest) pjdfstest ;;
xfstests) xfstests ;;
down) down ;;
logs) logs ;;
all)
	# Each step in its own shell: `set -e` is off inside functions run as
	# part of an && list, so a failed check would not stop it.
	for step in deploy up check single cluster stress failover slots panic copies pools upgrade s3 chaos; do
		"$0" "$step" || { log "FAIL: step $step"; exit 1; }
	done
	;;
*)
	echo "usage: $0 {deploy|package|restart|up|check|single|cluster|stress|failover|slots|panic|copies|pools|upgrade|s3|chaos|pjdfstest|xfstests|down|logs|all}" >&2
	exit 2
	;;
esac
