#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Per-VM resource limits on the VM host, so that the three test VMs behave
# like three machines with their own disk, network link and CPUs although
# they share one host (one ZFS pool, one page cache, one memory bus).
# Without them one VM gets the whole host (its "disk" reads come from the
# host's RAM at memory speed), and three VMs together cannot do more than
# that one: a scaling test measures the host, not tessera.
#
#   tests/vm/limits.sh apply    caps on (disk caps take effect at once;
#                               CPU pinning at the VMs' next restart)
#   tests/vm/limits.sh clear    caps off (pinning back to a CPU count)
#   tests/vm/limits.sh show     what is set
#   tests/vm/limits.sh check    measure one VM alone and all three at once
#                               on their scratch disks (wipes them): with the
#                               caps, each VM gets the same alone and together
#
# The disk caps are cgroup v2 io.max entries for each VM's data and scratch
# zvols (the VMs' QEMU processes run in incus.service): both bandwidth and
# IOPS, per direction. A VM's start re-attaches its zvols, which drops
# their entries: `apply` again after any restart (bench.sh does before
# every case).
#
# Defaults model a node with a good SATA SSD and a 10 GbE link; set them
# with LIMIT_RBPS, LIMIT_WBPS (bytes/s, K/M/G suffixes), LIMIT_RIOPS,
# LIMIT_WIOPS, LIMIT_NET (incus NIC limit, e.g. 10Gbit) and LIMIT_CPUS
# (one CPU set per VM, space separated).
set -euo pipefail

HOST=${TESS_HOST:-root@10.4.0.5}
if [ "$HOST" != local ]; then
	# Run on the host, with the same arguments and settings.
	exec ssh -o BatchMode=yes "$HOST" \
		"$(printf 'LIMIT_%s=%q ' RBPS "${LIMIT_RBPS:-}" WBPS "${LIMIT_WBPS:-}" \
			RIOPS "${LIMIT_RIOPS:-}" WIOPS "${LIMIT_WIOPS:-}" NET "${LIMIT_NET:-}") \
		LIMIT_CPUS=$(printf %q "${LIMIT_CPUS:-}") LIMIT_VMS=$(printf %q "${LIMIT_VMS:-}") \
		TESS_HOST=local bash -s -- $*" <"$0"
fi

# LIMIT_VMS: other VMs (the Ceph baseline's).
read -r -a VMS <<<"${LIMIT_VMS:-tessera-1 tessera-2 tessera-3}"
RBPS=${LIMIT_RBPS:-400M}
WBPS=${LIMIT_WBPS:-150M}
RIOPS=${LIMIT_RIOPS:-20000}
WIOPS=${LIMIT_WIOPS:-10000}
NET=${LIMIT_NET:-10Gbit}
# Four physical cores each, no hyperthread shared between VMs: node 0's
# CPUs are the even ones, cpu N and N+28 are siblings.
read -r -a CPUS <<<"${LIMIT_CPUS:-0,2,4,6 1,3,5,7 8,10,12,14}"
CG=/sys/fs/cgroup/system.slice/incus.service

bytes() {
	local v=${1^^}
	case $v in
	*K) echo $((${v%K} * 1024)) ;;
	*M) echo $((${v%M} * 1024 * 1024)) ;;
	*G) echo $((${v%G} * 1024 * 1024 * 1024)) ;;
	*) echo "$v" ;;
	esac
}

# The MAJ:MIN of each data and scratch zvol of VM $1.
devs() {
	local pool v
	pool=$(incus storage get default source)
	for v in data scratch; do
		local z=/dev/zvol/$pool/custom/default_$1-$v
		[ -e "$z" ] || continue
		cat "/sys/class/block/$(basename "$(readlink -f "$z")")/dev"
	done
}

# pinned VM CPUS: VM's QEMU has a thread pinned to each CPU of CPUS (its
# vCPUs; unpinned threads may run anywhere).
pinned() {
	local p t a n=0 want=",$2,"
	p=$(pgrep -f "qemu-system.* -name $1 " | head -n 1)
	[ -n "$p" ] || return 1
	for t in /proc/"$p"/task/*; do
		a=$(taskset -cp "${t##*/}" 2>/dev/null | awk '{print $NF}')
		case $a in *[,-]*) continue ;; esac
		case $want in *",$a,"*) n=$((n + 1)) ;; esac
	done
	[ "$n" -ge "$(echo "$2" | tr ',' '\n' | wc -l)" ]
}

apply() {
	local i v d
	[ -w "$CG/io.max" ] || { echo "no $CG/io.max" >&2; exit 1; }
	for i in "${!VMS[@]}"; do
		v=${VMS[i]}
		incus config device override "$v" eth0 >/dev/null 2>&1 || true
		incus config device set "$v" eth0 limits.ingress="$NET" limits.egress="$NET"
		if [ "$(incus config get "$v" limits.cpu)" != "${CPUS[i]}" ] ||
			! pinned "$v" "${CPUS[i]}"; then
			# A running VM takes a new pinning at its next start.
			echo "$v: pinning CPUs ${CPUS[i]} (restarting it)" >&2
			incus stop --force "$v" 2>/dev/null || true
			incus config set "$v" limits.cpu="${CPUS[i]}"
			incus start "$v"
			until incus exec -T "$v" -- true </dev/null 2>/dev/null; do sleep 2; done
		fi
		# After any restart: a VM's start re-attaches its disks, which
		# drops their io.max entries (so does every power cut, restart
		# or stop of a VM: apply again after one).
		for d in $(devs "$v"); do
			echo "$d rbps=$(bytes "$RBPS") wbps=$(bytes "$WBPS") riops=$RIOPS wiops=$WIOPS" >"$CG/io.max"
		done
	done
	show
}

clear_() {
	local v d
	for v in "${VMS[@]}"; do
		for d in $(devs "$v"); do
			echo "$d rbps=max wbps=max riops=max wiops=max" >"$CG/io.max"
		done
		incus config device unset "$v" eth0 limits.ingress 2>/dev/null || true
		incus config device unset "$v" eth0 limits.egress 2>/dev/null || true
		incus config unset "$v" limits.cpu 2>/dev/null || true
	done
	show
}

show() {
	local v
	echo "io.max ($CG):"
	sed 's/^/  /' "$CG/io.max"
	for v in "${VMS[@]}"; do
		local c
		c=$(incus config get "$v" limits.cpu --expanded 2>/dev/null || incus config get "$v" limits.cpu)
		pinned "$v" "$c" && c="$c (pinned)"
		echo "$v: disks $(devs "$v" | tr '\n' ' ')cpu $c" \
			"net in $(incus config device get "$v" eth0 limits.ingress 2>/dev/null || echo -) out $(incus config device get "$v" eth0 limits.egress 2>/dev/null || echo -)"
	done
}

# fio on VM $1's scratch disk: test $2 (read, write, randread); MiB/s IOPS.
vfio() {
	local dev
	dev=/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_$(printf %s "$1" | sed 's/-/--/g')--scratch
	case $2 in
	read) a="--rw=read --bs=1M --iodepth=16" ;;
	write) a="--rw=write --bs=1M --iodepth=16" ;;
	randread) a="--rw=randread --bs=4k --iodepth=32" ;;
	esac
	incus exec -T "$1" -- fio --name=c --filename="$dev" --direct=1 --ioengine=libaio $a \
		--size=4G --runtime=15 --time_based --output-format=json </dev/null 2>/dev/null |
		python3 -c 'import json,sys; j=json.load(sys.stdin)["jobs"][0]; r=j["read"]; w=j["write"]
print(f"{(r["bw_bytes"]+w["bw_bytes"])/2**20:.0f} MiB/s {r["iops"]+w["iops"]:.0f} IOPS")'
}

check() {
	local t v
	for t in write read randread; do
		echo "$t: alone: ${VMS[0]} $(vfio "${VMS[0]}" $t)"
		echo -n "$t: together:"
		for v in "${VMS[@]}"; do
			vfio "$v" $t >"/tmp/limits.$v" &
		done
		wait
		for v in "${VMS[@]}"; do echo -n " $v $(cat "/tmp/limits.$v");"; done
		echo
	done
}

case ${1:-show} in
apply) apply ;;
clear) clear_ ;;
show) show ;;
check) check ;;
*) echo "usage: limits.sh apply|clear|show|check" >&2; exit 2 ;;
esac
