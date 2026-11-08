#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# A CephFS cluster on three VMs beside the tessera ones, as a baseline for
# bench.sh (cases ceph1 and ceph3). Same shape as the tessera VMs: 4 CPUs,
# 4 GiB, a 40 GiB data disk each, the same per-VM limits (limits.sh), on
# the same bridge. Ubuntu 24.04 with its own Ceph packages (Squid),
# deployed by hand: a monitor, manager and metadata server on ceph-1, one
# BlueStore OSD per VM on its data disk, the kernel CephFS client.
#
#   tests/vm/ceph.sh create        VMs, packages, monitor, manager, MDS
#   tests/vm/ceph.sh reset         the cluster made again on the same VMs
#   tests/vm/ceph.sh osd [--fresh] VM...  an OSD on each VM's data disk
#                                  (--fresh: made again on a discarded disk)
#   tests/vm/ceph.sh fs NAME OSD.. a file system on those OSDs only
#                                  (pools of one copy), the others removed
#   tests/vm/ceph.sh mount NAME VM...  mounted on /mnt/bench
#   tests/vm/ceph.sh umount VM...
#   tests/vm/ceph.sh status
#   tests/vm/ceph.sh destroy       the VMs and their disks
set -euo pipefail

HOST=${TESS_HOST:-root@10.4.0.5}
if [ "$HOST" != local ]; then
	# The script runs again on the host: its settings go along (CEPH_SIZE
	# lost here made bench.sh's ceph3c2 pools one copy, not two).
	exec ssh -o BatchMode=yes "$HOST" "TESS_HOST=local CEPH_SIZE=${CEPH_SIZE:-1} CEPH_MIRROR=${CEPH_MIRROR:-} bash -s -- $*" <"$0"
fi

VMS=(ceph-1 ceph-2 ceph-3)
M=/mnt/bench
# The images: remote is too slow from the host: the TUNA mirror.
MIRROR=${CEPH_MIRROR:-https://mirrors.ustc.edu.cn/ubuntu}

log() { echo "== $*" >&2; }
vm() {
	local n=$1
	shift
	incus exec -T "$n" -- bash -c "$*" </dev/null
}
ip_of() { incus list "$1" -c 4 -f csv | grep -oE '^[0-9.]+' | head -n 1; }
data_disk() { printf '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_%s--data' "$(printf %s "$1" | sed 's/-/--/g')"; }

create() {
	local v ip1
	for v in "${VMS[@]}"; do
		if ! incus info "$v" >/dev/null 2>&1; then
			log "creating $v"
			incus init "${CEPH_IMAGE:-mirror-images:ubuntu/24.04/cloud}" "$v" --vm -c limits.cpu=4 -c limits.memory=4GiB \
				-c security.secureboot=false -n tessera-br -d root,size=20GiB
			# 4 KiB blocks, like the tessera VMs' (tests/vm/limits.sh disks).
			incus storage volume create default "$v-data" size=40GiB --type=block zfs.blocksize=4KiB
			incus storage volume attach default "$v-data" "$v"
			incus start "$v"
		fi
	done
	for v in "${VMS[@]}"; do
		until vm "$v" "systemctl is-system-running --wait >/dev/null 2>&1; test -n \"\$(hostname -I)\"" 2>/dev/null; do
			sleep 3
		done
	done
	for v in "${VMS[@]}"; do
		log "installing Ceph on $v"
		vm "$v" "sed -i 's|http://archive.ubuntu.com/ubuntu|$MIRROR|; s|http://security.ubuntu.com/ubuntu|$MIRROR|' /etc/apt/sources.list.d/ubuntu.sources
			export DEBIAN_FRONTEND=noninteractive
			apt-get -qq update && apt-get -qq install -y ceph-mon ceph-mgr ceph-osd ceph-mds ceph-common lvm2 fio python3 >/dev/null
			ceph --version" &
	done
	wait
	ip1=$(ip_of ceph-1)
	log "monitor, manager and MDS on ceph-1 ($ip1)"
	vm ceph-1 "set -e
		test -e /etc/ceph/ceph.conf && exit 0
		fsid=\$(uuidgen)
		cat >/etc/ceph/ceph.conf <<EOF
[global]
fsid = \$fsid
mon_initial_members = ceph-1
mon_host = $ip1
public_network = ${ip1%.*}.0/24
auth_cluster_required = cephx
auth_service_required = cephx
auth_client_required = cephx
osd_pool_default_size = 1
osd_pool_default_min_size = 1
mon_allow_pool_size_one = true
mon_allow_pool_delete = true
mon_warn_on_pool_no_redundancy = false
osd_crush_chooseleaf_type = 1
# 4 GiB VMs: monitor, manager, MDS and an OSD on ceph-1.
osd_memory_target = 1610612736
mds_cache_memory_limit = 1073741824
EOF
		ceph-authtool --create-keyring /tmp/mon.keyring --gen-key -n mon. --cap mon 'allow *'
		ceph-authtool --create-keyring /etc/ceph/ceph.client.admin.keyring --gen-key -n client.admin \
			--cap mon 'allow *' --cap osd 'allow *' --cap mds 'allow *' --cap mgr 'allow *'
		mkdir -p /var/lib/ceph/bootstrap-osd
		ceph-authtool --create-keyring /var/lib/ceph/bootstrap-osd/ceph.keyring --gen-key \
			-n client.bootstrap-osd --cap mon 'profile bootstrap-osd' --cap mgr 'allow r'
		ceph-authtool /tmp/mon.keyring --import-keyring /etc/ceph/ceph.client.admin.keyring
		ceph-authtool /tmp/mon.keyring --import-keyring /var/lib/ceph/bootstrap-osd/ceph.keyring
		chown ceph:ceph /tmp/mon.keyring
		monmaptool --create --add ceph-1 $ip1 --fsid \$fsid /tmp/monmap
		install -d -o ceph -g ceph /var/lib/ceph/mon/ceph-ceph-1
		sudo -u ceph ceph-mon --mkfs -i ceph-1 --monmap /tmp/monmap --keyring /tmp/mon.keyring
		systemctl enable --now ceph-mon@ceph-1
		sleep 3
		ceph mon enable-msgr2
		install -d -o ceph -g ceph /var/lib/ceph/mgr/ceph-ceph-1
		ceph auth get-or-create mgr.ceph-1 mon 'allow profile mgr' osd 'allow *' mds 'allow *' \
			>/var/lib/ceph/mgr/ceph-ceph-1/keyring
		install -d -o ceph -g ceph /var/lib/ceph/mds/ceph-ceph-1
		ceph auth get-or-create mds.ceph-1 mon 'profile mds' mgr 'profile mds' mds 'allow *' osd 'allow *' \
			>/var/lib/ceph/mds/ceph-ceph-1/keyring
		chown -R ceph:ceph /var/lib/ceph/mgr /var/lib/ceph/mds
		systemctl enable --now ceph-mgr@ceph-1 ceph-mds@ceph-1
		ceph config set global osd_pool_default_pg_autoscale_mode off"
	for v in ceph-2 ceph-3; do
		for f in /etc/ceph/ceph.conf /etc/ceph/ceph.client.admin.keyring /var/lib/ceph/bootstrap-osd/ceph.keyring; do
			vm ceph-1 "cat $f" | incus exec -T "$v" -- sh -c "mkdir -p $(dirname $f) && cat >$f"
		done
	done
	status
}

# daemons_up: the VMs booted and the monitor and manager running, the
# monitor answering. The ceph VMs are started for a bench
# (release-check.sh) and at that boot ceph-mon can exit at once, cleanly
# (status 0, nothing in its log: release15's bench, every OSD then
# timed out on RADOS), and a cleanly exited unit is not restarted.
daemons_up() {
	local v i
	for v in "${VMS[@]}"; do
		until vm "$v" "systemctl is-system-running --wait >/dev/null 2>&1; test -n \"\$(hostname -I)\"" 2>/dev/null; do
			sleep 3
		done
	done
	for i in 1 2 3; do
		vm ceph-1 "for u in ceph-mon@ceph-1 ceph-mgr@ceph-1; do
				systemctl is-active -q \$u || { systemctl reset-failed \$u; systemctl start \$u; }
			done
			timeout 60 ceph -s >/dev/null 2>&1" && return 0
		log "the monitor on ceph-1 does not answer (try $i)"
		vm ceph-1 "systemctl restart ceph-mon@ceph-1" || true
	done
	log "FAIL: no Ceph monitor"
	return 1
}

osd() {
	local v id o fresh=0
	[ "${1:-}" = --fresh ] && { fresh=1; shift; }
	daemons_up || return 1
	for v in "$@"; do
		log "OSD on $v"
		# --fresh: the OSD made again on a discarded disk, as a benchmark
		# case's disks start (bench.sh): what an earlier run left there
		# changes the speed of small writes on these zvols. It keeps its
		# id (osd.N on ceph-(N+1), as `create` made them and the cases
		# name them): destroyed, not purged, and made with --osd-id.
		if [ "$fresh" = 1 ]; then
			id=$((${v##*-} - 1))
			# Whatever OSD the disk holds goes (another id: purged).
			for o in $(vm "$v" "ceph-volume lvm list --format json 2>/dev/null" | python3 -c 'import json, sys; print(" ".join(json.load(sys.stdin)))'); do
				vm "$v" "systemctl stop ceph-osd@$o; true"
				[ "$o" = "$id" ] || vm ceph-1 "ceph osd down $o; ceph osd purge $o --yes-i-really-mean-it" >/dev/null 2>&1 || true
			done
			# The unit allows 3 starts in 30 min (a bench makes the
			# OSDs again for each case): reset the count. Each `lvm
			# create` enables a ceph-volume@lvm-ID-FSID unit that runs at
			# boot, and zap leaves it: disable those of the zapped OSD, or
			# they pile up (150 after a few benches) and all run at the
			# next boot, out of memory, which kills ceph-mgr.
			vm "$v" "systemctl stop ceph-osd@$id; systemctl reset-failed ceph-osd@$id; ceph-volume lvm zap --destroy $(data_disk "$v") >/dev/null 2>&1; blkdiscard -f $(data_disk "$v") 2>/dev/null
				systemctl disable -q \$(cd /etc/systemd/system/multi-user.target.wants && ls -d ceph-volume@lvm-* 2>/dev/null) 2>/dev/null; true"
			if vm ceph-1 "ceph osd ls" | grep -qx "$id"; then
				# Out before destroyed: a destroyed OSD still down and
				# in trips the Squid monitor's check_health assert
				# (num_down_in_osds <= num_in_osds), at every start.
				# `osd destroy` goes through ceph-mgr and waits for one
				# for ever: start it if it failed, and bound the wait.
				vm ceph-1 "systemctl is-active -q ceph-mgr@ceph-1 || { systemctl reset-failed ceph-mgr@ceph-1; systemctl start ceph-mgr@ceph-1; }"
				vm ceph-1 "ceph osd down $id >/dev/null 2>&1; ceph osd out $id >/dev/null 2>&1; timeout 300 ceph osd destroy $id --yes-i-really-mean-it >/dev/null"
				vm "$v" "ceph-volume lvm create --bluestore --osd-id $id --data $(data_disk "$v") >/dev/null"
				continue
			fi
		fi
		vm "$v" "set -e
			ceph-volume lvm list 2>/dev/null | grep -q 'osd id' && exit 0
			wipefs -qa $(data_disk "$v")
			ceph-volume lvm create --bluestore --data $(data_disk "$v") >/dev/null 2>&1 ||
				ceph-volume lvm create --bluestore --data $(data_disk "$v")"
	done
	vm ceph-1 "ceph osd tree"
}

# fs NAME OSD...: a file system whose pools use only those OSDs.
fs() {
	local name=$1
	shift
	local osds=("$@") rule=r-$name o
	# A client still mounting a file system removed here would hang.
	umnt "${VMS[@]}"
	vm ceph-1 "set -e
		for f in \$(ceph fs ls -f json | python3 -c 'import json,sys; print(\" \".join(f[\"name\"] for f in json.load(sys.stdin)))'); do
			ceph fs fail \$f >/dev/null; ceph fs rm \$f --yes-i-really-mean-it
		done
		for p in \$(ceph osd pool ls | grep -v '^\\.mgr\$'); do
			ceph osd pool rm \$p \$p --yes-i-really-really-mean-it
		done
		ceph osd pool set .mgr crush_rule replicated_rule
		# An MDS failed with its file system respawns and may never join
		# again (it did, right after a boot): start it afresh, standby.
		# Its unit allows 3 starts in 30 min (a bench runs ceph1, ceph3
		# and ceph3c2 in a row, each respawning it too): reset the count.
		systemctl reset-failed ceph-mds@ceph-1
		systemctl restart ceph-mds@ceph-1
		up=
		for i in \$(seq 60); do ceph mds stat | grep -q up:standby && up=1 && break; sleep 2; done
		[ -n \"\$up\" ] || { echo '== the MDS on ceph-1 did not come up standby' >&2; ceph -s >&2; exit 1; }
		ceph osd crush rm $name-root 2>/dev/null || true
		ceph osd crush add-bucket $name-root root
		$(for o in "${osds[@]}"; do
			h=$name-osd$o
			echo "ceph osd crush add-bucket $h host; ceph osd crush move $h root=$name-root; ceph osd crush set osd.$o 1.0 host=$h;"
		done)
		ceph osd crush rule rm $rule 2>/dev/null || true
		ceph osd crush rule create-replicated $rule $name-root host
		for p in $name-meta $name-data; do
			ceph osd pool create \$p 64 64 replicated $rule
			ceph osd pool set \$p size ${CEPH_SIZE:-1} --yes-i-really-mean-it
			ceph osd pool set \$p min_size 1
		done
		ceph fs new $name $name-meta $name-data
		up=
		for i in \$(seq 60); do ceph mds stat | grep -q up:active && up=1 && break; sleep 2; done
		[ -n \"\$up\" ] || { echo '== no MDS took $name up' >&2; ceph -s >&2; exit 1; }
		# The manager's pool (one PG, one copy) follows onto these OSDs:
		# under the default root no OSD is left. Its PG was on an OSD a
		# --fresh made again, so its data is gone and it would stay stale
		# for good (and the manager's ops on it slow): made again, empty.
		ceph osd pool set .mgr crush_rule $rule
		sleep 5
		for pg in \$(ceph pg ls-by-pool .mgr | awk 'NR > 1 && /stale|peering|unknown/ {print \$1}'); do
			ceph osd force-create-pg \$pg --yes-i-really-mean-it
		done
		for i in \$(seq 120); do
			{ ceph pg ls-by-pool .mgr; ceph pg ls-by-pool $name-meta; ceph pg ls-by-pool $name-data; } |
				grep -qE 'unknown|creating|peering|activating|stale' || break
			sleep 2
		done
		ceph -s"
}

# unlag start|stop: while a case runs, a PG laggy at two looks 15 s apart
# is re-peered. Release gate14: under host load one PG of cfs3-data went
# active+clean+laggy and stayed so; 16 writes to it were blocked 40 min
# (the bench's watchdog ended the run) until `ceph pg repeer` freed them
# at once. Laggy for a moment is normal and left alone. The loop ends
# with the stop file gone or after 3 h, so a killed bench leaves none.
unlag() {
	case $1 in
	start)
		vm ceph-1 "touch /run/tess-unlag; nohup bash -c '
			end=\$((\$(date +%s) + 10800)); prev=
			while [ -e /run/tess-unlag ] && [ \$(date +%s) -lt \$end ]; do
				now=\$(ceph pg dump pgs_brief 2>/dev/null | awk \"/laggy/ {print \\\$1}\")
				for pg in \$now; do
					if grep -qx \"\$pg\" <<<\"\$prev\"; then
						echo \"\$(date +%T) repeer \$pg\" >>/var/log/tess-unlag.log
						ceph pg repeer \$pg
					fi
				done
				prev=\$now
				sleep 15
			done' >/dev/null 2>&1 &"
		;;
	stop)
		vm ceph-1 "rm -f /run/tess-unlag; cat /var/log/tess-unlag.log 2>/dev/null; rm -f /var/log/tess-unlag.log" |
			sed 's/^/== ceph: /' >&2
		;;
	esac
}

# mount NAME VM...: a mount of another file system there first goes
# (release12: one left by a killed run, of a file system since removed,
# hung the mkdir for good); a mount that does not come up fails.
mnt() {
	local name=$1 v
	shift
	for v in "$@"; do
		grep -q "\.$name=/ $M ceph" <<<"$(vm "$v" "cat /proc/mounts")" && continue
		umnt "$v"
		vm "$v" "mkdir -p $M && timeout 120 mount -t ceph admin@.$name=/ $M"
	done
}

# umount VM...: also a mount whose file system is gone (forced: its
# requests can never be answered; else detached).
umnt() {
	local v
	for v in "$@"; do
		vm "$v" "grep -q ' $M ceph' /proc/mounts || exit 0
			timeout 60 umount -f $M 2>/dev/null || umount -l $M"
	done
}

status() {
	vm ceph-1 "ceph -s; ceph osd tree; ceph fs ls" || true
}

destroy() {
	local v
	for v in "${VMS[@]}"; do
		incus delete -f "$v" 2>/dev/null || true
		incus storage volume delete default "$v-data" 2>/dev/null || true
	done
}

# reset: the cluster made again on the same VMs (a monitor that will not
# start any more), its OSDs and file systems gone.
reset() {
	local v
	for v in "${VMS[@]}"; do
		log "clearing $v"
		vm "$v" "umount -l $M 2>/dev/null
			systemctl stop ceph.target 'ceph-*' 2>/dev/null
			systemctl reset-failed 'ceph-*' 2>/dev/null
			for u in \$(systemctl list-units --all --plain --no-legend 'ceph-volume@*' | cut -d' ' -f1); do systemctl disable \$u; done
			ceph-volume lvm zap --destroy $(data_disk "$v") >/dev/null 2>&1
			blkdiscard -f $(data_disk "$v") 2>/dev/null
			rm -rf /etc/ceph/ceph.conf /etc/ceph/*.keyring /var/lib/ceph/{mon,mgr,mds,osd,bootstrap-osd}/*
			true"
	done
	create
}

case ${1:-status} in
create) create ;;
reset) reset ;;
osd) shift; osd "$@" ;;
fs) shift; fs "$@" ;;
mount) shift; mnt "$@" ;;
umount) shift; umnt "$@" ;;
unlag) shift; unlag "$@" ;;
status) status ;;
destroy) destroy ;;
*) echo "usage: ceph.sh create|reset|osd|fs|mount|umount|unlag|status|destroy" >&2; exit 2 ;;
esac
