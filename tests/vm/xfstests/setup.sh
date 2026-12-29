#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Prepare an xfstests checkout (/root/xfstests) for FSTYP=tessera; run in
# the VM by `harness.sh xfstests`. Idempotent.
#
# tessera mount sources are file system names, like the virtiofs mount
# tags: xfstests learns to accept them, and otherwise treats tessera as a
# local file system (real mkfs and fsck through the helpers above).
set -euo pipefail
X=/root/xfstests
cd "$X"
git checkout -- common/config common/rc
# Plain-string mount sources (common/config) and the TEST/SCRATCH checks
# of _require_test/_require_scratch (common/rc).
sed -i 's/^\t9p|fuse|tmpfs|virtiofs|afs)$/\t9p|fuse|tmpfs|virtiofs|afs|tessera)/' common/config
sed -i 's/^\t9p|fuse|virtiofs)$/\t9p|fuse|virtiofs|tessera)/' common/rc
grep -q 'virtiofs|afs|tessera)' common/config
[ "$(grep -c '^	9p|fuse|virtiofs|tessera)$' common/rc)" -ge 2 ]
# _scratch_mkfs_sized: tessera takes the size per disk (`--size`).
if ! grep -q '^	tessera) # sized$' common/rc; then
	perl -0pi -e 's|(\tbcachefs\)\n\t\t\$MKFS_BCACHEFS_PROG \$MKFS_OPTIONS --fs_size)|\ttessera) # sized\n\t\t\${MKFS_PROG} -t \$FSTYP --size \$fssize \$SCRATCH_DEV\n\t\t;;\n$1|' common/rc
	grep -q '^	tessera) # sized$' common/rc
fi
# _scratch_unmount / _test_unmount: tessera mount sources are plain names,
# not block device paths, so umount must target the mountpoint (as btrfs/tmpfs).
if ! grep -q '^	btrfs|tessera)$' common/rc; then
	perl -0pi -e 's#(_scratch_unmount\(\)\n\{\n\tcase "\$FSTYP" in\n\toverlay\)\n\t\t_overlay_scratch_unmount\n\t\t;;\n)\tbtrfs\)#${1}\tbtrfs|tessera)#' common/rc
	grep -q '^	btrfs|tessera)$' common/rc
fi
if ! grep -q '"\$FSTYP" == "tessera"' common/rc; then
	perl -0pi -e 's|(if \[ "\$FSTYP" == "overlay" \]; then\n\t\t_overlay_test_unmount\n)(\telse\n\t\t_unmount \$TEST_DEV)|$1\telif [ "\$FSTYP" == "tessera" ]; then\n\t\t_unmount \$TEST_DIR\n$2|' common/rc
	grep -q '"\$FSTYP" == "tessera"' common/rc
fi
# locktest: newer glibc defines F_GETDELEG without struct delegation,
# which locktest.c only declares when F_GETDELEG is missing.
if ! grep -q '^#if 1 /\* tessera \*/$' src/locktest.c; then
	perl -0pi -e 's|(#define F_SETDELEG\t\(1024 \+ 16\)\n)|$1#endif\n#if 1 /* tessera */\n|' src/locktest.c
	grep -q '^#if 1 /\* tessera \*/$' src/locktest.c
fi
test -x src/locktest || make -C src locktest >/dev/null
install -m 0755 /root/xt/mkfs.tessera /root/xt/fsck.tessera /root/xt/mount.tessera /usr/bin/
mkdir -p /etc/tessera /mnt/test /mnt/scratch
# This VM's file systems and NSDs: names are cluster-wide, so each VM
# running xfstests (argument: its index) has its own.
i=${1:-1}
# The scratch file system uses 10 GiB of its disk (`size=`): tests that
# fill it (fallocate to ENOSPC: generic/103, 213) take time in proportion.
printf 'xtest%s xd%s\nxscratch%s xs%s size=10G\n' "$i" "$i" "$i" "$i" >/etc/tessera/xfstests.map
cat >"$X/local.config" <<CFG
export FSTYP=tessera
export TEST_DEV=xtest$i
export TEST_DIR=/mnt/test
export SCRATCH_DEV=xscratch$i
export SCRATCH_MNT=/mnt/scratch
CFG
# Users some tests switch to.
for u in fsgqa fsgqa2 123456-fsgqa; do
	id "$u" >/dev/null 2>&1 || useradd -m "$u"
done
getent group fsgqa >/dev/null || groupadd fsgqa
