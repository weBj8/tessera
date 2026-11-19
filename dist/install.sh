#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install a Tessera build on this node: binaries, kernel module and service.
# Run from a directory holding tessera.ko, tess, tesserad, tess-tools,
# tess-s3d and their services (tesserad.service, tess-s3d.service,
# tesserad.openrc, tess-s3d.openrc: the VM harness's deploy layout).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
if [ -d /run/systemd/system ]; then
	init=systemd
elif [ -d /run/openrc ]; then
	init=openrc
else
	echo "unsupported init: expected active systemd or OpenRC" >&2
	exit 1
fi
kver=${KVER:-$(uname -r)}
install -m 755 "$here/tess" "$here/tesserad" "$here/tess-tools" "$here/tess-s3d" /usr/local/bin/
install -d "/lib/modules/$kver/extra"
install -m 644 "$here/tessera.ko" "/lib/modules/$kver/extra/tessera.ko"
depmod -a "$kver"
if [ "$init" = systemd ]; then
	install -m 644 "$here/tesserad.service" "$here/tess-s3d.service" /etc/systemd/system/
	systemctl daemon-reload
	echo "installed; start with: systemctl enable --now tesserad (and tess-s3d on S3 nodes)"
else
	install -m 755 "$here/tesserad.openrc" /etc/init.d/tesserad
	install -m 755 "$here/tess-s3d.openrc" /etc/init.d/tess-s3d
	echo "installed; start with: rc-update add tesserad default && rc-service tesserad start (and tess-s3d on S3 nodes)"
fi
