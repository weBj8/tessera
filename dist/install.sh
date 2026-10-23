#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install a Tessera build on this node: binaries, kernel module and service.
# Run from a directory holding tessera.ko, tess, tesserad, tess-tools,
# tesserad.service and tesserad.openrc (the VM harness's deploy layout).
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
install -m 755 "$here/tess" "$here/tesserad" "$here/tess-tools" /usr/local/bin/
install -d "/lib/modules/$kver/extra"
install -m 644 "$here/tessera.ko" "/lib/modules/$kver/extra/tessera.ko"
depmod -a "$kver"
if [ "$init" = systemd ]; then
	install -m 644 "$here/tesserad.service" /etc/systemd/system/tesserad.service
	systemctl daemon-reload
	echo "installed; start with: systemctl enable --now tesserad"
else
	install -m 755 "$here/tesserad.openrc" /etc/init.d/tesserad
	echo "installed; start with: rc-update add tesserad default && rc-service tesserad start"
fi
