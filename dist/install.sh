#!/bin/sh
# Install a Tessera build on this node: binaries, kernel module, systemd
# unit. Run from a directory holding tessera.ko, tess, tesserad,
# tess-tools and tesserad.service (the layout `make dist` produces).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
kver=${KVER:-$(uname -r)}
install -m 755 "$here/tess" "$here/tesserad" "$here/tess-tools" /usr/local/bin/
install -d "/lib/modules/$kver/extra"
install -m 644 "$here/tessera.ko" "/lib/modules/$kver/extra/tessera.ko"
depmod -a "$kver"
install -m 644 "$here/tesserad.service" /etc/systemd/system/tesserad.service
systemctl daemon-reload
echo "installed; start with: systemctl enable --now tesserad"
