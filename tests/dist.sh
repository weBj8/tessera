#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# shellcheck source-path=SCRIPTDIR
# Run without root or OpenRC; every destination and external side effect is isolated.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /var/tmp/tessera-dist.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
DEST=$work/root
COMMANDS=$work/commands
REAL_INSTALL=$(command -v install)
export DEST COMMANDS REAL_INSTALL
mkdir -p "$work/dist" "$work/bin"
cp "$root/dist/tesserad.service" "$root/dist/tesserad.openrc" "$work/dist/"
# Relocate only host paths, so init detection still uses real directory tests.
sed "s|/run/|$DEST/run/|g; s|/usr/local/|$DEST/usr/local/|g; s|/lib/modules/|$DEST/lib/modules/|g; s|/etc/|$DEST/etc/|g" \
	"$root/dist/install.sh" >"$work/dist/install.sh"
for file in tess tesserad tess-tools tessera.ko; do
	printf 'test payload: %s\n' "$file" >"$work/dist/$file"
done
cat >"$work/bin/stub" <<'SH'
#!/bin/sh
set -eu
cmd=${0##*/}
{ printf '%s' "$cmd"; printf ' %s' "$@"; printf '\n'; } >>"$COMMANDS"
[ "${FAIL_COMMAND:-}" != "$cmd" ] || exit 23
if [ "$cmd" = install ]; then
	for dest do :; done
	case $dest in
		"$DEST/"*) exec "$REAL_INSTALL" "$@" ;;
		*) echo "unsafe install destination: $dest" >&2; exit 99 ;;
	esac
fi
SH
chmod +x "$work/bin/stub"
for cmd in install depmod systemctl rc-service rc-update modprobe checkpath; do
	ln -s stub "$work/bin/$cmd"
done
PATH=$work/bin:$PATH
KVER=test-kernel
FAIL_COMMAND=
export PATH KVER FAIL_COMMAND
fail() { echo "FAIL: $*" >&2; exit 1; }
reset() {
	rm -rf "$DEST"
	mkdir -p "$DEST/usr/local/bin" "$DEST/lib/modules" "$DEST/etc/init.d" \
		"$DEST/etc/systemd/system" "$DEST/etc/conf.d" "$DEST/etc/default" "$DEST/run"
	printf 'TESSERAD_OPTS="--metrics-port 0"\n' >"$work/conf"
	cp "$work/conf" "$DEST/etc/conf.d/tesserad"
	cp "$work/conf" "$DEST/etc/default/tesserad"
	: >"$COMMANDS"
}
run_install() { sh "$work/dist/install.sh" >"$work/output" 2>&1; }

# OpenRC wins over an installed but inactive systemctl.
reset
mkdir "$DEST/run/openrc"
run_install || fail 'OpenRC install failed'
[ -x "$DEST/etc/init.d/tesserad" ] || fail 'OpenRC init script not installed executable'
cmp "$work/dist/tesserad.openrc" "$DEST/etc/init.d/tesserad" || fail 'wrong OpenRC service'
for file in tess tesserad tess-tools; do
	[ -x "$DEST/usr/local/bin/$file" ] || fail "$file not installed executable"
	cmp "$work/dist/$file" "$DEST/usr/local/bin/$file" || fail "wrong $file payload"
done
cmp "$work/dist/tessera.ko" "$DEST/lib/modules/$KVER/extra/tessera.ko" || fail 'wrong module'
grep -Fx 'depmod -a test-kernel' "$COMMANDS" >/dev/null || fail 'depmod not run'
[ ! -e "$DEST/etc/systemd/system/tesserad.service" ] || fail 'inactive systemd selected'
if grep -Eq '^(systemctl|rc-service|rc-update) ' "$COMMANDS"; then fail 'unexpected service operation'; fi
grep -F 'rc-update add tesserad default && rc-service tesserad start' "$work/output" >/dev/null || fail 'wrong OpenRC hint'
cmp "$work/conf" "$DEST/etc/conf.d/tesserad" || fail 'OpenRC config overwritten'

# Active systemd wins even when OpenRC runtime and tools coexist.
reset
mkdir -p "$DEST/run/systemd/system" "$DEST/run/openrc"
run_install || fail 'systemd install failed'
cmp "$work/dist/tesserad.service" "$DEST/etc/systemd/system/tesserad.service" || fail 'wrong systemd unit'
grep -Fx 'systemctl daemon-reload' "$COMMANDS" >/dev/null || fail 'systemd not reloaded'
[ ! -e "$DEST/etc/init.d/tesserad" ] || fail 'OpenRC selected over active systemd'
grep -F 'systemctl enable --now tesserad' "$work/output" >/dev/null || fail 'wrong systemd hint'
cmp "$work/conf" "$DEST/etc/default/tesserad" || fail 'systemd config overwritten'

# Neither runtime: refuse before installing anything, despite both sets of tools.
reset
if run_install; then fail 'unsupported init accepted'; fi
[ ! -s "$COMMANDS" ] || fail 'unsupported init caused writes'
grep -i 'unsupported init' "$work/output" >/dev/null || fail 'missing unsupported-init error'

# Every external install/reload failure must reach the caller without a success hint.
for FAIL_COMMAND in install depmod systemctl; do
	reset
	mkdir -p "$DEST/run/systemd/system"
	status=0
	run_install || status=$?
	[ "$status" -eq 23 ] || fail "$FAIL_COMMAND failure lost (status $status)"
	if grep -q 'installed; start with:' "$work/output"; then fail 'false success hint'; fi
done
FAIL_COMMAND=

# Execute the service's hooks with inert commands, never openrc-run itself.
(
	TESSERAD_OPTS='--metrics-port 0'
	# shellcheck source=../dist/tesserad.openrc
	. "$work/dist/tesserad.openrc"
	[ "$command" = /usr/local/bin/tesserad ] || fail 'wrong daemon'
	[ "$command_args" = "$TESSERAD_OPTS" ] || fail 'daemon options lost'
	[ "$supervisor" = supervise-daemon ] || fail 'daemon not supervised'
	[ "$command_user" = root:root ] || fail 'daemon not root'
	[ "$respawn_delay" = 2 ] || fail 'wrong restart delay'
	[ "$rc_ulimit" = '-n 65536' ] || fail 'wrong FD limit'
	need() { [ "$*" = net ] || fail 'wrong network dependency'; }
	depend
	: >"$COMMANDS"
	FAIL_COMMAND=modprobe
	status=0
	start_pre || status=$?
	[ "$status" -eq 23 ] || fail 'modprobe failure ignored'
	[ "$(wc -l <"$COMMANDS")" -eq 1 ] || fail 'pre-start continued after modprobe failure'
	: >"$COMMANDS"
	FAIL_COMMAND=checkpath
	status=0
	start_pre || status=$?
	[ "$status" -eq 23 ] || fail 'directory failure ignored'
	[ "$(wc -l <"$COMMANDS")" -eq 2 ] || fail 'pre-start continued after directory failure'
	FAIL_COMMAND=
	start_pre || fail 'pre-start failed'
)
echo 'PASS: init selection, installation, config preservation and failure propagation'
