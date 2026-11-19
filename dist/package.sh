#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build Tessera's release source tarball: the workspace at HEAD (git
# archive, so only committed files), its crates vendored for an offline
# build, and the DKMS configuration with the version filled in.
#
#   dist/package.sh [OUTDIR]     -> OUTDIR/tessera-VERSION.tar.gz (target/dist)
#
# dist/arch/PKGBUILD builds the packages from it (makepkg): `tessera`
# (tess, tesserad, tess-tools, tess-s3d, the systemd units) and `tessera-dkms` (the
# module, built by DKMS for every installed kernel).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/target/dist}
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
name=tessera-$ver
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out" "$tmp/$name"
git -C "$root" archive HEAD | tar -C "$tmp/$name" -xf -
# Crates for an offline build (cargo --offline uses vendor/ through
# .cargo/config.toml), with those the module's build-std needs: the
# standard library's, from this toolchain's rust-src (the target builds
# with the same toolchain version).
lib=$(rustc --print sysroot)/lib/rustlib/src/rust/library/Cargo.toml
[ -f "$lib" ] || { echo "rust-src missing: rustup component add rust-src" >&2; exit 1; }
(cd "$tmp/$name" && RUSTC_BOOTSTRAP=1 cargo vendor --quiet --locked --sync "$lib" vendor >/dev/null)
rustc --version >"$tmp/$name/RUST-TOOLCHAIN"
mkdir -p "$tmp/$name/.cargo"
cat >"$tmp/$name/.cargo/config.toml" <<'CFG'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
CFG
sed "s/@VERSION@/$ver/" "$root/dist/dkms.conf" >"$tmp/$name/dkms.conf"
# The commit packaged (installed with the sources: checked after install).
git -C "$root" rev-parse --short HEAD >"$tmp/$name/REVISION"
tar -C "$tmp" -czf "$out/$name.tar.gz" "$name"
sha256sum "$out/$name.tar.gz" | cut -d' ' -f1 >"$out/$name.tar.gz.sha256"
echo "$out/$name.tar.gz"
