#!/bin/bash
# Generate compile_commands.json for the kernel module's C files, so that
# clangd (editors, pi-lens) checks them with the right headers and flags on
# a machine without kernel headers.
#
# The module is built on the first VM (tests/vm/harness.sh kbuild): this
# copies that kernel's headers to target/kheaders/<release> once, takes the
# compile command Kbuild used for each object (.*.o.cmd in the VM's build
# tree) and rewrites the VM paths to local ones. Run it again after the
# VM's kernel changes or C files are added. GCC-only flags clang does not
# know are dropped by .clangd.
#
# Usage: kernel/scripts/compdb.sh   (from anywhere in the repository)
set -eu
cd "$(dirname "$0")/../.."
root=$(pwd)
host=${TESS_HOST:-root@10.4.0.5}
vmname=${TESS_BUILD_VM:-tessera-1}
src=${TESS_VM_SRC:-/root/tessera}.k

on_vm() {
	# ssh joins its arguments into one string: quote the command once
	# more, as tests/vm/harness.sh does.
	ssh -o BatchMode=yes "$host" incus exec "$vmname" -- sh -c "$(printf '%q' "$1")"
}

kver=$(on_vm 'uname -r')
kdir=/usr/lib/modules/$kver/build
local_k=$root/target/kheaders/$kver
if [ ! -d "$local_k/include" ]; then
	echo "copying the headers of $kver from $vmname to $local_k"
	mkdir -p "$local_k"
	on_vm "tar -C $kdir -cf - include arch/x86/include" | tar -C "$local_k" -xf -
fi

on_vm "test -f $src/kernel/.main.o.cmd" || {
	echo "no module build on $vmname: run tests/vm/harness.sh kbuild first" >&2
	exit 1
}
# "<dir>\t<command>" per C object.
on_vm "cd $src/kernel && find . -name '.*.o.cmd' | while read -r f; do
	sed -n 's/^savedcmd_[^ ]* := //p' \"\$f\" | head -n 1
done" | python3 -c '
import json, shlex, sys
kver, kdir, local_k, src, root = sys.argv[1:6]
out = []
for line in sys.stdin:
    line = line.strip()
    if not line.startswith(("gcc ", "clang ")):
        continue
    args = shlex.split(line.split(";")[0])
    c = [a for a in args if a.endswith(".c")]
    if not c:
        continue
    fix = lambda a: a.replace(kdir, local_k).replace(src, root)
    args = [fix(a) for a in args]
    # -Wp,-MMD,file: dependency output, not wanted from an editor.
    args = [a for a in args if not a.startswith("-Wp,-MMD")]
    out.append({
        "directory": root + "/kernel",
        "file": root + "/kernel/" + c[-1].lstrip("./"),
        "arguments": args,
    })
out.sort(key=lambda e: e["file"])
with open(root + "/compile_commands.json", "w") as f:
    json.dump(out, f, indent=1)
print(f"compile_commands.json: {len(out)} files, headers of {kver}")
' "$kver" "$kdir" "$local_k" "$src" "$root"
