# Developing Tessera

How the code is organized, how to build and test it, and the conventions and
pitfalls that aren't obvious from the code. The design itself is in
[tessera-architecture.md](tessera-architecture.md); section numbers (§) in
code comments refer to it. Change the architecture first when the design
changes, then the code.

## Workspace

| Crate | Depends on | Notes |
| --- | --- | --- |
| `tess-format` | | On-disk structures, encode/decode, CRC32C, validation. `no_std`, no alloc in the decoders. Golden vectors in `tests/vectors`. |
| `tess-wire-derive` | | `#[derive(Wire)]` for wire messages. |
| `tess-proto` | format, wire-derive | Kernel wire protocol: frames, message catalog, the genetlink control messages (`ctl`), the transport MAC (`auth`, keyed BLAKE2s). `no_std` + alloc. |
| `tess-core` | format, proto | Everything the module decides, as pure state machines: transport and membership (`net`, `svc`), tokens (`tok`: client and server; `revoke`: `Range`, `Flock` and `Open` revokes; `retry`: which errors pass), the life of a mount (`mount`), the copy a scrub repairs from (`scrub`), POSIX locks (`plock`), allocation manager (`allocmgr`), sharded locking (`sync`), timing policy (`timing`), the file system (`fs/`: `ops`, `opctx`, `bmap`, `alloc`, `jnl`, `missed`, `dir`, `names`, `xattr`, `quota`, `fileset`, `snap`, `fsck`, `mkfs`, `cache`, `geo`), policy (`policy`). `no_std` + alloc: no I/O, no clocks except where passed in. |
| `tess-raft` | proto, wire-derive | Sans-I/O Raft for the configuration store. `no_std` + alloc. |
| `tess-kabi` | core, format, proto | The `extern "C"` functions the module's C code calls (§1.5). The only crate allowed `unsafe`. `kernel/include/tess_kabi.h` is generated from it. |
| `tesserad` | core, format, proto, raft, cli, wire-derive | The daemon (library + binary): `daemon` (event loop, Raft, module pushes, jobs, durable ops), `store` (durable Raft state), `config` (the configuration document and its checks), `s3` (S3 config types and CAS), `policy_run` (policy scan/migrate/delete runner), `disk` (NSD labelling), `genl` (generic netlink to the module), `metrics`, `key` (cluster and X25519 node keys), `api`/`proto` (the `tess` socket and the admin protocol). |
| `tess-cli` | core, format, proto, tesserad | `tess`. Talks to the local `tesserad`; mount-local commands talk to the module through genetlink or ioctls on the mount. |
| `tess-tools` | core, format | Offline tools over block devices or image files (`label`, `mkfs`, `dump`, `fsck`, `quota`). Run the same `tess-core` code as the module, with user-space I/O. |
| `tess-s3` | format | The S3 protocol without I/O (§18a): routing, Signature Versions 4 and 2, `aws-chunked` bodies, checksums, keys, the `user.s3` attribute record, listing in S3 order over a directory tree, XML, conditions and ranges. |
| `tess-s3d` | s3, tesserad | The S3 gateway: HTTP (hyper over tokio), the configuration it follows, file operations as the request's account (`ident`, per-thread uid and gids), the operations (`ops`, `config_ops`, `lc`, `versions`, `vlist`). |

`kernel/` is the module's C code: `main.c` (module init, global state),
`net/` (kernel TCP sockets, RPC calls), `ctl/genl.c` (genetlink commands from
`tesserad` and `tess`), `blk/disk.c` (bios, NSD serving, leases), `vfs/`
(super block, inodes, directories, files and address space ops, tokens, xattrs,
flock, export ops, snapshots). `kernel/tessera.h` is shared by them.

The C code is glue: it turns VFS calls, bios and socket events into calls to
`tess-core` through `tess-kabi`, and does what the core asks for (I/O, sends,
token requests). Decisions belong in `tess-core`, where they can be unit
tested without a kernel.

Edition 2024. The workspace denies `unsafe` (except `tess-kabi`) and denies
`unwrap`, `expect`, `panic` and slice indexing in non-test code: a panic in
the module is a kernel `BUG()`.

## Building

Builds use the host's current stable Rust toolchain (with `rust-src`, `rustfmt`
and `clippy`): the module builds its standard library from that toolchain's
`rust-src`, and the release tarball (`dist/package.sh`) vendors that standard
library's dependencies and records the compiler in `RUST-TOOLCHAIN`. User space:

```sh
cargo build --release -p tess-cli -p tesserad -p tess-tools -p tess-s3d
```

The module needs the headers of the target kernel (`/lib/modules/$(uname
-r)/build`), and a Rust toolchain with `rust-src` (for `-Zbuild-std`):

```sh
make -C kernel            # KDIR=... for another kernel tree
```

`kernel/Kbuild` builds `tess-kabi` as a static library for the kernel's own
target spec (`scripts/target.json` in the kernel build tree; header
packages of kernels built without Rust, such as liquorix, lack it, and the
build then makes `kernel/target.json` with the kernel's own
`scripts/generate_rust_target.rs` from its configuration, for the version
of the rustc that builds `tess-kabi`; `TESS_GEN_TARGET=1` makes it even
when the kernel ships one) with
`RUSTC_BOOTSTRAP=1 -Zbuild-std=core,alloc`, copying the kernel's Rust codegen
flags by hand, then links it with `--gc-sections` into `tess_rust.o`,
keeping only what the exported `tess_*` functions need. The development VMs
run Arch Linux with kernel 7.2/7.3 and current stable Rust.

The link step runs `kernel/scripts/check-frames.sh`: it fails when any Rust
function's stack frame exceeds `CONFIG_FRAME_WARN` (2048 bytes). See
[Kernel pitfalls](#kernel-pitfalls).

After changing anything `extern "C"` in `tess-kabi`, regenerate the header:

```sh
cargo fmt
cbindgen -q --config crates/tess-kabi/cbindgen.toml --crate tess-kabi -o kernel/include/tess_kabi.h
```

Run it after `cargo fmt`: the VM harness refuses to deploy with a stale
header.

### `tess-kabi` FFI handle categories

Every `extern "C"` entry point taking a `tess_fs` pointer must declare its
locking contract in its parameter type so Rust aliasing rules are never
violated under concurrent callers:

- **Lockless / immutable (`*const tess_fs`, `fs_ref`)**: reads only immutable
  mount fields (`prep`, geometry, atomics) or external-lock-protected state
  (`tok` read-only queries under `tok_all_lock`); never forms `&mut tess_fs`.
- **Shared-locked (`*const tess_fs`, `fs_shared` / `concurrent_fs`)**: runs
  under `down_read(&s->meta_rwsem)` (or write lock) against `&Fs` internal
  sharded locks; asserts `lockdep_assert_held_read` in kernel builds.
- **Exclusive-locked (`*mut tess_fs`, `fs_mut`)**: requires
  `down_write(&s->meta_rwsem)` and asserts `lockdep_assert_held_write` in
  kernel builds (token-bucket-only mutations guarded by `tok_all_lock` use
  `fs_tok_mut`).

## Checks before committing

```sh
cargo fmt --check
cargo clippy --workspace --all-targets      # no warnings, tests included
cargo test --workspace
tests/vm/harness.sh check_frames            # checks Rust kernel stack frames <= 2048 B locally
tests/vm/harness.sh kbuild                  # builds the full module on the first VM
```

`check_frames` checks Rust stack frames against the 2048-byte limit locally
without a VM; `kbuild` compiles the full C+Rust module (and runs
`check-frames.sh` as well). Check their exit status rather than grepping their
output: frame-limit failures contain neither "error" nor "warning".

For editors and clangd, `kernel/scripts/compdb.sh` writes
`compile_commands.json` from the compile commands of the last `kbuild` and
copies that kernel's headers to `target/kheaders/` (once per kernel
release). `.clangd` drops the gcc-only flags. Run it again after the VM
kernel changes or a C file is added.

## Unit tests

`cargo test --workspace` runs in about a minute; nothing needs root, a kernel
module or a network.

| Test | What it covers |
| --- | --- |
| `tess-format/tests/format.rs` | Every on-disk structure round-trips; golden vectors in `tests/vectors` catch any format change (regenerate with `TESS_BLESS=1 cargo test -p tess-format golden` when the change is intended) |
| `tess-proto/tests/proto.rs` | Message encodings, frames, golden vectors (`TESS_BLESS` too), the MAC against published BLAKE2s vectors |
| `tess-raft/tests/raft.rs` | Raft in a simulated network with loss, partitions, crashes and membership changes, checking the safety properties |
| `tess-raft/tests/slow_disk.rs` | Raft driven in simulated real time with slow fsyncs, checking that blocked disk writes do not cause election storms |
| `tesserad/tests/store.rs` | Real `tesserad` processes (`--no-module`) forming a store, failing over, refusing writes without a majority |
| `tess-core/tests/net.rs` | Transport and membership state machines, authentication, replay, reconnects |
| `tess-core/tests/fs.rs` | The file system on in-memory disks: every operation, crashes and journal replay, truncate and allocation edge cases, fsck, quotas, pools, jobs, snapshots |
| `tess-core/tests/concurrent.rs` | Multi-threaded concurrency stress tests over `Arc<RwLock<Fs<StdLock>>>` verifying shared-lock foreground metadata ops (`&Fs`) against sharded internal locks |
| `tess-core/tests/shared.rs` | Several nodes sharing one file system through a simulated token server: coherence of cached metadata, quotas across nodes, snapshots seen by other nodes, and a randomized namespace test with crashes checked against a model |
| `tess-core/tests/tokmodel.rs` | Token protocol randomized model test: concurrent acquires, late grants, overlapping revokes, failing revokes and range keys |
| `tess-core/tests/tok_relinquish.rs` | A token given back while another request of the node is on its way (found by the protocol model below) |
| `tess-core/tests/serve.rs` | What the NSD server refuses, settles and drains, and what a client does about a write without an answer (§13.5, §14.4), also against plain sets |
| `tess-core/tests/tok_fast.rs` | Requests a token shard answers under its own lock, past `Services` (§9.7): refused while its table is rebuilt, at another view, for a node in recovery |
| `tess-core/tests/tok_handoff.rs` | Multi-scale (3/8/16-node), multi-latency token handoff regression tests for `TimingPolicy::DEFAULT` on shared directories and shared files |
| `tess-s3` (unit tests) | Signature Versions 4 and 2 against AWS's published examples (presigned URLs and signed chunks included), the listing walk against S3's semantics on random trees, XML, checksums against the CRC catalogue's check values |
| `tess-s3d/tests/e2e.rs` | The gateway against a temporary directory: objects as files, listing, multipart, pruning, authentication, keys that try to leave the bucket |

`tess-core`'s in-memory disks (`Disks`) run the same code the module runs,
including `FsError::Need` retries after cache misses and token waits, so most
bugs found on the VMs can be reproduced there first. Each bug fix comes with
a test that fails without it.

For mutation testing (breaking the code on purpose to see a test catch it),
copy the file to `/tmp` and back. `git checkout FILE` would also drop every
uncommitted change to it.

The S3 checks also run against a gateway on this machine, which serves a
scratch directory as any user (`--any-fs`; identities are switched only when
it runs as root):

```sh
cargo build -p tess-s3d
target/debug/tess-s3d --config /tmp/s3/cluster.toml --node local --any-fs &
uv run --with 'boto3[crt]' tests/vm/s3check.py --access AK --secret SK --bucket bkt1 \
    --posix /tmp/s3/bkt1 http://127.0.0.1:6001
```

with a `cluster.toml` at feature level 6 naming the node `local` an S3 node
and an account whose uid is yours (`tess-s3d/tests/e2e.rs` writes one).

## Fuzzing

### Protocol models

`specs/quint/` holds [Quint](https://quint-lang.org) models of the protocols
that random tests cover badly. `specs/quint/check.sh` checks them in a few
minutes (run it after changing a protocol or the code it models):

- `anchors`: the steps of the kernel C and of `tesserad` that a model or its
  replay driver writes down by hand are still the ones it was compared with.
  `specs/quint/anchors.txt` lists these functions with a hash of their code.
  When it fails, compare the model with the change, correct whichever is wrong,
  then run `specs/quint/anchors.py update MODEL`. Never update without that
  comparison. A decision moved to `tess-core` needs no entry: the replay runs it.
  It also fails if C queues a work of `tess_core::queues` without `tess_queue`.
- `simulate`: random runs of the model, checking its properties.
- `exhaust`, `exhaust_handover`, `exhaust_recovery`, `exhaust_nsd_settle`,
  `exhaust_inode_reuse`, `exhaust_plocks`, `exhaust_plock_failures`,
  `exhaust_plock_order`, `exhaust_writeback`, `exhaust_queues`,
  `exhaust_queues_barrier`, `exhaust_queues_recovery`, `exhaust_repair`: every state of
  a small instance, with TLC.
  `exhaust_long` visits larger instances of `handover.qnt`,
  `nsd_settle.qnt`, `queues.qnt` and `repair.qnt`; it takes many minutes and runs only when named.
- `rules`: `inode_reuse.qnt`, `writeback.qnt`, `queues.qnt` and `repair.qnt` name the rules
  they rest on as switches; with each switched off, TLC has to find a
  violation.
- `replay`: `crates/tess-mbt` replays random runs of the model on the real
  state machines with `quint-connect` and compares the state after every
  step. Steps named `...Refused` and `...Waits` change nothing in the model:
  the code has to turn them down. In every other run of `handover`, `recovery`
  and the three models of POSIX locks, requests go the module's fast path (§9.7). A replay fails if a
  kind of step never ran.

| Model | Code it is replayed on | Properties |
| --- | --- | --- |
| `tokens.qnt` (§9.3–9.5): one whole key, two nodes with two threads each, requests, revokes, timeouts, tokens given back | `TokServer`, `TokClient`, `Acquire` | No two nodes hold the key in conflicting modes; the server knows every token a node trusts |
| `handover.qnt` (§9.7, §15.2): two keys moving between two managers, views passed over, late reports and grants; no node fails | `Services`, `TokClient` | No two nodes hold a key; the newest manager, its table rebuilt, knows every token a node trusts |
| `recovery.qnt` (§14.3–14.5, §15.1, §15.2, §15.5): nodes, the managers too, crash or are expelled and come back in another incarnation, each learning of a view by itself, while the roles change; one node's mount withdraws, with writes under way and its requests or the answers late. The journals of the managers and restarts under the same incarnation are left out | `Services`, `TokShard`, `TokClient` | No two nodes replay a journal at a time, nor one whose node may still write; no token it names moves before it was replayed; a withdrawn mount that got a token has no journal left to replay; nothing stays shut once all is quiet |
| `plocks.qnt` (§11.9, §15.1): POSIX locks whose home moves between two managers, requests late, without an answer or made again, a node telling the home what it holds; no node fails (`plock_failures.qnt`) | `Services`, `TokShard`, `HeldLocks`, `Tries` | No two nodes hold conflicting locks; the home, its table rebuilt, knows exactly the locks the nodes hold, but for what a node knows it has to tell; what it tells never conflicts |
| `plock_failures.qnt` (§11.9, §15.1, §15.2, §15.5): the POSIX lock of a node that crashes and comes back, or whose mount withdraws and is followed by another, while the file system manager and the home change; one owner on the node, one user on a manager; managers do not fail, no node is cut off or expelled while it runs, no clean unmount | `Services`, `TokShard`, `HeldLocks`, `Tries`, `TokClient` | As `plocks.qnt`, and nothing waits for a recovery that is over |
| `plock_order.qnt` (§11.9): what a home that stays remembers of the requests of a node with two lock owners, more than it can remember, read and write locks, late requests, crashes with higher and lower ids after, withdraws | `Services`, `TokShard` (`PlockOrder`), `HeldLocks` | No two owners hold conflicting locks; the home knows what each has, but for what the node has to tell or a recovery drops |
| `nsd_settle.qnt` (§13.5, §14.4, §14.5): two clients write a block through an NSD server; writes late, reordered or without an answer, `NsdSettle`, clients and the server leaving and coming back, each node learning of a view by itself, and requests of removed clients drained later, by one drain per view, which end in any order | `Serving`, `Fences`, `admit`, `settle_step` | No write lands after its client went on, or while another node holds the token |
| `inode_reuse.qnt` (§9.4, §9.5, §10.4): two nodes and an inode number used three times; pages written back in steps (block looked up, bytes on the disk, marked written) while files are unlinked, freed, made anew, evicted, and tokens revoked or given back | `reuse` (which cached inodes are written, dropped or freed), `TokClient` (evicted inodes' tokens) | A file never shows bytes of another, no write is on its way to a freed block, the last write to a file is on the disk or its writer still holds the token, no open file is freed |
| `repair.qnt` (§6.4, §12.3, §12.4, §12.4a, §12.7): a data or a metadata block with a copy on each of two disks that go down, miss writes and are repaired; up to three nodes, each learning of a disk's state by itself, one failing | `Fs` on in-memory disks (the data block): which copies a write goes to, stale bits, missed-update lists, write intents, what a repair visits and rewrites, a failed node's journal | Whatever copy a node may read has every write done; no recovery undoes a write that was done; a disk that is up has a copy to read |
| `writeback.qnt` (§11.4): three writeback passes of one mount on two files, what each gathers, hands out and waits for, blocks partly dirty, groups marked written later | `writeback` (when a pass hands out its group, when it waits, what counts) | The passes never wait for each other for good |
| `queues.qnt` (§8.6, §9.9, §11.4, §11.10): works on two nodes with one worker per queue: maps, blocks and marks, operations shipped to the other node, orphans freed for it, revokes of bytes and of metadata tokens, write-cache pieces, commits that need room in the log and a flush at the other node, writers unpinning `Range` before orphan reap flush | `queues` (which queue a work goes to, what it may wait for, what a wait does, and the `Watch` that checks the module's own reports) | Something under way can always go on |
| `queues_barrier.qnt` (§9.6, §11.10, §12.4): barrier token (`RevokeBarrier`), commits with missed-copy marks, metadata revokes, service works and flushes sharing `Queue::Service` on two nodes | `queues` (`queue`, `one_per_mount`, `may_wait`, `Watch`) | Barrier mutual exclusion holds and something under way can always go on |
| `queues_recovery.qnt` (§11.10, §13.5, §14.4, §15.1): journal recovery, NSD view-drain fencing (`fence_drain`), `NsdSettle`, small/large NSD queues and background orphan freeing on two nodes | `queues` (`queue`, `Work::nsd`, `may_wait`, `Watch`) | Something under way can always go on |

The exhaustive check proves nothing about the code, and the replay is a test,
not a proof: together they show that the design is sound for small instances
and that the code does what the design says on the runs tried. A change to
the code that the replay should notice is worth trying on a copy.

`crates/tess-mbt` is its own workspace, as `fuzz/`: `cargo test --workspace`
does not need `quint`.

Failures of nodes are tested on the code itself: `crates/tess-core/tests/recovery.rs`
runs three nodes through random views, crashes, expels, withdraws and lost
connections, and checks that no token moves before the journal that names it is
replayed, that two nodes never replay one journal, and that everything comes
back in the end. `cargo test` runs 1,500 seeds; after a change to `svc.rs` or
`tok.rs` run millions (`TESS_SEEDS`, `TESS_FIRST`, `--release`): some bugs showed
once in two million. `TESS_SEED=n` repeats one run and prints its steps.

`fuzz/` is its own cargo-fuzz workspace (outside `cargo test --workspace`):

| Target | What it feeds |
| --- | --- |
| `format_decode` | Every on-disk structure decoder |
| `dir_block` | Directory blocks |
| `journal_page` | Journal pages |
| `rpc_frame` | Kernel wire frames, optionally with fixed-up CRCs so body decoders are reached |
| `rpc_roundtrip` | Message encode/decode round trips |

```sh
cargo +nightly fuzz run format_decode -- -max_total_time=300   # from fuzz/
```

## The VM harness

`tests/vm/harness.sh` drives a cluster of incus VMs on a test host over ssh:
it builds on the first VM, installs on all of them, forms a cluster with
`tess` and runs one scenario per step. Logs go to `target/vm-logs/`.

| Variable | Default | |
| --- | --- | --- |
| `TESS_HOST` | `root@10.4.0.5` | ssh target of the incus host |
| `TESS_VMS` | `tessera-1 tessera-2 tessera-3` | VM names; node id = position |
| `TESS_LOGS` | `target/vm-logs` | Captured logs |

Each VM needs a data disk (`/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_incus_<vm>--data`);
the steps that need a second disk add one (`<vm>--scratch`, 40 GiB) to the
VM. On a ZFS storage pool the disks are zvols with 4 KiB blocks
(`tests/vm/limits.sh disks` recreates them so, for the Ceph VMs too with
`LIMIT_VMS`): with larger blocks every random 4 KiB write reads its block
from the host's disks first, which an SSD does not.

| Step | What it does |
| --- | --- |
| `deploy` | Builds `tess`, `tesserad`, `tess-tools`, `tess-s3d` and `tessera.ko` on the first VM from the working tree (not git), installs on every VM |
| `check_header`, `check_frames` | Local checks: verifies `kernel/include/tess_kabi.h` matches cbindgen and Rust kernel stack frames stay <= 2048 B without a VM |
| `debug_verify` | Checks active VM kernels for `CONFIG_PROVE_LOCKING`, `CONFIG_KASAN`, `CONFIG_KCSAN`, and `CONFIG_DEBUG_ATOMIC_SLEEP`, runs `cluster`, `stress`, and `chaos`, and fails on any lockdep/KASAN/KCSAN/atomic-sleep `dmesg` report |
| `package` | Release packaging instead of a deploy: `dist/package.sh` (committed files at HEAD), `makepkg` on the first VM, `pacman -U` on every VM; checks DKMS built the module for the running kernel and the installed version |
| `kbuild` | Only builds the module, in a separate directory (compile check) |
| `up`, `check` | Fresh cluster: cluster key, quorum nodes, Raft voters, full mesh |
| `single` | One file system on one node: operations, remount, module reload, prefetch |
| `tokcap` | Replaces small files with more inodes cached than `max_tokens` has room for, against the same with room |
| `cluster` | One file system over every VM's disk, mounted everywhere: coherence of data and namespace under concurrent operations, mmap, flock, xattrs and ACLs, quotas, NFS handles, deleted-but-open files, filesets, snapshots, fsck |
| `stress` | fsx and fsstress on every node at once, cross-node listing, remount, fsck |
| `failover` | Cuts a node off the network while it writes: lease expiry, failure detection, journal replay by a survivor, rejoin |
| `slots` | Online `tess fs add-slots` while mounted under load: refuses a node without a slot, adds a slot live, mounts on the new node, tests failure/recovery of the new slot and fsck |
| `panic` | Injects a Rust panic on one node (`inject_panic`): the node stops Tessera, is declared failed, survivors recover it and the host keeps running |
| `copies` | Block copies: a disk stopped while written and repaired, another lost, copy counts changed (data and metadata), a disk failing with I/O errors, a disk removed with `--force`, the replica compare finds and repairs a corrupted copy |
| `pools` | Placement and migration rules, migration under concurrent appends, add-disk, restripe, remove-disk while mounted |
| `upgrade` | Rolling restart of every node under load, `tess upgrade commit` |
| `s3` | Every VM an S3 node over fs3: `tests/vm/s3check.py` (boto3, run with uv) through every node and through a TLS proxy (`tests/vm/tlsproxy.py`: boto3 then sends `aws-chunked` bodies), POSIX and S3 both ways, a second account refused, objects owned by the account, node removal, an unmounted node's 503, a multipart upload finished elsewhere after a gateway is killed (`tests/vm/s3fail.py`) |
| `chaos` | Power cuts, network partitions, daemon kills and VM pauses under load; checks every fsync-confirmed file after each round, after a clean remount, and with `fsck` |
| `pjdfstest` | The pjdfstest POSIX compliance suite on the cluster file system (below) |
| `xfstests` | xfstests on the first VM (below) |
| `down`, `logs` | Unmount and unload everywhere; collect `dmesg` and `tesserad` logs |
| `all` | `deploy` through `chaos`, each in its own shell (see below) |

A full `all` run takes 25 to 40 minutes. Run a single step while working on
something: `tests/vm/harness.sh deploy && tests/vm/harness.sh cluster`.

The steps `cluster`, `stress`, `failover`, `slots`, `copies`, `pools`,
`upgrade` and `chaos` record what the module's workers do (the trace event
`tessera:tessera_work`, in a trace instance of its own) and end with
`work_check`: `tess-tools check-trace` holds the last events of every VM
against the rules of `tess_core::queues` (§11.10), and the step fails if a
work was on another queue, waited for something the rules do not name, or
still waits after a minute. The output is `target/vm-logs/work.VM`.
`WORK_TRACE=0` records nothing (`bench.sh` sets it).

Harness conventions:

- `set -e` is off inside a function called as part of an `&&` or `||` list,
  so `all` runs each step as its own invocation of the script. Don't chain
  steps with `&&` inside the script.
- A failed check prints `FAIL at harness.sh:LINE: COMMAND` (ERR trap). Bare
  `[ … ]` checks print nothing else, so give important ones a `log` message.
- `same CMD…` runs `tests/vm/clusterops.sh` on every VM and fails unless all
  print the same; `samecmd` does that for a plain shell command.
- `down` restarts a VM whose module can't be unloaded, so a stuck mount
  doesn't leak into the next run. If a VM resets without a trace, look for
  a kernel stack overflow (below).

## Release check

`tests/vm/release-check.sh` runs everything a release must pass and
writes one report, `target/vm-logs/release/report.md`:

| Stage | What |
|---|---|
| `local` | `cargo fmt --check`, clippy with `-D warnings`, the workspace tests, the generated header |
| `package` | The release packages (`dist/package.sh`, `dist/arch/PKGBUILD`) built and installed on every VM, the module by DKMS |
| `harness` | single, cluster, stress, failover, slots, panic, copies, pools, upgrade |
| `chaos` | `CHAOS_RUNS` (3) chaos runs of `CHAOS_ROUNDS` (6) rounds, each on freshly restarted VMs |
| `pjdfstest` | The pjdfstest POSIX compliance suite (238 test files, ~8 800 assertions), then offline `fsck` |
| `bench` | `tests/vm/bench.sh` (XFS and CephFS, one and three nodes, one and two copies); the table goes in the report |

The packages hold the committed tree (HEAD), so commit first. The stages
after `package` test the installed packages. A failed stage is recorded
and the next one still runs; the exit status is 0 only if all passed. It
takes most of a day, so run it on the VM host:

```sh
tests/vm/vault.sh start --stall 60 --max 2880 release 'tests/vm/release-check.sh'
tests/vm/vault.sh wait release 2880
tests/vm/release-check.sh local package harness    # some stages only
```

## pjdfstest

`tests/vm/harness.sh pjdfstest` runs the
[pjdfstest](https://github.com/pjd/pjdfstest) POSIX compliance suite on the
cluster file system (`fs3` mounted across every VM). It clones and builds
pjdfstest in `/root/pjdfstest` on the first VM, runs `prove -rv` as root across
all 238 test files (8 798 assertions covering `open`, `link`, `unlink`,
`rename`, `chmod`, `chown`, `truncate`, `utimensat`, `mkdir`, `rmdir`,
`symlink`, `mkfifo`, `mknod` and `posix_fallocate`), and then unmounts and runs
`tess fs fsck fs3`.

```sh
tests/vm/harness.sh deploy
tests/vm/harness.sh pjdfstest
PJDFSTEST_ARGS="rename unlink/00.t" tests/vm/harness.sh pjdfstest
```

Output: `/root/pjdfstest.out` on the first VM and `target/vm-logs/pjdfstest/`
(`summary`, `report` and `fsck`).

## xfstests

`tests/vm/harness.sh xfstests` runs xfstests' `generic` group on the VMs.
For each VM it clones and builds xfstests in `/root/xfstests`, installs
the helpers from `tests/vm/xfstests/` (`mkfs.tessera`, `fsck.tessera`,
`mount.tessera`, `setup.sh`), and creates its own NSDs and file systems:
`xdI` and `xtestI` on the data disk, `xsI` and `xscratchI` on a scratch
disk. The token server of each is the VM itself. Mount sources are file
system names; `setup.sh` teaches xfstests to accept them, like virtiofs
tags. `/etc/tessera/xfstests.map` names each file system's NSDs, so
`mkfs.tessera` can delete and create it again.

The quick group has 647 tests, run in batches of 20. `XFSTESTS_BATCH=N`
runs batches N, N+1, N+2 at the same time, one per VM:

```sh
tests/vm/harness.sh deploy
XFSTESTS_BATCH=4 tests/vm/harness.sh xfstests       # batches 4, 5, 6
XFSTESTS_ARGS="generic/092 generic/531" tests/vm/harness.sh xfstests   # first VM
XFSTESTS_GROUP="-g quick" tests/vm/harness.sh xfstests                # all, first VM
```

Output: `/root/xfstests.out` on each VM and `target/vm-logs/xfstests/VM/`
(`summary`, and `report` with every `.out.bad`). Tests that need what
tessera doesn't have (reflink, dedupe, a block device as `SCRATCH_DEV`,
device mapper) report "not run" by themselves.

Long runs belong on the VM host, in tmux, so they outlive this machine and
the agent or terminal that started them. `tests/vm/vault.sh` copies the
tree to `/root/tessera/ci` on the host and runs the command there with
`TESS_HOST=local` (the harness's `ssh`/`scp` to the host become local):

The chaos step (`harness.sh chaos`) cuts power, the network or the daemon
of one VM per round under load and checks every fsync-confirmed file after
each round and after a clean remount, then fsck. `CHAOS_ROUNDS` (6),
`CHAOS_ACTIONS` (`powercut partition daemonkill`, also `pause` and `none`),
and `CHAOS_VICTIM` (default: each VM in turn) select what it does; the file
system has two block copies of data and metadata over three failure groups.
`CHAOS_CHECK=1` makes every metadata read compare the copies of directory
blocks and log those that differ (module parameter `check_copies`).
`CHAOS_TRACE=1` traces every metadata block read, written, dirtied or
replayed with its version, and each metadata token change (module parameter
`trace_meta`, to the ftrace buffer, kept as `/root/chaos.trace` in each VM);
`CHAOS_TRACE_TOK=INO` adds the token server's decisions on inode `INO`'s
keys: requester, revoke replies, result and holders after (`trace_tok_ino`).
Merged across nodes, they show which grant let a node change a block from an
older version than another node wrote.

The 24-hour soak (a release gate) is the chaos step bound by time rather
than rounds: `CHAOS_HOURS=H` (a fraction works too) starts rounds until `H`
hours passed. A day of acknowledged files would fill the file system, so
in this mode, after a round's check passed, the files written before that
check's window go (each was checked in the three rounds after it was
written; their unlinks are part of the workload), and the final check
after the clean remount covers the rest.

```sh
tests/vm/vault.sh start chaos 'CHAOS_ROUNDS=12 tests/vm/harness.sh chaos'
tests/vm/vault.sh start chaosc 'CHAOS_LAYOUT=copies tests/vm/harness.sh chaos'
tests/vm/vault.sh start --stall 90 --max 1680 soak 'CHAOS_HOURS=24 tests/vm/harness.sh chaos'
tests/vm/vault.sh wait chaos      # until it ends: steps, FAIL lines, exit 0/1/2/3/4
tests/vm/vault.sh status          # tmux sessions, last lines of each log
tests/vm/vault.sh log chaos 60    # /root/tessera/ci/chaos.log; ends with "== EXIT n"
tests/vm/vault.sh attach chaos    # watch live, Ctrl-b d to detach
tests/vm/vault.sh stop chaos
```

No session waits forever. `tests/vm/watchdog.sh` runs next to each one and
stops it when none of its logs (the session log and `target/vm-logs`)
changed for `--stall` minutes (default 30) or it ran `--max` minutes
(720), e.g. `vault.sh start --stall 60 --max 1440 soak '...'`. Before it
stops the command it saves what explains the hang to
`/root/tessera/ci/NAME.stall`: the command's process tree (the step and
the VM command it was in), each VM's state, the tessera kernel log, the
stacks of tasks inside tessera, tesserad's log and the cluster's view. The
log then ends with `== EXIT 124`.

The VM host also runs production work, so the watchdog stops a session
first and takes its evidence after when a NUMA node of the host is down
to `--mem-min` MB (default 2048) free or in file cache. Each VM's memory
is bound to the NUMA node of its pinned CPUs (`tests/vm/limits.sh`: one
VM on node 0, two on node 1), and the host's ZFS ARC does not give way to
one node: with two VMs on node 0, a package check ran it out of memory
and the OOM killer took incusd.

`vault.sh wait NAME [MIN]` returns when the session ends, also when it
died without an `EXIT` line, or after `MIN` minutes (900), and prints its
steps, `FAIL` lines and the watchdog's evidence. Exit status: 0 passed,
1 failed, 2 stopped by the watchdog, 3 died, 4 still running or the host
unreachable. Wait with it rather than polling `status` in a loop.

Each session runs in its own copy, `/root/tessera/ci/NAME`, so edits here
and later starts never touch a test running there. The header check runs
here before the copy (the host has no cbindgen). Sessions share the VMs:
`start --after-all NAME CMD` waits until every other session has ended.

### Benchmarks

The harness is a correctness smoke test; performance has its own script,
`tests/vm/bench.sh`. It measures, on the same virtual disks, XFS on
tessera-1's data disk (the baseline), tessera on that disk mounted on one
node, and tessera striped over all three data disks and mounted on every
node: sequential write and read (1 MiB, cold cache), random 4 KiB reads (4
threads) and writes (fsync every 32), file create, cold stat and unlink
in one directory, and for three nodes the same directory and one shared
file. Each case wipes the data disks and the cluster.

```sh
tests/vm/harness.sh deploy && tests/vm/bench.sh           # here
tests/vm/vault.sh start --after-all bench 'tests/vm/harness.sh deploy && tests/vm/bench.sh'
tests/vm/bench.sh tess1                                   # one case
BENCH_TESTS=meta-shared tests/vm/bench.sh tess3 tess3c2   # a few rows
```

Results: `target/vm-logs/bench/results.txt` (one `CASE TEST VALUE UNIT`
per line, every run) and `results.md` (a table of each test's median,
with tessera/XFS and tessera/CephFS ratios, and every test's lowest and
highest run). The cases run in `BENCH_REPEAT` (3) rounds of every case,
not one case's runs back to back: one run on these VMs can be half or
twice another, as every disk is a zvol of one ZFS pool shared with other
VMs, and a slow stretch of the pool then hits every case alike.
`release-check.sh`'s bench stage runs the tessera and CephFS cases in one
bench, the ceph VMs up beside the tessera ones. ceph-N shares tessera-N's host CPUs, so before each case the bench waits (up to 10 minutes) until the VMs of the other cluster use under half a host CPU each: just booted, the ceph VMs spend 3-4 host CPUs each for about 3 minutes while their guests look idle, and the tessera case run then lost half of every row. `BENCH_SIZE` (2G), `BENCH_TIME` (30 s) and `BENCH_FILES` (5000)
size the tests; `BENCH_TESTS` (`seq,rand,dio,meta,meta-shared,shared-file,jobs`)
picks the groups of tests to run. `seq` also reports the one-node kernel
CPU time per GiB written and read (`seq-write-cpu`, `seq-read-cpu`: the
VM's system, irq and softirq time), which shows a cheaper data path where
the disk cap hides it in MiB/s; `dio` is O_DIRECT with 16 I/Os in flight;
`jobs` the block copy jobs (replicate on `tess3`, scrub and repair on
`tess3c2`). The disks are virtual disks on one host: compare cases with each
other, not with hardware.

Run the harness from a copy (`cp tests/vm/harness.sh tests/vm/run-x.sh`)
when you mean to edit it during a run: bash reads a script as it runs it.

A test that runs much longer than the others is usually tessera being
quadratic somewhere: look at the busy process's stack (below) before
waiting it out.

## Debugging on the VMs

- `dmesg | grep tessera`: token timeouts name the token, mode and server;
  failed core calls log their errors.
- `cat /proc/PID/stack` of a stuck process (several times: a changing stack
  is a slow loop, not a deadlock); `echo l >/proc/sys/sysrq-trigger` (often,
  then sort and count the `RIP` lines) shows where busy CPUs spend their time.
  `echo w` lists blocked tasks.
- `journalctl -u tesserad` for the daemon; `tess node status` for the
  module's peers and epoch; `tess cluster status` for Raft.
- `tess-tools dump` and `tess-tools fsck` read an unmounted file system's
  disks directly.
- Delta-debug fsx failures with `fsx --replay-ops` on the saved `.fsxops`;
  failing operation logs usually shrink to a handful of operations that
  `tess-core/tests/fs.rs` can replay.

## Kernel pitfalls

These caused real bugs; keep them in mind when changing the module or code
it runs.

- **Stack.** The kernel stack is 16 KiB and every Rust frame must stay under
  2048 bytes (the link fails otherwise). `sort`/`sort_unstable_by` on slices
  and `collect`/`extend` into `BTreeSet`/`BTreeMap` pull in `driftsort`,
  whose scratch buffer is 4 KiB on the stack: insert one by one or use
  `sort_unstable`. Move big rarely used code (formatting, fsck reports) into
  `#[inline(never)]` helpers. Never nest a block map walk inside another on
  the writeback path (`Ctx::bmap` runs under `tess_writepages`): snapshot
  copy-on-write defers its work to `Ctx::snap_flush` for this reason. A VM
  that resets silently under load is most likely a stack overflow.
- **Locks and tokens.** An operation pins all its tokens until it ends
  (`tess_tokset`), and pins them in key order, so pins never form a wait
  cycle between nodes. Anything that frees a block owned by an inode takes
  that inode's token in `XW` first, so other nodes drop their cached copy
  before the block is reused. Never wait on the file system lock in code
  that installs a new membership epoch (`MOUNT_PREPARE` is applied in the
  background for that reason). Token bookkeeping per operation must not be
  O(tokens held): a node can hold hundreds of thousands.
- **Sizes and truncation.** Inode writeback publishes `i_size` without the
  range token, so only a real truncate (`TESS_SET_TRUNC`) frees blocks past
  the size; a published size frees nothing. Blocks are allocated at page
  writeback, so the size on disk can lag the data.
- **genetlink.** The family is `parallel_ops`: long commands (fsck, mkfs,
  scrub) would otherwise block lease renewals, and the lease would expire
  under them. Every handler takes its own locks.
- **Retries.** Core calls return `Need` (I/O or a token) and are run again
  from the start once it's satisfied (`TESS_RUN`). A call must not change
  state the retry can't redo, and its working set must fit in the metadata
  cache, or it never finishes: fsck keeps its progress across retries
  (`fsck::Memo`) for this reason. Before a retry, read tables before
  invalidating the cache they live in, or the retry invalidates them again.

## Commits

Small commits using Conventional Commits (`type(scope): summary`) with what
changed and why in the body. History on `master` is linear: a branch lands
by rebasing onto `master` (no merge commits); push after each milestone.
