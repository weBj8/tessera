# Tessera

A shared-disk parallel file system for Linux: a subset of IBM Storage Scale
(GPFS) with its concepts and behaviour, written in Rust and C, described in
[`docs/tessera-architecture.md`](docs/tessera-architecture.md). Every node
mounts the same POSIX file system through a kernel module (`tessera.ko`, no
FUSE) and reads and writes every disk, its own directly and the others'
through their NSD servers. Distributed tokens keep the nodes coherent; there
is no metadata server. Blocks are replicated over failure groups.

| Document | For |
| --- | --- |
| [docs/tessera-operations-guide.md](docs/tessera-operations-guide.md) | Operations guide: installing, the cluster and its nodes, disks, file systems, replication, pools and policy, quotas, filesets, S3, snapshots, maintenance, failures, upgrades |
| [docs/configuration.md](docs/configuration.md) | The cluster configuration document, every parameter, `tesserad`'s options, ports and files |
| [docs/development.md](docs/development.md) | Building, testing (unit tests, VM harness, pjdfstest, xfstests), conventions and pitfalls for contributors |
| [docs/benchmarks.md](docs/benchmarks.md) | Benchmark results: tessera against XFS and CephFS on the test VMs, and what limits them |
| [docs/tessera-architecture.md](docs/tessera-architecture.md) | The design, section by section against IBM Storage Scale; section numbers (§) in code, help texts and these documents refer to it |

> [!WARNING]
> **Disclaimer:** Although Tessera runs stably in our own production environment,
> that does not mean it can yet be considered generally stable. **Use it at your
> own risk.**

## Status

Version 1.9 (`v1.9.5`, crate version `1.9.5`, feature level 17): a working
subset of IBM Storage Scale for Linux hosts and clusters, at or above CephFS on
the benchmarks. Builds on `1.9.4` with buffered writeback and allocation-sync
optimizations (adaptive dirty-data budget scaling up to 1 GiB/step with 75%
asynchronous background pre-top-up and active-headroom retention, shared
`meta_rwsem` steady-state `AllocReport`s taking exclusive locks only on actual
recounts, coalesced `UNWRITTEN` `ioend` flushes up to 15 ms / 32 MiB with zero
delay on synchronous paths, trailing tail-subblock merging into `wb_group`
transactions, and a lazy per-mount 1 MiB remote NSD writeback bounce-buffer
pool). `1.9.5` passed all workspace unit tests (576), `anchors.py check`,
`check_header`, `check_frames`, the `tessera.ko` module build, 3-node VM
`single`/`cluster`/`stress` (`fsx`+`fsstress`), targeted dirty-budget /
`ENOSPC` / tail-unwritten / `mmap` / collapse `xfstests` (`generic/003, 015,
103, 211, 263, 427`), and alternating 3-round split-NSD streaming A/B checks
with clean `dmesg`, and carries forward the `1.9.4` full `xfstests` `generic
-g quick` suite (all 33 batches across 3 VMs: 253 executed / 253 passed / 397
skipped / 0 failures), `1.9.3` `pjdfstest` POSIX suite (238 files, 8,798
assertions, clean `fsck`), `1.9.3` three-node VM suite (`failover`, `copies`,
`upgrade`, `CHAOS_ROUNDS=2 chaos`, 2,285,889 traced works with zero
`check-trace` violations), and full `1.9.2` formal verification (13 Quint
protocol models, 33 rule checks, 20 MBT replays). Long multi-run `chaos`,
`bench`, and lockdep/KASAN/KCSAN runs (last run up to 1.8.5) were not run for
this release:

- one POSIX file system mounted on every node at once, coherent across
  nodes: data, sizes and monotonic `ctime`, namespace operations (rename, hard
  links, symlinks, `O_EXCL`), shared writable `mmap`, cluster-wide
  `flock`/`fcntl` locks, xattrs and POSIX ACLs, NFS export, `fallocate`,
  `SEEK_DATA`/`SEEK_HOLE`, `fiemap`, async `O_DIRECT`, `O_TMPFILE`, and
  parallel recursive removal (`tess rm -rf`);
- sharded concurrent metadata engine and lockless read/lookup fast paths:
  shared-lock foreground metadata operations (`&Fs`) over 64-way sharded
  metadata cache/tokens/allocations, lockless `statCache`, RCU directory entry
  cache (`dircache`), cached `Open(RO)` and `Range(RO)` pins, selectable
  regular-file data block sizes (`64 KiB` to `16 MiB`, `--block-size`), and
  optional `2 KiB` inodes (`--inode-size 2048`) to eliminate cross-inode
  `InodeRec` false sharing;
- GPFS-aligned data-in-inode, directory-in-inode and data subblocks (tail
  fragments): small regular files and small directories (`INLINE_DATA`, up to
  768 B in 1 KiB inodes or 1,792 B in 2 KiB inodes) reside directly in the
  inode record tail with zero extra block I/O, larger files pack tail
  fragments at subblock granularity with in-place growth, and online
  `tess fs restripe` / `migrate` compacts oversized tails and single-block
  directories in place;
- GPFS-aligned distributed token management and file system manager (FSM)
  separation: 64 HRW-sharded token partitions spread across `--manager` nodes
  with incremental live rebalancing (`tess node set --manager/--no-manager`),
  online FSM migration (`tess fs set-manager`), bounded token caches
  (`max_tokens` + kernel shrinker), batched directory metanode forwarding
  (`DirOpBatch`) with durable `DirDedup` idempotency rings, and file metanodes;
- per-node metadata journals and resilient failure recovery: physiological
  logical redo records (`UnitPatch`, feature level 14), independent
  `--log-copies` with local slot placement, `MoveIntent` crash-safe
  relocation, epoch-bound leases with peer-triggered self-fencing and NSD
  server view-drain confirmation, dual-signal failure detection, per-FS
  withdraw escalation with `auto_remount`, automatic `node_fail` NSD repair
  (`auto_nsd_start`), and durable coordinator-driven `remove-disk` / `nsd start`
  operations;
- cluster configuration replicated by Raft in `tesserad` on the quorum nodes
  (with separate `view_epoch` and per-entry S3 CAS), multi-path TCP over IPv4
  and IPv6 (up to 4 `--data` endpoints per node with automatic failover),
  per-node X25519 identity mixed with the cluster key, and keyed BLAKE2s MAC
  authentication covering headers, bodies and bulk NSD payloads;
- replication and hybrid tiering as in GPFS: one to three copies of each data
  and metadata block on disks of different failure groups (per file for data),
  opt-in per-FS data block CRC32C (`--data-csum`) with automatic scrub
  arbitration (`tess fs scrub --repair`) and optional read verification
  (`data_csum_read`), cluster-wide dirty-data budgets for `ENOSPC` guarantees,
  storage pools with occupancy `LIMIT` spill, per-file `FAST_TIER_RANGE`
  offset tiering, uncached-read `FILE_HEAT` tracking, `GROUP POOL`
  bidirectional repacking and `tesserad` automatic watermark/repack migration;
  adding, removing (including online disk removal with snapshots) and
  restriping disks while mounted as prioritized parallel jobs; log slots and
  maximum inodes (`tess fs set-max-inodes`) expanded while mounted;
- user, group and fileset quotas; GPFS-aligned dependent and independent
  filesets with unlinked creation, junctions (`tess fileset link` / `unlink`),
  nested sub-filesets (`--inode-space`), resumable non-empty unlinked deletion
  and native per-independent-space inode caps (`--max-inodes` / `set-max-inodes`);
  global and fileset snapshots, up to 256 at once;
- an S3 gateway on chosen nodes (as GPFS CES S3): buckets are directories,
  objects are files, accounts are user IDs, with zero-copy block donation for
  multipart uploads, bounded-memory listing, and S3 secret scoping to S3 nodes;
- offline `fsck`, Prometheus metrics, rolling upgrades with feature levels.

What Tessera leaves out of GPFS (RDMA, shared LUNs, encryption, AFM, …) is
listed in the architecture's non-goals (§2).

## Layout

| Path | What it holds |
| --- | --- |
| `crates/tess-format` | On-disk format: structures, encode/decode, CRC32C, validation (`no_std`) |
| `crates/tess-proto` | Kernel wire protocol: RPC framing and message catalog (`no_std` + alloc) |
| `crates/tess-wire-derive` | `#[derive(Wire)]` for wire messages |
| `crates/tess-core` | Everything the module decides, as pure logic (`no_std` + alloc): transport and membership state machines, token client and server, file system operations, block maps, allocation, journal, directories, xattrs, quotas, filesets, snapshots, replication, policy, fsck |
| `crates/tess-raft` | Sans-I/O Raft for the configuration store (`no_std` + alloc) |
| `crates/tess-kabi` | The `extern "C"` boundary between the module's C code and `tess-core`; `kernel/include/tess_kabi.h` is generated from it |
| `crates/tesserad` | The node daemon: configuration store, membership, failure detection, jobs, metrics, module control over generic netlink |
| `crates/tess-cli` | `tess`, the administration CLI |
| `crates/tess-tools` | `tess-tools`: offline disk tools (labels, `mkfs`, `dump`, `fsck`) in user space |
| `crates/tess-s3` | The S3 protocol (requests, signatures, listing order, XML) without I/O |
| `crates/tess-s3d` | `tess-s3d`, the S3 gateway |
| `kernel/` | `tessera.ko`: C glue for the VFS, block layer, TCP and generic netlink, linked with `tess-kabi` |
| `dist/` | Packaging: `package.sh` (release source tarball), `arch/PKGBUILD` (packages, module by DKMS), the systemd unit and OpenRC service; `install.sh` for development builds |
| `tests/vm/` | VM cluster harness and its helpers, xfstests support |
| `specs/quint/`, `crates/tess-mbt/` | Quint models of the protocols, and their replay on the real code |
| `fuzz/` | cargo-fuzz targets for the format and protocol decoders |

## Programs

| Program | Commands |
| --- | --- |
| `tessera.ko` | The file system: `mount -t tessera NAME DIR` (after `tess fs prepare NAME`) or `tess fs mount NAME DIR` |
| `tesserad` | The per-node daemon (systemd or OpenRC service `tesserad`). Runs this node's member of the configuration store, serves `tess` on `/run/tessera/tesserad.sock`, keeps the module's view of the cluster up to date, serves metrics on port 9273 |
| `tess` | `cluster` (`create`, `key`, `join-key`, `show`, `status`, `set`), `node` (`add`, `set`, `remove`, `list`, `status`), `nsd` (`create`, `list`, `stop`, `start`), `fs` (`create`, `delete`, `list`, `mount`, `prepare`, `add-disk`, `remove-disk`, `add-slots`, `set-max-inodes`, `set-manager`, `set-copies`, `set-read-replica`, `set-write-cache`, `restripe`, `migrate`, `scrub`, `fsck`), `quota`, `pool`, `file` (`pool`, `migrate`, `copies`, `set-copies`, `set-fast-range`), `policy`, `fileset`, `snapshot`, `job`, `upgrade`, `metrics`, `s3` (`node`, `set`, `show`, `account`, `bucket`), `rm` |
| `tess-tools` | `label`, `show-label`, `mkfs`, `dump`, `fsck`, `quota`: work on disks or images directly, without the module |
| `tess-s3d` | The S3 gateway (service `tess-s3d`): serves buckets that are directories and objects that are files of the mounted file systems on the nodes named S3 nodes, as GPFS CES S3 does |

## Build

The user-space programs build with stable Rust; the module needs the
kernel's headers and a Rust toolchain matching the kernel's Rust build
(`RUSTC_BOOTSTRAP` and `-Zbuild-std` are used for `core` and `alloc`):

```sh
cargo build --release -p tess-cli -p tesserad -p tess-tools -p tess-s3d
make -C kernel                    # tessera.ko against /lib/modules/$(uname -r)/build
cargo test --workspace
```

[docs/development.md](docs/development.md) has the details, the checks to run
before committing and the VM tests.

## Try it

On every Arch Linux node, as root, install the packages
([operations guide §2](docs/tessera-operations-guide.md#2-installing)) and
start the daemon with systemd:

```sh
pacman -U tessera-*.pkg.tar.zst && systemctl enable --now tesserad
```

For development builds, including OpenRC nodes, run from a directory with
`tessera.ko`, `tess`, `tesserad`, `tess-tools`, `tess-s3d`, their
services (`tesserad.service`, `tess-s3d.service`, `tesserad.openrc`,
`tess-s3d.openrc`) and `install.sh`:

```sh
./install.sh
```

The installer detects the active init system. Enable and start its service:

| Init | Command |
| --- | --- |
| systemd | `systemctl enable --now tesserad` |
| OpenRC | `rc-update add tesserad default && rc-service tesserad start` |

Both services load `tessera.ko` before starting the daemon. Extra options go
in `TESSERAD_OPTS` in `/etc/default/tesserad` (systemd) or
`/etc/conf.d/tesserad` (OpenRC); the installer preserves these files.

Then, on the first node:

```sh
tess cluster create demo --data 10.0.0.1
tess cluster key                                  # copy the key to the other nodes
# on node2 and node3: tess cluster join-key <KEY>
tess node add node2 --data 10.0.0.2 --quorum
tess node add node3 --data 10.0.0.3 --quorum
tess cluster status                               # voters [1, 2, 3]
```

A disk on each node, one file system over all three, mounted everywhere:

```sh
tess nsd create d1 --device /dev/sdb
tess nsd create d2 --server node2 --device /dev/sdb
tess nsd create d3 --server node3 --device /dev/sdb
tess fs create fs1 --nsd d1 --nsd d2 --nsd d3 --slots 3
tess fs mount fs1 /mnt/fs1                        # on every node
```

The [operations guide](docs/tessera-operations-guide.md) goes through the
rest: replication, pools, quotas, snapshots, failures and upgrades.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
