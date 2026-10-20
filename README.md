# Tessera

A shared-disk parallel file system for Linux, written in Rust, described in
[`docs/tessera-architecture.md`](docs/tessera-architecture.md). Every node
mounts the same POSIX file system through a kernel module (`tessera.ko`, no
FUSE) and reads and writes the disks directly. Distributed tokens keep the
nodes coherent; there is no metadata server on the data path. Disks are either
attached to one node and served to the others over TCP (NSD servers) or seen
by every node.

| Document | For |
| --- | --- |
| [docs/tessera-operations-guide.md](docs/tessera-operations-guide.md) | Operations guide: installing, the cluster and its nodes, disks, file systems, replication, pools and policy, quotas, filesets, snapshots, maintenance, failures, upgrades |
| [docs/configuration.md](docs/configuration.md) | The cluster configuration document, every parameter, `tesserad`'s options, ports and files |
| [docs/development.md](docs/development.md) | Building, testing (unit tests, VM harness, xfstests), conventions and pitfalls for contributors |
| [docs/benchmarks.md](docs/benchmarks.md) | Benchmark results: tessera against XFS and CephFS on the test VMs, and what limits them |
| [docs/tessera-architecture.md](docs/tessera-architecture.md) | The full design; section numbers (§) in code, help texts and these documents refer to it |
| [docs/poc-gaps.md](docs/poc-gaps.md) | Every known difference between this build and the full design, with stable IDs (G2, G7, …) |
| [docs/production-readiness.md](docs/production-readiness.md) | What 1.0 is (a working, stable, competitive subset of IBM Storage Scale), the GPFS feature map, the TODO list and which gaps 1.0 fixes or accepts |

## Status

Version 0.1.0, on the way to v1.0. What works, tested on a three-node cluster
of VMs (`tests/vm/harness.sh all`):

- one POSIX file system mounted on every node at once, coherent across
  nodes: data, sizes and times, namespace operations (rename, hard links,
  symlinks, `O_EXCL`), shared writable `mmap`, cluster-wide `flock`/`fcntl`
  locks, xattrs and POSIX ACLs, NFS export, `fallocate`, `SEEK_DATA`/`SEEK_HOLE`,
  `fiemap`, `O_DIRECT`, `O_TMPFILE`;
- per-node metadata journals and node failure recovery: a failed node is
  fenced by its disk lease, a survivor replays its journal and the others
  carry on (about 18 s at the default timeouts), and the node rejoins;
- the cluster configuration replicated by Raft in `tesserad` on the quorum
  nodes, an authenticated kernel transport (shared cluster key);
- GPFS-style replication: one to three copies of each data and metadata
  block on disks of different failure groups (per file for data), a lost
  failure group skipped and repaired by a job when it returns, and a
  replica compare (scrub); storage pools with placement and migration rules; adding, removing
  and restriping disks while mounted, as parallel jobs;
- user, group and fileset quotas; filesets; snapshots under `.snapshots`;
- offline `fsck`, Prometheus metrics, rolling upgrades with feature levels.

The xfstests `generic` quick group is the last v1.0 step. RDMA, SCSI-3
fencing of shared LUNs and large-scale soak tests need hardware the test
cluster doesn't have. [docs/poc-gaps.md](docs/poc-gaps.md) lists what is
still simpler than the design.

## Layout

| Path | What it holds |
| --- | --- |
| `crates/tess-format` | On-disk format: structures, encode/decode, CRC32C, validation (`no_std`) |
| `crates/tess-proto` | Kernel wire protocol: RPC framing and message catalog (`no_std` + alloc) |
| `crates/tess-wire-derive` | `#[derive(Wire)]` for wire messages |
| `crates/tess-core` | Everything the module decides, as pure logic (`no_std` + alloc): transport and membership state machines, token client and server, file system operations, block maps, allocation, journal, directories, xattrs, quotas, filesets, snapshots, mirroring, policy, fsck |
| `crates/tess-raft` | Sans-I/O Raft for the configuration store (`no_std` + alloc) |
| `crates/tess-kabi` | The `extern "C"` boundary between the module's C code and `tess-core`; `kernel/include/tess_kabi.h` is generated from it |
| `crates/tesserad` | The node daemon: configuration store, membership, failure detection, jobs, metrics, module control over generic netlink |
| `crates/tess-cli` | `tess`, the administration CLI |
| `crates/tess-tools` | `tess-tools`: offline disk tools (labels, `mkfs`, `dump`, `fsck`) in user space |
| `kernel/` | `tessera.ko`: C glue for the VFS, block layer, TCP and generic netlink, linked with `tess-kabi` |
| `dist/` | `install.sh` and the systemd unit |
| `tests/vm/` | VM cluster harness and its helpers, xfstests support |
| `fuzz/` | cargo-fuzz targets for the format and protocol decoders |

## Programs

| Program | Commands |
| --- | --- |
| `tessera.ko` | The file system: `mount -t tessera NAME DIR` (after `tess fs prepare NAME`) or `tess fs mount NAME DIR` |
| `tesserad` | The per-node daemon (systemd unit `tesserad.service`). Runs this node's member of the configuration store, serves `tess` on `/run/tessera/tesserad.sock`, keeps the module's view of the cluster up to date, serves metrics on port 9273 |
| `tess` | `cluster` (`create`, `key`, `join-key`, `show`, `status`, `set`), `node` (`add`, `remove`, `list`, `status`), `nsd` (`create`, `list`, `stop`, `start`), `fs` (`create`, `delete`, `list`, `mount`, `prepare`, `add-disk`, `remove-disk`, `set-copies`, `set-mirrors`, `restripe`, `migrate`, `scrub`, `fsck`), `quota`, `pool`, `file` (`pool`, `migrate`, `copies`, `set-copies`), `policy`, `fileset`, `snapshot`, `job`, `upgrade`, `metrics` |
| `tess-tools` | `label`, `show-label`, `mkfs`, `dump`, `fsck`: work on disks or images directly, without the module |

## Build

The user-space programs build with stable Rust; the module needs the
kernel's headers and a Rust toolchain matching the kernel's Rust build
(`RUSTC_BOOTSTRAP` and `-Zbuild-std` are used for `core` and `alloc`):

```sh
cargo build --release -p tess-cli -p tesserad -p tess-tools
make -C kernel                    # tessera.ko against /lib/modules/$(uname -r)/build
cargo test --workspace
```

[docs/development.md](docs/development.md) has the details, the checks to run
before committing and the VM tests.

## Try it

On every node, as root, from a directory with `tessera.ko`, `tess`,
`tesserad`, `tess-tools`, `tesserad.service` and `install.sh`:

```sh
./install.sh && systemctl enable --now tesserad
```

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

GPL-2.0-only.
