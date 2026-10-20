# Tessera Architecture

**Status:** Draft

**Scope:** Goals and performance targets, cluster model, node roles, storage model (NSDs, pools, failure groups), on-disk format, journaling, distributed token locking, metanodes, allocation, data path, kernel module structure, kernel transport (RDMA and TCP), NSD protocol, membership, quorum, disk leases and fencing, recovery, replication and resync, snapshots, filesets, quotas, ACLs and xattrs, policy engine, administration and online utilities, upgrades and versioning, security, observability, configuration reference, testing, roadmap; appendices on operation walkthroughs, message catalog, state machines, POSIX operation specs, code structure, failure modes, limits and sizing, journal encoding, system file formats, application interfaces, lifecycle walkthroughs, design rationale, consistency semantics, kernel internals and benchmark methodology.

**License:** GPL-2.0 (required for an in-tree-style Linux kernel module).

---

## 1. Overview

### 1.1 Goals

- **One POSIX namespace** mounted on 2 to 10,000 Linux nodes with single-node-equivalent semantics:
  - a `read()` on one node sees all or none of a concurrent `write()` on another node;
  - `stat()` sees the size and mtime of the most recently completed `write()` anywhere in the cluster;
  - `rename()`, `link()`, `unlink()`, `O_EXCL` create are atomic cluster-wide;
  - `fcntl`/`flock` locks are cluster-wide;
  - the only relaxed field is `atime` (§10.9).
- **Parallel data and parallel metadata**: every node reads and writes every disk directly. There is no metadata server on the data path and no fixed metadata server for the namespace.
- **Bandwidth scales with disks**: a single file is striped over every disk of its pool, so one client, or many clients writing one file, reaches the aggregate bandwidth of the disks and fabric.
- **Tiered storage**: pools on different media classes (NVMe, SSD, HDD) act as performance and capacity tiers. Placement rules put new files on the right tier at create time (§18.3); policy rules migrate data between tiers online, while mounted (§18.2, `tess file migrate`, `tess restripe --migrate`).
- **Kernel client, no FUSE**: the client is a Linux kernel module (`tessera.ko`) written in Rust. It owns the page cache integration, the token cache, block mapping, I/O submission and the data-path transport.
- **Two storage topologies, one code path**:
  - *SAN*: every node sees every LUN (FC, iSCSI, NVMe-oF, shared SAS).
  - *NSD server*: disks are attached to server nodes; other nodes reach them through the Tessera NSD protocol over RDMA or TCP.
  - Mixed: a node uses local paths where it has them and NSD servers for the rest.
- **No fsck after failures**: per-node metadata journals on shared storage let any node replay a dead node's log; quorum, leases and fencing prevent split brain.
- **Online everything**: add, remove, replace and rebalance disks, change replication, snapshot, scrub and run policy scans while mounted.
- **Large on-disk limits**: 2^64 bytes per file system, 2^63−1 bytes per file, 2^31 disks, 2^63 inodes, 10^8+ entries per directory with one directory block read per lookup.

### 1.2 Performance targets

Tessera must be competitive with the leading commercial shared-disk parallel file systems on the same hardware. These targets are acceptance criteria for v1.0 (§24); each has a benchmark in §23.4.

| # | Metric | Target |
|---|---|---|
| P1 | Large sequential read/write, 1 client, 1 file | ≥ 90 % of the client's network or HBA line rate (e.g. ≥ 22 GB/s on 2× HDR200) |
| P2 | Aggregate sequential bandwidth, N clients, file-per-process | ≥ 90 % of the sum of raw device bandwidth (measured with `fio` on the raw LUNs) |
| P3 | Small random 4 KiB read, cached tokens, NVMe pool | ≥ 80 % of raw device IOPS; p99 latency ≤ raw + 30 µs (local) / raw + 15 µs + 1 RTT (NSD over RDMA) |
| P4 | Aggregate bandwidth, N clients, single shared file, block-aligned segments (IOR `-a POSIX` shared) | ≥ 85 % of P2 |
| P5 | Same as P4 with MPI-IO collective and data shipping, 47 KiB unaligned records | ≥ 60 % of P2 |
| P6 | File create, unique dirs, per node | ≥ 50,000 creates/s per node, linear to ≥ 256 nodes |
| P7 | File create, one shared dir, cluster-wide | ≥ 100,000 creates/s with 64 nodes |
| P8 | `stat` of 1 M files in one directory (`ls -l`) | ≤ 10 s from a cold client |
| P9 | Token acquire, uncontended, RDMA | p50 ≤ 8 µs, p99 ≤ 30 µs round trip |
| P10 | Node failure to I/O resume on survivors | ≤ 2 × lease time + journal replay; ≤ 35 s at defaults |
| P11 | Mount of a 10 PB, 1 billion inode FS | ≤ 5 s |
| P12 | Policy scan of 1 billion inodes, 16 nodes, NVMe metadata | ≤ 10 min |
| P13 | CPU per GB/s of streaming I/O on a client | ≤ 0.5 core with RDMA, ≤ 1.5 cores with TCP |

### 1.3 Layers

```
┌──────────────────────────────────────────────────────────────────┐
│ Applications: POSIX syscalls, MPI-IO (ROMIO driver), mmap,       │
│               O_DIRECT, io_uring                                 │
├──────────────────────────────────────────────────────────────────┤
│ Linux VFS (super_block / inode / dentry / file / address_space)  │
├──────────────────────────────────────────────────────────────────┤
│ tessera.ko (C glue + linked no_std Rust core, §1.5, §10.1)       │
│   vfs/       inode, dir, file, xattr, acl ops              §10   │
│   cache/     folio cache glue, readahead, writeback        §10.4 │
│   tok/       token client (local lock manager)             §8    │
│   toksrv/    token server partitions                       §8.3  │
│   meta/      metanode, inode merge, indirect blocks        §8.6  │
│   alloc/     region allocator client                       §9    │
│   jnl/       journal writer and replayer                   §7.9  │
│   stripe/    striping, replication, read balancing         §10.6 │
│   nsd/       NSD client and NSD server                     §11.4 │
│   net/       kernel transport: RDMA verbs, TCP             §11   │
│   ctl/       control channel to tesserad (genetlink)       §12.8 │
├──────────────────────────────────────────────────────────────────┤
│ Block layer (bio, blk-mq)    or    NSD RPC to an NSD server      │
├──────────────────────────────────────────────────────────────────┤
│ LUNs / NVMe namespaces / NVMe-oF                                 │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ tesserad (Rust, userspace, tokio)                                │
│   membership, heartbeats, quorum, disk leases              §12   │
│   config store (Raft)                                      §12.2 │
│   manager roles: cluster manager, FS manager,              §5    │
│     allocation manager, quota manager                            │
│   recovery orchestration, fencing                          §13   │
│   admin API (gRPC over mTLS), CLI backend                  §19   │
│   policy engine, parallel admin workers                    §18   │
│   metrics exporter                                         §21   │
└──────────────────────────────────────────────────────────────────┘
```

Everything that can happen per `read()`/`write()` (token cache hits, token RPCs, block mapping, allocation from an owned region, I/O submission, NSD RPCs, metanode updates) runs in `tessera.ko`. Everything that runs at human or failure time scale (membership, Raft, role election, recovery orchestration, admin, policy) runs in `tesserad`, where it uses the normal Rust ecosystem and can crash and restart without taking down the kernel. If `tesserad` dies on a node, the kernel module keeps serving I/O until its disk lease expires (§12.5); a restarted daemon re-attaches to the running module.

### 1.4 Why no FUSE

A FUSE client pays at least two context switches and one copy per request, serializes on `/dev/fuse` queues, and can't integrate with the page cache's writeback, readahead and folio locking without round trips. For the targets in §1.2 (P3 needs ≤ 30 µs overhead; P13 needs ≤ 0.5 core per GB/s), the client must run in the kernel, submit bios directly to blk-mq and post RDMA work requests from the I/O path.

### 1.5 Why Rust in the kernel, and where C

Tessera uses a split model: everything that parses untrusted bytes or holds complex distributed state is safe `no_std` Rust (`tess-format`, `tess-proto`, `tess-core`, all `#![forbid(unsafe_code)]`) linked into the module; everything that talks to mature kernel frameworks (VFS, page cache, bio, sockets, RDMA verbs, genetlink, PR ioctls) is a thin C glue layer. Calls cross the boundary as plain function calls on borrowed byte slices with no copies, so the split costs nothing on the data path (§E.3). This avoids carrying Rust VFS/MM/net/RDMA bindings that are not in mainline, while keeping the code most prone to memory-safety bugs in safe Rust and shared bit-for-bit with userspace tools (mkfs, fsck, dump).

Rationale for Rust in the core:

- The data-path code parses untrusted-ish bytes all the time: on-disk blocks (possibly corrupt), wire messages (possibly from buggy peers). Safe Rust with explicit bounds checks removes the largest class of file system CVEs.
- Ownership makes the token/lock state machines (§8) explicit: a `Lock<'tok, Mode>` guard can't outlive the token that backs it.
- Rust-for-Linux provides VFS, block, folio and workqueue abstractions in mainline since 6.x; Tessera adds the missing bindings as a local `kernel` crate extension (§10.1) and upstreams them where possible.

---

## 2. Non-Goals

- No on-disk or wire compatibility with any other file system.
- No Windows, macOS or AIX clients. Linux only, x86_64 and aarch64, one pinned latest-stable kernel with `CONFIG_RUST=y` (§10.1).
- No FUSE client. A userspace library (`libtessera`) exists only for tools and tests (§23), never as a mount path.
- No managed NFS/SMB/S3 gateway in v1. Kernel `nfsd` re-export works through `export_operations` (§10.11).
- No WAN caching, cloud tiering or HSM in v1 (roadmap §24). Tiering *between pools inside the cluster* (NVMe ↔ SSD ↔ HDD) is not cloud tiering — it is a v1 goal (§1.1, §18).
- No declustered RAID or erasure coding in v1. Disks are RAID LUNs or replicated by Tessera.
- No hostile-client model: cluster nodes are trusted with root on the shared disks (§20.1).
- No byte-level deduplication or compression in v1.

---

## 3. Design Principles

1. **Avoid lock conflicts, don't just make them cheap.** Token traffic cost is dominated by the flush and invalidate I/O caused by conflicts, not by messages. Every subsystem is designed so the common case needs no cross-node message: whole-file tokens for single writers, sliced byte ranges for parallel sequential writers, per-node allocation regions, quota shares, inode reuse, token prefetch.
2. **Distributed locking by default, centralize where conflicts are frequent.** File data uses distributed byte-range tokens; inode size/mtime use a dynamically elected metanode; allocation uses region ownership with central hints; configuration uses one Raft log; fine-grained shared writes use data shipping.
3. **Hot path in the kernel, control path in userspace.** Kernel code is bounded, pre-allocates on the I/O path and never waits on Raft or on elections except during recovery barriers.
4. **Every on-disk structure is self-describing and checksummed.** Each block carries type, owner inode, generation, LSN and CRC32C, so scrub and fsck work block by block in parallel.
5. **Recovery never needs the failed node.** All state needed to recover a node is on shared disk (journal) or on survivors (token holdings).
6. **Fence before recover.** No journal replay or token release for a node until it is provably cut off from every disk (lease expiry plus optional hardware fencing).
7. **Small, equal work units for every parallel job** (rebalance, restripe, fsck, scans): block ranges, not whole files, and many threads per node.
8. **Zero copy on the data path.** Page cache folios are DMA targets for bios and RDMA; no bounce buffers on the fast path.
9. **One canonical mechanism per job.** One token protocol for all lockable objects, one RPC framing for all kernel messages, one journal format, one admin API. No parallel legacy paths.

---

## 4. Terminology

| Term | Meaning |
|---|---|
| Cluster | Nodes sharing one config store and one trust domain |
| Node | Linux host running `tesserad`, and `tessera.ko` if it mounts or serves |
| NSD | Network Shared Disk: a block device with a Tessera label and a cluster-wide NSD ID |
| NSD server | Node that serves block I/O for NSDs it can see |
| Failure group (FG) | NSDs that can fail together (same server, enclosure, rack). Replicas always land in different FGs |
| Storage pool | Named set of NSDs of uniform class and block size |
| File system (FS) | One namespace over a set of NSDs |
| Fileset | Sub-tree of an FS with its own inode space, quotas and snapshots |
| Block | Unit of striping and full allocation, 64 KiB to 16 MiB, fixed per pool |
| Subblock | 1/S of a block, smallest allocation unit |
| Fragment | Run of consecutive subblocks inside one block, used for small files and file tails |
| Token | Right of a node to grant local locks on an object in a mode, issued by a token server |
| Token server (TS) | Owner of one partition of the token space of an FS |
| Metanode (MN) | The only node allowed to write a given inode and its indirect blocks |
| Region | Lockable slice of an allocation map covering 1/n of every disk in a pool |
| LSN | Log sequence number, monotonic per node journal |
| Epoch | Cluster membership generation, increments on every membership change |
| Lease | Time-bounded right of a node to issue I/O to disks (§12.5) |
| Descriptor | Replicated FS superblock (§7.2) |
| Data shipping | Mode where file blocks are owned by nodes and I/O is forwarded to the owner (§8.5) |

---

## 5. Node Roles

Every node runs `tesserad`. Static designations (`quorum`, `manager`, `nsd-server`, `client`) are set by the admin in the config store; manager roles are elected at runtime among eligible nodes.

| Role | Count | Runs in | Responsibility |
|---|---|---|---|
| Client | any | `tessera.ko` + `tesserad` | Mounts file systems, does I/O |
| NSD server | 1..8 per NSD (ordered list) | `tessera.ko` | Serves block I/O for local devices |
| Quorum node | 3, 5 or 7 | `tesserad` | Raft voter for config store, membership quorum |
| Cluster manager (CM) | 1 = Raft leader | `tesserad` | Membership, epochs, leases, fencing, FS manager placement |
| FS manager (FSM) | 1 per mounted FS | `tesserad` + `tessera.ko` | Descriptor updates, disk changes, recovery coordination, hosts AM and QM, parallel admin jobs |
| Token server (TS) | P partitions per FS on up to `tokenServers` manager nodes | `tessera.ko` | Owns a hash partition of the token space |
| Allocation manager (AM) | 1 per FS, on FSM | `tessera.ko` | Region free-space stats and region assignment |
| Quota manager (QM) | 1 per FS, on FSM | `tessera.ko` | Quota shares |
| Metanode (MN) | 1 per in-use inode, dynamic | `tessera.ko` | Owns inode and indirect-block writeback |

### 5.1 Placement rules

- Quorum nodes should be in distinct failure domains (racks, PDUs). An even count is rejected.
- FS managers and token servers run only on `manager` nodes. The CM places each FSM on the least-loaded manager node, avoiding nodes that host other FSMs when possible.
- Token server partitions are spread round-robin over `tokenServers` manager nodes (default `min(8, #manager nodes)`), with the FSM node hosting none if at least 2 other manager nodes exist.
- Large clusters should dedicate manager nodes and keep tightly coupled MPI ranks off them. Small management overhead on one rank stalls all ranks at every barrier.

### 5.2 Role changes

A role move (planned or after a failure) is a CM decision written to the config store with a new *role epoch*. All kernel messages carry the sender's view of `(membership epoch, role epoch)`; a receiver with a newer view rejects with `STALE_EPOCH` and the sender refreshes from `tesserad`. This makes "talking to the old token server" a bounded, detectable error.

---

## 6. Storage Model

### 6.1 NSDs

An NSD is a block device (whole disk, partition, LUN, NVMe namespace, multipath device) carrying a Tessera label. Two label copies: at byte offset 4096 and at `size − 64 KiB`, aligned to 4 KiB.

```rust
#[repr(C)]
struct NsdLabel {
    magic: [u8; 8],          // b"TESSNSD\0"
    format: u16,             // label format version, 1
    flags: u16,
    sector_size: u32,        // logical sector size, 512 or 4096
    nsd_id: [u8; 16],        // UUIDv7, cluster-wide identity
    cluster_id: [u8; 16],
    fs_id: [u8; 16],         // all zero until the NSD joins an FS
    disk_index: u32,         // index in the FS disk table, u32::MAX if free
    _pad0: u32,
    size_bytes: u64,         // usable size recorded at labelling
    data_start: u64,         // first byte usable by the FS (default 1 MiB)
    data_end: u64,           // last usable byte + 1 (size − 1 MiB)
    created_at_ns: u64,
    label_gen: u64,          // bumped on every label rewrite
    _reserved: [u8; 388],
    crc32c: u32,             // over bytes [0, 508); struct is 512 bytes
}
```

Rules:

- A label is valid if magic, format and CRC match. If both copies are valid, the higher `label_gen` wins; if they differ, the loser is rewritten at next open.
- Discovery scans block devices from `/sys/block` (honouring `nsdDevices` include/exclude globs, §22) and reads labels. Device names are never used as identity. If a device is visible through `dm-multipath`, only the multipath device is used and its slaves are skipped.
- An NSD has an ordered server list (`servers: [NodeId; ≤8]`). Every node computes, per NSD, its *access path*: `Local(dev)` if it can open the device and the label matches, else `Remote(first reachable server)`. Paths are re-evaluated on NSD server failure and every `nsdPathRecheck` (default 60 s).
- `data_start`/`data_end` are 1 MiB aligned so FS blocks stay aligned to RAID stripes and NVMe pages.

### 6.2 Failure groups

- Every NSD belongs to exactly one failure group, an integer `fg: u32` chosen by the admin, or derived as `hash(rack, server)` by `tess nsd create --fg auto`.
- Replicas of one block always land in different FGs. If a pool has fewer FGs than the replication factor, `mkfs` / `tess fs set-repl` fail. If at runtime only one FG has free space, allocation returns `ENOSPC` rather than co-locate replicas, unless `strictReplication=no` (then the inode gets the `ILL_REPLICATED` flag, §14.4).
- Topology vectors (`fg = "1,2,3"` meaning site 1, rack 2, server 3) are accepted; replica placement maximizes distance at the highest differing level first. This supports stretched two-site clusters with one replica per site.

### 6.3 Storage pools

- `system` is mandatory and holds all metadata. NSDs in `system` have a usage of `metadataOnly` or `dataAndMetadata`.
- Additional data pools (`data`, `nvme`, `archive`, ...) hold file data only (`dataOnly`).
- Each pool has fixed `block_size`, `subblocks_per_block`, and a striping method (§10.6). Typical layouts:
  - `system`: NVMe, 256 KiB blocks, metadata replication 2 or 3.
  - `data`: HDD RAID6 LUNs, 8 MiB blocks (matches 8+2 × 1 MiB RAID stripe), data replication 1.
  - `fast`: NVMe, 1 MiB blocks, data replication 2.
- A file's data lives in exactly one pool, chosen at create time by placement rules (§18.3) and moved by migration rules or `tess file migrate`.
- Pool capacity, free space and fragmentation are tracked per region (§9) and exposed in `tess df`.

### 6.4 Disk usage and states

Per NSD in an FS:

| Field | Values |
|---|---|
| usage | `metadataOnly`, `dataOnly`, `dataAndMetadata`, `descOnly` (holds only a descriptor replica; used as a tiebreaker, §12.4) |
| availability | `up`, `down`, `recovering`, `unrecovered` |
| status | `ready`, `suspended` (no new allocation), `emptying` (being drained), `replacing`, `to-be-emptied`, `removed` |

Transitions are always made by the FSM and recorded in the descriptor:

```
            start/resync ok
   ┌──────────────────────────────┐
   ▼                              │
 up/ready ──I/O errors > thresh──► down ──tess disk start──► recovering
   │                                                          │
   │ tess disk suspend                     resync failed ◄────┘
   ▼                                          │
 up/suspended                                 ▼
   │ tess disk remove                     unrecovered
   ▼
 up/emptying ──all blocks moved──► removed
```

- I/O error policy: a disk is marked `down` after `diskErrorThreshold` (default 3) failed I/Os in 60 s that also fail on retry through another path. A single transient error causes a path failover, not a state change.
- While a disk is `down`, writes to blocks with a replica on it go to remaining replicas, and the block is recorded in that disk's *missed-update log* (MUL, §14.2) so that `start` only resyncs what changed.
- With replication 1, a `down` disk makes affected files return `EIO` for those blocks; the rest of the FS keeps working. If a `down` disk holds the only copy of metadata needed for a mount, the FS goes into `panic-unmount` (§13.7).

---

## 7. On-Disk Format

All multi-byte integers are little-endian. All structures are `#[repr(C)]` with explicit padding; layouts are fixed by `static_assert`-equivalent tests (§23.1). Format changes follow §19.6.

### 7.1 Disk addresses and block pointers

```rust
/// 12 bytes. Addresses one subblock-aligned location.
#[repr(C, packed)]
struct DiskAddr {
    disk: u32,       // index in FS disk table; 0 = null address
    sub: u64,        // subblock number from data_start of that disk
}

/// One logical block of a file: up to MAX_REPL (3) replicas.
#[repr(C)]
struct BlockPtr {
    addr: [DiskAddr; 3],  // unused replicas zero
    nsub: u16,            // subblocks used: S for a full block, fewer for a fragment
    flags: u16,           // per-replica STALE bits (0..2), UNWRITTEN (prealloc), ZERO
    _pad: u32,
}   // 44 bytes, padded to 48 for alignment
```

- `disk == 0` is reserved as null so a zeroed pointer is a hole.
- `UNWRITTEN` marks preallocated blocks (`fallocate`); reads return zeros without I/O, the first write clears the flag through the metanode.
- `STALE[i]` marks replica `i` as not up to date (written while its disk was down); reads skip stale replicas; resync clears the bit (§14.2).
- For FSes created with `maxReplicas=1` or `2`, a compact pointer variant with 1 or 2 addresses (16/28 bytes) is used; the variant is a descriptor feature bit fixed at mkfs.

### 7.2 File system descriptor

The descriptor (FS superblock) lives at `data_start` of a *descriptor set* of NSDs: 1, 3 or 5 disks, chosen by the FSM to be in distinct FGs (and distinct sites when topology vectors exist). Each replica occupies 1 MiB with two alternating 512 KiB slots (A/B) so an interrupted write never destroys the last good copy.

```rust
struct FsDescriptor {
    hdr: BlockHeader,                // type = DESC
    fs_id: [u8; 16],
    cluster_id: [u8; 16],
    name: [u8; 64],
    desc_gen: u64,                   // bumped on every update
    format_version: u32,             // on-disk format version (§19.6)
    compat: u64, ro_compat: u64, incompat: u64, // feature bits
    created_at_ns: u64,
    hash_salt: [u8; 16],             // directory hash key
    inode_size: u32,                 // 512, 1024, 4096
    max_repl_data: u8, max_repl_meta: u8,
    def_repl_data: u8, def_repl_meta: u8,
    n_pools: u16,
    sys_block_shift: u8,             // system pool block size (log2), resolves the
    sys_sub_shift: u8,               //   BlockPtrs below before the pool table is read
    n_disks: u32,
    n_regions_meta: u32,             // regions in the system pool map
    n_ino_regions: u32,              // inode alloc map regions (Appendix I.8)
    inode_file_root: BlockPtr,       // root of inode 1 block map
    root_fileset_ino: u64,           // inode of the root directory (2)
    journal_table: BlockPtr,         // system file mapping node slot -> journal
    disk_table: BlockPtr,            // system file with DiskEntry[]
    pool_table: BlockPtr,
    fileset_table: BlockPtr,
    snapshot_table: BlockPtr,
    quota_files: [u64; 3],           // inode numbers: user, group, fileset
    policy_ino: u64,                 // installed policy text and compiled form
    log_slots: u32,                  // max concurrent mounting nodes
    mount_gen: u64,                  // bumped at each "first mount after clean"
    state: u32,                      // CLEAN, MOUNTED, NEEDS_RECOVERY, PANIC
    _reserved: [u8; ...],            // padded to 4 KiB
}

struct DiskEntry {
    nsd_id: [u8; 16],
    pool: u16, usage: u8, avail: u8, status: u8, _pad: [u8; 3],
    fg: [u32; 3],                    // topology vector
    size_sub: u64,                   // usable subblocks
    mul_ino: u64,                    // missed-update log inode (0 if none)
    added_gen: u64,                  // desc_gen when added
}
```

Rules:

- **Read**: a node reads both slots of every reachable descriptor replica and accepts the highest `desc_gen` present on a *majority of the descriptor set*. If no majority is readable, mount fails with `ENODEV` ("descriptor quorum lost"). This is what stops a partitioned minority with SAN access from mounting a stale view.
- **Write**: only the FSM writes. It writes the inactive slot of every replica with `desc_gen + 1` and FUA, then considers the update committed once a majority acknowledge. Replicas that failed are rewritten later; a replica with a lower generation is repaired on next FSM takeover.
- The descriptor set is re-chosen by the FSM when a member goes `down` or is removed, and when the disk table changes FG coverage.
- The descriptor is small and fixed size; variable data (disk table, pool table, filesets) lives in system files pointed to from it, which are ordinary journaled metadata.

Implemented: the descriptor names its own set (`desc_disks`, up to 5 disk indexes; all zero in file systems made before, read as the first 1/3/5 disks). mkfs picks 1, 3 or 5 ready disks (as many as the file system has: 1–2 → 1, 3–4 → 3, 5+ → 5) on as many failure groups as possible (`pick_desc_set`). A mount reads both slots of every disk that is not down and takes the highest generation held by a strict majority of the set that generation names; a newer generation that could still have a majority among the disks not read means the quorum is lost, not a fallback (`choose_descriptor_on`). There is no FSM yet: when a `MOUNT_PREPARE` marks a disk of the set down and a ready disk of another failure group (or any other ready disk) can replace it, a mounted node takes the barrier in `XW`, re-reads the descriptor past its cache and writes the next generation naming the new set — the old set's disks that are up stay — to the new set (`Fs::move_descriptor`); every node re-reads the descriptor when the barrier comes back. Disk addition, the descriptor-named blocks getting copies (`tess fs set-copies --meta`) and moves all write the next generation the same way (`write_descriptor`, re-reading first).

### 7.3 Block header

Every metadata block starts with:

```rust
#[repr(C)]
struct BlockHeader {
    magic: u32,          // per block type, e.g. 0x5445_494E "TEIN" for inode blocks
    block_type: u16,     // INODE, IND, DIR, ALLOC, JNL, DESC, XATTR, QUOTA, ...
    version: u8,
    level: u8,           // indirection level for IND blocks, 0 otherwise
    fs_id_lo: u64,       // first 8 bytes of fs_id
    owner_ino: u64,      // owning inode, 0 for FS-global
    owner_gen: u32,      // owner inode generation
    _pad: u32,
    logical: u64,        // logical block number inside the owner
    lsn: u64,            // journal LSN of the last change applied (node slot in top 12 bits)
    crc32c: u32,         // over whole block with this field zero
    _pad2: u32,
}   // 56 bytes
```

- `lsn` encodes `(slot: 12 bits, seq: 52 bits)`. Replay applies a record only if the block's LSN for that slot is older; because a block can be modified by several nodes over time, each metadata block also keeps a small per-block *recent writers* array (4 × `(slot, seq)`) in its trailer; replay compares against the entry for its own slot and treats a missing slot as "older" (§13.2).
- On read, a CRC or owner mismatch is a metadata error: the reader retries from another replica and, if that one is good, rewrites the bad replica (self-heal). If all replicas fail, the inode is marked `CORRUPT` and operations on it return `EUCLEAN`; the FS stays mounted.
- Data blocks have no header. Optional data checksums (§14.5) are stored separately.

### 7.4 System files

| Inode | Name | Content |
|---|---|---|
| 1 | inode file | All inodes, fixed-size records |
| 2 | root directory | `/` of the root fileset |
| 3 | disk table | `DiskEntry[]` |
| 4 | pool table | Pool definitions |
| 5 | alloc map (per pool) | Directory of per-pool alloc map files, which are inodes 64.. |
| 6 | journal table | `slot -> (node_id, journal inode)` |
| 7 | fileset table | Fileset records (§15.2) |
| 8 | snapshot table | Snapshot records (§15.1) |
| 9..11 | quota files | user / group / fileset quota records |
| 12 | policy file | Installed policy text, compiled bytecode |
| 13 | inode alloc map | Free/used bit per inode, region-split like block maps |
| 14 | MUL directory | Missed-update logs per disk |
| 15..63 | reserved | |

System files are ordinary files from the allocator's view, with metadata replication, never visible in the namespace and exempt from quota.

### 7.5 Inode file and inodes

- The inode file (inode 1) is a sparse file of fixed-size inode records (`inode_size`, default 4 KiB, minimum 512 B). Inode number `i` is at byte offset `i × inode_size`. Inode file blocks live in the `system` pool and are read and written as whole metadata blocks (e.g. 64 inodes per 256 KiB block).
- The inode file grows in *inode chunks* (default 64 × blocks) on demand. Free inodes are tracked in the inode alloc map (inode 13), split into regions like block maps (§9.1), so each node allocates inodes from its own region without conflicts.
- Implemented (`tess-core::fs`): the inode file is a regular block-mapped system file whose block 0 is the descriptor's `inode_file_root`; inode 1's own tail maps the rest. New inode-file blocks are allocated 64 at a time (4 MiB, 4,096 inodes with the defaults) when an inode number beyond the mapped part is first used: growing changes the inode file's record and indirect blocks, which every node reads, so it should happen rarely. A node that holds the inode file's object token caches its block map (`Fs::ifile_map`, dropped when the token goes, the cache is dropped or a pointer of the inode file changes), so an inode lookup does not walk it. Inode allocation searches a region's map from the last inode this node took there (wrapping around) and skips full regions by their header count. A create that has to read an inode record unit reads the following units of that block whose tokens it holds too (one read for up to 32 record units, which token prefetch, §8.5a, usually brought along). Inode records are cached and journaled per subblock (a record never straddles a subblock), so `inode_size` must divide the subblock size; the defaults are 64 KiB blocks of 32 × 2 KiB subblocks and 1 KiB inodes.
- Inode numbers are never reused while their generation would wrap; `generation` increments on each reuse so NFS handles `(ino, gen)` stay unique.

```rust
#[repr(C)]
struct DiskInode {
    hdr: InodeHeader,           // 24 B: magic u32, version u8, pad[3], lsn u64, crc32c u32 (whole record), ino_lo u32 (owner check)
    mode: u32, nlink: u32,
    uid: u32, gid: u32,
    size: u64,
    nsub: u64,                  // allocated subblocks (for st_blocks)
    atime: Ts, mtime: Ts, ctime: Ts, btime: Ts,   // Ts = { sec: i64, nsec: u32, _pad: u32 }
    generation: u32,
    flags: u32,                 // INLINE_DATA, INLINE_XATTR, IMMUTABLE, APPEND, NODUMP,
                                // ILL_REPLICATED, ILL_PLACED, CORRUPT, ORPHAN, DATA_CSUM,
                                // DATA_SHIP_DEFAULT, DIR_HASHED
    pool: u16,
    repl_data: u8, repl_meta: u8,
    levels: u8,                 // 0 = pointers in inode, 1..4 indirect levels
    _pad0: [u8; 3],
    fileset: u32,
    parent_hint: u64,           // first parent, for policy path reconstruction
    snap_link: u64,             // snapshot chain (§15.1)
    xattr_blk: BlockPtr,        // overflow xattr block, null if none
    acl_id: u64,                // shared ACL id (§16.2), 0 = mode bits only
    rdev: u64,
    change_count: u64,          // i_version for NFS change attribute
    dir_max_depth: u8,          // directories: max bucket depth D (§7.8)
    _pad1: u8,
    xattr_len: u16,             // bytes of inline xattrs at the end of the tail
    _reserved: [u8; 20],
    tail: [u8; inode_size - 256],  // variable: block pointers | inline data | inline xattrs
}
```

Tail layout, selected by `flags`:

- **Direct pointers**: `(inode_size − 256 − inline_xattr_len) / 48` `BlockPtr`s. With 4 KiB inodes and no inline xattrs: 80 pointers, i.e. 640 MiB of a file with 8 MiB blocks without any indirect block.
- **Indirect**: when `levels ≥ 1`, the tail pointers point to indirect blocks of `BlockPtr`s. A 256 KiB indirect block in `system` holds 5,459 pointers (payload minus 56 B header and 32 B trailer). Four levels with 8 MiB data blocks: 80 × 5459^3 × 8 MiB ≫ 2^63 B.
- **Inline data** (`INLINE_DATA`): files up to `inode_size − 256 − inline_xattr_len` bytes (≈3.7 KiB) live in the tail, with no data block. Grows out to a fragment when written past the limit. Symlink targets up to that size are inline.
- **Inline xattrs** (`INLINE_XATTR`): packed at the end of the tail, growing down; small POSIX ACLs and `security.*` labels fit here.

### 7.6 Blocks, subblocks and fragments

- Block size per pool: power of two, 64 KiB to 16 MiB. Defaults: `system` 256 KiB, data pools 4 MiB.
- Subblocks per block `S`: power of two, 32 to 1024. Default: smallest `S` that makes a subblock ≥ 8 KiB (so 4 MiB → 512 subblocks of 8 KiB; 256 KiB → 32 of 8 KiB).
- A file's last logical block, if not full, may be a *fragment*: `nsub < S` consecutive subblocks inside one physical block. All other logical blocks are full blocks.
- When a file with a fragment tail grows, the tail is extended in place if the following subblocks are free in the same block, else reallocated to a full block (copy-on-grow, done during writeback, no read-modify-write of the user data since the data is in cache).
- Files smaller than one subblock and larger than inline size use a 1-subblock fragment.
- Implemented so far: one pool (`system`) of 64 KiB blocks (directory blocks are whole FS blocks and the `DIR` payload format addresses at most 64 KiB); every file block is a full block, fragments and inline data are not used yet, and data and metadata have one replica.

### 7.7 Allocation maps

- One alloc map file per pool. For each physical block of each disk: an `S`-bit bitmap of used subblocks (`S/8` bytes).
- The map is split into `n` regions (descriptor `n_regions_*`, default `max(64, 4 × expectedNodes)`, fixed at mkfs, can only be multiplied by 2 online with `tess fs alloc-split`). Region `k` holds the bitmaps for blocks `[k·B_d/n, (k+1)·B_d/n)` **of every disk `d`** in the pool. So one region can always allocate a full stripe across all disks.
- Region on-disk layout, one or more metadata blocks:

```rust
struct RegionHeader {
    hdr: BlockHeader,              // type = ALLOC
    region: u32,
    n_disks: u32,
    free_full: [u32; n_disks],     // free full blocks per disk in this region
    free_sub: [u64; n_disks],      // free subblocks per disk
    // followed by per-disk bitmap segments
}
```

- In memory, an owner of a region builds per-disk free indexes: a bitmap of fully free blocks plus a per-run-length free list for fragments (bucketed by `nsub` power of two). Allocating a full block on disk `d` or an `m`-subblock fragment is O(1) amortized.
- Freed blocks are not reusable until the journal record of the free is durable (prevents reuse-before-commit).
- Implemented encoding: a region's map is a set of `ALLOC` metadata blocks, each a *segment* covering a run of blocks of one disk. Segment payload: `region u32, disk u32, first_block u64, n_blocks u32, sub_shift u8, pad[3], free_full u32, pad u32, free_sub u64` (40 B), then the bitmap (`n_blocks × S` bits, 1 = used, LSB first). The counters are redundant and verified against the bitmap on every read.

### 7.8 Directories

- A directory is a file whose data is directory blocks of `dirBlockSize` (default 32 KiB, 4 KiB to 256 KiB, fixed at mkfs) in the `system` pool.
- Directories with ≤ ~3.5 KiB of entries live inline in the inode.
- Larger directories use **extendible hashing**:
  - `h = SipHash-1-3(key = hash_salt, name)`, 64 bits.
  - Buckets are selected by the **top** bits of `h`: at depth `d` the bucket prefix is `h >> (64 − d)`. Depth is capped at 46 so names that share `key = h >> 18` never separate.
  - The logical block of the bucket with prefix `p` at depth `d` is `bitreverse_d(p)` (the `d` prefix bits read in reverse order). Then splitting block `b` at depth `d` creates block `b + 2^d`, as with classic low-bit extendible hashing. Entries whose hash bit `63 − d` is set move to the new block; both blocks now have depth `d + 1`. Other blocks are untouched.
  - The directory file is sparse; holes mark buckets not yet split. To find a name's block, start from the largest depth `D` (stored in the directory inode as `max_depth`) and walk down: block `bitreverse_D(h >> (64 − D))`; if it's a hole, try `D − 1`, etc. The FS keeps a per-directory in-memory *depth bitmap* so lookup normally reads exactly one directory block.
  - Each block records its own depth in its header, so the walk is verifiable.
- Block format: header, payload `count u16, heap u16, pad u32`, then a slot array of `u16` entry offsets sorted by `(key, coll)`, free space, and entries packed from the end, each 8-byte aligned:

```rust
struct DirEntry {
    ino: u64,
    hash: u64,
    gen: u32,
    coll: u16,
    ftype: u8,
    name_len: u8,
    name: [u8; name_len],   // not NUL-terminated, 1..=255
}
```

- The bucket depth of a directory block is stored in the block header `level` field.

- Each entry stores `coll: u16`, the smallest index unused among entries with the same 46-bit `key`. `(key, coll)` is unique per directory, defines the in-block order, and gives the `readdir` cookie `((key << 16) | coll) + 3` (≤ 62 bits; 0–2 reserved for start, `.` and `..`). Because buckets are prefixes of `h`, walking buckets in prefix order is global cookie order, stable across splits, and safe for NFS re-export and `telldir`.
- A bucket that would overflow only from names sharing one key chains to an overflow block (practically never).
- Directory blocks never shrink online except via `tess dir compact` (offline-safe, online-locked), which merges sibling buckets when both are < 25 % full.

### 7.9 Journals

#### 7.9.1 Layout

- Each mounting node is assigned a *log slot* (0..`log_slots`−1) at first mount; the slot is recorded in the journal table (inode 6) as `slot -> (node_id, journal_ino, size)`. Slots are sticky per node so a node reuses its own journal.
- A journal is a system file in `system`, default 64 MiB (`journalSize`, 16 MiB to 1 GiB), replicated like metadata, preallocated contiguous where possible.
- Implemented (`tess-core::fs::jnl`): physical logging only. Every sync writes one commit group `TxBegin, BlockImage × n, TxEnd{n}` covering every dirty metadata unit (a block or one inode subblock), flushes the journal disks, then writes the units home and flushes again; each page's `tail_lsn` is the first LSN of its group, so replay needs only the newest group. Mount reads the whole journal of its slot, finds the newest valid page, walks back to its `tail_lsn`, and if the slot is `DIRTY` in the journal table re-applies complete groups (incomplete ones are discarded). The logical record kinds of Appendix H are encoded and fuzzed but not yet written. A metadata block's CRC is computed once, at commit (`Cache::seal_dirty`), not after every operation that changes it, and checked once when the block is read from disk (directory blocks and allocation map segments get their full structural check then too, not on every access). Writes that follow each other in the I/O queue to adjacent locations of one disk go out as one I/O of up to 256 KiB, in order, so a commit's journal pages and its units' home writes are a few large I/Os; adjacent metadata reads are merged the same way.
- The journal is a circular log of 4 KiB *log pages*. Each page:

```rust
struct LogPageHeader {
    magic: u32,             // "TJNL"
    slot: u16,
    used: u16,              // bytes of records in the page
    seq: u64,               // LSN of first record in page (seq part)
    wrap: u32,              // number of times the log wrapped; detects old pages
    n_records: u16,
    flags: u16,             // COMMIT (page ends a commit group)
    tail_lsn: u64,          // oldest LSN still needed at time of write
    crc32c: u32,            // over the whole page with this field zero
}   // 48 bytes; records follow, each padded to 8 bytes
```

- Exact encoding (offsets): magic 0, slot 4, used 6, seq 8, wrap 16, n_records 20, flags 22, tail_lsn 24, reserved 32..40, crc32c 40, pad 44..48.

- A record never crosses a commit group, but may span pages (continuation flag).

#### 7.9.2 Records

Records are *logical-physical redo*: they name the target metadata block and describe a change idempotently.

```rust
enum LogRecord {
    InodeSet    { ino: u64, gen: u32, fields: InodeFieldMask, values: InodeDelta },
    InodeInit   { ino: u64, gen: u32, image: Box<DiskInodeFixed> },
    InodeFree   { ino: u64, gen: u32 },
    PtrSet      { ino: u64, level: u8, logical: u64, slot: u16, ptr: BlockPtr },
    DirInsert   { dir: u64, block: u64, entry: DirEntryOwned },
    DirRemove   { dir: u64, block: u64, hash: u64, name: SmallName },
    DirSplit    { dir: u64, from: u64, to: u64, depth: u8 },
    AllocSet    { pool: u16, region: u32, disk: u32, sub: u64, n: u32 },   // mark used
    AllocClear  { pool: u16, region: u32, disk: u32, sub: u64, n: u32 },   // mark free
    InoAllocSet { region: u32, ino: u64 },
    InoAllocClear { region: u32, ino: u64 },
    XattrSet    { ino: u64, name: SmallName, value: SmallBytes },
    XattrRemove { ino: u64, name: SmallName },
    QuotaDelta  { kind: u8, id: u32, bytes: i64, inodes: i64 },
    BlockImage  { addr: DiskAddr, image: Box<[u8]> },   // full image for complex changes (dir compaction)
    TxBegin     { tx: u64 },
    TxEnd       { tx: u64 },
}
```

- Every multi-block operation (create, unlink, rename, truncate step, split) is a transaction `TxBegin..TxEnd`. Replay applies only transactions whose `TxEnd` is durable; partial transactions are discarded. Since nothing is written to home locations before its transaction commits (WAL), discarding is safe.
- Records are idempotent: `Set`/`Clear`/`Insert`/`Remove` check current state and the block LSN.

#### 7.9.3 Rules

1. **WAL**: a dirty metadata block may be written to its home location only after the journal is durable up to the block's latest LSN.
2. **Ordered data**: for newly allocated data blocks (not overwrites), the data I/O completes before the transaction that publishes the pointer commits. Overwrites of existing blocks need no ordering.
3. **Free after commit**: freed blocks and inodes are not reused until the freeing transaction is durable.
4. **Token coverage**: a node may log a change to an object only while holding a write-mode token on it. Hence after a node dies, everything in its journal is still covered by tokens the survivors cannot get until replay is done (§13).
5. **Tail advance**: the log tail moves forward when all blocks dirtied by records before it are written back. A background *log flusher* writes dirty metadata in LSN order once the log is > 50 % full; at 90 % new metadata transactions wait (back-pressure, `tessera_journal_full_waits_total`).
6. **Group commit**: a commit happens when a transaction requests sync (`fsync`, `O_SYNC`, directory `fsync`, token revoke needing flush) or after `journalCommitInterval` (default 5 ms) or when 256 KiB of records are pending. A commit is one sequential write with FUA (or write + flush if FUA is unsupported) to each journal replica.

#### 7.9.4 Revoke-driven flush

When a node must give up a write token (§8.2), it must make the covered metadata durable so the next holder reads current state from disk. Two choices, chosen per object type:

- **Flush**: commit journal, write back covered dirty blocks, then release. Used for inodes and indirect blocks covered by metanode logic (they go to the MN anyway).
- **Log-only**: commit journal and ship the block image or dirty delta to the new holder with the token grant (*token-with-data*, §8.2.4). Used for directory blocks and alloc regions, where hot ping-pong is common and writing home each time would cost two I/Os per hand-off.

With log-only hand-off, the same block may have outstanding records in several nodes' journals. The block's `recent writers` trailer (§7.3) tracks this; replay of one node's journal applies only records newer than the block's LSN for that node's slot, and survivors that later wrote the block have already incorporated the dead node's changes (they received the image).

---

## 8. Distributed Locking

### 8.1 Model

Two layers:

- **Tokens** are held by nodes, granted by a token server. A token in mode `M` on object `X` means: no other node holds a conflicting token on `X`, so this node may cache `X` and grant local locks compatible with `M` without asking anyone.
- **Local locks** are held by threads (syscalls) inside a node, granted by the node's local lock manager against tokens it already holds. Taking a local lock is a few atomics when the token is cached.

Repeated access to the same object from the same node costs one token RPC, ever, until another node conflicts.

### 8.1.1 Lockable objects

```rust
enum TokenKey {
    Inode     { ino: u64 },                    // inode attributes and existence
    Metanode  { ino: u64 },                    // right to be MN (§8.6)
    Range     { ino: u64 },                    // byte-range token space of a file (§8.4)
    DirBlock  { dir: u64, bucket: u64 },       // one hash bucket of a directory
    DirName   { dir: u64, hash: u64 },         // optional fine name lock (create/unlink in hot dirs)
    AllocRegion { pool: u16, region: u32 },
    InoRegion { region: u32 },
    Xattr     { ino: u64 },
    Quota     { kind: u8, id: u32 },
    FsGlobal  { what: u16 },                   // config/descriptor, snapshot barrier, etc.
    Flock     { ino: u64 },                    // BSD/POSIX advisory locks (§10.10)
}
```

Keys hash (`xxh3_64(key)`) into `P` token partitions (default `P = 1024`, fixed per mount epoch), and partitions map to token server nodes by the TS table published by the FSM. `Range` keys for one inode always hash to one partition so a file's byte-range state is never split.

### 8.1.2 Modes

Generic modes, used by all keys except `Inode`:

| Mode | Meaning | Compatible with |
|---|---|---|
| `NL` | null, placeholder | all |
| `RO` | read, cache clean copies | `NL`, `RO` |
| `XW` | exclusive write | `NL` |
| `SHIP` | data-shipping group ownership (`Range` only, §8.5) | `NL` |

Inode tokens use an extended mode set to support concurrent writers (§8.6):

| Inode mode | Allows | Conflicts with |
|---|---|---|
| `rs` | read stable attrs (mode, uid, nlink…) and data within the cached size | `xw` |
| `ws` | shared write: grow size, set mtime, add blocks via MN | `xw`, `rx` |
| `rx` | read exact size/mtime (stat, read past EOF) | `ws`, `xw` |
| `xw` | exclusive: truncate, utimes, chmod, chown, unlink last link | all except `nl` |

`stat()` takes `rx`; `write()` takes `ws`; `read()` within known size takes `rs`; plain `open()` takes `rs`. So N writers on N nodes hold `ws` together and never conflict among themselves; a `stat` on another node revokes `ws` down to `rs`, which forces writers to flush deltas to the MN (§8.6), then gets `rx`.

The full compatibility matrix is generated from a table in `tok/modes.rs` and tested exhaustively (§23.2).

### 8.2 Token protocol

#### 8.2.1 Messages

All token messages use the kernel RPC framing (§11.2).

```rust
struct TokAcquire {
    req_id: u64,
    epochs: Epochs,                 // membership epoch, role epoch
    flags: u32,                     // TRY (no revoke), PREFETCH, WITH_DATA
    keys: Vec<TokReq>,              // batched: 1..=64 keys in one message
    revoke_replies: Vec<TokRevokeReply>, // second round only (§8.2.2)
}
struct TokReq {
    key: TokenKey,
    mode: Mode,
    required: Range64,              // only for Range keys: [off, end)
    desired: Range64,               // only for Range keys
}
struct TokGrant {
    req_id: u64,
    results: SmallVec<[TokResult; 4]>,
}
enum TokResult {
    Granted { key: TokenKey, mode: Mode, range: Range64, seq: u64, data: Option<BlockImageRef> },
    Busy    { key: TokenKey, holders: Vec<NodeId>, revoke_ticket: u64 },   // holders non-empty
    Denied  { key: TokenKey, err: TokErr },    // STALE_EPOCH, RECOVERING, NOMEM
}
struct TokRevoke {                      // node -> holder
    ticket: u64,
    key: TokenKey,
    want_mode: Mode,                    // mode the holder may keep (downgrade target)
    range: Range64,                     // range that must be given up (Range keys)
    requester: NodeId,
    deadline_ms: u32,
}
struct TokRevokeReply {
    ticket: u64,
    key: TokenKey,
    kept_mode: Mode,
    kept: Vec<Range64>,                 // what the holder still holds
    seq: u64,                           // grant seq the holder had (stale check, B.3)
    data: Option<BlockImageRef>,        // for log-only hand-off
}
struct TokRelinquish { keys: Vec<(TokenKey, Mode, Range64)> } // voluntary, batched, ≤ 1024
// Keys other than Range carry Range64::FULL in range fields; Inode keys use
// only the inode modes and NL, all other keys only the generic modes.
```

#### 8.2.2 Acquire flow

Two messages to the TS at most, regardless of how many holders conflict:

```
Requester R             Token server TS               Holders H1..Hk
    │ TokAcquire(keys) ────►│
    │                       │ no conflict: grant
    │◄──── TokGrant(Granted)│
    │
    │ (conflict case)       │
    │◄── TokGrant(Busy,     │
    │     holders, ticket)  │
    │ TokRevoke ───────────────────────────────────────►│ (in parallel)
    │◄────────────────────────────────── TokRevokeReply │
    │ TokAcquire(keys, revoke_replies) ─►│
    │                       │ verify replies, update table, grant
    │◄──── TokGrant(Granted)│
```

- The requester, not the TS, fans out revokes and collects replies, so TS work is O(1) per acquire.
- The TS validates that replies match its table (`seq` numbers per key); stale replies cause another `Busy` round. Livelock is prevented by the ticket: while a ticket for key `X` is outstanding, the TS queues other acquires for `X` behind it (FIFO per key) instead of answering `Busy` to them.
- A holder that doesn't answer within `deadline_ms` (default 3 × RTT + flush budget, min 5 s) is reported by the requester to the TS, which escalates to the CM as a suspected node failure (§12.3). Tokens are never forcibly taken from a live member; they're only freed after fencing and recovery.

#### 8.2.3 Holder side of a revoke

On `TokRevoke` a holder:

1. Marks the token `revoking`; new local lock requests that conflict with `want_mode`/`range` block.
2. Waits for existing conflicting local locks to drain (in-progress syscalls finish).
3. Makes covered state durable or transferable (§7.9.4): writeback dirty folios in the range for `Range` keys; push inode deltas to MN for `ws`→lower; journal commit for metadata.
4. Invalidates cached data that the new mode doesn't let it keep (e.g. folios in a revoked range, cached directory blocks for `XW` revokes).
5. Downgrades or splits the token and replies.

Revoke handling runs on a dedicated per-CPU high-priority workqueue so it is never stuck behind application I/O.

#### 8.2.4 Token-with-data

For `DirBlock`, `AllocRegion`, `InoRegion` and `Quota` keys, a revoke reply can carry the current block image (or a delta) by RDMA from the holder's cache (`BlockImageRef` is an RDMA key + length, or inline bytes for TCP). The new holder installs it in its cache, avoiding a disk write by the old holder and a disk read by the new one. The block remains dirty and is the new holder's responsibility; the old holder's journal records for it become redundant (§7.9.4).

#### 8.2.5 Prefetch, batching and caching

- **Batching**: `open()` of a file for write acquires `Inode(rs→ws)`, `Metanode`, and `Range(whole file)` in one `TokAcquire`. `create()` acquires `DirBlock`/`DirName`, `InoRegion` (if not held) and the new `Inode(xw)` in one message.
- **Prefetch**: a `readdir` followed by `stat`s (the `ls -l` pattern, detected as ≥ 4 `getattr` on inodes of one directory within 100 ms) triggers parallel prefetch of inode tokens and inode blocks for the next 256 entries, using up to `inodePrefetchThreads` (default 8) worker threads. Target: P8.
- **Caching**: tokens are kept after `close()` and after the inode leaves the dentry cache, until memory pressure (§8.7) or a revoke. Deleted inodes keep their `Inode`/`Metanode`/`Range` tokens and are reused by the next local create from the same `InoRegion`, so create/delete churn in private directories generates no token traffic.

### 8.3 Token servers

#### 8.3.1 State

Per partition, the TS keeps:

```rust
struct TokPartition {
    id: u32,
    epoch: (u64, u64),
    keys: HashMap<TokenKey, KeyState>,   // swiss-table, preallocated slabs
    mem_bytes: AtomicU64,
}
struct KeyState {
    seq: u64,                             // bumped on each change
    holders: Holders,                     // SmallVec of (NodeId, Mode) for non-range keys
    ranges: Option<RangeTree>,            // for Range keys: interval tree of (Range64, NodeId, Mode)
    queue: VecDeque<PendingAcquire>,
}
```

- Memory per non-range key with 1 holder: ~64 B. A 64 GiB manager node with 16 GiB budget per FS holds ~250 M token entries.
- **Memory cap**: when `mem_bytes` exceeds `tokenMemLimit` (default 25 % of RAM split over local partitions), the TS asks the nodes holding the most tokens (by count) to relinquish their LRU unused tokens (`TokShrink` with a target count). Nodes answer with batched `TokRelinquish`.

#### 8.3.2 Partitioning and scale

- `P` partitions over `T` token server nodes. Throughput target per TS node: ≥ 1 M token ops/s over RDMA (one core per 250 K ops/s; partitions are pinned to cores, lock-free per partition because a partition is single-threaded).
- Moving a partition (TS node added/removed, rebalancing) uses the same rebuild as failure (§13.3) but only for that partition, with clients briefly retrying `Busy(MOVING)`.

#### 8.3.3 TS failure

State is soft. A new TS for a partition rebuilds it by asking every member node for the tokens it holds in that partition (`TokReport`), see §13.3. During rebuild, acquires for that partition get `Denied(RECOVERING)` and clients retry with backoff; tokens already held keep working, so I/O on cached tokens never stops.

### 8.4 Byte-range tokens

The `Range { ino }` key holds an interval tree. Ranges are rounded to block boundaries of the file's pool (data blocks are also the allocation unit, so two nodes must never write the same block concurrently).

Rules:

1. **First access**: the first node to want a range gets `[0, ∞)` in the requested mode. Single writer behaves like whole-file locking, one RPC.
2. **Required vs desired**: each request carries `required` (the blocks the current syscall touches) and `desired` (likely future). Defaults by detected pattern (§10.5):
   - sequential forward at offset `o`: `desired = [o, ∞)`
   - sequential backward: `desired = [0, o + len)`
   - strided with stride `s`, record `r`: `desired` = the run of the next 16 records' blocks, but as one contiguous interval only if `r ≥ s/2`; otherwise required-only
   - random: `desired = required`
   - `MPI_File_set_view` hints via `ioctl(TESS_IOC_RANGE_HINT)` override.
3. **Revoke only the required part**: the TS revokes from holders only what conflicts with `required`, then grants the largest sub-interval of `desired` that contains `required` and doesn't conflict with what other nodes still hold.
4. **Holder trimming**: a holder whose file is closed gives up its whole range. A holder still writing sequentially at `o1` asked for a range at `o2 > o1` gives up `[o2, ∞)`; if `o2 < o1` it gives up `[0, o1)`. In general the holder keeps the interval containing its current access cursor and ahead in its direction, up to the requested boundary.
5. **Readers**: `RO` ranges are shared among readers; a writer revokes only conflicting readers' ranges, and readers drop cached folios in the revoked range.
6. **Fragmentation bound**: if a file's range tree exceeds `rangeTokenMaxIntervals` (default 4096) the TS answers new requests on that file with `Granted` of required only and sets `SUGGEST_DATASHIP` (§8.5) in the reply; the client logs a one-time hint and, if the file was opened with `O_TESS_AUTOSHIP` or the fileset has `autoDataShip=yes`, switches the file to data shipping.

Result: N processes each writing a contiguous segment of one shared file need one token exchange each, then run at full speed (target P4).

### 8.5 Data shipping mode

For fine-grained shared access (records smaller than a block, interleaved between nodes), token ping-pong forces a read-modify-write and a flush per hand-off. Data shipping replaces locking with ownership:

- Enabled per file per *ship group* by `ioctl(TESS_IOC_DATASHIP_START, {group_id, nodes[], block_assignment})`, normally from the Tessera ROMIO/MPI-IO driver at `MPI_File_open` (collective). All member nodes must call it; the FSM-free protocol uses the file's MN as coordinator.
- While active, the group holds `Range[0,∞)` in a special `SHIP` mode, owned by the MN on behalf of the group. Non-members that access the file are blocked until the group ends (or get `EBUSY` with `O_NONBLOCK`).
- Each block `b` of the file has an owner `owner(b) = nodes[(b / chunk) mod |nodes|]` (`chunk` default 1 block, or caller-supplied map for aligned collective buffering).
- A `read`/`write` from any member is split per block and forwarded as `ShipRead`/`ShipWrite` RPCs (RDMA write of the user data into the owner's buffer) to block owners, which apply them to their cache. The owner does all I/O and allocation for its blocks.
- No POSIX atomicity across blocks is promised in this mode (MPI-IO semantics); per-call atomicity within one block holds.
- `TESS_IOC_DATASHIP_END` (or group member failure) flushes every owner's blocks, sends final size/mtime to the MN, and releases `SHIP`.

Target: P5.

### 8.5a Implemented so far

`tess-core::tok` and `tess-core::svc`, with C glue in `kernel/vfs/tok.c` and `kernel/net/call.c`:

- **Keys and modes.** Every key is used in `RO`/`XW` mode. Metadata tokens cover the core's metadata cache units (`tess_core::fs::Ctx::lock`):
  - `InodeRec{unit}`: one inode record unit (the subblock that holds `sub_size / inode_size` inode records, the unit that is cached and journaled together). It covers the inodes' attributes, block pointers in the tail, and inline data (short symlinks).
  - `InodeObj{ino}`: every metadata block owned by inode `ino` (directory blocks, indirect blocks). Freeing them (truncate, unlink, an xattr list moving back inline) needs `XW`, so no other node can keep a freed block cached.
  - `AllocRegion{pool 0, region}`: the alloc map segments of one allocation region on every disk. `InoRegion{region}`: one inode allocation map block.
  - `FsGlobal{what: 2}`: the journal table (log slot states, changed at mount and unmount).
  - System files whose records and mappings never change after mkfs (disk and pool tables, alloc and inode map files, journals) need no token. Per-slot journal pages are private to their node.
  - The core checks tokens itself. An operation that touches a unit whose token it lacks fails with `FsError::NeedTok` (`TESS_NEED_TOK`) and names the key (`Fs::want_tok`). `TESS_RUN` drops the mount lock, acquires the token from the token server and retries the operation from the start, with nothing applied. The keys an operation asked for stay pinned until it ends, so a revoke waits for the operation instead of taking a token from under it while it fetches the next one. They are pinned in key order (`(key type, id)`): a key that sorts before an already pinned one unpins every key after it, and the tail is taken again in order. A node only ever waits for a key while pinning smaller ones, so pins never form a cycle between nodes (`struct tess_tokset`, at most 64 keys pinned per operation; more are taken unpinned). Each unit read under a token is tagged with it. When a token goes to `NL` its units leave the cache (`Fs::tok_changed`); when `XW` is given up, the whole journal is synced and checkpointed first.
  - Metadata tokens are never pinned. A token acquired for an operation is protected from revokes until that operation finishes (`tess_fs_tok_used`) or for 100 ms. Two nodes that each hold what the other's operation needs take turns; after 8 rounds a random pause breaks a lockstep.
  - `Range{ino}` covers a whole file, `[0, ∞)`. It protects the file's cached data, size and mtime, and is pinned for a whole VFS operation (taken before the mount lock).
  - Not yet: `DirBlock`/`DirName` (a directory is one key), the inode modes (`rs`/`ws`/`rx`) and the metanode, and byte ranges (G37).
- **Token server.** It runs on the node named by the file system's `token_server` (configuration file). It keeps one table per file system and is selected by the critical `EXT_FS_ID` (0x8001) extension on `TOK`/`TOKREV` requests.
- **Acquire flow.** The acquire follows §8.2.2: `TokAcquire`, then on `Busy` parallel `TokRevoke` to the holders, then `TokAcquire` with their replies. The server applies a reply only if its `seq` matches the holder's current grant, and repeats `Busy` otherwise. A grant reply is installed only after the mount lock is taken again, so a reply can arrive after the client already gave up a newer grant of the same key (two operations asked at once); the client remembers the seq of grants it gave up and ignores replies that are not newer (seqs come from one counter per file system on the server, so they keep growing when a key's state is dropped; a client forgets them when it reports to a new server) (installing one made the node use cached blocks that others had changed: lost updates).
- **Writer first.** When an `XW` request is answered `Busy`, the server records that node as the key's waiter. Until it is granted, other nodes asking for the key get `Denied{Recovering}` (retry shortly), unless they already hold what they ask for. A waiter that never returns gives way after 64 turned-away requests. `Flock` and `Open` keys are exempt, so non-blocking lock attempts never wait. Without this, readers that had just given a key up took it straight back before the writer's retry (three nodes creating files passed the inode file's object token around about 2,000 times per run). The kernel retries a refused acquire after 1 ms, doubling up to 100 ms.
- **Token prefetch.** An acquire may carry extra keys (`tess_tok_acquire_with_once`, at most 63): the server grants each one nobody holds in a conflicting mode and never revokes for them. A request for an inode record unit carries the record units and the `Open`, `InodeObj` and `Range` keys of this node's next free inodes (`Fs::next_inode_keys`), so a create needs no round trip of its own; an unlink's `Range` acquire carries the file's `InodeObj` and `Open`. Extras are installed without the post-grant grace, so they can be revoked at once.
- **Hold window.** A token that comes back to a node that gave it up (or lowered it) before is kept for `HOLD_MS` (50 ms) before a revoke proceeds (forced after 100 ms), so nodes working in one shared directory do a batch of operations per handoff instead of one; a handoff costs a commit and a checkpoint. Only keys of user files and directories (`InodeObj`/`Range` of inodes from `FIRST_USER` on) and inode record units are held: holding the inode file's object token, which every node needs a moment when it grows, made nodes creating in their own directories wait for each other.
- **Lost grants.** A grant whose reply never reaches its requester (the request timed out, the reply came late) leaves a holder the node does not know of, and every later request for the key got `Busy` forever. The ticket of a revoke round is the last grant seq of the file system when the round started; a holder that has nothing of the key and no token request in flight answers `seq = NOTHING_HELD` (`u64::MAX`, `TokClient::end_revoke_idle`), and the server drops its holder entries with a seq up to the ticket. A node with a request in flight answers seq 0 as before (the grant may still arrive and be installed).
- **Gaps.** There are no FIFO tickets per key yet (the waiter rule is one slot). A just-granted token is protected from revokes for 100 ms so that its requester can use it once.
- **Loopback.** A node acquiring from itself loops the RPC back through `Node::call` without a socket.
- **Holder side.** Revokes are handled on `tessera_svc`, following §8.2.3:
  - Wait until local pins drain.
  - For `META` give-ups: commit the journal, then drop all clean cached metadata and bump `meta_gen`, which invalidates dentries via `d_revalidate`.
  - For `Range` give-ups: write back dirty folios and push size/mtime with `write_inode`, then invalidate the page cache.
- **Restart and unmount.** When a peer restarts (new boot id), the server drops its tokens. Unmount relinquishes every token.
- **What each operation takes.**
  - Reads and writes take the file's range token for the whole syscall.
  - `getattr` re-reads attributes under `META RO` unless `AT_STATX_DONT_SYNC` is set.
  - `write_inode` publishes size and mtime only while the node holds the range token in `XW` (`size_valid`).
  - In-core inodes are keyed by `(ino, generation)`, so a number reused by another node is a new inode.

### 8.6 Metanodes

#### 8.6.1 Election

The first node to open an inode acquires the `Metanode { ino }` token in `XW`. Later nodes request it with `TRY`; on `Busy` they learn the holder's `NodeId` from the reply and treat it as MN without revoking. Only the MN reads the inode and indirect blocks from disk for writing, and only the MN writes them back.

When the MN's inode leaves its cache and no local opens remain, it relinquishes the MN token. A node that later sends it a request gets `NOT_METANODE` and races to acquire the token itself. So the MN tends to be a node actually using the file.

#### 8.6.2 Concurrent writers

Writers hold `Inode(ws)`. Each keeps a local *inode delta*:

```rust
struct InodeDelta {
    max_size: u64,          // largest end offset written
    max_mtime: Ts,
    ctime: Ts,
    nsub_delta: i64,        // allocated subblocks added
    new_ptrs: Vec<(u64 /*logical*/, BlockPtr)>,
    seq: u64,               // per (node, ino) monotonic
}
```

- Writers allocate data blocks themselves from their own alloc regions (§9), within byte ranges they hold, so no two nodes allocate the same logical block.
- Deltas are pushed to the MN (`MnUpdate` RPC) when: the delta has ≥ 64 new pointers, every `mnUpdateInterval` (default 1 s), on `fsync`, on `close`, on revoke of `ws` or of the covering byte range.
- The MN merges: `size = max`, `mtime = max`, pointers installed into its cached inode/indirect blocks, `nsub += delta`. It journals the merge in its own log. `MnUpdate` is idempotent by `(node, seq)`.
- Non-monotonic changes (`truncate`, `utimes`, `ftruncate` down, `fallocate PUNCH_HOLE`) need `Inode(xw)`, which revokes all `ws` holders (who flush deltas first).

#### 8.6.3 Readers and stat

- A `stat` takes `rx`, which conflicts with `ws`. Revoke of `ws` makes every writer push its delta to the MN and downgrade to `rs`; then the stat reads the merged inode from the MN (`MnGetattr` RPC, served from MN memory) or from disk if the MN is the requester.
- A `read` that reaches beyond the locally known size needs exact size, so it also takes `rx` for that check. Reads inside the known size need only `rs`.
- To keep `ls -l` on files being written cheap, `rx` grants are *leased* to the reader for 1 s with a `ws` holder allowed to re-acquire `ws` after the lease, so a monitoring loop doing `stat` every few seconds costs one revoke round per call, not a permanent stall.

#### 8.6.4 MN failure

If the MN dies, writers that pushed deltas without an MN *commit ack* (acks are sent after the MN's journal commit) resend them to the new MN after recovery. The new MN reads the inode from disk after the dead node's journal is replayed (§13.2) and re-applies resent deltas; idempotence by `(node, seq)` makes duplicates harmless.

### 8.7 Client token cache

- Per node: `tok::Cache`, a sharded (per-partition) hash map `TokenKey -> LocalToken` with per-token local lock queues.
- Local lock acquire on a cached compatible token: atomic increment of a per-mode counter, no allocation, no global lock. Target ≤ 100 ns.
- Size limit `maxTokensPerNode` (default 4 M or 10 % of RAM). LRU eviction of unused tokens is batched into `TokRelinquish` messages (up to 1024 keys each) every 100 ms when above 90 % of the limit.
- Tokens are tied to kernel objects: an `Inode` token pins nothing, but losing it invalidates the cached `struct inode` attributes (`I_TESS_STALE` flag) and the dentries of a directory losing `DirBlock` tokens are invalidated via `d_invalidate` on next revalidate.

---

## 9. Space Allocation

### 9.0 Pools (implemented)

- A file system has up to 16 pools; pool 0 is `system` and holds all metadata, the others hold file data only (`dataOnly` disks). The pool table (I.2) lists them; each pool has its own alloc map file, inode `64 + pool id` (user inodes start at 80). A disk's segments sit at a fixed place in its pool's map: disks of the pool in index order, each with `n_regions × ceil(ceil(blocks / n_regions) / seg_capacity)` blocks, so a later disk never moves another disk's segments. `AllocRegion{pool, region}` tokens cover a pool's segments of one region.
- `tess fs create NAME --nsd d1 --nsd d2@fast:dataOnly --pool fast [--default-pool fast]`; `tess pool list FS [--mount DIR]` shows pools, disks and space (`POOL` genetlink command, per-disk free-block counts read without tokens).

- `tess fs add-disk FS nsd[@pool:usage]` (implemented offline): the `ADD_DISK` genetlink command mounts the file system alone like fsck (every log slot must be clean), builds the disk's alloc map segments (`Fs::add_disk`, one transaction per region; the descriptor area is marked used), appends it to the disk table, commits and checkpoints, writes the next descriptor generation with one more disk on the new descriptor set (the inactive slot of disks that held it), and writes the new disk's labels last. A crash before the descriptor leaves the old file system intact (the extra segments are unreferenced); the command is then simply run again (the label check accepts a disk labelled for exactly this index).
- `tess fs add-disk` while mounted (implemented): on a node that mounts the file system, the `ADD_DISK` command opens the new disk on that mount (its label is checked as one being added) and runs the same steps under the barrier token in `XW` (`Fs::add_disk`): every other node commits, checkpoints and stops. When the barrier comes back, a node re-reads the disk table; a disk in it that its mount cannot reach yet makes the operation fail with `NeedDisk` (`TESS_NEED_DISK`), and the kernel waits for the mount request naming the disk (tesserad pushes it once `tess` has updated the configuration, up to 60 s), opens it, checks its label against the file system and hands it to the core (`Fs::disk_joined`), then retries. The reload drops every clean cached unit, since the allocation map files grew without a token of their own, and takes the descriptor that names the new disk once it is there. A mount's disk array is allocated for 256 disks so it never moves under I/O that reads it without the mount lock.

### 9.1 Region ownership

- A node allocates blocks only from regions for which it holds `AllocRegion(XW)`. It keeps 1 to `maxOwnedRegions` (default 4) regions per pool.
- Owning a region means: the node caches its bitmaps, updates them in memory, journals `AllocSet`/`AllocClear` in its own log, and writes the region back lazily (or ships it with token-with-data on revoke).
- Because a region covers 1/n of every disk, a node can lay out a full stripe from one region (§10.6).
- Inode allocation uses the same scheme with `InoRegion` over the inode alloc map.

### 9.2 Allocation manager

The AM (on the FSM node) keeps loosely current free-space stats per region:

```rust
struct RegionStats {
    free_full: Vec<u32>,     // per disk
    free_sub: u64,
    owner: Option<NodeId>,
    last_report: Instant,
}
```

- At mount of the FS on the FSM, the AM reads every region header (one small read per region, parallel) to build stats. With 4,096 regions this is ≤ 1 s on NVMe (target P11).
- Each owning node sends `AllocReport { region, net_full_delta[], net_sub_delta }` every `allocReportInterval` (default 10 s) and on relinquish.
- When a node needs a region (first write, or current region below `regionLowWater` = 5 % free on any disk of the stripe set), it sends `AllocWant { pool, need_full, need_sub, prefer_disks }`. The AM answers with a region number chosen as: unowned, enough free space on the requested disks, not recently owned by another node, randomized among the top 8 candidates. The node then takes the `AllocRegion` token normally.
- The AM publishes a *region owner hint table* (compressed, delta-encoded) to all nodes every `allocHintInterval` (default 30 s) and on change.

### 9.3 Freeing

- Deleting or truncating a file frees blocks in many regions. For each freed block, the freeing node looks up the region's owner in the hint table:
  - region owned by itself → journal `AllocClear` locally;
  - owned by another node → batch into `AllocFree { region, addrs[] }` RPC to that owner, which applies it under its own token;
  - unowned → acquire the region token briefly (or have the AM pick a node), apply, release.
- Large deletes run asynchronously: `unlink` of the last link moves the inode to the per-fileset *orphan list* (`ORPHAN` flag, journaled), returns, and a background reclaim thread walks the block map in chunks of 4,096 pointers, sending frees. A crash leaves the inode on the orphan list; reclaim resumes at next mount (§13.6).
- Implemented: the last unlink (or rename over the last name, or `O_TMPFILE`) sets `ORPHAN` on the inode and `UsedFlagged` in the inode map in its transaction; the inode map is the orphan list. Every open file pins an `Open{ino}` token in `RO`; a pinned `Open` token is kept on revoke, like `Flock`. The node that drops the last reference takes `Open` in `XW` without waiting and frees the file in bounded steps; if another node has it open, that node's last close refreshes the link count, drops the dentry and frees it. Each mount scans the inode maps for orphans nobody has open (`Fs::orphans`). Offline fsck counts orphans and frees them with `--repair`.

### 9.4 Placement within a region

- Data: for logical block `L` of a file with stripe base `s0` (random per file, chosen at create) over the pool's ordered disk list `D[0..k)`, the target disk is `D[(s0 + L) mod k]` under `stripeMethod=roundRobin`. `balancedRandom` picks the disk among `k` with probability proportional to free space, avoiding the last 4 disks used for this file. `capacity` weighting is used when disk sizes differ by > 20 % (§10.6.2).
- Replicas: replica `r` of block `L` is placed on the disk with the largest FG distance from replicas `0..r`, preferring the disk next in the round-robin order among eligible ones.
- Metadata (inode file, directories, indirect blocks) follows the same rules in `system`.
- Fragments are placed on the same disk as the file's previous block when possible, in partly used blocks with the smallest sufficient free run (best fit), to keep small files dense.

### 9.5 Preallocation and `fallocate`

- `fallocate(mode=0)` allocates full blocks with `UNWRITTEN` set.
- `FALLOC_FL_PUNCH_HOLE` and `ZERO_RANGE` take `Inode(xw)` and the covering byte range, free or flag blocks, and journal.
- Implemented: preallocation, `PUNCH_HOLE` and `ZERO_RANGE`, in chunks of 64 blocks per transaction (`kernel/vfs/file.c`). Preallocated blocks are flagged `UNWRITTEN` in their `BlockPtr` (`Create::Unwritten`): reads, readahead and direct reads see a hole, fiemap reports `FIEMAP_EXTENT_UNWRITTEN`, and the first write zeroes the block and clears the flag in the same transaction (`Create::Data`). `ZERO_RANGE` frees and preallocates, so it writes nothing. `COLLAPSE_RANGE` and `INSERT_RANGE` (whole 64 KiB blocks) move block pointers, not data (`Fs::shift_blocks`, `Create::Place`): collapse frees the range and moves later blocks down from the lowest, insert moves them up from the highest, so every target is a hole; 64 blocks per transaction. `SEEK_DATA`/`SEEK_HOLE` and FIEMAP walk the block map a subtree at a time (`Ctx::next_mapped`).
- Writeback of sequential files preallocates ahead in units of `writeBehindBlocks` (default 4 × number of disks in pool) to keep stripes contiguous.

### 9.6 ENOSPC

- Each node reserves space it has promised to dirty pages (*delalloc reservation*), drawing from owned regions. When a node can't get a region with free space, it asks the AM for an exhaustive search (`AllocWant{ urgent }`), which may steal unused space by asking owners to relinquish idle regions.
- `ENOSPC` is returned only when the AM confirms no region has space in the pool (after all owners reported within the last 2 s). Root-reserved space: `reservedPercent` (default 1 %).

---

## 10. Kernel Client and Data Path

### 10.1 Module structure

`tessera.ko` is built out of tree against one pinned latest-stable kernel (currently 7.2.x, `CONFIG_RUST=y`) using that kernel's Rust toolchain pin. The pin moves forward deliberately, not every release. It consists of:

| Crate / dir | Kind | Content |
|---|---|---|
| `kernel/*.c` | C | VFS ops, address_space ops, bio submission, bdev open, TCP/RDMA transport, genetlink, PR/NVMe reservations, workqueues, locks, tracepoints |
| `tess-kabi` | Rust, `no_std`, the only crate with `unsafe` | `extern "C"` entry points over `tess-core`; turns C `(ptr, len)` into slices; implements `BlockIo`/`Rpc`/`Clock` over C function tables; kernel allocator and panic handler |
| `tess-format` | Rust, `no_std`, safe | On-disk structs, encode/decode, CRC, validation. Shared with userspace tools |
| `tess-proto` | Rust, `no_std` + `alloc`, safe | Wire messages, framing, versioning. Shared with `tesserad` |
| `tess-core` | Rust, `no_std`, safe | Token client/server, MN, allocator, journal logic, written against traits (`BlockIo`, `Transport`, `Clock`) |

`tess-core` compiles both into the kernel module (as a static library linked with the C objects) and into the userspace tools (`tess-tools`, `libtessera`), so format, journal and allocator logic is unit- and property-tested in userspace and exercised end-to-end on the VM cluster (§23.3). The Rust side uses only `core` and `alloc`, never the kernel's `kernel` crate.

### 10.2 VFS integration

- `file_system_type "tessera"`, `mount -t tessera <fsname> /mnt` (fs name, not device). `mount` passes the request to `tesserad` over genetlink; the daemon checks membership, picks a log slot, gets the descriptor view and hands it to the module, which builds the `super_block`.
- Uses the new mount API (`fs_context`), `iomap` is **not** used for buffered I/O because block mapping must go through tokens and the MN; Tessera implements `address_space_operations` (`read_folio`, `readahead`, `writepages`, `dirty_folio`, `write_begin/write_end`, `invalidate_folio`, `release_folio`, `direct_IO` via its own DIO path, `migrate_folio`).
- Large folios are enabled (`mapping_set_large_folios`) up to the pool block size (capped at `MAX_PAGECACHE_ORDER`) so a 4 MiB block is one folio when possible.
- `inode_operations`: `lookup`, `create`, `mkdir`, `mknod`, `symlink`, `link`, `unlink`, `rmdir`, `rename` (with `RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`), `setattr`, `getattr` (honours `AT_STATX_DONT_SYNC` to skip `rx`), `listxattr`, `get_inode_acl`, `set_acl`, `fiemap`, `tmpfile`, `fileattr_get/set`.
- `dentry_operations.d_revalidate`: a dentry is valid without RPC while the node holds `RO` on the `DirBlock` that contains the name (or negative entry); otherwise revalidate with one lookup.
- `super_operations`: `alloc_inode`, `destroy_inode`, `write_inode` (no-op: MN handles), `evict_inode`, `sync_fs`, `statfs` (from AM cached stats, refreshed every 5 s), `show_options`, `freeze_fs` (for snapshots).
- `export_operations` for NFS (§10.11).
- Implemented (`kernel/vfs/`): `mount -t tessera <fsname> <dir>` (via `tess fs mount`) after `tesserad` or `tess` sent `MOUNT_PREPARE`; `lookup`, `create`, `mkdir`, `mknod`, `unlink`, `rmdir`, `rename` (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`; one transaction, a directory is never moved below itself), `link`, `symlink`/`get_link` (targets inline in the inode tail when they fit, else in one data block written before the commit), `setattr`, `getattr`, `readdir` (`.`/`..` synthesized, positions are the directory cookies of §7.8), `statfs`, `sync_fs`, `evict_inode` (frees unlinked inodes), buffered I/O with PAGE_SIZE folios (`read_folio`, `writepages`, `write_begin/write_end`, `fsync`). Every call into the core runs under one per-mount mutex with `memalloc_nofs_save`; metadata I/O runs synchronously under it, data I/O outside it. Size and mtime of buffered writes reach the core through `write_inode`. A periodic work commits dirty metadata every 5 s. Since step 3 every operation runs under tokens (§8.5a): any number of nodes mount one file system concurrently. Since then: readahead, direct I/O, `O_TMPFILE`, `fallocate`, fiemap, `FS_IOC_SHUTDOWN` and NFS export (`kernel/vfs/export.c`: handles are inode number and generation, plus the parent's when connectable; `get_parent` uses the directory's parent hint). Not yet: large folios.

### 10.3 Read path (buffered)

```
read(fd, buf, len, off)
  ├─ local lock Inode(rs)                         (cached token: ~100 ns)
  ├─ if off+len > known size: local lock Inode(rx) (may revoke ws)
  ├─ local lock Range(RO, [blk(off), blk(off+len)))  (token RPC on miss)
  ├─ filemap_read()  → page cache hit → copy out
  └─ on miss: tess_readahead()
        ├─ map logical blocks → BlockPtr (inode tail / indirect, cached)
        ├─ choose replica (§10.6.4)
        ├─ build bios (direct) or NSD read RPCs (remote), one per block
        └─ submit all in parallel, completion unlocks folios
```

Mapping lookups use a per-inode *extent cache* (maple tree of `logical -> BlockPtr`) filled from indirect blocks, so steady state is a tree lookup.

### 10.4 Write path (buffered)

```
write(fd, buf, len, off)
  ├─ local lock Inode(ws), Range(XW, required=[blk(off),blk(off+len)), desired per §8.4)
  ├─ delalloc reservation of blocks/subblocks (§9.6), quota share check (§17.2)
  ├─ write_begin: get folio; read-modify-write only if partial block and block exists
  ├─ copy in, mark dirty, update local InodeDelta (size, mtime)
  └─ return
writeback (tess_writepages, per inode, per contiguous dirty range):
  ├─ allocate real blocks for delalloc ranges from owned region (stripe-aware)
  ├─ submit data bios / NSD writes for all replicas in parallel
  ├─ on completion: journal PtrSet (if this node is MN) or add new_ptrs to delta → MnUpdate
  └─ clear dirty
```

- Implemented: `tess_writepages` gathers the dirty folios of each file system block into one batch (one disk write through a bounce buffer from a per-mount pool). Batches that cover whole blocks and follow each other in the file form groups of up to 32 blocks, mapped in one transaction (`Fs::map_whole_range`); workers on the `tessera_wb` workqueue write the group's blocks at once (up to 64 blocks in flight), and the last to finish marks the group written in one transaction (`Fs::written_range`) before it ends the folios' writeback, so a folio evicted early never reads its block while it is still unwritten. One map and one completion transaction per block, each under the mount lock, had kept the workers waiting on it. The writes of a sequential stream overlap and reach every disk of a striped file at once. A batch that covers a whole block maps a new block unwritten (`TESS_MAP_WHOLE`, no zeroing) and clears the flag after its write (`Fs::written`), so the block goes to disk once and a crash in between reads as zeroes. A batch that covers only part of a block (including one ending at EOF) maps it normally, which zeroes a new block first: an unwritten block left by a partial batch could be zeroed by a later writeback of its other folios while the first write is in flight. Bytes past EOF are zeroed in the bounce buffer, never in the folio (folios are unlocked during writeback, and an extending write may already have put data there). Once free space falls below the node's RAM, a write reserves its blocks first (`Fs::alloc_range`), so it gets `ENOSPC` instead of filling memory with data that cannot be written. Not yet: delalloc, write-behind per stream, NSD writes to all replicas in parallel.
- **Write-behind**: dirty data is flushed when `dirty > writeBehindBytes` per inode (default 2 × stripe width) for sequential streams, so streams keep all disks busy instead of waiting for the global dirty threshold.
- **Partial block writes** to existing blocks read the block first (RMW). Sub-4 KiB unaligned writes on NVMe pools read only the touched 4 KiB sectors (*sector RMW*), since data blocks are not checksummed by default.
- `fsync`: writeback the file's dirty range, wait, push delta to MN with `SYNC` flag (MN commits its journal before ack), commit own journal if it holds metadata changes.

### 10.5 Access pattern detection and prefetch

Per open file, the *pattern detector* keeps the last 8 accesses `(offset, len)` and classifies:

| Pattern | Detection | Prefetch |
|---|---|---|
| Sequential forward | `off_i = off_{i−1} + len_{i−1}` ± 1 block, 3 times | window starts at 2 blocks, doubles to `prefetchMax` (default `min(256 MiB, 2 × stripe width)`) |
| Sequential backward | same, decreasing | same window, backward |
| Strided | constant `off_i − off_{i−1} = s`, 3 times | next 16 records |
| Random | none of above | none, except `readahead` of 1 block when `len < block` and block is cold |
| Hinted | `posix_fadvise`, `ioctl(TESS_IOC_PREFETCH, ranges[])` | as given |

- Prefetch I/O is issued in parallel to as many disks as the window spans, using a per-FS prefetch thread pool (`prefetchThreads`, default 64 per node) so one application thread can drive the whole pool.
- A shared *buffer pool budget* (`pagepoolMax`, default 25 % of RAM, min 1 GiB) caps Tessera folios; above 90 % prefetch windows shrink; the kernel's normal reclaim also applies (folios are regular page cache).
- `pagepoolPinned` (default 0) can pin a minimum amount for latency-sensitive deployments.

- Implemented (POC, G29): `struct tess_pattern` per open file (`kernel/vfs/file.c`, last 8 reads); forward sequential is the kernel's readahead with the window set to `prefetchMax` = 2 × stripe width (min 4 blocks, max 256 MiB); backward reads prefetch the window before them, strided reads the next 16 records; `posix_fadvise(WILLNEED)` and `ioctl(TESS_IOC_PREFETCH)` (up to 16 ranges) prefetch under the range token. Readahead reads each block on the `tessera_ra` workqueue (`prefetchThreads` = 64 per node), the folios locked until read. Counters `tessera_prefetch_ios_total`, `tessera_prefetch_ranges_total`.

### 10.6 Striping and replication

#### 10.6.1 Stripe layout

- A file's data is striped block by block over the disks of its pool (§9.4). Stripe width `W = #disks in pool × block size`.
- No separate LVM: the FS knows topology (servers, FGs, paths), balances by it, and can route around slow disks.

#### 10.6.2 Heterogeneous disks

`stripeMethod`:

- `roundRobin` (default when sizes within 20 %): maximal throughput.
- `capacity`: disk `d` gets weight `size_d / Σ size`, implemented by a weighted round robin sequence of length 1,024 precomputed per pool. Trades throughput for space.
- `balancedRandom`: as §9.4.

#### 10.6.3 Replicated writes

- All `R` replica writes are issued in parallel; the write completes when all succeed. If a replica's disk is `down`, or the write fails and the disk transitions to `down`, the write completes with the remaining replicas, sets `STALE[r]` in the pointer and records the block in the disk's MUL (§14.2).
- If fewer than `minReplicas` (default 1) replicas succeed, the write fails with `EIO`.

#### 10.6.3a Implemented: mirrored disks

- `tess fs create NAME --nsd a+b --nsd c+d` builds every disk of the file system from a mirror group of NSDs (`FsConfig.disks`, one entry `a+b[+c]` per disk; every disk has the same number of copies, and the NSDs of a group must be on different nodes). The core addresses logical disks, and a block's location is the same on every member. `MkfsDisk.mirrors` gives each member its own label, written through a member selector in the I/O disk number (`fs::member_disk`, bits 24+).
- The module's disk layer (`kernel/blk/disk.c`) writes to every member that is `up` or `recovering`. A write succeeds once one `up` member took it. Reads go to the first `up` member that answers. A remote member whose server is unreachable is retried until it is declared `down` (at most 30 s).
- NSD states live in the configuration (`NsdConfig.state`) and reach every module with `MOUNT_PREPARE`: `ClusterConfig::mark_down` sets the NSDs of a failed node `down`. `tess nsd stop` and `tess nsd start` change them by hand. `start` sets `recovering`, waits for the new epoch, then runs `RESYNC` on its node's mount. It walks the extents the allocation map marks used (plus the descriptor area), compares per-64-KiB checksums from both members (`NsdSum`, computed by the server for remote ones), and copies only the chunks that differ. Passes repeat until one copies nothing; then it sets `up`.

- `tess fs set-mirrors NAME N [--nsd X]...` (implemented) changes the number of mirrors of every disk while the file system is mounted. Adding: each new NSD's label is made to name the file system and its disk (`JoinDisk` on its node's daemon: the label must be free and its data area at least the disk's), the configuration appends it to its mirror group as `recovering` (written, not read), every module takes the new member (`tess_disks_members`: members are only appended, published with a release store, opened on first I/O with their label checked), and `tess` resynchronizes it (`RESYNC`) and sets it `up`. Dropping: the last copies leave the groups; a module whose configuration no longer names a member reads its state as down and stops writing to it; then their labels are freed. A dropped member keeps its slot on a node that mounts the file system, so a copy added there again needs a remount.

#### 10.6.3b Implemented: block copies (GPFS replication)

- A data block's `BlockPtr` holds 1 to 3 copies (`addr[0..]`), each on a disk of another failure group (`Ctx::alloc_ptr`: the first striped as before, each further one on a disk of a failure group none of the earlier copies is in, from the disk after the last copy's; with fewer failure groups than copies, fewer copies, like GPFS `strictReplication=whenpossible`). Disks that are down get nothing new (`AllocState.down`, from the NSD states of each `MOUNT_PREPARE`).
- How many: each file's `repl_data` (new files take the file system's default), at most the maximum fixed at `tess fs create --copies N --max-copies M` (descriptor `def_repl_data`/`max_repl_data`). `tess fs set-copies FS N` changes the default (`FsConfig.data_copies`, sent with `MOUNT_PREPARE`) and runs a `REPLICATE` job that gives every file N copies (GPFS `mmchfs -r` with `mmrestripefs -R`); `tess file set-copies PATH N` changes one file at once (`mmchattr -r`); `tess fs restripe --replicate` gives every block its file's count.
- I/O: the core hands the embedder every copy (`IoReq` carries `Alts`, `tess_io.alt`, `tess_fs_map` returns a `tess_loc`). The kernel (`copies_io`) writes every copy on a disk that is not down: done once the copies on up disks have it (one failing fails the write); a copy on a recovering disk is written, its errors ignored. Reads go to the first copy on an up disk that answers, the next one on an error.
- Stale copies (§14.2, GPFS missed updates): a data block written in place while a disk holding one of its copies is down gets that copy's `STALE` bit (`ptr_flags::STALE_MASK`, bit i for copy i) in the same transaction that maps it for the write (`bmap` with `Create::Data`/`Whole`, `Ctx::write_ptr` for partial zeroing), as long as another copy stays fresh. A copy a write skips because its disk went down meanwhile, or that fails on a recovering disk, is reported by the kernel (`tess_fs_missed_data` for page and direct I/O writes with the block's inode and logical number in `tess_loc`, `tess_fs_missed_copy` for queued zero and copy writes, whose block `Tx::owners` records) and marked before the next commit (`Fs::mark_missed`). Stale copies are never read (`Ctx::locs` leaves them out) and never written except by the repair; a block that is copied (snapshot copy-on-write, moves) gets fresh copies.
- Repair (§14.2): a disk without mirrors that comes back is `recovering`; `tess nsd start` runs a `REPAIR` job over every file (`MoveSel::Repair`): each stale copy on the disk is rewritten from a fresh copy and its bit cleared, and blocks written while it was down get the copies they lack (they may go to the recovering disk). Then the disk is `up`. When a node failed while the disk was down, the writes it was making may have skipped the disk without their copies being marked: the configuration then records `full_repair` for the NSD and the job rewrites every copy on it (`MoveSel::RepairAll`, argument bit `REPAIR_ALL`). The scan still visits every inode (no missed-update log); only the copies it rewrites differ.
- Moves (migration, emptying a disk, restripe) move each copy that has to move, to a disk of a failure group the block's other copies are not in; restripe moves first copies only. Snapshots share and release every copy; fsck counts each copy as a reference.
- Metadata copies (GPFS `-m`): `tess fs create --meta-copies N --max-meta-copies M` (descriptor `def_repl_meta`/`max_repl_meta`; mkfs refuses fewer metadata failure groups than copies). Every metadata block has N copies on metadata disks of different failure groups: mkfs places the inode file, the system tables, the inode and allocation maps and the journals that way (the descriptor's `BlockPtr`s name every copy), and `alloc_meta_ptr` gives new indirect, directory, xattr and inode-file blocks and system file blocks N copies.
- Metadata I/O: the cache is keyed by a unit's first copy and keeps its other copies (`Cache::alts`), set whenever the block is reached through its pointer (`Ctx::unit`, `Ctx::sub_unit` for inode and shadow records inside a block, journal pages): reads go to any up copy (adjacent reads merge only when their copies are adjacent too), dirty units are written home to every copy, and the journal logs `BlockImageCopies` records (kind 71: the image with the other copies' addresses) so replay writes every copy. A journal on a file system with metadata copies has copies too.
- Repair of metadata: the `REPAIR` job first runs `Fs::repair_meta` over the chunk's inodes (system inodes too) under the barrier in `XW` (every node commits and pauses): every copy on the disk of each inode's indirect blocks, xattr block and, for directories, symlinks and system files, its blocks is rewritten from another copy, and blocks with fewer than N copies get the missing ones (on any metadata disk of a new failure group, the recovering one included); the copies are flushed before the pointers to new ones are committed. The blocks the descriptor names (inode file block 0, disk, pool and journal tables) keep their mkfs copies (rewritten, never added).
- Changing metadata copies (GPFS `mmchfs -m` + `mmrestripefs -R`): `tess fs set-copies FS N --meta` records N in the configuration (`FsConfig.meta_copies`, sent with `MOUNT_PREPARE`; new metadata blocks get N) and runs a `REPLICATE_META` job: `Fs::repair_meta` with no disk to rewrite adds copies to, or frees the copies past N of, every metadata block reachable from an inode (not of blocks a snapshot may share). The blocks the descriptor names get theirs too: once the last chunk is done the next descriptor generation names their copies (`desc_names_changed`), and until then they keep the extra copies and block 0 of the inode file is found through the repaired pointer (`Cache::ifile_root`). Every cached unit inside a block whose copies changed takes the new copies (`Cache::rebase_alts`).
- Metadata read self-heal: a block or inode record that fails its check (CRC, header, contents) is read again from one copy at a time (`Cache::retry_copy`, `Ctx::bad_copy`: the read names that copy alone, `Fs::redirect` maps it back to the unit), skipping disks that are down, until one passes or every copy failed (`Corrupt`). A copy holds garbage when its disk was wiped or replaced before it was declared down. The bad copy is not rewritten (the next write of the block, or a repair, does).
- Removing a metadata disk or a disk of the descriptor set while mounted (§19.3, GPFS `mmdeldisk`): `Emptying` is allowed for any disk whose data and metadata have somewhere else to go (another ready disk taking its pool's data, another metadata disk; no snapshots if it holds metadata, G57); a disk of the descriptor set makes the barrier holder write the next descriptor generation on a set without it. The `EMPTY_DISK` job first moves metadata (`Fs::move_meta_off`, `MetaFix::MoveOff`, under the barrier in `XW`): every copy on the disk of every metadata block reachable from an inode (system files, journals, the inode file, directories, symlinks, xattr and indirect blocks) gets a new copy on another metadata disk (another failure group than its other copies) copied from a copy not on the disk, the old copy is freed, and the block's pointer goes into its parent before anything below it is walked (allocations during the walk read the alloc map through the new pointers). A block whose first copy moves changes its cache key: the transaction reads its units from the old place until it applies (`Tx::rekey`, `Tx::src`), then the cache moves them (`Cache::rekey`), so an aborted transaction changes nothing; alloc map segment pointers cached during an aborted operation are forgotten (`AllocState::segs_added`). Each node finds its journal's blocks again when the barrier comes back (`Fs::refresh_journal_blocks`), the mover right after its pass (then checkpoints); the descriptor names the moved blocks it names in the same call (`desc_names_changed`). Then file data moves (`MoveSel::OffDisk`) and the disk is `Removed` once nothing on it is used.
- I/O errors (§6.4, GPFS: a disk with errors is stopped, a bad replica rewritten): a member I/O that fails with a device error (`EIO`, local or from the NSD's server) reports the NSD failing (`tess_report_failing`, kept 10 s); `tesserad` reads the failing NSDs with `METRICS` every second and declares each one still up `down` in the configuration, so every node skips its copies (marked stale) and mirrors carry on; `tess nsd start` brings it back through a repair or resync. A read goes on to the next copy; a metadata copy it could not read is rewritten with what was read (`heal` in `tess_drain`, under the mount lock and the block's token), a data copy is marked stale (rewritten by the repair or `tess fs restripe --replicate`). A copy on an up disk that fails a write is retried until it takes it or its disk is declared down (then it is missed and marked stale); after 30 s the write fails.
- Read copy (GPFS `readReplicaPolicy`): `tess fs set-read-replica FS local|first` (`FsConfig.read_replica`, `MountPrepare.read_first`): `local` (default) reads a copy on a disk attached to the reading node first (a member opened on a local device), then the others; `first` reads the first copy that is up.
- Placement rules set copies (GPFS `SET POOL 'p' REPLICATE(n)`, §18.3): a file created by a matching rule gets `repl_data = n` (at most the maximum).
- Not yet: per-pool copies, a missed-update log (the repair visits every inode; it rewrites only stale data copies, but every metadata copy on the disk).

#### 10.6.4 Replica read selection

`readReplicaPolicy`:

- `local` (default): prefer a replica on a disk with a local path, then a replica whose NSD server is in the same FG/rack as the reader (topology vector), then lowest observed latency.
- `fastest`: EWMA latency per disk per node, pick lowest; re-probe others 1 % of the time.
- `roundRobin`: spread load.

On a read error or bad checksum the next replica is tried and the bad one is rewritten (self-heal), unless the disk is `down`.

### 10.7 Direct I/O

- `O_DIRECT` aligned to 4 KiB uses the user pages directly as bio / RDMA targets (pinned with `pin_user_pages_fast`).
- Takes the same `Range` token as buffered I/O and invalidates/flushes overlapping cached folios first.
- Writes into holes or past EOF allocate synchronously and push a `SYNC` MN update before returning, so `O_DIRECT` data is durable and visible on return.
- Unaligned `O_DIRECT` falls back to buffered + `fsync` of the range.
- `io_uring` works through `read_iter`/`write_iter` with `IOCB_NOWAIT`: if a token RPC would be needed, return `-EAGAIN` so io_uring punts to a worker.

### 10.8 mmap

- `mmap` uses the page cache normally. A shared writable mapping holds `Range(XW)` for the mapped interval (taken at fault time per block, kept while mapped). Revoke of a range with mapped folios calls `unmap_mapping_range` before invalidation.
- `page_mkwrite` reserves space (delalloc) and marks the inode delta.
- Implemented: the fault handler holds the file's range token in `RO` while `filemap_fault` reads the folio, `page_mkwrite` holds it in `XW` while it dirties the folio. Cached and mapped folios are valid while the token is cached. Revoking `XW` writes the file back, which write-protects the PTEs (the next store faults again), and revoking to `NL` invalidates the page cache, which unmaps them. Blocks are allocated at writeback, as for buffered writes (no delalloc reservation yet, G21).

### 10.9 atime

- `atime` updates follow `relatime` semantics locally and are propagated lazily: the MN collects atime from deltas; nodes without `ws` send atime-only deltas every `atimeInterval` (default 60 s). `stat` may see an atime up to that old. `noatime` is recommended for HPC scratch.

### 10.10 Advisory locks

- `fcntl` POSIX locks and `flock` are cluster-wide. The `Flock { ino }` token in `XW` designates a *lock home* node (the first locker; then sticky) that holds the authoritative lock table for that inode; other nodes send `LockReq` RPCs to it. With only one node locking (common), all locking is local.
- Lock owners are `(node, pid/ofd)`. When a node dies, the lock home drops its locks after fencing. If the lock home dies, survivors re-register their held locks with the new home (like NLM reclaim) during a grace period (`lockGrace`, default 30 s).
- `F_SETLKW` deadlock detection is done on the lock home for single-inode cycles; cross-inode cycles time out.
- `F_OFD_*` locks are supported.
- Implemented (`kernel/vfs/flock.c`): `flock` only, without a lock home. A held lock pins the file's `Flock` token, in `RO` for `LOCK_SH` and in `XW` for `LOCK_EX`, on top of the local VFS lock. A revoke of a pinned `Flock` token is answered at once with the mode kept. The requester's acquire then fails with `Busy` (the core stops on a refused `Flock` revoke instead of retrying rounds), so `LOCK_NB` returns `EWOULDBLOCK` and a blocking lock retries every 20 ms, interruptibly. A released token is given up on the first revoke. The locks of a failed node go with its tokens at recovery. `fcntl` locks stay node-local (G48).

### 10.11 NFS re-export

- File handles: `(fs_id_lo, fileset, ino, gen)` = 24 bytes. `fh_to_dentry` reads the inode by number without a path; `get_parent` uses the `..` entry.
- `change_count` maps to the NFSv4 change attribute (incremented by the MN on every data or metadata change merged).
- Several nodes can export the same FS (pNFS-less active-active NFS); NFSv4 delegation is disabled unless the export node holds the matching tokens (`nfsDelegations=tokenBacked`).

### 10.12 Memory and threading

- I/O path allocations come from per-CPU slab caches and mempools (`mempool_t`) sized at mount so writeback can always make progress under memory pressure (no allocation in the reclaim path may fail).
- Work runs on: per-CPU `WQ_HIGHPRI` workqueue for revokes and RPC completions; unbound workqueue for writeback, prefetch and reclaim; one kthread per transport completion queue (RDMA CQ polling with adaptive interrupt moderation).
- Lock ordering is fixed and checked by lockdep annotations and a static order table (§23.2): `fs global > inode (by ino order) > range > dir block (by bucket) > alloc region > page/folio lock`. Rename across directories locks both directories' inodes in inode-number order, then dir blocks.

---

## 11. Kernel Transport and NSD Protocol

### 11.1 Networks

- Each node has one or more *data networks* (`dataNets`, ordered by preference) and one *admin network* (used by `tesserad` gRPC and Raft). They may be the same.
- Supported data transports, chosen per peer pair by best common option:
  1. **RDMA** (InfiniBand, RoCEv2, iWARP) via kernel verbs (`ib_core`), RC queue pairs.
  2. **TCP** kernel sockets, with `MSG_ZEROCOPY` on send where supported, multiple connections per peer.
- Each node advertises its endpoints (`NodeEndpoints { rdma: [(gid, port, pkey)], tcp: [SocketAddr] }`) in the config store.

### 11.2 RPC framing

All kernel-to-kernel messages (tokens, MN, alloc, NSD, data shipping, recovery) share one framing:

```rust
struct RpcHeader {        // byte offset
    magic: u16,           //  0  0x5453 ("ST" on the wire, little-endian)
    version: u8,          //  2  wire protocol major (§19.6)
    kind: u8,             //  3  REQUEST=1, REPLY=2, ONEWAY=3, CANCEL=4
    service: u16,         //  4  PING=1 TOK=2 TOKREV=3 MN=4 ALLOC=5 NSD=6 SHIP=7 RECOV=8 LOCK=9
    op: u16,              //  6
    flags: u32,           //  8  HAS_BULK=1, PRIORITY_HIGH=2, IDEMPOTENT=4, BULK_CSUM=8
    status: u16,          // 12  TessErr (B.10) of a reply; 0 on all other kinds
    _rsvd: [u8; 6],       // 14  zero
    xid: u64,             // 20  request id, unique per (src node, boot)
    src: u32, dst: u32,   // 28  node ids
    mem_epoch: u64,       // 36  sender's membership epoch
    role_epoch: u64,      // 44
    crc32c: u32,          // 52  over header (this field as zero) + body
    body_len: u32,        // 56  ≤ 1 MiB
    bulk_len: u32,        // 60  ≤ 17 MiB; RDMA one-sided or following the body on TCP
}   // 64 bytes, encoded field by field (no #[repr(C)] casts)
```

- Implemented: the CRC32C uses the SSE4.2 instruction where present (`tess_crc_castagnoli`, the kernel's `crc32c`). Frame and served-block buffers come from a per-size pool instead of fresh pages (the kernel zeroes new pages with `init_on_alloc`); a built frame's buffer goes to the socket's send queue as is, partial sends advance an offset, and whole frames received are handled in place in the receive buffer (256 KiB) instead of being copied into the connection's buffer first. A served block's CRC is computed before the module lock is taken.
- Frame on TCP: header, body, bulk, then a CRC32C of the bulk if `BULK_CSUM` (`tcpDataCsum`). `HAS_BULK` is set iff `bulk_len > 0`. A receiver validates magic, version, kind, service, reserved bits/bytes and both lengths as soon as the 64 header bytes arrive, before buffering the body.
- Replies carry their status in the header; a non-`OK` reply body is `ErrInfo { hint_node: u32, hint_epochs: Epochs }` (where to retry: new MN, leader, server). `CANCEL` frames reuse the request's `xid` and have no body.
- Body: `tess-proto` encoding (B.1), a fixed little-endian layout per message followed by a TLV extension area for forward compatibility: records `{type: u16, len: u16, value}` up to the end of the body; bit 15 of `type` marks a *critical* extension, which a receiver that does not know it must reject (`ERR_PROTO`); unknown non-critical extensions are skipped. No serde in the kernel; encode/decode are generated by a `#[derive(Wire)]` proc macro (`tess-wire-derive`) and fuzzed (§23.2). Decoding also checks message invariants (mode legal for the key kind, ranges only on `Range` keys, `desired ⊇ required`, batch limits), so `tess-core` only sees well-formed messages.
- Each service has a dedicated set of *credits* per peer (max outstanding requests) so token traffic is never starved by bulk NSD traffic: TOK/TOKSRV/MN/RECOV high priority with reserved credits; NSD/SHIP normal priority.
- Timeouts: per op class; on timeout, the request is retried on another path/connection once, then reported to `tesserad` as a peer health event (§12.3).

### 11.3 RDMA transport

- Per peer: one RC QP per *channel* (`rdmaChannels`, default 4: 1 control, 3 bulk) per local port; each bound to a CPU and CQ.
- Small messages (≤ 4 KiB body) use RDMA SEND into pre-posted receive buffers (shared receive queue per CPU, 1,024 × 8 KiB).
- Bulk data uses one-sided operations, client registers memory:
  - **NSD read**: client sends `NsdRead{addr, len, rkey of target folios}`; server reads from disk into its buffer (or directly if it can DMA into the registered client memory via peer memory, not assumed) and RDMA WRITEs into the client folios, then SENDs the reply.
  - **NSD write**: client sends `NsdWrite{addr, len, rkey}`; server RDMA READs the data from client folios into its I/O buffer, writes to disk, replies.
  This keeps client CPU low (P13): the client never copies; the server does the RDMA work.
- Memory registration: folios are mapped with fast registration (FRWR) per I/O, using pre-allocated MR pools per QP; for very large I/O the server uses a global DMA MR for its own buffers.
- Reliability: RC gives in-order reliable delivery; QP error → reconnect with new QP and replay of unanswered idempotent requests; non-idempotent requests (`ALLOC`, `MN` updates) carry `(src, xid)` and servers keep a 60 s *reply cache* to dedupe.
- Connection setup through `rdma_cm` using endpoints from config; authenticated by the cluster handshake (§20.2) over the first SEND exchange.

### 11.4 TCP transport

- Per peer: `tcpConnections` (default 4) sockets, CPU-pinned receive via `sk_data_ready` callbacks into per-CPU work.
- Bulk data follows the body in the same stream; receive uses `tcp_read_sock` into the target folios directly (zero copy to page cache on receive when aligned); send uses `MSG_SPLICE_PAGES` of folios.
- Framing CRC32C on header+body; optional bulk CRC32C (`tcpDataCsum=yes` default, since TCP checksum is weak at 100 Gb/s scale).
- Keepalives at the transport level are not used for liveness; liveness is the daemon's job (§12.3).

- Implemented (`kernel/net/tcp.c`, `tess-core::net`): one TCP connection per peer pair, opened by the member with the smaller node id; the acceptor binds it to a peer only after a valid `Hello` from a member with a smaller id (`ERR_FENCED` otherwise). The listener port is the node's own endpoint in the installed membership view. Socket callbacks only queue work; receive, send, connect and release run on the module workqueue, and every call into the Rust core happens under one module mutex (§E.3 rule 3). Peers exchange `Ping` every second (RTT in `tess node status`), redial a lost peer every second, and close connections whose `Hello` does not complete within 2 s. `tcpConnections > 1`, `MSG_ZEROCOPY`/splice and bulk CRC are not yet implemented.

### 11.5 NSD server

- Served inside the kernel: on `NsdRead`/`NsdWrite`, the server builds bios against the local block device using its *NSD buffer pool* (`nsdBufferSpace`, default 10 % of RAM, min 1 GiB, pre-registered for RDMA), so server-side I/O is zero-copy disk↔buffer↔network.
- Per-NSD worker queues: `nsdQueueDepth` (default 128 per NSD for NVMe, 32 for HDD LUNs). Requests are ordered by elevator per NSD: sorted by sector within a 1 ms batch for HDD, FIFO for NVMe.
- **Coalescing**: adjacent requests to the same NSD from different clients within the same batch are merged into one bio when contiguous.
- **Small writes**: NSD writes < 4 KiB aligned are rejected; the client always writes ≥ sector size aligned.
- The server checks the request's `mem_epoch` against its own and refuses `STALE_EPOCH` writes, and refuses any I/O from nodes not in the current membership (*server-side fencing*, §12.6). This is the fencing mechanism for NSD-server topologies.
- Multiple servers per NSD: clients pick the first reachable in the list; `nsdServerBalance=yes` instead spreads clients by `hash(client) mod |live servers|` when all servers have equal access.
- Failover: if the server is lost, outstanding requests are re-sent to the next server after the failed server is fenced (the epoch change guarantees the old server will refuse old requests if it is still alive).
- Implemented: every node serves the NSDs that the configuration file attaches to it. `tesserad` sends `SET_NSDS`, and the module opens those devices by path. `NsdRead`/`NsdWrite`/`NsdFlush`/`NsdInfo` over TCP carry data in the frame bulk with a CRC32C, and are served by `tessera_svc` work items using synchronous bios. Clients split requests into pieces of at most 1 MiB. A mount opens each disk locally if `MOUNT_PREPARE` names a device path for it, and otherwise through the disk's server. `MKFS` uses the same access paths, so `tess fs create` can format disks attached to other nodes. Calls to a peer that is down fail with `Shutdown` and are retried for up to 30 s. Missing: server-side epoch fencing, per-NSD queues and coalescing, the NSD buffer pool, RDMA and multiple servers per NSD.

### 11.6 Local block I/O

- Direct-attached or SAN NSDs are opened with `bdev_file_open_by_dev` exclusively (holder = Tessera) once per node, and accessed via `submit_bio` with `REQ_FUA`/`REQ_PREFLUSH` as needed. Multi-queue: bios are submitted from the CPU that issued the I/O.
- Write cache: if the device reports volatile write cache, journal commits use FUA or preflush; data writeback before an `fsync` ack issues one flush per touched device.
- I/O sizes: a full block is one bio (split by blk-mq to device limits). NVMe pools use 1 MiB+ bios; HDD RAID LUNs use full RAID stripes (block size = stripe) so parity is computed without RMW in the controller.

---

## 12. Membership, Quorum, Leases and Fencing

### 12.1 Node identity

- Each node has a `NodeId: u32` (cluster-unique, allocated by the config store) and a long-term Ed25519 key, created by `tess node add` (§20.2).
- `tesserad` boot id (`u64` random per daemon start) and kernel module instance id (per `insmod`) are part of the member record so restarts are visible.

### 12.2 Config store

- A Raft group (`openraft`) over the quorum nodes, persisted with `redb` under `/var/lib/tessera/raft/`. It stores: nodes, endpoints, designations, NSDs and servers, FS list and mount policy, role assignments, config parameters, membership epochs, lease state, certificates.
- Writes go through the leader (the CM). Reads are linearizable via read-index for admin, and *leased reads* for frequent node queries.
- Snapshots every 10,000 entries; log compaction keeps the last 1,000.
- With 3 quorum nodes the cluster tolerates 1 quorum node failure, 5 → 2, 7 → 3.

- Current implementation (`crates/tess-raft`, `tesserad::daemon`): a sans-I/O Raft core (pre-vote, check-quorum, leader stickiness, single-server voter changes, learners, log compaction with snapshots, `can_read` leader reads) in its own `no_std` crate, tested over a simulated lossy, partitioning, crashing network. `tesserad` drives it: one event loop owns the Raft node; peers talk over the admin network (TCP port 1192, `u32 length + Wire` frames, `tesserad::proto`); durable state lives in `/var/lib/tessera` (`node.toml` identity, `raft/hs`, `raft/snap`, `raft/log` with CRC-framed records, every write fsynced before dependent messages are sent). The state machine is one configuration document (cluster id and name, nodes with endpoints and the `quorum` flag, NSDs, file systems, membership epoch). `tess` sends requests to the local daemon on `/run/tessera/tesserad.sock`; followers forward them to the leader. A change is a compare-and-set on the epoch (`Update{base_epoch, config}`): the leader proposes it, the state machine applies it only if the epoch still matches and bumps it, so concurrent `tess` commands never lose updates. Reads are answered by the leader when it can prove it is current. Voters follow the configuration: quorum nodes are promoted one at a time once they caught up as learners; others stay learners. `tess cluster create` bootstraps a one-voter group on the local daemon. Each daemon exports the committed document to `/etc/tessera/cluster.toml` (read-only copy). Not yet: `redb`, leased reads for frequent node queries, linearizable read-index for followers, Ed25519 identities (G7).

### 12.3 Heartbeats and failure detection

- Every node sends heartbeats to the CM every `heartbeatInterval` (default 1 s) over the admin network, and to its *peer set* (8 random members plus all manager nodes) over every data network.
- The CM declares a node *suspect* when no heartbeat arrived for `failureDetectionTime` (default 15 s), or when ≥ 2 other members report it unreachable on all data networks for 5 s (data-path failure with a working admin network is still a failure: it can't answer revokes).
- A suspect node is probed by the CM (3 tries over each network). Failing that, the CM commits `MemberRemoved{node, reason}` → new membership epoch.
- **Expel**: a node that misses token revoke deadlines repeatedly (`revokeTimeoutsToExpel`, default 2 in 60 s) while answering heartbeats is expelled by the CM after admin-configurable checks. This is the answer to "alive but stuck" nodes (hung NFS export, bad kernel thread).
- Implemented (G39): the requester tracks every revoke it sends (`Services::revokes`); one unanswered for 45 s (`REVOKE_EXPEL_NS`: past the 30 s a holder may spend on a commit whose disks retry, before the requester's own 60 s call timeout) fails the acquire (`Shutdown`, retried by the caller) and records the holder (`Services::unresponsive`, kept 60 s). The module reports those nodes in `METRICS` (`unresponsive`) and `tesserad`'s disk-failure loop declares them failed through the config store at the first miss (no count, no admin checks); they are expelled, recovered, and rejoin as a new incarnation. A grant whose reply arrives after its acquire was cancelled leaves the node listed as holder although it holds nothing: the next revoke of it is answered `NOTHING_HELD` and the server drops the entry (7f2ad5c).

- Implemented: the config store leader (`tesserad::daemon::liveness`) records when it last heard from each node's daemon (any admin message); a node silent for `params.failure_ms` (default 25 s; `tess cluster set --failure-ms`) is marked `down = true` in the configuration through the normal compare-and-set, which is the new membership epoch without it. In the kernel, the transport drops a connected peer that sent nothing for 5 s (pings every 1 s), which fails calls to it (`TessErr::Shutdown`) instead of letting them hang. Not yet: suspect state, probes, revoke-timeout expel (G50).

### 12.4 Quorum

- **Node quorum** (default): the cluster is active only while the CM (Raft leader) is alive, which requires a majority of quorum nodes. Nodes that can't reach the CM within `leaseRecoveryWait` stop I/O when their lease expires.
- **Tiebreaker disks** (for 2-quorum-node clusters, or to survive losing a majority of quorum nodes): up to 3 `descOnly` NSDs with a *disk lease area*. A partition side may continue only if it holds a Raft majority **or** (the configured fallback) it holds a majority of tiebreaker disks via SCSI-3 PR / NVMe reservation (§12.6). The Raft group is configured with `tiebreakerMode=disk`, in which a 2-node quorum can elect a leader with 1 vote plus tiebreaker majority; safety comes from disk reservations being mutually exclusive.
- Each mounted FS additionally requires its **descriptor quorum** (§7.2).

### 12.5 Disk leases

The core safety mechanism: a node may issue I/O to any disk of any FS only while it holds a valid *lease*.

- The CM grants leases of `leaseDuration` (default 10 s) and nodes renew every `leaseDuration / 3` with the heartbeat. The renewal reply carries the new expiry in CM time; the node converts it conservatively to local monotonic time: `local_expiry = send_time + leaseDuration − maxClockDrift(0.5 %) × leaseDuration`.
- The kernel module enforces it: every bio and NSD request submission checks `ktime_get() < lease_expiry`; past that, new I/O is queued (not failed) until renewal or until the node is declared out, then failed with `EIO` and the FS goes to `panic-unmount` (§13.7). In-flight I/O at expiry is allowed to finish; the fencing wait (below) accounts for it.
- The kernel tracks lease expiry itself so a dead or hung `tesserad` cannot extend it.
- **Recovery wait rule**: the CM starts recovery for a removed node only after `leaseDuration + maxIoTime` (default 10 s + 10 s) has passed since the node's last renewal was granted, where `maxIoTime` bounds in-flight I/O completion (the module aborts I/O older than `maxIoTime` on its side; devices with longer timeouts must be configured with hardware fencing).

- Implemented: the leader renews its own lease while a majority answered within an election timeout; a follower or learner renews only when it heard from the leader in the last 2 s *and* applied everything the leader reported committed, so a node that comes back from a partition sees the entry declaring it failed before it could renew. `tesserad` pushes `SET_LEASE {valid_ms, lease_ms}` to the module; the module stores the expiry in `ktime` and every disk and NSD request (`tess_disk_rw`, zeroing, flush) waits up to 30 s for a valid lease, then fails with `EIO`. Default `lease_ms` 10 s (`tess cluster set --lease-ms`). The recovery wait is `lease_ms + 4 s` on the token server node. Not yet: CM-time conversion with drift allowance, aborting I/O older than `maxIoTime` (G50).

### 12.6 Fencing

Leases make a cooperating but partitioned node stop. Fencing makes it impossible for a misbehaving one to write. In order of preference, configured per NSD:

1. **NSD-server fencing** (always on for remote paths): NSD servers refuse requests from nodes not in the current membership epoch.
2. **SCSI-3 Persistent Reservations** (`fencing=pr`) for shared SCSI/FC/iSCSI LUNs: every node registers its key `cluster_id_lo32 << 32 | node_id`; the reservation type is *Write Exclusive – Registrants Only*. On node removal the CM (via one surviving node with access) issues `PREEMPT AND ABORT` for the removed key, which also aborts its queued commands.
3. **NVMe reservations** (`fencing=nvme`) with the same scheme for shared NVMe / NVMe-oF namespaces.
4. **None** (`fencing=lease`): rely on leases and `maxIoTime` only. Allowed but `tess health` warns.

Recovery (§13) for a removed node starts only when *all* of: the lease wait has passed, and every NSD with hardware fencing reports the node's key preempted.

- Implemented: NSD-server fencing. A server checks that the requester is in its current view before executing each queued request (`tess_serve_work`). Not yet: SCSI-3 PR / NVMe reservations, so a disk local to a failed node is protected by its lease only (G50).

### 12.7 Membership epochs and kernel view

- Every membership change creates epoch `e+1` with the full member list. `tesserad` pushes it to the module; the module refuses RPCs from non-members and from senders with older epochs (they're told to refresh).
- The module's view of *roles* (TS table, FSM, AM, NSD servers) carries the role epoch (§5.2).

- Implemented: each member carries an `incarnation`. A node declared failed (`down`) is left out of the view pushed to the modules; when its daemon learns this from the committed configuration it sends `EXPEL` to its module (every mount fails all operations with `EIO`, its token cache is dropped without giving anything back, I/O stops until a new lease) and then asks to rejoin, which clears `down` and bumps `incarnation`. The new incarnation must remount.

### 12.8 Daemon–module control channel

- Generic netlink family `tessera` with multicast groups for events. Commands: `MOUNT_PREPARE`, `MOUNT_COMMIT`, `UMOUNT`, `SET_MEMBERSHIP`, `SET_ROLES`, `SET_LEASE`, `RECOVERY_START/DONE`, `CONFIG_SET`, `STATS_GET`, `DEBUG_DUMP`. Events: `PEER_UNREACHABLE`, `REVOKE_TIMEOUT`, `DISK_ERROR`, `PANIC`, `NEED_ROLE`.
- Messages are versioned TLVs. Only `CAP_SYS_ADMIN` in the initial user namespace may send commands.
- The kernel never blocks I/O paths on a netlink reply; it queues events and continues.

---

- Implemented commands: `SET_MEMBERSHIP`, `STATS_GET`, `MOUNT_PREPARE`, `MKFS`, `SET_NSDS`, `SET_LEASE` and `EXPEL` (`kernel/ctl/genl.c`, `tesserad::genl`). Each carries one attribute `TESS_A_BLOB` holding a Wire-encoded body from `tess-proto::ctl` (`Membership`, `NodeStatus`, `MountPrepare`, `Mkfs`), so C never parses payloads and both sides share one decoder. `tesserad` re-pushes the view whenever the module's epoch or local id differs from the configuration (module reload, config change), polling every second. Membership views are validated (sorted unique non-zero ids, local node present) and must have a newer epoch than the installed one. `MOUNT_PREPARE` carries the file system id, the node's log slot (its position in node id order), and per disk the NSD id plus the device path if the disk is local; `tesserad` pushes `SET_NSDS` (the disks this node serves) and one `MOUNT_PREPARE` per configured file system before each membership change; `MOUNT_PREPARE` also names the file system's token server and each remote disk's NSD server. `MKFS` formats synchronously in the netlink handler (no `MOUNT_COMMIT`/`UMOUNT` yet: the VFS mount and unmount drive the core directly).

## 13. Recovery

### 13.1 Sequence for a failed node

Triggered by `MemberRemoved{node N}` at epoch `e`:

1. **Freeze grants**: the CM broadcasts epoch `e`. Every TS stops granting tokens that conflict with tokens held by `N` (other grants continue). Holders keep running on cached tokens.
2. **Fence**: wait for the lease rule (§12.5) and hardware fencing (§12.6).
3. **Pick a recovery node** per FS: the FSM (or, if `N` was the FSM, the new FSM chosen by the CM first).
4. **Replay** `N`'s journal for each FS it had mounted (§13.2).
5. **Role takeover** for roles `N` held: TS partitions (§13.3), FSM/AM/QM (§13.4), metanodes (§8.6.4), lock homes (§10.10), NSD server paths (§11.5).
6. **Release**: each TS drops all tokens held by `N`, grants queued requests.
7. **Resume**: `RECOVERY_DONE{N, e}` is broadcast; data shipping groups including `N` are ended (§8.5) and clients see `EIO` only for in-flight ship operations.

Steps 4 and 5 run in parallel across FSes. Target P10: with default 10 s lease + 10 s `maxIoTime` + 15 s detection, recovery starts ≤ 35 s after failure; replay of a 64 MiB journal on NVMe takes < 1 s.

- Implemented (`tess_core::tok::TokServer::{begin_recovery, recovered}`, `kernel/net/call.c`): when a view drops a node, or a node comes back with a new incarnation or boot id, the token server node puts every file system in which it holds tokens into recovery. Acquires that conflict with its tokens, and acquires from the node itself, get `Denied(Recovering)`; the requester retries for up to 180 s. After the lease wait (skipped for a node that rebooted, since it cannot write any more), the token server node opens a recovery handle (`Fs::recovery`, `tess_fs_open_recovery`) for the failed node's log slot (`MountPrepare.slot_nodes`), replays and checkpoints it, then drops the node's tokens. A failed replay is retried. If it keeps failing, the tokens stay held: blocked is better than corrupt. Steps 3 and 5 (role takeover) are not done: the TS role does not move (G38), and nobody takes over a failed node's disks (G44).

### 13.2 Journal replay

- Read the journal from `tail_lsn` of the newest valid page (highest `(wrap, seq)` with valid CRC) forward until the first page with an older `wrap` or invalid CRC.
- Collect complete transactions (`TxEnd` present); discard incomplete ones.
- For each record in LSN order: read target block (any good replica), compare block's per-slot LSN for `N`'s slot; apply if older; set LSN; write back to all replicas (FUA). Writes are batched per block.
- Replay is idempotent: crashing during replay and replaying again yields the same result.
- After replay, mark the journal empty (write a new page with `tail_lsn = head`), keeping the slot assigned to `N`.

- Implemented differently: a journal holds one commit group in flight, and the newest group is replayed whole. Because another node may change those blocks after this node lets the metadata token go, a node writes an empty **checkpoint group** after syncing and before giving up `XW` on the metadata token, and at unmount (`Fs::checkpoint`). Replay of a checkpointed journal applies nothing. Recovery replays and then checkpoints. Per-block LSN comparison is not done; checkpointing makes it unnecessary while a whole group is replayed.

### 13.3 Token server rebuild

For partition `p` whose TS was `N`:

1. The FSM assigns `p` to a new TS node (round-robin among manager nodes), bumps role epoch.
2. New TS sends `TokReport{p}` to all members; each replies with all tokens it holds in `p` (batched, streaming).
3. New TS builds state. Tokens held by any failed node aren't reported, so they're absent: the TS marks the whole partition `RECOVERING` until step 4 of §13.1 completes for all failed nodes, refusing *new* conflicting grants with `Denied(RECOVERING)` (non-conflicting re-grants of reported tokens proceed).
4. Duration: one round trip plus report transfer. With 4 M tokens per partition spread over 1,000 nodes, < 2 s.

- Implemented (`tess_core::svc::Services::update_roles`, `TokServer::{begin_rebuild, report, rebuild_lost}`): the TS of a file system is named in the configuration. When the config store leader declares it failed, `ClusterConfig::mark_down` moves the role to the up node with the lowest id in the same change. The modules learn the new role from `MOUNT_PREPARE` before the new view. The new TS sends `TokReport` to every member (retried every tick until answered), and each answers with every token its mount holds (`TokClient::report`, or nothing if not mounted). Until every member reported, and every node whose tokens nobody can report was recovered (the failed TS, and slot owners outside the view), every request is denied with `Recovering`. Clients address token requests to "the current TS" (server 0), so they follow the role. A node that is no longer TS answers token requests with `StaleEpoch` and they are retried.

### 13.4 Manager takeover

- **FSM**: new FSM reads the descriptor (majority rule), repairs descriptor replicas, re-reads disk table, and reruns any admin job it finds marked in progress in the job log (system file; jobs are restartable from their checkpoint, §19.3).
- **AM**: rebuilds stats by reading region headers and asking members for current owned regions and unreported deltas (`AllocReport` on demand).
- **QM**: rebuilds by asking members for their outstanding shares (§17.2) and reading quota files.

### 13.5 Multiple and cascading failures

- Several failed nodes are recovered together in one epoch; replay of their journals runs in parallel (each on one recovery thread set).
- If the recovery node itself fails during recovery, the CM restarts recovery for all pending nodes at the next epoch; idempotent replay makes this safe.
- If quorum is lost during recovery, everything stops (leases expire everywhere) and resumes when quorum returns.

### 13.6 Whole-cluster restart

- On first mount after all nodes went down, the FSM finds `state != CLEAN`, replays every journal in the journal table that is non-empty (parallel), then processes orphan lists (§9.3), then sets `MOUNTED`.
- Clean unmount of the last node writes `CLEAN`.

### 13.7 Panic unmount

A node goes to *panic-unmount* for an FS when it loses its lease beyond `leaseRecoveryWait`, loses descriptor quorum, or hits an unrecoverable metadata write failure. Effects: all I/O to the FS fails with `EIO`, dirty data is dropped (it will be reported via `fsync` errors and `tess events`), tokens are considered lost, and the node must rejoin (`tess mount` or automatic remount when `autoRemount=yes`) as a fresh member, which forces its own recovery by survivors first.

Implemented (G32): a failed metadata I/O makes the mount *withdraw* while the node stays a member. With `errors=remount-ro` (default) the mount turns read-only and keeps serving reads; with `errors=shutdown` everything fails. The core drops every cached unit, dirty ones too, and the queued I/O, and the module forgets every token without giving it back (`tess_fs_withdraw`). A work item sends `TokWithdraw` (Tok/9) to the file system's token server every second until it is answered: the server marks the node recovering for that file system (`TokServer::withdraw`; acquires that conflict with its tokens get `Recovering`, its revoke replies no longer count) and emits `Recover`, so a node replays its journal after the lease wait and frees its tokens. Until the withdraw is taken the node refuses revokes of that file system (`Recovering`): it must not say it holds nothing while the server may still believe its claims. Then the mount drops its clean page cache and bumps `meta_gen`; reads acquire tokens again once recovery is done. Unmount of a withdrawn mount skips the journal (it was replayed); the next mount on the node replays nothing. Tests: `a_withdrawn_mount_is_recovered_by_another_node`, `a_withdrawn_mount_is_recovered_while_its_node_stays_up`, the harness single step (a disk I/O error: read-only, withdrawn, journal replayed, remount).

---

## 14. Replication, Resync and Integrity

### 14.1 Replication settings

- Per FS: `maxReplicas` for data and metadata (fixed at mkfs, 1–3), default replicas (changeable).
- Per file: `repl_data` (1..max), `repl_meta` is FS-wide. Set by `tess file set-copies` or placement policy (§18.3).
- Changing replication on existing data is a restripe job (§19.3).
- Implemented commands (§10.6.3b): `tess fs create --copies N --max-copies M --meta-copies N --max-meta-copies M`; `tess fs set-copies FS N` (default for new files plus a `REPLICATE` job over every file) and `tess fs set-copies FS N --meta` (a `REPLICATE_META` job); `tess file set-copies PATH N`, `tess file copies PATH`; `tess fs restripe FS --replicate`. Not implemented: placement policy setting copies.

### 14.2 Missed-update logs and resync

- Each `down` disk has a MUL: a system file of `(ino, logical block)` entries, appended by nodes that wrote around it (journaled). Implementation is a log-structured set sharded by inode range so many nodes can append without conflict (each node appends to its own MUL segment).
- `tess disk start <nsd>` → disk goes `recovering`; the FSM runs a parallel job over the MUL: for each entry, copy a good replica onto the recovering disk, clear `STALE`. Entries are handed out to workers in batches of 1,024 blocks.
- When the MUL is empty and no new entries arrived during the last pass, the disk is `up`.
- If the MUL overflowed (`mulMaxEntries`, default 100 M) the resync falls back to a full metadata scan for blocks with `STALE` bits for that disk.
- Implemented (POC, G22): `STALE` bits, no MUL. `tess nsd stop NSD` / `tess nsd start NSD`; a disk without mirrors that starts is `recovering` and a `REPAIR` job visits every inode, rewriting the stale data copies on the disk (every copy, if a node failed meanwhile) and every metadata copy on it, then it is `up` (§10.6.3b). A mirror member that starts is resynchronized from its group (§10.6.3a).

### 14.3 Permanent disk loss

Implemented (POC): `tess fs remove-disk FS NSD --force` on a disk that is down (`tess nsd stop`, or its server lost): the same job as removing a disk that is up (§19.3), reading from the other copies: metadata copies on it are made again elsewhere (the job fails if a metadata block has no other copy: run fsck), data copies are moved with another good copy's data, and a data block with no other good copy (one copy, or the others stale) is lost: it becomes a hole and the kernel logs its inode and block (`move_how::LOST`). No `replace` and no list of affected files beyond the log. Design: `tess disk remove --force <nsd>` (or `replace`): the FSM scans all inodes in parallel (§19.3) and, for each block with a replica on the lost disk, allocates a new replica elsewhere and copies from a surviving replica. Blocks with no surviving replica are reported (file list in job output) and the affected file ranges return `EIO`.

### 14.4 Ill-replicated and ill-placed files

- `ILL_REPLICATED`: some block has fewer good replicas than configured. Set when writing around failures or with `strictReplication=no`; cleared by a replicating restripe.
- `ILL_PLACED`: data is not in the pool the policy says or not balanced; cleared by a balancing restripe or a migration.
- A restripe with no options fixes both, for flagged inodes only (found via a flag index kept in the inode alloc map's per-inode 2-bit status).
- Implemented (POC): no `ILL_*` flags; every job scans every inode. `tess fs restripe FS` balances (spreads each file's first copies over its pool's disks), `tess fs restripe FS --replicate` gives every block its file's copies (GPFS `mmrestripefs -r`), `tess fs migrate FS --pool P` / `tess file migrate PATH --pool P` and `tess policy run FS` move data between pools.

### 14.5 Checksums

- Metadata: always CRC32C per block (§7.3).
- Data (optional per fileset, `dataChecksum=crc32c|xxh3|none`, default none): checksums per 64 KiB of each data block stored in a *checksum block* referenced from a parallel pointer tree (one pointer per indirect block region). Written with the data block in the same writeback; verified on read; mismatch triggers replica read and self-heal.
- **Scrub**: `tess scrub` reads all metadata and (optionally) data replicas, verifies CRCs and replica agreement, repairs from good copies, rate-limited (`scrubBandwidth`, default 10 % of pool bandwidth).
- End-to-end NVMe PI / T10 DIF is passed through when the device supports it (`useT10Pi=auto`).

---

## 15. Snapshots and Filesets

### 15.1 Snapshots

- Per fileset (and global for the whole FS), read-only, copy-on-write, instant to create.
- Snapshot table entry: `{snap_id: u64, fileset: u32, name, created_ns, state: CREATING|VALID|DELETING}`.
- **Creation**: the FSM takes `FsGlobal(SNAPSHOT_BARRIER)` in `XW`, which makes every node quiesce: finish in-flight syscalls on the fileset, flush dirty data and deltas, commit journals, and block new modifying ops (~100 ms to 1 s). The FSM writes the snapshot record with `snap_id = latest + 1`, sets the fileset's `current_snap`, releases the barrier.
- **COW rule**: each inode has `snap_link` and each block pointer region carries the `snap_id` at which it was last copied (stored in indirect block headers' `logical` high bits for indirect blocks and per inode for the inode itself). Before the first modification of an inode or data block after snapshot `s`:
  - inode: copy the old inode image into the snapshot's *shadow inode file* (a sparse inode file per snapshot), only on first change.
  - data block: allocate a new block for the live file, write the new data there, keep the old pointer in the shadow inode (redirect-on-write, no extra read of old data for full-block overwrites; partial overwrites read old block into the new one).
  - directories: copied at block granularity.
- **Reading a snapshot** (`<mnt>/.snapshots/<name>/...`): look up the shadow inode in snapshot `s`; if absent, fall through to the next newer snapshot, then to the live inode (*ditto* resolution). Same for data block pointers marked `DITTO`.
- **Deletion**: a parallel job that, for each shadow inode in snapshot `s`, moves blocks still needed by the next older snapshot into it and frees the rest. Deleting the newest or oldest snapshot is cheap; deleting a middle one costs a scan of its shadow inode file only, not the live FS.
- Limits: 256 snapshots per fileset, 1,024 per FS.

- Implemented (POC, G57): whole-file-system snapshots only (`tess snapshot create|delete|list MOUNT [NAME]`, read-only under `MOUNT/.snapshots/NAME`). `BlockPtr` carries the block's *birth* (the snapshot epoch when it was allocated; formerly reserved bytes). A block of a user inode (or the root directory) born before the newest valid snapshot is shared: a write maps a new block (data copied by the embedder, `IoReq::Copy`; directory and indirect blocks copied in the transaction), and a block dropped by truncate, hole punching or unlink goes to the newest snapshot's *dead list* instead of being freed. The first change of such an inode's record after the snapshot copies it into the snapshot's shadow inode file (system inodes 16..32, one per snapshot slot; a free slot is copied as a free marker). A snapshot view resolves a record through the shadow files of that snapshot and the newer ones, then the live record (ditto resolution); trees reached from there are immutable. Deletion (one transaction per step, resumable): records the next older snapshot's view needs move to it, dead blocks born before it move to its dead list, the rest are freed, then the shadow file is emptied. The snapshot table (inode 11: epoch record + entries) changes only under the barrier token in `XW`; every node re-reads it when the barrier comes back. Kernel inode numbers of snapshot files are `snapshot id << 48 | ino`; such inodes are immutable and take no range or open tokens.

### 15.2 Filesets

- **Independent fileset**: own inode space (an inode number range within the inode file, extendable), own snapshot chain, own inode quota. Junction: a directory in the parent fileset that links to the fileset's root.
- **Dependent fileset**: shares the parent's inode space; used only for quota and policy scoping.
- Fileset record: `{id, name, parent, root_ino, inode_space: (start, max, alloc), flags, junction_path, quota_limits, data_csum, auto_dataship, placement_pool}`.
- Filesets can be linked/unlinked online; an unlinked fileset is unreachable by path but keeps data.
- Moves (`rename`) across fileset boundaries return `EXDEV`.

- Implemented (POC, G56): `tess fileset create NAME DIR` makes an empty directory (not the root) the root of a new fileset: `DiskInode.fileset` = its id, flag `FSET_ROOT`; files, directories and symlinks inherit the fileset of the directory they are created in. The fileset table (inode 7, one block of 128-byte `FilesetEntry` records: id, root inode, parent fileset, name) is covered by `FsGlobal(3)`. A third quota kind counts and limits bytes and inodes per fileset (inode 10, same ledgers and shares as user/group quotas); fsck recounts it. `rename` and `link` across filesets fail with `EXDEV`; a fileset root cannot be removed or replaced (`EBUSY`) until `tess fileset delete` (root must be empty) turns it back into an ordinary directory. All filesets are dependent ones (one inode space); no link/unlink, no per-fileset snapshots, placement pool or inode space.

---

## 16. Extended Attributes and ACLs

### 16.1 Extended attributes

- Namespaces: `user.`, `trusted.`, `security.`, `system.` (POSIX ACLs), and `tessera.` (internal, read-only for users: pool, replication, fileset, snapshot info).
- Storage: inline in the inode tail when they fit; else in an xattr block (a B-tree keyed by `(ns, name hash)` for many attributes, up to 64 KiB values; larger values (≤ 1 MiB) use a value extent).
- Locking: `Xattr { ino }` token (separate from the inode token so xattr reads don't conflict with writers' `ws`).

- Implemented (`tess_core::fs::xattr`, `kernel/vfs/xattr.c`): an inode's attributes, stored under their full names, are one list sorted by name. It is kept inline at the end of the inode tail (`xattr_len`) when it fits without displacing block pointers in use (at least two stay) or inline data, else in one xattr block (`xattr_blk`, a metadata block owned by the inode under its `InodeObj` token, freed with the inode). Handlers serve `user.`, `trusted.` and `security.`; `listxattr` hides `trusted.` from callers without `CAP_SYS_ADMIN`.

### 16.2 ACLs

- POSIX.1e ACLs (`system.posix_acl_access`, `_default`) via `get_inode_acl`/`set_acl` with kernel VFS ACL caching.
- NFSv4 ACLs (`system.nfs4_acl`) for NFS re-export, mapped to mode bits per RFC 8881 rules; one FS chooses `aclSemantics=posix|nfs4|all` at mkfs.
- Implemented: POSIX ACLs as `system.posix_acl_access`/`_default` xattrs through `get_inode_acl`/`set_acl`, with inheritance at create (`posix_acl_create`), `chmod` updates (`posix_acl_chmod`), and VFS ACL caching. A node drops the cached ACLs of the inodes whose record or blocks token it loses.
- **Shared ACL table**: identical ACLs are stored once in an ACL file keyed by content hash; inodes reference `acl_id` (reference counted, journaled). Typical HPC trees with millions of files sharing few ACLs save space and inode tail.

---

## 17. Quotas

### 17.1 Model

- Limits on bytes and inodes per user, group and fileset; soft limit + grace period + hard limit.
- Usage records in quota files (`{id, used_bytes, used_inodes, soft, hard, isoft, ihard, grace_until}`), one metadata block holding 64 records.

### 17.2 Quota shares

- The QM hands out *shares*: a node writing for user `u` asks for a share (`QuotaWant{kind, id, bytes}`), receives e.g. `min(quotaShareSize = 64 MiB × blocks factor, remaining/ (2 × active nodes))`, and then charges locally without messages until the share is used.
- Unused shares are returned on idle (30 s), on unmount and on QM request. Close to the limit, shares shrink to one block so overrun is bounded by `active nodes × 1 block`.
- Usage is persisted by the QM from node reports and journal `QuotaDelta` records; after a node failure, replay of its journal plus its last report gives exact usage; `tess quota check` (parallel scan) recomputes from inodes.
- `EDQUOT` returned at write time (reservation) so dirty data never exceeds quota.

- Implemented (`tess_core::fs::quota`): user and group quotas in two sparse quota files (inodes 8, 9). Each file holds 64-byte limit records (logical block `id / 512`) and per-log-slot ledger records (`(slot + 1) << 24 | id / 512`). A node charges its own ledger: `Ctx::put_inode` compares allocated subblocks and owner before and after. For an id without limits, the change is kept aside per (kind, id) (`Cache::qpending`) and folded into the ledger record by `sync`, in the same journal commit as the operations that caused it, so a crash loses both or neither (the ledger token is taken when the change is recorded, so a commit never waits for one); usage reports and fsck add the pending changes. An id with limits is charged in the operation's own transaction. So usage is exact and crash-safe, and ledger blocks never move between nodes. For an id with limits, the node draws shares (64 MiB, 1,024 inodes) from the limit record's `granted` total under its `Quota` token. Near the limit, shares shrink to the exact need and unused shares go back. Soft limits start a 7-day grace. `tess quota set FS --user|--group ID --bytes --inodes` and `tess quota report FS [--groups]` work through a mount on the local node (`QUOTA`). The offline `fsck` recounts usage from the inodes and repairs the ledgers.

---

## 18. Policy Engine

### 18.1 Purpose

Fast, parallel metadata scans and rule-based actions: data placement at create, migration between pools, deletion, listing for backup, replication changes.

### 18.2 Language

A small SQL-like rule language compiled by `tesserad` to bytecode evaluated in the kernel (placement) or in parallel scan workers (others):

```
RULE 'scratch-to-nvme' SET POOL 'fast'
    WHERE FILESET_NAME = 'scratch' AND NAME LIKE '%.chk'

RULE 'default' SET POOL 'data'

RULE 'age-out' MIGRATE FROM POOL 'fast' THRESHOLD(85, 70) TO POOL 'data'
    WEIGHT(CURRENT_TIMESTAMP - ACCESS_TIME)
    WHERE FILE_SIZE > 1 MiB

RULE 'purge' DELETE FROM POOL 'data'
    WHERE FILESET_NAME = 'scratch' AND DAYS(CURRENT_TIMESTAMP - ACCESS_TIME) > 30

RULE 'backup-list' LIST 'changed' WHERE MODIFICATION_TIME > LAST_RUN('backup')
```

- Attributes: `NAME`, `PATH_NAME`, `FILE_SIZE`, `KB_ALLOCATED`, `USER_ID`, `GROUP_ID`, `MODE`, `ACCESS_TIME`, `MODIFICATION_TIME`, `CHANGE_TIME`, `CREATION_TIME`, `POOL_NAME`, `FILESET_NAME`, `XATTR('name')`, `NLINK`, `REPLICAS`, `FLAGS`.
- Functions: string (`LIKE`, `REGEX`, `SUBSTR`, `LOWER`), time (`DAYS`, `HOURS`, `CURRENT_TIMESTAMP`), size units.
- Bytecode: stack machine with ≤ 64 instructions per rule in the kernel (placement), bounded execution (no loops), verified at install.

### 18.3 Placement

At `create`, the kernel evaluates `SET POOL`/`SET REPLICAS`/`SET DATASHIP` rules in order, using only attributes known at create time (name, path of parent via fileset and `parent_hint`, uid, gid, fileset, xattrs inherited). First match wins. The installed compiled policy is read from the policy file at mount and on `PolicyChanged` events.

### 18.4 Scans

- `tess policy run <rules> [--nodes N] [--threads T]`: the FSM partitions the inode file into chunks of 16,384 inodes and hands them to workers on the selected nodes (work stealing; small units, §3 principle 7). Workers read inode blocks directly (sequential large reads, no tokens: scans are *read-uncommitted* by design, using `RO` tokens only to resolve inodes with active writers when `--exact` is given).
- Path names are reconstructed lazily from a parallel directory scan producing `(ino → parent, name)` maps only if a rule references `PATH_NAME`.
- Candidate lists for `MIGRATE`/`DELETE` are sorted by `WEIGHT` with a distributed top-k, then executed in parallel through normal file operations (`tess file migrate` semantics: copy blocks to new pool under range tokens, switch pointers via MN, free old).
- Target P12.

- Implemented (POC, G52): `tess_core::policy` parses the rule language above (bounded: 64 KiB text, 256 rules, 256 nodes and 32 levels per rule; no loops) and evaluates it on 64-bit integers and strings with SQL null semantics; the same code runs in the kernel and in `tess`. Rules are text in the file system's configuration entry (`tess policy set|show`), validated by `tesserad` (names of pools must exist) and sent to the kernel in `MOUNT_PREPARE`; mounts pick up a new policy at once. Placement (`SET POOL`) is evaluated in `Fs::create` for regular files and recorded in `DiskInode.pool`; data blocks come from that pool's disks (`Ctx::alloc_for(Use::Data(pool))`), metadata (inodes, directories, indirect blocks, system files) from `system` disks that take metadata. `tess file migrate PATH --pool P` and `MIGRATE` rules use `Fs::migrate_alloc` (allocate up to 16 blocks in the target pool), copy and flush them, then `Fs::migrate_switch` (repoint, free the old blocks, set the file's pool) under the range token in `XW`; unwritten blocks move without a copy. `tess policy run FS DIR` walks the mounted tree once: `LIST` prints, `DELETE` unlinks, `MIGRATE` sorts candidates by `WEIGHT` and honours `THRESHOLD` against the source pool's fill level.

---

## 19. Administration

### 19.1 CLI and API

- One CLI `tess` talking gRPC (mTLS, §20.3) to any `tesserad`; mutating calls are forwarded to the CM/FSM. Every command has `--json` output.
- Main commands:

| Command | Function |
|---|---|
The design's command set (implemented names in the last column; `—` not implemented):

| Command (design) | Function | Implemented as |
|---|---|---|
| `tess cluster create --quorum n1,n2,n3` | Bootstrap Raft, cluster CA, cluster id | `tess cluster create`, `key`, `join-key`, `show`, `status`, `set` |
| `tess node add/remove/set` | Membership and designations | `tess node add`, `remove`, `list`, `status` |
| `tess nsd create --dev ... --servers ... --fg ...` | Label devices | `tess nsd create NAME --device DEV [--server N] [--fg N]`, `list` |
| `tess fs create <name> --nsd ... --block-size ... --inode-size ...` | mkfs | `tess fs create NAME --nsd ... [--copies --max-copies --meta-copies --max-meta-copies --pool ... --slots ...]` |
| `tess fs set/show/delete` | FS parameters | `tess fs list`, `delete`, `set-copies`, `set-mirrors` |
| `tess mount/umount <fs> [-N nodes]` | Cluster-wide mount control | `tess fs mount NAME DIR` (this node), `tess fs prepare`; `umount` |
| `tess disk add/remove/replace/suspend/resume/start/stop` | Online disk changes | `tess fs add-disk`, `tess fs remove-disk`, `tess nsd stop`/`start`; replace, suspend, resume — |
| `tess restripe [--balance\|--replicate\|--migrate]` | Parallel restripe | `tess fs restripe NAME [--replicate]`, `tess fs migrate NAME --pool P` |
| `tess fileset create/link/unlink/delete` | Filesets | `tess fileset create`, `delete`, `list`, `of` (linked at create) |
| `tess snapshot create/delete/list` | Snapshots | the same |
| `tess quota set/report/check` | Quotas | `tess quota set`, `report`; check is part of `tess fs fsck` |
| `tess policy install/test/run` | Policy | `tess policy set`, `show`, `run` |
| `tess scrub`, `tess fsck` | Integrity | `tess fs scrub`, `tess fs fsck` |
| `tess health`, `tess events`, `tess top`, `tess tokens dump` | Observability | `tess metrics` (and `tesserad`'s `:9273/metrics`) |
| `tess config set/get` | Parameters (§22) | `tess cluster set` |
| `tess upgrade` | Rolling upgrade (§19.5) | `tess upgrade status`, `commit` |
| | Parallel jobs | `tess job list`, `wait`, `cancel` |
| | Files | `tess file pool`, `migrate`, `copies`, `set-copies`; `tess pool list` |

- Implemented so far: `tess` is a `clap` CLI. `tess cluster create <name>` / `tess cluster show` and `tess node add <host> --data ip[:port] [--id n]` / `node remove` / `node list` edit the cluster configuration (§12.2); `tess node status` queries the local module over netlink. `tess nsd create|list` and `tess fs create|list|mount` manage disks and file systems (§19.2); the configuration file records NSDs (`[[nsd]]`: name, id, server, device, failure group) and file systems (`[[fs]]`: name, id, log slots, NSD names in disk order). The gRPC API, `--json` output and the remaining commands follow with their features.

### 19.2 mkfs

`tess fs create` runs on the FSM-to-be: writes labels' `fs_id`, creates descriptor replicas, system files, alloc maps (all free, regions initialized in parallel per disk), root directory, root fileset, empty journal table. Parallel over disks; target ≤ 60 s for 1,000 NSDs (dominated by writing region headers).

Implemented: `tess fs create <name> --nsd <nsd>[+mirror]... [--slots n] [--journal-mib m] [--token-server node]` sends `MKFS` (a Wire-encoded `tess-proto::ctl::Mkfs`) to the local module, which opens the disks through its access paths, checks that each carries a free label of this cluster, and writes the layout computed by `tess-core::fs::mkfs` (descriptor slots A and B on the descriptor set, disk/pool/journal tables, root directory, inode and block alloc maps, zeroed journals; labels with `fs_id` and `disk_index` last). `tess-tools mkfs|dump|label|show-label` run the same code on image files or devices without a module. `tess nsd create <name> --device <dev> [--fg n]` labels a local disk and records it in the cluster configuration.

### 19.3 Parallel admin jobs

- All whole-FS jobs (restripe, disk remove, resync, fsck, quota check, snapshot delete, policy scan) use one job framework on the FSM:
  - work is split into chunks (inode ranges of 16,384 inodes, or block ranges of 4,096 blocks within very large files: a single huge file is split, avoiding the "one node does the 100 TB file" skew);
  - chunks are dispatched to workers (`--nodes`, default all manager + NSD server nodes, `--threads` per node default 16) with work stealing;
  - progress is checkpointed in a job log system file every 1,000 chunks, so a job resumes after FSM failover;
  - rate limited (`--qos maintenance`, §19.4).
- Jobs operate online with normal tokens; moving blocks of a file uses the file's range token in `XW` per chunk of blocks, and the MN to switch pointers. Moving inode-file blocks uses `FsGlobal(INODE_BLOCK_MOVE, block)` range locks so individual inode tokens are not needed.

- Implemented (POC, G54): job table in the configuration, chunks claimed by every `tesserad` mounting the file system through `JobCmd::Claim` (Raft-replicated, deterministic), run by the module's `JOB_STEP` command (`tess_job_run`: allocated inodes of the chunk, each regular file moved with `tess_move` under its range token in `XW`), reported with `Done`/`Fail`; chunks of nodes declared down or restarted (`Release`) are handed out again. Job kinds: restripe (block `l` of inode `ino` belongs on the `(ino + l) mod n`-th `Ready` data disk of its pool), disk emptying, pool migration. `tess job list|wait|cancel`, `tess fs restripe|migrate|remove-disk`.
- Disk removal (implemented for data-only disks outside the descriptor set): `DISK_STATE` sets the disk `Emptying` in the disk table under the barrier token `FsGlobal(1)` in `XW` — every operation holds it in `RO`, and every holder commits, checkpoints and re-reads the disk table when it is revoked, so no node allocates on the disk afterwards; an `EMPTY_DISK` job moves its blocks; `DISK_STATE` `Removed` checks the disk's alloc map holds nothing but its descriptor area; the configuration records the index in `removed`, and later mounts never open it.

### 19.4 QoS

- I/O classes: `normal` (applications), `maintenance` (jobs, resync, scrub), `metadata` (journal, MN, directory).
- Per NSD per class IOPS/bandwidth limits enforced at the submitter with token buckets refreshed by the FSM from cluster-wide budgets (`tess qos set --pool data --maintenance 2GB/s`).
- `metadata` I/O always bypasses `maintenance` queues.

### 19.5 Rolling upgrade

- Nodes are upgraded one at a time: unmount, stop `tesserad`, unload module, install, reload, rejoin. Mixed versions must interoperate within one *minor series* (N and N+1).
- Each node advertises `(proto_min, proto_max, format_features)`; the cluster's *committed level* is the minimum across members. New wire messages and on-disk features are used only after `tess upgrade commit` raises the committed level, after which older nodes can't join.

- Implemented (POC, G55): `tess_proto::FEATURE_LEVEL`/`MIN_FEATURE_LEVEL` per build; each `tesserad` reports its version and level when it starts (`JobCmd::Report`, no epoch change); `cluster.level` is the committed level, raised by `tess upgrade commit` only when every node reported a build supporting it; a `tesserad` whose build cannot run at the committed level does not install the membership in its module. `tess upgrade status`. The harness `upgrade` step restarts every node in turn (unmount, stop, unload, reload, rejoin, mount) while another node appends.

### 19.6 Versioning

- **Wire**: header `version` = major; incompatible changes only on major bumps. Minor changes add TLV extensions; unknown TLVs with the `critical` bit cause rejection, others are ignored.
- **On-disk**: `compat` (old code may ignore), `ro_compat` (old code may mount read-only), `incompat` (old code must refuse) feature bits, ext4-style. `format_version` bumps only for layout changes requiring conversion; conversion jobs are online and use the job framework.
- **Config store**: schema versioned, migrations run by the leader once the committed level is raised.

### 19.7 fsck

- `tess fsck --online` checks metadata consistency per inode chunk in parallel without unmounting (inode ↔ block map, directory entries ↔ inodes and link counts per chunk, alloc map vs. references for regions under a brief region lock), reporting and optionally repairing local inconsistencies.
- `tess fsck --offline` (FS unmounted everywhere) additionally rebuilds alloc maps from references cluster-wide: each worker collects block references for a different slice of the alloc map (by region), so cross-file double allocation is detected.
- Expected use: diagnostics only; normal recovery never needs fsck.
- Implemented (offline only, `tess_core::fs::fsck`): `tess fs fsck NAME [--repair]` asks the local module (`FSCK`) to open the file system on a private log slot. It refuses if the file system is mounted on this node or any other log slot is dirty. It then checks every allocated inode against the inode maps, every directory entry (target allocated, file type, the parent recorded in subdirectories), the link counts (including `.`/`..`), and every block referenced by a block map against the allocation maps (double references, references to free blocks, used blocks nothing references). `--repair` fixes link counts, inode map states and allocation bits, and frees unlinked inodes, each fix its own transaction. `tess-tools fsck` runs the same check on images and devices without a module. Misses are batched: the check reads everything it can see before it fails with `Need`, at most a quarter of the cache per round so one round's reads do not evict each other, and what it found survives the rounds (a large directory goes on from where the last round stopped; the quota recount reads its ledgers in batches; the walk of the block maps is not repeated when a later step still needs reads). On a file system with more metadata than the cache it still reads some blocks several times; the chaos test's 11 GB file system took over 50 minutes (G19). `tess-tools fsck` reads any mirror copy and prints progress. Not yet: online fsck, parallel workers, double-reference repair.

---

## 20. Security

### 20.1 Trust model

- Cluster nodes are trusted: each has root and raw access (directly or via NSD servers) to all disks. A compromised node can corrupt the FS. The design aims to stop non-members, stale members and network attackers.
- POSIX permission checks happen in the kernel of the node doing the syscall, as for local file systems. UIDs/GIDs must be consistent across nodes (LDAP/SSSD); a per-node `uidRemap` table is supported for remote clusters (§24).

### 20.2 Node identity and handshake

- `tess cluster create` makes a cluster CA (Ed25519). `tess node add` issues a node certificate bound to `NodeId`, delivered once via an admin-authenticated join token.
- Daemon-to-daemon (admin network): gRPC over TLS 1.3 with mutual certs.
- Kernel-to-kernel: on connection setup, both sides do a Noise-like handshake (`Noise_KK_25519_ChaChaPoly_BLAKE2s`, keys provisioned by `tesserad` into the module via netlink) to authenticate `NodeId` and derive a session key.
- Implemented (`tess-proto::auth`, `tess-core::net`, `tesserad::key`): `auth` with a shared 32-byte cluster key instead of per-node Noise keys. The dialer's `Hello` carries a 16-byte nonce (`features` bit `FEAT_AUTH`); the acceptor answers with its nonce and a keyed-BLAKE2s proof over both node ids and nonces, and binds the connection only after the dialer's first frame verifies. Session keys per direction come from the cluster key and both nonces; every later frame sets header flag `MAC` and ends with a 16-byte MAC over a sequence number, header and body. Daemon envelopes carry a MAC of the key over the sender's incarnation (random at start), a message number and its wall clock; the receiver drops a number it saw for that incarnation or a clock more than 60 s off (`ReplayGuard`). See G7 for what is missing.
- `kernelTransportSecurity`:
  - `auth` (default): handshake only; subsequent messages carry a 16-byte truncated BLAKE2s MAC over header+body (bulk unauthenticated, protected by CRC). Cheap and stops spoofing of tokens and membership.
  - `encrypt`: ChaCha20-Poly1305 or AES-GCM (kernel crypto API, AES-NI) on all traffic including bulk. Costs CPU; for untrusted networks.
  - RDMA bulk with `encrypt` uses staging buffers (no zero copy).

### 20.3 Admin access

- Admin API requires client certs issued by the cluster CA with roles (`admin`, `operator`, `viewer`). The CLI on a cluster node uses the node's root-only admin socket (`/run/tessera/admin.sock`, unix-socket peer credentials, root only) instead.
- Every mutating API call is audited (who, what, when) into the Raft log and `tess events`.

### 20.4 Data at rest

- Optional per-fileset encryption (`encryption=aes-256-xts`) using the kernel's `fscrypt`-like per-file keys wrapped by a fileset key from an external KMS (KMIP). Keys are held in kernel keyrings on nodes; NSD servers never see plaintext keys. v1 deliverable is design-complete, implementation in v1.1 (§24).

### 20.5 Kernel hardening

- All decoding of disk and wire data is bounds-checked safe Rust; fuzzed continuously (§23.2).
- No module parameters that weaken checks in production builds; debug knobs require `CONFIG_TESSERA_DEBUG`.
- Signed module builds for Secure Boot environments (distro key or MOK).

---

## 21. Observability

### 21.1 Metrics

`tesserad` exports Prometheus metrics (`:9273/metrics`), reading kernel counters via netlink (no per-I/O cost; counters are per-CPU in the module). Key metrics:

| Metric | Labels |
|---|---|
| `tessera_io_bytes_total`, `tessera_io_ops_total`, `tessera_io_latency_seconds` (histogram) | fs, pool, nsd, op, path=local/remote, class |
| `tessera_token_acquire_total`, `tessera_token_acquire_seconds`, `tessera_token_revokes_total`, `tessera_token_cached` | fs, key_type, result |
| `tessera_toksrv_ops_total`, `tessera_toksrv_keys`, `tessera_toksrv_mem_bytes` | fs, partition |
| `tessera_mn_updates_total`, `tessera_mn_inodes` | fs |
| `tessera_journal_commits_total`, `tessera_journal_bytes_total`, `tessera_journal_full_waits_total`, `tessera_journal_fill_ratio` | fs |
| `tessera_alloc_region_switches_total`, `tessera_pool_free_bytes` | fs, pool |
| `tessera_pagepool_bytes`, `tessera_prefetch_hits_total`, `tessera_prefetch_waste_bytes_total` | fs |
| `tessera_rpc_inflight`, `tessera_rpc_latency_seconds`, `tessera_rpc_retries_total` | peer, service, transport |
| `tessera_lease_remaining_seconds`, `tessera_membership_epoch` | — |
| `tessera_disk_state`, `tessera_disk_errors_total` | fs, nsd |
| `tessera_job_progress_ratio` | fs, job |

- Implemented (POC): the `METRICS` genetlink command returns node counters (membership epoch, lease time left, RPCs and RPC errors) and per mount: disk I/O ops/bytes/errors/time (counted in `tess_disk_rw`), token acquisitions and their time, revokes, tokens cached, metadata cache and dirty bytes, journal commits and bytes, file system size and free space. `tesserad` serves them as Prometheus text on `:9273/metrics` (`--metrics-port`, 0 = off) and `tess metrics` prints the same. Not yet: latency histograms, per-NSD and per-pool labels, token server and policy/job metrics, `tess events`/`tess health`, tracepoints.

### 21.2 Events and health

- `tess events` streams structured events (node joined/left, disk down, recovery start/done with durations, panic, expel, job progress, policy actions, quota grace).
- `tess health` evaluates rules (quorum margin, descriptor replicas, ill-replicated files, disk errors, fencing configured, clock skew > 100 ms, lease close calls, NTP not synced) and returns `ok/warn/error` per component.

### 21.3 Tracing and debugging

- Kernel tracepoints (`tessera:tok_acquire`, `tok_revoke`, `mn_update`, `io_submit`, `io_complete`, `jnl_commit`, `rpc_send`, `rpc_recv`, `recovery_*`) usable with `perf`/`bpftrace`.
- `tess tokens dump <fs> [--ino N]` shows token holders from the TS; `tess top` shows per-file and per-node hot spots from sampled tracepoints (who causes revokes).
- `tess debug dump <node>` collects module state (token cache, MN tables, journal state, RPC queues) via netlink into a tarball.

---

## 22. Configuration Reference

Parameters live in the config store, cluster-wide with optional per-node-class overrides (`tess config set pagepoolMax 64G -N computeNodes`). Values below are defaults.

| Parameter | Default | Scope | Notes |
|---|---|---|---|
| `heartbeatInterval` | 1 s | cluster | §12.3 |
| `failureDetectionTime` | 15 s | cluster | §12.3 |
| `leaseDuration` | 10 s | cluster | §12.5 |
| `maxIoTime` | 10 s | cluster | §12.5 |
| `leaseRecoveryWait` | 35 s | cluster | panic after this without renewal |
| `revokeTimeoutsToExpel` | 2 | cluster | §12.3 |
| `fencing` | `auto` (pr/nvme if supported, else lease) | per NSD | §12.6 |
| `tiebreakerDisks` | none | cluster | §12.4 |
| `tokenServers` | min(8, managers) | FS | §5.1 |
| `tokenPartitions` | 1024 | FS | §8.1.1 |
| `tokenMemLimit` | 25 % RAM | node | §8.3.1 |
| `maxTokensPerNode` | 4 M / 10 % RAM | node | §8.7 |
| `rangeTokenMaxIntervals` | 4096 | FS | §8.4 |
| `mnUpdateInterval` | 1 s | FS | §8.6.2 |
| `inodePrefetchThreads` | 8 | node | §8.2.5 |
| `journalSize` | 64 MiB | FS | §7.9.1 |
| `journalCommitInterval` | 5 ms | FS | §7.9.3 |
| `maxOwnedRegions` | 4 | FS | §9.1 |
| `allocReportInterval` | 10 s | FS | §9.2 |
| `reservedPercent` | 1 | FS | §9.6 |
| `pagepoolMax` | 25 % RAM | node | §10.5 |
| `prefetchMax` | min(256 MiB, 2×stripe) | FS | §10.5 |
| `prefetchThreads` | 64 | node | §10.5 |
| `writeBehindBytes` | 2 × stripe width | FS | §10.4 |
| `readReplicaPolicy` | `local` | FS | §10.6.4 |
| `stripeMethod` | auto | pool | §10.6.2 |
| `atimeInterval` | 60 s | FS | §10.9 |
| `lockGrace` | 30 s | FS | §10.10 |
| `dataNets` | all | node | §11.1 |
| `rdmaChannels` | 4 | node | §11.3 |
| `tcpConnections` | 4 | node | §11.4 |
| `tcpDataCsum` | yes | cluster | §11.4 |
| `nsdBufferSpace` | 10 % RAM | NSD server | §11.5 |
| `nsdQueueDepth` | 128 (NVMe) / 32 (HDD) | NSD | §11.5 |
| `nsdPathRecheck` | 60 s | node | §6.1 |
| `diskErrorThreshold` | 3 / 60 s | FS | §6.4 |
| `strictReplication` | yes | FS | §6.2 |
| `mulMaxEntries` | 100 M | FS | §14.2 |
| `dataChecksum` | none | fileset | §14.5 |
| `scrubBandwidth` | 10 % | pool | §14.5 |
| `kernelTransportSecurity` | `auth` | cluster | §20.2 |
| `autoRemount` | yes | node | §13.7 |
| `heartbeatOnDataNets` | yes | cluster | §12.3, Appendix F X3 |
| `hotDirRevokeRate` | 1,000/s | FS | Appendix A.4 |
| `metaCacheMax` | 5 % RAM | node | Appendix N.2 |

Parameters marked node scope take effect immediately unless they size boot-time pools (`pagepoolMax` shrink, `nsdBufferSpace`), which apply at next mount.

### 22.1 Fixed at mkfs

Block size per pool, subblocks per block, inode size, directory block size, `maxReplicas`, number of regions (doubling online only), ACL semantics, pointer variant, expected nodes.

---

## 23. Testing

### 23.1 Unit and format tests

- `tess-format`, `tess-proto`: layout tests asserting `size_of`/`offset_of` for every on-disk and wire struct; golden binary vectors under `tests/vectors/` encoded by one generator and checked by kernel and userspace builds.
- Property tests (`proptest`) for encode/decode roundtrip, extendible-hash split/lookup, region allocator invariants (no double allocation, free-after-commit), range-tree split/merge.

### 23.2 Model checking, fuzzing, static checks

- **Token protocol**: TLA+ spec (`spec/tokens.tla`) covering acquire/revoke/relinquish/TS failover/node failure with ≥ 3 nodes and 2 keys; invariant: no two nodes hold conflicting tokens on any key; liveness under fair scheduling. Mode compatibility matrix tested exhaustively from `tok/modes.rs`.
- **Recovery**: TLA+ spec for lease + fence + replay ordering; invariant: no write from a removed node lands after replay begins.
- **Fuzzing** (`cargo fuzz`, continuous; targets in `fuzz/`): `format_decode` (all fixed on-disk decoders), `journal_page`, `dir_block` (parser and in-place mutators on hostile blocks), `rpc_frame` (raw TCP stream → frames → bodies, accepted bodies must re-encode canonically), `rpc_roundtrip` (structured `Arbitrary` messages through encode/frame/parse/decode), later the policy bytecode verifier. Fuzz campaigns run on the test VMs (§23.3). Kernel side: syzkaller descriptions for `ioctl`s and mount options.
- Kernel builds with `CONFIG_PROVE_LOCKING`, `KASAN`, `KCSAN`, `UBSAN` in CI; lock order table checked against lockdep.

### 23.3 VM cluster testing

There is no simulator. Distributed behaviour is tested on a real QEMU/KVM cluster running the real module:

- Test cluster: 3 machines, each with 2 disks: a system disk and one NSD with usage `dataAndMetadata` in the `system` pool, failure group = machine number (1, 2, 3). All three NSDs form the descriptor set; replication up to 3 is possible. Every node is quorum node, client and NSD server for its own disk, so other nodes reach that disk through the NSD protocol (no SAN path, no SCSI PR fencing in this setup; fencing relies on disk leases).
- Fault injection: kill `tesserad`, crash VMs (`sysrq c`), detach disks (QMP `device_del`), partition and delay links (`tc netem`, nftables), freeze VMs (`stop`/`cont`) to force lease expiry.
- Correctness checking: workloads write self-verifying data (offset, generation, checksum); a checker compares the final state with a log of acknowledged operations; fsx and namespace-op (rename/link/`O_EXCL`) stress run from all nodes concurrently.
- Every failure run keeps the VM console logs, `tesserad` logs, module trace buffer and disk images for replay with `tess-tools dump`.

- Harness: `tests/vm/harness.sh {deploy|up|check|single|down|logs|all}` drives incus VMs on a test host (`TESS_HOST`, default `root@10.4.0.5`; VMs `tessera-1..3`, node id = position). `deploy` builds `tessera.ko`, `tess` and `tesserad` on the first VM against its running kernel and installs them on all VMs; `up` wipes the node state, loads the module and starts `tesserad` everywhere, creates the cluster on the first VM (`tess cluster create`) and adds the others as quorum nodes (`tess node add --quorum`); the config store replicates the configuration to them; `check` waits until every daemon reports all VMs as Raft voters and every module reports the current epoch and all peers `up`, and stores dmesg, daemon logs and status under `target/vm-logs/`.
- `single` (step 2): on the first VM, `tess nsd create` labels its data disk, `tess fs create` formats it, `tess fs mount` mounts it; `tests/vm/fsops.sh` writes a tree (5 MB random file, 200 small files, a directory), verifies checksums, listing and contents, then the harness unmounts and remounts, unlinks most files, reloads the module and verifies again, and finally runs `tess-tools dump` on the unmounted disk.
- `cluster` (step 3): every VM labels its data disk as an NSD with failure group = VM number. The first VM creates `fs3` over all three; its module writes the remote disks through the NSD protocol. Every VM then mounts `fs3`, and `tests/vm/clusterops.sh` checks the following:
  - A 3 MB file written on one node has the same SHA-256 on all.
  - The file is rewritten on another node and still matches everywhere.
  - All nodes append to one file in turn, and the content matches everywhere.
  - 60 files per node are created concurrently in one directory, then the odd-numbered ones are removed concurrently. Listings and contents are compared on all nodes.
  - After unmounting and remounting everywhere, the data, listing and file contents still match.

### 23.4 Integration and performance

- **Functional**: xfstests (`generic/*` subset with a Tessera config), pjdfstest, LTP fs tests, fsx on multiple nodes on one file, NFS re-export (`nfstest`), all on a QEMU/KVM cluster of 5–9 VMs with virtio-blk shared disks and soft-RoCE (rxe) for RDMA.
- **Fault injection**: kill -9 `tesserad`, panic nodes (`echo c > /proc/sysrq-trigger`), unplug virtual disks, partition networks with `tc`/nftables, during IOR/mdtest runs; assert recovery time and data correctness (checksums written by the workload).
- **Performance** (bare-metal lab, nightly regression with ≥ 5 % alarm):

| Target | Benchmark |
|---|---|
| P1, P2 | IOR easy, file-per-process, 1 and N clients, 1 MiB–16 MiB transfers |
| P3 | fio randread 4 KiB, iodepth 32, local NVMe and NSD/RDMA |
| P4 | IOR shared file, segmented, block-aligned |
| P5 | IOR hard (47008-byte records, shared file, MPI-IO collective) |
| P6, P7 | mdtest easy (unique dirs) and hard (shared dir, 3901-byte files) |
| P8 | `ls -l` / `find -ls` on 1 M-entry directory, cold cache |
| P9 | `tess bench tokens` microbenchmark |
| P10 | fault injection timings above |
| P11 | mount of synthetic large FS image |
| P12 | `tess policy run` LIST all on 1 B inodes |
| P13 | `perf stat` CPU per GB/s during P1 |

IO500 (`easy` and `hard` phases) is the summary score tracked per release.

---

## 24. Roadmap

### 24.1 Milestones

| Milestone | Content | Exit criteria |
|---|---|---|
| M0 Foundations | `tess-format`, `tess-proto`, `tess-core` (single-node logic + token state machines), `tess-tools` mkfs/dump on image files, TLA+ token spec, VM cluster harness | Unit/property/fuzz tests pass; userspace mkfs → create/read/write → dump round trip on an image; TLC checks pass; 3-VM harness boots |
| M1 Single node | Kernel module with VFS, local NSDs, journal, alloc, dirs, inodes; one node, no tokens | xfstests generic quick group passes |
| M2 Cluster core | `tesserad`, Raft config, membership, leases, TCP transport, token client/server, MN, regions | 4-node VM cluster passes fsx shared-file and mdtest; crash recovery tests |
| M3 NSD and RDMA | NSD server, RDMA transport, replication, disk states, MUL resync, fencing (PR, NVMe) | Fault-injection suite; P1–P3 at ≥ 80 % |
| M4 Performance | Prefetch, write-behind, large folios, token prefetch/batching, data shipping, ROMIO driver | P1–P9, P13 met |
| M5 Admin | Online disk add/remove/restripe, job framework, quotas, filesets, snapshots, policy engine (incl. pool tiering), fsck, scrub | All §19 commands; policy-driven migration between NVMe and HDD pools verified while mounted; P11, P12 met |
| M6 1.0 | Rolling upgrade, security modes, NFS re-export, observability complete, docs | 30-day soak at ≥ 64 nodes without data errors |

### 24.2 After 1.0

- Erasure-coded pools over shared-nothing NSD servers (declustered, `k+m` from 4+2 to 16+3).
- Multi-cluster remote mounts (one cluster mounts another's FS with uid remapping and cross-cluster tokens).
- WAN caching filesets (async replication to/from remote Tessera or S3).
- HSM / tape tiering via DMAPI-like event interface.
- Managed NFS/SMB/S3 protocol nodes with HA IP failover.
- Per-fileset encryption implementation (§20.4), compression for cold pools.
- GPUDirect Storage path (NSD RDMA directly into GPU memory via `nvidia-fs`/P2PDMA).

---

## Appendix A. Operation walkthroughs

### A.1 Create `/a/b/new` on node X

1. `lookup("new")` in `b`: local lock `DirBlock(b, bucket(h))` in `RO` (token RPC if not cached), negative dentry.
2. `create`: one `TokAcquire` batch: `DirBlock(b, bucket)` `XW` (or `DirName(b, h)` `XW` in hot-dir mode, §A.4), `Inode(new)` `XW` for an inode from X's owned `InoRegion` (normally already cached from a previous delete, so not in the batch).
3. Allocate inode number from owned `InoRegion`; init inode in cache; insert dir entry (split bucket if full: also `XW` on the new bucket); update `b`'s mtime/ctime via `ws` delta to `b`'s MN.
4. Journal transaction `{InoAllocSet, InodeInit, DirInsert[, DirSplit]}`; commit asynchronously (group commit) unless `O_SYNC`/`dirsync`.
5. Return. Disk writes of inode block and dir block happen later in writeback.

### A.2 Shared-file write from 1,024 ranks

1. All ranks `open(O_WRONLY)`: each batch-acquires `Inode(ws)`, `Metanode(TRY)`, `Range(XW, required=first write, desired=[off, ∞))`. Rank 0's node becomes MN.
2. First writes: TS sees conflicting desired ranges; each requester revokes only the *required* part from the current holder; holders trim to keep `[own off, next rank's off)`. After one exchange per rank, each node owns its segment.
3. Writes run locally: allocation from own regions, write-behind across all disks, deltas to MN every second.
4. `close` / `MPI_File_close`: final deltas; MN merges `max(size)`; tokens cached.

### A.3 Node failure during A.2

1. Node Y stops. Heartbeats miss for 15 s → suspect → probe fails → `MemberRemoved(Y)`, epoch+1.
2. TSs freeze grants conflicting with Y's tokens; other ranks continue writing their own segments (no conflict).
3. Lease wait 10 s + `maxIoTime` 10 s; PR preempt of Y's key on all SAN LUNs.
4. FSM replays Y's journal (≤ 1 s). If Y was the file's MN, writers resend unacked deltas to the new MN.
5. Y's tokens released; MPI job sees Y's ranks fail (MPI-level); file stays consistent: Y's segment contains data up to its last completed write that reached disk; metadata is consistent.

### A.4 Hot shared directory

When a directory's `DirBlock` tokens ping-pong at > `hotDirRevokeRate` (default 1,000/s), the TS sets `HOT_DIR` on the directory. Creates/unlinks then lock `DirName(dir, h)` instead of whole buckets, and the dir's MN becomes the *directory coordinator*: other nodes send `DirInsert`/`DirRemove` RPCs to it instead of taking bucket tokens (centralized management for a high-conflict object, §3 principle 2). The coordinator batches inserts into bucket blocks and journals them. The mode reverts after 60 s below 10 % of the threshold. Target: P7.

### A.5 `stat` on a file being written by 64 nodes

1. Node Z `stat`: `Inode(rx)` conflicts with 64 `ws` holders.
2. TS returns `Busy` with holders; Z fans out 64 revokes in parallel.
3. Each writer pushes its delta to the MN, downgrades to `rs`, replies.
4. Z re-acquires; gets `rx` with a 1 s lease; reads merged attrs from MN.
5. Writers re-acquire `ws` (after the lease) on their next write; one extra RPC each.

---

## Appendix B. Message Catalog

All messages use `RpcHeader` (§11.2). A reply is sent with the request's `service`/`op`, `kind = REPLY` and the same `xid`; ops listed as "reply to" are therefore not separate op codes. The catalog is implemented in `crates/tess-proto/src/catalog.rs` (44 ops). Columns: **Svc/Op** = `service`/`op` code; **Dir** = direction; **Idem** = idempotent (safe to resend after timeout without reply cache); **Pri** = priority class (H high, N normal); **TO** = default timeout before one retry. Errors are `TessErr` codes (B.10).

### B.1 Common types

```rust
type NodeId = u32;
type Ino = u64;
struct Range64 { start: u64, end: u64 }          // end = u64::MAX means ∞
struct Epochs { mem: u64, role: u64 }
struct BlockImageRef {                            // inline (TCP) or remote (RDMA)
    kind: u8,                                     // INLINE, RDMA
    len: u32,
    rkey: u32, raddr: u64,                        // RDMA only
    crc32c: u32,
}
```

Encoding rules (`tess-proto::wire`): fields in declaration order with no padding; integers little-endian; `bool` is one byte 0/1; `Option<T>` is a `u8` tag 0/1 then `T`; enums are a `u8` tag (the explicit discriminant, otherwise declaration order from 0) then the variant's fields; variable-length fields are `u32 len + bytes`, vectors are `u32 count + elements`; `DiskAddr`, `BlockPtr` and `Ts` use their on-disk encodings (§7.1) and validation. Max body 1 MiB (larger payloads go in bulk). Decoders reject a count unless `count × min_size(element)` fits in the remaining bytes, so a hostile length can never cause a large allocation; all allocation is fallible. Accepted encodings are canonical: re-encoding yields the same bytes (checked by fuzzing). Wire-level `TokenKey` tags follow the order of §8.1.1 (`Inode`=0 … `Flock`=10); `Mode` tags are `NL`=0, `RO`=1, `XW`=2, `SHIP`=3, `rs`=4, `ws`=5, `rx`=6, `xw`=7. `BlockImageRef` is `{loc: Inline{bulk_off: u32} | Rdma{rkey: u32, raddr: u64}, len: u32, crc32c: u32}`. Golden frames are in `crates/tess-proto/tests/vectors/`.

### B.2 PING service (svc 1)

| Op | Name | Dir | Idem | Pri | TO | Body | Reply |
|---|---|---|---|---|---|---|---|
| 1 | `Hello` | any→any | yes | H | 2 s | `{node, boot_id, proto_min, proto_max, features: u64, noise_msg}` | `{node, boot_id, proto, features, noise_msg}` |
| 2 | `Ping` | any→any | yes | H | 1 s | `{t_send_ns}` | `{t_send_ns, t_recv_ns}` |
| 3 | `Goodbye` | any→any | — | H | — | `{reason}` | oneway |

`Hello` completes the transport handshake (§20.2). A peer with a different `boot_id` than cached causes the receiver to drop all state tied to the old instance (pending replies, reply cache entries) — but tokens of the old instance are only released through recovery, never via `Hello`. A new instance of a node that was not removed is refused (`ERR_STALE_INSTANCE`) until the CM processes the restart as a failure.

### B.3 TOK service (svc 2): client ↔ token server

| Op | Name | Dir | Idem | Pri | TO | Notes |
|---|---|---|---|---|---|---|
| 1 | `TokAcquire` | client→TS | yes (by `req_id`) | H | 2 s | §8.2.1; may include `revoke_replies: Vec<TokRevokeReply>` on second round |
| 2 | — | | | | | reserved: `TokGrant` is the `REPLY` of op 1 (and of op 7), not a separate op |
| 3 | `TokRelinquish` | client→TS | yes | H | 2 s | batched, ≤ 1024 keys |
| 4 | `TokShrink` | TS→client | yes | H | 5 s | `{target_count, key_types_mask}`; reply `{released: u32}` |
| 5 | `TokReport` | TS→client | yes | H | 10 s | `{partition, cursor}`; reply streamed `{tokens: Vec<(TokenKey, Mode, Vec<Range64>, seq)>, next_cursor}` |
| 6 | `TokTimeoutReport` | client→TS | yes | H | 2 s | `{ticket, key, holder, waited_ms}` — TS forwards to CM |
| 7 | `TokUpgradeInPlace` | client→TS | yes | H | 2 s | Mode upgrade without releasing (e.g. `rs`→`ws`), same semantics as acquire |

TS-side rules:

- `req_id` is unique per `(client, boot)`; the TS keeps the last 4,096 grants per client in a reply cache so a resent `TokAcquire` returns the same `TokGrant` without double granting.
- Grant `seq` is per key; revoke replies quoting an older `seq` than the TS has are rejected as stale.
- `Denied(RECOVERING)` → client retries with exponential backoff 10 ms … 1 s, unbounded, until the partition is out of recovery or the FS is unmounted.
- `Denied(STALE_EPOCH)` → client asks `tesserad` for the newest role table, retries immediately.
- `Denied(NOMEM)` → client retries after 100 ms and triggers a local `TokRelinquish` of LRU tokens.

### B.4 TOKREV service (svc 3): node ↔ node revokes

| Op | Name | Dir | Idem | Pri | TO | Notes |
|---|---|---|---|---|---|---|
| 1 | `TokRevoke` | requester→holder | yes (by `ticket`) | H | `deadline_ms` | §8.2.1 |
| 2 | — | | | | | reserved: `TokRevokeReply` is the `REPLY` of op 1; carries `kept_mode`, `kept` ranges, `seq` and optional `BlockImageRef` |
| 3 | `TokFetchImage` | requester→holder | yes | H | 2 s | RDMA-less fallback: fetch block image referenced by an `INLINE` handle too big for the reply; image returned in the reply bulk |

Holder rules: a repeated `TokRevoke` with the same ticket returns the cached reply. A holder that already gave up the token answers with `kept_mode = NL` (not an error). A holder receiving a revoke while itself requesting the same key handles the revoke first (no hold-and-wait across nodes).

### B.5 MN service (svc 4): metanode

| Op | Name | Dir | Idem | Pri | TO | Body |
|---|---|---|---|---|---|---|
| 1 | `MnUpdate` | writer→MN | yes by `(node, ino, seq)` | H | 2 s | `{ino, gen, delta: InodeDelta, flags: SYNC}` |
| 2 | — | | | | | reserved: `MnUpdateAck {ino, seq, committed_lsn}` is the `REPLY` of op 1 |
| 3 | `MnGetattr` | any→MN | yes | H | 1 s | `{ino, gen, want_mask}` → `{attrs, change_count}` |
| 4 | `MnReadPtrs` | any→MN | yes | H | 2 s | `{ino, logical_start, count}` → `{ptrs: Vec<BlockPtr>}` (for readers missing indirect blocks the MN has dirty) |
| 5 | `MnSetattr` | holder of `xw`→MN | no (reply cache) | H | 2 s | truncate/utimes/chmod via MN when requester isn't MN |
| 6 | `MnRelinquished` | MN→any | — | H | — | reply variant `ERR_NOT_METANODE` |
| 7 | `MnDirOp` | any→dir coordinator | no (reply cache) | H | 2 s | `{dir, op: Insert|Remove|Rename, entries}` (hot dir mode, §A.4) |

Writers keep each delta until `MnUpdateAck` with `committed_lsn` is received; on MN failure all unacked deltas are resent to the new MN (§8.6.4).

### B.6 ALLOC service (svc 5)

| Op | Name | Dir | Idem | Pri | TO | Body |
|---|---|---|---|---|---|---|
| 1 | `AllocWant` | node→AM | yes | H | 2 s | `{pool, need_full, need_sub, prefer_disks: Vec<u32>, urgent}` → `{regions: Vec<u32>}` or `ERR_NOSPC` |
| 2 | `AllocReport` | node→AM | yes (absolute counters per report seq) | N | 5 s | `{pool, region, seq, free_full: Vec<u32>, free_sub}` |
| 3 | `AllocHints` | AM→all | yes | N | — | oneway `{gen, owners: Vec<(first_region, count, NodeId)>}` (run-length map) |
| 4 | `AllocFree` | node→owner | no (reply cache) | N | 5 s | `{pool, region, addrs: Vec<(DiskAddr, nsub)>}` |
| 5 | `AllocRelease` | AM→owner | yes | N | 5 s | ask owner to relinquish idle region `{pool, region}` |
| 6 | `InoWant` | node→AM | yes | H | 2 s | `{fileset, count}` → `{regions}` |

`AllocReport` carries absolute free counts (not deltas) tagged with `seq`, so loss or duplication is harmless.

### B.7 NSD service (svc 6)

| Op | Name | Dir | Idem | Pri | TO | Body |
|---|---|---|---|---|---|---|
| 1 | `NsdRead` | client→server | yes | N | `maxIoTime` | `{nsd_id, sector, nsect, class, rdma_sgl or tcp}` |
| 2 | `NsdWrite` | client→server | yes (same data, same location) | N | `maxIoTime` | `{nsd_id, sector, nsect, flags: FUA|PREFLUSH, class, rdma_sgl, data_crc}` |
| 3 | `NsdFlush` | client→server | yes | N | `maxIoTime` | `{nsd_id}` |
| 4 | `NsdInfo` | client→server | yes | N | 2 s | `{nsd_id}` → `{size, sector_size, wcache, pi, state}` |
| 5 | `NsdBatch` | client→server | per element | N | `maxIoTime` | up to 64 `NsdRead`/`NsdWrite` in one message (small I/O coalescing) |
| 6 | `NsdSum` | client→server | yes | N | `maxIoTime` | 8-byte checksum (crc32c ‖ FNV-1a) per 64 KiB of a range, computed by the server; mirror resync sends only chunks that differ |

Writes are idempotent at the block level because Tessera never relies on write ordering between two in-flight writes to the same sectors: the range token makes a node the only writer of a block, and a node never issues two overlapping writes concurrently (writeback serializes per folio).

Server-side checks on every request, in order: `mem_epoch ≥ server epoch` (else `ERR_STALE_EPOCH`), `src` is a member (else `ERR_FENCED`), NSD is served here and `up` (else `ERR_NOT_SERVED`), bounds inside `data_start..data_end` (else `ERR_RANGE`).

### B.8 SHIP service (svc 7): data shipping

| Op | Name | Dir | Idem | Pri | TO | Body |
|---|---|---|---|---|---|---|
| 1 | `ShipJoin` | member→MN | yes | H | 5 s | `{ino, group_id, nodes, chunk, map_hash}` |
| 2 | `ShipReady` | MN→members | — | H | — | oneway, group active |
| 3 | `ShipRead` | member→owner | yes | N | 5 s | `{ino, group_id, off, len, rdma_sgl}` |
| 4 | `ShipWrite` | member→owner | yes by `(src, xid)` | N | 5 s | `{ino, group_id, off, len, rdma_sgl}` |
| 5 | `ShipEnd` | member→MN | yes | H | 30 s | `{ino, group_id}`; MN replies when all owners flushed |
| 6 | `ShipAbort` | MN→members | — | H | — | oneway, on member failure |

### B.9 RECOV and LOCK services (svc 8, 9)

| Svc/Op | Name | Dir | Idem | Pri | TO | Body |
|---|---|---|---|---|---|---|
| 8/1 | `RecovFreeze` | FSM→TS | yes | H | 5 s | `{epoch, failed: Vec<NodeId>}` |
| 8/2 | `RecovReplayDone` | FSM→TS, all | yes | H | 5 s | `{epoch, node}` |
| 8/3 | `RecovRelease` | FSM→TS | yes | H | 5 s | `{epoch, node}` → TS drops node's tokens |
| 8/4 | `RecovResendDeltas` | new MN→all | yes | H | 5 s | `{inos: Vec<Ino>}` asks writers to resend unacked deltas |
| 8/5 | `SnapBarrier` | FSM→all | yes | H | 30 s | `{fileset, snap_id, phase: QUIESCE|RESUME}` |
| 9/1 | `LockReq` | node→lock home | no (reply cache) | H | 2 s | `{ino, owner, type, start, len, wait}` |
| 9/2 | `LockGrant` | lock home→node | — | H | — | oneway async grant for a waiting `F_SETLKW`; the same body is the `REPLY` of 9/1 |
| 9/3 | `LockCancel` | node→lock home | yes | H | 2 s | signal interrupted `F_SETLKW` |
| 9/4 | `LockReclaim` | node→new home | yes | H | 5 s | `{ino, locks: Vec<HeldLock>}` during grace |

### B.10 Error codes

| Code | Name | Meaning | Client action |
|---|---|---|---|
| 0 | `OK` | | |
| 1 | `ERR_STALE_EPOCH` | sender's epochs older than receiver's | refresh view, retry |
| 2 | `ERR_RECOVERING` | object/partition under recovery | backoff retry |
| 3 | `ERR_NOT_METANODE` | receiver no longer MN | acquire `Metanode` token, retry |
| 4 | `ERR_FENCED` | sender is not a member | panic-unmount (§13.7) |
| 5 | `ERR_STALE_INSTANCE` | sender restarted but wasn't recovered | wait for recovery, rejoin |
| 6 | `ERR_NOMEM` | receiver out of memory for request | backoff, shrink |
| 7 | `ERR_NOSPC` | no space | `ENOSPC` to caller |
| 8 | `ERR_IO` | device error | try next replica/server; `EIO` if none |
| 9 | `ERR_NOT_SERVED` | NSD not served by receiver | re-evaluate path |
| 10 | `ERR_RANGE` | address out of bounds | bug: log, `EIO` |
| 11 | `ERR_BUSY` | object busy (ship group, barrier) | wait or `EBUSY` |
| 12 | `ERR_PROTO` | malformed message | drop connection, log |
| 13 | `ERR_DENIED` | permission / role | `EACCES` / bug |
| 14 | `ERR_CORRUPT` | metadata corrupt on all replicas | `EUCLEAN` |
| 15 | `ERR_SHUTDOWN` | receiver unmounting | refresh roles, retry elsewhere |

### B.11 tesserad gRPC services (admin network)

| Service | Methods (summary) |
|---|---|
| `Cluster` | `Create`, `Info`, `AddQuorum`, `RemoveQuorum`, `SetConfig`, `GetConfig` |
| `Node` | `Join(join_token, csr)`, `Remove`, `Set(designations)`, `List`, `Heartbeat` (streaming, node↔CM), `RenewLease` |
| `Nsd` | `Create`, `Delete`, `SetServers`, `List`, `Discover` |
| `Fs` | `Create`, `Delete`, `Set`, `Show`, `Mount(nodes)`, `Umount(nodes)`, `MountPrepare` (node-local), `Df` |
| `Disk` | `Add`, `Remove`, `Replace`, `Suspend`, `Resume`, `Start`, `Stop`, `List` |
| `Job` | `Start(kind, args)`, `Status`, `Cancel`, `List`, `ClaimChunk`/`CompleteChunk` (worker↔FSM) |
| `Fileset`, `Snapshot`, `Quota`, `Policy` | CRUD and run |
| `Events` | `Stream(filter)` |
| `Debug` | `Dump(node)`, `TokensDump(fs, ino)` |

Heartbeats and lease renewals use one bidirectional stream per node to the CM; on stream loss the node reconnects to whichever quorum node is leader (leader address in every reply and in `NOT_LEADER` errors).

---

## Appendix C. State Machines

### C.1 Node membership (CM view)

```
            Join ok
  absent ───────────► joining ──first lease granted──► active
                         │                               │
                         │ timeout                       │ heartbeat loss / expel / leave
                         ▼                               ▼
                      absent                          removing ──fenced + lease wait──► recovering
                                                                                           │
                                                                         recovery done      │
                         active ◄── rejoin (new boot_id) ── down ◄──────────────────────────┘
```

| State | Leases | Tokens | Can mount |
|---|---|---|---|
| `joining` | none | none | no |
| `active` | renewed | yes | yes |
| `removing` | refused | frozen | no |
| `recovering` | refused | being released | no |
| `down` | refused | none | no (must rejoin) |

A clean leave (`Goodbye` after unmounting everything and releasing tokens) skips `removing`/`recovering`: the node's journals are already clean, so the CM moves it to `down` immediately.

### C.2 Mount (per node per FS)

```
unmounted ─MOUNT_PREPARE─► preparing ─desc quorum + slot + replay own log if dirty─► mounted
    ▲                          │ error                                                │
    │                          ▼                                                      │ umount
    │                       unmounted                                                 ▼
    └──────────── released ◄── flushing (sync, release tokens, clean journal) ◄── unmounting
                                                                                      
 mounted ──lease lost / desc quorum lost / fenced──► panicked ──all files closed──► unmounted
```

- In `preparing`, if the node's own journal slot is not clean (it crashed and rejoined before survivors recovered it — impossible by C.1 — or the whole cluster restarted), the FSM runs replay first.
- `unmounting` waits for open files only with `umount` (not `-l`); `tess umount -f` aborts like `panicked` but without the error event.

### C.3 Token (client side, per key)

```
          acquire sent              grant
  none ───────────────► acquiring ─────────► held(mode, ranges)
   ▲                        │ denied              │      │
   │                        ▼                     │      │ revoke received
   │                      none                    │      ▼
   │                                              │   revoking ──drained + flushed──► held(lower) or none
   │                                              │
   └──────────── relinquishing ◄── LRU / shrink ◄─┘
```

Invariants:

- Local locks are granted only in `held` with a compatible mode and covering range.
- In `revoking`, new conflicting local lock requests wait on the token's wait queue; non-conflicting ones proceed.
- A key may be in `acquiring` and receive a revoke for its currently held lower mode (upgrade race): the revoke is processed first, then the acquire continues from the new held mode.

### C.4 Token key (TS side)

```
idle(no holders) ──grant──► held ──conflicting acquire──► revoke_pending(ticket) ──replies valid──► held(new holders)
                              │                                │ ticket timeout
                              │ all relinquished               ▼
                              ▼                            escalated (CM informed, key waits for membership change)
                            idle
held ──partition in recovery──► frozen (only reported holders, no new conflicting grants) ──release──► held/idle
```

### C.5 Metanode (per inode, on the MN node)

```
not_mn ──Metanode XW granted──► loading (read inode + indirect from disk) ──► active
active ──deltas merged──► active (dirty) ──writeback──► active (clean)
active ──no opens + evicted from cache──► relinquishing (flush, journal commit) ──► not_mn
active ──Metanode token revoked (shrink)──► relinquishing
```

Requests arriving in `loading` are queued; in `relinquishing` or `not_mn` they get `ERR_NOT_METANODE`.

### C.6 Disk (per FS, FSM view)

As §6.4, with these transition owners:

| From → To | Trigger | Actions |
|---|---|---|
| `up/ready` → `down` | errors over threshold, admin `stop`, server lost with no other path | descriptor update; nodes stop I/O to it, start MUL |
| `down` → `recovering` | `tess disk start` (implemented: `tess nsd start`) | resync job on MUL (implemented: a `REPAIR` job or a mirror resync, §14.2) |
| `recovering` → `up/ready` | MUL drained | descriptor update |
| `recovering` → `unrecovered` | resync failed on > 1 % of entries | event; admin decides replace |
| `up/ready` → `up/suspended` | `tess disk suspend` | AM excludes disk from new allocations |
| `up/*` → `up/emptying` | `tess disk remove` (implemented: `tess fs remove-disk`) | restripe job moving all blocks off |
| `up/emptying` → `removed` | job done | disk table entry cleared, label `fs_id` zeroed |
| any → `removed` | `tess disk remove --force` | §14.3 |

### C.7 Recovery (FSM view, per failed node)

```
pending ─fenced─► replaying ─done─► roles_takeover ─done─► releasing ─TS acks─► complete
   │                  │ FSM dies          │ FSM dies
   └──────────────────┴───────────────────┴──► restarted by new FSM at next epoch from `pending`
```

Each step is recorded in the config store (`recovery/<fs>/<node> = state`) so a new FSM resumes where the old one stopped.

### C.8 Job (FSM)

```
created ─► running ─► (checkpoint every 1000 chunks) ─► completing ─► done
              │ cancel                │ FSM failover
              ▼                       ▼
           cancelled            running (resume from checkpoint)
```

Chunk states: `free → claimed(node, deadline) → done`; a claimed chunk past its deadline (`5 × median chunk time`, min 60 s) or whose node failed returns to `free`. Chunk work is idempotent.

---

## Appendix D. POSIX Operation Specifications

Notation: **Tokens** lists tokens taken (in acquisition order; all keys in one batch unless noted). **Journal** lists one transaction's records. **Order** lists ordering constraints beyond the WAL rule. "Dirent block" means the `DirBlock` bucket for the name (or `DirName` in hot-dir mode).

### D.1 lookup(dir, name)

- Tokens: `Inode(dir) rs`, `DirBlock(dir, bucket(h)) RO`.
- Steps: compute `h`, find bucket (depth bitmap), read dir block (cache or disk, any replica), binary search slots by `h`, compare names. On hit, `iget(ino)` with `Inode(ino) rs` (prefetchable). On miss, negative dentry valid while `DirBlock` `RO` is held.
- Journal: none.

### D.2 create / mknod / mkdir / symlink(dir, name)

- Tokens: `Inode(dir) ws`, `DirBlock(dir, b) XW`, `InoRegion(r) XW` (cached), `Inode(new) xw`, `Metanode(new) XW`. For mkdir also the new dir's `DirBlock(new, 0) XW`.
- Checks: write+exec permission on `dir`; name ≤ 255 bytes, no `/` or NUL; `EEXIST` if present; inode quota share; `ENOSPC` if no inode available in owned regions after `InoWant`.
- Journal: `TxBegin`, `InoAllocSet`, `InodeInit(new)`, `DirInsert(dir, b, entry)`, [`DirSplit` + `BlockImage` of new bucket if split], [mkdir: `InodeSet(dir, nlink+1)` via local MN or MN delta], `QuotaDelta(inodes +1)`, `TxEnd`.
- dir mtime/ctime: as `ws` delta to dir's MN (or directly if local MN).
- Order: none beyond WAL. Durable at next group commit, or before return with `dirsync`/`O_SYNC` on the parent.
- symlink: target inline if ≤ tail size, else a 1-subblock fragment written before the commit (ordered data).

### D.3 link(old, dir, name)

- Tokens: `Inode(old) xw` (nlink), `Inode(dir) ws`, `DirBlock(dir, b) XW`. Locks taken in inode-number order across `old` and `dir`.
- Checks: `old` not a directory (`EPERM`), same fileset (`EXDEV`), `nlink < 2^32−1` (`EMLINK`).
- Journal: `InodeSet(old, nlink+1, ctime)`, `DirInsert(dir, ...)`.

### D.4 unlink(dir, name) / rmdir

- Tokens: `Inode(dir) ws`, `DirBlock(dir, b) XW`, `Inode(victim) xw`. rmdir: also `DirBlock(victim, *) RO` for emptiness check (one batch for all buckets ≤ 64; else `Inode(victim) xw` alone suffices because any insert needs `ws` on victim, which conflicts).
- Checks: sticky bit rules; rmdir `ENOTEMPTY` if any entry other than `.`/`..`.
- Journal: `DirRemove(dir, b, h, name)`, `InodeSet(victim, nlink−1, ctime)`; if nlink becomes 0 and no node has it open: `InodeSet(victim, flags |= ORPHAN)` and add to orphan list (`PtrSet` into orphan list file). If still open somewhere: the last closer does the orphan step (open state is known via `Inode` tokens: other holders of `rs` are asked via a `TRY` acquire of `xw` at close).
- Reclaim: background (§9.3), each chunk a transaction `{AllocClear…, PtrSet(null)…, QuotaDelta}`, final `{InoAllocClear, InodeFree, remove from orphan list}`.

### D.5 rename(sdir, sname, ddir, dname, flags)

- Same directory: `Inode(dir) ws`, `DirBlock(dir, bs) XW`, `DirBlock(dir, bd) XW` (bucket order), `Inode(src) xw` if dir (for `..`), `Inode(dst_victim) xw` if overwriting.
- Cross directory: additionally a per-FS **rename lock** `FsGlobal(RENAME) XW` only when the moved object is a directory (prevents cycles, like the VFS `s_vfs_rename_mutex` but cluster-wide). File renames across directories don't take it.
- Lock order: `FsGlobal(RENAME)` → inodes by number → dir blocks by `(dir ino, bucket)`.
- Checks: `EXDEV` across filesets, `EINVAL` if moving a dir into its own subtree (walk `..` from `ddir` to root under the rename lock), `ENOTEMPTY`, `EISDIR`/`ENOTDIR` per POSIX, `RENAME_NOREPLACE`/`EXCHANGE` semantics.
- Journal (one transaction): `DirRemove(sdir…)`, `DirInsert(ddir…)`, [victim: `DirRemove`/`InodeSet nlink−1`/orphan], [dir move: `DirInsert`/`Remove` of `..` in src, `InodeSet nlink` of both parents], `InodeSet(src, ctime)`.
- Atomicity: single transaction, so after a crash either old or new name exists, never both or neither.

### D.6 open / close

- open: `Inode(ino) rs`; with `O_WRONLY|O_RDWR` also `Inode ws` and `Metanode(TRY)`, `Range` prefetch per §8.2.5. `O_TRUNC` → D.9. `O_CREAT|O_EXCL` → D.2 with `EEXIST` check under `DirBlock XW`.
- close: push delta to MN (async unless `O_SYNC`), release nothing (tokens cached), run orphan step if last close of an unlinked file.

### D.7 read / write

As §10.3 / §10.4. `O_APPEND` writes take `Inode(ino) xw`-lite: an `rx` to learn exact size plus `Range(XW, [size, ∞))`, then write at size (append from several nodes serializes on the tail range — correct but slow; documented).

### D.8 getattr / statx

- Default: `Inode rx` (exact size/mtime). `AT_STATX_DONT_SYNC`: `Inode rs`, returns possibly stale size/mtime from local cache. `STATX_BTIME`, `STATX_CHANGE_COOKIE` (from `change_count`) supported.

### D.9 setattr (chmod, chown, utimes, truncate)

- Tokens: `Inode(ino) xw`; truncate also `Range(XW, [new_size rounded down to block, ∞))`.
- chmod/chown: `InodeSet(mode/uid/gid, ctime)`; chown moves quota (`QuotaDelta` −/+ under both ids' shares); clears setuid/setgid per POSIX.
- truncate down: invalidate cached folios past new size, free blocks past it via the reclaim path in transactions of ≤ 4,096 pointers (each committed), zero the partial tail block (written before the final size change commits). Large truncates run to completion synchronously from the caller's view but in bounded transactions; a crash mid-way leaves the inode with `TRUNCATING` flag and a target size, finished at recovery.
- truncate up: `InodeSet(size)`, no allocation (holes).
- "Down" and "up" compare against the size the client sees, not the recorded one. Data blocks are mapped at writeback, before the inode's new size reaches its record, so the record can be smaller than the data on disk. A truncate (`SetAttr::truncate`, `TESS_SET_TRUNC`) therefore frees the blocks past the new size and zeroes the tail of the block at the new size, whatever the recorded size. Publishing the size at inode writeback must not: it reads the size before taking the mount lock, and a write extending the file can map blocks past that size in the meantime (implemented: `Fs::setattr`).
- Executed on the MN (forwarded via `MnSetattr` if the caller isn't MN).

### D.10 readdir

- Tokens: `Inode(dir) rs`, `DirBlock(dir, b) RO` for each bucket as it is read (prefetch next 8 buckets).
- Order: buckets in increasing `h` order; entries by `(h, collision)`; cookie per §7.8. Concurrent inserts into an unread bucket are seen; into a read bucket are not (POSIX allows either).
- Triggers inode prefetch heuristic (§8.2.5).

### D.11 fsync / fdatasync / syncfs

- fsync: writeback file range, wait; `MnUpdate(SYNC)` and wait for ack (MN journal committed); commit own journal up to the file's last LSN; flush device caches of touched NSDs (or rely on FUA).
- fdatasync: same but skip MN update if only mtime/atime changed and size/pointers didn't.
- syncfs: all dirty inodes of the FS on this node, then one journal commit.
- Directory fsync: commit own journal up to the directory's last LSN.

### D.12 fallocate, copy_file_range, FIEMAP

- fallocate: §9.5.
- `copy_file_range` within one FS: block-level copy (read+write via the data path) without user copy; reflink is not supported in v1 (`EOPNOTSUPP` for `FICLONE`).
- FIEMAP: from block map, physical address reported as `disk << 48 | sub × subblock size` with `FIEMAP_EXTENT_UNKNOWN`-free flags; `FIEMAP_EXTENT_SHARED` for snapshot-shared blocks.

### D.13 xattr ops

- get/list: `Xattr(ino) RO`. set/remove: `Xattr(ino) XW`, `Inode(ino) ws` for ctime. Journal: `XattrSet`/`XattrRemove`. `security.*` and `system.posix_acl_*` go through the VFS handlers and update the shared ACL table (§16.2).

---

## Appendix E. Code Structure

### E.1 Repository layout

```
tessera/
├── Cargo.toml                    # workspace (userspace crates)
├── crates/
│   ├── tess-format/              # no_std: on-disk structs, CRC, validation
│   ├── tess-proto/               # no_std: wire messages, #[derive(Wire)]
│   ├── tess-wire-derive/         # proc macro for Wire encode/decode
│   ├── tess-core/                # no_std + alloc: tokens, MN, alloc, journal, dirs, recovery logic
│   ├── tess-kabi/                # no_std: extern "C" boundary for kernel/, only unsafe crate in .ko
│   ├── tess-policy/              # policy language parser, compiler, bytecode verifier
│   ├── tesserad/                 # daemon: raft, membership, managers, admin API
│   ├── tess-cli/                 # `tess` binary
│   ├── tess-tools/               # mkfs internals, fsck, dump, label tools (userspace block I/O)
│   └── libtessera/               # userspace test client on top of tess-core + tools I/O
├── kernel/                       # C glue (GPL-2.0)
│   ├── Kbuild, Makefile          # out-of-tree module build, links libtess_kabi.a
│   ├── main.c, tessera.h         # module entry, Rust runtime hooks, action pump
│   ├── include/tess_kabi.h       # generated by cbindgen from tess-kabi, never hand-edited
│   ├── vfs/                      # super, inode, dir, file, aops, xattr, acl, export
│   ├── net/                      # rdma.c, tcp.c, rpc.c, noise.c
│   ├── blk/                      # bdev open, bio builder, PR/NVMe reservation ioctls
│   └── ctl/                      # genetlink family
├── romio/                        # ROMIO ADIO driver "ad_tessera" (C, upstreamable to MPICH)
├── spec/                         # TLA+ models
├── tests/                        # vectors, integration (VM cluster harness), perf
└── docs/
```

### E.2 tess-core module map

| Module | Responsibility | Key types | Traits it depends on |
|---|---|---|---|
| `tok::client` | local lock manager, token cache | `TokCache`, `LocalToken`, `LockGuard<'a, M>` | `Rpc`, `Clock` |
| `tok::server` | partitions, range trees, queues | `TokPartition`, `KeyState`, `RangeTree` | `Rpc` |
| `tok::modes` | compatibility tables | `Mode`, `InodeMode` | — |
| `meta` | metanode, delta merge | `MetaNode`, `InodeDelta` | `BlockIo`, `Journal` |
| `alloc` | region allocator, AM | `Region`, `AllocMgr` | `BlockIo`, `Journal`, `Rpc` |
| `jnl` | writer, group commit, replay | `JournalWriter`, `Replayer`, `LogRecord` | `BlockIo`, `Clock` |
| `dir` | extendible hashing, entry ops | `DirBlock`, `DirOps` | `BlockCache` |
| `inode` | inode cache, block map, extent cache | `InodeState`, `BlockMap` | `BlockCache` |
| `stripe` | placement, replica selection | `Placement`, `ReplicaPolicy` | — |
| `recovery` | replay orchestration hooks, resend | `RecoveryPlan` | all |
| `quota` | shares, QM | `QuotaShare`, `QuotaMgr` | `Rpc`, `Journal` |
| `ship` | data shipping | `ShipGroup` | `Rpc` |

Traits (implemented by `kernel/` via `tess-kabi`, and by `tess-tools` in userspace):

```rust
trait BlockIo {
    fn submit(&self, req: IoReq, done: IoCompletion);   // async completion callback
    fn flush(&self, disk: u32, done: IoCompletion);
}
trait Rpc {
    fn call(&self, dst: NodeId, svc: Svc, op: u16, body: &[u8], bulk: Option<Bulk>, done: RpcCompletion);
    fn reply(&self, ctx: RpcCtx, body: &[u8], bulk: Option<Bulk>);
}
trait Clock { fn now(&self) -> Instant; fn timer(&self, at: Instant, f: TimerFn) -> TimerHandle; }
trait BlockCache { fn get(&self, addr: DiskAddr, kind: BlockType) -> CacheRef; /* … */ }
```

`tess-core` is written as callback/state-machine code (no async runtime in the kernel); each operation is a struct with explicit states, so it can run under C-held locks without sleeping and be unit-tested step by step.

### E.3 C/Rust boundary

The kernel side needs no Rust bindings for VFS, MM, block, net or RDMA: C code uses those APIs directly. The boundary rules:

1. **Data crosses as byte slices.** C maps a block or receive buffer (`kmap_local_folio`, RDMA MR, skb frag) and passes `(ptr, len)`. Rust decodes in place and returns borrowed views or small POD results. No copies, no serialization.
2. **Rust never holds kernel object pointers** (inode, folio, bio, sock). It sees only its own handles (integer ids) or opaque `u64` cookies supplied by C.
3. **C owns locks and sleeping.** Rust entry points are synchronous, non-blocking state-machine steps run under locks taken by C; they never sleep or lock. This is the callback model of §E.2.
4. **Callouts via function tables.** `BlockIo`, `Rpc`, `Clock` are implemented in the kernel by a C `struct tess_kops` of function pointers passed at mount, and in userspace by `tess-tools`.
5. **Allocation**: Rust uses a global allocator over `kvmalloc`/`kvfree` with `GFP_NOFS`; I/O-path objects come from pre-allocated slots supplied by C.
6. **No panics**: clippy denies `unwrap`/`expect`/indexing; the panic handler calls `BUG()` and CI fuzzing must keep it unreachable.
7. **One ABI source**: `tess-kabi` is the only crate with `extern "C"`; `cbindgen` generates `kernel/include/tess_kabi.h`; a CI check fails if the header is stale.

Cost: a cross-language call is an ordinary `call`; with a clang-built kernel, cross-language LTO can inline hot helpers (to be verified in M1).

Build: `kernel/Kbuild` compiles `tess-kabi` with `cargo -Zbuild-std=core,alloc` against the kernel's own `scripts/target.json` and the kernel's Rust codegen flags (kernel code model, no red zone, retpolines, return thunks, IBT, call padding), then links the static library with `ld -r --gc-sections`, keeping only symbols reachable from the `tess_*` entry points of `tess_kabi.h`. Callouts (rule 4) are returned to C as an action queue (`tess_node_pop_action`: connect, send, close, log) rather than called through function pointers from inside Rust, so Rust code never runs C code while holding Rust borrows; later traits (`BlockIo`, `Rpc`) use the same pattern. After linking, `kernel/scripts/check-frames.sh` fails the build if any Rust function reserves more stack than `CONFIG_FRAME_WARN` (2048 B), the limit the kernel applies to C; rustc has no such check, and 16 KiB kernel stacks overflow on a few inlined 4 KiB arrays. Hence the format crates write pages and descriptor blocks into caller-provided heap buffers (`PageWriter::new(&mut buf)`, `FsDescriptor::encode_block(&mut buf)`), large structs are boxed, and core code uses unstable sorts (stable sort keeps a 4 KiB scratch on the stack). objtool reports one benign warning for `alloc::alloc::handle_alloc_error`, whose noreturn callee is not in objtool's list of Rust noreturn functions.

### E.4 Coding rules

- `unsafe` only in `tess-kabi`; every `unsafe` block has a `// SAFETY:` comment; `tess-core`, `tess-format`, `tess-proto` are `#![forbid(unsafe_code)]`.
- No panics on data-dependent paths: decode returns `Result`; `clippy::unwrap_used`, `expect_used`, `indexing_slicing` denied in `tess-core`/`tess-format`/`tess-proto`.
- No unbounded allocation on the I/O path: all queues have caps, all vectors from the wire have max lengths in the decoder.
- Userspace: `tokio` for `tesserad`, `openraft`, `redb`, `tonic`/`rustls`, `tracing`. Versions pinned in `Cargo.lock`.

---

## Appendix F. Failure-Mode Catalog

Columns: **Detect** = how it is noticed; **Effect** = what users see; **Handling** = automatic response; **Admin** = required manual action, if any.

### F.1 Node and process failures

| # | Failure | Detect | Effect | Handling | Admin |
|---|---|---|---|---|---|
| N1 | Client node crash | heartbeat loss (15 s) | other nodes block only on tokens the dead node held | §13.1: fence, replay, release | none |
| N2 | Client kernel hang (alive heartbeats from daemon, module stuck) | revoke timeouts → expel (§12.3) | conflicting ops stall up to 2 × revoke deadline | expel → N1 path; the node's lease is not renewed after expel | reboot the node |
| N3 | `tesserad` crash on a client | systemd restart; CM sees stream drop | none if restart < `leaseDuration`; else node's I/O queues until lease renews | daemon re-attaches to module (`ctl` `REATTACH` with module instance id) | none |
| N4 | `tesserad` crash on CM | Raft leader loss | membership changes and lease renewals pause; I/O on held tokens continues while leases are valid | new leader elected (< 3 s); renewals resume before expiry (lease 10 s ≫ election) | none |
| N5 | Quorum node loss (minority) | Raft | none | Raft continues | replace node |
| N6 | Quorum loss (majority) | Raft cannot elect | all leases expire after 10 s; all I/O stalls then panic-unmounts after `leaseRecoveryWait` | tiebreaker disks if configured (§12.4) | restore quorum nodes |
| N7 | FSM node crash | N1 + role loss | metadata ops needing FSM (disk changes, jobs, recovery) wait | CM appoints new FSM (§13.4), jobs resume from checkpoint | none |
| N8 | TS node crash | N1 + partitions lost | acquires in those partitions `RECOVERING` (< 2 s + recovery) | §13.3 | none |
| N9 | MN node crash | N1 | writers of files with that MN wait for new MN | §8.6.4 | none |
| N10 | NSD server crash | N1; RPC timeouts | I/O to its NSDs pauses | clients fail over to next server after fence (§11.5) | none if servers list has ≥ 2 |
| N11 | Node reboots quickly and rejoins | `Hello` with new boot_id | rejoin refused until recovered | normal N1 recovery, then rejoin | none |
| N12 | Simultaneous crash of many nodes | heartbeats | as N1 for all | single epoch, parallel replay (§13.5) | none |
| N13 | Node out of memory | allocation failures in module | slower I/O; mempools guarantee writeback progress | token shrink, pagepool shrink | tune |

### F.2 Network failures

| # | Failure | Detect | Effect | Handling | Admin |
|---|---|---|---|---|---|
| X1 | Single link flap (bonded / multi-rail) | RPC timeout on one path | short latency spike | retry on another channel/port | none |
| X2 | Data network down on one node, admin network up | peers report unreachable (§12.3) | conflicting ops stall ≤ 15 s | node removed (data-path failure = failure) | fix network |
| X3 | Admin network down on one node, data up | heartbeat to CM lost | node's lease stops renewing | node removed after detection time; its module stops I/O at lease expiry | fix network; option `heartbeatOnDataNets=yes` (default) sends heartbeats over data nets too, so only total loss triggers this |
| X4 | Partition: minority side | no CM reachable | minority stops at lease expiry; panic-unmount after `leaseRecoveryWait` | majority fences and recovers minority nodes | rejoin automatically after heal (`autoRemount`) |
| X5 | Partition: two equal halves, no tiebreaker | Raft needs majority; quorum count is odd so one side has it | as X4 | — | — |
| X6 | RDMA fabric down, TCP up | QP errors, CM connection failures | throughput drop | transport falls back to TCP per peer; event raised | fix fabric |
| X7 | Packet corruption not caught by link | RPC CRC mismatch | none | drop and retry; repeated errors on a link raise an event and demote that path | inspect NIC/cable |
| X8 | Slow peer (congestion) | RPC latency EWMA | high latency | replica read policy avoids slow servers (`fastest`) | — |

### F.3 Storage failures

| # | Failure | Detect | Effect | Handling | Admin |
|---|---|---|---|---|---|
| S1 | Transient I/O error | bio error / `ERR_IO` | none | retry once, other path | — |
| S2 | Path failure (one HBA, one SAN path) | bio error on one path only | none | multipath / NSD server fallback | fix path |
| S3 | Disk unreachable from all nodes, replicated | errors over threshold | slight latency during transition | disk `down`, writes around it, MUL | `tess disk start` after fix |
| S4 | Disk lost, not replicated | as S3 | `EIO` on affected file blocks | disk `down`; file list via `tess disk show --affected` | restore from backup or replace |
| S5 | Metadata disk lost, metadata replicated | as S3 | none | as S3 | as S3 |
| S6 | Metadata disk lost, not replicated | as S3 | FS may panic-unmount everywhere if inode file blocks are on it | — | strongly prevented: `mkfs` warns, `tess health` errors on `max_repl_meta = 1` in multi-disk FS |
| S7 | Silent data corruption (bit rot) on metadata | CRC mismatch | none if replicated | read other replica, rewrite bad one | — |
| S8 | Silent data corruption on data | only with `dataChecksum` or scrub | wrong data returned if checksums off | with checksums: S7 behaviour | enable checksums on critical filesets |
| S9 | Torn write of a metadata block | CRC mismatch after crash | none | WAL replay rewrites block; or other replica | — |
| S10 | Lost write (device acked but didn't persist) | LSN/CRC mismatch, replica disagreement in scrub | possible stale metadata | scrub detects; replica with higher LSN wins | investigate device |
| S11 | Descriptor replica loss | read failure | none if majority OK | FSM re-chooses descriptor set | — |
| S12 | Descriptor majority lost | mount refuses | FS unavailable | — | `tess fs recover-desc` from surviving replica (explicit admin override, logged) |
| S13 | Journal unreadable during replay | CRC errors on all journal replicas | metadata of dead node's last ops lost | replay up to last good page; mark inodes touched in unreadable region (from survivors' token history: unknown) → FS `NEEDS_FSCK` flag | run `tess fsck --online` |
| S14 | Disk fills up | AM stats | `ENOSPC` | — | add disks / delete |
| S15 | Device timeout longer than `maxIoTime` | I/O age monitor | fence safety at risk | module aborts I/O older than `maxIoTime`; if device can't abort (some HBAs), `tess health` error unless hardware fencing configured | configure PR fencing |

### F.4 Software and logic failures

| # | Failure | Detect | Effect | Handling | Admin |
|---|---|---|---|---|---|
| L1 | Malformed RPC from buggy peer | decoder error | none | `ERR_PROTO`, drop connection, event | file bug |
| L2 | Token table inconsistency (holder claims token TS doesn't know) | `TokReport` mismatch in rebuild | none | TS trusts reports, logs | file bug |
| L3 | Assertion of an invariant in module | debug builds: `BUG`; release: FS `PANIC` state on that node | node panic-unmounts FS | recovery by survivors | file bug |
| L4 | Mixed-version protocol mismatch | `Hello` negotiation | node refused | — | upgrade per §19.5 |
| L5 | Clock skew between nodes | NTP checks, ping RTT asymmetry | mtime ordering oddities; leases unaffected (monotonic + drift margin) | `tess health` warns > 100 ms | fix NTP |

---

## Appendix G. Limits and Sizing

### G.1 Architectural limits

| Item | Limit | Source of limit |
|---|---|---|
| Nodes per cluster | 16,384 (`NodeId` u32; tested 10,000) | token holder lists, heartbeat fan-in |
| Quorum nodes | 7 | Raft group size |
| NSDs per FS | 2^31 − 1 | `DiskAddr.disk` |
| NSD size | 2^64 bytes | `sub: u64` × subblock size |
| FS size | 2^64 bytes (format allows more) | `statfs` / `u64` counters |
| File size | 2^63 − 1 bytes | `loff_t` |
| Inodes per FS | 2^63 | `ino: u64` |
| Inodes per fileset | 2^48 | inode space range |
| Filesets per FS | 2^20 | fileset table |
| Snapshots per fileset / FS | 256 / 1,024 | snapshot chain resolution cost |
| Entries per directory | ~2^40 (depth 32 × buckets) | hash depth in practice |
| Name length | 255 bytes | `name_len: u8` |
| Path length | 4,096 (`PATH_MAX`) | VFS |
| Xattr value | 1 MiB | xattr extent |
| Mounting nodes per FS | `log_slots` (default 4,096, max 2^12) | LSN slot bits (§7.3) |
| Replicas | 3 | `BlockPtr` |
| Pools per FS | 64 | pool id width in practice (u16 on disk) |

### G.2 Sizing formulas

Let `N` = mounting nodes, `F` = files, `B_p` = block size of pool `p`, `S_p` = subblocks per block, `C_p` = pool capacity, `R_m` = metadata replicas.

**Metadata capacity** (system pool):

```
inodes      = F × inode_size × R_m
indirect    ≈ Σ_files max(0, nblocks(f) − direct_ptrs) / ptrs_per_ind × B_sys × R_m
directories ≈ (#dirs × dirBlockSize × avg_buckets) × R_m
alloc maps  = Σ_p (C_p / B_p) × S_p / 8 × R_m
journals    = N × journalSize × R_m
```

Rule of thumb: with 4 KiB inodes, `R_m = 2` and mostly small files, metadata ≈ `F × 9 KiB`; 1 billion files ≈ 9 TiB of NVMe. With 1 KiB inodes ≈ `F × 3 KiB` but no data-in-inode for files > ~800 B.

**Alloc map example**: 10 PB data pool, 8 MiB blocks, 1,024 subblocks (8 KiB): blocks = 1.25 G; map = 1.25 G × 128 B = 160 GiB × `R_m`. With 512 subblocks (16 KiB): 80 GiB. Choose `S` to keep the map < 2 % of system pool capacity.

**Regions**: `n_regions ≥ 4 × N_expected`; each region covers `C_p / n_regions` of capacity. With 10 PB and 4,096 regions, a region spans ~2.4 TB (≈ 300 K blocks of 8 MiB) — one region lasts a writer at 10 GB/s ~4 minutes before switching.

**Token server memory**:

```
tok_mem ≈ Σ_nodes cached_tokens × 64 B + Σ_files_shared range_intervals × 48 B
```

Default `maxTokensPerNode = 4 M` × 1,000 nodes × 64 B ≈ 256 GiB worst case across all TS nodes; with 8 TS nodes, 32 GiB each. Size `tokenMemLimit` accordingly or lower `maxTokensPerNode` for large clusters (`tess health` computes this).

**Token server throughput**:

```
TS_ops/s needed ≈ (creates/s + opens of uncached files/s + revokes/s) × ~1.5
```

mdtest hard with 100 K creates/s needs ~150 K ops/s, ~1 core across partitions.

**Pagepool**: for streaming, `pagepool ≥ prefetch window × active streams + writeBehindBytes × active writing files`. A client running 32 streams at 256 MiB windows needs ≥ 8 GiB.

**NSD server buffer**: `nsdBufferSpace ≥ Σ_NSDs nsdQueueDepth × max I/O size`; 24 NVMe × 128 × 1 MiB = 3 GiB; 60 HDD LUNs × 32 × 8 MiB = 15 GiB.

**Journal size**: must hold ≥ 2 s of a node's peak metadata change rate: `journalSize ≥ 2 × creates/s × ~1 KiB`. At 50 K creates/s/node: ≥ 100 MiB → raise `journalSize` to 128 MiB for metadata-heavy nodes.

**Recovery time** (P10):

```
T_recover = failureDetectionTime + max(leaseDuration + maxIoTime − failureDetectionTime, t_fence) + t_replay + t_TS_rebuild
          ≈ 15 + 5 + ≤1 + ≤2 s ≈ 23 s typical, ≤ 35 s at defaults
```

### G.3 Reference deployments

| Size | Nodes | Quorum / manager | Storage | Metadata | Notes |
|---|---|---|---|---|---|
| Small | 16 compute + 2 NSD servers | 3 quorum (2 servers + 1 compute), 2 managers | 2 × 24 NVMe, R=2 data | same NVMe, R=2 | `tokenServers=2`, TCP 100 GbE |
| Medium | 512 compute + 8 NSD servers | 5 quorum, 4 managers (dedicated) | 8 × 84 HDD in RAID6 8+2 LUNs | 8 × 4 NVMe system pool R=2 | 8 MiB data blocks, HDR IB |
| Large | 8,000 compute + 64 NSD servers | 7 quorum, 16 managers | SAN 2,000 LUNs, RAID6 | dedicated 32-NVMe metadata servers, R=2 | `tokenPartitions=4096`, `log_slots=4096`→ raise expected nodes at mkfs |

---

## Appendix H. Journal Record Encoding

Each record in a log page:

```rust
#[repr(C)]
struct LogRecordHeader {
    len: u16,            // total bytes including header, ≤ 3,968 (one page minus page header)
    kind: u8,            // record kind (table below)
    flags: u8,           // exactly one of CONT (more fragments follow) or LAST
    tx: u32,             // transaction id, per journal, wraps
    lsn_seq: u64,        // seq part of LSN (slot is implied by journal)
}   // 16 bytes, followed by kind-specific body, padded to 8 bytes
```

| Kind | Record | Body layout (bytes) |
|---|---|---|
| 1 | `TxBegin` | — |
| 2 | `TxEnd` | `n_records: u32` (sanity check) |
| 10 | `InodeInit` | `ino u64, gen u32, pad u32, image[256]` (fixed part of DiskInode) |
| 11 | `InodeSet` | `ino u64, gen u32, mask u32, values[..]` packed in mask bit order: mode u32, nlink u32, uid u32, gid u32, size u64, nsub u64, atime/mtime/ctime/btime 16 each, flags u32, pool u16, repl u16, levels u8 ×8 pad, change_count u64 |
| 12 | `InodeFree` | `ino u64, gen u32, pad u32` |
| 13 | `InodeTail` | `ino u64, gen u32, off u16, len u16, bytes[len]` (inline data/xattr/ptr area change) |
| 20 | `PtrSet` | `ino u64, logical u64, level u8, pad[3], slot u32, ptr BlockPtr(48)` |
| 21 | `PtrSetRun` | `ino u64, logical u64, level u8, pad[3], count u32, ptrs[count × 48]` |
| 30 | `DirInsert` | `dir u64, bucket u64, ino u64, hash u64, gen u32, coll u16, ftype u8, name_len u8, name[..]` |
| 31 | `DirRemove` | `dir u64, bucket u64, hash u64, name_len u8, pad[7], name[..]` |
| 32 | `DirSplit` | `dir u64, from u64, to u64, new_depth u8, pad[7]` (followed by `BlockImage` of both buckets) |
| 33 | `DirSetDepth` | `dir u64, max_depth u8, pad[7]` |
| 40 | `AllocSet` / 41 `AllocClear` | `pool u16, pad u16, region u32, disk u32, pad u32, sub u64, n u32, pad u32` |
| 42 | `InoAllocSet` / 43 `InoAllocClear` | `region u32, pad u32, ino u64` |
| 50 | `XattrSet` | `ino u64, ns u8, name_len u8, value_len u16, pad u32, name[..], value[..]` (values > 2 KiB use `BlockImage` of xattr block) |
| 51 | `XattrRemove` | `ino u64, ns u8, name_len u8, pad[6], name[..]` |
| 60 | `QuotaDelta` | `kind u8, pad[3], id u32, bytes i64, inodes i64` |
| 70 | `BlockImage` | `addr DiskAddr(12), pad u32, block_type u16, pad u16, len u32, image[len]` (split across pages with CONT) |
| 80 | `OrphanAdd` / 81 `OrphanDel` | `fileset u32, pad u32, ino u64` |
| 90 | `Checkpoint` | `tail_lsn u64, dirty_blocks u32, pad u32` (informational for replay start) |

Rules:

- `InodeSet` value sizes in mask bit order: mode 4, nlink 4, uid 4, gid 4, size 8, nsub 8, atime/mtime/ctime/btime 16 each, flags 4, pool 2, repl 2 (data | meta << 8), levels 8 (u8 + pad), change_count 8, dir_max_depth 8 (u8 + pad), xattr_len 2.
- Every body has an exact length for its kind; a decoder rejects short or trailing bytes, non-zero pads, and empty names.
- Unknown `kind` in replay → stop replay of that journal and set `NEEDS_FSCK` (can only happen with a newer node's journal replayed by older code; prevented by the committed level, §19.5).
- `len` mismatch with the kind's minimum → page treated as corrupt.
- Records reference blocks by owner and logical position (`ino`, `logical`), not by physical address, except `Alloc*`, `BlockImage` and `PtrSet` targets; replay resolves owner-based records through the (already replayed) block map, so records are applied in LSN order strictly.

---

## Appendix I. System File Formats

All system files are ordinary inodes (§7.4) whose data blocks are metadata blocks in `system` with a `BlockHeader` (§7.3) of the listed `block_type`. Records never cross a block boundary; each block has `hdr` + `count: u32` + `pad: u32` + records.

### I.1 Disk table (inode 3, `DISKTAB`)

Array of `DiskEntry` (§7.2), 64 bytes each, indexed by `disk_index − 1` (index 0 is the null disk). Removed disks keep their slot with `status = removed` until `tess fs compact-disktab`, so `DiskAddr.disk` values are never reused while referenced.

### I.2 Pool table (inode 4, `POOLTAB`)

```rust
struct PoolEntry {          // 128 bytes
    id: u16,
    flags: u16,             // SYSTEM, DATA, DEFAULT_PLACEMENT
    block_shift: u8,        // log2(block size), 16..24
    sub_shift: u8,          // log2(subblocks per block), 5..10; subblock ≥ 512 B
    stripe_method: u8,
    _pad: u8,
    alloc_map_ino: u64,
    n_regions: u32,
    _pad2: u32,
    name: [u8; 32],
    created_ns: u64,
    _reserved: [u8; 64],
}
```

### I.3 Journal table (inode 6, `JNLTAB`)

```rust
struct JournalSlot {        // 48 bytes
    slot: u16,
    state: u8,              // FREE, ASSIGNED, CLEAN, DIRTY
    _pad: u8,
    node_id: u32,
    journal_ino: u64,
    size: u64,
    last_mount_ns: u64,
    last_clean_lsn: u64,
    _reserved: u64,
}
```

- A node mounting marks its slot `DIRTY` (through the FSM, journaled by the FSM) before writing any record; a clean unmount sets `CLEAN` with `last_clean_lsn`. Recovery scans only `DIRTY` slots.
- `tess fs slot-gc` frees slots of nodes removed from the cluster (journals must be `CLEAN`).

### I.4 Fileset table (inode 7, `FSETTAB`)

```rust
struct FilesetEntry {       // 256 bytes
    id: u32,
    parent: u32,
    flags: u32,             // INDEPENDENT, LINKED, DATA_CSUM, AUTO_DATASHIP, DELETED
    _pad: u32,
    root_ino: u64,
    junction_ino: u64,      // directory in parent fileset, 0 if unlinked
    ino_start: u64,         // independent: inode space start
    ino_max: u64,           // independent: current max (extendable)
    ino_alloc: u64,         // inodes allocated (approximate, from QM)
    current_snap: u64,
    placement_pool: u16,
    csum_alg: u8,
    _pad2: [u8; 5],
    name: [u8; 64],
    created_ns: u64,
    comment: [u8; 64],
    _reserved: [u8; 48],
}
```

Fileset 0 is the root fileset. Inode spaces are allocated in units of 1 M inodes (`InodeChunkUnit`) from the inode file; `ino_start` is always unit-aligned.

### I.5 Snapshot table (inode 8, `SNAPTAB`)

```rust
struct SnapshotEntry {      // 192 bytes
    snap_id: u64,           // global monotonic
    fileset: u32,           // u32::MAX for FS-global snapshots
    state: u8,              // CREATING, VALID, DELETING, DELETED
    _pad: [u8; 3],
    shadow_ino_file: u64,   // sparse shadow inode file
    older: u64,             // previous snap_id in this fileset's chain, 0 if none
    newer: u64,
    created_ns: u64,
    name: [u8; 64],
    used_bytes: u64,        // blocks held only by this snapshot (updated by jobs)
    _reserved: [u8; 64],
}
```

### I.6 Quota files (inodes 9..11, `QUOTA`)

```rust
struct QuotaRecord {        // 64 bytes; record for id i at index i (sparse file)
    id: u32,
    flags: u32,             // IN_GRACE_BLOCKS, IN_GRACE_INODES, DEFAULT_LIMITS
    used_bytes: u64,
    used_inodes: u64,
    soft_bytes: u64, hard_bytes: u64,
    soft_inodes: u64, hard_inodes: u64,
    grace_until: u32,       // seconds since FS creation; 0 = not in grace
    _pad: u32,
}
```

Index by `id` keeps lookup O(1); 64 records per 4 KiB of file, sparse for unused ids. Per-fileset quota (inode 11) is indexed by fileset id. Default limits are record id `u32::MAX`.

### I.7 Policy file (inode 12)

```
PolicyHeader { hdr, version: u32, text_len: u32, code_len: u32, sha256: [u8; 32], installed_ns: u64 }
text[text_len]          // UTF-8 source as installed
code[code_len]          // compiled bytecode: placement section + scan section
```

The module validates `sha256` over text+code and re-runs the bytecode verifier at load; mismatch → placement falls back to the pool marked `DEFAULT_PLACEMENT` and an event is raised.

### I.8 Inode allocation map (inode 13)

Per inode: 2 bits (`FREE`, `USED`, `USED_FLAGGED` — inode has `ILL_*`, `CORRUPT` or `ORPHAN` — , `RESERVED`). Split into `InoRegion`s of 64 K inodes (16 KiB of bits). The `USED_FLAGGED` state lets restripe and orphan processing find flagged inodes by scanning only the bitmap (1 billion inodes = 256 MiB of bitmap).

### I.9 Missed-update logs (inode 14 directory)

- Directory of MUL files named `<disk_index>.<node_slot>`; each MUL file is an append-only array of `MulEntry { ino: u64, logical: u64 }` (16 B).
- Appends are journaled with `PtrSet` of the MUL file's blocks plus a size update; duplicates are allowed (resync is idempotent).
- After resync, MUL files of that disk are truncated to 0 by the FSM.

### I.10 Orphan list (per fileset, inode in fileset record's reserved area)

Array of `ino: u64` with a free-slot bitmap in the first block; `OrphanAdd`/`OrphanDel` records (Appendix H). Processed by any node holding `FsGlobal(ORPHAN, fileset) XW` (normally the FSM) at mount and every 60 s.

---

## Appendix J. Application Interfaces

### J.1 ioctl API

All ioctls use magic `'T'` and are defined in `include/uapi/linux/tessera.h` (shipped with the module and with `libtessera-dev`).

| ioctl | Arg | Who | Purpose |
|---|---|---|---|
| `TESS_IOC_GET_INFO` | `struct tess_file_info` out | any | pool, replication, fileset, block size, stripe disks, MN node, data-ship state |
| `TESS_IOC_SET_REPL` | `{data_repl}` | owner/root | change replication (marks `ILL_REPLICATED` until restripe or `TESS_REPL_NOW`) |
| `TESS_IOC_SET_POOL` | `{pool_name}` | owner/root | migrate file to pool (synchronous copy, range-token protected) |
| `TESS_IOC_PREFETCH` | `{n, ranges[]}` | any | explicit prefetch (§10.5) |
| `TESS_IOC_RANGE_HINT` | `{start, end, mode}` | any | desired byte-range hint for future access (§8.4) |
| `TESS_IOC_RELEASE_RANGE` | `{start, end}` | any | give up cached range token early (cooperative apps) |
| `TESS_IOC_DATASHIP_START` | `{group_id, n, nodes[], chunk, map_fd?}` | collective | start data shipping (§8.5) |
| `TESS_IOC_DATASHIP_END` | `{group_id}` | collective | end data shipping |
| `TESS_IOC_FLUSH_MN` | — | any | push local inode delta now (makes size visible to `AT_STATX_DONT_SYNC` readers) |
| `TESS_IOC_SNAP_INFO` | `{snap_id}` out | any | snapshot a path belongs to |
| `TESS_IOC_GET_BLOCKMAP` | `{start_block, n, out[]}` | root | physical placement for diagnostics |

`struct tess_file_info` is versioned with a leading `size: u32` so it can grow.

### J.2 MPI-IO driver (ROMIO `ad_tessera`)

- Detected by `statfs` magic `TESSERA_SUPER_MAGIC = 0x54455353` ("TESS"), or prefix `tessera:` on the filename.
- Hints (MPI_Info keys):

| Hint | Default | Effect |
|---|---|---|
| `tessera_dataship` | `auto` | `enable`, `disable`, `auto` (enable for collective writes with records < block size) |
| `tessera_ship_chunk` | block size | chunk of the owner map |
| `tessera_range_hint` | `enable` | send each rank's file view as `TESS_IOC_RANGE_HINT` at `set_view` |
| `tessera_prefetch` | `enable` | translate collective read views to `TESS_IOC_PREFETCH` |
| `cb_buffer_size`, `cb_nodes` | aligned to block size × disks | collective buffering aligned to stripe |

- Collective buffering aggregators are chosen one per node, and file domains are aligned to block boundaries so each aggregator owns whole blocks (no token conflicts, no RMW).
- `MPI_File_sync` → `fsync` on every rank, then barrier.

### J.3 Statfs and magic

- `f_type = 0x54455353`, `f_bsize = default data pool block size`, `f_frsize = subblock size`, `f_blocks/f_bfree/f_bavail` summed across data pools (or per-pool with mount option `statfs=pool:<name>`), `f_files/f_ffree` from inode spaces.

### J.4 Mount options

| Option | Default | Meaning |
|---|---|---|
| `ro` / `rw` | `rw` | |
| `noatime` / `relatime` | `relatime` | §10.9 |
| `acl` / `noacl` | `acl` | |
| `dirsync` | off | journal commit before returning from namespace ops |
| `statfs=all\|pool:<name>` | `all` | J.3 |
| `snapdir=visible\|hidden` | `hidden` | `.snapshots` listed in `readdir` of fileset roots |
| `nfsexport` | off | enables export ops and stricter `change_count` |
| `readonly_snap=<name>` | — | mount one snapshot as the root |

---

## Appendix K. Bootstrap and Lifecycle Walkthroughs

### K.1 Creating a cluster

1. Install `tessera-kmod` (DKMS or prebuilt per kernel) and `tesserad`, `tess` on all nodes.
2. On the first quorum node: `tess cluster create --name hpc1 --quorum q1,q2,q3`:
   - generates `cluster_id`, CA key (stored encrypted with a passphrase or in a TPM-sealed file on each quorum node), Raft initial config with q1..q3;
   - prints a join token per quorum node.
3. On q2, q3: `tess node join --token ...` → node key + CSR → CA signs → Raft member.
4. Other nodes: `tess node join --token <cluster join token>` (token from `tess node token create --designation client --ttl 1h`).
5. `tess node set n10..n17 --designation nsd-server,manager`.

### K.2 Creating NSDs and an FS

```
tess nsd create --dev /dev/disk/by-id/nvme-* --servers n10,n11 --fg auto --usage metadataOnly --pool system
tess nsd create --dev /dev/mapper/lun* --servers n12,n13 --fg auto --usage dataOnly --pool data
tess fs create scratch --nsd all-free --block-size system=256K,data=8M \
    --inode-size 4K --max-repl 2,2 --repl 1,2 --expected-nodes 1024
tess mount scratch --all            # mounts at /tessera/scratch
```

Internally (§19.2): FSM chosen → descriptor set selected → system files laid out → regions initialized → `CLEAN` → `MountPrepare` to all nodes.

### K.3 First mount on a node

1. `tesserad` receives `Mount(scratch)` from CM (or local `mount -t tessera scratch /tessera/scratch`).
2. Daemon ensures membership `active` and a valid lease; asks FSM for a log slot (`JNLTAB`), gets descriptor generation and role tables.
3. Daemon loads module if needed, sends `MOUNT_PREPARE{fs_id, slot, desc location, roles, epochs, keys}` via netlink.
4. Module opens local NSDs (label check), connects to NSD servers for the rest, reads descriptor (majority rule), validates features, reads inode 1 root, root dir inode, pool table, policy.
5. Module allocates pagepool budget, mempools, journal writer for its slot; marks slot `DIRTY` via FSM.
6. `MOUNT_COMMIT` → `super_block` live, `mount(2)` returns. Target ≤ 5 s (P11) — no full-FS reads happen at mount.

### K.4 Adding a disk online

1. `tess disk add scratch --nsd nsdX --pool data` (implemented: `tess fs add-disk scratch nsdX@data`).
2. FSM: label `fs_id`/`disk_index`, extend every region of `data` pool with the new disk's bitmap segment (each region's owner does it on next access via a `DISKTAB` generation check; unowned regions are extended by the FSM), update descriptor (`n_disks`, generation).
3. All nodes receive the new disk table on generation change; the AM adds the disk's free space to stats; new allocations include it immediately.
4. Optional `tess fs restripe scratch` moves existing data so all disks are equally filled.

### K.5 Removing a disk online

1. `tess disk remove scratch --nsd nsdY` (implemented: `tess fs remove-disk scratch nsdY`) → `up/emptying`, excluded from allocation.
2. Restripe job (§19.3) finds every block with a replica on nsdY via full inode scan (block-range granular chunks), copies to new locations under `Range XW` per chunk, switches pointers via MN, frees old.
3. Descriptor set re-chosen if nsdY held a descriptor replica.
4. `removed` → label cleared.

### K.6 Rolling upgrade (one node)

1. `tess node drain n42` (moves roles off: TS partitions, FSM, NSD server preference).
2. `tess umount scratch -N n42` → clean journal, release tokens, `Goodbye`.
3. `systemctl stop tesserad; rmmod tessera; install new; modprobe tessera; systemctl start tesserad`.
4. `Hello` negotiates `proto = min(max)`, node `active`, `tess mount scratch -N n42`, `tess node undrain n42`.
5. After all nodes: `tess upgrade commit`.

### K.7 Full cluster shutdown and start

- Shutdown: `tess umount --all` (all journals clean, descriptor `CLEAN`), `tess cluster stop` (stops daemons in reverse quorum order).
- Start: start daemons; Raft elects; nodes rejoin; `tess mount --all`. If shutdown wasn't clean, the first FSM replays all `DIRTY` slots (§13.6) before other nodes complete their mount.

---

## Appendix L. Design Rationale

| Decision | Alternatives considered | Why this one |
|---|---|---|
| Shared-disk with distributed tokens | Dedicated metadata servers (MDS) | MDS caps metadata throughput at MDS count and adds a hop to every open/create; shared disk lets every node do metadata I/O directly and scales metadata with nodes, while tokens keep the common no-sharing case local |
| Kernel client in Rust | FUSE; C kernel module | FUSE can't meet P3/P13 (§1.4); Rust gives memory safety for the large, parser-heavy code base with no runtime cost |
| Token servers in kernel | Token servers in `tesserad` | A userspace TS adds two context switches per token op (P9 target 8 µs); state is soft so persistence isn't a reason for userspace |
| Raft config store | Group membership protocol only | Raft gives linearizable config, role assignment and epochs from one mechanism; the membership protocol then reduces to heartbeats + CM decisions committed to Raft |
| Leases + hardware fencing | Fencing only; leases only | Leases work everywhere (NSD servers, any disk) and bound a partitioned node's I/O; hardware fencing covers hung devices and malicious-ish stuck nodes where leases alone can't guarantee in-flight I/O is gone |
| Per-node redo journals on shared disk | Central log; undo/redo | Any survivor can replay; no central log bottleneck; redo-only + WAL is simplest to make idempotent |
| Metanode per file | Exclusive inode lock per write; central MDS per file | Lets many nodes write one file without conflicts on size/mtime/pointers, and moves the MN to the node using the file |
| Alloc regions spanning all disks | Per-disk allocation groups | One region suffices to stripe across every disk, so a node needs one lock to allocate a full stripe |
| Extendible hashing directories | B-tree directories | One block read per lookup at any size, simple split, no rebalancing locks across many blocks; `readdir` cookies stable by hash |
| Replication only in v1 | Erasure coding | EC needs read-modify-write of stripes across nodes and a stripe-level lock design; replication reuses the block model unchanged; EC planned post-1.0 |
| Callback state machines in `tess-core` | async Rust in kernel | No supported async executor in the kernel; explicit state machines also run under C-held locks and are easy to unit test |

---

## Appendix M. Consistency Semantics

### M.1 Guarantees by operation class

| Operation class | Guarantee across nodes | Mechanism |
|---|---|---|
| `read`/`write` on overlapping ranges | Atomic per syscall: a read sees all or none of a concurrent write | `Range` tokens held for the whole syscall |
| `write` then `read` on another node (after write returned) | Read sees the write | revoke of the writer's `XW` range flushes dirty folios before grant |
| `write` then `stat` on another node | `stat` sees size and mtime of every completed write | `rx` revokes `ws`, writers push deltas |
| `stat` with `AT_STATX_DONT_SYNC` | May be stale by up to `mnUpdateInterval` | local cache |
| `mmap` shared writes | Visible to other nodes after the writer's range is revoked (on their read/fault) | range revoke unmaps and writes back |
| `O_DIRECT` write then buffered read elsewhere | Visible | DIO invalidates/flushes overlapping cache under the same range token |
| `create`/`unlink`/`rename` then `lookup` elsewhere | Visible immediately after return | `DirBlock` tokens invalidate other nodes' cached buckets and dentries |
| `rename` atomicity | Old or new name, never both or neither, also across crashes | one journal transaction, both buckets `XW` |
| `O_EXCL` create | Exactly one node succeeds | `DirBlock XW` on the bucket |
| `fsync` durability | Data and metadata needed to read it back durable on all replicas | §D.11 |
| Namespace op durability without `fsync` | Durable within `journalCommitInterval` (5 ms) unless the node crashes in that window | group commit |
| `atime` | Eventually consistent, ≤ `atimeInterval` | §10.9 |
| Advisory locks | Cluster-wide POSIX/flock/OFD semantics | lock home (§10.10) |
| Data shipping mode | Per block atomic only; no cross-block atomicity | §8.5 |
| Snapshots | Crash-consistent point in time for the fileset | barrier (§15.1) |

### M.2 Crash semantics

After a node crash and recovery:

- All namespace and metadata operations whose journal transaction committed before the crash are present; others are absent entirely (no partial renames, no half-created files).
- File data: blocks written back before the crash are present. Data that was only in the dead node's page cache is lost (as with any local FS without `fsync`). Newly allocated blocks are never exposed with stale content (ordered data, §7.9.3).
- File size after recovery is the maximum size covered by deltas that the MN committed. A writer's data beyond that size, written but whose delta wasn't committed, is invisible (and the blocks are reclaimed by orphan-block scan only if the pointer was never published: unpublished allocations live only in the dead node's journal as `AllocSet` without matching `PtrSet` in a committed transaction, so replay discards them).

### M.3 Directory cache coherence

- A node caches a directory bucket while it holds `DirBlock RO` (or `XW`). Positive and negative dentries derived from a bucket are tagged with `(dir, bucket, token seq)`; `d_revalidate` checks the token is still held with the same `seq` (one atomic load).
- When a bucket token is revoked, the node bumps the bucket's local generation; all dentries for names hashing into that bucket fail revalidation and are re-looked-up on next use.
- Bucket splits change which bucket a name maps to; a split is done under `XW` of both buckets, so other nodes lose both tokens and re-resolve depth.

### M.4 Inode attribute cache coherence

- Attributes in `struct inode` are valid while the node holds `Inode` in a mode that covers them (`rs` covers stable fields; `rx`/`ws`/`xw` cover size/mtime for this node's view).
- On revoke to a lower mode, the module sets `I_TESS_STALE`; the next `getattr`/permission check re-fetches from the MN (`MnGetattr`) or disk.
- `nlink`, `mode`, `uid`, `gid` changes need `xw`, so they invalidate all other holders.

---

## Appendix N. Kernel Module Internals

### N.1 Per-inode in-memory state

```rust
struct TessInode {
    vfs: bindings::inode,                 // embedded VFS inode (container_of)
    ino: u64, gen: u32,
    fileset: u32,
    tok_inode: TokHandle,                 // Inode token
    tok_range: TokHandle,                 // Range token (interval set)
    tok_xattr: TokHandle,
    mn: MnRef,                            // Local(MetaNode) | Remote(NodeId) | Unknown
    delta: SpinLock<InodeDelta>,          // pending changes to push to MN
    extents: MapleTree<u64, BlockPtr>,    // extent cache, logical block -> ptr
    pattern: SpinLock<PatternDetector>,   // §10.5, per open file actually (in TessFile), aggregate here
    dir: Option<DirState>,                // depth bitmap, hot-dir flag, coordinator
    flags: AtomicU32,                     // STALE, ORPHAN, TRUNCATING, DATASHIP, ...
    reserved_sub: AtomicU64,              // delalloc reservation
    last_lsn: AtomicU64,                  // for fsync: last journal LSN touching this inode
}

struct TessFile {
    pattern: PatternDetector,
    ra_window: u64,
    ship_group: Option<ShipGroupRef>,
    open_flags: u32,
}
```

### N.2 Metadata block cache

- Metadata blocks (inode blocks, indirect, directory, alloc, xattr) are cached in a dedicated *meta cache*, not in the page cache of system inodes, so that LSN, dirty state, replica status and token binding are tracked per block.
- Entry: `{addr: DiskAddr (replica 0 as key), type, data: Box<[u8]> (from slab by size class), dirty: bool, lsn: u64, writers: [ (slot, seq); 4 ], tok: TokKeyRef, refcnt}`.
- Size limit `metaCacheMax` (default 5 % RAM, min 256 MiB); clean entries LRU-evicted; dirty entries written back by the log flusher (§7.9.3) in LSN order.
- Inode blocks: an inode block holds many inodes possibly covered by tokens held by different nodes. Writes of a shared inode block are therefore *inode-granular*: the MN of each inode writes only its inode's bytes using a read-modify-write of the block under a short `FsGlobal(INODE_BLOCK, blk)` local+cluster lock in `XW`, or, when the system pool has 4 KiB sectors and `inode_size = 4 KiB`, writes the single inode sector directly with no RMW (the default and recommended layout).

### N.3 Folio states and writeback

| Folio flag | Meaning in Tessera |
|---|---|
| `uptodate` | contents valid under current range token |
| `dirty` | modified; covered by this node's `XW` range |
| `writeback` | I/O in flight to all replicas |
| `private` (PG_private) | attached `TessFolioState { delalloc: bool, ptr: Option<BlockPtr>, ship_owner: Option<NodeId> }` |

- Writeback batches contiguous dirty folios of one file into block-sized I/Os; for delalloc ranges it allocates a stripe-aligned run first.
- Range revoke: `filemap_write_and_wait_range` + `invalidate_inode_pages2_range` over the revoked interval (or `truncate_inode_pages_range` for `XW → NL` when data is known clean and mode drops reads).

### N.4 Threads and queues per mount

| Context | Count | Work |
|---|---|---|
| `tess-rev/<cpu>` (WQ_HIGHPRI) | per CPU | revoke handling, RPC replies for TOK/MN/RECOV |
| `tess-io` (unbound) | `nr_cpus` max active | writeback batches, RMW reads |
| `tess-pf` (unbound) | `prefetchThreads` | prefetch and inode prefetch |
| `tess-jnl` kthread | 1 per mount | group commit, log flusher |
| `tess-reclaim` kthread | 1 per mount | orphan reclaim, `AllocFree` batching, token LRU relinquish |
| `tess-cq/<n>` | 1 per RDMA CQ | completion polling |
| `tess-tcp/<cpu>` | per CPU with sockets | socket receive processing |
| `tess-nsd/<nsd>` | 1 per served NSD | NSD request elevator and bio submission |
| `tess-ts/<partition group>` | 1 per core assigned to TS | token server partitions (single-threaded per partition) |

### N.5 Module load and unload

- `modprobe tessera` registers the FS type, genetlink family, tracepoints and slab caches. Transports start only when `tesserad` sends `SET_MEMBERSHIP` with keys.
- `rmmod` is refused while any FS is mounted or any NSD is served; `tesserad` handles orderly teardown.
- Module instance id (random u64 at load) is reported to the daemon; a daemon seeing a new instance id treats the node as rebooted for membership purposes.

---

## Appendix O. Benchmark Methodology

- **Baselines first**: for every hardware configuration, record raw device bandwidth/IOPS (`fio` on the LUNs/namespaces from the NSD servers), network bandwidth/latency (`ib_write_bw`, `ib_write_lat`, `iperf3`), and the theoretical limit = min(storage, network) per path. Targets in §1.2 are relative to these baselines.
- **IOR parameters**:
  - easy: `-a POSIX -F -t 16m -b 16g -e -C -w -r`, one process per core up to 16/node.
  - shared segmented: `-a POSIX -t 16m -b 16g -e -C -w -r` (no `-F`).
  - hard: `-a MPIIO -c -t 47008 -b 47008 -s <segments> -e -C -w -r` (collective).
- **mdtest**: easy `-n 1000000 -u -L -F -P -d <dir>`; hard `-n 1000000 -t -w 3901 -e 3901 -F -P` in one shared directory.
- **Cold cache**: drop caches on all nodes (`tess cache drop --all`, which also relinquishes tokens) between write and read phases.
- **Reporting**: median of 5 runs, p99 for latency tests, CPU via `perf stat -a` on clients and servers, token server ops/s and revokes/s from metrics, all stored with git hash and config dump in the perf database.
- **Regression gate**: a nightly result more than 5 % below the 7-day median on any P-target blocks the release branch.
