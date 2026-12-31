# Tessera Architecture

**Scope:** Goals, relation to IBM Storage Scale (GPFS), node roles, storage model (NSDs, failure groups, pools), on-disk format, journaling, distributed tokens, allocation, data path, replication and repair, kernel transport and NSD protocol, cluster configuration and membership, disk leases and fencing, failure handling and recovery, snapshots, filesets, quotas, extended attributes and ACLs, storage pools and policy, administration and parallel jobs, the S3 gateway, encoding and versioning, security, observability, resource limits, scale and performance targets, testing

**License:** GPL-2.0 (the kernel module links into Linux).

---

## 1. Overview

### 1.1 Goals

Tessera is a cluster file system for Linux that does a subset of what IBM Storage Scale (GPFS) does, with the same concepts and the same behaviour, so that the Storage Scale documentation explains how Tessera behaves wherever both offer a feature.

- **One POSIX namespace** mounted on every node of a cluster at once, with the semantics of a local file system:
  - a `read()` on one node sees all or none of a `write()` completed on another;
  - `stat()` sees the size and modification time of the last completed `write()` anywhere (§9.2);
  - `rename()`, `link()`, `unlink()` and `O_EXCL` creates are atomic cluster-wide;
  - `flock()` and `fcntl()` locks are cluster-wide;
  - the pjdfstest POSIX compliance suite passes.
- **Shared disks, no metadata server.** Every node reads and writes every disk, directly or through the disk's NSD server. Metadata is changed by the node that needs the change, under distributed tokens; there is no metadata server on the data path.
- **Data striped over all disks of a pool**, so one file reaches the bandwidth of every disk.
- **Replication over failure groups**: one to three copies of every data and metadata block, each on a disk of a different failure group. Losing a failure group, for a while or for good, loses nothing and needs no downtime.
- **No fsck after failures**: each node has its own metadata journal on the shared disks; when a node fails, another replays its journal. Disk leases fence a node before its journal is replayed.
- **Online administration**: disks are added, removed and restriped, copy counts changed, snapshots taken and policies run while the file system is mounted and in use.
- **Storage pools and policy**: files are placed in pools by rules at creation and moved between pools by rules or by hand, while mounted.
- **A kernel client**: `tessera.ko`, C glue over a `no_std` Rust core, owns the page cache, tokens, block mapping, journal and transport.
- **Small clusters of virtual machines** are the deployment the design is sized and tested for: three to a few dozen nodes, one or more virtual disks attached to each, TCP between them.

### 1.2 Tessera and IBM Storage Scale

Tessera follows GPFS where both have a feature. This table maps the concepts; each section names its GPFS counterpart and states where Tessera differs.

| IBM Storage Scale | Tessera | Section |
|---|---|---|
| Cluster, cluster configuration repository (CCR) | Cluster, configuration store (Raft in `tesserad` on the quorum nodes) | §14 |
| Quorum nodes, node quorum | Quorum nodes, Raft majority | §14.2 |
| Cluster manager | Configuration store leader: failure detection, leases, expels | §5, §14 |
| `mmfsd` daemon and kernel extension | `tesserad` (userspace) and `tessera.ko` (kernel) | §1.3 |
| NSD, NSD server | NSD, NSD server (one server per NSD) | §6.1, §13.5 |
| Failure group | Failure group | §6.2 |
| Storage pool, `system` pool, `dataOnly`/`metadataOnly` disks | The same | §6.3 |
| File system descriptor quorum | Descriptor quorum over failure groups | §7.2 |
| Replication `-m -M -r -R`, `mmchfs`, `mmchattr -r` | `--meta-copies`, `--max-meta-copies`, `--copies`, `--max-copies`, `tess fs set-copies`, `tess file set-copies` | §12 |
| Missed updates, `mmchdisk stop/start` | Stale copies, missed-update log, `tess nsd stop/start` | §12.4 |
| Token manager | Token manager nodes (`--manager`), 64 hash partitions per file system | §9, §9.7 |
| Byte-range tokens | Byte-range tokens on a file's range key, inode record tokens | §9.2 |
| Metanode | Directory and file metanodes: namespace operations and shared-file block mapping/size updates shipped to the token holder | §9.8, §9.9 |
| Recovery log per node, log recovery | Journal per log slot, replay by the file system manager | §8, §15 |
| Highly available write cache (HAWC), `--write-cache-threshold` | Write cache in the journal, `tess fs set-write-cache` | §8.6 |
| Disk leases, expel | Disk leases, expel | §14.4 |
| File system manager (`mmchmgr`, configuration changes, restripe, `mmdeldisk`) | File system manager (`tess fs set-manager`, recovery, allocation, global keys), barrier token and parallel jobs | §5, §9.7, §18 |
| `mmrestripefs -b -r -R`, `mmdeldisk`, `mmadddisk` | `tess fs restripe [--replicate]`, `tess fs remove-disk`, `tess fs add-disk` | §18 |
| `mmrestripefs --check-conflicting-replicas` | `tess fs scrub` | §12.8 |
| `mmfsck` (offline) | `tess fs fsck` | §18.5 |
| Global and fileset snapshots | Global and fileset snapshots | §16.1 |
| Dependent and independent filesets, junctions | Dependent and independent filesets, junctions (`tess fileset link/unlink`) | §16.2 |
| User, group and fileset quotas | The same | §16.3 |
| ILM policy rules (placement, migration, list, delete) | The same rule language, a subset of attributes | §17 |
| Rolling upgrade, `mmchconfig release=LATEST` | Rolling upgrade, `tess upgrade commit` | §18.4 |
| CES S3 (NooBaa in NSFS mode), `mms3 account`, `mms3 bucket` | S3 gateway `tess-s3d` on S3 nodes, `tess s3 account`, `tess s3 bucket` | §18a |
| `mmhealth`, `mmperfmon` | Prometheus metrics from `tesserad` | §21 |

### 1.3 Layers

```
┌──────────────────────────────────────────────────────────────────┐
│ Applications: POSIX system calls, mmap, O_DIRECT, NFS (nfsd)     │
├──────────────────────────────────────────────────────────────────┤
│ Linux VFS and page cache                                         │
├──────────────────────────────────────────────────────────────────┤
│ tessera.ko                                                       │
│  C glue (kernel/)                                                │
│   vfs/   super block, inodes, directories, files, xattrs,        │
│          ACLs, locks, export, readahead, writeback       §11     │
│   blk/   disk access, block copies, NSD serving          §12,§13 │
│   net/   TCP transport, RPC calls, revokes               §13     │
│   ctl/   generic netlink control channel                 §14.6   │
│  Rust core (crates/, no_std), linked in through tess-kabi        │
│   tess-core::fs    metadata, journal, allocation, directories,   │
│                    replication, snapshots, quotas, fsck   §7–§12 │
│   tess-core::tok   token client and token server          §9     │
│   tess-core::svc   RPC services, recovery, NSD calls      §13,§15│
│   tess-core::net   connections, membership view, auth     §13    │
│   tess-format      on-disk encoding                       §7     │
│   tess-proto       wire encoding                          §13,§19│
├──────────────────────────────────────────────────────────────────┤
│ Block layer (bio)            or     NSD request to the server    │
├──────────────────────────────────────────────────────────────────┤
│ Disks (virtual disks, LUNs, NVMe namespaces)                     │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ tesserad (userspace)                                             │
│   configuration store (Raft, tess-raft)                  §14.1   │
│   membership, failure detection, leases, expels          §14     │
│   pushes the view, NSDs, mounts and leases to the module §14.6   │
│   parallel admin jobs (claims chunks, runs them)         §18.2   │
│   admin socket for `tess`, Prometheus endpoint           §18, §21│
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│ tess-s3d (userspace, on S3 nodes)                                │
│   S3 over HTTP: buckets are directories, objects are files of    │
│   the mounted file systems, accounts are user IDs        §18a    │
└──────────────────────────────────────────────────────────────────┘
```

Everything that happens per system call or per I/O (tokens, block mapping, allocation, journal, NSD requests, recovery replay) runs in `tessera.ko`. Everything at human or failure time scale (Raft, membership, failure detection, lease grants, jobs, administration) runs in `tesserad`. If `tesserad` dies, the module keeps serving I/O until its disk lease runs out (§14.4); a restarted daemon picks up the running module.

### 1.4 Why a kernel client

A FUSE client pays context switches and copies per request and can't take part in the page cache's writeback, readahead and folio locking without round trips. Tokens decide what a node may cache, so the client must own its cache: Tessera implements `address_space_operations` itself and submits bios directly. Unlike GPFS — which splits a thin kernel VFS/page-cache extension (`mmfslinux`) from a userspace daemon (`mmfsd`) that owns the token manager, recovery log, allocation and recovery — Tessera keeps the entire `no_std` core (tokens, journal, metadata cache, allocation and recovery) inside `tessera.ko` so hot-path VFS and NSD operations never cross the kernel–userspace boundary, relying on Rust memory safety, lockdep/KASAN/KCSAN verification and typed `tess-kabi` borrow discipline (§1.5, §23.3) to contain kernel fault risk.

### 1.5 Rust and C

Code that parses untrusted bytes or holds distributed state is safe `no_std` Rust (`tess-format`, `tess-proto`, `tess-core`, `tess-raft`), linked into the module as a static library; code that uses kernel frameworks (VFS, page cache, bio, sockets, genetlink) is a thin C layer. The two meet in one crate, `tess-kabi`: C passes `(pointer, length)` pairs and integer handles, Rust returns results and queued actions (I/O to do, messages to send), and C owns every I/O, RPC and token sleep. Fine-grained sleeping locks inside the mounted file system core (sharded metadata cache, lock table, allocation regions, quota deltas and transaction commit barrier) are injected through a safe lock-backend trait implemented in `tess-kabi` over kernel `struct mutex` / `struct rw_semaphore` (and over `std::sync` in userspace), so `tess-core` stays free of `unsafe` and runs unchanged in userspace for `tess-tools` and multi-threaded unit tests without a kernel.

Rules on the Rust side: no `unsafe` outside `tess-kabi`; no panic on a data-dependent path (decoding returns errors; `unwrap`, `expect` and indexing are denied by lints); no stack frame above 2 KiB (kernel stacks are 16 KiB); bounded allocation on I/O paths. Block map walks do not nest more than twice: a lookup an operation would make inside another walk (an allocation map segment, while allocating an indirect block of a file) is deferred, the operation restarts after it is done at the top of the stack (three nested walks reached 15 KiB and reset the VM). A panic that still happens stops Tessera on that node, not the host (§15.6).

---

## 2. Non-Goals

These GPFS features are left out. Tessera doesn't offer them, rather than offering part of them.

- **RDMA.** Transport is TCP over IPv4 and IPv6 (with up to four data addresses per node for multi-path failover, §13.1).
- **Shared LUNs** seen by several nodes, several NSD servers per disk, SCSI-3 persistent reservations and NVMe reservations. Each NSD is attached to one node; fencing is by disk leases and by NSD servers refusing non-members (§14.5).
- **Tiebreaker disks.** Quorum is a Raft majority of quorum nodes only.
- **Data shipping, MPI-IO hints.** Several nodes write one file at once through byte-range tokens (§9.2), reaching every disk through its NSD server; directories and files do have metanodes (§9.8, §9.9) for metadata updates without handing tokens back and forth.
- **Separate allocation manager and quota manager nodes.** Each file system's manager serves allocation and quota keys; nodes allocate from regions and draw quota shares under tokens.
- **Per-pool block sizes.** Metadata blocks are 64 KiB (32 subblocks of 2 KiB); regular-file data block size is chosen once at file system creation (`64 KiB` to `16 MiB`, `--block-size`, §7.6) and applies across all pools.
- **More than 16 pools**, adding pools after creation, external pools, HSM, AFM, cloud tiering.
- **Encryption, compression, deduplication, erasure coding.**
- **Online fsck.** `tess fs fsck` runs with the file system unmounted everywhere.
- **CES protocol nodes for NFS and SMB**, clustered NFS, CES addresses moving between protocol nodes, remote cluster mounts, user ID mapping. Kernel `nfsd` can export a mounted file system. S3 is served by S3 nodes (§18a).
- **User/tenant QoS classes and per-fileset I/O rate limits.** (Maintenance block-copy jobs have node-level rate limiting and foreground-aware QoS, §18.2.)
- **Large clusters.** The design is sized for tens of nodes; nothing stops more, but nothing is tuned or tested for them (§22).
- **Windows, AIX, macOS clients; FUSE.** Linux only.

---

## 3. Design Principles

1. **Follow GPFS.** Where GPFS has a mechanism for a problem, Tessera uses the same one (same concept, same visible behaviour) or leaves the feature out. No mechanism of its own where GPFS has one.
2. **Avoid lock conflicts rather than make them cheap.** Nodes cache tokens until another node needs them; per-node allocation regions, per-node quota shares and token prefetch keep the common case free of messages.
3. **Fence before recover.** No journal replay and no token release for a node until its disk lease has expired.
4. **Recovery never needs the failed node when journals are replicated.** With `log_copies >= 2` (the default whenever at least two metadata failure groups exist), every log slot has a journal replica on a surviving node's disk so journal replay completes immediately without waiting for the failed node. Under single-copy metadata, metadata blocks whose sole copy sits on the failed node remain unavailable until that node returns (§6.2, §6.4).
5. **Every metadata block is self-describing and checksummed**: type, owner, position, version and CRC32C, so a wrong, stale or corrupt copy is recognised when it is read.
6. **Blocked is better than corrupt.** When a step of recovery fails, the tokens it would free stay held and the step is retried; operations wait instead of reading what may be wrong.
7. **Hot path in the kernel, control path in userspace.** The kernel never waits for Raft except at recovery and configuration changes.
8. **One mechanism per job**: one token protocol for every lockable object, one RPC framing, one journal format, one job framework.

---

## 4. Terminology

| Term | Meaning | GPFS term |
|---|---|---|
| Cluster | Nodes sharing one configuration store and cluster key | cluster |
| Node | A Linux host running `tesserad` and `tessera.ko` | node |
| Quorum node | A node that votes in the configuration store | quorum node |
| NSD | A disk with a Tessera label and a cluster-wide id, attached to one node | NSD |
| NSD server | The node an NSD is attached to; serves its I/O to the others | NSD server |
| Failure group (FG) | NSDs that can fail together (by default one per node). Copies of a block go to different failure groups | failure group |
| Storage pool | A named set of a file system's disks. `system` holds all metadata | storage pool |
| Disk (of a file system) | One NSD in a file system's disk table, numbered from 1 | disk |
| Block | Metadata block (64 KiB) or regular-file data block (`64 KiB` to `16 MiB`, `--block-size`), the unit of allocation, striping and replication | block |
| Subblock | 2 KiB, the unit inode records are cached and journaled in | subblock |
| Copy | One of a block's 1 to 3 replicas, each on another failure group | replica |
| Stale copy | A copy that missed a write while its disk was down | missed update |
| Token | A node's right to cache an object and change it locally, in `RO` or `XW` mode | token |
| Token server | A `--manager` node serving part of a file system's 64 token partitions; the file system manager (FSM) serves global, allocation and quota keys and coordinates recovery | token manager, file system manager |
| Log slot | One metadata journal; each mounting node uses its own | recovery log |
| Barrier token | `FsGlobal(1)`: held `RO` by every operation, `XW` by file-system-wide changes | (file system manager) |
| Lease | A node's time-limited right to do disk I/O | disk lease |
| Epoch | Version of the cluster configuration; every change raises it | — |
| Incarnation | Counts the lives of a node in the cluster: raised when its module was started anew and when it rejoins after being declared failed (§14.3) | — |
| Withdraw | A mount that hit a metadata I/O error stops and lets another node recover its journal | file system panic (on one node) |
| Descriptor | The file system's superblock, kept on 1, 3 or 5 disks | file system descriptor |

---

## 5. Node Roles

Every node runs `tesserad` and loads `tessera.ko`; designations live in the configuration store.

| Role | Count | Runs in | Responsibility | GPFS |
|---|---|---|---|---|
| Client | every node | `tessera.ko` | Mounts file systems, does I/O, journals its own metadata changes | client node |
| NSD server | the node an NSD is attached to | `tessera.ko` | Serves the NSD's I/O to other nodes; refuses non-members | NSD server |
| Quorum node | 3, 5 or 7 | `tesserad` | Votes in the configuration store | quorum node |
| Configuration leader | 1, the Raft leader | `tesserad` | Commits configuration changes, detects failed nodes, declares failing disks down, grants its own lease | cluster manager |
| File system manager (FSM) | 1 per file system (`token_server`, `tess fs set-manager`) | `tessera.ko` | Serves `FsGlobal`, `AllocRegion`, `InoRegion` and `Quota` keys, hosts `AllocMgr` (§10.7), coordinates journal replay and recovery (§15.1, §15.5) | file system manager |
| Token manager | nodes marked `--manager` (fallback: quorum nodes, then lowest-id online node) | `tessera.ko` | Serves its HRW-assigned subset of the file system's 64 inode/range/lock token partitions and POSIX byte-range lock tables (§9.7) | token manager |
| Barrier holder | whichever node changes the file system as a whole | `tessera.ko` | Disk table, pool and snapshot table changes, descriptor writes, metadata repair passes | file system manager |
| Job worker | every node that mounts the job's file system | `tesserad` + `tessera.ko` | Runs chunks of restripe, replication, repair and disk-emptying jobs | `mmrestripefs` helper nodes |
| S3 node | nodes named by `tess s3 node add` | `tess-s3d` | Serves S3 over the file systems it mounts (§18a) | CES protocol node with S3 enabled |

Placement and changes:

- Each file system names its file system manager (`token_server`, by default the lowest-id manager node; moved online with `tess fs set-manager`). When the configuration leader declares it failed, the same configuration change moves the role to the lowest-id online node in the active manager pool (sticky failover, §9.7, §15.2).
- The 64 token partitions of a file system are distributed across online `--manager` nodes by deterministic Rendezvous (HRW) hashing (§9.7); adding or losing a manager remaps only its share of partitions.
- File-system-wide metadata changes are not pinned to the FSM: any node changing the file system as a whole takes the barrier token in `XW`, which makes every other node commit its journal and pause until the change is done (§9.6). Long work runs as a job (§18.2).
- Quorum nodes should be in different failure domains; an even number gives no extra tolerance.

---

## 6. Storage Model

### 6.1 NSDs

An NSD is a block device (a virtual disk, a partition, a LUN, an NVMe namespace) with a Tessera label, attached to one node, its NSD server. Other nodes reach it through the NSD protocol (§13.5). GPFS also allows several servers per NSD and SAN access from every node; Tessera does not (§2).

The label is 512 bytes, written at byte 4096 and at 64 KiB before the end of the device:

| Field | Meaning |
|---|---|
| `magic`, `format` | `TESSNSD\0`, label format 1 |
| `sector_size` | logical sector size of the device |
| `nsd_id` | 128-bit random id, the NSD's identity everywhere |
| `cluster_id` | the cluster that labelled it |
| `fs_id`, `disk_index` | the file system and disk number it belongs to; zero and `u32::MAX` while free |
| `size_bytes`, `data_start`, `data_end` | usable area, aligned to 1 MiB (a 1 MiB margin at each end) |
| `created_at_ns`, `label_gen` | creation time; raised on every rewrite |
| `crc32c` | over the first 508 bytes |

- A label is valid if magic, format and CRC match. Of two valid copies the higher `label_gen` wins.
- `tess nsd create` writes the label on the server node (through its `tesserad`) and records the NSD in the configuration: name, id, server, device path and failure group. The device is identified by its configured path; the label is checked on every open, so a wrong device is refused rather than used.
- `tess nsd delete` (alias `remove`, GPFS `mmdelnsd`) removes a free NSD — one not referenced by any live disk of any file system and with no active administrative operation — from the configuration and advances the view epoch. Its server stops serving the device and mounted nodes close handles of disks marked `removed`, releasing the underlying block device online. Each I/O to a local device holds its handle, so a node closes the handle of a removed disk once the I/O to that disk has ended; it does not wait for I/O to the others, which may never pause.
- A node has at most one live superblock per file system: mounts of the same one, also at the same time, wait for each other and share it. Two would write the same log slot and answer for each other's tokens.
- A mounting node opens each NSD of the file system locally if it is the NSD's server, else through the server. The module opens a local NSD exclusively, once for all its uses.
- Formatting a file system rewrites each label with the file system id and disk number, last, so a disk is either free or completely part of the file system.

### 6.2 Failure groups

- Every NSD has a failure group, an integer. By default it is the id of the node the NSD is attached to: a node and its disks fail together.
- Copies of one block always go to disks of different failure groups (§12.2). With fewer failure groups than requested copies, blocks get as many copies as there are failure groups (GPFS `strictReplication=whenpossible`); creating a file system with metadata copies needs at least that many failure groups with metadata disks.
- Because each NSD is attached to a single server node, losing a node makes its NSDs unreachable. With `meta_copies == 1`, blocks whose sole copy lives on the lost node cannot be read or written until that node returns; journal replay still finishes without waiting for the lost node as long as `log_copies >= 2` (§8).
- The descriptor set spans as many failure groups as it can (§7.2).

### 6.3 Storage pools

- Pool 0, `system`, holds all metadata; its disks have usage `dataAndMetadata` (default), `metadataOnly`, or `descOnly` (holds only a descriptor copy, to give the descriptor a third failure group, §7.2). Further pools (`fast`, `slow`, …) hold file data only; their disks are `dataOnly`.
- A file system has up to 16 pools, declared at creation; one of them is the default pool for new files.
- One data pool may be designated the *fast tier pool* (`--fast-tier`, GPFS `fastTierPool=yes`; feature level 9, §18.4). A file's data lives in one pool (`inode.pool`), chosen at creation by placement rules (§17) and moved by migration rules or `tess file migrate`, except when the file carries a `fast_tier_blocks` range (`FAST_TIER_RANGE`): logical blocks below that bound go to the fast tier pool and blocks from it on go to `inode.pool` (spilling to `inode.pool` with `ILL_PLACED` set if the fast tier pool is full). Metadata (inode, indirect blocks, directory blocks, extended attribute block) is always in `system`.
- Metadata blocks are 64 KiB; every data pool uses the file system's regular-file data block size (`64 KiB` to `16 MiB`, §7.6).

### 6.4 Disk states

A disk has two independent states, as in GPFS:

**Availability**, per NSD, in the cluster configuration (GPFS `availability`):

| State | Reads | Writes | Set by |
|---|---|---|---|
| `up` | yes | yes | `tess nsd start` once its repair is done |
| `down` | no | skipped, the block's copy marked stale | `tess nsd stop`; the configuration leader when the NSD's server fails or its device reports I/O errors, if every block on it keeps an available copy (§12.6) |
| `recovering` | no | yes | `tess nsd start`, while the repair job runs |

**Status**, per disk, in the file system's disk table (GPFS `status`):

| Status | Meaning |
|---|---|
| `ready` | allocations may use it |
| `emptying` | being removed: nothing new is allocated on it; a job moves its blocks off |
| `removed` | holds nothing; its NSD is free; its disk number is never reused |

```
                    tess nsd stop / server failed / I/O errors
        ┌────────────────────────────────────────────────────────┐
        │                                                        ▼
       up ◄──── repair job done ──── recovering ◄── tess nsd start ── down
        ▲                                │                        │
        └────────────────────────────────┘◄── down again ─────────┘
                                          (repair must run again)

 ready ── tess fs remove-disk ──► emptying ── job moved everything ──► removed
```

- A down disk is skipped by every read and write; writes go to the other copies and mark the missed copy stale (§12.4). With one copy of a block, the block can't be read or written until the disk is back; the rest of the file system works.
- Each NSD records why it went `down` (`admin` from `tess nsd stop`, `node_fail` from server failure, or `io_error` from device errors). When `params.auto_nsd_start` is enabled (the default), an NSD marked `down` with reason `node_fail` is automatically moved to `recovering`, repaired, and returned to `up` once its server rejoins the cluster; `admin` and `io_error` down states always wait for explicit operator `tess nsd start`.
- A disk that goes down again while it is recovering is down: its repair has to be run again before it can be up.
- Availability changes are configuration changes: every node sees them at the next epoch (§14.3).

---

## 7. On-Disk Format

All integers are little-endian. Every structure is encoded field by field by `tess-format`, which is the normative definition of the layout; its tests fix sizes and offsets. Format changes follow §19.2.

### 7.1 Disk addresses and block pointers

```rust
struct DiskAddr {          // 12 bytes
    disk: u32,             // disk number in the file system, 1-based; 0 = null
    sub: u64,              // subblock number from the disk's data_start
}

struct BlockPtr {          // 48 bytes
    addr: [DiskAddr; 3],   // copies; unused ones null
    nsub: u16,             // subblocks used (1..31 for a tail fragment, 32 for a full block)
    flags: u16,            // STALE bit per copy (bits 0..2), UNWRITTEN, ZERO
    birth: u64,            // snapshot epoch the block was allocated in (§16.1)
}
```

- A pointer whose addresses are all null is a hole.
- `UNWRITTEN` marks a preallocated block (`fallocate`): reads return zeros without I/O; the first write clears it.
- `STALE[i]` marks copy `i` as missing writes (its disk was down, §12.4): it is never read and is rewritten by the repair. A pointer always keeps at least one fresh copy.
- `birth` decides whether a block is shared with a snapshot (§16.1).

### 7.2 File system descriptor

The descriptor is the file system's superblock. It lives in the first 1 MiB of the data area of each disk of the *descriptor set*, in two 4 KiB slots (A and B) written alternately, so an interrupted write never destroys the last good copy.

| Field | Meaning |
|---|---|
| `fs_id`, `cluster_id`, `name` | identity |
| `desc_gen` | raised by every descriptor write |
| `format_version`, `compat`, `ro_compat`, `incompat` | format version and feature bits (§19.2) |
| `hash_salt` | key of the directory name hash |
| `inode_size` | 1 KiB (default) or 2 KiB (`tess fs create --inode-size 2048`) |
| `data_block_shift` | log2 of regular-file data block size (`16..=24`, i.e. 64 KiB to 16 MiB; 0 in older descriptors means 16, §7.6) |
| `def_repl_data`, `max_repl_data`, `def_repl_meta`, `max_repl_meta` | copy counts (§12.1) |
| `log_copies` | journal copies per log slot (0 in older descriptors means `def_repl_meta`, §7.9) |
| `n_pools`, `n_disks`, `n_regions_meta`, `n_ino_regions` | sizes of the tables and maps |
| `inode_file_root`, `disk_table`, `pool_table`, `journal_table`, `fileset_table`, `snapshot_table` | block pointers, with every copy, to the system files' first blocks |
| `log_slots` | number of journals |
| `state`, `mount_gen` | clean or mounted |
| `desc_disks` | the disks of the descriptor set, up to 5 |

Rules (GPFS descriptor quorum):

- **Set** (as GPFS): five copies if the file system has at least five failure groups; else three if it has at least three disks; else one on each disk (one or two). The copies go to different failure groups where possible, avoiding disks that are down or being removed.
- **What survives.** A majority of the set must stay readable: five copies tolerate losing two, three tolerate losing one, and with one or two copies losing one may stop the file system. With two failure groups, one of them holds two of the three copies, and losing that one stops the file system; a disk of a third failure group, which may be a small `descOnly` disk, avoids this.
- **Read.** A node reads both slots of every disk that is not down and takes the highest `desc_gen` held by a strict majority of the set that generation names. If a newer generation could still have a majority among the disks it could not read, the mount fails (descriptor quorum lost) instead of falling back to an older one.
- **Write.** Only the holder of the barrier token writes the descriptor (§9.6): it re-reads the current one, writes the inactive slot of every disk of the (possibly new) set with `desc_gen + 1`, and flushes. Disk additions, removals, moves of the blocks the descriptor names, and metadata copy changes write it.
- **Moving the set.** When a disk of the set goes down or is being removed, and another ready disk can take its place (in a failure group the set lacks, else any), a mounted node takes the barrier, writes the next generation on the new set and releases it. Losing the set's majority loses the file system until enough of its disks come back.

### 7.3 Block header

Every metadata block except inode file blocks starts with a 56-byte header:

| Field | Meaning |
|---|---|
| `magic` | `TE` + a two-letter tag per block type (`DR` directory, `ID` indirect, `AL` allocation map, `XA` extended attributes, `QU` quota, …) |
| `block_type`, `version`, `level` | type; header version; indirection level of an indirect block, bucket depth of a directory block |
| `fs_id_lo` | first 8 bytes of the file system id |
| `owner_ino`, `owner_gen`, `logical` | the inode the block belongs to, its generation, and the block's logical number in it |
| `lsn` | the block's version |
| `crc32c` | over the whole block with this field zero |

and ends with a 32-byte trailer. Rules:

- A block is accepted only if its CRC, type, owner, generation and logical number all match what the pointer that reached it expects. Directory and allocation map blocks are also checked structurally when read from disk.
- **Versions.** `lsn` is a version number, not a position in one journal. Each node keeps a version clock: the highest version it has read or written. A commit stamps every block it changes with one more than that clock. Since a node reads a block (under its token) before it changes it, versions of one block only grow, cluster-wide: a Lamport clock. Two copies of a block with different versions show which one missed a write; the scrub and the repair keep the newer one (§12.8).
- A block that fails its check is read again from its next copy (§12.7); data blocks have no on-block header, and optional CRC32C checksums for whole-block data writes live in the block pointer (§7.6).

### 7.4 System files

| Inode | Content |
|---|---|
| 1 | inode file |
| 2 | root directory |
| 3 | disk table |
| 4 | pool table |
| 6 | journal table |
| 7 | fileset table |
| 8, 9, 10 | user, group and fileset quota files (free records without quotas, §16.3) |
| 11 | snapshot table |
| 13 | inode allocation map |
| 16–31 | shadow inode files: snapshot slot `s` in file `16 + s mod 16` (§16.1) |
| 32–63 | journals of log slots 0–31 |
| 64–79 | allocation map of pool 0–15 |
| 80 | first user inode |

System files are ordinary inodes to the allocator and the journal: block-mapped, journaled, with metadata copies, never visible in the namespace and not charged to quotas. Records never cross a block; each system table block holds a count and fixed-size records:

- **Disk table** (64-byte entries, by disk number): NSD id, pool, usage, availability, status, failure group, size, the generation it was added in, and its repair generation (raised by each completed repair, §12.7).
- **Journals** (inodes 32–63): the log (§7.9), then the slot's missed-update list in four more blocks (§12.4).
- **Pool table** (128-byte entries): id, name, block and subblock size, number of allocation regions, flags.
- **Journal table** (48-byte entries): slot, state (`free`, `clean`, `dirty`), node, size, last mount time, version clock at the last clean unmount.
- **Fileset table** (inode 7): 128-byte entries in block 0 — id, flags (`independent`, `unlinked`, `explicit_space`, `deleting`), root inode, parent fileset, inode space, creation time, name, maximum inodes, junction parent directory and deletion cursor — plus per-space inode grant records in block 1 and per-log-slot space inode ledgers in higher blocks (§16.2).
- **Snapshot table**: an epoch record, then one entry per snapshot (at most 256): id, slot, scope (0 for the whole file system, else an independent fileset), state (`valid`, `deleting`), creation time, name.
- **Quota files**: 64-byte limit records by id, and per-log-slot ledger records (§16.3).

### 7.5 Inode file and inodes

- The inode file (inode 1) holds fixed-size `inode_size` records (1 KiB by default, or 2 KiB with `tess fs create --inode-size 2048`); inode `i` is at byte `i × inode_size`. Its block 0 is named by the descriptor, and its own record maps the rest. When an inode in an unmapped block is allocated, its block is mapped and up to 63 following unmapped blocks in the same inode region (up to 4,096 inodes total) are speculatively preallocated while `system` has metadata space above its low-space threshold; speculative preallocation stops cleanly before touching the metadata reserve or leaving uncommitted indirect blocks if space runs out.
- Records are cached, locked and journaled per 2 KiB subblock, so `inode_size` divides the subblock size. With 1 KiB inodes, two adjacent records share one 2 KiB unit; with 2 KiB inodes (`--inode-size 2048`), each inode occupies its own 2 KiB `InodeRec` unit (eliminating cross-inode `InodeRec` token false sharing) and inline data/xattr tail capacity grows from 768 B to 1,792 B.
- The inode allocation map (inode 13) has 2 bits per inode (`free`, `used`, `used-flagged`, `reserved`) in regions of 65,536 inodes (`n_ino_regions` in the descriptor, up to $2^{20}$ regions / $2^{36}$ inodes). At creation, `n_ino_regions` defaults to one region per 4 GiB of capacity (one inode per 64 KiB, at least 16 regions = 1,048,576 inodes, capped at 1/128 of effective metadata space and 1,024 regions = 67,108,864 inodes unless `--max-inodes` names a larger limit), and can be raised online (`SET_MAX_INODES`, §18.3). `used-flagged` marks orphans (§10.4) and files with a collapse or insert range in progress (§10.5), so they are found without reading inodes; it is set while either holds.
- Inode numbers are reused; the generation increases on each reuse, so NFS handles `(ino, generation)` stay unique.

```rust
struct DiskInode {               // 1 KiB or 2 KiB record: fixed part + tail
    lsn: u64,                    // version (§7.3), crc32c over the record, owner check
    mode: u32, nlink: u32, uid: u32, gid: u32,
    size: u64,
    nsub: u64,                   // allocated subblocks (st_blocks)
    atime: Ts, mtime: Ts, ctime: Ts, btime: Ts, // atime/mtime padding holds heat & heat_period (§17.4)
    generation: u32,
    flags: u32,                  // INLINE_DATA (regular files, directories and symlinks), IMMUTABLE, APPEND,
                                 // NODUMP, NOATIME, SYNC, ORPHAN, FSET_ROOT, ILL_PLACED, …
    pool: u16,                   // data pool
    repl_data: u8,               // data copies of this file
    levels: u8,                  // 0: block pointers in the tail; 1..4 indirect levels
    fileset: u32,
    fast_tier_blocks: u32,       // blocks 0..fast_tier_blocks use the fast tier pool (§6.3, §17.2)
    parent_hint: u64,            // first parent (NFS get_parent, policy)
    xattr_blk: BlockPtr,         // extended attribute block, null if none
    rdev: u64,
    change_count: u64,           // NFS change attribute
    dir_max_depth: u8,           // directories: largest bucket depth (§7.8)
    xattr_len: u16,              // bytes of inline extended attributes at the end of the tail
    tail: [u8; ..],              // block pointers | inline file data, directory entries or symlink target | inline xattrs
}
```

- The tail holds 48-byte block pointers: the file's first blocks directly, or (with `levels ≥ 1`) the roots of indirect trees. An indirect block (64 KiB, in `system`) holds 1,364 pointers.
- A free inode's record is free with an empty tail: freeing leaves it so, and allocating the inode starts from such a record whatever the node finds, so a new file never takes over block pointers or usage. A record found otherwise at allocation is one the node should not have (a copy of the unit older than the free, or what the block held before it was the inode file's); it is made free and the kernel log names the inode.
- **A block a transaction allocates holds nothing of the file system until the transaction applied and its zeroing ran.** The inode file grows into blocks that may still hold what the disk held before, inode records of an earlier file system among it: at the same place (the layout is the same), valid by their checksums and inode numbers. So no read is asked for inside such a block: the transaction that maps an inode file block makes the block's first record and reads nothing ahead of it; a transaction that is undone drops the reads it asked for inside the blocks it allocated; and when a transaction that zeroes a range applies, the clean units the cache holds of that range go, reads of it under way are not installed, and reads queued for it are dropped (their operations ask again, after the zeroing).
- **Data-in-inode** (feature level 12, §18.4): a regular file whose size fits in `inode_size - 256 - xattr_len` (up to 768 bytes in a 1 KiB inode, or 1,792 bytes in a 2 KiB inode) stores its bytes directly in the tail (`INLINE_DATA`, `levels = 0`, `nsub = 0`), consuming no data blocks or data quota; growing past the tail capacity, preallocating blocks (`fallocate`), or displacing the tail with inline extended attributes promotes the bytes to logical block 0, and truncating back to zero restores `INLINE_DATA`. A symbolic link whose target fits in the tail keeps it there likewise; a longer one takes one block.
- **Directory-in-inode** (feature level 13, §7.8, §18.4): a directory whose entries fit in `inode_size - 256 - xattr_len` stores its slot array and entry heap directly in the tail (`INLINE_DATA`, `levels = 0`, `nsub = 0`, `dir_max_depth = 0`), allocating no 64 KiB directory blocks; inserting an entry or inline extended attribute that outgrows the tail spills the entries to logical block 0 (`depth = 0`), and `restripe` compacts depth-0 single-block directories that fit back into the tail.
- Extended attributes go inline at the end of the tail while they fit without displacing pointers or inline data in use (for block-mapped files at least two pointer slots stay), else in one extended attribute block (§16.4).

### 7.6 Blocks and subblocks

- Metadata block size is 64 KiB (`sys_block_shift = 16`, 32 subblocks of 2 KiB, `sub_shift = 5`) in every file system. Subblocks of 2 KiB are the unit of inode records, quota accounting (`nsub`), allocation map bitmaps and the journal.
- **Selectable data block size** (`INCOMPAT_LARGE_BLOCK`, `--block-size 64K..16M`): `FsDescriptor::data_block_shift` (16..=24; 0 in older descriptors means 16) selects the regular-file data block size (`64 KiB` to `16 MiB`) at creation time, with 32 data subblocks per data block (`data_sub_size = data_block_size / 32`). Every `BlockPtr::nsub` continues to count 2 KiB system subblocks (`32..=8192` fits in `u16`), so a full 4 MiB data block spans 64 contiguous 64 KiB blocks (`nsub = 2048`) allocated inside one allocation-map segment; indirect blocks, directory blocks, extended attribute blocks, journals and system files stay 64 KiB (`nsub = 32`). Larger data blocks reduce leaf pointers, indirect blocks and truncate/delete transaction counts proportionally (by 64× at 4 MiB vs. 64 KiB).
- **Data subblocks and tail fragments** (feature level 12, §18.4): interior blocks of a file (`logical < last_blk`), preallocated blocks (`fallocate`), and streaming full-block writeback groups allocate whole data blocks (`nsub = data_block_size / 2 KiB`). A regular file above the inline limit and below `data_block_size`, or the final non-whole block at EOF of a multi-block file, allocates a tight tail fragment: `ceil(tail_bytes / 2 KiB)` contiguous 2 KiB subblocks (`1..=31`) when `tail_bytes <= 64 KiB`, or multiples of `data_sub_size` (allocated as contiguous 64 KiB blocks) when `tail_bytes > 64 KiB`; subsequent appends extend a single-block subblock run in place when trailing subblocks of every replica's physical block are free and unshared, or relocate to a larger fragment or full data block. Tail fragments (`nsub < full_nsub`) are never marked `UNWRITTEN`.
- Directory blocks, indirect blocks, extended attribute blocks and system file blocks are metadata blocks of one whole 64 KiB block (`nsub = 32`) each.
- **Per-file-system data block checksums** (`INCOMPAT_DATA_CSUM`, `tess fs create --data-csum`): because snapshot ids stay below $2^{22}$, the high 32 bits of `BlockPtr::birth` hold a CRC32C of the block payload when `ptr_flags::HAS_CSUM` is set, keeping every `BlockPtr` at 48 bytes and preserving the low 32 bits as the snapshot birth epoch. Checksums are recorded only on the whole-block `UNWRITTEN` → written transition (covering write-once and S3 object workloads without double-writing); before any subsequent in-place overwrite or partial zeroing of a checksummed block, the transaction clears `HAS_CSUM` and the high 32 bits and commits that metadata change to the journal synchronously before returning write targets or issuing partial-block zeroing I/O, so a crash before later metadata commits never leaves a stale checksum over overwritten data. `tess fs scrub --repair` arbitrates conflicting data replicas automatically using the stored CRC32C without `--exclude`; read-time verification (`data_csum_read` module parameter, off by default) checks checksummed reads and falls back to surviving replicas on mismatch.

### 7.7 Allocation maps

- Each pool has an allocation map file (inode `64 + pool`): for every block of every disk of the pool, a bitmap of used subblocks.
- The map is split into regions (64 by default): region `k` holds the bitmaps of the `k`-th slice of **every** disk of the pool, so a node owning one region can stripe a file over all disks.
- A region's map is a set of `ALLOC` blocks, each a *segment* for a run of blocks of one disk: header (`region`, `disk`, `first_block`, `n_blocks`, free full blocks, free subblocks), then the bitmap. The counters are checked against the bitmap when the segment is read.
- Each disk's segments sit at a fixed place in the map (disks in index order, each with room for its whole size), so adding a disk never moves another disk's segments.
- The first 1 MiB of every disk (descriptor area) is marked used.

### 7.8 Directories

- A directory's data is 64 KiB directory blocks in `system`, organised by **extendible hashing**:
  - `h = SipHash-1-3(hash_salt, name)`, 64 bits. A bucket at depth `d` holds the names whose top `d` bits of `h` equal its prefix; depth is at most 46.
  - The logical block of the bucket with prefix `p` at depth `d` is `p` with its `d` bits reversed. Splitting block `b` at depth `d` creates block `b + 2^d`; only that bucket changes. The directory file is sparse: holes mark buckets not split.
  - A lookup starts at the directory's largest depth (`dir_max_depth`) and walks down while it meets holes; normally it reads one block.
  - Each block records its depth in its header (`level`), so the walk is checked.
  - Two sibling buckets that both fit in half a block are merged on delete (not while a snapshot exists).
- A block holds a sorted slot array of entry offsets and entries packed from the end: `ino`, `hash`, `gen`, `coll`, file type, name (1–255 bytes).
- `coll` is the smallest index unused among entries with the same 46-bit key; `(key, coll)` orders entries and gives the `readdir` cookie `((key << 16) | coll) + 3` (0–2 are start, `.` and `..`). Buckets are prefixes of the hash, so cookie order is global, stable across splits, and safe for `telldir` and NFS.
- **Inline directories** (feature level 13, §7.5, §18.4): new directories start with `INLINE_DATA` (`size = 0`, no blocks), storing the same `DirBlock` payload layout (`count`, `heap`, sorted `slots`, 8-byte-aligned entries) inside the inode record tail up to `inode_size - 256 - xattr_len`, so `(key, coll)` cookies are identical before and after spilling to a 64 KiB `Dir` block at logical block 0 (`depth = 0`). Online `restripe` compacts existing `depth = 0` single-block directories whose entries fit in the tail back into `INLINE_DATA` and frees their metadata block.

### 7.9 Journals

- Each mounting node owns a log slot (the one the configuration assigns it, §14.1) and writes its metadata changes to that slot's journal, a system file of 16 MiB of log by default (`--journal-mib`) in `system`. Journal replication is controlled independently of metadata replication via `--log-copies N` (default `min(2, metadata failure groups)`, stored in the file system descriptor), placing each journal replica on a metadata disk in a distinct failure group. Slot `s` places its primary journal copy on metadata disk `s mod n_meta_disks`, and `assign_slot` prefers a free slot whose primary journal copy resides on a disk attached to the mounting node so commits stay local whenever possible. Four blocks after the log hold the slot's missed-update list (§12.4).
- The journal is a circular log of 4 KiB pages. A page header has `magic`, `slot`, `used`, `seq` (first LSN in the page), `wrap` (times the log wrapped), `flags` (`COMMIT` on the last page of a group), `tail_lsn` (first LSN of the page's group) and a CRC32C over the page.
- Records are fragments `kind, flags (CONT, LAST), tx, lsn, body` padded to 8 bytes; a record may span pages but never a commit group.
- **Commit groups** are physical: `TxBegin`, one `BlockImage` per changed metadata unit (a block, or one inode subblock), `TxEnd{n}`. A group is valid only if its `TxEnd` is present and counts its records. An image names the unit's other copies.
- Every group also lists the node's open **write intents** (§12.4a): `WriteIntent{ino, first, count}` records, ranges of file blocks with copies that writes of this node may have in flight, and open **move intents**: `MoveIntent{ino, logical, addr, nsub}` records naming newly allocated relocation copies (`move_alloc`) whose block pointers have not yet been switched (`move_switch`). Replay frees any move-intent block not yet referenced by `(ino, logical)`, so crashes mid-relocation leak zero blocks without requiring offline `fsck --repair`.
- A **lazy** group (§8.6) starts with `ImagesFrom{lsn}`, the `TxBegin` of the oldest group whose images a replay applies with its own.
- A full group without images is a **checkpoint**: replaying a journal whose newest group is a checkpoint applies no images (§8.2). Only the newest group's intents count.

---

## 8. Journaling

GPFS keeps one recovery log per node and replays a failed node's log from another node. Tessera does the same, with physical commit groups.

### 8.1 Commit

A commit (`Fs::sync`):

1. Marks copies that missed writes since the last commit stale, records on this slot's missed-update list the owners of those and of every dirty unit with a copy on a down disk (§12.4), and folds pending quota changes into this node's ledgers (§16.3), so they go into the same group as the operations that caused them.
2. Stamps every changed metadata block with the next version and computes its CRC (§7.3).
3. Flushes every disk with writes no flush covers yet (file data the group's pointers name, and the previous group's units home), then writes one commit group with an image of every dirty unit to the journal, then flushes the journal's disks.
4. Writes every dirty unit to its home location, sorted by `(disk, off)` so adjacent units merge up to 256 KiB and consecutive commit writes execute in parallel (`tess_rw_many`), on every copy, without a flush: the group is durable and replay restores them; the next group (a checkpoint, a write-intent group) flushes those disks before its pages.
5. Releases blocks freed by this commit for reuse.

Every commit of a mounted file system (periodic commit, `fsync`, `syncfs`, `dirsync`, threshold commit, and metadata token revoke) stages dirty metadata under a short journal lock and runs steps 3–5 without holding any mount or bucket lock, so concurrent transactions, readers (`getattr`, `lookup`, `readdir`), writers and writeback go on while its I/O is in flight (GPFS's log and its buffer flushes don't stop the file system either). Concurrent metadata operations build independent transaction overlays (`Tx`) against sharded cache buckets and region allocators, commit into the Group Commit queue in LSN order, and share a single journal flush. Until that I/O is done, the committed units stay pinned in their cache buckets (a read of their home location would find the older contents), the blocks the commit frees stay unallocated, and subsequent journal commits wait only for log ordering (`NeedCommit`): groups reach the journal one after the other. Operations that change metadata meanwhile go into the next group.

At feature level 14 (`INCOMPAT_LOGICAL_LOG`, §18.4), a commit emits physiological redo delta records (`UnitPatch`: target address, copies, block type, unit length, target LSN and changed `(offset, bytes)` spans) for modified metadata units whose delta is smaller than half the unit size, falling back to full physical `BlockImage`/`BlockImageCopies` records for newly initialized blocks or broad rewrites. Because a node still checkpoints before relinquishing an `XW` token (§8.2 rule 5), every unit in an un-checkpointed replay window holds some state `S_m` (`0 <= m <= k`) of that slot's own window on disk: replay reads the target unit from disk, applies the byte-overwrite spans unconditionally in group order (never skipping on `BlockHeader::lsn`, which is per-node rather than cluster-global), stamps the new LSN and CRC32C, and writes every copy idempotently.

Writes that follow each other to adjacent places on one disk, and on the disk of each of their copies, go out as one I/O of up to 256 KiB, in order. A copy such a write misses (§12.7) puts the owners of every unit it held on the missed-update list.

### 8.2 Rules

1. **Write-ahead.** A dirty metadata unit reaches its home location only after the group containing it is durable.
2. **Ordered data.** New data blocks are written, and flushed, before the commit that publishes their pointers: a group carrying block images starts by flushing every disk with published writes no flush covers yet (the node counts completed writes and the writes each completed flush covers, per disk, coalescing concurrent flushes of the same disk). A block written as a whole is mapped `UNWRITTEN`, so a crash before it is marked written leaves zeros, never old data; writeback flushes the block's disk in the background before clearing `UNWRITTEN`, without counting the `UNWRITTEN` write toward unrelated commits or `fsync`s. Besides, a node flushes a disk in the background after every 64 MiB written to it, so a disk's volatile write cache never holds much that the next flush has to wait for.
3. **Free after commit.** A freed block or inode is not reused before the commit that freed it is durable.
4. **Token coverage.** A node logs a change to an object only while it holds the object's token in `XW` (§9). So everything in a failed node's journal is covered by tokens nobody else gets until the journal is replayed.
5. **Checkpoint before giving up.** Before a node gives up `XW` on a metadata token, it commits without holding `meta_rwsem` and writes a checkpoint group for that key alone (`Fs::checkpoint_key`): once the units the token covers are clean and committed, units of other keys dirtied during the commit's I/O stay dirty for the next commit instead of forcing a full commit under the `meta_rwsem` write lock. Not when no unit the token covers is dirty (or being committed) and no group a replay applies imaged one (`Fs::revoke_needs_commit`): the node remembers, per token, the last group that imaged a unit it covers, and the groups before the full one a replay starts from (§8.6) are home and flushed; such a token goes at once. A directory's metanode holds the inode records of the files it made for other nodes (§9.8) and gives them up as those nodes stat and unlink their files: each give-up was a commit, a checkpoint and a flush of every disk, while the metanode was busy with its own operations (remote `stat` ran at a quarter of its rate when the metanode's unlinks overlapped it). The barrier (`FsGlobal`) and any key not settled by the unlocked commit commit everything and write a full checkpoint (§18.2).
6. **Bounded groups.** A group must fit in the journal; one operation never dirties more than three quarters of it (large truncates and moves work in bounded steps). Every operation reserves the bytes it is about to dirty before it applies them: one that would take dirty bytes, and those reserved by operations that run at the same time (§11.2), past three quarters of the journal is undone and runs again after a commit, unless nothing else is dirty or reserved. Operations that read without changing metadata (`getattr`, `lookup`, `readdir`) never commit and never wait for a commit. A mutating operation that would leave dirty metadata past a quarter of the journal fails `NeedCommit` (undone), runs or waits for a commit with `meta_rwsem` dropped, and retries; mapping data blocks for bulk writeback (a full 256-block writeback range) waits at half that threshold (an eighth of the journal) so writeback throttles itself and leaves headroom for interactive operations while the commit's data flush runs. A node also starts a commit in the background once dirty metadata exceeds an eighth of the journal and no commit runs.
7. **Concurrent-apply preservation.** Under shared `meta_rwsem` read locks (§11.2, §11.10), rules 1–6 remain invariant because every concurrent transaction reads versioned unit snapshots, validates every read unit's generation and token mode under strictly ascending `Cache` bucket locks while holding `tx_commit_sem` shared, and publishes dirty images atomically before releasing those bucket locks. Journal snapshot/commit (`tx_commit_sem` exclusive) never observes a half-applied transaction; freed blocks and inodes stay in per-commit deferred lists until the durable flush completes; and `AllocState` stripes and `QuotaPending` shards isolate concurrent allocations without breaking write-ahead or token coverage.

### 8.3 When a node commits

- Every 5 seconds (a periodic work per mount).
- On `fsync`, `fdatasync`, `syncfs`, unmount, and `O_SYNC` writes.
- After every namespace change on `dirsync` and `sync` mounts and in `chattr +S` directories.
- When a token it holds in `XW` is revoked (rule 5).
- On `fsync` with pieces to log (§8.6), first the pieces' group.
- When dirty metadata exceeds an eighth of the journal, in the background, or before a mutating operation past a quarter (an eighth for bulk writeback mapping, rule 6).

### 8.4 Replay

At mount, a node reads its slot's whole journal, finds the newest valid page (highest `(wrap, seq)`) and walks back to the first page of the group its `tail_lsn` names: that group, or an older one whose logged file data is not home yet (§8.6). If the journal table marks the slot `dirty`, it writes home, on every copy, the logged data of every complete group from there in order, then the block images of the newest complete group, and — if that group is lazy (§8.6) — of every complete group from the one it names on, in order; then it flushes. Only those groups' images can be unapplied (step 4 of §8.1 completes, and is flushed, before the next full group is written; a block an older image names may hold something else since). Replay is idempotent. The pages are read in rounds of at most half of the metadata cache and kept apart from it, so a journal larger than the cache is read once.

Replay of another node's journal (recovery, §15.1) is the same procedure run by the recovering node on a private handle for that slot, followed by a checkpoint.

### 8.5 Journal table

A node marks its slot `dirty` in the journal table (under the `FsGlobal(2)` token) before its first change, and `clean` at a clean unmount. A mount of a `dirty` slot replays it; the offline fsck refuses to run while any slot other than its own is `dirty`.

### 8.6 Write cache

GPFS's highly available write cache (HAWC) makes small synchronous writes durable in the recovery log and writes them home behind the application. Tessera does the same with its journal, per file system: `tess fs set-write-cache FS SIZE` (GPFS `mmchfs --write-cache-threshold`), 0 (off) to 64 KiB (`64K` by default at creation) in steps of 4 KiB. It needs feature level 2 (§18.4): older builds cannot replay the records.

- **What is logged.** On `fsync` (also `O_SYNC`, `O_DSYNC` writes), a contiguous dirty run of folios inside a block with at most SIZE dirty bytes, and not all of the block, becomes one *piece*, at most 64 per call: its folios are taken for writeback (skipping block 0 of `INLINE_DATA`-eligible files with `size <= INLINE_MAX` so they stay inline in the inode, and waiting for any prior in-flight piece on the same dirty folio so rapid back-to-back `fsync` overwrites remain in the write cache), its length is clamped at EOF to a multiple of the subblock size (`round_up(size - pos, sub_size)` with trailing bytes past EOF zeroed, skipping runs starting at or past EOF), the block is mapped with the tokens the node holds (one it would have to wait for, and the piece is written home as usual: a page under writeback never waits for a token), and the bytes go into the next commit group as a `DataImage` record with the block's home location on every copy and its file. Both full blocks and existing subblock tail fragments (for in-place writes within the fragment's allocated subblocks) are logged; on a hole (including promoting an empty or fully overwritten `INLINE_DATA` file at offset 0), a tight subblock tail fragment covered completely by the piece (`off == 0`, `len <= 64 KiB`, `size <= pos + len`) is allocated without synchronous zeroing and logged as an exact-length piece (touching no sibling subblocks on home write or replay), while a full 64 KiB hole allocation sets `PIECE_NEW_BLOCK` so home write and replay zero the rest of the block. A block already `UNWRITTEN`, a block shared with a snapshot (copied on write, §16.1), a write extending past a fragment's current subblocks, or logged data already holding a quarter of the journal falls back to writing the pages home as usual.
- **Durable.** The fsync commits the group (the pieces with whatever metadata is dirty) and returns once the journal is flushed. The rest of the range is written and waited for as usual, but no page under writeback as a piece — this fsync's or an earlier one's — is waited for: it is durable in the journal (by this commit, which waits for a group in flight, or an earlier one). A piece's page written again since waits for its home write before it is written, and any read, direct I/O, or write on a block with an in-flight newly allocated piece (whole block or subblock fragment) waits until that piece is written home.
- **Home.** Each piece's home write is queued as soon as it is logged and waits until a group holding it is durable (the fsync's commit, the periodic one, any other), so it never depends on the fsync that logged it getting on. It occupies no worker while it waits: a commit may need older pieces home before it can go on (*Tail*), and mapping writeback may need a commit, so pieces waiting on workers could keep out the very work their commit waits for. For a full 64 KiB block newly allocated for the piece (`PIECE_NEW_BLOCK`), the home write zeroes the rest of the block and writes the whole 64 KiB block before retiring the piece; for an exact-fit subblock fragment or in-place overwrite, it writes only the piece's subblocks on every copy that is not down (copies it misses are marked stale like any data write's, §12.7; an overwrite's write intent stays open, §12.4a) and *retires* the piece. The pages stay under writeback until then: they are neither written again nor dropped, so no read finds the old home contents.
- **Retirement.** The first full group written after a piece is retired flushes every disk with unflushed writes, then logs a `DataRetired` record for it; retiring a full-block `PIECE_NEW_BLOCK` piece forces the next group full (so a later direct write into the rest of that block is never zeroed out on replay), whereas retiring an exact-fit subblock fragment or in-place overwrite piece leaves subsequent commits lazy until the next full group, checkpoint, block free, or range-token revoke. Replay writes, from the tail, the pieces of every complete group that no complete group retired, then the newest group's block images; any replayed piece whose block is still marked `UNWRITTEN` after the block images has the rest of its block zeroed and `UNWRITTEN` cleared.
- **Tail.** Every page names as `tail_lsn` the oldest group with a piece not retired, and the writer never overwrites that group's pages: a commit that needs them waits until pieces are home (`NeedDrain`). A checkpoint (rule 5 of §8.2) does not wait: the pieces it leaves in the replay are home before anyone else may write their blocks.
- **Ordering.** A truncate or delete waits for the pages' writeback, so a piece is home before its block can be freed. A revoke of a file's range token writes the file back (waiting for its pieces to be home) and, if a retirement is not logged yet, checkpoints (a full group logs it), so a replay of this node's journal never writes a piece over another node's later write. That holds as well when some of the file's pages could not be written back.
- **Lazy groups.** On a mounted file system, a commit for `fsync` (and `O_SYNC`, `dirsync`, or the dirty-metadata threshold) is *lazy*: it does not flush the units the groups before it wrote home, nor the pieces retired since — only disks with published file data writes no flush covers yet (ordered data, §8.2) — and its first record, `ImagesFrom`, names the oldest group since the last *full* one, whose images a replay applies with its own, in order. A random 4 KiB `fsync` on two copies then costs the file data flush and the journal flush, not a third flush for the previous group's inode and allocation units. The node counts, per disk, published file data writes apart from the units it writes home, the pieces, and `UNWRITTEN` writes, and `fsync`/`syncfs` flush only for those. A group is full (step 3 of §8.1; it logs the retirements) when it is the periodic commit, a checkpoint, the first after a mount, when it or the previous group frees blocks (a replay must not write an image over a block reused since), after writes the node queued outside a commit (heals, resyncs, descriptors: they are counted like the units), or when the lazy groups would hold more than a quarter of the journal. Every page's `tail_lsn` names the oldest group the replay needs, so the writer keeps the lazy groups' pages like those of pieces not home.

---

## 9. Distributed Locking

GPFS's token manager grants tokens to nodes; a node holding a token caches the object and grants local locks without messages. Tessera works the same way: each file system has one **file system manager (FSM)** for file-system-wide keys, allocation and journal recovery, and **64 token partitions** distributed across the cluster's online `manager` nodes (§9.7).

### 9.1 Keys

| Key | Covers | Typical modes |
|---|---|---|
| `InodeRec{unit}` | one inode record subblock (two 1 KiB inodes, or one 2 KiB inode): attributes, tail pointers, inline data | `RO` read, `XW` change |
| `InodeObj{ino}` | every metadata block owned by the inode: directory blocks, indirect blocks, extended attribute block | `RO` read, `XW` change or free |
| `Range{ino}` | bytes of the file's data in the page cache (byte ranges, §9.2), and its size and mtime | `RO` read, `XW` write |
| `Open{ino}` | the file is open on the node (pinned while open) | `RO` open, `XW` free an orphan (§10.4) |
| `Flock{ino}` | a `flock` lock (pinned while held) | `RO` shared, `XW` exclusive |
| `AllocRegion{pool, region}` | the allocation map segments of one region on every disk of the pool | `XW` to allocate |
| `InoRegion{region}` | one inode allocation map block | `XW` to allocate |
| `Quota{kind, id}` | an id's quota limit record and the shares granted from it | `XW` to take or return a share |
| `FsGlobal{1}` | **barrier**: disk, pool and snapshot tables, descriptor | `RO` by every operation, `XW` by file-system-wide changes |
| `FsGlobal{2}` | journal table | `XW` at mount and unmount |
| `FsGlobal{3}` | fileset table | `RO`/`XW` |

System files that never change after creation except under the barrier (disk, pool, snapshot tables, allocation map files' mappings, journals' mappings) need no key of their own; per-slot journal pages are private to their node.

### 9.2 Modes

Every key is used in `NL` (none), `RO` (read, cache clean copies; compatible with `RO`) or `XW` (exclusive). GPFS's inode token modes (`rs`, `ws`, `rx`, `xw`) are not used.

**Byte ranges** (as GPFS's byte-range tokens). A file's `Range` key is held over byte ranges, each in its own mode, so nodes writing different parts of one file work at once. A request names a *required* range (the bytes of the call, rounded out to whole blocks) and a *desired* one (from there to the end of the address space). Holders of required or desired bytes in a conflicting mode are revoked over the desired range, and each gives up what it does not pin there; the grant is the required range and as much of the desired one as nobody else then holds in a conflicting mode. So the first writer gets the whole file, the next takes everything from where it writes on, and each then writes on without asking again. Reads and writes pin their bytes only; an append, a truncate, `fallocate`, seeks for data and holes, block maps, moves, and memory mappings pin the whole file. A revoke of bytes writes back and drops only their pages.

- **Pages.** Read-ahead may cache pages past the bytes held; when a grant adds bytes to a node's holding, cached pages there are dropped (they may be older than another node's writes) and the size is read again.
- **Size and times.** Each node writing keeps its own in-memory size and times and publishes them by inode writeback, which only grows them, and when its bytes are revoked (if it changed them: a clean inode publishes nothing, which would take its record from the node holding it); attributes read while writing keep the larger size and later times. A truncate holds the whole file, so every other holder has written back first. `stat` (getattr asking for size, blocks or times) takes the whole file's range in `RO` before reading them, so every node holding bytes in `XW` writes them back and publishes its size and times first (GPFS's exact mtime): a stat sees the last `write()` completed anywhere. It costs nothing while the node holds the range already (it created, read or wrote the file and nobody wrote since); otherwise a token request, and a stat of a file another node is writing makes that writer write back and ask for its bytes again on its next write. From feature level 4 a stat of a file one other node holds in `XW` asks that node instead (`DirOp` `ATTR`, §9.8's DIR service): the token request carries `SHIP`, the server answers `Busy` naming the writer, and the writer answers with the size, blocks and times it has in memory (buffered writes included), as a revoke would have published them, but without writing back or giving up its bytes; the asker reads the core's attributes and keeps the larger size and later times. A writer that no longer holds `XW`, does not have the inode cached, or does not know `ATTR` answers an error and the stat takes the range as before. Without it, the first `stat` of each of fio's writers on a shared file made the other writers write back and hand their tokens around before a byte was written (0.5–0.6 s per node). `st_blocks` is the writer's allocated count, so it leaves out blocks the writer has not written back yet.

### 9.3 Protocol

All token messages use the kernel RPC framing (§13.2). Each request carries the file system id in a critical extension and is routed to the node serving that key's partition (or the file system manager for file-system-wide keys, §9.7).

```
Requester R            Token server              Holders H1..Hk
  │ TokAcquire(keys) ────►│
  │◄──── Granted          │        (no conflict)
  │
  │◄──── Busy(holders,    │        (conflict)
  │       ticket)         │
  │ TokRevoke ─────────────────────────────────►│ (in parallel)
  │◄─────────────────────────── TokRevokeReply  │
  │ TokAcquire(keys, revoke replies) ─►│
  │◄──── Granted          │        (replies match the table)
```

- The requester fans out the revokes, so the server's work is constant per acquire.
- Every grant has a sequence number from a counter per file system on its server, anchored at `(epoch << 40)` whenever the view or role map advances (feature level 10, §18.4) so sequence numbers grow strictly even when a partition moves to another manager while a key has no holders. The server applies a revoke reply only if it names the holder's current grant; else it answers `Busy` again.
- A holder answers a revoke at the round's ticket, the last grant seq when the round began, with the mode it keeps (`NOTHING_HELD` if it holds nothing and has no request in flight). It then refuses every grant of the key up to that ticket still on its way (its request timed out, or the reply is late), so the server applies the answer to the holder's entry if that entry is the grant it names or any grant up to the ticket. Without the ticket rule, a holder whose upgrade timed out was left in the table with a mode it never had, and every request for the key was answered `Busy` for good.
- A relinquish (a token given back unasked: reclaim, §9.5; freed record units, §9.8; unmount; extras of a request that timed out) names the grant it gives back by its seq (`EXT_GIVEN_SEQS`). The server drops the node's entry only if it is that grant or an older one. Operations of one node that miss the same token each ask for it, so the server may have granted a second request before it reads the relinquish of the first grant, and the node installs the second grant all the same: dropping its entry would let another node take a conflicting token. An entry kept for a grant the node never installs goes with the next revoke, which the node answers `NL`.
- The requester names the node each revoke reply came from (the non-critical `REPLIERS` extension), and the server applies a reply to that node's entry only. A reply from a holder that held nothing names no grant, so matching by seq and ticket alone could take it for another holder's whose own revoke failed (a node being expelled refuses revokes): that holder was dropped from the table while it kept its `XW`, and another node was granted the key too (the likely cause of the directory entries lost in chaos run c10). A request without the extension (a node not yet upgraded) is still matched by seq and ticket, a reply going to the one holder it can be, or to none.
- A client remembers the sequence numbers of grants it gave up, the highest per key, and ignores a late grant reply that is not newer; installing it would make the node use cached blocks that others have changed since. Rounds of one key overlap, so a revoke can be answered at a ticket older than one answered before; lowering the remembered seq then let a grant the server counted given up be installed after all. The client remembers the last 16384 keys given up, the least recently given up forgotten first: a busy key (a shared directory, given up every few milliseconds) must stay remembered by its latest give-up, not drop out for its first one.
- `tests/tokmodel.rs` runs the protocol against a model: three nodes with several threads, every message delivered in random order, grants installed late, some revokes failing, whole and range keys; after every step no two nodes hold a key (a byte of a range key) in conflicting modes. Both bugs above were found by it.
- **Writer first.** While an `XW` requester waits for revokes, other nodes asking for the key are told to retry (`Recovering`); after 64 turned-away requests the waiter gives way. Without this, readers that just gave the key up take it straight back. The key's holders are not turned away in the writer's first round: a holder asking again may be granted before the writer's retry is back, and the writer then revokes once more. Turning them away in every round (to save that round) cost more than the round: with the event-driven waits below, creates and unlinks in a directory three nodes share fell by a third and three quarters, writes to one shared file by 40% (`bench.sh tess3`, medians of six runs). From the writer's second round on, a holder asking again waits its turn like any other node: granted in every round, a reader that asks again within a millisecond of its revoke held the key once more each time the writer came back, and one `XW` acquire of the inode file's object token took 731 to 4,390 revokes of another node's reads; two of three nodes then created files at half the third's rate. With the rule, 6 to 13 revokes per run, and the three nodes within 20% of each other. `Flock` and `Open` are exempt. A reader revoking a writer gets the same turn, against requests that conflict with `RO` only (other readers go on): a metanode creating in a shared directory, which takes the directory's record unit `XW` for every create, took it back from a node revalidating the directory (it reads the record `RO`) ten rounds in a row, one `HOLD_MS` hand-off each, and the reader's lookup and the metanode's own creates waited 0.6 s.
- **Revoke deadline.** A revoke whose holder stays silent for 45 seconds, or that is not answered within 150 seconds, fails the acquire (the caller retries) and the `(holder, fs_id)` pair is reported to `tesserad`. To avoid amplifying a single stuck mount into a node-wide outage, `tesserad` first asks the holder's daemon to withdraw only that file system (`WITHDRAW_FS`, §15.5): the holder stops I/O on that mount alone, its other file systems and NSD servers stay `up` without triggering disk repair, and the FSM replays only that mount's journal. If the holder does not clear the revoke within a 15-second grace period in the same view epoch, `tesserad` escalates to declaring the holder node failed (§14.3). A holder still working on a revoke says so every 10 seconds (`TokRevokeBusy`, to the requester that sent it; only that holder's notices count): a commit or checkpoint may wait on its disks well past 45 seconds (in release13 a checkpoint's flush waited behind a saturated pool), and a node that is slow is not one that stopped answering. A requester's acquire call waits 170 seconds, past that limit, before the module cancels it (other calls: 60 seconds). A node of an older build neither sends the notices nor heeds them (it answers `Proto`), and keeps the 45-second deadline. The report holds for the membership epoch it was made in: `tesserad` acts only while the configuration is still at that epoch, so a rejoined incarnation is never expelled for its predecessor's miss. At 20 seconds the holder logs what the revoke is doing (queued, waiting for `meta_rwsem` or the token's users, committing, checkpointing, writing back, answering) and the stack of its worker; a wait for `meta_rwsem` or for pins also names the operations holding them.
- **A revoke never waits for an inode being freed.** Its clean-up after the token is given up (a directory's dentries, cached ACLs), the page-cache invalidation of a range grant and a stat probe (`ATTR`, §9.9) find the VFS inode with an RCU lookup that skips inodes being set up or freed (`tess_icached`), not `ilookup5`, which sleeps until a freeing inode is gone. The freeing (an `rm`'s eviction) writes the file's dirty pages back, and that writeback can wait for the very token the revoke is giving up: in soak22 a node's revoke of a file's `InodeObj` waited on the inode its own `rm` was evicting, whose writeback waited for that token, and the revoke timed out every 20 seconds until repair failed. An inode being freed has nothing to clean: its pages and cached names go with it.
- A node asking its own token server loops the request back without a socket.
- **Read-token piggybacking.** A cold `InodeRec(RO)` fetch piggybacks in `TokAcquire.extras` unheld `InodeRec(RO)` units of entries in the active directory (plus subdirectory `InodeObj(RO)` keys) and adjacent allocated `InodeRec(RO)` units in the same 64 KiB inode-file block that map to the same token partition manager. A cold read-only `Open(RO)` fetch piggybacks that file's `Range(RO, FULL)` plus sibling regular files' `Open(RO)` and `Range(RO, FULL)` keys from the parent directory's cached entries on the same partition manager; the server grants every uncontended extra in the same reply with zero revocations.

### 9.4 Holder side of a revoke

On `TokRevoke` a holder:

1. Waits until the operations using the key on this node finish (they pin it) and, for a metadata key it gives up, until no read asked for under the key is queued or running: it runs the queued ones itself and waits for those running with `meta_rwsem` dropped (§9.5). A unit in the cache implies its token (in GPFS, possession of a buffer implies the token, and a token is relinquished only after the locks held under it are released, which may wait for I/O). A read that ended after the token went would install a unit no token covers; it would still be cached, unchanged, when the token came back after another node's changes.
2. For metadata keys given up from `XW`: commits its journal and writes a checkpoint, unless no unit the key covers is dirty or in the replay (§8.2 rule 5).
3. For `Range`: writes back the file's dirty pages in the bytes given up, and its size and mtime, at once: not by inode writeback, which waits for a writeback of the file already under way (the holder's other bytes, maybe hundreds of MiB).
4. Drops what the new mode does not let it keep: cached metadata units read under the key; for `Range`, the file's page cache (unmapping mmaps).
5. Replies with the mode it keeps.

Revokes run on their own workqueues so they are never stuck behind application I/O: revokes of a file's `Range`, which wait for its writeback, apart from those of metadata tokens, which writeback may need itself (§11.10). Revokes of one key (several requesters asking at once) are handled one after the other, each starting from the mode the one before left: handled at once, all would start from the same mode, and one keeping `RO` that ends after one giving the key up would have the cache trust `RO` with nothing held, missing the next writer's changes. A pinned `Flock` or `Open` token is kept: the reply says so and the requester gets `Busy`. Metadata revoke orchestration (missed-copy drain, in-flight commit wait, fast per-key checkpoint vs. unlocked commit vs. full revoke sync, allocation-region reporting, read draining, end-revoke retry fallback, and cache invalidation flags) runs as a pure state machine (`MetaRevokeSm`) in `tess-core`, leaving the kernel C glue (`kernel/vfs/tok.c`) to execute only sleep/wake and I/O actions.

### 9.5 Pins, order and batching

- Foreground operations run in the Rust core under the shared `meta_rwsem` read lock (`&Fs`), while structural, recovery and administration paths take the `meta_rwsem` write lock (`&mut Fs`). An operation that needs a token it doesn't hold fails with `NeedTok` naming the key; the C side drops `meta_rwsem`, acquires the token, and runs the operation again from the start, nothing having been applied. Before mutating on a cold cache, `create` and `rename` probe all known independent metadata dependencies (`INODE_FILE`, `INO_ALLOC`, `QUOTA`, parent/target directory inodes and directory blocks) into the I/O queue in a single `Need` round rather than failing one read at a time, keeping cold `create` and `rename` p99 retries at or below 3. Each mount records per-operation retry counts in a six-bucket histogram (`0`, `1`, `2`, `3`, `4..7`, `8+`, exported as `tessera_op_retries_bucket`).
- **Metadata reads without `meta_rwsem`.** An operation that needs metadata blocks not in the cache fails with `Need` and queues their reads; foreground lookups, `getattr`, `readdir`, `readlink`, `getxattr`, `llseek`, `fiemap`, `statfs`, NFS export lookups, and namespace mutations (`create`, `symlink`, `link`, `unlink`, `rename`) run those reads with `meta_rwsem` dropped, as they drop it to acquire a token, so other operations of the mount go on while the disks answer. Each read carries the units it fills (`Fs::read_begin`); back under `meta_rwsem` it is installed only if none of them changed while it ran (`Fs::read_end`): written by this node, dropped with its token (another node may have changed it since), freed, moved, or the cache dropped. A read overtaken that way is dropped, and the operation's next round reads synchronously under `meta_rwsem`, so it always gets on. A bad copy is rewritten from what a read found (§12.3) only when that read was installed. A directory's metanode serving another node's unlink or rename keeps its check of the name and the change in one hold of `meta_rwsem`; commits, revokes, mounts and jobs read under it as before.
- **Reads keep their token.** A metadata key under which a read was asked for and has not ended (wanted by an operation, queued, or running with `meta_rwsem` dropped) is not given up: a revoke waits for the read (§9.4), and a voluntary give-up (record units freed whole, §9.8; borrowed read tokens) leaves the key for a later round. Dropping the clean cache keeps the keys of the reads still queued. Prefetch asks for no read under a key being revoked.
- The keys an operation acquired stay pinned until it ends, so a revoke waits for it. Pins are taken in key order; a key that sorts before one already pinned makes the operation release the later ones and take them again in order, so pins never form a cycle between nodes. No operation keeps a `Range` pin (or `inode_lock`) while waiting for the orphan reaper (§10.4): the reaper acquires `Range` tokens in `XW` on queued orphans, so holding one file's `Range` pin across a reap flush would invert `Range` order across nodes.
- **Hold window.** A token that comes back to a node that recently gave it up is kept for 50 ms before a revoke proceeds (forced after 100 ms), so nodes working in one shared directory do a batch of operations per hand-off instead of one. The hold lasts only while the batch does: a held token nobody on the node has pinned for 5 ms (`HOLD_IDLE_MS`, measured from when the waiting revoke last saw it in use) goes at once. Without that, a node that took a shared directory's record unit for one lookup kept every other node's create in that directory waiting the whole 50 ms (several such stalls at the start of each shared-directory phase; with the idle rule the median stall total per 1,000 creates fell from 75 ms to 12 ms and the rate rose by a quarter). A file's range and object tokens keep the whole 50 ms: a writer leaves them unpinned between its 1 MiB writes for longer than 5 ms, and with the idle rule on them a shared file's ranges went back and forth mid-batch (two-copy shared-file write fell from 1.1–1.4× CephFS to 0.71×). Only keys of user files and directories and inode record units are held. All token-handoff, revoke-wait, reap, directory-shipping, and RPC retry millisecond constants live in `tess-core::timing::TimingPolicy` and are exported to the kernel C glue via `tess_timing_policy`, so no scheduling or retry millisecond policy constants are hardcoded in C.
- **Prefetch.** An acquire may carry up to 63 extra keys routed to the same token server shard, which the server grants only if nobody holds them in a conflicting mode, never revoking for them. A request for an inode record unit carries the record units, `Open`, `InodeObj` and `Range` keys of the next free inodes in that unit's own allocation region (which share its 32-inode stripe, §9.7), so multi-region create spreading still batches tokens and coalesces `InodeRec` reads; an unlink's `Range` acquire carries the file's `InodeObj` and `Open`. Local new-inode open prefetch filters already-held keys per token bucket without acquiring the global token table write lock.
- **Lookups read.** A lookup takes the directory's keys in `RO`, also for a name about to be created. Taking `XW` at once (to save the create's upgrade) halved creates and unlinks in a directory three nodes share: the nodes' lookups no longer ran side by side, and each handoff revoked a writer, which commits first.
- **Waits.** An operation finding its token being revoked sleeps until a token event on the mount (a pin dropped, a revoke ended) or 1 ms; a revoke waiting for pins sleeps the same way, and queues for `meta_rwsem` instead of polling it (polled, it lost to busy operations for hundreds of milliseconds).
- **Token cache cap, LRU and shrinker.** Tokens stay cached after `close()` up to the per-mount cap `max_tokens` (module parameter, GPFS `maxFilesToCache`; `0` auto-sizes `clamp(totalram / 32 KiB, 16384, 2097152)`, ~131,072 keys on a 4 GiB node). Each local token bucket stamps keys with a monotonic LRU tick on grant, pin and touch, and `evict_inode` records evicted user inodes as high-priority reclaim candidates. The record is made some time after the eviction, so it is dropped if an inode of that number is cached again by then (its dirty pages need the `Range` token), and pinning a token takes it off the record. When cached tokens exceed the soft limit (`7/8` of `max_tokens`) or the kernel shrinker (`tessera-tok`) signals memory pressure, a background work item sheds unpinned, non-revoking user-scope keys down to `3/4` of `max_tokens` via the existing `TokRelinquish` path — preferring evicted inodes first (including their `Range`/`Open`/`Flock` keys once VFS has truncated and cleared the inode), then oldest LRU metadata keys (`InodeObj`, `InodeRec`, `DirBlock`, `DirName`, `Xattr`). A pass holds the locks every operation of the mount needs, so its cost does not depend on how many tokens are cached: it looks at the next 2,048 tokens from where the last pass stopped (a clock hand per bucket), relinquishes at most 128 of them, the least recently used first, invalidates relinquished `InodeRec` units and `InodeObj` inodes per key (without bumping global generation counters for unrelated cached inodes), and queues the next pass. Dirty `XW` keys waiting on the journal are committed and checkpointed at most once per turn through the tokens, with both commit and checkpoint disk I/O running outside `meta_rwsem` (`Fs::sync_begin` and `Fs::checkpoint_begin`). Background shedding of freed record units after orphan reaping is coalesced via delayed work and invalidates only the shed units. `Range` and `Open` keys stay while their inode is cached, so a node that caches more inodes than the cap has room for cannot reach the target: after a turn that freed less than 1/64 of the cached tokens, reclaim pauses (1 s, doubled for each such turn in a row up to 64 s) and takes only evicted inodes' keys meanwhile. The cap bounds the tokens that can be given up; those of cached inodes are bounded by the kernel's inode cache.

### 9.6 The barrier token

`FsGlobal{1}` is held `RO` by every operation. A node that changes the file system as a whole (adds or removes a disk, changes a disk's status, writes the descriptor, takes or deletes a snapshot, or repairs/moves system files such as the disk, pool, snapshot, journal and allocation tables) takes it in `XW`: every other node commits, checkpoints and stops until the change is done; when they get it back they re-read the disk, pool and snapshot tables and the descriptor. Routine maintenance on user inodes (metadata scrub, metadata copy changes, metadata disk emptying, and metadata repair) and non-root `INODE_FILE` blocks uses per-inode tokens instead of the barrier, so cluster-wide pauses remain constant and independent of inode count. Each barrier `XW` acquisition is counted by `tessera_barrier_xw_total`. In GPFS the file system manager serialises whole-file-system structural changes.

### 9.7 File system manager and token partitions

- **Manager pool.** Nodes carry an optional `manager` flag (`tess node add/set --manager`, GPFS `mmchnode --manager`; independent of `--quorum`, enabled on the initial node created by `tess cluster create`). For each file system, the active token manager pool is the sorted list of online `manager` nodes; if none is online, it falls back to online `quorum` nodes, then to the lowest-id online node.
- **File system manager (FSM).** Each file system names one `token_server` as its FSM (`tess fs set-manager`, GPFS `mmchmgr`). When the FSM's node fails, the lowest-id node in the active manager pool takes over and keeps the role (sticky failover, as in GPFS, without automatic failback when the old node returns). The FSM serves `FsGlobal`, `AllocRegion`, `InoRegion` and `Quota` keys, hosts `AllocMgr` (§10.7), and is the sole node that replays failed or withdrawn nodes' journals (§15.1, §15.5).
- **Token partitions.** At feature level 10 (§18.4), inode, directory, byte-range, open, flock and xattr keys, together with POSIX byte-range locks (`Plock`, §11.9), are split into 64 virtual partitions (`0..64`). An inode key maps to `stripe = ino >> 5` (`unit >> 4` for `InodeRec{unit}`, matching two 1 KiB inodes per 2 KiB subblock), hashed into `0..64`: every key and POSIX lock of one file lands on the same partition, and 32 consecutive inodes stay together for prefetch batches. Partition `p` of file system `fs_id` is assigned to the node in the active manager pool maximizing a deterministic SplitMix64 Rendezvous (HRW) score over `(fs_id, p, node)`, so adding or losing one of `k` managers moves only `~1/k` of the partitions.
- **Soft state and intra-node sharding.** Each manager node stores its served partitions in 64 independent partition shards plus one FSM coordinator shard, each with its own mutex: concurrent acquires, relinquishes, revokes and POSIX lock requests on different partitions execute in parallel across cores without sharing a node-wide transport lock. Each shard keeps, per key in its partition, the holders with their modes and grant sequence numbers, the waiting writer, and the POSIX lock table for inodes in its partition. State is rebuilt per partition mask from member reports (§15.2). Unmount groups relinquished keys by their current shard in batches of up to 1,024 keys.

### 9.8 Directory metanodes

A directory several nodes change at once would otherwise hand its `InodeObj` token (every directory block) from node to node, each handoff a commit, a checkpoint and a re-read; with two copies that is tens of milliseconds per handoff, and creates in a directory three nodes share ran at 0.4 times CephFS's rate. As in GPFS, the node holding a directory's token is its **metanode**, and other nodes ship their namespace operations in it there instead of taking the token.

- **Who ships.** A lookup, create, mkdir, mknod, symlink, link, unlink, rmdir or rename within one directory that does not find the directory's token held here asks the token server with the `SHIP` flag. If exactly one other node holds the key, the server answers `NotMetanode` naming it, revokes nothing and does not make the requester the key's waiting writer; with two or more holders, or none, the acquire goes on as any other. A rename between two directories, and every operation on a snapshot, runs locally.
- **The operation** (`DirOp`, service DIR, §13.4) carries the directory, names, mode, umask, owner, link target or inode, and the time; the metanode runs it with the same code as its own operations, on its own workqueue (not a revoke one: an operation may wait for tokens whose revoke must run; an orphan `REAP`, which waits until other nodes have written the file back, runs on yet another, as their writeback sends operations here, §11.10), taking whatever metadata tokens it needs (the new inode's or victim's record, never a file's `Range` token, which is taken only when the orphan is reaped, §10.4). The reply carries the attributes of the inode, the directory and a rename's victim, so the requester instantiates its dentry and inode without reading them. A file left without links is freed by the requester, as after its own unlink: its eviction there queues it for the background reaper (§10.4), which takes the file's tokens it mostly holds already and changes its own inode regions' maps. A node with the file open (its `Open` token pinned) keeps it, and its last close frees it. (Freed by the metanode instead, every file of another node took that node's `Range`, `Open`, `InodeObj` and `InodeRec` tokens in a serial reaper; the requesters' `sync`, which waits for the reaper, stalled for 10–25 s per 5,000 files with two copies. Older metanodes still free it and set `FREED` in the reply, and the requester then leaves it.)
- **Inodes** the metanode creates for a node come from that node's inode regions, in record units of that node's files only (§10.1), as if it had made them itself. Taken from the metanode's region in arrival order, every node's files shared its inode map block and, two to a record unit, their `InodeRec` tokens: each unlink (which marks the inode an orphan in the map) and each free of the orphan reaper took the map block's `InoAlloc` token from the node doing the same for its own files, and each stat or unlink took a record unit's token from the node working on its other file. In the shared-directory benchmark with two copies, where each handoff is a commit, a checkpoint and a disk flush, the unlink phase and the `sync` after it stalled for 30–50 s, with over 3,000 `InoAlloc` revokes in one run.
- **Tokens of shipped creates.** While a shipped create waits for the record unit of its new inode, the metanode prefetches the units of the requester's next inodes (`Fs::next_inode_keys` follows the slot of the last create), not its own: one token round trip per batch instead of one per create. The requester's first open of a file created for it asks for the file's `Open` token with, as extras, the open, object and range keys of that file and of the inode numbers after it (`tess_fs_tok_prefetch_shipped`): the metanode hands them out in order from the requester's regions, so the next creates, their stat and their unlink find their keys held. Extras are granted only where free, so a wrong guess costs nothing. Prefetch takes free keys only, so a node gives back the `InodeRec` tokens of units whose every record it freed (`Fs::free_inode` notes them; the reaper's batch queues `tess_shed_work`, which relinquishes those clean and in no replay of its journal, and commits and checkpoints once for the others, as a revoke to `NL` would for each). Kept, a requester that had made and removed files of its own revoked them one at a time to the metanode now making its files there: 500 revokes for 1,000 shipped creates after the benchmark's per-node phase. The metanode gives back likewise the units of the inodes it unlinked for another node, which frees them (`Fs::give_back` from `serve_free`), when that node's syncfs sends its `COMMIT` (`tess_shed` after the commit, one checkpoint for them all); syncfs sends its `COMMIT`s before it runs its reap queue. Kept, the requester's reap revoked them from the metanode one at a time, each a commit and checkpoint there: 500 per 1,000 shipped unlinks, 0.5 s of the 1.3 s each remote node's unlink phase took. Given back, the units were then fetched one round trip per free by the requester's reaper (991 per 2,000 files, 0.8–1.0 s of its `sync`): before a batch, the reaper asks for the units of its orphans it does not hold `XW` together, one as the token and up to 63 as extras, granted where free (`reap_fetch_units`).
- **Shipped unlinks.** Before an unlink or rmdir ships, the requester gives up the record unit of the inode removed (`tess_fs_tok_give_rec`), as a revoke to `NL` would: the metanode needs it to change the link count, and found it held by the requester (which read the inode to look it up), revoking it once per unlink (0.22 ms of 0.87 ms per remote unlink). It goes only when that needs no commit first (`Fs::revoke_needs_commit`), unpinned, and, held `RO`, with no token request of the mount on its way (an upgrade could otherwise be granted after the relinquish); otherwise the metanode revokes it as before.
- **Local unlinks.** When an unlink or rmdir running locally does not hold the victim's `InodeRec` token in `XW`, it collects up to 16 distinct `InodeRec` units not yet held in `XW` from the directory's cached blocks (starting with the victim's unit) and fetches them in parallel on `job_wq` before running the removal, overlapping any read-token revocations across the directory's entries in a single round trip rather than one per file.
- **Running a shipped create** costs the metanode one metadata session: it creates the name directly (an `O_CREAT` open that meets `EEXIST` looks the name up then), and takes the directory's SGID bit and default ACL from its cached VFS inode, as a create of its own does, reading it only when not cached.
- **Dentries** made from a reply are marked shipped; they are looked up again (shipped as well) each time they are used, since no token covers them here. When the requester holds the token on the inode's record, such a lookup asks for the inode number only (`NAME`) and the requester reads the generation under that token; otherwise the metanode reads the record and returns the attributes (it often holds the token: it made the file), and the requester takes no token. A metanode reading the record took that token from its holder, often the requester itself: a node whose directory the parent's metanode had made (shipped `mkdir`) revalidated it through the metanode on every create there, each lookup moved the directory inode's record to the metanode in `RO`, and the next create waited for it back in `XW` (about 110 ms a create, for the first second of a per-node benchmark, until the metanode went idle). The other way round, a requester reading the record of a file the metanode made for it took the token the metanode needs in `XW` for the shipped unlink that follows: each unlink of a shared directory waited out the holder's hold time (about 18 unlinks a second). The metanode running a shipped unlink, rmdir or rename checks that the name still names the inode the requester saw by its number alone as well: reading the record there took its token in `RO` from the requester, only for the unlink to take it again in `XW`.
- **Durability.** A shipped operation is in the metanode's journal, committed with its next commit. The requester remembers the nodes it shipped to since its last fsync; an fsync, a `syncfs` or an operation in a `DIRSYNC` directory sends each a `COMMIT` and waits for it (one at a time per node). A metanode that fails before committing loses those operations as it loses its own.
- **Going back.** A node that is no longer the metanode answers `NOT_METANODE`, and the requester asks the token server again; after three failed attempts the operation runs locally. A metanode that has not changed the directory in the last second, neither itself (its own lookups do not count) nor for a node other than the requester, says so (`IDLE`); when it has answered `IDLE` to every operation the requester shipped for a second, the requester's next operation takes the token (revoking it) instead of shipping: a node working alone in a directory gets it back, and nodes that only look names up share it in `RO`. The first `IDLE` alone is no sign: at the start of a phase that every node runs at once (the benchmark's unlink after its stat), the first node to ship finds the metanode idle only because the metanode's own operations and the third node's have not started yet. Taken on it, the directory moved to that node in two runs of three; the other two nodes then shipped to it, the old metanode's own unlinks among them, and the three nodes' unlinks made 1,900–2,500/s together instead of 4,400. An `IDLE` answer to a lookup lets only the requester's lookups take the token, in `RO`; its changes go on shipping. Taken as a licence to change, it outlived what it said: in the shared-directory benchmark the metanode, only stat-ing itself, told both other nodes `IDLE` during the stat phase, all three came to hold the directory in `RO`, and at the unlink phase each node's first unlink took it in `XW` from the others; the two handed it round, each handoff waiting out the holder's hold time, instead of shipping to the first one to hold it, in three runs of five (all three nodes' unlinks then fell from 3,400 and 700–1,250/s to 300–800/s). A change finding it shared in `RO` asks the token server, and the first to get `XW` becomes the metanode the others then ship to. A requester that shipped a change in the last second takes it with its next change, not with a lookup (an unlink's lookup of the name, say): taking the directory in `RO` would not make it the metanode, only take `XW` from the node still running its shipped changes, which then wait for the directory again. In the shared-directory benchmark that lookup takeover left unlink loops waiting on each other's revokes for tens of seconds. While two other nodes ship changes, the metanode stays: moving it would only have the other node ship to the new one, at the cost of the revokes of the move. A holder whose `InodeObj` token is only in `RO` when a shipped change arrives, with no local `XW` change in the last second and no other node shipping changes, was a passive reader rather than an active writer metanode and answers `RO_IDLE` alongside `IDLE`; the requester takes the token on its next change at once instead of waiting out the one-second window (which a tree of small directories never reaches in any single directory). A directory an `XW` metanode has no record of yet (a new one, or one whose record aged out) counts as used just now, so a change shipped in before the metanode's own first operation there is not told `IDLE`: with no record taken as idle, a node shipping into a just-made directory took it from its maker at the start of the run, and in the shared-directory benchmark one node then created its files locally against the token while the other shipped to the maker, at under half the rate (0.7 ms more per create), in about one run of two. A directory a metanode made for another node (a shipped `mkdir`) is idle for its maker, at once, until another node uses it (the metanode notes whom it made it for): the maker's first operation in it ships, is told `IDLE`, and the next takes the token, as if it had made it itself (in GPFS the requester creates the inode). Waiting a second for `IDLE` kept a node's own new directory with the parent's metanode for its first 1,000–1,500 creates, at a fifth of the local rate. Taking it unasked with the first change took it from under the nodes already working in it when the new directory was one they all share (the benchmark's shared directory, made by one node and used at once by all three): for its first few hundred milliseconds two nodes created in it directly, handing the directory and their inode records back and forth. A decision to take the token stands until this node holds it in `XW`: one `open(O_CREAT)` asks where to run three times (the create, its lookup of the name, the create again) before its first token request, and a take used up by the first ask sent the lookup and the create to the metanode, whose token the node then held in no mode, and so every create for a second after (2,500 of a node's 5,000 in the per-node benchmark with two copies, which then made 1,300 creates/s on the nodes not the parent's metanode against 3,650 on it).
- **Failures and exactly-once retries.** Each mutating shipped operation (`CREATE`, `SYMLINK`, `LINK`, `UNLINK`, `RMDIR`, `RENAME`) carries a unique `(req_node, req_inc, req_seq)` identifier and a `retry` flag in `EXT_DIROP_REQ`. The metanode records the operation's outcome `(req_node, req_inc, req_seq, dir, err, flags, ino, other_ino)` in its log slot's fixed-size idempotency ring (a `BlockType::DirDedup` block at `log + MISSED_BLOCKS` of `JOURNAL_BASE + slot`, capped at 256 entries and written in the same journal commit group as the directory mutation). An operation whose metanode fails or is cut off before answering is retried with the same `(req_node, req_inc, req_seq)` and `retry = 1` to the directory's next holder (after the failed node's journal is replayed, §15.2) or locally; on retry, the executor checks its own dedup ring and the log slots' persisted dedup blocks first and returns the recorded outcome if found, preserving cluster-wide atomic `O_EXCL` create and `unlink` across metanode failover. A metanode that fails after answering and before committing loses the operation, as it loses its own. For each operation shipped and not committed yet the requester remembers what it left (this name now names that inode, or no longer names it; up to 1,024 per metanode). When a `COMMIT` gets no answer for 10 seconds, the requester looks those names up itself under the directory tokens: taking them makes a live metanode commit and checkpoint (its revoke), or waits until a failed one is expelled and its journal replayed, so what it finds is on disk. The fsync succeeds if every outcome is there and fails with `EIO` (once, logging the name) if one was lost or more were shipped than remembered. A requester that fails loses nothing it was told had been committed.
- **Batched forwarding (`DirOpBatch`, `DIR/2`).** When multiple threads on a remote node concurrently mutate the same directory while a shipped call to its metanode is already in flight, the requester coalesces the waiting operations for `(metanode, dir)` into a single `DirOpBatch` RPC (up to 32 operations, each carrying its own `(req_node, req_inc, req_seq, req_retry)` idempotency tag). A single uncontended thread sends immediately with no batching delay. The metanode executes the batch sequentially under the directory's `InodeObj` token, records each operation's `DirDedup` entry, amortizes dentry invalidation and journal commit work across the batch, and returns all outcomes in one `DirOpBatchReply`. Because one metanode still serializes mutations to a single directory, single-directory throughput is bounded by one node's metanode rate; workloads that need cluster-wide namespace scaling spread files across multiple directories or key prefixes.
- **Feature level 3.** Nodes ship only once the cluster's committed feature level is 3 (`tess upgrade commit`, §18.4), when every node serves DIR; until then the `SHIP` flag is not sent.

### 9.9 File metanodes

Nodes writing different byte ranges of one file hold its `Range` token in `XW` on their own bytes (§9.2), but mapping their blocks changes the file's block map and inode record, under its `InodeObj` and `InodeRec` tokens: each writeback group of one node took them from the other writers, each handoff a commit, a checkpoint and the holder's hold time (§9.3). In the three-node shared-file benchmark the writers spent most of their time handing the block map round, at 0.75 times CephFS's rate. As in GPFS, the node holding the file's `InodeObj` token is its **metanode**: the other writers ask it to map their blocks and write the data themselves.

- **Who ships.** A writeback group (§8.2, up to 256 whole blocks) that does not find the file's `InodeObj` token held here asks the token server with `SHIP` (as a directory operation does, §9.8). Named a single other holder, it sends `FMAP` (service DIR) for the group's blocks; otherwise it takes the token and maps here.
- **`FMAP`.** The metanode maps the blocks as its own writeback would (`Fs::map_whole_range_for_other`), from its allocation regions, commits before answering if it allocated (the writer writes the new blocks at once), and returns every block's location and copies and whether it is still unwritten. It journals no write intents: they belong in the journal of the node whose writes they cover, which closes them after its writes (§12.4a). The writer journals them (`Fs::note_write_intents`, for blocks with copies it overwrites in place) and begins its write epoch before the writes go out, as for blocks it mapped itself. Recovery of a failed writer reconciles them by its `Range` token, as for its own blocks.
- **Groups map in parallel.** With file shipping on, each writeback group is mapped from a writeback worker, not inline in `writepages`, so the `FMAP`s of one writeback reach the metanode together and its commit covers the groups that arrived during the one before. Inline, every group waited for its own commit in turn (traced at ~0.4–0.6 s per group on a three-node shared-file write). The groups' blocks count as in flight, so `writepages` and `fsync` still wait for all of them.
- **`FWRITTEN`.** New blocks stay unwritten (a hole to readers) until their data is on disk: when a group's writes are done, the writer flushes its disks (the metanode's commit flushes only the metanode's writes) and asks the metanode to clear the unwritten flags.
- **`FSIZE`.** The inode writeback of a file whose blocks the metanode mapped publishes size, mtime and ctime there (only growing, as everywhere, §9.2), so the inode record stays with the metanode too; the reply carries the block count. An fsync sends it with `SYNC`: the metanode commits before answering, which makes the cleared unwritten flags and the size durable together.
- **Going back.** A node that no longer holds the token answers `NOT_METANODE`: an `FMAP` is then mapped here (taking the token), and an `FWRITTEN` or `FSIZE` runs here; the node writes size and times locally from then on. A metanode giving its token up commits first (§9.4), so what it did for the writer is on disk. A metanode that fails before committing loses the allocations and flags of answered `FMAP`s and `FWRITTEN`s: the writes they covered are not acknowledged, since an fsync's `FSIZE` commits them first, and the writer's fsync fails with `EIO` if its `FSIZE` cannot reach a live metanode.
- **Feature level 5.** Writers ship only once the cluster's committed feature level is 5, when every node serves `FMAP`, `FWRITTEN` and `FSIZE`.

---

## 10. Space Allocation

### 10.1 Regions

- A node allocates blocks only from regions whose `AllocRegion` token it holds in `XW`. It starts from a region derived from its node id and moves on when one is full, so nodes allocate from different regions and rarely conflict.
- Owning a region means the node caches its segments, changes them in memory, journals them in its own commits and writes them home with its commits.
- Inodes are allocated the same way from `InoRegion` blocks of the inode allocation map, searching from the last unit taken there; a full region is skipped by its header count. An inode a directory metanode creates for another node (§9.8) comes from that node's regions, in its order (regions `r` with `r % nodes` equal to the node's position first), as if the node had made it itself. Inodes go by record unit (the two inodes of an `InodeRec` subblock, §9.1): each node the inodes are for gets the rest of the unit it was last given, else a unit with no inode in use. One unit thus holds one node's files only: a node stat-ing or unlinking its file never takes the record token from a node working on the other file of the unit. Only a region without a wholly free unit gives any free inode, so a freed inode whose unit-mate is still used is reused once the fresh units run out (from the start of the region after a mount). When metadata space in `system` is low, or when growing the inode file fails with `ENOSPC`, the allocator acts as an inode segment manager (GPFS `--inode-segment-mgr`): before taking an unmapped inode that would allocate new inode-file blocks, it walks already-mapped blocks of the inode file across regions (whole free record units first, then any free inode), reusing preallocated inode segments without new physical metadata blocks.
- Each node counts free space from the maps at mount, and again when the disks that take new blocks change (a disk added, emptied or removed), and keeps it up to date with its own allocations and frees. This count only seeds the allocation manager (§10.7) and stands in until the manager knows every region. It is not counted again on every return of the barrier token: a repair takes the barrier every few seconds, and recounting read every allocation map block each time.

### 10.2 Placement

- **Data.** Logical block `L` of a file goes to the `(s0 + L) mod k`-th ready disk of the file's pool, where `s0` is chosen per file at creation (round robin). Copies 2 and 3 go to disks of failure groups none of the earlier copies is in, starting after the previous copy's disk (§12.2). Down disks get nothing new. A subblock fragment (`1..31` subblocks) first packs best-fit into an already partially allocated block of the region on each target disk (`sub_hint`), carving from a fresh whole block only when no partially used block has a large enough contiguous free subblock run; replicas of one `BlockPtr` pick independent subblock offsets on their respective disks.
- **Metadata** (inode file, directories, indirect blocks, system files) follows the same rules on the `system` pool's metadata disks, always in whole blocks.

### 10.3 Freeing

- Truncate, unlink and hole punching free blocks and subblock fragments in bounded steps (1,024 data blocks per transaction), so no transaction outgrows the journal.
- Freed subblocks are tracked per `(disk, block)` as a 32-bit quarantine bitmask until the commit that freed them is durable, so unfreed or free sibling subblocks of the same 64 KiB block remain usable while freed subblocks are never reused early; cached metadata units are dropped so no node reads a reused block through an old cache entry.
- A block or subblock fragment shared with a snapshot is not freed; it moves to the snapshot's dead list with its exact `nsub` count (§16.1).

### 10.4 Orphans

- The last unlink of a file (or `rename` over its last name, or an `O_TMPFILE` file) sets `ORPHAN` on the inode and `used-flagged` in the inode map in the same transaction. The inode map is the orphan list. An `O_TMPFILE` file publishes its size and times like a named file until `linkat` names it (an unlinked file's are not published): its `fsync` may come before the link, and a file written, `stat`ed and fsynced unnamed then linked was found empty on the other nodes.
- Every open file pins `Open{ino}` in `RO` on its node. The node that drops the last reference queues the inode for freeing; a background worker takes the file's `Range`, `InodeObj` and `Open` in `XW` (one round trip) and, if it gets `Open` without waiting, frees the file in bounded steps. The unlink (or last close) returns once the name is gone and the inode is an orphan, which is durable as any operation: freeing the blocks of an unlinked file is not on its path, as in CephFS's purge queue or XFS's inode garbage collection. The worker runs once this node's unlinks pause (1 s, the metanode's busy window, §9.8), at the latest 10 s after the first one queued or at 16,384 queued: freeing changes the inode's map block in its region, which a directory metanode unlinking this node's files (§9.8) changes too to mark each an orphan. Freed one by one as they came, or in batches every second while the unlinks went on, that block's `InoAlloc` token went back and forth every dozen files (about 400 handoffs, each a commit and a flush with two copies, per 5,000 shipped unlinks, which took 8–11 s instead of 2); once this node's unlinks pause, the metanode no longer changes it. A pause of 50 ms was too short: a shipped unlink now and then waits out a token's hold window (up to 100 ms), the reaper ran in that wait and took the block back from the metanode, whose next unlink waited for it in turn, making more such pauses. When the metanode moved to another node at the unlink phase, the other two nodes' 1,000 unlinks each took 2.6–3.1 s instead of 0.8 s, with 70–330 `InoAlloc` acquisitions of 2–5 ms per node. `statfs`, `syncfs` and unmount run the queue first, and so do `fallocate` and a write when space is low — dropping any held `Range` token pin and `inode_lock` before waiting for the reaper and re-acquiring them afterward — so the space an unlink gave back counts there without blocking a peer's `Range` revoke (XFS's `statfs` flushes its inode GC likewise); a crash leaves orphans, which the next mount frees. If another node still has it open, that node frees it at its last close: the `XW` request reached it while the file was open there, and it noted that, so its last close reads the link count again. A last close nobody asked that of reads nothing (with directory metanodes, §9.8, the new file's inode record is on the metanode, and reading it at every close made the metanode commit and checkpoint for each file another node created).
- **Freed where it was written.** A node about to free a regular file whose `InodeObj` one other node holds (typically the node that wrote it, whose allocation regions hold its blocks) sends the free to that node instead (`DirOp` `REAP`, §9.8; feature level 3). That node frees it from its own reaper code, with the tokens and allocation-map regions it mostly holds already, and answers once done; on `syncfs`, the sender also sends `COMMIT` to every node that reaped files for it so those nodes commit their journals (releasing the freed blocks from quarantine) and report the freed space to the allocation manager before `syncfs` returns. Freed by the deleting node, the frees took the writer's allocation-map tokens one region at a time while the writer allocated from them: three 2 GiB files removed from one node cut the other nodes' creates that followed by 40% (GPFS likewise sends a deallocation to the node using the region, FAST '02 §3.5). A node that cannot be reached, is not mounted, or does not know `REAP` makes the sender free the file itself; a node with the file open leaves it to its last close. A file whose `InodeObj` nobody or several nodes hold is freed where it was unlinked, and so is a file that had no blocks when its node let go of it: there is nothing to free in anyone's regions, and asking who holds it would add a token-server round trip per file (a shared directory's thousands of empty files, freed at its `syncfs`). A block count that was stale then only means freeing it locally, as before `REAP`.
- **Nothing of a freed file is written later.** Both the background reaper and mount-time orphan reclaim take `Range{ino}` in `XW` before freeing an orphan so every other node writes back and drops its cached pages. The node that frees the file may hold the token and dirty pages itself (it wrote the file and another node unlinked it, or `REAP` routed the free back to it), so once it knows the file is an orphan nobody has open, and before freeing any block or record, it drops its own cached pages of that `(ino, generation)`, waits for those in writeback, and marks the cached inode dead so it publishes no size or times any more. As defense in depth, core file-data and inode-update operations (`map`, inline reads/writes, `written`, `setattr`, write-cache logging, `trim`, `punch`, `free_inode`, and shipped `FMAP`/`FWRITTEN`/`FSIZE`) check the caller's inode generation when non-zero and return `ESTALE` on mismatch, so a stale cached inode can never read or overwrite a reused inode number. Because an old and a new in-core inode of the same number (different generations) can coexist in the kernel inode cache, `Range` revokes and newly granted ranges visit every cached inode of that number, discarding dead ones' pages without writeback and retrying page invalidation on transient busy pages.
- Each mount scans the inode maps for orphans nobody has open and frees them; this also finishes frees interrupted by a crash. Offline fsck counts orphans and frees them with `--repair`.

### 10.5 Preallocation and `fallocate`

- `fallocate` mode 0 allocates whole blocks flagged `UNWRITTEN`: reads see zeros, fiemap reports them unwritten, and the first write clears the flag in the transaction that maps the write.
- `PUNCH_HOLE` frees; `ZERO_RANGE` frees and preallocates. `COLLAPSE_RANGE` and `INSERT_RANGE` (whole blocks) move block pointers, not data, in steps of 64 blocks; each step records its progress in the inode, so a crash leaves the shift either not started or finishable by the next mount. An insert that would move a block (one preallocated past EOF) beyond the largest addressable block fails `EFBIG` before it starts.
- `SEEK_DATA`, `SEEK_HOLE` and fiemap walk the block map a subtree at a time.

### 10.6 ENOSPC

- Data blocks are allocated at writeback. To guarantee that buffered writers receive `ENOSPC` at `write()` across an entire multi-node cluster without per-write preallocation overhead, each node draws an unreserved **dirty-data budget** (counted in physical blocks, factoring in `def_repl_data`) from the file system's allocation manager (§10.7). Buffered writes skip preallocation only while the node's unreserved dirty blocks stay within its granted budget. Budget requests scale adaptively from `DIRTY_BUDGET_CHUNK` (1,024 physical blocks) by doubling up to `DIRTY_BUDGET_MAX_STEP` (16,384 physical blocks) per step (bounded by local RAM and tightest-pool headroom); once usage crosses 75% of the current grant, an asynchronous `AllocReport` pre-tops up the grant in the background (up to half of tightest-pool headroom so a single writer does not pre-hoard a tight pool away from peers) so sustained writes avoid stalling on synchronous budget refills, while active grants retain bounded headroom (`min(grant, 2 * dirty_used + DIRTY_BUDGET_CHUNK)`) across periodic reports and return to `0` once `dirty_used` drops to zero. When a write still exceeds the node's grant, the node requests a synchronous top-up share from the allocation manager; if the cluster cannot grant the requested share, the node flushes any remaining local unreserved dirty pages (outside the inode lock and `Range` token pin) before preallocating the write's holes `UNWRITTEN`, so no preallocation or direct write steals blocks promised to another dirty inode and `ENOSPC` is returned to the writer instead of failing asynchronously at writeback. Writeback (whole-block, partial-block, tail-unwritten and write-cache pieces), truncate, eviction and `syncfs` release the node's consumed dirty blocks, and periodic reports return unused or idle shares to the allocation manager.
- Metadata always has room for the operations that free space (unlink, rmdir, truncate, punch, freeing an orphan): the allocator keeps the last 64 free blocks a node counts for them. They need blocks on a full file system when a snapshot makes them copy a directory, inode or indirect block before changing it. On pool 0 (`system`), data allocations (`Use::Data(0)`) also leave a metadata reserve (`1/64` of pool 0's blocks, clamped to `256..=4096` blocks when pool 0 is large enough, and at least 64 blocks) so `dataAndMetadata` disks filled by file data never starve metadata allocations for any pool. `statfs` deducts `max(RESERVE_BLOCKS, pool0_meta_reserve)` from `f_bavail` so advertised available space matches what data writes and `fallocate` can allocate, and speculative `INODE_FILE` preallocation scales with pool 0's available metadata blocks (`clamp(free / 512, 1, 64)`).

### 10.7 Allocation manager

As in GPFS, the token server of a file system is also its allocation manager: it keeps an approximate, cluster-wide record of free blocks and used inodes. `statfs`, the `ENOSPC` reserve and dirty-data budgets (§10.6), and the choice of regions use that record, not a node's own count.

- **Reports.** Every 5 s (and eagerly when unreported segment/inode changes or disk deltas grow large, when free space is low, when a node's dirty-data budget crosses its 75% pre-top-up watermark or needs a synchronous top-up, on `syncfs`, on `COMMIT`, and before giving up `XW` on an `AllocRegion` or `InoRegion` revoke) each node sends `AllocReport` (Tok/10). Steady-state periodic and eager reports build and apply summaries under the shared `meta_rwsem` read lock (`alloc_report_quick`), acquiring exclusive `meta_rwsem` only when a full map recount is required (`recount` set after failover or disk-set change). It carries the free full blocks of each alloc map segment it changed, the used inodes of each inode region it changed (as of the transactions it applied), and an optional `EXT_DIRTY_BUDGET` TLV carrying the physical-block dirty-data budget the node requests (or `0` when idle). It also carries the segments of a region it found without a block it could take; those counts include blocks freed and not committed yet. A report holds at most 4,096 of each; the rest follows at once.
- **Dirty-data budgets.** The allocation manager tracks each node's granted unreserved dirty-data budget and caps the sum of all nodes' grants at `free_blocks - safety_margin` (where `free_blocks` is the tightest pool's known free full blocks across ready disks when complete, and `safety_margin = max(64, free_blocks / 16)`). Every granted budget is also deducted from the free-block counts advertised to other nodes in `AllocSummary` (while leaving each node's own committed space intact), so peers cannot allocate blocks already promised to another node's buffered dirty pages. Each `AllocReportReply` returns the reporter's granted physical blocks in `EXT_DIRTY_BUDGET`. When a node fails or withdraws, its dirty-data budget is reclaimed alongside its `AllocRegion` and `InoRegion` counts; when a new allocation manager takes over, surviving nodes re-report their active `dirty_used` in their next `AllocReport` so active budgets are rebuilt before new grants are issued.
- **Who may set a value.** A count is taken only while its sender holds the region's token (`AllocRegion` or `InoRegion`) in a mode other than `NL`. Nobody else can change the region then, so a late report from a node that has lost the region cannot overwrite the count of its next holder; reporting during a revoke while `XW` is still held ensures the manager records a region's final committed count before the token moves.
- **Seeds.** What the manager does not know is unknown: everything on a new manager after a view change, and the regions that a failed or withdrawn node held in `XW`, whose last changes come back through journal replay and are never reported. The summary then asks the reporter for a *seed*. The reporter sends the per-segment and per-inode-region counts it read from the maps at mount, without tokens. If it was already asked once and sent them, it counts the maps again. A seed fills only unknown values. If a seeder stays silent for 60 s, the next reporter is asked.
- **Summary and region reclamation.** The reply (`AllocSummary`, plus `EXT_ALLOC_HELD` listing `(pool, region)` pairs currently held in `XW` by other nodes) gives, for each of the reporter's disks, the free blocks per region, plus the used inodes and whether every count is known. A node adds its own changes not yet counted (reports unanswered, changes since its last report). Once every count is known, that gives:
  - `statfs` `f_bfree`/`f_bavail` and `f_ffree`;
  - the reserves: below `RESERVE_BLOCKS` free, only operations that free space may allocate, and below pool 0's metadata reserve, `Use::Data(0)` allocations stop.
  When a pool enters low space (approaching `RESERVE_BLOCKS`, pool 0's metadata reserve, or `ENOSPC`), the allocating node refreshes its summary (`NeedAlloc`) and recalls peers' `XW` `AllocRegion` tokens of that pool to `RO` (GPFS region reclamation): each peer commits its journal and reports its exact bitmap counts before downgrading, eliminating asynchronous reporting lag near full pools.
- **Regions.** `alloc_for` first tries regions that the manager counts as having free blocks. It skips regions that the manager counts as full unless this node holds them in `XW` (its cached maps are exact). Only if nothing else has room does it read the skipped regions. On a full file system, an allocation therefore no longer reads, and pins the token of, every region.
- The record is a statistic. Allocation itself is still decided by the bitmaps under the region token, so a stale count can cost a wasted read or an early `ENOSPC` near full, never a double allocation.
- **Counting the maps** (at mount, when the disks that take blocks change or the manager asks for a seed, and per-disk/per-pool usage scans for `tess pool list --mount`) reads every segment and inode map. Maps larger than the metadata cache are counted in rounds: each asks for at most half of the cache and keeps the counts it has, which the operations applied meanwhile update with the counts they leave, so blocks read never evict those still to count.

---

## 11. Kernel Client and Data Path

### 11.1 Module structure

`tessera.ko` is built out of tree against the running kernel (with `CONFIG_RUST=y` for the toolchain flags) and consists of:

| Part | Content |
|---|---|
| `kernel/` (C) | VFS, address space and export operations, bio submission, NSD serving, TCP transport, RPC calls, genetlink, workqueues |
| `tess-kabi` | `extern "C"` entry points; the only crate with `unsafe`; kernel allocator and panic handler |
| `tess-core` | metadata operations, journal, allocation, directories, replication, snapshots, quotas, fsck, tokens, RPC services, recovery |
| `tess-format`, `tess-proto` | on-disk and wire encoding |

Rust executes no disk or network I/O directly: I/O requests and wire messages are returned to C in per-operation or per-node queues (`OpCtx`, `tess_drain`, `tess_action`), and sleeping kernel synchronization primitives used by the sharded core are supplied exclusively through `tess-kabi`.

### 11.2 VFS

- `mount -t tessera NAME DIR` (or `tess fs mount NAME DIR`) after `tesserad` sent the file system's mount details (§14.6).
- Inode operations: `lookup`, `create`, `mkdir`, `mknod`, `symlink`, `link`, `unlink`, `rmdir`, `rename` (with `RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`; one transaction), `setattr`, `getattr` (size and times under the file's range token in `RO`, §9.2; `AT_STATX_DONT_SYNC` skips the tokens; regular files with dirty or in-writeback cached pages estimate `st_blocks` from cached and file bytes without forcing synchronous writeback), `tmpfile`, `fiemap`, `get_link`, extended attributes, ACLs, `fileattr_get/set` (`chattr` flags). Every distinct inode metadata change updates `ctime` monotonically as `max(now, old_ctime + 1 ns)` while leaving `mtime` to the caller's or node's clock, so clock skew across nodes never causes `ctime` to regress or repeat across distinct changes; writeback flushes (`grow` / inline writeback) carry the VFS timestamps forward monotonically (`max(old_ctime, ctime)`) without advancing `ctime` on an unchanged flush.
- Core metadata operations run under the mount's barrier `percpu_rw_semaphore` (`s->barrier_rwsem`, shared for regular ops and exclusive for `FsGlobal` barrier transitions) and `s->meta_rwsem` (`rw_semaphore`, shared for concurrent foreground metadata reads, mutations, non-barrier metadata token pins/grants, and cache probes on `&Fs`; exclusive for structural, recovery, token revocation/reclamation, snapshot/fileset administration and journal-commit maintenance paths) with `memalloc_nofs_save`. Concurrent foreground operations execute on `&Fs` with caller-local `OpCtx` queues and `Tx` overlays over GPFS-aligned sharded internal locks: 64 metadata-cache bucket mutexes (`Cache`, each unit versioned by a monotonic `gen`), 64 metadata-token bucket mutexes (`Locks`), 64 allocation-region stripe mutexes (`AllocState`, spreading concurrent allocations across held regions), 16 quota-delta shard mutexes (`QuotaPending`), and a transaction-commit rwsem (`tx_commit_sem`, shared across concurrent `Tx` applies and exclusive for atomic journal snapshots). Multi-unit transactions read snapshots without holding bucket locks across decoding or allocation, then validate every read unit's generation and token state and apply dirty updates atomically under strictly ascending bucket locks (retrying on concurrent same-unit conflicts). Non-barrier metadata token grants install monotonically (`max(held, mode)`) into sharded `Locks` buckets under shared `s->meta_rwsem`, and read-only cache/prefetch probes (`unlink`-ahead, `RO` token piggybacking, directory prefetch) read `&Fs` without taking exclusive `s->meta_rwsem` or cloning allocator state; `unlink`-ahead fetches unheld sibling `InodeRec(XW)` units in one batched acquire RPC rather than per-unit workers. Local token acquisition/revocation (`s->tok_rwsem` + `s->tok_lock[64]`), per-inode extent cache lookups (`ti->ext_rwsem`), data I/O and commit I/O run outside `s->meta_rwsem`.
- Dentries are valid while the node has not lost the token of their directory since they were looked up: a generation counter per directory inode (`dgen`), raised alongside dropping the directory's decoded `dircache` whenever its `InodeObj` token goes (on revocation or voluntary token reclamation) before releasing the token and mount lock, and on a directory's metanode around every shipped remote mutation (§9.8); a barrier revocation, withdraw or expel raises a per-mount generation (`meta_gen`) under all of them. On a metanode executing shipped mutations under the shared `meta_rwsem` read lock, a per-bucket in-flight mutation counter (`dir_mut_busy`) and pre/post `dgen` bumps bracket the mutation with acquire/release ordering so lockless `d_revalidate` and `dircache` lookups never observe a stale positive or negative dentry across the commit window. Local namespace creates returning `EEXIST` invalidate and drop their negative dentry, failed removes and renames invalidate their stale dentries, and local renames re-stamp moved dentries against the destination directory's generation. Other directories' dentries stay valid, so losing a file's or another directory's token does not make a node look its paths up again. Losing an inode record does not raise it: a name and the inode it names change only with directory blocks, attributes are read again under the record's token, and a directory's metanode (§9.8) changes the directory's record with every operation.
- `readdir` emits `.` and `..` from the open file's dentry (`dir_emit_dots`) and, for live directories of up to 2,048 entries and 64 KiB, caches the decoded `(next, ino, ftype, name)` stream on the VFS directory inode under RCU and a reference count while `InodeObj` is held in at least `RO`. Subsequent `readdir` calls validate the stream locklessly against the mount, revoke and local-mutation generations, short-circuit at the recorded EOF cookie, binary-search cookies when resuming past the start, and emit entries after dropping `rcu_read_lock()` without taking `meta_rwsem` or allocating batch buffers. Remote `InodeObj` revocations, local and metanode namespace mutations, fileset junction changes, withdraws and inode eviction invalidate and RCU-free the cached stream; larger or snapshot directories stream in batches from the core.
- **Attribute, lookup, open-token and read-range caching (`statCache`).** `getattr` returns attributes straight from the VFS inode without taking `meta_rwsem` when the node's `InodeRec` token has stayed in at least `RO` since they were read (and, for regular-file size, blocks or modification/change times, its full-file `Range` token `[0, ∞)` has also stayed in at least `RO` with no dirty pages awaiting block allocation), validated locklessly against mount, token-relinquish and local-allocation generations. Cold `lookup`s in a directory with a valid decoded `dircache` probe the cached entry stream under RCU by name hash and bytes: names absent from the stream instantiate negative dentries at once without taking `meta_rwsem` or shipping to the metanode, and positive hits whose target VFS inode already has valid cached attributes splice it directly. Regular-file `open` and `release` retain one shared `Open(RO)` token pin on the VFS inode across closes while the file remains linked and uncontested, avoiding `s->tok_lock` pin/unpin pairs on repeated opens; `Open(XW)` revocations, orphan reaps, unlinks and inode eviction drop idle cached pins at once. Buffered regular-file reads retain one shared full-file `Range(RO)` (`[0, ∞)`) token pin on the VFS inode when the node holds the whole file in at least `RO` with fresh size, letting subsequent buffered reads run against the page cache under a per-inode atomic reader count without taking `meta_rwsem`; any `Range` revocation, local `Range(XW)` acquisition, or inode eviction drains active readers and releases the cached pin without holding `meta_rwsem` across the wait. Metadata commits iterate an index of dirty cache units (`O(N_dirty)`) rather than scanning the whole metadata cache, and cached-token metrics read an `O(1)` counter.
- In-core inodes are keyed by `(ino, generation)`, so a number reused by another node is a new inode.
- `export_operations` give NFS handles of inode number and generation (plus the parent's when connectable); a handle of a deleted inode returns `ESTALE`.

### 11.3 Read path

```
read(fd, off, len)
  ├─ pin Range(RO)                                  (token RPC on a miss)
  ├─ filemap_read(): page cache hit → copy out
  └─ miss: readahead
        ├─ map the blocks (core, under `meta_rwsem` read lock or per-inode `ext_rwsem`)
        ├─ choose a copy: local disk first, else `(ino + block)` hash across remote up copies (§12.5)
        └─ one I/O per block, in parallel on the prefetch workqueue
```

Folios are up to one block (large folios). A single folio or contiguous folio batch covering the read is mapped directly (`folios_map`) and read straight from disk into page-cache memory without a bounce buffer; a bounce buffer is allocated lazily only when direct mapping is unavailable (e.g. highmem or mapping failure).

### 11.4 Write path

```
write(fd, off, len)
  ├─ pin Range(XW)
  ├─ draw cluster dirty-data budget (or reserve blocks if exhausted, §10.6), check quota
  ├─ write_begin: read the block only for a partial write of an existing block
  └─ copy in, mark dirty, update size and mtime in the inode
writeback (writepages):
  ├─ gather the dirty folios of each block; runs of whole blocks form groups of up to 256 (16 MiB)
  ├─ map the group in one transaction (new whole blocks UNWRITTEN; via FMAP if another node is the file's metanode, §9.9)
  ├─ write the blocks on the writeback workqueue (up to 64 active workers), every copy, up to 512
  │  blocks in flight; blocks that follow each other on every copy's disk go out as one write of
  │  up to 16 blocks (1 MiB)
  └─ once a group's writes finish, `writepages` throttling releases; unwritten groups flush their
     disks on the mount's completion worker, mark the range written (FWRITTEN if shipped), and end
     the folios' writeback
```

- A tail subblock writeback batch covering from the start of the tail block through EOF (`pos % bs == 0`, `pos + len >= size`, `need_bytes < bs`) maps a tight subblock fragment as `UNWRITTEN` without synchronous zeroing (avoiding exclusive `meta_rwsem` fallback and double writes). When a tail subblock batch immediately follows an open whole-block group on a locally mapped file, it joins that group so the whole blocks and trailing tail subblock are mapped in one range transaction (`map_range_tail`) and marked written together in one `written_range` transaction; standalone tail subblocks (single-block files or groups shipped via `FMAP`) write via `write_batch` and queue completion onto the mount's `ioend` worker. Concurrent modifying maps on the same `(inode, blk)` wait until the tail fragment leaves `UNWRITTEN`. Other partial-block writes map a new block zeroed first; bytes past EOF are zeroed in the bounce buffer, never in the folio.
- **Coalesced `UNWRITTEN` completion (`ioend`).** Background (`WB_SYNC_NONE`) `UNWRITTEN` completions coalesce onto the mount's `ioend` delayed worker for a short window (up to 15 ms, or immediately once 512 unwritten blocks accumulate) so concurrent small-file writebacks share a single `FlushUnwritten` before clearing `UNWRITTEN` and ending folio writeback. Any synchronous waiter (`WB_SYNC_ALL`, `fsync`, `syncfs`, tail-block wait, `truncate`, `fallocate`, `tess_write_space` flush, or `Range` revocation) kicks `ioend` with zero delay so synchronous durability and consistency paths pay no coalescing wait.
- Non-blocking writeback (`WB_SYNC_NONE`) submits batches asynchronously and returns once queued, bounded by a mount-wide cap of blocks in flight, so background flushes and `sync` pipeline across many small dirty files instead of serializing one file at a time; `WB_SYNC_ALL` waits for its submitted batches before returning.
- **When a pass waits.** A pass gathers whole blocks (plus an optional immediately following trailing tail subblock) into a group of up to 256 and hands it out when it is full, when the next block does not follow it (or follows a tail block), and at its end; any other partial block goes by itself. It waits while two groups of its own, or of the mount, are not written yet, and while 16 groups of the mount are written but not marked written (`UNWRITTEN` cleared after a flush). The folios it gathered are under writeback already, and others may wait for them, so it hands its open group out before it waits, and only blocks handed out count for the mount's bound: those end without any pass getting on. Counted when gathered, passes that share the bound waited for blocks none of them had handed out.
- `fsync` writes back the file's dirty range, waits for non-piece pages, commits the journal (whose leading flush covers any published file data writes if the file wrote non-piece data, without a second flush before the commit), and flushes directly only when the commit had no dirty metadata to write. When all of the file's dirty bytes were logged as write-cache pieces, `fsync` needs no file-data flush at all. `syncfs` flushes file data and commits the same way.
- Size and mtime reach the inode through `write_inode` while the node holds `Range` in `XW`.

**Straight to and from the page cache.** Readahead reads a block straight into its folios, mapped as one kernel range (one folio of a whole block is its own range), not into a buffer copied after: the folios are locked and not uptodate, nobody else writes them. Writeback writes straight from the folios when every copy of the block is on a disk of this node and nothing in the batch is past EOF: a folio changed while it is written is dirty again and goes out once more, as in other Linux file systems. A write with a copy on another node's disk still goes through a buffer: the NSD call takes its CRC before it copies the bytes into the frame (§13.2), and they must not change in between; multi-block remote writeback runs reuse a mount-scoped pool of run-sized bounce buffers (up to 16 × 1 MiB, lazily allocated and freed on unmount) to avoid per-run `vmalloc` allocation and cross-CPU TLB shootdowns.

**Several I/Os in flight.** Data I/O that has many blocks at hand (direct I/O, block copy jobs, §18.2) submits them together (`tess_rw_many`): the bios of every local piece and the NSD calls of every remote one (each at most 1 MiB, §13.5) are started before any is waited for, so one thread keeps the disks and servers of all of them busy. A piece that can't go straight to an up copy, or fails there, is done again by the one-at-a-time path, which waits for a server coming back, retries, reads another copy, reports a failing disk and the copies a write missed.

The bound on the blocks in flight is one for all writeback passes of a mount, and a block counts against it from when its group is queued to when its write ends. The blocks of a group still being gathered do not count, and a pass queues what it has gathered before it waits: passes that each hold a part of a group while they wait for the bound, or for folios of each other, would wait forever. What is counted ends without any pass doing something (`specs/quint/writeback.qnt`).

### 11.5 Prefetch

Per open file, the last 8 reads are classified (GPFS's pattern detection):

| Pattern | Detection | Prefetch |
|---|---|---|
| Sequential forward | each read follows the previous one, 3 times | the kernel's readahead with a window of 2 × stripe width (at least 16 MiB and 4 blocks, at most 256 MiB) |
| Sequential backward | each read precedes the previous one, 3 times | the same window before the read |
| Strided | a constant stride, 3 times | the next 16 records |
| Random | none of the above | none |
| Hinted | `posix_fadvise(WILLNEED)`, `ioctl(TESS_IOC_PREFETCH)` (up to 16 ranges) | as given, under the range token |

Prefetch reads run on a per-node workqueue (64 in flight), so one application thread can keep every disk busy.
- **Directory prefetch (`DirPrefetch`).** `readdir` (and directories experiencing two or more cold `lookup`s) schedules background prefetch of uncached child `InodeRec` units on the prefetch workqueue under `RO` tokens using shared `meta_rwsem` read locks (`&Fs`) so background prefetch never blocks foreground operations. When two or more small regular files (`<= 256 KiB`) in the same parent directory are read, background work on the prefetch workqueue prefetches up to 16 subsequent small regular files in that directory under shared `meta_rwsem` read locks and `Range(RO)` (`INLINE_DATA` files straight from cached `InodeRec` with no disk I/O; block-mapped files in parallel via `tess_rw_many`) into the page cache.

### 11.6 Direct I/O

`O_DIRECT` reads and writes take the same range token and flush and invalidate overlapping cached pages first. As in GPFS, whose direct I/O bypasses the pagepool, the data goes straight between the application's memory and the disks: the user pages are pinned and mapped into one kernel range (up to 64 MiB for an asynchronous request, 4 MiB per chunk for a synchronous one), each block piece is mapped, and the pieces go at once (§11.4, several I/Os in flight), pieces next to each other on disk as one I/O. Aligned, non-extending `O_DIRECT` overwrites inside `i_size` with no cached pages or privilege-stripping work take the shared inode lock (`inode_lock_shared`), falling back to the exclusive inode lock if any covered block is a hole, unwritten, or a partial fragment needing growth. In-place overwrites of already-mapped full single-copy blocks hit the per-inode extent cache without taking `meta_rwsem` when no snapshots or data checksums are active, and non-unwritten write mappings update the per-inode extent cache in place rather than discarding the file's other cached extents. Multi-block whole-block `O_DIRECT` writes that miss the extent cache map contiguous runs in one range transaction (`map_whole_range`). Asynchronous `kiocb` requests (`libaio`, `io_uring`) submit their local bios and remote NSD calls without waiting and return `-EIOCBQUEUED` at once; when the last piece finishes, a completion workqueue retries any transient failure, issues one coalesced flush per distinct disk covering the request's `UNWRITTEN` writes, marks contiguous `UNWRITTEN` runs written in range transactions (`written_range`), updates `i_size`, honours `DSYNC`/`SYNC`, unmaps and unpins the user pages, releases the range token pin and calls `ki_complete`. Whole blocks of a new allocation are written `UNWRITTEN`, flushed and marked written after the I/O, never zeroed first; overlapping writes wait for in-flight `UNWRITTEN` direct I/O on the same blocks, and `truncate`, `fallocate`, block migration and replica compare wait for all in-flight direct I/O (`inode_dio_wait`) under the exclusive inode lock. What can't go straight from user pages (a read whose end at EOF is not a whole sector, `O_APPEND`, or memory that can't be mapped) goes through the synchronous bounce-buffer path.

### 11.7 mmap

A fault holds `Range` in `RO` while it reads the folio; `page_mkwrite` holds it in `XW` while it dirties the folio. Revoking `XW` writes the file back, which write-protects its pages; revoking to `NL` invalidates the page cache, which unmaps them.

### 11.8 atime

`relatime` semantics on each node; atime is written with the inode's other changes when the node holds the record token. `noatime` and `chattr +A` turn it off.

### 11.9 Advisory locks

- `flock` locks pin the file's `Flock` token: `RO` for shared, `XW` for exclusive. A refused revoke answers `Busy`: `LOCK_NB` gets `EWOULDBLOCK`, a blocking lock retries every 20 ms, interruptibly.
- POSIX `fcntl` byte-range locks (classic and OFD) are kept in per-partition lock tables on the `--manager` token manager node owning each inode's token partition (`Plock` requests, §9.7). Each partition's table is rebuilt from the nodes' reports when its manager changes, and a failed node's locks are dropped at its recovery. A table being rebuilt answers `Recovering`, to `F_GETLK` too. A lock has no grant sequence of its own; the view its request was sent in takes that place: once a node has reported a partition to a manager that gained it in view `V`, an answer to a request it sent in a view before `V` does not count, whether it sets or clears a lock, and the request is made again. Otherwise the new manager would not know of the lock and could grant a conflicting one, or keep one that was cleared. `F_GETLK` reports another node's lock owner as a negative pid. Deadlock detection covers locks of one node.
- A POSIX lock request can go unanswered (a timeout, a lost connection, a signal that ends the wait), and its home may have granted it, or may still. Three rules keep the home from holding a lock that nobody has. A node sends one request of a lock owner on an inode at a time, and the home refuses (`Recovering`) one with a call id no later than the last it handled for that owner, so that nothing takes effect after what the node sent since; the home remembers the last owners of each node, and refuses what may be older than those it forgot. It forgets all of that when it sees the node restart, or a view has the node in another incarnation or not at all, for the ids start anew then; not when the node was recovered, for a mount that withdrew (§15.5) leaves the node counting on. A node that stops asking without an answer that counts notes the range as unsure, and tells the home in the background, until it answered, what the node holds there: a lock, or none. And until then it goes by the weaker of what it had and what it asked for: an unlock is done on the node at once and returns success, and a write lock that was to become a read lock counts as a read lock, for the home may have let other nodes in already. So the home never finds another node's lock in the way of what it is told. A conflict in answer to a later try settles the tries before it: none was granted. A signal does not end a request for a read lock while one of its tries is unaccounted for, unless it kills the process, because the caller would take its write lock for whole. Only the time without a word from a home counts towards giving up, not the wait for another owner's lock. An unmount settles what is unsure first; if it cannot, it leaves the file system as withdrawn (§15.5), and the recovery of the node drops the locks. Requests of other lock owners do not wait for one whose home is silent.
- A mount that withdrew (§15.5) or was shut down while its node stays a member holds no lock any more and takes none (`EIO`); a withdrawn one that still serves reads answers `F_GETLK`. An unlock returns success, and is never in another node's way. No recovery follows a clean shutdown: the mount tells the home in the background, for every lock it held or may have asked for, that it has none. The locks of an expelled node go with its recovery.
- A withdrawn mount forgets its POSIX locks as it does its tokens, reports none to a new home, and its node asks for none until the next mount. Of its requests some may still be under way when it is recovered. So the withdraw names the last call id they can have, its own, and the file system manager passes that on with its question what the mount held (`TokFreezeWithdraw`): from then on no home takes a request of the node up to that id. A home behind the file system manager's view answers the question only once it is in that view, since it would take requests of the view before from the node until then.

### 11.10 Memory and threads

- Per mount: the sharded metadata cache (64 mutex-protected hash buckets by unit location, each storing reference-counted `Arc<Vec<u8>>` unit images for zero-copy transaction read snapshots and copy-on-write mutation via bucket spare pools, with its own dirty index, per-unit generation counter and LRU, plus 64 tag-index mutexes by token bucket; `meta_cache_mb` module parameter: `0` auto-sizes `clamp(totalram / 64, 64 MiB, 2048 MiB)`, dynamically adjustable at run time via sysfs; missed 2 KiB `InodeRec` reads coalesce adjacent uncached `RO`/`XW`-held units of the same 64 KiB inode-file block into a single strip read), 64 mutex-protected core metadata-token lock buckets (`Locks`), 64 mutex-protected allocation-region stripes (`AllocState`) with per-operation region spreading, 16 mutex-protected quota-delta shards (`QuotaPending`), a transaction-commit rwsem (`tx_commit_sem`), a 64-bucket sharded local token table (`s->tok_rwsem` + `s->tok_lock[0..63]`, each bucket with its own mutex and wait queue), per-inode extent caches (`ti->ext_rwsem`), a mount barrier (`s->barrier_rwsem`), a mount control rwsem (`s->meta_rwsem`), a pool of block-sized buffers, a 5-second commit work, and a withdraw work.
- Per node: a 64-bucket spinlock-sharded pending RPC hash table (`calls_ht[64]`), an RCU-protected 64-bucket connection hash table (`conns_ht[64]`) where each connection owns its framing and BLAKE2s MAC lock (`c->proto_lock`), RCU-published read-only membership and served-NSD snapshots for lockless NSD data-plane dispatch, a token-server control rwsem (`tm.tok_ctl_sem`) with 65 per-shard mutexes (`tm.tok_lock[0..64]`: 64 partition shards plus the FSM coordinator shard), a low-frequency control-plane mutex (`tm.lock`) for membership updates and connection handshakes, the service workqueue (revokes of metadata tokens, fences), the workqueues of `Range` revokes, of flushes for other nodes, of orphans freed for them and of recoveries, the NSD small and large request queues (§13.5), the direct I/O completion workqueue (§11.6), the writeback workqueue, the prefetch workqueue, the block copy job workqueue (§18.2), the transport workqueue, and power-of-two buffer pools up to 1 MiB.
- **Queues and waits.** A workqueue runs a bounded number of works at once (64 for writeback and small NSD requests, 32 for large ones, the kernel's 1,024 elsewhere), and a work that waits keeps its worker. So no queue may fill with works that wait for one queued behind them, directly or through other nodes, whatever the number of nodes. `tess_core::queues` holds the rules: the kinds of works, the queue of each (`queue`), and what each may wait for on its worker (`waits_for`). A kind depends on what it waits for and on every kind that may fill the queue of that; this relation has no circle. (A revoke also waits for the operations that use the token; that is a matter of the tokens, §9.5, not of the queues.) From it follows:
  - An orphan freed for another node (`REAP`) waits for a `Range` revoke elsewhere, that for writeback, that for operations at metanodes (`FMAP`, `FWRITTEN`, `FSIZE`), those for revokes of metadata tokens, those for commits, and those for write-cache pieces and for flushes at other nodes: each has a queue of its own, or shares one only with works that do not wait for it. A writer or `fallocate` flushing local orphans drops its `Range` pin before waiting for the reaper so a `Range` revoke never waits on a reap flush (§9.5, §10.4).
  - A write-cache piece whose commit is not durable leaves its worker and looks again after the next commit, and marking groups written and background commits are one work per mount each: on the I/O queue nothing keeps a piece from a worker.
  - The recovery of a failed node waits for the fences of the NSD servers, which other nodes' recoveries must not keep from a worker. The orphans it finds are freed in the background: that takes tokens, some held by nodes whose recovery is still queued.
  - The commit of a metadata token's revoke waits for the commit whose writes run, never for one being prepared, which may need tokens itself (to mark copies that missed writes, §12.7). Only the revoke of the barrier (§9.6) waits for that; its node still holds the barrier then, and a node without it has nothing to commit.
  - C queues these works only through `tess_queue`, which asks the rules, and reports what its workers do as the trace event `tessera:tessera_work` (queued, started, waiting for which kind, ended). `tess-tools check-trace` holds a trace against the same rules: the queue of each work, the kinds waited for, the workers busy at once, and no worker waiting for long at the end.
- Lock order (strictly ascending, never inverted): VFS locks (`inode_lock`/`folio_lock`) → mount barrier (`s->barrier_rwsem`, shared for regular ops, exclusive for `FsGlobal` barrier transitions) → mount control rwsem (`s->meta_rwsem`, shared for concurrent foreground metadata reads/writes, exclusive for structural/commit/admin maintenance) → core transaction-commit rwsem (`tx_commit_sem`) → core allocation-region stripes (`alloc_stripes[0..63]`, ascending) → core metadata-cache buckets (`cache_buckets[0..63]`, ascending, nested up to depth 7) → core cache tag buckets (`cache_tags[0..63]`, ascending) → core metadata-token buckets (`locks_buckets[0..63]`, ascending) → core cache meta / quota shards (`quota_shards[0..15]`, ascending) / alloc global mutex → transport control lock (`tm.lock`) → token-server control rwsem (`tm.tok_ctl_sem`) → token-server shard locks (`tm.tok_lock[0..64]`, ascending) → local token control rwsem (`s->tok_rwsem`) → local token bucket locks (`s->tok_lock[0..63]`, ascending) → cached open/read-range list spinlocks (`s->open_cached_lock`, `s->range_ro_lock`) → per-inode open spinlock (`ti->open_lock`) → per-inode extent rwsem (`ti->ext_rwsem`) → per-connection proto lock (`c->proto_lock`) → RPC call bucket spinlock (`calls_ht[h].lock`) → per-connection TX spinlock (`c->txlock`). No lock is held while sleeping on disk I/O, network RPCs, token revokes, or journal commit I/O.
- Outgoing NSD bulk buffers are passed through per-call stack action contexts (`tess_action_ctx`) and sent by scatter-gather `sendmsg` (with fast-path NSD writes deferring CRC32C, BLAKE2s bulk hashing, and frame sealing onto per-connection TX workers across auxiliary connections so single-threaded submitters do not block on checksumming), and incoming NSD read replies and write requests stream directly from the socket into the caller's target buffer or a pooled serve buffer with CRC32C verified outside any shared lock (§13.2).

---

## 12. Replication and Repair

Replication works as in GPFS: per block, over failure groups, with the copy count of metadata set per file system and that of data per file.

### 12.1 Copy counts

| Setting | GPFS | Meaning | Changed by |
|---|---|---|---|
| `--meta-copies` (1–3) | `-m` | copies of every metadata block | `tess fs set-copies FS N --meta` (with a job that adds or frees copies) |
| `--max-meta-copies` | `-M` | upper bound, fixed at creation | — |
| `--copies` (1–3) | `-r` | default data copies of new files | `tess fs set-copies FS N` (with a job that gives every file N) |
| `--max-copies` | `-R` | upper bound, fixed at creation | — |
| per file `repl_data` | `mmchattr -r` | data copies of one file | `tess file set-copies PATH N`; placement rules `REPLICATE(n)` |

With two copies of both data and metadata, the file system stays mounted and complete while any one failure group is lost.

### 12.2 Placement of copies

- The first copy of a data block follows the stripe (§10.2); each further copy goes to a disk of a failure group none of the earlier copies is in, starting after the previous copy's disk, among ready disks of the file's pool that are not down.
- Metadata blocks get their copies the same way among the `system` pool's metadata disks. The system files' blocks get theirs at creation; the descriptor names every copy of the blocks it points to.
- With fewer failure groups than copies (or with disks down), a block gets as many copies as it can, like GPFS `strictReplication=whenpossible`. A block short of copies because a disk is down puts its file on the missed-update lists (§12.4), and the disk's repair adds the missing copies. One short because there are not enough failure groups stays so until there are and `tess fs restripe --replicate` runs; `tess file copies` shows a file's blocks' copies. (The inode flag `ILL_REPLICATED` is reserved, unused.)
- No operation ever puts two copies of a block in one failure group: a restripe that would move a block's first copy to a disk in the failure group of another copy leaves it where it is, and moves off a disk, migrations and repairs pick their targets outside the other copies' failure groups.

### 12.3 I/O on copies

- **Write**: every copy whose disk is not down is written, all at once. A write to a block with several copies ends successfully only once, for each copy, the copy was written or its disk is down in the view this node has *now*, and the node has heard of no newer view (every message carries its sender's epoch); and one copy on an up disk has it. So:
  - A copy on an up disk that fails is retried until it takes the write or its disk is declared down, for 30 seconds of pauses; then the write fails.
  - A copy on a recovering disk takes every write like one on an up disk. One that keeps failing is reported failing after 5 seconds, and again every 5 seconds: `tesserad` may always declare a recovering disk down (§12.6). The write waits until the disk is down or takes it, at most 30 seconds from the first failure; then it fails. It never ends with the disk still recovering: the repair could end just then, and the disk come up with that copy old.
  - A copy is skipped only while its disk is down and the node is not behind. A node that is behind waits, up to 30 seconds, for the new view, in which the disk may be back.
  - A block written to a new place (copy-on-write, moving off a disk, a repair's rewrite) may miss all its new copies only if another good copy of it stays; the operation that queues it says so. Else one must be written, or the operation fails.
  - When the other copies are done, the disks of the skipped ones are looked at again. One that is not down any more may have been repaired already: its copy is written after all, and so on until every skipped copy's disk is down.
- **Recording a miss** (§12.4). That last look and the record of the miss are one step under `meta_rwsem`. A repair starts by taking the barrier, whose revoke raises the epoch this node has heard of as it arrives, then takes `meta_rwsem` and commits the misses recorded (§9.4). A miss is thus either recorded before and committed by that revoke, or looked at after it, when the node is behind or sees the disk recovering, and written. A commit lists the copies on disks down when it was built in its own group; a disk that went down only during its I/O gives a miss recorded for the next commit, with the owners of what the write held.
- A block written to a single place needs no such look: the write succeeds only once it is there. The rewrite of one copy of a block (a repair's) may miss like any other copy.
- **Waiting under `meta_rwsem`.** Commits, checkpoints, data and the I/O of concurrent operations write without it. Under it write only the I/O of exclusive operations (a mount's replay, the commit a revoke falls back to, zeroes and copies of a repair step). A revoke that waits for it meanwhile is not silent: its holder says every 10 seconds that it is busy (§9.3), and may take 150 seconds; the wait for a recovering disk counts 30 seconds of wall time, tries included, so that it stays well below.
- A read never takes a copy that a write in a newer view skipped. The reader needs the writer's token first. If the writer answers its revoke, the answer carries the newer epoch, and the reader does no disk I/O until it has that view (§14.4). If the writer gives the token back to its manager, the manager learns of the newer view, and a manager that has heard of a newer view grants no token until it has that view itself; from then on it refuses requests of older views. Nor does a node that has heard of a newer view take a token, or any granted along with it: it would hand it on under its old view, to a node that hears of nothing. It stops before it tells the manager what the holders gave up, so the manager sends the next requester to the holder, whose answer names the view; a grant that arrives all the same is dropped, and the next revoke finds that nothing is held. The requester tries again, with growing pauses, until it has the view. A token it held before it may give up at any time: what it wrote under it, it wrote by its old view (§14.4).
- **Read**: a copy on a disk attached to this node first (`readReplicaPolicy=local`, the default), spreading remote reads across online `up` copies by `(ino, logical_block)` hash (§12.5); or the first copy that is up (`first`). Stale copies and copies on down or recovering disks are never read. On an error the next copy is read.
- **Metadata check**: a metadata block that fails its check (§7.3) is read again from the next copy; the bad copy is rewritten with the good one under the block's token (self-heal, §12.7).

### 12.4 Missed updates

When a write skips or fails a copy (its disk down or failing), the copy has missed an update, and the inode it belongs to is recorded, so a repair visits only those inodes. GPFS records the same as `dataUpdateMiss` and `metaUpdateMiss` flags on the inode; Tessera keeps the record in a list per log slot instead, which its node writes without taking any token, in the same commit as the writes it describes.

- **Data**: the copy's `STALE` bit is set in the block pointer, in the commit that carries the write; the file's inode goes on the list. A bit still to be set when a repair of the disk begins is not set any more: the repair rewrites the copy.
- **Metadata** has no stale bit: a commit puts on the list the owner of every unit it writes with a copy on a down disk (the inode whose directory, indirect, extended attribute, journal or system file block it is, from the block header; for inode records, the inode file). A copy that fails during the write is recorded in the next commit. Until then the journal tells of the write: neither a checkpoint nor a group with new write intents (§12.4a), which would let go of it, is written first.
- **Barrier.** A node records a miss only while it holds the barrier (`FsGlobal{1}`), in the same hold of `meta_rwsem` as the last look at the disk's state, and gives the barrier up only with every miss on its list. A repair begins, reads the lists and ends under the barrier in `XW` (§12.7), so every miss is either on a list the repair reads, or recorded by a node that has learnt since that the disk is being repaired and writes to it.
- **Recovery** replays a failed node's journal (§15.1) with the same rule: images with a copy on a down disk put their owner on the failed slot's list.
- **Failed nodes.** Data writes a failed node had in flight, or made past a down disk without committing the stale bit, are covered by its write intents (§12.4a): recovery puts their inodes on the failed slot's list.
- **Lists.** The last four blocks of each journal file hold the slot's list, metadata blocks of entries `(disk, repair generation, inode)`; only the slot's node writes them (a recovering node, while it holds the slot), as part of its commits. An entry is current while its disk's repair generation in the disk table equals the entry's; a completed repair raises the disk's generation, which retires every entry for it at once. A node drops retired entries from its list as it writes it. When a slot's list is full, it records one entry with inode 0 for the disk: the next repair of that disk visits every inode.

### 12.4a Write intents

A data write goes to every copy of the block at once. A node that fails during it can leave the copies different: some new, some old, and nothing records which. GPFS protects replica writes with its journal, so after a node failure log recovery alone makes the replicas consistent (*Problem Determination Guide*, "Replica mismatches"; `mmchconfig dataDiskCacheProtectionMethod`). Tessera does the same with write intents:

- **Before** a node writes a block that has more than one copy (even if it writes one only, the others being on down disks: their stale bits are not committed yet), the block's range (the block's 256 blocks, 16 MiB, aligned) is in a write intent durable in its journal: if it is not yet, the node writes a group holding its intents (a checkpoint group, one log page and a flush) before the data. A block written into unwritten space needs none: it stays unwritten, a hole to readers, until a commit after the write marks it written.
- **Every group** the node writes lists all its open intents, so the newest group always has them.
- **Retirement.** An intent stays open while writes mapped under it may be in flight. The node counts data writes in flight per epoch (counted when mapped, under `meta_rwsem`); the periodic sync, finding no write of the previous epoch in flight, closes the intents last used before the current epoch and starts a new one, if a commit was written in the current epoch: it has the stale bits and misses of the writes the intents tell of. A closed intent leaves with the next group. A file being written keeps its intents open, so a stream of writes costs one intent group per 16 MiB range, not one per write, and random writes over a large file keep its ranges open from one epoch to the next.
- **Another node's writes.** A node that maps a write for another (§9.9) tells it nothing of the copies left out, so it commits their stale bits and misses before it answers.
- **Bound.** At most 1024 intents are open; past that the node lists one intent for inode 0, "every file".
- **Recovery** (§15.1) reads the intents of the failed node's newest group, after the replay:
  - their inodes go on the failed slot's missed-update list for every disk that is down or being repaired (inode 0: an entry that makes the next repair visit every inode), so the disk's repair covers the writes it missed. No stale bit is set (a recovering node changes no metadata: it holds no token of those files); the repair rewrites every copy on the disk of each inode it visits;
  - for every block in an intent's range with copies on disks that are up, the first fresh copy on an up disk is copied over the others, which makes them agree again. The write was never acknowledged, so either content is right as long as all copies have it. A recovering node (the token server of the failed node's tokens) does this only for files whose range token the failed node held in `XW` in its table: nobody gets those before the recovery is done. A file it had given up has no write in flight (a range revoke writes the file's pages back first), and another node may be writing it now.
  - A node replaying its own journal at mount has no tokens to be sure nobody writes: on a shared mount it lists the inodes for down disks and leaves the copies on up disks. These, and intents for inode 0, are logged as unresolved; `tess fs scrub` finds copies left different.

### 12.5 Read replica policy

`tess fs set-read-replica FS local|first` (GPFS `readReplicaPolicy`): `local` reads a copy on a disk attached to the reading node first; when no local copy exists, it picks among online remote `up` copies using a hash of `(ino, logical_block)` (falling back to the remaining copies on error) so read load spreads evenly across NSD servers. `first` reads the first copy that is up. Either way only up, fresh copies are read.

### 12.6 Disk failures

- An NSD is declared down only while every block on it keeps an available copy: in each file system using it, the failure groups with a disk down (or recovering), counting this one, are fewer than the file system's copies of data and of metadata. A block's copies are in distinct failure groups (§12.2), so one of them is then still up. Otherwise the NSD stays `up`, unreachable or failing, and I/O to it waits (or the mount withdraws, below) until it answers again: stopping the last available copy of a block would turn a passing outage into a loss, and in GPFS the file system stops then too.
- A device error (local `EIO`, or the NSD server reporting one) on a copy reports the NSD failing to `tesserad`, which declares it down through the configuration store under that rule. Otherwise the mount that hit the error withdraws (§15.5) until the device answers again.
- When an NSD's server node is declared failed, its NSDs are declared down in the same configuration change, under the same rule. One that stays up waits for the node to return: a node expelled for a late revoke (§18.3) rejoins within seconds and serves it again, and its journal's recovery (§15.1), which may need it, then goes on.
- `tess nsd stop` and `tess nsd start` do the same by hand (GPFS `mmchdisk stop|start`).

### 12.7 Repair (`tess nsd start`)

1. The NSD goes `recovering`: every node writes to it, nobody reads from it.
2. The repair begins once the file system manager runs the new configuration epoch and has no failed node to recover, and at a node that runs it too: under the barrier, that node raises the disk's started repair generation (misses recorded from then on carry it). A recovery goes by the disk states of the view it began in; one that began before the disk came back would leave its copies out and list what they miss after the repair read the lists. The other nodes need not have the epoch: one that still skips the disk lists its misses before it gives the barrier up, learns of the epoch as it does, and skips nothing until it has it (§12.3).
3. A new `REPAIR` job (§18.2; one left from an earlier start is cancelled, it has passed inodes listed since) collects, under the barrier, the inodes of every slot's list with a current entry for the disk (every inode if one entry is for inode 0) and visits them:
   - metadata first, in turns of at most about 10 seconds, under the inode's object and record tokens (the barrier for system files, §18.2): every copy on the disk of the inode's metadata blocks is rewritten from a fresh copy (the newest version, §7.3), and blocks with fewer than the configured copies get the missing ones. The copies are read from disk, so the repairing node first commits when it has a unit of that inode dirty (or a commit under way); another node that had one committed when it gave up the token. A system file's step commits always;
   - then data, under the file's range token: every copy on the disk is rewritten from a fresh copy (copies that missed a write are not all marked stale, §12.4a) and stale bits are cleared; blocks that lack copies get them;
   - a part of the job is done once what it changed is committed.
4. If the disk went down again during the repair (a write to it failed), `tess nsd start` reports it and leaves it down, its entries all current. Else it sets the completed repair generation to the started one, retiring every entry recorded before the repair began, and then sets the NSD `up`; if the generation cannot be set, the disk stays `recovering`. Entries recorded during the repair (only a write that failed on the recovering disk makes one, and that declares the disk down again) stay current for its next repair.

Repair time is proportional to what changed while the disk was down.

### 12.8 Replica compare (`tess fs scrub`)

GPFS `mmrestripefs --check-conflicting-replicas` and `mmrestripefile -c`. On a node that mounts the file system, every inode (system files too) is visited:

- its metadata blocks (extended attribute block, indirect blocks, the blocks of directories, symlinks and system files), one window of 64 logical blocks of one inode per turn (an indirect block in the window of its first block; the next window starts at the next mapped block, holes skipped), so a revoke never waits for more than one window's copies. User inodes hold only their own `InodeObj` (`RO`) and `InodeRec` (`RO`) tokens; non-root `INODE_FILE` blocks hold `InodeObj{1}` (`RO`) and that block's `InodeRec` units (`RO`); the barrier `XW` is taken only for fixed system files (disk, pool, snapshot, journal and allocation tables) and block 0 of `INODE_FILE`;
- a regular file's data blocks under its range token, with its own dirty pages written back.

Every readable copy (fresh, disk up) of a written block is read and compared with the first; preallocated (unwritten) and known-zero data blocks are skipped, since their copies were never written and reads never use them. Differences and unreadable copies are logged with inode, block, disks and versions, and counted. `--repair` rewrites them from a reference copy:

- **Metadata**: the copy whose checksum holds and whose version (§7.3) is newest. Tessera chooses it online, where GPFS needs an offline `mmfsck -m`: the block versions tell a stale copy from a current one.
- **Data**: when the file system was created with `--data-csum` (`INCOMPAT_DATA_CSUM`) and the block pointer carries `ptr_flags::HAS_CSUM`, scrub computes each readable copy's CRC32C against the stored 32-bit checksum in `BlockPtr::birth` and selects a matching copy automatically without requiring `--exclude`; if no copy matches, also when the copies agree with each other, the block is reported and left as it is. Without `HAS_CSUM`, as in GPFS, the operator chooses: `--exclude NSD[,NSD…]` (GPFS `diskReadExclusionList`) names the disks whose copies are not to be trusted, and the reference is the first readable copy on another disk. Without `--exclude` or `HAS_CSUM`, differing data copies are reported and left as they are. A copy that can't be read is rewritten from the readable ones when those agree.

A difference in data means a disk fault or a bug, since copies that missed writes are marked stale and never compared. The repair of a corrupt data copy is therefore: compare, read the reported files to check which disk is wrong, then compare again with `--repair --exclude` that disk.

### 12.9 Losing a disk for good

`tess fs remove-disk FS NSD --force` on a down disk (GPFS `mmdeldisk -p`): the disk-emptying job (§18.3) reads from the other copies; metadata copies on it are made again elsewhere (the job fails if a metadata block has no other copy: run fsck), data copies are moved from another fresh copy, and a data block with no other fresh copy is lost: it becomes a hole and its inode and block are logged.

---

## 13. Kernel Transport and NSD Protocol

### 13.1 Network

Multi-path TCP over IPv4 and IPv6: every node configures one primary data address (`--data ip:port` or `[ipv6]:port`, default port 1191) and up to three additional data addresses (`data_addrs`, repeated `--data`) in the configuration; each endpoint carries an explicit address family (`AF_INET` or `AF_INET6`) and the module binds a listener on every configured local endpoint. For each pair of nodes, the node with the smaller id opens up to `tcp_conns` TCP connections (module parameter, 4 by default, 1–16; GPFS `maxTcpConnsPerNodeConn`) when both peers advertise connection-pool support in `Hello`, falling back to one connection with older peers: connections are striped round-robin across all configured peer endpoints so `tcp_conns` lanes span multiple NICs/switches automatically. The primary connection carries control and metadata RPCs (`PING`, `TOK`, `TOKREV`, `DIR`) so pings and token revokes never wait behind bulk transfers, and the auxiliary connections carry `NSD` requests and replies in round-robin across NIC queues and CPU cores. When a primary path fails while an auxiliary connection on another path remains `Up`, the surviving connection is promoted immediately to primary without marking the peer down, failing only RPCs that were in flight on the dead socket so they retry immediately over the surviving path; a peer is marked `Down` only when all paths have failed, and redials rotate across configured endpoints. Socket callbacks only queue work; receiving, sending, connecting and closing run on the transport workqueue, with per-connection framing/MAC locks (`c->proto_lock`), RCU-hashed connection lookup (`conns_ht[64]`), spinlock-sharded pending RPC buckets (`calls_ht[64]`), and 64 per-partition token server shard locks keeping data-plane NSD and token traffic off the control-plane mutex.

### 13.2 RPC framing

All kernel-to-kernel messages share one framing, a 64-byte header followed by the body and an optional bulk part:

| Offset | Field | Meaning |
|---|---|---|
| 0 | `magic` u16 | `0x5453` |
| 2 | `version` u8 | wire major (§19.1) |
| 3 | `kind` u8 | request, reply, one-way, cancel |
| 4 | `service` u16, `op` u16 | PING, TOK, TOKREV, NSD, DIR services and their operations |
| 8 | `flags` u32 | `HAS_BULK`, `BULK_CSUM`, `MAC` |
| 12 | `status` u16 | error of a reply |
| 20 | `xid` u64 | request id, unique per sender and boot |
| 28 | `src`, `dst` u32 | node ids |
| 36 | `mem_epoch` u64 | the sender's configuration epoch |
| 44 | `role_epoch` u64 | reserved |
| 52 | `crc32c` u32 | over header and body |
| 56 | `body_len` u32 | ≤ 1 MiB |
| 60 | `bulk_len` u32 | ≤ 17 MiB |

- Frames are checked (magic, version, kind, service, reserved fields, lengths) as soon as the header arrives, before the body is buffered.
- Bodies have a fixed layout per message, then extension records `{type, len, value}`; an unknown extension with the critical bit makes the receiver reject the message.
- With transport authentication enabled (§20.2), every frame after the handshake carries a 16-byte keyed BLAKE2s MAC derived from the pairwise X25519 + cluster key session secret, covering the per-direction sequence number, header, body and bulk payload.
- A request with an older epoch than the receiver's is answered `StaleEpoch` (the sender refreshes); a peer in a newer epoch tells the receiver its view is behind (§12.3).
- Calls to a peer that is down fail with `Shutdown` and are retried by the caller; calls time out after 60 seconds.
- Frame and block buffers come from per-size pools (up to 1 MiB). Small frames are parsed in place in the receive buffer; outgoing frames with bulk payloads send their header+body, the caller's or server's bulk buffer and the frame trailer by scatter-gather `sendmsg` without assembling a contiguous copy, and incoming NSD bulk payloads stream directly from the socket into the waiting call's destination buffer (`NsdReadReply`) or a pooled serve buffer (`NsdWrite`) with CRC32C computed outside any shared lock. Send queues are bounded (256 MiB per connection; a peer that stops reading is disconnected).

### 13.3 Liveness of peers

Peers ping every `ping_ms` (default 1 s) while idle, redial a lost peer every `ping_ms`, and drop a peer silent for `peer_timeout_ms` (default 5 s): calls to it fail instead of hanging. Membership itself is decided by the configuration leader (§14.3), not by the transport.

### 13.4 Services

| Service | Operations |
|---|---|
| PING (1) | `Hello` (handshake: node id, boot id, epoch, nonce), `Ping`, `Goodbye` |
| TOK (2) | `TokAcquire`, `TokRelinquish`, `TokReport`, `Plock`, `TokWithdraw`, `AllocReport` (§10.7), `TokRecovered`, `TokFreezeWithdraw` (§15.1, §15.5) |
| TOKREV (3) | `TokRevoke`, `TokRevokeBusy` (§9.3) |
| NSD (6) | `NsdRead`, `NsdWrite`, `NsdFlush`, `NsdInfo`, `NsdSettle`, `NsdDiscard` |
| DIR (10) | `DirOp` and `DirOpBatch` (namespace operations, batched same-directory mutations, and `COMMIT` shipped to a directory's metanode, §9.8; `FMAP`, `FWRITTEN` and `FSIZE` shipped to a file's metanode, §9.9; orphan `REAP` sent to the node that wrote a file, §10.4) |

### 13.5 NSD server

- A node serves the NSDs the configuration attaches to it (`SET_NSDS` from `tesserad`). Requests are executed with bios against the local device; data travels in the frame's bulk part with a CRC32C. A request names its disk by the NSD's id until it runs, never by a place in the list: the list may change while a request waits, and the request then finds its own disk or none.
- **Queues.** As GPFS's `nsdMultiQueue`, reads and writes are served on their own queues, apart from token revokes (§11.10; flushes, size queries and `NsdSettle` have a queue of their own as well, because commits wait for them and metadata revokes for commits): requests of up to 64 KiB on a small queue (64 at once), larger ones on a large queue (32 at once), so a 4 KiB metadata or random read never waits behind 1 MiB streams, and a revoke never waits behind either. Neither write requests nor read replies copy bulk bytes under the module lock: a write's pooled buffer goes straight from socket receive to the serve request, and a read's pooled buffer goes straight from the block read into the connection's scatter-gather send queue, with CRC32C computed outside the module lock on both sides.
- Requests are at most 1 MiB for reads and writes; clients split larger I/O. `NsdDiscard` (`REQ_OP_DISCARD` / `blkdev_issue_discard`, feature level 16) runs on the large NSD queue under the server's disk lease up to 16 MiB per request, treating devices that do not support discard (`bdev_max_discard_sectors == 0` or `EOPNOTSUPP`) as a no-op; an uncertain discard settles with `NsdSettle` before the client releases its allocation-region hold.
- **Fencing.** The server refuses requests from nodes that are not members of its current view, and requests with an older epoch (§14.5).
- **Writes with an unknown outcome.** A write whose call timed out or whose connection was lost may still be executed by the server later. Before the client tries it again, or lets it count as ended, it asks the server with `NsdSettle`, naming the write's `xid`: the server first refuses that `xid` from then on, waits until the write has ended if it has started, and then answers, whether or not it still serves the disk. Only that answer settles the write: a server that refuses the question (the client is no member of its view any more, its view is newer, it has no memory) may still run the write, so the client asks again. So no old write lands after its retry, or after the token that covered it went to another node. A client that was expelled asks no more (the server drains its requests, §14.4), nor does it ask a server that left the view (its own lease stops its I/O, and it ends what it runs before it serves again, §14.5). A caller stops waiting after the retry limit and gets the error; the write then counts as under way until it is settled, and a withdraw, a shutdown or an unmount waits for that.
- Transient errors of a remote disk (its server restarting, reconnecting, changing epoch, or not serving a new NSD yet when it is opened) are retried for up to 30 seconds, unless the disk is declared down meanwhile or the requesting mount is expelled.

---

## 14. Cluster Configuration, Membership and Leases

### 14.1 Configuration store

GPFS keeps its configuration in the CCR on the quorum nodes. Tessera keeps it in a Raft group (`tess-raft`, driven by `tesserad`) over the quorum nodes:

- The state is one document: cluster id, name and key fingerprint, nodes (name, id, primary and additional IPv4/IPv6 data addresses, quorum flag, manager flag, down flag, incarnation and the boot id of the module it belongs to (§14.3), X25519 public key, mounted file systems), NSDs (name, id, server, device, failure group, availability, down reason), file systems (name, id, log slots and their owners, file system manager, disks, pools, default pool, fast tier pool, policy, removed disks, copy counts, log copies, read replica policy, write cache), parameters (leases, timeouts, automatic policy interval, automatic repack and trim cron schedules, file heat period and loss, `auto_nsd_start`, `auto_remount`), jobs (`[[job]]`), durable multi-step admin ops (`[[op]]`), the S3 gateway's nodes, accounts and buckets (`[s3]`, §18a), the document version `epoch`, and the membership epoch `view_epoch`.
- A general change is a compare-and-set on `epoch`: `tess` reads the document, changes it and sends it with the `epoch` it read; the leader commits it only if `epoch` still matches, then raises `epoch`. `view_epoch` (feature level 15) advances only when membership or topology changes: node membership, NSD server/failure-group/availability, file system managers/disks/slots, or transport timeouts (`ping_ms`, `peer_timeout_ms`). Settings-only changes (policy, default copy counts, read replica policy, file heat, policy intervals) raise `epoch` without advancing `view_epoch`, so modules update `MOUNT_PREPARE` without reinstalling the membership view or rejecting in-flight RPCs with `StaleEpoch`.
- Jobs (`[[job]]`), per-node X25519 key enrollment, runtime node status (`version`, `level`, `mounted`), and S3 gateway configuration (`[s3]`, feature level 15) are updated through dedicated state-machine commands (`ConfigCmd::Job`, `ConfigCmd::S3`) without rewriting the whole document or bumping either `epoch` or `view_epoch`. Each S3 account and bucket carries its own `version` for per-entry compare-and-set, so concurrent changes to different buckets do not conflict, and `s3.rev` advances on every S3 change so gateways notice reloads. Applying a whole-document `ConfigCmd::Cas` merges and preserves concurrent non-epoch state (`s3` accounts/buckets/rev when `prev.s3.rev > candidate.s3.rev`, active `jobs`, enrolled node `pubkey`s when empty in the candidate, runtime node status, and monotonic `policy_wake`) so a concurrent CAS never rolls back committed non-epoch updates.
- Reads go to the leader, which answers when it can prove it is still the leader.
- Raft log, hard state and snapshots are files under `/var/lib/tessera/raft` (a directory only root can open: the document holds S3 secret keys), each write fsynced before dependent messages go out: a vote or an acknowledgement waits for its write. The requests of a leader or candidate (append, vote) go out first, so a new leader announces itself while its first entry is written; its own vote and entries are durable before it reads the replies. Daemons talk over the admin port (data address, port 1192), authenticated by the cluster key.
- Raft timeouts count only time the daemon could listen. A tick that waited behind a slow write ages the leader's contact with its followers (its lease, §14.4) but fires no timeout: no node gives up an election, a follower its leader, or a leader its term over messages it has not read yet. A write slower than an election timeout then costs at most an election, not a run of elections that never ends in a leader.
- **Log slot owners.** A file system's journal slots (§8) belong to nodes. A node takes the lowest free slot the first time it prepares a mount of the file system (GPFS assigns a recovery log to each node that mounts), and keeps it; removing a node never moves another node's slot. A file system without free slots refuses a node that has none until `tess fs add-slots` adds some (§18.3). A configuration without recorded owners (made before feature level 8) gives slot `i` to the `i`-th node in id order, which is what the owners are recorded as when they first change; a node without a slot gets no `MOUNT_PREPARE` for that file system but joins the cluster.
- `tess` talks to the local daemon on `/run/tessera/tesserad.sock`; followers forward to the leader.
- Each daemon writes the committed document to `/etc/tessera/cluster.toml` (read-only copy, mode 0600, with S3 secret keys redacted on nodes not listed in `s3.nodes`, §20.4).

### 14.2 Quorum

The cluster works while a majority of quorum nodes can talk to each other and elect a leader: 3 quorum nodes tolerate 1 failure, 5 tolerate 2. Nodes cut off from the leader stop doing I/O when their lease expires. Every mounted file system also needs its descriptor quorum (§7.2).

### 14.3 Failure detection and expel

- The leader records when it last heard from each node's daemon, and each node's daemon reports its kernel module's per-peer transport liveness (`PeerStatus` state and `silent_ms`) to the leader. A node is declared failed on silence when its daemon has been silent for `failure_ms` (default 25 s) **and** at least one surviving member's kernel module reports kernel pings to that node lost (or no surviving kernel health reports exist for it), **or** when its daemon has remained continuously silent beyond `lease_ms + failure_ms` regardless of kernel pings (so a node whose daemon permanently crashed and can no longer renew its lease is still evicted and recovered). A briefly paused or restarting daemon whose kernel module keeps answering pings is therefore not expelled within its lease window, while its module continues serving I/O on its remaining disk lease (`lease_ms` plus bounded wait in `tess_lease_wait`).
- Each node's daemon also probes its local kernel module every second (`STATS_GET`, checking both control-channel responsiveness and a service-workqueue heartbeat incremented on `tm.svc_wq`). If the local module stops answering or its service workqueue stops advancing for half of `failure_ms`, the daemon proactively declares its own node failed within one `failure_ms` rather than waiting for a revoke deadline.
- When declared failed, `down` is set in the configuration (`view_epoch` advances without it), and its NSDs go down with reason `node_fail` where every block keeps an available copy (§12.6).
- A node reported for missing a revoke deadline (§9.3) is declared failed the same way, at most once per 90 seconds per node (GPFS expel).
- A failed node's daemon learns from the committed configuration that it was declared failed, tells its module to expel itself (every mount fails all operations, its tokens are forgotten without being returned, I/O stops), and asks to rejoin: `down` is cleared, its incarnation raised and claimed for the module (below). When `params.auto_remount` is enabled (the default), `tesserad` automatically performs a lazy unmount (`umount -l`) and fresh remount of each expelled mount (and mounts withdrawn by a peer revoke-timeout request) once the node rejoins, while preserving mounts that went read-only on local disk I/O errors (`errors=remount-ro`); already-open file descriptors on the old superblock remain invalid and must be reopened by applications.

**One incarnation, one module.** A module that was started anew (reboot, `rmmod` and `insmod`) holds none of the tokens of the one before it, serves none of its tables and remembers no recovery, while a journal may still name what was held. The others learn of it from the view and from nothing else, so a module never joins under an incarnation that another one had:

- The module draws a random boot id when it is loaded and reports it with its epoch (`STATS_GET`; epoch 0: it was never in a view). The configuration records with each node's incarnation the boot id it belongs to.
- Before `tesserad` pushes the first view into a module, it *claims* an incarnation for that boot id through the configuration store: the incarnation is raised, `down` is cleared and the boot id recorded, in one change that advances `view_epoch`. The claim names the incarnation it was made at and does nothing at another one, so one that arrives late takes nothing from a later module. A node just added has an incarnation no module had: its first module records its boot id without raising it.
- A module that is in a view already keeps its incarnation: mounts, tokens and roles outlive a restart of `tesserad`. The daemon does nothing to a module that is at a later view than the configuration it has read so far.
- If the record names another module than the one that is in a view (a second host with this node's identity), the daemon expels its module before it claims anew.
- The view carries the recorded boot ids (feature level 17, §18.4). A module refuses a view that names another one for its own node, and refuses a connection, dialled or accepted, of a peer whose boot id is not the one the view names; a connection that is up is closed when a new view names another. A daemon that breaks the rules therefore leaves its own node cut off, and the tokens of the earlier module stay held until the node is declared failed. Below feature level 17, peer boot ids are absent from the configuration and views and claims travel as general configuration CAS changes (§18.4).

The nodes whose view raises an incarnation treat the one before as failed (§15.1): its connection is closed, its requests are refused and drained by the NSD servers, its tokens wait for the replay of its journal. Its NSDs stay `up`: writes to them wait for the node meanwhile.

### 14.4 Disk leases

A node may do disk I/O, local or through an NSD server, only while it holds a lease:

- The leader renews its own lease while a majority answered within an election timeout. A follower renews only when it heard from the leader in the last 2 seconds and has applied everything the leader reported committed, so a node that comes back from a partition sees itself declared failed before it can renew.
- `tesserad` hands the lease to the module (`valid_ms`, `lease_ms`, `epoch`). The module tracks expiry on the monotonic boot clock (`ktime_get_boottime_ns`, which advances across guest suspend) and binds the lease to the view `epoch` for which it was granted, refusing any renewal whose `epoch` is behind the highest epoch already observed from a peer. The module checks lease validity before every disk or NSD request, again after waiting for one, and under a memory-ordered in-flight counter around every local bio and flush: without a valid lease, a request waits up to 30 seconds, then fails with `EIO`.
- **Coming to a new view.** The disk states of a view reach the module with `MOUNT_PREPARE` and count at once; its epoch, which the node's messages carry, follows with `SET_MEMBERSHIP`. In between the node must not act by the new states, as its peers could not tell. So `tesserad` first names the view that follows, with a `SET_LEASE` that has no time left (`valid_ms` 0). The module then takes itself to be behind that view as if a peer had named it: no disk I/O, local or through an NSD server, begins before a lease of that view, which `tesserad` hands out once the view is installed; no token is granted or taken. I/O already under way goes on, and `tesserad` does not wait for it, as it may hang on the very disk that is down in the new view; but a write that skipped a copy does not end before the node has the view. Nothing between the two messages needs disk I/O of the mounts or a token: the disks to serve are opened before, and what a mount has to do about its new settings runs on its own. If `tesserad` dies in between, the node stays without a lease until the daemon is back and installs the view. A module at no view yet, and one that only gets new settings or keys in its view, is not held up.
- When a view drops a member (or raises its incarnation), each NSD server immediately blocks new requests from the removed member, drains all in-flight NSD requests from that member, and only then advances its confirmed `fenced_epoch` to the new view epoch. Before replaying a failed node's journal (§15.1), the file system manager probes every reachable NSD server holding a non-down disk of the file system until each confirms `fenced_epoch` at or above the recovery view epoch; one that is unreachable (such as the server of a single-copy disk kept `up` on the failed node itself) is asked again until it answers or `lease_ms + 4 s` have passed, and so is one that has none of these disks open, which says nothing of the requests under way for others.

### 14.5 Fencing

- **NSD-server fencing**: NSD servers refuse requests from nodes outside their current view and drain in-flight requests from removed members before confirming the view for replay. Each view that removes members has a drain of its own; a server confirms a view only when no drain is left, of that view or any other, since a later view does not have the earlier one's members either. This fences every disk reached through a server.
- **Epoch-bound lease and peer-triggered self-fencing**: a node's own module stops its I/O when its boot-clock lease expires or when any **authenticated** incoming frame carries a `mem_epoch` newer than the lease's epoch (verified `HelloReply` proof on the dialer, any MAC-authenticated post-handshake frame on either side, or `Hello` only when transport authentication is disabled). Unauthenticated `Hello` frames never invalidate a node's lease. On seeing an authenticated newer epoch, the module invalidates its lease immediately and waits for all in-flight local bios and flushes to complete before replying or serving NSD requests. Because another node must complete an authenticated handshake and first sealed frame before touching this node's disk over NSD, local self-fencing completes before external I/O can begin.
- An expelled mount checks its expelled flag before every I/O attempt, including retries, so I/O queued before an expel never lands after the node rejoins.
- An expelled node has forgotten its tokens, and its journal still names them. Until it is a member again with a new incarnation it answers `TokRevoke` and `TokReport` with `Recovering`: a manager that has not come to the view without it would take "nothing held" for the token given up. A revoke or report question it got before it was expelled is refused after it came back, too.
- **Residual virtio queue window**: a bio already handed to the hypervisor's virtio queue before a VM pause cannot be cancelled from inside the guest; on resume it may complete on the local disk. Multi-copy replication, write intents (§12.4a), and repair upon rejoin reconcile any resulting divergence.

The table below shows which mechanism blocks a stale write issued by a VM that resumes after being paused longer than `failure_ms`:

| Copies | Failed node's local disk state | Write type | What blocks or reconciles the write on resume |
|---|---|---|---|
| ≥ 2 | Marked `down` | Data block | Remote copy writes are refused by NSD servers (`Fenced`/`StaleEpoch`); local copy is `down` (not read by cluster) and overwritten during repair upon rejoin. Any bio still inside guest is blocked by boot-clock lease expiry or peer-triggered self-fence on first frame. |
| ≥ 2 | Marked `down` | Journal commit | Must write and flush every non-down copy, including remote replicas; remote NSD servers refuse the commit, so the transaction never becomes durable. Local disk copy is `down` and repaired on rejoin. |
| ≥ 2 | Marked `down` | Metadata writeback | Remote replicas refused by NSD servers; local copy is `down` and repaired on rejoin; write intents (§12.4a) resolve any partial multi-copy write. |
| 1 (or no spare FG) | Kept `up` (no redundancy) | Data / journal / metadata | Boot-clock lease expiry blocks new bios after suspend; if hypervisor clock froze during pause, the first authenticated incoming peer frame (verified `HelloReply` or sealed RPC) self-fences and drains in-flight local bios before external access, and `tesserad` expels before renewing. Pre-pause bios already in the hypervisor virtio queue cannot be intercepted from inside the guest; write intents and fsck/scrub reconcile metadata. |

GPFS also offers SCSI-3 persistent reservations for shared LUNs; Tessera has no shared LUNs (§2).

### 14.6 Daemon–module control channel

A generic netlink family `tessera` (only `CAP_SYS_ADMIN`). Each command carries one attribute holding a body encoded by `tess-proto`, so C never parses payloads:

| Command | Purpose |
|---|---|
| `SET_MEMBERSHIP` | the view: epoch, members with IPv4/IPv6 endpoints, X25519 public keys, incarnations and their boot ids, cluster key, local X25519 private key, transport parameters |
| `SET_NSDS` | the NSDs this node serves |
| `MOUNT_PREPARE` | per file system: id, log slot, file system manager, active token managers, disks with NSD ids, servers, device paths and availability, slot owners, policy, copy counts, read policy, write cache, file heat settings; only for file systems that assign this node a slot |
| `SET_LEASE`, `EXPEL`, `WITHDRAW_FS` | lease, or without time left the view that follows (§14.4); node expel; per-file-system withdraw (§15.5) |
| `MKFS`, `ADD_DISK`, `ADD_SLOTS`, `SET_MAX_INODES`, `DISK_STATE`, `JOB_STEP`, `FSCK`, `SCRUB`, `POOL`, `ISCAN`, `DSCAN`, `QUOTA`, `FILESET`, `SNAPSHOT` | administration through a mount or a private handle |
| `STATS_GET`, `METRICS` | status and counters (including failing NSDs and unresponsive holders) |

`tesserad` pushes `SET_NSDS`, the `SET_LEASE` that names the view, and `MOUNT_PREPARE` before each new view (`view_epoch`), re-pushes `SET_MEMBERSHIP` whenever the module's epoch differs from `view_epoch` (after a module reload once it has claimed an incarnation, §14.3, or on a view change), re-pushes `MOUNT_PREPARE` alone when only the document `epoch` advances (settings-only change), and polls the module every second.

---

## 15. Failure Handling and Recovery

### 15.1 A failed node

When a view drops a node or has it in a new incarnation, every token shard (and the file system manager) of every file system in which it holds tokens:

1. Puts the node into recovery for its served partitions: acquires that conflict with its tokens, and acquires from the node itself, get `Recovering`; the requesters retry for up to 3 minutes. Tokens other nodes already hold keep working.
2. The **file system manager (FSM)** alone waits until the NSD servers have drained the node's requests (§14.4; a node that restarted writes no more itself, but a server may still have a request of it), opens a recovery handle on the node's log slot, replays its journal (§8.4), records on the slot's missed-update list the owners of images that skipped a down disk (§12.4), resolves its write intents (§12.4a), frees any unswitched blocks named by its move intents (§7.9), and writes a checkpoint.
3. Once replay finishes, the FSM drops the node's FSM-scoped tokens, sends `TokRecovered` to every active token manager of the file system (retrying until acknowledged in the current epoch) so every shard drops the node's tokens and POSIX locks (a table being rebuilt, too, those it was told of before the node went into recovery), and frees orphans whose last opener was that node. A shard acts on the notice only while it has the node in recovery: one sent again because its answer was lost finds the node back, with tokens granted since, and must leave those alone. When the node fails again, notices of the recovery before are not sent any more, and a late answer to one does not count for the next. One still under way may arrive after the FSM asked the shard about the new failure: a notice with an older call id than the last question of the FSM is void. So is one that waited at a shard for the FSM's report (§15.2) once that report has come: it is older than the report, which may name the node again. A shard still at an earlier view than the notice has the FSM send it again: it would put the node into recovery only when it gets there.

Two rules keep a returning node and its old journal apart. The FSM keeps the node out from the moment it asks the other shards what the node held, not only once they answered; if it held nothing, it is let in again. A shard keeps the node out from that question on, too, whether it held something or not, until `TokRecovered` comes: a withdrawn mount (§15.5) takes tokens of a shard without one of the FSM first. And a shard answers an acquire only from a node at its own view (`Recovering` otherwise): behind it, the shard would have a node that failed and came back asked for a token of its last life, and take its "nothing held" for the token given up. The view that counts is the one the asking node is at when it sends the request, a retry after a revoke included. The same holds for POSIX locks (§11.9). A request answered under a shard's own lock (§9.7) is checked against the view of the shard once that lock is held, not only when it arrives: a view installed in between may have expelled the sender or moved the shard.

A connection belongs to the incarnation the view names when it comes up: when the view names another, it is closed and made again. An incarnation belongs to one module (§14.3), so a peer that restarted comes up under a new one, with which the view has dealt with the old one already. Below feature level 17 the view does not name the boot ids, and a node of an older build may restart within its incarnation: a peer that comes up with another boot id under the *same* incarnation is treated as failed at once. The ids of a node's calls carry part of its boot id, so a late answer to a call made before a restart never passes for the answer to a new one.

A failed replay is retried; while it keeps failing, the tokens stay held on every shard. A node never recovers its own slot: a node that comes back as a new incarnation drops the roles and the recoveries it had queued before; the cluster's current view decides who recovers whom.

### 15.2 Manager failure and role changes

When a `manager` node fails, joins, or changes role (`tess node set --manager|--no-manager`), or when the FSM fails or is moved (`tess fs set-manager`), `tesserad` pushes the updated FSM and active manager list in `MOUNT_PREPARE` before the new view. `MOUNT_PREPARE` names the view its roles belong to, and they take effect when the module installs that view, not before: until then the manager of the old view grants tokens that a report asked for early would miss. With the new view:

1. Partitions whose HRW owner did not change keep their tables and continue serving without pause. This holds only from one view to the next: `tesserad` installs the newest view and may pass over others, in which another node may have owned the partitions and granted tokens in them. A node that passed over a view rebuilds every partition it serves as if it had just gained it.
2. A node that gained a subset of partitions (or the FSM key space) marks only those newly gained buckets as rebuilding and asks every member for the tokens and POSIX locks it holds in them (`TokReport`, scoped by `EXT_PART_MASK` at feature level 10), retrying in pages of at most 8,192 tokens until each answered. An answer counts only for the question it was asked with: when the node gains more buckets, or loses and regains some, it drops its open questions, asks every member it still waits for again, about all its rebuilding buckets, and ignores answers to the earlier ones. Such an answer says nothing of the buckets gained since, nor of tokens another manager granted since. A member likewise answers a later page only from the snapshot taken for that question, else it has the manager start over. The first page of a report replaces what the member reported before, tokens and POSIX locks. A member that turns out to need no recovery keeps what it reported for this rebuild, but not the POSIX locks it reported before it was put into recovery here: that recovery is over, and dropped them. From its report on, a member takes no grant made by an earlier manager of those buckets, whether or not the file system was mounted when it reported.
3. If the FSM moved (failover goes to the lowest-id node in the active manager pool, sticky without automatic failback), the new FSM recovers every blind node whose tokens nobody can report (failed nodes and log slot owners outside the view) and broadcasts `TokRecovered` to all active token managers. A member can be blind too: it failed, came back, and its journal was not replayed when the FSM changed. Its report says so (`EXT_RECOVERY`): it holds no token and has no journal of its own open (the file system is not mounted, its mount has not come to the journal yet, or it withdrew, §15.5). The new FSM recovers it. A member that holds a token was let in by an FSM that had replayed its journal; so was a withdrawn mount that got one since, though it holds none any more: replayed once more, its journal would take the tokens it gets meanwhile with it. A member without a log slot has no journal: its report is enough to let it in.
4. Two nodes never replay one journal at a time. A node that loses the FSM role gives up a replay before its next try, and does not answer the new FSM's `TokReport` until it has stopped. No member answers it before it has installed the new FSM's view: behind it, the member might still withdraw to the FSM before (§15.5), and the new one would never hear of it. The new FSM starts no replay before it has every report, and after the lease (§14.4), which the FSM before needs to stop, even if the node whose journal it is restarted meanwhile. Nor does it start one while it knows of a newer view than its own: it may have lost the role in it.
5. The FSM's own report names the nodes it recovers (`EXT_RECOVERY`), once it has all reports itself, and only at the asking node's view. A shard being rebuilt keeps those nodes blind and no others, also when the FSM is its own node, and whatever they reported: that may have been in a later life than the one whose journal is not replayed. If the FSM changes meanwhile, it asks every member again, also if the last report it waited for was that of the FSM before, which failed: nobody else named the nodes to recover. A shard not being rebuilt that has nodes in recovery asks the new FSM whether they still are. A holder that the shard's node itself saw restart (§15.1) keeps its tokens whatever the FSM says, `TokRecovered` included, until the FSM asks what it held (`TokFreezeWithdraw`) or a view has it in another incarnation: before, the FSM may not have heard of the restart, and speaks of a failure before it. An FSM that restarted counts as another one, though its node id is the same: it remembers no recovery, and its new incarnation says so to everyone. A manager that restarted grants with sequence numbers above those of its earlier life, since its new incarnation came with a new view. A member that left and came back during the rebuild is asked too; it stays blind until its report or the FSM says that its journal needs no replay. A shard that has not all reports yet answers the FSM's question what a node held (`TokFreezeWithdraw`) with "it may have held something".
6. Requests to rebuilding buckets are answered `Recovering` until both their reports and any blind node recoveries finish. A member declared failed while its report is pending is moved to blind recovery instead of waited for.

Clients route each request by `(fs_id, key)` to its current owner; a node that no longer owns a partition or FSM role answers `StaleEpoch`, and the client refreshes and retries.

### 15.3 Partitions and pauses

- A node cut off from the leader's side loses its lease and stops I/O; it is declared failed, recovered, and rejoins as a new incarnation once the network is back.
- A node frozen (VM paused) may resume after being declared failed: boot-clock expiry and peer-triggered self-fencing (on the first authenticated incoming frame — verified `HelloReply` or sealed post-handshake frame, or `Hello` only when transport auth is off — carrying a newer `mem_epoch`) invalidate its lease and drain in-flight local bios before answering handshakes or serving NSD requests, its remote I/O is refused by NSD servers, and its daemon expels it before renewing (§14.4, §14.5).

### 15.4 Whole-cluster restart

A mount of a `dirty` log slot replays it (§8.4). The first node to mount after all nodes went down also replays every other `dirty` slot through recovery handles before it lets operations run, then frees orphans.

### 15.5 Withdraw

A metadata I/O error makes the mount *withdraw* while the node stays a member (GPFS: a file system panic on one node):

- With `errors=remount-ro` (default) the mount turns read-only and keeps serving reads once recovered; with `errors=shutdown` everything fails.
- What each state of a mount lets start (`tess_core::mount`):

  | State | Reads | Changes | The node's own work (prefetch, reclaim, reports, operations shipped here) |
  | --- | --- | --- | --- |
  | mounting, unmounting | yes | yes | no |
  | mounted | yes | yes | yes |
  | withdrawn, `errors=remount-ro` | yes | read-only error | no |
  | withdrawn, `errors=shutdown` | I/O error | I/O error | no |
  | expelled, or shut down by force | I/O error | I/O error | no |

- A mount withdraws once, also while it is mounting or unmounting, unless it is expelled or being shut down: it answers revokes until it is gone, and "nothing held" after a commit that failed would let another node change what this journal names. A mount that is up tells the file system manager in the background; one that comes or goes tells it as it ends. A mount that withdraws while it comes up fails.
- The mount drops its cached metadata (dirty too) and queued I/O, forgets its tokens without giving them back, and sends `TokWithdraw` to the file system manager every second until answered. At feature level 10, the FSM first freezes the node's held tokens into recovery across all active token managers (`TokFreezeWithdraw`) before acknowledging `TokWithdraw`, then replays the node's journal (§15.1) and broadcasts `TokRecovered` to release them; until the withdraw is acknowledged the node refuses revokes, and reports what it holds to the FSM only, since it must not say it holds nothing while any shard may still believe its claims. This belongs to the node, not to the mount: it holds as well when the mount was stopped by `WITHDRAW_FS` or by a shutdown that could not checkpoint its journal, and it goes on after an unmount. A withdrawn mount starts no write any more, and `TokWithdraw` is sent only once every write it had started has ended: one that landed after the replay would overwrite what the next holder of the token wrote. A requester whose revoke is refused this way fails with `Recovering` and tries again later. Before these writes have ended the node does not answer the FSM's `TokReport` either: the FSM would start the replay for that. The acknowledgement counts only as the answer to the last request, sent in the node's current view, and only while the node knows of no newer one. The FSM takes a repeated request for another withdraw once the first one is over, and releases the tokens taken since; and an FSM ahead of the node froze the tokens at the managers of its own view only, not at one the node still answers. If the FSM has the node report that it holds nothing before a new grant shows that the journal was replayed, it replays it again: the node withdraws once more. The acknowledgement counts only from the current FSM: if the role moves before a new grant shows that the journal was replayed, the node withdraws again, to the new FSM, and takes no grant until that one acknowledged. Nor does a node withdraw while it has heard of a later view than its own: it may have reported to a manager of that view, which would not learn of a recovery of the view before.
- Then the mount drops its clean page cache; reads take tokens again. Unmount skips the journal (it was replayed). A new mount on the node waits until a withdraw of the file system is acknowledged, whether the withdrawn mount is gone or its superblock stays referenced after a lazy unmount; that one is unregistered and a fresh superblock opened.
- A forced shutdown (`FS_IOC_SHUTDOWN`) that did checkpoint its journal needs no withdraw: the mount starts no write any more, waits until every write it had started has ended, and only then says that it holds nothing.

### 15.6 Internal errors

A Rust panic means the module's state can no longer be trusted (`panic=abort`: nothing unwinds, the panicking call holds its locks). GPFS treats an internal assertion the same way: the daemon stops and the node is expelled. Tessera:

1. Marks the module poisoned and logs the panic with a stack trace. The panicking task never returns; it sleeps for good, holding its locks.
2. Fences the node at once: its disk lease counts as expired, so no disk I/O is issued; its NSD server refuses requests; incoming kernel connections are closed. No Rust code runs on the poisoned state again.
3. `tesserad` sees the poisoned module in its next poll and has the configuration leader declare the node failed (§14.3), so the token servers recover its journals and tokens (§15.1). It does not rejoin.

The other nodes carry on after the usual recovery. On the poisoned node, processes using Tessera fail or wait until the node is rebooted; the rest of the host keeps running. A panic is a bug: the log names its source location.

### 15.7 Failure catalog

| Failure | Detected by | Effect | Handling | Operator |
|---|---|---|---|---|
| Node crash or power loss | leader: silence + kernel ping loss (or `lease_ms + failure_ms`) | its tokens' objects wait ~35 s | expel, lease/NSD-drain fencing, replay, tokens freed; its disks `down` (`node_fail`) | auto-repaired on rejoin (`auto_nsd_start`), else `tess nsd start` |
| `tesserad` killed | systemd restarts it; leader if it stays away | none if back within `failure_ms` | module keeps working on its lease | — |
| Network partition of a node | leader | as a crash for the others; the node's mounts fail | expel; rejoin when the network returns | auto-remounted (`auto_remount`) and auto-repaired (`auto_nsd_start`), else remount and `tess nsd start` |
| VM paused | leader | as a crash | expel; fenced by NSD servers and peer self-fencing | auto-remounted (`auto_remount`), else remount |
| Token server / FSM node fails | leader | token requests wait | role moves, partitions rebuilt from reports, failed nodes recovered | — |
| Leader fails | Raft | configuration changes wait an election | new leader | — |
| Quorum lost | Raft | no configuration changes; leases expire | everything waits | bring quorum nodes back |
| Disk device errors | I/O path | reads use other copies | disk declared down (`io_error`) if redundant, else withdraw | fix device, `tess nsd start` |
| Disk lost for good | operator | blocks with one copy unreadable | — | `tess fs remove-disk --force` |
| Corrupt metadata copy | block check | none (other copy read) | rewritten from a good copy | `tess fs scrub` |
| All copies of a metadata block bad | block check | operations on that inode fail `EUCLEAN` | mount stays | `tess fs fsck --repair` |
| Holder does not answer a revoke | revoke deadline (§9.3) | requester waits 45 s of silence, at most 150 s if the holder says it is busy | per-FS `WITHDRAW_FS` first; escalated to node expel after 15 s grace | the holder's log names what the revoke waited for |
| Metadata write error | I/O path | mount read-only | withdraw, journal recovered by another node | fix, remount |
| Internal error (Rust panic) | panic handler | Tessera stops on that node | node fenced and declared failed, recovered as a crash | report the bug, reboot the node |

---

## 16. Snapshots, Filesets, Quotas, Extended Attributes and ACLs

### 16.1 Snapshots

GPFS global and fileset snapshots: read-only, copy-on-write, created instantly. A global snapshot holds the whole file system, a fileset snapshot the inode space of one independent fileset (§16.2).

- `tess snapshot create MOUNT NAME [--fileset F]`, `delete MOUNT NAME`, `list MOUNT` (GPFS `mmcrsnapshot [-j]`). Names are unique in the file system. A global snapshot is read under `MOUNT/.snapshots/NAME`, a fileset snapshot under `ROOT/.snapshots/NAME` while the fileset is linked (`ROOT` being its root directory; snapshots of an unlinked independent fileset can still be created, listed and deleted by `--fileset`); `.snapshots` is found by name and not listed.
- **Scope.** A snapshot entry names its space: 0 for the whole file system, else an independent fileset. An inode's space is its fileset's (§16.2).
- **Creation** takes the barrier in `XW` (every node commits and pauses, then reads the snapshot and fileset tables again), writes the snapshot entry with the next id in a free slot, and releases it. At most 256 snapshots exist at once; ids stay below 2^22 over the file system's life.
- **Copy on write.** Every block pointer carries the snapshot epoch it was allocated in (`birth`). An inode's **copy target** is the newest valid snapshot covering its space: the newest global one or the newest of its space, whichever is newer (without fileset snapshots, the newest snapshot). A block of a user inode born before its copy target is shared: a write maps a new block (data copied first, directory and indirect blocks copied in the transaction), and a block the file drops goes to the copy target's dead list, with its space, instead of being freed. The first change of such an inode after its copy target copies its record into the target's shadow records.
- **Shadow files.** Slots 0–255 live in the 16 shadow inode files (inodes 16–31): slot `s` in file `16 + s mod 16` from logical block `(s / 16) · 2^33`, its records at their inode file positions, its dead list 2^32 blocks further. A slot below 16 counts its dead list in its file's size, the others in their dead list's first entry. A snapshot's records and dead list are covered by its file's `InodeObj`; a new snapshot takes a free slot in the file holding the fewest snapshots, so the copy targets of different spaces seldom share a file's token.
- **Reading** a snapshot resolves an inode through the shadow records of that snapshot and every newer one, then the live inode (GPFS *ditto* resolution): a record is copied only into a snapshot covering the inode's space at the time, an inode keeps its fileset for life, and freeing it is a change, so the first copy found is the inode as the snapshot saw it. Every tree reached from there is immutable. A fileset snapshot shows only its space: a directory of another space reached from it (the root of an independent fileset made inside) is empty, as in GPFS. Kernel inode numbers of snapshot files are `id << 40 | ino` (user inodes stay below 2^40); they take no range or open tokens.
- **Deletion** runs in resumable steps: each record the snapshot holds moves to the nearest older snapshot covering the record's space if that one lacks it (the record of a free inode, to the nearest older snapshot); each dead block born before the nearest older snapshot covering its space moves to that one's dead list, the others are freed; then its records and dead list are freed.
- Quotas count live data only; blocks held only by snapshots are not charged.

### 16.2 Filesets

GPFS dependent and independent filesets, junctions and per-space inode limits (`mmcrfileset`, `mmlinkfileset`, `mmunlinkfileset`, `mmchfileset`, `mmdelfileset`):

- Every fileset has a permanent `FSET_ROOT` root directory inode (`d.fileset == id`); files, directories and symlinks inherit the fileset of the directory they are created in. The fileset table (inode 7, block 0, up to about 500 filesets) is covered by `FsGlobal{3}`.
- **Creation** (`tess fileset create`): either *unlinked* (`--mount MOUNT`, allocating a fresh root directory whose `parent_hint` names itself, detached from the live namespace) or *linked* (`-J PATH` / `DIR`, creating a new directory entry at `PATH` or adopting an empty directory). `rename`, `unlink` and `rmdir` on a fileset root fail with `EBUSY`; `rename` and `link` across filesets fail with `EXDEV`.
- **Linking and unlinking** (feature level 11, §18.4): `tess fileset link NAME PATH` inserts an unlinked fileset's root directory at a new entry `PATH` under the barrier (`FsGlobal{1}` in `XW`). `tess fileset unlink MOUNT NAME [--force]` removes a linked fileset's entry from its parent directory while preserving all of its inodes, blocks, quotas and snapshots. Unlinking fails with `EBUSY` if any child fileset is still linked inside it, or (without `--force`) if any mounted node holds an open file or working directory in it, or a node of the view that may have the file system mounted does not answer; unlinking and linking bump `meta_gen` across nodes to revalidate cached dentries, and NFS export lookups into an unlinked fileset answer `ESTALE` until it is linked again.
- **Sub-filesets and inode spaces.** Every fileset fixes its `inode_space` at creation: an **independent** fileset (`--independent`, GPFS `--inode-space new`) defines space `id`; a **dependent** fileset belongs to space `0` or to an independent fileset's space (from its parent at linked creation, or `--inode-space FSET` at unlinked creation). An independent fileset may be linked under any directory of any fileset; a dependent fileset may only be linked under a directory of the same `inode_space` (`EXDEV` otherwise), so an inode's space never changes over its life (§16.1).
- **Inode space limits** (`--max-inodes N`, `tess fileset set-max-inodes MOUNT NAME N`; GPFS `--inode-limit`, feature level 11): an independent fileset has its own optional hard cap on total allocated inodes across its space (itself and its dependent sub-filesets), enforced even when file-system quotas (§16.3) are off and returning `ENOSPC` when full. Inodes still come from the shared inode regions; per-space usage and 1,024-inode shares live in block 1 and per-log-slot ledger blocks of inode 7 under `Quota{SPACE, space}`, folded at commit like quotas so concurrent creates do not contend.
- **Deletion** (`tess fileset delete MOUNT NAME`, GPFS `mmdelfileset`): deletes an unlinked fileset (empty or non-empty) once it has no fileset snapshots and no remaining dependent sub-filesets in its space. Marking the entry `deleting` and removing it once finished take the barrier (`FsGlobal{1}`) in `XW`; between those two steps, bounded crash-resumable transactions under the barrier in `RO` remove entries bottom-up from the fileset's root directory (freeing large files' blocks in place before unlinking them, preserving hard-linked targets until their final link, and handing blocks and records shared with older snapshots to their shadow files, §16.1), sweep `UsedFlagged` orphans of the fileset from the inode map, and fall back to a bounded inode-map scan only if an independent fileset's space ledger or fileset quota ledger still shows remaining inodes (or on pre-level-11 filesets without explicit space ledgers), keeping every step's token set and cache footprint bounded without stalling other nodes. Deleting an empty linked fileset first flushes queued background orphan reaping locally and across peer mounts (prompting peers via non-blocking `FSET_CHECK` kicks so no peer worker waits on reaping or range revokes, §11.10), then under the barrier in `XW` verifies that neither live entries (`ENOTEMPTY`) nor open or unreaped orphan inodes in the fileset or its space (`EBUSY`) remain before demoting its root back into an ordinary directory of its parent fileset and clearing its space ledger if independent.
- `tess fileset list` shows each fileset's link state, junction path, inode space, space inode limit/usage, and (with quotas, §16.3) fileset bytes and inodes; `tess fileset of PATH` shows the fileset of a path.

### 16.3 Quotas

GPFS user, group and fileset quotas on bytes and inodes, with soft limits, grace periods and hard limits.

- Quotas are off unless the file system is made with them (`tess fs create --quota`, GPFS `mmcrfs -Q yes`; GPFS too defaults to `-Q no`): every create, allocation and free otherwise charges a user, a group and a fileset ledger. `tess-tools quota on|off` switches an unmounted file system offline: on makes the empty quota files and counts usage from the inodes with an fsck repair pass; off frees the quota files' blocks a bounded batch at a time, then their records. Without quotas the quota files' records are free, charging is skipped, `tess quota set` and `report` fail with `EINVAL` (`tess` says quotas are off) and fsck skips the quota checks.
- Three quota files (inodes 8, 9, 10). Each holds 64-byte **limit records** (by id) and per-log-slot **ledger records**: a node charges only its own ledger, so usage is exact, crash-safe (journaled with the operation) and never moves between nodes.
- For an id without limits, changes are collected per id and folded into the ledger in the commit that carries the operations.
- For an id with limits, a node draws **shares** (64 MiB, 1,024 inodes) from the limit record under the id's `Quota` token and charges against them without messages; near the limit, shares shrink to the exact need, and unused shares go back when they exceed twice a share. A soft limit starts a 7-day grace period.
- Quota is charged when blocks are mapped. When a node's cluster dirty-data budget is exhausted, writes reserve their blocks immediately (§10.6), so `EDQUOT` comes from `write()`.
- `tess quota set FS --user|--group|--fileset ID --bytes --inodes`, `tess quota report FS`; offline fsck recounts usage and repairs ledgers.

### 16.4 Extended attributes

- Namespaces `user.`, `trusted.`, `security.` and `system.` (POSIX ACLs). `listxattr` hides `trusted.` from callers without `CAP_SYS_ADMIN`.
- An inode's attributes are one list sorted by name, inline at the end of the inode tail when it fits, else in one extended attribute block (up to one block, 64 KiB, in total) owned by the inode under its `InodeObj` token. Freeing that block requires `XW`, so no node keeps a freed block cached.

### 16.5 ACLs

POSIX.1e ACLs as `system.posix_acl_access` and `system.posix_acl_default`, through `get_inode_acl`/`set_acl` with the kernel's ACL cache: inherited at create, updated by `chmod`; a node drops cached ACLs of inodes whose tokens it loses. Inode attributes (`Attr`, `DirAttr`) carry `NO_XATTR` whenever `xattr_len == 0` and `xattr_blk` is a hole, and installing them calls `cache_no_acl`, records a record-token-generation-validated `no_xattr` hint on the VFS inode, and marks `S_NOSEC` (`inode_has_no_xattr`) so permission, privilege-removal (`security.capability`), `getxattr` and `listxattr` checks on inodes without extended attributes return without taking `meta_rwsem` or calling into the core. Any `setxattr`, `set_acl`, attribute refresh without `NO_XATTR`, or loss/reclamation of the inode's record or object token clears both `no_xattr` and `S_NOSEC`. GPFS NFSv4 ACLs are not offered.

---

## 17. Storage Pools and Policy

GPFS's ILM policy language, with the rule kinds and attributes listed here.

### 17.1 Rules

```
RULE 'ckpt' SET POOL 'fast' LIMIT(90) REPLICATE(2) WHERE NAME LIKE '%.chk'
RULE 'large' SET POOL 'slow' FAST_TIER_RANGE(64 MiB) FOR FILESET('work') WHERE NAME LIKE '%.bin'
RULE 'default' SET POOL 'slow'
RULE 'keep' EXCLUDE WHERE NAME LIKE '%.pin'
RULE 'tiers' GROUP POOL 'gpool' IS 'fast' LIMIT(80) THEN 'slow' LIMIT(99)
RULE 'repack' MIGRATE FROM POOL 'gpool' TO POOL 'gpool' WEIGHT(FILE_HEAT)
RULE 'age-out' MIGRATE FROM POOL 'fast' THRESHOLD(85, 70) TO POOL 'slow' LIMIT(95)
    WEIGHT(CURRENT_TIMESTAMP - ACCESS_TIME) WHERE FILE_SIZE > 1048576
RULE 'purge' DELETE FROM POOL 'slow' WHERE DAYS(CURRENT_TIMESTAMP - ACCESS_TIME) > 30
RULE 'list' LIST 'big' WHERE KB_ALLOCATED > 1048576
```

- Rule kinds: `SET POOL` (placement, optionally `LIMIT(pct)`, `REPLICATE(n)`, `FAST_TIER_RANGE(bytes)`, `FOR FILESET(...)`), `GROUP POOL` (`IS 'p1' [LIMIT(pct)] THEN 'p2' [LIMIT(pct)] ...`), `MIGRATE` (with `FROM POOL`, `THRESHOLD(hi, lo)`, `WEIGHT`, `TO POOL`, `LIMIT(pct)`, `FAST_TIER_RANGE(bytes)`, `FOR FILESET(...)`), `EXCLUDE` (`FROM POOL`, `FOR FILESET(...)`), `DELETE` (`FROM POOL`, `FOR FILESET(...)`), `LIST`.
- Attributes: `NAME`, `PATH_NAME`, `FILE_SIZE`, `KB_ALLOCATED`, `USER_ID`, `GROUP_ID`, `MODE`, `ACCESS_TIME`, `MODIFICATION_TIME`, `CHANGE_TIME`, `CREATION_TIME`, `POOL_NAME`, `FILESET_NAME`, `NLINK`, `FILE_HEAT`; functions `LIKE`, `DAYS`, `HOURS`, `LENGTH`, `LOWER`, `UPPER`, `CURRENT_TIMESTAMP`, size units; SQL null semantics on 64-bit integers and strings.
- Rules are text in the file system's configuration entry (`tess policy set|show`), validated when set (bounded: 64 KiB, 256 rules, 256 nodes and 32 levels per rule, no loops; pools and group pools must exist) and sent to every module with `MOUNT_PREPARE`; mounts use a new policy at once.

### 17.2 Placement and data tiering

- At creation of a regular file the kernel evaluates `SET POOL` rules in order with what is known then (name, fileset name, uid, gid, mode, times). A rule with `LIMIT(pct)` is skipped when the target pool's occupancy (from the allocation manager's summary plus local uncommitted deltas, or the local count before the summary is complete) is at least `pct`%, or when the pool has no ready space, falling through to the next rule. The first match sets the file's pool, copies (`REPLICATE`), and fast-tier range (`FAST_TIER_RANGE`, rounded up to whole blocks). Without a match the file goes to the file system's default pool.
- **Offset-based data tiering** (`FAST_TIER_RANGE`, `tess file set-fast-range PATH SIZE`; GPFS `fastTierPool` / `gpfs.DataTiering`, feature level 9): when the file system has a fast tier pool (`--fast-tier`) and a file has `fast_tier_blocks > 0`, logical blocks `0..fast_tier_blocks` allocate in the fast tier pool and blocks `>= fast_tier_blocks` allocate in `inode.pool`. If the fast tier pool runs out of space, blocks below `fast_tier_blocks` spill to `inode.pool` and set `ILL_PLACED` on the inode rather than failing with `ENOSPC`.

### 17.3 Migration, scans and automatic tiering

- `tess file migrate PATH --pool P`, `tess file set-fast-range PATH SIZE`, and `MIGRATE` rules move a file's blocks one 2,048-block window at a time under that window's byte-range token in `XW` and the VFS inode and invalidation locks: up to 64 blocks per step are allocated in each block's target pool (the fast tier pool below `fast_tier_blocks`, `P` from `fast_tier_blocks` on), copied, flushed, and switched in the block map with the old blocks freed, releasing the locks and unpinning the range token between steps and before `job_mibps` throttling, stopping at step boundaries on a fatal signal, and clearing `ILL_PLACED` when complete. Unwritten blocks move without a copy.
- `tess policy run FS [DIR]`: without `DIR` (and without `--dry-run`), submits a cluster `policy` job (§18.2) executed by `tesserad` on the file system's policy coordinator (`token_server` when active and mounting `FS` read-write, otherwise the lowest-id active node that mounts `FS` read-write), reporting live visited inodes and migrated/deleted counts in `tess job list` (`JobCmd::Progress`) and stopping cleanly on `tess job cancel`. With `DIR`, runs locally over `DIR` (supporting `--dry-run`, `LIST` output, and subtree scopes). Each pass checks pool occupancies (`POOL` `STAT`) up front and returns at once when every active rule is gated by `THRESHOLD(hi, lo)` and its source pool is below `hi`%. Otherwise it scans allocated regular inodes sequentially in batches (`ISCAN`, up to 256 inodes per call in 16-inode read-unlocked steps, reading `btime`, `fileset`, `pool`, `fast_tier_blocks` and `FILE_HEAT` straight from the inode file, decoding the fileset table lazily, yielding early when foreground VFS activity is present, and shedding newly acquired read-only tokens when each batch finishes). When a rule references `NAME` or `PATH_NAME`, runs `LIST` or `DELETE`, or scopes to a subtree, paths are assembled in user space from a stateless sequential directory-block scan (`DSCAN`, up to 512 `(dir_ino, parent_ino, child_ino, name)` entries per call in read-unlocked steps, yielding under `job_qos` and shedding newly acquired read-only directory tokens without instantiating VFS dentries or inodes). `EXCLUDE` rules skip matching files from later `MIGRATE`, `DELETE` and `LIST` rules. `DELETE` unlinks matching files in parallel across worker threads (`job_workers` by default, clamped to `1..=16`) sharded by parent directory so workers do not contend on the same directory lock. `MIGRATE` sorts candidates by `WEIGHT`, skips targets at or above `LIMIT` (99% by default), stops when the source pool reaches `lo`%, and moves files in parallel across worker threads (`job_workers` by default, clamped to `1..=16`) by `(ino, generation)` (`POOL` `MIGRATE_INO`, re-checking generation before moving).
- **Group pool repack** (`GROUP POOL`): a `MIGRATE` rule whose `TO POOL` names a group pool orders matching files across its source pool(s) by `WEIGHT` descending and assigns the highest-weight files to each member pool in `IS ... THEN ...` order up to that member's `LIMIT`. Demotions out of preferred pools run before promotions into them so preferred pools never overflow during repack; files already in their assigned pool stay in place without I/O.
- **Automatic watermark pass and cron-scheduled repack** (`params.auto_policy_secs`, default 60 s, 0 disables; `params.auto_repack`, UTC 5-field cron schedule or `@hourly`/`@daily`/`@weekly`/`@monthly`, empty disables; GPFS `lowDiskSpace` / `noDiskSpace` and scheduled `mmapplypolicy`): on the file system's policy coordinator (`token_server` when active and mounting `FS` read-write, otherwise the lowest-id active node mounting it read-write), `tesserad` checks pool occupancies every `auto_policy_secs` and when the module reports an out-of-space data pool, running a `THRESHOLD`-only pass whenever a pool reaches a rule's high mark, and at each matching minute of `auto_repack` submits a full `policy` job (covering `GROUP POOL` repacks and unconditional `MIGRATE` rules) when no job is running on the file system. Coordinator ownership moves automatically when the file system manager or mount state changes.
- `tess fs migrate FS --to P` moves every file of a file system as a job.

### 17.4 File heat

- `FILE_HEAT` (GPFS `fileHeatPeriodMinutes`, `fileHeatLossPercent`, feature level 9) tracks per-file access temperature as a 16.16 fixed-point exponential moving average stored in `DiskInode` (`heat` and `heat_period`).
- When `params.file_heat_period_mins > 0`, a user read of a regular file that misses the page cache (or an `O_DIRECT` read) decays `heat` by `(100 - file_heat_loss_pct)%` for each tracking period elapsed since `heat_period`, adds `1.0` (`65536`), and writes `(heat, cur_period)` alongside the access-time update (at most once per 60 s per inode). Page-cache hits do not count.
- Policy evaluation (`ISCAN`) decays `heat` lazily to the current tracking period in integer arithmetic without writing cold inodes.
---

## 18. Administration

### 18.1 Commands

One CLI, `tess`, talking to the local `tesserad` (root only). Every command corresponds to a GPFS command:

| `tess` | GPFS | Function |
|---|---|---|
| `cluster create`, `key`, `join-key`, `show`, `status`, `set` | `mmcrcluster`, `mmlscluster`, `mmchconfig` | cluster, key, parameters |
| `node add`, `set`, `remove`, `list`, `status` | `mmaddnode`, `mmchnode`, `mmdelnode`, `mmgetstate` | nodes and manager roles |
| `nsd create`, `delete`, `list`, `stop`, `start` | `mmcrnsd`, `mmdelnsd`, `mmlsnsd`, `mmchdisk stop/start`, `mmlsdisk` | NSDs |
| `fs create`, `list`, `delete`, `mount`, `prepare`, `set-manager` | `mmcrfs` (`-F`), `mmlsfs`, `mmdelfs`, `mmmount`, `mmchmgr` | file systems and FSM placement |
| `fs add-disk`, `remove-disk [--force]` | `mmadddisk`, `mmdeldisk [-p]` | disks while mounted |
| `fs add-slots` | recovery logs added as nodes mount | log slots while mounted (§18.3) |
| `fs set-max-inodes` | `mmchfs --inode-limit` | raise maximum inodes while mounted (§18.3) |
| `fs restripe [--replicate]`, `fs migrate`, `fs trim [--pool POOL]` | `mmrestripefs -b`, `-r`, `-p`, `mmreclaimspace` | restripe, migrate and space reclaim |
| `fs set-copies [--meta]`, `file set-copies`, `file copies` | `mmchfs -r/-m` + `mmrestripefs -R`, `mmchattr -r`, `mmlsattr` | replication |
| `fs set-read-replica` | `mmchconfig readReplicaPolicy` | read copy |
| `fs set-write-cache` | `mmchfs --write-cache-threshold` | small synchronous writes logged first (§8.6) |
| `fs scrub [--repair [--exclude NSD,…]]` | `mmrestripefs --check-conflicting-replicas`, `diskReadExclusionList` + `mmrestripefile -c` | replica compare and repair |
| `fs fsck [--repair]` | `mmfsck` (offline) | consistency check |
| `pool list`, `file pool`, `file migrate`, `file set-fast-range` | `mmlspool`, `mmlsattr`, `mmchattr -P`, data tiering | pools and per-file fast tier range |
| `policy set`, `show`, `run` | `mmchpolicy`, `mmlspolicy`, `mmapplypolicy` | policy |
| `rm -rf [--jobs N]` | `mmapplypolicy` (`DELETE`) | parallel recursive directory/file removal |
| `fileset create`, `link`, `unlink`, `set-max-inodes`, `delete`, `list`, `of` | `mmcrfileset`, `mmlinkfileset`, `mmunlinkfileset`, `mmchfileset`, `mmdelfileset`, `mmlsfileset` | filesets, junctions, sub-filesets and inode space limits (§16.2) |
| `snapshot create`, `delete`, `list` | `mmcrsnapshot` (`-j`), `mmdelsnapshot`, `mmlssnapshot` | global and fileset snapshots (§16.1) |
| `quota set`, `report` | `mmsetquota`, `mmrepquota` | quotas |
| `job list`, `show`, `wait`, `cancel` | (`mmrestripefs` progress) | jobs |
| `upgrade status`, `commit` | `mmchconfig release=LATEST` | rolling upgrade |
| `metrics` | `mmperfmon query` | counters |
| `s3 node add`, `remove`, `list`, `s3 set`, `s3 show` | `mmchnode --ces-enable`, `mmces service enable S3`, `mms3 config change` | S3 nodes and settings (§18a) |
| `s3 account create`, `list`, `update`, `delete` | `mms3 account create`, `list`, `update`, `delete` | S3 accounts |
| `s3 bucket create`, `list`, `delete` | `mms3 bucket create`, `list`, `delete` | S3 buckets |

### 18.2 Parallel jobs

- Whole-file-system work runs as jobs: restripe, re-replication, repair of a disk, disk emptying, pool migration, metadata copy changes, daemon-routed policy runs (`policy`), and space reclamation (`trim`, GPFS `mmreclaimspace`).
- A job lives in the configuration (`[[job]]`, changed by job commands of the configuration store without an epoch change). Block-copy jobs are split into chunks of 16,384 inodes; `trim` jobs are split into chunks of 1 `(pool, region)` unit across all pools (or one pool named by `--pool`); every `tesserad` that mounts the file system read-write checks its local configuration before issuing a Raft `JobCmd::Claim`, runs claimed chunks in its module (`JOB_STEP`), and reports them done or failed. A `policy` job is claimed as a single whole-file-system pass by the file system's policy coordinator (`token_server` when active and mounting the file system read-write, else the lowest-id active node mounting it read-write), running the policy engine there, publishing periodic progress (`JobCmd::Progress`), and polling the configuration store for `tess job cancel` or preemption. A claim records the node's incarnation: chunks of a node declared failed, restarted or rejoined since go back to the pool, and a chunk whose mount failed under it (the node was expelled, or the mount withdrew) is given back rather than failing the job. At feature level 15+, jobs on a file system are prioritized (`repair` > `empty-disk` > `replicate`/`replicate-meta`/`restripe`/`migrate` > `policy`/`trim`): submitting a strictly higher-priority job moves a running lower-priority job to `paused` at its current chunk boundary (or stops a running policy pass and re-queues it), and completing, failing or cancelling the higher-priority job automatically resumes the highest-priority `paused` job; equal-priority jobs remain mutually exclusive. A submission answered "retry" by the configuration store may still have gone in, and its resend is refused as a second job: the submitter takes a job of its kind on the file system made since for its own.
- **Space reclamation (`trim`).** For each `(pool, region)` in its chunk, a worker acquires and pins `AllocRegion { pool, region }` in `XW` in bounded batches of up to 256 MiB of contiguous wholly free 64 KiB blocks on `Ready` and `Up` disks (skipping blocks quarantined by uncommitted frees or already being trimmed). While a batch's discard I/O runs outside `s->meta_rwsem`, its block ranges are recorded in `AllocState`'s active trim set so local allocations on the same node skip them and `AllocRegion(XW)` stays pinned so no other node can allocate them; uncertain remote `NsdDiscard` calls settle via `NsdSettle` before the ranges are released and the token is unpinned. Because `NsdDiscard` transfers no data bytes, `trim` does not apply byte-rate `job_mibps` throttling, yielding briefly (`usleep_range`) between 256 MiB batches when foreground I/O is active (`job_qos`). Tessera does not expose the per-mount `FITRIM` ioctl so per-node `fstrim.timer` jobs skip cluster mounts; instead `tess fs trim` submits a non-blocking cluster job by default (`--wait` blocks with live progress) and `params.auto_trim` accepts a 5-field UTC cron schedule (or `@hourly`, `@daily`, `@weekly`, `@monthly`) driven once per matching minute by each file system's coordinator.
- In a chunk, metadata work for repair, moving metadata off a disk, and changing metadata copies runs per inode in bounded windows of at most 64 metadata blocks (resuming where the last step stopped): user inodes hold only their own `InodeObj` (`RO` for single-disk repair, `XW` for moving copies or changing replica count) and `InodeRec` tokens, and non-root `INODE_FILE` blocks hold `InodeObj{1}` plus the block's `InodeRec` units. The barrier `XW` is taken only for fixed system files (disk, pool, snapshot, journal, allocation tables) and block 0 of `INODE_FILE`, so maintenance jobs never induce periodic cluster-wide stalls across user inodes.
- **Tokens ahead.** The steps go one inode at a time, but each costs a round trip to the token server, and a node that was writing the inode commits before giving it up: about 20 ms under load, one after another. So before its steps reach them, the job fetches the object and record tokens of the next 16 inodes of its scope at once (unpinned: one taken back before its step is fetched again then), and their holders' commits overlap. A repair that visits every inode reads each inode region's allocated inodes once, not once per inode (each read needs that region's token, which the node creating files in it holds in `XW`); inodes allocated afterwards are written to every copy, the disk being repaired too, and need no repair.
- Each regular file's data moves one 2,048-block window at a time under that window's range token in `XW`, in batches of 64 blocks that are copied, flushed and switched, releasing the inode locks and range pin before `job_mibps` throttling.
- **Copies in flight and maintenance QoS.** As GPFS restripes with several worker threads per node (`pitWorkerThreadsPerNode`), a node moves `job_workers` files of a chunk at once (module parameter, 4 by default, 1–64), each worker taking the next of up to 64 files gathered as soon as it is done with one (one slow file does not hold the others), and copies each batch's blocks at once: blocks next to each other on both the old and the new copy go as one read and one write of up to 1 MiB, the batch's copies run in parallel, and each disk written is flushed once before the switch. (One block read and written at a time, a repair rewrote 28 MiB/s on disks that take 150.) A node's job I/O can be capped at `job_mibps` MiB/s (module parameter, 0 for no cap, as GPFS QoS caps its maintenance class) so a repair leaves room for applications. With `job_qos` enabled (module parameter, `true` by default; GPFS `mmchqos --qos maintenance`), foreground VFS operations update a jiffy-granular node activity stamp: while foreground I/O was active within the last 250 ms, block-copy pacing scales down to 25% of `job_mibps` (at least 4 MiB/s, or a 64 MiB/s ceiling when `job_mibps` is 0) and `ISCAN` and `DSCAN` yield early between bounded steps; when the node is idle, maintenance runs at full rate.
- Repair jobs visit only inodes on the missed-update lists (§12.4).

### 18.3 Disks while mounted

- **Add** (`mmadddisk`): on a node that mounts the file system, the disk is opened, its allocation map segments are built and it is appended to the disk table, all under the barrier; the descriptor's next generation names it. Other nodes reload the disk table when they get the barrier back and open the disk (waiting up to 60 s for the configuration that names it). A node that adds a disk first opens the disks other nodes added that it has not opened yet, waiting up to 60 s for its configuration to name them as well, so the new disk is the next one of its mount: one added a moment before elsewhere was otherwise taken for the new disk, whose fresh label then failed the check of a disk of the file system. An add that fails before its disk is in the disk table leaves the mount's disks as they were (its disk closed): kept, they differed from the configuration from then on, and every later add on that node failed. New files use it at once; `tess fs restripe` spreads existing ones.
- **Remove** (`mmdeldisk`): recorded as a durable operation (`[[op]]`, `RemoveDisk`) in the configuration and driven by `tesserad` through four idempotent stages: `mark` (the disk goes `emptying` under the barrier and leaves the descriptor set), `move` (a job moves its metadata copies, then its data copies, to other disks of other failure groups), `remove` (it is marked `removed` in the disk table), and `config` (its index is recorded in `removed` in the configuration and its NSD freed). Likewise, `tess nsd start` and `auto_nsd_start` record a resumable `NsdStart` operation (`recovering` → `repair` → `up`). The CLI submits the record and observes progress; killing the CLI, coordinator or Raft leader mid-way resumes from the recorded stage without manual cleanup. When snapshots exist, disk emptying relocates by full inode version chain (the live record plus every snapshot shadow record, including snapshot-only inodes): each unique physical block on the victim disk is copied once, all referrers across the live tree and shadow trees are updated preserving each pointer's `birth` epoch, matching entries across snapshot dead lists are patched in place, and the old blocks are freed atomically in the same transaction; a crash before the switch leaves only new blocks covered by `MoveIntent` (§7.9). Both data-only and metadata disks can be removed online while snapshots exist.
- **Remove a dead disk** (`--force`, §12.9).
- **Add log slots** (`tess fs add-slots FS [N]`; GPFS adds recovery logs as nodes mount): on a node that mounts the file system, or with it unmounted everywhere, under the barrier. Each new slot gets its journal, sized as slot 0's: the log blocks zeroed, then the missed-update list (§12.4), in metadata blocks with metadata copies, and its entry in the journal table; the descriptor's next generation names the new count last. Other nodes take the count when they get the barrier back and read the descriptor, so quota usage, repair and fsck cover the new slots. An add stopped part way is taken up by the next one (a journal already mapped stays); the configuration's count follows the descriptor's. At most 32 slots (inodes 32–63).
- **Raise maximum inodes** (`tess fs set-max-inodes FS MAX`, GPFS `mmchfs --inode-limit`): on a node that mounts the file system, or with it unmounted everywhere, under the barrier. New zero-used `InoAlloc` region blocks `have..target` (65,536 inodes per 64 KiB block, `repl_meta` copies) are mapped and initialized on `INO_ALLOC` in bounded journal-sized batches, skipping any already mapped by an interrupted run; `INO_ALLOC`'s size is updated, the journal synced and checkpointed, and the next descriptor generation publishes the raised `n_ino_regions` (monotonic, up to $2^{20}$ regions). Other mounted nodes take the new `n_ino_regions` when they get the barrier back and refresh the descriptor, expanding their striped inode region lists and `statfs` counts immediately, while the allocation manager resizes its inode region array and seeds the new regions.

### 18.4 Rolling upgrade

Each build has a feature level and a minimum level it can run at. `tesserad` reports its version and level at start; `cluster.level` is the committed level, raised by `tess upgrade commit` only when every node reported a build that supports it; a daemon whose build can't run at the committed level stays out of the view. Nodes are upgraded one at a time: unmount, stop the daemon, unload the module, install, load, rejoin, mount.

A reload of the module takes a new incarnation (§14.3) at every feature level on builds that support level 17: the raised incarnation is known to all builds, and advancing `incarnation` and `view_epoch` runs NSD view-drain fencing (§14.4) and token/journal recovery (§15.1). Only the record of the boot id (`node.boot`) and conflict-free `JobCmd::Join` claims require feature level 17, since an older build refuses a configuration with an unknown field:

- **Below feature level 17 on homogeneous level-17 builds**: claims are proposed as whole-document CAS updates on `cluster.epoch` (which retry on concurrent configuration changes or concurrent joins). The daemon holds its last claim in memory until the module installs the view, and claims again if restarted in between; a module already in a view keeps its incarnation. Because `node.boot` is omitted, views carry `0` for every peer's boot id, so transport-level boot-id checking (`peer_boot_ok`) is inactive and does not fence a duplicate host sharing the same node identity or cross-view handshakes when transport authentication is disabled.
- **Below feature level 17 in a mixed-version cluster with pre-level-17 builds**: an older node that reloads or reboots within `failure_ms` rejoins under its existing incarnation without advancing `view_epoch`. Peers refuse a boot id only when the view names one (refusing an older node whose daemon stays alive would leave its tokens held indefinitely) and instead fall back to opportunistic `PeerUp` boot-id change detection (`saw_restart`, §15.1). Because no new view is installed, NSD servers do not run `tess_fence_drain` for that restart and managers without a prior connection to the node do not observe a `PeerUp` change, leaving an unclean fast restart of an older node vulnerable to bypassed NSD drain and asymmetric token recovery.
- **Transition to feature level 17**: once `tess upgrade commit` raises the cluster to level 17, every online module whose `node.boot` is unset records its boot id via a `Claim::Record` `JobCmd::Join`, advancing `view_epoch` once per online node without raising incarnations or disrupting active mounts.

**Feature level 17**: the boot id a node's incarnation belongs to (`node.boot`), in the configuration and the view, claimed with `JobCmd::Join` (§14.3). Below it, `node.boot` is omitted, peer boot ids in views are `0`, and claims travel as general configuration CAS updates.

**Feature level 16**: `Nsd/6` (`NsdDiscard`), cluster space reclamation jobs (`job_kind::TRIM`, `tess fs trim [--pool POOL] [--wait]`), and UTC 5-field cron schedules for automatic trim (`params.auto_trim`) and policy repack (`params.auto_repack`) (§13.4, §13.5, §14.1, §18.2). Below it, `trim` jobs and `NsdDiscard` are refused.

**Feature level 15**: separate membership `view_epoch` from configuration document `epoch`, per-entry `ConfigCmd::S3` commands with per-bucket/per-account version CAS, job priority preemption with `JobState::Paused`, epoch-bound leases with peer-triggered self-fencing and NSD server view-drain confirmation, independent `log_copies` with local journal slot placement and `auto_nsd_start`, dual-signal failure detection with monotonic anti-replay, per-file-system withdraw escalation with `auto_remount`, durable `MoveIntent` journal records, per-slot `DirDedup` idempotency rings, and durable coordinator-driven `[[op]]` records for multi-step administration (§6.4, §7.9, §8, §9.3, §9.8, §14.1, §14.3–§14.6, §15.5, §18.2–§18.3, §18a.1). Below it, `view_epoch`, S3 entry versions, `Paused` jobs, `MoveIntent`, `DirDedup` and `[[op]]` records are omitted and `epoch` serves as the membership epoch.

**Feature level 14**: physiological logical redo records (`UnitPatch`) in per-node journals (§8.1, §8.4). Until it is committed commits write physical `BlockImage`/`BlockImageCopies` records; the first use sets the descriptor's `incompat` bit `LOGICAL_LOG` (§19.2), so a build without it does not mount the file system.

**Feature level 13**: directory-in-inode (`INLINE_DATA` on directories) and online `restripe` compaction of single-block (`depth = 0`) directories that fit in the inode record tail (§7.5, §7.8, §18.2). Until it is committed new directories keep 64 KiB block allocation; the first use sets the descriptor's `incompat` bit `DIR_INLINE` (§19.2), so a build without it does not mount the file system.
**Feature level 12**: regular-file data-in-inode (`INLINE_DATA`), 2 KiB data subblock allocation and tail fragments (`1..31` subblocks), snapshot dead-list subblock counts, and online `restripe` / `migrate` compaction of small files and oversized tail blocks (§7.5, §7.6, §10.2, §16.1, §17.3, §18.2). Until it is committed new files and writes keep whole-block allocation; the first use sets the descriptor's `incompat` bit `SUBBLOCKS` (§19.2), so a build without them does not mount the file system.

**Feature level 11**: unlinked fileset creation, fileset junctions (`tess fileset link`, `tess fileset unlink`, cluster busy check), explicit dependent sub-fileset space binding (`--inode-space`), per-independent-fileset inode space limits and ledgers (`--max-inodes`, `tess fileset set-max-inodes`), and resumable deletion of non-empty unlinked filesets (§16.2). Until it is committed they are refused; the first use sets the descriptor's `incompat` bit `FILESET_LINKS` (§19.2), so a build without them does not mount the file system.

**Feature level 10**: manager node role (`--manager`), online file system manager migration (`tess fs set-manager`), 64 HRW-sharded token partitions across active manager nodes (§9.7), epoch-anchored grant sequence numbers, partition-scoped `TokReport` (`EXT_PART_MASK`), and FSM-coordinated multi-shard recovery and withdraw (`TokRecovered`, `TokFreezeWithdraw`, §15.1, §15.2, §15.5). Below it, `token_managers` contains only the single `token_server`.

**Feature level 9**: fast tier pool (`--fast-tier`), per-file offset tiering (`FAST_TIER_RANGE`, `fast_tier_blocks`) and `FILE_HEAT` tracking in `DiskInode` (§6.3, §17.2, §17.4). Until it is committed they are refused; the first use sets the descriptor's `incompat` bit `TIERING` (§19.2), so a build without them does not mount the file system.

**Feature level 8**: log slot owners recorded in the configuration and slots added while mounted (§14.1, §18.3). Below it, a node's slot is its position in node-id order, so removing a node is refused when it would move another node's slot.

**Feature level 7**: independent filesets, fileset snapshots, more than 16 snapshots and snapshot ids from 2^15 on (§16.1, §16.2). Until it is committed they are refused; the first one sets the descriptor's `incompat` bit `SNAP_SPACES` (§19.2), so a build without them does not mount the file system.

### 18.5 fsck

`tess fs fsck NAME [--repair]` (GPFS `mmfsck`, offline): the local module opens the file system on a private log slot, refusing while it is mounted on any node or any other slot is dirty, and checks every allocated inode (including `INLINE_DATA` invariants and `nsub` sums) against the inode maps, fileset table entries and unlinked fileset roots, every directory entry (target allocated, file type, parent of subdirectories), link counts, every block and subblock range referenced by a block map or snapshot dead list against the per-subblock allocation bitmaps (overlapping subblock references, references to free subblocks, used subblocks nothing references), orphans, space inode ledgers and quota usage. `--repair` fixes link counts, inode map states, per-subblock allocation bits, space inode ledgers and quota ledgers and frees unlinked inodes. Reads are batched and progress survives cache misses: a large directory is read, and a block map walked, a window at a time (at most 64 indirect blocks), so a structure larger than the check's cache is never read whole on each try. `tess-tools fsck` runs the same check on images and devices without a module.

---

## 18a. S3 Gateway

GPFS serves S3 from its CES protocol nodes with NooBaa in its NSFS mode: an object is a file, a bucket is a directory, an S3 account is a user and group ID, and the file system checks every access as for that user. The same data is reached through S3 and through POSIX at once. Tessera's S3 gateway, `tess-s3d`, follows that model.

### 18a.1 S3 nodes

- `tess-s3d` is a userspace process of its own, not part of `tesserad`: it parses requests from the network, and a fault in it must not reach the daemon that holds the cluster key and runs membership. It is installed on every node and serves on the nodes the configuration names as S3 nodes (`tess s3 node add`, GPFS `mmchnode --ces-enable`), on `s3.port` (6001 by default, `--addr` to bind one address); elsewhere it idles.
- It reaches the data only through the file systems its node mounts: every object operation is system calls on the mount, so tokens, the page cache, quotas and permissions apply to it as to any application, and it needs no interface of its own to the module.
- Every S3 node serves every bucket. Clients spread over them by DNS or a load balancer, which also terminates TLS (§20.4). A node that fails loses the requests it was serving; clients retry them on another node.
- It reads the configuration from its node's copy (`/etc/tessera/cluster.toml`, §14.1) when the file changes, tracking `(epoch, s3.rev)`, so an account or bucket change reaches every S3 node within about a second and no request waits for the configuration store. Changes made through `tess s3` or `tess-s3d` (CreateBucket, DeleteBucket, bucket policy, versioning, lifecycle) go through the local `tesserad` as per-entry `ConfigCmd::S3` commands with per-entry version CAS (leaving `epoch` and `view_epoch` untouched at feature level 15).
- The configuration holds `[s3]`: the S3 nodes, the port, the domains of virtual-hosted-style requests and the region reported to clients, then `[[s3.account]]` and `[[s3.bucket]]`. It needs feature level 6 (§18.4).

### 18a.2 Accounts and buckets

- **Account** (`tess s3 account create`, GPFS `mms3 account create`): a name, a uid, a gid, supplementary gids, the directory buckets created through S3 go to (`new_buckets_path`; none: the account cannot create buckets), and one or two access keys (an access key id and a secret key, two while one replaces the other).
- **Bucket**: a name (S3 rules: 3 to 63 lowercase letters, digits, hyphens and dots; unique in the cluster), the account that owns it, the absolute path of its directory, and whether S3 made that directory. `tess s3 bucket create --path` gives an existing directory to an account (GPFS `mms3 bucket create --filesystemPath`). S3 CreateBucket makes `<new_buckets_path>/<name>` as the account and adds the bucket. DeleteBucket needs the bucket empty, removes its directory only if S3 made it (NooBaa's `should_create_underlying_storage`), and removes the bucket from the configuration either way.
- **Access**: a request is authenticated to an account (§20.4). The bucket's owner may do anything to it a bucket policy does not deny; another account, or the anonymous account, what its policy allows (§18a.9). Inside the bucket the file system decides too, as for any process of the requester's uid and gids (§18a.7): a policy is a layer over the file system's permissions, not a way around them.
- A bucket whose directory is not on a mounted Tessera file system (its `statfs` type is not Tessera's) is answered `503 ServiceUnavailable`, so an unmounted file system's mount point on the root disk is never written.

### 18a.3 Objects

- **Key and path.** A key's segments between `/` are directories under the bucket's directory and its last segment is a file. Keys are UTF-8 and at most 1,024 bytes; a segment is 1 to 255 bytes, not `.` or `..`, without NUL. A key ending in `/` is a directory object: an empty object kept as a directory marked by its attribute record. Names beginning `.tess-s3` belong to the gateway and can't be used, listed or reached. As in NooBaa's NSFS, a key can't be an object and a directory of another key at once: with `a` stored, `a/b` is refused (`InvalidRequest`), and the other way round.
- **Resolution.** Paths are opened from the bucket's directory with `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`: a symbolic link may point inside the bucket, never out of it.
- **Attributes.** Size and last-modified time are the inode's. The ETag, the headers stored with an object (`Content-Type`, `Content-Encoding`, `Content-Disposition`, `Content-Language`, `Cache-Control`, `Expires`), its `x-amz-meta-*` metadata (2 KiB at most) and its checksum are one text record, the extended attribute `user.s3`, one header per line. A file without the record (written through POSIX) is an object with no metadata.
- **ETag.** The MD5 of the content (of a multipart upload: the MD5 of its parts' MD5s and `-N`), computed while the data arrives and stored with the size and modification time it belongs to. A file changed through POSIX since then (another size or time) has the ETag `<mtime in ns, hex>-<inode, hex>`, so an ETag never describes content the file no longer has.
- **Writes.** A PUT writes an unnamed file (`O_TMPFILE`) in the key's directory, making missing directories first, as the account. It checks the length, `Content-MD5`, the signed payload hash and any checksum, writes the attribute record, fsyncs the file, links it under a `.tess-s3` name in that directory and renames it onto the key (`RENAME_NOREPLACE` for `If-None-Match: *`). A reader on any node sees the old object or the new one, never part of one; a `200` means the object is on disk. Of two PUTs of one key, the later rename stays, as in S3. A PUT that fails leaves an unlinked file, freed at once; one whose node fails leaves an orphan, freed by the next mount's scan (§10.4). Files are made with mode 0644 and directories with 0755, owned by the account's uid and gid.
- **Deletes.** DeleteObject removes the file, then each parent directory it leaves empty, up to the bucket's directory; a directory object stays until deleted itself. Deleting a key that does not exist succeeds, as in S3.
- **Reads.** GET and HEAD open the file as the account, answer the conditional headers (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`) and one byte range, and stream the file in 1 MiB reads.
- **Copies.** CopyObject and UploadPartCopy copy with `copy_file_range` into an unnamed file published like a PUT; the source's metadata is copied or replaced (`x-amz-metadata-directive`).

### 18a.4 Multipart uploads

- CreateMultipartUpload makes `<bucket>/.tess-s3/uploads/<upload id>/` holding the key and the headers given. UploadPart writes part N as a PUT writes an object, renamed to `part-N` in that directory with its MD5. The upload lives in the file system, so its parts can arrive through different S3 nodes and any node can complete it.
- CompleteMultipartUpload checks the list it is given (part numbers ascending, ETags those of the parts, every part but the last at least 5 MiB), assembles the parts into an unnamed file, fsyncs it, publishes it as a PUT and removes the upload. On Tessera file systems, block-aligned whole-block runs of each part are transferred directly into the target file via the `TESS_IOC_DONATE_BLOCKS` ioctl (`Fs::donate_blocks`), moving private `BlockPtr` entries atomically from the part inode to the destination inode without copying data blocks or doubling disk usage (updating `nsub`/quota and preserving snapshot `birth_epoch` safety; blocks shared with a snapshot or partial unaligned boundary bytes fall back to copying). As S3 does, the gateway sends the `200` status at once and a space every 10 seconds while assembling, so a client does not time out on a large object; an error after that is in the body.
- A completed upload is remembered for a day (its ETag and checksum, under `.tess-s3/done`): a CompleteMultipartUpload retried after its client lost the answer gets the same answer. The part sizes are kept in the object's record, for GetObject and HeadObject of one part (`partNumber`).
- AbortMultipartUpload removes the upload's directory; ListParts and ListMultipartUploads read the upload directories. An upload neither completed nor aborted stays.

### 18a.5 Listing

- S3 lists keys in UTF-8 binary order, which is not the order of a directory walk: `a-b` comes before `a/b`. For small cached directories the gateway keeps sorted entries (subdirectories compared as `name/`); for uncached or large directories it scans once with a bounded min-selection heap holding at most `max_keys + 1` entries past `marker` (bounded memory regardless of directory size), then walks depth first from the directory the prefix names so keys come out in S3's order.
- With the delimiter `/`, a subdirectory below the prefix is a common prefix and is not read; with another delimiter, the walk reads it and groups its keys. A subtree that lies wholly before the marker (`marker`, `start-after`, the continuation token) is skipped without being read.
- Small sorted directories (up to 16,384 entries) are kept in a bounded cache keyed by `(dev, ino)` and directory `(mtime_ns, ctime_ns)`. Local S3 puts and deletes incrementally patch the cached sorted list and advance its recorded times without re-reading the directory, while mutations from other nodes or POSIX invalidate via changed directory times.
- Entries that are neither regular files nor directories, names that are not UTF-8, and the gateway's own names are not listed. Pages have at most 1,000 keys.
- Directories do not carry an on-disk lexicographic index: a flat bucket with millions of keys in a single directory under sustained external writes scans the directory in bounded memory (`O(max_keys)` RAM, `O(N)` readdir time); spreading keys across `/` prefixes keeps listing fast.

### 18a.6 Requests

- HTTP/1.1, path-style (`/bucket/key`) and virtual-hosted-style (`bucket.<domain>` for a domain in `s3.domains`) requests.
- Authentication: AWS Signature Version 4, in the `Authorization` header or in the query (presigned URLs, valid for at most 7 days), with the payload signed (`x-amz-content-sha256`), unsigned, or sent in signed or unsigned `aws-chunked` chunks with checksums in trailers. The request's time must be within 15 minutes of the node's clock. Signature Version 2 is accepted too, in the header and in presigned URLs, as older clients and boto3's default presigned URLs sign with it.
- Checksums: `Content-MD5`, and `x-amz-checksum-crc32`, `-crc32c`, `-crc64nvme`, `-sha1` or `-sha256` in a header or a trailer, checked before the object is published, stored with it and returned with `x-amz-checksum-mode: ENABLED`.
- Operations, those of GPFS CES S3 (NooBaa's NSFS) and a few more: ListBuckets (in pages), CreateBucket (one's own bucket again: success, as S3 in `us-east-1`), HeadBucket, DeleteBucket, GetBucketLocation; Put/Get/DeleteBucketPolicy and GetBucketPolicyStatus (§18a.9); Put/GetBucketVersioning and ListObjectVersions (§18a.11); Put/Get/DeleteBucketLifecycleConfiguration (§18a.12); PutObject, GetObject, HeadObject, DeleteObject, DeleteObjects, CopyObject, ListObjects, ListObjectsV2; Put/Get/DeleteObjectTagging (§18a.10); CreateMultipartUpload, UploadPart, UploadPartCopy, CompleteMultipartUpload, AbortMultipartUpload, ListParts, ListMultipartUploads. What GPFS does not offer answers `501 NotImplemented`: ACLs other than `private`, object lock, CORS, browser POST uploads, GetObjectAttributes, encryption, notifications, transitions to other storage classes.
- Errors are S3's XML error documents with S3's codes and statuses.

### 18a.7 Identity per request

`tess-s3d` runs as root. Before the file operations of a request, the thread doing them takes the account's uid, gid and supplementary gids (per-thread `setresuid`, `setresgid` and `setgroups`, the saved uid staying 0 to switch back after), so the kernel checks permissions and ACLs and charges quotas exactly as for a process of that user. Writing to a file already opened needs no identity, so the data of an upload is written by whichever thread receives it.

### 18a.8 Failures

- An S3 node fails: its requests in flight fail and are retried by clients elsewhere; its unnamed files are orphans, freed by the next mount's scan (§10.4); completed parts of multipart uploads stay and the upload can be completed through another node. Requests on the other nodes that need tokens the failed node held wait for its recovery (§15), as any application does.
- `tesserad` stops on an S3 node: `tess-s3d` serves with the configuration it has as long as the node's mount lasts (§14.4); bucket creation and deletion fail until the daemon is back.
- A file system is unmounted on an S3 node: that node answers `503` for its buckets.

### 18a.9 Bucket policies and anonymous access

- A bucket may have a policy (PutBucketPolicy, at most 20 KiB of JSON, kept in the configuration with the bucket), as in GPFS CES S3: statements with `Effect` `Allow` or `Deny`, `Principal` `*` (every account, the anonymous one too) or account names, `Action` (`s3:GetObject`, wildcards), `Resource` (`arn:aws:s3:::bucket` and `arn:aws:s3:::bucket/key-pattern`, wildcards) and the conditions `StringEquals`, `StringNotEquals`, `StringLike`, `StringNotLike` on `s3:prefix`, `s3:delimiter`, `s3:max-keys` and the request's `x-amz-` headers (`s3:x-amz-copy-source`, `s3:x-amz-metadata-directive`, …), `IpAddress`, `NotIpAddress` on `aws:SourceIp`; `NotPrincipal` only with `Deny`. A policy using anything else is refused (`MalformedPolicy`) rather than half-understood.
- An explicit `Deny` wins. The owner may do what no statement denies it; another account, what a statement allows it. A policy changes who may ask, not what the file system lets them do: the request still runs as the requester's uid and gids, so a bucket shared with another account needs file permissions that let that account in (NooBaa's rule).
- One account may be the anonymous account (`tess s3 account create --anonymous`, no keys): an unsigned request runs as its uid and gids, and reaches only buckets whose policy allows `*`. Without one, unsigned requests are refused. GetBucketPolicyStatus says whether the policy allows `*` anything (without one, it does not).

### 18a.10 Tags

An object's tags (at most 10; keys of 1 to 128 characters, values of up to 256) are lines of its attribute record: set with PutObjectTagging, `x-amz-tagging` on a PUT, a CreateMultipartUpload or a CopyObject (`x-amz-tagging-directive`), read with GetObjectTagging (sorted by key) and counted in GetObject's `x-amz-tagging-count`. Changing them changes the record only: ETag and content stay. Buckets have no tags.

### 18a.11 Versioning

As NooBaa's NSFS: a bucket's versioning (PutBucketVersioning: `Enabled` or `Suspended`, kept in the configuration) keeps the current version of a key at its path, a plain file as before, and its older versions and delete markers in a hidden directory next to it, `.tess-s3.versions/<name>/`, one file per version.

- A version id is 24 hex digits: the inverted time of the write and random bits, so ids sort newest first. The current version's id is in its record; a version written while versioning was suspended, or before it was enabled, has the id `null`.
- A PUT to an enabled bucket writes the new file as any PUT does and exchanges it with the current one (`RENAME_EXCHANGE`), then moves the old current version, now under the temporary name, into the versions directory: of two PUTs racing on different nodes, each keeps the version it displaced, and none is lost. With versioning suspended, the new version is `null` and replaces a `null` version, current or not.
- DELETE without a version id moves the current version into the versions directory and adds a delete marker there (enabled; suspended: the marker is `null` and the current `null` version goes); the key's path then no longer exists and GET answers `404` with `x-amz-delete-marker`. DELETE of a version id removes that version; if it was the current one, the newest older version that is not a delete marker becomes current again.
- A write (PUT, CopyObject, CompleteMultipartUpload) answers the version it wrote in `x-amz-version-id` where versioning is enabled; it names no `null` version.
- GET, HEAD, CopyObject's source, tagging and DeleteObjects take `versionId`; ListObjectVersions lists each key's current version, then its older versions and delete markers newest first: in the order they stopped being current, which the clocks of the nodes cannot change, since a key's versions directory keeps the last time it gave (`user.s3.last`) and the next is always later.
- What POSIX sees is the current versions; older ones are files in hidden directories, counted in the file system's space and quotas like any.

### 18a.12 Lifecycle

- A bucket's lifecycle configuration (PutBucketLifecycleConfiguration, at most 1,000 rules, kept in the configuration) holds rules with a filter (prefix, tags, object size, or `And` of them) and actions: `Expiration` (`Days`, `Date` or `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration` (`NoncurrentDays`, `NewerNoncurrentVersions`) and `AbortIncompleteMultipartUpload` (`DaysAfterInitiation`). Several filter conditions without `And` count as `And`; a rule's `Prefix` outside a `Filter` (the older form) is answered in that form; a rule without an `ID` is given a random one. Transitions are not offered.
- PUT, GET and HEAD of a current object under an expiration rule answer `x-amz-expiration` (`expiry-date="<date>", rule-id="<ID>"`): the earliest date a rule gives it, its modification time plus the days rounded up to the next midnight UTC, or the rule's date.
- One `tess-s3d` applies them: that of the first S3 node not declared failed, every hour (`--lifecycle-interval`), walking each bucket with a configuration as its owner and doing what a DELETE (or an AbortMultipartUpload) would. An object's age counts from its modification time, an older version's from when it stopped being current, a delete marker's from its creation, an upload's from its creation; a delete marker that is all that is left of a key goes by `ExpiredObjectDeleteMarker`, or by `Expiration` `Days` once older than them; a day is 86,400 seconds (`--lifecycle-day` shortens it for tests, as RGW's `rgw_lc_debug_interval`).

---

## 19. Encoding and Versioning

### 19.1 Wire

- `tess-proto` defines every kernel message and every control-channel body with a derive macro (`Wire`): fixed little-endian layout, then extension records. Decoding checks message invariants (modes legal for the key kind, batch limits), so the core only sees well-formed messages.
- The header's `version` is the wire major; incompatible changes only on a major bump. Minor changes add extensions; unknown critical extensions are rejected, others skipped.
- `tesserad` messages (admin port) use the same encoding with a MAC envelope (§20).

### 19.2 On disk

- `format_version` plus `compat`, `ro_compat` and `incompat` feature bits in the descriptor, as ext4: a build mounts a file system only if it knows every `incompat` bit; it mounts read-only if it lacks an `ro_compat` bit.
- New on-disk features are used only after the cluster's feature level allows them (§18.4).

### 19.3 Configuration

The committed feature level (`cluster.level`) versions the configuration document. A feature level adds fields only with defaults, which builds of that level read; a build that does not support the committed level refuses to join (§18.4), so no node ever reads a document it does not understand, and no migration step is needed. A change that cannot be expressed that way needs a new level whose builds convert the document when the level is committed.

---

## 20. Security

### 20.1 Trust model

Cluster nodes are trusted: each has root and access to every disk. The design keeps out non-members, stale members and anyone on the network without the cluster key. Permission checks happen in the kernel of the node making the system call; UIDs and GIDs must agree across nodes.

### 20.2 Per-node X25519 identity and authenticated transport

- `tess cluster create` makes a 32-byte cluster key (`/var/lib/tessera/cluster.key`, mode 0600) and each node generates its own local X25519 identity private key (`/var/lib/tessera/node.key`, mode 0600), publishing only its 32-byte X25519 public key in `node.pubkey` of the cluster configuration. Automatic `Pubkey` enrollment is strictly trust-on-first-use and sender-authorized: a node may enroll its own `node.pubkey` only when its configured `pubkey` is currently empty, and the leader rejects requests whose sender node does not match the target `node`. Removing a node from the configuration revokes its identity immediately (no surviving member will accept or derive a session with it, nor can it impersonate another node without that node's private key); rotating an existing node's key requires an explicit administrative CAS update.
- **Kernel connections**: the dialer's `Hello` carries a nonce; each side computes the pairwise static X25519 Diffie-Hellman secret `X25519(local_priv, peer_pub)` mixed with the cluster key (`pairwise_key`), derives fresh per-direction session keys from that pairwise key and both nonces, and verifies the acceptor's keyed BLAKE2s proof before binding the connection. Every post-handshake frame carries a 16-byte keyed BLAKE2s MAC covering the per-direction sequence number, header, body, **and bulk data payload** (both contiguous and scatter-gather/direct-RX NSD transfers, using the kernel's architecture-accelerated BLAKE2s library for bulk payload digests): any tampering of headers, bodies, or bulk data bytes—or any replay—immediately fails verification and drops the connection.
- **Daemon messages**: each envelope carries a MAC of the key over the sender's random boot incarnation (`boot`) and monotonic sequence number (`seq`); any message with `seq` already seen for `(from, boot)` is dropped without depending on wall-clock agreement, so NTP steps or VM clock jumps do not disrupt cluster communication.
- Without keys (`--no-auth`), nothing is authenticated; for test clusters only.

### 20.3 Administration

The admin socket `/run/tessera/tesserad.sock` is root only; `tess` runs on cluster nodes. The Prometheus endpoint can require a bearer token and be bound to one address.

### 20.4 S3 access

- Requests are signed with AWS Signature Version 4 or 2 (§18a.6) by an account's secret key; signatures are compared in constant time. An unknown access key answers `InvalidAccessKeyId`, a wrong signature `SignatureDoesNotMatch`, a request more than 15 minutes from the node's clock `RequestTimeTooSkewed`. Unsigned requests are those of the anonymous account, if there is one (§18a.9).
- Secret keys are scoped to S3 gateway nodes (`s3.nodes`): `tesserad` redacts S3 secret keys before pushing `PeerBody::Config` to non-S3 nodes and before exporting `/etc/tessera/cluster.toml` on nodes not listed in `s3.nodes`. Raft state and S3 node exports are root's only. `tess s3 account create` prints a new account's keys once; `tess s3 account list` shows the access key ids only.
- `tess-s3d` speaks plain HTTP. TLS is terminated in front of it (haproxy or nginx on the S3 node, or the load balancer), with `tess-s3d` bound to an address only the proxy reaches (§24).
- An account reaches the buckets it owns and what bucket policies allow it (§18a.9), and inside them only what its uid and gids may (§18a.7); uid 0 accounts are refused. Unsigned requests are refused unless an anonymous account exists, and then reach only what policies allow `*`.

### 20.5 Not offered

Encryption of data at rest, X.509 certificate authorities, admin roles and audit logs (§2).

---

## 21. Observability

### 21.1 Metrics

`tesserad` serves Prometheus text on `:9273/metrics` (`--metrics-port`, `--metrics-addr`, `--metrics-token-file`), and `tess metrics` prints the same. Counters come from the module's `METRICS` command:

| Metric | Labels |
|---|---|
| `tessera_membership_epoch`, `tessera_lease_remaining_seconds` | — |
| `tessera_rpc_calls_total`, `tessera_rpc_errors_total` | — |
| `tessera_io_ops_total`, `tessera_io_bytes_total` | fs, op (`read`, `write`) |
| `tessera_io_errors_total`, `tessera_io_seconds_total` | fs |
| `tessera_token_acquire_total`, `tessera_token_acquire_seconds_total`, `tessera_token_revokes_total`, `tessera_token_cached` | fs |
| `tessera_barrier_xw_total` | fs |
| `tessera_metadata_cache_bytes`, `tessera_metadata_dirty_bytes` | fs |
| `tessera_journal_commits_total`, `tessera_journal_bytes_total` | fs |
| `tessera_fs_size_bytes`, `tessera_fs_free_bytes` | fs |
| `tessera_prefetch_ios_total`, `tessera_prefetch_ranges_total` | fs |
| `tessera_op_retries_bucket`, `tessera_op_retries_count` | fs, le (`0`, `1`, `2`, `3`, `7`, `+Inf`) |
| `tessera_nsd_up` (1 up, 0.5 recovering, 0 down; from the configuration) | nsd |
| `tessera_job_chunks_done`, `tessera_job_chunks_total`, `tessera_job_failed` | fs, job |

`tess-s3d` serves its own counters on `:9274/metrics` (`--metrics-port`): `tessera_s3_requests_total` and `tessera_s3_request_seconds_total` (labels `op`, the S3 operation, and `status`, the HTTP status), `tessera_s3_received_bytes_total`, `tessera_s3_sent_bytes_total` and `tessera_s3_requests_in_flight`.

### 21.2 Logs and alerts

- The module logs to the kernel log with the prefix `tessera:`; `tesserad` logs to the journal. Every state change an operator acts on is logged: node declared failed, NSD down or failing, recovery start and end, withdraw, expel, descriptor moved, job done or failed.
- The operations guide gives alert rules on the metrics: lease remaining below a third, NSD down, file system free space, journal commit errors, membership epoch churn, job failures.

---

## 22. Limits, Scale and Performance Targets

### 22.1 Limits

| Item | Limit |
|---|---|
| Nodes per cluster | bounded by the single-attribute generic netlink control channel (§14.6): up to 921 nodes with 1 data endpoint (511 with 4 endpoints) in `SET_MEMBERSHIP`'s 65,531-byte `TESS_A_BLOB` attribute, and ~961 peers in `STATS_GET`'s 32 KiB userspace netlink receive buffer (`MAX_MEMBERS = 16,384` in the wire schema); tested up to tens |
| Quorum nodes | 7 |
| Mounting nodes per file system | `log_slots`, at most 32 (`MAX_LOG_SLOTS`) |
| Disks per file system | 2^31 − 1; 256 per mount without a remount |
| Pools per file system | 16 |
| Copies per block | 3 |
| File size | up to 2^63 − 1 (`i64::MAX`), bounded by four indirect levels (`max_file_size`) |
| Name length | 255 bytes |
| Extended attributes per inode | 64 KiB in total |
| Filesets per file system | about 500 |
| Snapshots per file system | 256 (feature level 7+, `SNAP_SPACES`; 16 below) |
| Entries per directory | ~2^46 buckets × entries per block |
| Metadata cache per mount | auto `clamp(RAM / 64, 64 MiB, 2048 MiB)` via `meta_cache_mb` (adjustable at run time via sysfs); one operation's metadata must fit in it |
| S3 object key | 1,024 bytes; 255 bytes per segment between `/` |
| S3 object metadata | 2 KiB of `x-amz-meta-*` |
| S3 object | 5 GiB in one PUT; 10,000 parts of 5 MiB to 5 GiB (the last part smaller) in a multipart upload |
| S3 list page | 1,000 keys, buckets, uploads or parts |

### 22.2 Scale targets

The deployment Tessera is built and tested for: 3 to 32 nodes, each a VM with 4 vCPUs, 4 GiB of RAM and one or more virtual disks, on one 10 Gbit/s network.

### 22.3 Performance targets

On the benchmark setup of `docs/benchmarks.md` (per-VM caps on disk, network and CPU), with one copy and with two copies of every block:

- Every row of the benchmark (sequential write and read, random 4 KiB read and write, creates in own and shared directories, cold stat, unlink, shared-file write; one node and three nodes) at or above CephFS with the same number of copies.
- Three nodes faster than one for every independent-directory and file-per-node row.
- Node failure to I/O resuming on the survivors: at most `failure_ms + lease_ms + 10 s` (about 40 s at defaults; about 20 s with the test settings `failure_ms` 8 s, `lease_ms` 5 s).
- Repair of a disk that was down for a minute: proportional to what changed meanwhile, not to the file system's size.

---

## 23. Testing

### 23.1 Unit and format tests

- `tess-format` and `tess-proto`: encode/decode round trips and layout tests for every on-disk and wire structure.
- `tess-s3`: request parsing, Signature Versions 4 and 2 (AWS's published examples), aws-chunked decoding, checksums, key validation and the listing walk against in-memory trees; `tess-s3d` against a directory of the build machine's file system.
- `tess-core`: the file system logic runs against in-memory disks (`tests/fs.rs`), multi-threaded shared-lock foreground concurrency tests (`tests/concurrent.rs`), several mounts of one file system with tokens and crashes (`tests/shared.rs`), the transport, token and recovery state machines over a simulated network that drops, partitions and freezes nodes (`tests/net.rs`), the token protocol model (`tests/tokmodel.rs`), and multi-scale/multi-latency token handoff tests (`tests/tok_handoff.rs`). `tess-raft` runs over a simulated lossy, partitioning, crashing network (`tests/raft.rs`) and under simulated slow disk fsyncs (`tests/slow_disk.rs`).
- Every bug found on the VMs gets a unit test that fails without the fix where the core can reproduce it.

### 23.2 Fuzzing and static checks

`cargo fuzz` targets for every on-disk decoder, journal pages, directory blocks, RPC frames and message round trips. Clippy denies `unwrap`, `expect` and indexing in the core crates; the module build fails on any Rust stack frame above 2 KiB.

### 23.3 VM cluster

There is no simulator for the kernel side. `tests/vm/harness.sh` drives three incus VMs (`tessera-1..3`), each a quorum node, client and NSD server of its own disks, failure group = VM number:

| Step | What it checks |
|---|---|
| `single` | one node: namespace operations, data, remount, module reload, prefetch, dirsync, read-only after an I/O error, withdraw |
| `cluster` | three nodes on one file system: data and namespace coherence under concurrent operations, mmap, locks, xattrs, ACLs, quotas, NFS handles, deleted-but-open files, filesets, snapshots, fsck |
| `stress` | fsx and fsstress on every node at once, remount, fsck |
| `failover` | a node cut off while it holds tokens and writes: failure detection, lease, replay, rejoin |
| `slots` | online `tess fs add-slots` while mounted under load, mount on a new node, failure/recovery of the new slot, fsck |
| `panic` | injects a Rust panic on one node: the node stops Tessera, is declared failed, survivors recover it and the host keeps running |
| `copies` | block copies: a disk stopped while written and repaired, the other copy lost, copy counts changed, I/O errors, a disk lost and removed, replica compare and repair |
| `pools` | placement and migration, add and remove disks while mounted and written, restripe |
| `upgrade` | rolling restart of every node under load |
| `s3` | three S3 nodes over one file system: every operation through boto3, objects written through one node read and listed through the others, multipart parts through different nodes, objects and files read both ways (S3 and POSIX), permissions of two accounts, presigned URLs and chunked uploads with checksums, an S3 node killed during uploads |
| `chaos` | rounds of power cuts, partitions, daemon kills and VM pauses under load; every fsync-confirmed file checked after each round and after a clean remount; fsck |
| `debug_verify` | verifies debug kernel options (`PROVE_LOCKING`, `KASAN`, `KCSAN`, `DEBUG_ATOMIC_SLEEP`), runs `cluster`, `stress`, and `chaos`, and fails on any lockdep, KASAN, KCSAN, or atomic-sleep diagnostic in `dmesg` |
| `pjdfstest` | the pjdfstest POSIX compliance suite (238 test files, ~8 800 assertions) |
| `xfstests` | the `generic` quick group |

A release passes every step, the pjdfstest POSIX compliance suite, chaos three runs in a row and a 24-hour chaos soak. `tests/vm/bench.sh` runs the benchmarks of §22.3.

---

## 24. Rejected Alternatives

- **Mirror groups** (a disk made of 2–3 NSDs with identical contents, resynchronised chunk by chunk): replaced by GPFS block copies, which replicate per block and per file, place copies by failure group and repair only what missed updates.
- **A metadata server**: one node on every metadata path is a bottleneck and a failure point; GPFS shows shared-disk metadata with tokens works.
- **FUSE**: the client must own the page cache to honour tokens (§1.4).
- **Per-block "recent writers" trailers and token-with-data hand-off**: because a node still checkpoints before relinquishing an `XW` token (§8.2 rule 5), only one node's journal ever holds uncheckpointed redo records for a given block, making cross-node recent-writer trailers unnecessary even with physiological logical redo records (§8.1).
- **Data shipping**: GPFS data shipping has one node do the disk I/O of many; Tessera doesn't need it because every node reaches every disk through its NSD server. Directories and files do have metanodes (§9.8, §9.9) for metadata updates without handing tokens back and forth.
- **A separate allocation manager and quota manager**: region tokens and quota shares under tokens give the same freedom from conflicts without another role to fail over.
- **SCSI persistent reservations**: no shared LUNs in the target deployment; NSD servers fence remote access and leases fence local disks.
- **gRPC and TLS for the admin network**: one cluster key with MACs covers authentication; encryption is not offered.
- **TLS in `tess-s3d`**: the TLS stacks available to it (rustls with ring or aws-lc, OpenSSL) carry Apache-2.0 code, which can't be linked into a GPL-2.0-only program; a proxy in front terminates TLS instead, and doubles as the load balancer over the S3 nodes.
- **S3 in `tesserad`**: one process fewer, but request parsing would share a process with the cluster key and membership.
- **S3 configuration as files in the file system** (NooBaa's `config_dir`): a second configuration mechanism next to the configuration store, with its own replication and permissions.
- **Objects in a namespace of their own** (Ceph RGW's objects in pools): S3 and POSIX would not see the same data, which is the point of GPFS's CES S3.
- **A TLA+ model as the main protocol check**: the token, recovery and transport state machines run unchanged in `tess-core` tests over a simulated faulty network, which checks the real code.

---

## 25. Resolved Decisions

| Question | Decision | Section |
|---|---|---|
| What Tessera is | A subset of IBM Storage Scale with its concepts and behaviour | §1.2 |
| Replication model | GPFS block copies over failure groups; no mirror groups | §12 |
| Repair after a disk was down | Missed-update lists per log slot in the journal file, written in the commits that miss; repair visits the listed inodes only | §12.4, §12.7 |
| Copy versions | Lamport version per metadata block in its header | §7.3 |
| Descriptor copies | As GPFS: 5 with five failure groups, else 3 with three disks, else one per disk; a `descOnly` disk as third failure group | §7.2 |
| Token management | File system manager per file system (sticky failover, `tess fs set-manager`) + 64 HRW token partitions across `--manager` nodes, rebuilt per partition from reports | §9.7, §15.2 |
| Recovery of a withdrawn mount | Like a failed node, without expelling it | §15.5 |
| Journal | Physical commit groups and physiological logical redo records (`UnitPatch`, feature level 14), checkpoint before giving up a token | §8 |
| Data block size | Selectable at creation (`64 KiB` to `16 MiB`, 32 subblocks); metadata stays 64 KiB | §7.6 |
| Transport & admin authentication | Per-node X25519 identity + cluster key, keyed BLAKE2s MACs (covering bulk NSD data), monotonic sequence replay guard | §20.2 |
| S3 | GPFS CES S3 (NooBaa NSFS): objects are files, buckets directories, accounts user IDs; a process of its own on S3 nodes; plain HTTP behind a TLS proxy | §18a |

---

## 26. Open Questions

None at this time.
