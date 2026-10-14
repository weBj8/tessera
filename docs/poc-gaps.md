# POC gaps

This file lists every known difference between the POC and the full design in
`tessera-architecture.md`. The POC keeps the full design's structure (§10.1
crate split, tess-kabi boundary, tesserad + genetlink, tess-proto over kernel
TCP). The items below are functional subsets, shortcuts or missing hardening.
Each one has to be fixed on the way to production.

Rules:

- When you take a shortcut, add it here in the same commit.
- When you fix one, delete it in the commit that fixes it and say so in the commit message.
- IDs are stable and never reused.

Format: `ID` · area · what is missing or wrong → what the design requires (§).

## Step 1: cluster formation (commit 9ac2ab1)

### Configuration and membership

- **G1** · config: the cluster configuration is a TOML file (`/etc/tessera/cluster.toml`) that `tess` edits locally on one node. The harness then copies it to the others by hand. Required: a Raft-replicated config store in `tesserad` (§12.2). `tess` should talk to the local daemon, and changes should be committed through the leader.
- **G2** · join: "adding a node to the cluster" only edits the file. Nothing contacts the new node, checks its version or hands it credentials. Required: a join/admission flow (§12.3).
- **G3** · membership: every configured node is always a member. There are no leases, no heartbeat-driven failure detection and no expel, and quorum is never checked. Required: lease-based membership, failure detection and expel (§12.5–12.7).
- **G4** · membership epoch: this is just the config file's `epoch` counter, with no separate role epoch. Required: membership and role epochs from the config store (§12.7).
- **G5** · tesserad: polls the config file and the module every second, and finds its own node by host name. Required: event-driven (config store watch plus module notifications), with node identity from the node's persistent state (§12.1).
- **G6** · tesserad lifecycle: no systemd unit or packaging is shipped. The harness starts it with `systemd-run`.

### Transport

- **G7** · security: there is no transport authentication or encryption. A `Hello` is accepted from any host that claims a member node id. Required: cluster-key authenticated, optionally encrypted transport (§11, §20).
- **G8** · transport: TCP and IPv4 only, one socket per peer pair. RDMA, IPv6, multiple data networks and per-class lanes are missing (§11.1–11.4).
- **G9** · backpressure: the kernel TX queue per connection is unbounded (one `kmalloc` per send), and receive has no flow control or credit. Required: bounded send queues, plus credits and backpressure to the core (§11.4).
- **G10** · listen address: the listener binds `INADDR_ANY` in `init_net`. It should bind only the configured data address, and be netns-aware if containers matter.
- **G11** · ping: the 1 s ping and reconnect intervals and the 2 s hello timeout are hard-coded constants. They should be tunables driven by the config store.

### Kernel module

- **G12** · singleton: one global `struct tess_module tm` per host, so a host can belong to only one cluster. That matches the design, but nothing enforces it or reports it clearly.
- **G13** · panic: a Rust panic calls `BUG()`. Required: panics never happen on data-dependent paths (enforced by lints today). Any remaining panic should become a FS-level panic/withdraw rather than a host crash (§E.4).
- **G14** · objtool: the build prints a benign "unexpected end of section" warning for `alloc::alloc::handle_alloc_error`. Fix by providing our own `alloc_error_handler` path, or by teaching the build which Rust symbols are noreturn.
- **G15** · status RPC: `STATS_GET` copies the status into a fixed 64 KiB buffer, and the membership blob is limited by the 16-bit netlink attribute length (~64 KiB, about 3k members). Large clusters need chunked or dump-style genetlink replies.
- **G16** · build: `Kbuild` copies the kernel's Rust codegen flags by hand and builds with `RUSTC_BOOTSTRAP=1 -Zbuild-std` on the target machine. Required: a pinned toolchain, flags derived from the kernel build, and DKMS or packaged modules (§21).

### Testing

- **G17** · harness: the VM harness only checks that a full mesh comes up. Node restart, module reload, network partition and epoch-change scenarios run only in the in-memory unit tests (`tess-core/tests/net.rs`), not on the VMs (§23.3).
- **G18** · CI: the VM harness is not wired into CI. It runs manually from a workstation against `root@10.4.0.5`.

## Step 2: single-node file system

### On-disk format and metadata

- **G19** · journal: physical logging only (`BlockImage` of every dirty unit per commit group, then home writes). Design: logical records (Appendix H) with per-block LSNs, group commit, and asynchronous checkpointing (§7.9, §13.2). Today a sync writes every dirty unit twice, and a commit larger than the journal fails with `NoSpace`.
- **G20** · sync policy: dirty metadata is committed by a 5 s periodic work, `fsync`, `sync_fs` and unmount, or when the dirty bytes exceed ¼ of the journal. Design: group commit with bounded latency and `O_SYNC`/`dirsync` (§7.9).
- **G21** · block sizes: one `system` pool with 64 KiB blocks, full-block allocation only. Missing: fragments and subblock allocation, inline data, data pools with large blocks, and placement policy (§7.6, §9).
- **G22** · replication: one replica for data and metadata. The `BlockPtr` replica slots, failure-group-aware placement and the descriptor majority across failure groups are not used yet (§10.6, §7.2). The descriptor set is just the first 1/3/5 disks.
- **G23** · allocation: a node scans alloc map segments from its own regions sequentially, with no region ownership via the allocation manager, no free-space statistics service, and no lazy region initialization. `statfs` free blocks come from a full map scan at mount (§9.1–9.3).
- **G24** · inode file growth is one block at a time, not in inode chunks. The inode alloc map is scanned linearly from the start of each region (§7.5, I.8).
- **G25** · directories: extendible hashing with splits only. No merge or shrink on delete, no `d_revalidate` or negative-dentry tokens (§7.8).
- **G26** · truncate and unlink free blocks synchronously inside one transaction. Design: background reclaim in chunks with an orphan list (§9.3, I.10). A huge file's unlink is one huge transaction.
- **G27** · mkfs writes the whole layout through one node's synchronous I/O. Design: parallel per disk, run by the FSM (§19.2).

### Kernel VFS and data path

- **G28** · VFS: rename, link, symlink, xattrs/ACLs, `fiemap`, `tmpfile`, and `export_operations` are missing. `dentry_operations` are default (§10.2).
- **G29** · data path: PAGE_SIZE folios, synchronous one-page bios per folio for both read and writeback, and no readahead, write-behind, large folios, direct I/O or mmap write-protection logic (§10.3–10.8).
- **G30** · locking: one per-mount mutex serializes every core call and all metadata I/O, which runs synchronously under it. Design: per-inode state and token-protected concurrency with async I/O completions (§E.2, §10.12).
- **G31** · mount API: `MOUNT_PREPARE` comes from `tesserad`/`tess` and the VFS mount drives the core directly. `MOUNT_COMMIT`, `UMOUNT`, `SET_ROLES`, `SET_LEASE` and log-slot assignment by the FSM do not exist. The log slot is the node's position in node-id order (§K.3, §12.8).
- **G32** · error handling: any metadata I/O error marks the mount failed (no more changes), with no read-only remount, FS panic event or withdraw (§E.4, §F).
- **G33** · `MKFS` runs synchronously inside the genetlink handler. Formatting very large disks blocks the netlink socket for the duration.
- **G34** · NSD access: a disk must be local to the mounting node in this step, opened by path with `BLK_OPEN_WRITE`. There is no exclusive holder, no device discovery by label scan, no multipath (§6.1, §11.5).

### Tools

- **G35** · `tess-tools` has `label`, `show-label`, `mkfs` and `dump` (namespace listing). `fsck`, a metadata dump, and label repair are missing (§19.1).
- **G36** · build: `kernel/scripts/check-frames.sh` enforces the Rust stack-frame limit only at link time and only on x86-64 objdump output. Missing: a `cargo` lint or CI job that catches large frames in userspace builds before kernel builds run.
