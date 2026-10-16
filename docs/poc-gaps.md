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

- **G2** · join: a node joins when the leader first contacts it as a learner and names its host; there is no version check or credential exchange (§12.3).
- **G4** · membership epoch: this is just the config file's `epoch` counter, with no separate role epoch. Required: membership and role epochs from the config store (§12.7).
- **G5** · tesserad: node identity comes from `/var/lib/tessera/node.toml` and module updates follow committed changes, but the module itself is still polled every second to notice a reload (no module event channel, §12.8).
- **G6** · packaging: `dist/tesserad.service` (loads the module with `modprobe`, restarts on failure) and `dist/install.sh` install a build on a node, but there are no distribution packages, no DKMS module source package and no signed modules (§21).

### Transport

- **G7** · security: `kernelTransportSecurity = auth` only. Kernel connections authenticate with the 32-byte cluster key (`/var/lib/tessera/cluster.key`, made by `tess cluster create`, copied to a node with `tess cluster join-key` before `tess node add`): nonces in `Hello`/`HelloReply`, an acceptor proof, then a keyed BLAKE2s-128 MAC with a per-direction sequence number on every frame over header and body (bulk only CRC-protected, as designed). Admin (Raft) envelopes carry a MAC of the key but no sequence number (replay within the cluster is possible). Missing: Noise handshake with per-node keys and a CA, encryption, TLS for the admin network, admin roles and audit, key rotation (§20.2, §20.3).
- **G8** · transport: TCP and IPv4 only, one socket per peer pair. RDMA, IPv6, multiple data networks and per-class lanes are missing (§11.1–11.4).
- **G9** · backpressure: the kernel TX queue per connection is unbounded (one `kmalloc` per send), and receive has no flow control or credit. Required: bounded send queues, plus credits and backpressure to the core (§11.4).
- **G11** · ping: the 1 s ping and reconnect intervals and the 2 s hello timeout are hard-coded constants. They should be tunables driven by the config store.

### Kernel module

- **G12** · singleton: one global `struct tess_module tm` per host, so a host can belong to only one cluster. That matches the design, but nothing enforces it or reports it clearly.
- **G13** · panic: a Rust panic calls `BUG()`. Required: panics never happen on data-dependent paths (enforced by lints today). Any remaining panic should become a FS-level panic/withdraw rather than a host crash (§E.4).
- **G14** · objtool: the build prints a benign "unexpected end of section" warning for `alloc::alloc::handle_alloc_error`. Fix by providing our own `alloc_error_handler` path, or by teaching the build which Rust symbols are noreturn.
- **G15** · status RPC: `STATS_GET` copies the status into a fixed 64 KiB buffer, and the membership blob is limited by the 16-bit netlink attribute length (~64 KiB, about 3k members). Large clusters need chunked or dump-style genetlink replies.
- **G16** · build: `Kbuild` copies the kernel's Rust codegen flags by hand and builds with `RUSTC_BOOTSTRAP=1 -Zbuild-std` on the target machine. Required: a pinned toolchain, flags derived from the kernel build, and DKMS or packaged modules (§21).

### Testing

- **G17** · harness: on the VMs the harness checks mesh formation, the shared file system, and one failure scenario: a diskless client cut off the network. Node reboot, module reload, NSD-server failure, token-server failure and repeated partitions run only in the unit tests, or not at all (§23.3).
- **G18** · CI: the VM harness is not wired into CI. It runs manually from a workstation against `root@10.4.0.5`.

## Step 2: single-node file system

### On-disk format and metadata

- **G19** · journal: physical logging only (`BlockImage` of every dirty unit per commit group, then home writes). Design: logical records (Appendix H) with per-block LSNs, group commit, and asynchronous checkpointing (§7.9, §13.2). Today a sync writes every dirty unit twice, and a commit larger than the journal fails with `NoSpace`. Every core call restarts from scratch after a cache miss, so its whole working set must fit in the metadata cache (64 MiB per mount; a mount itself needs about 16 MiB); only the offline check keeps its progress across retries (`fsck::Memo`).
- **G20** · sync policy: dirty metadata is committed by a 5 s periodic work, `fsync`, `sync_fs` and unmount, or before an operation once the dirty bytes exceed ¼ of the journal (one commit group holds all of it, so one operation must not dirty more than ¾ of the journal: a huge truncate could, see G26). Design: group commit with bounded latency and `O_SYNC`/`dirsync` (§7.9).
- **G21** · block sizes: every pool uses the file system's 64 KiB blocks, full-block allocation only. Missing: fragments and subblock allocation, inline data, data pools with their own (large) block size (§7.6, §9).
- **G22** · replication: implemented as mirrored disks. A disk of the file system is a group of 1 to 3 NSDs on different nodes that hold identical copies; every block (data and metadata) has the copies of its disk. The `BlockPtr` replica slots, per-file replication factors, failure-group-aware placement of individual blocks, missed-update logs (a returning NSD is resynchronized by checksum comparison of its whole data area) and the descriptor majority across failure groups are not used (§10.6, §14.2, §7.2). The descriptor set is just the first 1/3/5 disks. A read error does not fail over to the next copy within one request, and nothing rewrites a bad copy (self-heal).
- **G23** · allocation: a node scans alloc map segments from its own regions sequentially, with no region ownership via the allocation manager, no free-space statistics service, and no lazy region initialization. `statfs` free blocks come from a full map scan at mount (§9.1–9.3).
- **G24** · inode file growth is one block at a time, not in inode chunks. The inode alloc map is scanned linearly from the start of each region (§7.5, I.8).
- **G25** · directories: extendible hashing with splits only. No merge or shrink on delete, no `d_revalidate` or negative-dentry tokens (§7.8).
- **G26** · truncate, unlink and hole punching free blocks in bounded steps (1024 data blocks per transaction from the kernel, `Fs::trim`), synchronously in the caller (no background reclaim thread). Orphans (no links, still allocated) are flagged `ORPHAN` on the inode and `UsedFlagged` in the inode map in the unlink's transaction, never reused, and freed by the last node to close the file (an `Open{ino}` token pinned `RO` by every open file; the freeing node takes it `XW` without waiting) or by the orphan scan at mount; there is no separate orphan list file (I.10) and no periodic scan, so an orphan whose last opener crashed stays until some node mounts again. A crash in the middle of a truncate leaves holes inside the old size.
- **G27** · mkfs writes the whole layout through one node's synchronous I/O. Design: parallel per disk, run by the FSM (§19.2).

### Kernel VFS and data path

- **G28** · VFS: direct I/O goes one block at a time through a bounce buffer (no zero-copy, no async completion). `fallocate` supports preallocation, `PUNCH_HOLE` and `ZERO_RANGE` only (no collapse/insert range); an `O_TMPFILE` file is an orphan until linked (G26). Extended attributes are one sorted list per inode (inline at the end of the tail, else one xattr block of at most one file system block), not a B-tree, and have no separate `Xattr` token; NFSv4 ACLs and the shared ACL table are missing (§16). `dentry_operations` only revalidate against the token generation (§10.2). Symlink targets longer than the inode tail take a whole block (no fragments, G21).
- **G29** · data path: folios up to one file system block (large folios); readahead and writeback gather the folios of one block into one map call and one disk I/O through a bounce buffer; readahead blocks are read in parallel on a per-node prefetch workqueue (64 in flight), but each block's I/O is still synchronous on its worker (no bios), writeback is synchronous per block, there is no zero-copy, and direct I/O is per block through a bounce buffer (§10.3–10.8). Pattern detection (§10.5) covers forward (kernel readahead, window 2 × stripe width, at most 256 MiB), backward and strided reads and hints (`posix_fadvise(WILLNEED)`, `TESS_IOC_PREFETCH`); there is no `pagepoolMax` budget or pinned pool (folios are ordinary page cache).
- **G30** · locking: one per-mount mutex serializes every core call and all metadata I/O, which runs synchronously under it. Design: per-inode state and token-protected concurrency with async I/O completions (§E.2, §10.12).
- **G31** · mount API: `MOUNT_PREPARE` comes from `tesserad`/`tess` and the VFS mount drives the core directly. `MOUNT_COMMIT`, `UMOUNT`, `SET_ROLES` and log-slot assignment by the FSM do not exist. The log slot is the node's position in node-id order (§K.3, §12.8).
- **G32** · error handling: a metadata I/O error makes the mount refuse changes. With `errors=remount-ro` (the default) it goes read-only and keeps serving reads (uncommitted changes are dropped); `errors=shutdown` fails every operation, like `FS_IOC_SHUTDOWN` or an expelled node. Missing: an FS panic event to the cluster and a withdraw that lets another node replay this node's journal while it stays up (its committed but not yet checkpointed changes wait until it remounts), and errors on data blocks do not count (§E.4, §F).
- **G33** · `MKFS` runs synchronously inside the genetlink handler. Formatting very large disks blocks the netlink socket for the duration.
- **G34** · NSD access: a disk must be local to the mounting node in this step, opened by path with `BLK_OPEN_WRITE`. There is no exclusive holder, no device discovery by label scan, no multipath (§6.1, §11.5).

### Tools

- **G35** · `tess-tools` has `label`, `show-label`, `mkfs`, `dump` and `fsck`; `tess fs fsck` checks offline only; `tess fs scrub [--repair]` reads every used block of every copy through one mounting node and compares mirror copies by checksum (no per-block checksums of single-copy data, no background or throttled scrub, no job framework). Online fsck, parallel check workers, repair of blocks referenced twice, a metadata dump and label repair are missing (§19.1, §19.7).
- **G36** · build: `kernel/scripts/check-frames.sh` enforces the Rust stack-frame limit only at link time and only on x86-64 objdump output. Missing: a `cargo` lint or CI job that catches large frames in userspace builds before kernel builds run.

## Step 3: shared file system on three nodes

### Tokens

- **G37** · token granularity: metadata tokens are per cache unit (`InodeRec`, `InodeObj`, `AllocRegion`, `InoRegion`, journal table), but a directory is one key (no `DirBlock`/`DirName` buckets or hot-directory mode), inode tokens have no `rs`/`ws`/`rx` modes and there is no metanode, and one whole-file range token covers each file. Creates in one shared directory, and writers of one shared file, still take turns (§8.1, §8.4, §8.6, A.4).
- **G38** · token server: one TS node per file system (no partitions). When it is declared failed the role moves to the up node with the lowest id, which rebuilds the table from every member's `TokReport` and recovers nodes nobody can report for. There are no per-key FIFO tickets (operations pin their tokens in key order until they end, and a short post-grant grace covers range tokens; waiting requesters are not served in order), no memory cap or `TokShrink`, and no epoch checks on grants: a grant in flight from a TS that was just replaced is not fenced (§8.3, §13.3).
- **G39** · revoke handling: a metadata revoke commits and checkpoints the whole journal (not only the units of the revoked key), with no token-with-data hand-off (§8.2.4). Revoke deadlines and `TokTimeoutReport` escalation are not implemented. A holder that never answers is dropped by the transport after 5 s and then recovered as failed only once the config store declares it down (G50).
- **G49** · config store: the Raft log and snapshots are plain files under `/var/lib/tessera/raft` (not `redb`); reads always go to the leader (no follower read-index or leased reads); the admin network is the data network address on port 1192 and is unauthenticated (G7) (§12.2).
- **G50** · failure handling (§12.3–12.7, §13): the config store leader declares a node failed after `failure_ms` without messages from its daemon, but the transport's own peer timeout (5 s) is fixed. Leases rely on the node's monotonic clock: a VM paused by its hypervisor does not see time pass, so after it resumes its lease can look valid for up to `lease_ms`. Disks it reaches through the NSD protocol are fenced (servers refuse non-members), a disk local to it is not (no SCSI persistent reservations). Recovery replays only a failed node's journal; it does not rebuild the token server's state (G38) or take over its disks (G44). The token server waits `lease_ms + 4 s` before replaying instead of the exact lease end of the node.
- **G51** · quotas: user, group and fileset quotas. Shares are taken from the limit record under its token instead of from a quota manager node, and a share is not returned on idle or unmount, only when it grows past twice the chunk or the id nears its limit. Grace periods are fixed at 7 days. Quota is charged on allocated subblocks when a block is mapped (at writeback for buffered writes), so a write can fail with `EDQUOT` at writeback rather than at `write(2)` (no delalloc reservation, §17.2).
- **G48** · advisory locks: `flock` is cluster-wide (a pinned `Flock` token per file) and POSIX `fcntl` byte-range locks (classic and OFD) are cluster-wide through a lock table at the file system's token server node, rebuilt from the nodes' reports when the role moves and cleared of a failed node's locks at its recovery. Missing: waiters poll every 20 ms instead of queueing at the lock home (no fairness), deadlock detection is node-local only, a lock request is one round trip even when no other node uses the file (no lock caching under a token), and `F_GETLK` reports another node's pid negated rather than a cluster-wide owner (§10.10).
- **G42** · data path coherence: reads and writes hold the range token for the whole syscall; readahead runs under it. A revoke invalidates the whole file's page cache (§10.3, §10.4).

### NSD protocol

- **G43** · NSD serving: synchronous bios in a work item per request, no per-NSD queues, no elevator or coalescing, no NSD buffer pool and no zero-copy. Requests are capped at 1 MiB. There is only one server per NSD (§11.5).
- **G44** · NSD failover: an NSD whose server is declared failed goes `down` in the configuration and its mirrors carry on; `tess nsd start` resynchronizes it. There is no second server per NSD (shared LUNs), no automatic `down` after repeated I/O errors (§6.4), and a file system without mirrors still fails its I/O to a down server after 30 s of retries.

### Configuration and operation

- **G46** · `tess nsd create` must run on the node owning the disk. The log slot of a node is its position in node-id order, and the TS defaults to the lowest node id.
- **G47** · `tess fs create` formats through the local module synchronously; remote disks are zeroed through 1 MiB NSD writes (journals) one request at a time (G27, G33).
- **G52** · storage pools and policy (§9.1, §18): at most 16 pools (design: 64), fixed at `tess fs create`. Disks can be added (`tess fs add-disk`, only while the file system is unmounted on every node) and data-only disks outside the descriptor set removed while mounted (`tess fs remove-disk`: the disk goes `Emptying` under the barrier token, a job moves its blocks, then `Removed`); `tess fs restripe` spreads files over their pool's disks. Metadata disks and disks of the descriptor set cannot be removed, there is no disk replace, a removed disk stays open on nodes that mounted the file system before its removal until they remount, and no pool can be added later. Policy rules are text in the replicated configuration, parsed by the kernel at mount and on each `MOUNT_PREPARE` (no bytecode, no policy file in the file system). Placement sees only the name, uid, gid, mode and times of the new file (no `PATH_NAME`, `FILESET_NAME` or `XATTR`; no `SET REPLICAS`/`SET DATASHIP`). `tess policy run` is a single-threaded walk on one node through the mounted file system with one `stat` and one `POOL` call per file (no parallel inode scan, no distributed top-k, no `LAST_RUN`); `THRESHOLD` checks the source pool's fill level between files. A migration copies a file under its range token in `XW`, so writers on other nodes wait for each batch; a crash between copy and switch leaks the new blocks until `fsck --repair`.
- **G53** · observability (§21): a counter set per node and mount over the `METRICS` genetlink command, exported by `tesserad` on `:9273/metrics` without authentication; no histograms, per-NSD/pool/peer labels, token server or job metrics, events stream, health rules, tracepoints or debug dump.
- **G54** · parallel admin jobs (§19.3, C.8): jobs live in the replicated configuration (`[[job]]`, changed by `JobCmd` entries of the config store without an epoch change); every `tesserad` that mounts the job's file system claims chunks of 16,384 inodes, runs them in the module (`JOB_STEP`) and reports back; chunks of failed or restarted nodes are handed out again. Only restripe, disk emptying and whole-file-system pool migration are jobs (fsck, scrub, quota check and the policy scan are not); one job per file system at a time; no chunk deadlines (a hung node keeps its chunk until declared failed), no work stealing inside a large file (a file is one unit of work), no `--nodes`/`--threads`, no QoS rate limit, no checkpoint other than the chunk bookkeeping itself. The barrier token (`FsGlobal(1)`) is taken `RO` by every operation and `XW` only by disk state changes; holders commit and checkpoint when it is revoked.
- **G55** · rolling upgrade (§19.5, K.6): there is one wire major and one feature level so far, so no mixed-version messages exist yet; the level gate covers `tesserad` only (the module and on-disk features carry no level of their own: `format_features` bits are not checked against it); no `tess node drain`, no config schema migrations.
- **G56** · filesets (§15.2, I.4): dependent filesets only (one inode space; no independent inode spaces, no inode-space limits beyond the fileset inode quota), created on an empty directory, deleted when empty; no fileset link/unlink, no per-fileset snapshots or placement pool, no `FILESET_NAME` in policy rules; at most one block of fileset records (about 500 filesets).
- **G57** · snapshots (§15.1): whole file system only (no per-fileset snapshots), at most 16 (shadow file slots) and ids below 2^15; no snapshot of xattr-only changes beyond the inode record (an xattr block is copied on write like data); creating one waits for every node to commit (barrier) rather than a quiesce of only the fileset; reading a snapshot walks the shadow files of every newer snapshot (no ditto pointers inside indirect blocks); deleting one is synchronous in `tess snapshot delete` (no background job); quota usage counts live data only (snapshot-held blocks are not charged); no clones or rollback.
