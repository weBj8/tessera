# Tessera 1.0

## What 1.0 means

1.0 is a release that does a subset of what IBM Storage Scale (GPFS) does,
and does it for real on small clusters of virtual machines (three to a few
dozen nodes, a virtual disk attached to each VM, TCP over a private
network). Four conditions, all required:

1. **A subset of GPFS.** Every feature exists in GPFS and behaves like it:
   the same concepts (NSDs, failure groups, pools, block replication,
   tokens, filesets, snapshots, quotas, policy) and the same semantics, so
   the IBM Storage Scale documentation explains tessera's behaviour. No
   tessera-only mechanism where GPFS has its own (mirror groups were
   removed for this). What 1.0 leaves out of GPFS is listed below and in
   [poc-gaps.md](poc-gaps.md); left out means not offered, never half done.
2. **Workable.** An operator installs it from a package, runs it from the
   operations guide (with the GPFS command each command corresponds to),
   monitors it, and recovers from every failure the guide lists without a
   developer.
3. **Stable.** No acknowledged (fsync-ed) data lost and fsck clean after
   any single failure-group loss, node power cut, partition, daemon kill or
   VM pause, repeated: chaos clean three runs in a row, a 24-hour soak,
   the full VM harness and the xfstests quick group with no failure.
4. **Competitive performance.** On the same capped VMs
   ([benchmarks.md](benchmarks.md)), tessera matches or beats CephFS on
   every benchmark row, with one copy and with two copies of every block
   (Ceph pools of size 1 and 2), and three nodes scale over one.

References: IBM Storage Scale 6.0.1 Concepts, Planning and Installation
(`scale_ins.pdf`), Administration (`scale_adm.pdf`), Problem Determination
(`scale_pdg.pdf`) and Command and Programming Reference (`scale_cpr.pdf`)
at `https://www.ibm.com/docs/en/STXKQY_6.0.1/pdf/`.

## The GPFS subset

| GPFS | tessera 1.0 | State |
| --- | --- | --- |
| Cluster, quorum nodes, configuration repository (CCR) | `tess cluster`, `tess node`; Raft in `tesserad` | done |
| NSDs, NSD servers, failure groups | `tess nsd create --server --fg` | done (one server per NSD) |
| File systems over NSDs, storage pools, `dataOnly`/`metadataOnly` disks | `tess fs create --nsd d@pool:usage --pool` | done (pools fixed at create, G52) |
| Replication `-m/-M/-r/-R`, `mmchfs -m/-r`, `mmchattr -r`, `mmrestripefs -R/-r` | `--meta-copies`, `--copies`, `tess fs set-copies [--meta]`, `tess file set-copies`, `tess fs restripe --replicate` | done |
| Failure-group placement, `strictReplication=whenpossible` | per-block copies on distinct failure groups | done |
| Descriptor quorum over failure groups | 1, 3 or 5 descriptor copies, moved off a down disk | done; **two failure groups left: one copy (F1)** |
| `mmchdisk stop/start`, missed updates | `tess nsd stop/start`, stale bits, `REPAIR` job | done; **no missed-update log: a repair scans every inode (S2)** |
| Disk down on I/O errors, read from another replica | `tesserad` declares a failing NSD down where its blocks have other copies | done; **bad copy rewritten only by scrub (F2)** |
| `unmountOnDiskFail`, file system panic | the mount withdraws, another node replays its journal | done |
| `mmadddisk`, `mmdeldisk [-p]`, `mmrestripefs -b` | `tess fs add-disk`, `remove-disk [--force]`, `restripe` | done |
| `mmrestripefs --check-conflicting-replicas`, `mmrestripefile -c` | `tess fs scrub [--repair]` | done |
| `readReplicaPolicy` | `tess fs set-read-replica local|first` | done |
| Token manager, byte-range tokens, token failover | token server per file system, rebuilt on failover | done (one server per file system, G38) |
| Node failure: disk leases, expel, log recovery | `lease_ms`, `failure_ms`, journal replay by a survivor | done; **chaos still loses files (S1)** |
| `mmfsck` (offline) | `tess fs fsck [--repair]` | done (no online fsck, G35) |
| Quotas (user, group, fileset) | `tess quota` | done |
| Dependent filesets | `tess fileset` | done (no independent filesets, G56) |
| Global snapshots | `tess snapshot` | done (16 at most, G57) |
| ILM policy: placement, migration, list rules | `tess policy` | done |
| Rolling upgrade | `tess upgrade commit` | done (one level so far, G55) |
| `mmhealth`/`mmperfmon`-style monitoring | `tess metrics`, Prometheus endpoint | partial (**W3**) |
| POSIX semantics, NFS export | xfstests quick group passes | done |

Out of 1.0 (GPFS has them; tessera does not offer them): RDMA, shared LUNs
with SCSI persistent reservations and multiple NSD servers per disk,
independent filesets and fileset snapshots, more than 16 pools or adding
pools later, AFM, encryption, compression, CES protocols, clustered NFS,
remote cluster mounts, subblocks (`-B` with fragments), online fsck,
quota managers, more than about 3,000 nodes.

## TODO

In order of what blocks 1.0 most. Each item names the gaps it closes.

### Stable

- [ ] **S1** Chaos on block copies loses files. `tess-chaosb` (5a0adc9):
  after the network cut of tessera-2, the token server since round 1, 40
  fsync-confirmed files lost and fsck found 43 problems (inodes not linked
  from any directory). The double journal replay by a reborn token server
  is fixed (5a0adc9); something else still writes old directory blocks.
  Trace directory-block writes (who wrote which version) and fix. (G38,
  G50)
- [ ] **S2** Missed-update log (GPFS missed updates): record the inode of
  every block whose write skipped or failed a copy, so `tess nsd start`
  repairs only those. A repair after a power cut took 74 minutes scanning
  every inode under the barrier, and the window it leaves open is where
  chaos keeps failing. (G22)
- [ ] **S3** Chaos (power cut, partition, daemon kill, pause) clean three
  runs in a row, then a 24-hour soak. (G17, G50)
- [ ] **S4** Collapse and insert range finish after a crash (truncate and
  hole punching already resume). (G28)
- [ ] **S5** Panic audit: no Rust panic on a data-dependent path; any left
  withdraws the mount instead of `BUG()`. (G13)

### Function (the GPFS subset)

- [ ] **F1** Descriptor copies as GPFS: three copies over two failure
  groups when only two are left (today one copy, so losing that disk stops
  the file system). (G22)
- [ ] **F2** Rewrite a copy that fails its check when it is read (GPFS
  self-heal), not only with `tess fs scrub --repair`. (G22)
- [ ] **F3** Descriptor move off a down disk on the VMs (unit-tested only;
  needs a fourth disk). (G22)

### Workable

- [ ] **W1** Packages: a `.deb` with `tess`, `tesserad`, `tess-tools`, the
  systemd unit and a DKMS module; no objtool warning; a pinned toolchain.
  (G6, G14, G16)
- [ ] **W2** The VM harness and chaos as one command, run for every
  release. (G17, G18)
- [ ] **W3** Operations guide: the GPFS command for every `tess` command,
  backup, monitoring and alert rules, a procedure for every failure in the
  guide. (G53)

### Competitive performance

- [ ] **P1** One-node sequential write (80–86 MiB/s against Ceph's 143):
  merged writeback, work in progress in `/tmp/wb-merge-wip.patch`. (G29,
  G30)
- [ ] **P2** Benchmarks with two copies of every block against Ceph pools
  of size 2 (the replicated configuration is what 1.0 is run with), and
  again with one copy after the replication and local-read changes;
  update [benchmarks.md](benchmarks.md).
- [ ] **P3** Repair and scrub throughput reported by the harness (follows
  S2).

### Release

- [ ] **R** Full VM harness, chaos three times, xfstests quick, 24-hour
  soak, benchmarks; tag 1.0.

## Done on the way

Chaos test on the mirror layout (b7b482b); fencing a paused VM (900a225);
revoke deadlines (`a_holder_that_never_answers_a_revoke_is_reported`);
withdraw on metadata I/O errors (`TokWithdraw`); admin message replay
protection (`ReplayGuard`); block copies of data and metadata (62ecf13,
0a7f217); descriptor quorum (02ff591); stale copies (c5d019d); removing a
metadata or descriptor disk while mounted (872e7a9) and a dead disk
(10727de, VM-tested); I/O errors take a disk down and reads fall back
(t17, t23); local-copy reads (7f2ad5c); replica compare (scrub) and
mirror groups removed (fdcb273).

## Gaps

Every open gap of [poc-gaps.md](poc-gaps.md), sorted by what 1.0 needs.

To fix for 1.0 (in the TODO above):

| Gap | What is left | TODO |
| --- | --- | --- |
| G6, G14, G16 | packages, objtool warning, pinned toolchain, DKMS | W1 |
| G13 | Rust panic is `BUG()` | S5 |
| G17, G18 | harness as one command, run per release | W2, S3 |
| G22 | missed-update log, descriptor copies with two failure groups, rewrite on bad read | S2, F1, F2, F3 |
| G28 | collapse/insert range after a crash | S4 |
| G29, G30 | one-node sequential write | P1 |
| G38, G50 | data loss in chaos after a token-server partition | S1, S3 |
| G53 | monitoring, alert rules | W3 |

Accepted limits of 1.0 (a smaller GPFS, documented in the operations
guide; no change planned for 1.0):

| Gap | Limit |
| --- | --- |
| G2, G7 | one shared cluster key: no per-node identities, encryption or TLS |
| G4, G5, G31, G46 | configuration epoch only, module polled, log slot by node order |
| G8, G9 | TCP/IPv4, one connection per peer pair |
| G15 | up to about 3,000 nodes |
| G19, G20 | physical journal |
| G21 | 64 KiB blocks, no subblocks |
| G23, G24, G27, G33, G47 | allocation without an allocation manager; synchronous mkfs |
| G25 | directories never shrink their depth |
| G26 | block freeing in the caller |
| G32 | errors=remount-ro or shutdown, withdraw |
| G34 | disks by configured path |
| G35, G36 | offline fsck only, scrub on one node |
| G37, G39, G42, G43 | token granularity per inode/unit, whole-journal commit on revoke, synchronous NSD serving |
| G44 | one server per NSD |
| G48 | lock limits |
| G49 | configuration reads at the Raft leader |
| G51 | quota shares not returned on idle |
| G52 | 16 pools fixed at create; policy runs on one node |
| G54 | jobs: one chunk size, no priorities |
| G55 | one wire and feature level so far |
| G56, G57 | dependent filesets, 16 global snapshots |
| — | RDMA, SCSI fencing, multiple NSD servers, large-scale soak: not testable on these VMs |
