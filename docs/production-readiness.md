# Production readiness (VM clusters)

Target: tessera in production on a small cluster of virtual machines (three
to a few dozen nodes, virtual disks attached to one VM each, TCP over a
private network). RDMA, shared LUNs with SCSI reservations and large-scale
performance work are out of scope. Each item names the gaps
([poc-gaps.md](poc-gaps.md)) it closes or narrows, and how it is tested.

| # | Item | Gaps | Test |
| --- | --- | --- | --- |
| 1 | Chaos test: power cuts, partitions, daemon kills and token server loss under load on a three-way mirror, every synced file checked after a remount, fsck clean. **Done** (b7b482b: 6 rounds, 1174 files, 0 bad, fsck clean; it found mirror divergence, writeback zeroing appends, resync never ending under writes, fsck never ending, remount after expulsion) | G17 | `harness.sh chaos` |
| 2 | Soak: the chaos test for 24 hours | G17 | `CHAOS_ROUNDS=… harness.sh chaos` |
| 3 | A node that was paused (VM pause, live migration stall) or lost its lease fences itself before writing again. **Done** (disk lease checked before every I/O; chaos `pause` rounds pass, 900a225) | G50 | chaos: `incus pause` |
| 4 | Revoke deadlines: a holder that does not answer a revoke is reported and expelled | G39 | unit test |
| 5 | Mirrors: a read error is retried on the other copy in the same request and the bad copy rewritten; an NSD with repeated I/O errors goes `down` | G22, G44 | unit test, mirror step |
| 6 | Truncate, collapse and insert range finish after a crash (no file left half shifted or with holes inside its size) | G26, G28 | unit test |
| 7 | Metadata I/O errors withdraw the mount and tell the cluster, which recovers the node's journal | G32 | single step |
| 8 | Admin messages: replay protection. **Done** (`ReplayGuard`: incarnation, message number and clock under the MAC) | G7 | daemon test |
| 9 | Build and install: no objtool warnings, a package for the VM image, the harness runnable as one command | G6, G14, G16, G18 | — |
| 10 | Operations guide: backup, monitoring and alert rules, recovery procedures | G53 | — |

## 1.0 release plan

1.0 is production use on VM clusters as above, with GPFS's data-protection
model (block replication across failure groups) complete enough that losing
any one failure group, for a while or for good, loses nothing and needs no
downtime. In order:

| # | Item | GPFS equivalent | State |
| --- | --- | --- | --- |
| R1 | Block copies of data and metadata over failure groups, per-file data copies, changing copies with a job | `mmcrfs -m/-M/-r/-R`, `mmchfs -m/-r`, `mmchattr -r`, `mmrestripefs -R/-r` | done (62ecf13, 0a7f217) |
| R2 | Descriptor quorum across failure groups, moved off a down disk | descriptor quorum | done (02ff591) |
| R3 | Stale copies: a repair rewrites only what missed writes | missed updates, `mmchdisk start` | done (c5d019d) |
| R4 | Remove a metadata disk or a disk of the descriptor set while mounted | `mmdeldisk` | done (872e7a9) |
| R5 | Remove a dead disk: rebuild its copies from the others, report what had none | `mmdeldisk -p`, `mmrestripefs -r` | done |
| R6 | Read errors: the next copy is read and the bad copy rewritten; repeated errors take the disk down | self-heal, `unmountOnDiskFail`/disk down | done |
| R7 | Read the local copy first | `readReplicaPolicy=local` | done |
| R8 | Placement rules set copies | `REPLICATE(n)` in `SET POOL` rules | done |
| R9 | Chaos test on block copies (one failure group lost and back, nodes killed meanwhile) | — | |
| R10 | Items 2–10 above | — | |
| R11 | Release check: full harness, chaos, xfstests quick, 24 h soak, benchmarks against XFS and Ceph | — | |
