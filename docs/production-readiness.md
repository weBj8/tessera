# Production readiness (VM clusters)

Target: tessera in production on a small cluster of virtual machines (three
to a few dozen nodes, virtual disks attached to one VM each, TCP over a
private network). RDMA, shared LUNs with SCSI reservations and large-scale
performance work are out of scope. Each item names the gaps
([poc-gaps.md](poc-gaps.md)) it closes or narrows, and how it is tested.

| # | Item | Gaps | Test |
| --- | --- | --- | --- |
| 1 | Chaos test: power cuts, partitions, daemon kills and token server loss under load (a three-way mirror then; block copies now), every synced file checked after a remount, fsck clean. **Done** (b7b482b: 6 rounds, 1174 files, 0 bad, fsck clean; it found mirror divergence, writeback zeroing appends, resync never ending under writes, fsck never ending, remount after expulsion) | G17 | `harness.sh chaos` |
| 2 | Soak: the chaos test for 24 hours | G17 | `CHAOS_ROUNDS=… harness.sh chaos` |
| 3 | A node that was paused (VM pause, live migration stall) or lost its lease fences itself before writing again. **Done** (disk lease checked before every I/O; chaos `pause` rounds pass, 900a225) | G50 | chaos: `incus pause` |
| 4 | Revoke deadlines: a holder that does not answer a revoke is reported and expelled. **Done** (`a_holder_that_never_answers_a_revoke_is_reported`) | G39 | unit test |
| 5 | Copies: a read error is retried on another copy in the same request and the bad copy rewritten; an NSD with repeated I/O errors goes `down` | G22, G44 | unit test, copies step |
| 6 | Truncate, collapse and insert range finish after a crash (no file left half shifted or with holes inside its size) | G26, G28 | unit test |
| 7 | Metadata I/O errors withdraw the mount and tell the cluster, which recovers the node's journal. **Done** (`TokWithdraw`; tests `a_withdrawn_mount_is_recovered_*`) | G32 | single step |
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
| R5 | Remove a dead disk: rebuild its copies from the others, report what had none | `mmdeldisk -p`, `mmrestripefs -r` | done (10727de), not yet VM-tested |
| R6 | Read errors: the next copy is read and the bad copy rewritten; repeated errors take the disk down | self-heal, `unmountOnDiskFail`/disk down | **fails on the VMs** (T1) |
| R7 | Read the local copy first | `readReplicaPolicy=local` | done (7f2ad5c) |
| R8 | Placement rules set copies | `REPLICATE(n)` in `SET POOL` rules | done (7f2ad5c), unit test only |
| R9 | Chaos test on block copies (one failure group lost and back, nodes killed meanwhile) | — | |
| R10 | Items 2–10 above | — | |
| R11 | Release check: full harness, chaos, xfstests quick, 24 h soak, benchmarks against XFS and Ceph | — | |

## TODO

In order. VM state at 4657efe (`tess-r6c`): metadata copies 3 → 2 under
writes and removing c0 (metadata, descriptor set) while mounted pass; the
copies step fails at the I/O error check (T1). The last full harness pass
is c5d019d (`st1`).

- [x] **T1** I/O errors on a copy (R6): with c1's device offline on
  tessera-2, directory reads failed on every node instead of reading c2,
  and c1 was never declared down. Check which error reaches `copies_io`
  and `member_rw_s` (local `EIO` vs the NSD server's reply status mapped
  to another errno); fall back and report on it. Then rerun the full
  harness (copies, single, cluster, pools, stress, failover). Done (t17,
  t23).
- [x] **T2** `tess fs remove-disk --force` (R5) on the VMs: the copies step
  after T1 (x9 on tessera-1's scratch disk, wiped, removed).
- [ ] **T3** Chaos on block copies (R9), 6 rounds (mirror groups are gone:
  replication is per block only, as in GPFS).
- [x] **T4** Why a token grant reply was lost (the stale-holder hang fixed
  in 7f2ad5c only stops the hang); revoke deadlines: a holder that does
  not answer is reported and expelled (item 4, G39). Done: the grant was
  sent after the requester's 60 s call timeout cancelled the acquire (the
  reply is dropped; `NOTHING_HELD` clears it); an unanswered revoke fails
  after 45 s and its holder is declared failed.
- [x] **T5** Metadata I/O error: withdraw the mount, tell the cluster,
  recover the node's journal (item 7, G32).
- [ ] **T6** Collapse and insert range finish after a crash (item 6, G28);
  truncate and hole punching already resume (G26).
- [ ] **T7** Rewrite a bad copy after a read error (item 5; a metadata
  copy failing its checksum is read from another, `tess fs scrub --repair`
  rewrites it); disk down on errors came with T1.
- [ ] **T8** Build and install: no objtool warnings (G14), a package for
  the VM image (G6, G16), the harness as one command (G17, G18) (item 9).
- [ ] **T9** Operations guide: backup, monitoring and alert rules (G53),
  recovery procedures (item 10).
- [ ] **T10** Descriptor move off a down disk on the VMs (only unit-tested:
  needs a fourth disk, tessera-1's scratch disk).
- [ ] **T11** Release check (R11): full harness, xfstests quick, chaos
  24 h (item 2), benchmarks against XFS and Ceph (local-copy reads and
  block copies change the I/O path); update `docs/benchmarks.md`.
- [ ] **T12** Sequential write (one node 80–86 MiB/s vs Ceph 143): merged
  writeback, work in progress in `/tmp/wb-merge-wip.patch`.

## Gaps

Every open gap of [poc-gaps.md](poc-gaps.md), sorted by what 1.0 on VM
clusters needs.

For 1.0 (in the TODO above or to decide there):

| Gap | What is left | TODO |
| --- | --- | --- |
| G6, G14, G16 | packaging, objtool warning, pinned toolchain / DKMS | T8 |
| G17, G18 | harness coverage, CI | T8, T11 |
| G22 | replication: I/O error path; missed-update log, per-pool copies (later) | T1, T2, T3 |
| G28 | collapse/insert range after a crash | T6 |
| G32 | FS panic event to the cluster, journal recovery after a withdraw | T5 |
| G39 | revoke deadlines and escalation | T4 |
| G44 | automatic `down` after I/O errors (implemented, failing on VMs) | T1 |
| G50 | failure handling: paused VMs (chaos `pause` passes), clocks | T3, T11 |
| G53 | observability: alert rules, per-NSD/pool labels, events | T9 |
| G13 | a Rust panic is `BUG()`: audit data-dependent paths | T8 |

Later (scale, performance or design completeness; documented limits for
1.0):

| Gap | Limit |
| --- | --- |
| G2, G7 | one shared cluster key: no per-node identities, CA, encryption, TLS, key rotation |
| G4, G5, G31, G46 | config epoch only, module polled, no FSM mount API, log slot by node order |
| G8, G9 | TCP/IPv4 only, no flow control below the TX bound |
| G15 | status reply limited to ~64 KiB (~3k members) |
| G19, G20 | physical journal, commit policy |
| G21, G23, G24, G27, G33, G47 | full-block allocation, no allocation manager, inode file growth, synchronous mkfs |
| G25 | directories never shrink their depth, no negative-dentry tokens |
| G26 | synchronous block freeing (no background reclaim) |
| G29, G30, G37, G38, G42, G43 | one mutex per mount, token granularity, one token server, NSD serving without queues |
| G34 | disks by path, no label scan |
| G35, G36 | no online fsck or background scrub; frame check only in kernel builds |
| G48 | lock limits (see G48) |
| G49 | config store reads at the leader, plain files |
| G51 | quota shares not returned on idle, fixed grace |
| G52 | 16 pools, fixed at create; policy runs on one node |
| G54 | jobs: one chunk size, no priorities |
| G55 | one wire major and feature level so far |
| G56, G57 | dependent filesets only; 16 whole-file-system snapshots, no metadata disk removal with snapshots |
| — | RDMA, SCSI fencing of shared LUNs, 64-node soak: not testable on these VMs |
