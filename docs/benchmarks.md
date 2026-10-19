# Benchmarks

Runs of `tests/vm/bench.sh` on 2026-10-19 against XFS and CephFS on the
same virtual hardware. It is a snapshot to compare against, not a tuned
result: one run per case, no repeats (run-to-run spread on these VMs is
about ±10% for throughput, more for the shared-directory and shared-file
tests).

## Setup

One host ("vault": 2× Xeon E5-2683 v3, 56 threads, 125 GiB, ZFS RAID-Z1
over six 6 TB HDDs with SSD log, special and cache devices). Every node
is an incus VM with 4 vCPUs and 4 GiB of RAM, and its own 40 GiB data disk
(a zvol). `tests/vm/limits.sh` caps each VM so that it behaves like a node
with its own hardware instead of the whole host:

| Resource | Cap per VM |
|---|---|
| Disk (cgroup `io.max` on its zvols) | 400 MiB/s read, 150 MiB/s write, 20 000 read IOPS, 10 000 write IOPS |
| Network (incus NIC limit) | 10 Gbit/s each way; round trip 0.14 ms |
| CPU | 4 vCPUs pinned to 4 dedicated physical cores per VM (the first tessera run was unpinned) |

Reads above 400 MiB/s per node are not possible: those cases are at the
disk cap.

| Case | What |
|---|---|
| `xfs` | XFS on tessera-1's data disk (local file system baseline) |
| `tess1` | tessera on that disk, mounted on tessera-1 only |
| `tess3` | tessera striped over the three data disks (no mirror), mounted on all three VMs, each running the test at once; results are sums |
| `ceph1` | CephFS (Ceph 19.2.3 Squid, Ubuntu 24.04, kernel client), one BlueStore OSD on ceph-1's data disk, mounted on ceph-1; monitor, manager and MDS on ceph-1 |
| `ceph3` | CephFS over three OSDs (pools of one copy, like `tess3`), mounted on all three VMs; one active MDS on ceph-1 |

Ceph ran on its own three VMs with the tessera VMs stopped, then tessera
and XFS ran with the Ceph VMs stopped. Ceph's memory was sized for the
4 GiB VMs (`osd_memory_target` 1.5 GiB, MDS cache 1 GiB).

Tests (per node, `bench.sh`): sequential write and read of a 2 GiB file in
1 MiB requests (read with a cold cache), random 4 KiB reads with 4 threads
and writes with an fsync every 32 (30 s each), create, cold stat and
unlink of 5000 files in one directory; for three nodes also all nodes in
one shared directory (1000 files each) and all writing disjoint ranges of
one shared file.

## Results

Latest tessera run: 2026-10-19, commit `2c091e5`, tessera and XFS VMs
pinned to 4 dedicated cores each like the Ceph VMs. Ceph numbers are from
the first run (`c88403d` day, same limits).

| Test | Unit | xfs | ceph1 | tess1 | ceph3 | tess3 | tess1/xfs | tess1/ceph1 | tess3/ceph3 | tess3/tess1 |
|---|---|---|---|---|---|---|---|---|---|---|
| seq-write | MiB/s | 100 | 143 | 80 | 211 | 230 | 0.80 | 0.56 | 1.09 | 2.86 |
| seq-read | MiB/s | 401 | 400 | 401 | 852 | 1216 | 1.00 | 1.00 | 1.43 | 3.03 |
| rand-read-4k | IOPS | 72 136 | 10 321 | 71 928 | 22 111 | 47 424 | 1.00 | 6.97 | 2.14 | 0.66 |
| rand-write-4k | IOPS | 9 429 | 4 366 | 8 814 | | 12 651 | 0.93 | 2.02 | | 1.44 |
| create | ops/s | 32 871 | 3 225 | 5 787 | 6 519 | 7 838 | 0.18 | 1.79 | 1.20 | 1.35 |
| stat-cold | ops/s | 74 140 | 3 574 | 64 857 | 7 504 | 158 109 | 0.87 | 18.15 | 21.07 | 2.44 |
| unlink | ops/s | 32 758 | 3 281 | 4 552 | 4 122 | 11 238 | 0.14 | 1.39 | 2.73 | 2.47 |
| create, shared dir | ops/s | | | | 5 659 | 4 476 | | | 0.79 | |
| unlink, shared dir | ops/s | | | | 4 152 | 12 154 | | | 2.93 | |
| shared-file write | MiB/s | | | | 128 | 137 | | | 1.07 | |

Ratios above 1 favour the first case. `tess3/tess1` is scaling over three
nodes (3.00 would be linear). The same build passed the harness (single,
cluster, pools with a disk added while mounted, stress, failover) and six
chaos rounds (4 878 fsync'd files intact, fsck clean).

### First run (2026-10-19, commit `c88403d`, tessera VMs not pinned)

| Test | Unit | xfs | ceph1 | tess1 | ceph3 | tess3 |
|---|---|---|---|---|---|---|
| seq-write | MiB/s | 107 | 143 | 82 | 211 | 126 |
| seq-read | MiB/s | 401 | 400 | 401 | 852 | 1132 |
| rand-read-4k | IOPS | 72 068 | 10 321 | 71 773 | 22 111 | 44 403 |
| rand-write-4k | IOPS | 9 422 | 4 366 | 5 817 | | |
| create | ops/s | 36 261 | 3 225 | 5 690 | 6 519 | 8 228 |
| stat-cold | ops/s | 79 958 | 3 574 | 63 193 | 7 504 | 140 363 |
| unlink | ops/s | 33 633 | 3 281 | 4 275 | 4 122 | 10 996 |
| create, shared dir | ops/s | | | | 5 659 | 175 |
| unlink, shared dir | ops/s | | | | 4 152 | 307 |
| shared-file write | MiB/s | | | | 128 | 80 |

Between the two: a contended token is kept 50 ms when it comes back
(shared directory 25-40×), writeback maps groups of 32 blocks in one
transaction and writes up to 64 at once (sequential write 1.8× on three
nodes), fsck keeps its progress across read rounds.

## Reading the results

Where tessera is ahead of CephFS:

- **Reads.** Sequential reads reach the disk cap on one node and scale 3×
  on three (CephFS 2.1×); random 4 KiB reads are 7× CephFS on one node, at
  XFS's rate. Cached block maps and readahead keep tessera's read path
  local; every CephFS read is a network request to an OSD.
- **Metadata.** Creates are 1.2–1.8× and unlinks 1.4–2.9× CephFS, cold
  stats about 20×, because a node caches attributes and works under its
  tokens while CephFS asks its single MDS. Unlinks in one shared directory
  are 2.9× CephFS since contended tokens are kept for a batch.
- **Writes on three nodes**: sequential 1.09×, one shared file 1.07×.

Where tessera is behind:

- **Sequential write on one node: 0.56× CephFS, 0.80× XFS.** One stream's
  writeback is still one 64 KiB disk write per block (64 in flight);
  CephFS streams 4 MiB objects.
- **Creates in one shared directory: 0.79× CephFS** (this run; 7 907/s,
  1.40×, the run before): the directory's token moves between nodes for
  every batch.
- **Random 4 KiB reads on three nodes are below one node** (0.66×): each
  4 KiB read fetches a whole 64 KiB block, two thirds of them from another
  node.
- **Single-node metadata is 0.14–0.18× XFS**: every operation is a
  journaled transaction under cluster tokens.

The VMs share one host, so the network is a memory copy and the disks are
one ZFS pool behind per-VM caps; on separate machines remote reads and
writes would cost more. Run it yourself: `tests/vm/ceph.sh create`, then
`tests/vm/bench.sh ceph1 ceph3` with the tessera VMs stopped, and
`BENCH_APPEND=1 tests/vm/bench.sh xfs tess1 tess3` (see
[development.md](development.md)).
