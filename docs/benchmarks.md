# Benchmarks

One run of `tests/vm/bench.sh` on 2026-10-19, tessera at commit `c88403d`
(code; the harness at `d4300ab`), against XFS and CephFS on the same
virtual hardware. It is a snapshot to compare against, not a tuned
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
| CPU | 4 vCPUs (the Ceph VMs were pinned to 4 dedicated cores each; the tessera and XFS cases ran unpinned) |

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

| Test | Unit | xfs | ceph1 | tess1 | ceph3 | tess3 | tess1/xfs | tess1/ceph1 | tess3/ceph3 | tess3/tess1 |
|---|---|---|---|---|---|---|---|---|---|---|
| seq-write | MiB/s | 107 | 143 | 82 | 211 | 126 | 0.76 | 0.57 | 0.60 | 1.54 |
| seq-read | MiB/s | 401 | 400 | 401 | 852 | 1132 | 1.00 | 1.00 | 1.33 | 2.83 |
| rand-read-4k | IOPS | 72 068 | 10 321 | 71 773 | 22 111 | 44 403 | 1.00 | 6.95 | 2.01 | 0.62 |
| rand-write-4k | IOPS | 9 422 | 4 366 | 5 817 | | | 0.62 | 1.33 | | |
| create | ops/s | 36 261 | 3 225 | 5 690 | 6 519 | 8 228 | 0.16 | 1.76 | 1.26 | 1.45 |
| stat-cold | ops/s | 79 958 | 3 574 | 63 193 | 7 504 | 140 363 | 0.79 | 17.68 | 18.71 | 2.22 |
| unlink | ops/s | 33 633 | 3 281 | 4 275 | 4 122 | 10 996 | 0.13 | 1.30 | 2.67 | 2.57 |
| create, shared dir | ops/s | | | | 5 659 | 175 | | | 0.03 | |
| unlink, shared dir | ops/s | | | | 4 152 | 307 | | | 0.07 | |
| shared-file write | MiB/s | | | | 128 | 80 | | | 0.62 | |

Ratios above 1 favour the first case. `tess3/tess1` is scaling over three
nodes (3.00 would be linear).

## Reading the results

Where tessera is ahead of CephFS:

- **Reads.** Sequential reads reach the disk cap on one node and scale to
  2.8× on three (CephFS 2.1×); random 4 KiB reads are 7× CephFS on one
  node, at XFS's rate. Cached block maps and readahead keep tessera's read
  path local; every CephFS read is a network request to an OSD.
- **Metadata in a node's own directory.** Creates are 1.3–1.8× and
  unlinks 1.3–2.7× CephFS; cold stats are 18×, because a node caches
  attributes under its tokens while CephFS asks the MDS. These scale with
  nodes (creates 1.45×, unlinks 2.6×, stats 2.2× on three) while CephFS's
  single MDS caps it.

Where tessera is behind:

- **Many nodes in one directory: 30× slower than CephFS.** Every create or
  unlink in a shared directory moves the directory's token between nodes
  (a revoke, a journal flush, a round trip). CephFS serializes them in its
  MDS without moving anything. Fix: per-bucket directory tokens or a
  metanode for hot directories (poc-gaps G37).
- **Sequential writes: 0.6× CephFS, 0.76× XFS.** Writeback maps and writes
  one 64 KiB block at a time, synchronously (G29, G30); CephFS streams
  4 MiB objects.
- **One shared file from three nodes: 0.6× CephFS.** The file's range
  token moves between the writers (byte-range tokens, G37).
- **Random 4 KiB reads on three nodes are below one node** (0.62×): each
  4 KiB read fetches a whole 64 KiB block, two thirds of them from another
  node.
- **Single-node metadata is 0.13–0.16× XFS**: every operation is a
  journaled transaction under cluster tokens.

The VMs share one host, so the network is a memory copy and the disks are
one ZFS pool behind per-VM caps; on separate machines remote reads and
writes would cost more. Run it yourself: `tests/vm/ceph.sh create`, then
`tests/vm/bench.sh ceph1 ceph3` with the tessera VMs stopped, and
`BENCH_APPEND=1 tests/vm/bench.sh xfs tess1 tess3` (see
[development.md](development.md)).
