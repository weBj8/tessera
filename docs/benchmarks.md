# Benchmarks

`tests/vm/bench.sh` compares tessera with XFS and with CephFS on the same
virtual hardware, as part of the release check (`tests/vm/release-check.sh
bench`). The numbers below are from the release check of the 1.0 build.

## Setup

One host ("vault": 2× Xeon E5-2683 v3, 56 threads, 125 GiB, ZFS RAID-Z1
over six 6 TB HDDs with SSD log, special and cache devices). Every node
is an incus VM with 4 vCPUs and 4 GiB of RAM, and its own 40 GiB data disk
(a zvol with 4 KiB blocks, so that a 4 KiB write in place does not read a
larger block first). `tests/vm/limits.sh` caps each VM so that it behaves
like a node with its own hardware (a good SATA SSD and a 10 GbE link)
instead of the whole host:

| Resource | Cap per VM |
|---|---|
| Disk (cgroup `io.max` on its zvols) | 400 MiB/s read, 150 MiB/s write, 20 000 read IOPS, 10 000 write IOPS |
| Network (incus NIC limit) | 10 Gbit/s each way; round trip 0.14 ms |
| CPU | 4 vCPUs pinned to 4 physical cores per VM; ceph-N shares tessera-N's cores (the cluster not being measured is idle: the bench waits for it) |

Reads above 400 MiB/s per node are not possible: those cases are at the
disk cap.

| Case | What |
|---|---|
| `xfs` | XFS on tessera-1's data disk (local file system baseline) |
| `tess1` | tessera on that disk, mounted on tessera-1 only |
| `tess3` | tessera striped over the three data disks (one copy), mounted on all three VMs, each running the test at once; results are sums |
| `tess3c2` | `tess3` with two copies of every data and metadata block (GPFS `-m 2 -r 2`) |
| `ceph1` | CephFS (Ceph 19.2.3 Squid, Ubuntu 24.04, kernel client), one BlueStore OSD on ceph-1's data disk, mounted on ceph-1; monitor, manager and MDS on ceph-1 |
| `ceph3` | CephFS over three OSDs (pools of one copy, like `tess3`), mounted on all three VMs; one active MDS on ceph-1 |
| `ceph3c2` | `ceph3` with pools of two copies (`size 2`) |

Ceph runs on its own three VMs with the same caps; both sets of VMs stay
up throughout. Ceph's memory is sized for the 4 GiB VMs
(`osd_memory_target` 1.5 GiB, MDS cache 1 GiB). The tessera cases run
with the write cache for small synchronous writes (§8.6 of the
architecture, 64 KiB), as BlueStore defers small writes through its own
log by default.

Tests (per node): sequential write and read of a 2 GiB file in 1 MiB
requests (read with a cold cache), random 4 KiB reads with 4 threads and
writes with an fsync every 32 (30 s each), create, cold stat and unlink of
5000 files in one directory; for three nodes also all nodes in one shared
directory (1000 files each) and all writing disjoint ranges of one shared
file. `tess3c2` also measures a scrub (every copy of the 2 GiB read and
compared) and a repair (one data disk stopped while the 2 GiB is
overwritten, then started: the copies it missed are rewritten).

Every case starts on discarded disks (Ceph: its OSDs made again) and a
freshly made cluster. A run is three rounds, each running every case
once; the tables give each test's median and the range of its three runs.
One run on these VMs can be half or twice another, because every disk is
a zvol on one shared ZFS pool: rounds, rather than a case's runs back to
back, let a slow stretch of the pool hit every case alike.

## Results

Release check `release16` (2026-11-08, build `30dd3e4`, every case in the same
session, three rounds). Medians; ratios above 1 favour the first case.

| Test | Unit | xfs | tess1 | ceph1 | tess3 | ceph3 | tess3c2 | ceph3c2 | tess1/ceph1 | tess3/ceph3 | tess3c2/ceph3c2 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| seq-write | MiB/s | 48 | 73 | 78 | 89 | 96 | 50 | 52 | 0.94 | 0.93 | 0.96 |
| seq-read | MiB/s | 399 | 400 | 400 | 1 133 | 1 044 | 1 153 | 1 039 | 1.00 | 1.09 | 1.11 |
| rand-read-4k | IOPS | 72 012 | 71 821 | 10 364 | 35 940 | 21 151 | 55 575 | 20 908 | 6.93 | 1.70 | 2.66 |
| rand-write-4k | IOPS | 5 922 | 5 308 | 3 635 | 5 659 | 3 936 | 2 726 | 2 022 | 1.46 | 1.44 | 1.35 |
| create | ops/s | 29 932 | 5 324 | 2 783 | 7 652 | 5 674 | 4 571 | 4 416 | 1.91 | 1.35 | 1.04 |
| stat-cold | ops/s | 78 207 | 42 084 | 3 574 | 59 721 | 7 073 | 39 997 | 5 986 | 11.78 | 8.44 | 6.68 |
| unlink | ops/s | 36 133 | 5 094 | 3 197 | 10 817 | 4 087 | 7 027 | 5 033 | 1.59 | 2.65 | 1.40 |
| create, shared dir | ops/s | | | | 6 078 | 4 420 | 4 771 | 4 680 | | 1.38 | 1.02 |
| stat-cold, shared dir | ops/s | | | | 18 320 | 4 718 | 15 351 | 5 090 | | 3.88 | 3.02 |
| unlink, shared dir | ops/s | | | | 3 878 | 2 931 | 3 356 | 2 551 | | 1.32 | 1.32 |
| shared-file write | MiB/s | | | | 170 | 152 | 60 | 50 | | 1.12 | 1.20 |
| scrub | MiB/s | | | | | | 142 | | | | |
| repair | MiB/s | | | | | | 28 | | | | |

Each run, lowest to highest:

| Test | xfs | tess1 | ceph1 | tess3 | ceph3 | tess3c2 | ceph3c2 |
|---|---|---|---|---|---|---|---|
| seq-write | 45-75 | 60-124 | 76-93 | 73-148 | 93-115 | 45-64 | 51-53 |
| seq-read | 399-400 | 400-401 | 399-400 | 1127-1178 | 908-1065 | 1144-1158 | 1011-1057 |
| rand-read-4k | 71973-72107 | 71765-71846 | 9439-10388 | 35246-36122 | 20833-21258 | 53488-61195 | 19591-21311 |
| rand-write-4k | 3113-9134 | 4399-7867 | 3058-3674 | 3938-7175 | 2997-4532 | 1899-3035 | 1432-2330 |
| create | 25997-35622 | 4734-5352 | 2751-2884 | 5974-9286 | 5616-5936 | 4312-4892 | 3962-4509 |
| stat-cold | 78127-85080 | 40210-42886 | 3457-3713 | 47581-94924 | 6699-7695 | 39279-70179 | 5977-7045 |
| unlink | 16663-39327 | 3880-5179 | 3119-3405 | 9036-12284 | 3922-4398 | 6331-9703 | 4409-5295 |
| create, shared dir | | | | 4343-6358 | 3799-4888 | 3475-5528 | 4102-4811 |
| stat-cold, shared dir | | | | 15699-19505 | 4115-5894 | 13664-15687 | 4903-5400 |
| unlink, shared dir | | | | 3480-4529 | 2373-3054 | 3160-3518 | 2046-3160 |
| shared-file write | | | | 123-173 | 141-176 | 37-88 | 48-65 |
| scrub | | | | | | 141-144 | |
| repair | | | | | | 28-30 | |

## Reading the results

Where tessera is ahead of or at parity with CephFS:

- **Random I/O.** Random 4 KiB reads are 6.9× CephFS on one node (at XFS's
  rate) and 1.7–2.7× on three: cached block maps keep the read path local,
  while every CephFS read is a request to an OSD. Random 4 KiB writes with
  fsync are 1.35–1.46×: the write cache logs small synchronous writes in the
  journal and writes them home later.
- **Metadata.** In private directories, creates are 1.04–1.91× and unlinks
  1.40–2.65× CephFS, cold stats 6.7–11.8×: a node caches attributes and works
  under its own tokens, while CephFS asks its single MDS. In a directory shared
  by all three nodes (directory metanodes, §9.8), creates are 1.02–1.38×,
  unlinks 1.32× and cold stats 3.0–3.9× CephFS.
- **Sequential reads, shared-file writes and two-copy sequential writes.**
  Sequential reads are at the 400 MiB/s per-node disk cap on one node (1.00×)
  and 1.09–1.11× CephFS on three; shared-file writes are 1.12–1.20×; two-copy
  sequential writes (`tess3c2`) are at parity with CephFS (`50 vs 52 MiB/s`,
  0.96×, range 45–64 vs 51–53).

Where tessera is behind (accepted for 1.0):

- **One-copy sequential write (`tess1` 0.94×, `tess3` 0.93× CephFS)**, inside
  the run-to-run spread on the shared host ZFS pool (`tess1` 60–124 vs `ceph1`
  76–93 MiB/s; `tess3` 73–148 vs `ceph3` 93–115 MiB/s; XFS on the same disk
  measured 48 MiB/s, range 45–75, in the same session).
- **Single-node creates and unlinks are 0.14–0.18× XFS** (CephFS
  0.09–0.10×): every operation is a journaled transaction under cluster
  tokens.
- **Random 4 KiB reads on three nodes are half of one node**: each 4 KiB
  read fetches a whole 64 KiB block, two thirds of them from another
  node's disk.
The VMs share one host, so the network is a memory copy and the disks are
one ZFS pool behind per-VM caps; on separate machines remote reads and
writes would cost more. Run it yourself: `tests/vm/ceph.sh create` once,
then `tests/vm/bench.sh xfs tess1 tess3 tess3c2 ceph1 ceph3 ceph3c2` (see
[development.md](development.md)).

## Several I/Os in flight (2026-11-18)

Build `fb80466` against `1484f2a`: several I/Os in flight per request,
direct I/O and page cache I/O straight from the user's or the cache's pages
(§11.4, §11.6), NSD requests on their own queues (§13.5) and block copy
jobs copying a file's blocks in parallel batches (§18.2). Same host, one
session each, three rounds (`BENCH_CEPH=0 BENCH_TESTS=seq,dio,jobs
tests/vm/bench.sh tess1 tess3 tess3c2`). Medians, each run's range in
brackets; the ratio is after/before, and before/after for CPU time, where
less is better. `dio` is O_DIRECT through fio's libaio, 16 I/Os in flight:
1 MiB sequential, and 4 KiB random for 30 s.

| Case | Test | Unit | Before | After | Ratio |
|---|---|---|---|---|---|
| tess1 | seq-write | MiB/s | 88 [80-107] | 78 [74-145] | 0.89 |
| tess1 | seq-write-cpu | ms/GiB | 1 640 [1 510-1 890] | 985 [885-1 155] | 1.66 |
| tess1 | seq-read | MiB/s | 400 [385-400] | 399 [390-400] | 1.00 |
| tess1 | seq-read-cpu | ms/GiB | 1 890 [1 640-1 935] | 1 150 [1 110-1 245] | 1.64 |
| tess1 | dio-write | MiB/s | 75 [68-75] | 72 [68-89] | 0.96 |
| tess1 | dio-read | MiB/s | 260 [256-323] | 390 [383-390] | 1.50 |
| tess1 | dio-randread-4k | IOPS | 9 295 [8 698-10 171] | 9 202 [9 066-9 624] | 0.99 |
| tess1 | dio-randwrite-4k | IOPS | 8 121 [8 081-8 429] | 8 258 [7 767-8 295] | 1.02 |
| tess3 | seq-write | MiB/s | 81 [79-91] | 101 [81-122] | 1.25 |
| tess3 | seq-read | MiB/s | 1 058 [947-1 080] | 1 080 [1 073-1 110] | 1.02 |
| tess3 | dio-write | MiB/s | 53 [47-59] | 53 [49-54] | 1.01 |
| tess3 | dio-read | MiB/s | 337 [317-344] | 982 [980-1 027] | 2.91 |
| tess3 | dio-randread-4k | IOPS | 9 135 [8 397-10 094] | 9 726 [9 714-9 932] | 1.06 |
| tess3 | dio-randwrite-4k | IOPS | 8 495 [8 343-8 595] | 8 511 [8 308-8 832] | 1.00 |
| tess3 | replicate | MiB/s | 21 [20-21] | 34 [32-37] | 1.62 |
| tess3c2 | seq-write | MiB/s | 44 [42-46] | 42 [41-47] | 0.95 |
| tess3c2 | seq-read | MiB/s | 1 124 [875-1 125] | 1 140 [1 140-1 149] | 1.01 |
| tess3c2 | dio-write | MiB/s | 22 [21-22] | 29 [28-32] | 1.36 |
| tess3c2 | dio-read | MiB/s | 402 [401-420] | 1 055 [1 034-1 070] | 2.62 |
| tess3c2 | dio-randread-4k | IOPS | 12 301 [11 213-12 314] | 13 143 [12 882-13 433] | 1.07 |
| tess3c2 | dio-randwrite-4k | IOPS | 5 236 [4 956-5 684] | 6 073 [5 693-6 280] | 1.16 |
| tess3c2 | scrub | MiB/s | 118 [118-125] | 124 [119-125] | 1.05 |
| tess3c2 | repair | MiB/s | 24 [23-27] | 30 [29-30] | 1.25 |

- **O_DIRECT reads** reach the 400 MiB/s disk cap on one node (1.50×) and
  2.6-2.9× on three: a request's blocks are read at once rather than one
  after another through a bounce buffer.
- **Kernel CPU per GiB** is 40% lower for buffered writes and reads: the
  page cache's folios go to the disk without a copy. The disk cap hides it
  in MiB/s on one node.
- **Block copy jobs**: replicating is 1.62× and repair 1.25×, as each node
  copies four files at once and a file's blocks in batches.
- **Writes with two copies** gain where waiting dominated: O_DIRECT
  sequential 1.36×, random 4 KiB 1.16×.
- One-copy sequential and O_DIRECT writes and the random 4 KiB rows are at
  parity: the host's shared ZFS pool limits them, below the per-VM caps.
  `tess1` seq-write's lower median is inside its spread (one run was
  145 MiB/s).
