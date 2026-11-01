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
| CPU | 4 vCPUs pinned to 4 dedicated physical cores per VM |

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

Run `bench14` (2026-11-01, build `c53734a`, every case in the same session,
three rounds). Medians; ratios above 1 favour the first case.

| Test | Unit | xfs | tess1 | ceph1 | tess3 | ceph3 | tess3c2 | ceph3c2 | tess1/ceph1 | tess3/ceph3 | tess3c2/ceph3c2 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| seq-write | MiB/s | 60 | 91 | 100 | 110 | 104 | 52 | 52 | 0.91 | 1.06 | 1.00 |
| seq-read | MiB/s | 401 | 401 | 399 | 1 029 | 985 | 1 059 | 1 039 | 1.01 | 1.04 | 1.02 |
| rand-read-4k | IOPS | 71 946 | 71 698 | 10 069 | 34 523 | 20 408 | 52 259 | 20 969 | 7.12 | 1.69 | 2.49 |
| rand-write-4k | IOPS | 6 506 | 6 511 | 3 587 | 7 557 | 4 098 | 3 130 | 2 367 | 1.82 | 1.84 | 1.32 |
| create | ops/s | 27 657 | 5 295 | 2 861 | 7 116 | 5 296 | 5 195 | 4 608 | 1.85 | 1.34 | 1.13 |
| stat-cold | ops/s | 69 934 | 54 288 | 3 635 | 163 181 | 7 177 | 117 916 | 6 939 | 14.93 | 22.74 | 16.99 |
| unlink | ops/s | 21 517 | 3 467 | 3 147 | 8 283 | 4 121 | 7 153 | 4 480 | 1.10 | 2.01 | 1.60 |
| create, shared dir | ops/s | | | | 1 940 * | 4 614 | 1 607 * | 4 322 | | 0.42 * | 0.37 * |
| unlink, shared dir | ops/s | | | | 728 * | 3 385 | 1 067 * | 2 168 | | 0.22 * | 0.49 * |
| shared-file write | MiB/s | | | | 92 * | 159 | 32 * | 63 | | 0.58 * | 0.51 * |
| scrub | MiB/s | | | | | | 134 | | | | |
| repair | MiB/s | | | | | | 31 | | | | |

Each run, lowest to highest:

| Test | xfs | tess1 | ceph1 | tess3 | ceph3 | tess3c2 | ceph3c2 |
|---|---|---|---|---|---|---|---|
| seq-write | 55-87 | 75-146 | 81-100 | 105-140 | 93-125 | 50-53 | 52-55 |
| seq-read | 400-406 | 400-401 | 399-400 | 677-1044 | 745-1064 | 1057-1092 | 866-1089 |
| rand-read-4k | 71809-71999 | 71312-71698 | 9243-10164 | 30308-35089 | 19061-21081 | 44273-52814 | 20782-21081 |
| rand-write-4k | 6066-9074 | 6098-8283 | 3516-3633 | 6187-9393 | 3372-4242 | 2194-3217 | 2311-2539 |
| create | 26457-28216 | 4755-5308 | 2825-2932 | 4516-8387 | 4938-5818 | 4460-5578 | 4135-5105 |
| stat-cold | 43946-74169 | 35568-56955 | 3514-3762 | 119717-165004 | 6698-7815 | 107612-134726 | 5381-7143 |
| unlink | 20831-29231 | 3454-3531 | 3070-3219 | 7623-8528 | 4034-4337 | 6487-7741 | 3745-4728 |

\* `c53734a` turned a key's holders away while a writer took its turn on
the key; with it, the contended rows fell to about half. `7626a51` (the
1.0 build) drops that. Interleaved `tess3` runs of the same scripts
(medians of six, `ceph3` from the table above):

| Test | Unit | `c53734a` | `7626a51` behaviour | ceph3 | ratio |
|---|---|---|---|---|---|
| create, shared dir | ops/s | 2 206 | 3 829 | 4 614 | 0.83 |
| unlink, shared dir | ops/s | 1 531 | 6 275 | 3 385 | 1.85 |
| shared-file write | MiB/s | 98 | 172 | 159 | 1.08 |

## Reading the results

Where tessera is ahead of CephFS:

- **Random I/O.** Random 4 KiB reads are 7× CephFS on one node (at XFS's
  rate) and 1.7–2.5× on three: cached block maps keep the read path local,
  while every CephFS read is a request to an OSD. Random 4 KiB writes with
  fsync are 1.3–1.8×: the write cache logs small synchronous writes in the
  journal and writes them home later.
- **Metadata.** Creates are 1.1–1.9× and unlinks 1.1–2.0× CephFS, cold
  stats 15–23×: a node caches attributes and works under its own tokens,
  while CephFS asks its single MDS. Unlinks in one shared directory are
  1.85×.
- **Sequential I/O** is level (0.91–1.06×): both are at the disk caps.

Where tessera is behind (accepted for 1.0):

- **Creates in a directory three nodes share: 0.83× CephFS.** The
  directory's tokens move between the nodes for every batch of creates
  (§9.5); CephFS's one MDS serialises them without a handoff.
- **Sequential write on one node: 0.91× CephFS**, inside the run-to-run
  spread (75–146 against 81–100 MiB/s).
- **Single-node creates and unlinks are 0.16–0.19× XFS** (CephFS
  0.10–0.15×): every operation is a journaled transaction under cluster
  tokens.
- **Random 4 KiB reads on three nodes are half of one node**: each 4 KiB
  read fetches a whole 64 KiB block, two thirds of them from another
  node's disk.

The VMs share one host, so the network is a memory copy and the disks are
one ZFS pool behind per-VM caps; on separate machines remote reads and
writes would cost more. Run it yourself: `tests/vm/ceph.sh create` once,
then `tests/vm/bench.sh xfs tess1 tess3 tess3c2 ceph1 ceph3 ceph3c2` (see
[development.md](development.md)).
