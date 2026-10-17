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
| 3 | A node that was paused (VM pause, live migration stall) or lost its lease fences itself before writing again | G50 | chaos: `incus pause` |
| 4 | Revoke deadlines: a holder that does not answer a revoke is reported and expelled | G39 | unit test |
| 5 | Mirrors: a read error is retried on the other copy in the same request and the bad copy rewritten; an NSD with repeated I/O errors goes `down` | G22, G44 | unit test, mirror step |
| 6 | Truncate, collapse and insert range finish after a crash (no file left half shifted or with holes inside its size) | G26, G28 | unit test |
| 7 | Metadata I/O errors withdraw the mount and tell the cluster, which recovers the node's journal | G32 | single step |
| 8 | Admin messages: replay protection | G7 | daemon test |
| 9 | Build and install: no objtool warnings, a package for the VM image, the harness runnable as one command | G6, G14, G16, G18 | — |
| 10 | Operations guide: backup, monitoring and alert rules, recovery procedures | G53 | — |
