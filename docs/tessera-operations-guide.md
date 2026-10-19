# Tessera operations guide

How to run a Tessera cluster with this build: installing it, forming the
cluster, adding disks and file systems, and the everyday and emergency
procedures. The design behind each step is in
[tessera-architecture.md](tessera-architecture.md) (§ numbers); every
setting is in [configuration.md](configuration.md). Where this build is
still simpler than the design, the gap's ID from [poc-gaps.md](poc-gaps.md)
is given.

All `tess` commands run as root on a cluster node and talk to that node's
`tesserad` (`/run/tessera/tesserad.sock`). Commands that change the
configuration can run on any node; the daemon forwards them to the
configuration store's leader. Commands about a mount (`quota`, `fileset`,
`snapshot`, `file`, `pool list --mount`) run on a node that mounts the file
system.

## 1. Concepts

| Term | Meaning |
| --- | --- |
| Node | A Linux host running `tesserad` and `tessera.ko`, with a node id and a data network address (§5). |
| Quorum node | A node that votes in the configuration store (Raft in `tesserad`, §12.2). Use 3 or 5. The store needs a majority of them to change anything. |
| Configuration | One replicated document: nodes, NSDs, file systems, parameters, jobs. `tess cluster show` prints it; every change bumps its epoch. |
| NSD | A labelled disk attached to one node (its server). Other nodes reach it over TCP through that server (§6.1). |
| Failure group | NSDs that can fail together; by default the id of the node the disk is on (§6.2). |
| Disk (of a file system) | One NSD, or a mirror group `a+b[+c]` of NSDs on different nodes holding identical copies (§10.6). |
| Pool | A set of disks of a file system. `system` holds all metadata; other pools hold data only (§9.1). |
| Log slot | One metadata journal per mounting node. A file system needs at least as many slots as nodes that mount it. |
| Token server | The node that grants the file system's tokens (distributed locks, §8). Another node takes over if it fails. |

## 2. Installing

Build the programs and the module ([development.md](development.md)), put
`tessera.ko`, `tess`, `tesserad`, `tess-tools`, `dist/tesserad.service` and
`dist/install.sh` in one directory on every node, and run as root:

```sh
./install.sh                         # KVER=... for another kernel than the running one
systemctl enable --now tesserad      # loads the module (modprobe tessera) and starts the daemon
```

`install.sh` puts the programs in `/usr/local/bin`, the module in
`/lib/modules/$KVER/extra` (then `depmod`) and the unit in
`/etc/systemd/system`. The module must be built for exactly the running
kernel. There are no distribution packages yet (G6).

Nodes need to reach each other on the data network (TCP 1191, kernel
transport and NSD traffic) and the admin port (TCP 1192, `tesserad`). Port
9273 serves metrics; protect it with a bearer token
(`TESSERAD_OPTS=--metrics-token-file /etc/tessera/metrics.token` in
`/etc/default/tesserad`) or keep it off untrusted networks.

## 3. Creating the cluster

On the first node:

```sh
tess cluster create prod --data 10.0.0.1      # node id 1, quorum node; --id to choose another
tess cluster key                              # 64 hex digits
```

`create` makes a 32-byte cluster key (`/var/lib/tessera/cluster.key`). Every
kernel connection and every admin message between daemons is authenticated
with it (§20.2; no encryption yet, G7). `--no-auth` creates a cluster
without a key; don't use it outside tests.

For every other node: install the key on it **first**, then add it from any
member:

```sh
# on node2
tess cluster join-key <KEY>
# on any member
tess node add node2 --data 10.0.0.2 --quorum  # --id N, default the smallest free id
```

The name is the node's host name: `tesserad` on that host finds itself in
the configuration by it. A quorum node is promoted to voter once it has
caught up; leave out `--quorum` for nodes that only mount. Check:

```sh
tess cluster status     # Raft role, term, leader and voters, e.g. voters [1, 2, 3]
tess node list          # id, name, address, up/down, incarnation, version
tess node status        # this node's module: membership epoch and peer connections
```

`tess node remove NAME` takes a node out of the configuration (unmount
everything on it first).

## 4. Disks (NSDs)

A disk belongs to the node it is attached to, its server:

```sh
tess nsd create d1 --device /dev/disk/by-id/nvme-…   # a disk of this node
tess nsd create d2 --server node2 --device /dev/disk/by-id/nvme-…   # from any node
tess nsd list
```

`--fg N` sets a failure group other than the server's node id. The
server's daemon writes a label at the start of the device, then the NSD
goes into the configuration. `--force` overwrites an
existing label. Use stable device paths (`/dev/disk/by-id/…`): the path is
stored in the configuration.

## 5. File systems

```sh
tess fs create fs1 --nsd d1 --nsd d2 --nsd d3 --slots 4
tess fs list
```

- Disks are numbered in the order given. Each `--nsd` is one disk: an NSD
  name, or `d1+d2` (two copies) or `d1+d2+d3` (three copies) on different
  nodes. Every disk of a file system has the same number of copies.
- `--slots N`: log slots; at least the number of nodes that will mount it
  (default 8). `--journal-mib` sets the journal size per slot (default 16).
- `--token-server NODE`: where the token server runs (default the lowest
  node id).
- Pools: see section 7.
- `--force` formats NSDs whose label still names a deleted file system.
- `--size 1G` uses only the first 1 GiB of each disk (small test file systems).

The node running `create` formats the disks through its module (remote
disks over the NSD protocol), so it takes a while on large disks (G47).

Mount on each node:

```sh
tess fs mount fs1 /mnt/fs1
# or: tess fs prepare fs1 && mount -t tessera fs1 /mnt/fs1
umount /mnt/fs1
```

`tess fs prepare` hands the module what it needs to mount `fs1` (disks,
servers, slot) without mounting; a `mount.tessera` helper that runs it
makes `mount -t tessera` and fstab entries work
(`tests/vm/xfstests/mount.tessera` is one). A node mounts with the slot of
its position in node-id order.

`tess fs delete fs1` removes an unmounted file system from the
configuration; its disks keep their data until formatted again.

## 6. Mirrored disks

A disk `d1+d2` keeps a copy of every block (data and metadata) on each NSD.
When a copy's server fails or a copy is stopped, the file system carries on
with the others.

```sh
tess nsd list                 # state: up, down or recovering
tess nsd stop d1              # stop using d1 (e.g. before maintenance)
tess nsd start d1             # copy what changed from its mirror, then use it again
```

When a node is declared failed, the configuration store marks its NSDs
`down`. After the node is back, `tess nsd start` resynchronizes each of its
NSDs: only the used blocks that differ are copied, while the file system
stays mounted and in use, and the NSD reads as `up` again when it's done.
Nothing brings an NSD back automatically.

Check that copies agree (run on a node that mounts the file system):

```sh
tess fs scrub fs1             # reads every used block of every copy; exit status 1 on problems
tess fs scrub fs1 --repair    # rewrites unreadable or differing copies from the first good one
```

Block copies (GPFS replication): each block has 1 to 3 copies on disks of
different failure groups (`--fg` of `tess nsd create`). `--meta-copies`
(GPFS `-m`) sets the copies of every metadata block (inodes, directories,
maps, journals), fixed at create; `--copies` (GPFS `-r`) the default copies
of file data, which each file can change. With two copies of both, the
file system stays mounted and complete when any one failure group is lost.

```sh
tess nsd create a1 --server n1 --device /dev/sdb --fg 1   # one failure group per node (or rack)
tess fs create fs5 --nsd a1 --nsd b1 --nsd c1 --meta-copies 2 --copies 2 --max-copies 3
tess fs set-copies fs5 3            # default for new files, and a job copies every existing file
tess file set-copies /mnt/fs5/big 1 # one file (mmchattr -r)
tess file copies /mnt/fs5/big
tess fs restripe fs5 --replicate    # every block gets its file's count again
tess fs set-read-replica fs5 first  # read the first copy (default: a copy on a local disk first)
tess nsd stop a1                    # its copies are skipped; reads use the others
tess nsd start a1                   # a job rewrites the copies that missed writes, adds missing ones, then it is up
```

A disk whose I/O fails (device errors) is declared down by the cluster on
its own within a few seconds (`tesserad: NSD a1 failing (I/O errors):
declared down`); reads use the other copies meanwhile, and a metadata copy
that could not be read is rewritten from a good one. Fix or replace the
device, then `tess nsd start a1`, or remove it with `tess fs remove-disk
--force`.

Metadata copies change with a job too (GPFS `mmchfs -m` + `mmrestripefs -R`;
metadata changes pause while it works):

```sh
tess fs set-copies fs5 3 --meta     # every metadata block gets 3 copies (at most --max-meta-copies)
```

The file system descriptor lives on 1, 3 or 5 disks of different failure
groups (as many as there are) and needs a majority of them. When one of them
goes down, a mounted node moves it to another disk (`tessera: descriptor of
... moved off a down disk` in the kernel log), so losing a second disk of
the first set later keeps the file system mountable.

Change the number of mirrors of every disk, mounted and in use (1 to 3):

```sh
tess nsd create d5 --server n3 --device /dev/sdc   # a free NSD per disk and added copy
tess fs set-mirrors fs1 3 --nsd d5 --nsd d6       # in disk order, each on a node no other mirror of its disk is on
tess fs set-mirrors fs1 2                         # drop the last mirror of every disk; its NSDs are free again
```

Adding copies writes to the new NSDs at once, copies what the others hold
(a resync, so run it on a node that mounts the file system), then reads
from them. A copy dropped while a node mounts the file system keeps its
slot on that node until it remounts: adding copies again there needs the
remount.

A file system without mirrors can't survive the loss of a disk's server:
its I/O to that disk fails after 30 s of retries (G44).

## 7. Storage pools and policy

Pools are fixed when the file system is created (up to 16, G52). `system`
holds the metadata; the others hold data:

```sh
tess fs create fs4 --nsd m1 --nsd n1@fast:dataOnly --nsd h1@slow:dataOnly --nsd h2@slow:dataOnly \
    --pool fast --pool slow --default-pool slow --slots 4
tess pool list fs4 --mount /mnt/fs4     # disks, size and free space per pool
```

A disk spec is `nsd[+mirror]@pool:usage`, with usage `dataAndMetadata`
(default; `system` only), `metadataOnly` or `dataOnly`. New files go to
`--default-pool` unless a placement rule says otherwise.

Rules are SQL-like text (§18), stored in the configuration and picked up by
every mounted node at once:

```sh
cat >rules <<'EOF'
RULE 'ckpt' SET POOL 'fast' WHERE NAME LIKE '%.chk'
RULE 'db' SET POOL 'fast' REPLICATE(3) WHERE NAME LIKE '%.db'
RULE 'cool' MIGRATE FROM POOL 'fast' THRESHOLD(85, 70) TO POOL 'slow'
    WEIGHT(CURRENT_TIMESTAMP - ACCESS_TIME) WHERE FILE_SIZE > 1 MiB
RULE 'purge' DELETE FROM POOL 'slow' WHERE NAME LIKE '%.tmp' AND DAYS(CURRENT_TIMESTAMP - ACCESS_TIME) > 30
RULE 'changed' LIST 'backup' WHERE MODIFICATION_TIME > CURRENT_TIMESTAMP - 86400
EOF
tess policy set fs4 rules          # validated first; `-` reads stdin
tess policy show fs4
tess policy run fs4 /mnt/fs4 --dry-run   # what MIGRATE, DELETE and LIST rules would do
tess policy run fs4 /mnt/fs4
```

Placement rules (`SET POOL`, with `REPLICATE(n)` for the copies of each
block, at most the file system's maximum) apply when a file is created. `MIGRATE`,
`DELETE` and `LIST` rules apply only when `tess policy run` walks the tree
(one node, single-threaded: G52). Attributes: `NAME`, `PATH_NAME`,
`FILE_SIZE`, `KB_ALLOCATED`, `USER_ID`, `GROUP_ID`, `MODE`, `NLINK`,
`ACCESS_TIME`, `MODIFICATION_TIME`, `CHANGE_TIME`, `CREATION_TIME`,
`POOL_NAME`, `FILESET_NAME`; functions `DAYS`, `HOURS`, `LENGTH`, `LOWER`,
`UPPER`; times are seconds since the epoch, and numbers take `KiB`…`TiB`
suffixes. At create only the name, owner, mode and times are known; other
attributes are null there, and a comparison with null is false.
`crates/tess-core/src/policy.rs` has the grammar.

One file:

```sh
tess file pool /mnt/fs4/run/a.chk
tess file migrate /mnt/fs4/run/a.chk --pool slow    # online; writers on other nodes wait per batch
```

The whole file system: `tess fs migrate fs4 --to slow` runs as a job
(section 10).

## 8. Quotas, filesets

Quotas are on for every file system:

```sh
tess quota set fs1 --user 1000 --bytes 100G --soft-bytes 90G --inodes 1000000
tess quota set fs1 --group 100 --bytes 1T
tess quota report fs1 [--groups | --filesets]
```

Limits of 0 mean none; grace periods are 7 days (G51). Space is charged when
a block is allocated, which for buffered writes is at writeback, so a write
can fail with `EDQUOT` at `fsync` or `close` rather than at `write` (G51).

A fileset is a subtree with its own id, usage and limits (§15.2). It starts
on an empty directory:

```sh
tess fileset create proj /mnt/fs1/proj
tess fileset list /mnt/fs1                    # ids and usage
tess fileset of /mnt/fs1/proj/some/file
tess quota set fs1 --fileset 1 --bytes 10T --inodes 5000000
tess fileset delete /mnt/fs1 proj             # its root must be empty; stays as a plain directory
```

Renames and hard links across fileset boundaries fail with `EXDEV`, as
across file systems.

## 8a. Locks

`flock(2)` and POSIX `fcntl` byte-range locks (`F_SETLK`, `F_SETLKW`,
`F_GETLK`, and the OFD variants) are cluster-wide: a lock taken on one node
is seen and respected on every other node. Byte-range locks are kept by the
file system's token server node; `F_GETLK` reports a holder on another node
with its pid negated. A node that fails loses its locks once its journal is
recovered. Waiters retry every 20 ms rather than queueing (G48).

## 9. Snapshots

```sh
tess snapshot create /mnt/fs1 nightly
ls /mnt/fs1/.snapshots/nightly/              # read-only, on every node
tess snapshot list /mnt/fs1
tess snapshot delete /mnt/fs1 nightly        # frees blocks only it held
```

A snapshot covers the whole file system (G57; at most 16). Creating one waits
for every node to commit its changes. Blocks a snapshot holds are not
charged to quotas.

## 10. Disks of a mounted file system, jobs

```sh
tess fs add-disk fs4 h3@slow:dataOnly      # on a node that mounts fs4 (or with it unmounted everywhere)
tess fs restripe fs4                       # spread every file over its pool's disks (job)
tess fs remove-disk fs4 h1                 # online: empty the disk, then drop it (job)
tess fs migrate fs4 --to slow              # move all data to one pool (job)
tess job list                              # progress
tess job wait 3                            # exit status 1 unless the job finished
tess job cancel 3
```

New files use an added disk at once; existing data moves only with
`restripe`. `remove-disk` takes the first NSD's name of the disk and runs on
a node that mounts the file system. New blocks stop going to the disk, the
descriptor moves off it if it held a copy, its metadata (metadata changes
pause on every node meanwhile) and then its data are moved, then it leaves
the file system and its NSDs are free. Any disk can go as long as its pool
keeps a disk for data and, for a metadata disk, another metadata disk takes
its metadata; a metadata disk cannot be removed while snapshots exist.

A disk lost for good (its device died, its node will not come back) is
removed with `--force` once it is down (GPFS `mmdeldisk -p`):

```sh
tess nsd stop h1                    # if the cluster did not mark it down yet
tess fs remove-disk fs4 h1 --force  # everything on it is made again from the other copies
```

With two copies of data and metadata nothing is lost. A data block whose
only good copy was on the disk becomes a hole; the kernel log names each
one (`inode N block B: no good copy left`). A metadata block with no other
copy stops the job: run `tess fs fsck --repair` with the file system
unmounted.

Jobs run on every node that mounts the file system, in chunks of 16,384
inodes; chunks of a node that fails are handed out again. One job per file
system at a time (G54).

## 11. Checking a file system

```sh
tess fs fsck fs1              # every node unmounted; exit status 1 if problems remain
tess fs fsck fs1 --repair     # fix what can be fixed safely
```

It reports `N problems, N repaired, N orphans`. Orphans are files deleted
while open on a node that then failed; mount reclaims them too. You don't
need fsck after a node failure: a survivor replays the failed node's
journal. `tess-tools fsck --fs-id ID DISK…` checks without the module, from disks or
images.

## 12. Node failures

The configuration store's leader declares a node failed when its daemon has
been silent for `failure_ms` (default 25 s). Then:

1. Its disk lease (`lease_ms`, default 10 s) has run out, so it can no longer
   write: NSD servers refuse it, and its own module stops issuing I/O.
2. The node goes `down` in `tess node list`; its NSDs go `down` (mirrors
   carry on, section 6).
3. The token server (or, if the failed node ran it, its successor) replays
   the failed node's journal and frees its tokens. Operations that waited
   for those tokens continue. In the test cluster this takes about 18 s with
   `lease_ms` 5000 and `failure_ms` 8000.

When the node comes back, it rejoins by itself (new incarnation). Its old
mounts are dead and return errors: unmount them (`umount -l`) and mount
again. Then `tess nsd start` its NSDs if they are mirrored.

Shorter timeouts detect failures sooner but risk declaring a busy node failed:

```sh
tess cluster set --lease-ms 5000 --failure-ms 8000   # failure_ms must exceed lease_ms
```

A node whose local disks are seen by other nodes directly (shared LUNs)
isn't fenced from them: there are no SCSI persistent reservations yet (G50).

## 13. Losing quorum

With fewer than a majority of quorum nodes up, the configuration can't
change. `tess` commands that change it fail and leases can't be renewed, so
mounted file systems stop issuing I/O until a majority is back. Bring the
quorum nodes back; their state is in `/var/lib/tessera` (Raft log,
snapshots, identity, cluster key). Keep that directory on reliable local
storage, and back it up with the node.

## 14. Rolling upgrades

Upgrade one node at a time while the others keep working:

```sh
umount /mnt/fs1
systemctl stop tesserad && rmmod tessera
./install.sh                                  # the new build
systemctl start tesserad
tess fs mount fs1 /mnt/fs1
```

Each `tesserad` reports its version and feature level when it starts. When
every node runs the new build:

```sh
tess upgrade status        # committed level and what each node reported
tess upgrade commit        # raise the committed level; nodes with older builds can't join afterwards
```

## 15. Monitoring

`tesserad` serves Prometheus text on `http://NODE:9273/metrics`
(`--metrics-port 0` turns it off; `--metrics-token-file` requires
`Authorization: Bearer TOKEN`, which Prometheus sends with
`authorization: { credentials_file: … }`): per-node and per-mount counters for I/O
operations, bytes, errors and latency, token acquires and revokes, prefetch,
cache and dirty bytes, tokens held, space and inodes. `tess metrics` prints
the same. Kernel messages carry the prefix `tessera:` (`dmesg | grep tessera`);
the daemon logs to the journal (`journalctl -u tesserad`).

## 16. Troubleshooting

| Symptom | Look at |
| --- | --- |
| `tess` says it can't reach the daemon | `systemctl status tesserad`; the module must be loadable (`modprobe tessera`) |
| A node doesn't join | `tess cluster join-key` on it before `tess node add`; the name must be its host name; ports 1191 and 1192 open |
| Mount fails | `tess fs list`, `tess node status` (are its peers up?), `tess nsd list` (are the disks up?), `dmesg` |
| Operations hang | `dmesg` for token timeouts (they name the token, mode and server); `tess node list` for a node that is down but not yet declared failed |
| I/O errors after a network split | the node was expelled: `tess fs mount NAME DIR` once it is back up (it detaches the failed mount first) |
| `EDQUOT` | `tess quota report fs1 [--groups | --filesets]` |
| A disk shows `down` | its server failed or it was stopped: `tess nsd start NAME` |

The test cluster scripts in `tests/vm/harness.sh` go through most of this
guide end to end; they are a good reference for exact command sequences.
