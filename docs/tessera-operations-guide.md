# Tessera operations guide

How to run a Tessera cluster with this build: installing it, forming the
cluster, adding disks and file systems, and the everyday and emergency
procedures. The design behind each step is in
[tessera-architecture.md](tessera-architecture.md) (§ numbers); every
setting is in [configuration.md](configuration.md). Each command names the
IBM Storage Scale command it corresponds to.

All `tess` commands run as root on a cluster node and talk to that node's
`tesserad` (`/run/tessera/tesserad.sock`). Commands that change the
configuration can run on any node; the daemon forwards them to the
configuration store's leader. Commands about a mount (`quota`, `fileset`,
`snapshot`, `file`, `pool list --mount`) run on a node that mounts the file
system.

## 1. Concepts

| Term | Meaning |
| --- | --- |
| Node | A Linux host running `tesserad` and `tessera.ko`, with a node id and one or more IPv4/IPv6 data network addresses (§5, §13.1). |
| Quorum node | A node that votes in the configuration store (Raft in `tesserad`, §14.1). Use 3 or 5. The store needs a majority of them to change anything. |
| Configuration | One replicated document: nodes, NSDs, file systems, parameters, jobs. `tess cluster show` prints it; every change bumps its epoch. |
| NSD | A labelled disk attached to one node (its server). Other nodes reach it over TCP through that server (§6.1). |
| Failure group | NSDs that can fail together; by default the id of the node the disk is on (§6.2). |
| Disk (of a file system) | One NSD. Replication is per block: 1 to 3 copies on disks of different failure groups (§12). |
| Pool | A set of disks of a file system. `system` holds all metadata; other pools hold data only (§10.1). |
| Log slot | One metadata journal per mounting node. A file system needs as many slots as nodes that mount it; `tess fs add-slots` adds more later. |
| File system manager (FSM) / token managers | One FSM node per file system handles recovery, allocation, and global keys; `--manager` nodes share the 64 distributed token partitions (§9.7). Roles fail over automatically. |

## 2. Installing

Tessera ships as two packages, built for Arch Linux (the distribution the
test cluster runs) from a release source tarball:

| Package | Contents |
|---|---|
| `tessera` | `tess`, `tesserad`, `tess-tools`, `tess-s3d` in `/usr/bin`, `tesserad.service`, `tess-s3d.service`, `/etc/default/tesserad`, `/etc/default/tess-s3d`, `/usr/lib/modules-load.d/tessera.conf`, the documentation |
| `tessera-dkms` | The module's source in `/usr/src/tessera-VERSION`; DKMS builds `tessera.ko` for every installed kernel, and again for each kernel installed later |

Build them once, on a machine with Rust (`rustup`, with the `rust-src`
component) and `base-devel`:

```sh
dist/package.sh .                     # tessera-VERSION.tar.gz: committed sources, crates vendored
sed "s/@VERSION@/VERSION/" dist/arch/PKGBUILD >PKGBUILD
makepkg -f                            # tessera-VERSION-1-x86_64.pkg.tar.zst, tessera-dkms-…
```

Install both on every node, then start the daemon:

```sh
pacman -U tessera-*.pkg.tar.zst       # DKMS builds the module for the running kernel
systemctl enable --now tesserad       # loads the module (modprobe tessera) and starts the daemon
modinfo -F version tessera            # the release the module was built from
```

The DKMS build needs the kernel's headers (`linux-headers` for the stock
kernel) and a Rust toolchain on the node (the module links Rust code built
with the kernel's flags): the version the packages were built with, which
`/usr/src/tessera-VERSION/RUST-TOOLCHAIN` names. Another one may fail to build
the standard library from the vendored crates; compare `rustc --version` on
every node before installing. Options for `tesserad` go in
`/etc/default/tesserad`. These packages provide only the systemd service;
OpenRC uses the development-build installer below. Use one installation
method or the other on a node, not both.

Without packages (development builds), build the programs and the module
([development.md](development.md)), put
`tessera.ko`, `tess`, `tesserad`, `tess-tools`, `tess-s3d`,
`dist/tesserad.service`, `dist/tess-s3d.service`, `dist/tesserad.openrc`,
`dist/tess-s3d.openrc` and `dist/install.sh` in one directory on every node,
and run as root:

```sh
./install.sh                         # KVER=... for another kernel than the running one
```

The installer selects active systemd (`/run/systemd/system`) first, then
OpenRC (`/run/openrc`); unsupported init systems are rejected before any
installation writes. It puts the programs in `/usr/local/bin`, the module
in `/lib/modules/$KVER/extra` (then `depmod`), and either the systemd units in
`/etc/systemd/system/{tesserad,tess-s3d}.service` or the executable OpenRC
services in `/etc/init.d/{tesserad,tess-s3d}`. It does not enable or start the
services. Run the command for this node's init system:

| Init | Enable at boot and start now |
| --- | --- |
| systemd | `systemctl enable --now tesserad` |
| OpenRC | `rc-update add tesserad default && rc-service tesserad start` |

Both services load the module with `modprobe tessera` before starting the
daemon as root. The module must be built for exactly the running kernel.
Their native supervision policies differ; see
[configuration.md](configuration.md#tesserad).

Nodes need to reach each other on the data network (TCP 1191, kernel
transport and NSD traffic) and the admin port (TCP 1192, `tesserad`). Port
9273 serves metrics; protect it with a bearer token or keep it off untrusted
networks. Put options in `/etc/default/tesserad` on systemd or
`/etc/conf.d/tesserad` on OpenRC (create the file if absent):

```sh
TESSERAD_OPTS="--metrics-token-file /etc/tessera/metrics.token"
```

The installer preserves both option files. Restart the service after
changing options (`systemctl restart tesserad` or `rc-service tesserad restart`).
Restarting `tesserad` is non-disruptive: `tessera.ko` continues serving I/O on
its remaining disk lease (and pauses new I/O up to 30 s awaiting renewal if the
restart outlasts `lease_ms`), and the cluster does not expel the node while its
kernel pings remain healthy (§14.3).

### Stopping a node

Unmount every Tessera file system on the node before stopping its daemon.
Keep a majority of quorum nodes running. Use `systemctl stop tesserad` on
systemd, or `rc-service tesserad stop` on OpenRC. Neither command unloads
`tessera.ko` or deletes durable state in `/var/lib/tessera`; do not delete
that directory during maintenance. Unload the module separately only when
replacing it, after stopping the daemon and unmounting all Tessera mounts.

## 3. Creating the cluster

On the first node:

```sh
tess cluster create prod --data 10.0.0.1      # node id 1, quorum & manager node; --id to choose another
                                              # --data accepts IPv4 or [ipv6][:port], repeatable up to 4 times
tess cluster key                              # 64 hex digits
```

`create` makes a 32-byte cluster key (`/var/lib/tessera/cluster.key`), and each
node generates its own X25519 identity private key (`/var/lib/tessera/node.key`,
public key enrolled in `node.pubkey`). Every kernel connection derives a
pairwise session key from both nodes' X25519 keys and the cluster key, with a
keyed BLAKE2s MAC covering headers, bodies and bulk NSD payloads, and every
admin message between daemons is MAC-authenticated (§20.2; traffic is
authenticated, not encrypted). `--no-auth` creates a cluster without a key;
don't use it outside tests.

For every other node: install the key on it **first**, then add it from any
member:

```sh
# on node2
tess cluster join-key <KEY>
# on any member
tess node add node2 --data 10.0.0.2 --quorum --manager  # --id N, default the smallest free id
tess node set node2 --no-manager                        # change manager role online (mmchnode)
```

The name is the node's host name: `tesserad` on that host finds itself in
the configuration by it. A quorum node is promoted to voter once it has
caught up; `--manager` (GPFS `mmchnode --manager`, feature level 10,
independent of `--quorum`) adds the node to the pool serving the 64
distributed token partitions of each file system and eligible for file
system manager failover. Leave both out for pure client nodes that only
mount. Check:

```sh
tess cluster status     # Raft role, term, leader and voters, e.g. voters [1, 2, 3]
tess node list          # id, name, address, up/down, incarnation, version
tess node status        # this node's module: membership epoch and peer connections
```

`tess node remove ID` takes a node out of the configuration (unmount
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

When an NSD is backed by an OpenZFS zvol on Linux, cap `zfs_arc_max` (for
example to half of RAM in `/etc/modprobe.d/zfs.conf`, especially on hosts
without swap): OpenZFS leaves `zfs_arc_max=0` at `RAM − 1 GiB` and allocates
ARC scatter pages outside the Linux page cache, which sustained remote NSD
writes can fill faster than asynchronous ARC eviction reclaims them.

## 5. File systems

```sh
tess fs create fs1 --nsd d1 --nsd d2 --nsd d3 --slots 4
tess fs list
```

- Disks are numbered in the order given. Each `--nsd` is one disk (an NSD
  name); replicate with `--copies` / `--meta-copies` (section 6).
- `--slots N`: log slots; at least the number of nodes that will mount it
  (default 8). `--journal-mib` sets the journal size per slot (default 16);
  `--log-copies N` sets journal copies per slot (default `min(2, metadata
  failure groups)`, §7.9).
- `--max-inodes COUNT`: maximum inodes (GPFS `mmcrfs -F`, e.g. `64M`,
  rounded up to multiples of 65,536; only 64 KiB of bitmap per 65,536
  inodes is allocated up front, while inode records themselves are
  allocated on demand). By default, scaled at one inode per 64 KiB of
  capacity (at least 1,048,576; up to 67,108,864 automatically). Raise an
  existing file system's limit online with `tess fs set-max-inodes fs1 64M`
  (GPFS `mmchfs --inode-limit`).
- `--block-size SIZE`: regular-file data block size, a power of two from `64K`
  to `16M` (default `64K`; metadata blocks stay 64 KiB, §7.6).
- `--inode-size 1024|2048`: inode record size in bytes (default `1024`; `2048`
  gives one inode per 2 KiB `InodeRec` token unit to eliminate cross-inode
  false sharing and expands inline data/xattr tail capacity from 768 B to
  1,792 B, §7.5).
- `--data-csum`: record CRC32C checksums on whole-block data writes so
  `tess fs scrub --repair` can arbitrate conflicting data replicas
  automatically without `--exclude` and optional read-time checking
  (`data_csum_read=1`) can self-heal corrupt data copies (§7.6, §12.8).
- `--token-server NODE` (alias `--manager NODE`): where the file system
  manager runs (default the lowest manager or node id). Move it online
  without unmounting with `tess fs set-manager fs1 node2` (GPFS `mmchmgr`);
  failover is sticky, as in GPFS.
- Pools: see section 7.
- `--force` formats NSDs whose label still names a deleted file system.
- `--size 1G` uses only the first 1 GiB of each disk (small test file systems).

The node running `create` formats the disks through its module (remote
disks over the NSD protocol), so it takes a while on large disks.

Mount on each node:

```sh
tess fs mount fs1 /mnt/fs1
# or: tess fs prepare fs1 && mount -t tessera fs1 /mnt/fs1
umount /mnt/fs1
```

`tess fs prepare` hands the module what it needs to mount `fs1` (disks,
servers, slot) without mounting; a `mount.tessera` helper that runs it
makes `mount -t tessera` and fstab entries work
(`tests/vm/xfstests/mount.tessera` is one).

A node keeps the log slot it first mounted with. At feature level 8 a
node takes the lowest free slot when it first prepares a mount; below it
(older clusters), slot `i` belongs to the `i`-th node in id order, and
`tess node add`/`remove` refuse a change that would move a slot. When
every slot is taken, a new node is refused with a hint; add one from a
node that mounts the file system (the others may stay mounted and keep
working; they pause a moment):

```sh
tess fs add-slots fs1            # one more (at most 32 in all)
tess fs add-slots fs1 2          # two more
```

A node added to the cluster without a slot of a file system still joins
the cluster: it just cannot mount that file system until it gets one.

`tess fs delete fs1` removes an unmounted file system from the
configuration; its disks keep their data until formatted again.

## 6. Replication (block copies)

Replication works as in IBM Storage Scale (GPFS): each block has 1 to 3
copies, each on a disk of a different failure group (`--fg` of `tess nsd
create`; by default one per node, or per rack). `--meta-copies` (GPFS
`-m`) sets the copies of every metadata block (inodes, directories, maps,
journals); `--copies` (GPFS `-r`) the default copies of file data, which
each file can change; `--max-meta-copies` / `--max-copies` (GPFS `-M` /
`-R`) are fixed at create. With two copies of both, the file system stays
mounted and complete when any one failure group is lost. A disk is one NSD;
there are no mirror groups.

```sh
tess nsd create a1 --server n1 --device /dev/sdb --fg 1   # one failure group per node (or rack)
tess fs create fs5 --nsd a1 --nsd b1 --nsd c1 --meta-copies 2 --copies 2 --max-copies 3
tess fs set-copies fs5 3            # default for new files, and a job copies every existing file
tess fs set-copies fs5 3 --meta     # every metadata block (GPFS mmchfs -m + mmrestripefs -R)
tess file set-copies /mnt/fs5/big 1 # one file (mmchattr -r)
tess file copies /mnt/fs5/big
tess fs restripe fs5 --replicate    # every block gets its file's count again (mmrestripefs -r)
tess fs set-read-replica fs5 first  # read the first copy (default: a copy on a local disk first)
tess fs set-write-cache fs5 64K     # log synchronous writes of up to 64 KiB of a block in the journal
                                    # first (GPFS HAWC; 64K by default at creation, 0 turns it off)
```

Disks that stop and come back (GPFS `mmchdisk stop` / `start`):

```sh
tess nsd list                 # state: up, down or recovering
tess nsd stop a1              # its copies are skipped and marked stale; reads use the others
tess nsd start a1             # a job rewrites the copies that missed writes, adds missing ones, then it is up
```

When a node is declared failed, the configuration store marks its NSDs
`down` with reason `node_fail`. With `params.auto_nsd_start` enabled (the
default), `tesserad` automatically moves those `node_fail` NSDs to
`recovering`, runs their repair jobs while the file system stays mounted and
in use, and returns them to `up` once the server rejoins. NSDs stopped by an
operator (`admin`) or declared down on device errors (`io_error`) always wait
for explicit `tess nsd start`. Both `tess nsd start` and `auto_nsd_start` are
persisted as durable `[[op]]` records in Raft so they resume cleanly across
CLI or coordinator restarts. If an NSD goes down again during repair (I/O
errors or its server failing again), repair stops and must be run again once
the disk is healthy.

A disk whose I/O fails (device errors) is declared down by the cluster on
its own within a few seconds (`tesserad: NSD a1 failing (I/O errors):
declared down`) when every block on it has another copy; reads use the
other copies meanwhile, and a metadata copy that fails its checksum is read
again from another copy. Fix or replace the device, then `tess nsd start
a1`, or remove it with `tess fs remove-disk --force`. Without two copies of
data and metadata, the disk stays up and the mount withdraws on its own I/O
errors (section 10) until the device answers again.

Compare the copies of every block (GPFS `mmrestripefs
--check-conflicting-replicas`; run on a node that mounts the file system):

```sh
tess fs scrub fs5             # reads every copy of every replicated block; exit status 1 on problems
tess fs scrub fs5 --repair    # metadata from its newest valid copy; unreadable copies from agreeing ones
tess fs scrub fs5 --repair --exclude c1   # differing data copies too, from a copy not on c1
```

Metadata is compared per inode under each inode's `InodeObj` / `InodeRec`
tokens (taking the file system barrier only for fixed system files and block 0
of `INODE_FILE`), and file data under each file's range token. With `--repair`
a metadata block is rewritten from its newest copy whose checksum holds (every
metadata block carries a version); on a `--data-csum` file system, a
checksummed data block is arbitrated automatically against its stored CRC32C
without needing `--exclude`, while unchecksummed data blocks require
`--exclude` to choose a trusted copy (or agree among remaining readable copies
when one copy is unreadable). Copies that missed writes are marked stale and
repaired by `tess nsd start`, so a difference reported here means a disk fault
or a bug.

The file system descriptor has copies on several disks, as in GPFS: five if
the file system's disks span five failure groups, else three if it has
three disks, else one on each disk. They go to different failure groups
where possible, and a majority must stay readable (`mmlsdisk -L` shows
them as `desc`; here the kernel log names them when they move). When a disk
holding one goes down, a mounted node moves the copy to another disk
(`tessera: descriptor of ... moved off a down disk`), so a later loss of a
second disk keeps the file system mountable. A mount without a majority
fails with "No such device" (descriptor quorum lost).

With two failure groups, one holds two of the three copies, and losing it
stops the file system even with two copies of every block. Give such a file
system a disk in a third failure group; it can be a small disk that holds
only a descriptor copy:

```sh
tess nsd create q1 --device /dev/vdc --server node3 --fg 3
tess fs add-disk fs1 q1:descOnly
```

A file system with one copy can't survive the loss of a disk's server:
its I/O to that disk fails after 30 s of retries.

## 7. Storage pools and policy

Pools are fixed when the file system is created (up to 16). `system`
holds the metadata; the others hold data:

```sh
tess fs create fs4 --nsd m1 --nsd n1@fast:dataOnly --nsd h1@slow:dataOnly --nsd h2@slow:dataOnly \
    --pool fast --pool slow --default-pool slow --fast-tier fast --slots 4
tess pool list fs4 --mount /mnt/fs4     # disks, size and free space per pool
```

A disk spec is `nsd@pool:usage`, with usage `dataAndMetadata`
(default; `system` only), `metadataOnly`, `descOnly` (`system` only: a
descriptor copy and nothing else, §7.2) or `dataOnly`. New files go to
`--default-pool` unless a placement rule says otherwise; `--fast-tier`
designates one pool as the fast tier for per-file offset tiering
(`FAST_TIER_RANGE`, feature level 9).

Rules are SQL-like text (§17), stored in the configuration and picked up by
every mounted node at once:

```sh
cat >rules <<'EOF'
RULE 'ckpt' SET POOL 'fast' LIMIT(90) WHERE NAME LIKE '%.chk'
RULE 'db' SET POOL 'fast' REPLICATE(3) WHERE NAME LIKE '%.db'
RULE 'stream' SET POOL 'slow' FAST_TIER_RANGE(64 MiB) WHERE NAME LIKE '%.bin'
RULE 'pin' EXCLUDE WHERE NAME LIKE '%.pin'
RULE 'tiers' GROUP POOL 'gpool' IS 'fast' LIMIT(80) THEN 'slow' LIMIT(99)
RULE 'repack' MIGRATE FROM POOL 'gpool' TO POOL 'gpool' WEIGHT(FILE_HEAT)
RULE 'cool' MIGRATE FROM POOL 'fast' THRESHOLD(85, 70) TO POOL 'slow' LIMIT(95)
    WEIGHT(CURRENT_TIMESTAMP - ACCESS_TIME) WHERE FILE_SIZE > 1 MiB
RULE 'purge' DELETE FROM POOL 'slow' WHERE NAME LIKE '%.tmp' AND DAYS(CURRENT_TIMESTAMP - ACCESS_TIME) > 30
RULE 'changed' LIST 'backup' WHERE MODIFICATION_TIME > CURRENT_TIMESTAMP - 86400
EOF
tess policy set fs4 rules          # validated first; `-` reads stdin
tess policy show fs4
tess policy run fs4                      # submit cluster policy job on coordinator (`--no-wait` to return immediately)
tess policy run fs4 /mnt/fs4 --dry-run   # local run over a mount/subtree: what MIGRATE, DELETE and LIST rules would do
tess policy run fs4 /mnt/fs4 --workers 8
tess cluster set --auto-policy-secs 60 --auto-repack "" --file-heat-period-mins 60 --file-heat-loss-pct 10
```

For fast cleanup of large directory trees, `tess rm -rf [--jobs N] PATH...`
removes files and directories in parallel across worker threads (default 16,
1–64).

Placement rules (`SET POOL`, with `LIMIT(pct)` to spill when full,
`REPLICATE(n)` for data copies, `FAST_TIER_RANGE(size)` for offset tiering,
and `FOR FILESET(...)`) apply when a file is created. `MIGRATE`, `EXCLUDE`,
`DELETE` and `LIST` rules apply when `tess policy run` scans the inodes in
batches (`ISCAN`, moving files in parallel across worker threads) or when
`tesserad` runs an automatic watermark pass (`auto_policy_secs`). Attributes:
`NAME`, `PATH_NAME`, `FILE_SIZE`, `KB_ALLOCATED`, `USER_ID`, `GROUP_ID`,
`MODE`, `NLINK`, `ACCESS_TIME`, `MODIFICATION_TIME`, `CHANGE_TIME`,
`CREATION_TIME`, `POOL_NAME`, `FILESET_NAME`, `FILE_HEAT`; functions `DAYS`,
`HOURS`, `LENGTH`, `LOWER`, `UPPER`; times are seconds since the epoch, and
numbers take `KiB`…`TiB` suffixes. At create the name, fileset name, owner,
mode and times are known; other attributes are null there, and a comparison
with null is false. `crates/tess-core/src/policy.rs` has the grammar.

One file:

```sh
tess file pool /mnt/fs4/run/a.chk
tess file migrate /mnt/fs4/run/a.chk --pool slow          # online; writers on other nodes wait per batch
tess file set-fast-range /mnt/fs4/run/stream.bin 64M      # blocks below 64 MiB on fast tier, rest on file's pool
```

The whole file system: `tess fs migrate fs4 --to slow` runs as a job
(section 10).

## 8. Quotas, filesets

Quotas are off unless the file system is made with `tess fs create --quota`
(as GPFS defaults to `mmcrfs -Q no`): each create, allocation and free
charges per-user, -group and -fileset ledgers otherwise. To switch an existing
file system, unmount it on every node and run
`tess-tools quota on|off --fs-id ID DISK...` (on recounts usage from the
inodes). With quotas on:

```sh
tess quota set fs1 --user 1000 --bytes 100G --soft-bytes 90G --inodes 1000000
tess quota set fs1 --group 100 --bytes 1T
tess quota report fs1 [--groups | --filesets]
```

Limits of 0 mean none; grace periods are 7 days. Space is charged when
a block is allocated, which for buffered writes is at writeback, so a write
can fail with `EDQUOT` at `fsync` or `close` rather than at `write`.

A fileset is a subtree with its own id, usage, junction lifecycle and limits
(§16.2, aligned with GPFS `mmcrfileset` / `mmlinkfileset` / `mmunlinkfileset`
/ `mmdelfileset`). It can be created unlinked (`--mount`) or created and
linked in one step (`-J` or `<DIR>`, either a new junction path or an existing
empty directory):

```sh
tess fileset create proj --mount /mnt/fs1                 # unlinked (detached from namespace)
tess fileset link proj -J /mnt/fs1/projects/proj          # attach junction at /mnt/fs1/projects/proj
tess fileset list /mnt/fs1                                # ids, space, status, junction and usage
tess fileset of /mnt/fs1/projects/proj/some/file
tess quota set fs1 --fileset 1 --bytes 10T --inodes 5000000
tess fileset unlink /mnt/fs1 proj                         # EBUSY if open/cwd or child linked (--force overrides open/cwd)
tess fileset link proj -J /mnt/fs1/archive/proj           # relocate junction to another path
tess fileset unlink /mnt/fs1 proj
tess fileset delete /mnt/fs1 proj                         # reclaims all inodes & blocks of unlinked fileset
```

Mounting the file system (`tess fs mount`) exposes every `linked` fileset at
its junction path automatically on every node while keeping `unlinked`
filesets hidden. Renames and hard links across fileset boundaries fail with
`EXDEV`, as across file systems.

An independent fileset (GPFS `mmcrfileset --inode-space new`) can have
snapshots of its own (§9) and an optional native inode space limit
(`--max-inodes`, enforced with `ENOSPC` even when quotas are off). Dependent
sub-filesets can share an independent fileset's inode space (`--inode-space`)
and nest inside its directory tree (feature level 11, `tess upgrade commit`):

```sh
tess fileset create home -J /mnt/fs1/home --independent --max-inodes 2000000
tess fileset create alice -J /mnt/fs1/home/alice --inode-space home   # dependent sub-fileset in home's space
tess fileset set-max-inodes /mnt/fs1 home 5000000                     # online limit update (0 = unlimited)
```

A parent fileset cannot be unlinked while a child sub-fileset is linked inside
it (`EBUSY`), and an independent fileset cannot be deleted while it has
snapshots or other filesets sharing its inode space.

## 8a. Locks

`flock(2)` and POSIX `fcntl` byte-range locks (`F_SETLK`, `F_SETLKW`,
`F_GETLK`, and the OFD variants) are cluster-wide: a lock taken on one node
is seen and respected on every other node. Byte-range locks are kept on the
`--manager` token manager node owning each inode's token partition (§9.7);
`F_GETLK` reports a holder on another node with its pid negated. A node that
fails loses its locks once its journal is recovered. Waiters retry every 20 ms
rather than queueing.

## 9a. S3

Nodes named S3 nodes serve S3 (§18a), as GPFS CES protocol nodes do with
S3 enabled: a bucket is a directory of a mounted Tessera file system, an
object is a file in it, and an account is a user and group ID. Files
written through POSIX are objects, and objects are files; the file system
checks every S3 request against the account's uid and gids.

The cluster must run at feature level 6 (`tess upgrade status`; a cluster
created with this build does). Enable `tess-s3d` on the nodes that will
serve S3 (it idles on nodes that are not S3 nodes), then name them:

```sh
systemctl enable --now tess-s3d            # on each S3 node (OpenRC: rc-update add tess-s3d default)
tess s3 node add node1 node2 node3         # GPFS mmchnode --ces-enable
tess s3 set --port 6001 --domain s3.example.com   # optional: virtual-hosted-style requests
```

Accounts and buckets (GPFS `mms3 account`, `mms3 bucket`):

```sh
tess s3 account create alice --uid 1000 --gid 1000 --new-buckets-path /mnt/fs1/s3
# prints the access key and secret key, once
mkdir /mnt/fs1/projects/data && chown 1000:1000 /mnt/fs1/projects/data
tess s3 bucket create data --account alice --path /mnt/fs1/projects/data
tess s3 account list; tess s3 bucket list
tess s3 account update alice --add-key      # a second key while clients move to it
tess s3 account update alice --remove-key AKOLD...
```

An account uses its own buckets, and others' where their bucket policy
lets it. With `--new-buckets-path`, its
CreateBucket makes `PATH/NAME` (owned by the account) and its DeleteBucket
of an empty bucket removes that directory; `tess s3 bucket delete` only
forgets a bucket, its directory and files stay. Buckets of the same file
system can't nest. Files and directories the gateway makes are owned by the
account, with modes 0644 and 0755.

Clients use path-style or virtual-hosted-style requests and Signature
Version 4 (or 2):

```sh
export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=…
aws --endpoint-url https://s3.example.com s3 cp big.iso s3://data/isos/
```

`tess-s3d` speaks plain HTTP. Put a TLS proxy in front, which can also
spread clients over the S3 nodes; it must pass requests through unchanged
(the `Host` header and bodies are signed). An example with haproxy, which
counts a node up while it answers anonymous requests with 403:

```
frontend s3
    bind :443 ssl crt /etc/haproxy/s3.pem
    mode http
    timeout client 10m
    default_backend tess_s3
backend tess_s3
    mode http
    balance roundrobin
    timeout server 10m
    option httpchk GET /
    http-check expect status 403
    server node1 10.0.0.1:6001 check
    server node2 10.0.0.2:6001 check
    server node3 10.0.0.3:6001 check
```

Bind `tess-s3d` where only the proxy reaches it
(`TESS_S3D_OPTS=--addr 127.0.0.1` in `/etc/default/tess-s3d` with a proxy on
each node). With nginx, set `proxy_set_header Host $host`,
`client_max_body_size 0` and `proxy_request_buffering off`.

What to expect:

- A key can't be both an object and a directory of other keys: with `a`
  stored, `a/b` is refused, and the other way round. Keys are at most
  1,024 bytes, 255 between slashes.
- An object appears complete or not at all on every node; a successful PUT
  is on disk.
- Small directories (up to 16,384 entries) are cached sorted and patched
  incrementally on local S3 mutations; large or uncached directories scan in
  bounded memory (`O(max_keys)` RAM), though spreading millions of keys over
  `/` prefixes still keeps listing fast.
- Multipart uploads in progress are under `BUCKET/.tess-s3/uploads/` and
  stay until completed or aborted; parts can go through any S3 node. On
  Tessera file systems, CompleteMultipartUpload transfers block-aligned
  whole-block runs directly into the target object via zero-copy block
  donation (`TESS_IOC_DONATE_BLOCKS`) without copying data blocks.
- S3 secret keys are redacted from `/etc/tessera/cluster.toml` and daemon
  config pushes on nodes not listed in `s3.nodes` (§20.4).
- ACLs (other than `private`), object lock, CORS, browser POST uploads,
  GetObjectAttributes and server-side encryption are not offered (`501
  NotImplemented`), as in GPFS CES S3.
- An S3 node that does not have a bucket's file system mounted answers
  `503` for it: during a node's upgrade, its proxy check keeps passing, so
  take the node out of the proxy (or `tess s3 node remove` it) first.
- **Single-directory throughput and key prefixes.** Every directory has one
  metanode holding its `InodeObj` token; concurrent mutations from other
  nodes are coalesced into batched `DirOpBatch` RPCs and committed together
  on that metanode, keeping multi-node throughput close to one node's
  metadata rate without token ping-pong. Because one metanode still
  serializes updates to a single directory (and listing a flat directory
  scans its entries linearly), spread high-rate S3 objects across `/`
  prefixes (for example `YYYY/MM/DD/shard/object` or a 2-hex-digit hash
  prefix) so different prefixes get different directory metanodes across
  the cluster and stay fast to list and mutate.

Bucket policies (S3's JSON, set by the bucket's owner with
PutBucketPolicy, e.g. `aws s3api put-bucket-policy`) let other accounts,
or everybody (`"Principal": "*"`), into a bucket; an explicit `Deny` wins
over everything, the owner included. A policy is a layer over the file
permissions, not a way around them: another account's requests still run
as its uid and gids, so give them the file permissions too (for example a
group). Unsigned requests are refused unless there is an anonymous
account, whose uid and gids they run as, and only where a policy allows
`*`:

```sh
tess s3 account create anon --uid 65534 --gid 65534 --anonymous
aws s3api put-bucket-policy --bucket data --policy '{"Statement":[{"Effect":"Allow",
  "Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/public/*"}]}'
```

Versioning (`aws s3api put-bucket-versioning --bucket data
--versioning-configuration Status=Enabled`) keeps a key's older versions
and delete markers in a hidden directory next to it,
`.tess-s3.versions/NAME/`; POSIX sees the current versions only. Older
versions take space and count in quotas until deleted (by version id, or
by a lifecycle rule). Tags (`x-amz-tagging`, PutObjectTagging) are kept
with the object.

Lifecycle rules (PutBucketLifecycleConfiguration) expire objects, older
versions and lone delete markers, and abort multipart uploads left
incomplete, by prefix, tags and size. The first S3 node not declared
failed applies them every hour (`--lifecycle-interval`); a node that is
down hands the work to the next. Transitions to other storage classes
are not offered.

`tess-s3d` logs to the journal (`journalctl -u tess-s3d`; OpenRC:
`/var/log/tess-s3d.log`) and serves its counters on `:9274/metrics`
(requests and their time by operation and status, bytes in and out,
requests in flight).

## 9. Snapshots

```sh
tess snapshot create /mnt/fs1 nightly
ls /mnt/fs1/.snapshots/nightly/              # read-only, on every node
tess snapshot list /mnt/fs1
tess snapshot delete /mnt/fs1 nightly        # frees blocks only it held
```

A snapshot covers the whole file system, or with `--fileset` one
independent fileset (§8, feature level 7):

```sh
tess snapshot create /mnt/fs1 home-daily --fileset home
ls /mnt/fs1/home/.snapshots/home-daily/      # the fileset as it was
tess snapshot list /mnt/fs1                  # the FILESET column: - for the whole file system
```

A fileset snapshot keeps only that fileset's files: changes elsewhere cost
it nothing, and an independent fileset made inside shows empty in it.
Snapshot names are unique in the file system. At most 256 snapshots exist
at once (16 before feature level 7). Creating one waits for every node to
commit its changes. Blocks a snapshot holds are not charged to quotas.

## 10. Disks of a mounted file system, jobs

```sh
tess fs add-disk fs4 h3@slow:dataOnly      # on a node that mounts fs4 (or with it unmounted everywhere)
tess fs restripe fs4                       # spread every file over its pool's disks (job)
tess fs remove-disk fs4 h1                 # online: empty the disk, then drop it (job)
tess nsd delete h1                         # remove the free NSD from the cluster and release its block device (alias: remove)
tess fs migrate fs4 --to slow              # move all data to one pool (job)
tess fs trim fs4                           # reclaim free blocks via NSD discard (non-blocking job; --pool POOL, --wait)
tess cluster set --auto-trim "0 3 1 * *"   # automatic monthly trim at 03:00 UTC on day 1 ("" disables)
tess cluster set --auto-repack "30 20 * * *"  # automatic daily policy repack at 20:30 UTC ("" disables)
tess job list                              # summary and progress of recent jobs
tess job show 3                            # detailed progress and active claims of one job
tess job wait 3                            # live progress; exit status 1 unless the job finished
tess job cancel 3
```

New files use an added disk at once; existing data moves only with
`restripe`. `remove-disk` takes the first NSD's name of the disk and runs on
a node that mounts the file system, persisted as a durable `[[op]]` record in
Raft so it resumes cleanly if the CLI or coordinator restarts. New blocks stop
going to the disk, the descriptor moves off it if it held a copy, its metadata
and data (including live and snapshot version chains when snapshots exist) are
moved, then it leaves the file system and its NSDs are free. Any disk —
data-only or metadata — can be removed online even while snapshots exist, as
long as its pool keeps a disk for data and, for a metadata disk, another
metadata disk takes its metadata.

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

Jobs run on every node that mounts the file system read-write, in chunks of
16,384 inodes; chunks of a node that fails are handed out again. At feature
level 15+, jobs on a file system are prioritized (`repair` > `empty-disk` >
`replicate`/`replicate-meta`/`restripe`/`migrate` > `policy`): submitting a
strictly higher-priority job pauses a running lower-priority job (`paused`)
and resumes it automatically once the higher-priority job finishes; equal-priority
jobs remain mutually exclusive.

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
been silent for `failure_ms` (default 25 s) and surviving kernel modules also
report kernel pings lost (or after `lease_ms + failure_ms` if the daemon stays
down, §14.3). Then:

1. Its disk lease (`lease_ms`, default 10 s) has run out (or peer-triggered
   self-fencing and NSD server drain confirmed its fencing), so it can no
   longer write: NSD servers refuse it, and its own module stops issuing I/O.
2. The node goes `down` in `tess node list`; its NSDs go `down` with reason
   `node_fail` (the other block copies carry on, section 6).
3. The file system manager (FSM; or, if the failed node ran it, its successor)
   replays the failed node's journal and broadcasts `TokRecovered` to release
   its tokens across all token manager shards. Operations that waited for
   those tokens continue. In the test cluster this takes about 18 s with
   `lease_ms` 5000 and `failure_ms` 8000.

When the node comes back, it rejoins by itself (new incarnation). With
`auto_remount=true` (the default), `tesserad` automatically lazy-unmounts
(`umount -l`) and remounts expelled mounts (already-open file descriptors on
the old mount still fail and must be reopened by applications); if
`auto_remount` is disabled, `umount -l` and remount them manually. With
`auto_nsd_start=true` (the default), its `node_fail` NSDs are repaired and
returned to `up` automatically; otherwise run `tess nsd start` on them.

Shorter timeouts detect failures sooner but risk declaring a busy node failed:

```sh
tess cluster set --lease-ms 5000 --failure-ms 8000   # failure_ms must exceed lease_ms
```

A node whose local disks are seen by other nodes directly (shared LUNs)
isn't fenced from them: shared LUNs and SCSI persistent reservations are
outside Tessera's scope (§2).

## 13. Losing quorum

With fewer than a majority of quorum nodes up, the configuration can't
change. `tess` commands that change it fail and leases can't be renewed, so
mounted file systems stop issuing I/O until a majority is back. Bring the
quorum nodes back; their state is in `/var/lib/tessera` (Raft log,
snapshots, identity, cluster key). Keep that directory on reliable local
storage, and back it up with the node.

## 14. Rolling upgrades

Upgrade one node at a time while the others keep working. Unmount every
Tessera file system on that node. For Arch packages:

```sh
umount /mnt/fs1                            # repeat for every Tessera mount on this node
systemctl stop tesserad && rmmod tessera
pacman -U tessera-*.pkg.tar.zst             # the new release (DKMS rebuilds the module)
systemctl start tesserad
tess fs mount fs1 /mnt/fs1
```

For development builds, replace the package update with `./install.sh`
from the new build's directory. On OpenRC, stop and start with
`rc-service tesserad stop` and `rc-service tesserad start` instead of
`systemctl`. Only replace the module and programs after `rmmod tessera`
succeeds.

Keep `/var/lib/tessera` and the daemon option file across upgrades; the
installer does not overwrite them.

A node whose module was reloaded joins under a new incarnation (`tess node
list`): the others replay what its journal still had before they hand out
its tokens. Restarting only `tesserad` changes nothing.

Behavior before committing feature level 17 (for example while soaking at
feature level 16):

- **All nodes on 1.9.0 or later (below feature level 17):** reloading or
  rebooting a node already claims a new incarnation via a whole-document
  configuration CAS change, so NSD view-drain fencing and token/journal
  recovery run normally. Compared to feature level 17, concurrent joins
  contend on configuration CAS (retrying after `CLAIM_RETRY`), a daemon
  restart between claiming and pushing the view claims an extra incarnation,
  and views carry no peer boot ids (`0`) so transport-level fencing of a
  duplicate host sharing the same node identity requires feature level 17.
- **Mixed-version window with any node on 1.8.5 or earlier:** an older node
  that reloads or reboots faster than `failure_ms` rejoins under the same
  incarnation without advancing `view_epoch`, bypassing NSD view-drain fencing
  and relying on opportunistic peer reconnect detection (which can miss or
  asymmetrically freeze recovery if a manager had no prior connection to it).
  Always cleanly `umount` every Tessera file system on a `<= 1.8.5` node
  before unloading its module or rebooting it; if a `<= 1.8.5` node crashes
  uncleanly, keep it offline past `failure_ms` so the cluster declares it
  failed and replays its journal before it rejoins.

Each `tesserad` reports its version and feature level when it starts. When
every node runs the new build:

```sh
tess upgrade status        # committed level and what each node reported
tess upgrade commit        # raise the committed level; nodes with older builds can't join afterwards
```

Raising a live cluster to feature level 17 causes each online node to record
its running module's boot id (`Claim::Record`) via `JobCmd::Join`, issuing
one non-disruptive `view_epoch` advance per online node without raising
incarnations or interrupting active mounts.

## 15. Monitoring

`tesserad` serves Prometheus text on `http://NODE:9273/metrics`
(`--metrics-port 0` turns it off; `--metrics-token-file` requires
`Authorization: Bearer TOKEN`, which Prometheus sends with
`authorization: { credentials_file: … }`): per-node and per-mount counters for I/O
operations, bytes, errors and latency, token acquires and revokes, barrier
acquisitions, per-operation retry histograms (`tessera_op_retries_bucket`),
prefetch, cache and dirty bytes, tokens held, space and inodes; per NSD its
availability (`tessera_nsd_up`: 1 up, 0.5 being repaired, 0 down); per admin
job its progress and whether it failed. `tess metrics` prints the same.
Kernel messages carry the prefix `tessera:` (`dmesg | grep tessera`); the
daemon logs to the journal on systemd (`journalctl -u tesserad`). On
OpenRC, stdout goes to `/var/log/tesserad.log` and stderr to
`/var/log/tesserad.err` (both root-only). Arrange file-log rotation with the
host's log rotation tools.

### 15.1 Alerts

Prometheus rules for what an operator must act on. Every node exports the
cluster-wide series (NSDs, jobs) from its copy of the configuration; group
by the label, not by instance.

```yaml
groups:
- name: tessera
  rules:
  - alert: TesseraLeaseLow          # the node is about to stop issuing I/O (section 12, 13)
    expr: tessera_lease_remaining_seconds < 3
    for: 30s
  - alert: TesseraNsdDown           # a disk is down: blocks have one copy fewer
    expr: max by (nsd) (tessera_nsd_up) == 0
    for: 1m
  - alert: TesseraNsdRepairLong     # a repair running for over an hour
    expr: max by (nsd) (tessera_nsd_up) == 0.5
    for: 1h
  - alert: TesseraFsFull
    expr: tessera_fs_free_bytes / tessera_fs_size_bytes < 0.1
    for: 10m
  - alert: TesseraIoErrors          # disk errors seen by a mount
    expr: increase(tessera_io_errors_total[10m]) > 0
  - alert: TesseraRpcErrors         # kernel calls to other nodes failing
    expr: rate(tessera_rpc_errors_total[5m]) > 1
    for: 5m
  - alert: TesseraMembershipChurn   # nodes declared failed or rejoining repeatedly
    expr: changes(tessera_membership_epoch[30m]) > 6
  - alert: TesseraJobFailed
    expr: max by (fs, job) (tessera_job_failed) == 1
  - alert: TesseraDirtyStuck        # metadata not committed (journal or disk trouble)
    expr: tessera_metadata_dirty_bytes > 0 and changes(tessera_journal_commits_total[10m]) == 0
    for: 10m
```

Kernel log lines that need a person: `withdraws after an I/O error` (a
mount stopped, section 16.2), `declared failed`, `internal error (Rust panic)`
(section 16.2), `recovery of node N … failed`, `scrub: … differs`.

## 16. Troubleshooting

### 16.1 Commands by GPFS name

Every `tess` command and the IBM Storage Scale command it stands for:

| GPFS | `tess` |
|---|---|
| `mmcrcluster`, `mmlscluster`, `mmchconfig` | `tess cluster create`, `show`, `status`, `set` |
| `mmaddnode`, `mmchnode`, `mmdelnode`, `mmgetstate` | `tess node add`, `set`, `remove`, `list`, `status` |
| `mmcrnsd`, `mmdelnsd`, `mmlsnsd`, `mmlsdisk` | `tess nsd create`, `delete` (`remove`), `list` |
| `mmchdisk stop`, `mmchdisk start` | `tess nsd stop`, `tess nsd start` |
| `mmcrfs`, `mmlsfs`, `mmdelfs`, `mmmount` | `tess fs create [--max-inodes] [--block-size] [--inode-size] [--data-csum] [--log-copies]`, `list`, `delete`, `mount`, `prepare` |
| `mmchfs --inode-limit` | `tess fs set-max-inodes` |
| `mmchmgr` | `tess fs set-manager` |
| (recovery logs added as nodes mount) | `tess fs add-slots` |
| `mmadddisk`, `mmdeldisk [-p]` | `tess fs add-disk`, `remove-disk [--force]` |
| `mmrestripefs -b`, `-r`, `-p` | `tess fs restripe`, `restripe --replicate`, `migrate` |
| `mmchfs -r`/`-m` + `mmrestripefs -R` | `tess fs set-copies N [--meta]` |
| `mmchattr -r`, `mmlsattr` | `tess file set-copies`, `copies`, `pool` |
| `mmchattr -P`, data tiering | `tess file migrate`, `file set-fast-range` |
| `mmchconfig readReplicaPolicy` | `tess fs set-read-replica` |
| `mmchfs --write-cache-threshold` | `tess fs set-write-cache` |
| `mmrestripefs --check-conflicting-replicas` | `tess fs scrub [--repair [--exclude NSD]]` |
| `mmfsck` (offline) | `tess fs fsck [--repair]`, `tess-tools fsck` |
| `mmlspool` | `tess pool list` |
| `mmchpolicy`, `mmlspolicy`, `mmapplypolicy` | `tess policy set`, `show`, `run` |
| `mmapplypolicy` (`DELETE`) | `tess rm -rf [--jobs N]` |
| `mmcrfileset`, `mmlinkfileset`, `mmunlinkfileset`, `mmchfileset`, `mmdelfileset`, `mmlsfileset` | `tess fileset create`, `link`, `unlink`, `set-max-inodes`, `delete`, `list`, `of` |
| `mmcrsnapshot`, `mmdelsnapshot`, `mmlssnapshot` | `tess snapshot create`, `delete`, `list` |
| `mmsetquota`, `mmrepquota` | `tess quota set`, `report` |
| `mmreclaimspace` | `tess fs trim [--pool POOL] [--wait]` |
| (`mmrestripefs` progress) | `tess job list`, `show`, `wait`, `cancel` |
| `mmchconfig release=LATEST` | `tess upgrade status`, `commit` |
| `mmperfmon query` | `tess metrics`, `:9273/metrics` |
| `mmchnode --ces-enable`, `mmces service enable S3` | `tess s3 node add`, `remove`, `list`; `tess s3 set`, `show` |
| `mms3 account create`, `list`, `update`, `delete` | `tess s3 account create`, `list`, `update`, `delete` |
| `mms3 bucket create`, `list`, `delete` | `tess s3 bucket create`, `list`, `delete` |

### 16.2 Recovery procedures

**A disk failed** (`tessera_nsd_up` 0, `tess nsd list` shows `down`). The
other copies carry on. When the device is back (or replaced by one with
the same label):

```sh
tess nsd start d2              # repairs the copies that missed writes, then marks it up
```

If it will not come back: `tess fs remove-disk FS d2 --force` moves every
block's remaining copies elsewhere and frees the NSD; then add a new disk
(`tess fs add-disk`) and `tess fs restripe FS --replicate`.

**A node failed.** Nothing to do for the file systems (section 12). When it
is back: with `auto_remount` and `auto_nsd_start` enabled (the defaults),
`tesserad` automatically remounts expelled mounts and repairs its `node_fail`
NSDs; if either is disabled, `umount -l` its old mounts, mount again, and run
`tess nsd start` on its NSDs.

**A mount withdrew** (kernel log `withdraws after an I/O error`, the mount
read-only or shut down). Its node had metadata I/O errors; another node already replayed
its journal. Mounts that went read-only on local disk errors (`errors=remount-ro`)
are intentionally preserved by `auto_remount` so committed data remains readable;
fix the cause (`dmesg`: which disk), then `umount` and mount again on that node.

**Internal error** (kernel log `internal error (Rust panic)`, `tesserad`
logs `this node is declared failed`). Tessera stopped on that node; the
others recovered it as after a crash. Keep the kernel log (it names the
source location) for the bug report, then reboot the node.

**Copies differ** (`tess fs scrub` reports them). Metadata is repaired
from the newest valid copy: `tess fs scrub FS --repair`. On a `--data-csum`
file system, checksummed data blocks are arbitrated automatically by the same
command; otherwise read the files it names to see which disk holds the wrong
copy, then `tess fs scrub FS --repair --exclude THAT_NSD`.

**Quorum lost** (section 13): bring quorum nodes back; nothing else helps.

**Consistency check.** After a crash nothing is needed (journals are
replayed). If a mount reports `Structure needs cleaning`, unmount the file
system everywhere and run `tess fs fsck FS`, then `--repair`.

### 16.3 Symptoms

| Symptom | Look at |
| --- | --- |
| `tess` says it can't reach the daemon | `systemctl status tesserad` (systemd) or `rc-service tesserad status` (OpenRC); check the daemon logs above. Startup requires `modprobe tessera` to succeed; check `dmesg` and that the module matches the running kernel |
| Daemon stopped but module still loaded | Expected: stopping the service preserves state and does not unload the module; unmount every Tessera mount and stop the daemon before a manual `rmmod tessera` |
| A node doesn't join | `tess cluster join-key` on it before `tess node add`; the name must be its host name; ports 1191 and 1192 open |
| Mount fails | `tess fs list`, `tess node status` (are its peers up?), `tess nsd list` (are the disks up?), `dmesg` |
| Operations hang | `dmesg` for token timeouts (they name the token, mode and server); `tess node list` for a node that is down but not yet declared failed |
| I/O errors after a network split | the node was expelled: `tess fs mount NAME DIR` once it is back up (it detaches the failed mount first) |
| `EDQUOT` | `tess quota report fs1 [--groups | --filesets]` |
| A disk shows `down` | its server failed or it was stopped: `tess nsd start NAME` |

The systemd test cluster scripts in `tests/vm/harness.sh` go through most of
this guide end to end; they are a good reference for exact command sequences.
