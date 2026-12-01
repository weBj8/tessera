# Configuration

Tessera has one configuration for the whole cluster, replicated by the
configuration store (Raft in `tesserad` on the quorum nodes, §14.1). Every
change goes through `tess`, which checks it and commits it with
compare-and-set on the epoch. Don't edit the configuration by hand. Besides
it, each node has a few local files and `tesserad`'s command-line options.

## The cluster configuration

`tess cluster show` prints the committed document (TOML).
`/etc/tessera/cluster.toml` on every node is a read-only copy that
`tesserad` rewrites after each change.

```toml
[cluster]
name = "prod"
id = "45ba75dd60d2e926d786d87f1214ccfb"
epoch = 12
level = 1

[[node]]
id = 1
name = "node1"
data = "10.0.0.1:1191"
quorum = true
version = "0.1.0"
level = 1

[[nsd]]
name = "d1"
id = "2ddec1e387e47f0ad2f40c3822bfba75"
server = "node1"
device = "/dev/disk/by-id/nvme-…"
fg = 1

[[fs]]
name = "fs1"
id = "a4f9f765d9b41d17f53db6d2dd946694"
log_slots = 4
token_server = "node1"
disks = ["d1", "d2", "d3@slow:dataOnly"]
pools = ["slow"]
default_pool = "slow"
policy = "RULE 'ckpt' SET POOL 'system' WHERE NAME LIKE '%.chk'\n"

[params]
lease_ms = 10000
failure_ms = 25000
ping_ms = 1000
peer_timeout_ms = 5000
```

### `[cluster]`

| Key | Set by | Meaning |
| --- | --- | --- |
| `name` | `tess cluster create NAME` | Cluster name |
| `id` | `tess cluster create` | Random 128-bit id (32 hex digits) |
| `epoch` | every CAS change | Configuration document version (compare-and-set baseline; §14.1) |
| `view_epoch` | topology/membership changes | Membership epoch pushed to kernel modules (feature level 15; bumped only when nodes, NSDs, file system managers/disks/slots, or transport timeouts change; modules refuse messages from older view epochs, §14.3) |
| `level` | `tess upgrade commit` | Committed feature level (§18.4). Nodes whose build doesn't support it can't join |

### `[[node]]`

| Key | Set by | Meaning |
| --- | --- | --- |
| `id` | `tess node add --id` (default the smallest free id) | Node id, 1 or more. A node's log slot is its position in id order |
| `name` | `tess node add NAME` | Host name: `tesserad` finds its own entry by it (or by `--node`) |
| `data` | `--data ip[:port]` | Data network endpoint, IPv4, default port 1191: kernel transport and NSD traffic. The module listens only on this address |
| `quorum` | `--quorum` | A voting member of the configuration store. Use 3 or 5 quorum nodes |
| `manager` | `--manager`, `tess node set --manager/--no-manager` | Candidate for file system manager failover and distributed token manager partitions (§9.7, feature level 10; independent of `quorum`, enabled on the initial node of `tess cluster create`) |
| `down` | the store's leader | Declared failed (§14.3); left out of the membership until it rejoins |
| `incarnation` | the store's leader | Bumped every time the node rejoins after `down` |
| `admin_port` | (tests) | `tesserad` admin port when it isn't 1192; the admin address is the data address with this port |
| `version`, `level` | the node's `tesserad` | Build version and feature level it reported when it last started |

### `[[nsd]]`

| Key | Set by | Meaning |
| --- | --- | --- |
| `name` | `tess nsd create NAME` | NSD name, unique in the cluster |
| `id` | `tess nsd create` | 128-bit id, also in the disk's label; the module checks it before serving the disk |
| `server` | the node `nsd create` ran on | The node the disk is attached to; it serves the disk to the others (one server per NSD) |
| `device` | `--device` | Device path on `server`. Use a stable path (`/dev/disk/by-id/…`) |
| `fg` | `--fg` (default the server's node id) | Failure group (§6.2) |
| `state` | `tess nsd stop/start`, the store's leader | `up` (omitted), `down` or `recovering` (its copies being repaired, §12.7) |

### `[[fs]]`

| Key | Set by | Meaning |
| --- | --- | --- |
| `name` | `tess fs create NAME` | File system name; `mount -t tessera NAME DIR` |
| `id` | `tess fs create` | 128-bit id, in every disk's descriptor |
| `log_slots` | `--slots` (default 8) | Number of metadata journals; at least the number of nodes that mount |
| `token_server` | `--token-server` / `--manager` (default the lowest manager/node id), `tess fs set-manager` | Node running the file system manager (recovery, allocation, global keys); fails over stickily to the lowest-id online manager if it fails (§9.7, §15.2) |
| `disks` | `--nsd` (repeated), `tess fs add-disk` | Disks in index order. A disk is one NSD name (replication is per block, §12), optionally followed by `@pool` and `:dataOnly`, `:metadataOnly`, `:dataAndMetadata` (default) or `:descOnly` (a descriptor copy only) |
| `pools` | `--pool` (repeated) | Pools after `system`, in id order; at most 15 |
| `default_pool` | `--default-pool` | Pool for new files without a placement rule (default `system`) |
| `fast_tier_pool` | `--fast-tier` | Fast tier pool for per-file offset tiering (`FAST_TIER_RANGE`, §6.3, §17.2; feature level 9) |
| `policy` | `tess policy set` | Policy rules (§17), checked when set, picked up at once by every mounted node |
| `removed` | `tess fs remove-disk` | 1-based indices of removed disks; they keep their place in `disks` and hold nothing |
| `data_copies`, `max_copies` | `--copies`, `--max-copies`, `tess fs set-copies` | Default and maximum data copies per block (0 = create-time default / 3) |
| `meta_copies`, `max_meta_copies` | `--meta-copies`, `--max-meta-copies`, `tess fs set-copies --meta` | Default and maximum metadata copies per block (0 = create-time default / 3) |
| `log_copies` | `--log-copies` | Journal copies per log slot (0 = auto `min(2, metadata failure groups)`) |
| `read_replica` | `tess fs set-read-replica` | Which copy to read: `local` (default, omitted) or `first` |
| `write_cache` | `tess fs set-write-cache` | Journal write-cache threshold in bytes (§8.6): `0` (off, omitted) to `65536` (`64K` by default at creation) in 4 KiB steps |

Fixed at format time in this build: 64 KiB blocks with 2 KiB subblocks,
1 KiB inodes, 16 MiB journals per slot (`--journal-mib`).

### `[params]`

Set with `tess cluster set`:

| Key | Option | Default | Meaning |
| --- | --- | --- | --- |
| `lease_ms` | `--lease-ms` | 10000 | Disk lease (§14.4): a node may issue disk I/O only this long after it last heard from the store's leader. At least 1000 |
| `failure_ms` | `--failure-ms` | 25000 | Silence after which the leader declares a node failed (§14.3). At least `lease_ms + 1000`; it must cover the lease plus the longest I/O |
| `ping_ms` | `--ping-ms` | 1000 | Kernel transport: ping interval of idle peers and reconnect interval (§13.3). 100 to 60000 |
| `peer_timeout_ms` | `--peer-timeout-ms` | 5000 | Kernel transport: a peer silent this long is treated as down and calls to it fail, so nobody waits on a frozen node. At least `2 × ping_ms` |
| `auto_policy_secs` | `--auto-policy-secs` | 60 | Watermark check interval for automatic policy migration (§17.3); `0` turns automatic runs off |
| `auto_nsd_start` | `--auto-nsd-start` | true | Automatically repair and restart NSDs marked `down` due to `node_fail` once their server rejoins (§6.4) |
| `auto_remount` | `--auto-remount` | true | Automatically lazy-unmount and remount withdrawn or expelled mounts after rejoin (§14.3, §15.5) |
| `auto_repack_secs` | `--auto-repack-secs` | 0 | Periodic full policy repack interval in seconds on the file system's coordinator (§17.3); `0` turns scheduled repacks off |
| `file_heat_period_mins` | `--file-heat-period-mins` | 0 | `FILE_HEAT` tracking period in minutes (§17.4, feature level 9); `0` disables tracking |
| `file_heat_loss_pct` | `--file-heat-loss-pct` | 10 | Percentage of `FILE_HEAT` an unaccessed file loses per tracking period (1 to 99) |

A node failure stops the survivors' operations that need the failed node's
tokens for about `failure_ms` plus journal replay. Lower values detect
failures sooner but risk expelling a node that is only slow.

### `[s3]`, `[[s3.account]]`, `[[s3.bucket]]`

The S3 gateway (§18a; feature level 6), changed with `tess s3`:

```toml
[s3]
nodes = ["node1", "node2", "node3"]
port = 6001
domains = ["s3.example.com"]

[[s3.account]]
name = "alice"
uid = 1000
gid = 1000
groups = [1001]
new_buckets_path = "/mnt/fs1/s3"

[[s3.account.key]]
access = "Q2W7…"
secret = "…"

[[s3.bucket]]
name = "data"
account = "alice"
path = "/mnt/fs1/projects/data"
```

| Key | Set by | Meaning |
| --- | --- | --- |
| `s3.nodes` | `tess s3 node add`, `remove` | Nodes whose `tess-s3d` serves S3 |
| `s3.port` | `tess s3 set --port` | HTTP port of `tess-s3d` (default 6001) |
| `s3.domains` | `tess s3 set --domain` | Domains of virtual-hosted-style requests (`bucket.DOMAIN`) |
| `s3.region` | `tess s3 set --region` | Region reported to clients (default `us-east-1`); signatures of any region are accepted |
| `account.name`, `uid`, `gid`, `groups` | `tess s3 account create`, `update` | The account and the identity its requests run as; uid 0 is refused |
| `account.new_buckets_path` | `--new-buckets-path` | Where the account's CreateBucket makes directories; empty: it can't create buckets |
| `account.key` | `create`, `update --add-key`, `--remove-key` | One or two access keys (20-character id, 40-character secret) |
| `account.anonymous` | `create --anonymous` | The anonymous account (no keys; at most one): unsigned requests run as it, where a policy allows `*` |
| `bucket.name`, `account`, `path` | `tess s3 bucket create`, CreateBucket | The bucket, its owner and its directory (absolute; buckets don't nest) |
| `bucket.created` | CreateBucket | S3 made the directory: DeleteBucket removes it |
| `bucket.policy` | PutBucketPolicy | The bucket policy, JSON (at most 20 KiB) |
| `bucket.versioning` | PutBucketVersioning | `Enabled` or `Suspended`; absent: never versioned |
| `bucket.lifecycle` | PutBucketLifecycleConfiguration | The lifecycle rules, XML |

The secret keys are why `/etc/tessera/cluster.toml` and the Raft files are
root's only.

### `[[job]]`

Admin jobs (`tess fs restripe|migrate|remove-disk`) live in the
configuration so that any node can pick up their chunks: id, file system,
kind, state (`running`, `done`, `failed`, `cancelled`), progress, and which
node holds which chunk. The last 32 finished jobs are kept. `tess job list`
shows them.

## Mount options

`mount -t tessera -o OPTIONS NAME DIR` (after `tess fs prepare NAME`), or in
fstab with a `mount.tessera` helper:

| Option | Meaning |
| --- | --- |
| `errors=remount-ro` | Default. After a metadata I/O error the mount goes read-only: reads go on, changes fail with `EROFS`, changes not yet committed are lost. `mount -o remount,rw` is refused; unmount and mount again once the disk is fixed (the journal is replayed) |
| `errors=shutdown` | After a metadata I/O error every operation fails with `EIO`, as after `FS_IOC_SHUTDOWN` |
| `dirsync`, `sync` | Namespace changes (create, unlink, rename, link, symlink, mkdir) are committed to the journal before they return; `sync` also makes every write synchronous |
| `ro`, `noatime`, … | The generic VFS options |

## Module parameters

Node settings of `tessera.ko`, in `/etc/modprobe.d/tessera.conf`
(`options tessera job_workers=8`) or changed at run time in
`/sys/module/tessera/parameters/`:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `tcp_conns` | 4 | TCP connections per peer pair when both nodes support pooling (§13.1, GPFS `maxTcpConnsPerNodeConn`): one control connection plus auxiliary NSD data connections. 1 to 16 |
| `meta_cache_mb` | 0 | Per-mount metadata cache cap in MiB (§11.10, GPFS `pagepool` / `maxStatCache`): `0` auto-sizes `clamp(totalram / 64, 64, 2048)`; writing `16..=16384` in `/sys/module/tessera/parameters/meta_cache_mb` resizes all active mounts online |
| `max_tokens` | 0 | Per-mount cached token cap (§9.5, GPFS `maxFilesToCache`): `0` auto-sizes `clamp(totalram / 32 KiB, 16384, 524288)` (~131,072 on 4 GiB); writing `1024..=4194304` in `/sys/module/tessera/parameters/max_tokens` updates all active mounts online |
| `job_workers` | 4 | Files this node moves at once in a block copy job (repair, replication, restripe, disk emptying, migration; §18.2, GPFS `pitWorkerThreadsPerNode`), and default worker count (`1..=16`) for `tess policy run` and automatic policy passes (§17.3). 1 to 64 |
| `job_mibps` | 0 | Cap on this node's block copy job I/O in MiB/s (GPFS QoS, the maintenance class); 0 for none |
| `job_qos` | Y | Foreground-aware maintenance QoS (§18.2, GPFS `mmchqos --qos maintenance`): scales job I/O down to 25% of `job_mibps` (or 64 MiB/s when `job_mibps` is 0) and yields `ISCAN` batches early while foreground VFS I/O was active within the last 250 ms |

## `tesserad`

Started as root by systemd (`tesserad.service`) or OpenRC (`tesserad`)
after `modprobe tessera`; a module-load failure prevents daemon startup.
Both services set a file descriptor limit of 65536.

The systemd unit uses `Restart=on-failure`. OpenRC uses `supervise-daemon`
for the foreground process and respawns it even after exit status 0. Its
configured 2-second respawn delay is a baseline; native supervisor defaults
may add backoff or rate limits. An OpenRC `start_pre` failure aborts the
initial start without automatic supervisor retries. Supervised respawns
do not rerun `start_pre`.

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--state-dir` | `/var/lib/tessera` | Durable state: identity (`node.toml`), Raft log and snapshots (`raft/`), cluster key (`cluster.key`) |
| `--socket` | `/run/tessera/tesserad.sock` | Local API socket for `tess` |
| `--export` | `/etc/tessera/cluster.toml` | Read-only copy of the committed configuration |
| `--node` | the host name | This node's name in the configuration |
| `--admin-port` | 1192 | TCP port between daemons (configuration store, forwarded requests) |
| `--tick-ms` | 100 | Raft tick; the election timeout is 10 to 20 ticks |
| `--metrics-port` | 9273 | Prometheus endpoint, `0` turns it off |
| `--metrics-addr` | `0.0.0.0` | Address the metrics endpoint listens on |
| `--metrics-token-file` | none | File whose first line is a bearer token: scrapes without `Authorization: Bearer TOKEN` get `401`. Without it anyone who reaches the port may scrape |
| `--no-module` | off | Don't drive the kernel module (configuration store only; tests) |

`tess` takes `--socket` and `--state-dir` too, for a daemon started with
other values.

Set extra options in `TESSERAD_OPTS` in `/etc/default/tesserad` (systemd)
or `/etc/conf.d/tesserad` (OpenRC), for example:

```sh
TESSERAD_OPTS="--metrics-token-file /etc/tessera/metrics.token"
```

Create the appropriate file if absent; `install.sh` leaves both files
unchanged. After editing, restart with `systemctl restart tesserad` or
`rc-service tesserad restart`, respectively. Stopping either service
preserves `/var/lib/tessera` and leaves the kernel module loaded. The daemon
creates its socket's parent directory and removes any stale socket at startup.

## `tess-s3d`

The S3 gateway (`tess-s3d.service`, OpenRC `tess-s3d`), started as root on
every node that may serve S3; it serves while the configuration names its
node an S3 node. Options, in `TESS_S3D_OPTS` of `/etc/default/tess-s3d`
(systemd) or `/etc/conf.d/tess-s3d` (OpenRC):

| Option | Default | Meaning |
| --- | --- | --- |
| `--config` | `/etc/tessera/cluster.toml` | The node's copy of the configuration, read again when it changes |
| `--node` | the host name | This node's name in the configuration |
| `--addr` | `0.0.0.0` | Address to serve S3 on (`127.0.0.1` behind a TLS proxy on the node) |
| `--port` | `s3.port` | Port, instead of the configuration's |
| `--metrics-port` | 9274 | Prometheus endpoint, `0` turns it off |
| `--metrics-addr` | `0.0.0.0` | Address of the metrics endpoint |
| `--api-socket` | `/run/tessera/tesserad.sock` | `tesserad`'s socket, for bucket creation, deletion and settings |
| `--lifecycle-interval` | 3600 | Seconds between applications of lifecycle rules (on the first S3 node not declared failed) |
| `--lifecycle-day` | 86400 | Seconds in a lifecycle rule's day; shorter only for tests |

## Files on a node

| Path | What |
| --- | --- |
| `/var/lib/tessera/node.toml` | This node's identity (cluster id, node id), written when it first joins |
| `/var/lib/tessera/raft/` | Raft hard state, log and snapshots (`hs`, `log`, `snap`), fsynced |
| `/var/lib/tessera/cluster.key` | The 32-byte cluster key (mode 0600): `tess cluster create` or `tess cluster join-key` |
| `/etc/tessera/cluster.toml` | Copy of the committed configuration |
| `/run/tessera/tesserad.sock` | `tess` API socket |
| `/lib/modules/$KVER/extra/tessera.ko` | The module (`install.sh`) |
| `/etc/systemd/system/tesserad.service` | The systemd unit (`install.sh` on systemd) |
| `/etc/init.d/tesserad` | The OpenRC service (`install.sh` on OpenRC) |
| `/etc/default/tesserad` | Optional systemd daemon options (`TESSERAD_OPTS`) |
| `/etc/conf.d/tesserad` | Optional OpenRC daemon options (`TESSERAD_OPTS`, shell syntax) |
| `/var/log/tesserad.log`, `/var/log/tesserad.err` | OpenRC daemon stdout and stderr (root-only; arrange rotation with host tools); systemd uses `journalctl -u tesserad` |
| `/etc/systemd/system/tess-s3d.service`, `/etc/init.d/tess-s3d` | The S3 gateway's service (`install.sh`) |
| `/etc/default/tess-s3d`, `/etc/conf.d/tess-s3d` | Optional gateway options (`TESS_S3D_OPTS`) |

Deleting `/var/lib/tessera` makes the node forget the cluster: it has to be
removed (`tess node remove`) and added again.

## Ports

| Port | Protocol | Between | Use |
| --- | --- | --- | --- |
| 1191 | TCP | modules | Kernel transport: tokens, NSD I/O, recovery. Authenticated with the cluster key, not encrypted |
| 1192 | TCP | daemons | Configuration store (Raft) and forwarded `tess` requests. Authenticated with the cluster key, not encrypted |
| 9273 | HTTP | scraper → daemon | `/metrics`, Prometheus text format; a bearer token with `--metrics-token-file`, no TLS |
| 6001 | HTTP | S3 clients (or their TLS proxy) → `tess-s3d` | S3, signed with the accounts' keys; TLS by a proxy in front (§20.4) |
| 9274 | HTTP | scraper → `tess-s3d` | `/metrics` of the S3 gateway |

## Metrics

`GET http://NODE:9273/metrics` and `tess metrics` show the same series:

| Series | Labels | Meaning |
| --- | --- | --- |
| `tessera_membership_epoch` | | Epoch of this node's membership view |
| `tessera_lease_remaining_seconds` | | How long the disk lease is still valid |
| `tessera_rpc_calls_total`, `tessera_rpc_errors_total` | | Kernel RPCs, and those that failed or timed out |
| `tessera_io_ops_total`, `tessera_io_bytes_total` | `fs`, `op` (`read`, `write`) | Disk I/O of a mount |
| `tessera_io_errors_total`, `tessera_io_seconds_total` | `fs` | Failed disk I/O, time spent in disk I/O |
| `tessera_token_acquire_total`, `tessera_token_acquire_seconds_total` | `fs` | Tokens acquired from the token server, time spent waiting |
| `tessera_token_revokes_total`, `tessera_token_cached` | `fs` | Revokes of this node's tokens, tokens held |
| `tessera_barrier_xw_total` | `fs` | Exclusive barrier token (`FsGlobal{1}` `XW`) acquisitions |
| `tessera_prefetch_ios_total`, `tessera_prefetch_ranges_total` | `fs` | Blocks read ahead, ranges prefetched |
| `tessera_metadata_cache_bytes`, `tessera_metadata_dirty_bytes` | `fs` | Metadata cached, and changed but not committed |
| `tessera_journal_commits_total`, `tessera_journal_bytes_total` | `fs` | Journal commits and bytes logged |
| `tessera_fs_size_bytes`, `tessera_fs_free_bytes` | `fs` | Size and free space |
| `tessera_nsd_up` | `nsd` | NSD availability from the configuration (`1` up, `0.5` recovering, `0` down) |
| `tessera_job_chunks_done`, `tessera_job_chunks_total`, `tessera_job_failed` | `fs`, `job` | Progress and failure state (`1` failed) of admin jobs |

`tess-s3d` serves its own series on `:9274/metrics`:

| Series | Labels | Meaning |
| --- | --- | --- |
| `tessera_s3_requests_total`, `tessera_s3_request_seconds_total` | `op` (S3 operation), `status` (HTTP status) | Requests answered and the time they took |
| `tessera_s3_received_bytes_total`, `tessera_s3_sent_bytes_total` | | Request bodies received, object data sent |
| `tessera_s3_requests_in_flight` | | Requests being answered |
