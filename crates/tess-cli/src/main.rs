//! `tess`: Tessera administration CLI (§18.1).
//!
//! Configuration commands go to the local `tesserad`, which commits them
//! through the config store (§14.1) with a compare-and-set on the
//! configuration epoch; `node status` talks to the local kernel module over
//! generic netlink; `nsd create` labels a local disk; `fs create` formats
//! through the local module.

mod s3;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use tess_proto::ctl::{Mkfs, MkfsDisk as CtlMkfsDisk, PeerState};
use tesserad::api::Client;
use tesserad::config::{self, ClusterConfig, FsConfig, NsdConfig, NsdState, hex};
use tesserad::disk;
use tesserad::genl::Module;
use tesserad::proto;

#[derive(Parser)]
#[command(name = "tess", version, about = "Tessera administration")]
struct Cli {
    /// `tesserad` API socket.
    #[arg(long, global = true, default_value = proto::API_SOCKET)]
    socket: PathBuf,
    /// `tesserad` state directory (cluster key).
    #[arg(long, global = true, default_value = tesserad::store::DEFAULT_DIR)]
    state_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cluster-wide configuration.
    #[command(subcommand)]
    Cluster(ClusterCmd),
    /// Cluster members.
    #[command(subcommand)]
    Node(NodeCmd),
    /// Network shared disks.
    #[command(subcommand)]
    Nsd(NsdCmd),
    /// File systems.
    #[command(subcommand)]
    Fs(FsCmd),
    /// Quotas of a file system mounted on this node (§16.3).
    #[command(subcommand)]
    Quota(QuotaCmd),
    /// Storage pools of a file system (§10.1).
    #[command(subcommand)]
    Pool(PoolCmd),
    /// Files of a file system mounted on this node.
    #[command(subcommand)]
    File(FileCmd),
    /// Policy rules of a file system (§17).
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Counters of this node and its mounts (§21.1); the same as
    /// tesserad's Prometheus endpoint (`:9273/metrics`).
    Metrics,
    /// Parallel admin jobs (§18.2).
    #[command(subcommand)]
    Job(JobCmdCli),
    /// Rolling upgrade (§18.4, K.6).
    #[command(subcommand)]
    Upgrade(UpgradeCmd),
    /// Filesets of a mounted file system (§16.2).
    #[command(subcommand)]
    Fileset(FilesetCmd),
    /// Snapshots of a mounted file system (§16.1), read-only under
    /// `MOUNT/.snapshots/NAME`.
    #[command(subcommand)]
    Snapshot(SnapCmd),
    /// The S3 gateway: nodes, settings, accounts, buckets (§18a).
    #[command(subcommand)]
    S3(s3::S3Cmd),
    /// Remove files or directory trees in parallel (§18.1).
    Rm {
        /// Remove directories and their contents recursively.
        #[arg(short = 'r', short_alias = 'R', long = "recursive")]
        recursive: bool,
        /// Ignore nonexistent files and arguments.
        #[arg(short = 'f', long = "force")]
        force: bool,
        /// Worker threads (`1..=64`, default `16`).
        #[arg(short = 'j', long = "jobs")]
        jobs: Option<usize>,
        /// Print each removed path.
        #[arg(short = 'v', long = "verbose")]
        verbose: bool,
        /// Paths to remove.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SnapCmd {
    /// Snapshot the whole file system mounted at `mount`, or with
    /// `--fileset` one independent fileset of it (read under its root's
    /// `.snapshots`; feature level 7).
    Create {
        mount: PathBuf,
        name: String,
        #[arg(long)]
        fileset: Option<String>,
    },
    /// Delete a snapshot; blocks only it holds are freed.
    Delete {
        mount: PathBuf,
        name: String,
    },
    List {
        mount: PathBuf,
    },
}

#[derive(Subcommand)]
enum FilesetCmd {
    /// Create a fileset (`mmcrfileset`, §16.2): either unlinked on `--mount`,
    /// or linked at `-J`/`--junction` (or positional `dir`).
    Create {
        name: String,
        /// Junction path (an existing empty directory, or a new path to create
        /// and link at once); omit when `--mount` creates an unlinked fileset.
        #[arg(conflicts_with_all = ["mount", "junction"])]
        dir: Option<PathBuf>,
        /// Create an unlinked fileset on the file system mounted at `mount`
        /// (feature level 11).
        #[arg(long)]
        mount: Option<PathBuf>,
        /// Create and link at `junction` (`-J`, GPFS `mmcrfileset` + `mmlinkfileset`).
        #[arg(short = 'J', long = "junction", conflicts_with = "mount")]
        junction: Option<PathBuf>,
        /// Root of a new inode space, which fileset snapshots cover (feature level 7).
        #[arg(long)]
        independent: bool,
        /// Bind a dependent fileset to an existing independent fileset's inode
        /// space (feature level 11, GPFS `--inode-space`).
        #[arg(long = "inode-space", conflicts_with = "independent")]
        inode_space: Option<String>,
        /// Hard inode limit of an independent fileset's space (`0` = none;
        /// suffixes K, M, G; feature level 11, GPFS `--max-inodes`).
        #[arg(long, default_value_t = 0, value_parser = parse_size)]
        max_inodes: u64,
    },
    /// Link an unlinked fileset at a new junction path (GPFS `mmlinkfileset`,
    /// feature level 11).
    Link {
        name: String,
        /// Target junction path (must not exist yet; parent must exist on the mount).
        #[arg(short = 'J', long = "junction", conflicts_with = "dir")]
        junction: Option<PathBuf>,
        dir: Option<PathBuf>,
    },
    /// Unlink a fileset from its junction while keeping its data, quotas and
    /// snapshots (GPFS `mmunlinkfileset`, feature level 11).
    Unlink {
        mount: PathBuf,
        name: String,
        /// Unlink even if processes hold open files or working directories in it.
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Set or clear (`0`) the hard inode limit of an independent fileset's
    /// space (GPFS `mmchfileset --inode-limit`, feature level 11).
    SetMaxInodes {
        mount: PathBuf,
        name: String,
        #[arg(value_parser = parse_size)]
        max_inodes: u64,
    },
    /// Delete a fileset of the file system mounted at `mount` (GPFS `mmdelfileset`).
    Delete { mount: PathBuf, name: String },
    /// Filesets of the file system mounted at `mount`, with their status and usage.
    List { mount: PathBuf },
    /// The fileset a file belongs to.
    Of { path: PathBuf },
}

#[derive(Subcommand)]
enum UpgradeCmd {
    /// The committed feature level and the build every node reported.
    Status,
    /// Raise the committed feature level (default: the highest every node
    /// supports). Nodes with older builds cannot join afterwards.
    Commit {
        #[arg(long)]
        level: Option<u32>,
    },
}

#[derive(Subcommand)]
enum JobCmdCli {
    /// Jobs with their progress.
    List,
    /// Show detailed status, progress and active claims of one job.
    Show {
        id: u64,
    },
    /// Wait until a job ends; exit status 1 unless it is done.
    Wait {
        id: u64,
    },
    Cancel {
        id: u64,
    },
}

#[derive(Subcommand)]
enum PoolCmd {
    /// Pools of file system `fs` with their disks; with `--mount`, also
    /// their size and free space (the file system mounted there).
    List {
        fs: String,
        #[arg(long)]
        mount: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum FileCmd {
    /// Storage pool of a file.
    Pool { path: PathBuf },
    /// Move a file's data to another pool while it stays in use (§17.3).
    Migrate {
        path: PathBuf,
        #[arg(long)]
        pool: String,
    },
    /// Copies of each data block of a file (§12.1).
    Copies { path: PathBuf },
    /// Give a file `copies` copies of each data block (1 to the file
    /// system's maximum; GPFS `mmchattr -r`): its blocks are copied (or
    /// extra copies freed) now, new ones get them.
    SetCopies { path: PathBuf, copies: u8 },
    /// Set the fast-tier prefix size of a file (`0` clears; §17.2) and
    /// migrate blocks to their target pools.
    SetFastRange {
        path: PathBuf,
        #[arg(value_parser = parse_size)]
        size: u64,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Install the rules in `file` (`-` for stdin) for file system `fs`;
    /// placement rules apply to files created from then on.
    Set { fs: String, file: PathBuf },
    /// Print the installed rules.
    Show { fs: String },
    /// Run the policy of `fs` (§17.3): without `dir`, submits a cluster `policy`
    /// job routed to the file system's coordinator (`token_server`); with `dir`,
    /// runs locally over `dir` (supporting `--dry-run`, `LIST` output and subtrees).
    Run {
        fs: String,
        dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        /// Concurrent migration worker threads (`1..=16`; defaults to module `job_workers`).
        #[arg(long)]
        workers: Option<usize>,
        /// Submit the cluster `policy` job and return without waiting (when `dir` is omitted).
        #[arg(long)]
        no_wait: bool,
    },
}

#[derive(Subcommand)]
enum NsdCmd {
    /// Label a disk attached to this node and add it to the cluster.
    Create {
        /// NSD name.
        name: String,
        /// Block device on this node.
        #[arg(long)]
        device: PathBuf,
        /// Failure group (default: the server's node id).
        #[arg(long)]
        fg: Option<u32>,
        /// Overwrite an existing label.
        #[arg(long)]
        force: bool,
        /// The node the disk is attached to (default: this node). Its
        /// daemon writes the label.
        #[arg(long)]
        server: Option<String>,
    },
    /// List NSDs.
    List,
    /// Remove a free NSD from the cluster and stop serving its device
    /// (GPFS `mmdelnsd`, §6.1).
    #[command(visible_alias = "remove")]
    Delete { name: String },
    /// Stop using an NSD: the other copies of its blocks carry on without
    /// it (§6.4, §12).
    Stop { name: String },
    /// Bring an NSD back: rewrite the copies on it that missed writes
    /// from the others (§12.7), then use it again.
    Start { name: String },
}

#[derive(Subcommand)]
enum FsCmd {
    /// Create a file system over NSDs (in disk index order). The local
    /// kernel module formats it.
    Create {
        name: String,
        /// One disk: an NSD name, optionally `@pool` and `:dataOnly` /
        /// `:metadataOnly` / `:dataAndMetadata` / `:descOnly` (a
        /// descriptor copy only, for a third failure group, §7.2). Replication is
        /// per block (`--copies`, `--meta-copies`, §12).
        #[arg(long = "nsd", required = true)]
        nsds: Vec<String>,
        /// Storage pools after `system`, in id order (e.g. `--pool fast
        /// --pool data`).
        #[arg(long = "pool")]
        pools: Vec<String>,
        /// Pool new files go to without a placement rule.
        #[arg(long)]
        default_pool: Option<String>,
        /// Fast-tier pool for per-file offset tiering (§6.3, §17.2; needs level 9).
        #[arg(long)]
        fast_tier: Option<String>,
        /// Log slots (at least the number of nodes that will mount).
        #[arg(long, default_value_t = 8)]
        slots: u32,
        /// Journal size per log slot in MiB.
        #[arg(long, default_value_t = 16)]
        journal_mib: u64,
        /// Maximum inodes (suffixes K, M, G; GPFS `-F`, rounded up to
        /// multiples of 65,536). Default: one per 64 KiB of capacity
        /// (1M to 64M).
        #[arg(long, value_parser = parse_size)]
        max_inodes: Option<u64>,
        /// Node running the file system manager (FSM; default: lowest-id
        /// manager node, else lowest node id; GPFS `-T` / manager).
        #[arg(long, visible_alias = "manager")]
        token_server: Option<String>,
        /// Format NSDs whose label still names a file system that is no
        /// longer configured (after `tess fs delete`).
        #[arg(long)]
        force: bool,
        /// Use at most this much of each disk (suffixes K, M, G, T), for
        /// small test file systems.
        #[arg(long, value_parser = parse_size)]
        size: Option<u64>,
        /// Keep quotas (§16.3, GPFS `-Q yes`). Off by default: every
        /// create and allocation charges per-user, -group and -fileset
        /// ledgers otherwise. `tess-tools quota on` turns them on later.
        #[arg(long)]
        quota: bool,
        /// Copies of each data block of new files (1 to 3, GPFS `-r`),
        /// each on a disk of another failure group (§12).
        #[arg(long, default_value_t = 1)]
        copies: u8,
        /// The most copies any file may ever have (fixed, GPFS `-R`).
        #[arg(long, default_value_t = 3)]
        max_copies: u8,
        /// Copies of each metadata block (1 to 3, GPFS `-m`): inodes,
        /// directories, indirect blocks, allocation maps, journals; each
        /// on a metadata disk of another failure group.
        #[arg(long, default_value_t = 1)]
        meta_copies: u8,
        /// The most metadata copies (fixed, GPFS `-M`).
        #[arg(long, default_value_t = 3)]
        max_meta_copies: u8,
        /// Copies of each log slot's journal (1 to 3; default 0 = auto
        /// `min(2, metadata failure groups)`, §8).
        #[arg(long, default_value_t = 0)]
        log_copies: u8,
        /// Inode record size in bytes (1024 or 2048; 2048 gives one inode per
        /// 2 KiB token unit and 1792 B inline data/xattr capacity, §7.5).
        #[arg(long, default_value_t = 1024)]
        inode_size: u32,
        /// Regular-file data block size (power of two from 64K to 16M,
        /// e.g. 64K, 256K, 1M, 4M, 16M; metadata stays 64 KiB, §7.6).
        #[arg(long, value_parser = parse_size)]
        block_size: Option<u64>,
        /// Record CRC32C checksums for whole-block data writes (`INCOMPAT_DATA_CSUM`,
        /// §7.6) so scrub can arbitrate conflicting replicas automatically.
        #[arg(long)]
        data_csum: bool,
    },
    /// Delete a file system from the configuration. It must not be
    /// mounted; its disks keep their data until formatted again.
    Delete { name: String },
    /// Read every copy of every block of a file system mounted on this
    /// node and compare them (§12.8, GPFS `mmrestripefs
    /// --check-conflicting-replicas`). `--repair` rewrites metadata copies
    /// from the newest valid one and unreadable copies from readable ones
    /// that agree; differing data copies only with `--exclude` naming the
    /// NSDs not to trust (GPFS `diskReadExclusionList`). Exit status 1 if
    /// problems remain.
    Scrub {
        name: String,
        #[arg(long)]
        repair: bool,
        /// NSDs whose data copies are not used to repair (comma-separated).
        #[arg(long, value_delimiter = ',', requires = "repair")]
        exclude: Vec<String>,
    },
    /// Add a disk to a file system (§18): `nsd@pool:usage` as
    /// for `create`. Run it on a node that mounts the file system (the
    /// other nodes may have it mounted too: they pause a moment, then use
    /// the disk), or with the file system unmounted on every node. New
    /// files use it at once; `tess fs restripe` spreads existing ones.
    AddDisk { name: String, disk: String },
    /// Add log slots, one per node that will mount (§18.3; GPFS adds
    /// recovery logs as nodes mount). Run it on a node that mounts the
    /// file system (the other nodes may have it mounted too), or with the
    /// file system unmounted on every node. Needs feature level 8.
    AddSlots {
        name: String,
        /// How many to add.
        #[arg(default_value_t = 1)]
        count: u32,
    },
    /// Raise the maximum number of inodes while mounted or unmounted (§18.3,
    /// GPFS `mmchfs --inode-limit`). Rounded up to multiples of 65,536
    /// (suffixes K, M, G).
    SetMaxInodes {
        name: String,
        #[arg(value_parser = parse_size)]
        max_inodes: u64,
    },
    /// List file systems.
    List,
    /// Mount a file system on this node.
    Mount { name: String, dir: PathBuf },
    /// Hand the module what it needs to mount a file system on this node,
    /// without mounting it (for `mount -t tessera NAME DIR`, which the
    /// mount.tessera helper runs after this).
    Prepare { name: String },
    /// Spread every file's data over the disks of its pool (§18.2), run
    /// as a job by the nodes that mount the file system.
    Restripe {
        name: String,
        /// Return once the job is submitted.
        #[arg(long)]
        no_wait: bool,
        /// Instead: give every block its file's number of copies (§12.1,
        /// GPFS `mmrestripefs -r`), e.g. after a disk came back or files
        /// changed their count.
        #[arg(long)]
        replicate: bool,
    },
    /// Move every file's data to a pool (§17.3), as a job.
    Migrate {
        name: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        no_wait: bool,
    },
    /// Reclaim free blocks on a file system via NSD discard (`mmreclaimspace`,
    /// feature level 16, §18.2). Submits a cluster job and returns immediately
    /// unless `--wait` is given.
    Trim {
        name: String,
        /// Limit space reclamation to one storage pool (default: all pools).
        #[arg(long)]
        pool: Option<String>,
        /// Block and print live progress until the trim job finishes.
        #[arg(long)]
        wait: bool,
    },
    /// Remove a disk (named by its first NSD) while the file system stays
    /// in use (§18.2, GPFS `mmdeldisk`): new blocks stop going to it, a
    /// job moves its metadata and data elsewhere, then it leaves the file
    /// system and its NSDs are free. Run on a node that mounts the file
    /// system.
    RemoveDisk {
        name: String,
        disk: String,
        /// The disk is down for good (`tess nsd stop`, its server lost):
        /// its blocks are made again from their other copies; a data
        /// block with no other good copy is lost and becomes a hole
        /// (logged with its inode; GPFS `mmdeldisk -p`).
        #[arg(long)]
        force: bool,
    },
    /// Copies of each data block (1 to the maximum fixed at create,
    /// §12, §12.1; GPFS `mmchfs -r` plus `mmrestripefs -R`): new files
    /// get them, and a job gives every existing file as many, each copy on
    /// a disk of another failure group. Mounted and in use.
    SetCopies {
        name: String,
        copies: u8,
        /// Return once the job is submitted.
        #[arg(long)]
        no_wait: bool,
        /// Copies of each metadata block instead (GPFS `mmchfs -m` and
        /// `mmrestripefs -R`): a job adds or frees copies of every
        /// metadata block, pausing metadata changes while it works.
        #[arg(long)]
        meta: bool,
    },
    /// Which copy of a block nodes read (GPFS `readReplicaPolicy`):
    /// `local` (a copy on a disk of the reading node first, default) or
    /// `first` (the first copy that is up). Takes effect at once.
    SetReadReplica {
        name: String,
        #[arg(value_parser = ["local", "first"])]
        policy: String,
    },
    /// The write cache (GPFS `mmchfs --write-cache-threshold`, §8.6): a
    /// synchronous write (fsync, O_SYNC) of at most SIZE bytes of a block
    /// is logged in the journal and written home after it returns. 0
    /// turns it off; at most 64K, in steps of 4K. Needs feature level 2.
    /// Takes effect at once.
    SetWriteCache { name: String, size: String },
    /// Check a file system unmounted on every node (§18.5); exit status 1
    /// if problems remain.
    Fsck {
        name: String,
        /// Fix what can be fixed safely.
        #[arg(long)]
        repair: bool,
    },
    /// Move the file system manager (FSM) role online (GPFS `mmchmgr`,
    /// feature level 10).
    SetManager {
        name: String,
        /// Target node name or id.
        node: String,
    },
}

#[derive(Subcommand)]
enum QuotaCmd {
    /// Set the limits of a user or group (0 = none) (§16.3).
    Set {
        fs: String,
        #[arg(long, conflicts_with_all = ["group", "fileset"])]
        user: Option<u32>,
        #[arg(long, conflicts_with = "fileset")]
        group: Option<u32>,
        /// Fileset id (`tess fileset list`, §16.2).
        #[arg(long)]
        fileset: Option<u32>,
        /// Hard limit on bytes (suffixes K, M, G, T).
        #[arg(long, default_value = "0", value_parser = parse_size)]
        bytes: u64,
        #[arg(long, default_value = "0", value_parser = parse_size)]
        soft_bytes: u64,
        #[arg(long, default_value_t = 0)]
        inodes: u64,
        #[arg(long, default_value_t = 0)]
        soft_inodes: u64,
    },
    /// Usage and limits of every user (or group with --groups, fileset
    /// with --filesets).
    Report {
        fs: String,
        #[arg(long, conflicts_with = "filesets")]
        groups: bool,
        #[arg(long)]
        filesets: bool,
    },
}

#[derive(Subcommand)]
enum ClusterCmd {
    /// Create a new cluster with this node as its first quorum node.
    Create {
        name: String,
        /// This node's data network address(es), `ip[:port]` or `[ipv6][:port]`
        /// (may be repeated up to 4 times for multi-path failover, §13.1).
        #[arg(long, value_parser = parse_ep, required = true)]
        data: Vec<SocketAddr>,
        /// This node's id (default 1).
        #[arg(long, default_value_t = 1)]
        id: u32,
        /// No cluster key: kernel transport and admin messages are not
        /// authenticated (§20.2).
        #[arg(long)]
        no_auth: bool,
    },
    /// Print this node's cluster key (64 hex digits), to install on a
    /// node before `tess node add` with `tess cluster join-key`.
    Key,
    /// Install the cluster key on this node (before it is added).
    JoinKey { key: String },
    /// Print the committed configuration.
    Show,
    /// Config store (Raft) state of the local daemon.
    Status,
    /// Change cluster parameters (§14.1).
    Set {
        /// Disk lease duration in ms (§14.4).
        #[arg(long)]
        lease_ms: Option<u64>,
        /// Silence after which a node is declared failed, in ms (§14.3).
        #[arg(long)]
        failure_ms: Option<u64>,
        /// Kernel transport ping and reconnect interval, in ms (§13.3).
        #[arg(long)]
        ping_ms: Option<u64>,
        /// Silence after which the kernel transport treats a peer as down,
        /// in ms (§13.3).
        #[arg(long)]
        peer_timeout_ms: Option<u64>,
        /// Automatic watermark policy check interval in seconds (0: off, §17.3).
        #[arg(long)]
        auto_policy_secs: Option<u64>,
        /// UTC 5-field cron schedule (or `@hourly`, `@daily`, `@weekly`,
        /// `@monthly`; empty string disables) for automatic full policy
        /// repack jobs (§17.3, §18.2).
        #[arg(long)]
        auto_repack: Option<String>,
        /// UTC 5-field cron schedule (or `@hourly`, `@daily`, `@weekly`,
        /// `@monthly`; empty string disables) for automatic cluster space
        /// reclamation (`trim`, feature level 16+, §18.2).
        #[arg(long)]
        auto_trim: Option<String>,
        /// `FILE_HEAT` tracking period in minutes (0: off, §17.4).
        #[arg(long)]
        file_heat_period_mins: Option<u32>,
        /// Percentage of `FILE_HEAT` lost per unaccessed period (1..=99, §17.4).
        #[arg(long)]
        file_heat_loss_pct: Option<u8>,
        /// Automatically repair and restart NSDs marked `down` due to node
        /// failure once their server rejoins (§6.4).
        #[arg(long)]
        auto_nsd_start: Option<bool>,
        /// Automatically lazy-unmount and remount withdrawn or expelled mounts
        /// once the node rejoins (§14.3, §15.5).
        #[arg(long)]
        auto_remount: Option<bool>,
    },
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Add a node to the cluster.
    Add {
        /// Host name of the node.
        name: String,
        /// Data network address(es), `ip[:port]` or `[ipv6][:port]` (default
        /// port 1191; may be repeated up to 4 times for multi-path failover, §13.1).
        #[arg(long, value_parser = parse_ep, required = true)]
        data: Vec<SocketAddr>,
        /// Node id (default: smallest unused).
        #[arg(long)]
        id: Option<u32>,
        /// Make it a quorum node (a config store voter).
        #[arg(long)]
        quorum: bool,
        /// Make it a manager node (eligible for FSM failover and token
        /// partition serving, GPFS `--manager`, feature level 10).
        #[arg(long)]
        manager: bool,
    },
    /// Change node roles online (GPFS `mmchnode`, feature level 10).
    Set {
        /// Node name or id.
        node: String,
        /// Enable the manager role.
        #[arg(long, conflicts_with = "no_manager")]
        manager: bool,
        /// Disable the manager role.
        #[arg(long)]
        no_manager: bool,
    },
    /// Remove a node from the cluster.
    Remove { id: u32 },
    /// List configured nodes.
    List,
    /// Show the local module's membership view and peer connections.
    Status,
}

fn parse_ep(s: &str) -> Result<SocketAddr, String> {
    config::parse_endpoint(s).map_err(|e| e.to_string())
}

/// Whether `/proc/self/mountinfo` has tessera file system `name` mounted
/// on `dir` (spelled as given or canonical).
fn mounted_here(name: &str, dir: &std::path::Path) -> bool {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let want = dir.to_string_lossy().trim_end_matches('/').to_string();
    info.lines().any(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let Some(sep) = f.iter().position(|x| *x == "-") else {
            return false;
        };
        f.get(4).is_some_and(|m| *m == want)
            && f.get(sep + 1) == Some(&"tessera")
            && f.get(sep + 2) == Some(&name)
    })
}

/// Rewrite the block copies on NSD `name` (state `recovering`, every
/// module knows it) that missed writes, in every file system it holds a
/// disk of, then set it `up`. On a node that mounts those file systems.
fn repair_nsd(api: &Client, c: &ClusterConfig, name: &str) -> Res {
    for f in c.filesystems.iter() {
        for (i, n) in f.nsds().iter().enumerate() {
            if *n != name || f.is_removed(i + 1) {
                continue;
            }
            let t = std::time::Instant::now();
            // The inodes on the missed-update lists (§12.4, write intents of
            // failed nodes included, §12.4a); every inode only for a
            // configuration marked so by an older version.
            let full = c.nsds.iter().any(|d| d.name == name && d.full_repair);
            let arg = (i as u32 + 1) | if full { tess_proto::ctl::REPAIR_ALL } else { 0 };
            let repair_gen = |st: u8| -> Res {
                Module::open()?
                    .disk_state(&tess_proto::ctl::DiskState {
                        fs_name: tess_proto::wire::Bytes(f.name.clone().into_bytes()),
                        index: i as u32 + 1,
                        status: st,
                    })
                    .map_err(|e| format!("{}: {e} (is it mounted here?)", f.name))?;
                Ok(())
            };
            let view = c.view_epoch();
            let id = tesserad::config::parse_hex16(&f.id)?;
            if !tesserad::config::repair_clear(&Module::open()?.status()?, &id, view) {
                return Err(format!(
                    "{0}: run this on {1}, its file system manager, with no recovery of a failed node under way (tess status)",
                    f.name, f.token_server
                )
                .into());
            }
            // Misses recorded from now on belong to this repair.
            repair_gen(tess_proto::ctl::DISK_REPAIR_BEGIN)?;
            let id = job_submit(api, &f.name, tess_proto::ctl::job_kind::REPAIR, arg)?;
            println!(
                "repair of {} on {name} in {}: job {id}",
                if full {
                    "every copy"
                } else {
                    "the copies that missed writes"
                },
                f.name
            );
            job_wait(api, id)?;
            // Down again meanwhile: its misses stay listed.
            let now = api.require()?;
            if now
                .nsds
                .iter()
                .any(|d| d.name == name && d.state == NsdState::Recovering)
            {
                repair_gen(tess_proto::ctl::DISK_REPAIR_END)?;
            }
            println!(
                "repaired {name} in {}, {:.1} s",
                f.name,
                t.elapsed().as_secs_f64()
            );
        }
    }
    let (_, c) = api.update(|c| {
        let d = c
            .nsds
            .iter_mut()
            .find(|d| d.name == name)
            .ok_or("no such NSD")?;
        // Declared down again while it was repaired (a write to it
        // failed): its copies are behind again; start it again.
        if d.state != NsdState::Recovering {
            return Err(format!(
                "{name} went down while it was repaired (I/O errors or its server failed): run tess nsd start {name} again"
            )
            .into());
        }
        d.state = NsdState::Up;
        d.full_repair = false;
        Ok(())
    })?;
    println!("NSD {name} is up, epoch {}", c.cluster.epoch);
    Ok(())
}

/// The NSD name of a disk spec `nsd@pool:usage`.
fn spec_nsd(spec: &str) -> &str {
    let end = spec.find(['@', ':']).unwrap_or(spec.len());
    &spec[..end]
}

/// [`wait_local_epoch`], plus a margin for the other nodes.
fn wait_epoch(api: &Client, c: &ClusterConfig) -> Res {
    wait_local_epoch(api, c)?;
    std::thread::sleep(std::time::Duration::from_secs(3));
    Ok(())
}

/// Wait until the local module installed configuration `epoch` (or a
/// newer one).
fn wait_local_epoch(api: &Client, c: &ClusterConfig) -> Res {
    let doc_epoch = c.cluster.epoch;
    let view_epoch = c.view_epoch();
    let t = std::time::Instant::now();
    loop {
        let s = api.status()?;
        let m = Module::open()?.status()?;
        if s.epoch >= doc_epoch && m.epoch >= view_epoch {
            return Ok(());
        }
        if t.elapsed() > std::time::Duration::from_secs(60) {
            return Err(format!(
                "modules did not install view epoch {view_epoch} (doc {doc_epoch})"
            )
            .into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A size with an optional K/M/G/T suffix (powers of 1024).
fn parse_size(s: &str) -> Result<u64, String> {
    let trimmed = s
        .strip_suffix("iB")
        .or_else(|| s.strip_suffix("ib"))
        .or_else(|| s.strip_suffix('B'))
        .or_else(|| s.strip_suffix('b'))
        .unwrap_or(s);
    let (n, mul) = if let Some(p) = trimmed.strip_suffix(['K', 'k']) {
        (p, 1u64 << 10)
    } else if let Some(p) = trimmed.strip_suffix(['M', 'm']) {
        (p, 1u64 << 20)
    } else if let Some(p) = trimmed.strip_suffix(['G', 'g']) {
        (p, 1u64 << 30)
    } else if let Some(p) = trimmed.strip_suffix(['T', 't']) {
        (p, 1u64 << 40)
    } else {
        (trimmed, 1)
    };
    n.parse::<u64>()
        .ok()
        .and_then(|v| v.checked_mul(mul))
        .ok_or_else(|| format!("bad size {s}"))
}

fn hostname() -> std::io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn random_id() -> Result<[u8; 16], std::io::Error> {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

type Res = Result<(), Box<dyn std::error::Error>>;

fn run(cli: Cli) -> Res {
    let api = Client::new(&cli.socket);
    match cli.cmd {
        Cmd::S3(c) => s3::run(&api, c)?,
        Cmd::Cluster(ClusterCmd::Create {
            name,
            data,
            id,
            no_auth,
        }) => {
            if !no_auth && tesserad::key::load(&cli.state_dir)?.is_none() {
                tesserad::key::install(&cli.state_dir, &tesserad::key::generate()?)?;
            }
            let (&primary, extra) = data.split_first().ok_or("--data is required")?;
            let mut c = ClusterConfig::new(&name, random_id()?);
            let is_mgr = c.cluster.level >= 10;
            c.add_node_with_addrs(
                Some(id),
                &hostname()?,
                primary,
                extra.to_vec(),
                true,
                is_mgr,
            )?;
            let epoch = api.bootstrap(&c)?;
            println!("created cluster {name} id {}, epoch {epoch}", c.cluster.id);
        }
        Cmd::Cluster(ClusterCmd::Key) => {
            let k = tesserad::key::load(&cli.state_dir)?.ok_or("this node has no cluster key")?;
            println!("{}", tesserad::key::format(&k));
        }
        Cmd::Cluster(ClusterCmd::JoinKey { key }) => {
            let k = tesserad::key::parse(&key)?;
            tesserad::key::install(&cli.state_dir, &k)?;
            println!("cluster key installed");
        }
        Cmd::Cluster(ClusterCmd::Show) => {
            print!("{}", api.require()?.to_toml()?);
        }
        Cmd::Cluster(ClusterCmd::Status) => {
            let s = api.status()?;
            let role = [
                "follower",
                "pre-candidate",
                "candidate",
                "leader",
                "not joined",
            ]
            .get(s.role as usize)
            .copied()
            .unwrap_or("?");
            println!(
                "node {} {role} term {} leader {} commit {} applied {} epoch {} voters {:?}",
                s.node, s.term, s.leader, s.commit, s.applied, s.epoch, s.voters
            );
        }
        Cmd::Cluster(ClusterCmd::Set {
            lease_ms,
            failure_ms,
            ping_ms,
            peer_timeout_ms,
            auto_policy_secs,
            auto_repack,
            auto_trim,
            file_heat_period_mins,
            file_heat_loss_pct,
            auto_nsd_start,
            auto_remount,
        }) => {
            let (_, c) = api.update(|c| {
                if let Some(v) = lease_ms {
                    c.params.lease_ms = v;
                }
                if let Some(v) = failure_ms {
                    c.params.failure_ms = v;
                }
                if let Some(v) = ping_ms {
                    c.params.ping_ms = v;
                }
                if let Some(v) = peer_timeout_ms {
                    c.params.peer_timeout_ms = v;
                }
                if let Some(v) = auto_policy_secs {
                    c.params.auto_policy_secs = v;
                }
                if let Some(v) = &auto_repack {
                    c.params.auto_repack = v.trim().to_owned();
                }
                if let Some(v) = &auto_trim {
                    c.params.auto_trim = v.trim().to_owned();
                }
                if let Some(v) = file_heat_period_mins {
                    c.params.file_heat_period_mins = v;
                }
                if let Some(v) = file_heat_loss_pct {
                    c.params.file_heat_loss_pct = v;
                }
                if let Some(v) = auto_nsd_start {
                    c.params.auto_nsd_start = v;
                }
                if let Some(v) = auto_remount {
                    c.params.auto_remount = v;
                }
                c.validate()?;
                Ok(())
            })?;
            let p = &c.params;
            println!(
                "lease_ms {} failure_ms {} ping_ms {} peer_timeout_ms {} auto_policy_secs {} auto_repack {:?} auto_trim {:?} file_heat_period_mins {} file_heat_loss_pct {} auto_nsd_start {} auto_remount {}, epoch {}",
                p.lease_ms,
                p.failure_ms,
                p.ping_ms,
                p.peer_timeout_ms,
                p.auto_policy_secs,
                p.auto_repack,
                p.auto_trim,
                p.file_heat_period_mins,
                p.file_heat_loss_pct,
                p.auto_nsd_start,
                p.auto_remount,
                c.cluster.epoch
            );
        }
        Cmd::Node(NodeCmd::Add {
            name,
            data,
            id,
            quorum,
            manager,
        }) => {
            let (&primary, extra) = data.split_first().ok_or("--data is required")?;
            let (id, c) = api.update(|c| {
                Ok(c.add_node_with_addrs(id, &name, primary, extra.to_vec(), quorum, manager)?)
            })?;
            println!(
                "added node {id} {name} {primary}, epoch {}",
                c.cluster.epoch
            );
        }
        Cmd::Node(NodeCmd::Set {
            node,
            manager,
            no_manager,
        }) => {
            if !manager && !no_manager {
                return Err("give --manager or --no-manager".into());
            }
            let want = manager && !no_manager;
            let (id, c) = api.update(|c| Ok(c.set_node_manager(&node, want)?))?;
            println!(
                "node {id} manager={}, epoch {}",
                if want { "yes" } else { "no" },
                c.cluster.epoch
            );
        }
        Cmd::Node(NodeCmd::Remove { id }) => {
            let (_, c) = api.update(|c| Ok(c.remove_node(id)?))?;
            println!("removed node {id}, epoch {}", c.cluster.epoch);
        }
        Cmd::Node(NodeCmd::List) => {
            let c = api.require()?;
            println!(
                "{:>4}  {:<20} {:<6} {:<5} {:>4}  {:<21} MANAGER",
                "ID", "NAME", "QUORUM", "STATE", "INC", "DATA"
            );
            for n in &c.nodes {
                println!(
                    "{:>4}  {:<20} {:<6} {:<5} {:>4}  {:<21} {}",
                    n.id,
                    n.name,
                    if n.quorum { "yes" } else { "" },
                    if n.down { "down" } else { "up" },
                    n.incarnation,
                    n.data,
                    if n.manager { "yes" } else { "" }
                );
            }
        }
        Cmd::Nsd(NsdCmd::Create {
            name,
            device,
            fg,
            force,
            server,
        }) => {
            let c = api.require()?;
            let host = match server {
                Some(s) => s,
                None => hostname()?,
            };
            let me = c
                .node_by_name(&host)
                .ok_or_else(|| format!("{host} is not a cluster node"))?
                .id;
            if c.nsds.iter().any(|d| d.name == name) {
                return Err(format!("NSD {name} exists").into());
            }
            let id = random_id()?;
            if host == hostname()? {
                disk::label(&device, c.cluster_id()?, id, force)?;
            } else {
                api.label_disk(
                    me,
                    &device.display().to_string(),
                    c.cluster_id()?,
                    id,
                    force,
                )?;
            }
            let d = NsdConfig {
                full_repair: false,
                state: NsdState::Up,
                down_reason: tesserad::config::NsdDownReason::None,
                name: name.clone(),
                id: hex(&id),
                server: host,
                device: device.display().to_string(),
                fg: fg.unwrap_or(me),
            };
            api.update(|c| Ok(c.add_nsd(d.clone())?))?;
            println!("created NSD {name} id {} on {}", hex(&id), device.display());
        }
        Cmd::Nsd(NsdCmd::List) => {
            let c = api.require()?;
            println!(
                "{:<12} {:<20} {:>3}  {:<10} {:<32} DEVICE",
                "NAME", "SERVER", "FG", "STATE", "ID"
            );
            for d in &c.nsds {
                println!(
                    "{:<12} {:<20} {:>3}  {:<10} {:<32} {}",
                    d.name,
                    d.server,
                    d.fg,
                    format!("{:?}", d.state).to_lowercase(),
                    d.id,
                    d.device
                );
            }
        }
        Cmd::Nsd(NsdCmd::Delete { name }) => {
            let (removed, c) = api.update(|c| Ok(c.delete_nsd(&name)?))?;
            // Wait briefly for the local module (if this node served the NSD)
            // to apply the new view_epoch and release its block device handle
            // so callers can reclaim or destroy the device immediately.
            let target_ve = c.view_epoch();
            if let Ok(m) = Module::open()
                && let Ok(st) = m.status()
                && c.nodes
                    .iter()
                    .any(|n| n.id == st.local && n.name == removed.server)
            {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while std::time::Instant::now() < deadline {
                    if m.status().is_ok_and(|cur| cur.epoch >= target_ve) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            println!(
                "deleted NSD {name} ({} on {}), epoch {}",
                removed.device, removed.server, c.cluster.epoch
            );
        }
        Cmd::Nsd(NsdCmd::Stop { name }) => {
            let (_, c) = api.update(|c| {
                let level = c.cluster.level;
                let d = c
                    .nsds
                    .iter_mut()
                    .find(|d| d.name == name)
                    .ok_or("no such NSD")?;
                d.state = NsdState::Down;
                if level >= tesserad::config::VIEW_EPOCH_LEVEL {
                    d.down_reason = tesserad::config::NsdDownReason::Admin;
                }
                c.validate()?;
                Ok(())
            })?;
            println!("NSD {name} is down, epoch {}", c.cluster.epoch);
        }
        Cmd::Fs(FsCmd::SetReadReplica { name, policy }) => {
            let (_, c) = api.update(|c| {
                let f = c
                    .filesystems
                    .iter_mut()
                    .find(|f| f.name == name)
                    .ok_or("no such file system")?;
                f.read_replica = if policy == "first" {
                    tesserad::config::ReadReplica::First
                } else {
                    tesserad::config::ReadReplica::Local
                };
                Ok(())
            })?;
            println!("{name} reads the {policy} copy, epoch {}", c.cluster.epoch);
        }
        Cmd::Fs(FsCmd::SetWriteCache { name, size }) => {
            let bytes = parse_size(&size)?;
            let max = u64::from(tess_proto::ctl::MAX_WRITE_CACHE);
            if bytes > max || !bytes.is_multiple_of(4096) {
                return Err(format!(
                    "the write cache threshold is 0 to {}K in steps of 4K",
                    max / 1024
                )
                .into());
            }
            let (_, c) = api.update(|c| {
                if bytes > 0 && c.cluster.level < 2 {
                    return Err("the write cache needs feature level 2: tess upgrade commit".into());
                }
                let f = c
                    .filesystems
                    .iter_mut()
                    .find(|f| f.name == name)
                    .ok_or("no such file system")?;
                f.write_cache = bytes as u32;
                Ok(())
            })?;
            println!(
                "{name} logs synchronous writes of at most {} KiB per block, epoch {}",
                bytes / 1024,
                c.cluster.epoch
            );
        }
        Cmd::Fs(FsCmd::SetCopies {
            name,
            copies,
            no_wait,
            meta,
        }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let max = match (meta, f.max_copies, f.max_meta_copies) {
                (false, 0, _) | (true, _, 0) => 3,
                (false, m, _) | (true, _, m) => m,
            };
            if copies == 0 || copies > max {
                return Err(format!(
                    "{name} takes 1 to {max} copies (its maximum, fixed at create)"
                )
                .into());
            }
            if meta {
                let (_, c) = api.update(|c| {
                    let f = c
                        .filesystems
                        .iter_mut()
                        .find(|f| f.name == name)
                        .ok_or("no such file system")?;
                    f.meta_copies = copies;
                    Ok(())
                })?;
                println!(
                    "new metadata blocks of {name} get {copies} copies, epoch {}",
                    c.cluster.epoch
                );
                wait_epoch(&api, &c)?;
                let id = job_submit(&api, &name, tess_proto::ctl::job_kind::REPLICATE_META, 0)?;
                println!("metadata replication of {name} to {copies} copies: job {id}");
                if !no_wait {
                    job_wait(&api, id)?;
                }
                return Ok(());
            }
            let (_, c) = api.update(|c| {
                let f = c
                    .filesystems
                    .iter_mut()
                    .find(|f| f.name == name)
                    .ok_or("no such file system")?;
                f.data_copies = copies;
                Ok(())
            })?;
            println!(
                "new files of {name} get {copies} copies, epoch {}",
                c.cluster.epoch
            );
            wait_epoch(&api, &c)?;
            let id = job_submit(
                &api,
                &name,
                tess_proto::ctl::job_kind::REPLICATE,
                u32::from(copies),
            )?;
            println!("replication of {name} to {copies} copies: job {id}");
            if !no_wait {
                job_wait(&api, id)?;
            }
        }
        Cmd::Nsd(NsdCmd::Start { name }) => {
            let cur = api.require()?;
            if cur.cluster.level >= tesserad::config::VIEW_EPOCH_LEVEL {
                let prev_job_id = cur.jobs.iter().map(|j| j.id).max().unwrap_or(0);
                let (op_id, c) = api.update(|c| Ok(c.op_submit_nsd_start(&name)?))?;
                println!(
                    "NSD {name} start submitted (op {op_id}), epoch {}",
                    c.cluster.epoch
                );
                op_wait(&api, op_id)?;
                let final_c = api.require()?;
                for j in final_c.jobs.iter().filter(|j| {
                    j.id > prev_job_id
                        && j.kind == tess_proto::ctl::job_kind::REPAIR
                        && j.state == tesserad::config::JobState::Done
                }) {
                    let matches_nsd = final_c
                        .filesystems
                        .iter()
                        .find(|f| f.name == j.fs)
                        .is_some_and(|f| f.live_nsds().contains(&name.as_str()));
                    if matches_nsd {
                        println!(
                            "job {}: {:?}, {} chunks, {} inodes, {} blocks moved",
                            j.id, j.state, j.chunks_done, j.inodes, j.moved
                        );
                        println!("repaired {name} in {}", j.fs);
                    }
                }
                println!("NSD {name} is up, epoch {}", final_c.cluster.epoch);
            } else {
                // Written from now on, read only after the repair.
                let (_, c) = api.update(|c| {
                    let d = c
                        .nsds
                        .iter_mut()
                        .find(|d| d.name == name)
                        .ok_or("no such NSD")?;
                    if d.state == NsdState::Up {
                        return Err("NSD is up".into());
                    }
                    d.state = NsdState::Recovering;
                    d.down_reason = tesserad::config::NsdDownReason::None;
                    Ok(())
                })?;
                println!("NSD {name} is recovering, epoch {}", c.cluster.epoch);
                // The repair begins in the view with the new state (§12.7).
                wait_local_epoch(&api, &c)?;
                repair_nsd(&api, &c, &name)?;
            }
        }
        Cmd::Fs(FsCmd::Create {
            name,
            nsds,
            pools,
            default_pool,
            fast_tier,
            slots,
            journal_mib,
            max_inodes,
            token_server,
            force,
            size,
            quota,
            copies,
            max_copies,
            meta_copies,
            max_meta_copies,
            log_copies,
            inode_size,
            block_size,
            data_csum,
        }) => {
            if !matches!(inode_size, 1024 | 2048) {
                return Err("--inode-size must be 1024 or 2048".into());
            }
            let data_block_shift: u8 = match block_size {
                None => 0,
                Some(b) => {
                    if !b.is_power_of_two() || !(65_536..=(16 << 20)).contains(&b) {
                        return Err(
                            "--block-size must be a power of two between 64K and 16M".into()
                        );
                    }
                    b.trailing_zeros() as u8
                }
            };
            let target_ino_regions = match max_inodes {
                Some(cnt) => {
                    if cnt == 0 || cnt > (1u64 << 36) {
                        return Err("--max-inodes must be between 1 and 64G (2^36)".into());
                    }
                    u32::try_from(cnt.div_ceil(65_536))
                        .map_err(|_| "--max-inodes out of range")?
                        .max(16)
                }
                None => 0,
            };
            let c = api.require()?;
            if !(1..=3).contains(&copies) || !(copies..=3).contains(&max_copies) {
                return Err("--copies and --max-copies: 1 to 3, copies at most the maximum".into());
            }
            if !(1..=3).contains(&meta_copies) || !(meta_copies..=3).contains(&max_meta_copies) {
                return Err(
                    "--meta-copies and --max-meta-copies: 1 to 3, copies at most the maximum"
                        .into(),
                );
            }
            // Each metadata copy on a metadata disk of another failure
            // group: mkfs needs as many.
            let meta_fgs: std::collections::BTreeSet<u32> = nsds
                .iter()
                .filter(|d| !d.contains(":dataOnly") && !d.contains('@'))
                .filter_map(|d| c.nsd(spec_nsd(d)).ok().map(|x| x.fg))
                .collect();
            if usize::from(meta_copies) > meta_fgs.len() {
                return Err(format!(
                    "--meta-copies {meta_copies} needs metadata disks in {meta_copies} failure groups ({} here)",
                    meta_fgs.len()
                )
                .into());
            }
            let effective_log_copies = if log_copies == 0 {
                meta_fgs.len().clamp(1, 2) as u8
            } else {
                if !(1..=3).contains(&log_copies) {
                    return Err("--log-copies must be 1 to 3".into());
                }
                if usize::from(log_copies) > meta_fgs.len() {
                    return Err(format!(
                        "--log-copies {log_copies} needs metadata disks in {log_copies} failure groups ({} here)",
                        meta_fgs.len()
                    )
                    .into());
                }
                log_copies
            };
            // Each copy on a disk of another failure group.
            let fgs: std::collections::BTreeSet<u32> = nsds
                .iter()
                .filter_map(|d| c.nsd(spec_nsd(d)).ok().map(|x| x.fg))
                .collect();
            if usize::from(copies) > fgs.len() {
                eprintln!(
                    "warning: {copies} copies but {} failure groups: blocks get at most {}",
                    fgs.len(),
                    fgs.len()
                );
            }
            let ts = match token_server {
                Some(t) => t,
                None => c
                    .nodes
                    .iter()
                    .find(|n| !n.down && n.manager)
                    .or_else(|| c.nodes.iter().find(|n| !n.down && n.quorum))
                    .or_else(|| c.nodes.first())
                    .map(|n| n.name.clone())
                    .ok_or("the cluster has no nodes")?,
            };
            let f = FsConfig {
                read_replica: tesserad::config::ReadReplica::Local,
                write_cache: if c.cluster.level >= 2 { 65536 } else { 0 },
                name: name.clone(),
                id: hex(&random_id()?),
                log_slots: slots,
                token_server: ts,
                disks: nsds.clone(),
                pools,
                default_pool,
                fast_tier_pool: fast_tier,
                policy_wake: 0,
                policy: String::new(),
                removed: Vec::new(),
                data_copies: copies,
                max_copies,
                meta_copies,
                max_meta_copies,
                log_copies: effective_log_copies,
                slots: Vec::new(),
            };
            // Validate before touching any disk. The local module reaches
            // remote disks through their servers, which must already
            // serve them (tesserad pushes SET_NSDS).
            let mut next = c.clone();
            next.add_fs(f.clone())?;
            let me = next
                .node_by_name(&hostname()?)
                .ok_or("this host is not a cluster node")?
                .id;
            let prep = next.mount_prepare(&f, me)?;
            let mut disks = Vec::new();
            let specs = f.specs();
            for d in &prep.disks {
                let s = specs.get(d.index as usize - 1).ok_or("bad disk list")?;
                disks.push(CtlMkfsDisk {
                    disk: d.clone(),
                    fg: c.nsd(s.nsd)?.fg,
                    pool: f.pool_id(s.pool).ok_or("unknown pool")?,
                    usage: s.usage,
                });
            }
            let req = Mkfs {
                fs_name: prep.fs_name.clone(),
                fs_id: prep.fs_id,
                local: me,
                cluster_id: c.cluster_id()?,
                hash_salt: random_id()?,
                log_slots: slots,
                journal_bytes: journal_mib << 20,
                now_ns: now_ns(),
                data_copies: copies,
                max_data_copies: max_copies,
                meta_copies,
                max_meta_copies,
                log_copies: effective_log_copies,
                disks,
                force,
                pools: f
                    .pool_names()
                    .iter()
                    .map(|p| tess_proto::wire::Bytes(p.as_bytes().to_vec()))
                    .collect(),
                default_pool: f
                    .pool_id(f.default_pool.as_deref().unwrap_or("system"))
                    .ok_or("unknown default pool")?,
                fast_tier_pool: f
                    .fast_tier_pool
                    .as_deref()
                    .map(|ft| f.pool_id(ft).ok_or("unknown fast-tier pool"))
                    .transpose()?,
                max_disk_bytes: size.unwrap_or(0),
                quota,
                n_ino_regions: target_ino_regions.min(256),
                inode_size,
                data_block_shift,
                data_csum,
            };
            Module::open()?.mkfs(&req)?;
            let (_, c) = api.update(|c| Ok(c.add_fs(f.clone())?))?;
            if target_ino_regions > 256 {
                wait_epoch(&api, &c)?;
                prepare(&api, &name)?;
                Module::open()?.set_max_inodes(&tess_proto::ctl::SetMaxInodes {
                    fs_name: tess_proto::wire::Bytes(name.clone().into_bytes()),
                    target_regions: target_ino_regions,
                })?;
            }
            println!(
                "created file system {name} id {} on {} disks",
                f.id,
                nsds.len()
            );
        }
        Cmd::Fs(FsCmd::Fsck { name, repair }) => {
            let c = api.require()?;
            c.filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let r = Module::open()?.fsck(&tess_proto::ctl::Fsck {
                fs_name: tess_proto::wire::Bytes(name.into_bytes()),
                repair,
            })?;
            for p in &r.problems {
                println!("{}", String::from_utf8_lossy(&p.0));
            }
            if r.n_problems > r.problems.len() as u64 {
                println!("... {} more", r.n_problems - r.problems.len() as u64);
            }
            println!(
                "{} inodes, {} directories, {} blocks: {} problems, {} repaired, {} orphans",
                r.inodes, r.dirs, r.blocks, r.n_problems, r.repaired, r.orphans
            );
            if r.n_problems > 0 && !repair {
                std::process::exit(1);
            }
        }
        Cmd::Metrics => {
            let cfg = api.get().ok().flatten();
            print!(
                "{}",
                tesserad::metrics::render(&Module::open()?.metrics()?, cfg.as_ref())
            );
        }
        Cmd::Pool(PoolCmd::List { fs, mount }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == fs)
                .ok_or("no such file system")?;
            let specs = f.specs();
            let dflt = f.default_pool.as_deref().unwrap_or("system");
            let ft = f.fast_tier_pool.as_deref();
            for (i, p) in f.pool_names().iter().enumerate() {
                let disks: Vec<String> = specs
                    .iter()
                    .filter(|s| s.pool == *p)
                    .map(|s| s.nsd.to_string())
                    .collect();
                let space = match &mount {
                    Some(m) => {
                        let r = Module::open()?.pool(&tess_proto::ctl::PoolReq {
                            path: tess_proto::wire::Bytes(
                                m.as_os_str().as_encoded_bytes().to_vec(),
                            ),
                            op: tess_proto::ctl::pool_op::STAT,
                            pool: i as u16,
                            ino: 0,
                            generation: 0,
                            fast_blocks: 0,
                            set_fast: false,
                        })?;
                        format!(
                            "  {} free of {}",
                            human(r.free * r.block_size),
                            human(r.blocks * r.block_size)
                        )
                    }
                    None => String::new(),
                };
                let tag = match (*p == dflt, ft == Some(*p)) {
                    (true, true) => " (default, fast-tier)",
                    (true, false) => " (default)",
                    (false, true) => " (fast-tier)",
                    (false, false) => "",
                };
                println!("{i:>2} {p:<16}{tag}{space}  disks {}", disks.join(" "));
            }
        }
        Cmd::File(FileCmd::Pool { path }) => {
            let r = pool_req(&path, tess_proto::ctl::pool_op::GET, 0)?;
            let (_, f) = fs_of(&api, &path)?;
            let mut extra = String::new();
            if r.fast_blocks > 0 {
                extra.push_str(&format!(
                    " fast-range {}",
                    human(u64::from(r.fast_blocks).saturating_mul(r.block_size))
                ));
            }
            if r.ill_placed {
                extra.push_str(" ill-placed");
            }
            if r.heat > 0 {
                extra.push_str(&format!(" heat {:.2}", f64::from(r.heat) / 65536.0));
            }
            println!(
                "{} pool {} ({} free of {}){extra}",
                path.display(),
                f.pool_names()
                    .get(usize::from(r.pool))
                    .copied()
                    .unwrap_or("?"),
                human(r.free * r.block_size),
                human(r.blocks * r.block_size)
            );
        }
        Cmd::File(FileCmd::Copies { path }) => {
            let r = pool_req(&path, tess_proto::ctl::pool_op::GET, 0)?;
            println!("{} copies {}", path.display(), r.copies);
        }
        Cmd::File(FileCmd::SetCopies { path, copies }) => {
            let r = pool_req(&path, tess_proto::ctl::pool_op::COPIES, u16::from(copies))?;
            println!(
                "{}: {} copies, {} block copies made",
                path.display(),
                r.copies,
                r.moved
            );
        }
        Cmd::File(FileCmd::SetFastRange { path, size }) => {
            let (_, f) = fs_of(&api, &path)?;
            if size > 0 && f.fast_tier_pool.is_none() {
                return Err(
                    format!("file system {} has no fast-tier pool (--fast-tier)", f.name).into(),
                );
            }
            let st = pool_req(&path, tess_proto::ctl::pool_op::GET, 0)?;
            let bs = st.block_size.max(4096);
            let fast_blocks = if size == 0 {
                0
            } else {
                u32::try_from(size.div_ceil(bs)).unwrap_or(u32::MAX)
            };
            let abs = std::fs::canonicalize(&path)?;
            let r = Module::open()?.pool(&tess_proto::ctl::PoolReq {
                path: tess_proto::wire::Bytes(abs.as_os_str().as_encoded_bytes().to_vec()),
                op: tess_proto::ctl::pool_op::FAST_RANGE,
                pool: 0,
                ino: 0,
                generation: 0,
                fast_blocks,
                set_fast: true,
            })?;
            println!(
                "{}: fast-range {}, {} blocks moved{}",
                path.display(),
                human(u64::from(r.fast_blocks).saturating_mul(r.block_size)),
                r.moved,
                if r.ill_placed { " (ill-placed)" } else { "" }
            );
        }
        Cmd::File(FileCmd::Migrate { path, pool }) => {
            let (_, f) = fs_of(&api, &path)?;
            let id = f.pool_id(&pool).ok_or("no such pool")?;
            let r = pool_req(&path, tess_proto::ctl::pool_op::MIGRATE, id)?;
            println!("{}: {} blocks moved to {pool}", path.display(), r.moved);
        }
        Cmd::Policy(PolicyCmd::Set { fs, file }) => {
            let text = if file.as_os_str() == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                std::fs::read_to_string(&file)?
            };
            if let Err(e) = tess_core::policy::parse(text.as_bytes()) {
                return Err(format!("{}: byte {}: {}", file.display(), e.at, e.msg).into());
            }
            let (_, c) = api.update(|c| {
                let f = c
                    .filesystems
                    .iter_mut()
                    .find(|f| f.name == fs)
                    .ok_or("no such file system")?;
                f.policy = text.clone();
                c.validate()?;
                Ok(())
            })?;
            println!("policy of {fs} installed, epoch {}", c.cluster.epoch);
        }
        Cmd::Policy(PolicyCmd::Show { fs }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == fs)
                .ok_or("no such file system")?;
            print!("{}", f.policy);
        }
        Cmd::Policy(PolicyCmd::Run {
            fs,
            dir,
            dry_run,
            workers,
            no_wait,
        }) => {
            if let Some(dir) = dir {
                let (mount_root, f) = fs_of(&api, &dir)?;
                if f.name != fs {
                    return Err(format!(
                        "{} is on file system {}, not {fs}",
                        dir.display(),
                        f.name
                    )
                    .into());
                }
                if !dry_run
                    && let Ok(st) = api.status()
                    && let Ok(c) = api.require()
                    && let Some(coord) = c.policy_coordinator(&fs)
                    && st.node != 0
                    && st.node != coord
                {
                    let cname = c
                        .nodes
                        .iter()
                        .find(|n| n.id == coord)
                        .map_or("coordinator", |n| n.name.as_str());
                    eprintln!(
                        "note: running locally on node {}; omit <dir> ('tess policy run {fs}') to dispatch to coordinator {cname}",
                        st.node
                    );
                }
                let canon_root = std::fs::canonicalize(&mount_root)?;
                let canon_dir = std::fs::canonicalize(&dir)?;
                tesserad::policy_run::run_policy(&tesserad::policy_run::RunOptions {
                    fs: &f,
                    mount_root: &canon_root,
                    dir: &canon_dir,
                    dry_run,
                    threshold_only: false,
                    workers: workers.unwrap_or_else(tesserad::policy_run::default_workers),
                    verbose: true,
                    cancel: None,
                    progress: None,
                })?;
            } else {
                if dry_run {
                    return Err("--dry-run requires a local mount <dir>".into());
                }
                let c = api.require()?;
                if !c.filesystems.iter().any(|f| f.name == fs) {
                    return Err("no such file system".into());
                }
                if c.policy_coordinator(&fs).is_none() {
                    return Err(format!("{fs} is not mounted read-write on any active node").into());
                }
                let arg = u32::try_from(workers.unwrap_or(0).min(16)).unwrap_or(0);
                let id = job_submit(&api, &fs, tess_proto::ctl::job_kind::POLICY, arg)?;
                println!("job {id}");
                if !no_wait {
                    job_wait(&api, id)?;
                }
            }
        }
        Cmd::Rm {
            recursive,
            force,
            jobs,
            verbose,
            paths,
        } => {
            tesserad::policy_run::parallel_remove_paths(
                &paths,
                recursive,
                force,
                jobs.unwrap_or(16),
                verbose,
            )?;
        }
        Cmd::Quota(q) => {
            let (fs, op, kind, id, limits) = match q {
                QuotaCmd::Set {
                    fs,
                    user,
                    group,
                    fileset,
                    bytes,
                    soft_bytes,
                    inodes,
                    soft_inodes,
                } => {
                    let (kind, id) = match (user, group, fileset) {
                        (Some(u), None, None) => (0, u),
                        (None, Some(g), None) => (1, g),
                        (None, None, Some(f)) => (2, f),
                        _ => return Err("give --user, --group or --fileset".into()),
                    };
                    let l = tess_proto::ctl::QuotaLimits {
                        hard_bytes: bytes,
                        soft_bytes,
                        hard_inodes: inodes,
                        soft_inodes,
                    };
                    (fs, 0, kind, id, l)
                }
                QuotaCmd::Report {
                    fs,
                    groups,
                    filesets,
                } => (
                    fs,
                    2,
                    if filesets { 2 } else { u8::from(groups) },
                    0,
                    Default::default(),
                ),
            };
            let r = Module::open()?
                .quota(&tess_proto::ctl::Quota {
                    fs_name: tess_proto::wire::Bytes(fs.clone().into_bytes()),
                    op,
                    kind,
                    id,
                    limits,
                })
                .map_err(|e| -> Box<dyn std::error::Error> {
                    // EINVAL: the file system has no quotas (§16.3).
                    if tesserad::genl::refused(e.as_ref()) == Some(-22) {
                        format!(
                            "quotas are off on {fs}: it was made without --quota \
                             (tess-tools quota on, unmounted on every node, turns them on)"
                        )
                        .into()
                    } else {
                        e
                    }
                })?;
            println!(
                "{:>8} {:>14} {:>14} {:>14} {:>10} {:>10} {:>10}",
                match kind {
                    0 => "UID",
                    1 => "GID",
                    _ => "FILESET",
                },
                "BYTES",
                "SOFT",
                "HARD",
                "INODES",
                "ISOFT",
                "IHARD"
            );
            for e in r.entries {
                println!(
                    "{:>8} {:>14} {:>14} {:>14} {:>10} {:>10} {:>10}",
                    e.id,
                    e.used_bytes,
                    e.limits.soft_bytes,
                    e.limits.hard_bytes,
                    e.used_inodes,
                    e.limits.soft_inodes,
                    e.limits.hard_inodes
                );
            }
        }
        Cmd::Fs(FsCmd::Restripe {
            name,
            no_wait,
            replicate,
        }) => {
            let (kind, what) = if replicate {
                (tess_proto::ctl::job_kind::REPLICATE, "replication")
            } else {
                (tess_proto::ctl::job_kind::RESTRIPE, "restripe")
            };
            let id = job_submit(&api, &name, kind, 0)?;
            println!("{what} of {name}: job {id}");
            if !no_wait {
                job_wait(&api, id)?;
            }
        }
        Cmd::Fs(FsCmd::Migrate { name, to, no_wait }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let pool = f.pool_id(&to).ok_or("no such pool")?;
            let id = job_submit(
                &api,
                &name,
                tess_proto::ctl::job_kind::MIGRATE,
                u32::from(pool),
            )?;
            println!("migration of {name} to {to}: job {id}");
            if !no_wait {
                job_wait(&api, id)?;
            }
        }
        Cmd::Fs(FsCmd::Trim { name, pool, wait }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let arg = match pool.as_deref() {
                Some(p) => u32::from(f.pool_id(p).ok_or("no such pool")?) + 1,
                None => 0,
            };
            let id = job_submit(&api, &name, tess_proto::ctl::job_kind::TRIM, arg)?;
            if wait {
                println!("trim of {name}: job {id}");
                job_wait(&api, id)?;
            } else {
                println!(
                    "trim of {name}: job {id} (run 'tess job show {id}' or 'tess job wait {id}' to track progress)"
                );
            }
        }
        Cmd::Fs(FsCmd::RemoveDisk { name, disk, force }) => {
            use tess_format::desc::DiskStatus;
            let c = api.require()?;
            if c.cluster.level >= tesserad::config::VIEW_EPOCH_LEVEL {
                let (op_id, c) =
                    api.update(|c| Ok(c.op_submit_remove_disk(&name, &disk, force)?))?;
                println!(
                    "removing {disk} from {name} (op {op_id}), epoch {}",
                    c.cluster.epoch
                );
                op_wait(&api, op_id)?;
                let final_c = api.require()?;
                println!(
                    "removed {disk} from {name}, epoch {}",
                    final_c.cluster.epoch
                );
            } else {
                let down = c.nsd(&disk).is_ok_and(|d| d.state != NsdState::Up);
                if down && !force {
                    return Err(format!(
                        "{disk} is not up: start it (tess nsd start), or remove it with --force to make its blocks again from their other copies (blocks with none are lost)"
                    )
                    .into());
                }
                if force && !down {
                    return Err(format!("{disk} is up: --force is for a disk that is down for good (tess nsd stop it first)").into());
                }
                let f = c
                    .filesystems
                    .iter()
                    .find(|f| f.name == name)
                    .ok_or("no such file system")?;
                let index = f
                    .nsds()
                    .iter()
                    .enumerate()
                    .find(|(i, n)| **n == disk.as_str() && !f.is_removed(i + 1))
                    .map(|(i, _)| i as u32 + 1)
                    .ok_or_else(|| format!("{disk} is not a disk of {name}"))?;
                let m = Module::open()?;
                let state = |st: DiskStatus| {
                    m.disk_state(&tess_proto::ctl::DiskState {
                        fs_name: tess_proto::wire::Bytes(name.clone().into_bytes()),
                        index,
                        status: st as u8,
                    })
                    .map_err(|e| format!("disk {index}: {e} (is {name} mounted here?)"))
                };
                let used = state(DiskStatus::Emptying)?.used_blocks;
                println!("disk {index} ({disk}) emptying: {used} blocks to move");
                if used > 0 {
                    let id = job_submit(&api, &name, tess_proto::ctl::job_kind::EMPTY_DISK, index)?;
                    println!("job {id}");
                    job_wait(&api, id)?;
                }
                state(DiskStatus::Removed)?;
                let (_, c) = api.update(|c| {
                    let f = c
                        .filesystems
                        .iter_mut()
                        .find(|f| f.name == name)
                        .ok_or("no such file system")?;
                    if !f.removed.contains(&index) {
                        f.removed.push(index);
                    }
                    Ok(())
                })?;
                println!("removed {disk} from {name}, epoch {}", c.cluster.epoch);
            }
        }
        Cmd::Job(JobCmdCli::List) => {
            let c = api.require()?;
            println!(
                "{:>4}  {:<12} {:<14} {:<10} {:<15} {:<26}  ERROR",
                "ID", "FS", "KIND", "STATE", "PROGRESS", "WORK"
            );
            for j in &c.jobs {
                println!(
                    "{:>4}  {:<12} {:<14} {:<10} {:<15} {:<26}  {}",
                    j.id,
                    j.fs,
                    job_kind_name(j.kind),
                    format!("{:?}", j.state).to_lowercase(),
                    job_progress_str(j),
                    job_work_str(j),
                    j.error
                );
            }
        }
        Cmd::Job(JobCmdCli::Show { id }) => {
            let c = api.require()?;
            let j = c
                .jobs
                .iter()
                .find(|j| j.id == id)
                .ok_or_else(|| format!("no job {id}"))?;
            println!("job {} ({} on {})", j.id, job_kind_name(j.kind), j.fs);
            println!("  state:    {}", format!("{:?}", j.state).to_lowercase());
            println!("  progress: {}", job_progress_str(j));
            println!("  work:     {}", job_work_str(j));
            if !j.claims.is_empty() {
                let unit = if j.kind == tess_proto::ctl::job_kind::TRIM {
                    "regions"
                } else {
                    "inodes"
                };
                println!("  active claims ({}):", j.claims.len());
                for cl in &j.claims {
                    println!("    node {}: {}..{} ({unit})", cl.node, cl.from, cl.to);
                }
            }
            if !j.error.is_empty() {
                println!("  error:    {}", j.error);
            }
        }
        Cmd::Job(JobCmdCli::Wait { id }) => job_wait(&api, id)?,
        Cmd::Snapshot(c) => {
            use tess_proto::ctl::snap_op;
            let (mount, op, name, fileset) = match c {
                SnapCmd::Create {
                    mount,
                    name,
                    fileset,
                } => (mount, snap_op::CREATE, name, fileset.unwrap_or_default()),
                SnapCmd::Delete { mount, name } => (mount, snap_op::DELETE, name, String::new()),
                SnapCmd::List { mount } => (mount, snap_op::LIST, String::new(), String::new()),
            };
            // Feature level 7: fileset snapshots, more than 16, ids from
            // 2^15 on (§18.4).
            let ext = op == snap_op::CREATE && level7(&api, !fileset.is_empty(), "--fileset")?;
            let abs = std::fs::canonicalize(&mount)?;
            let r = Module::open()?.snapshot(&tess_proto::ctl::SnapReq {
                path: tess_proto::wire::Bytes(abs.as_os_str().as_encoded_bytes().to_vec()),
                op,
                name: tess_proto::wire::Bytes(name.clone().into_bytes()),
                fileset: tess_proto::wire::Bytes(fileset.clone().into_bytes()),
                ext,
            })?;
            match op {
                snap_op::CREATE if fileset.is_empty() => println!("created snapshot {name}"),
                snap_op::CREATE => println!("created snapshot {name} of fileset {fileset}"),
                snap_op::DELETE => println!("deleted snapshot {name}"),
                _ => {}
            }
            println!(
                "{:>4}  {:<20} {:<16} {:<10} {:>12}",
                "ID", "NAME", "FILESET", "STATE", "OWN BLOCKS"
            );
            for s in r.snaps {
                println!(
                    "{:>4}  {:<20} {:<16} {:<10} {:>12}",
                    s.id,
                    String::from_utf8_lossy(&s.name.0),
                    if s.fileset.0.is_empty() {
                        "-".into()
                    } else {
                        String::from_utf8_lossy(&s.fileset.0)
                    },
                    if s.deleting { "deleting" } else { "valid" },
                    s.dead_blocks
                );
            }
        }
        Cmd::Fileset(c) => {
            use tess_proto::ctl::fileset_op;
            let resolve_new_junction =
                |p: &std::path::Path| -> Result<PathBuf, Box<dyn std::error::Error>> {
                    let leaf = p
                        .file_name()
                        .ok_or_else(|| format!("bad junction path {}", p.display()))?;
                    let parent = match p.parent() {
                        Some(par) if !par.as_os_str().is_empty() => par,
                        _ => std::path::Path::new("."),
                    };
                    Ok(std::fs::canonicalize(parent)?.join(leaf))
                };
            let (abs, op, name, independent, force, space, max_inodes) = match c {
                FilesetCmd::Create {
                    name,
                    dir,
                    mount,
                    junction,
                    independent,
                    inode_space,
                    max_inodes,
                } => {
                    if !independent && max_inodes != 0 {
                        return Err("--max-inodes requires --independent".into());
                    }
                    if max_inodes != 0 || inode_space.is_some() {
                        need_level(&api, 11, "--inode-space / --max-inodes")?;
                    }
                    let sp = inode_space.unwrap_or_default();
                    match (mount, junction.or(dir)) {
                        (Some(m), None) => {
                            need_level(&api, 11, "unlinked fileset creation (--mount)")?;
                            (
                                std::fs::canonicalize(&m)?,
                                fileset_op::CREATE_UNLINKED,
                                name,
                                independent,
                                false,
                                sp,
                                max_inodes,
                            )
                        }
                        (None, Some(j)) => {
                            if std::fs::symlink_metadata(&j).is_ok() {
                                (
                                    std::fs::canonicalize(&j)?,
                                    fileset_op::CREATE,
                                    name,
                                    independent,
                                    false,
                                    sp,
                                    max_inodes,
                                )
                            } else {
                                need_level(&api, 11, "creating a new junction directory")?;
                                (
                                    resolve_new_junction(&j)?,
                                    fileset_op::CREATE_AT,
                                    name,
                                    independent,
                                    false,
                                    sp,
                                    max_inodes,
                                )
                            }
                        }
                        _ => {
                            return Err(
                                "give either a junction path (<DIR> / -J <PATH>) or --mount <MOUNT>"
                                    .into(),
                            );
                        }
                    }
                }
                FilesetCmd::Link {
                    name,
                    junction,
                    dir,
                } => {
                    need_level(&api, 11, "tess fileset link")?;
                    let target = junction
                        .or(dir)
                        .ok_or("give a junction path (<DIR> or -J <PATH>)")?;
                    let resolved = if std::fs::symlink_metadata(&target).is_ok() {
                        return Err(format!("{}: File exists", target.display()).into());
                    } else {
                        resolve_new_junction(&target)?
                    };
                    (
                        resolved,
                        fileset_op::LINK,
                        name,
                        false,
                        false,
                        String::new(),
                        0,
                    )
                }
                FilesetCmd::Unlink { mount, name, force } => {
                    need_level(&api, 11, "tess fileset unlink")?;
                    (
                        std::fs::canonicalize(&mount)?,
                        fileset_op::UNLINK,
                        name,
                        false,
                        force,
                        String::new(),
                        0,
                    )
                }
                FilesetCmd::SetMaxInodes {
                    mount,
                    name,
                    max_inodes,
                } => {
                    need_level(&api, 11, "tess fileset set-max-inodes")?;
                    (
                        std::fs::canonicalize(&mount)?,
                        fileset_op::SET_MAX_INODES,
                        name,
                        false,
                        false,
                        String::new(),
                        max_inodes,
                    )
                }
                FilesetCmd::Delete { mount, name } => (
                    std::fs::canonicalize(&mount)?,
                    fileset_op::DELETE,
                    name,
                    false,
                    false,
                    String::new(),
                    0,
                ),
                FilesetCmd::List { mount } => (
                    std::fs::canonicalize(&mount)?,
                    fileset_op::LIST,
                    String::new(),
                    false,
                    false,
                    String::new(),
                    0,
                ),
                FilesetCmd::Of { path } => (
                    std::fs::canonicalize(&path)?,
                    fileset_op::OF,
                    String::new(),
                    false,
                    false,
                    String::new(),
                    0,
                ),
            };
            if independent {
                level7(&api, true, "--independent")?;
            }
            if op == fileset_op::DELETE {
                let l = Module::open()?.fileset(&tess_proto::ctl::FilesetReq {
                    path: tess_proto::wire::Bytes(abs.as_os_str().as_encoded_bytes().to_vec()),
                    op: fileset_op::LIST,
                    name: tess_proto::wire::Bytes::default(),
                    independent: false,
                    force: false,
                    space: tess_proto::wire::Bytes::default(),
                    max_inodes: 0,
                })?;
                if !l.filesets.iter().any(|f| f.name.0 == name.as_bytes()) {
                    return Err(format!("no fileset {name}").into());
                }
            }
            let r = Module::open()?.fileset(&tess_proto::ctl::FilesetReq {
                path: tess_proto::wire::Bytes(abs.as_os_str().as_encoded_bytes().to_vec()),
                op,
                name: tess_proto::wire::Bytes(name.clone().into_bytes()),
                independent,
                force,
                space: tess_proto::wire::Bytes(space.into_bytes()),
                max_inodes,
            })?;
            if op == fileset_op::DELETE {
                println!("deleted fileset {name}");
            } else {
                let mnt_root = fs_of(&api, &abs).map(|(m, _)| m).ok();
                println!(
                    "{:>4}  {:<16} {:<11} {:<9} {:>6} {:>12} {:>10} {:>10}  {:<24} {:>10} {:>10}",
                    "ID",
                    "NAME",
                    "SPACE",
                    "STATUS",
                    "PARENT",
                    "ROOT INODE",
                    "MAX INO",
                    "SPACE INO",
                    "JUNCTION",
                    "BYTES",
                    "INODES"
                );
                for f in r.filesets {
                    let status = if f.deleting {
                        "deleting"
                    } else if f.unlinked {
                        "unlinked"
                    } else {
                        "linked"
                    };
                    let space_str = if f.independent {
                        "independent".to_string()
                    } else if f.inode_space == 0 {
                        "dependent".to_string()
                    } else {
                        format!("dep({})", f.inode_space)
                    };
                    let parent_str = if f.id == 0 || f.unlinked {
                        "-".to_string()
                    } else {
                        f.parent.to_string()
                    };
                    let max_ino_str = if f.independent && f.max_inodes != 0 {
                        f.max_inodes.to_string()
                    } else {
                        "-".to_string()
                    };
                    let sp_ino_str =
                        if f.independent && (f.space_used_inodes != 0 || f.max_inodes != 0) {
                            f.space_used_inodes.to_string()
                        } else {
                            "-".to_string()
                        };
                    // Not counted without quotas (§16.2).
                    let (bytes, inodes) = if f.counted {
                        (human(f.used_bytes), f.used_inodes.to_string())
                    } else {
                        ("-".to_string(), "-".to_string())
                    };
                    let junc = if f.unlinked {
                        "-".to_string()
                    } else if f.id == 0 {
                        mnt_root
                            .as_ref()
                            .map_or_else(|| "/".to_string(), |m| m.display().to_string())
                    } else {
                        let rel = String::from_utf8_lossy(&f.junction_path.0);
                        match &mnt_root {
                            Some(m) if !rel.is_empty() => format!("{}/{rel}", m.display()),
                            _ if !rel.is_empty() => format!("/{rel}"),
                            _ => "-".to_string(),
                        }
                    };
                    println!(
                        "{:>4}  {:<16} {:<11} {:<9} {:>6} {:>12} {:>10} {:>10}  {:<24} {:>10} {:>10}",
                        f.id,
                        String::from_utf8_lossy(&f.name.0),
                        space_str,
                        status,
                        parent_str,
                        f.root_ino,
                        max_ino_str,
                        sp_ino_str,
                        junc,
                        bytes,
                        inodes
                    );
                }
            }
        }
        Cmd::Upgrade(UpgradeCmd::Status) => {
            let c = api.require()?;
            let common = c.nodes.iter().map(|n| n.level).min().unwrap_or(0);
            println!(
                "committed level {}, highest common level {common}, this build {}..={} ({})",
                c.cluster.level,
                tess_proto::MIN_FEATURE_LEVEL,
                tess_proto::FEATURE_LEVEL,
                env!("CARGO_PKG_VERSION")
            );
            println!(
                "{:>4}  {:<16} {:<12} {:>5}",
                "ID", "NAME", "VERSION", "LEVEL"
            );
            for n in &c.nodes {
                println!(
                    "{:>4}  {:<16} {:<12} {:>5}",
                    n.id,
                    n.name,
                    if n.version.is_empty() {
                        "?"
                    } else {
                        &n.version
                    },
                    n.level
                );
            }
        }
        Cmd::Upgrade(UpgradeCmd::Commit { level }) => {
            let (l, c) = api.update(|c| {
                let l = match level {
                    Some(l) => l,
                    None => c.nodes.iter().map(|n| n.level).min().unwrap_or(0),
                };
                c.upgrade_commit(l)?;
                Ok(l)
            })?;
            println!("committed feature level {l}, epoch {}", c.cluster.epoch);
        }
        Cmd::Job(JobCmdCli::Cancel { id }) => {
            match api.job(tesserad::proto::JobCmd::Cancel { id })? {
                tesserad::proto::Response::JobOk { .. } => println!("cancelled job {id}"),
                r => return Err(format!("unexpected reply {r:?}").into()),
            }
        }
        Cmd::Fs(FsCmd::Scrub {
            name,
            repair,
            exclude,
        }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let mut idx = Vec::new();
            for x in &exclude {
                let i = f
                    .nsds()
                    .iter()
                    .position(|n| n == x)
                    .ok_or_else(|| format!("{x} is not a disk of {name}"))?;
                idx.push(i as u32 + 1);
            }
            let r = Module::open()?.scrub(&tess_proto::ctl::Scrub {
                fs_name: tess_proto::wire::Bytes(name.into_bytes()),
                repair,
                exclude: idx,
            })?;
            println!(
                "scrubbed {}: {} unreadable, {} differing between copies, {} repaired",
                human(r.scanned),
                human(r.read_errors),
                human(r.mismatches),
                human(r.repaired)
            );
            if (r.read_errors > 0 || r.mismatches > 0) && r.repaired < r.read_errors + r.mismatches
            {
                std::process::exit(1);
            }
        }
        Cmd::Fs(FsCmd::AddDisk { name, disk }) => {
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let mut next = c.clone();
            let mut nf = f.clone();
            nf.disks.push(disk.clone());
            next.filesystems.retain(|x| x.name != name);
            next.add_fs(nf.clone())?;
            let me = next
                .node_by_name(&hostname()?)
                .ok_or("this host is not a cluster node")?
                .id;
            let prep = next.mount_prepare(&nf, me)?;
            let specs = nf.specs();
            let s = specs.last().ok_or("no disk")?;
            let r = Module::open()?.add_disk(&tess_proto::ctl::AddDisk {
                prepare: prep,
                cluster_id: c.cluster_id()?,
                fg: c.nsd(s.nsd)?.fg,
                pool: nf.pool_id(s.pool).ok_or("unknown pool")?,
                usage: s.usage,
            });
            if let Err(e) = r {
                let mounted_here = std::fs::read_to_string("/proc/mounts")?.lines().any(|l| {
                    let mut w = l.split_whitespace();
                    let (src, _, ty) = (w.next(), w.next(), w.next());
                    ty == Some("tessera") && src == Some(name.as_str())
                });
                if !mounted_here && tesserad::genl::refused(e.as_ref()) == Some(-16) {
                    return Err(format!(
                        "{name} is mounted on other nodes: run add-disk on one of them, \
                         or unmount it everywhere ({e})"
                    )
                    .into());
                }
                return Err(e);
            }
            let (_, c) = api.update(|c| {
                let f = c
                    .filesystems
                    .iter_mut()
                    .find(|f| f.name == name)
                    .ok_or("no such file system")?;
                f.disks.push(disk.clone());
                Ok(())
            })?;
            println!("added {disk} to {name}, epoch {}", c.cluster.epoch);
        }
        Cmd::Fs(FsCmd::Delete { name }) => {
            let mounts = std::fs::read_to_string("/proc/mounts")?;
            if mounts.lines().any(|l| {
                let mut w = l.split_whitespace();
                let (src, _, ty) = (w.next(), w.next(), w.next());
                ty == Some("tessera") && src == Some(name.as_str())
            }) {
                return Err(format!("{name} is mounted on this node").into());
            }
            let (_, c) = api.update(|c| Ok(c.remove_fs(&name)?))?;
            println!("deleted file system {name}, epoch {}", c.cluster.epoch);
        }
        Cmd::Fs(FsCmd::SetManager { name, node }) => {
            let (mgr, c) = api.update(|c| Ok(c.set_fs_manager(&name, &node)?))?;
            println!("{name} manager is {mgr}, epoch {}", c.cluster.epoch);
        }
        Cmd::Fs(FsCmd::List) => {
            let c = api.require()?;
            println!(
                "{:<16} {:<32} {:>5}  {:<12} {:>6}  DISKS",
                "NAME", "ID", "SLOTS", "TOKENS", "SHARDS"
            );
            for f in &c.filesystems {
                let shards = c.active_managers_for(f).len().max(1);
                println!(
                    "{:<16} {:<32} {:>5}  {:<12} {:>6}  {}",
                    f.name,
                    f.id,
                    f.log_slots,
                    f.token_server,
                    shards,
                    f.disks.join(",")
                );
            }
        }
        Cmd::Fs(FsCmd::Prepare { name }) => prepare(&api, &name)?,
        Cmd::Fs(FsCmd::AddSlots { name, count }) => {
            need_level(&api, 8, "adding log slots")?;
            let c = api.require()?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let target = f.log_slots.saturating_add(count);
            if count == 0 || target > tesserad::config::MAX_LOG_SLOTS {
                return Err(format!(
                    "{name} has {} log slots; it can have 1 to {} more",
                    f.log_slots,
                    tesserad::config::MAX_LOG_SLOTS - f.log_slots
                )
                .into());
            }
            // Unmounted here, the module opens it alone with this node's
            // own slot.
            let here = fs_mounted_here(&name)?;
            if !here {
                prepare(&api, &name)?;
            }
            let n = Module::open()?
                .add_slots(&tess_proto::ctl::AddSlots {
                    fs_name: tess_proto::wire::Bytes(name.clone().into_bytes()),
                    target,
                })
                .map_err(|e| -> Box<dyn std::error::Error> {
                    if !here && tesserad::genl::refused(e.as_ref()) == Some(-16) {
                        format!(
                            "{name} is mounted on other nodes: run add-slots on one of them, \
                             or unmount it everywhere ({e})"
                        )
                        .into()
                    } else {
                        e
                    }
                })?;
            let (_, c) = api.update(|c| Ok(c.set_log_slots(&name, n)?))?;
            println!("{name} has {n} log slots, epoch {}", c.cluster.epoch);
        }
        Cmd::Fs(FsCmd::SetMaxInodes { name, max_inodes }) => {
            if max_inodes == 0 || max_inodes > (1u64 << 36) {
                return Err("max_inodes must be between 1 and 64G (2^36)".into());
            }
            let target_regions = u32::try_from(max_inodes.div_ceil(65_536))
                .map_err(|_| "max_inodes out of range")?
                .max(16);
            let c = api.require()?;
            c.filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or("no such file system")?;
            let here = fs_mounted_here(&name)?;
            if !here {
                prepare(&api, &name)?;
            }
            let regions = Module::open()?
                .set_max_inodes(&tess_proto::ctl::SetMaxInodes {
                    fs_name: tess_proto::wire::Bytes(name.clone().into_bytes()),
                    target_regions,
                })
                .map_err(|e| -> Box<dyn std::error::Error> {
                    if !here && tesserad::genl::refused(e.as_ref()) == Some(-16) {
                        format!(
                            "{name} is mounted on other nodes: run set-max-inodes on one of them, \
                             or unmount it everywhere ({e})"
                        )
                        .into()
                    } else {
                        e
                    }
                })?;
            let total = u64::from(regions) * 65_536;
            println!("{name} max inodes: {total} ({regions} regions)");
        }
        Cmd::Fs(FsCmd::Mount { name, dir }) => {
            prepare(&api, &name)?;
            let _mount_lock = tesserad::daemon::lock_mount();
            if mounted_here(&name, &dir) {
                if std::fs::metadata(&dir).is_ok() {
                    println!("{name} is mounted on {} already", dir.display());
                    return Ok(());
                }
                // A mount that failed for good (this node was expelled,
                // §15): detach it, then mount again.
                let st = std::process::Command::new("umount")
                    .args(["-l"])
                    .arg(&dir)
                    .status()?;
                if !st.success() {
                    return Err(format!("unmounting the failed mount: {st}").into());
                }
                println!("detached the failed mount of {name} on {}", dir.display());
            }
            std::fs::create_dir_all(&dir)?;
            let st = std::process::Command::new("mount")
                .args(["-i", "-t", "tessera", &name])
                .arg(&dir)
                .status()?;
            if !st.success() {
                return Err(format!("mount failed: {st}").into());
            }
            println!("mounted {name} on {}", dir.display());
        }
        Cmd::Node(NodeCmd::Status) => {
            let st = Module::open()?.status()?;
            println!(
                "node {} epoch {} boot {} cluster {}",
                st.local,
                st.epoch,
                hex(&st.boot_id),
                hex(&st.cluster_id)
            );
            println!(
                "{:>4}  {:<10} {:>5}  {:>10}  BOOT",
                "PEER", "STATE", "PROTO", "RTT(us)"
            );
            for p in &st.peers {
                let state = match p.state {
                    PeerState::Down => "down",
                    PeerState::Connecting => "connecting",
                    PeerState::Up => "up",
                };
                println!(
                    "{:>4}  {:<10} {:>5}  {:>10}  {}",
                    p.node,
                    state,
                    p.proto,
                    p.rtt_ns / 1000,
                    hex(&p.boot_id)
                );
            }
            for t in &st.ts {
                println!(
                    "token server of {}: fsm={} parts={}/64 (0x{:016x}) {}recovering {:?}",
                    hex(&t.fs_id),
                    if t.fsm { "yes" } else { "no" },
                    t.partitions.count_ones(),
                    t.partitions,
                    if t.rebuilding {
                        format!(
                            "rebuilding (reports from {:?}, lost {:?}), ",
                            t.pending, t.blind
                        )
                    } else {
                        String::new()
                    },
                    t.recovering
                );
            }
        }
    }
    Ok(())
}

/// Push the mount request of file system `name` for this node, giving
/// the node a log slot first if it has none (§14.1). tesserad keeps it
/// current too; pushing it here makes a mount independent of the daemon's
/// polling interval.
fn prepare(api: &tesserad::api::Client, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut c = api.require()?;
    let me = c
        .node_by_name(&hostname()?)
        .ok_or("this host is not a cluster node")?
        .id;
    let f = c
        .filesystems
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| format!("no file system {name}"))?;
    if c.slot_of(f, me).is_none() {
        c = api.update(|c| Ok(c.assign_slot(name, me)?))?.1;
    }
    let f = c
        .filesystems
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| format!("no file system {name}"))?;
    Module::open()?.mount_prepare(&c.mount_prepare(f, me)?)?;
    Ok(())
}

/// Whether file system `name` is mounted on this node.
fn fs_mounted_here(name: &str) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(std::fs::read_to_string("/proc/mounts")?.lines().any(|l| {
        let mut w = l.split_whitespace();
        let (src, _, ty) = (w.next(), w.next(), w.next());
        ty == Some("tessera") && src == Some(name)
    }))
}

/// Refuse what the cluster's committed feature level does not have yet
/// (§18.4).
fn need_level(
    api: &tesserad::api::Client,
    level: u32,
    what: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let have = api.require()?.cluster.level;
    if have < level {
        return Err(format!(
            "{what} needs feature level {level}, the cluster runs at {have} (tess upgrade commit)"
        )
        .into());
    }
    Ok(())
}

/// `POOL` request about `path`.
fn pool_req(
    path: &std::path::Path,
    op: u8,
    pool: u16,
) -> Result<tess_proto::ctl::PoolReply, Box<dyn std::error::Error>> {
    let abs = std::fs::canonicalize(path)?;
    Module::open()?.pool(&tess_proto::ctl::PoolReq {
        path: tess_proto::wire::Bytes(abs.as_os_str().as_encoded_bytes().to_vec()),
        op,
        pool,
        ino: 0,
        generation: 0,
        fast_blocks: 0,
        set_fast: false,
    })
}

/// The tessera mount holding `path` and its file system's configuration.
fn fs_of(
    api: &Client,
    path: &std::path::Path,
) -> Result<(PathBuf, tesserad::config::FsConfig), Box<dyn std::error::Error>> {
    let abs = std::fs::canonicalize(path)?;
    let mounts = std::fs::read_to_string("/proc/mounts")?;
    let mut best: Option<(PathBuf, String)> = None;
    for l in mounts.lines() {
        let mut w = l.split_whitespace();
        let (Some(src), Some(dir), Some(ty)) = (w.next(), w.next(), w.next()) else {
            continue;
        };
        let dir = PathBuf::from(dir.replace("\\040", " "));
        if ty == "tessera"
            && abs.starts_with(&dir)
            && best
                .as_ref()
                .is_none_or(|(b, _)| dir.as_os_str().len() > b.as_os_str().len())
        {
            best = Some((dir, src.to_string()));
        }
    }
    let (dir, name) = best.ok_or("not on a tessera file system")?;
    let c = api.require()?;
    let f = c
        .filesystems
        .iter()
        .find(|f| f.name == name)
        .ok_or("file system not configured")?
        .clone();
    Ok((dir, f))
}

fn job_kind_name(k: u8) -> &'static str {
    match k {
        tess_proto::ctl::job_kind::RESTRIPE => "restripe",
        tess_proto::ctl::job_kind::EMPTY_DISK => "empty-disk",
        tess_proto::ctl::job_kind::MIGRATE => "migrate",
        tess_proto::ctl::job_kind::REPLICATE => "replicate",
        tess_proto::ctl::job_kind::REPAIR => "repair",
        tess_proto::ctl::job_kind::REPLICATE_META => "replicate-meta",
        tess_proto::ctl::job_kind::POLICY => "policy",
        tess_proto::ctl::job_kind::TRIM => "trim",
        _ => "?",
    }
}

fn job_progress_str(j: &tesserad::config::Job) -> String {
    use tesserad::config::JobState;
    if let Some(total) = j.total_chunks() {
        let done = if j.state == JobState::Done {
            total
        } else {
            j.chunks_done.min(total)
        };
        let pct = (done * 100) / total.max(1);
        format!("{done}/{total} ({pct}%)")
    } else if j.state == JobState::Done {
        format!("{} chunks (100%)", j.chunks_done)
    } else {
        format!("{} chunks", j.chunks_done)
    }
}

fn job_work_str(j: &tesserad::config::Job) -> String {
    if j.kind == tess_proto::ctl::job_kind::TRIM {
        format!("{} regions, {} trimmed", j.inodes, human(j.moved * 65_536))
    } else {
        format!("{} inodes, {} blocks moved", j.inodes, j.moved)
    }
}

/// Whether the cluster's committed feature level is 7 (§18.4): fileset
/// snapshots, independent filesets, more than 16 snapshots. `needed`: the
/// request uses `what`, refused below it.
fn level7(
    api: &tesserad::api::Client,
    needed: bool,
    what: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let level = api.require()?.cluster.level;
    if needed && level < 7 {
        return Err(format!(
            "{what} needs feature level 7, the cluster runs at {level} (tess upgrade commit)"
        )
        .into());
    }
    Ok(level >= 7)
}

fn job_submit(
    api: &tesserad::api::Client,
    fs: &str,
    kind: u8,
    arg: u32,
) -> Result<u64, Box<dyn std::error::Error>> {
    let before = api.require()?.jobs.iter().map(|j| j.id).max().unwrap_or(0);
    let r = match api.job(tesserad::proto::JobCmd::Submit {
        fs: tess_proto::wire::Bytes(fs.as_bytes().to_vec()),
        kind,
        arg,
    }) {
        Ok(tesserad::proto::Response::JobOk { id }) => return Ok(id),
        Ok(r) => Err(format!("unexpected reply {r:?}").into()),
        Err(e) => Err(e),
    };
    // A submission answered "retry" may have gone in: its resend then met
    // its own job running and was refused (copies step: "a job is already
    // running", the job ran). A job of this kind on this file system made
    // since is this one.
    if let Ok(c) = api.require()
        && let Some(j) = c
            .jobs
            .iter()
            .find(|j| j.id > before && j.fs == fs && j.kind == kind && j.arg == arg)
    {
        return Ok(j.id);
    }
    r
}

/// Wait for durable administrative operation `id` to complete (§18.3).
fn op_wait(api: &tesserad::api::Client, id: u64) -> Result<(), Box<dyn std::error::Error>> {
    use tesserad::config::AdminOpStage;
    let mut last_stage = None;
    loop {
        let c = api.require()?;
        let Some(op) = c.ops.iter().find(|o| o.id == id) else {
            return Ok(());
        };
        if last_stage != Some(op.stage) {
            last_stage = Some(op.stage);
            println!(
                "op {id}: {:?} ({})",
                op.stage,
                if op.job_id != 0 {
                    format!("job {}", op.job_id)
                } else {
                    op.target.clone()
                }
            );
        }
        match op.stage {
            AdminOpStage::Done => return Ok(()),
            AdminOpStage::Failed => {
                return Err(format!("op {id} failed: {}", op.error).into());
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(500)),
        }
    }
}

/// Wait for job `id` to end, printing progress; an error unless done.
fn job_wait(api: &tesserad::api::Client, id: u64) -> Result<(), Box<dyn std::error::Error>> {
    use tesserad::config::JobState;
    let mut last = String::new();
    loop {
        let c = api.require()?;
        let j = c
            .jobs
            .iter()
            .find(|j| j.id == id)
            .ok_or_else(|| format!("no job {id}"))?;
        let line = format!(
            "job {id} ({}): {:?}, {}, {}",
            job_kind_name(j.kind),
            j.state,
            job_progress_str(j),
            job_work_str(j)
        );
        if line != last {
            println!("{line}");
            last = line;
        }
        match j.state {
            JobState::Running | JobState::Paused => {
                std::thread::sleep(std::time::Duration::from_millis(500))
            }
            JobState::Done => return Ok(()),
            _ => return Err(format!("job {id} {:?}: {}", j.state, j.error).into()),
        }
    }
}

fn human(b: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < U.len() {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U.get(i).copied().unwrap_or("B"))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tess: {e}");
            ExitCode::FAILURE
        }
    }
}
