//! Daemon ↔ module control payloads (§14.6).
//!
//! These bodies travel as the `TESS_A_BLOB` attribute of the `tessera`
//! generic netlink family, encoded with the same [`Wire`](crate::wire::Wire)
//! rules as RPC bodies, so `tesserad` and the module decode them with
//! identical code.

use alloc::vec::Vec;
use tess_wire_derive::Wire;

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

use crate::types::NodeId;
use crate::wire::{Bytes, WireError};

/// Upper bound on members in one view (§22.1 limits, cluster size).
pub const MAX_MEMBERS: usize = 16_384;

/// Generic netlink family name, version and commands.
pub mod genl {
    pub const FAMILY: &str = "tessera";
    pub const VERSION: u8 = 1;
    /// `SET_MEMBERSHIP`: blob = [`super::Membership`].
    pub const CMD_SET_MEMBERSHIP: u8 = 1;
    /// `STATS_GET`: reply blob = [`super::NodeStatus`].
    pub const CMD_STATS_GET: u8 = 2;
    /// `MOUNT_PREPARE`: blob = [`super::MountPrepare`].
    pub const CMD_MOUNT_PREPARE: u8 = 3;
    /// `MKFS`: blob = [`super::Mkfs`]; formats synchronously.
    pub const CMD_MKFS: u8 = 4;
    /// `SET_NSDS`: blob = [`super::ServeNsds`].
    pub const CMD_SET_NSDS: u8 = 5;
    /// `SET_LEASE`: blob = [`super::Lease`] (§14.4).
    pub const CMD_SET_LEASE: u8 = 6;
    /// `EXPEL`: no blob. The node was declared failed: every mount fails
    /// and its tokens are forgotten (§15.5).
    pub const CMD_EXPEL: u8 = 7;
    // 8 was `RESYNC` (mirror groups, gone).
    /// `FSCK`: blob = [`super::Fsck`], reply blob = [`super::FsckReport`].
    pub const CMD_FSCK: u8 = 9;
    /// `QUOTA`: blob = [`super::Quota`], reply blob = [`super::QuotaReply`].
    pub const CMD_QUOTA: u8 = 10;
    pub const CMD_POOL: u8 = 11;
    pub const CMD_ADD_DISK: u8 = 12;
    pub const CMD_SCRUB: u8 = 13;
    pub const CMD_METRICS: u8 = 14;
    pub const CMD_JOB_STEP: u8 = 15;
    pub const CMD_DISK_STATE: u8 = 16;
    pub const CMD_FILESET: u8 = 17;
    pub const CMD_SNAPSHOT: u8 = 18;
    /// `ADD_SLOTS`: blob = [`super::AddSlots`], reply blob = the count
    /// (u32, little endian).
    pub const CMD_ADD_SLOTS: u8 = 19;
    /// `ISCAN`: blob = [`super::IscanReq`], reply blob = [`super::IscanReply`].
    pub const CMD_ISCAN: u8 = 20;
    /// `SET_MAX_INODES`: blob = [`super::SetMaxInodes`], reply blob = the
    /// resulting `n_ino_regions` (`u32`, little endian).
    pub const CMD_SET_MAX_INODES: u8 = 21;
    /// `DSCAN`: blob = [`super::DscanReq`], reply blob = [`super::DscanReply`].
    pub const CMD_DSCAN: u8 = 22;
    /// `WITHDRAW_FS`: blob = [`super::WithdrawFs`]; withdraw a single mounted
    /// file system without expelling the node or stopping its NSDs (§15.5).
    pub const CMD_WITHDRAW_FS: u8 = 23;
    /// The single attribute carrying a Wire-encoded body.
    pub const ATTR_BLOB: u16 = 1;
}

/// Request to withdraw a single mounted file system (`WITHDRAW_FS`, §15.5).
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct WithdrawFs {
    pub fs_id: [u8; 16],
}

/// Bit flags reported in [`MountMetrics::flags`].
pub mod mount_flags {
    /// Mount has withdrawn (`s->withdrawn`, §15.5).
    pub const WITHDRAWN: u32 = 1 << 0;
    /// Mount was expelled or stopped (`s->expelled`, §14.3).
    pub const EXPELLED: u32 = 1 << 1;
}

/// Disk lease (§14.4): the node may issue I/O for `valid_ms` from now,
/// bound to the membership view `epoch` for which it was granted.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Lease {
    /// Time left from now. 0: the view `epoch` follows, its disk states first.
    pub valid_ms: u32,
    /// The cluster's lease duration (`lease_ms`): how long a failed node
    /// may still issue I/O after its last renewal.
    pub lease_ms: u32,
    /// View epoch for which this lease was granted.
    pub epoch: u64,
}

/// Address family of a data-network [`Endpoint`] (§13.1).
pub const AF_IPV4: u8 = 4;
pub const AF_IPV6: u8 = 6;
/// Maximum configured data endpoints per member (1 primary + 3 extra, §13.1).
pub const MAX_NODE_ENDPOINTS: usize = 4;

/// One data-network endpoint of a member (§13.1, IPv4 or IPv6 TCP).
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Endpoint {
    /// `AF_IPV4` (4, IPv4 octets in `addr[..4]`) or `AF_IPV6` (6, IPv6 in `addr[..16]`).
    pub family: u8,
    pub addr: [u8; 16],
    pub port: u16,
}

impl Endpoint {
    pub const fn v4(ipv4: [u8; 4], port: u16) -> Self {
        Self {
            family: AF_IPV4,
            addr: [
                ipv4[0], ipv4[1], ipv4[2], ipv4[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            port,
        }
    }

    pub const fn v6(ipv6: [u8; 16], port: u16) -> Self {
        Self {
            family: AF_IPV6,
            addr: ipv6,
            port,
        }
    }

    pub const fn ipv4(&self) -> [u8; 4] {
        [self.addr[0], self.addr[1], self.addr[2], self.addr[3]]
    }

    pub const fn is_ipv6(&self) -> bool {
        self.family == AF_IPV6
    }

    pub const fn valid(&self) -> bool {
        self.family == AF_IPV4 || self.family == AF_IPV6
    }
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Member {
    pub node: NodeId,
    pub tcp: Endpoint,
    /// Additional data-network endpoints for multi-path failover (§13.1).
    pub extra_tcp: Vec<Endpoint>,
    /// Raised every time the node's module was started anew or the node
    /// rejoins after being declared failed: a new incarnation holds none of
    /// the old one's tokens (§14.3).
    pub incarnation: u32,
    /// The module this incarnation belongs to ([`boot_tag`]); 0: not
    /// recorded.
    pub boot: u64,
    /// Per-node X25519 identity public key (§20.2; all zero: legacy shared-key mode).
    pub pubkey: [u8; 32],
}

impl Member {
    /// All configured data endpoints of this member (`tcp` followed by `extra_tcp`).
    pub fn endpoints(&self) -> Vec<Endpoint> {
        let mut out = Vec::with_capacity(1 + self.extra_tcp.len());
        out.push(self.tcp);
        out.extend_from_slice(&self.extra_tcp);
        out
    }

    /// Whether the module with `boot_id` may speak for this incarnation.
    pub fn is_boot(&self, boot_id: &[u8; 16]) -> bool {
        self.boot == 0 || self.boot == boot_tag(boot_id)
    }
}

/// What the configuration and the views record of a module's boot id: its
/// first half, never 0. A view of a thousand nodes has to fit one netlink
/// attribute.
pub fn boot_tag(boot_id: &[u8; 16]) -> u64 {
    let (tag, _) = boot_id.split_at(8);
    tag.iter().fold(0, |t, b| t << 8 | u64::from(*b)).max(1)
}

/// A membership view pushed by `tesserad` (`SET_MEMBERSHIP`, §14.3).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct Membership {
    pub cluster_id: [u8; 16],
    pub epoch: u64,
    /// This node's id; must be one of `members`.
    pub local: NodeId,
    /// Sorted by `node`, no duplicates, node ids non-zero.
    pub members: Vec<Member>,
    /// Cluster key for authenticated transport (§20.2); all zero: none.
    pub auth_key: [u8; 32],
    /// This node's local X25519 identity private key (§20.2; all zero: legacy mode).
    pub node_privkey: [u8; 32],
    /// Ping interval of idle peers and dial retry interval, ms (0: 1000).
    pub ping_ms: u32,
    /// A peer silent this long is down, ms (0: 5000) (§13.3).
    pub peer_timeout_ms: u32,
}

impl Membership {
    pub fn check(&self) -> Result<(), WireError> {
        if self.members.len() > MAX_MEMBERS || self.epoch == 0 {
            return Err(WireError::Invalid);
        }
        let sorted = self
            .members
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.node < b.node));
        let nonzero = self.members.iter().all(|m| m.node != 0);
        let has_local = self.members.iter().any(|m| m.node == self.local);
        let eps_ok = self.members.iter().all(|m| {
            m.tcp.valid()
                && m.extra_tcp.len() < MAX_NODE_ENDPOINTS
                && m.extra_tcp.iter().all(Endpoint::valid)
        });
        if sorted && nonzero && has_local && eps_ok {
            Ok(())
        } else {
            Err(WireError::Invalid)
        }
    }

    pub fn member(&self, node: NodeId) -> Option<&Member> {
        self.members.iter().find(|m| m.node == node)
    }
}

/// Transport state of one peer as seen by the module.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum PeerState {
    Down = 0,
    Connecting = 1,
    /// `Hello` exchanged; RPCs may flow.
    Up = 2,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct PeerStatus {
    pub node: NodeId,
    pub state: PeerState,
    /// Negotiated protocol major, 0 unless `Up`.
    pub proto: u8,
    pub boot_id: [u8; 16],
    /// Last measured `Ping` round trip, 0 if none yet.
    pub rtt_ns: u64,
    /// Milliseconds since the last frame received from this peer
    /// (`u32::MAX` if never heard or not `Up`).
    pub silent_ms: u32,
}

/// Reply to `STATS_GET`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct NodeStatus {
    pub boot_id: [u8; 16],
    /// 0 until the first `SET_MEMBERSHIP`.
    pub epoch: u64,
    pub local: NodeId,
    pub peers: Vec<PeerStatus>,
    /// The cluster the module joined (zero until the first membership).
    pub cluster_id: [u8; 16],
    /// File systems this node is the token server of (§15.2).
    pub ts: Vec<TsStatus>,
    /// Monotonic counter incremented by the module's service workqueue
    /// (`tm.svc_wq`) so `tesserad` detects a wedged module (§14.3).
    pub svc_heartbeat: u64,
}

/// The token server of one file system on this node: a table being
/// rebuilt waits for the reports of `pending` and the recovery of
/// `blind`; `recovering` nodes keep their tokens until their journals are
/// replayed (§15.1).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct TsStatus {
    pub fs_id: [u8; 16],
    pub rebuilding: bool,
    pub pending: Vec<NodeId>,
    pub blind: Vec<NodeId>,
    pub recovering: Vec<NodeId>,
    /// Bitmask of the 64 virtual token partitions served on this node (§9.7).
    pub partitions: u64,
    /// Whether this node serves the file system manager role of `fs_id`.
    pub fsm: bool,
}

/// Counters of one mount (`METRICS`, §21.1). Monotonic unless noted.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct MountMetrics {
    pub fs_name: Bytes,
    pub read_ops: u64,
    pub read_bytes: u64,
    pub write_ops: u64,
    pub write_bytes: u64,
    pub io_errors: u64,
    /// Time spent in disk I/O, nanoseconds.
    pub io_ns: u64,
    pub token_acquires: u64,
    pub token_acquire_ns: u64,
    pub token_revokes: u64,
    /// Exclusive barrier token (`FsGlobal{1}` `XW`) acquisitions (§9.6).
    pub barrier_xw: u64,
    /// Blocks read ahead by the prefetch workers (§11.5).
    pub prefetch_ios: u64,
    /// Ranges prefetched for a detected pattern (backward, strided) or a
    /// hint (`fadvise`, `TESS_IOC_PREFETCH`).
    pub prefetch_ranges: u64,
    /// Gauges.
    pub tokens_cached: u64,
    pub cache_bytes: u64,
    pub cache_dirty_bytes: u64,
    pub journal_commits: u64,
    pub journal_bytes: u64,
    pub free_blocks: u64,
    pub blocks: u64,
    pub block_size: u64,
    /// Per-operation retry-count distribution buckets: 0, 1, 2, 3, 4..7, 8+ (§9.5, C5).
    pub op_retries: Vec<u64>,
    /// Mount status flags ([`mount_flags`]).
    pub flags: u32,
}

/// Reply to `METRICS`: node counters and every mount's.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Metrics {
    pub epoch: u64,
    /// Nanoseconds the disk lease is still valid (0: expired).
    pub lease_left_ns: u64,
    pub rpc_calls: u64,
    pub rpc_errors: u64,
    pub mounts: Vec<MountMetrics>,
    /// NSDs whose I/O failed with a device error in the last seconds
    /// (§6.4): tesserad declares them down.
    pub failing: Vec<[u8; 16]>,
    /// Nodes that did not answer a token revoke within the deadline in
    /// the last minute (`TokTimeoutReport`, §9.3): tesserad has the
    /// cluster declare them failed.
    pub unresponsive: Vec<u32>,
    /// Per-file-system `(holder, fs_id)` pairs that missed a revoke deadline:
    /// tesserad first asks the holder to withdraw that file system alone,
    /// escalating to node expel only if withdraw fails (§9.3, §15.5).
    pub unresponsive_fs: Vec<(u32, [u8; 16])>,
    /// Mounted file systems that hit `NoSpace` on a data pool since the
    /// last poll (§17.3): tesserad wakes the watermark policy runner.
    pub nospace_fs: Vec<Bytes>,
}

/// Upper bound on disks of one file system in a mount request.
pub const MAX_MOUNT_DISKS: usize = 4096;
/// Longest file system name (bytes of the descriptor `name` field).
pub const MAX_FS_NAME: usize = 64;
/// Longest device path.
pub const MAX_DEV_PATH: usize = 256;

/// Availability of a disk (§6.4).
pub mod disk_state {
    /// Read and written.
    pub const UP: u8 = 0;
    /// Neither read nor written (its server failed); its copies go stale.
    pub const DOWN: u8 = 1;
    /// Written, not read: its copies are being repaired (§12.7).
    pub const RECOVERING: u8 = 2;
    /// Removed from the file system (`tess fs remove-disk`): holds no
    /// blocks, never opened.
    pub const REMOVED: u8 = 3;
}

/// NSDs per disk of a file system: one (replication is per block, §12;
/// `member` is always 0).
pub const MAX_MIRRORS: u8 = 1;

/// The NSD of one disk of a file system and how this node reaches it.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct MountDisk {
    /// Index in the file system disk table (1-based).
    pub index: u32,
    pub nsd_id: [u8; 16],
    /// Local block device path, empty if the disk is not local.
    pub dev: Bytes,
    /// NSD server reached through the NSD protocol when `dev` is empty.
    pub server: NodeId,
    /// Always 0 (one NSD per disk).
    pub member: u8,
    /// [`disk_state`].
    pub state: u8,
}

/// Prepares a mount (`MOUNT_PREPARE`, §14.6, K.3): everything the module
/// needs to build the super block when `mount -t tessera <fs_name>` follows.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct MountPrepare {
    pub fs_name: Bytes,
    pub fs_id: [u8; 16],
    /// The node this request is for.
    pub local: NodeId,
    /// Token server of this file system (§9.7).
    pub token_server: NodeId,
    /// Journal log slot of this node.
    pub slot: u16,
    /// Position of this node among `n_nodes` for allocation region choice.
    pub node_pos: u32,
    pub n_nodes: u32,
    /// Sorted by `(index, member)`: indices `1..=n`, members `0..k` of
    /// each index.
    pub disks: Vec<MountDisk>,
    /// Owner of each log slot (node id, 0 = unused): the token server
    /// replays the slot of a failed node (§15.1).
    pub slot_nodes: Vec<NodeId>,
    /// Policy rules (§17, text); placement rules apply at create.
    pub policy: Bytes,
    /// Copies of each data block of new files (§12.1); 0: the file
    /// system's recorded default.
    pub data_copies: u8,
    /// Copies of each new metadata block (§12, `tess fs set-copies
    /// --meta`); 0: the default recorded at mkfs.
    pub meta_copies: u8,
    /// Read the first copy that is up, not a local one first
    /// (`readReplicaPolicy`).
    pub read_first: bool,
    /// Largest piece of a block a synchronous write logs in the journal
    /// before its home write (the write cache, §8.6; GPFS
    /// `--write-cache-threshold`), bytes; 0: off.
    pub write_cache: u32,
    /// Ship namespace operations to a directory's metanode (§9.8): the
    /// cluster's committed feature level is 3 or more, so every node
    /// serves them.
    pub dir_ship: bool,
    /// A `stat` of a file written on one other node asks that node for
    /// its size and times (DIR `ATTR`, §9.2): the committed feature level
    /// is 4 or more, so every node answers.
    pub attr_probe: bool,
    /// A node writing a file another node holds the inode-object token of
    /// asks that node (the file's metanode) to map its blocks and publish
    /// its size (DIR `FMAP`/`FWRITTEN`/`FSIZE`, §9.9): the committed
    /// feature level is 5 or more, so every node serves them.
    pub file_ship: bool,
    /// Allow setting `INCOMPAT_TIERING` (`FAST_TIER_RANGE` and `FILE_HEAT`,
    /// committed feature level 9 or more, §18.4).
    pub tiering: bool,
    /// `FILE_HEAT` tracking period in minutes (§17.4; 0: off).
    pub file_heat_period_mins: u32,
    /// Percentage of `FILE_HEAT` lost per unaccessed period (1..=99).
    pub file_heat_loss_pct: u8,
    /// Sorted online `manager` nodes serving the 64 token partitions of
    /// this file system (§9.7); empty means `[self.token_server]`.
    pub token_managers: Vec<NodeId>,
    /// Allow setting `INCOMPAT_FILESET_LINKS` (unlinked filesets, junctions,
    /// per-space inode limits and resumable fileset deletion; committed
    /// feature level 11 or more, §16.2, §18.4).
    pub fileset_links: bool,
    /// Allow setting `INCOMPAT_SUBBLOCKS` (inline regular file data in the
    /// inode record tail, 2 KiB data subblock tail fragments, and online
    /// `restripe`/`migrate` space compaction; committed feature level 12 or
    /// more, §7.5, §7.6, §10.2, §10.3, §18.4).
    pub subblocks: bool,
    /// Allow setting `INCOMPAT_DIR_INLINE` (inline directory entries in the
    /// inode record tail and online `restripe` compaction of depth-0
    /// directories; committed feature level 13 or more, §7.5, §7.8, §18.4).
    pub dir_inline: bool,
    /// Allow setting `INCOMPAT_LOGICAL_LOG` (physiological logical redo
    /// `UnitPatch` journal records; committed feature level 14 or more,
    /// §8.1, §18.4).
    pub logical_log: bool,
    /// Cluster committed feature level is 15 or more: enables `MoveIntent`
    /// journal records and `DirDedup` idempotency ring writes (§7.9, §9.8,
    /// §18.4).
    pub level15: bool,
    /// The view `token_server` and `token_managers` belong to: they take
    /// effect with it (§15.2).
    pub epoch: u64,
}

/// Largest write-cache threshold (GPFS: 64 KiB, in steps of 4 KiB).
pub const MAX_WRITE_CACHE: u32 = 64 * 1024;

/// Longest policy text.
pub const MAX_POLICY: usize = 64 * 1024;

impl MountPrepare {
    pub fn check(&self) -> Result<(), WireError> {
        let name = &self.fs_name.0;
        let ok = !name.is_empty()
            && name.len() <= MAX_FS_NAME
            && !name.contains(&0)
            && !self.disks.is_empty()
            && self.disks.len() <= MAX_MOUNT_DISKS
            && self.n_nodes > 0
            && self.node_pos < self.n_nodes
            && self.local != 0
            && self.token_server != 0
            && self.slot_nodes.len() <= usize::from(u16::MAX)
            && self.policy.0.len() <= MAX_POLICY
            && self.write_cache <= MAX_WRITE_CACHE
            && self.write_cache.is_multiple_of(4096)
            && self.file_heat_loss_pct < 100
            && self.token_managers.len() <= MAX_MEMBERS
            && self.token_managers.iter().all(|m| *m != 0)
            && self
                .token_managers
                .windows(2)
                .all(|w| matches!(w, [a, b] if a < b))
            && disks_ok(&self.disks);
        if ok { Ok(()) } else { Err(WireError::Invalid) }
    }

    /// Number of logical disks.
    pub fn n_disks(&self) -> u32 {
        self.disks.last().map_or(0, |d| d.index)
    }

    /// Members of logical disk `index`.
    pub fn members(&self, index: u32) -> impl Iterator<Item = &MountDisk> {
        self.disks.iter().filter(move |d| d.index == index)
    }

    pub fn member(&self, index: u32, member: u8) -> Option<&MountDisk> {
        self.disks
            .iter()
            .find(|d| d.index == index && d.member == member)
    }
}

/// Members sorted by `(index, member)`, indices `1..=n` without gaps,
/// members `0..k` (`k <= MAX_MIRRORS`) per index.
fn disks_ok(disks: &[MountDisk]) -> bool {
    let mut prev: Option<(u32, u8)> = None;
    for d in disks {
        let next = match prev {
            None => d.index == 1 && d.member == 0,
            Some((i, m)) => {
                (d.index == i && u16::from(d.member) == u16::from(m) + 1)
                    || (u64::from(d.index) == u64::from(i) + 1 && d.member == 0)
            }
        };
        if !next
            || d.member >= MAX_MIRRORS
            || d.state > disk_state::REMOVED
            || d.dev.0.len() > MAX_DEV_PATH
            || d.dev.0.contains(&0)
            || (d.dev.0.is_empty() && d.server == 0)
        {
            return false;
        }
        prev = Some((d.index, d.member));
    }
    true
}

/// One disk of a new file system.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct MkfsDisk {
    pub disk: MountDisk,
    /// Failure group.
    pub fg: u32,
    /// Storage pool (index into [`Mkfs::pools`]) and usage (`DiskUsage`
    /// as u8, §7.4).
    pub pool: u16,
    pub usage: u8,
}

/// Most storage pools per file system.
pub const MAX_POOLS: usize = 16;

/// Create a file system (`MKFS`, §18). The module writes it through its
/// own disk access paths, so disks attached to other nodes work as well.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct Mkfs {
    pub fs_name: Bytes,
    pub fs_id: [u8; 16],
    /// The node formatting (it reaches remote disks through their servers).
    pub local: NodeId,
    pub cluster_id: [u8; 16],
    pub hash_salt: [u8; 16],
    pub log_slots: u32,
    pub journal_bytes: u64,
    pub now_ns: u64,
    /// Copies of each data block in the block map (§12, §12.1): new
    /// files' default and the most any file may have (fixed).
    pub data_copies: u8,
    pub max_data_copies: u8,
    /// Copies of each metadata block (§12, GPFS `-m`/`-M`).
    pub meta_copies: u8,
    pub max_meta_copies: u8,
    /// Copies of each log slot's journal (§8; 0: auto `min(2, metadata FGs)`).
    pub log_copies: u8,
    /// Sorted by `(disk.index, disk.member)` as in [`MountPrepare`];
    /// every disk must carry a free label of `cluster_id`, or with
    /// `force`, any label of its NSD in `cluster_id`.
    pub disks: Vec<MkfsDisk>,
    /// Format NSDs whose label still names a file system. The caller has
    /// checked that the configuration no longer has that file system
    /// (`tess fs create --force`).
    pub force: bool,
    /// Pool names; pool 0 is `system`.
    pub pools: Vec<Bytes>,
    /// Pool new files go to without a placement rule.
    pub default_pool: u16,
    /// Optional fast-tier pool for per-file offset tiering (§6.3, §17.2).
    pub fast_tier_pool: Option<u16>,
    /// Use at most this many bytes of each disk's data area (0: all of
    /// it). Small file systems for tests (`tess fs create --size`).
    pub max_disk_bytes: u64,
    /// Make the quota files (`tess fs create --quota`, §16.3).
    pub quota: bool,
    /// Initial inode alloc map regions (`0`: sized from capacity, §7.5).
    pub n_ino_regions: u32,
    /// Inode record size in bytes (`0`: default 1024; supported: 1024 or 2048, §7.5).
    pub inode_size: u32,
    /// log2 of regular-file data block size (`0`: default 16 = 64 KiB; `16..=24`, §7.6).
    pub data_block_shift: u8,
    /// Enable per-file-system data block CRC32C (`INCOMPAT_DATA_CSUM`, §7.6).
    pub data_csum: bool,
}

impl Mkfs {
    pub fn check(&self) -> Result<(), WireError> {
        self.prepare().check()?;
        if self.log_slots == 0
            || self.journal_bytes == 0
            || self.n_ino_regions > (1 << 20)
            || !matches!(self.inode_size, 0 | 1024 | 2048)
            || !(self.data_block_shift == 0 || (16..=24).contains(&self.data_block_shift))
            || self.pools.is_empty()
            || self.pools.len() > MAX_POOLS
            || usize::from(self.default_pool) >= self.pools.len()
            || self
                .fast_tier_pool
                .is_some_and(|p| usize::from(p) >= self.pools.len())
            || self
                .disks
                .iter()
                .any(|d| usize::from(d.pool) >= self.pools.len() || d.usage > 3)
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }

    /// The disks as a mount request (for opening them).
    pub fn prepare(&self) -> MountPrepare {
        MountPrepare {
            fs_name: self.fs_name.clone(),
            fs_id: self.fs_id,
            local: self.local,
            token_server: self.local,
            slot: 0,
            node_pos: 0,
            n_nodes: 1,
            disks: self.disks.iter().map(|d| d.disk.clone()).collect(),
            slot_nodes: Vec::new(),
            policy: Bytes::default(),
            data_copies: 0,
            meta_copies: 0,
            read_first: false,
            write_cache: 0,
            dir_ship: false,
            attr_probe: false,
            file_ship: false,
            tiering: self.fast_tier_pool.is_some(),
            file_heat_period_mins: 0,
            file_heat_loss_pct: 0,
            token_managers: Vec::new(),
            fileset_links: false,
            subblocks: false,
            dir_inline: false,
            logical_log: false,
            level15: false,
            epoch: 0,
        }
    }
}

/// Add the last disk of `prepare` (index `prepare.n_disks()`) to a file
/// system unmounted everywhere (`ADD_DISK`, §18). The module opens
/// every disk like a mount, the new one like mkfs (its label must be free
/// and of `cluster_id`, or with `force` name this file system's new disk
/// index from an interrupted add), extends the file system and labels it.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct AddDisk {
    pub prepare: MountPrepare,
    pub cluster_id: [u8; 16],
    pub fg: u32,
    pub pool: u16,
    /// `DiskUsage` as u8.
    pub usage: u8,
}

impl AddDisk {
    pub fn check(&self) -> Result<(), WireError> {
        self.prepare.check()?;
        if self.prepare.n_disks() < 2 || self.usage > 2 {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

/// Scrub file system `fs_name`, mounted on this node (`SCRUB`, §18.5):
/// read every copy of every replicated block and compare them (§12.8),
/// and with `repair` rewrite unreadable or differing copies.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Scrub {
    pub fs_name: Bytes,
    pub repair: bool,
    /// Disks (indices) whose data copies are not a repair's reference
    /// (GPFS `diskReadExclusionList`, §12.8). Data mismatches are
    /// repaired only with at least one.
    pub exclude: Vec<u32>,
}

/// Reply to `SCRUB` (bytes).
#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct ScrubDone {
    pub scanned: u64,
    pub read_errors: u64,
    pub mismatches: u64,
    pub repaired: u64,
}

/// `JobStep.kind` values (§18.2).
/// Argument bit of a `job_kind::REPAIR` job: every copy on the disk is
/// rewritten, not only the stale ones.
pub const REPAIR_ALL: u32 = 1 << 31;

pub mod job_kind {
    /// Spread every file's blocks over the `Ready` data disks of its pool.
    pub const RESTRIPE: u8 = 0;
    /// Move every block off disk `arg` (an `Emptying` disk).
    pub const EMPTY_DISK: u8 = 1;
    /// Move every file's data to pool `arg`.
    pub const MIGRATE: u8 = 2;
    /// Give every block its file's number of copies (§12.1).
    pub const REPLICATE: u8 = 3;
    /// Rewrite every copy on disk `arg` from another copy (the disk
    /// missed writes while it was down, §12.7).
    pub const REPAIR: u8 = 4;
    /// Give every metadata block the file system's metadata copies
    /// (`tess fs set-copies --meta`, GPFS `mmchfs -m` + `mmrestripefs -R`).
    pub const REPLICATE_META: u8 = 5;
    /// Evaluate and execute the file system's storage policy on its
    /// policy coordinator (`tess policy run <fs>`, §17.3, §18.2).
    pub const POLICY: u8 = 6;
    /// Reclaim free 64 KiB blocks via `NsdDiscard` across allocation regions
    /// (`tess fs trim <fs>`, feature level 16, §18.2). `arg == 0` covers
    /// every pool; `arg == pool_id + 1` covers pool `pool_id` only.
    pub const TRIM: u8 = 7;
}

/// One chunk of a parallel admin job (`JOB_STEP`, §18.2): process the
/// inodes `from_ino..to_ino` of file system `fs_name`, mounted on this
/// node. Idempotent.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct JobStep {
    pub fs_name: Bytes,
    pub kind: u8,
    pub arg: u32,
    pub from_ino: u64,
    pub to_ino: u64,
}

/// Reply to `JOB_STEP`.
#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct JobStepDone {
    /// Inodes of the chunk visited.
    pub inodes: u64,
    /// Blocks moved.
    pub moved: u64,
    /// One past the largest possible inode number: chunks end there.
    pub max_ino: u64,
}

/// `DiskState::status` that starts a repair of the disk (§12.7): raises
/// its started repair generation.
pub const DISK_REPAIR_BEGIN: u8 = 0xf0;
/// `DiskState::status` that completes a repair of the disk: misses
/// recorded before it began are retired.
pub const DISK_REPAIR_END: u8 = 0xf1;

/// Change the state of disk `index` of file system `fs_name`, mounted on
/// this node (`DISK_STATE`, §18.2): `status` is a `DiskStatus`, or
/// [`DISK_REPAIR_BEGIN`] / [`DISK_REPAIR_END`].
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct DiskState {
    pub fs_name: Bytes,
    pub index: u32,
    pub status: u8,
}

/// Reply to `DISK_STATE`: blocks still in use on the disk.
#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct DiskStateDone {
    pub used_blocks: u64,
}

/// Check file system `fs_name` (`FSCK`, §18.5). It must be unmounted on
/// every node.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Fsck {
    pub fs_name: Bytes,
    pub repair: bool,
}

/// Grow file system `fs_name` to `target` log slots (`ADD_SLOTS`,
/// §18.3): through its mount on this node, or alone while it is
/// unmounted on every node.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct AddSlots {
    pub fs_name: Bytes,
    pub target: u32,
}

/// Raise file system `fs_name` to at least `target_regions` inode allocation
/// map regions (`SET_MAX_INODES`, §18.3, GPFS `mmchfs --inode-limit`).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct SetMaxInodes {
    pub fs_name: Bytes,
    pub target_regions: u32,
}

/// Most problem lines carried by an [`FsckReport`].
pub const MAX_FSCK_LINES: usize = 200;

/// Reply to `FSCK`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct FsckReport {
    pub inodes: u64,
    pub dirs: u64,
    pub blocks: u64,
    pub repaired: u64,
    /// All problems found; only the first [`MAX_FSCK_LINES`] are in
    /// `problems`.
    pub n_problems: u64,
    pub problems: Vec<Bytes>,
    /// Orphans found (freed with `repair`).
    pub orphans: u64,
}

/// Quota limits of one id (0 = none, §16.3).
#[derive(Wire, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct QuotaLimits {
    pub hard_bytes: u64,
    pub soft_bytes: u64,
    pub hard_inodes: u64,
    pub soft_inodes: u64,
}

/// Quota request on file system `fs_name`, mounted on this node
/// (`QUOTA`, §16.3): `op` 0 sets `limits` of `(kind, id)`, 1 reads it, 2
/// reports every id of `kind`. `kind`: 0 user, 1 group.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Quota {
    pub fs_name: Bytes,
    pub op: u8,
    pub kind: u8,
    pub id: u32,
    pub limits: QuotaLimits,
}

#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct QuotaUsage {
    pub kind: u8,
    pub id: u32,
    pub used_bytes: u64,
    pub used_inodes: u64,
    pub limits: QuotaLimits,
    pub grace_until_ns: u64,
}

/// Reply to `QUOTA`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct QuotaReply {
    pub entries: Vec<QuotaUsage>,
}

/// `FilesetReq.op` values (§16.2).
pub mod fileset_op {
    /// Make the empty existing directory `path` the root of new fileset `name`.
    pub const CREATE: u8 = 0;
    /// Delete fileset `name` of the file system holding `path`.
    pub const DELETE: u8 = 1;
    /// Filesets of the file system holding `path`.
    pub const LIST: u8 = 2;
    /// The fileset of `path`.
    pub const OF: u8 = 3;
    /// Link unlinked fileset `name` at new junction path `path` (`mmlinkfileset`).
    pub const LINK: u8 = 4;
    /// Unlink linked fileset `name` on mount `path` (`mmunlinkfileset`).
    pub const UNLINK: u8 = 5;
    /// Set or clear (`0`) `max_inodes` of independent fileset `name` on mount `path`.
    pub const SET_MAX_INODES: u8 = 6;
    /// Create unlinked fileset `name` on mount `path` (`mmcrfileset` without `-J`).
    pub const CREATE_UNLINKED: u8 = 7;
    /// Create fileset `name` and link at new junction path `path` (`mmcrfileset` + `-J`).
    pub const CREATE_AT: u8 = 8;
}

/// A fileset request about a mounted file system (`FILESET`, §16.2).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct FilesetReq {
    pub path: Bytes,
    pub op: u8,
    pub name: Bytes,
    /// `CREATE*`: an independent fileset (feature level 7, §16.2).
    pub independent: bool,
    /// `UNLINK`: detach even if busy (`mmunlinkfileset -f`).
    pub force: bool,
    /// `CREATE*`: explicit inode space name for a dependent fileset (`--inode-space`).
    pub space: Bytes,
    /// `CREATE*` / `SET_MAX_INODES`: hard inode limit of an independent space (`0` = none).
    pub max_inodes: u64,
}

impl FilesetReq {
    pub fn check(&self) -> Result<(), WireError> {
        let p = &self.path.0;
        if p.is_empty()
            || p.len() > MAX_POOL_PATH
            || p.contains(&0)
            || self.op > fileset_op::CREATE_AT
            || self.name.0.len() > 64
            || self.name.0.contains(&0)
            || self.space.0.len() > 64
            || self.space.0.contains(&0)
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct FilesetInfo {
    pub id: u32,
    pub name: Bytes,
    pub root_ino: u64,
    pub parent: u32,
    pub created_ns: u64,
    pub used_bytes: u64,
    pub used_inodes: u64,
    /// The root of an inode space (§16.2).
    pub independent: bool,
    /// Usage is counted: the file system has quotas (§16.3). Without,
    /// `used_bytes` and `used_inodes` are 0.
    pub counted: bool,
    /// Detached from the live namespace (`mmcrfileset`, `mmunlinkfileset`).
    pub unlinked: bool,
    /// Being deleted in resumable steps (`mmdelfileset`).
    pub deleting: bool,
    /// Snapshot/inode space (`0` for root space, else an independent fileset id).
    pub inode_space: u32,
    /// Hard inode limit of this independent space (`0` = unlimited).
    pub max_inodes: u64,
    /// Allocated inodes in this independent space (tracked even without quotas).
    pub space_used_inodes: u64,
    /// Relative path of the junction from the mount root (empty for root or unlinked).
    pub junction_path: Bytes,
}

/// Reply to `FILESET`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct FilesetReply {
    pub filesets: Vec<FilesetInfo>,
}

/// `SnapReq.op` values (§16.1).
pub mod snap_op {
    pub const CREATE: u8 = 0;
    pub const DELETE: u8 = 1;
    pub const LIST: u8 = 2;
}

/// A snapshot request about the file system mounted at `path` on this
/// node (`SNAPSHOT`, §16.1).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct SnapReq {
    pub path: Bytes,
    pub op: u8,
    pub name: Bytes,
    /// `CREATE`: the independent fileset it covers (empty: the whole file
    /// system, §16.1).
    pub fileset: Bytes,
    /// `CREATE`: the cluster runs at feature level 7 (§18.4): fileset
    /// snapshots, more than 16 snapshots and ids from 2^15 on.
    pub ext: bool,
}

impl SnapReq {
    pub fn check(&self) -> Result<(), WireError> {
        let p = &self.path.0;
        if p.is_empty()
            || p.len() > MAX_POOL_PATH
            || p.contains(&0)
            || self.op > snap_op::LIST
            || self.name.0.len() > 64
            || self.name.0.contains(&0)
            || self.fileset.0.len() > 64
            || self.fileset.0.contains(&0)
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct SnapInfo {
    pub id: u64,
    pub name: Bytes,
    pub created_ns: u64,
    pub deleting: bool,
    /// Blocks only this snapshot holds (its dead list).
    pub dead_blocks: u64,
    /// The independent fileset it covers (empty: the whole file system).
    pub fileset: Bytes,
}

/// Reply to `SNAPSHOT`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct SnapReply {
    pub snaps: Vec<SnapInfo>,
}

/// `PoolReq.op` values.
pub mod pool_op {
    /// The pool of the file at `path`, and that pool's space.
    pub const GET: u8 = 0;
    /// Move the file's data to `pool` (`tess file migrate`).
    pub const MIGRATE: u8 = 1;
    /// Space of pool `pool` of the file system holding `path`.
    pub const STAT: u8 = 2;
    /// Give the file `pool` copies of each data block (§12.1, `tess file
    /// set-copies`, GPFS `mmchattr -r`): new blocks get them, existing
    /// ones are copied (or their extra copies freed) at once.
    pub const COPIES: u8 = 3;
    /// Set the file's `fast_tier_blocks` range (`tess file set-fast-range`)
    /// and move blocks that belong in another pool (§17.2, §17.3).
    pub const FAST_RANGE: u8 = 4;
    /// Move `(ino, generation)` on the file system at `path` to `pool`
    /// (and optionally update `fast_tier_blocks`), checking generation.
    pub const MIGRATE_INO: u8 = 5;
}

/// Longest path in a [`PoolReq`].
pub const MAX_POOL_PATH: usize = 4096;

/// A storage pool request about a file of a mounted file system (`POOL`,
/// §10.1, §17.3).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct PoolReq {
    pub path: Bytes,
    pub op: u8,
    pub pool: u16,
    pub ino: u64,
    pub generation: u32,
    pub fast_blocks: u32,
    pub set_fast: bool,
}

impl PoolReq {
    pub fn check(&self) -> Result<(), WireError> {
        let p = &self.path.0;
        if p.is_empty()
            || p.len() > MAX_POOL_PATH
            || p.contains(&0)
            || self.op > pool_op::MIGRATE_INO
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

/// Reply to `POOL`.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct PoolReply {
    pub pool: u16,
    pub block_size: u64,
    pub blocks: u64,
    pub free: u64,
    /// Blocks copied by a migration.
    pub moved: u64,
    /// Copies of the file's data blocks (§12.1).
    pub copies: u8,
    /// Blocks `0..fast_blocks` placed in the fast-tier pool (§17.2).
    pub fast_blocks: u32,
    /// Some blocks spilled outside their target tier (§17.2).
    pub ill_placed: bool,
    /// Decayed 16.16 fixed-point `FILE_HEAT` (§17.4).
    pub heat: u32,
}

/// Maximum entries returned in one `ISCAN` batch.
pub const MAX_ISCAN_BATCH: u32 = 512;

/// Sequential batch scan of allocated regular inodes (`ISCAN`, §17.3).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct IscanReq {
    pub path: Bytes,
    pub from_ino: u64,
    pub max: u32,
}

impl IscanReq {
    pub fn check(&self) -> Result<(), WireError> {
        let p = &self.path.0;
        if p.is_empty()
            || p.len() > MAX_POOL_PATH
            || p.contains(&0)
            || self.max == 0
            || self.max > MAX_ISCAN_BATCH
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

/// Attributes of one allocated regular file returned by `ISCAN`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct IscanEntry {
    pub ino: u64,
    pub generation: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub kb_allocated: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub btime: i64,
    pub pool: u16,
    pub fileset: Bytes,
    pub fast_blocks: u32,
    pub ill_placed: bool,
    pub heat: u64,
}

/// Reply to `ISCAN`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct IscanReply {
    pub entries: Vec<IscanEntry>,
    pub next_ino: u64,
    pub done: bool,
}

/// Maximum entries returned in one `DSCAN` batch.
pub const MAX_DSCAN_BATCH: u32 = 256;

/// Stateless sequential batch scan of allocated directories (`DSCAN`, §17.3).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct DscanReq {
    pub path: Bytes,
    pub from_ino: u64,
    pub from_pos: u64,
    pub max: u32,
}

impl DscanReq {
    pub fn check(&self) -> Result<(), WireError> {
        let p = &self.path.0;
        if p.is_empty()
            || p.len() > MAX_POOL_PATH
            || p.contains(&0)
            || self.max == 0
            || self.max > MAX_DSCAN_BATCH
        {
            return Err(WireError::Invalid);
        }
        Ok(())
    }
}

/// One directory entry `(dir_ino -> (ino, ftype, name))` returned by `DSCAN`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct DscanEntry {
    pub dir_ino: u64,
    pub ino: u64,
    pub ftype: u8,
    pub name: Bytes,
}

/// Reply to `DSCAN`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct DscanReply {
    pub entries: Vec<DscanEntry>,
    pub next_ino: u64,
    pub next_pos: u64,
    pub done: bool,
}

/// Upper bound on NSDs served by one node.
pub const MAX_SERVED_NSDS: usize = 1024;

/// One local disk this node serves to others (§13.5).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct ServedNsd {
    pub nsd_id: [u8; 16],
    pub dev: Bytes,
}

/// The NSDs this node serves (`SET_NSDS`); replaces the previous list.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct ServeNsds {
    pub nsds: Vec<ServedNsd>,
}

impl ServeNsds {
    pub fn check(&self) -> Result<(), WireError> {
        let ok = self.nsds.len() <= MAX_SERVED_NSDS
            && self.nsds.iter().all(|d| {
                !d.dev.0.is_empty() && d.dev.0.len() <= MAX_DEV_PATH && !d.dev.0.contains(&0)
            });
        if ok { Ok(()) } else { Err(WireError::Invalid) }
    }
}
