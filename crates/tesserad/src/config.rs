//! Cluster configuration (§14.1) as a TOML document.
//!
//! The configuration is one document, replicated by the Raft group of the
//! quorum nodes (`tesserad::daemon`); `tess` changes it with a
//! compare-and-set on `epoch`. Every committed change bumps `epoch`, which
//! is the membership epoch pushed into the module. Each daemon exports the
//! committed document to `/etc/tessera/cluster.toml` for inspection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tess_core::join::{Claim as JoinClaim, Entry, Owner};
use tess_proto::ctl::{
    Endpoint, Member, Membership, MountDisk as CtlDisk, MountPrepare, ServeNsds, ServedNsd,
};
use tess_proto::wire::Bytes;

pub const DEFAULT_PATH: &str = "/etc/tessera/cluster.toml";
/// Default kernel data port (TCP).
pub const DEFAULT_PORT: u16 = 1191;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub cluster: Cluster,
    #[serde(default, rename = "node")]
    pub nodes: Vec<NodeConfig>,
    #[serde(default, rename = "nsd")]
    pub nsds: Vec<NsdConfig>,
    #[serde(default, rename = "fs")]
    pub filesystems: Vec<FsConfig>,
    #[serde(default)]
    pub params: Params,
    /// Parallel admin jobs (§18.2), newest last. Changed only by job
    /// commands of the config store, which keep the epoch: a job's
    /// progress is no configuration change.
    #[serde(default, rename = "job", skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<Job>,
    /// Durable multi-step administrative operations (§18.3, `remove-disk` and
    /// `nsd start`), driven by `tesserad` through idempotent stages so killing
    /// the CLI or coordinator mid-way converges cleanly.
    #[serde(default, rename = "op", skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<AdminOp>,
    /// The S3 gateway (§18a): nodes, settings, accounts and buckets.
    #[serde(default, skip_serializing_if = "crate::s3::S3Config::is_unset")]
    pub s3: crate::s3::S3Config,
}

/// Kind of durable multi-step administrative operation (§18.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminOpKind {
    RemoveDisk,
    NsdStart,
}

/// Stage of an [`AdminOp`] (§18.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminOpStage {
    /// `RemoveDisk`: mark disk `Emptying` in on-disk disk table.
    Mark,
    /// `RemoveDisk`: run `EMPTY_DISK` job to move blocks off the disk.
    Move,
    /// `RemoveDisk`: mark disk `Removed` in on-disk disk table.
    Remove,
    /// `RemoveDisk`: record disk index in `FsConfig::removed`.
    Config,
    /// `NsdStart`: transition NSD to `Recovering` and wait for `view_epoch`.
    Recovering,
    /// `NsdStart`: run `DISK_REPAIR_BEGIN` → `REPAIR` job → `DISK_REPAIR_END`.
    Repair,
    /// `NsdStart`: transition NSD from `Recovering` to `Up`.
    Up,
    /// Completed cleanly.
    Done,
    /// Terminated with an error.
    Failed,
}

impl AdminOpStage {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed)
    }
}

/// Maximum finished/failed [`AdminOp`] records retained in configuration.
const OPS_KEPT: usize = 32;

/// A resumable multi-step administrative operation stored in Raft config (§18.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminOp {
    pub id: u64,
    pub kind: AdminOpKind,
    /// File system name (`RemoveDisk`) or NSD name (`NsdStart`).
    pub target: String,
    /// NSD name for `RemoveDisk`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub disk: String,
    /// 1-based disk index in the file system for `RemoveDisk`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub disk_index: u32,
    /// `--force` flag for `RemoveDisk`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force: bool,
    pub stage: AdminOpStage,
    /// Active job id during `Move` or `Repair` (0 if not yet submitted).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub job_id: u64,
    /// Index into affected file systems during `NsdStart::Repair`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fs_cursor: u32,
    /// `NsdStart::Repair`: view the file system manager must be in, with no
    /// node to recover, before the repair of the file system begins (0: it
    /// is, [`repair_clear`]).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub wait_epoch: u64,
    /// Failure description when `stage == Failed`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// A parallel admin job (§18.2, C.8): a whole file system's inodes in
/// chunks, claimed by the nodes that mount it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub id: u64,
    pub fs: String,
    /// `job_kind` (restripe, empty-disk, migrate).
    pub kind: u8,
    pub arg: u32,
    pub state: JobState,
    /// Inodes per chunk.
    pub chunk: u64,
    /// First inode not handed out yet.
    pub next_ino: u64,
    /// One past the largest inode number, 0 until a chunk reported it.
    pub max_ino: u64,
    /// Chunks being processed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<Claim>,
    /// Chunks to hand out again (their node failed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retry: Vec<(u64, u64)>,
    pub chunks_done: u64,
    pub inodes: u64,
    pub moved: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Running,
    /// Preempted by a higher-priority job on the same file system (feature
    /// level 15+, §18.2); resumed automatically once the higher-priority job ends.
    Paused,
    Done,
    Failed,
    Cancelled,
}

/// Priority tier of an admin job kind (§18.2): higher wins preemption.
/// `repair` > `empty` > `replicate`/`restripe`/`migrate` > `policy`/`trim`.
pub fn job_priority(kind: u8) -> u8 {
    use tess_proto::ctl::job_kind;
    match kind {
        job_kind::REPAIR => 4,
        job_kind::EMPTY_DISK => 3,
        job_kind::REPLICATE | job_kind::REPLICATE_META | job_kind::RESTRIPE | job_kind::MIGRATE => {
            2
        }
        job_kind::POLICY | job_kind::TRIM => 1,
        _ => 0,
    }
}

impl Job {
    /// Total chunks of this job once its range is known (`max_ino != 0`), or
    /// `Some(1)` for single-pass `POLICY` jobs (§18.2).
    pub fn total_chunks(&self) -> Option<u64> {
        if self.kind == tess_proto::ctl::job_kind::POLICY {
            Some(1)
        } else if self.max_ino == 0 || self.chunk == 0 {
            None
        } else {
            Some(self.max_ino.div_ceil(self.chunk))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub node: u32,
    pub from: u64,
    pub to: u64,
    /// The node's incarnation when it claimed: a claim of an earlier one
    /// (the node was declared failed and rejoined, its work died with
    /// it) goes back to the queue.
    #[serde(default)]
    pub incarnation: u32,
}

/// Inodes per block-copy job chunk (§18.2).
pub const JOB_CHUNK: u64 = 16_384;
/// `(pool, region)` units per `trim` job chunk (§18.2).
pub const TRIM_CHUNK: u64 = 1;
/// Finished jobs kept in the configuration.
const JOBS_KEPT: usize = 32;

/// A chunk handed to a node: `(job id, fs, kind, arg, from, to)`.
pub type JobChunk = (u64, String, u8, u32, u64, u64);

/// Whether the repair of a disk of file system `fs` that is recovering since
/// `view` may begin, from the status of the file system manager's module
/// (§12.7). A recovery goes by the disk states of the view it began in: one
/// begun before `view` lists writes for the disk that the repair would not
/// find any more.
pub fn repair_clear(st: &tess_proto::ctl::NodeStatus, fs: &[u8; 16], view: u64) -> bool {
    st.epoch >= view
        && st.ts.iter().any(|t| {
            t.fs_id == *fs
                && t.fsm
                && !t.rebuilding
                && t.blind.is_empty()
                && t.recovering.is_empty()
        })
}

impl ClusterConfig {
    /// Start a job; returns its id. At feature level 15+, a strictly higher-priority
    /// job preempts a lower-priority running job on the same file system to `Paused`.
    pub fn job_submit(&mut self, fs: &str, kind: u8, arg: u32) -> Result<u64, ConfigError> {
        let Some(f) = self.filesystems.iter().find(|f| f.name == fs) else {
            return Err(invalid(format!("no file system {fs}")));
        };
        if kind > tess_proto::ctl::job_kind::TRIM {
            return Err(invalid("unknown job kind"));
        }
        if kind == tess_proto::ctl::job_kind::TRIM {
            if self.cluster.level < TRIM_LEVEL {
                return Err(invalid(format!(
                    "trim needs feature level {TRIM_LEVEL} (tess upgrade commit)"
                )));
            }
            if arg > 0 && f.pool_names().get((arg - 1) as usize).is_none() {
                return Err(invalid(format!("no pool index {} on {fs}", arg - 1)));
            }
        }
        let pri = job_priority(kind);
        let preempt = self.cluster.level >= VIEW_EPOCH_LEVEL;
        if preempt {
            if self.jobs.iter().any(|j| {
                j.fs == fs
                    && matches!(j.state, JobState::Running | JobState::Paused)
                    && job_priority(j.kind) >= pri
            }) {
                return Err(invalid(format!(
                    "a job of equal or higher priority is already active on {fs}"
                )));
            }
            for j in &mut self.jobs {
                if j.fs == fs && j.state == JobState::Running && job_priority(j.kind) < pri {
                    j.state = JobState::Paused;
                }
            }
        } else if self
            .jobs
            .iter()
            .any(|j| j.fs == fs && j.state == JobState::Running)
        {
            return Err(invalid(format!("a job is already running on {fs}")));
        }
        let id = self.jobs.iter().map(|j| j.id).max().unwrap_or(0) + 1;
        self.jobs.push(Job {
            id,
            fs: fs.to_owned(),
            kind,
            arg,
            state: JobState::Running,
            chunk: if kind == tess_proto::ctl::job_kind::TRIM {
                TRIM_CHUNK
            } else {
                JOB_CHUNK
            },
            next_ino: 0,
            max_ino: 0,
            claims: Vec::new(),
            retry: Vec::new(),
            chunks_done: 0,
            inodes: 0,
            moved: 0,
            error: String::new(),
        });
        while self.jobs.len() > JOBS_KEPT {
            match self
                .jobs
                .iter()
                .position(|j| !matches!(j.state, JobState::Running | JobState::Paused))
            {
                Some(i) => {
                    self.jobs.remove(i);
                }
                None => break,
            }
        }
        Ok(id)
    }

    /// Resume the highest-priority `Paused` job on `fs` once no job is `Running`.
    fn job_resume_highest(&mut self, fs: &str) {
        if self
            .jobs
            .iter()
            .any(|j| j.fs == fs && j.state == JobState::Running)
        {
            return;
        }
        let best = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| j.fs == fs && j.state == JobState::Paused)
            .max_by_key(|(_, j)| (job_priority(j.kind), u64::MAX - j.id))
            .map(|(idx, _)| idx);
        if let Some(idx) = best
            && let Some(j) = self.jobs.get_mut(idx)
        {
            j.state = JobState::Running;
        }
    }

    /// Hand node `node`, which mounts `mounted`, a chunk of a running job.
    /// Chunks of nodes declared failed are handed out again first.
    /// Choose the single active node that coordinates policy passes on
    /// `fs_name` (§17.3): prefer `token_server` (the FSM) when active and
    /// mounting `fs_name` read-write so metadata tokens stay local, else the
    /// lowest-id active node mounting `fs_name` read-write.
    pub fn policy_coordinator(&self, fs_name: &str) -> Option<u32> {
        let f = self.filesystems.iter().find(|f| f.name == fs_name)?;
        let fsm = self
            .nodes
            .iter()
            .find(|n| n.name == f.token_server && !n.down && n.mounted.iter().any(|m| m == fs_name))
            .map(|n| n.id);
        fsm.or_else(|| {
            self.nodes
                .iter()
                .filter(|n| !n.down && n.mounted.iter().any(|m| m == fs_name))
                .map(|n| n.id)
                .min()
        })
    }

    /// Pure local check matching [`Self::job_claim`]: whether `node` (mounting
    /// `mounted` read-write) can currently claim any work from a running job.
    /// Used by `tesserad`'s `job_loop` to avoid sending no-op `JobCmd::Claim`
    /// commands through Raft while waiting on another node's chunk (§18.2).
    pub fn has_claimable_job(&self, node: u32, mounted: &[String]) -> bool {
        let live: BTreeMap<u32, u32> = self
            .nodes
            .iter()
            .filter(|n| !n.down)
            .map(|n| (n.id, n.incarnation))
            .collect();
        if !live.contains_key(&node) {
            return false;
        }
        for j in &self.jobs {
            if j.state != JobState::Running || !mounted.contains(&j.fs) {
                continue;
            }
            let has_stale = j
                .claims
                .iter()
                .any(|c| live.get(&c.node) != Some(&c.incarnation));
            let has_live_claim = j
                .claims
                .iter()
                .any(|c| live.get(&c.node) == Some(&c.incarnation));
            if j.kind == tess_proto::ctl::job_kind::POLICY {
                if self.policy_coordinator(&j.fs) != Some(node) {
                    continue;
                }
                if has_live_claim || j.chunks_done > 0 {
                    continue;
                }
                if !j.retry.is_empty() || has_stale || j.next_ino == 0 {
                    return true;
                }
            } else if !j.retry.is_empty() || has_stale {
                return true;
            } else if j.max_ino == 0 && has_live_claim && j.chunks_done == 0 {
                continue;
            } else if j.max_ino == 0 || j.next_ino < j.max_ino {
                return true;
            }
        }
        false
    }

    pub fn job_claim(&mut self, node: u32, mounted: &[String]) -> Option<JobChunk> {
        if let Some(n) = self.nodes.iter_mut().find(|n| n.id == node && !n.down)
            && n.mounted != mounted
        {
            n.mounted = mounted.to_vec();
        }
        // Claims of nodes that are down or rejoined since (a new
        // incarnation): their chunks are claimed again. (A node expelled
        // during the first chunk kept the claim after it rejoined, and
        // every other node waited for that chunk for good, wi13.)
        let live: BTreeMap<u32, u32> = self
            .nodes
            .iter()
            .filter(|n| !n.down)
            .map(|n| (n.id, n.incarnation))
            .collect();
        let &inc = live.get(&node)?;
        let policy_coords: BTreeMap<String, Option<u32>> = self
            .jobs
            .iter()
            .filter(|j| j.state == JobState::Running && j.kind == tess_proto::ctl::job_kind::POLICY)
            .map(|j| (j.fs.clone(), self.policy_coordinator(&j.fs)))
            .collect();
        for j in &mut self.jobs {
            if j.state != JobState::Running || !mounted.contains(&j.fs) {
                continue;
            }
            if j.kind == tess_proto::ctl::job_kind::POLICY
                && policy_coords.get(&j.fs).copied().flatten() != Some(node)
            {
                continue;
            }
            let (lost, kept): (Vec<Claim>, Vec<Claim>) = j
                .claims
                .iter()
                .partition(|c| live.get(&c.node) != Some(&c.incarnation));
            j.claims = kept;
            j.retry.extend(lost.iter().map(|c| (c.from, c.to)));
            let range = if j.kind == tess_proto::ctl::job_kind::POLICY {
                if !j.claims.is_empty() || j.chunks_done > 0 {
                    continue;
                }
                if let Some(r) = j.retry.pop() {
                    r
                } else if j.next_ino == 0 {
                    j.next_ino = u64::MAX;
                    (0, u64::MAX)
                } else {
                    continue;
                }
            } else if let Some(r) = j.retry.pop() {
                r
            } else if j.max_ino == 0 && !j.claims.is_empty() && j.chunks_done == 0 {
                // The size is known once the first chunk is done.
                continue;
            } else if j.max_ino == 0 || j.next_ino < j.max_ino {
                let r = (j.next_ino, j.next_ino + j.chunk);
                j.next_ino = r.1;
                r
            } else {
                continue;
            };
            j.claims.push(Claim {
                node,
                from: range.0,
                to: range.1,
                incarnation: inc,
            });
            return Some((j.id, j.fs.clone(), j.kind, j.arg, range.0, range.1));
        }
        None
    }

    /// Node `node` finished the chunk of job `id` starting at `from`.
    pub fn job_done(
        &mut self,
        id: u64,
        node: u32,
        from: u64,
        inodes: u64,
        moved: u64,
        max_ino: u64,
    ) {
        let mut resume_fs: Option<String> = None;
        {
            let Some(j) = self.jobs.iter_mut().find(|j| j.id == id) else {
                return;
            };
            let before = j.claims.len();
            j.claims.retain(|c| !(c.node == node && c.from == from));
            if j.claims.len() == before {
                return; // handed to another node meanwhile
            }
            // A policy pass stopped early because it was preempted to Paused:
            // re-queue its single whole-FS pass so it runs again when resumed.
            if j.kind == tess_proto::ctl::job_kind::POLICY && j.state == JobState::Paused {
                j.inodes = inodes;
                j.moved = moved;
                if !j.retry.contains(&(0, u64::MAX)) {
                    j.retry.push((0, u64::MAX));
                }
                return;
            }
            j.chunks_done += 1;
            if j.kind == tess_proto::ctl::job_kind::POLICY {
                j.inodes = inodes;
                j.moved = moved;
            } else {
                j.inodes += inodes;
                j.moved += moved;
            }
            j.max_ino = j.max_ino.max(max_ino);
            if matches!(j.state, JobState::Running | JobState::Paused)
                && j.claims.is_empty()
                && j.retry.is_empty()
                && j.max_ino != 0
                && j.next_ino >= j.max_ino
            {
                let was_running = j.state == JobState::Running;
                j.state = JobState::Done;
                if was_running {
                    resume_fs = Some(j.fs.clone());
                }
            }
        }
        if let Some(fs) = resume_fs {
            self.job_resume_highest(&fs);
        }
    }

    /// Live progress update for an active job claim (§17.3, §18.2).
    pub fn job_progress(&mut self, id: u64, node: u32, from: u64, inodes: u64, moved: u64) {
        let Some(j) = self.jobs.iter_mut().find(|j| j.id == id) else {
            return;
        };
        if !matches!(j.state, JobState::Running | JobState::Paused)
            || !j.claims.iter().any(|c| c.node == node && c.from == from)
        {
            return;
        }
        j.inodes = inodes;
        j.moved = moved;
    }

    /// The chunk of job `id` from `from` failed on node `node`.
    pub fn job_fail(&mut self, id: u64, node: u32, from: u64, error: &str) {
        let mut resume_fs = None;
        if let Some(j) = self.jobs.iter_mut().find(|j| j.id == id) {
            j.claims.retain(|c| !(c.node == node && c.from == from));
            if matches!(j.state, JobState::Running | JobState::Paused) {
                let was_running = j.state == JobState::Running;
                j.state = JobState::Failed;
                j.error = format!("node {node}, inodes from {from}: {error}");
                if was_running {
                    resume_fs = Some(j.fs.clone());
                }
            }
        }
        if let Some(fs) = resume_fs {
            self.job_resume_highest(&fs);
        }
    }

    pub fn job_cancel(&mut self, id: u64) -> bool {
        let mut resume_fs = None;
        let cancelled = match self.jobs.iter_mut().find(|j| j.id == id) {
            Some(j) if matches!(j.state, JobState::Running | JobState::Paused) => {
                let was_running = j.state == JobState::Running;
                j.state = JobState::Cancelled;
                j.claims.clear();
                j.retry.clear();
                if was_running {
                    resume_fs = Some(j.fs.clone());
                }
                true
            }
            _ => false,
        };
        if let Some(fs) = resume_fs {
            self.job_resume_highest(&fs);
        }
        cancelled
    }

    /// Raise the committed feature level (§18.4) to `level`: every node
    /// must have reported a build supporting it.
    pub fn upgrade_commit(&mut self, level: u32) -> Result<(), ConfigError> {
        if level < self.cluster.level {
            return Err(invalid(format!(
                "the committed level is {} already",
                self.cluster.level
            )));
        }
        if let Some(n) = self.nodes.iter().find(|n| n.level < level) {
            return Err(invalid(format!(
                "node {} ({}) runs a build of level {} (version {:?}): upgrade it first",
                n.id, n.name, n.level, n.version
            )));
        }
        self.cluster.level = level;
        if level >= VIEW_EPOCH_LEVEL {
            if self.cluster.view_epoch == 0 {
                self.cluster.view_epoch = self.cluster.epoch;
            }
            for a in &mut self.s3.accounts {
                if a.version == 0 {
                    a.version = 1;
                }
            }
            for b in &mut self.s3.buckets {
                if b.version == 0 {
                    b.version = 1;
                }
            }
        }
        Ok(())
    }

    /// Node `node` restarted: its chunks are handed out again.
    pub fn job_release(&mut self, node: u32) {
        for j in &mut self.jobs {
            let (lost, kept): (Vec<Claim>, Vec<Claim>) =
                j.claims.iter().partition(|c| c.node == node);
            j.claims = kept;
            if matches!(j.state, JobState::Running | JobState::Paused) {
                j.retry.extend(lost.iter().map(|c| (c.from, c.to)));
            }
        }
    }
}

/// Cluster-wide tunables (§14.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Params {
    /// Disk lease duration (§14.4): a node may issue I/O only within this
    /// long after it last heard from the config store leader.
    pub lease_ms: u64,
    /// A node the leader has not heard from for this long is declared
    /// failed (§14.3); must exceed `lease_ms` plus the longest I/O time.
    pub failure_ms: u64,
    /// Kernel transport: ping interval of idle peers and dial retry
    /// interval (§13.3).
    pub ping_ms: u64,
    /// Kernel transport: a peer silent this long is treated as down and
    /// calls to it fail (§13.3).
    pub peer_timeout_ms: u64,
    /// Automatic watermark policy check interval in seconds (§17.3; 0: off).
    pub auto_policy_secs: u64,
    /// UTC 5-field cron schedule (or `@hourly`, `@daily`, `@weekly`,
    /// `@monthly`; empty disables) for automatic full policy repack jobs
    /// (§17.3, §18.2).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_repack: String,
    /// UTC 5-field cron schedule (or `@hourly`, `@daily`, `@weekly`,
    /// `@monthly`; empty disables) for automatic cluster space reclamation
    /// (`trim`, feature level 16+, §18.2).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_trim: String,
    /// `FILE_HEAT` tracking period in minutes (§17.4; 0: off).
    pub file_heat_period_mins: u32,
    /// Percentage of `FILE_HEAT` lost per unaccessed period (1..=99, §17.4).
    pub file_heat_loss_pct: u8,
    /// Automatically repair and restart NSDs marked `down` due to `node_fail`
    /// once their server rejoins (§6.4).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub auto_nsd_start: bool,
    /// Automatically lazy-unmount and remount withdrawn or expelled mounts
    /// once the node rejoins (§14.3, §15.5).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub auto_remount: bool,
}

fn default_true() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

impl Default for Params {
    fn default() -> Self {
        Self {
            lease_ms: 10_000,
            failure_ms: 25_000,
            ping_ms: 1_000,
            peer_timeout_ms: 5_000,
            auto_policy_secs: 60,
            auto_repack: String::new(),
            auto_trim: String::new(),
            file_heat_period_mins: 0,
            file_heat_loss_pct: 10,
            auto_nsd_start: true,
            auto_remount: true,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// A labelled disk (§6.1). The full design gives an NSD an ordered server
/// list; this build has exactly one server, the node the disk is attached
/// to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NsdConfig {
    pub name: String,
    /// 32 hex digits, as in the NSD label.
    pub id: String,
    /// Name of the node the disk is attached to.
    pub server: String,
    /// Device path on `server`.
    pub device: String,
    /// Failure group (§6.2).
    pub fg: u32,
    /// Availability (§6.4).
    #[serde(default, skip_serializing_if = "NsdState::is_up")]
    pub state: NsdState,
    /// Why this NSD went `down` (§6.4): only `NodeFail` is auto-repaired
    /// upon rejoin when `params.auto_nsd_start` is true.
    #[serde(default, skip_serializing_if = "NsdDownReason::is_none")]
    pub down_reason: NsdDownReason,
    /// Its next repair visits every inode (§12.7). No longer set (node
    /// failures are covered by write intents, §12.4a); kept for
    /// configurations that have it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full_repair: bool,
}

/// Why an NSD transitioned to [`NsdState::Down`] (§6.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NsdDownReason {
    #[default]
    None,
    /// Explicitly stopped by `tess nsd stop`.
    Admin,
    /// Its server node was declared failed.
    NodeFail,
    /// Its device reported I/O errors.
    IoError,
}

impl NsdDownReason {
    pub fn is_none(&self) -> bool {
        *self == Self::None
    }
}

/// Availability of an NSD (§6.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NsdState {
    #[default]
    Up,
    /// Not used: its server failed, its device failed, or it was stopped.
    /// The other copies of its blocks carry on; it is repaired before it
    /// is used again (§12.7).
    Down,
    /// Written but not read while its repair job runs (§12.7).
    Recovering,
}

impl NsdState {
    fn is_up(&self) -> bool {
        *self == Self::Up
    }

    fn ctl(self) -> u8 {
        match self {
            Self::Up => tess_proto::ctl::disk_state::UP,
            Self::Down => tess_proto::ctl::disk_state::DOWN,
            Self::Recovering => tess_proto::ctl::disk_state::RECOVERING,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsConfig {
    pub name: String,
    /// 32 hex digits.
    pub id: String,
    /// Log slots (§8); `slots` says whose each one is.
    pub log_slots: u32,
    /// Owner of each log slot: a node id, 0 if free (§14.1). Recorded
    /// from feature level 8, when the owners first change; empty, slot
    /// `i` is the `i`-th node in id order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<u32>,
    /// Node running the token server of this file system (§9.7).
    pub token_server: String,
    /// Disks in index order: one NSD name each (replication is per block,
    /// §12). A disk may end in `@pool` (default
    /// `system`) and `:dataOnly`, `:metadataOnly`, `:dataAndMetadata` (the
    /// default; only `system` disks hold metadata, §6.3) or `:descOnly` (a
    /// descriptor copy only, §7.2).
    pub disks: Vec<String>,
    /// Storage pools after `system`, in id order (§10.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<String>,
    /// Pool new files go to without a placement rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_pool: Option<String>,
    /// Optional fast-tier pool for per-file offset tiering (`--fast-tier`, §6.3, §17.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_tier_pool: Option<String>,
    /// Monotonic counter bumped when any node hits data-pool `NoSpace` (§17.3).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub policy_wake: u64,
    /// Policy rules (§17), validated when set.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy: String,
    /// Indices (1-based) of disks removed from the file system (§18.2):
    /// they keep their place in `disks`, hold nothing and are never
    /// opened; their NSDs are free for other use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<u32>,
    /// Copies of each data block of new files (§12.1, `tess fs
    /// set-copies`); 0: the default recorded at `tess fs create`.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub data_copies: u8,
    /// The most copies a data block may have (fixed at `tess fs create`;
    /// 0: not recorded, 3).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub max_copies: u8,
    /// Copies of each metadata block (§12, `tess fs set-copies
    /// --meta`); 0: the default recorded at `tess fs create`.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub meta_copies: u8,
    /// The most metadata copies (fixed at create; 0: not recorded, 3).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub max_meta_copies: u8,
    /// Journal copies per log slot (§8; 0: auto `min(2, metadata FGs)`).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub log_copies: u8,
    /// Which copy of a block a node reads (GPFS `readReplicaPolicy`):
    /// `local` (default) a copy on a disk attached to the node if there
    /// is one, `first` the first copy that is up.
    #[serde(default, skip_serializing_if = "ReadReplica::is_local")]
    pub read_replica: ReadReplica,
    /// Largest piece of a block a synchronous write logs in the journal
    /// before writing it home (the write cache, GPFS
    /// `--write-cache-threshold`, §8.6), bytes: 0 (off, default) to 64 KiB
    /// in steps of 4 KiB. Needs feature level 2.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub write_cache: u32,
}

/// Which copy of a block is read (`FsConfig::read_replica`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadReplica {
    #[default]
    Local,
    First,
}

impl ReadReplica {
    fn is_local(&self) -> bool {
        *self == Self::Local
    }
}

fn is_zero_u8(n: &u8) -> bool {
    *n == 0
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// One disk of a file system as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskSpec<'a> {
    pub nsd: &'a str,
    pub pool: &'a str,
    /// `DiskUsage` as u8 (§7.4).
    pub usage: u8,
}

impl FsConfig {
    /// NSD name of each disk, in index order.
    pub fn nsds(&self) -> Vec<&str> {
        self.specs().into_iter().map(|d| d.nsd).collect()
    }

    /// Whether disk `index` (1-based) was removed.
    pub fn is_removed(&self, index: usize) -> bool {
        self.removed.contains(&(index as u32))
    }

    /// NSD names of the disks not removed.
    pub fn live_nsds(&self) -> Vec<&str> {
        self.nsds()
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !self.is_removed(i + 1))
            .map(|(_, n)| n)
            .collect()
    }

    /// Every disk with its pool and usage.
    pub fn specs(&self) -> Vec<DiskSpec<'_>> {
        self.disks
            .iter()
            .map(|d| {
                let (rest, usage) = match d.rsplit_once(':') {
                    Some((r, "metadataOnly")) => (r, 0),
                    Some((r, "dataOnly")) => (r, 1),
                    Some((r, "dataAndMetadata")) => (r, 2),
                    Some((r, "descOnly")) => (r, 3),
                    Some((r, _)) => (r, u8::MAX),
                    None => (d.as_str(), 2),
                };
                let (nsd, pool) = rest.split_once('@').unwrap_or((rest, "system"));
                DiskSpec { nsd, pool, usage }
            })
            .collect()
    }

    /// Pool names by id: `system` first.
    pub fn pool_names(&self) -> Vec<&str> {
        core::iter::once("system")
            .chain(self.pools.iter().map(String::as_str))
            .collect()
    }

    /// Id of pool `name`.
    pub fn pool_id(&self, name: &str) -> Option<u16> {
        self.pool_names()
            .iter()
            .position(|p| *p == name)
            .map(|i| i as u16)
    }
}

/// Feature level that splits `cluster.view_epoch` from `cluster.epoch` and
/// adds per-entry `ConfigCmd::S3` commands (§14.1, §18a.1).
pub const VIEW_EPOCH_LEVEL: u32 = 15;
/// Feature level that adds `NsdDiscard`, `job_kind::TRIM`, and cron-scheduled
/// automatic trim (`params.auto_trim`) (§13.5, §18.2, §18.4).
pub const TRIM_LEVEL: u32 = 16;
/// Feature level that records which module a node's incarnation belongs to
/// (`node.boot`, `JobCmd::Join`, §14.3).
pub const BOOT_LEVEL: u32 = 17;
/// `node.boot` of an incarnation no module had yet.
const NO_BOOT: &str = "0000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    pub name: String,
    /// 32 hex digits.
    pub id: String,
    /// Configuration document version (CAS baseline; §14.1).
    pub epoch: u64,
    /// Membership/topology view epoch pushed to kernel modules (feature level
    /// 15+, §14.1, §14.3). Zero below feature level 15 (falls back to `epoch`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub view_epoch: u64,
    /// Committed feature level (§18.4): every node runs a build that
    /// supports it; raised by `tess upgrade commit`.
    #[serde(default = "one")]
    pub level: u32,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub id: u32,
    /// Host name; `tesserad` finds its own entry by it.
    pub name: String,
    /// Primary data network endpoint (`ip:port` or `[ipv6]:port`, §13.1).
    pub data: SocketAddr,
    /// Additional data network endpoints for multi-path failover (§13.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_addrs: Vec<SocketAddr>,
    /// Quorum node: a voting member of the config store (§14.1, §14.2).
    #[serde(default)]
    pub quorum: bool,
    /// Manager node (`--manager`, GPFS `mmchnode --manager`, §9.7, §14.1):
    /// eligible for file system manager (FSM) failover and for serving a
    /// subset of the 64 token partitions at feature level 10+.
    #[serde(default, skip_serializing_if = "is_false")]
    pub manager: bool,
    /// Declared failed by the config store leader (§14.3): not part of
    /// the membership pushed to the modules until it rejoins.
    #[serde(default, skip_serializing_if = "is_false")]
    pub down: bool,
    /// Raised when the node's module was started anew and on every rejoin
    /// after `down` (§14.3).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub incarnation: u32,
    /// Boot tag (16 hex digits) of the module `incarnation` belongs to;
    /// zeros: no module had it; empty: not recorded (feature level 17).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub boot: String,
    /// Admin port of `tesserad` (default 1192).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_port: Option<u16>,
    /// Software version and feature level its `tesserad` reported when it
    /// last started (§18.4); empty and 0 until then.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub level: u32,
    /// File systems currently mounted read-write on this node (§17.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounted: Vec<String>,
    /// Per-node X25519 identity public key (64 hex digits, §20.2; empty in legacy mode).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pubkey: String,
}

impl NodeConfig {
    /// What [`tess_core::join`] decides on.
    pub fn join_entry(&self) -> Entry {
        Entry {
            down: self.down,
            inc: self.incarnation,
            owner: match u64::from_str_radix(&self.boot, 16) {
                Ok(0) => Owner::Nobody,
                Ok(b) => Owner::Module(b),
                Err(_) => Owner::Unknown,
            },
        }
    }

    /// Admin endpoint of the node's `tesserad` (same address as the data
    /// network in this build).
    pub fn admin(&self) -> SocketAddr {
        SocketAddr::new(
            self.data.ip(),
            self.admin_port.unwrap_or(crate::proto::ADMIN_PORT),
        )
    }

    /// Primary IPv4 octets for legacy peer-envelope headers (zero for pure IPv6).
    pub fn ipv4_octets(&self) -> [u8; 4] {
        match self.data.ip() {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => self
                .data_addrs
                .iter()
                .find_map(|a| match a.ip() {
                    IpAddr::V4(v4) => Some(v4.octets()),
                    IpAddr::V6(_) => None,
                })
                .unwrap_or([0; 4]),
        }
    }
}

/// Convert a [`SocketAddr`] (IPv4 or IPv6) to a kernel [`Endpoint`] (§13.1).
pub fn socket_to_endpoint(a: SocketAddr) -> Endpoint {
    match a {
        SocketAddr::V4(v4) => Endpoint::v4(v4.ip().octets(), v4.port()),
        SocketAddr::V6(v6) => Endpoint::v6(v6.ip().octets(), v6.port()),
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Parse(String),
    Invalid(String),
}

/// Failure applying a per-entry S3 command (§14.1, §18a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3ApplyError {
    /// Entry `expected_version` did not match the committed entry version.
    Conflict,
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Parse(e) => write!(f, "parse error: {e}"),
            Self::Invalid(e) => write!(f, "invalid configuration: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<std::io::Error> for ConfigError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Most log slots of a file system: their journals are inodes 32–63
/// (§7.4).
pub const MAX_LOG_SLOTS: u32 = 32;

fn invalid(s: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(s.into())
}

impl ClusterConfig {
    pub fn new(name: &str, id: [u8; 16]) -> Self {
        Self {
            cluster: Cluster {
                name: name.to_owned(),
                id: hex(&id),
                epoch: 1,
                view_epoch: 1,
                // Every node of a new cluster runs this build.
                level: tess_proto::FEATURE_LEVEL,
            },
            nodes: Vec::new(),
            nsds: Vec::new(),
            filesystems: Vec::new(),
            params: Params::default(),
            jobs: Vec::new(),
            ops: Vec::new(),
            s3: crate::s3::S3Config::default(),
        }
    }

    /// Effective membership epoch pushed to kernel modules (§14.1, §14.3).
    pub fn view_epoch(&self) -> u64 {
        if self.cluster.view_epoch != 0 {
            self.cluster.view_epoch
        } else {
            self.cluster.epoch
        }
    }

    /// Preserve state owned by non-epoch Raft commands (`ConfigCmd::S3`,
    /// `ConfigCmd::Job`, and runtime node telemetry) when applying a
    /// whole-document `ConfigCmd::Cas` so concurrent updates that did not
    /// advance `cluster.epoch` are never rolled back (§14.1).
    pub fn preserve_non_epoch_state(&mut self, prev: &ClusterConfig) {
        if prev.s3.rev > self.s3.rev {
            self.s3.rev = prev.s3.rev;
            self.s3.accounts = prev.s3.accounts.clone();
            self.s3.buckets = prev.s3.buckets.clone();
        }
        self.jobs = prev
            .jobs
            .iter()
            .filter(|j| self.filesystems.iter().any(|f| f.name == j.fs))
            .cloned()
            .collect();
        for n in &mut self.nodes {
            if let Some(pn) = prev.nodes.iter().find(|p| p.id == n.id) {
                if n.pubkey.is_empty() && !pn.pubkey.is_empty() {
                    n.pubkey = pn.pubkey.clone();
                }
                if !pn.version.is_empty() {
                    n.version = pn.version.clone();
                    n.level = pn.level;
                }
                if n.down == pn.down {
                    n.mounted = pn
                        .mounted
                        .iter()
                        .filter(|m| self.filesystems.iter().any(|f| &f.name == *m))
                        .cloned()
                        .collect();
                }
            }
        }
        for f in &mut self.filesystems {
            if let Some(pf) = prev.filesystems.iter().find(|p| p.id == f.id) {
                f.policy_wake = f.policy_wake.max(pf.policy_wake);
            }
        }
    }

    /// Advance the document epoch and, when `view_changed` is true and the
    /// committed feature level is at least [`VIEW_EPOCH_LEVEL`], advance
    /// `view_epoch` as well.
    pub fn advance_epochs(&mut self, prev: &ClusterConfig, next_doc_epoch: u64) {
        self.cluster.epoch = next_doc_epoch;
        if self.cluster.level >= VIEW_EPOCH_LEVEL {
            let base_view = prev.view_epoch();
            self.cluster.view_epoch = if prev.view_changed(self) {
                base_view + 1
            } else {
                base_view
            };
        } else {
            self.cluster.view_epoch = 0;
        }
    }

    fn bump_view(&mut self) {
        self.cluster.epoch += 1;
        if self.cluster.level >= VIEW_EPOCH_LEVEL {
            self.cluster.view_epoch = self.view_epoch() + 1;
        }
    }

    /// Whether `other` changes any membership or topology state pushed to
    /// kernel modules via `SET_MEMBERSHIP` / `SET_NSDS` (§14.1, §14.6).
    ///
    /// Settings-only changes (policy, copy counts, read policy, file heat,
    /// policy intervals, S3 config, jobs) return `false` so modules update
    /// `MOUNT_PREPARE` without reinstalling membership or triggering
    /// `StaleEpoch` churn.
    pub fn view_changed(&self, other: &ClusterConfig) -> bool {
        if self.cluster.id != other.cluster.id
            || self.params.ping_ms != other.params.ping_ms
            || self.params.peer_timeout_ms != other.params.peer_timeout_ms
        {
            return true;
        }
        if self.nodes.len() != other.nodes.len()
            || self.nodes.iter().zip(&other.nodes).any(|(a, b)| {
                a.id != b.id
                    || a.name != b.name
                    || a.data != b.data
                    || a.data_addrs != b.data_addrs
                    || a.manager != b.manager
                    || a.down != b.down
                    || a.incarnation != b.incarnation
                    || a.boot != b.boot
                    || a.pubkey != b.pubkey
            })
        {
            return true;
        }
        if self.nsds.len() != other.nsds.len()
            || self.nsds.iter().zip(&other.nsds).any(|(a, b)| {
                a.name != b.name
                    || a.id != b.id
                    || a.server != b.server
                    || a.device != b.device
                    || a.fg != b.fg
                    || a.state != b.state
            })
        {
            return true;
        }
        if self.filesystems.len() != other.filesystems.len()
            || self
                .filesystems
                .iter()
                .zip(&other.filesystems)
                .any(|(a, b)| {
                    a.name != b.name
                        || a.id != b.id
                        || a.log_slots != b.log_slots
                        || a.token_server != b.token_server
                        || a.disks != b.disks
                        || a.slots != b.slots
                        || a.removed != b.removed
                })
        {
            return true;
        }
        false
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let c: Self = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        self.validate()?;
        toml::to_string(self).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Write atomically (temp file + rename) so a daemon never reads a
    /// partial file; root's only, as it holds S3 secret keys (§20.4).
    pub fn store(&self, path: &Path) -> Result<(), ConfigError> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let text = self.to_toml()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        // An existing file keeps its mode through open: set it.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(text.as_bytes())?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Return a copy of this configuration scoped for export on `node_name`
    /// (§20.4): nodes not in `s3.nodes` receive no S3 account secrets or
    /// bucket credentials.
    pub fn redacted_for_node(&self, node_name: &str) -> Self {
        let mut out = self.clone();
        let is_s3_node = out.s3.nodes.iter().any(|n| n == node_name);
        if !is_s3_node {
            out.s3.accounts.clear();
            out.s3.buckets.clear();
        }
        out
    }

    /// Write the node-scoped configuration atomically (§20.4): S3 secret keys
    /// are exported only on nodes listed in `s3.nodes`.
    pub fn store_for_node(&self, path: &Path, node_name: &str) -> Result<(), ConfigError> {
        self.validate()?;
        self.redacted_for_node(node_name).store(path)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        parse_hex16(&self.cluster.id)?;
        if self.cluster.epoch == 0 {
            return Err(invalid("epoch must be at least 1"));
        }
        let p = &self.params;
        if p.lease_ms < 1000 || p.failure_ms < p.lease_ms + 1000 {
            return Err(invalid(
                "params: need lease_ms >= 1000 and failure_ms >= lease_ms + 1000",
            ));
        }
        if !(100..=60_000).contains(&p.ping_ms)
            || p.peer_timeout_ms < 2 * p.ping_ms
            || p.peer_timeout_ms > 600_000
        {
            return Err(invalid(
                "params: need 100 <= ping_ms <= 60000 and 2 * ping_ms <= peer_timeout_ms <= 600000",
            ));
        }
        if p.file_heat_loss_pct >= 100 || (p.file_heat_period_mins > 0 && p.file_heat_loss_pct == 0)
        {
            return Err(invalid(
                "params: need 1 <= file_heat_loss_pct <= 99 when file_heat_period_mins > 0",
            ));
        }
        if p.file_heat_period_mins > 0 && self.cluster.level < 9 {
            return Err(invalid("FILE_HEAT needs feature level 9"));
        }
        if !p.auto_repack.is_empty() {
            tess_core::cron::CronExpr::parse(&p.auto_repack)
                .map_err(|e| invalid(format!("params.auto_repack: {e}")))?;
        }
        if !p.auto_trim.is_empty() {
            tess_core::cron::CronExpr::parse(&p.auto_trim)
                .map_err(|e| invalid(format!("params.auto_trim: {e}")))?;
            if self.cluster.level < TRIM_LEVEL {
                return Err(invalid(format!(
                    "params.auto_trim needs feature level {TRIM_LEVEL} (tess upgrade commit)"
                )));
            }
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut addrs = BTreeSet::new();
        for n in &self.nodes {
            if n.id == 0 {
                return Err(invalid("node id 0 is reserved"));
            }
            if !ids.insert(n.id) {
                return Err(invalid(format!("duplicate node id {}", n.id)));
            }
            if n.name.is_empty() || !names.insert(n.name.as_str()) {
                return Err(invalid(format!(
                    "empty or duplicate node name {:?}",
                    n.name
                )));
            }
            if !n.boot.is_empty()
                && (n.boot.len() != NO_BOOT.len() || n.boot.bytes().any(|b| !b.is_ascii_hexdigit()))
            {
                return Err(invalid(format!("node {}: boot is not 16 hex digits", n.id)));
            }
            if n.data.port() == 0 || n.data.ip().is_unspecified() || !addrs.insert(n.data) {
                return Err(invalid(format!("bad or duplicate data address {}", n.data)));
            }
            if n.data_addrs.len() >= tess_proto::ctl::MAX_NODE_ENDPOINTS {
                return Err(invalid(format!(
                    "node {} ({}): at most {} data addresses allowed",
                    n.id,
                    n.name,
                    tess_proto::ctl::MAX_NODE_ENDPOINTS
                )));
            }
            for &extra in &n.data_addrs {
                if extra.port() == 0 || extra.ip().is_unspecified() || !addrs.insert(extra) {
                    return Err(invalid(format!("bad or duplicate data address {extra}")));
                }
            }
            if n.manager && self.cluster.level < 10 {
                return Err(invalid(format!(
                    "node {} ({}): manager role needs feature level 10",
                    n.id, n.name
                )));
            }
            if !n.pubkey.is_empty() {
                let pk = parse_hex32(&n.pubkey)?;
                if pk.iter().all(|&b| b == 0) {
                    return Err(invalid(format!("node {} ({}): zero pubkey", n.id, n.name)));
                }
            }
        }
        let mut nsd_names = BTreeSet::new();
        let mut nsd_ids = BTreeSet::new();
        for d in &self.nsds {
            parse_hex16(&d.id)?;
            if d.name.is_empty() || !nsd_names.insert(d.name.as_str()) || !nsd_ids.insert(&d.id) {
                return Err(invalid(format!("empty or duplicate NSD {:?}", d.name)));
            }
            if !names.contains(d.server.as_str()) {
                return Err(invalid(format!(
                    "NSD {} has unknown server {}",
                    d.name, d.server
                )));
            }
            if !d.device.starts_with('/') {
                return Err(invalid(format!(
                    "NSD {} device must be an absolute path",
                    d.name
                )));
            }
        }
        let mut fs_names = BTreeSet::new();
        let mut used = BTreeSet::new();
        for f in &self.filesystems {
            parse_hex16(&f.id)?;
            if f.name.is_empty() || f.name.len() > 64 || !fs_names.insert(f.name.as_str()) {
                return Err(invalid(format!(
                    "bad or duplicate file system name {:?}",
                    f.name
                )));
            }
            if f.disks.is_empty() || f.log_slots == 0 {
                return Err(invalid(format!(
                    "file system {} needs disks and log slots",
                    f.name
                )));
            }
            if !names.contains(f.token_server.as_str()) {
                return Err(invalid(format!(
                    "file system {}: unknown token server {}",
                    f.name, f.token_server
                )));
            }
            if !f.slots.is_empty() {
                if self.cluster.level < 8 {
                    return Err(invalid(format!(
                        "file system {}: log slot owners need feature level 8",
                        f.name
                    )));
                }
                if f.slots.len() != f.log_slots as usize {
                    return Err(invalid(format!(
                        "file system {}: {} slot owners for {} log slots",
                        f.name,
                        f.slots.len(),
                        f.log_slots
                    )));
                }
                let mut owners = BTreeSet::new();
                if let Some(n) = f.slots.iter().find(|n| **n != 0 && !owners.insert(**n)) {
                    return Err(invalid(format!(
                        "file system {}: node {n} owns two log slots",
                        f.name
                    )));
                }
            }
            if f.log_slots > MAX_LOG_SLOTS {
                return Err(invalid(format!(
                    "file system {}: at most {MAX_LOG_SLOTS} log slots",
                    f.name
                )));
            }
            // It serves the file system's tokens once it has a mount
            // request for it, which only a slot owner gets.
            if let Some(ts) = self.nodes.iter().find(|n| n.name == f.token_server)
                && self.slot_of(f, ts.id).is_none()
            {
                return Err(invalid(format!(
                    "file system {}: its token server {} has no log slot",
                    f.name, f.token_server
                )));
            }
            let pools = f.pool_names();
            if pools.len() > tess_proto::ctl::MAX_POOLS
                || pools.iter().enumerate().any(|(i, p)| {
                    p.is_empty() || p.len() > 32 || pools.iter().skip(i + 1).any(|q| q == p)
                })
            {
                return Err(invalid(format!(
                    "file system {}: bad or duplicate pool names (at most {} pools of 1 to 32 bytes)",
                    f.name,
                    tess_proto::ctl::MAX_POOLS
                )));
            }
            for s in f.specs() {
                if s.usage > 3
                    || f.pool_id(s.pool).is_none()
                    || (s.pool != "system" && s.usage != 1)
                {
                    return Err(invalid(format!(
                        "file system {}: disk {} needs a known pool and usage; disks outside the system pool are dataOnly",
                        f.name, s.nsd
                    )));
                }
            }
            for (i, p) in pools.iter().enumerate() {
                let specs = f.specs();
                let mut mine = specs.iter().filter(|s| s.pool == *p);
                if mine.next().is_none() {
                    return Err(invalid(format!(
                        "file system {}: pool {p} has no disk",
                        f.name
                    )));
                }
                if i == 0
                    && !specs
                        .iter()
                        .any(|s| s.pool == "system" && matches!(s.usage, 0 | 2))
                {
                    return Err(invalid(format!(
                        "file system {}: the system pool needs a disk holding metadata",
                        f.name
                    )));
                }
            }
            let dp = f.default_pool.as_deref().unwrap_or("system");
            if !f
                .specs()
                .iter()
                .any(|s| s.pool == dp && matches!(s.usage, 1 | 2))
            {
                return Err(invalid(format!(
                    "file system {}: default pool {dp} needs a disk holding data",
                    f.name
                )));
            }
            if let Some(ft) = f.fast_tier_pool.as_deref() {
                if self.cluster.level < 9 {
                    return Err(invalid(format!(
                        "file system {}: fast-tier pool needs feature level 9",
                        f.name
                    )));
                }
                if !f
                    .specs()
                    .iter()
                    .any(|s| s.pool == ft && matches!(s.usage, 1 | 2))
                {
                    return Err(invalid(format!(
                        "file system {}: fast-tier pool {ft} needs a disk holding data",
                        f.name
                    )));
                }
            }
            match tess_core::policy::parse(f.policy.as_bytes()) {
                Err(e) => {
                    return Err(invalid(format!(
                        "file system {}: policy at byte {}: {}",
                        f.name, e.at, e.msg
                    )));
                }
                Ok(p) => {
                    if let Some(x) = p.unknown_pool(|name| f.pool_id(name).is_some()) {
                        return Err(invalid(format!(
                            "file system {}: policy names unknown pool {x}",
                            f.name
                        )));
                    }
                    if p.rules.iter().any(|r| r.fast_tier_range.is_some()) {
                        if self.cluster.level < 9 {
                            return Err(invalid(format!(
                                "file system {}: FAST_TIER_RANGE needs feature level 9",
                                f.name
                            )));
                        }
                        if f.fast_tier_pool.is_none() {
                            return Err(invalid(format!(
                                "file system {}: FAST_TIER_RANGE needs a fast-tier pool (--fast-tier)",
                                f.name
                            )));
                        }
                    }
                }
            }
            // Mirror groups (`a+b`) are gone: block copies (§12).
            if let Some(d) = f.disks.iter().find(|d| d.contains('+')) {
                return Err(invalid(format!(
                    "file system {}: disk {d}: one NSD per disk (replicate with block copies, --copies / --meta-copies)",
                    f.name
                )));
            }
            for d in f.live_nsds() {
                if !nsd_names.contains(&d) || !used.insert(d) {
                    return Err(invalid(format!(
                        "file system {}: unknown or shared NSD {d}",
                        f.name
                    )));
                }
            }
        }
        self.s3.validate(&names, self.cluster.level)?;
        Ok(())
    }

    pub fn cluster_id(&self) -> Result<[u8; 16], ConfigError> {
        parse_hex16(&self.cluster.id)
    }

    pub fn node(&self, id: u32) -> Option<&NodeConfig> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn node_by_name(&self, name: &str) -> Option<&NodeConfig> {
        self.nodes.iter().find(|n| n.name == name)
    }

    pub fn resolve_node(&self, name_or_id: &str) -> Option<&NodeConfig> {
        self.node_by_name(name_or_id).or_else(|| {
            let id: u32 = name_or_id.parse().ok()?;
            self.nodes.iter().find(|n| n.id == id)
        })
    }

    /// Candidate manager node ids for file system `f` (§9.7): online `manager`
    /// nodes that own a log slot of `f`, falling back to online `quorum` slot
    /// owners if none, then the lowest-id online slot owner.
    pub fn candidate_managers_for(&self, f: &FsConfig) -> Vec<u32> {
        let eligible = |n: &&NodeConfig| !n.down && self.slot_of(f, n.id).is_some();
        let mut out: Vec<u32> = self
            .nodes
            .iter()
            .filter(eligible)
            .filter(|n| n.manager)
            .map(|n| n.id)
            .collect();
        if out.is_empty() {
            out = self
                .nodes
                .iter()
                .filter(eligible)
                .filter(|n| n.quorum)
                .map(|n| n.id)
                .collect();
        }
        if out.is_empty()
            && let Some(id) = self.nodes.iter().filter(eligible).map(|n| n.id).min()
        {
            out.push(id);
        }
        out.sort_unstable();
        out.dedup();
        out.truncate(tess_proto::ctl::MAX_MEMBERS);
        out
    }

    /// Sorted active token manager pool for file system `f` (§9.7): empty
    /// below feature level 10 (single-server legacy mode).
    pub fn active_managers_for(&self, f: &FsConfig) -> Vec<u32> {
        if self.cluster.level < 10 {
            return Vec::new();
        }
        self.candidate_managers_for(f)
    }

    /// Add a node; the id defaults to the smallest unused one.
    pub fn add_node(
        &mut self,
        id: Option<u32>,
        name: &str,
        data: SocketAddr,
        quorum: bool,
    ) -> Result<u32, ConfigError> {
        self.add_node_with_roles(id, name, data, quorum, false)
    }

    /// [`ClusterConfig::add_node`] with explicit `quorum` and `manager` roles.
    pub fn add_node_with_roles(
        &mut self,
        id: Option<u32>,
        name: &str,
        data: SocketAddr,
        quorum: bool,
        manager: bool,
    ) -> Result<u32, ConfigError> {
        self.add_node_with_addrs(id, name, data, Vec::new(), quorum, manager)
    }

    /// [`ClusterConfig::add_node_with_roles`] with additional data-network endpoints (§13.1).
    pub fn add_node_with_addrs(
        &mut self,
        id: Option<u32>,
        name: &str,
        data: SocketAddr,
        data_addrs: Vec<SocketAddr>,
        quorum: bool,
        manager: bool,
    ) -> Result<u32, ConfigError> {
        let id = match id {
            Some(i) => i,
            None => (1..=u32::MAX)
                .find(|i| self.nodes.iter().all(|n| n.id != *i))
                .ok_or_else(|| invalid("no free node id"))?,
        };
        let mut next = self.clone();
        next.pin_slots();
        next.nodes.push(NodeConfig {
            id,
            name: name.to_owned(),
            data,
            data_addrs,
            quorum,
            manager,
            down: false,
            incarnation: 0,
            boot: if next.cluster.level >= BOOT_LEVEL {
                NO_BOOT.to_owned()
            } else {
                String::new()
            },
            admin_port: None,
            version: String::new(),
            level: 0,
            mounted: Vec::new(),
            pubkey: String::new(),
        });
        next.nodes.sort_by_key(|n| n.id);
        self.slots_kept(&next)?;
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(id)
    }

    /// Set or clear the `manager` role of a node online (GPFS `mmchnode
    /// --manager` / `--nomanager`, §14.1).
    pub fn set_node_manager(&mut self, node: &str, manager: bool) -> Result<u32, ConfigError> {
        if self.cluster.level < 10 {
            return Err(invalid(
                "manager node role needs feature level 10 (tess upgrade commit)",
            ));
        }
        let mut next = self.clone();
        let target_id = next
            .resolve_node(node)
            .map(|n| n.id)
            .ok_or_else(|| invalid(format!("no node {node}")))?;
        if let Some(n) = next.nodes.iter_mut().find(|n| n.id == target_id) {
            if n.manager == manager {
                return Ok(target_id);
            }
            n.manager = manager;
        }
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(target_id)
    }

    /// Move the file system manager (FSM) role of `fs` to `node` online
    /// (GPFS `mmchmgr`, §9.7, §15.2).
    pub fn set_fs_manager(&mut self, fs: &str, node: &str) -> Result<String, ConfigError> {
        if self.cluster.level < 10 {
            return Err(invalid(
                "moving the file system manager needs feature level 10 (tess upgrade commit)",
            ));
        }
        let target = self
            .resolve_node(node)
            .ok_or_else(|| invalid(format!("no node {node}")))?
            .clone();
        if target.down {
            return Err(invalid(format!(
                "node {} ({}) is down",
                target.id, target.name
            )));
        }
        let mut next = self.clone();
        let has_slot = next
            .filesystems
            .iter()
            .find(|f| f.name == fs)
            .ok_or_else(|| invalid(format!("no file system {fs}")))
            .map(|f| next.slot_of(f, target.id).is_some())?;
        if !has_slot {
            next.assign_slot(fs, target.id)?;
            next.cluster.epoch -= 1;
            if next.cluster.level >= VIEW_EPOCH_LEVEL && next.cluster.view_epoch > 0 {
                next.cluster.view_epoch -= 1;
            }
        }
        let f = next
            .filesystems
            .iter_mut()
            .find(|f| f.name == fs)
            .ok_or_else(|| invalid(format!("no file system {fs}")))?;
        f.token_server = target.name.clone();
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(target.name)
    }

    /// Record a labelled NSD.
    pub fn add_nsd(&mut self, d: NsdConfig) -> Result<(), ConfigError> {
        let mut next = self.clone();
        next.nsds.push(d);
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Delete a free NSD from the configuration (GPFS `mmdelnsd`, §6.1).
    ///
    /// Refuses an NSD still referenced by any live disk of any file system or
    /// by an active administrative operation. Disks already recorded in
    /// `FsConfig::removed` keep their slot index without referencing the NSD.
    pub fn delete_nsd(&mut self, name: &str) -> Result<NsdConfig, ConfigError> {
        let pos = self
            .nsds
            .iter()
            .position(|d| d.name == name)
            .ok_or_else(|| invalid(format!("no NSD {name}")))?;
        if let Some(f) = self
            .filesystems
            .iter()
            .find(|f| f.live_nsds().contains(&name))
        {
            return Err(invalid(format!(
                "NSD {name} is in use by file system {}",
                f.name
            )));
        }
        if let Some(op) = self.ops.iter().find(|o| {
            !o.stage.is_terminal()
                && (o.disk == name || (o.kind == AdminOpKind::NsdStart && o.target == name))
        }) {
            return Err(invalid(format!("NSD {name} has active admin op {}", op.id)));
        }
        let mut next = self.clone();
        let removed = next.nsds.remove(pos);
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(removed)
    }

    pub fn node_id(&self, name: &str) -> Result<u32, ConfigError> {
        self.node_by_name(name)
            .map(|n| n.id)
            .ok_or_else(|| invalid(format!("no node {name}")))
    }

    /// The disks node `local` serves to the others (`SET_NSDS`, §13.5).
    pub fn served_nsds(&self, local: u32) -> Result<ServeNsds, ConfigError> {
        let me = self
            .nodes
            .iter()
            .find(|n| n.id == local)
            .ok_or_else(|| invalid(format!("node {local} is not a member")))?;
        let mut nsds = Vec::new();
        for d in self.nsds.iter().filter(|d| d.server == me.name) {
            nsds.push(ServedNsd {
                nsd_id: parse_hex16(&d.id)?,
                dev: Bytes(d.device.clone().into_bytes()),
            });
        }
        let s = ServeNsds { nsds };
        s.check().map_err(|_| invalid("bad NSD list"))?;
        Ok(s)
    }

    pub fn nsd(&self, name: &str) -> Result<&NsdConfig, ConfigError> {
        self.nsds
            .iter()
            .find(|d| d.name == name)
            .ok_or_else(|| invalid(format!("no NSD {name}")))
    }

    /// Record a new file system.
    pub fn add_fs(&mut self, f: FsConfig) -> Result<(), ConfigError> {
        let mut next = self.clone();
        next.filesystems.push(f);
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Forget file system `name`; its disks keep their data until they
    /// are formatted again.
    pub fn remove_fs(&mut self, name: &str) -> Result<(), ConfigError> {
        let before = self.filesystems.len();
        self.filesystems.retain(|f| f.name != name);
        if self.filesystems.len() == before {
            return Err(invalid(format!("no file system {name}")));
        }
        self.bump_view();
        Ok(())
    }

    /// Apply claim `c` of module `boot` for the incarnation of node `id`, made
    /// when that was `inc` (§14.3). Returns the incarnation the module may
    /// join under, or `None` if the claim came too late.
    pub fn claim_incarnation(&mut self, id: u32, c: JoinClaim, inc: u32, boot: u64) -> Option<u32> {
        let records = self.cluster.level >= BOOT_LEVEL;
        let n = self.nodes.iter_mut().find(|n| n.id == id)?;
        let mut e = n.join_entry();
        if !tess_core::join::claim(&mut e, c, inc, boot) {
            return None;
        }
        n.down = e.down;
        n.incarnation = e.inc;
        // An older build refuses a configuration with a field it does not
        // know.
        if records {
            n.boot = format!("{boot:016x}");
        }
        Some(e.inc)
    }

    /// Apply a `JobCmd::Join`: [`Self::claim_incarnation`], and a new view if
    /// that changed anything. Returns whether the incarnation is the module's.
    pub fn apply_join(&mut self, id: u32, c: JoinClaim, inc: u32, boot: u64) -> bool {
        let mut next = self.clone();
        if next.claim_incarnation(id, c, inc, boot).is_none() {
            return false;
        }
        if next != *self {
            next.advance_epochs(self, self.cluster.epoch + 1);
            *self = next;
        }
        true
    }

    /// Declare node `id` failed (§14.3): it leaves the membership, and the
    /// token server role of every file system it served moves to the up
    /// node with the lowest id (§15.2).
    pub fn mark_down(&mut self, id: u32) {
        let Some(name) = self
            .nodes
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.name.clone())
        else {
            return;
        };
        if let Some(n) = self.nodes.iter_mut().find(|n| n.id == id) {
            n.down = true;
            n.mounted.clear();
        }
        // Its disks are unreachable: the other copies carry on (§6.4),
        // where every block keeps one (§12.6). The others stay up and
        // wait for it to come back.
        let mine: Vec<String> = self
            .nsds
            .iter()
            .filter(|d| d.server == name && d.state != NsdState::Down)
            .map(|d| d.name.clone())
            .collect();
        let level = self.cluster.level;
        for n in mine {
            if self.may_go_down(&n)
                && let Some(d) = self.nsds.iter_mut().find(|d| d.name == n)
            {
                d.state = NsdState::Down;
                if level >= VIEW_EPOCH_LEVEL {
                    d.down_reason = NsdDownReason::NodeFail;
                }
            }
        }
        // Writes it was making are in its journal's write intents: its
        // recovery lists them for the down NSDs' repairs (§12.4a).
        // Sticky FSM failover (§15.2, GPFS): each file system whose FSM was on
        // `name` moves to the lowest-id node in its active manager pool (or
        // lowest-id online slot owner below level 10), and stays there when
        // `name` later rejoins unless moved with `tess fs set-manager`.
        let fs_indices: Vec<usize> = self
            .filesystems
            .iter()
            .enumerate()
            .filter(|(_, f)| f.token_server == name)
            .map(|(i, _)| i)
            .collect();
        for idx in fs_indices {
            let heir_id = if let Some(f) = self.filesystems.get(idx) {
                if self.cluster.level >= 10 {
                    self.candidate_managers_for(f).into_iter().next()
                } else {
                    self.nodes
                        .iter()
                        .filter(|n| !n.down && self.slot_of(f, n.id).is_some())
                        .min_by_key(|n| n.id)
                        .map(|n| n.id)
                }
                .or_else(|| {
                    self.nodes
                        .iter()
                        .filter(|n| !n.down)
                        .min_by_key(|n| n.id)
                        .map(|n| n.id)
                })
            } else {
                None
            };
            if let Some(hid) = heir_id
                && let Some(heir_name) = self
                    .nodes
                    .iter()
                    .find(|n| n.id == hid)
                    .map(|n| n.name.clone())
                && let Some(f) = self.filesystems.get_mut(idx)
            {
                f.token_server = heir_name;
            }
        }
    }

    /// Whether NSD `name` may be declared down (§12.6): in every file
    /// system using it, the failure groups with a disk down or recovering,
    /// with this one, stay fewer than its copies of data and of metadata,
    /// so every block keeps an available copy.
    pub fn may_go_down(&self, name: &str) -> bool {
        let fg_of = |n: &str| self.nsds.iter().find(|d| d.name == n).map(|d| d.fg);
        let Some(my_fg) = fg_of(name) else {
            return true;
        };
        self.filesystems.iter().all(|f| {
            let live = f.live_nsds();
            if !live.contains(&name) {
                return true;
            }
            let mut lost: Vec<u32> = vec![my_fg];
            for n in live {
                let gone = self
                    .nsds
                    .iter()
                    .find(|d| d.name == n)
                    .is_some_and(|d| d.state != NsdState::Up);
                if gone
                    && let Some(g) = fg_of(n)
                    && !lost.contains(&g)
                {
                    lost.push(g);
                }
            }
            let copies = u32::from(f.data_copies.max(1).min(f.meta_copies.max(1)));
            (lost.len() as u32) < copies
        })
    }

    /// The mount request of file system `f` for node `local` (§14.6): its
    /// log slot is the one it owns (§14.1), and only disks attached to
    /// `local` get a device path.
    pub fn mount_prepare(&self, f: &FsConfig, local: u32) -> Result<MountPrepare, ConfigError> {
        let pos = self
            .nodes
            .iter()
            .position(|n| n.id == local)
            .ok_or_else(|| invalid(format!("node {local} is not a member")))?;
        let me = &self.nodes.get(pos).ok_or_else(|| invalid("no node"))?.name;
        let slot = self.slot_of(f, local).ok_or_else(|| {
            invalid(format!(
                "file system {} has {} log slots, none for node {local}",
                f.name, f.log_slots
            ))
        })?;
        let mut disks = Vec::new();
        for (i, name) in f.nsds().into_iter().enumerate() {
            if f.is_removed(i + 1) {
                // Never opened; its NSD may be gone or its name reused by a
                // new NSD later, so never resolve `name` in `self.nsds`.
                disks.push(CtlDisk {
                    index: i as u32 + 1,
                    nsd_id: [0; 16],
                    dev: Bytes::default(),
                    server: local,
                    member: 0,
                    state: tess_proto::ctl::disk_state::REMOVED,
                });
                continue;
            }
            let d = self.nsd(name)?;
            disks.push(CtlDisk {
                index: i as u32 + 1,
                nsd_id: parse_hex16(&d.id)?,
                dev: Bytes(if &d.server == me {
                    d.device.clone().into_bytes()
                } else {
                    Vec::new()
                }),
                server: self.node_id(&d.server)?,
                member: 0,
                state: d.state.ctl(),
            });
        }
        let p = MountPrepare {
            fs_name: Bytes(f.name.clone().into_bytes()),
            fs_id: parse_hex16(&f.id)?,
            local,
            token_server: self.node_id(&f.token_server)?,
            slot,
            node_pos: pos as u32,
            n_nodes: self.nodes.len() as u32,
            disks,
            slot_nodes: self.slot_owners(f),
            policy: Bytes(f.policy.clone().into_bytes()),
            data_copies: f.data_copies,
            meta_copies: f.meta_copies,
            read_first: f.read_replica == ReadReplica::First,
            write_cache: f.write_cache,
            dir_ship: self.cluster.level >= 3,
            attr_probe: self.cluster.level >= 4,
            file_ship: self.cluster.level >= 5,
            tiering: self.cluster.level >= 9,
            file_heat_period_mins: if self.cluster.level >= 9 {
                self.params.file_heat_period_mins
            } else {
                0
            },
            file_heat_loss_pct: if self.params.file_heat_loss_pct == 0 {
                10
            } else {
                self.params.file_heat_loss_pct
            },
            token_managers: self.active_managers_for(f),
            fileset_links: self.cluster.level >= 11,
            subblocks: self.cluster.level >= 12,
            dir_inline: self.cluster.level >= 13,
            logical_log: self.cluster.level >= 14,
            level15: self.cluster.level >= VIEW_EPOCH_LEVEL,
            epoch: self.view_epoch(),
        };
        p.check()
            .map_err(|_| invalid(format!("file system {} is not mountable", f.name)))?;
        Ok(p)
    }

    pub fn remove_node(&mut self, id: u32) -> Result<(), ConfigError> {
        if let Some(n) = self.nodes.iter().find(|n| n.id == id)
            && (self.nsds.iter().any(|d| d.server == n.name)
                || self.filesystems.iter().any(|f| f.token_server == n.name))
        {
            return Err(invalid(format!("node {id} still serves NSDs or tokens")));
        }
        let mut next = self.clone();
        // A removed node keeps its slots: its journal may still need
        // replaying (§14.1).
        next.pin_slots();
        let before = next.nodes.len();
        next.nodes.retain(|n| n.id != id);
        if next.nodes.len() == before {
            return Err(invalid(format!("no node {id}")));
        }
        self.slots_kept(&next)?;
        next.bump_view();
        *self = next;
        Ok(())
    }

    /// Owner of each log slot of `f` (a node id, 0: free; §14.1): as
    /// recorded, or slot `i` for the `i`-th node in id order.
    pub fn slot_owners(&self, f: &FsConfig) -> Vec<u32> {
        if !f.slots.is_empty() {
            return f.slots.clone();
        }
        self.nodes
            .iter()
            .take(f.log_slots as usize)
            .map(|n| n.id)
            .collect()
    }

    /// The log slot of node `node` in `f`, if it has one.
    pub fn slot_of(&self, f: &FsConfig, node: u32) -> Option<u16> {
        if node == 0 {
            return None;
        }
        let p = self.slot_owners(f).iter().position(|n| *n == node)?;
        u16::try_from(p).ok()
    }

    /// At feature level 8, record the slot owners of every file system as
    /// they are now, so that no change to the node list moves them.
    fn pin_slots(&mut self) {
        if self.cluster.level < 8 {
            return;
        }
        let owners: Vec<Vec<u32>> = self
            .filesystems
            .iter()
            .map(|f| self.slot_owners(f))
            .collect();
        for (f, mut o) in self.filesystems.iter_mut().zip(owners) {
            if f.slots.is_empty() {
                o.resize(f.log_slots as usize, 0);
                f.slots = o;
            }
        }
    }

    /// Below feature level 8 a node's slot is its position in id order: a
    /// change of the node list that would give a slot to another node
    /// (its journal, maybe not yet replayed) is refused.
    fn slots_kept(&self, next: &ClusterConfig) -> Result<(), ConfigError> {
        for (f, g) in self.filesystems.iter().zip(&next.filesystems) {
            let (a, b) = (self.slot_owners(f), next.slot_owners(g));
            if a.iter().zip(&b).any(|(x, y)| x != y) {
                return Err(invalid(format!(
                    "this would move the log slots of file system {}: commit feature level 8 first (tess upgrade commit)",
                    f.name
                )));
            }
        }
        Ok(())
    }

    /// Choose a single online node to drive automatic NSD repair on `nsd_name`
    /// (§6.4): lowest-id online node mounting every affected file system
    /// read-write, else lowest-id online node mounting any affected file
    /// system, else lowest-id online node (when no file system uses the NSD).
    pub fn auto_nsd_coordinator(&self, nsd_name: &str) -> Option<u32> {
        let fses: Vec<&str> = self
            .filesystems
            .iter()
            .filter(|f| f.live_nsds().contains(&nsd_name))
            .map(|f| f.name.as_str())
            .collect();
        if fses.is_empty() {
            return self.nodes.iter().filter(|n| !n.down).map(|n| n.id).min();
        }
        self.nodes
            .iter()
            .filter(|n| !n.down && fses.iter().all(|fs| n.mounted.iter().any(|m| m == fs)))
            .map(|n| n.id)
            .min()
            .or_else(|| {
                self.nodes
                    .iter()
                    .filter(|n| !n.down && fses.iter().any(|fs| n.mounted.iter().any(|m| m == fs)))
                    .map(|n| n.id)
                    .min()
            })
    }

    /// Coordinator node responsible for advancing durable [`AdminOp`] `op` (§18.3).
    pub fn op_coordinator(&self, op: &AdminOp) -> Option<u32> {
        match op.kind {
            AdminOpKind::RemoveDisk => self
                .nodes
                .iter()
                .filter(|n| !n.down && n.mounted.iter().any(|m| m == &op.target))
                .map(|n| n.id)
                .min(),
            // The file system manager says when a repair may begin (§12.7).
            AdminOpKind::NsdStart if op.stage == AdminOpStage::Repair && op.wait_epoch > 0 => self
                .op_disk(op)
                .and_then(|(f, _)| self.nodes.iter().find(|n| n.name == f.token_server))
                .map(|n| n.id)
                .or_else(|| self.auto_nsd_coordinator(&op.target)),
            AdminOpKind::NsdStart => self.auto_nsd_coordinator(&op.target),
        }
    }

    /// The file system `NsdStart` operation `op` is at, and the disk's index
    /// in it (`None`: past the last).
    pub fn op_disk(&self, op: &AdminOp) -> Option<(&FsConfig, u32)> {
        self.filesystems
            .iter()
            .flat_map(|f| {
                f.nsds()
                    .into_iter()
                    .enumerate()
                    .filter(|(i, n)| *n == op.target && !f.is_removed(i + 1))
                    .map(move |(i, _)| (f, i as u32 + 1))
            })
            .nth(op.fs_cursor as usize)
    }

    fn prune_ops(&mut self) {
        while self.ops.len() > OPS_KEPT {
            match self.ops.iter().position(|o| o.stage.is_terminal()) {
                Some(i) => {
                    self.ops.remove(i);
                }
                None => break,
            }
        }
    }

    /// Submit a durable `remove-disk` operation record (§18.3). Returns its id
    /// (or the existing active op's id if an identical removal is already running).
    pub fn op_submit_remove_disk(
        &mut self,
        fs: &str,
        disk: &str,
        force: bool,
    ) -> Result<u64, ConfigError> {
        let down = self.nsd(disk).is_ok_and(|d| d.state != NsdState::Up);
        if down && !force {
            return Err(invalid(format!(
                "{disk} is not up: start it (tess nsd start), or remove it with --force to make its blocks again from their other copies (blocks with none are lost)"
            )));
        }
        if force && !down {
            return Err(invalid(format!(
                "{disk} is up: --force is for a disk that is down for good (tess nsd stop it first)"
            )));
        }
        let f = self
            .filesystems
            .iter()
            .find(|f| f.name == fs)
            .ok_or_else(|| invalid(format!("no file system {fs}")))?;
        let index = f
            .nsds()
            .iter()
            .enumerate()
            .find(|(i, n)| **n == disk && !f.is_removed(i + 1))
            .map(|(i, _)| i as u32 + 1)
            .ok_or_else(|| invalid(format!("{disk} is not a disk of {fs}")))?;
        if let Some(existing) = self.ops.iter().find(|o| {
            !o.stage.is_terminal()
                && o.kind == AdminOpKind::RemoveDisk
                && o.target == fs
                && o.disk_index == index
        }) {
            return Ok(existing.id);
        }
        let id = self.ops.iter().map(|o| o.id).max().unwrap_or(0) + 1;
        self.ops.push(AdminOp {
            id,
            kind: AdminOpKind::RemoveDisk,
            target: fs.to_owned(),
            disk: disk.to_owned(),
            disk_index: index,
            force,
            stage: AdminOpStage::Mark,
            job_id: 0,
            fs_cursor: 0,
            wait_epoch: 0,
            error: String::new(),
        });
        self.prune_ops();
        Ok(id)
    }

    /// Submit a durable `nsd start` operation record (§18.3). Returns its id
    /// (or the existing active op's id if one is already running for `nsd`).
    pub fn op_submit_nsd_start(&mut self, nsd: &str) -> Result<u64, ConfigError> {
        let d = self.nsd(nsd)?;
        if d.state == NsdState::Up {
            return Err(invalid("NSD is up"));
        }
        if let Some(existing) = self
            .ops
            .iter()
            .find(|o| !o.stage.is_terminal() && o.kind == AdminOpKind::NsdStart && o.target == nsd)
        {
            return Ok(existing.id);
        }
        let id = self.ops.iter().map(|o| o.id).max().unwrap_or(0) + 1;
        self.ops.push(AdminOp {
            id,
            kind: AdminOpKind::NsdStart,
            target: nsd.to_owned(),
            disk: String::new(),
            disk_index: 0,
            force: false,
            stage: AdminOpStage::Recovering,
            job_id: 0,
            fs_cursor: 0,
            wait_epoch: 0,
            error: String::new(),
        });
        self.prune_ops();
        Ok(id)
    }

    /// Stage `Recovering` of `tess nsd start` (§12.7): the disk takes every
    /// write from the view this makes on, which the repair waits for.
    pub fn op_nsd_recovering(&mut self, op: u64) -> Result<(), ConfigError> {
        let view = self.view_epoch();
        let Some(o) = self
            .ops
            .iter_mut()
            .find(|o| o.id == op && o.stage == AdminOpStage::Recovering)
        else {
            return Ok(());
        };
        let d = self
            .nsds
            .iter_mut()
            .find(|d| d.name == o.target)
            .ok_or_else(|| invalid(format!("no NSD {}", o.target)))?;
        let back = d.state == NsdState::Down;
        if back {
            d.state = NsdState::Recovering;
            d.down_reason = NsdDownReason::None;
        }
        o.stage = AdminOpStage::Repair;
        o.fs_cursor = 0;
        o.job_id = 0;
        // Recovering already: every view since has it so, the current one too.
        o.wait_epoch = view + u64::from(back);
        Ok(())
    }

    /// The repair of the file system operation `op` is at may begin.
    pub fn op_nsd_clear(&mut self, op: u64) {
        if let Some(o) = self.ops.iter_mut().find(|o| o.id == op) {
            o.wait_epoch = 0;
        }
    }

    /// Operation `op` is done with file system number `at` of its disk's.
    pub fn op_nsd_next_fs(&mut self, op: u64, at: u32) {
        let view = self.view_epoch();
        if let Some(o) = self.ops.iter_mut().find(|o| o.id == op)
            && o.stage == AdminOpStage::Repair
            && o.fs_cursor == at
        {
            o.fs_cursor += 1;
            o.job_id = 0;
            o.wait_epoch = view;
        }
    }

    /// The jobs still active that repair disk `disk` of file system `fs`.
    pub fn repair_jobs(&self, fs: &str, disk: u32) -> Vec<u64> {
        self.jobs
            .iter()
            .filter(|j| {
                j.fs == fs
                    && j.kind == tess_proto::ctl::job_kind::REPAIR
                    && j.arg & !tess_proto::ctl::REPAIR_ALL == disk
                    && matches!(j.state, JobState::Running | JobState::Paused)
            })
            .map(|j| j.id)
            .collect()
    }

    /// Give node `node` a log slot of file system `fs` (§14.1): the one it
    /// has, or a free one preferring a slot whose primary journal copy lives
    /// on a local metadata disk (§8), falling back to the lowest free slot.
    pub fn assign_slot(&mut self, fs: &str, node: u32) -> Result<u16, ConfigError> {
        let f = self
            .filesystems
            .iter()
            .find(|f| f.name == fs)
            .ok_or_else(|| invalid(format!("no file system {fs}")))?;
        if let Some(s) = self.slot_of(f, node) {
            return Ok(s);
        }
        if self.cluster.level < 8 {
            return Err(invalid(format!(
                "file system {fs} has {} log slots, none for node {node}: commit feature level 8 (tess upgrade commit), then tess fs add-slots {fs}",
                f.log_slots
            )));
        }
        let mut next = self.clone();
        next.pin_slots();
        let node_name = next
            .nodes
            .iter()
            .find(|n| n.id == node)
            .map(|n| n.name.clone());
        let meta_servers: Vec<Option<String>> = next
            .filesystems
            .iter()
            .find(|f| f.name == fs)
            .map(|f| {
                f.specs()
                    .into_iter()
                    .enumerate()
                    .filter(|(i, sp)| {
                        !f.removed.contains(&(*i as u32 + 1))
                            && sp.pool == "system"
                            && matches!(sp.usage, 1 | 2)
                    })
                    .map(|(_, sp)| {
                        next.nsds
                            .iter()
                            .find(|d| d.name == sp.nsd)
                            .map(|d| d.server.clone())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let f = next
            .filesystems
            .iter_mut()
            .find(|f| f.name == fs)
            .ok_or_else(|| invalid(format!("no file system {fs}")))?;
        let local_pick = if let Some(ref me) = node_name
            && !meta_servers.is_empty()
        {
            f.slots.iter().enumerate().find_map(|(s, &owner)| {
                (owner == 0
                    && meta_servers
                        .get(s % meta_servers.len())
                        .and_then(|srv| srv.as_deref())
                        == Some(me.as_str()))
                .then_some(s)
            })
        } else {
            None
        };
        let Some(s) = local_pick.or_else(|| f.slots.iter().position(|n| *n == 0)) else {
            return Err(invalid(format!(
                "file system {fs} has no free log slot for node {node}: run \"tess fs add-slots {fs}\" on a node that mounts it"
            )));
        };
        if let Some(x) = f.slots.get_mut(s) {
            *x = node;
        }
        next.bump_view();
        next.validate()?;
        *self = next;
        u16::try_from(s).map_err(|_| invalid("slot out of range"))
    }

    /// File system `fs` has `n` log slots on disk (`tess fs add-slots`,
    /// §18.3): the configuration follows, the new ones free. Never fewer.
    pub fn set_log_slots(&mut self, fs: &str, n: u32) -> Result<(), ConfigError> {
        if self.cluster.level < 8 {
            return Err(invalid("adding log slots needs feature level 8"));
        }
        let mut next = self.clone();
        next.pin_slots();
        let f = next
            .filesystems
            .iter_mut()
            .find(|f| f.name == fs)
            .ok_or_else(|| invalid(format!("no file system {fs}")))?;
        if n <= f.log_slots {
            return Ok(());
        }
        f.log_slots = n;
        f.slots.resize(n as usize, 0);
        next.bump_view();
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Apply a per-entry S3 command (§14.1, §18a, feature level 15+) without
    /// modifying `cluster.epoch` or `cluster.view_epoch`.
    pub fn apply_s3(&mut self, cmd: crate::proto::S3Cmd) -> Result<u64, S3ApplyError> {
        if self.cluster.level < VIEW_EPOCH_LEVEL {
            return Err(S3ApplyError::Invalid(format!(
                "per-entry S3 commands need feature level {VIEW_EPOCH_LEVEL} (tess upgrade commit)"
            )));
        }
        let s = |b: &Bytes| String::from_utf8_lossy(&b.0).into_owned();
        let mut next = self.s3.clone();
        let out_ver = match cmd {
            crate::proto::S3Cmd::SetSettings {
                nodes,
                port,
                domains,
                region,
            } => {
                next.nodes = nodes.iter().map(s).collect();
                next.port = port;
                next.domains = domains.iter().map(s).collect();
                next.region = s(&region);
                next.rev = next.rev.saturating_add(1);
                next.rev
            }
            crate::proto::S3Cmd::PutAccount {
                expected_version,
                account_toml,
            } => {
                let mut acct: crate::s3::S3Account = toml::from_str(&s(&account_toml))
                    .map_err(|e| S3ApplyError::Invalid(format!("bad S3 account: {e}")))?;
                if expected_version == 0 {
                    if next.accounts.iter().any(|a| a.name == acct.name) {
                        return Err(S3ApplyError::Invalid(format!(
                            "account {} exists",
                            acct.name
                        )));
                    }
                    acct.version = 1;
                    next.accounts.push(acct);
                    next.rev = next.rev.saturating_add(1);
                    1
                } else {
                    let Some(cur) = next.accounts.iter_mut().find(|a| a.name == acct.name) else {
                        return Err(S3ApplyError::Invalid(format!("no account {}", acct.name)));
                    };
                    let cur_ver = cur.version.max(1);
                    if cur_ver != expected_version {
                        return Err(S3ApplyError::Conflict);
                    }
                    let new_ver = cur_ver.saturating_add(1);
                    acct.version = new_ver;
                    *cur = acct;
                    next.rev = next.rev.saturating_add(1);
                    new_ver
                }
            }
            crate::proto::S3Cmd::DelAccount { name } => {
                let name = s(&name);
                if let Some(b) = next.buckets.iter().find(|b| b.account == name) {
                    return Err(S3ApplyError::Invalid(format!(
                        "account {name} owns bucket {}: delete it first",
                        b.name
                    )));
                }
                let before = next.accounts.len();
                next.accounts.retain(|a| a.name != name);
                if next.accounts.len() == before {
                    return Err(S3ApplyError::Invalid(format!("no account {name}")));
                }
                next.rev = next.rev.saturating_add(1);
                next.rev
            }
            crate::proto::S3Cmd::PutBucket {
                expected_version,
                bucket_toml,
            } => {
                let mut bkt: crate::s3::S3Bucket = toml::from_str(&s(&bucket_toml))
                    .map_err(|e| S3ApplyError::Invalid(format!("bad S3 bucket: {e}")))?;
                if expected_version == 0 {
                    if next.buckets.iter().any(|b| b.name == bkt.name) {
                        return Err(S3ApplyError::Invalid(format!(
                            "the bucket exists: {}",
                            bkt.name
                        )));
                    }
                    bkt.version = 1;
                    next.buckets.push(bkt);
                    next.rev = next.rev.saturating_add(1);
                    1
                } else {
                    let Some(cur) = next.buckets.iter_mut().find(|b| b.name == bkt.name) else {
                        return Err(S3ApplyError::Invalid(format!(
                            "the bucket is gone: {}",
                            bkt.name
                        )));
                    };
                    let cur_ver = cur.version.max(1);
                    if cur_ver != expected_version {
                        return Err(S3ApplyError::Conflict);
                    }
                    let new_ver = cur_ver.saturating_add(1);
                    bkt.version = new_ver;
                    *cur = bkt;
                    next.rev = next.rev.saturating_add(1);
                    new_ver
                }
            }
            crate::proto::S3Cmd::DelBucket { name } => {
                let name = s(&name);
                let before = next.buckets.len();
                next.buckets.retain(|b| b.name != name);
                if next.buckets.len() == before {
                    return Err(S3ApplyError::Invalid(format!("no bucket {name}")));
                }
                next.rev = next.rev.saturating_add(1);
                next.rev
            }
        };
        let node_names: BTreeSet<&str> = self.nodes.iter().map(|n| n.name.as_str()).collect();
        next.validate(&node_names, self.cluster.level)
            .map_err(|e| S3ApplyError::Invalid(e.to_string()))?;
        self.s3 = next;
        Ok(out_ver)
    }

    /// The membership view for node `local` (§14.3).
    pub fn membership(&self, local: u32) -> Result<Membership, ConfigError> {
        self.membership_with_key(local, [0; 32])
    }

    /// The membership view for node `local` carrying its local X25519 private
    /// key (`node_privkey`) and every member's published X25519 public key (§20.2).
    pub fn membership_with_key(
        &self,
        local: u32,
        node_privkey: [u8; 32],
    ) -> Result<Membership, ConfigError> {
        let mut members: Vec<Member> = Vec::new();
        for n in self.nodes.iter().filter(|n| !n.down) {
            let pubkey = if n.pubkey.is_empty() {
                [0; 32]
            } else {
                parse_hex32(&n.pubkey)?
            };
            members.push(Member {
                node: n.id,
                tcp: socket_to_endpoint(n.data),
                extra_tcp: n
                    .data_addrs
                    .iter()
                    .copied()
                    .map(socket_to_endpoint)
                    .collect(),
                incarnation: n.incarnation,
                boot: match n.join_entry().owner {
                    Owner::Module(b) => b,
                    Owner::Nobody | Owner::Unknown => 0,
                },
                pubkey,
            });
        }
        members.sort_by_key(|m| m.node);
        let m = Membership {
            cluster_id: self.cluster_id()?,
            epoch: self.view_epoch(),
            local,
            members,
            // The daemon adds the cluster key (it is not in the
            // replicated configuration).
            auth_key: [0; 32],
            node_privkey,
            ping_ms: u32::try_from(self.params.ping_ms).unwrap_or(u32::MAX),
            peer_timeout_ms: u32::try_from(self.params.peer_timeout_ms).unwrap_or(u32::MAX),
        };
        m.check()
            .map_err(|_| invalid(format!("node {local} is not a member")))?;
        Ok(m)
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse_hex16(s: &str) -> Result<[u8; 16], ConfigError> {
    let bad = || invalid(format!("cluster id {s:?} is not 32 hex digits"));
    if s.len() != 32 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (o, ch) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        let t = std::str::from_utf8(ch).map_err(|_| bad())?;
        *o = u8::from_str_radix(t, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

pub fn parse_hex32(s: &str) -> Result<[u8; 32], ConfigError> {
    let bad = || invalid(format!("key {s:?} is not 64 hex digits"));
    if s.len() != 64 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (o, ch) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        let t = std::str::from_utf8(ch).map_err(|_| bad())?;
        *o = u8::from_str_radix(t, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// Parse `ip[:port]` or `[ipv6][:port]` with [`DEFAULT_PORT`] (§13.1).
pub fn parse_endpoint(s: &str) -> Result<SocketAddr, ConfigError> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Ok(SocketAddr::new(IpAddr::V4(ip), DEFAULT_PORT));
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
        return Ok(SocketAddr::new(IpAddr::V6(ip), DEFAULT_PORT));
    }
    Err(invalid(format!("bad address {s:?}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn three() -> ClusterConfig {
        let mut c = ClusterConfig::new("t", [0xab; 16]);
        for i in 1..=3u8 {
            c.add_node(
                None,
                &format!("tessera-{i}"),
                parse_endpoint(&format!("10.88.0.1{i}")).unwrap(),
                true,
            )
            .unwrap();
        }
        c
    }

    /// A node that claimed the first chunk of a job and was declared
    /// failed and rejoined (a new incarnation) gives the chunk back: the
    /// other nodes waited for it for good (wi13).
    #[test]
    fn claims_of_an_earlier_incarnation_go_back() {
        let mut c = three();
        c.filesystems.push(FsConfig {
            name: "fs".into(),
            ..FsConfig::default()
        });
        let id = c.job_submit("fs", 0, 0).unwrap();
        let fs = vec!["fs".to_owned()];
        let (jid, _, _, _, from, _) = c.job_claim(2, &fs).unwrap();
        assert_eq!((jid, from), (id, 0));
        // The size is known only after the first chunk: others wait.
        assert!(c.job_claim(3, &fs).is_none());
        // Node 2 is declared failed and rejoins.
        c.mark_down(2);
        let n = c.nodes.iter_mut().find(|n| n.id == 2).unwrap();
        n.down = false;
        n.incarnation += 1;
        let (_, _, _, _, from, _) = c.job_claim(3, &fs).unwrap();
        assert_eq!(from, 0, "node 3 takes the chunk node 2 lost");
    }

    /// Log slot owners (§14.1). Below feature level 8 a node's slot is
    /// its position, and a node list change that would move one is
    /// refused. At level 8 the owners are recorded when they first change:
    /// a removed node keeps its slot and moves nobody's, a node takes the
    /// lowest free slot, added slots are free.
    #[test]
    fn log_slot_owners() {
        let mut c = three();
        c.add_nsd(NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: hex(&[1; 16]),
            server: "tessera-1".into(),
            device: "/dev/sdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
        })
        .unwrap();
        c.add_fs(FsConfig {
            name: "fs".into(),
            id: hex(&[2; 16]),
            log_slots: 2,
            token_server: "tessera-1".into(),
            disks: vec!["d1".into()],
            ..FsConfig::default()
        })
        .unwrap();
        let f = c.filesystems[0].clone();
        assert_eq!(c.slot_owners(&f), [1, 2]);
        assert_eq!(c.mount_prepare(&f, 2).unwrap().slot, 1);
        // Node 3 has none (its daemon skips the file system).
        assert_eq!(c.slot_of(&f, 3), None);
        assert!(c.mount_prepare(&f, 3).is_err());

        let mut old = c.clone();
        old.cluster.level = 7;
        assert!(old.assign_slot("fs", 3).is_err());
        assert!(old.set_log_slots("fs", 3).is_err());
        let e = old.remove_node(2).unwrap_err().to_string();
        assert!(e.contains("move the log slots"), "{e}");
        old.remove_node(3).unwrap();
        let mut bad = old.clone();
        bad.filesystems[0].slots = vec![1, 2];
        assert!(bad.validate().is_err(), "recorded owners below level 8");

        let e = c.assign_slot("fs", 3).unwrap_err().to_string();
        assert!(e.contains("tess fs add-slots fs"), "{e}");
        c.set_log_slots("fs", 3).unwrap();
        assert_eq!(c.filesystems[0].slots, [1, 2, 0]);
        assert_eq!(c.assign_slot("fs", 3).unwrap(), 2);
        assert_eq!(c.assign_slot("fs", 3).unwrap(), 2);
        let p = c.mount_prepare(&c.filesystems[0], 3).unwrap();
        assert_eq!((p.slot, p.slot_nodes), (2, vec![1, 2, 3]));
        c.remove_node(2).unwrap();
        assert_eq!(c.filesystems[0].slots, [1, 2, 3]);
        assert_eq!(c.mount_prepare(&c.filesystems[0], 3).unwrap().slot, 2);
        // A new node gets no slot of a full file system.
        c.add_node(
            None,
            "tessera-4",
            parse_endpoint("10.88.0.14").unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(c.filesystems[0].slots, [1, 2, 3]);
        // Never fewer; owners distinct; the token server owns one.
        c.set_log_slots("fs", 2).unwrap();
        assert_eq!(c.filesystems[0].log_slots, 3);
        assert!(c.set_log_slots("fs", MAX_LOG_SLOTS + 1).is_err());
        for slots in [vec![1, 3, 3], vec![0, 0, 3], vec![1, 3]] {
            let mut bad = c.clone();
            bad.filesystems[0].slots = slots;
            assert!(bad.validate().is_err());
        }
        assert_eq!(ClusterConfig::parse(&c.to_toml().unwrap()).unwrap(), c);
    }

    #[test]
    fn roundtrip_and_epochs() {
        let c = three();
        assert_eq!(c.cluster.epoch, 4);
        let text = c.to_toml().unwrap();
        assert!(text.contains("[[node]]"));
        assert_eq!(ClusterConfig::parse(&text).unwrap(), c);
        let m = c.membership(2).unwrap();
        assert_eq!(m.members.len(), 3);
        assert_eq!(m.members[2].tcp.ipv4(), [10, 88, 0, 13]);
        assert_eq!(m.members[2].tcp.port, DEFAULT_PORT);
        assert!(c.membership(9).is_err());
    }

    #[test]
    fn rejects_bad_configs() {
        let mut c = three();
        assert!(
            c.add_node(Some(2), "x", parse_endpoint("10.0.0.1").unwrap(), false)
                .is_err()
        );
        assert!(
            c.add_node(
                None,
                "tessera-1",
                parse_endpoint("10.0.0.1").unwrap(),
                false
            )
            .is_err()
        );
        assert!(
            c.add_node(None, "x", parse_endpoint("10.88.0.11").unwrap(), false)
                .is_err()
        );
        assert_eq!(c.cluster.epoch, 4, "failed adds must not bump the epoch");
        c.add_nsd(NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: hex(&[1; 16]),
            server: "tessera-1".into(),
            device: "/dev/sdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
        })
        .unwrap();
        assert!(c.remove_node(1).is_err(), "node 1 serves an NSD");
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[2; 16]),
            log_slots: 3,
            token_server: "tessera-1".into(),
            disks: vec!["d1".into()],
            ..FsConfig::default()
        })
        .unwrap();
        assert!(
            c.add_fs(FsConfig {
                name: "fs1".into(),
                id: hex(&[3; 16]),
                log_slots: 3,
                token_server: "tessera-1".into(),
                disks: vec!["d1".into()],
                ..FsConfig::default()
            })
            .is_err(),
            "NSD already used"
        );
        let f = c.filesystems[0].clone();
        let p1 = c.mount_prepare(&f, 1).unwrap();
        assert_eq!(p1.disks[0].dev.0, b"/dev/sdb");
        let p3 = c.mount_prepare(&f, 3).unwrap();
        assert_eq!((p3.slot, p3.n_nodes), (2, 3));
        assert!(p3.disks[0].dev.0.is_empty());
        assert_eq!((p3.disks[0].server, p3.token_server, p3.local), (1, 1, 3));
        assert_eq!(c.served_nsds(1).unwrap().nsds.len(), 1);
        assert!(c.served_nsds(3).unwrap().nsds.is_empty());
        assert_eq!(ClusterConfig::parse(&c.to_toml().unwrap()).unwrap(), c);
        let e = c.cluster.epoch;
        c.remove_node(2).unwrap();
        assert_eq!(c.cluster.epoch, e + 1);
        assert!(c.remove_node(2).is_err());
        // Mirrors: two NSDs on different nodes per disk.
        for (n, srv) in [
            ("m1", "tessera-1"),
            ("m2", "tessera-3"),
            ("m3", "tessera-3"),
        ] {
            c.add_nsd(NsdConfig {
                full_repair: false,
                name: n.into(),
                id: hex(&[n.as_bytes()[1]; 16]),
                server: srv.into(),
                device: format!("/dev/{n}"),
                fg: 1,
                state: NsdState::Up,
                down_reason: NsdDownReason::None,
            })
            .unwrap();
        }
        let mut mf = FsConfig {
            read_replica: ReadReplica::Local,
            write_cache: 0,
            name: "mir".into(),
            id: hex(&[4; 16]),
            log_slots: 3,
            token_server: "tessera-1".into(),
            disks: vec!["m1+m2".into()],
            ..FsConfig::default()
        };
        assert!(c.add_fs(mf.clone()).is_err(), "mirror groups are gone");
        mf.disks = vec!["m1".into(), "m3".into()];
        c.add_fs(mf.clone()).unwrap();
        // Pools: dataOnly disks outside system, a policy naming known pools.
        let pf = FsConfig {
            read_replica: ReadReplica::Local,
            write_cache: 0,
            name: "pooled".into(),
            id: hex(&[5; 16]),
            log_slots: 3,
            token_server: "tessera-1".into(),
            disks: vec!["p1".into(), "p2@data:dataOnly".into()],
            pools: vec!["data".into()],
            default_pool: Some("data".into()),
            policy: "RULE 'a' SET POOL 'system' WHERE NAME LIKE '%.x'".into(),
            removed: Vec::new(),
            data_copies: 0,
            max_copies: 0,
            meta_copies: 0,
            max_meta_copies: 0,
            slots: Vec::new(),
            ..FsConfig::default()
        };
        for n in ["p1", "p2"] {
            c.add_nsd(NsdConfig {
                full_repair: false,
                name: n.into(),
                id: hex(&[n.as_bytes()[1] + 0x40; 16]),
                server: "tessera-1".into(),
                device: format!("/dev/{n}"),
                fg: 1,
                state: NsdState::Up,
                down_reason: NsdDownReason::None,
            })
            .unwrap();
        }
        let s = pf.specs();
        assert_eq!((s[1].nsd, s[1].pool, s[1].usage), ("p2", "data", 1));
        for bad in [
            vec!["p1".into(), "p2@data".into()],
            vec!["p1:dataOnly".into(), "p2@data:dataOnly".into()],
            vec!["p1".into(), "p2@nope:dataOnly".into()],
            vec!["p1".into()],
        ] {
            let mut b = pf.clone();
            b.disks = bad;
            assert!(c.clone().add_fs(b).is_err());
        }
        let mut b = pf.clone();
        b.policy = "RULE 'a' SET POOL 'nope'".into();
        assert!(c.clone().add_fs(b.clone()).is_err());
        b.policy = "RULE 'a' SET".into();
        assert!(c.clone().add_fs(b).is_err());
        c.add_fs(pf.clone()).unwrap();
        assert_eq!(
            c.mount_prepare(&pf, 1).unwrap().policy.0,
            pf.policy.as_bytes()
        );
        assert_eq!(ClusterConfig::parse(&c.to_toml().unwrap()).unwrap(), c);
        let p = c.mount_prepare(&mf, 1).unwrap();
        assert_eq!(p.disks.len(), 2);
        assert_eq!(
            (p.disks[1].index, p.disks[1].member, p.disks[1].server),
            (2, 0, 3)
        );
        // One copy: m3's blocks have no other, so it stays up when its
        // server fails and waits for it (§12.6).
        c.mark_down(3);
        let p = c.mount_prepare(&mf, 1).unwrap();
        assert_eq!(p.disks[1].state, tess_proto::ctl::disk_state::UP);
        assert!(ClusterConfig::parse("[cluster]\nname='a'\nid='zz'\nepoch=1\n").is_err());
        assert!(
            ClusterConfig::parse(
                "[cluster]\nname='a'\nid='00000000000000000000000000000000'\nepoch=1\nbogus=1\n"
            )
            .is_err()
        );
    }

    /// An NSD goes down only while every block keeps an available copy
    /// (§12.6): with two copies, one failure group at a time; the node
    /// failure that would take a second one leaves its disk up.
    #[test]
    fn nsds_go_down_only_while_a_copy_stays() {
        let mut c = three();
        for (i, n) in ["c1", "c2", "c3"].iter().enumerate() {
            c.nsds.push(NsdConfig {
                name: (*n).into(),
                id: format!("{:032x}", i + 1),
                server: format!("tessera-{}", i + 1),
                device: "/dev/x".into(),
                fg: i as u32 + 1,
                state: NsdState::Up,
                down_reason: NsdDownReason::None,
                full_repair: false,
            });
        }
        c.filesystems.push(FsConfig {
            name: "f".into(),
            disks: vec!["c1".into(), "c2".into(), "c3".into()],
            data_copies: 2,
            meta_copies: 2,
            token_server: "tessera-1".into(),
            ..FsConfig::default()
        });
        assert!(c.may_go_down("c1"));
        c.mark_down(1);
        let st = |c: &ClusterConfig, n: &str| c.nsds.iter().find(|d| d.name == n).unwrap().state;
        assert_eq!(st(&c, "c1"), NsdState::Down);
        // A second failure group would leave blocks without a copy.
        assert!(!c.may_go_down("c2"));
        c.mark_down(2);
        assert_eq!(st(&c, "c2"), NsdState::Up, "stays up, waits for its node");
        assert!(c.nodes.iter().find(|n| n.id == 2).unwrap().down);
        // One copy of metadata: no disk may go down.
        c.filesystems[0].meta_copies = 1;
        c.nsds[0].state = NsdState::Up;
        assert!(!c.may_go_down("c3"));
        // An NSD no file system uses: always.
        c.filesystems.clear();
        assert!(c.may_go_down("c3"));
    }

    #[test]
    fn tiering_and_group_pool_validation() {
        let mut c = three();
        for (i, (n, srv)) in [
            ("t0", "tessera-1"),
            ("t1", "tessera-2"),
            ("t2", "tessera-3"),
        ]
        .iter()
        .enumerate()
        {
            c.add_nsd(NsdConfig {
                full_repair: false,
                name: (*n).into(),
                id: hex(&[(i as u8) + 20; 16]),
                server: (*srv).into(),
                device: format!("/dev/{n}"),
                fg: i as u32 + 1,
                state: NsdState::Up,
                down_reason: NsdDownReason::None,
            })
            .unwrap();
        }
        let mut tf = FsConfig {
            name: "tierfs".into(),
            id: hex(&[0x77; 16]),
            log_slots: 3,
            token_server: "tessera-1".into(),
            disks: vec![
                "t0".into(),
                "t1@fast:dataOnly".into(),
                "t2@slow:dataOnly".into(),
            ],
            pools: vec!["fast".into(), "slow".into()],
            default_pool: Some("slow".into()),
            fast_tier_pool: Some("fast".into()),
            policy: "
                RULE 'g' GROUP POOL 'tiers' IS 'fast' LIMIT(80) THEN 'slow'
                RULE 'p' SET POOL 'slow' FAST_TIER_RANGE(1 MiB)
                RULE 'm' MIGRATE FROM POOL 'tiers' THRESHOLD(80, 60) TO POOL 'tiers' WEIGHT(FILE_HEAT)
            "
            .into(),
            ..FsConfig::default()
        };
        c.params.auto_policy_secs = 15;
        c.params.file_heat_period_mins = 10;
        c.params.file_heat_loss_pct = 20;
        c.add_fs(tf.clone()).unwrap();
        let round = ClusterConfig::parse(&c.to_toml().unwrap()).unwrap();
        assert_eq!(round, c);
        let prep = c.mount_prepare(&c.filesystems[0], 1).unwrap();
        assert!(prep.tiering);
        assert_eq!(prep.file_heat_period_mins, 10);
        assert_eq!(prep.file_heat_loss_pct, 20);

        // Below feature level 9, fast_tier_pool and FILE_HEAT are rejected.
        let mut old = c.clone();
        old.cluster.level = 8;
        assert!(old.validate().is_err());

        // FAST_TIER_RANGE without fast_tier_pool is rejected.
        tf.name = "nofast".into();
        tf.id = hex(&[0x78; 16]);
        tf.fast_tier_pool = None;
        let mut bad = c.clone();
        bad.filesystems.clear();
        assert!(bad.add_fs(tf).is_err());
    }

    #[test]
    fn manager_pool_sticky_failover_and_set_manager() {
        let mut c = ClusterConfig::new("t", [0xcd; 16]);
        // Node 1: quorum only; Node 2 & Node 3: manager nodes; Node 4: client only.
        c.add_node_with_roles(
            Some(1),
            "n1",
            parse_endpoint("10.88.0.11").unwrap(),
            true,
            false,
        )
        .unwrap();
        c.add_node_with_roles(
            Some(2),
            "n2",
            parse_endpoint("10.88.0.12").unwrap(),
            true,
            true,
        )
        .unwrap();
        c.add_node_with_roles(
            Some(3),
            "n3",
            parse_endpoint("10.88.0.13").unwrap(),
            false,
            true,
        )
        .unwrap();
        c.add_node_with_roles(
            Some(4),
            "n4",
            parse_endpoint("10.88.0.14").unwrap(),
            false,
            false,
        )
        .unwrap();
        c.add_nsd(NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: hex(&[0x11; 16]),
            server: "n1".into(),
            device: "/dev/sdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
        })
        .unwrap();
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[0x22; 16]),
            log_slots: 4,
            token_server: "n2".into(),
            disks: vec!["d1".into()],
            ..FsConfig::default()
        })
        .unwrap();

        // Active managers at level 10 are the explicit manager nodes [2, 3].
        let p = c.mount_prepare(&c.filesystems[0], 1).unwrap();
        assert_eq!(p.token_server, 2);
        assert_eq!(p.token_managers, vec![2, 3]);

        // FSM on n2 fails -> fails over to n3 (the remaining manager node, NOT n1!).
        c.mark_down(2);
        assert_eq!(c.filesystems[0].token_server, "n3");
        assert_eq!(
            c.mount_prepare(&c.filesystems[0], 1)
                .unwrap()
                .token_managers,
            vec![3]
        );

        // n2 rejoins -> sticky failover keeps FSM on n3, while n2 rejoins token_managers [2, 3].
        if let Some(n2) = c.nodes.iter_mut().find(|n| n.id == 2) {
            n2.down = false;
            n2.incarnation += 1;
        }
        assert_eq!(c.filesystems[0].token_server, "n3");
        assert_eq!(
            c.mount_prepare(&c.filesystems[0], 1)
                .unwrap()
                .token_managers,
            vec![2, 3]
        );

        // Online set-manager moves FSM to n2 (by id or name), and set_node_manager toggles n1.
        assert_eq!(c.set_fs_manager("fs0", "2").unwrap(), "n2");
        assert_eq!(c.filesystems[0].token_server, "n2");
        assert_eq!(c.set_node_manager("n1", true).unwrap(), 1);
        assert_eq!(
            c.mount_prepare(&c.filesystems[0], 1)
                .unwrap()
                .token_managers,
            vec![1, 2, 3]
        );
        assert_eq!(c.set_node_manager("1", false).unwrap(), 1);
        assert_eq!(c.set_node_manager("2", false).unwrap(), 2);
        assert_eq!(c.set_node_manager("3", false).unwrap(), 3);
        // With zero explicit manager nodes, falls back to online quorum nodes [1, 2].
        assert_eq!(
            c.mount_prepare(&c.filesystems[0], 1)
                .unwrap()
                .token_managers,
            vec![1, 2]
        );

        // Below feature level 10, token_managers is empty and manager=true is rejected.
        let mut legacy = c.clone();
        legacy.cluster.level = 9;
        assert!(legacy.validate().is_ok());
        assert!(
            legacy
                .mount_prepare(&legacy.filesystems[0], 1)
                .unwrap()
                .token_managers
                .is_empty()
        );
        assert!(legacy.set_node_manager("n1", true).is_err());
        assert!(legacy.set_fs_manager("fs0", "n1").is_err());
    }

    #[test]
    fn policy_job_claims_on_fsm_coordinator_and_hands_over_on_failure() {
        let mut c = ClusterConfig::new("t", [0xef; 16]);
        for (id, ip) in [(1, "10.88.0.11"), (2, "10.88.0.12")] {
            c.add_node_with_roles(
                Some(id),
                &format!("n{id}"),
                parse_endpoint(ip).unwrap(),
                true,
                id == 2,
            )
            .unwrap();
        }
        c.add_nsd(NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: hex(&[0x33; 16]),
            server: "n1".into(),
            device: "/dev/sdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
        })
        .unwrap();
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[0x44; 16]),
            log_slots: 4,
            token_server: "n2".into(),
            disks: vec!["d1".into()],
            ..FsConfig::default()
        })
        .unwrap();

        // auto_repack is omitted when empty and round-trips when set.
        let toml0 = c.to_toml().unwrap();
        assert!(!toml0.contains("auto_repack"));
        c.params.auto_repack = "30 20 * * *".into();
        let toml1 = c.to_toml().unwrap();
        assert!(toml1.contains("auto_repack = \"30 20 * * *\""));
        assert_eq!(
            ClusterConfig::parse(&toml1).unwrap().params.auto_repack,
            "30 20 * * *"
        );

        let mounted = vec!["fs0".to_string()];
        for n in &mut c.nodes {
            n.mounted = mounted.clone();
        }
        let jid = c
            .job_submit("fs0", tess_proto::ctl::job_kind::POLICY, 2)
            .unwrap();
        // Node 1 is NOT the FSM coordinator (node 2 is): node 1 cannot claim it.
        assert_eq!(c.job_claim(1, &mounted), None);
        // Node 2 (FSM) claims the whole-FS pass (0, u64::MAX).
        let ch = c.job_claim(2, &mounted).unwrap();
        assert_eq!(
            ch,
            (
                jid,
                "fs0".to_string(),
                tess_proto::ctl::job_kind::POLICY,
                2,
                0,
                u64::MAX
            )
        );
        // No second claim while in flight.
        assert_eq!(c.job_claim(2, &mounted), None);

        // Node 2 goes down mid-pass -> node 1 becomes coordinator and reclaims it!
        c.mark_down(2);
        let ch2 = c.job_claim(1, &mounted).unwrap();
        assert_eq!(ch2.0, jid);
        c.job_done(jid, 1, 0, 120, 48, 1);
        let j = c.jobs.iter().find(|j| j.id == jid).unwrap();
        assert_eq!(j.state, JobState::Done);
        assert_eq!(j.inodes, 120);
        assert_eq!(j.moved, 48);

        // Live `job_progress` updates running policy job counters and `job_done`
        // replaces (rather than double-adding) final counts (§17.3, §18.2).
        let jid2 = c
            .job_submit("fs0", tess_proto::ctl::job_kind::POLICY, 4)
            .unwrap();
        let _ = c.job_claim(1, &mounted).unwrap();
        c.job_progress(jid2, 2, 0, 999, 999); // wrong node -> ignored
        c.job_progress(jid2, 1, 0, 50, 12);
        let jp = c.jobs.iter().find(|j| j.id == jid2).unwrap();
        assert_eq!((jp.inodes, jp.moved), (50, 12));
        c.job_done(jid2, 1, 0, 100, 35, 1);
        let jd = c.jobs.iter().find(|j| j.id == jid2).unwrap();
        assert_eq!((jd.state, jd.inodes, jd.moved), (JobState::Done, 100, 35));
    }

    #[test]
    fn view_epoch_splits_settings_and_s3_commands_keep_epochs_stable() {
        let mut c = ClusterConfig::new("t", [0xaa; 16]);
        c.add_node(Some(1), "n1", parse_endpoint("10.0.0.1").unwrap(), true)
            .unwrap();
        c.add_nsd(NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: hex(&[0x11; 16]),
            server: "n1".into(),
            device: "/dev/vdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
        })
        .unwrap();
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[0x22; 16]),
            log_slots: 4,
            token_server: "n1".into(),
            disks: vec!["d1".into()],
            ..FsConfig::default()
        })
        .unwrap();

        let base_doc = c.cluster.epoch;
        let base_view = c.view_epoch();
        assert_eq!(c.membership(1).unwrap().epoch, base_view);

        // Settings-only CAS change bumps doc epoch, NOT view_epoch.
        let mut settings = c.clone();
        settings.filesystems[0].policy = "RULE 'a' SET POOL 'system'\n".into();
        settings.advance_epochs(&c, base_doc + 1);
        assert_eq!(settings.cluster.epoch, base_doc + 1);
        assert_eq!(settings.view_epoch(), base_view);
        assert_eq!(settings.membership(1).unwrap().epoch, base_view);
        c = settings;

        // Create an S3 account and 1,000 buckets via ConfigCmd::S3: neither
        // cluster.epoch nor view_epoch advances!
        let acct = crate::s3::S3Account {
            name: "app".into(),
            uid: 1000,
            gid: 1000,
            keys: vec![crate::s3::generate_key().unwrap()],
            ..Default::default()
        };
        let v = c
            .apply_s3(crate::proto::S3Cmd::PutAccount {
                expected_version: 0,
                account_toml: Bytes(toml::to_string(&acct).unwrap().into_bytes()),
            })
            .unwrap();
        assert_eq!(v, 1);

        let doc_before = c.cluster.epoch;
        let view_before = c.view_epoch();
        for i in 0..1000u32 {
            let bkt = crate::s3::S3Bucket {
                name: format!("bkt-{i:04}"),
                account: "app".into(),
                path: format!("/mnt/fs0/b{i}"),
                ..Default::default()
            };
            let bv = c
                .apply_s3(crate::proto::S3Cmd::PutBucket {
                    expected_version: 0,
                    bucket_toml: Bytes(toml::to_string(&bkt).unwrap().into_bytes()),
                })
                .unwrap();
            assert_eq!(bv, 1);
        }
        assert_eq!(c.cluster.epoch, doc_before);
        assert_eq!(c.view_epoch(), view_before);
        assert_eq!(c.membership(1).unwrap().epoch, view_before);
        assert_eq!(c.s3.buckets.len(), 1000);
        assert_eq!(c.s3.rev, 1001);

        // Concurrent updates to DIFFERENT buckets do not conflict!
        let mut b0 = c.s3.bucket("bkt-0000").unwrap().clone();
        let mut b1 = c.s3.bucket("bkt-0001").unwrap().clone();
        b0.versioning = "Enabled".into();
        b1.versioning = "Suspended".into();
        assert_eq!(
            c.apply_s3(crate::proto::S3Cmd::PutBucket {
                expected_version: 1,
                bucket_toml: Bytes(toml::to_string(&b0).unwrap().into_bytes()),
            }),
            Ok(2)
        );
        assert_eq!(
            c.apply_s3(crate::proto::S3Cmd::PutBucket {
                expected_version: 1,
                bucket_toml: Bytes(toml::to_string(&b1).unwrap().into_bytes()),
            }),
            Ok(2)
        );
        // Stale-version update to the SAME bucket conflicts.
        assert_eq!(
            c.apply_s3(crate::proto::S3Cmd::PutBucket {
                expected_version: 1,
                bucket_toml: Bytes(toml::to_string(&b0).unwrap().into_bytes()),
            }),
            Err(S3ApplyError::Conflict)
        );

        // Topology change still bumps view_epoch.
        let mut topo = c.clone();
        topo.mark_down(1);
        topo.advance_epochs(&c, c.cluster.epoch + 1);
        assert_eq!(topo.view_epoch(), view_before + 1);

        // Below feature level 15: view_epoch is omitted in TOML.
        let mut legacy = ClusterConfig::new("old", [0xbb; 16]);
        legacy.cluster.level = 14;
        legacy.cluster.view_epoch = 0;
        assert!(!legacy.to_toml().unwrap().contains("view_epoch"));
    }

    /// `tess nsd start` waits for the view that has the disk recovering, in
    /// one update (a second one that corrected it could be lost), and a repair
    /// job of an earlier start is found whatever it was to visit.
    #[test]
    fn nsd_start_waits_for_its_view_and_finds_old_repairs() {
        use tess_proto::ctl::{REPAIR_ALL, job_kind};
        for (state, bump) in [(NsdState::Down, 1), (NsdState::Recovering, 0)] {
            let mut c = ClusterConfig::new("t", [0xcc; 16]);
            c.add_node(Some(1), "n1", parse_endpoint("10.0.0.1").unwrap(), true)
                .unwrap();
            c.add_nsd(NsdConfig {
                full_repair: false,
                name: "d1".into(),
                id: hex(&[0x11; 16]),
                server: "n1".into(),
                device: "/dev/vdb".into(),
                fg: 1,
                state,
                down_reason: NsdDownReason::None,
            })
            .unwrap();
            c.add_fs(FsConfig {
                name: "fs0".into(),
                id: hex(&[0x22; 16]),
                log_slots: 4,
                token_server: "n1".into(),
                disks: vec!["d1".into()],
                ..FsConfig::default()
            })
            .unwrap();
            let id = c.op_submit_nsd_start("d1").unwrap();
            let prev = c.clone();
            c.op_nsd_recovering(id).unwrap();
            c.advance_epochs(&prev, prev.cluster.epoch + 1);
            assert_eq!(c.nsd("d1").unwrap().state, NsdState::Recovering);
            let o = c.ops.iter().find(|o| o.id == id).unwrap();
            assert_eq!(o.stage, AdminOpStage::Repair);
            assert_eq!(o.wait_epoch, c.view_epoch());
            assert_eq!(c.view_epoch(), prev.view_epoch() + bump);

            let j = c
                .job_submit("fs0", job_kind::REPAIR, 1 | REPAIR_ALL)
                .unwrap();
            assert_eq!(c.repair_jobs("fs0", 1), [j]);
            assert!(c.repair_jobs("fs0", 2).is_empty());
            c.job_cancel(j);
            assert!(c.repair_jobs("fs0", 1).is_empty());

            // Each file system's manager lets its repair begin, a node with
            // it mounted begins it.
            c.add_node(Some(2), "n2", parse_endpoint("10.0.0.2").unwrap(), true)
                .unwrap();
            c.nodes[1].mounted = vec!["fs0".into()];
            let at = |c: &ClusterConfig| {
                let o = c.ops.iter().find(|o| o.id == id).unwrap();
                (c.op_coordinator(o), c.op_disk(o).map(|(_, i)| i))
            };
            assert_eq!(at(&c), (Some(1), Some(1)));
            c.op_nsd_clear(id);
            assert_eq!(at(&c), (Some(2), Some(1)));
            c.op_nsd_next_fs(id, 0);
            assert_eq!(at(&c), (Some(2), None));
            assert!(c.ops[0].wait_epoch > 0, "the next one waits too");
        }
    }

    /// No repair begins while a node is recovered by the disk states of a view
    /// before the disk was recovering.
    #[test]
    fn a_repair_waits_for_the_manager_and_its_recoveries() {
        use tess_proto::ctl::{NodeStatus, TsStatus};
        let fs = [7; 16];
        let ts = TsStatus {
            fs_id: fs,
            rebuilding: false,
            pending: vec![],
            blind: vec![],
            recovering: vec![],
            partitions: 1,
            fsm: true,
        };
        let st = |epoch, ts| NodeStatus {
            boot_id: [0; 16],
            epoch,
            local: 1,
            peers: vec![],
            cluster_id: [0; 16],
            ts: vec![ts],
            svc_heartbeat: 0,
        };
        assert!(repair_clear(&st(5, ts.clone()), &fs, 5));
        assert!(!repair_clear(&st(4, ts.clone()), &fs, 5));
        assert!(!repair_clear(&st(5, ts.clone()), &[8; 16], 5));
        for f in [
            |t: &mut TsStatus| t.recovering.push(3),
            |t: &mut TsStatus| t.blind.push(3),
            |t: &mut TsStatus| t.rebuilding = true,
            |t: &mut TsStatus| t.fsm = false,
        ] {
            let mut t = ts.clone();
            f(&mut t);
            assert!(!repair_clear(&st(5, t), &fs, 5));
        }
    }

    #[test]
    fn job_priority_preempts_policy_for_repair_and_resumes_automatically() {
        use tess_proto::ctl::job_kind;
        let mut c = ClusterConfig::new("t", [0xcc; 16]);
        c.add_node(Some(1), "n1", parse_endpoint("10.0.0.1").unwrap(), true)
            .unwrap();
        c.add_nsd(NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: hex(&[0x11; 16]),
            server: "n1".into(),
            device: "/dev/vdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
        })
        .unwrap();
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[0x22; 16]),
            log_slots: 4,
            token_server: "n1".into(),
            disks: vec!["d1".into()],
            ..FsConfig::default()
        })
        .unwrap();
        let mounted = vec!["fs0".to_string()];
        c.nodes[0].mounted = mounted.clone();

        // Start a policy job and claim it.
        let pol = c.job_submit("fs0", job_kind::POLICY, 2).unwrap();
        assert_eq!(c.job_claim(1, &mounted).unwrap().0, pol);
        // Same-priority policy job is rejected.
        assert!(c.job_submit("fs0", job_kind::POLICY, 2).is_err());

        // Submitting a repair preempts the running policy job to Paused.
        let rep = c.job_submit("fs0", job_kind::REPAIR, 1).unwrap();
        assert_eq!(
            c.jobs.iter().find(|j| j.id == pol).unwrap().state,
            JobState::Paused
        );
        assert_eq!(
            c.jobs.iter().find(|j| j.id == rep).unwrap().state,
            JobState::Running
        );
        // Equal-or-lower priority (restripe/empty) is rejected while repair runs.
        assert!(c.job_submit("fs0", job_kind::RESTRIPE, 0).is_err());
        assert!(c.job_submit("fs0", job_kind::EMPTY_DISK, 1).is_err());

        // The paused policy job stops early and reports job_done: re-queued, still Paused!
        c.job_done(pol, 1, 0, 10, 2, 1);
        assert_eq!(
            c.jobs.iter().find(|j| j.id == pol).unwrap().state,
            JobState::Paused
        );

        // Repair claims and completes -> policy job automatically resumes to Running!
        let rch = c.job_claim(1, &mounted).unwrap();
        assert_eq!(rch.0, rep);
        c.job_done(rep, 1, rch.4, 50, 5, 100);
        assert_eq!(
            c.jobs.iter().find(|j| j.id == rep).unwrap().state,
            JobState::Done
        );
        assert_eq!(
            c.jobs.iter().find(|j| j.id == pol).unwrap().state,
            JobState::Running
        );

        // Resumed policy job reclaims its pass and completes cleanly.
        let pch = c.job_claim(1, &mounted).unwrap();
        assert_eq!(pch.0, pol);
        c.job_done(pol, 1, 0, 200, 40, 1);
        assert_eq!(
            c.jobs.iter().find(|j| j.id == pol).unwrap().state,
            JobState::Done
        );
    }

    #[test]
    fn assign_slot_prefers_local_primary_journal_and_node_fail_sets_reason() {
        let mut c = ClusterConfig::new("c", [1; 16]);
        for i in 1..=3u32 {
            c.add_node(
                Some(i),
                &format!("n{i}"),
                format!("10.0.0.{i}:1191").parse().unwrap(),
                true,
            )
            .unwrap();
            c.add_nsd(NsdConfig {
                name: format!("d{i}"),
                id: format!("{i:032x}"),
                server: format!("n{i}"),
                device: format!("/dev/vd{i}"),
                fg: i,
                state: NsdState::Up,
                down_reason: NsdDownReason::None,
                full_repair: false,
            })
            .unwrap();
        }
        let mut fs = FsConfig {
            name: "fs0".into(),
            id: format!("{:032x}", 10),
            log_slots: 6,
            token_server: "n1".into(),
            disks: vec!["d1".into(), "d2".into(), "d3".into()],
            data_copies: 2,
            max_copies: 3,
            meta_copies: 2,
            max_meta_copies: 3,
            log_copies: 2,
            slots: vec![0; 6],
            ..FsConfig::default()
        };
        // Pre-occupy slot 0 with node 1; node 3 mounts before node 2 and
        // should pick slot 2 (primary on d3 = n3), not slot 1 (primary on d2 = n2)!
        fs.slots[0] = 1;
        c.add_fs(fs).unwrap();

        let s3 = c.assign_slot("fs0", 3).unwrap();
        assert_eq!(
            s3, 2,
            "n3 must prefer slot 2 whose primary journal is on d3"
        );
        let s2 = c.assign_slot("fs0", 2).unwrap();
        assert_eq!(
            s2, 1,
            "n2 must prefer slot 1 whose primary journal is on d2"
        );

        // Failing node 3 marks d3 down with reason NodeFail (eligible for auto_nsd_start).
        assert!(c.params.auto_nsd_start);
        c.mark_down(3);
        let d3 = c.nsd("d3").unwrap();
        assert_eq!(d3.state, NsdState::Down);
        assert_eq!(d3.down_reason, NsdDownReason::NodeFail);
    }

    #[test]
    fn durable_admin_ops_round_trip_and_failover_coordinator() {
        let mut c = ClusterConfig::new("c", [1; 16]);
        for i in 1..=3u32 {
            c.add_node(
                Some(i),
                &format!("n{i}"),
                format!("10.0.0.{i}:1191").parse().unwrap(),
                true,
            )
            .unwrap();
            c.add_nsd(NsdConfig {
                name: format!("d{i}"),
                id: format!("{i:032x}"),
                server: format!("n{i}"),
                device: format!("/dev/vd{i}"),
                fg: i,
                state: NsdState::Up,
                down_reason: NsdDownReason::None,
                full_repair: false,
            })
            .unwrap();
            c.nodes[(i - 1) as usize].mounted = vec!["fs0".to_string()];
        }
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: format!("{:032x}", 10),
            log_slots: 4,
            token_server: "n1".into(),
            disks: vec!["d1".into(), "d2".into(), "d3".into()],
            data_copies: 2,
            max_copies: 3,
            meta_copies: 2,
            max_meta_copies: 3,
            ..FsConfig::default()
        })
        .unwrap();

        // Submit remove-disk op; resubmitting returns same op id idempotently.
        let id1 = c.op_submit_remove_disk("fs0", "d3", false).unwrap();
        assert_eq!(c.op_submit_remove_disk("fs0", "d3", false).unwrap(), id1);
        assert_eq!(c.ops[0].stage, AdminOpStage::Mark);
        assert_eq!(c.op_coordinator(&c.ops[0]), Some(1));

        // Round-trip through TOML preserves AdminOp state cleanly.
        let toml = c.to_toml().unwrap();
        let c2 = ClusterConfig::parse(&toml).unwrap();
        assert_eq!(c2.ops, c.ops);

        // If coordinator node 1 goes down mid-op, node 2 takes over automatically!
        c.mark_down(1);
        assert_eq!(c.op_coordinator(&c.ops[0]), Some(2));

        // NsdStart op on downed d1 is submitted and deduplicated cleanly.
        let id2 = c.op_submit_nsd_start("d1").unwrap();
        assert_eq!(c.op_submit_nsd_start("d1").unwrap(), id2);
        let op2 = c.ops.iter().find(|o| o.id == id2).unwrap();
        assert_eq!(op2.stage, AdminOpStage::Recovering);
        assert_eq!(c.op_coordinator(op2), Some(2));
    }

    #[test]
    fn s3_secrets_redacted_for_non_s3_nodes() {
        let mut c = ClusterConfig::new("sec", [0x88; 16]);
        c.add_node(Some(1), "s3-gw", parse_endpoint("10.0.0.1").unwrap(), true)
            .unwrap();
        c.add_node(
            Some(2),
            "storage-only",
            parse_endpoint("10.0.0.2").unwrap(),
            true,
        )
        .unwrap();
        c.s3.nodes = vec!["s3-gw".into()];
        c.s3.accounts.push(crate::s3::S3Account {
            name: "app".into(),
            uid: 1000,
            gid: 1000,
            keys: vec![crate::s3::S3Key {
                access: "AKIAIOSFODNN7EXAMPLE".into(),
                secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            }],
            ..Default::default()
        });
        c.s3.buckets.push(crate::s3::S3Bucket {
            name: "data-bkt".into(),
            account: "app".into(),
            path: "/mnt/tess/data-bkt".into(),
            ..Default::default()
        });
        c.validate().unwrap();

        let dir = std::env::temp_dir().join(format!("tess-s3-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p_s3 = dir.join("s3.toml");
        let p_non = dir.join("non.toml");
        c.store_for_node(&p_s3, "s3-gw").unwrap();
        c.store_for_node(&p_non, "storage-only").unwrap();

        let txt_s3 = std::fs::read_to_string(&p_s3).unwrap();
        let txt_non = std::fs::read_to_string(&p_non).unwrap();
        assert!(txt_s3.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!txt_non.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!txt_non.contains("AKIAIOSFODNN7EXAMPLE"));
        // Both files must still parse cleanly via ClusterConfig::load (so tess-s3d reloads).
        let loaded_s3 = ClusterConfig::load(&p_s3).unwrap();
        let loaded_non = ClusterConfig::load(&p_non).unwrap();
        assert_eq!(loaded_s3.s3.accounts.len(), 1);
        assert!(loaded_non.s3.accounts.is_empty());
        assert_eq!(loaded_non.s3.nodes, vec!["s3-gw"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cas_preserve_non_epoch_state_retains_s3_jobs_pubkey_and_telemetry() {
        let mut prev = ClusterConfig::new("cas", [0x55; 16]);
        prev.add_node(Some(1), "n1", parse_endpoint("10.0.0.1").unwrap(), true)
            .unwrap();
        prev.add_node(Some(2), "n2", parse_endpoint("10.0.0.2").unwrap(), true)
            .unwrap();
        prev.filesystems.push(FsConfig {
            name: "fs1".into(),
            id: "01".repeat(16),
            token_server: "n1".into(),
            ..Default::default()
        });
        // Candidate cloned before concurrent non-epoch updates.
        let mut cand = prev.clone();
        cand.cluster.name = "cas-updated".into();

        // Concurrent non-epoch updates arrive on `prev`: S3, Job, Pubkey, telemetry, policy_wake.
        prev.s3.rev = 7;
        prev.s3.accounts.push(crate::s3::S3Account {
            name: "app".into(),
            uid: 1000,
            gid: 1000,
            ..Default::default()
        });
        prev.s3.buckets.push(crate::s3::S3Bucket {
            name: "bkt".into(),
            account: "app".into(),
            path: "/mnt/fs1/bkt".into(),
            ..Default::default()
        });
        prev.jobs.push(Job {
            id: 42,
            fs: "fs1".into(),
            kind: 1,
            arg: 0,
            state: JobState::Running,
            chunk: 1000,
            next_ino: 1,
            max_ino: 0,
            claims: Vec::new(),
            retry: Vec::new(),
            inodes: 0,
            moved: 0,
            chunks_done: 0,
            error: String::new(),
        });
        prev.nodes[0].pubkey = "aa".repeat(32);
        prev.nodes[0].version = "1.6.1".into();
        prev.nodes[0].level = 15;
        prev.nodes[0].mounted = vec!["fs1".into()];
        prev.filesystems[0].policy_wake = 9;

        cand.preserve_non_epoch_state(&prev);
        assert_eq!(cand.cluster.name, "cas-updated");
        assert_eq!(cand.s3.rev, 7);
        assert_eq!(cand.s3.accounts.len(), 1);
        assert_eq!(cand.s3.buckets.len(), 1);
        assert_eq!(cand.jobs.len(), 1);
        assert_eq!(cand.jobs[0].id, 42);
        assert_eq!(cand.nodes[0].pubkey, "aa".repeat(32));
        assert_eq!(cand.nodes[0].version, "1.6.1");
        assert_eq!(cand.nodes[0].level, 15);
        assert_eq!(cand.nodes[0].mounted, vec!["fs1".to_string()]);
        assert_eq!(cand.filesystems[0].policy_wake, 9);
    }

    #[test]
    fn trim_job_and_cron_params() {
        use tess_proto::ctl::job_kind;

        let mut c = ClusterConfig::new("trimtest", [0x66; 16]);
        c.add_node(Some(1), "n1", parse_endpoint("10.0.0.1").unwrap(), true)
            .unwrap();
        c.add_nsd(NsdConfig {
            name: "d1".into(),
            id: "11".repeat(16),
            server: "n1".into(),
            device: "/dev/vdb".into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
            full_repair: false,
        })
        .unwrap();
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: "22".repeat(16),
            log_slots: 4,
            token_server: "n1".into(),
            disks: vec!["d1".into()],
            ..Default::default()
        })
        .unwrap();

        // Empty cron strings are omitted from TOML.
        let toml0 = c.to_toml().unwrap();
        assert!(!toml0.contains("auto_trim"));
        assert!(!toml0.contains("auto_repack ="));

        // Invalid cron strings fail validation.
        c.params.auto_repack = "not a cron".into();
        assert!(c.validate().is_err());
        c.params.auto_repack = "30 20 * * *".into();
        c.params.auto_trim = "0 3 1 * *".into();
        c.validate().unwrap();
        let round = ClusterConfig::parse(&c.to_toml().unwrap()).unwrap();
        assert_eq!(round.params.auto_repack, "30 20 * * *");
        assert_eq!(round.params.auto_trim, "0 3 1 * *");

        // Feature level < 16 rejects auto_trim and trim job submission.
        let mut old = c.clone();
        old.cluster.level = 15;
        assert!(old.validate().is_err());
        old.params.auto_trim.clear();
        old.validate().unwrap();
        assert!(old.job_submit("fs0", job_kind::TRIM, 0).is_err());

        // Pool arg validation: pool 0 (system) is arg=1; non-existent pool fails.
        assert!(c.job_submit("fs0", job_kind::TRIM, 99).is_err());
        let tid = c.job_submit("fs0", job_kind::TRIM, 0).unwrap();
        assert_eq!(c.jobs[0].chunk, TRIM_CHUNK);
        assert_eq!(c.jobs[0].total_chunks(), None);

        // Add a second peer node so we verify multi-node has_claimable_job gating.
        c.add_node(Some(2), "n2", "10.0.0.2:1191".parse().unwrap(), false)
            .unwrap();

        // Claim first chunk (0..1), complete it reporting 16 total units -> 16 chunks total.
        let mounted = vec!["fs0".to_string()];
        assert!(c.has_claimable_job(1, &mounted));
        let ch0 = c.job_claim(1, &mounted).unwrap();
        assert_eq!(ch0, (tid, "fs0".into(), job_kind::TRIM, 0, 0, TRIM_CHUNK));
        // While chunk 0 is claimed and max_ino == 0, no node has claimable work
        // (prevents no-op JobCmd::Claim Raft storms across peer nodes).
        assert!(!c.has_claimable_job(1, &mounted));
        assert!(!c.has_claimable_job(2, &mounted));
        c.job_done(tid, 1, 0, 1, 512, 16);
        assert_eq!(c.jobs[0].total_chunks(), Some(16));
        assert_eq!(c.jobs[0].chunks_done, 1);
        assert_eq!(c.jobs[0].moved, 512);
        // Once max_ino is known, peers can claim subsequent regions.
        assert!(c.has_claimable_job(1, &mounted));
        assert!(c.has_claimable_job(2, &mounted));

        // If node 1 goes down while holding a chunk, node 2 sees the stale claim
        // as claimable even when max_ino == 0.
        let ch1 = c.job_claim(1, &mounted).unwrap();
        assert_eq!(ch1.4, 1);
        c.jobs[0].next_ino = 16; // simulate all remaining chunks already handed out
        assert!(!c.has_claimable_job(2, &mounted));
        c.nodes[0].down = true;
        assert!(c.has_claimable_job(2, &mounted));
        c.nodes[0].down = false;
        c.jobs[0].claims.clear();
        c.jobs[0].next_ino = 1;

        // Higher-priority restripe preempts trim to Paused; completing restripe resumes trim.
        let rid = c.job_submit("fs0", job_kind::RESTRIPE, 0).unwrap();
        assert_eq!(c.jobs[0].state, JobState::Paused);
        assert_eq!(c.jobs[1].id, rid);
        assert!(c.job_cancel(rid));
        assert_eq!(c.jobs[0].state, JobState::Running);
    }

    #[test]
    fn delete_nsd_lifecycle() {
        let mut c = ClusterConfig::new("c", [1; 16]);
        c.add_node(Some(1), "n1", "10.0.0.1:1191".parse().unwrap(), true)
            .unwrap();
        c.add_node(Some(2), "n2", "10.0.0.2:1191".parse().unwrap(), false)
            .unwrap();
        let make_nsd = |name: &str, id_byte: u8, server: &str, dev: &str| NsdConfig {
            name: name.into(),
            id: hex(&[id_byte; 16]),
            server: server.into(),
            device: dev.into(),
            fg: 1,
            state: NsdState::Up,
            down_reason: NsdDownReason::None,
            full_repair: false,
        };
        c.add_nsd(make_nsd("d1", 0x11, "n1", "/dev/vdb")).unwrap();
        c.add_nsd(make_nsd("d2", 0x22, "n1", "/dev/vdc")).unwrap();
        c.add_nsd(make_nsd("free", 0x33, "n2", "/dev/vdd")).unwrap();

        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[9; 16]),
            log_slots: 4,
            token_server: "n1".into(),
            disks: vec!["d1".into(), "d2".into()],
            removed: vec![],
            pools: vec![],
            default_pool: None,
            fast_tier_pool: None,
            policy: String::new(),
            data_copies: 1,
            max_copies: 1,
            meta_copies: 1,
            max_meta_copies: 1,
            log_copies: 0,
            read_replica: ReadReplica::Local,
            write_cache: 0,
            slots: vec![],
            policy_wake: 0,
        })
        .unwrap();

        // Deleting an unknown or live-in-use NSD fails.
        assert!(c.delete_nsd("nope").is_err());
        assert!(c.delete_nsd("d1").is_err());

        // Deleting a free NSD succeeds, bumps view_epoch, drops it from
        // served_nsds, and lets its server node be removed.
        assert_eq!(c.served_nsds(2).unwrap().nsds.len(), 1);
        let ve0 = c.view_epoch();
        let del_free = c.delete_nsd("free").unwrap();
        assert_eq!(del_free.name, "free");
        assert!(c.view_epoch() > ve0);
        assert!(c.served_nsds(2).unwrap().nsds.is_empty());
        c.remove_node(2).unwrap();

        // Active remove-disk op blocks deletion until it completes.
        let op_id = c.op_submit_remove_disk("fs0", "d1", false).unwrap();
        assert!(c.delete_nsd("d1").is_err());

        // Mark op done and record disk 1 removed, just as AdminOpStage::Config does.
        c.filesystems[0].removed.push(1);
        c.ops.iter_mut().find(|o| o.id == op_id).unwrap().stage = AdminOpStage::Done;

        // Now d1 is free: delete succeeds, validate passes, served_nsds drops d1,
        // and mount_prepare emits zeroed nsd_id with REMOVED state.
        let del_d1 = c.delete_nsd("d1").unwrap();
        assert_eq!(del_d1.device, "/dev/vdb");
        assert_eq!(c.served_nsds(1).unwrap().nsds.len(), 1);
        let prep = c.mount_prepare(&c.filesystems[0], 1).unwrap();
        assert_eq!(prep.disks[0].state, tess_proto::ctl::disk_state::REMOVED);
        assert_eq!(prep.disks[0].nsd_id, [0; 16]);

        // Reusing the deleted name "d1" for a brand-new NSD does not collide
        // with the removed slot 1 in mount_prepare.
        c.add_nsd(make_nsd("d1", 0x44, "n1", "/dev/vde")).unwrap();
        let prep2 = c.mount_prepare(&c.filesystems[0], 1).unwrap();
        assert_eq!(prep2.disks[0].state, tess_proto::ctl::disk_state::REMOVED);
        assert_eq!(prep2.disks[0].nsd_id, [0; 16]);
    }
}
