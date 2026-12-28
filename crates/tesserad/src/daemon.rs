//! The `tesserad` event loop (§14.1, §14.1).
//!
//! One thread owns the Raft node, its durable [`Store`] and the applied
//! configuration; every input reaches it as an [`Ev`] on one channel:
//! clock ticks, messages from other daemons (admin TCP), and requests from
//! `tess` on the local Unix socket. Writes are proposed on the leader as a
//! compare-and-set on the configuration epoch; followers forward requests
//! to the leader. Reads are answered by the leader once [`Raft::can_read`].
//!
//! Membership of the Raft group follows the configuration: nodes marked
//! `quorum` are voters, all others learners. A new quorum node is first
//! replicated to as a learner and promoted once it caught up, one voter
//! change at a time. A daemon that never joined adopts its identity
//! (cluster id, node id) from the first leader message that names its
//! host (§14.3), authenticated by the cluster key (§20.2).
//!
//! A second thread keeps the kernel module in line with the applied
//! configuration (`SET_NSDS`, `MOUNT_PREPARE`, `SET_MEMBERSHIP`).

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, SyncSender, TrySendError, channel, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tess_core::join::{self, Claim, Owner, Step};
use tess_proto::wire::{Bytes, Wire};
use tess_raft::{
    Config as RaftConfig, EntryKind, ProposeError, Raft, Ready, Restored, Role, Snapshot,
};

use crate::config::{ClusterConfig, parse_hex16};
use crate::proto::{
    ConfigCmd, Envelope, JobCmd, PeerBody, RaftStatus, Request, Response, read_frame, write_frame,
};
use crate::store::{Identity, Store};

/// Compact the Raft log after this many applied entries.
const COMPACT_EVERY: u64 = 1000;
/// A Raft write this slow is logged (an election timeout is 10–20 ticks).
const SLOW_WRITE: Duration = Duration::from_millis(500);
/// Forwarded requests unanswered this long are failed with `Retry`.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
/// Least time between two claims of an incarnation (§14.3).
const CLAIM_RETRY: Duration = Duration::from_millis(500);

pub struct Opts {
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    /// Where the applied configuration is exported (read-only copy).
    pub export: Option<PathBuf>,
    /// This node's host name (admission and bootstrap).
    pub name: String,
    pub admin_port: u16,
    pub tick: Duration,
    /// Drive the kernel module.
    pub module: bool,
    /// Serve Prometheus metrics (§21.1) on this port (0: off).
    pub metrics_port: u16,
    /// Address the metrics endpoint binds (default all interfaces).
    pub metrics_addr: Ipv4Addr,
    /// Bearer token scrapes must present.
    pub metrics_access: crate::metrics::Access,
}

pub enum Ev {
    /// A clock tick, stamped when it was due.
    Tick(Instant),
    Peer(Box<Envelope>),
    Api(Request, Sender<Response>),
    /// Module `boot` needs an incarnation of its own; the node's is `inc`.
    Claim {
        claim: Claim,
        inc: u32,
        boot: u64,
    },
    /// Local kernel module's per-peer transport liveness summary (§14.3).
    KernelHealthLocal {
        up: Vec<u32>,
        down: Vec<u32>,
    },
    /// Ask `node` to withdraw a single mounted file system `fs_id` before
    /// escalating to full node expel (§9.3, §15.5).
    RequestWithdrawFs {
        node: u32,
        fs_id: [u8; 16],
        epoch: u64,
    },
}

enum Reply {
    Local(Sender<Response>),
    Remote {
        to: u32,
        req_id: u64,
    },
    /// The daemon's own proposal (failure detection, rejoin).
    None,
}

/// What the module thread must make true in the kernel module.
#[derive(Clone, Default)]
struct ModState {
    cfg: Option<ClusterConfig>,
    me: u32,
    /// Disk lease end (§14.4); `None` = no lease.
    lease: Option<Instant>,
    /// The incarnation this daemon claimed last and the module it is for:
    /// below feature level 17 the configuration does not say.
    claimed: Option<(u32, u64)>,
    /// Cluster key for the kernel transport (zero: none).
    key: [u8; 32],
    /// Local X25519 identity private key for pairwise transport sessions (§20.2).
    node_privkey: [u8; 32],
    /// File systems withdrawn by peer revoke-timeout request (`WithdrawFs`, §15.5)
    /// that `auto_remount_loop` should self-heal (local disk I/O `errors=remount-ro`
    /// withdraws intentionally stay mounted read-only).
    remount_fs: std::collections::BTreeSet<String>,
}

type Watch = Arc<(Mutex<ModState>, Condvar)>;

struct ClaimSent {
    /// What it gives if the store takes it: the incarnation, for this module.
    gives: (u32, u64),
    reply: Receiver<Response>,
}

struct Daemon {
    o: Opts,
    store: Store,
    /// Cluster key (§20.2), loaded from the state directory.
    key: Option<tess_proto::auth::Key>,
    key_checked: Option<Instant>,
    /// Local X25519 private key (`<state_dir>/node.key`, §20.2).
    node_key: tess_proto::auth::Key,
    last_pubkey_push: Option<Instant>,
    ident: Option<Identity>,
    cluster_id: [u8; 16],
    raft: Option<Raft>,
    cfg: Option<ClusterConfig>,
    addrs: BTreeMap<u32, SocketAddr>,
    my_ip: [u8; 4],
    out: BTreeMap<u32, (SocketAddr, SyncSender<Envelope>)>,
    /// Proposals waiting for their commit: log index → (term, reply).
    pending: BTreeMap<u64, (u64, Reply)>,
    /// Requests forwarded to the leader.
    fwd: BTreeMap<u64, (Instant, Sender<Response>)>,
    next_req: u64,
    watch: Watch,
    /// Leader: when each node was last heard from (failure detection).
    heard: BTreeMap<u32, Instant>,
    /// Leader: latest kernel peer-liveness reports per reporting node (§14.3).
    kernel_reports: BTreeMap<u32, (Instant, Vec<u32>, Vec<u32>)>,
    /// Monotonic base and last healthy local-module probe time (ms since base);
    /// 0 until the module has installed its first view (§14.3).
    mod_boot: Instant,
    mod_healthy_ms: Arc<std::sync::atomic::AtomicU64>,
    self_wedged_at: Option<Instant>,
    was_leader: bool,
    /// Last message from the current leader (lease renewal).
    leader_contact: Option<Instant>,
    lease: Option<Instant>,
    /// The claim of an incarnation under way, and when it was made.
    claim: Option<ClaimSent>,
    last_claim: Option<Instant>,
    /// A down-proposal is in flight (one at a time).
    proposing_down: Option<Instant>,
    /// This incarnation (random) and the number of its last message.
    boot: u64,
    sent: u64,
    /// Replay protection (§20.2).
    seen: crate::proto::ReplayGuard,
}

/// Milliseconds since the epoch.
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn random_u64() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_err()
    {
        // Distinct enough per start without /dev/urandom.
        return wall_ms() ^ u64::from(std::process::id()) << 40;
    }
    u64::from_le_bytes(b)
}

fn text(s: impl Into<String>) -> Bytes {
    Bytes(s.into().into_bytes())
}

fn raft_cfg() -> RaftConfig {
    RaftConfig {
        election_ticks: 10,
        heartbeat_ticks: 2,
        max_batch: 64,
    }
}

fn seed() -> u64 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    t ^ (u64::from(std::process::id()) << 32)
}

/// Sender thread to one peer: connects lazily, drops messages on errors
/// (Raft retransmits).
fn peer_sender(addr: SocketAddr, rx: Receiver<Envelope>) {
    let mut conn: Option<TcpStream> = None;
    for env in rx {
        if conn.is_none() {
            conn = TcpStream::connect_timeout(&addr, Duration::from_secs(1))
                .ok()
                .inspect(|s| {
                    let _ = s.set_nodelay(true);
                    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                });
        }
        if let Some(s) = conn.as_mut()
            && write_frame(s, &env).is_err()
        {
            conn = None;
        }
    }
}

fn admin_listener(l: TcpListener, tx: Sender<Ev>) {
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let tx = tx.clone();
        std::thread::spawn(move || {
            while let Ok(env) = read_frame::<Envelope>(&mut s) {
                if tx.send(Ev::Peer(Box::new(env))).is_err() {
                    return;
                }
            }
        });
    }
}

fn api_listener(l: UnixListener, tx: Sender<Ev>) {
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let tx = tx.clone();
        std::thread::spawn(move || {
            let Ok(req) = read_frame::<Request>(&mut s) else {
                return;
            };
            let (rtx, rrx) = channel();
            if tx.send(Ev::Api(req, rtx)).is_err() {
                return;
            }
            if let Ok(resp) = rrx.recv() {
                let _ = write_frame(&mut s, &resp);
            }
        });
    }
}

/// Keep the module equal to what the daemon decided: view, lease, expel.
fn module_loop(w: Watch, tx: Sender<Ev>) {
    let mut last_err = String::new();
    let mut expelled: Option<u32> = None;
    let mut pushed_key = [0u8; 32];
    let mut pushed_node_key = [0u8; 32];
    let mut pushed_pubkeys: Vec<(u32, String)> = Vec::new();
    let mut pushed_doc_epoch = 0u64;
    loop {
        let mut st = {
            let (m, cv) = &*w;
            let g = match m.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let g = match cv.wait_timeout(g, Duration::from_millis(500)) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
            g.clone()
        };
        let r = (|| -> Result<(), Box<dyn std::error::Error>> {
            let Some(cfg) = st.cfg.as_mut() else {
                return Ok(());
            };
            let module = crate::genl::Module::open()?;
            let m = module.status()?;
            let boot = tess_proto::ctl::boot_tag(&m.boot_id);
            let Some((inc, down)) = cfg.node(st.me).map(|n| (n.incarnation, n.down)) else {
                return Ok(());
            };
            let mut step = join_step(cfg, st.me, &m, st.claimed, expelled)?;
            if step == Step::Expel {
                module.expel()?;
                if down {
                    eprintln!("tesserad: this node was declared failed: module expelled");
                } else {
                    eprintln!(
                        "tesserad: incarnation {inc} of this node belongs to another module: module expelled"
                    );
                }
                expelled = Some(inc);
                step = join_step(cfg, st.me, &m, st.claimed, expelled)?;
            }
            match step {
                Step::Push => {}
                Step::Claim(claim) => {
                    let _ = tx.send(Ev::Claim { claim, inc, boot });
                    // One in a view under this incarnation goes on meanwhile.
                    if claim != Claim::Record {
                        return Ok(());
                    }
                }
                Step::Wait | Step::Expel => return Ok(()),
            }
            // The module checks that the view means it (§14.3).
            if let Some(n) = cfg.nodes.iter_mut().find(|n| n.id == st.me) {
                n.boot = format!("{boot:016x}");
            }
            push_module(
                &module,
                cfg,
                st.me,
                st.key,
                st.node_privkey,
                &mut pushed_key,
                &mut pushed_node_key,
                &mut pushed_pubkeys,
                &mut pushed_doc_epoch,
            )?;
            let left = st.lease.map_or(0, |t| {
                t.saturating_duration_since(Instant::now()).as_millis()
            });
            if left > 0 {
                module.set_lease(&tess_proto::ctl::Lease {
                    valid_ms: u32::try_from(left).unwrap_or(u32::MAX),
                    lease_ms: u32::try_from(cfg.params.lease_ms).unwrap_or(u32::MAX),
                    epoch: cfg.view_epoch(),
                })?;
            }
            Ok(())
        })();
        match r {
            Ok(()) => last_err.clear(),
            Err(e) => {
                let e = e.to_string();
                if e != last_err {
                    eprintln!("tesserad: module: {e}");
                    last_err = e;
                }
            }
        }
    }
}

/// Names of the tessera file systems mounted on this node.
/// File systems mounted read-write here (a job writes; a mount that
/// failed or withdrew is read-only and would fail every chunk it took).
fn mounted_fs() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (src, _, ty, opts) = (w.next()?, w.next()?, w.next()?, w.next()?);
            (ty == "tessera" && opts.split(',').any(|o| o == "rw")).then(|| src.to_owned())
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// `(fs_name, mount_dir)` pairs of tessera file systems mounted read-write here.
fn mounted_rw_paths() -> Vec<(String, std::path::PathBuf)> {
    let mut out: Vec<(String, std::path::PathBuf)> = std::fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (src, dir, ty, opts) = (w.next()?, w.next()?, w.next()?, w.next()?);
            if ty == "tessera" && opts.split(',').any(|o| o == "rw") {
                Some((
                    src.to_owned(),
                    std::path::PathBuf::from(dir.replace("\\040", " ")),
                ))
            } else {
                None
            }
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// Automatic watermark policy loop (§17.3): runs on the lowest-id active node
/// mounting each file system read-write, checking `THRESHOLD(hi, lo)` watermarks
/// every `params.auto_policy_secs` seconds (and waking early on `NoSpace`).
fn auto_policy_loop(w: Watch, socket: std::path::PathBuf) {
    let client = crate::api::Client::new(socket).retry_for(Duration::from_secs(5));
    let mut last_run: std::collections::BTreeMap<String, Instant> =
        std::collections::BTreeMap::new();
    let mut last_repack_min: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut last_trim_min: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut last_wake: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    loop {
        let (me, cfg) = {
            let g = match w.0.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let g = match w.1.wait_timeout(g, Duration::from_secs(1)) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
            (g.me, g.cfg.clone())
        };
        let Some(cfg) = cfg else { continue };
        let any_sched = cfg.params.auto_policy_secs > 0
            || !cfg.params.auto_repack.is_empty()
            || !cfg.params.auto_trim.is_empty();
        if me == 0 || !any_sched {
            continue;
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let now_min = now_secs / 60;
        let trim_cron =
            if cfg.cluster.level >= crate::config::TRIM_LEVEL && !cfg.params.auto_trim.is_empty() {
                tess_core::cron::CronExpr::parse(&cfg.params.auto_trim).ok()
            } else {
                None
            };
        let repack_cron = if !cfg.params.auto_repack.is_empty() {
            tess_core::cron::CronExpr::parse(&cfg.params.auto_repack).ok()
        } else {
            None
        };
        for (fs_name, mount_dir) in mounted_rw_paths() {
            let Some(f) = cfg.filesystems.iter().find(|f| f.name == fs_name) else {
                continue;
            };
            if cfg.jobs.iter().any(|j| {
                j.fs == fs_name
                    && matches!(
                        j.state,
                        crate::config::JobState::Running | crate::config::JobState::Paused
                    )
            }) {
                continue;
            }
            if cfg.policy_coordinator(&fs_name) != Some(me) {
                continue;
            }
            if let Some(cron) = trim_cron
                && cron.matches_unix(now_secs)
                && last_trim_min.get(&fs_name).copied() != Some(now_min)
            {
                last_trim_min.insert(fs_name.clone(), now_min);
                let _ = client.job(JobCmd::Submit {
                    fs: Bytes(fs_name.clone().into_bytes()),
                    kind: tess_proto::ctl::job_kind::TRIM,
                    arg: 0,
                });
                continue;
            }
            if f.policy.trim().is_empty() {
                continue;
            }
            if let Some(cron) = repack_cron
                && cron.matches_unix(now_secs)
                && last_repack_min.get(&fs_name).copied() != Some(now_min)
            {
                last_repack_min.insert(fs_name.clone(), now_min);
                let _ = client.job(JobCmd::Submit {
                    fs: Bytes(fs_name.clone().into_bytes()),
                    kind: tess_proto::ctl::job_kind::POLICY,
                    arg: 0,
                });
                continue;
            }
            if cfg.params.auto_policy_secs == 0 {
                continue;
            }
            let interval = Duration::from_secs(cfg.params.auto_policy_secs);
            let woke = f.policy_wake > last_wake.get(&fs_name).copied().unwrap_or(0);
            let since = last_run.get(&fs_name).map(Instant::elapsed);
            let due = if woke {
                since.is_none_or(|d| d >= Duration::from_secs(3))
            } else {
                since.is_none_or(|d| d >= interval)
            };
            if !due {
                continue;
            }
            last_run.insert(fs_name.clone(), Instant::now());
            last_wake.insert(fs_name.clone(), f.policy_wake);
            let Ok(canon) = std::fs::canonicalize(&mount_dir) else {
                continue;
            };
            match crate::policy_run::run_policy(&crate::policy_run::RunOptions {
                fs: f,
                mount_root: &canon,
                dir: &canon,
                dry_run: false,
                threshold_only: true,
                workers: crate::policy_run::default_workers(),
                verbose: false,
                cancel: None,
                progress: None,
            }) {
                Ok(sum) if sum.migrated_files > 0 => {
                    eprintln!(
                        "tesserad: auto-policy on {}: migrated {} files ({} blocks)",
                        fs_name, sum.migrated_files, sum.migrated_blocks
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("tesserad: auto-policy on {fs_name}: {e}");
                }
            }
        }
    }
}

/// Durable administrative operation coordinator loop (§6.4, §18.3):
/// 1. When `params.auto_nsd_start` is enabled (FL 15+), submits a resumable
///    `NsdStart` operation for any NSD marked `down` with reason `node_fail`
///    whose server node is back online.
/// 2. Advances every active `AdminOp` (`RemoveDisk` and `NsdStart`) whose
///    coordinator is this node through its idempotent stages via Raft CAS.
///    Killing the CLI, coordinator, or Raft leader at any stage boundary
///    resumes cleanly from the recorded stage without manual cleanup.
fn admin_op_loop(w: Watch, socket: std::path::PathBuf) {
    let client = crate::api::Client::new(socket).retry_for(Duration::from_secs(5));
    let mut backoff: BTreeMap<u64, Instant> = BTreeMap::new();
    let mut nsd_backoff: BTreeMap<String, Instant> = BTreeMap::new();
    loop {
        let (me, cfg) = {
            let g = match w.0.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let g = match w.1.wait_timeout(g, Duration::from_secs(1)) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
            (g.me, g.cfg.clone())
        };
        let Some(cfg) = cfg else { continue };
        if me == 0 || cfg.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            continue;
        }
        // 1. Auto-submit NsdStart for NodeFail NSDs whose server rejoined.
        if cfg.params.auto_nsd_start {
            let candidates: Vec<String> = cfg
                .nsds
                .iter()
                .filter(|d| {
                    d.state == crate::config::NsdState::Down
                        && d.down_reason == crate::config::NsdDownReason::NodeFail
                        && cfg.nodes.iter().any(|n| n.name == d.server && !n.down)
                        && !cfg.ops.iter().any(|o| {
                            !o.stage.is_terminal()
                                && o.kind == crate::config::AdminOpKind::NsdStart
                                && o.target == d.name
                        })
                        && cfg.auto_nsd_coordinator(&d.name) == Some(me)
                })
                .map(|d| d.name.clone())
                .collect();
            for nsd_name in candidates {
                if nsd_backoff
                    .get(&nsd_name)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
                {
                    continue;
                }
                nsd_backoff.insert(nsd_name.clone(), Instant::now());
                match client.update(|c| Ok(c.op_submit_nsd_start(&nsd_name)?)) {
                    Ok((id, _)) => {
                        eprintln!("tesserad: auto-nsd-start: submitted op {id} for {nsd_name}");
                        nsd_backoff.remove(&nsd_name);
                    }
                    Err(e) => {
                        eprintln!("tesserad: auto-nsd-start {nsd_name}: {e}");
                    }
                }
            }
        }
        // 2. Drive active durable AdminOps coordinated by this node.
        let active: Vec<crate::config::AdminOp> = cfg
            .ops
            .iter()
            .filter(|o| !o.stage.is_terminal() && cfg.op_coordinator(o) == Some(me))
            .cloned()
            .collect();
        for op in active {
            if backoff
                .get(&op.id)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
            {
                continue;
            }
            if let Err(e) = step_admin_op(&client, &cfg, &op) {
                eprintln!("tesserad: op {} ({:?} {}): {e}", op.id, op.kind, op.target);
                backoff.insert(op.id, Instant::now());
            } else {
                backoff.remove(&op.id);
            }
        }
    }
}

fn find_or_submit_job(
    client: &crate::api::Client,
    cfg: &ClusterConfig,
    fs: &str,
    kind: u8,
    arg: u32,
) -> Result<u64, Box<dyn std::error::Error>> {
    if let Some(j) = cfg.jobs.iter().find(|j| {
        j.fs == fs
            && j.kind == kind
            && j.arg == arg
            && matches!(
                j.state,
                crate::config::JobState::Running | crate::config::JobState::Paused
            )
    }) {
        return Ok(j.id);
    }
    submit_job(client, fs, kind, arg)
}

fn submit_job(
    client: &crate::api::Client,
    fs: &str,
    kind: u8,
    arg: u32,
) -> Result<u64, Box<dyn std::error::Error>> {
    match client.job(JobCmd::Submit {
        fs: Bytes(fs.as_bytes().to_vec()),
        kind,
        arg,
    })? {
        crate::proto::Response::JobOk { id } => Ok(id),
        other => Err(format!("unexpected job submit reply: {other:?}").into()),
    }
}

fn fail_admin_op(client: &crate::api::Client, op_id: u64, msg: String) {
    let _ = client.update(|c| {
        if let Some(o) = c.ops.iter_mut().find(|o| o.id == op_id) {
            o.stage = crate::config::AdminOpStage::Failed;
            o.error = msg.clone();
        }
        Ok(())
    });
}

fn step_admin_op(
    client: &crate::api::Client,
    cfg: &ClusterConfig,
    op: &crate::config::AdminOp,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::config::{AdminOpKind, AdminOpStage, JobState, NsdDownReason, NsdState};
    match (op.kind, op.stage) {
        (AdminOpKind::RemoveDisk, AdminOpStage::Mark) => {
            let module = crate::genl::Module::open()?;
            let rep = match module.disk_state(&tess_proto::ctl::DiskState {
                fs_name: Bytes(op.target.clone().into_bytes()),
                index: op.disk_index,
                status: tess_format::desc::DiskStatus::Emptying as u8,
            }) {
                Ok(r) => r,
                Err(e) => {
                    fail_admin_op(client, op.id, format!("mark emptying: {e}"));
                    return Ok(());
                }
            };
            let next_stage = if rep.used_blocks > 0 {
                AdminOpStage::Move
            } else {
                AdminOpStage::Remove
            };
            client.update(|c| {
                if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                    && o.stage == AdminOpStage::Mark
                {
                    o.stage = next_stage;
                }
                Ok(())
            })?;
        }
        (AdminOpKind::RemoveDisk, AdminOpStage::Move) => {
            if op.job_id == 0 {
                let id = find_or_submit_job(
                    client,
                    cfg,
                    &op.target,
                    tess_proto::ctl::job_kind::EMPTY_DISK,
                    op.disk_index,
                )?;
                client.update(|c| {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                        && o.stage == AdminOpStage::Move
                        && o.job_id == 0
                    {
                        o.job_id = id;
                    }
                    Ok(())
                })?;
            } else if let Some(j) = cfg.jobs.iter().find(|j| j.id == op.job_id) {
                match j.state {
                    JobState::Running | JobState::Paused => {}
                    JobState::Done => {
                        client.update(|c| {
                            if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                                && o.stage == AdminOpStage::Move
                            {
                                o.stage = AdminOpStage::Remove;
                                o.job_id = 0;
                            }
                            Ok(())
                        })?;
                    }
                    JobState::Failed => {
                        fail_admin_op(client, op.id, format!("empty-disk job failed: {}", j.error));
                    }
                    JobState::Cancelled => {
                        fail_admin_op(client, op.id, "empty-disk job cancelled".to_string());
                    }
                }
            } else {
                // Job pruned (already done long ago): advance to Remove.
                client.update(|c| {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                        && o.stage == AdminOpStage::Move
                    {
                        o.stage = AdminOpStage::Remove;
                        o.job_id = 0;
                    }
                    Ok(())
                })?;
            }
        }
        (AdminOpKind::RemoveDisk, AdminOpStage::Remove) => {
            let module = crate::genl::Module::open()?;
            if let Err(e) = module.disk_state(&tess_proto::ctl::DiskState {
                fs_name: Bytes(op.target.clone().into_bytes()),
                index: op.disk_index,
                status: tess_format::desc::DiskStatus::Removed as u8,
            }) {
                fail_admin_op(client, op.id, format!("mark removed: {e}"));
                return Ok(());
            }
            client.update(|c| {
                if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                    && o.stage == AdminOpStage::Remove
                {
                    o.stage = AdminOpStage::Config;
                }
                Ok(())
            })?;
        }
        (AdminOpKind::RemoveDisk, AdminOpStage::Config) => {
            client.update(|c| {
                if let Some(f) = c.filesystems.iter_mut().find(|f| f.name == op.target)
                    && !f.removed.contains(&op.disk_index)
                {
                    f.removed.push(op.disk_index);
                }
                if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id) {
                    o.stage = AdminOpStage::Done;
                }
                Ok(())
            })?;
            eprintln!(
                "tesserad: op {}: removed {} (disk {}) from {}",
                op.id, op.disk, op.disk_index, op.target
            );
        }
        (AdminOpKind::NsdStart, AdminOpStage::Recovering) => {
            client.update(|c| Ok(c.op_nsd_recovering(op.id)?))?;
        }
        (AdminOpKind::NsdStart, AdminOpStage::Repair) => {
            if let Some(d) = cfg.nsds.iter().find(|d| d.name == op.target)
                && d.state != NsdState::Recovering
            {
                fail_admin_op(
                    client,
                    op.id,
                    format!(
                        "{} went down while it was repaired: run tess nsd start {} again",
                        op.target, op.target
                    ),
                );
                return Ok(());
            }
            let Some((fs, disk_idx)) = cfg.op_disk(op) else {
                client.update(|c| {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                        && o.stage == AdminOpStage::Repair
                    {
                        o.stage = AdminOpStage::Up;
                        o.job_id = 0;
                    }
                    Ok(())
                })?;
                return Ok(());
            };
            let fs_name = &fs.name;
            // The file system manager and the node that begins the repair have
            // the view first, in which the disk takes every write (§12.7). The
            // others need not: one that still skips the disk lists what it
            // misses before the barrier is taken from it, and waits for the
            // view after.
            if op.job_id == 0 {
                let st = crate::genl::Module::open().and_then(|m| m.status())?;
                if op.wait_epoch > 0 {
                    let id = crate::config::parse_hex16(&fs.id)?;
                    if crate::config::repair_clear(&st, &id, op.wait_epoch) {
                        client.update(|c| {
                            c.op_nsd_clear(op.id);
                            Ok(())
                        })?;
                    }
                    return Ok(());
                }
                if st.epoch < cfg.view_epoch() {
                    return Ok(());
                }
            }
            let full = cfg
                .nsds
                .iter()
                .any(|x| x.name == op.target && x.full_repair);
            let arg = disk_idx | if full { tess_proto::ctl::REPAIR_ALL } else { 0 };
            if op.job_id == 0 {
                // A job of an earlier start passed inodes that missed writes
                // since: every inode listed now is visited by a new one.
                for id in cfg.repair_jobs(fs_name, disk_idx) {
                    client.job(JobCmd::Cancel { id })?;
                }
                crate::genl::Module::open()?.disk_state(&tess_proto::ctl::DiskState {
                    fs_name: Bytes(fs_name.clone().into_bytes()),
                    index: disk_idx,
                    status: tess_proto::ctl::DISK_REPAIR_BEGIN,
                })?;
                let id = submit_job(client, fs_name, tess_proto::ctl::job_kind::REPAIR, arg)?;
                client.update(|c| {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                        && o.stage == AdminOpStage::Repair
                        && o.job_id == 0
                    {
                        o.job_id = id;
                    }
                    Ok(())
                })?;
            } else if let Some(j) = cfg.jobs.iter().find(|j| j.id == op.job_id) {
                match j.state {
                    JobState::Running | JobState::Paused => {}
                    JobState::Done => {
                        // Not ended (an error, tried again): the disk stays
                        // recovering.
                        crate::genl::Module::open()?.disk_state(&tess_proto::ctl::DiskState {
                            fs_name: Bytes(fs_name.clone().into_bytes()),
                            index: disk_idx,
                            status: tess_proto::ctl::DISK_REPAIR_END,
                        })?;
                        client.update(|c| {
                            c.op_nsd_next_fs(op.id, op.fs_cursor);
                            Ok(())
                        })?;
                    }
                    JobState::Failed | JobState::Cancelled => {
                        let reason = if j.state == JobState::Failed {
                            format!("repair job failed: {}", j.error)
                        } else {
                            "repair job cancelled".to_string()
                        };
                        let _ = client.update(|c| {
                            let level = c.cluster.level;
                            let srv_down =
                                c.nsds
                                    .iter()
                                    .find(|d| d.name == op.target)
                                    .is_some_and(|d| {
                                        c.nodes.iter().any(|n| n.name == d.server && n.down)
                                    });
                            if let Some(d) = c.nsds.iter_mut().find(|d| d.name == op.target)
                                && d.state == NsdState::Recovering
                            {
                                d.state = NsdState::Down;
                                if level >= crate::config::VIEW_EPOCH_LEVEL {
                                    d.down_reason = if srv_down {
                                        NsdDownReason::NodeFail
                                    } else {
                                        NsdDownReason::IoError
                                    };
                                }
                            }
                            if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                                && !o.stage.is_terminal()
                            {
                                o.stage = AdminOpStage::Failed;
                                o.error = reason.clone();
                            }
                            Ok(())
                        });
                    }
                }
            } else {
                // Its job is forgotten, however it went: another one.
                client.update(|c| {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id)
                        && o.stage == AdminOpStage::Repair
                    {
                        o.job_id = 0;
                    }
                    Ok(())
                })?;
            }
        }
        (AdminOpKind::NsdStart, AdminOpStage::Up) => {
            client.update(|c| {
                let Some(d) = c.nsds.iter_mut().find(|d| d.name == op.target) else {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id) {
                        o.stage = AdminOpStage::Failed;
                        o.error = "no such NSD".to_string();
                    }
                    return Ok(());
                };
                if d.state != NsdState::Recovering && d.state != NsdState::Up {
                    if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id) {
                        o.stage = AdminOpStage::Failed;
                        o.error = format!(
                            "{} went down while it was repaired: run tess nsd start {} again",
                            op.target, op.target
                        );
                    }
                    return Ok(());
                }
                d.state = NsdState::Up;
                d.down_reason = NsdDownReason::None;
                d.full_repair = false;
                if let Some(o) = c.ops.iter_mut().find(|o| o.id == op.id) {
                    o.stage = AdminOpStage::Done;
                }
                Ok(())
            })?;
            eprintln!("tesserad: op {}: NSD {} is up", op.id, op.target);
        }
        _ => {}
    }
    Ok(())
}

/// Lightweight kernel health & peer-liveness probe (§14.3): runs on its own
/// thread calling only `STATUS` (which touches `tm.lock` only, never any
/// mount's `meta_rwsem`), so a busy mount never starves the local watchdog.
fn health_loop(
    watch: Watch,
    tx: Sender<Ev>,
    mod_boot: Instant,
    mod_healthy_ms: Arc<std::sync::atomic::AtomicU64>,
) {
    let mut prev_hb: u64 = 0;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        if let Ok(st) = crate::genl::Module::open().and_then(|m| m.status()) {
            let now_ms = mod_boot.elapsed().as_millis() as u64;
            if st.epoch == 0 || prev_hb == 0 || st.svc_heartbeat > prev_hb {
                prev_hb = st.svc_heartbeat;
                mod_healthy_ms.store(now_ms.max(1), std::sync::atomic::Ordering::Release);
            }
            if st.epoch > 0 {
                let peer_timeout = watch
                    .0
                    .lock()
                    .ok()
                    .and_then(|g| g.cfg.as_ref().map(|c| c.params.peer_timeout_ms))
                    .unwrap_or(5_000);
                let limit_ms = u32::try_from(peer_timeout).unwrap_or(u32::MAX);
                let mut up = Vec::new();
                let mut down = Vec::new();
                for p in &st.peers {
                    if p.state == tess_proto::ctl::PeerState::Up && p.silent_ms < limit_ms {
                        up.push(p.node);
                    } else {
                        down.push(p.node);
                    }
                }
                let _ = tx.send(Ev::KernelHealthLocal { up, down });
            }
        }
    }
}

/// Disk failures (§6.4, GPFS: a disk with I/O errors is stopped): the
/// module reports NSDs whose I/O failed with a device error; each one that
/// is still up in the configuration is declared down, so every node stops
/// using it: its block copies are skipped and marked stale, mirrors carry
/// on. `tess nsd start` brings it back (repair, resync).
fn failing_loop(watch: Watch, socket: std::path::PathBuf, tx: Sender<Ev>) {
    let client = crate::api::Client::new(socket).retry_for(Duration::from_secs(5));
    let mut expelled = std::collections::BTreeMap::new();
    let mut withdraw_sent: std::collections::BTreeMap<(u32, [u8; 16], u64), Instant> =
        std::collections::BTreeMap::new();
    let mut declared = false;
    let mut nospace_sent: std::collections::BTreeMap<Vec<u8>, Instant> =
        std::collections::BTreeMap::new();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let m = match crate::genl::Module::open().and_then(|m| m.metrics()) {
            Ok(m) => m,
            Err(e) if crate::genl::is_poisoned(e.as_ref()) => {
                // §15.6: this node stops; the cluster recovers it as a
                // crash. It stays down: rejoining needs a reboot.
                let me = watch.0.lock().map_or(0, |s| s.me);
                if !declared && me != 0 {
                    declared = declare_self_failed(&client, me);
                }
                continue;
            }
            Err(_) => continue,
        };
        if !m.unresponsive.is_empty() || !m.unresponsive_fs.is_empty() {
            let (to_withdraw, to_expel) = escalate_unresponsive(
                &m.unresponsive_fs,
                &m.unresponsive,
                m.epoch,
                Instant::now(),
                WITHDRAW_ESCALATE_GRACE,
                &mut withdraw_sent,
            );
            for (node, fs_id) in to_withdraw {
                eprintln!(
                    "tesserad: revoke timeout on node {node} fs {}: requesting per-FS withdraw before expel",
                    crate::config::hex(&fs_id)
                );
                let _ = tx.send(Ev::RequestWithdrawFs {
                    node,
                    fs_id,
                    epoch: m.epoch,
                });
            }
            if !to_expel.is_empty() {
                expel_unresponsive(&client, &to_expel, m.epoch, &mut expelled);
            }
        }
        for fs_bytes in &m.nospace_fs {
            let throttle = nospace_sent
                .get(&fs_bytes.0)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10));
            if !throttle {
                nospace_sent.insert(fs_bytes.0.clone(), Instant::now());
                let _ = client.job(JobCmd::PolicyWake {
                    fs: fs_bytes.clone(),
                });
                watch.1.notify_all();
            }
        }
        if m.failing.is_empty() {
            continue;
        }
        let r = client.update(|c| {
            let mut n = Vec::new();
            let names: Vec<String> = c
                .nsds
                .iter()
                .filter(|d| {
                    // A copy being repaired that misses a write is behind
                    // again: down, so its repair is run again.
                    matches!(
                        d.state,
                        crate::config::NsdState::Up | crate::config::NsdState::Recovering
                    ) && crate::config::parse_hex16(&d.id).is_ok_and(|id| m.failing.contains(&id))
                })
                .map(|d| d.name.clone())
                .collect();
            for name in names {
                // Only where every block keeps an available copy (§12.6):
                // stopping the last one turns a passing error into a loss
                // (GPFS stops the file system; here the mount withdraws on
                // its own errors and recovers once the device answers).
                // A recovering NSD's copies are not available anyway.
                let recovering = c
                    .nsds
                    .iter()
                    .any(|d| d.name == name && d.state == crate::config::NsdState::Recovering);
                let level = c.cluster.level;
                if (recovering || c.may_go_down(&name))
                    && let Some(d) = c.nsds.iter_mut().find(|d| d.name == name)
                {
                    d.state = crate::config::NsdState::Down;
                    if level >= crate::config::VIEW_EPOCH_LEVEL {
                        d.down_reason = crate::config::NsdDownReason::IoError;
                    }
                    n.push(name);
                }
            }
            if n.is_empty() {
                return Err("nothing to do".into());
            }
            Ok(n)
        });
        if let Ok((names, c)) = r {
            eprintln!(
                "tesserad: NSD {} failing (I/O errors): declared down, epoch {}",
                names.join(" "),
                c.cluster.epoch
            );
        }
    }
}

/// The module is poisoned (§15.6): have the cluster declare this node
/// failed, as `tess node` would for a crash. Returns whether it is done.
fn declare_self_failed(client: &crate::api::Client, id: u32) -> bool {
    let r = client.update(|c| {
        let n = c.nodes.iter().find(|x| x.id == id).ok_or("no such node")?;
        if n.down {
            return Err("nothing to do".into());
        }
        c.mark_down(id);
        Ok(())
    });
    match r {
        Ok(((), c)) => {
            eprintln!(
                "tesserad: the tessera module hit an internal error: this node is declared failed (epoch {}); reboot it",
                c.cluster.epoch
            );
            true
        }
        Err(e) if e.to_string().contains("nothing to do") => true,
        Err(e) => {
            eprintln!(
                "tesserad: the tessera module hit an internal error; declaring this node failed: {e}"
            );
            false
        }
    }
}

/// Token holders that did not answer a revoke within the deadline
/// (`TokTimeoutReport`, §9.3): declared failed, so the module
/// expels them, their journals are recovered and their tokens freed; a
/// node that is alive rejoins as a new incarnation. `epoch`: the
/// membership the module reported them in.
fn expel_unresponsive(
    client: &crate::api::Client,
    nodes: &[u32],
    epoch: u64,
    done: &mut std::collections::BTreeMap<u32, (u32, Instant)>,
) {
    // Once per incarnation: the module reports a holder for a minute
    // after its miss, while it has rejoined as a new incarnation already
    // (it was expelled every two seconds until the report expired).
    let r = client.update(|c| {
        let n = mark_unresponsive_down(c, nodes, epoch, done);
        if n.is_empty() {
            return Err("nothing to do".into());
        }
        Ok(n)
    });
    done.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(300));
    if let Ok((ids, c)) = r {
        for (id, inc) in &ids {
            done.insert(*id, (*inc, Instant::now()));
        }
        let ids: Vec<u32> = ids.iter().map(|(i, _)| *i).collect();
        eprintln!(
            "tesserad: node(s) {ids:?} did not answer a token revoke in time: declared failed, epoch {}",
            c.cluster.epoch
        );
    }
}

/// [`expel_unresponsive`]'s change of `c`: mark the reported nodes down
/// that are still up and were not expelled lately; those, with the
/// incarnation that failed.
fn mark_unresponsive_down(
    c: &mut ClusterConfig,
    nodes: &[u32],
    epoch: u64,
    done: &std::collections::BTreeMap<u32, (u32, Instant)>,
) -> Vec<(u32, u32)> {
    // Only in the membership of the report: a later one may have
    // answered it (the holder was declared failed and rejoined). An
    // update retried after a conflict sees that later one: in release13
    // the first try declared node 2 failed but did not learn so, node 2
    // rejoined, and the retry expelled the new incarnation too.
    if c.view_epoch() != epoch {
        return Vec::new();
    }
    let mut n = Vec::new();
    for id in nodes {
        let Some(x) = c.nodes.iter().find(|x| x.id == *id) else {
            continue;
        };
        // Not again within a minute: the module reports a holder for
        // that long, while it rejoins as a new incarnation.
        let recent = done
            .get(id)
            .is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(90));
        if x.down || recent {
            continue;
        }
        n.push((*id, x.incarnation));
    }
    for (id, _) in &n {
        c.mark_down(*id);
    }
    n
}

/// Job worker (§18.2): while a job runs on a file system mounted here,
/// claim its chunks from the config store, run them in the module and
/// report back. Chunk work is idempotent: a chunk of a node that failed
/// or restarted is simply run again.
fn job_loop(w: Watch, socket: std::path::PathBuf) {
    let client = crate::api::Client::new(socket).retry_for(Duration::from_secs(5));
    let mut released = false;
    let mut last_mounted: Option<Vec<String>> = None;
    let mut idle = Duration::from_millis(0);
    loop {
        let (me, running) = {
            let g = match w.0.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let g = if idle.is_zero() {
                g
            } else {
                match w.1.wait_timeout(g, idle) {
                    Ok((g, _)) => g,
                    Err(p) => p.into_inner().0,
                }
            };
            let running = g.cfg.as_ref().is_some_and(|c| {
                c.jobs
                    .iter()
                    .any(|j| j.state == crate::config::JobState::Running)
            });
            (g.me, running)
        };
        idle = Duration::from_secs(1);
        if me == 0 {
            continue;
        }
        if !released {
            // This build, then the chunks of the previous run.
            let report = JobCmd::Report {
                node: me,
                version: Bytes(env!("CARGO_PKG_VERSION").as_bytes().to_vec()),
                level: tess_proto::FEATURE_LEVEL,
            };
            if client.job(report).is_ok() && client.job(JobCmd::Release { node: me }).is_ok() {
                released = true;
            }
            continue;
        }
        let cur_mounts = mounted_fs();
        if last_mounted.as_ref() != Some(&cur_mounts) {
            let m_bytes = cur_mounts
                .iter()
                .map(|s| Bytes(s.as_bytes().to_vec()))
                .collect();
            if client
                .job(JobCmd::Mounts {
                    node: me,
                    mounted: m_bytes,
                })
                .is_ok()
            {
                last_mounted = Some(cur_mounts.clone());
            }
        }
        if !running {
            continue;
        }
        if cur_mounts.is_empty() {
            continue;
        }
        let can_claim = {
            let g = match w.0.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            g.cfg
                .as_ref()
                .is_some_and(|c| c.has_claimable_job(me, &cur_mounts))
        };
        if !can_claim {
            continue;
        }
        let mounted: Vec<Bytes> = cur_mounts
            .into_iter()
            .map(|s| Bytes(s.into_bytes()))
            .collect();
        let Ok(Response::JobChunk {
            id,
            fs,
            kind,
            arg,
            from,
            to,
        }) = client.job(JobCmd::Claim { node: me, mounted })
        else {
            continue;
        };
        if id == 0 {
            std::thread::sleep(Duration::from_millis(200));
            continue;
        }
        let fs_name = String::from_utf8_lossy(&fs.0).into_owned();
        let r: Result<tess_proto::ctl::JobStepDone, Box<dyn std::error::Error>> =
            if kind == tess_proto::ctl::job_kind::POLICY {
                run_policy_job(&w, &client, me, id, &fs_name, arg as usize)
            } else {
                crate::genl::Module::open().and_then(|m| {
                    m.job_step(&tess_proto::ctl::JobStep {
                        fs_name: fs,
                        kind,
                        arg,
                        from_ino: from,
                        to_ino: to,
                    })
                })
            };
        let cmd = match r {
            Ok(d) => JobCmd::Done {
                id,
                node: me,
                from,
                inodes: d.inodes,
                moved: d.moved,
                max_ino: d.max_ino,
            },
            // The mount failed under the chunk (this node was expelled, or
            // the mount withdrew): not the job's fault, another node takes
            // the chunk.
            Err(e) if !mounted_fs().contains(&fs_name) => {
                eprintln!(
                    "tesserad: job {id} chunk from inode {from}: {e}; {fs_name} is not mounted read-write here any more, giving the chunk back"
                );
                JobCmd::Release { node: me }
            }
            Err(e) => {
                eprintln!("tesserad: job {id} chunk from inode {from}: {e}");
                JobCmd::Fail {
                    id,
                    node: me,
                    from,
                    error: Bytes(e.to_string().into_bytes()),
                }
            }
        };
        // Reported until the store takes it; then straight to the next.
        for _ in 0..60 {
            if client.job(cmd.clone()).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        idle = Duration::from_millis(0);
    }
}

fn run_policy_job(
    w: &Watch,
    client: &crate::api::Client,
    me: u32,
    job_id: u64,
    fs_name: &str,
    workers: usize,
) -> Result<tess_proto::ctl::JobStepDone, Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mount_dir = mounted_rw_paths()
        .into_iter()
        .find(|(n, _)| n == fs_name)
        .map(|(_, d)| d)
        .ok_or_else(|| format!("{fs_name} is not mounted read-write here"))?;
    let canon = std::fs::canonicalize(&mount_dir)?;
    let fs_cfg = {
        let g = match w.0.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.cfg
            .as_ref()
            .and_then(|c| c.filesystems.iter().find(|f| f.name == fs_name))
            .cloned()
            .ok_or_else(|| format!("no file system {fs_name}"))?
    };
    let cancel = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    let progress = crate::policy_run::PolicyProgress::default();
    let sum = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut ticks = 0u32;
            let mut last_sent = (0u64, 0u64);
            while !finished.load(Ordering::Relaxed) {
                let g = match w.0.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                let g = match w.1.wait_timeout(g, Duration::from_millis(250)) {
                    Ok((g, _)) => g,
                    Err(p) => p.into_inner().0,
                };
                let still_running = g.cfg.as_ref().is_some_and(|c| {
                    c.jobs
                        .iter()
                        .any(|j| j.id == job_id && j.state == crate::config::JobState::Running)
                });
                drop(g);
                if !still_running {
                    cancel.store(true, Ordering::Relaxed);
                    break;
                }
                ticks = ticks.wrapping_add(1);
                if ticks.is_multiple_of(4) && !finished.load(Ordering::Relaxed) {
                    let cur = progress.snapshot();
                    if cur != last_sent {
                        last_sent = cur;
                        let _ = client.job(JobCmd::Progress {
                            id: job_id,
                            node: me,
                            from: 0,
                            inodes: cur.0,
                            moved: cur.1,
                        });
                    }
                }
            }
        });
        let res = crate::policy_run::run_policy(&crate::policy_run::RunOptions {
            fs: &fs_cfg,
            mount_root: &canon,
            dir: &canon,
            dry_run: false,
            threshold_only: false,
            workers,
            verbose: false,
            cancel: Some(&cancel),
            progress: Some(&progress),
        });
        finished.store(true, Ordering::Relaxed);
        w.1.notify_all();
        res
    })?;
    Ok(tess_proto::ctl::JobStepDone {
        inodes: sum.scanned,
        moved: sum.migrated_blocks.saturating_add(sum.deleted),
        max_ino: 1,
    })
}

/// One message to the module on the way to a view.
#[derive(Debug, PartialEq)]
enum PushStep {
    Nsds(tess_proto::ctl::ServeNsds),
    /// A lease without time names the view that follows (§14.4).
    Coming(tess_proto::ctl::Lease),
    Prepare(Box<tess_proto::ctl::MountPrepare>),
    View(Box<tess_proto::ctl::Membership>),
}

/// What brings a module at `at` (0: at no view) to `view`, in order. All of it
/// is made before the first is sent: an error in the configuration must not
/// leave the module between two views.
fn view_steps(
    cfg: &ClusterConfig,
    me: u32,
    at: u64,
    view: tess_proto::ctl::Membership,
) -> Result<Vec<PushStep>, crate::config::ConfigError> {
    // Opening the disks to serve may take long and changes no disk state: the
    // module still works in the old view meanwhile.
    let mut steps = vec![PushStep::Nsds(cfg.served_nsds(me)?)];
    // The disk states come with the mount requests and count at once, while
    // the node's messages still name the old view: no I/O by them before the
    // peers can tell.
    if at != 0 && view.epoch > at {
        steps.push(PushStep::Coming(tess_proto::ctl::Lease {
            valid_ms: 0,
            lease_ms: u32::try_from(cfg.params.lease_ms).unwrap_or(u32::MAX),
            epoch: view.epoch,
        }));
    }
    // Mount requests before the view: they carry no epoch, so the module's
    // epoch only advances once everything of this configuration is in.
    for f in &cfg.filesystems {
        // A node without a slot of it (a node added after it was
        // made, §14.1) joins the cluster all the same.
        if cfg.slot_of(f, me).is_none() {
            continue;
        }
        steps.push(PushStep::Prepare(Box::new(cfg.mount_prepare(f, me)?)));
    }
    steps.push(PushStep::View(Box::new(view)));
    Ok(steps)
}

/// What comes next on the module's way into the configured view (§14.3).
/// `claimed`: the incarnation this daemon claimed last and the module it is
/// for; `expelled`: the one the module was expelled for.
fn join_step(
    cfg: &ClusterConfig,
    me: u32,
    m: &tess_proto::ctl::NodeStatus,
    claimed: Option<(u32, u64)>,
    expelled: Option<u32>,
) -> Result<Step, String> {
    let Some(n) = cfg.node(me) else {
        return Ok(Step::Wait);
    };
    // A build that cannot run at the committed level stays out (§18.4).
    let level = cfg.cluster.level;
    if !(tess_proto::MIN_FEATURE_LEVEL..=tess_proto::FEATURE_LEVEL).contains(&level) {
        return Err(format!(
            "the cluster runs at feature level {level}, this build supports {}..={}: not joining",
            tess_proto::MIN_FEATURE_LEVEL,
            tess_proto::FEATURE_LEVEL
        ));
    }
    let ours = m.epoch == 0 || m.local == me && cfg.cluster_id().is_ok_and(|c| c == m.cluster_id);
    if !ours && !n.down {
        // [`push_module`] says why it cannot join.
        return Ok(Step::Push);
    }
    let mut e = n.join_entry();
    let records = level >= crate::config::BOOT_LEVEL;
    if !records {
        e.owner = match claimed {
            Some((inc, boot)) if inc == e.inc => Owner::Module(boot),
            _ => Owner::Unknown,
        };
    }
    let module = join::Module {
        boot: tess_proto::ctl::boot_tag(&m.boot_id),
        // The epochs of another cluster say nothing here.
        epoch: if ours { m.epoch } else { 1 },
        expelled,
    };
    Ok(join::step(&e, &module, cfg.view_epoch(), records))
}

/// Push the view if the module's differs from the configuration, or push
/// updated `MOUNT_PREPARE` settings when only the document epoch advanced.
#[allow(clippy::too_many_arguments)]
fn push_module(
    module: &crate::genl::Module,
    cfg: &ClusterConfig,
    me: u32,
    key: [u8; 32],
    node_privkey: [u8; 32],
    pushed_key: &mut [u8; 32],
    pushed_node_key: &mut [u8; 32],
    pushed_pubkeys: &mut Vec<(u32, String)>,
    pushed_doc_epoch: &mut u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let st = module.status()?;
    if cfg.nodes.iter().all(|n| n.id != me || n.down) {
        return Ok(());
    }
    let view_epoch = cfg.view_epoch();
    let cur_pubkeys: Vec<(u32, String)> = cfg
        .nodes
        .iter()
        .filter(|n| !n.down)
        .map(|n| (n.id, n.pubkey.clone()))
        .collect();
    if st.epoch != view_epoch
        || st.local != me
        || key != *pushed_key
        || node_privkey != *pushed_node_key
        || cur_pubkeys != *pushed_pubkeys
    {
        let mut view = cfg.membership_with_key(me, node_privkey)?;
        view.auth_key = key;
        if st.epoch != 0 && (st.cluster_id != view.cluster_id || st.local != me) {
            // One cluster per host: the module keeps the cluster and
            // node id it joined until it is unloaded.
            return Err(format!(
                "the tessera module belongs to cluster {} as node {}, this daemon to cluster {} as node {me}: unmount everything and reload the module (rmmod tessera)",
                crate::config::hex(&st.cluster_id),
                st.local,
                crate::config::hex(&view.cluster_id)
            )
            .into());
        }
        for step in view_steps(cfg, me, st.epoch, view)? {
            match step {
                PushStep::Nsds(n) => module.set_nsds(&n)?,
                PushStep::Coming(l) => module.set_lease(&l)?,
                PushStep::Prepare(p) => module.mount_prepare(&p)?,
                PushStep::View(v) => module.set_membership(&v)?,
            }
        }
        *pushed_key = key;
        *pushed_node_key = node_privkey;
        *pushed_pubkeys = cur_pubkeys;
        *pushed_doc_epoch = cfg.cluster.epoch;
        eprintln!(
            "tesserad: installed membership view_epoch {view_epoch} (doc epoch {}, {} nodes, {} file systems) as node {me}",
            cfg.cluster.epoch,
            cfg.nodes.len(),
            cfg.filesystems.len(),
        );
    } else if *pushed_doc_epoch != cfg.cluster.epoch {
        // Settings-only change (policy, copy counts, read policy, file heat):
        // update MOUNT_PREPARE without reinstalling membership (§14.1, §14.6).
        for f in &cfg.filesystems {
            if cfg.slot_of(f, me).is_none() {
                continue;
            }
            module.mount_prepare(&cfg.mount_prepare(f, me)?)?;
        }
        *pushed_doc_epoch = cfg.cluster.epoch;
    }
    Ok(())
}

/// Run the daemon until the process exits.
pub fn run(o: Opts) -> io::Result<()> {
    let (tx, rx) = channel();
    let admin = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, o.admin_port))?;
    if let Some(d) = o.socket.parent() {
        std::fs::create_dir_all(d)?;
    }
    let _ = std::fs::remove_file(&o.socket);
    let api = UnixListener::bind(&o.socket)?;
    {
        let tx = tx.clone();
        std::thread::spawn(move || admin_listener(admin, tx));
    }
    {
        let tx = tx.clone();
        std::thread::spawn(move || api_listener(api, tx));
    }
    let watch: Watch = Arc::new((Mutex::new(ModState::default()), Condvar::new()));
    let mod_boot = Instant::now();
    let mod_healthy_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    if o.module {
        let (w, tx_m) = (watch.clone(), tx.clone());
        std::thread::spawn(move || module_loop(w, tx_m));
        let (w, sock) = (watch.clone(), o.socket.clone());
        std::thread::spawn(move || job_loop(w, sock));
        let (w, tx_h, h_ms) = (watch.clone(), tx.clone(), mod_healthy_ms.clone());
        std::thread::spawn(move || health_loop(w, tx_h, mod_boot, h_ms));
        let (w, sock, tx_f) = (watch.clone(), o.socket.clone(), tx.clone());
        std::thread::spawn(move || failing_loop(w, sock, tx_f));
        let (w, sock) = (watch.clone(), o.socket.clone());
        std::thread::spawn(move || auto_policy_loop(w, sock));
        let (w, sock) = (watch.clone(), o.socket.clone());
        std::thread::spawn(move || admin_op_loop(w, sock));
        let w = watch.clone();
        std::thread::spawn(move || auto_remount_loop(w));
        if o.metrics_port != 0 {
            let addr = std::net::SocketAddr::from((o.metrics_addr, o.metrics_port));
            let access = o.metrics_access.clone();
            let w = watch.clone();
            std::thread::spawn(move || {
                crate::metrics::serve(addr, access, || {
                    let m = crate::genl::Module::open()
                        .and_then(|m| m.metrics())
                        .map_err(|e| e.to_string())?;
                    let cfg = match w.0.lock() {
                        Ok(g) => g.cfg.clone(),
                        Err(p) => p.into_inner().cfg.clone(),
                    };
                    Ok(crate::metrics::render(&m, cfg.as_ref()))
                })
            });
        }
    }
    let tick = o.tick;
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(tick);
            if tx.send(Ev::Tick(Instant::now())).is_err() {
                return;
            }
        }
    });
    let mut d = Daemon::open(o, watch, mod_boot, mod_healthy_ms)?;
    for ev in rx {
        d.handle(ev)?;
    }
    Ok(())
}

impl Daemon {
    fn open(
        o: Opts,
        watch: Watch,
        mod_boot: Instant,
        mod_healthy_ms: Arc<std::sync::atomic::AtomicU64>,
    ) -> io::Result<Self> {
        let store = Store::open(&o.state_dir)?;
        let node_key = crate::key::load_or_generate_node_key(&o.state_dir)?;
        let ident = store.identity()?;
        let mut d = Self {
            store,
            key: None,
            key_checked: None,
            node_key,
            last_pubkey_push: None,
            ident: None,
            cluster_id: [0; 16],
            raft: None,
            cfg: None,
            addrs: BTreeMap::new(),
            my_ip: [0; 4],
            out: BTreeMap::new(),
            pending: BTreeMap::new(),
            fwd: BTreeMap::new(),
            next_req: 1,
            watch,
            heard: BTreeMap::new(),
            kernel_reports: BTreeMap::new(),
            mod_boot,
            mod_healthy_ms,
            self_wedged_at: None,
            was_leader: false,
            leader_contact: None,
            lease: None,
            claim: None,
            last_claim: None,
            proposing_down: None,
            boot: random_u64(),
            sent: 0,
            seen: crate::proto::ReplayGuard::default(),
            o,
        };
        let nk = d.node_key;
        d.publish(|st| st.node_privkey = nk);
        d.check_key();
        if let Some(id) = ident {
            let st = d.store.load()?;
            d.adopt(id, st)?;
        }
        Ok(d)
    }

    /// Load the cluster key once it exists (at most once a second).
    fn check_key(&mut self) {
        if self.key.is_some()
            || self
                .key_checked
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.key_checked = Some(Instant::now());
        match crate::key::load(&self.o.state_dir) {
            Ok(Some(k)) => {
                eprintln!("tesserad: cluster key loaded: transport authenticated");
                self.key = Some(k);
                self.publish(|st| st.key = k);
            }
            Ok(None) => {}
            Err(e) => eprintln!("tesserad: cluster key: {e}"),
        }
    }

    /// Become node `id` with the restored Raft state.
    fn adopt(&mut self, id: Identity, st: Restored) -> io::Result<()> {
        self.cluster_id = parse_hex16(&id.cluster_id).map_err(io::Error::other)?;
        self.cfg = parse_cfg(&st.snapshot.data.0)?;
        // A snapshot is written only at compaction. Until the first one, the
        // committed configuration still lives in the log, so `cfg` is empty
        // here. Restore peer and local addresses from the same entries Raft uses for
        // membership, or a full-cluster restart cannot hold an election.
        // These addresses are for transport only; configuration is applied
        // below when the entries are committed.
        for e in &st.entries {
            let EntryKind::Command(b) = &e.kind else {
                continue;
            };
            let Ok(ConfigCmd::Cas { config, .. }) = ConfigCmd::from_slice(&b.0) else {
                continue;
            };
            let Ok(c) = ClusterConfig::parse(&String::from_utf8_lossy(&config.0)) else {
                continue;
            };
            for n in c.nodes {
                if n.id == id.node_id {
                    self.my_ip = n.ipv4_octets();
                }
                self.addrs.insert(n.id, n.admin());
            }
        }
        // Entries after the snapshot were applied before a restart; the
        // state machine restarts from the snapshot and Raft delivers them
        // again once it learns the commit index (applying is
        // deterministic).
        self.raft = Some(Raft::new(id.node_id, raft_cfg(), st, seed()));
        eprintln!(
            "tesserad: node {} ({}) of cluster {}",
            id.node_id, id.name, id.cluster_id
        );
        self.ident = Some(id);
        self.config_changed();
        Ok(())
    }

    fn me(&self) -> u32 {
        self.ident.as_ref().map_or(0, |i| i.node_id)
    }

    fn handle(&mut self, ev: Ev) -> io::Result<()> {
        match ev {
            Ev::Claim { claim, inc, boot } => self.claim_incarnation(claim, inc, boot)?,
            Ev::Tick(due) => {
                if let Some(r) = self.raft.as_mut() {
                    // A tick that waited behind a slow write is late: the
                    // time spent writing does not run down an election or
                    // a leader's term (§14.1).
                    if due.elapsed() > self.o.tick {
                        r.tick_late();
                    } else {
                        r.tick();
                    }
                }
                self.check_key();
                self.liveness()?;
                self.claim_answered();
                self.maybe_rejoin()?;
                self.maybe_publish_pubkey()?;
                let now = Instant::now();
                let old: Vec<u64> = self
                    .fwd
                    .iter()
                    .filter(|(_, (t, _))| now.duration_since(*t) > FORWARD_TIMEOUT)
                    .map(|(k, _)| *k)
                    .collect();
                for k in old {
                    if let Some((_, tx)) = self.fwd.remove(&k) {
                        let _ = tx.send(Response::Retry(text("leader did not answer")));
                    }
                }
            }
            Ev::Peer(env) => self.on_peer(*env)?,
            Ev::Api(req, tx) => self.on_request(req, Reply::Local(tx))?,
            Ev::KernelHealthLocal { up, down } => {
                let me = self.me();
                if me != 0 {
                    let is_leader = self.raft.as_ref().is_some_and(|r| r.role() == Role::Leader);
                    if is_leader {
                        self.kernel_reports.insert(me, (Instant::now(), up, down));
                    } else if let Some(l) = self
                        .raft
                        .as_ref()
                        .map(Raft::leader)
                        .filter(|&l| l != 0 && l != me)
                    {
                        self.send(l, PeerBody::KernelHealth { up, down });
                    }
                }
            }
            Ev::RequestWithdrawFs { node, fs_id, epoch } => {
                if node != 0 && node != self.me() {
                    self.send(node, PeerBody::WithdrawFs { fs_id, epoch });
                }
            }
        }
        self.drain()
    }

    fn on_peer(&mut self, env: Envelope) -> io::Result<()> {
        self.check_key();
        if let Some(k) = self.key.as_ref() {
            if !env.verify(k) {
                return Ok(());
            }
            // Replays: a message seen already, or recorded long ago.
            if !self.seen.accept(&env, wall_ms()) {
                return Ok(());
            }
        }
        let from_addr = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(env.from_ip),
            env.from_port,
        ));
        if self.raft.is_none() {
            // Admission: the first leader message naming this host.
            if env.to_name.0 != self.o.name.as_bytes() || !matches!(env.body, PeerBody::Raft(_)) {
                return Ok(());
            }
            let id = Identity {
                cluster_id: crate::config::hex(&env.cluster_id),
                node_id: env.to,
                name: self.o.name.clone(),
            };
            self.store.set_identity(&id)?;
            let st = self.store.load()?;
            self.adopt(id, st)?;
        }
        if env.cluster_id != self.cluster_id || env.to != self.me() {
            return Ok(());
        }
        if env.from_ip != [0; 4] {
            self.addrs.insert(env.from, from_addr);
        }
        self.heard.insert(env.from, Instant::now());
        match env.body {
            PeerBody::Raft(m) => {
                if let Some(r) = self.raft.as_mut() {
                    let leader_msg = matches!(
                        m,
                        tess_raft::Msg::Append { .. } | tess_raft::Msg::InstallSnapshot { .. }
                    );
                    r.step(env.from, m);
                    if leader_msg && r.leader() == env.from {
                        self.leader_contact = Some(Instant::now());
                    }
                }
            }
            PeerBody::Forward { req_id, req } => self.on_request(
                req,
                Reply::Remote {
                    to: env.from,
                    req_id,
                },
            )?,
            PeerBody::ForwardResp { req_id, resp } => {
                if let Some((_, tx)) = self.fwd.remove(&req_id) {
                    let _ = tx.send(resp);
                }
            }
            PeerBody::KernelHealth { up, down } => {
                self.kernel_reports
                    .insert(env.from, (Instant::now(), up, down));
            }
            PeerBody::WithdrawFs { fs_id, epoch } => {
                let cur = self.cfg.as_ref().map_or(0, ClusterConfig::view_epoch);
                if self.o.module && epoch == cur && cur != 0 {
                    eprintln!(
                        "tesserad: peer {} requested withdraw of fs {} at view_epoch {epoch}",
                        env.from,
                        crate::config::hex(&fs_id)
                    );
                    let fs_hex = crate::config::hex(&fs_id);
                    if let Some(name) = self
                        .cfg
                        .as_ref()
                        .and_then(|c| c.filesystems.iter().find(|f| f.id == fs_hex))
                        .map(|f| f.name.clone())
                    {
                        self.publish(|st| {
                            st.remount_fs.insert(name);
                        });
                    }
                    std::thread::spawn(move || {
                        if let Err(e) =
                            crate::genl::Module::open().and_then(|m| m.withdraw_fs(&fs_id))
                        {
                            eprintln!("tesserad: withdraw_fs {}: {e}", crate::config::hex(&fs_id));
                        }
                    });
                }
            }
        }
        Ok(())
    }

    fn reply(&mut self, r: Reply, resp: Response) {
        match r {
            Reply::Local(tx) => {
                let _ = tx.send(resp);
            }
            Reply::Remote { to, req_id } => self.send(to, PeerBody::ForwardResp { req_id, resp }),
            Reply::None => {}
        }
    }

    fn status(&self) -> RaftStatus {
        let epoch = self.cfg.as_ref().map_or(0, |c| c.cluster.epoch);
        match self.raft.as_ref() {
            None => RaftStatus {
                node: 0,
                role: 4,
                term: 0,
                leader: 0,
                commit: 0,
                applied: 0,
                voters: Vec::new(),
                epoch,
            },
            Some(r) => RaftStatus {
                node: r.id(),
                role: match r.role() {
                    Role::Follower => 0,
                    Role::PreCandidate => 1,
                    Role::Candidate => 2,
                    Role::Leader => 3,
                },
                term: r.term(),
                leader: r.leader(),
                commit: r.commit_index(),
                applied: r.applied_index(),
                voters: r.voters().to_vec(),
                epoch,
            },
        }
    }

    fn on_request(&mut self, req: Request, reply: Reply) -> io::Result<()> {
        if let Request::Status = req {
            let s = self.status();
            self.reply(reply, Response::Status(s));
            return Ok(());
        }
        if let Request::Bootstrap { config } = req {
            return self.bootstrap(&config.0, reply);
        }
        // Requests for a disk of a node: run there (forwarded once).
        let disk_node = match req {
            Request::LabelDisk { node, .. } => Some(node),
            _ => None,
        };
        if let Some(node) = disk_node {
            if node != self.me() {
                // Only for a local client: forwarded requests stop here.
                match reply {
                    Reply::Local(tx) if node != 0 => {
                        let req_id = self.next_req;
                        self.next_req += 1;
                        self.fwd.insert(req_id, (Instant::now(), tx));
                        self.send(node, PeerBody::Forward { req_id, req });
                    }
                    r => self.reply(r, Response::Error(text("not the disk's node"))),
                }
                return Ok(());
            }
            let ours = self.cfg.as_ref().and_then(|c| c.cluster_id().ok());
            let path =
                |d: &Bytes| std::path::PathBuf::from(String::from_utf8_lossy(&d.0).into_owned());
            let err = |name: &str, e: Box<dyn std::error::Error>| {
                Response::Error(text(format!("{name}: {e}")))
            };
            let resp = match req {
                // The cluster id must be ours: only members label disks.
                Request::LabelDisk { cluster_id, .. } if ours != Some(cluster_id) => {
                    Response::Error(text("not a member of that cluster"))
                }
                Request::LabelDisk {
                    ref device,
                    cluster_id,
                    nsd_id,
                    force,
                    ..
                } => match crate::disk::label(&path(device), cluster_id, nsd_id, force) {
                    Ok(()) => Response::Ok,
                    Err(e) => err(&self.o.name, e),
                },
                _ => Response::Error(text("not a disk request")),
            };
            self.reply(reply, resp);
            return Ok(());
        }
        let Some(r) = self.raft.as_ref() else {
            let resp = match req {
                Request::Get => Response::Config(Bytes::default()),
                _ => Response::Error(text("this node is not a member of a cluster")),
            };
            self.reply(reply, resp);
            return Ok(());
        };
        if r.role() != Role::Leader {
            let leader = r.leader();
            match reply {
                Reply::Local(tx) if leader != 0 && leader != self.me() => {
                    let req_id = self.next_req;
                    self.next_req += 1;
                    self.fwd.insert(req_id, (Instant::now(), tx));
                    self.send(leader, PeerBody::Forward { req_id, req });
                }
                r => self.reply(r, Response::Retry(text("no leader"))),
            }
            return Ok(());
        }
        match req {
            Request::Get => {
                let resp = if self.raft.as_ref().is_some_and(Raft::can_read) {
                    match self.cfg.as_ref() {
                        Some(c) => Response::Config(text(c.to_toml().map_err(io::Error::other)?)),
                        None => Response::Config(Bytes::default()),
                    }
                } else {
                    Response::Retry(text("leader not ready for reads"))
                };
                self.reply(reply, resp);
            }
            Request::Update { base_epoch, config } => {
                let cur = self.cfg.as_ref().map_or(0, |c| c.cluster.epoch);
                if base_epoch != cur {
                    self.reply(reply, Response::Conflict);
                    return Ok(());
                }
                if let Err(e) = ClusterConfig::parse(&String::from_utf8_lossy(&config.0)) {
                    self.reply(reply, Response::Error(text(e.to_string())));
                    return Ok(());
                }
                let cmd = ConfigCmd::Cas { base_epoch, config };
                self.propose(cmd, reply)?;
            }
            Request::Job(j) => {
                let sender = match &reply {
                    Reply::Remote { to, .. } => *to,
                    Reply::Local(_) | Reply::None => self.me(),
                };
                if matches!(j, JobCmd::Join { node, .. } if node != sender) {
                    self.reply(reply, Response::Error(text("a node joins only itself")));
                    return Ok(());
                }
                if let JobCmd::Pubkey { node, ref pubkey } = j
                    && let Err(msg) =
                        authorize_pubkey_cmd(sender, node, &pubkey.0, self.cfg.as_ref())
                {
                    self.reply(reply, Response::Error(text(msg)));
                    return Ok(());
                }
                self.propose(ConfigCmd::Job(j), reply)?;
            }
            Request::S3(s) => self.propose(ConfigCmd::S3(s), reply)?,
            Request::Status | Request::Bootstrap { .. } | Request::LabelDisk { .. } => {}
        }
        Ok(())
    }

    fn propose(&mut self, cmd: ConfigCmd, reply: Reply) -> io::Result<()> {
        let data = cmd.to_vec().map_err(|e| io::Error::other(e.to_string()))?;
        let Some(r) = self.raft.as_mut() else {
            return Ok(());
        };
        match r.propose(data) {
            Ok((index, term)) => {
                self.pending.insert(index, (term, reply));
            }
            Err(ProposeError::NotLeader(_) | ProposeError::BadVoterChange) => {
                self.reply(reply, Response::Retry(text("leadership changed")));
            }
        }
        Ok(())
    }

    fn bootstrap(&mut self, config: &[u8], reply: Reply) -> io::Result<()> {
        if self.raft.is_some() {
            self.reply(
                reply,
                Response::Error(text("this node already belongs to a cluster")),
            );
            return Ok(());
        }
        let c = match ClusterConfig::parse(&String::from_utf8_lossy(config)) {
            Ok(c) => c,
            Err(e) => {
                self.reply(reply, Response::Error(text(e.to_string())));
                return Ok(());
            }
        };
        let Some(me) = c.node_by_name(&self.o.name).filter(|n| n.quorum) else {
            self.reply(
                reply,
                Response::Error(text(format!(
                    "{} must be a quorum node of the new cluster",
                    self.o.name
                ))),
            );
            return Ok(());
        };
        let id = Identity {
            cluster_id: c.cluster.id.clone(),
            node_id: me.id,
            name: self.o.name.clone(),
        };
        self.store.set_identity(&id)?;
        let st = Restored {
            snapshot: Snapshot {
                voters: vec![me.id],
                ..Snapshot::default()
            },
            ..Restored::default()
        };
        self.store.save_snapshot(&st.snapshot)?;
        self.adopt(id, st)?;
        if let Some(r) = self.raft.as_mut() {
            r.campaign(false);
        }
        self.drain()?;
        let cmd = ConfigCmd::Cas {
            base_epoch: 0,
            config: Bytes(config.to_vec()),
        };
        self.propose(cmd, reply)
    }

    fn send(&mut self, to: u32, body: PeerBody) {
        let addr = self
            .cfg
            .as_ref()
            .and_then(|c| c.nodes.iter().find(|n| n.id == to))
            .map(|n| n.admin())
            .or_else(|| self.addrs.get(&to).copied());
        let Some(addr) = addr else { return };
        let to_name = self
            .cfg
            .as_ref()
            .and_then(|c| c.nodes.iter().find(|n| n.id == to))
            .map(|n| Bytes(n.name.clone().into_bytes()))
            .unwrap_or_default();
        let mut env = Envelope {
            cluster_id: self.cluster_id,
            from: self.me(),
            from_ip: self.my_ip,
            from_port: self.o.admin_port,
            to,
            to_name,
            body,
            boot: self.boot,
            seq: {
                self.sent += 1;
                self.sent
            },
            time_ms: wall_ms(),
            mac: [0; 16],
        };
        if env.seal(self.key.as_ref()).is_err() {
            return;
        }
        let stale = self.out.get(&to).is_some_and(|(a, _)| *a != addr);
        if stale {
            self.out.remove(&to);
        }
        let (_, q) = self.out.entry(to).or_insert_with(|| {
            let (tx, rx) = sync_channel(4096);
            std::thread::spawn(move || peer_sender(addr, rx));
            (addr, tx)
        });
        match q.try_send(env) {
            Ok(()) | Err(TrySendError::Full(_)) => {}
            Err(TrySendError::Disconnected(_)) => {
                self.out.remove(&to);
            }
        }
    }

    /// Process Raft output until there is none: persist, send, apply.
    fn drain(&mut self) -> io::Result<()> {
        loop {
            self.reconcile();
            let Some(r) = self.raft.as_mut() else {
                return Ok(());
            };
            let rd = r.take_ready();
            if rd.is_empty() {
                break;
            }
            self.process(rd)?;
        }
        // Proposals of a deposed leader will not be answered by it.
        if self.raft.as_ref().is_some_and(|r| r.role() != Role::Leader) && !self.pending.is_empty()
        {
            for (_, (_, r)) in std::mem::take(&mut self.pending) {
                self.reply(r, Response::Retry(text("leadership changed")));
            }
        }
        Ok(())
    }

    fn process(&mut self, mut rd: Ready) -> io::Result<()> {
        // Requests of a leader or candidate need not wait for the write: a
        // new leader announces itself while its first entry is written.
        if rd.may_send_first() {
            for (to, m) in std::mem::take(&mut rd.msgs) {
                self.send(to, PeerBody::Raft(m));
            }
        }
        let t = Instant::now();
        if let Some(hs) = rd.hard_state {
            self.store.save_hard_state(&hs)?;
        }
        if let Some(s) = rd.snapshot.as_ref() {
            self.store.save_snapshot(s)?;
            self.cfg = parse_cfg(&s.data.0)?;
            self.config_changed();
        }
        self.store.append(rd.truncate_from, &rd.entries)?;
        let took = t.elapsed();
        if took >= SLOW_WRITE {
            eprintln!("tesserad: config store write took {} ms", took.as_millis());
        }
        for (to, m) in rd.msgs {
            self.send(to, PeerBody::Raft(m));
        }
        let mut changed = false;
        for e in rd.committed {
            let result = match &e.kind {
                EntryKind::Command(b) => {
                    let (resp, mutated) = self.apply(&b.0);
                    changed |= mutated;
                    Some(resp)
                }
                _ => None,
            };
            if let Some((term, reply)) = self.pending.remove(&e.index) {
                let resp = match result {
                    Some(r) if term == e.term => r,
                    _ => Response::Retry(text("proposal lost to a leader change")),
                };
                self.reply(reply, resp);
            }
        }
        if changed {
            self.config_changed();
            self.maybe_compact()?;
        }
        Ok(())
    }

    fn apply(&mut self, cmd: &[u8]) -> (Response, bool) {
        let (base_epoch, config) = match ConfigCmd::from_slice(cmd) {
            Ok(ConfigCmd::Cas { base_epoch, config }) => (base_epoch, config),
            Ok(ConfigCmd::Job(j)) => return self.apply_job(j),
            Ok(ConfigCmd::S3(s)) => return (self.apply_s3(s), true),
            Err(_) => return (Response::Error(text("undecodable command")), false),
        };
        let cur = self.cfg.as_ref().map_or(0, |c| c.cluster.epoch);
        if cur != base_epoch {
            return (Response::Conflict, false);
        }
        match ClusterConfig::parse(&String::from_utf8_lossy(&config.0)) {
            Ok(mut c) => {
                if let Some(prev) = self.cfg.as_ref() {
                    c.preserve_non_epoch_state(prev);
                    c.advance_epochs(prev, base_epoch + 1);
                } else {
                    c.cluster.epoch = base_epoch + 1;
                    c.cluster.view_epoch = if c.cluster.level >= crate::config::VIEW_EPOCH_LEVEL {
                        c.cluster.epoch
                    } else {
                        0
                    };
                }
                let epoch = c.cluster.epoch;
                self.cfg = Some(c);
                (Response::Updated { epoch }, true)
            }
            Err(e) => (Response::Error(text(e.to_string())), false),
        }
    }

    /// Apply a per-entry S3 command (§14.1, §18a, feature level 15+):
    /// neither `cluster.epoch` nor `cluster.view_epoch` advances.
    fn apply_s3(&mut self, cmd: crate::proto::S3Cmd) -> Response {
        let Some(c) = self.cfg.as_mut() else {
            return Response::Error(text("no cluster"));
        };
        match c.apply_s3(cmd) {
            Ok(version) => Response::S3Ok { version },
            Err(crate::config::S3ApplyError::Conflict) => Response::Conflict,
            Err(crate::config::S3ApplyError::Invalid(e)) => Response::Error(text(e)),
        }
    }

    /// Apply a job command (deterministic: every replica gets the same
    /// configuration). The epoch stays: nodes do not reinstall anything.
    /// Returns `(response, mutated)` so no-op commands (e.g. an empty
    /// `JobCmd::Claim`) avoid rewriting `cluster.toml` and waking `job_loop`.
    fn apply_job(&mut self, j: JobCmd) -> (Response, bool) {
        let Some(c) = self.cfg.as_mut() else {
            return (Response::Error(text("no cluster")), false);
        };
        let s = |b: &Bytes| String::from_utf8_lossy(&b.0).into_owned();
        match j {
            JobCmd::Submit { fs, kind, arg } => match c.job_submit(&s(&fs), kind, arg) {
                Ok(id) => (Response::JobOk { id }, true),
                Err(e) => (Response::Error(text(e.to_string())), false),
            },
            JobCmd::Claim { node, mounted } => {
                let m: Vec<String> = mounted.iter().map(s).collect();
                let prev_mounted = c
                    .nodes
                    .iter()
                    .find(|n| n.id == node && !n.down)
                    .map(|n| n.mounted.clone());
                let prev_claims: usize = c.jobs.iter().map(|j| j.claims.len()).sum();
                match c.job_claim(node, &m) {
                    Some((id, fs, kind, arg, from, to)) => (
                        Response::JobChunk {
                            id,
                            fs: Bytes(fs.into_bytes()),
                            kind,
                            arg,
                            from,
                            to,
                        },
                        true,
                    ),
                    None => {
                        let mounted_changed = prev_mounted.as_deref() != Some(m.as_slice());
                        let claims_changed =
                            c.jobs.iter().map(|j| j.claims.len()).sum::<usize>() != prev_claims;
                        (
                            Response::JobChunk {
                                id: 0,
                                fs: Bytes::default(),
                                kind: 0,
                                arg: 0,
                                from: 0,
                                to: 0,
                            },
                            mounted_changed || claims_changed,
                        )
                    }
                }
            }
            JobCmd::Done {
                id,
                node,
                from,
                inodes,
                moved,
                max_ino,
            } => {
                c.job_done(id, node, from, inodes, moved, max_ino);
                (Response::JobOk { id }, true)
            }
            JobCmd::Fail {
                id,
                node,
                from,
                error,
            } => {
                c.job_fail(id, node, from, &s(&error));
                (Response::JobOk { id }, true)
            }
            JobCmd::Cancel { id } => {
                if c.job_cancel(id) {
                    (Response::JobOk { id }, true)
                } else {
                    (Response::Error(text(format!("no running job {id}"))), false)
                }
            }
            JobCmd::Release { node } => {
                c.job_release(node);
                (Response::JobOk { id: 0 }, true)
            }
            JobCmd::Report {
                node,
                version,
                level,
            } => {
                let ver = s(&version);
                let mut mutated = false;
                if let Some(n) = c.nodes.iter_mut().find(|n| n.id == node)
                    && (n.version != ver || n.level != level)
                {
                    n.version = ver;
                    n.level = level;
                    mutated = true;
                }
                (Response::JobOk { id: 0 }, mutated)
            }
            JobCmd::Mounts { node, mounted } => {
                let m: Vec<String> = mounted.iter().map(s).collect();
                let mut mutated = false;
                if let Some(n) = c.nodes.iter_mut().find(|n| n.id == node)
                    && n.mounted != m
                {
                    n.mounted = m;
                    mutated = true;
                }
                (Response::JobOk { id: 0 }, mutated)
            }
            JobCmd::PolicyWake { fs } => {
                let fname = s(&fs);
                let mut mutated = false;
                if let Some(f) = c.filesystems.iter_mut().find(|f| f.name == fname) {
                    f.policy_wake = f.policy_wake.wrapping_add(1);
                    mutated = true;
                }
                (Response::JobOk { id: 0 }, mutated)
            }
            JobCmd::Progress {
                id,
                node,
                from,
                inodes,
                moved,
            } => {
                c.job_progress(id, node, from, inodes, moved);
                (Response::JobOk { id }, true)
            }
            JobCmd::Pubkey { node, pubkey } => (apply_pubkey_tofu(c, node, &pubkey.0), true),
            JobCmd::Join {
                node,
                inc,
                boot,
                claim,
            } => {
                let epoch = c.cluster.epoch;
                let ours =
                    Claim::from_code(claim).is_some_and(|k| c.apply_join(node, k, inc, boot));
                let mutated = c.cluster.epoch != epoch;
                let resp = if ours {
                    Response::JobOk { id: 0 }
                } else {
                    Response::Conflict
                };
                (resp, mutated)
            }
        }
    }

    fn maybe_compact(&mut self) -> io::Result<()> {
        let Some(r) = self.raft.as_mut() else {
            return Ok(());
        };
        if r.applied_index() < r.snapshot().index + COMPACT_EVERY {
            return Ok(());
        }
        let data = match self.cfg.as_ref() {
            Some(c) => c.to_toml().map_err(io::Error::other)?.into_bytes(),
            None => Vec::new(),
        };
        let i = r.applied_index();
        r.compact(i, data);
        let s = r.snapshot().clone();
        self.store.save_snapshot(&s)
    }

    /// The applied configuration changed: addresses, export, module.
    fn config_changed(&mut self) {
        let me = self.me();
        let Some(c) = self.cfg.as_ref() else { return };
        if let Some(n) = c.nodes.iter().find(|n| n.id == me) {
            self.my_ip = n.ipv4_octets();
        }
        if let Some(p) = self.o.export.as_ref()
            && let Err(e) = c.store_for_node(p, &self.o.name)
        {
            eprintln!("tesserad: export to {}: {e}", p.display());
        }
        let down = c.node(me).is_some_and(|n| n.down);
        let cfg = c.clone();
        self.publish(|st| {
            st.cfg = Some(cfg);
            st.me = me;
            if down {
                st.lease = None;
            }
        });
    }

    fn publish(&self, f: impl FnOnce(&mut ModState)) {
        let (m, cv) = &*self.watch;
        if let Ok(mut g) = m.lock() {
            f(&mut g);
            cv.notify_all();
        }
    }

    fn params(&self) -> crate::config::Params {
        self.cfg
            .as_ref()
            .map(|c| c.params.clone())
            .unwrap_or_default()
    }

    /// Per tick: renew this node's disk lease, and on the leader declare
    /// silent nodes failed (§14.3, §14.4).
    fn liveness(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let p = self.params();
        let me = self.me();
        let Some(r) = self.raft.as_ref() else {
            return Ok(());
        };
        let me_ok = self
            .cfg
            .as_ref()
            .and_then(|c| c.nodes.iter().find(|n| n.id == me))
            .is_some_and(|n| !n.down);
        // Lease: the leader renews while a quorum answers; a follower
        // while it hears the leader and applied everything committed (so
        // it saw any entry declaring it failed).
        let contact = if r.role() == Role::Leader {
            r.leader_lease(10).then_some(now)
        } else if r.caught_up() {
            self.leader_contact
                .filter(|t| now.duration_since(*t) < Duration::from_secs(2))
        } else {
            None
        };
        if me_ok && let Some(t) = contact {
            let until = t + Duration::from_millis(p.lease_ms);
            if self.lease.is_none_or(|l| until > l) {
                self.lease = Some(until);
                self.publish(|st| st.lease = Some(until));
            }
        }
        let is_leader_role = r.role() == Role::Leader;
        let leader_can_read = is_leader_role && r.can_read();
        let leader_id = r.leader();

        // Local module health watchdog (§14.3): if the module stopped answering
        // STATUS or tm.svc_wq stopped advancing its heartbeat for failure_ms,
        // proactively declare this node failed within one failure_ms.
        if self.o.module
            && let Some(c) = self.cfg.clone()
            && let Some(node) = c.nodes.iter().find(|n| n.id == me)
            && !node.down
        {
            let last_ok = self
                .mod_healthy_ms
                .load(std::sync::atomic::Ordering::Acquire);
            let now_ms = self.mod_boot.elapsed().as_millis() as u64;
            let limit = p.failure_ms.max(8_000);
            if last_ok > 0
                && now_ms.saturating_sub(last_ok) > limit
                && self
                    .self_wedged_at
                    .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
            {
                self.self_wedged_at = Some(now);
                eprintln!(
                    "tesserad: local kernel module unresponsive for {} ms: declaring self (node {me}) failed",
                    now_ms.saturating_sub(last_ok)
                );
                let mut next = c.clone();
                next.mark_down(me);
                if let Ok(toml) = next.to_toml() {
                    if is_leader_role {
                        let cmd = ConfigCmd::Cas {
                            base_epoch: c.cluster.epoch,
                            config: Bytes(toml.into_bytes()),
                        };
                        let _ = self.propose(cmd, Reply::None);
                    } else if leader_id != 0 && leader_id != me {
                        let req = Request::Update {
                            base_epoch: c.cluster.epoch,
                            config: Bytes(toml.into_bytes()),
                        };
                        let req_id = self.next_req;
                        self.next_req += 1;
                        self.send(leader_id, PeerBody::Forward { req_id, req });
                    }
                }
            }
        }

        // Failure detection on the leader.
        let leader = leader_can_read;
        if !leader {
            self.was_leader = false;
            return Ok(());
        }
        if !self.was_leader {
            // Give everyone a full period from the start of this term.
            self.was_leader = true;
            self.heard.clear();
            self.kernel_reports.clear();
        }
        if self
            .proposing_down
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(5))
        {
            return Ok(());
        }
        self.proposing_down = None;
        let Some(c) = self.cfg.clone() else {
            return Ok(());
        };
        let limit = Duration::from_millis(p.failure_ms);
        let hard_limit = Duration::from_millis(p.lease_ms.saturating_add(p.failure_ms));
        let silent: Vec<u32> = c
            .nodes
            .iter()
            .filter(|n| n.id != me && !n.down)
            .filter_map(|n| {
                let t = *self.heard.entry(n.id).or_insert(now);
                let silence = now.duration_since(t);
                (silence > limit).then_some((n.id, silence))
            })
            .filter(|&(id, silence)| {
                let declare = should_declare_failed(
                    id,
                    &self.kernel_reports,
                    now,
                    limit,
                    silence,
                    hard_limit,
                );
                if !declare {
                    eprintln!(
                        "tesserad: node {id} daemon silent for {} ms but kernel peers report it Up; not expelling",
                        silence.as_millis()
                    );
                } else if silence > hard_limit {
                    eprintln!(
                        "tesserad: node {id} daemon silent for {} ms (> lease+failure {} ms): declaring failed despite kernel pings",
                        silence.as_millis(),
                        hard_limit.as_millis()
                    );
                }
                declare
            })
            .map(|(id, _)| id)
            .collect();
        let Some(&victim) = silent.first() else {
            return Ok(());
        };
        let mut next = c.clone();
        next.mark_down(victim);
        eprintln!(
            "tesserad: node {victim} silent for {} ms: declaring it failed",
            p.failure_ms
        );
        self.proposing_down = Some(now);
        let cmd = ConfigCmd::Cas {
            base_epoch: c.cluster.epoch,
            config: Bytes(next.to_toml().map_err(io::Error::other)?.into_bytes()),
        };
        self.propose(cmd, Reply::None)
    }

    /// Without a module there is nothing to expel: a node declared failed
    /// rejoins by itself.
    fn maybe_rejoin(&mut self) -> io::Result<()> {
        let me = self.me();
        let down = self.cfg.as_ref().and_then(|c| c.node(me));
        match down.filter(|n| n.down && !self.o.module) {
            Some(n) => self.claim_incarnation(Claim::Expelled, n.incarnation, 0),
            None => Ok(()),
        }
    }

    /// Claim an incarnation of this node for module `boot` (§14.3); `inc` is
    /// the node's now. One claim at a time: [`Daemon::claim_answered`].
    fn claim_incarnation(&mut self, claim: Claim, inc: u32, boot: u64) -> io::Result<()> {
        self.claim_answered();
        let now = Instant::now();
        if self.claim.is_some()
            || self
                .last_claim
                .is_some_and(|t| now.duration_since(t) < CLAIM_RETRY)
        {
            return Ok(());
        }
        let me = self.me();
        let Some(c) = self.cfg.as_ref() else {
            return Ok(());
        };
        let mut next = c.clone();
        let Some(gives) = next.claim_incarnation(me, claim, inc, boot) else {
            return Ok(());
        };
        let req = if c.cluster.level >= crate::config::BOOT_LEVEL {
            Request::Job(JobCmd::Join {
                node: me,
                inc,
                boot,
                claim: claim.code(),
            })
        } else {
            Request::Update {
                base_epoch: c.cluster.epoch,
                config: Bytes(next.to_toml().map_err(io::Error::other)?.into_bytes()),
            }
        };
        eprintln!("tesserad: joining as incarnation {gives} (module {boot:016x})");
        self.last_claim = Some(now);
        self.self_wedged_at = None;
        let now_ms = self.mod_boot.elapsed().as_millis() as u64;
        self.mod_healthy_ms
            .store(now_ms.max(1), std::sync::atomic::Ordering::Release);
        let (tx, reply) = channel();
        self.claim = Some(ClaimSent {
            gives: (gives, boot),
            reply,
        });
        self.on_request(req, Reply::Local(tx))
    }

    /// Take the answer to the claim under way. Only its own claim tells this
    /// daemon that an incarnation is its module's: below feature level 17 the
    /// configuration does not name the module, and an incarnation raised by
    /// this node may have been claimed for the module before.
    fn claim_answered(&mut self) {
        let Some(sent) = self.claim.as_ref() else {
            return;
        };
        match sent.reply.try_recv() {
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Ok(Response::Updated { .. }) => {
                let gives = sent.gives;
                self.claim = None;
                self.publish(|st| st.claimed = Some(gives));
            }
            // Refused, or its fate is not known: the module loop asks again if
            // the configuration does not name the module.
            Ok(_) | Err(std::sync::mpsc::TryRecvError::Disconnected) => self.claim = None,
        }
    }

    /// Publish this node's X25519 identity public key into the replicated
    /// configuration when transport auth is active so peers negotiate
    /// pairwise DH session keys (§20.2, §20.5).
    fn maybe_publish_pubkey(&mut self) -> io::Result<()> {
        if !self.o.module || self.key.is_none() {
            return Ok(());
        }
        let me = self.me();
        let Some(c) = self.cfg.clone() else {
            return Ok(());
        };
        let Some(n) = c.nodes.iter().find(|n| n.id == me) else {
            return Ok(());
        };
        if n.down {
            return Ok(());
        }
        let pub_hex = crate::config::hex(&tess_proto::auth::x25519_public(&self.node_key));
        if n.pubkey == pub_hex {
            return Ok(());
        }
        let now = Instant::now();
        if self
            .last_pubkey_push
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(5))
        {
            return Ok(());
        }
        self.last_pubkey_push = Some(now);
        let req = Request::Job(JobCmd::Pubkey {
            node: me,
            pubkey: Bytes(pub_hex.into_bytes()),
        });
        let (tx, _rx) = channel();
        self.on_request(req, Reply::Local(tx))
    }

    /// Leader: make the Raft group follow the configured quorum nodes.
    fn reconcile(&mut self) {
        let Some(c) = self.cfg.as_ref() else { return };
        let Some(r) = self.raft.as_mut() else { return };
        if r.role() != Role::Leader {
            return;
        }
        let me = r.id();
        let want: Vec<u32> = c.nodes.iter().filter(|n| n.quorum).map(|n| n.id).collect();
        let cur = r.voters().to_vec();
        let learners: Vec<u32> = c
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| *id != me && !cur.contains(id))
            .collect();
        r.set_learners(learners);
        if want.is_empty() || r.voter_change_pending() {
            return;
        }
        let commit = r.commit_index();
        // Promote one caught-up quorum node, else demote one voter.
        if let Some(n) = want
            .iter()
            .find(|n| !cur.contains(n) && r.matched(**n).is_some_and(|m| m >= commit))
        {
            let mut v = cur.clone();
            v.push(*n);
            let _ = r.propose_voters(v);
        } else if let Some(n) = cur.iter().find(|n| !want.contains(n)) {
            let v: Vec<u32> = cur.iter().copied().filter(|x| x != n).collect();
            let _ = r.propose_voters(v);
        }
    }
}

fn parse_cfg(b: &[u8]) -> io::Result<Option<ClusterConfig>> {
    if b.is_empty() {
        return Ok(None);
    }
    ClusterConfig::parse(&String::from_utf8_lossy(b))
        .map(Some)
        .map_err(io::Error::other)
}

/// Grace period after sending a per-file-system withdraw request before
/// escalating an unresponsive revoke holder to full node expel (§9.3, §15.5).
const WITHDRAW_ESCALATE_GRACE: Duration = Duration::from_secs(15);

/// Escalation ladder for revoke timeouts (§9.3, §15.5):
/// 1. First sighting of `(holder, fs_id)` at `epoch` returns `(holder, fs_id)`
///    in `to_withdraw` so the holder withdraws only that mount (keeping its
///    other mounts and NSDs up).
/// 2. If `(holder, fs_id)` is still unresponsive at the same `epoch` after
///    `grace`, returns `holder` in `to_expel` to escalate to a full node kick.
fn escalate_unresponsive(
    unresponsive_fs: &[(u32, [u8; 16])],
    fallback_nodes: &[u32],
    epoch: u64,
    now: Instant,
    grace: Duration,
    withdraw_sent: &mut BTreeMap<(u32, [u8; 16], u64), Instant>,
) -> (Vec<(u32, [u8; 16])>, Vec<u32>) {
    withdraw_sent.retain(|&(_, _, ep), _| ep >= epoch);
    let mut to_withdraw = Vec::new();
    let mut to_expel = Vec::new();
    let mut covered = std::collections::BTreeSet::new();
    for &(node, fs_id) in unresponsive_fs {
        covered.insert(node);
        let key = (node, fs_id, epoch);
        match withdraw_sent.get(&key) {
            None => {
                withdraw_sent.insert(key, now);
                to_withdraw.push((node, fs_id));
            }
            Some(&sent) if now.duration_since(sent) >= grace => {
                if !to_expel.contains(&node) {
                    to_expel.push(node);
                }
            }
            Some(_) => {}
        }
    }
    for &node in fallback_nodes {
        if !covered.contains(&node) && !to_expel.contains(&node) {
            to_expel.push(node);
        }
    }
    (to_withdraw, to_expel)
}

/// Read all mounted `tessera` file systems from `/proc/mounts` as
/// `(fs_name, mount_point, user_mount_opts)`.
fn all_tessera_mounts() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/mounts") else {
        return out;
    };
    for line in text.lines() {
        let mut w = line.split_whitespace();
        let (Some(src), Some(dir), Some(ty), Some(opts)) = (w.next(), w.next(), w.next(), w.next())
        else {
            continue;
        };
        if ty != "tessera" {
            continue;
        }
        let dir = dir.replace("\\040", " ");
        let user_opts: Vec<&str> = opts
            .split(',')
            .filter(|o| o.starts_with("errors="))
            .collect();
        out.push((src.to_owned(), dir, user_opts.join(",")));
    }
    out
}

/// Advisory cross-process lock serializing `tess fs mount` and `tesserad`'s
/// `auto-remount` so concurrent remounts never stack duplicate mounts on the
/// same mountpoint (or detach a freshly mounted file system).
pub fn lock_mount() -> Option<std::fs::File> {
    let _ = std::fs::create_dir_all("/run/tessera");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open("/run/tessera/mount.lock")
        .ok()?;
    f.lock().ok()?;
    Some(f)
}

/// Self-healing remount loop (§14.3, §15.5): when `params.auto_remount` is
/// enabled, automatically lazy-unmount and remount any Tessera mount that
/// withdrew or was expelled once this node is back online in the cluster view.
fn auto_remount_loop(w: Watch) {
    let mut known: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut backoff: BTreeMap<String, Instant> = BTreeMap::new();
    loop {
        let (me, cfg, remount_fs) = {
            let g = match w.0.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let g = match w.1.wait_timeout(g, Duration::from_secs(2)) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
            (g.me, g.cfg.clone(), g.remount_fs.clone())
        };
        for (fs, dir, opts) in all_tessera_mounts() {
            known.insert(fs, (dir, opts));
        }
        let Some(cfg) = cfg else { continue };
        if me == 0 || !cfg.params.auto_remount {
            continue;
        }
        let online = cfg.nodes.iter().any(|n| n.id == me && !n.down);
        if !online {
            continue;
        }
        let Ok(m) = crate::genl::Module::open().and_then(|m| m.metrics()) else {
            continue;
        };
        for mm in &m.mounts {
            let fs_name = String::from_utf8_lossy(&mm.fs_name.0).into_owned();
            let is_expelled = mm.flags & tess_proto::ctl::mount_flags::EXPELLED != 0;
            let is_peer_withdrawn = (mm.flags & tess_proto::ctl::mount_flags::WITHDRAWN != 0)
                && remount_fs.contains(&fs_name);
            if !is_expelled && !is_peer_withdrawn {
                continue;
            }
            let Some((dir, opts)) = known.get(&fs_name).cloned() else {
                continue;
            };
            if backoff
                .get(&fs_name)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
            {
                continue;
            }
            backoff.insert(fs_name.clone(), Instant::now());
            let _mount_lock = lock_mount();
            let still_bad = crate::genl::Module::open()
                .and_then(|m| m.metrics())
                .ok()
                .is_some_and(|m2| {
                    m2.mounts.iter().any(|x| {
                        let name = String::from_utf8_lossy(&x.fs_name.0);
                        name == fs_name
                            && (x.flags & tess_proto::ctl::mount_flags::EXPELLED != 0
                                || (x.flags & tess_proto::ctl::mount_flags::WITHDRAWN != 0
                                    && remount_fs.contains(&fs_name)))
                    })
                });
            if !still_bad {
                if let Ok(mut g) = w.0.lock() {
                    g.remount_fs.remove(&fs_name);
                }
                continue;
            }
            eprintln!(
                "tesserad: auto-remount: lazy-unmounting and remounting {fs_name} at {dir} (flags={:#x})",
                mm.flags
            );
            let umount_ok = std::process::Command::new("umount")
                .args(["-l", &dir])
                .status()
                .is_ok_and(|st| st.success());
            if !umount_ok {
                eprintln!(
                    "tesserad: auto-remount: {dir} already unmounted, skipping remount of {fs_name}"
                );
                if let Ok(mut g) = w.0.lock() {
                    g.remount_fs.remove(&fs_name);
                }
                continue;
            }
            if std::fs::read_to_string("/proc/mounts")
                .map(|s| {
                    s.lines().any(|l| {
                        let mut p = l.split_whitespace();
                        matches!((p.next(), p.next(), p.next()), (Some(_), Some(d), Some("tessera")) if d == dir)
                    })
                })
                .unwrap_or(false)
            {
                eprintln!(
                    "tesserad: auto-remount: {dir} already mounted again, skipping remount of {fs_name}"
                );
                if let Ok(mut g) = w.0.lock() {
                    g.remount_fs.remove(&fs_name);
                }
                continue;
            }
            let mut cmd = std::process::Command::new("mount");
            cmd.args(["-t", "tessera"]);
            if !opts.is_empty() {
                cmd.args(["-o", &opts]);
            }
            cmd.args([&fs_name, &dir]);
            match cmd.status() {
                Ok(st) if st.success() => {
                    eprintln!("tesserad: auto-remount: remounted {fs_name} at {dir}");
                    backoff.remove(&fs_name);
                    if let Ok(mut g) = w.0.lock() {
                        g.remount_fs.remove(&fs_name);
                    }
                }
                Ok(st) => {
                    eprintln!("tesserad: auto-remount: mount {fs_name} at {dir} exited {st}");
                }
                Err(e) => {
                    eprintln!("tesserad: auto-remount: mount {fs_name} at {dir}: {e}");
                }
            }
        }
    }
}

/// Sender authorization and TOFU validation for `JobCmd::Pubkey` (§20.2):
/// a node may only enroll its own public key, and once a non-empty key is
/// recorded in the cluster configuration it cannot be overwritten via `Pubkey`.
fn authorize_pubkey_cmd(
    sender: u32,
    node: u32,
    pubkey: &[u8],
    cfg: Option<&ClusterConfig>,
) -> Result<(), &'static str> {
    if sender == 0 || sender != node {
        return Err("unauthorized pubkey enrollment");
    }
    let hex_pk = String::from_utf8_lossy(pubkey);
    if !crate::config::parse_hex32(&hex_pk).is_ok_and(|k| k.iter().any(|&b| b != 0)) {
        return Err("invalid node pubkey");
    }
    let Some(c) = cfg else {
        return Err("cluster config unavailable");
    };
    let Some(n) = c.nodes.iter().find(|n| n.id == node) else {
        return Err("unknown node");
    };
    if !n.pubkey.is_empty() && n.pubkey != hex_pk {
        return Err("node pubkey already enrolled");
    }
    Ok(())
}

/// Apply a committed `JobCmd::Pubkey` under trust-on-first-use (§20.2):
/// only populates an empty `node.pubkey` slot and refuses silent overwrites.
fn apply_pubkey_tofu(c: &mut ClusterConfig, node: u32, pubkey: &[u8]) -> Response {
    let hex_pk = String::from_utf8_lossy(pubkey).into_owned();
    if !crate::config::parse_hex32(&hex_pk).is_ok_and(|k| k.iter().any(|&b| b != 0)) {
        return Response::Error(text("invalid node pubkey"));
    }
    let Some(n) = c.nodes.iter_mut().find(|n| n.id == node) else {
        return Response::Error(text("unknown node"));
    };
    if n.pubkey.is_empty() {
        n.pubkey = hex_pk;
        Response::JobOk { id: 0 }
    } else if n.pubkey == hex_pk {
        Response::JobOk { id: 0 }
    } else {
        Response::Error(text("node pubkey already enrolled"))
    }
}

/// Dual-signal failure detection (§14.3): once `victim`'s daemon has been
/// silent for `failure_ms`, declare it failed if at least one surviving
/// member's kernel module also reports kernel pings to `victim` lost, if no
/// fresh kernel health report from any surviving member says `victim` is Up,
/// or once daemon silence exceeds `hard_limit` (`lease_ms + failure_ms`) so a
/// permanently dead daemon does not linger indefinitely.
fn should_declare_failed(
    victim: u32,
    reports: &BTreeMap<u32, (Instant, Vec<u32>, Vec<u32>)>,
    now: Instant,
    limit: Duration,
    silence: Duration,
    hard_limit: Duration,
) -> bool {
    if silence > hard_limit {
        return true;
    }
    let mut any_up = false;
    let mut any_down = false;
    for (&reporter, (at, up, down)) in reports {
        if reporter == victim || now.duration_since(*at) > limit {
            continue;
        }
        if down.contains(&victim) {
            any_down = true;
        }
        if up.contains(&victim) {
            any_up = true;
        }
    }
    any_down || !any_up
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use std::collections::BTreeMap;

    fn three() -> ClusterConfig {
        let mut c = ClusterConfig::new("t", [0xab; 16]);
        for i in 1..=3u8 {
            c.add_node(
                None,
                &format!("tessera-{i}"),
                crate::config::parse_endpoint(&format!("10.88.0.1{i}")).unwrap(),
                true,
            )
            .unwrap();
        }
        c
    }

    /// A module that has a view hears of the next one before the disk states
    /// of it, and gets that view last; one that has none, or only new keys,
    /// is not held up (§14.4).
    #[test]
    fn a_new_view_is_named_before_its_disk_states() {
        let mut c = three();
        c.add_nsd(crate::config::NsdConfig {
            full_repair: false,
            name: "d1".into(),
            id: crate::config::hex(&[0x11; 16]),
            server: "tessera-1".into(),
            device: "/dev/vdb".into(),
            fg: 1,
            state: crate::config::NsdState::Up,
            down_reason: crate::config::NsdDownReason::None,
        })
        .unwrap();
        for (i, name) in ["fs0", "fs1"].into_iter().enumerate() {
            c.filesystems.push(crate::config::FsConfig {
                name: name.into(),
                id: crate::config::hex(&[0x22 + i as u8; 16]),
                log_slots: 4,
                token_server: "tessera-1".into(),
                disks: vec!["d1".into()],
                ..crate::config::FsConfig::default()
            });
        }
        let now = c.view_epoch();
        let order = |at: u64| -> Vec<(&str, u64)> {
            let view = c.membership_with_key(1, [0; 32]).unwrap();
            view_steps(&c, 1, at, view)
                .unwrap()
                .iter()
                .map(|s| match s {
                    PushStep::Nsds(_) => ("nsds", 0),
                    PushStep::Coming(l) => {
                        assert_eq!(l.valid_ms, 0);
                        ("coming", l.epoch)
                    }
                    PushStep::Prepare(_) => ("prepare", 0),
                    PushStep::View(v) => ("view", v.epoch),
                })
                .collect()
        };
        let rest = [("prepare", 0), ("prepare", 0), ("view", now)];
        assert!(now > 1);
        assert_eq!(
            order(now - 1),
            [&[("nsds", 0), ("coming", now)][..], &rest].concat()
        );
        for at in [0, now] {
            assert_eq!(order(at), [&[("nsds", 0)][..], &rest].concat());
        }
    }

    /// The module loop and the configuration store together, at the feature
    /// level that records owners and below: a module gets its view under an
    /// incarnation it claimed itself, restarts of the daemon change nothing.
    #[test]
    fn a_module_joins_under_an_incarnation_of_its_own() {
        use tess_proto::ctl::{NodeStatus, boot_tag};
        let status = |boot: u8, epoch: u64, c: &ClusterConfig| NodeStatus {
            boot_id: [boot; 16],
            epoch,
            local: if epoch == 0 { 0 } else { 2 },
            peers: Vec::new(),
            cluster_id: if epoch == 0 {
                [0; 16]
            } else {
                c.cluster_id().unwrap()
            },
            ts: Vec::new(),
            svc_heartbeat: 0,
        };
        for level in [16, crate::config::BOOT_LEVEL] {
            let records = level == crate::config::BOOT_LEVEL;
            let mut c = three();
            c.cluster.level = level;
            for n in &mut c.nodes {
                n.boot.clear();
            }
            // Takes the claim to the store, as `Daemon::claim_incarnation`.
            let take = |c: &mut ClusterConfig, claim, boot: u8| {
                let inc = c.nodes[1].incarnation;
                let boot = boot_tag(&[boot; 16]);
                let before = c.view_epoch();
                if records {
                    assert!(c.apply_join(2, claim, inc, boot));
                } else {
                    let mut next = c.clone();
                    next.claim_incarnation(2, claim, inc, boot).unwrap();
                    let text = next.to_toml().unwrap();
                    assert!(!text.contains("boot"), "an older build refuses it");
                    let mut next = ClusterConfig::parse(&text).unwrap();
                    next.advance_epochs(c, c.cluster.epoch + 1);
                    *c = next;
                }
                assert_eq!(c.view_epoch(), before + 1, "everyone hears of it");
                Some((c.nodes[1].incarnation, boot))
            };
            // A module that has a view when the new daemon starts keeps its
            // incarnation.
            let m = status(1, c.view_epoch(), &c);
            let mut claimed = None;
            if records {
                let s = join_step(&c, 2, &m, None, None).unwrap();
                assert_eq!(s, Step::Claim(Claim::Record));
                claimed = take(&mut c, Claim::Record, 1);
            }
            assert_eq!(join_step(&c, 2, &m, claimed, None), Ok(Step::Push));
            assert_eq!(join_step(&c, 2, &m, None, None), Ok(Step::Push));
            assert_eq!(c.nodes[1].incarnation, 0);
            // The module is reloaded.
            let m = status(2, 0, &c);
            for known in [None, claimed] {
                let s = join_step(&c, 2, &m, known, None).unwrap();
                assert_eq!(s, Step::Claim(Claim::Fresh));
            }
            claimed = take(&mut c, Claim::Fresh, 2);
            assert_eq!(c.nodes[1].incarnation, 1);
            assert_eq!(join_step(&c, 2, &m, claimed, None), Ok(Step::Push));
            // Reloaded again before it got the view: the claim is not its.
            let m = status(3, 0, &c);
            let s = join_step(&c, 2, &m, claimed, None).unwrap();
            assert_eq!(s, Step::Claim(Claim::Fresh));
            claimed = take(&mut c, Claim::Fresh, 3);
            // In the view, it is declared failed: expelled, then back.
            let m = status(3, c.view_epoch(), &c);
            c.mark_down(2);
            c.cluster.epoch += 1;
            c.cluster.view_epoch += 1;
            assert_eq!(join_step(&c, 2, &m, claimed, Some(1)), Ok(Step::Expel));
            let s = join_step(&c, 2, &m, claimed, Some(2)).unwrap();
            assert_eq!(s, Step::Claim(Claim::Expelled));
            claimed = take(&mut c, Claim::Expelled, 3);
            assert_eq!((c.nodes[1].incarnation, c.nodes[1].down), (3, false));
            assert_eq!(join_step(&c, 2, &m, claimed, Some(2)), Ok(Step::Push));
            // The daemon restarts and has read an old configuration only, in
            // which the node was failed: the running mounts are left alone.
            let m = status(3, c.view_epoch(), &c);
            let mut old = c.clone();
            old.mark_down(2);
            old.cluster.view_epoch -= 1;
            assert_eq!(join_step(&old, 2, &m, None, None), Ok(Step::Wait));
        }
    }

    /// Whoever is to be told of a restart is: the view changes, and it names
    /// the module; a claim that comes too late changes nothing.
    #[test]
    fn a_claim_makes_a_view_that_names_the_module() {
        let mut c = three();
        let before = c.clone();
        assert!(c.apply_join(3, Claim::Fresh, 0, 7));
        assert!(before.view_changed(&c));
        let v = c.membership(1).unwrap();
        assert_eq!(
            v.members
                .iter()
                .map(|m| (m.incarnation, m.boot))
                .collect::<Vec<_>>(),
            [(0, 0), (0, 0), (0, 7)],
            "the first module of a new node takes its incarnation as it is"
        );
        assert!(c.apply_join(3, Claim::Fresh, 0, 8));
        assert_eq!((c.nodes[2].incarnation, c.nodes[2].down), (1, false));
        let after = c.clone();
        assert!(!c.apply_join(3, Claim::Fresh, 0, 7));
        assert!(!c.apply_join(9, Claim::Fresh, 0, 7));
        assert!(c.apply_join(3, Claim::Fresh, 1, 8), "asked again");
        assert_eq!(c, after);
        assert_eq!(ClusterConfig::parse(&c.to_toml().unwrap()).unwrap(), c);
    }

    /// A holder reported for a missed revoke is declared failed once:
    /// not by a retry that sees it rejoined as a new incarnation (in
    /// release13 node 2 was expelled at epoch 9, rejoined at 10, and the
    /// update retried after a conflict expelled it again at 11).
    #[test]
    fn a_rejoined_holder_is_not_expelled_for_its_old_miss() {
        let mut c = three();
        let at = c.view_epoch();
        let done = BTreeMap::new();
        // Declared failed in the membership of the report.
        assert_eq!(
            mark_unresponsive_down(&mut c, &[2], at, &done),
            vec![(2, 0)]
        );
        c.cluster.epoch += 1;
        c.cluster.view_epoch += 1;
        // It rejoins as incarnation 1: the retry of the same report
        // (still of epoch `at`) leaves it alone.
        let n = c.nodes.iter_mut().find(|n| n.id == 2).unwrap();
        n.down = false;
        n.incarnation += 1;
        c.cluster.epoch += 1;
        c.cluster.view_epoch += 1;
        assert!(mark_unresponsive_down(&mut c, &[2], at, &done).is_empty());
        assert!(!c.nodes.iter().find(|n| n.id == 2).unwrap().down);
        // A miss reported in the new membership counts.
        let now = c.view_epoch();
        assert_eq!(
            mark_unresponsive_down(&mut c, &[2], now, &done),
            vec![(2, 1)]
        );
    }

    #[test]
    fn policy_coordinator_prefers_fsm_when_mounted() {
        let mut c = three();
        for n in &mut c.nodes {
            n.mounted.push("fs1".to_string());
        }
        c.filesystems.push(crate::config::FsConfig {
            name: "fs1".to_string(),
            token_server: "tessera-2".to_string(),
            ..Default::default()
        });
        // Node 2 is the FSM and mounts fs1: preferred over node 1.
        assert_eq!(c.policy_coordinator("fs1"), Some(2));

        // If node 2 unmounts fs1, fall back to lowest-id mounting node (1).
        c.nodes[1].mounted.clear();
        assert_eq!(c.policy_coordinator("fs1"), Some(1));

        // Restore mount; if node 2 is down, fall back to node 1.
        c.nodes[1].mounted.push("fs1".to_string());
        c.nodes[1].down = true;
        assert_eq!(c.policy_coordinator("fs1"), Some(1));

        // Unknown token_server falls back cleanly to lowest-id mounting node.
        c.nodes[1].down = false;
        c.filesystems[0].token_server = "nonexistent".to_string();
        assert_eq!(c.policy_coordinator("fs1"), Some(1));

        // No node mounting fs1 rw: returns None.
        for n in &mut c.nodes {
            n.mounted.clear();
        }
        assert_eq!(c.policy_coordinator("fs1"), None);
    }

    #[test]
    fn dual_signal_failure_detection_respects_kernel_liveness() {
        let now = Instant::now();
        let limit = Duration::from_secs(25);
        let hard_limit = Duration::from_secs(60); // lease_ms(35s) + failure_ms(25s)
        let normal_silence = Duration::from_secs(26);
        let dead_daemon_silence = Duration::from_secs(61);

        // No kernel reports (e.g., userspace-only cluster): daemon silence suffices.
        let empty = BTreeMap::new();
        assert!(should_declare_failed(
            3,
            &empty,
            now,
            limit,
            normal_silence,
            hard_limit
        ));

        // Surviving nodes' kernel modules still see node 3 Up (e.g. brief daemon pause):
        // do NOT expel node 3 within lease_ms + failure_ms.
        let mut up_only = BTreeMap::new();
        up_only.insert(1, (now, vec![2, 3], vec![]));
        up_only.insert(2, (now, vec![1, 3], vec![]));
        assert!(!should_declare_failed(
            3,
            &up_only,
            now,
            limit,
            normal_silence,
            hard_limit
        ));

        // Daemon permanently dead beyond lease_ms + failure_ms: declare failed even
        // though surviving kernel modules still see kernel pings Up.
        assert!(should_declare_failed(
            3,
            &up_only,
            now,
            limit,
            dead_daemon_silence,
            hard_limit
        ));

        // At least one surviving kernel module reports node 3 Down (ping lost):
        // declare node 3 failed immediately once silence > limit.
        let mut one_down = BTreeMap::new();
        one_down.insert(1, (now, vec![2], vec![3]));
        one_down.insert(2, (now, vec![1, 3], vec![]));
        assert!(should_declare_failed(
            3,
            &one_down,
            now,
            limit,
            normal_silence,
            hard_limit
        ));
    }

    #[test]
    fn pubkey_enrollment_enforces_sender_auth_and_tofu() {
        let mut c = three();
        let pk1 = "11".repeat(32);
        let pk2 = "22".repeat(32);

        // Node 2 cannot enroll node 1's pubkey.
        assert!(authorize_pubkey_cmd(2, 1, pk1.as_bytes(), Some(&c)).is_err());
        assert!(authorize_pubkey_cmd(0, 1, pk1.as_bytes(), Some(&c)).is_err());
        // Node 1 can enroll its own pubkey on first use (TOFU).
        assert!(authorize_pubkey_cmd(1, 1, pk1.as_bytes(), Some(&c)).is_ok());
        assert!(matches!(
            apply_pubkey_tofu(&mut c, 1, pk1.as_bytes()),
            Response::JobOk { .. }
        ));
        assert_eq!(c.nodes[0].pubkey, pk1);
        // Re-enrolling the exact same key is idempotent.
        assert!(authorize_pubkey_cmd(1, 1, pk1.as_bytes(), Some(&c)).is_ok());
        assert!(matches!(
            apply_pubkey_tofu(&mut c, 1, pk1.as_bytes()),
            Response::JobOk { .. }
        ));
        // Attempting to overwrite an enrolled pubkey with a different key is rejected
        // both at authorization and at Raft state-machine application.
        assert!(authorize_pubkey_cmd(1, 1, pk2.as_bytes(), Some(&c)).is_err());
        assert!(matches!(
            apply_pubkey_tofu(&mut c, 1, pk2.as_bytes()),
            Response::Error(_)
        ));
        assert_eq!(c.nodes[0].pubkey, pk1);
    }

    #[test]
    fn withdraw_before_expel_escalation() {
        let mut sent = BTreeMap::new();
        let t0 = Instant::now();
        let grace = Duration::from_secs(15);
        let fs = [0xAAu8; 16];

        // First sighting: request per-FS withdraw only, do NOT expel node 3.
        let (w1, e1) = escalate_unresponsive(&[(3, fs)], &[3], 5, t0, grace, &mut sent);
        assert_eq!(w1, vec![(3, fs)]);
        assert!(e1.is_empty());

        // Still within grace period (5 s later): neither re-send nor expel yet.
        let (w2, e2) = escalate_unresponsive(
            &[(3, fs)],
            &[3],
            5,
            t0 + Duration::from_secs(5),
            grace,
            &mut sent,
        );
        assert!(w2.is_empty());
        assert!(e2.is_empty());

        // Past grace period (16 s later): escalate to full node expel!
        let (w3, e3) = escalate_unresponsive(
            &[(3, fs)],
            &[3],
            5,
            t0 + Duration::from_secs(16),
            grace,
            &mut sent,
        );
        assert!(w3.is_empty());
        assert_eq!(e3, vec![3]);
    }
}
