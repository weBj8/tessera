//! The `tesserad` event loop (§12.1, §12.2).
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
//! host (§12.3 admission; unauthenticated in this build, POC gap G7).
//!
//! A second thread keeps the kernel module in line with the applied
//! configuration (`SET_NSDS`, `MOUNT_PREPARE`, `SET_MEMBERSHIP`).

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, SyncSender, TrySendError, channel, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tess_proto::wire::{Bytes, Wire};
use tess_raft::{Config as RaftConfig, EntryKind, ProposeError, Raft, Ready, Restored, Role, Snapshot};

use crate::config::{ClusterConfig, parse_hex16};
use crate::proto::{
    ConfigCmd, Envelope, PeerBody, RaftStatus, Request, Response, read_frame, write_frame,
};
use crate::store::{Identity, Store};

/// Compact the Raft log after this many applied entries.
const COMPACT_EVERY: u64 = 1000;
/// Forwarded requests unanswered this long are failed with `Retry`.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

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
}

pub enum Ev {
    Tick,
    Peer(Box<Envelope>),
    Api(Request, Sender<Response>),
}

enum Reply {
    Local(Sender<Response>),
    Remote { to: u32, req_id: u64 },
}

/// Latest configuration and local node id, for the module thread.
type Watch = Arc<(Mutex<Option<(ClusterConfig, u32)>>, Condvar)>;

struct Daemon {
    o: Opts,
    store: Store,
    ident: Option<Identity>,
    cluster_id: [u8; 16],
    raft: Option<Raft>,
    cfg: Option<ClusterConfig>,
    addrs: BTreeMap<u32, SocketAddrV4>,
    my_ip: [u8; 4],
    out: BTreeMap<u32, (SocketAddrV4, SyncSender<Envelope>)>,
    /// Proposals waiting for their commit: log index → (term, reply).
    pending: BTreeMap<u64, (u64, Reply)>,
    /// Requests forwarded to the leader.
    fwd: BTreeMap<u64, (Instant, Sender<Response>)>,
    next_req: u64,
    watch: Watch,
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
fn peer_sender(addr: SocketAddrV4, rx: Receiver<Envelope>) {
    let mut conn: Option<TcpStream> = None;
    for env in rx {
        if conn.is_none() {
            conn = TcpStream::connect_timeout(&addr.into(), Duration::from_secs(1))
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
            let Ok(req) = read_frame::<Request>(&mut s) else { return };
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

/// Keep the module's view equal to the applied configuration.
fn module_loop(w: Watch) {
    let mut last_err = String::new();
    loop {
        let cur = {
            let (m, cv) = &*w;
            let g = match m.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let g = match cv.wait_timeout(g, Duration::from_secs(1)) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
            g.clone()
        };
        let Some((cfg, me)) = cur else { continue };
        match push_module(&cfg, me) {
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

/// Push the view if the module's differs from the configuration.
fn push_module(cfg: &ClusterConfig, me: u32) -> Result<(), Box<dyn std::error::Error>> {
    let module = crate::genl::Module::open()?;
    let st = module.status()?;
    if cfg.nodes.iter().all(|n| n.id != me) {
        return Ok(());
    }
    if st.epoch != cfg.cluster.epoch || st.local != me {
        // Mount requests first: they carry no epoch, so the module's epoch
        // only advances once everything of this configuration is in.
        module.set_nsds(&cfg.served_nsds(me)?)?;
        for f in &cfg.filesystems {
            module.mount_prepare(&cfg.mount_prepare(f, me)?)?;
        }
        module.set_membership(&cfg.membership(me)?)?;
        eprintln!(
            "tesserad: installed membership epoch {} ({} nodes, {} file systems) as node {me}",
            cfg.cluster.epoch,
            cfg.nodes.len(),
            cfg.filesystems.len(),
        );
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
    let watch: Watch = Arc::new((Mutex::new(None), Condvar::new()));
    if o.module {
        let w = watch.clone();
        std::thread::spawn(move || module_loop(w));
    }
    let tick = o.tick;
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(tick);
            if tx.send(Ev::Tick).is_err() {
                return;
            }
        }
    });
    let mut d = Daemon::open(o, watch)?;
    for ev in rx {
        d.handle(ev)?;
    }
    Ok(())
}

impl Daemon {
    fn open(o: Opts, watch: Watch) -> io::Result<Self> {
        let store = Store::open(&o.state_dir)?;
        let ident = store.identity()?;
        let mut d = Self {
            store,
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
            o,
        };
        if let Some(id) = ident {
            let st = d.store.load()?;
            d.adopt(id, st)?;
        }
        Ok(d)
    }

    /// Become node `id` with the restored Raft state.
    fn adopt(&mut self, id: Identity, st: Restored) -> io::Result<()> {
        self.cluster_id = parse_hex16(&id.cluster_id).map_err(io::Error::other)?;
        self.cfg = parse_cfg(&st.snapshot.data.0)?;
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
            Ev::Tick => {
                if let Some(r) = self.raft.as_mut() {
                    r.tick();
                }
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
        }
        self.drain()
    }

    fn on_peer(&mut self, env: Envelope) -> io::Result<()> {
        let from_addr = SocketAddrV4::new(Ipv4Addr::from(env.from_ip), env.from_port);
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
        self.addrs.insert(env.from, from_addr);
        match env.body {
            PeerBody::Raft(m) => {
                if let Some(r) = self.raft.as_mut() {
                    r.step(env.from, m);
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
        }
        Ok(())
    }

    fn reply(&mut self, r: Reply, resp: Response) {
        match r {
            Reply::Local(tx) => {
                let _ = tx.send(resp);
            }
            Reply::Remote { to, req_id } => self.send(to, PeerBody::ForwardResp { req_id, resp }),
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
            Request::Status | Request::Bootstrap { .. } => {}
        }
        Ok(())
    }

    fn propose(&mut self, cmd: ConfigCmd, reply: Reply) -> io::Result<()> {
        let data = cmd.to_vec().map_err(|e| io::Error::other(e.to_string()))?;
        let Some(r) = self.raft.as_mut() else { return Ok(()) };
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
            self.reply(reply, Response::Error(text("this node already belongs to a cluster")));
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
                Response::Error(text(format!("{} must be a quorum node of the new cluster", self.o.name))),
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
        let env = Envelope {
            cluster_id: self.cluster_id,
            from: self.me(),
            from_ip: self.my_ip,
            from_port: self.o.admin_port,
            to,
            to_name,
            body,
        };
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
            let Some(r) = self.raft.as_mut() else { return Ok(()) };
            let rd = r.take_ready();
            if rd.is_empty() {
                break;
            }
            self.process(rd)?;
        }
        // Proposals of a deposed leader will not be answered by it.
        if self.raft.as_ref().is_some_and(|r| r.role() != Role::Leader) && !self.pending.is_empty() {
            for (_, (_, r)) in std::mem::take(&mut self.pending) {
                self.reply(r, Response::Retry(text("leadership changed")));
            }
        }
        Ok(())
    }

    fn process(&mut self, rd: Ready) -> io::Result<()> {
        if let Some(hs) = rd.hard_state {
            self.store.save_hard_state(&hs)?;
        }
        if let Some(s) = rd.snapshot.as_ref() {
            self.store.save_snapshot(s)?;
            self.cfg = parse_cfg(&s.data.0)?;
            self.config_changed();
        }
        self.store.append(rd.truncate_from, &rd.entries)?;
        for (to, m) in rd.msgs {
            self.send(to, PeerBody::Raft(m));
        }
        let mut changed = false;
        for e in rd.committed {
            let result = match &e.kind {
                EntryKind::Command(b) => {
                    changed = true;
                    Some(self.apply(&b.0))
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

    fn apply(&mut self, cmd: &[u8]) -> Response {
        let Ok(ConfigCmd::Cas { base_epoch, config }) = ConfigCmd::from_slice(cmd) else {
            return Response::Error(text("undecodable command"));
        };
        let cur = self.cfg.as_ref().map_or(0, |c| c.cluster.epoch);
        if cur != base_epoch {
            return Response::Conflict;
        }
        match ClusterConfig::parse(&String::from_utf8_lossy(&config.0)) {
            Ok(mut c) => {
                c.cluster.epoch = base_epoch + 1;
                let epoch = c.cluster.epoch;
                self.cfg = Some(c);
                Response::Updated { epoch }
            }
            Err(e) => Response::Error(text(e.to_string())),
        }
    }

    fn maybe_compact(&mut self) -> io::Result<()> {
        let Some(r) = self.raft.as_mut() else { return Ok(()) };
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
            self.my_ip = n.data.ip().octets();
        }
        if let Some(p) = self.o.export.as_ref()
            && let Err(e) = c.store(p)
        {
            eprintln!("tesserad: export to {}: {e}", p.display());
        }
        let (m, cv) = &*self.watch;
        if let Ok(mut g) = m.lock() {
            *g = Some((c.clone(), me));
            cv.notify_all();
        }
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
