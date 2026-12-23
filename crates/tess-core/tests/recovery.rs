//! Random failures on the real token and recovery code (`specs/quint/recovery.qnt`
//! has the same properties, on the design): three nodes mount a file system,
//! take tokens, crash, are expelled, withdraw and come back while the roles
//! move, over a network that delivers in any order between connections.
//!
//! A node that leaves the view is taken to be fenced at once. `TESS_SEED`
//! runs one seed and prints its steps, `TESS_SEEDS` sets how many run and
//! `TESS_FIRST` the first one.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use tess_core::net::{Action, ConnId, Node};
use tess_core::svc::{FsRole, Out, Services};
use tess_core::tok::TokClient;
use tess_proto::ctl::{Endpoint, Member, Membership};
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey, route_ino};
use tess_proto::wire::Wire;

const FS: [u8; 16] = [7; 16];
const N: usize = 3;
/// Every mount holds it; the file system manager grants it.
const MOUNT: TokenKey = TokenKey::FsGlobal { what: 1 };

/// Keys that nodes 1 and 2 serve when both are managers.
fn keys() -> [TokenKey; 2] {
    [1, 2].map(|to| {
        let ino = (1..10_000u64)
            .map(|s| s * 32 + 4)
            .find(|&i| route_ino(&FS, 1, &[1, 2], i) == to)
            .unwrap();
        TokenKey::InodeObj { ino }
    })
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

#[derive(Clone, Debug, PartialEq)]
struct View {
    /// Incarnation of each member.
    inc: [Option<u32>; N],
    fsm: NodeId,
    managers: Vec<NodeId>,
}

/// A replay of the journal of `of`: running, with the keys it names if it was
/// not replayed when this began.
#[derive(Debug)]
struct Worker {
    of: NodeId,
    running: Option<BTreeSet<TokenKey>>,
}

struct Host {
    svc: Services,
    tok: TokClient,
    mounted: bool,
    /// Withdrawn after an I/O error; still mounted for the user.
    withdrawn: bool,
    /// Acquires under way by cookie.
    asked: BTreeMap<u64, TokenKey>,
    workers: Vec<Worker>,
}

struct Sim {
    rng: Rng,
    log: Option<Vec<String>>,
    views: Vec<View>,
    /// Incarnation each node last had.
    inc: [u32; N],
    hosts: Vec<Host>,
    boots: u8,
    /// Keys each node's journal names, not replayed yet.
    dirty: Vec<BTreeSet<TokenKey>>,
    links: BTreeMap<(usize, ConnId), (usize, ConnId)>,
    wire: BTreeMap<(usize, ConnId), VecDeque<Vec<u8>>>,
    /// Outputs a host has not got to yet.
    todo: Vec<(usize, Out)>,
    now: u64,
    cookie: u64,
    grants: u64,
    replays: u64,
}

impl Sim {
    fn new(seed: u64, log: bool) -> Self {
        let hosts = (0..N).map(|i| Self::host(i as u8 + 1)).collect();
        let mut s = Self {
            rng: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            log: log.then(Vec::new),
            views: vec![View {
                inc: [Some(0); N],
                fsm: 1,
                managers: vec![1, 2],
            }],
            inc: [0; N],
            hosts,
            boots: N as u8,
            dirty: vec![BTreeSet::new(); N],
            links: BTreeMap::new(),
            wire: BTreeMap::new(),
            todo: Vec::new(),
            now: 1,
            cookie: 0,
            grants: 0,
            replays: 0,
        };
        for i in 0..N {
            let conns = 1 + s.rng.below(3);
            s.hosts[i].svc.node_mut().set_conns_per_peer(conns);
            s.install(i, 1);
        }
        s
    }

    fn host(boot: u8) -> Host {
        Host {
            svc: Services::new(Node::new([boot; 16])),
            tok: TokClient::new(),
            mounted: false,
            withdrawn: false,
            asked: BTreeMap::new(),
            workers: Vec::new(),
        }
    }

    fn note(&mut self, s: impl FnOnce() -> String) {
        if let Some(l) = &mut self.log {
            let s = s();
            eprintln!("{s}");
            l.push(s);
        }
    }

    fn latest(&self) -> &View {
        self.views.last().unwrap()
    }

    fn is_up(&self, i: usize) -> bool {
        self.latest().inc[i].is_some()
    }

    /// Up, and knows a view that has it as the member it now is.
    fn runs(&self, i: usize) -> bool {
        let e = self.hosts[i].svc.node().epoch() as usize;
        self.is_up(i) && e > 0 && self.views[e - 1].inc[i] == self.latest().inc[i]
    }

    // ---- network -----------------------------------------------------------

    fn drain(&mut self) {
        loop {
            let mut idle = true;
            for i in 0..N {
                while let Some(o) = self.hosts[i].svc.pop() {
                    idle = false;
                    match o {
                        Out::Net(a) => self.apply(i, a),
                        o => self.todo.push((i, o)),
                    }
                }
            }
            if idle {
                return;
            }
        }
    }

    fn apply(&mut self, i: usize, a: Action) {
        let now = self.now;
        match a {
            Action::Connect { conn, endpoint } => {
                let j = usize::from(endpoint.ipv4()[3]) - 1;
                if !self.is_up(j) || self.hosts[j].svc.node().epoch() == 0 {
                    self.hosts[i].svc.node_mut().on_closed(conn, now);
                    return;
                }
                let acc = self.hosts[j].svc.node_mut().on_accepted(now);
                self.links.insert((i, conn), (j, acc));
                self.links.insert((j, acc), (i, conn));
                self.hosts[i].svc.node_mut().on_connected(conn, now);
            }
            Action::Send { conn, bytes } => {
                if let Some(&to) = self.links.get(&(i, conn)) {
                    self.wire.entry(to).or_default().push_back(bytes);
                }
            }
            Action::Close { conn } => self.cut(i, conn),
            Action::Event(_) | Action::SelfFence { .. } => {}
            a => panic!("{a:?}"),
        }
    }

    fn cut(&mut self, i: usize, conn: ConnId) {
        self.wire.remove(&(i, conn));
        if let Some((j, c)) = self.links.remove(&(i, conn)) {
            self.links.remove(&(j, c));
            self.wire.remove(&(j, c));
            self.hosts[j].svc.node_mut().on_closed(c, self.now);
        }
    }

    fn deliver(&mut self) -> bool {
        let ready: Vec<_> = self.wire.keys().copied().collect();
        if ready.is_empty() {
            return false;
        }
        let (i, c) = ready[self.rng.below(ready.len())];
        let q = self.wire.get_mut(&(i, c)).unwrap();
        let bytes = q.pop_front().unwrap();
        if q.is_empty() {
            self.wire.remove(&(i, c));
        }
        self.hosts[i].svc.node_mut().on_recv(c, &bytes, self.now);
        self.drain();
        true
    }

    fn tick(&mut self, i: usize, ns: u64) {
        self.now += ns;
        self.hosts[i].svc.tick(self.now);
        let h = &mut self.hosts[i];
        if h.withdrawn && !h.svc.withdraw_acked(&FS) {
            h.svc.tok_withdraw(0, FS);
        }
        self.drain();
    }

    // ---- views -------------------------------------------------------------

    /// Node `i` runs no more: what it held stays named in its journal.
    fn stop(&mut self, i: usize, crash: bool) {
        for k in keys() {
            if self.hosts[i].tok.mode(&k) == Mode::Xw {
                self.dirty[i].insert(k);
            }
        }
        let h = &mut self.hosts[i];
        h.tok = TokClient::new();
        h.mounted = false;
        h.withdrawn = false;
        h.svc.withdraw_forget(&FS);
        for c in std::mem::take(&mut h.asked).into_keys() {
            h.svc.cancel(c);
        }
        h.svc.expel();
        // Fenced: nothing of its replays is written any more.
        for w in &mut h.workers {
            w.running = None;
        }
        if crash {
            let ends: Vec<_> = self
                .links
                .keys()
                .filter(|(n, _)| *n == i)
                .copied()
                .collect();
            for (_, c) in ends {
                self.cut(i, c);
            }
            self.boots += 1;
            self.hosts[i] = Self::host(self.boots);
            let conns = 1 + self.rng.below(3);
            self.hosts[i].svc.node_mut().set_conns_per_peer(conns);
            self.todo.retain(|(n, _)| *n != i);
        }
        self.drain();
    }

    fn new_view(&mut self) {
        let old = self.latest().clone();
        let mut v = old.clone();
        let i = self.rng.below(N);
        if self.rng.one_in(2) {
            // Or it restarts so fast that no view is without it.
            if v.inc[i].is_some() && !self.rng.one_in(4) {
                v.inc[i] = None;
            } else {
                self.inc[i] += 1;
                v.inc[i] = Some(self.inc[i]);
            }
        }
        let up: Vec<NodeId> = (0..N)
            .filter(|&n| v.inc[n].is_some())
            .map(|n| n as NodeId + 1)
            .collect();
        if up.is_empty() {
            return;
        }
        if !up.contains(&v.fsm) || self.rng.one_in(3) {
            v.fsm = up[self.rng.below(up.len())];
        }
        v.managers.retain(|m| up.contains(m));
        if v.managers.is_empty() || self.rng.one_in(3) {
            let a = up[self.rng.below(up.len())];
            let b = up[self.rng.below(up.len())];
            v.managers = BTreeSet::from([a, b]).into_iter().collect();
        }
        if v == old {
            return;
        }
        let gone = old.inc[i].is_some() && v.inc[i] != old.inc[i];
        let fast = gone && v.inc[i].is_some();
        self.views.push(v);
        let crash = fast || self.rng.one_in(2);
        let e = self.views.len();
        let v = self.latest().clone();
        self.note(|| format!("view {e}: {v:?} crash {crash}"));
        if gone {
            self.stop(i, crash);
        }
    }

    fn install(&mut self, i: usize, e: usize) {
        let v = self.views[e - 1].clone();
        let node = i as NodeId + 1;
        let role = FsRole {
            fs_id: FS,
            token_server: v.fsm,
            managers: v.managers.clone(),
            slot_nodes: (1..=N as NodeId).collect(),
            epoch: e as u64,
        };
        let m = Membership {
            auth_key: [0; 32],
            node_privkey: [0; 32],
            ping_ms: 0,
            peer_timeout_ms: 0,
            cluster_id: [7; 16],
            epoch: e as u64,
            local: node,
            members: (0..N)
                .filter_map(|n| {
                    v.inc[n].map(|incarnation| Member {
                        node: n as NodeId + 1,
                        tcp: Endpoint::v4([10, 0, 0, n as u8 + 1], 1191),
                        extra_tcp: Vec::new(),
                        incarnation,
                        pubkey: [0; 32],
                    })
                })
                .collect(),
        };
        // As the daemon and `tess_node_set_membership` do.
        let s = &mut self.hosts[i].svc;
        s.update_roles(std::slice::from_ref(&role), &[]);
        let before = s.node().members();
        s.set_membership(m, self.now).unwrap();
        let after = s.node().members();
        let removed: Vec<NodeId> = before
            .iter()
            .filter(|b| !after.contains(b))
            .map(|b| b.0)
            .collect();
        s.update_roles(std::slice::from_ref(&role), &removed);
        self.drain();
    }

    /// The newest view, or one not much older, that node `i` is to install.
    fn hear_view(&mut self, i: usize, newest: bool) -> bool {
        let at = self.hosts[i].svc.node().epoch() as usize;
        let me = self.latest().inc[i];
        let ok: Vec<usize> = (at + 1..=self.views.len())
            .filter(|e| me.is_some() && self.views[e - 1].inc[i] == me)
            .collect();
        let Some(&last) = ok.last() else {
            return false;
        };
        let e = if newest || self.rng.one_in(2) {
            last
        } else {
            ok[self.rng.below(ok.len())]
        };
        self.note(|| format!("node {} installs view {e}", i + 1));
        self.install(i, e);
        true
    }

    // ---- the embedder ------------------------------------------------------

    fn work(&mut self, at: usize) {
        let (i, o) = self.todo.remove(at);
        let id = i as NodeId + 1;
        if self.log.is_some() {
            self.note(|| format!("node {id}: {o:?}"));
        }
        let live = self.runs(i);
        let h = &mut self.hosts[i];
        match o {
            Out::Revoke {
                from,
                xid,
                key,
                want_mode,
                ticket,
                ..
            } => {
                if h.withdrawn && !h.svc.withdraw_acked(&FS) {
                    h.svc.tok_revoke_refuse(from, xid);
                } else {
                    let idle = !h.asked.values().any(|k| *k == key);
                    let _ = h.tok.begin_revoke(&key, true);
                    let r = h.tok.end_revoke_idle(ticket, key, want_mode, idle);
                    h.svc.tok_revoke_reply(from, xid, &r.to_vec().unwrap());
                }
            }
            Out::Report {
                from, xid, cursor, ..
            } => {
                let (mask, min_seq) = h.svc.take_report_mask(from, xid);
                let (page, next) = h.tok.report_page_for(from, mask, min_seq, cursor);
                let unreplayed = h.tok.holds_none() && (!h.mounted || h.withdrawn);
                h.svc
                    .tok_report_reply(from, xid, page, next, Vec::new(), unreplayed, h.withdrawn);
            }
            Out::Recover { node, .. } => {
                assert!(
                    h.workers.iter().all(|w| w.of != node),
                    "node {id} is to replay the journal of {node} twice at a time"
                );
                h.workers.push(Worker {
                    of: node,
                    running: None,
                });
            }
            Out::TokDone {
                cookie,
                status,
                mode,
                seq,
                ..
            } => {
                let Some(key) = h.asked.remove(&cookie) else {
                    return;
                };
                if status == TessErr::Ok && live && !h.withdrawn {
                    h.tok.granted(key, mode, seq);
                    // Not if it was revoked on its way.
                    if h.tok.mode(&key) == mode {
                        self.granted(i, key);
                    }
                }
            }
            o => panic!("{o:?}"),
        }
        self.drain();
    }

    /// Node `i` just got `key`: may it have it?
    fn granted(&mut self, i: usize, key: TokenKey) {
        self.grants += 1;
        let id = i as NodeId + 1;
        if key == MOUNT {
            for (j, h) in self.hosts.iter().enumerate() {
                assert!(
                    h.workers.iter().all(|w| w.of != id || w.running.is_none()),
                    "node {id} mounts while node {} replays its journal",
                    j + 1
                );
            }
            // It replays its own journal, then writes it.
            self.dirty[i].clear();
            self.hosts[i].mounted = true;
            return;
        }
        for j in 0..N {
            if j != i {
                assert_ne!(
                    self.hosts[j].tok.mode(&key),
                    Mode::Xw,
                    "nodes {id} and {} hold {key:?}",
                    j + 1
                );
            }
            assert!(
                !self.dirty[j].contains(&key),
                "node {id} got {key:?}, which the journal of node {} names",
                j + 1
            );
            for w in &self.hosts[j].workers {
                assert!(
                    w.running.as_ref().is_none_or(|k| !k.contains(&key)),
                    "node {id} got {key:?} while node {} replays an old journal of it",
                    j + 1
                );
            }
        }
    }

    /// One step of a replay on node `i`.
    fn replay(&mut self, i: usize, w: usize, quick: bool) {
        let of = self.hosts[i].workers[w].of;
        let o = of as usize - 1;
        let wanted = self.hosts[i].svc.recover_wanted(FS, of);
        let done = quick || !self.rng.one_in(4);
        self.note(|| format!("node {} replays {of}: wanted {wanted} done {done}", i + 1));
        if self.hosts[i].workers[w].running.is_none() {
            if !wanted {
                self.hosts[i].workers.remove(w);
                self.hosts[i].svc.recover_stopped(FS, of);
                self.drain();
                return;
            }
            if !self.runs(i) {
                // Fenced: it reaches no disk before it is back.
                return;
            }
            assert!(
                !self.hosts[o].mounted || self.hosts[o].withdrawn,
                "node {} replays the journal of node {of}, which has it open",
                i + 1
            );
            for h in &self.hosts {
                assert!(
                    h.workers.iter().all(|x| x.of != of || x.running.is_none()),
                    "two nodes replay the journal of node {of}"
                );
            }
            self.hosts[i].workers[w].running = Some(self.dirty[o].clone());
            self.replays += 1;
        } else if done {
            self.hosts[i].workers.remove(w);
            self.dirty[o].clear();
            self.hosts[i].svc.recovered(FS, of);
            self.drain();
        } else {
            self.hosts[i].workers[w].running = None;
        }
    }

    fn ask(&mut self, i: usize, key: TokenKey, mode: Mode) {
        let h = &mut self.hosts[i];
        if h.withdrawn || h.asked.values().any(|k| *k == key) || h.tok.mode(&key) == mode {
            return;
        }
        self.cookie += 1;
        h.asked.insert(self.cookie, key);
        h.svc.tok_acquire(self.cookie, 0, FS, key, mode);
        self.note(|| format!("node {} asks for {key:?}", i + 1));
        self.drain();
    }

    /// Mount, or take a key.
    fn want(&mut self, i: usize, k: usize) {
        if self.hosts[i].mounted {
            self.ask(i, keys()[k], Mode::Xw);
        } else {
            self.ask(i, MOUNT, Mode::Ro);
        }
    }

    /// Every token goes back, the journal is empty.
    fn unmount(&mut self, i: usize) {
        let h = &mut self.hosts[i];
        if !h.asked.is_empty() || !h.mounted {
            return;
        }
        if h.withdrawn {
            if !h.svc.withdraw_acked(&FS) {
                return;
            }
            h.svc.withdraw_forget(&FS);
        } else {
            let given: Vec<_> = keys()
                .into_iter()
                .chain([MOUNT])
                .filter(|k| h.tok.mode(k) != Mode::Nl)
                .map(|k| (k, h.tok.seq(&k)))
                .collect();
            h.svc.tok_relinquish(0, FS, given);
        }
        h.tok = TokClient::new();
        h.mounted = false;
        h.withdrawn = false;
        self.note(|| format!("node {} unmounts", i + 1));
        self.drain();
    }

    /// An I/O error: the mount forgets its tokens (§15.5).
    fn withdraw(&mut self, i: usize) {
        let h = &mut self.hosts[i];
        if !h.mounted || h.withdrawn {
            return;
        }
        for k in keys() {
            if h.tok.mode(&k) == Mode::Xw {
                self.dirty[i].insert(k);
            }
        }
        h.tok = TokClient::new();
        h.withdrawn = true;
        h.svc.tok_withdraw(0, FS);
        self.note(|| format!("node {} withdraws", i + 1));
        self.drain();
    }

    // ---- runs --------------------------------------------------------------

    fn step(&mut self) {
        let i = self.rng.below(N);
        match self.rng.below(100) {
            0..4 => self.new_view(),
            4..12 => {
                self.hear_view(i, false);
            }
            12..52 => {
                self.deliver();
            }
            52..74 => {
                if !self.todo.is_empty() {
                    // In order on each node, as its work queues.
                    let n = self.todo[self.rng.below(self.todo.len())].0;
                    let at = self.todo.iter().position(|t| t.0 == n).unwrap();
                    self.work(at);
                }
            }
            74..82 => {
                let ns = self.rng.below(200) as u64 * 1_000_000;
                if self.is_up(i) {
                    self.tick(i, ns);
                }
            }
            82..90 => {
                let n = self.hosts[i].workers.len();
                if n > 0 && self.is_up(i) {
                    let w = self.rng.below(n);
                    self.replay(i, w, false);
                }
            }
            90..98 => {
                if self.runs(i) {
                    let k = self.rng.below(2);
                    self.want(i, k);
                }
            }
            98 => {
                if self.runs(i) {
                    self.unmount(i);
                }
            }
            _ => {
                if self.runs(i) && self.rng.one_in(2) {
                    self.withdraw(i);
                }
            }
        }
    }

    /// No more failures: everything has to come back.
    fn settle(&mut self) {
        self.note(|| "---- settle".into());
        let up: Vec<usize> = (0..N).filter(|&i| self.is_up(i)).collect();
        let mut got = BTreeSet::new();
        for round in 0..400 {
            for &i in &up {
                self.hear_view(i, true);
                self.tick(i, 100_000_000);
                while !self.hosts[i].workers.is_empty() {
                    self.replay(i, 0, true);
                }
                if self.hosts[i].withdrawn {
                    self.unmount(i);
                }
            }
            while self.deliver() || !self.todo.is_empty() {
                if !self.todo.is_empty() {
                    self.work(0);
                }
            }
            for &i in &up {
                for (k, key) in keys().iter().enumerate() {
                    if self.hosts[i].tok.mode(key) == Mode::Xw {
                        got.insert((i, k));
                    } else if !got.contains(&(i, k)) {
                        self.want(i, k);
                    }
                }
            }
            if got.len() == up.len() * 2 {
                return;
            }
            let _ = round;
        }
        let ts: Vec<_> = self.hosts.iter().map(|h| h.svc.status().ts).collect();
        panic!("stuck: only {got:?} of nodes {up:?} got their keys; {ts:?}");
    }
}

#[test]
fn no_token_moves_before_the_journal_that_names_it_is_replayed() {
    let var = |n: &str| std::env::var(n).ok().and_then(|v| v.parse::<u64>().ok());
    if let Some(seed) = var("TESS_SEED") {
        run(seed, true);
        return;
    }
    let (mut grants, mut replays) = (0, 0);
    let mut failed = Vec::new();
    let first = var("TESS_FIRST").unwrap_or(1);
    for seed in first..first + var("TESS_SEEDS").unwrap_or(1500) {
        match std::panic::catch_unwind(|| run(seed, false)) {
            Ok((g, r)) => {
                grants += g;
                replays += r;
            }
            Err(e) => {
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .unwrap_or_else(|| "?".into());
                failed.push((seed, why));
                if failed.len() >= 20 {
                    break;
                }
            }
        }
    }
    println!("{grants} grants, {replays} replays");
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(grants > 1000 && replays > 100, "too little happened");
}

fn run(seed: u64, log: bool) -> (u64, u64) {
    let mut s = Sim::new(seed, log);
    for _ in 0..600 {
        s.step();
    }
    s.settle();
    (s.grants, s.replays)
}
