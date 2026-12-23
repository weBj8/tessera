//! `specs/quint/handover.qnt` on `Services` and `TokClient`: two nodes over an
//! in-memory network that delivers at once. What the spec leaves on its way (a
//! report's answer, a grant) waits in the driver.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use quint_connect::*;
use serde::Deserialize;
use tess_core::net::{Action, ConnId, Node};
use tess_core::svc::{FsRole, Out, Services};
use tess_core::tok::{Revoke, TokClient};
use tess_proto::ctl::{Endpoint, Member, Membership};
use tess_proto::msg::HeldToken;
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey, route_ino};
use tess_proto::wire::Wire;

const FS: [u8; 16] = [7; 16];
const COOKIE: u64 = 7;
const TICK_NS: u64 = 1_000_000;

/// `epoch << 40 | n` in the code, `epoch * 100 + n` in the spec.
fn seq_num(s: u64) -> i64 {
    ((s >> 40) * 100 + (s & ((1 << 40) - 1))) as i64
}

fn managers(role: i64) -> Vec<NodeId> {
    match role {
        0 => vec![1, 2],
        r => vec![r as NodeId],
    }
}

/// With both nodes managers, node 2 serves "a" and node 1 "b".
fn key(k: &str) -> TokenKey {
    let to = if k == "a" { 2 } else { 1 };
    let ino = (1..10_000u64)
        .map(|s| s * 32 + 4)
        .find(|&i| route_ino(&FS, 1, &[1, 2], i) == to)
        .unwrap();
    TokenKey::InodeObj { ino }
}

fn view(epoch: i64, local: NodeId) -> Membership {
    Membership {
        auth_key: [0; 32],
        node_privkey: [0; 32],
        ping_ms: 0,
        peer_timeout_ms: 0,
        cluster_id: [7; 16],
        epoch: epoch as u64,
        local,
        members: (1..=2)
            .map(|i| Member {
                node: i,
                tcp: Endpoint::v4([10, 0, 0, i as u8], 1191),
                extra_tcp: Vec::new(),
                incarnation: 0,
                pubkey: [0; 32],
            })
            .collect(),
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Shard {
    serves: bool,
    pending: BTreeSet<i64>,
    holders: BTreeMap<i64, i64>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Ask {
    srv: i64,
    node: i64,
    answered: bool,
    snap: BTreeMap<String, i64>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Grant {
    node: i64,
    key: String,
    seq: i64,
}

/// `kept`: the member put the question off, and the driver has not seen it.
#[derive(Debug, Deserialize)]
struct SpecAsk {
    srv: i64,
    node: i64,
    kept: bool,
    answered: bool,
    snap: BTreeMap<String, i64>,
}

/// The spec's state.
#[derive(Debug, Deserialize)]
struct Spec {
    shards: BTreeMap<(i64, String), Shard>,
    asks: BTreeMap<i64, SpecAsk>,
    held: BTreeMap<(i64, String), i64>,
    grants: BTreeSet<Grant>,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "Spec")]
struct Shared {
    /// Keys each node knows a holder of.
    holders: BTreeSet<(i64, String, i64)>,
    /// Members each node waits for a report of.
    pending: BTreeSet<(i64, i64)>,
    asks: BTreeMap<i64, Ask>,
    held: BTreeMap<(i64, String), i64>,
    grants: BTreeSet<Grant>,
}

impl From<Spec> for Shared {
    fn from(s: Spec) -> Self {
        Self {
            holders: s
                .shards
                .iter()
                .flat_map(|((n, k), sh)| sh.holders.keys().map(|h| (*n, k.clone(), *h)))
                .collect(),
            pending: s
                .shards
                .iter()
                .flat_map(|((n, _), sh)| sh.pending.iter().map(|m| (*n, *m)))
                .collect(),
            asks: s
                .asks
                .into_iter()
                .filter(|(_, a)| !a.kept)
                .map(|(i, a)| {
                    let ask = Ask {
                        srv: a.srv,
                        node: a.node,
                        answered: a.answered,
                        snap: a.snap,
                    };
                    (i, ask)
                })
                .collect(),
            held: s.held,
            grants: s.grants,
        }
    }
}

struct RealAsk {
    srv: NodeId,
    node: NodeId,
    xid: u64,
    /// The answer, once the member has made it.
    page: Option<Vec<HeldToken>>,
}

#[derive(Default)]
struct Handover {
    roles: Vec<i64>,
    nodes: Vec<Services>,
    toks: Vec<TokClient>,
    links: BTreeMap<(usize, ConnId), (usize, ConnId)>,
    wire: VecDeque<(usize, ConnId, Vec<u8>)>,
    now: u64,
    asks: BTreeMap<i64, RealAsk>,
    grants: BTreeMap<Grant, u64>,
}

impl State<Handover> for Shared {
    fn from_driver(d: &Handover) -> Result<Self> {
        let mut holders = BTreeSet::new();
        let mut pending = BTreeSet::new();
        let mut held = BTreeMap::new();
        for (i, n) in d.nodes.iter().enumerate() {
            let id = i as i64 + 1;
            for k in ["a", "b"] {
                for m in 1..=2 {
                    if n.ts_held_by(&FS, m).contains(&(key(k), Mode::Xw)) {
                        holders.insert((id, k.to_string(), i64::from(m)));
                    }
                }
                let t = &d.toks[i];
                let seq = if t.mode(&key(k)) == Mode::Nl {
                    0
                } else {
                    seq_num(t.seq(&key(k)))
                };
                held.insert((id, k.to_string()), seq);
            }
            for t in n.status().ts {
                pending.extend(t.pending.iter().map(|m| (id, i64::from(*m))));
            }
        }
        let asks = d
            .asks
            .iter()
            .map(|(i, a)| {
                let snap = a
                    .page
                    .iter()
                    .flatten()
                    .map(|t| {
                        let k = if t.key == key("a") { "a" } else { "b" };
                        (k.to_string(), seq_num(t.seq))
                    })
                    .collect();
                let ask = Ask {
                    srv: i64::from(a.srv),
                    node: i64::from(a.node),
                    answered: a.page.is_some(),
                    snap,
                };
                (*i, ask)
            })
            .collect();
        Ok(Self {
            holders,
            pending,
            asks,
            held,
            grants: d
                .grants
                .keys()
                .map(|g| Grant {
                    node: g.node,
                    key: g.key.clone(),
                    seq: g.seq,
                })
                .collect(),
        })
    }
}

impl Driver for Handover {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        switch!(step {
            init => self.init(),
            newRole(role: i64) => self.roles.push(role),
            newRoleFew(role: i64) => self.roles.push(role),
            install(n: i64, epoch: i64) => self.install(n, epoch),
            tick(n: i64) => self.tick(n),
            report(i: i64) => self.report(i),
            hearReport(i: i64) => self.hear_report(i),
            acquire(n: i64, k: String) => self.acquire(n, &k),
            installGrant(g: Grant) => self.install_grant(g),
            acquireRefused(n: i64, k: String) => self.acquire_refused(n, &k),
        })
    }
}

impl Handover {
    fn init(&mut self) {
        *self = Self {
            roles: vec![1],
            nodes: (1..=2).map(|i| Services::new(Node::new([i; 16]))).collect(),
            toks: (0..2).map(|_| TokClient::new()).collect(),
            now: 1,
            ..Self::default()
        };
        for n in 1..=2 {
            let now = self.now;
            self.nodes[n as usize - 1]
                .set_membership(view(1, n), now)
                .unwrap();
        }
        self.pump();
        for n in 1..=2 {
            self.take_role(n, 1);
        }
        // The first manager's table: nobody holds anything.
        self.new_asks();
        for i in self.asks.keys().copied().collect::<Vec<_>>() {
            self.report(i);
            self.hear_report(i);
        }
        assert!(self.asks.is_empty());
    }

    fn take_role(&mut self, n: NodeId, epoch: i64) {
        let role = self.roles[epoch as usize - 1];
        let role = FsRole {
            fs_id: FS,
            // The file system manager's keys move with "b".
            token_server: if role == 2 { 2 } else { 1 },
            managers: managers(role),
            slot_nodes: vec![1, 2],
            epoch: epoch as u64,
        };
        self.nodes[n as usize - 1].update_roles(std::slice::from_ref(&role), &[]);
    }

    /// Deliver every message; returns what the nodes ask of their embedder.
    fn pump(&mut self) -> Vec<(usize, Out)> {
        let mut outs = Vec::new();
        loop {
            let mut idle = true;
            for i in 0..self.nodes.len() {
                while let Some(o) = self.nodes[i].pop() {
                    idle = false;
                    match o {
                        Out::Net(a) => self.apply(i, a),
                        o => outs.push((i, o)),
                    }
                }
            }
            if let Some((i, c, bytes)) = self.wire.pop_front() {
                idle = false;
                self.nodes[i].node_mut().on_recv(c, &bytes, self.now);
            }
            if idle {
                return outs;
            }
        }
    }

    fn apply(&mut self, i: usize, a: Action) {
        match a {
            Action::Connect { conn, .. } => {
                let j = 1 - i;
                let acc = self.nodes[j].node_mut().on_accepted(self.now);
                self.links.insert((i, conn), (j, acc));
                self.links.insert((j, acc), (i, conn));
                self.nodes[i].node_mut().on_connected(conn, self.now);
            }
            Action::Send { conn, bytes } => {
                if let Some(&(j, c)) = self.links.get(&(i, conn)) {
                    self.wire.push_back((j, c, bytes));
                }
            }
            Action::Close { conn } => {
                if let Some((j, c)) = self.links.remove(&(i, conn)) {
                    self.links.remove(&(j, c));
                    self.nodes[j].node_mut().on_closed(c, self.now);
                }
            }
            Action::Event(_) | Action::SelfFence { .. } => {}
            a => panic!("{a:?}"),
        }
    }

    /// The questions members got since the last step.
    fn new_asks(&mut self) {
        let outs = self.pump();
        self.add_asks(outs);
    }

    fn add_asks(&mut self, outs: Vec<(usize, Out)>) {
        let mut new = BTreeMap::new();
        for (i, o) in outs {
            let Out::Report {
                from, xid, cursor, ..
            } = o
            else {
                panic!("{o:?}")
            };
            assert_eq!(cursor, 0);
            let node = i as NodeId + 1;
            let ask = RealAsk {
                srv: from,
                node,
                xid,
                page: None,
            };
            // Two of one manager, both put off: it has given the first up, and
            // the answer to that would be to nobody.
            if let Some(&id) = new.get(&(from, node)) {
                self.asks.insert(id, ask);
                continue;
            }
            let low = i64::from(from) * 10 + i64::from(node);
            let id = (1..10)
                .map(|k| k * 100 + low)
                .find(|i| !self.asks.contains_key(i))
                .unwrap();
            new.insert((from, node), id);
            self.asks.insert(id, ask);
        }
    }

    fn install(&mut self, n: i64, epoch: i64) {
        let node = n as NodeId;
        let now = self.now;
        let i = n as usize - 1;
        let parts = |s: &Services| s.status().ts.iter().fold(0, |m, t| m | t.partitions);
        // The daemon hands over the roles first: no table changes yet.
        let before = parts(&self.nodes[i]);
        let at = self.nodes[i].node().epoch();
        self.take_role(node, epoch);
        assert_eq!(parts(&self.nodes[i]), before);
        // But questions without an answer are asked again.
        self.new_asks();
        self.nodes[i]
            .set_membership(view(epoch, node), now)
            .unwrap();
        self.take_role(node, epoch);
        let after = parts(&self.nodes[i]);
        // The spec forgets questions given up whose answer is under way: the
        // answers must change nothing.
        let anew = epoch as u64 > at + 1;
        let fsm = |r: i64| if r == 2 { 2 } else { 1 };
        let other = fsm(self.roles[at as usize - 1]) != fsm(self.roles[epoch as usize - 1]);
        let awaits = self.nodes[i]
            .status()
            .ts
            .iter()
            .any(|t| !t.pending.is_empty());
        let again = other && awaits;
        let late: Vec<i64> = if anew || again || after & !before != 0 || after == 0 {
            self.asks
                .iter()
                .filter(|(_, a)| a.srv == node && a.page.is_some())
                .map(|(i, _)| *i)
                .collect()
        } else {
            Vec::new()
        };
        let late: Vec<RealAsk> = late.iter().map(|i| self.asks.remove(i).unwrap()).collect();
        self.new_asks();
        for a in late {
            self.answer(a);
        }
    }

    fn tick(&mut self, n: i64) {
        self.now += TICK_NS;
        self.nodes[n as usize - 1].tick(self.now);
        self.new_asks();
    }

    fn report(&mut self, i: i64) {
        let a = self.asks.get_mut(&i).unwrap();
        let n = a.node as usize - 1;
        let (mask, min_seq) = self.nodes[n].take_report_mask(a.srv, a.xid);
        let (page, next) = self.toks[n].report_page_for(a.srv, mask, min_seq, 0);
        assert_eq!(next, None);
        a.page = Some(page);
    }

    fn hear_report(&mut self, i: i64) {
        let a = self.asks.remove(&i).unwrap();
        self.answer(a);
    }

    fn answer(&mut self, a: RealAsk) {
        self.nodes[a.node as usize - 1].tok_report_reply(
            a.srv,
            a.xid,
            a.page.unwrap(),
            None,
            Vec::new(),
            false,
            false,
        );
        // The manager may have kept questions until it had all reports.
        let outs = self.pump();
        if !outs.is_empty() {
            self.add_asks(outs);
        }
    }

    /// An acquire up to the manager's answer; holders give the token up.
    fn ask_token(&mut self, n: i64, k: &str) -> (TessErr, Mode, u64) {
        let i = n as usize - 1;
        self.nodes[i].tok_acquire(COOKIE, 0, FS, key(k), Mode::Xw);
        let mut done = None;
        loop {
            let outs = self.pump();
            if outs.is_empty() {
                break;
            }
            for (j, o) in outs {
                match o {
                    Out::Revoke {
                        from,
                        xid,
                        key,
                        ticket,
                        ..
                    } => {
                        let id = j as i64 + 1;
                        let idle = !self.grants.keys().any(|g| g.node == id);
                        let t = &mut self.toks[j];
                        assert!(matches!(t.begin_revoke(&key, true), Revoke::Proceed { .. }));
                        let r = t.end_revoke_idle(ticket, key, Mode::Nl, idle);
                        self.nodes[j].tok_revoke_reply(from, xid, &r.to_vec().unwrap());
                    }
                    Out::TokDone {
                        cookie: COOKIE,
                        status,
                        mode,
                        seq,
                        ..
                    } if j == i => done = Some((status, mode, seq)),
                    o => panic!("{o:?}"),
                }
            }
        }
        done.expect("an answer")
    }

    fn acquire(&mut self, n: i64, k: &str) {
        let (status, mode, seq) = self.ask_token(n, k);
        // Of a manager it reported past: dropped, as the spec's `grants` say.
        if status == TessErr::Recovering {
            return;
        }
        assert_eq!((status, mode), (TessErr::Ok, Mode::Xw));
        let g = Grant {
            node: n,
            key: k.to_string(),
            seq: seq_num(seq),
        };
        self.grants.insert(g, seq);
    }

    fn acquire_refused(&mut self, n: i64, k: &str) {
        let (status, ..) = self.ask_token(n, k);
        assert_ne!(status, TessErr::Ok);
    }

    fn install_grant(&mut self, g: Grant) {
        let seq = self.grants.remove(&g).unwrap();
        self.toks[g.node as usize - 1].granted(key(&g.key), Mode::Xw, seq);
    }
}

#[quint_run(
    spec = "../../specs/quint/handover.qnt",
    max_samples = 400,
    max_steps = 60
)]
fn handover_follows_the_spec() -> impl Driver {
    Handover::default()
}
