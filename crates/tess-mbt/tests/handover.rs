//! `specs/quint/handover.qnt` on `Services`, `TokShard` and `TokClient`: two
//! nodes over a network that delivers at once. What the spec leaves on its way
//! (a report's answer, a grant) waits in the driver. Requests go the module's
//! fast path in every other trace.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use quint_connect::*;
use serde::Deserialize;
use tess_core::svc::{FsRole, Out, Services};
use tess_core::tok::{Revoke, TokClient};
use tess_mbt::{Coverage, FS, Net, view};
use tess_proto::msg::HeldToken;
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey, route_ino};
use tess_proto::wire::Wire;

const COOKIE: u64 = 7;
const MEMBERS: [(NodeId, u32); 2] = [(1, 0), (2, 0)];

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
    net: Net,
    toks: Vec<TokClient>,
    asks: BTreeMap<i64, RealAsk>,
    grants: BTreeMap<Grant, u64>,
    /// The newest view each node has heard of.
    heard: BTreeMap<i64, i64>,
    traces: u64,
    cov: Coverage,
}

impl State<Handover> for Shared {
    fn from_driver(d: &Handover) -> Result<Self> {
        let mut holders = BTreeSet::new();
        let mut pending = BTreeSet::new();
        let mut held = BTreeMap::new();
        for (i, n) in d.net.nodes.iter().enumerate() {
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
        self.cov.saw(&step.action_taken);
        // What the network of the replay told them by the way is the spec's
        // to say.
        for (n, s) in (1..).zip(&mut self.net.nodes) {
            s.node_mut().forget_seen_epoch();
            if let Some(e) = self.heard.get(&n) {
                s.node_mut().view_coming(*e as u64);
            }
        }
        switch!(step {
            init => self.init(),
            newRole(role: i64) => self.roles.push(role),
            newRoleFew(role: i64) => self.roles.push(role),
            install(n: i64, epoch: i64) => self.install(n, epoch),
            hear(n: i64, epoch: i64) => {
                self.heard.insert(n, epoch);
            },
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
        if self.net.fast_served > 0 {
            self.cov.saw("fast");
        }
        *self = Self {
            roles: vec![1],
            net: Net::new(2),
            toks: (0..2).map(|_| TokClient::new()).collect(),
            traces: self.traces + 1,
            cov: std::mem::take(&mut self.cov),
            ..Self::default()
        };
        self.net.fast = self.traces.is_multiple_of(2);
        let role = self.role(1);
        self.net.boot(&MEMBERS, &role);
        // The first manager's table: nobody holds anything.
        self.new_asks();
        for i in self.asks.keys().copied().collect::<Vec<_>>() {
            self.report(i);
            self.hear_report(i);
        }
        assert!(self.asks.is_empty());
    }

    fn role(&self, epoch: i64) -> FsRole {
        let role = self.roles[epoch as usize - 1];
        FsRole {
            fs_id: FS,
            // The file system manager's keys move with "b".
            token_server: if role == 2 { 2 } else { 1 },
            managers: managers(role),
            slot_nodes: vec![1, 2],
            epoch: epoch as u64,
        }
    }

    /// The questions members got since the last step.
    fn new_asks(&mut self) {
        let outs = self.net.pump();
        self.add_asks(outs);
    }

    fn add_asks(&mut self, outs: Vec<(i64, Out)>) {
        let mut new = BTreeMap::new();
        for (i, o) in outs {
            let Out::Report {
                from, xid, cursor, ..
            } = o
            else {
                panic!("{o:?}")
            };
            assert_eq!(cursor, 0);
            let node = i as NodeId;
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
        let parts = |s: &Services| s.status().ts.iter().fold(0, |m, t| m | t.partitions);
        // The daemon hands over the roles first: no table changes yet.
        let role = self.role(epoch);
        let s = self.net.node(n);
        let before = parts(s);
        let at = s.node().epoch();
        s.update_roles(std::slice::from_ref(&role), &[]);
        assert_eq!(parts(s), before);
        // But questions without an answer are asked again.
        self.new_asks();
        self.net.install(view(epoch, node, &MEMBERS), &role);
        let after = parts(self.net.node(n));
        // The spec forgets questions given up whose answer is under way: the
        // answers must change nothing.
        let anew = epoch as u64 > at + 1;
        let fsm = |r: i64| if r == 2 { 2 } else { 1 };
        let other = fsm(self.roles[at as usize - 1]) != fsm(self.roles[epoch as usize - 1]);
        let awaits = self
            .net
            .node(n)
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
        self.net.tick(n);
        self.new_asks();
    }

    fn report(&mut self, i: i64) {
        let a = self.asks.get_mut(&i).unwrap();
        let n = a.node as usize - 1;
        let (mask, min_seq) = self.net.nodes[n].take_report_mask(a.srv, a.xid);
        let (page, next) = self.toks[n].report_page_for(a.srv, mask, min_seq, 0);
        assert_eq!(next, None);
        a.page = Some(page);
    }

    fn hear_report(&mut self, i: i64) {
        let a = self.asks.remove(&i).unwrap();
        self.answer(a);
    }

    fn answer(&mut self, a: RealAsk) {
        self.net.node(i64::from(a.node)).tok_report_reply(
            a.srv,
            a.xid,
            a.page.unwrap(),
            None,
            Vec::new(),
            false,
            false,
        );
        // The manager may have kept questions until it had all reports.
        let outs = self.net.pump();
        if !outs.is_empty() {
            self.add_asks(outs);
        }
    }

    /// An acquire up to the manager's answer; holders give the token up.
    fn ask_token(&mut self, n: i64, k: &str) -> (TessErr, Mode, u64) {
        self.net
            .node(n)
            .tok_acquire(COOKIE, 0, FS, key(k), Mode::Xw);
        let mut done = None;
        loop {
            let outs = self.net.pump();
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
                        let idle = !self.grants.keys().any(|g| g.node == j);
                        let t = &mut self.toks[j as usize - 1];
                        assert!(matches!(t.begin_revoke(&key, true), Revoke::Proceed { .. }));
                        let r = t.end_revoke_idle(ticket, key, Mode::Nl, idle);
                        self.net
                            .node(j)
                            .tok_revoke_reply(from, xid, &r.to_vec().unwrap());
                    }
                    Out::TokDone {
                        cookie: COOKIE,
                        status,
                        mode,
                        seq,
                        ..
                    } if j == n => done = Some((status, mode, seq)),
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
    Handover {
        cov: Coverage::new(
            400,
            &[
                "newRoleFew",
                "install",
                "hear",
                "tick",
                "report",
                "hearReport",
                "acquire",
                "installGrant",
                "acquireRefused",
                "fast",
            ],
        ),
        ..Handover::default()
    }
}
