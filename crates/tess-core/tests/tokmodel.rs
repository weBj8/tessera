//! Randomized model of the token protocol (§9.3): a token server, three
//! nodes with a few threads each, every message delivered in any order
//! and every grant installed late (the kernel installs a grant once it
//! has the mount lock again). Checks that no two nodes ever hold one key
//! (one byte of a range key, §9.2) in conflicting modes.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use tess_core::tok::{
    Acquire, NOTHING_HELD, Pin, Revoke, Step, TokClient, TokServer, compatible, overlaps,
};
use tess_proto::catalog::Body;
use tess_proto::msg::{TokAcquire, TokGrant, TokRevoke, TokRevokeReply};
use tess_proto::types::{Epochs, Mode, NodeId, Range64, TessErr, TokenKey};

const FS: [u8; 16] = [7; 16];
const SERVER: NodeId = 9;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[derive(Debug, Clone, Copy)]
enum Th {
    Idle,
    Acquiring,
    Holding { mode: Mode, r: Range64, left: u32 },
}

#[derive(Debug)]
enum Ev {
    ToServer {
        from: NodeId,
        op: u64,
        a: TokAcquire,
        repliers: Vec<NodeId>,
    },
    AcqReply {
        node: NodeId,
        op: u64,
        g: TokGrant,
    },
    Revoke {
        to: NodeId,
        from: NodeId,
        op: u64,
        idx: usize,
        rv: TokRevoke,
    },
    RevokeEnd {
        to: NodeId,
        from: NodeId,
        op: u64,
        idx: usize,
        rv: TokRevoke,
        keep: Mode,
    },
    RevokeReply {
        node: NodeId,
        op: u64,
        idx: usize,
        rep: Result<TokRevokeReply, TessErr>,
    },
    Install {
        node: NodeId,
        th: usize,
        mode: Mode,
        range: Range64,
        seq: u64,
    },
}

struct NodeSt {
    c: TokClient,
    /// The mode the mount's cache trusts for a whole-key token: set from
    /// the grant installed and, at the end of a revoke, to the mode kept
    /// (as `tess_fs_tok_end_revoke` calls `Fs::tok_changed`).
    fs: Mode,
    inflight: u32,
    threads: Vec<Th>,
    ops: BTreeMap<u64, (usize, Acquire)>,
}

struct Sim {
    key: TokenKey,
    /// Requests name the node of each revoke reply (`EXT_REPLIERS`).
    ext: bool,
    /// Some revokes fail (their holder keeps what it holds).
    fail: bool,
    rng: Rng,
    ts: TokServer,
    nodes: BTreeMap<NodeId, NodeSt>,
    evs: Vec<Ev>,
    next_op: u64,
    log: Vec<String>,
}

impl Sim {
    fn new(key: TokenKey, seed: u64, n_nodes: u32, n_threads: usize) -> Self {
        let mut nodes = BTreeMap::new();
        for n in 1..=n_nodes {
            nodes.insert(
                n,
                NodeSt {
                    c: TokClient::new(),
                    fs: Mode::Nl,
                    inflight: 0,
                    threads: vec![Th::Idle; n_threads],
                    ops: BTreeMap::new(),
                },
            );
        }
        Self {
            key,
            ext: true,
            fail: false,
            rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            ts: TokServer::new(),
            nodes,
            evs: Vec::new(),
            next_op: 1,
            log: Vec::new(),
        }
    }

    fn step_op(&mut self, node: NodeId, op: u64, step: Step) {
        match step {
            Step::Send(rpcs) => {
                for (idx, r) in rpcs.into_iter().enumerate() {
                    match r.body {
                        Body::TokAcquire(a) => self.evs.push(Ev::ToServer {
                            from: node,
                            op,
                            a,
                            repliers: r.repliers,
                        }),
                        Body::TokRevoke(rv) => self.evs.push(Ev::Revoke {
                            to: r.dst,
                            from: node,
                            op,
                            idx,
                            rv,
                        }),
                        other => panic!("{other:?}"),
                    }
                }
            }
            Step::Granted { mode, seq, range } => {
                let n = self.nodes.get_mut(&node).unwrap();
                let (th, _) = n.ops.remove(&op).unwrap();
                self.evs.push(Ev::Install {
                    node,
                    th,
                    mode,
                    range,
                    seq,
                });
            }
            // The model's acquires never ship (no `with_ship`).
            Step::Ship(h) => panic!("n{node} op{op} shipped to n{h}"),
            Step::Failed(e) => {
                let n = self.nodes.get_mut(&node).unwrap();
                let (th, _) = n.ops.remove(&op).unwrap();
                n.inflight -= 1;
                n.threads[th] = Th::Idle;
                self.log.push(format!("n{node} op{op} failed {e:?}"));
            }
        }
    }

    /// Bytes a thread uses: all of a key of another kind; one or two of
    /// four blocks, or from one on, of a range key.
    fn bytes(&mut self) -> Range64 {
        if !self.key.is_range() {
            return Range64::FULL;
        }
        let start = self.rng.below(4) as u64 * 4096;
        let end = match self.rng.below(3) {
            0 => u64::MAX,
            n => start + n as u64 * 4096,
        };
        Range64 { start, end }
    }

    fn thread(&mut self, node: NodeId, th: usize) {
        let mode = if self.rng.below(2) == 0 {
            Mode::Ro
        } else {
            Mode::Xw
        };
        let left = 1 + self.rng.below(4) as u32;
        let want = self.bytes();
        let key = self.key;
        let n = self.nodes.get_mut(&node).unwrap();
        match n.threads[th] {
            Th::Acquiring => {}
            Th::Holding { mode, r, left } => {
                if left <= 1 {
                    if key.is_range() {
                        n.c.unpin_range(&key, mode, r);
                    } else {
                        n.c.unpin_mode(&key, mode);
                    }
                    n.threads[th] = Th::Idle;
                } else {
                    n.threads[th] = Th::Holding {
                        mode,
                        r,
                        left: left - 1,
                    };
                }
            }
            Th::Idle => {
                let pin = if key.is_range() {
                    n.c.pin_range(&key, mode, want)
                } else {
                    n.c.pin(&key, mode)
                };
                match pin {
                    Pin::Pinned => {
                        n.threads[th] = Th::Holding {
                            mode,
                            r: want,
                            left,
                        }
                    }
                    Pin::Revoking => {}
                    Pin::Acquire => {
                        n.inflight += 1;
                        n.threads[th] = Th::Acquiring;
                        let op = self.next_op;
                        self.next_op += 1;
                        let mut a =
                            Acquire::new(key, mode, SERVER, node, Epochs { mem: 1, role: 0 }, op);
                        if key.is_range() {
                            // Required: the bytes used; desired: from their
                            // start on (the kernel's ask).
                            a = a.with_range(
                                want,
                                Range64 {
                                    start: want.start,
                                    end: u64::MAX,
                                },
                            );
                        }
                        let s = a.start();
                        n.ops.insert(op, (th, a));
                        self.log
                            .push(format!("n{node} op{op} acquire {mode:?} {want:?}"));
                        self.step_op(node, op, s);
                    }
                }
            }
        }
    }

    fn deliver(&mut self, ev: Ev) {
        match ev {
            Ev::ToServer {
                from,
                op,
                a,
                repliers,
            } => {
                let r = self.ext.then_some(repliers.as_slice());
                let g = self.ts.acquire_from(FS, from, &a, r);
                self.log.push(format!(
                    "srv holds {:?}",
                    self.ts.holder_ranges(&FS, &self.key)
                ));
                self.log.push(format!(
                    "srv op{op} from n{from} replies {:?} -> {:?}",
                    a.revoke_replies, g.results
                ));
                self.evs.push(Ev::AcqReply { node: from, op, g });
            }
            Ev::AcqReply { node, op, g } => {
                let n = self.nodes.get_mut(&node).unwrap();
                let Some((_, a)) = n.ops.get_mut(&op) else {
                    return;
                };
                if let Some(s) = a.reply(0, TessErr::Ok, Some(Body::TokAcquireReply(g))) {
                    self.step_op(node, op, s);
                }
            }
            Ev::Revoke {
                to,
                from,
                op,
                idx,
                rv,
            } => {
                if self.fail && self.rng.below(16) == 0 {
                    // Refused (a mount being recovered): nothing given up.
                    self.log
                        .push(format!("n{to} refuses the revoke for op{op}"));
                    self.evs.push(Ev::RevokeReply {
                        node: from,
                        op,
                        idx,
                        rep: Err(TessErr::Recovering),
                    });
                    return;
                }
                let force = self.rng.below(4) == 0;
                let n = self.nodes.get_mut(&to).unwrap();
                match n.c.begin_revoke_range_at(&rv.key, rv.range, force, 0) {
                    Revoke::Wait => self.evs.push(Ev::Revoke {
                        to,
                        from,
                        op,
                        idx,
                        rv,
                    }),
                    Revoke::Proceed { held } => {
                        let keep = if (held as u8) < (rv.want_mode as u8) {
                            held
                        } else {
                            rv.want_mode
                        };
                        self.log.push(format!(
                            "n{to} revoking for op{op} t{} held {held:?} keep {keep:?}",
                            rv.ticket
                        ));
                        let end = Ev::RevokeEnd {
                            to,
                            from,
                            op,
                            idx,
                            rv,
                            keep,
                        };
                        // A metadata key not held: the kernel has nothing
                        // to write and ends the revoke under the mount
                        // lock it began it under (tess_handle_revoke).
                        if held == Mode::Nl && !self.key.is_range() {
                            self.deliver(end);
                        } else {
                            self.evs.push(end);
                        }
                    }
                }
            }
            Ev::RevokeEnd {
                to,
                from,
                op,
                idx,
                rv,
                keep,
            } => {
                let n = self.nodes.get_mut(&to).unwrap();
                let idle = n.inflight == 0;
                // As the kernel ends one (tess_fs_tok_end_revoke{,_range}).
                let rep = if rv.key.is_range() {
                    let mut r = n.c.end_revoke_range(rv.ticket, rv.key, keep, rv.range);
                    if idle && r.seq == 0 && keep == Mode::Nl {
                        r.seq = NOTHING_HELD;
                    }
                    n.c.answered(rv.key, rv.ticket);
                    r
                } else {
                    n.fs = keep;
                    n.c.end_revoke_idle(rv.ticket, rv.key, keep, idle)
                };
                self.log.push(format!(
                    "n{to} revoked for op{op}: {rep:?} now {:?}",
                    n.c.ranges(&rv.key)
                ));
                self.evs.push(Ev::RevokeReply {
                    node: from,
                    op,
                    idx,
                    rep: Ok(rep),
                });
            }
            Ev::RevokeReply { node, op, idx, rep } => {
                let n = self.nodes.get_mut(&node).unwrap();
                let Some((_, a)) = n.ops.get_mut(&op) else {
                    return;
                };
                let s = match rep {
                    Ok(rep) => a.reply(idx, TessErr::Ok, Some(Body::TokRevokeReply(rep))),
                    Err(e) => a.reply(idx, e, None),
                };
                if let Some(s) = s {
                    self.step_op(node, op, s);
                }
            }
            Ev::Install {
                node,
                th,
                mode,
                range,
                seq,
            } => {
                let key = self.key;
                let n = self.nodes.get_mut(&node).unwrap();
                n.c.granted_range_at(key, mode, range, seq, 0);
                if !key.is_range() {
                    n.fs = n.c.mode(&key);
                }
                n.inflight -= 1;
                n.threads[th] = Th::Idle;
                self.log.push(format!(
                    "n{node} installs {mode:?} {range:?} s{seq} now {:?} {:?}",
                    n.c.mode(&key),
                    n.c.ranges(&key)
                ));
            }
        }
    }

    fn check(&self) -> Result<(), String> {
        let held: Vec<(NodeId, Vec<(Range64, Mode)>)> = self
            .nodes
            .iter()
            .map(|(n, s)| {
                let segs = if self.key.is_range() {
                    s.c.ranges(&self.key)
                } else {
                    // What the cache trusts counts too: a mode it trusts
                    // beyond the token held is a token it does not have.
                    let m = s.c.mode(&self.key);
                    vec![(
                        Range64::FULL,
                        if (s.fs as u8) > (m as u8) { s.fs } else { m },
                    )]
                };
                (*n, segs)
            })
            .collect();
        for (i, (a, sa)) in held.iter().enumerate() {
            for (b, sb) in &held[i + 1..] {
                for (ra, ma) in sa {
                    for (rb, mb) in sb {
                        if overlaps(*ra, *rb) && !compatible(*ma, *mb) {
                            return Err(format!(
                                "n{a} holds {ra:?} {ma:?} while n{b} holds {rb:?} {mb:?}"
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn run(&mut self, steps: usize) -> Result<(), String> {
        let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for _ in 0..steps {
            if !self.evs.is_empty() && self.rng.below(3) != 0 {
                let i = self.rng.below(self.evs.len());
                let ev = self.evs.swap_remove(i);
                self.deliver(ev);
            } else {
                let node = ids[self.rng.below(ids.len())];
                let th = self.rng.below(self.nodes[&node].threads.len());
                self.thread(node, th);
            }
            self.check()?;
        }
        Ok(())
    }

    /// Liveness: no new operations start, the running ones release their
    /// pins; every message is then handled and every acquire ends (a
    /// revoke waiting for another of its key, or for pins, must not wait
    /// forever).
    fn drain(&mut self) -> Result<(), String> {
        let key = self.key;
        for _ in 0..200_000 {
            for n in self.nodes.values_mut() {
                for th in n.threads.iter_mut() {
                    if let Th::Holding { mode, r, .. } = *th {
                        if key.is_range() {
                            n.c.unpin_range(&key, mode, r);
                        } else {
                            n.c.unpin_mode(&key, mode);
                        }
                        *th = Th::Idle;
                    }
                }
            }
            if self.evs.is_empty() {
                break;
            }
            let i = self.rng.below(self.evs.len());
            let ev = self.evs.swap_remove(i);
            self.deliver(ev);
            self.check()?;
        }
        let stuck: Vec<String> = self
            .nodes
            .iter()
            .flat_map(|(id, n)| n.ops.keys().map(move |op| format!("n{id} op{op}")))
            .collect();
        if !self.evs.is_empty() || !stuck.is_empty() {
            return Err(format!(
                "no progress: {} messages left, acquires {stuck:?}",
                self.evs.len()
            ));
        }
        Ok(())
    }
}

fn explore(key: TokenKey, ext: bool, fail: bool, seeds: u64) {
    for seed in 1..seeds {
        let mut sim = Sim::new(key, seed, 3, 3);
        sim.ext = ext;
        sim.fail = fail;
        if let Err(e) = sim.run(3000).and_then(|()| sim.drain()) {
            let tail: Vec<&String> = sim.log.iter().rev().take(150).collect();
            let mut s = String::new();
            for l in tail.into_iter().rev() {
                s.push_str(l);
                s.push('\n');
            }
            panic!("seed {seed}: {e}\n{s}");
        }
    }
}

const DIR: TokenKey = TokenKey::InodeObj { ino: 80 };
const FILE: TokenKey = TokenKey::Range { ino: 80 };

#[test]
fn no_two_nodes_hold_conflicting_modes() {
    explore(DIR, true, true, 2000);
}

#[test]
fn no_two_nodes_hold_conflicting_modes_of_a_byte() {
    explore(FILE, true, true, 2000);
}

/// Requests of a build without `EXT_REPLIERS` (a rolling upgrade): the
/// server matches replies to holders by grant seq and ticket. Safe for
/// whole keys while every revoke is answered; not with a failed revoke or
/// for range keys (seeds 2 and 19 then), which `EXT_REPLIERS` fixes.
#[test]
fn replies_without_their_nodes_are_matched_safely() {
    explore(DIR, false, false, 3000);
}

/// Multi-shard token protocol with live HRW partition rebalancing (§9.7, §15.2):
/// 3 client/server nodes contend on whole and byte-range keys spread across
/// partitions while the active manager pool changes online (`update_parts` +
/// scoped `report_for` + epoch-anchored grant seqs). Checks at every step that
/// no two nodes ever hold conflicting modes on any key or byte.
#[test]
fn sharded_rebalance_keeps_mutual_exclusion() {
    use tess_proto::types::{PartMask, node_part_mask, route_key};

    const KEYS: [TokenKey; 3] = [
        TokenKey::InodeObj { ino: 80 },
        TokenKey::Range { ino: 80 },
        TokenKey::Range { ino: 512 },
    ];
    const POOLS: [&[NodeId]; 5] = [&[1, 2, 3], &[1, 2], &[2, 3], &[1, 3], &[2]];

    #[derive(Clone, Copy)]
    enum STh {
        Idle,
        Acquiring,
        Holding {
            key: TokenKey,
            mode: Mode,
            r: Range64,
            left: u32,
        },
    }

    enum SEv {
        ToServer {
            srv: NodeId,
            from: NodeId,
            op: u64,
            a: TokAcquire,
            repliers: Vec<NodeId>,
        },
        AcqReply {
            node: NodeId,
            op: u64,
            status: TessErr,
            g: Option<TokGrant>,
        },
        Revoke {
            to: NodeId,
            from: NodeId,
            op: u64,
            idx: usize,
            rv: TokRevoke,
        },
        RevokeEnd {
            to: NodeId,
            from: NodeId,
            op: u64,
            idx: usize,
            rv: TokRevoke,
            keep: Mode,
        },
        RevokeReply {
            node: NodeId,
            op: u64,
            idx: usize,
            rep: TokRevokeReply,
        },
        Install {
            node: NodeId,
            th: usize,
            key: TokenKey,
            mode: Mode,
            range: Range64,
            seq: u64,
        },
    }

    for seed in 1..400u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut epoch = 1u64;
        let mut pool_idx = 0usize;
        let mut fsm: NodeId = 1;
        let members = [1u32, 2, 3];
        let mut servers: BTreeMap<NodeId, TokServer> =
            (1..=3).map(|n| (n, TokServer::new())).collect();
        let mut clients: BTreeMap<NodeId, TokClient> =
            (1..=3).map(|n| (n, TokClient::new())).collect();
        let mut fs_mode: BTreeMap<NodeId, Mode> = (1..=3).map(|n| (n, Mode::Nl)).collect();
        let mut inflight: BTreeMap<NodeId, u32> = (1..=3).map(|n| (n, 0)).collect();
        let mut threads: BTreeMap<NodeId, Vec<STh>> =
            (1..=3).map(|n| (n, vec![STh::Idle; 3])).collect();
        let mut ops: BTreeMap<NodeId, BTreeMap<u64, (usize, TokenKey, Acquire)>> =
            (1..=3).map(|n| (n, BTreeMap::new())).collect();
        let mut evs: Vec<SEv> = Vec::new();
        let mut next_op = 1u64;

        let rebalance = |servers: &mut BTreeMap<NodeId, TokServer>,
                         clients: &mut BTreeMap<NodeId, TokClient>,
                         fsm: NodeId,
                         mgrs: &[NodeId],
                         epoch: u64| {
            for s in 1..=3u32 {
                let mask: PartMask = node_part_mask(&FS, fsm, mgrs, s);
                let gained = servers
                    .get_mut(&s)
                    .unwrap()
                    .update_parts(FS, mask, epoch, &members);
                if !gained.is_empty() {
                    let min_seq = tess_core::tok::epoch_seq_floor(epoch);
                    for c_id in 1..=3u32 {
                        let mut cur = 0u64;
                        loop {
                            let (page, next) = clients
                                .get_mut(&c_id)
                                .unwrap()
                                .report_page_for(s, gained, min_seq, cur);
                            match next {
                                Some(nc) => {
                                    servers.get_mut(&s).unwrap().report_part(FS, c_id, &page);
                                    cur = nc;
                                }
                                None => {
                                    servers.get_mut(&s).unwrap().report(FS, c_id, &page);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        };

        rebalance(&mut servers, &mut clients, fsm, POOLS[pool_idx], epoch);

        let push_step = |node: NodeId,
                         op: u64,
                         step: Step,
                         ops: &mut BTreeMap<NodeId, BTreeMap<u64, (usize, TokenKey, Acquire)>>,
                         inflight: &mut BTreeMap<NodeId, u32>,
                         threads: &mut BTreeMap<NodeId, Vec<STh>>,
                         evs: &mut Vec<SEv>| {
            match step {
                Step::Send(rpcs) => {
                    for (idx, r) in rpcs.into_iter().enumerate() {
                        match r.body {
                            Body::TokAcquire(a) => evs.push(SEv::ToServer {
                                srv: r.dst,
                                from: node,
                                op,
                                a,
                                repliers: r.repliers,
                            }),
                            Body::TokRevoke(rv) => evs.push(SEv::Revoke {
                                to: r.dst,
                                from: node,
                                op,
                                idx,
                                rv,
                            }),
                            other => panic!("{other:?}"),
                        }
                    }
                }
                Step::Granted { mode, seq, range } => {
                    let (th, key, _) = ops.get_mut(&node).unwrap().remove(&op).unwrap();
                    evs.push(SEv::Install {
                        node,
                        th,
                        key,
                        mode,
                        range,
                        seq,
                    });
                }
                Step::Ship(h) => panic!("unexpected ship {h}"),
                Step::Failed(_) => {
                    let (th, _, _) = ops.get_mut(&node).unwrap().remove(&op).unwrap();
                    *inflight.get_mut(&node).unwrap() -= 1;
                    threads.get_mut(&node).unwrap()[th] = STh::Idle;
                }
            }
        };

        for step_no in 0..2500usize {
            if step_no > 0 && step_no % 250 == 0 {
                epoch += 1;
                pool_idx = rng.below(POOLS.len());
                fsm = (1 + rng.below(3)) as u32;
                rebalance(&mut servers, &mut clients, fsm, POOLS[pool_idx], epoch);
            }

            if !evs.is_empty() && rng.below(3) != 0 {
                let ev = evs.swap_remove(rng.below(evs.len()));
                match ev {
                    SEv::ToServer {
                        srv,
                        from,
                        op,
                        a,
                        repliers,
                    } => {
                        let g = servers.get_mut(&srv).unwrap().acquire_from(
                            FS,
                            from,
                            &a,
                            Some(repliers.as_slice()),
                        );
                        evs.push(SEv::AcqReply {
                            node: from,
                            op,
                            status: TessErr::Ok,
                            g: Some(g),
                        });
                    }
                    SEv::AcqReply {
                        node,
                        op,
                        status,
                        g,
                    } => {
                        let next = ops
                            .get_mut(&node)
                            .unwrap()
                            .get_mut(&op)
                            .and_then(|(_, _, a)| a.reply(0, status, g.map(Body::TokAcquireReply)));
                        if let Some(s) = next {
                            push_step(node, op, s, &mut ops, &mut inflight, &mut threads, &mut evs);
                        }
                    }
                    SEv::Revoke {
                        to,
                        from,
                        op,
                        idx,
                        rv,
                    } => {
                        let force = rng.below(4) == 0;
                        let c = clients.get_mut(&to).unwrap();
                        match c.begin_revoke_range_at(&rv.key, rv.range, force, 0) {
                            Revoke::Wait => evs.push(SEv::Revoke {
                                to,
                                from,
                                op,
                                idx,
                                rv,
                            }),
                            Revoke::Proceed { held } => {
                                let keep = if (held as u8) < (rv.want_mode as u8) {
                                    held
                                } else {
                                    rv.want_mode
                                };
                                if held == Mode::Nl && !rv.key.is_range() {
                                    let idle = inflight[&to] == 0;
                                    *fs_mode.get_mut(&to).unwrap() = keep;
                                    let rep = clients
                                        .get_mut(&to)
                                        .unwrap()
                                        .end_revoke_idle(rv.ticket, rv.key, keep, idle);
                                    evs.push(SEv::RevokeReply {
                                        node: from,
                                        op,
                                        idx,
                                        rep,
                                    });
                                } else {
                                    evs.push(SEv::RevokeEnd {
                                        to,
                                        from,
                                        op,
                                        idx,
                                        rv,
                                        keep,
                                    });
                                }
                            }
                        }
                    }
                    SEv::RevokeEnd {
                        to,
                        from,
                        op,
                        idx,
                        rv,
                        keep,
                    } => {
                        let idle = inflight[&to] == 0;
                        let c = clients.get_mut(&to).unwrap();
                        let rep = if rv.key.is_range() {
                            let mut r = c.end_revoke_range(rv.ticket, rv.key, keep, rv.range);
                            if idle && r.seq == 0 && keep == Mode::Nl {
                                r.seq = NOTHING_HELD;
                            }
                            c.answered(rv.key, rv.ticket);
                            r
                        } else {
                            *fs_mode.get_mut(&to).unwrap() = keep;
                            c.end_revoke_idle(rv.ticket, rv.key, keep, idle)
                        };
                        evs.push(SEv::RevokeReply {
                            node: from,
                            op,
                            idx,
                            rep,
                        });
                    }
                    SEv::RevokeReply { node, op, idx, rep } => {
                        let next =
                            ops.get_mut(&node)
                                .unwrap()
                                .get_mut(&op)
                                .and_then(|(_, _, a)| {
                                    a.reply(idx, TessErr::Ok, Some(Body::TokRevokeReply(rep)))
                                });
                        if let Some(s) = next {
                            push_step(node, op, s, &mut ops, &mut inflight, &mut threads, &mut evs);
                        }
                    }
                    SEv::Install {
                        node,
                        th,
                        key,
                        mode,
                        range,
                        seq,
                    } => {
                        let c = clients.get_mut(&node).unwrap();
                        c.granted_range_at(key, mode, range, seq, 0);
                        if !key.is_range() {
                            *fs_mode.get_mut(&node).unwrap() = c.mode(&key);
                        }
                        *inflight.get_mut(&node).unwrap() -= 1;
                        threads.get_mut(&node).unwrap()[th] = STh::Idle;
                    }
                }
            } else {
                let node = (1 + rng.below(3)) as u32;
                let th = rng.below(3);
                let cur = threads[&node][th];
                match cur {
                    STh::Acquiring => {}
                    STh::Holding { key, mode, r, left } => {
                        if left <= 1 {
                            let c = clients.get_mut(&node).unwrap();
                            if key.is_range() {
                                c.unpin_range(&key, mode, r);
                            } else {
                                c.unpin_mode(&key, mode);
                            }
                            threads.get_mut(&node).unwrap()[th] = STh::Idle;
                        } else {
                            threads.get_mut(&node).unwrap()[th] = STh::Holding {
                                key,
                                mode,
                                r,
                                left: left - 1,
                            };
                        }
                    }
                    STh::Idle => {
                        let key = KEYS[rng.below(KEYS.len())];
                        let mode = if rng.below(2) == 0 {
                            Mode::Ro
                        } else {
                            Mode::Xw
                        };
                        let want = if key.is_range() {
                            let start = rng.below(4) as u64 * 4096;
                            let end = match rng.below(3) {
                                0 => u64::MAX,
                                n => start + n as u64 * 4096,
                            };
                            Range64 { start, end }
                        } else {
                            Range64::FULL
                        };
                        let left = 1 + rng.below(4) as u32;
                        let c = clients.get_mut(&node).unwrap();
                        let pin = if key.is_range() {
                            c.pin_range(&key, mode, want)
                        } else {
                            c.pin(&key, mode)
                        };
                        match pin {
                            Pin::Pinned => {
                                threads.get_mut(&node).unwrap()[th] = STh::Holding {
                                    key,
                                    mode,
                                    r: want,
                                    left,
                                };
                            }
                            Pin::Revoking => {}
                            Pin::Acquire => {
                                *inflight.get_mut(&node).unwrap() += 1;
                                threads.get_mut(&node).unwrap()[th] = STh::Acquiring;
                                let op = next_op;
                                next_op += 1;
                                let srv = route_key(&FS, fsm, POOLS[pool_idx], &key);
                                let mut a = Acquire::new(
                                    key,
                                    mode,
                                    srv,
                                    node,
                                    Epochs {
                                        mem: epoch,
                                        role: 0,
                                    },
                                    op,
                                );
                                if key.is_range() {
                                    a = a.with_range(
                                        want,
                                        Range64 {
                                            start: want.start,
                                            end: u64::MAX,
                                        },
                                    );
                                }
                                let s = a.start();
                                ops.get_mut(&node).unwrap().insert(op, (th, key, a));
                                push_step(
                                    node,
                                    op,
                                    s,
                                    &mut ops,
                                    &mut inflight,
                                    &mut threads,
                                    &mut evs,
                                );
                            }
                        }
                    }
                }
            }

            // Safety invariant: no two nodes hold conflicting modes on any key/byte.
            for key in KEYS {
                let held: Vec<(NodeId, Vec<(Range64, Mode)>)> = (1..=3u32)
                    .map(|n| {
                        let c = &clients[&n];
                        let segs = if key.is_range() {
                            c.ranges(&key)
                        } else {
                            let m = c.mode(&key);
                            let fm = fs_mode[&n];
                            vec![(Range64::FULL, if (fm as u8) > (m as u8) { fm } else { m })]
                        };
                        (n, segs)
                    })
                    .collect();
                for (i, (a, sa)) in held.iter().enumerate() {
                    for (b, sb) in &held[i + 1..] {
                        for (ra, ma) in sa {
                            for (rb, mb) in sb {
                                assert!(
                                    !overlaps(*ra, *rb) || compatible(*ma, *mb),
                                    "seed {seed} step {step_no} key {key:?}: n{a} {ra:?} {ma:?} vs n{b} {rb:?} {mb:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
