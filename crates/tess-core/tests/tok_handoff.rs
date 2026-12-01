//! C2: Multi-scale, multi-latency token handoff regression tests (§9.3, §9.5).
//!
//! Runs `TokServer` + `TokClient` with `TimingPolicy::DEFAULT` over a
//! discrete-event simulated network across 3, 8, and 16 nodes at 0.1 ms, 1 ms,
//! and 5 ms one-way latency for both shared-directory (`InodeObj`) and
//! shared-file (`Range`) contention workloads, asserting upper bounds on
//! handoffs per 1,000 operations and cross-node rate disparity.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use tess_core::timing::TimingPolicy;
use tess_core::tok::{Acquire, NOTHING_HELD, Pin, Revoke, Step, TokClient, TokServer};
use tess_proto::catalog::Body;
use tess_proto::msg::{TokAcquire, TokGrant, TokRevoke, TokRevokeReply};
use tess_proto::types::{Epochs, Mode, NodeId, Range64, TessErr, TokenKey};

const FS: [u8; 16] = [0xc2; 16];
const SERVER: NodeId = 1;

#[derive(Debug, Clone, Eq, PartialEq)]
enum EventKind {
    StartOp {
        node: NodeId,
    },
    FinishOp {
        node: NodeId,
        mode: Mode,
        range: Range64,
    },
    AcquireReq {
        from: NodeId,
        op: u64,
        a: TokAcquire,
        repliers: Vec<NodeId>,
    },
    AcquireResp {
        node: NodeId,
        op: u64,
        g: TokGrant,
    },
    RevokeReq {
        to: NodeId,
        from: NodeId,
        op: u64,
        idx: usize,
        rv: TokRevoke,
        started_us: u64,
    },
    RevokeEnd {
        to: NodeId,
        from: NodeId,
        op: u64,
        idx: usize,
        rv: TokRevoke,
        keep: Mode,
    },
    RevokeResp {
        node: NodeId,
        op: u64,
        idx: usize,
        rep: Result<TokRevokeReply, TessErr>,
    },
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct TimedEvent {
    at_us: u64,
    seq: u64,
    kind: EventKind,
}

impl Ord for TimedEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.at_us.cmp(&other.at_us).then(self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for TimedEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct WaitingRevoke {
    from: NodeId,
    op: u64,
    idx: usize,
    rv: TokRevoke,
    started_us: u64,
}

struct NodeState {
    c: TokClient,
    ops: BTreeMap<u64, Acquire>,
    ops_done: u64,
    busy: bool,
    acquiring: bool,
    inflight: u32,
    wait_revokes: Vec<WaitingRevoke>,
}

struct HandoffResult {
    total_ops: u64,
    handoffs: u64,
    min_ops: u64,
    max_ops: u64,
}

fn push_ev(
    q: &mut BinaryHeap<Reverse<TimedEvent>>,
    next_seq: &mut u64,
    at_us: u64,
    kind: EventKind,
) {
    let seq = *next_seq;
    *next_seq += 1;
    q.push(Reverse(TimedEvent { at_us, seq, kind }));
}

#[allow(clippy::too_many_arguments)]
fn dispatch_step(
    key: TokenKey,
    node: NodeId,
    op: u64,
    step: Step,
    now_us: u64,
    one_way_us: u64,
    nodes: &mut BTreeMap<NodeId, NodeState>,
    q: &mut BinaryHeap<Reverse<TimedEvent>>,
    next_seq: &mut u64,
    handoffs: &mut u64,
) {
    let now_ms = now_us / 1000;
    match step {
        Step::Send(rpcs) => {
            for (idx, r) in rpcs.into_iter().enumerate() {
                let lat = if r.dst == node { 0 } else { one_way_us };
                match r.body {
                    Body::TokAcquire(a) => push_ev(
                        q,
                        next_seq,
                        now_us + lat,
                        EventKind::AcquireReq {
                            from: node,
                            op,
                            a,
                            repliers: r.repliers,
                        },
                    ),
                    Body::TokRevoke(rv) => push_ev(
                        q,
                        next_seq,
                        now_us + lat,
                        EventKind::RevokeReq {
                            to: r.dst,
                            from: node,
                            op,
                            idx,
                            rv,
                            started_us: now_us + lat,
                        },
                    ),
                    other => panic!("unexpected rpc body: {other:?}"),
                }
            }
        }
        Step::Granted { mode, seq, range } => {
            let n = nodes.get_mut(&node).unwrap();
            n.ops.remove(&op);
            n.inflight -= 1;
            n.acquiring = false;
            n.c.granted_range_at(key, mode, range, seq, now_ms);
            *handoffs += 1;
            push_ev(q, next_seq, now_us, EventKind::StartOp { node });
        }
        Step::Ship(h) => panic!("unexpected ship to {h}"),
        Step::Failed(e) => {
            // Transient Recovering / Busy retries after backoff.
            let n = nodes.get_mut(&node).unwrap();
            n.ops.remove(&op);
            n.inflight -= 1;
            n.acquiring = false;
            let backoff = match e {
                // Match kernel retry backoff (TimingPolicy::retry_step_ms with jitter).
                TessErr::Recovering | TessErr::Busy => {
                    let step_us = u64::from(TimingPolicy::DEFAULT.retry_step_ms) * 1000;
                    (step_us / 4) + ((node as u64 * 7919 + now_us) % step_us)
                }
                other => panic!("acquire failed unexpectedly: {other:?}"),
            };
            push_ev(q, next_seq, now_us + backoff, EventKind::StartOp { node });
        }
    }
}

fn run_handoff_sim(
    key: TokenKey,
    n_nodes: u32,
    one_way_us: u64,
    op_cost_us: u64,
    commit_cost_us: u64,
    duration_us: u64,
) -> HandoffResult {
    let tp = TimingPolicy::DEFAULT;
    let mut ts = TokServer::new();
    let mut nodes: BTreeMap<NodeId, NodeState> = BTreeMap::new();
    let mut q: BinaryHeap<Reverse<TimedEvent>> = BinaryHeap::new();
    let mut next_seq = 1u64;
    let mut next_op = 1u64;
    let mut handoffs = 0u64;

    for n in 1..=n_nodes {
        nodes.insert(
            n,
            NodeState {
                c: TokClient::new(),
                ops: BTreeMap::new(),
                ops_done: 0,
                busy: false,
                acquiring: false,
                inflight: 0,
                wait_revokes: Vec::new(),
            },
        );
        push_ev(
            &mut q,
            &mut next_seq,
            u64::from(n) * 100,
            EventKind::StartOp { node: n },
        );
    }

    while let Some(Reverse(ev)) = q.pop() {
        if ev.at_us > duration_us {
            break;
        }
        let now_ms = ev.at_us / 1000;
        match ev.kind {
            EventKind::StartOp { node } => {
                let st = nodes.get_mut(&node).unwrap();
                if st.busy || st.acquiring {
                    continue;
                }
                let pin = if key.is_range() {
                    st.c.pin_range(&key, Mode::Xw, Range64::FULL)
                } else {
                    st.c.pin(&key, Mode::Xw)
                };
                match pin {
                    Pin::Pinned => {
                        st.busy = true;
                        push_ev(
                            &mut q,
                            &mut next_seq,
                            ev.at_us + op_cost_us,
                            EventKind::FinishOp {
                                node,
                                mode: Mode::Xw,
                                range: Range64::FULL,
                            },
                        );
                    }
                    Pin::Revoking => {
                        push_ev(
                            &mut q,
                            &mut next_seq,
                            ev.at_us + u64::from(tp.revoke_wait_ms) * 1000,
                            EventKind::StartOp { node },
                        );
                    }
                    Pin::Acquire => {
                        st.acquiring = true;
                        st.inflight += 1;
                        let op = next_op;
                        next_op += 1;
                        let mut a = Acquire::new(
                            key,
                            Mode::Xw,
                            SERVER,
                            node,
                            Epochs { mem: 1, role: 0 },
                            op,
                        );
                        if key.is_range() {
                            a = a.with_range(Range64::FULL, Range64::FULL);
                        }
                        let step = a.start();
                        st.ops.insert(op, a);
                        dispatch_step(
                            key,
                            node,
                            op,
                            step,
                            ev.at_us,
                            one_way_us,
                            &mut nodes,
                            &mut q,
                            &mut next_seq,
                            &mut handoffs,
                        );
                    }
                }
            }
            EventKind::FinishOp { node, mode, range } => {
                let st = nodes.get_mut(&node).unwrap();
                if key.is_range() {
                    st.c.unpin_range(&key, mode, range);
                } else {
                    st.c.unpin_mode(&key, mode);
                }
                st.busy = false;
                st.ops_done += 1;
                // Wake any revoke waiting for pins to drop (matches kernel tok_wake_b).
                for wr in core::mem::take(&mut st.wait_revokes) {
                    push_ev(
                        &mut q,
                        &mut next_seq,
                        ev.at_us,
                        EventKind::RevokeReq {
                            to: node,
                            from: wr.from,
                            op: wr.op,
                            idx: wr.idx,
                            rv: wr.rv,
                            started_us: wr.started_us,
                        },
                    );
                }
                push_ev(
                    &mut q,
                    &mut next_seq,
                    ev.at_us + 50,
                    EventKind::StartOp { node },
                );
            }
            EventKind::AcquireReq {
                from,
                op,
                a,
                repliers,
            } => {
                let g = ts.acquire_from(FS, from, &a, Some(repliers.as_slice()));
                let lat = if from == SERVER { 0 } else { one_way_us };
                push_ev(
                    &mut q,
                    &mut next_seq,
                    ev.at_us + lat,
                    EventKind::AcquireResp { node: from, op, g },
                );
            }
            EventKind::AcquireResp { node, op, g } => {
                let step = {
                    let st = nodes.get_mut(&node).unwrap();
                    st.ops
                        .get_mut(&op)
                        .and_then(|a| a.reply(0, TessErr::Ok, Some(Body::TokAcquireReply(g))))
                };
                if let Some(s) = step {
                    dispatch_step(
                        key,
                        node,
                        op,
                        s,
                        ev.at_us,
                        one_way_us,
                        &mut nodes,
                        &mut q,
                        &mut next_seq,
                        &mut handoffs,
                    );
                }
            }
            EventKind::RevokeReq {
                to,
                from,
                op,
                idx,
                rv,
                started_us,
            } => {
                let force =
                    ev.at_us.saturating_sub(started_us) >= u64::from(tp.revoke_grace_ms) * 1000;
                let st = nodes.get_mut(&to).unwrap();
                match st.c.begin_revoke_range_at(&rv.key, rv.range, force, now_ms) {
                    Revoke::Wait => {
                        if st.busy {
                            // Wait for active op to unpin (immediate wakeup).
                            st.wait_revokes.push(WaitingRevoke {
                                from,
                                op,
                                idx,
                                rv,
                                started_us,
                            });
                        } else {
                            // Unpinned during HOLD_MS: re-check after revoke_wait_ms.
                            push_ev(
                                &mut q,
                                &mut next_seq,
                                ev.at_us + u64::from(tp.revoke_wait_ms) * 1000,
                                EventKind::RevokeReq {
                                    to,
                                    from,
                                    op,
                                    idx,
                                    rv,
                                    started_us,
                                },
                            );
                        }
                    }
                    Revoke::Proceed { held } => {
                        let keep = if (held as u8) < (rv.want_mode as u8) {
                            held
                        } else {
                            rv.want_mode
                        };
                        let cost = if held == Mode::Nl { 0 } else { commit_cost_us };
                        push_ev(
                            &mut q,
                            &mut next_seq,
                            ev.at_us + cost,
                            EventKind::RevokeEnd {
                                to,
                                from,
                                op,
                                idx,
                                rv,
                                keep,
                            },
                        );
                    }
                }
            }
            EventKind::RevokeEnd {
                to,
                from,
                op,
                idx,
                rv,
                keep,
            } => {
                let st = nodes.get_mut(&to).unwrap();
                let idle = st.inflight == 0;
                let rep = if rv.key.is_range() {
                    let mut r = st.c.end_revoke_range(rv.ticket, rv.key, keep, rv.range);
                    if idle && r.seq == 0 && keep == Mode::Nl {
                        r.seq = NOTHING_HELD;
                    }
                    st.c.answered(rv.key, rv.ticket);
                    r
                } else {
                    st.c.end_revoke_idle(rv.ticket, rv.key, keep, idle)
                };
                let lat = if to == from { 0 } else { one_way_us };
                push_ev(
                    &mut q,
                    &mut next_seq,
                    ev.at_us + lat,
                    EventKind::RevokeResp {
                        node: from,
                        op,
                        idx,
                        rep: Ok(rep),
                    },
                );
            }
            EventKind::RevokeResp { node, op, idx, rep } => {
                let step = {
                    let st = nodes.get_mut(&node).unwrap();
                    st.ops.get_mut(&op).and_then(|a| match rep {
                        Ok(r) => a.reply(idx, TessErr::Ok, Some(Body::TokRevokeReply(r))),
                        Err(e) => a.reply(idx, e, None),
                    })
                };
                if let Some(s) = step {
                    dispatch_step(
                        key,
                        node,
                        op,
                        s,
                        ev.at_us,
                        one_way_us,
                        &mut nodes,
                        &mut q,
                        &mut next_seq,
                        &mut handoffs,
                    );
                }
            }
        }
    }

    let counts: Vec<u64> = nodes.values().map(|n| n.ops_done).collect();
    let total_ops: u64 = counts.iter().sum();
    let min_ops = *counts.iter().min().unwrap();
    let max_ops = *counts.iter().max().unwrap();
    HandoffResult {
        total_ops,
        handoffs,
        min_ops,
        max_ops,
    }
}

#[test]
fn token_handoff_matrix_3_8_16_nodes_and_01_1_5ms_latencies() {
    let scales = [3u32, 8, 16];
    let latencies_us = [100u64, 1_000, 5_000]; // 0.1 ms, 1 ms, 5 ms

    for &n_nodes in &scales {
        for &lat_us in &latencies_us {
            // Scale simulated window with node count so 16-node runs complete many rounds.
            let duration_us = u64::from(n_nodes) * 2_000_000;

            // 1. Shared directory (InodeObj contention): 1 ms op, 5 ms commit on handoff.
            let dir_res = run_handoff_sim(
                TokenKey::InodeObj { ino: 1000 },
                n_nodes,
                lat_us,
                1_000,
                5_000,
                duration_us,
            );
            assert!(
                dir_res.total_ops > 0 && dir_res.min_ops > 0,
                "dir n={n_nodes} lat={lat_us}us starved: min={} max={}",
                dir_res.min_ops,
                dir_res.max_ops
            );
            let dir_handoffs_per_1k = dir_res.handoffs * 1000 / dir_res.total_ops;
            assert!(
                dir_handoffs_per_1k <= 45,
                "dir n={n_nodes} lat={lat_us}us excessive handoffs/1k={dir_handoffs_per_1k} (handoffs={}, ops={})",
                dir_res.handoffs,
                dir_res.total_ops
            );
            // At 5 ms one-way latency, co-located node 1 has 0 RTT vs 10 ms remote RTT.
            let max_spread_x10 = if lat_us >= 5_000 { 60 } else { 40 };
            assert!(
                dir_res.max_ops * 10 <= dir_res.min_ops * max_spread_x10,
                "dir n={n_nodes} lat={lat_us}us unfair rate spread: min={} max={}",
                dir_res.min_ops,
                dir_res.max_ops
            );

            // 2. Shared file (Range contention): 2 ms write, 5 ms flush on handoff.
            let file_res = run_handoff_sim(
                TokenKey::Range { ino: 2000 },
                n_nodes,
                lat_us,
                2_000,
                5_000,
                duration_us,
            );
            assert!(
                file_res.total_ops > 0 && file_res.min_ops > 0,
                "file n={n_nodes} lat={lat_us}us starved: min={} max={}",
                file_res.min_ops,
                file_res.max_ops
            );
            let file_handoffs_per_1k = file_res.handoffs * 1000 / file_res.total_ops;
            assert!(
                file_handoffs_per_1k <= 85,
                "file n={n_nodes} lat={lat_us}us excessive handoffs/1k={file_handoffs_per_1k} (handoffs={}, ops={})",
                file_res.handoffs,
                file_res.total_ops
            );
            assert!(
                file_res.max_ops * 10 <= file_res.min_ops * max_spread_x10,
                "file n={n_nodes} lat={lat_us}us unfair rate spread: min={} max={}",
                file_res.min_ops,
                file_res.max_ops
            );
        }
    }
}
