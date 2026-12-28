//! A withdrawn mount and its file system manager (§15.5), and managers that
//! fail while they learn whom to recover (§15.2), message by message. What a
//! run needs to go wrong comes from `specs/quint/recovery.qnt`.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, VecDeque};

use tess_core::net::{Action, ConnId, Node};
use tess_core::svc::{FsRole, Out, Services};
use tess_core::tok::TokClient;
use tess_proto::catalog::Op;
use tess_proto::ctl::{Endpoint, Member, Membership};
use tess_proto::frame::{self, Kind, Parsed, RpcHeader};
use tess_proto::types::{Mode, NodeId, TessErr, TokenKey, route_ino};
use tess_proto::wire::Wire;

const FS: [u8; 16] = [7; 16];
/// Every mount holds it; the file system manager grants it.
const MOUNT: TokenKey = TokenKey::FsGlobal { what: 1 };
const KEY: TokenKey = TokenKey::InodeObj { ino: 68 };

type Frame = (usize, ConnId, Vec<u8>);

/// Nodes 1 to 3; node 3 mounts the file system.
struct Net {
    nodes: Vec<Services>,
    toks: Vec<TokClient>,
    links: BTreeMap<(usize, ConnId), (usize, ConnId)>,
    wire: VecDeque<Frame>,
    /// Requests of this kind wait in `held`.
    hold: Option<Op>,
    held: Vec<Frame>,
    /// Report questions to answer later: node, from, id.
    asked: Vec<(NodeId, NodeId, u64)>,
    /// These nodes leave them there.
    silent: Vec<NodeId>,
    /// The journal of node 3 is another node's to replay.
    idle: bool,
    /// Replays asked for: by node, of node, without a fence.
    recover: Vec<(NodeId, NodeId, bool)>,
    done: Option<(TessErr, Mode, u64)>,
    now: u64,
}

fn header(b: &[u8]) -> RpcHeader {
    match frame::parse(b) {
        Ok(Parsed::Frame { frame, .. }) => frame.header,
        r => panic!("{r:?}"),
    }
}

impl Net {
    /// Node 1 is the file system manager, `mgr` serves the key.
    fn new(mgr: NodeId) -> Self {
        let mut n = Self {
            nodes: (1..=3u8)
                .map(|i| Services::new(Node::new([i; 16])))
                .collect(),
            toks: (0..3).map(|_| TokClient::new()).collect(),
            links: BTreeMap::new(),
            wire: VecDeque::new(),
            hold: None,
            held: Vec::new(),
            asked: Vec::new(),
            silent: Vec::new(),
            idle: false,
            recover: Vec::new(),
            done: None,
            now: 1,
        };
        for i in 1..=3 {
            n.install(i, 1, 1, mgr, [0; 3]);
        }
        n.settle();
        assert_eq!(n.acquire(3, MOUNT, Mode::Ro), TessErr::Ok);
        n
    }

    fn node(&mut self, n: NodeId) -> &mut Services {
        &mut self.nodes[n as usize - 1]
    }

    /// Node `n` installs view `e`: its file system manager, the manager of the
    /// key, and the incarnations.
    fn install(&mut self, n: NodeId, e: u64, fsm: NodeId, mgr: NodeId, inc: [u32; 3]) {
        self.install_with(n, e, fsm, vec![mgr], inc);
    }

    fn install_with(
        &mut self,
        n: NodeId,
        e: u64,
        fsm: NodeId,
        managers: Vec<NodeId>,
        inc: [u32; 3],
    ) {
        let role = FsRole {
            fs_id: FS,
            token_server: fsm,
            managers,
            slot_nodes: vec![3],
            epoch: e,
        };
        let v = Membership {
            auth_key: [0; 32],
            node_privkey: [0; 32],
            ping_ms: 0,
            peer_timeout_ms: 0,
            cluster_id: [7; 16],
            epoch: e,
            local: n,
            members: (1..=3)
                .map(|m| Member {
                    node: m,
                    tcp: Endpoint::v4([10, 0, 0, m as u8], 1191),
                    extra_tcp: Vec::new(),
                    incarnation: inc[m as usize - 1],
                    pubkey: [0; 32],
                    boot: 0,
                })
                .collect(),
        };
        let now = self.now;
        let s = self.node(n);
        s.update_roles(std::slice::from_ref(&role), &[]);
        let before = s.node().members();
        s.set_membership(v, now).unwrap();
        let after = s.node().members();
        let gone: Vec<NodeId> = before
            .iter()
            .filter(|b| !after.contains(b))
            .map(|b| b.0)
            .collect();
        s.update_roles(std::slice::from_ref(&role), &gone);
        self.pump();
    }

    /// Node `n` stops, and starts anew.
    fn restart(&mut self, n: NodeId, boot: u8) {
        let i = n as usize - 1;
        for (_, c) in self
            .links
            .keys()
            .filter(|k| k.0 == i)
            .copied()
            .collect::<Vec<_>>()
        {
            self.cut(i, c);
        }
        self.held.retain(|h| h.0 != i);
        self.asked.retain(|a| a.0 != n && a.1 != n);
        self.nodes[i] = Services::new(Node::new([boot; 16]));
        self.toks[i] = TokClient::new();
    }

    fn cut(&mut self, i: usize, c: ConnId) {
        if let Some((j, d)) = self.links.remove(&(i, c)) {
            self.links.remove(&(j, d));
            let now = self.now;
            self.nodes[j].node_mut().on_closed(d, now);
        }
    }

    fn apply(&mut self, i: usize, a: Action) {
        let now = self.now;
        match a {
            Action::Connect { conn, endpoint } => {
                let j = usize::from(endpoint.ipv4()[3]) - 1;
                if self.nodes[j].node().epoch() == 0 {
                    self.nodes[i].node_mut().on_closed(conn, now);
                    return;
                }
                let acc = self.nodes[j].node_mut().on_accepted(now);
                self.links.insert((i, conn), (j, acc));
                self.links.insert((j, acc), (i, conn));
                self.nodes[i].node_mut().on_connected(conn, now);
            }
            Action::Send { conn, bytes } => {
                if let Some(&(j, c)) = self.links.get(&(i, conn)) {
                    let h = header(&bytes);
                    let waits = h.kind == Kind::Request
                        && self.hold.is_some_and(|op| (h.service, h.op) == op.code());
                    if waits {
                        self.held.push((j, c, bytes));
                    } else {
                        self.wire.push_back((j, c, bytes));
                    }
                }
            }
            Action::Close { conn } => self.cut(i, conn),
            Action::Event(_) | Action::SelfFence { .. } => {}
            a => panic!("{a:?}"),
        }
    }

    fn pump(&mut self) {
        loop {
            let mut idle = true;
            for i in 0..3 {
                while let Some(o) = self.nodes[i].pop() {
                    idle = false;
                    self.embed(i, o);
                }
            }
            if let Some((i, c, b)) = self.wire.pop_front() {
                idle = false;
                let now = self.now;
                self.nodes[i].node_mut().on_recv(c, &b, now);
            }
            if idle {
                return;
            }
        }
    }

    fn embed(&mut self, i: usize, o: Out) {
        let n = i as NodeId + 1;
        match o {
            Out::Net(a) => self.apply(i, a),
            Out::Report { from, xid, .. } => {
                self.asked.push((n, from, xid));
                if !self.silent.contains(&n) {
                    self.report(n, from);
                }
            }
            Out::Recover { node, rebooted, .. } => self.recover.push((n, node, rebooted)),
            Out::Revoke {
                from,
                xid,
                key,
                want_mode,
                ticket,
                ..
            } => {
                let t = &mut self.toks[i];
                let _ = t.begin_revoke(&key, true);
                let r = t.end_revoke_idle(ticket, key, want_mode, true);
                self.nodes[i].tok_revoke_reply(from, xid, &r.to_vec().unwrap());
            }
            Out::TokDone {
                status, mode, seq, ..
            } => self.done = Some((status, mode, seq)),
            o => panic!("{o:?}"),
        }
    }

    /// Node `n` answers what node `to` asked.
    fn report(&mut self, n: NodeId, to: NodeId) {
        let i = n as usize - 1;
        let now: Vec<_> = self
            .asked
            .extract_if(.., |a| (a.0, a.1) == (n, to))
            .collect();
        for (_, from, xid) in now {
            let s = &mut self.nodes[i];
            let (mask, min_seq) = s.take_report_mask(from, xid);
            let (page, next) = self.toks[i].report_page_for(from, mask, min_seq, 0);
            let idle = n != 3 || self.idle;
            let unreplayed = self.toks[i].holds_none() && idle;
            s.tok_report_reply(from, xid, page, next, Vec::new(), unreplayed, false);
        }
    }

    /// Time for what was refused or put off to be asked again.
    fn settle(&mut self) {
        for _ in 0..12 {
            self.now += 250_000_000;
            let now = self.now;
            for n in 1..=3 {
                self.node(n).tick(now);
            }
            self.pump();
        }
    }

    fn acquire(&mut self, n: NodeId, key: TokenKey, mode: Mode) -> TessErr {
        self.done = None;
        self.node(n).tok_acquire(9, 0, FS, key, mode);
        self.pump();
        let (status, mode, seq) = self.done.take().unwrap();
        if status == TessErr::Ok {
            self.toks[n as usize - 1].granted(key, mode, seq);
        }
        status
    }

    /// A metadata error on node 3: its mount forgets its tokens.
    fn withdraw(&mut self) {
        self.node(3).withdraw_begin(FS);
        self.toks[2] = TokClient::new();
        self.idle = true;
    }

    /// The held requests arrive.
    fn release(&mut self) {
        self.hold = None;
        self.wire.extend(self.held.drain(..));
        self.pump();
    }

    fn acked(&self) -> bool {
        self.nodes[2].withdraw_acked(&FS)
    }

    fn pending(&self, n: NodeId) -> Vec<NodeId> {
        let st = self.nodes[n as usize - 1].status();
        st.ts.iter().flat_map(|t| t.pending.clone()).collect()
    }
}

/// The file system manager comes to a view in which the key has another
/// manager, and needs no answer of the old one any more. That one still serves
/// the view before, and does not know of the withdraw: node 3, in that view
/// too, must not tell it that it holds nothing.
#[test]
fn an_answer_from_a_view_to_come_is_none() {
    let mut n = Net::new(2);
    assert_eq!(n.acquire(3, KEY, Mode::Xw), TessErr::Ok);
    n.withdraw();
    n.hold = Some(Op::TokFreezeWithdraw);
    n.node(3).tok_withdraw(0, FS);
    n.pump();
    assert!(!n.held.is_empty() && !n.acked());
    n.install(1, 2, 1, 1, [0; 3]);
    assert!(!n.acked(), "node 2 was not asked");
    n.node(2).node_mut().forget_seen_epoch();
    assert_ne!(n.acquire(2, KEY, Mode::Xw), TessErr::Ok);
    // In that view it asks again.
    n.hold = None;
    n.held.clear();
    for m in [2, 3] {
        n.install(m, 2, 1, 1, [0; 3]);
    }
    n.settle();
    assert!(n.acked());
    assert_eq!(n.recover, vec![(1, 3, false)]);
}

/// The same for one from a view that is over: the manager may have lost the
/// role since, and got it back.
#[test]
fn an_answer_to_a_view_before_is_none() {
    let mut n = Net::new(1);
    n.withdraw();
    n.hold = Some(Op::TokWithdraw);
    n.node(3).tok_withdraw(0, FS);
    n.pump();
    n.install(3, 2, 1, 1, [0; 3]);
    // Taken in view 1, the answer arrives in view 2.
    n.node(3).node_mut().forget_seen_epoch();
    n.silent = vec![3];
    n.release();
    assert!(!n.acked());
}

/// A request sent twice is a second withdraw for the manager, if the first one
/// is over when it arrives. The answer to the first does not count then: node 3
/// would take tokens that the second one releases.
#[test]
fn only_the_answer_to_the_last_request_counts() {
    let mut n = Net::new(1);
    n.withdraw();
    n.hold = Some(Op::TokWithdraw);
    n.node(3).tok_withdraw(0, FS);
    n.node(3).tok_withdraw(0, FS);
    n.pump();
    assert_eq!(n.held.len(), 2);
    let first = n.held.remove(0);
    n.wire.push_back(first);
    n.pump();
    assert_eq!(n.recover, vec![(1, 3, false)]);
    assert!(!n.acked(), "the second one is under way");
    n.release();
    assert!(n.acked());
}

/// A withdrawn mount reads on, and asks a manager of which it held nothing: no
/// token is granted before the journal is replayed, as a grant is what tells
/// node 3 that it is, and the next file system manager is not told of the
/// withdraw any more.
#[test]
fn no_manager_grants_before_the_replay() {
    let mut n = Net::new(2);
    n.withdraw();
    n.node(3).tok_withdraw(0, FS);
    n.settle();
    assert!(n.acked());
    assert_eq!(n.recover, vec![(1, 3, false)]);
    assert_eq!(n.acquire(3, KEY, Mode::Ro), TessErr::Recovering);
    n.node(1).recovered(FS, 3);
    n.settle();
    assert_eq!(n.acquire(3, KEY, Mode::Ro), TessErr::Ok);
}

/// A new file system manager asks node 3 while writes that its withdrawn mount
/// had started are under way: told that nothing is held, it would replay the
/// journal beside them.
#[test]
fn a_withdrawn_mount_reports_once_its_writes_ended() {
    let mut n = Net::new(1);
    n.withdraw();
    for m in 1..=3 {
        n.install(m, 2, 2, 1, [0; 3]);
    }
    n.settle();
    assert_eq!(n.pending(2), vec![3]);
    assert!(n.recover.is_empty(), "{:?}", n.recover);
    n.node(3).tok_withdraw(0, FS);
    n.settle();
    assert_eq!(n.recover, vec![(2, 3, false)]);
    assert!(n.acked());
}

/// A withdrawn mount that got a token since knows that its journal was
/// replayed, also when it holds none any more: replayed once more, the tokens
/// it takes meanwhile would be released.
#[test]
fn a_replayed_journal_is_not_replayed_for_the_next_manager() {
    let mut n = Net::new(1);
    n.withdraw();
    n.node(3).tok_withdraw(0, FS);
    n.settle();
    n.node(1).recovered(FS, 3);
    assert_eq!(n.acquire(3, KEY, Mode::Ro), TessErr::Ok);
    assert_eq!(n.acquire(2, KEY, Mode::Xw), TessErr::Ok);
    assert!(n.toks[2].holds_none());
    n.recover.clear();
    for m in 1..=3 {
        n.install(m, 2, 2, 1, [0; 3]);
    }
    n.settle();
    assert!(n.pending(2).is_empty());
    assert!(n.recover.is_empty(), "{:?}", n.recover);
}

/// It has not got one yet, and the manager lost the role and has it again,
/// which node 3 did not see. The journal is replayed once more: until the
/// manager took that, too, node 3 takes no token.
#[test]
fn a_withdraw_is_repeated_to_a_manager_that_forgot_it() {
    let mut n = Net::new(1);
    n.withdraw();
    n.node(3).tok_withdraw(0, FS);
    n.settle();
    n.node(1).recovered(FS, 3);
    assert!(n.acked());
    n.recover.clear();
    n.hold = Some(Op::TokWithdraw);
    n.install(1, 2, 2, 2, [0; 3]);
    for m in 1..=3 {
        n.install(m, 3, 1, 2, [0; 3]);
    }
    n.settle();
    assert_eq!(n.recover, vec![(1, 3, false)]);
    assert!(n.node(3).withdraw_pending(&FS));
    n.release();
    assert!(n.acked());
}

/// The manager of the key has every report but that of the file system manager,
/// which names whom it recovers, as that one restarts. The journal of node 3 is
/// still to be replayed: the next one says so, and has to be asked.
#[test]
fn a_manager_asks_the_next_fsm_if_the_last_one_did_not_report() {
    let mut n = Net::new(1);
    assert_eq!(n.acquire(3, KEY, Mode::Xw), TessErr::Ok);
    n.withdraw();
    n.node(3).tok_withdraw(0, FS);
    n.settle();
    assert!(n.acked());
    n.hold = Some(Op::TokReport);
    for m in 1..=3 {
        n.install(m, 2, 1, 2, [0; 3]);
    }
    // Node 3 answers node 2, node 1 does not.
    n.settle();
    let to3 = n.held.iter().position(|h| h.0 == 2).unwrap();
    let ask = n.held.remove(to3);
    n.wire.push_back(ask);
    n.pump();
    assert_eq!(n.pending(2), vec![1]);
    n.restart(1, 11);
    n.hold = None;
    n.recover.clear();
    for m in 1..=3 {
        n.install(m, 3, 1, 2, [1, 0, 0]);
    }
    n.settle();
    assert_eq!(n.recover, vec![(1, 3, false)]);
    assert_ne!(n.acquire(2, KEY, Mode::Xw), TessErr::Ok, "not replayed");
    n.node(1).recovered(FS, 3);
    n.settle();
    assert_eq!(n.acquire(2, KEY, Mode::Xw), TessErr::Ok);
}

/// The file system manager before may still replay the journal: the new one
/// waits for the fence (§14.4). That node 3 restarts meanwhile, and can write
/// no more, says nothing of the other.
#[test]
fn a_restart_does_not_call_off_the_fence() {
    let mut n = Net::new(1);
    n.restart(3, 13);
    n.idle = true;
    n.hold = Some(Op::TokFreezeWithdraw);
    for m in 1..=3 {
        n.install(m, 2, 2, 1, [0, 0, 1]);
    }
    n.settle();
    assert!(!n.held.is_empty());
    n.restart(3, 23);
    for m in 1..=3 {
        n.install(m, 3, 2, 1, [0, 0, 2]);
    }
    n.settle();
    n.release();
    n.settle();
    assert_eq!(n.recover, vec![(2, 3, false)]);
}

/// A notice that node 3 was recovered comes before the report of its sender,
/// and waits for that. By then node 3 withdrew again: the report says so, and
/// the notice, of the recovery before, is void.
#[test]
fn a_notice_that_waited_for_the_report_is_void() {
    // In view 2 node 3 serves the key, in view 3 node 2; node 1 gets others.
    let to = |ms: &[NodeId], i: u64| route_ino(&FS, 1, ms, i);
    let ino = (1..10_000u64)
        .map(|s| s * 32 + 4)
        .find(|&i| to(&[2, 3], i) == 3 && to(&[1, 2], i) == 2)
        .unwrap();
    let key = TokenKey::InodeObj { ino };
    let mut n = Net::new(1);
    for m in 1..=3 {
        n.install_with(m, 2, 1, vec![2, 3], [0; 3]);
    }
    n.settle();
    n.withdraw();
    n.node(3).tok_withdraw(0, FS);
    n.settle();
    assert_eq!(n.recover, vec![(1, 3, false)]);
    // Node 3 hears that it was recovered, node 2 does not.
    n.hold = Some(Op::TokRecovered);
    n.node(1).recovered(FS, 3);
    n.pump();
    let to3 = n.held.iter().position(|h| h.0 == 2).unwrap();
    let notice = n.held.remove(to3);
    n.wire.push_back(notice);
    n.pump();
    n.node(3).withdraw_forget(&FS);
    n.idle = false;
    assert_eq!(n.acquire(3, MOUNT, Mode::Ro), TessErr::Ok);
    assert_eq!(n.acquire(3, key, Mode::Xw), TessErr::Ok);
    n.silent = vec![1, 2, 3];
    for m in 1..=3 {
        n.install_with(m, 3, 1, vec![1, 2], [0; 3]);
    }
    // Sent in the view before, it is refused, and sent again.
    n.release();
    n.settle();
    n.report(3, 2);
    n.report(2, 2);
    n.pump();
    n.withdraw();
    n.node(3).tok_withdraw(0, FS);
    n.pump();
    n.report(3, 1);
    n.pump();
    n.report(1, 2);
    n.pump();
    assert!(n.pending(2).is_empty());
    assert_ne!(n.acquire(2, key, Mode::Xw), TessErr::Ok, "not replayed");
    n.silent.clear();
    for m in [1, 2] {
        n.report(m, 1);
    }
    n.recover.clear();
    n.settle();
    assert_eq!(n.recover, vec![(1, 3, false)]);
    n.node(1).recovered(FS, 3);
    n.settle();
    assert_eq!(n.acquire(2, key, Mode::Xw), TessErr::Ok);
}

/// Node 1 manages, but has no log slot: there is no journal of it to replay.
/// It restarts, and gives up the role it came back with before it named whom it
/// recovers. The next manager lets it in for its report, as it does the others.
#[test]
fn a_member_without_a_journal_is_not_waited_for() {
    let mut n = Net::new(1);
    for m in 1..=3 {
        n.install(m, 2, 2, 1, [0; 3]);
    }
    n.settle();
    n.restart(1, 11);
    n.install(2, 3, 1, 2, [1, 0, 0]);
    for m in 1..=3 {
        n.install(m, 4, 2, 2, [1, 0, 0]);
    }
    n.settle();
    for (by, of, _) in std::mem::take(&mut n.recover) {
        n.node(by).recovered(FS, of);
    }
    n.settle();
    assert!(n.pending(2).is_empty());
    assert_eq!(n.acquire(3, KEY, Mode::Xw), TessErr::Ok);
}
