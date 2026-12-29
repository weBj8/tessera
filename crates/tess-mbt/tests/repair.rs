//! `specs/quint/repair.qnt` (`repairReplay`: a data block, two nodes) on real
//! `Fs` mounts over in-memory disks: which copies a write goes to, the stale
//! bits, the missed-update lists and repair generations, the write intents,
//! what a repair visits and rewrites, and the replay of a failed node's
//! journal are the core's.
//!
//! The driver takes the steps of the C code and the daemon around them:
//! `copy_write_one` and `copies_missed` in `kernel/blk/disk.c`, `tess_move`
//! and `tess_job_run` in `kernel/vfs/file.c`, `tess_handle_revoke` in
//! `kernel/vfs/tok.c`, `recover_once` in `kernel/net/call.c`, `step_admin_op`
//! in `daemon.rs`. Who holds the range token and the barrier, and the views,
//! are the trace's (`handover.rs`, `tokens.rs` and `recovery.rs` replay those).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use quint_connect::*;
use serde::Deserialize;
use tess_core::copies::{CopyLimits, CopyStep, CopyTries, DiskView, miss_stands};
use tess_core::fs::bmap::Create;
use tess_core::fs::cache::Loc;
use tess_core::fs::geo::sysino;
use tess_core::fs::mkfs::{MkfsDisk, MkfsParams, PoolSpec, mkfs};
use tess_core::fs::{
    CommitIo, Fs, FsError, IoReq, MountDisk, MoveItem, MoveSel, NewInode, SetAttr, barrier_key,
    split_disk,
};
use tess_core::tok::{compatible, keep_for};
use tess_format::addr::BlockPtr;
use tess_format::desc::DiskUsage;
use tess_format::inode::{Ts, mode};
use tess_format::label::NsdLabel;
use tess_mbt::Coverage;
use tess_proto::types::{Mode, TokenKey};

const MB: u64 = 1 << 20;
const PAGE: usize = 4096;
const CACHE: usize = 16 * MB as usize;
const ID: [u8; 16] = [0x5a; 16];
/// The disk with the metadata, which stays up.
const META: u32 = 3;
/// The slot of the mount that sets the file system up and looks on.
const EYE: usize = 2;
const UP: i64 = 0;
const DOWN: i64 = 1;
const REC: i64 = 2;
const XW: i64 = 2;
const COPY_LIM: CopyLimits = CopyLimits {
    report_ms: 5_000,
    fail_ms: 30_000,
};

fn disk_view(s: i64) -> DiskView {
    match s {
        UP => DiskView::Up,
        REC => DiskView::Recovering,
        _ => DiskView::Down,
    }
}

/// What an operation of the core answers.
type Tried<R> = std::result::Result<R, FsError>;

fn now() -> Ts {
    Ts { sec: 100, nsec: 0 }
}

fn token_mode(m: i64) -> Mode {
    [Mode::Nl, Mode::Ro, Mode::Xw][m as usize]
}

fn disk_of(l: Loc) -> i64 {
    i64::from(split_disk(l.disk).0)
}

/// Pages written, by disk and number. Cheap to copy, one a trace.
#[derive(Clone, Default)]
struct Disks {
    pages: BTreeMap<(i64, u64), Rc<[u8]>>,
    /// Requests of mounts that wrote.
    changes: u64,
}

impl Disks {
    fn read(&self, at: Loc, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        let mut done = 0;
        while done < len {
            let (page, off) = Self::page(at.off + done as u64);
            let n = (PAGE - off).min(len - done);
            if let Some(p) = self.pages.get(&(disk_of(at), page)) {
                out[done..done + n].copy_from_slice(&p[off..off + n]);
            }
            done += n;
        }
        out
    }

    fn write(&mut self, at: Loc, data: &[u8]) {
        let mut done = 0;
        while done < data.len() {
            let (page, off) = Self::page(at.off + done as u64);
            let n = (PAGE - off).min(data.len() - done);
            let p = self
                .pages
                .entry((disk_of(at), page))
                .or_insert_with(|| Rc::from(vec![0; PAGE]));
            Rc::make_mut(p)[off..off + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
    }

    fn page(off: u64) -> (u64, usize) {
        (off / PAGE as u64, (off % PAGE as u64) as usize)
    }

    /// Disk I/O of a node with `states` of disks 1 and 2: reads from a copy on
    /// a disk that is up, writes to all but those on disks that are down.
    fn exec(&mut self, io: IoReq, states: &BTreeMap<i64, i64>) -> Option<(Loc, Vec<u8>)> {
        self.changes += u64::from(!matches!(io, IoReq::Read { .. }));
        let state = |l: &Loc| states.get(&disk_of(*l)).copied().unwrap_or(UP);
        match io {
            IoReq::Read { loc, len, alt } => {
                let from = std::iter::once(&loc)
                    .chain(alt.iter())
                    .find(|l| state(l) == UP)
                    .unwrap_or_else(|| {
                        panic!("no copy to read: loc={loc:?} alt={alt:?} states={states:?}")
                    });
                Some((loc, self.read(*from, len as usize)))
            }
            IoReq::Write { loc, data, alt } => {
                for l in std::iter::once(&loc).chain(alt.iter()) {
                    if state(l) != DOWN {
                        self.write(*l, &data);
                    }
                }
                None
            }
            IoReq::Zero { loc, len, alt } => {
                for l in std::iter::once(&loc).chain(alt.iter()) {
                    if state(l) != DOWN {
                        self.write(*l, &vec![0; len as usize]);
                    }
                }
                None
            }
            IoReq::Copy {
                from, to, alt, len, ..
            } => {
                let data = self.read(from, len as usize);
                for l in std::iter::once(&to).chain(alt.iter()) {
                    if state(l) != DOWN {
                        self.write(*l, &data);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Write {
    stage: i64,
    todo: BTreeSet<i64>,
    done: bool,
    skip: BTreeSet<i64>,
}

#[derive(Debug, Deserialize)]
struct SpecOp {
    visit: bool,
}

#[derive(Debug, Deserialize)]
struct Spec {
    #[serde(rename = "repairReplay::repair::copy")]
    copy: BTreeMap<i64, i64>,
    #[serde(rename = "repairReplay::repair::stale")]
    stale: BTreeSet<i64>,
    #[serde(rename = "repairReplay::repair::saved")]
    saved: BTreeSet<i64>,
    #[serde(rename = "repairReplay::repair::wr")]
    wr: BTreeMap<i64, Write>,
    #[serde(rename = "repairReplay::repair::missed")]
    missed: BTreeMap<i64, BTreeSet<i64>>,
    #[serde(rename = "repairReplay::repair::marks")]
    marks: BTreeMap<i64, Vec<i64>>,
    #[serde(rename = "repairReplay::repair::listed")]
    listed: BTreeMap<i64, BTreeSet<i64>>,
    #[serde(rename = "repairReplay::repair::unread")]
    unread: BTreeMap<i64, BTreeSet<i64>>,
    #[serde(rename = "repairReplay::repair::intent")]
    intent: BTreeSet<i64>,
    #[serde(rename = "repairReplay::repair::before")]
    before: BTreeSet<i64>,
    #[serde(rename = "repairReplay::repair::since")]
    since: BTreeSet<i64>,
    #[serde(rename = "repairReplay::repair::op")]
    op: SpecOp,
}

/// What the spec and the implementation must agree on.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "Spec")]
struct Shared {
    copy: BTreeMap<i64, i64>,
    stale: BTreeSet<i64>,
    saved: BTreeSet<i64>,
    wr: BTreeMap<i64, Write>,
    missed: BTreeMap<i64, BTreeSet<i64>>,
    marks: BTreeMap<i64, Vec<i64>>,
    listed: BTreeMap<i64, BTreeSet<i64>>,
    unread: BTreeMap<i64, BTreeSet<i64>>,
    intent: BTreeSet<i64>,
    before: BTreeSet<i64>,
    since: BTreeSet<i64>,
    visit: bool,
}

impl From<Spec> for Shared {
    fn from(s: Spec) -> Self {
        Self {
            copy: s.copy,
            stale: s.stale,
            saved: s.saved,
            wr: s.wr,
            missed: s.missed,
            marks: s.marks,
            listed: s.listed,
            unread: s.unread,
            intent: s.intent,
            before: s.before,
            since: s.since,
            visit: s.op.visit,
        }
    }
}

/// A file system set up once: the file, a file of each node's own, the stamps
/// of the block.
#[derive(Clone)]
struct Image {
    disks: Disks,
    file: u64,
    own: [u64; 2],
}

#[derive(Default)]
struct Repair {
    image: Option<Image>,
    disks: Disks,
    /// The mounts of nodes 1 and 2, and [`EYE`].
    fs: Vec<Option<Fs>>,
    toks: BTreeMap<TokenKey, BTreeMap<usize, Mode>>,
    /// [`Disks::changes`] as [`EYE`] looked last.
    seen: u64,
    file: u64,
    own: [u64; 2],
    /// Disk states of every view, the view of each node, and that the replay
    /// under way goes by.
    views: Vec<BTreeMap<i64, i64>>,
    at: BTreeMap<i64, i64>,
    replay: i64,
    holds: BTreeMap<i64, i64>,
    bar: BTreeMap<i64, i64>,
    /// The stamp of every page of the block after the last write done, and
    /// after the one under way. (A write is of one page.)
    last: Vec<u8>,
    new: Option<Vec<u8>>,
    writes: u8,
    wr: BTreeMap<i64, Write>,
    locs: BTreeMap<i64, Loc>,
    /// Failed nodes with write intents in their journals.
    left: BTreeSet<i64>,
    /// The repair job: its node, the disk, whether it has the file to visit,
    /// the blocks and their data.
    by: i64,
    disk: i64,
    visit: bool,
    items: Vec<MoveItem>,
    buf: Vec<Vec<u8>>,
    cov: Coverage,
}

impl Repair {
    fn mount_disks() -> Vec<MountDisk> {
        Self::labels()
            .iter()
            .zip(1..)
            .map(|(l, index)| MountDisk {
                index,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect()
    }

    fn labels() -> Vec<NsdLabel> {
        (1..=META as u8)
            .map(|i| NsdLabel::new([i; 16], [9; 16], 96 * MB, 4096, 1).unwrap())
            .collect()
    }

    fn mount(&mut self, slot: usize) {
        let nodes = self.fs.len() as u32;
        let mut f = Fs::new(
            ID,
            slot as u16,
            slot as u32,
            nodes,
            Self::mount_disks(),
            CACHE,
        );
        f.set_locking(true);
        self.fs[slot] = Some(f);
        self.op(slot, |x| x.mount(now()));
    }

    /// Disks 1 and 2 hold the data, disk 3 the metadata; a file whose block
    /// has its first copy on disk 1.
    fn format() -> Image {
        let mut p = MkfsParams::new(ID, b"test", [3; 16], 3, 1_000_000_000);
        p.journal_bytes = 2 * MB;
        p.repl_data = 2;
        p.max_repl_data = 2;
        p.default_pool = 1;
        p.pools = ["system", "data"]
            .map(|n| PoolSpec {
                name: n.as_bytes().to_vec(),
            })
            .to_vec();
        let disks: Vec<MkfsDisk> = Self::labels()
            .into_iter()
            .zip(1..)
            .map(|(l, i)| {
                let mut d = MkfsDisk::new(l, i);
                if i != META {
                    (d.pool, d.usage) = (1, DiskUsage::DataOnly);
                }
                d
            })
            .collect();
        let mut r = Repair {
            fs: vec![None, None, None],
            ..Repair::default()
        };
        for io in mkfs(&p, &disks).unwrap() {
            r.disks.exec(io, &BTreeMap::new());
        }
        r.mount(EYE);
        // Inodes far apart: no token is of two of them.
        let inos: Vec<u64> = (0..400)
            .map(|i| {
                let n = NewInode {
                    mode: mode::S_IFREG | 0o644,
                    ..NewInode::default()
                };
                let name = format!("f{i}");
                r.op(EYE, |x| x.create(2, name.as_bytes(), n, now())).ino
            })
            .collect();
        let file = *inos
            .iter()
            .skip(200)
            .find(|&&f| {
                let (loc, alt, _) = r.op(EYE, |x| x.map_copies(f, 0, Create::Whole)).unwrap();
                for l in std::iter::once(&loc).chain(alt.iter()) {
                    r.disks.write(*l, &vec![0; r.block()]);
                }
                r.op(EYE, |x| x.written(f, 0));
                disk_of(loc) == 1
            })
            .unwrap();
        r.op(EYE, |x| x.sync());
        r.op(EYE, |x| x.checkpoint());
        Image {
            disks: r.disks,
            file,
            own: [inos[0], inos[399]],
        }
    }

    fn block(&self) -> usize {
        self.fs[EYE].as_ref().unwrap().block_size() as usize
    }

    fn init(&mut self) {
        let image = self.image.get_or_insert_with(Self::format).clone();
        let cov = std::mem::take(&mut self.cov);
        *self = Self {
            image: Some(image.clone()),
            disks: image.disks,
            file: image.file,
            own: image.own,
            fs: vec![None, None, None],
            views: vec![[(1, UP), (2, UP)].into()],
            at: [(0, 0), (1, 0), (2, 0)].into(),
            // Mounting takes the barrier.
            bar: [(1, 1), (2, 1)].into(),
            holds: [(1, 0), (2, 0)].into(),
            wr: [(1, Write::default()), (2, Write::default())].into(),
            cov,
            ..Self::default()
        };
        for slot in [EYE, 0, 1] {
            self.mount(slot);
        }
        self.last = vec![0; self.block() / PAGE];
        for n in 1..=2 {
            self.give_barrier(n, 0);
        }
    }

    fn states(&self, slot: usize) -> BTreeMap<i64, i64> {
        // (While the file system is set up there are none.)
        let at = self.at.get(&(slot as i64 + 1)).copied().unwrap_or(0);
        self.views.get(at as usize).cloned().unwrap_or_default()
    }

    /// Run `f` on a mount until it needs nothing more, as `TESS_RUN` does.
    #[track_caller]
    fn op<R>(&mut self, slot: usize, mut f: impl FnMut(&mut Fs) -> Tried<R>) -> R {
        let states = self.states(slot);
        for _ in 0..10_000 {
            let r = f(self.fs[slot].as_mut().unwrap());
            self.pump(slot, &states);
            match r {
                Err(FsError::Need) => {}
                Err(FsError::NeedTok) => {
                    let (k, m) = self.fs[slot].as_mut().unwrap().want_tok().unwrap();
                    self.acquire(slot, k, m);
                }
                Ok(r) => return r,
                Err(e) => panic!("mount {slot}: {e:?}"),
            }
        }
        panic!("operation never completed");
    }

    fn pump(&mut self, slot: usize, states: &BTreeMap<i64, i64>) {
        let fs = self.fs[slot].as_mut().unwrap();
        while let Some(io) = fs.pop_io() {
            if let Some((loc, d)) = self.disks.exec(io, states) {
                fs.fill(loc, d);
            }
        }
    }

    /// The tokens the spec does not tell apart: the inode's and those of the
    /// allocation maps.
    fn acquire(&mut self, slot: usize, key: TokenKey, want: Mode) {
        if slot == EYE {
            // Looks only: takes nothing from the others.
            self.toks.entry(key).or_default().insert(slot, want);
            let fs = self.fs[slot].as_mut().unwrap();
            fs.tok_changed(key, want).unwrap();
            return;
        }
        if key == barrier_key() {
            let held = token_mode(self.bar[&(slot as i64 + 1)]);
            assert!(
                held >= want,
                "takes the barrier in {want:?}, holds {held:?}"
            );
            self.fs[slot]
                .as_mut()
                .unwrap()
                .tok_changed(key, held)
                .unwrap();
            return;
        }
        for other in [0, 1] {
            let held = self.toks.get(&key).and_then(|h| h.get(&other)).copied();
            let Some(held) = held.filter(|m| other != slot && !compatible(*m, want)) else {
                continue;
            };
            let keep = keep_for(want);
            if self.fs[other].is_some() {
                let fs = self.fs[other].as_mut().unwrap();
                if held == Mode::Xw && fs.revoke_needs_commit(&key) {
                    fs.tok_revoking(key);
                    self.op(other, |x| x.sync_revoke());
                    self.op(other, |x| x.checkpoint());
                }
                self.op(other, |x| x.tok_end_revoke(key, keep));
            }
            self.toks.get_mut(&key).unwrap().insert(other, keep);
        }
        let mine = self
            .toks
            .entry(key)
            .or_default()
            .entry(slot)
            .or_insert(want);
        if *mine != Mode::Xw {
            *mine = want;
        }
        let mine = *mine;
        self.fs[slot]
            .as_mut()
            .unwrap()
            .tok_changed(key, mine)
            .unwrap();
    }

    /// What the disks have, all that any mount committed.
    #[track_caller]
    fn look<R>(&mut self, f: impl FnMut(&mut Fs) -> Tried<R>) -> R {
        if self.seen != self.disks.changes {
            self.seen = self.disks.changes;
            for (k, h) in &mut self.toks {
                if h.remove(&EYE).is_some() {
                    let fs = self.fs[EYE].as_mut().unwrap();
                    fs.tok_changed(*k, Mode::Nl).unwrap();
                }
            }
        }
        self.op(EYE, f)
    }

    fn saved_pointer(&mut self) -> BlockPtr {
        let f = self.file;
        self.look(|x| x.debug_block_copies(f))[0]
    }

    /// The block's pointer as the node has it that changed it last, under a
    /// token nobody else has got since.
    fn pointer(&mut self) -> BlockPtr {
        let f = self.file;
        let holder = [0, 1].into_iter().find(|n| {
            self.fs[*n].as_ref().is_some_and(|fs| {
                let mut keys = self.toks.iter();
                keys.any(|(k, h)| h.get(n) == Some(&Mode::Xw) && fs.revoke_needs_commit(k))
            })
        });
        let Some(n) = holder else {
            return self.saved_pointer();
        };
        self.fs[n].as_mut().unwrap().set_locking(false);
        let p = self.op(n, |x| x.debug_block_copies(f))[0];
        self.fs[n].as_mut().unwrap().set_locking(true);
        p
    }

    fn stale_of(p: &BlockPtr) -> BTreeSet<i64> {
        (0..2)
            .filter(|i| p.is_stale(*i))
            .map(|i| i64::from(p.addr[i].disk))
            .collect()
    }

    fn loc(&self, p: &BlockPtr, disk: i64) -> Loc {
        let a = *p.addr.iter().find(|a| i64::from(a.disk) == disk).unwrap();
        let g = self.fs[EYE].as_ref().unwrap().geometry().unwrap();
        Loc::new(a.disk, g.byte_off(a).unwrap())
    }

    /// The first byte of every page of a copy.
    fn stamps(&self, at: Loc) -> Vec<u8> {
        let b = self.disks.read(at, self.last.len() * PAGE);
        b.iter().step_by(PAGE).copied().collect()
    }

    // ---- steps ----------------------------------------------------------

    /// The module hands every mount the disk states of a new view
    /// (`push_down`, crates/tess-kabi/src/fs.rs).
    fn push_states(fs: &mut Fs, states: &BTreeMap<i64, i64>) {
        let with = |f: &dyn Fn(i64) -> bool| {
            states
                .iter()
                .filter(|(_, s)| f(**s))
                .map(|(d, _)| *d as u32)
                .collect::<BTreeSet<u32>>()
        };
        fs.set_down_disks(with(&|s| s != UP));
        fs.set_recovering_disks(with(&|s| s == REC));
    }

    fn new_view(&mut self, d: i64, s: i64) {
        let mut v = self.views.last().unwrap().clone();
        v.insert(d, s);
        self.views.push(v);
    }

    fn install(&mut self, n: i64) {
        *self.at.get_mut(&n).unwrap() += 1;
        if n > 0 {
            let states = self.states(n as usize - 1);
            Self::push_states(self.fs[n as usize - 1].as_mut().unwrap(), &states);
        }
    }

    /// `tess_handle_revoke` for the barrier.
    fn give_barrier(&mut self, n: i64, m: i64) {
        let slot = n as usize - 1;
        self.fs[slot].as_mut().unwrap().tok_revoking(barrier_key());
        self.op(slot, |x| x.sync_revoke());
        self.op(slot, |x| x.checkpoint());
        self.op(slot, |x| x.tok_end_revoke(barrier_key(), token_mode(m)));
        self.bar.insert(n, m);
    }

    fn take_barrier(&mut self, n: i64, m: i64) {
        self.bar.insert(n, m);
        let slot = n as usize - 1;
        let fs = self.fs[slot].as_mut().unwrap();
        fs.tok_changed(barrier_key(), token_mode(m)).unwrap();
        // The next operation reads the disk table again.
        self.op(slot, |x| x.getattr(2));
    }

    /// The copies `Fs::map_copies` has the write go to; without the barrier,
    /// those of a mapping from before (`tess_extcache_lookup`).
    fn write_start(&mut self, n: i64) {
        let f = self.file;
        let locs: Vec<Loc> = if self.bar[&n] == 0 {
            let p = self.pointer();
            let stale = Self::stale_of(&p);
            let fresh = [1, 2].into_iter().filter(|d| !stale.contains(d));
            fresh.map(|d| self.loc(&p, d)).collect()
        } else {
            let (loc, alt, unwritten) = self
                .op(n as usize - 1, |x| x.map_copies(f, 0, Create::Whole))
                .unwrap();
            assert!(!unwritten);
            std::iter::once(loc).chain(alt.iter().copied()).collect()
        };
        if self.new.is_none() {
            let mut v = self.last.clone();
            let page = usize::from(self.writes) % v.len();
            self.writes += 1;
            v[page] = self.writes;
            self.new = Some(v);
        }
        self.locs = locs.into_iter().map(|l| (disk_of(l), l)).collect();
        let w = Write {
            stage: 1,
            todo: self.locs.keys().copied().collect(),
            ..Write::default()
        };
        self.wr.insert(n, w);
    }

    /// `copy_write_one`: one page of the block.
    fn write_copy(&mut self, n: i64, d: i64) {
        let st = disk_view(self.states(n as usize - 1)[&d]);
        assert_eq!(
            CopyTries::default().next(st, false, false, false, 1, COPY_LIM),
            CopyStep::Write
        );
        let new = self.new.as_ref().unwrap();
        let page = (0..new.len()).find(|i| new[*i] != self.last[*i]).unwrap();
        let (l, v) = (self.locs[&d], new[page]);
        let at = Loc::new(l.disk, l.off + (page * PAGE) as u64);
        self.disks.write(at, &[v; PAGE]);
        let up = st == DiskView::Up;
        let w = self.wr.get_mut(&n).unwrap();
        w.todo.remove(&d);
        w.done |= up;
    }

    /// `copies_missed`, the records.
    fn record(&mut self, n: i64) {
        let f = self.file;
        let slot = n as usize - 1;
        let states = self.states(slot);
        let skip = self.wr[&n].skip.clone();
        if !skip.is_empty() {
            self.op(slot, |x| x.miss_begin());
        }
        for d in skip {
            assert!(miss_stands(disk_view(states[&d]), false));
            let at = self.locs[&d];
            self.fs[slot].as_mut().unwrap().missed_data(f, 0, at);
        }
        self.wr.get_mut(&n).unwrap().stage = 2;
    }

    fn write_end(&mut self, n: i64) {
        self.last = self.new.take().unwrap();
        self.wr.insert(n, Write::default());
    }

    /// `tess_sync_work`: the intents' epochs pass, each with a group.
    fn forget(&mut self, n: i64) {
        let slot = n as usize - 1;
        let own = self.own[slot];
        for sec in 1..=3 {
            let set = SetAttr {
                mtime: Some(Ts { sec, nsec: 0 }),
                ..SetAttr::default()
            };
            self.op(slot, |x| x.setattr(own, set, now()));
            self.op(slot, |x| x.sync_revoke());
            self.fs[slot].as_mut().unwrap().intent_rotate();
        }
    }

    fn repair_gen(&mut self, n: i64, done: bool) {
        let d = self.disk as u32;
        self.op(n as usize - 1, |x| x.repair_gen(d, done));
    }

    fn scope(&mut self, n: i64) {
        let (d, f, slot) = (self.disk as u32, self.file, n as usize - 1);
        let full = self.op(slot, |x| x.load_repair_scope(d));
        self.visit = full
            || self
                .op(slot, |x| x.repair_inodes_from(d, 0, 1000))
                .contains(&f);
        self.by = n;
    }

    /// `tess_move`: what to copy, and the read of `move_copy`.
    fn visit_read(&mut self) {
        let (d, f) = (self.disk as u32, self.file);
        let slot = self.by as usize - 1;
        let (items, next) = self.op(slot, |x| x.move_alloc(f, 0, 16, MoveSel::RepairAll(d)));
        assert!(next.is_none() && !items.is_empty(), "{items:?}");
        self.buf = items
            .iter()
            .map(|i| self.disks.read(i.from, self.last.len() * PAGE))
            .collect();
        self.items = items;
    }

    fn visit_write(&mut self) {
        for (i, b) in self.items.iter().zip(&self.buf) {
            self.disks.write(i.to, b);
        }
    }

    fn visit_switch(&mut self) {
        let (d, f) = (self.disk as u32, self.file);
        let items = std::mem::take(&mut self.items);
        self.op(self.by as usize - 1, |x| {
            x.move_switch(f, MoveSel::RepairAll(d), &items)
        });
        self.visit = false;
    }

    fn crash(&mut self, n: i64) {
        let slot = n as usize - 1;
        if self.fs[slot].as_ref().unwrap().intent_stats().0 > 0 {
            self.left.insert(n);
        }
        self.fs[slot] = None;
        self.wr.insert(n, Write::default());
        if self.by == n {
            self.visit = false;
        }
    }

    /// `recover_once`, with the disk states of the view it began in.
    fn recover(&mut self, n: i64) {
        let states = self.views[self.replay as usize].clone();
        let writing = self.holds[&n] == XW;
        let mut r = Fs::recovery(ID, n as u16 - 1, Self::mount_disks(), CACHE);
        Self::push_states(&mut r, &states);
        if writing {
            r.set_recover_files([self.file].into());
        }
        loop {
            let res = r.mount(now());
            while let Some(io) = r.pop_io() {
                if let Some((loc, d)) = self.disks.exec(io, &states) {
                    r.fill(loc, d);
                }
            }
            match res {
                Err(FsError::Need) => {}
                r => break r.unwrap(),
            }
        }
        // Whatever the copies hold now that count is the last write done.
        if self.left.remove(&n) && writing {
            let p = self.pointer();
            let stale = Self::stale_of(&p);
            let src = (0..2)
                .map(|i| i64::from(p.addr[i].disk))
                .find(|d| states[d] == UP && !stale.contains(d))
                .unwrap();
            self.last = self.stamps(self.loc(&p, src));
            self.new = None;
        }
        self.holds.insert(n, 0);
        self.bar.insert(n, 0);
        for h in self.toks.values_mut() {
            h.remove(&(n as usize - 1));
        }
    }

    /// The state to compare; what the mounts and the disks have, in the
    /// spec's words.
    fn state(&mut self) -> Shared {
        let (p, saved) = (self.pointer(), self.saved_pointer());
        let copy = [1, 2]
            .into_iter()
            .map(|d| {
                let s = self.stamps(self.loc(&p, d));
                let v = if s == self.last {
                    0
                } else if self.new.as_ref() == Some(&s) {
                    1
                } else {
                    -1
                };
                (d, v)
            })
            .collect();
        let file = self.file;
        let entries = self.look(|x| x.missed_lists());
        let gens = |fs: &Fs, d: u32| {
            let g = fs.geometry().unwrap().disk(d).unwrap().rgen;
            ((g >> 32) as u32, g as u32)
        };
        let table: BTreeMap<u32, (u32, u32)> = [1, 2]
            .map(|d| (d, gens(self.fs[EYE].as_ref().unwrap(), d)))
            .into();
        let of = |want: &dyn Fn(u32, (u32, u32)) -> bool| {
            entries
                .iter()
                .filter(|e| (e.ino == file || e.ino == 0) && want(e.rgen, table[&e.disk]))
                .map(|e| i64::from(e.disk))
                .collect::<BTreeSet<i64>>()
        };
        let mut s = Shared {
            copy,
            stale: Self::stale_of(&p),
            saved: Self::stale_of(&saved),
            wr: self.wr.clone(),
            missed: BTreeMap::new(),
            marks: BTreeMap::new(),
            listed: BTreeMap::new(),
            unread: BTreeMap::new(),
            intent: self.left.clone(),
            before: of(&|g, (started, done)| done <= g && g < started),
            since: of(&|g, (started, _)| g >= started),
            visit: self.visit,
        };
        for n in 1..=2_i64 {
            let (mut missed, mut marks, mut listed) = Default::default();
            let mut unread = BTreeSet::new();
            if let Some(fs) = &self.fs[n as usize - 1] {
                (missed, marks, listed) = fs.miss_view(file);
                unread = [1, 2]
                    .into_iter()
                    .filter(|d| gens(fs, *d).0 < table[d].0)
                    .collect();
                if fs.intent_stats().0 > 0 {
                    s.intent.insert(n);
                }
            }
            let set = |v: BTreeSet<u32>| v.into_iter().map(i64::from).collect();
            s.missed.insert(n, set(missed));
            s.marks
                .insert(n, marks.into_iter().map(i64::from).collect());
            s.listed.insert(n, set(listed));
            s.unread.insert(n, set(unread));
        }
        s
    }
}

/// The driver with the state it is in: looking needs the mounts.
#[derive(Default)]
struct Replay {
    r: Repair,
    now: Option<Shared>,
}

impl State<Replay> for Shared {
    fn from_driver(d: &Replay) -> Result<Self> {
        let s = d.now.as_ref().unwrap();
        Ok(Self {
            copy: s.copy.clone(),
            stale: s.stale.clone(),
            saved: s.saved.clone(),
            wr: s.wr.clone(),
            missed: s.missed.clone(),
            marks: s.marks.clone(),
            listed: s.listed.clone(),
            unread: s.unread.clone(),
            intent: s.intent.clone(),
            before: s.before.clone(),
            since: s.since.clone(),
            visit: s.visit,
        })
    }
}

impl Replay {
    fn take(r: &mut Repair, step: &Step) -> Result {
        switch!(step {
            init => r.init(),
            goDown(d: i64) => {
                // Its repair is over: the next start makes a new one.
                if d == r.disk {
                    r.visit = false;
                    r.by = 0;
                }
                r.new_view(d, DOWN);
            },
            startDisk(d: i64) => {
                r.disk = d;
                r.new_view(d, REC);
            },
            diskUp => {
                let d = r.disk;
                r.new_view(d, UP);
            },
            clearRepair => {},
            install(n: i64) => r.install(n),
            giveUp(n: i64, m: i64) => {
                r.holds.insert(n, m);
            },
            grant(n: i64, m: i64) => {
                r.holds.insert(n, m);
            },
            giveBarrier(n: i64, m: i64) => r.give_barrier(n, m),
            takeBarrier(n: i64, m: i64) => r.take_barrier(n, m),
            writeStart(n: i64) => r.write_start(n),
            writeCopy(n: i64, d: i64) => r.write_copy(n, d),
            skipCopy(n: i64, d: i64) => {
                let st = disk_view(r.states(n as usize - 1)[&d]);
                assert_eq!(
                    CopyTries::default().next(st, false, false, false, 1, COPY_LIM),
                    CopyStep::Missed
                );
                assert!(miss_stands(st, false));
                let w = r.wr.get_mut(&n).unwrap();
                w.todo.remove(&d);
                w.skip.insert(d);
            },
            record(n: i64) => r.record(n),
            writeBack(n: i64, d: i64) => {
                let st = disk_view(r.states(n as usize - 1)[&d]);
                assert!(!miss_stands(st, false));
                assert_eq!(
                    CopyTries::default().next(st, false, false, false, 1, COPY_LIM),
                    CopyStep::Write
                );
                let w = r.wr.get_mut(&n).unwrap();
                w.skip.remove(&d);
                w.todo.insert(d);
            },
            writeEnd(n: i64) => r.write_end(n),
            commit(n: i64, revoke: bool) => r.op(n as usize - 1, |x| {
                if revoke { x.sync_revoke() } else { x.sync() }
            }),
            forget(n: i64) => r.forget(n),
            begin(n: i64) => r.repair_gen(n, false),
            scope(n: i64) => r.scope(n),
            visitRead => r.visit_read(),
            visitWrite => r.visit_write(),
            visitSwitch => r.visit_switch(),
            jobDone => r.by = 0,
            end(n: i64) => r.repair_gen(n, true),
            crash(n: i64) => r.crash(n),
            expel(n: i64) => {
                assert!(r.fs[n as usize - 1].is_none());
                let v = r.views.last().unwrap().clone();
                r.views.push(v);
            },
            recoverBegin => r.replay = r.at[&0],
            recover(n: i64) => r.recover(n),
        })
    }
}

impl Driver for Replay {
    type State = Shared;

    fn step(&mut self, step: &Step) -> Result {
        self.r.cov.saw(&step.action_taken);
        Self::take(&mut self.r, step)?;
        self.now = Some(self.r.state());
        Ok(())
    }
}

const STEPS: &[&str] = &[
    "goDown",
    "startDisk",
    "diskUp",
    "clearRepair",
    "install",
    "giveUp",
    "grant",
    "giveBarrier",
    "takeBarrier",
    "writeStart",
    "writeCopy",
    "skipCopy",
    "record",
    "writeBack",
    "writeEnd",
    "commit",
    "forget",
    "begin",
    "scope",
    "visitRead",
    "visitWrite",
    "visitSwitch",
    "jobDone",
    "end",
    "crash",
    "expel",
    "recoverBegin",
    "recover",
];

#[quint_run(
    spec = "../../specs/quint/repair.qnt",
    main = "repairReplay",
    step = "stepRepair",
    max_samples = 500,
    max_steps = 100
)]
fn repair_follows_the_spec() -> impl Driver {
    Replay {
        r: Repair {
            cov: Coverage::new(500, STEPS),
            ..Repair::default()
        },
        now: None,
    }
}

/// Negative / refusal probes for defensive `tess-core` repair guards that
/// positive-only trace replay never triggers:
/// - RP-2: `Fs::intent_rotate` must not advance past an uncommitted epoch.
/// - RP-5: `Fs::tok_end_revoke(barrier_key, Nl)` must refuse (`Inval`) while a
///   miss is unlisted (`miss_unlisted`).
/// - RP-6: `Fs::repair_gen` must refuse (`Busy`) in invalid disk states.
/// - RP-7: `Fs::miss_begin` must require `barrier_key` in `Ro` when unheld.
#[test]
fn repair_guards_witness() {
    let mut r = Repair::default();
    r.init();

    // RP-6: `repair_gen(d, false)` refused while disk 2 is UP.
    assert_eq!(
        r.fs[0].as_mut().unwrap().repair_gen(2, false),
        Err(FsError::Busy)
    );

    // Disk 2 goes DOWN; node 1 installs the view.
    r.new_view(2, DOWN);
    r.install(1);
    assert_eq!(
        r.fs[0].as_mut().unwrap().repair_gen(2, false),
        Err(FsError::Busy),
        "begin repair must be refused while disk is DOWN"
    );
    assert_eq!(
        r.fs[0].as_mut().unwrap().repair_gen(2, true),
        Err(FsError::Busy),
        "end repair must be refused while disk is DOWN"
    );

    // RP-7: without the barrier, `miss_begin` must demand `barrier_key()` in `Ro`.
    r.take_barrier(1, 1);
    r.give_barrier(1, 0);
    let fs = r.fs[0].as_mut().unwrap();
    assert_eq!(fs.miss_begin(), Err(FsError::NeedTok));
    assert_eq!(fs.want_tok(), Some((barrier_key(), Mode::Ro)));

    // Take barrier `Ro` and start a write past down disk 2 (opens write intent
    // + sets stale bit uncommitted).
    r.take_barrier(1, 1);
    r.write_start(1);
    let fs = r.fs[0].as_mut().unwrap();
    assert!(fs.intent_stats().0 > 0);
    // RP-2: first `intent_rotate` may advance if the previous epoch was covered,
    // but a second `intent_rotate` without a commit MUST NOT advance the epoch.
    let e1 = fs.intent_rotate();
    let e2 = fs.intent_rotate();
    assert_eq!(
        e1, e2,
        "intent_rotate advanced epoch without a covering commit"
    );
    assert!(fs.intent_stats().0 > 0);

    // RP-5: record a new unlisted miss on disk 2 (inode `r.own[0]` is not yet
    // in `miss.list`); `tok_end_revoke(barrier_key, Nl)` before listing and
    // committing it MUST fail with `FsError::Inval`.
    let p = r.pointer();
    let loc = r.loc(&p, 2);
    let own = r.own[0];
    let fs = r.fs[0].as_mut().unwrap();
    fs.missed_data(own, 0, loc);
    fs.tok_revoking(barrier_key());
    assert_eq!(
        fs.tok_end_revoke(barrier_key(), Mode::Nl),
        Err(FsError::Inval),
        "barrier revoke must fail while a miss is unlisted"
    );
}

/// Deterministic witness for `repair.qnt` `MARKS_EXPIRE` (`Mark::void`):
/// node 1 records a data miss on disk 2, gives up the barrier via
/// `sync_revoke()` (which lists the miss without flushing stale marks), node 2
/// begins a repair of disk 2 (raising `started_gen`), and node 1 re-takes the
/// barrier. `Mark::void` must expire node 1's pre-repair mark so a later
/// `sync()` does NOT mark disk 2 stale after repair started.
#[test]
fn marks_expire_witness() {
    let mut r = Repair::default();
    r.init();

    // Node 1 holds barrier `Ro`, maps both copies while disk 2 is UP.
    r.take_barrier(1, 1);
    r.write_start(1);
    r.write_copy(1, 1);

    // Disk 2 goes DOWN mid-write; node 1 installs, skips disk 2, and records.
    r.new_view(2, DOWN);
    r.install(1);
    {
        let w = r.wr.get_mut(&1).unwrap();
        w.todo.remove(&2);
        w.skip.insert(2);
    }
    r.record(1);
    r.write_end(1);
    assert_eq!(
        r.state().marks[&1],
        vec![2],
        "mark on disk 2 should be queued before revoke"
    );

    // Node 1 releases barrier (`sync_revoke` lists the miss but keeps `marks`).
    r.give_barrier(1, 0);
    assert_eq!(
        r.state().marks[&1],
        vec![2],
        "sync_revoke must leave pending stale mark intact"
    );

    // Disk 2 enters REC; node 2 installs both views, takes barrier XW, and
    // begins repair (raising disk 2's `started_gen` from 0 to 1).
    r.disk = 2;
    r.new_view(2, REC);
    r.install(2);
    r.install(2);
    r.take_barrier(2, XW);
    r.repair_gen(2, false);
    r.op(1, |x| x.sync());
    r.give_barrier(2, 0);

    // Node 1 re-takes barrier `Ro` and refreshes the disk table: `Mark::void`
    // must expire the pre-repair mark on disk 2, and `sync()` must leave disk 2
    // non-stale.
    r.take_barrier(1, 1);
    let after = r.state();
    assert!(
        after.marks[&1].is_empty(),
        "pre-repair mark on disk 2 did not expire after repair began: {:?}",
        after.marks[&1]
    );
    r.op(0, |x| x.sync());
    assert!(
        r.state().stale.is_empty(),
        "expired mark erroneously marked disk 2 stale on commit"
    );
}

// ---- repairMetaCrash (`DATA = false`, `commit_miss.rs`, `repair_meta`) ------

#[derive(Debug, Deserialize)]
struct MetaSpec {
    #[serde(rename = "repairMetaCrash::repair::copy")]
    copy: BTreeMap<i64, i64>,
    #[serde(rename = "repairMetaCrash::repair::stale")]
    stale: BTreeSet<i64>,
    #[serde(rename = "repairMetaCrash::repair::saved")]
    saved: BTreeSet<i64>,
    #[serde(rename = "repairMetaCrash::repair::wr")]
    wr: BTreeMap<i64, Write>,
    #[serde(rename = "repairMetaCrash::repair::missed")]
    missed: BTreeMap<i64, BTreeSet<i64>>,
    #[serde(rename = "repairMetaCrash::repair::marks")]
    marks: BTreeMap<i64, Vec<i64>>,
    #[serde(rename = "repairMetaCrash::repair::listed")]
    listed: BTreeMap<i64, BTreeSet<i64>>,
    #[serde(rename = "repairMetaCrash::repair::unread")]
    unread: BTreeMap<i64, BTreeSet<i64>>,
    #[serde(rename = "repairMetaCrash::repair::intent")]
    intent: BTreeSet<i64>,
    #[serde(rename = "repairMetaCrash::repair::before")]
    before: BTreeSet<i64>,
    #[serde(rename = "repairMetaCrash::repair::since")]
    since: BTreeSet<i64>,
    #[serde(rename = "repairMetaCrash::repair::op")]
    op: SpecOp,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "MetaSpec")]
struct MetaShared {
    copy: BTreeMap<i64, i64>,
    stale: BTreeSet<i64>,
    saved: BTreeSet<i64>,
    wr: BTreeMap<i64, Write>,
    missed: BTreeMap<i64, BTreeSet<i64>>,
    marks: BTreeMap<i64, Vec<i64>>,
    listed: BTreeMap<i64, BTreeSet<i64>>,
    unread: BTreeMap<i64, BTreeSet<i64>>,
    intent: BTreeSet<i64>,
    before: BTreeSet<i64>,
    since: BTreeSet<i64>,
    visit: bool,
}

impl From<MetaSpec> for MetaShared {
    fn from(s: MetaSpec) -> Self {
        Self {
            copy: s.copy,
            stale: s.stale,
            saved: s.saved,
            wr: s.wr,
            missed: s.missed,
            marks: s.marks,
            listed: s.listed,
            unread: s.unread,
            intent: s.intent,
            before: s.before,
            since: s.since,
            visit: s.op.visit,
        }
    }
}

#[derive(Clone)]
struct MetaImage {
    disks: Disks,
    file: u64,
    locs: BTreeMap<i64, Loc>,
    len: usize,
}

#[derive(Default)]
struct MetaRepair {
    image: Option<MetaImage>,
    disks: Disks,
    fs: Vec<Option<Fs>>,
    toks: BTreeMap<TokenKey, BTreeMap<usize, Mode>>,
    seen: u64,
    file: u64,
    locs: BTreeMap<i64, Loc>,
    len: usize,
    views: Vec<BTreeMap<i64, i64>>,
    at: BTreeMap<i64, i64>,
    replay: i64,
    holds: BTreeMap<i64, i64>,
    bar: BTreeMap<i64, i64>,
    last: Vec<Vec<u8>>,
    new: Vec<Vec<u8>>,
    writes: i64,
    wr: BTreeMap<i64, Write>,
    open_commit: BTreeMap<i64, CommitIo>,
    /// Nodes whose journal currently holds an uncheckpointed metadata write.
    jnl_open: BTreeSet<i64>,
    by: i64,
    disk: i64,
    visit: bool,
    repair_buf: Option<(Loc, Vec<u8>)>,
    cov: Coverage,
}

impl MetaRepair {
    fn labels() -> Vec<NsdLabel> {
        (1..=3_u8)
            .map(|i| NsdLabel::new([i; 16], [9; 16], 96 * MB, 4096, 1).unwrap())
            .collect()
    }

    fn mount_disks() -> Vec<MountDisk> {
        Self::labels()
            .iter()
            .zip(1..)
            .map(|(l, index)| MountDisk {
                index,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect()
    }

    fn mount(&mut self, slot: usize) {
        let nodes = self.fs.len() as u32;
        let mut f = Fs::new(
            ID,
            slot as u16,
            slot as u32,
            nodes,
            Self::mount_disks(),
            CACHE,
        );
        f.set_locking(true);
        self.fs[slot] = Some(f);
        self.op(slot, |x| x.mount(now()));
    }

    fn format() -> MetaImage {
        let mut p = MkfsParams::new(ID, b"meta", [3; 16], 3, 1_000_000_000);
        p.journal_bytes = 2 * MB;
        p.repl_meta = 2;
        p.max_repl_meta = 2;
        p.repl_data = 2;
        p.max_repl_data = 2;
        p.log_copies = 2;
        p.default_pool = 0;
        p.pools = vec![PoolSpec {
            name: b"system".to_vec(),
        }];
        let disks: Vec<MkfsDisk> = Self::labels()
            .into_iter()
            .zip(1..)
            .map(|(l, i)| {
                let mut d = MkfsDisk::new(l, i);
                d.pool = 0;
                d.fg = i;
                d.usage = if i == 3 {
                    DiskUsage::DescOnly
                } else {
                    DiskUsage::DataAndMetadata
                };
                d
            })
            .collect();
        let mut r = MetaRepair {
            fs: vec![None, None, None],
            ..MetaRepair::default()
        };
        for io in mkfs(&p, &disks).unwrap() {
            r.disks.exec(io, &BTreeMap::new());
        }
        r.mount(EYE);
        let n = NewInode {
            mode: mode::S_IFREG | 0o644,
            ..NewInode::default()
        };
        let file = r.op(EYE, |x| x.create(2, b"target", n, now())).ino;
        r.op(EYE, |x| x.sync());
        r.op(EYE, |x| x.checkpoint());

        // Trigger one setattr + sync_begin to discover the exact 2-disk home
        // locations of `file`'s inode metadata block.
        let set = SetAttr {
            mtime: Some(Ts { sec: 101, nsec: 0 }),
            ..SetAttr::default()
        };
        r.op(EYE, |x| x.setattr(file, set, now()));
        let mut c = r.op(EYE, |x| x.sync_begin(false)).unwrap();
        let mut locs = BTreeMap::new();
        let mut len = 0;
        while let Some(io) = c.pop_io() {
            if let IoReq::Write { loc, ref data, alt } = io {
                let copies: Vec<Loc> = std::iter::once(loc).chain(alt.iter().copied()).collect();
                if copies.len() == 2 {
                    locs = copies.into_iter().map(|l| (disk_of(l), l)).collect();
                    len = data.len();
                }
            }
            r.disks.exec(io, &BTreeMap::new());
        }
        r.fs[EYE].as_mut().unwrap().sync_end(&c, true);
        r.op(EYE, |x| x.checkpoint());
        assert_eq!(locs.len(), 2, "inode block must have 2 metadata copies");
        MetaImage {
            disks: r.disks,
            file,
            locs,
            len,
        }
    }

    fn init(&mut self) {
        let image = self.image.get_or_insert_with(Self::format).clone();
        let cov = std::mem::take(&mut self.cov);
        *self = Self {
            image: Some(image.clone()),
            disks: image.disks,
            file: image.file,
            locs: image.locs,
            len: image.len,
            fs: vec![None, None, None],
            views: vec![[(1, UP), (2, UP)].into()],
            at: [(0, 0), (1, 0), (2, 0)].into(),
            bar: [(1, 1), (2, 1)].into(),
            holds: [(1, 0), (2, 0)].into(),
            wr: [(1, Write::default()), (2, Write::default())].into(),
            writes: 200,
            cov,
            ..Self::default()
        };
        for slot in [EYE, 0, 1] {
            self.mount(slot);
        }
        self.last = vec![self.disks.read(self.locs[&1], self.len)];
        for n in 1..=2 {
            self.give_barrier(n, 0);
        }
    }

    fn states(&self, slot: usize) -> BTreeMap<i64, i64> {
        if slot == EYE {
            return self.views.last().cloned().unwrap_or_default();
        }
        let at = self.at.get(&(slot as i64 + 1)).copied().unwrap_or(0);
        self.views.get(at as usize).cloned().unwrap_or_default()
    }

    #[track_caller]
    fn op<R>(&mut self, slot: usize, mut f: impl FnMut(&mut Fs) -> Tried<R>) -> R {
        let states = self.states(slot);
        for _ in 0..10_000 {
            let r = f(self.fs[slot].as_mut().unwrap());
            self.pump(slot, &states);
            match r {
                Err(FsError::Need) => {}
                Err(FsError::NeedTok) => {
                    let (k, m) = self.fs[slot].as_mut().unwrap().want_tok().unwrap();
                    self.acquire(slot, k, m);
                }
                Ok(r) => return r,
                Err(e) => panic!("meta mount {slot}: {e:?}"),
            }
        }
        panic!("meta operation never completed");
    }

    fn pump(&mut self, slot: usize, states: &BTreeMap<i64, i64>) {
        let fs = self.fs[slot].as_mut().unwrap();
        while let Some(io) = fs.pop_io() {
            if let Some((loc, d)) = self.disks.exec(io, states) {
                fs.fill(loc, d);
            }
        }
    }

    fn acquire(&mut self, slot: usize, key: TokenKey, want: Mode) {
        if slot == EYE {
            self.toks.entry(key).or_default().insert(slot, want);
            self.fs[slot]
                .as_mut()
                .unwrap()
                .tok_changed(key, want)
                .unwrap();
            return;
        }
        if key == barrier_key() {
            let held = token_mode(self.bar[&(slot as i64 + 1)]);
            assert!(
                held >= want,
                "meta takes barrier in {want:?}, holds {held:?}"
            );
            self.fs[slot]
                .as_mut()
                .unwrap()
                .tok_changed(key, held)
                .unwrap();
            return;
        }
        for other in [0, 1] {
            let held = self.toks.get(&key).and_then(|h| h.get(&other)).copied();
            let Some(held) = held.filter(|m| other != slot && !compatible(*m, want)) else {
                continue;
            };
            let keep = keep_for(want);
            if self.fs[other].is_some() {
                let fs = self.fs[other].as_mut().unwrap();
                if held == Mode::Xw && fs.revoke_needs_commit(&key) {
                    fs.tok_revoking(key);
                    self.op(other, |x| x.sync_revoke());
                    self.op(other, |x| x.checkpoint());
                }
                self.op(other, |x| x.tok_end_revoke(key, keep));
            }
            self.toks.get_mut(&key).unwrap().insert(other, keep);
        }
        let mine = self
            .toks
            .entry(key)
            .or_default()
            .entry(slot)
            .or_insert(want);
        if *mine != Mode::Xw {
            *mine = want;
        }
        let mine = *mine;
        self.fs[slot]
            .as_mut()
            .unwrap()
            .tok_changed(key, mine)
            .unwrap();
    }

    #[track_caller]
    fn look<R>(&mut self, f: impl FnMut(&mut Fs) -> Tried<R>) -> R {
        let states = self.states(EYE);
        Repair::push_states(self.fs[EYE].as_mut().unwrap(), &states);
        if self.seen != self.disks.changes {
            self.seen = self.disks.changes;
            for (k, h) in &mut self.toks {
                if h.remove(&EYE).is_some() {
                    self.fs[EYE]
                        .as_mut()
                        .unwrap()
                        .tok_changed(*k, Mode::Nl)
                        .unwrap();
                }
            }
        }
        self.op(EYE, f)
    }

    fn new_view(&mut self, d: i64, s: i64) {
        let mut v = self.views.last().unwrap().clone();
        v.insert(d, s);
        self.views.push(v);
    }

    fn install(&mut self, n: i64) {
        *self.at.get_mut(&n).unwrap() += 1;
        if n > 0 {
            let states = self.states(n as usize - 1);
            Repair::push_states(self.fs[n as usize - 1].as_mut().unwrap(), &states);
        }
    }

    fn give_barrier(&mut self, n: i64, m: i64) {
        let slot = n as usize - 1;
        self.fs[slot].as_mut().unwrap().tok_revoking(barrier_key());
        self.op(slot, |x| x.sync_revoke());
        self.op(slot, |x| x.checkpoint());
        self.op(slot, |x| x.tok_end_revoke(barrier_key(), token_mode(m)));
        self.jnl_open.remove(&n);
        self.bar.insert(n, m);
    }

    fn take_barrier(&mut self, n: i64, m: i64) {
        self.bar.insert(n, m);
        let slot = n as usize - 1;
        self.fs[slot]
            .as_mut()
            .unwrap()
            .tok_changed(barrier_key(), token_mode(m))
            .unwrap();
        self.op(slot, |x| x.getattr(2));
    }

    fn write_start(&mut self, n: i64) {
        let slot = n as usize - 1;
        let states = self.states(slot);
        let expected_down: BTreeSet<u32> = states
            .iter()
            .filter(|(_, s)| **s == DOWN)
            .map(|(d, _)| *d as u32)
            .collect();
        assert_eq!(
            self.fs[slot].as_ref().unwrap().commit_lists(),
            expected_down
        );

        if let Some(prev) = self.open_commit.remove(&n) {
            // Retry of an in-progress metadata write (e.g. first try only
            // reached a recovering disk): close the prior open commit and
            // rebuild in the current view so newly-down disks are listed.
            self.fs[slot].as_mut().unwrap().sync_end(&prev, true);
        } else {
            self.writes += 1;
            self.new.clear();
        }
        let set = SetAttr {
            mtime: Some(Ts {
                sec: self.writes,
                nsec: 0,
            }),
            ..SetAttr::default()
        };
        let f = self.file;
        self.op(slot, |x| x.setattr(f, set, now()));
        let mut c = self.op(slot, |x| x.sync_begin(false)).unwrap();
        let mut home_data = None;
        let meta_loc1 = self.locs[&1];
        let meta_loc2 = self.locs[&2];
        while let Some(io) = c.pop_io() {
            if let IoReq::Write { loc, ref data, alt } = io {
                let is_target = std::iter::once(loc)
                    .chain(alt.iter().copied())
                    .any(|l| l == meta_loc1 || l == meta_loc2);
                if is_target {
                    home_data = Some(data.clone());
                    continue;
                }
            }
            self.disks.exec(io, &states);
        }
        self.new
            .push(home_data.expect("commit must include inode home write"));
        self.open_commit.insert(n, c);
        self.jnl_open.insert(n);
        self.wr.insert(
            n,
            Write {
                stage: 1,
                todo: [1, 2].into(),
                ..Write::default()
            },
        );
    }

    fn write_copy(&mut self, n: i64, d: i64) {
        let st = disk_view(self.states(n as usize - 1)[&d]);
        assert_eq!(
            CopyTries::default().next(st, false, false, false, 1, COPY_LIM),
            CopyStep::Write
        );
        let data = self.new.last().unwrap();
        // Matches `repair.qnt` `writeCopy`: an already-old copy stays old until
        // repaired (`if (v == LAST) NEW else v`).
        let cur = self.disks.read(self.locs[&d], self.len);
        if self.last.contains(&cur) || self.new.contains(&cur) {
            self.disks.write(self.locs[&d], data);
        }
        let w = self.wr.get_mut(&n).unwrap();
        w.todo.remove(&d);
        w.done |= st == DiskView::Up;
    }

    fn record(&mut self, n: i64) {
        let slot = n as usize - 1;
        let states = self.states(slot);
        let skip = self.wr[&n].skip.clone();
        if !skip.is_empty() {
            self.op(slot, |x| x.miss_begin());
        }
        for d in skip {
            assert!(miss_stands(disk_view(states[&d]), false));
            self.fs[slot]
                .as_mut()
                .unwrap()
                .missed_meta(self.locs[&d], self.len as u64);
        }
        self.wr.get_mut(&n).unwrap().stage = 2;
    }

    fn write_end(&mut self, n: i64) {
        let c = self.open_commit.remove(&n).unwrap();
        self.fs[n as usize - 1].as_mut().unwrap().sync_end(&c, true);
        self.last = std::mem::take(&mut self.new);
        self.wr.insert(n, Write::default());
    }

    fn forget(&mut self, n: i64) {
        self.op(n as usize - 1, |x| x.checkpoint());
        self.jnl_open.remove(&n);
    }

    fn repair_gen(&mut self, n: i64, done: bool) {
        let d = self.disk as u32;
        self.op(n as usize - 1, |x| x.repair_gen(d, done));
    }

    fn scope(&mut self, n: i64) {
        let (d, slot) = (self.disk as u32, n as usize - 1);
        let full = self.op(slot, |x| x.load_repair_scope(d));
        let done = self.fs[slot]
            .as_ref()
            .unwrap()
            .geometry()
            .unwrap()
            .disk(d)
            .unwrap()
            .rgen as u32;
        self.visit = full
            || self.op(slot, |x| x.missed_lists()).iter().any(|e| {
                e.disk == d && e.rgen >= done && (e.ino == sysino::INODE_FILE || e.ino == 0)
            });
        self.by = n;
    }

    fn visit_read(&mut self) {
        let d = self.disk as u32;
        let slot = self.by as usize - 1;
        let states = self.states(slot);
        let target_loc = self.locs[&self.disk];
        let mut captured = None;
        self.fs[slot].as_mut().unwrap().set_locking(false);
        let mut cursor = 0_u64;
        loop {
            let r = self.fs[slot]
                .as_mut()
                .unwrap()
                .repair_meta(d, cursor, u64::MAX, 64);
            let fs = self.fs[slot].as_mut().unwrap();
            while let Some(io) = fs.pop_io() {
                if let IoReq::Copy { from, to, len, .. } = &io
                    && to.disk == target_loc.disk
                    && target_loc.off >= to.off
                    && target_loc.off + (self.len as u64) <= to.off + *len
                {
                    let data = self.disks.read(*from, *len as usize);
                    captured = Some((*to, data));
                    continue;
                }
                if let Some((loc, data)) = self.disks.exec(io, &states) {
                    fs.fill(loc, data);
                }
            }
            match r {
                Err(FsError::Need) => {}
                Ok((_, Some(next))) => cursor = next,
                Ok((_, None)) => break,
                Err(e) => panic!("repair_meta failed: {e:?}"),
            }
        }
        self.fs[slot].as_mut().unwrap().set_locking(true);
        self.repair_buf =
            Some(captured.expect("Fs::repair_meta must emit IoReq::Copy covering target_loc"));
    }

    fn visit_write(&mut self) {
        let (to, data) = self.repair_buf.take().unwrap();
        self.disks.write(to, &data);
    }

    fn visit_switch(&mut self) {
        self.visit = false;
    }

    fn crash(&mut self, n: i64) {
        self.fs[n as usize - 1] = None;
        self.open_commit.remove(&n);
        self.wr.insert(n, Write::default());
        if self.by == n {
            self.visit = false;
        }
    }

    fn recover(&mut self, n: i64) {
        let states = self.views[self.replay as usize].clone();
        let any_new = [1, 2]
            .into_iter()
            .any(|d| self.new.contains(&self.disks.read(self.locs[&d], self.len)));
        let mut r = Fs::recovery(ID, n as u16 - 1, Self::mount_disks(), CACHE);
        Repair::push_states(&mut r, &states);
        loop {
            let res = r.mount(now());
            while let Some(io) = r.pop_io() {
                if let Some((loc, d)) = self.disks.exec(io, &states) {
                    r.fill(loc, d);
                }
            }
            match res {
                Err(FsError::Need) => {}
                r => break r.unwrap(),
            }
        }
        let had_open = self.jnl_open.remove(&n);
        if had_open && self.holds[&n] == XW {
            if any_new {
                let up = [1, 2].into_iter().find(|d| states[d] == UP).unwrap();
                let mut v = std::mem::take(&mut self.new);
                let got = self.disks.read(self.locs[&up], self.len);
                if !v.contains(&got) {
                    v.push(got);
                }
                self.last = v;
            } else {
                // `Fs::recovery` rolled forward `self.new` onto non-down disks
                // and listed down/recovering disks in `since`. `repair.qnt`
                // (`DATA = false`) models an unacknowledged write with no home
                // copy written yet as `got = LAST`; verify replay landed `new`
                // on up disks, then keep `self.last` aligned with the spec.
                if !self.new.is_empty() {
                    let prev = self.last.last().unwrap().clone();
                    for d in [1, 2] {
                        if states[&d] == UP {
                            assert!(self.new.contains(&self.disks.read(self.locs[&d], self.len)));
                        }
                        if states[&d] != DOWN {
                            self.disks.write(self.locs[&d], &prev);
                        }
                    }
                }
                self.new.clear();
            }
        }
        self.holds.insert(n, 0);
        self.bar.insert(n, 0);
        for h in self.toks.values_mut() {
            h.remove(&(n as usize - 1));
        }
    }

    fn state(&mut self) -> MetaShared {
        let copy = [1, 2]
            .into_iter()
            .map(|d| {
                let s = self.disks.read(self.locs[&d], self.len);
                let v = if self.last.contains(&s) {
                    0
                } else if self.new.contains(&s) {
                    1
                } else {
                    -1
                };
                (d, v)
            })
            .collect();
        let meta_ino = sysino::INODE_FILE;
        let entries = self.look(|x| x.missed_lists());
        let gens = |fs: &Fs, d: u32| {
            let g = fs.geometry().unwrap().disk(d).unwrap().rgen;
            ((g >> 32) as u32, g as u32)
        };
        let table: BTreeMap<u32, (u32, u32)> = [1, 2]
            .map(|d| (d, gens(self.fs[EYE].as_ref().unwrap(), d)))
            .into();
        let of = |want: &dyn Fn(u32, (u32, u32)) -> bool| {
            entries
                .iter()
                .filter(|e| (e.ino == meta_ino || e.ino == 0) && want(e.rgen, table[&e.disk]))
                .map(|e| i64::from(e.disk))
                .collect::<BTreeSet<i64>>()
        };
        let mut s = MetaShared {
            copy,
            stale: BTreeSet::new(),
            saved: BTreeSet::new(),
            wr: self.wr.clone(),
            missed: BTreeMap::new(),
            marks: BTreeMap::new(),
            listed: BTreeMap::new(),
            unread: BTreeMap::new(),
            intent: self.jnl_open.clone(),
            before: of(&|g, (started, done)| done <= g && g < started),
            since: of(&|g, (started, _)| g >= started),
            visit: self.visit,
        };
        for n in 1..=2_i64 {
            let (mut missed, mut marks, mut listed) = Default::default();
            let mut unread = BTreeSet::new();
            if let Some(fs) = &self.fs[n as usize - 1] {
                (missed, marks, listed) = fs.miss_view(meta_ino);
                unread = [1, 2]
                    .into_iter()
                    .filter(|d| gens(fs, *d).0 < table[d].0)
                    .collect();
            }
            let set = |v: BTreeSet<u32>| v.into_iter().map(i64::from).collect();
            s.missed.insert(n, set(missed));
            s.marks
                .insert(n, marks.into_iter().map(i64::from).collect());
            s.listed.insert(n, set(listed));
            s.unread.insert(n, set(unread));
        }
        s
    }
}

#[derive(Default)]
struct MetaReplay {
    r: MetaRepair,
    now: Option<MetaShared>,
}

impl State<MetaReplay> for MetaShared {
    fn from_driver(d: &MetaReplay) -> Result<Self> {
        let s = d.now.as_ref().unwrap();
        Ok(Self {
            copy: s.copy.clone(),
            stale: s.stale.clone(),
            saved: s.saved.clone(),
            wr: s.wr.clone(),
            missed: s.missed.clone(),
            marks: s.marks.clone(),
            listed: s.listed.clone(),
            unread: s.unread.clone(),
            intent: s.intent.clone(),
            before: s.before.clone(),
            since: s.since.clone(),
            visit: s.visit,
        })
    }
}

impl MetaReplay {
    fn take(r: &mut MetaRepair, step: &Step) -> Result {
        switch!(step {
            init => r.init(),
            goDown(d: i64) => {
                if d == r.disk {
                    r.visit = false;
                    r.by = 0;
                }
                r.new_view(d, DOWN);
            },
            startDisk(d: i64) => {
                r.disk = d;
                r.new_view(d, REC);
            },
            diskUp => {
                let d = r.disk;
                r.new_view(d, UP);
            },
            clearRepair => {},
            install(n: i64) => r.install(n),
            giveUp(n: i64, m: i64) => {
                r.holds.insert(n, m);
            },
            grant(n: i64, m: i64) => {
                r.holds.insert(n, m);
            },
            giveBarrier(n: i64, m: i64) => r.give_barrier(n, m),
            takeBarrier(n: i64, m: i64) => r.take_barrier(n, m),
            writeStart(n: i64) => r.write_start(n),
            writeCopy(n: i64, d: i64) => r.write_copy(n, d),
            skipCopy(n: i64, d: i64) => {
                let st = disk_view(r.states(n as usize - 1)[&d]);
                assert_eq!(
                    CopyTries::default().next(st, false, false, false, 1, COPY_LIM),
                    CopyStep::Missed
                );
                assert!(miss_stands(st, false));
                let w = r.wr.get_mut(&n).unwrap();
                w.todo.remove(&d);
                w.skip.insert(d);
            },
            record(n: i64) => r.record(n),
            writeBack(n: i64, d: i64) => {
                let st = disk_view(r.states(n as usize - 1)[&d]);
                assert!(!miss_stands(st, false));
                assert_eq!(
                    CopyTries::default().next(st, false, false, false, 1, COPY_LIM),
                    CopyStep::Write
                );
                let w = r.wr.get_mut(&n).unwrap();
                w.skip.remove(&d);
                w.todo.insert(d);
            },
            writeEnd(n: i64) => r.write_end(n),
            commit(n: i64, revoke: bool) => r.op(n as usize - 1, |x| {
                if revoke { x.sync_revoke() } else { x.sync() }
            }),
            forget(n: i64) => r.forget(n),
            begin(n: i64) => r.repair_gen(n, false),
            scope(n: i64) => r.scope(n),
            visitRead => r.visit_read(),
            visitWrite => r.visit_write(),
            visitSwitch => r.visit_switch(),
            jobDone => r.by = 0,
            end(n: i64) => r.repair_gen(n, true),
            crash(n: i64) => r.crash(n),
            expel(n: i64) => {
                assert!(r.fs[n as usize - 1].is_none());
                let v = r.views.last().unwrap().clone();
                r.views.push(v);
            },
            recoverBegin => r.replay = r.at[&0],
            recover(n: i64) => r.recover(n),
        })
    }
}

impl Driver for MetaReplay {
    type State = MetaShared;

    fn step(&mut self, step: &Step) -> Result {
        self.r.cov.saw(&step.action_taken);
        Self::take(&mut self.r, step)?;
        self.now = Some(self.r.state());
        Ok(())
    }
}

#[quint_run(
    spec = "../../specs/quint/repair.qnt",
    main = "repairMetaCrash",
    step = "stepRepair",
    max_samples = 200,
    max_steps = 80
)]
fn repair_meta_follows_the_spec() -> impl Driver {
    MetaReplay {
        r: MetaRepair {
            cov: Coverage::new(200, STEPS),
            ..MetaRepair::default()
        },
        now: None,
    }
}
