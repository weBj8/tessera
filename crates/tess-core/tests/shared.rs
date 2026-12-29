#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::needless_range_loop
)]

//! Several nodes share one file system through per-unit metadata tokens
//! (§9.1): an in-memory token server grants and revokes keys exactly as
//! the kernel does (sync, checkpoint, drop), and a model checks that every
//! node always sees the same namespace, across crashes and recovery.

use std::collections::{BTreeMap, BTreeSet};

use tess_core::fs::cache::Loc;
use tess_core::fs::mkfs::{MkfsDisk, MkfsParams, mkfs};
use tess_core::fs::{Fs, FsError, IoReq, MountDisk, NewInode, SetAttr};
use tess_core::tok::{compatible, keep_for};
use tess_format::inode::{Ts, mode};
use tess_format::label::NsdLabel;
use tess_proto::types::{Mode, TokenKey};

const ROOT: u64 = 2;
const MB: u64 = 1 << 20;

fn now() -> Ts {
    Ts { sec: 100, nsec: 0 }
}

struct Cluster {
    disks: Vec<Vec<u8>>,
    labels: Vec<NsdLabel>,
    fs_id: [u8; 16],
    nodes: Vec<Option<Fs>>,
    /// Token table: key → (node, mode) holders.
    toks: BTreeMap<TokenKey, BTreeMap<usize, Mode>>,
    /// Disks down for a recovery handle.
    recover_down: Option<BTreeSet<u32>>,
    /// Disks lost (their contents gone): reads skip them.
    lost: BTreeSet<u32>,
    /// Nodes whose tokens are held for recovery.
    failed: BTreeSet<usize>,
    revokes: u64,
    /// Every key revoked, with the node it was revoked from, in order.
    revoked: Vec<(usize, TokenKey)>,
    /// Revokes that committed and checkpointed first.
    revoke_commits: u64,
    /// Revokes whose checkpoint was for their key alone, other units
    /// left dirty (`Fs::checkpoint_key`).
    keyed_checkpoints: u64,
    /// Lazy commits on every node (the write cache, §8.6).
    lazy: bool,
    /// Every token asked for (want_tok), in order.
    asked: Vec<(TokenKey, Mode)>,
    /// Disk reads done.
    reads: u64,
    /// Grant with every record unit asked for the keys of the next inodes
    /// (the kernel's token prefetch).
    prefetch: bool,
    /// Disks of the file system (the others are spare NSDs to add).
    fs_disks: usize,
    /// Optional simulated allocation manager (§10.7).
    alloc_mgr: Option<tess_core::allocmgr::AllocMgr>,
}

impl Cluster {
    fn new(n: usize) -> Self {
        Self::with_disks(n, 2)
    }

    /// `n` nodes on a file system over the first `fs_disks` of two disks.
    fn with_disks(n: usize, fs_disks: usize) -> Self {
        Self::build(n, fs_disks, 1)
    }

    /// `n` nodes on three disks of failure groups 1, 2 and 3 (a
    /// descriptor quorum survives one down), every data and metadata
    /// block with `copies` copies.
    fn with_copies(n: usize, copies: u8) -> Self {
        Self::build(n, 3, copies)
    }

    fn build(n: usize, fs_disks: usize, copies: u8) -> Self {
        Self::build_disks(n, if fs_disks > 2 { 3 } else { 2 }, fs_disks, copies)
    }

    /// [`Cluster::build`] with `n_disks` disks, the file system on the
    /// first `fs_disks` (the others to add).
    fn build_disks(n: usize, n_disks: usize, fs_disks: usize, copies: u8) -> Self {
        Self::build_on(n, n_disks, fs_disks, copies, None)
    }

    /// [`Cluster::build_disks`] on disks that hold `used` already (what
    /// they held is not cleared: a file system made on disks that had
    /// one).
    fn build_on(
        n: usize,
        n_disks: usize,
        fs_disks: usize,
        copies: u8,
        used: Option<Vec<Vec<u8>>>,
    ) -> Self {
        let sizes = &[96 * MB, 96 * MB, 96 * MB][..n_disks];
        let labels: Vec<NsdLabel> = sizes
            .iter()
            .enumerate()
            .map(|(i, s)| NsdLabel::new([i as u8 + 1; 16], [9; 16], *s, 4096, 1).unwrap())
            .collect();
        let mut c = Self {
            disks: used.unwrap_or_else(|| sizes.iter().map(|s| vec![0; *s as usize]).collect()),
            labels,
            fs_id: [0; 16],
            nodes: Vec::new(),
            toks: BTreeMap::new(),
            recover_down: None,
            lost: BTreeSet::new(),
            failed: BTreeSet::new(),
            revokes: 0,
            revoked: Vec::new(),
            revoke_commits: 0,
            keyed_checkpoints: 0,
            lazy: false,
            asked: Vec::new(),
            reads: 0,
            prefetch: false,
            fs_disks,
            alloc_mgr: None,
        };
        let mut p = MkfsParams::new([0x5a; 16], b"test", [3; 16], n as u32, 1_000_000_000);
        p.journal_bytes = 2 * MB;
        p.quota = true;
        p.repl_data = copies;
        p.max_repl_data = copies.max(2);
        p.repl_meta = copies;
        p.max_repl_meta = copies.max(2);
        let md: Vec<MkfsDisk> = c
            .labels
            .iter()
            .take(fs_disks)
            .enumerate()
            .map(|(i, l)| {
                let mut m = MkfsDisk::new(*l, i as u32 + 1);
                m.fg = i as u32 + 1;
                m
            })
            .collect();
        for r in mkfs(&p, &md).unwrap() {
            c.exec(r);
        }
        c.fs_id = p.fs_id;
        for i in 0..n {
            c.nodes.push(None);
            c.mount(i);
        }
        c
    }

    fn mdisks(&self) -> Vec<MountDisk> {
        self.labels
            .iter()
            .take(self.fs_disks)
            .enumerate()
            .map(|(i, l)| MountDisk {
                index: i as u32 + 1,
                nsd_id: l.nsd_id,
                data_start: l.data_start,
            })
            .collect()
    }

    fn exec(&mut self, r: IoReq) -> Option<(Loc, Vec<u8>)> {
        let get = |disks: &Vec<Vec<u8>>, l: Loc, n: usize| {
            let d = &disks[tess_core::fs::split_disk(l.disk).0 as usize - 1];
            d[l.off as usize..l.off as usize + n].to_vec()
        };
        let put = |disks: &mut Vec<Vec<u8>>, l: Loc, b: &[u8]| {
            let d = &mut disks[tess_core::fs::split_disk(l.disk).0 as usize - 1];
            d[l.off as usize..l.off as usize + b.len()].copy_from_slice(b);
        };
        match r {
            // The kernel reads the first copy not on a disk it knows is
            // down (§12.3).
            IoReq::Read { loc, len, alt } => {
                let at = core::iter::once(&loc)
                    .chain(alt.iter())
                    .find(|l| !self.lost.contains(&tess_core::fs::split_disk(l.disk).0))
                    .copied()
                    .unwrap_or(loc);
                Some((loc, get(&self.disks, at, len as usize)))
            }
            IoReq::Write { loc, data, alt } => {
                for l in core::iter::once(&loc).chain(alt.iter()) {
                    put(&mut self.disks, *l, &data);
                }
                None
            }
            IoReq::Zero { loc, len, alt } => {
                let z = vec![0u8; len as usize];
                for l in core::iter::once(&loc).chain(alt.iter()) {
                    put(&mut self.disks, *l, &z);
                }
                None
            }
            IoReq::Copy {
                from, to, alt, len, ..
            } => {
                let b = get(&self.disks, from, len as usize);
                for l in core::iter::once(&to).chain(alt.iter()) {
                    put(&mut self.disks, *l, &b);
                }
                None
            }
            IoReq::Flush { .. } | IoReq::FlushData | IoReq::FlushFiles => None,
        }
    }

    fn pump(&mut self, i: usize) {
        loop {
            let Some(r) = self.nodes[i].as_mut().unwrap().pop_io() else {
                return;
            };
            if let Some((loc, d)) = self.exec(r) {
                self.reads += 1;
                self.nodes[i].as_mut().unwrap().fill(loc, d);
            }
        }
    }

    /// Give up `key` on node `j` down to `keep` (the kernel's revoke).
    fn revoke(&mut self, j: usize, key: TokenKey, keep: Mode) {
        self.revokes += 1;
        self.revoked.push((j, key));
        let held = self.toks[&key][&j];
        // The barrier's holders always commit and checkpoint: its new
        // holder may change anything; another key in XW only when its
        // units are dirty or in the replay (as the kernel does).
        let barrier = key == tess_core::fs::barrier_key();
        if barrier
            || (held == Mode::Xw && self.nodes[j].as_ref().unwrap().revoke_needs_commit(&key))
        {
            self.revoke_commits += 1;
            // As the kernel: the commit's I/O ran without the mount lock
            // and other operations dirtied their units meanwhile, so the
            // checkpoint is for this key alone when its units are clean
            // (here: whatever else is dirty stays dirty).
            let keyed = !barrier
                && self.nodes[j]
                    .as_mut()
                    .unwrap()
                    .checkpoint_key(&key)
                    .unwrap();
            if keyed {
                self.keyed_checkpoints += 1;
            }
            // A commit may read (its missed-update list, §12.4), never
            // take a token: Need is retried, NeedTok is a bug.
            loop {
                if keyed {
                    break;
                }
                let r = self.nodes[j].as_mut().unwrap().sync();
                self.pump(j);
                match r {
                    Err(FsError::Need) => continue,
                    r => {
                        if r.is_err() {
                            let w = self.nodes[j].as_mut().unwrap().want_tok();
                            panic!("commit of node {j} revoking {key:?}: {r:?} wants {w:?}");
                        }
                        break;
                    }
                }
            }
            if !keyed {
                self.nodes[j].as_mut().unwrap().checkpoint().unwrap();
            }
            self.pump(j);
        }
        if self.alloc_mgr.is_some()
            && held == Mode::Xw
            && keep != Mode::Xw
            && matches!(
                key,
                TokenKey::AllocRegion { .. } | TokenKey::InoRegion { .. }
            )
            && self.nodes[j]
                .as_ref()
                .unwrap()
                .alloc_has_region_changes(&key)
        {
            self.alloc_sync_node(j, false);
        }
        // As the kernel (§9.4): a key is given up only when no read asked
        // for under it is queued; the queued ones are run first.
        while keep == Mode::Nl && self.nodes[j].as_ref().unwrap().tok_reads_pending(&key) {
            self.pump(j);
        }
        self.nodes[j]
            .as_mut()
            .unwrap()
            .tok_changed(key, keep)
            .unwrap();
        let h = self.toks.get_mut(&key).unwrap();
        if keep == Mode::Nl {
            h.remove(&j);
        } else {
            h.insert(j, keep);
        }
    }

    /// Grant `key` in `mode` to node `i`, revoking conflicting holders.
    /// `false` if a holder failed and is not recovered yet.
    fn acquire(&mut self, i: usize, key: TokenKey, want: Mode) -> bool {
        let holders: Vec<(usize, Mode)> = self
            .toks
            .get(&key)
            .map(|h| h.iter().map(|(n, m)| (*n, *m)).collect())
            .unwrap_or_default();
        for (j, m) in holders {
            if j != i && !compatible(m, want) {
                if self.failed.contains(&j) {
                    return false;
                }
                self.revoke(j, key, keep_for(want));
            }
        }
        let e = self
            .toks
            .entry(key)
            .or_default()
            .entry(i)
            .or_insert(Mode::Nl);
        if *e != Mode::Xw {
            *e = want;
        }
        let m = *e;
        self.nodes[i].as_mut().unwrap().tok_changed(key, m).unwrap();
        true
    }

    fn alloc_sync_node(&mut self, i: usize, allow_recount: bool) {
        for _ in 0..8 {
            let (id, rep) = loop {
                let r = if allow_recount {
                    self.nodes[i].as_mut().unwrap().alloc_report()
                } else {
                    self.nodes[i].as_mut().unwrap().alloc_report_quick()
                };
                self.pump(i);
                match r {
                    Ok(v) => break v,
                    Err(FsError::Need) => continue,
                    Err(e) => panic!("alloc_report on node {i}: {e:?}"),
                }
            };
            let toks = &self.toks;
            let sum = self.alloc_mgr.as_mut().unwrap().report(
                i as u32 + 1,
                &rep,
                |k| {
                    toks.get(k)
                        .and_then(|h| h.get(&i))
                        .is_some_and(|m| *m != Mode::Nl)
                },
                1_000_000_000,
            );
            let peer_xw: Vec<(u16, u32)> = self
                .toks
                .iter()
                .filter_map(|(k, h)| match *k {
                    TokenKey::AllocRegion { pool, region }
                        if h.iter().any(|(&n, &m)| n != i && m == Mode::Xw) =>
                    {
                        Some((pool, region))
                    }
                    _ => None,
                })
                .collect();
            self.nodes[i]
                .as_mut()
                .unwrap()
                .alloc_summary_ext(id, Some((sum, peer_xw)));
            if !allow_recount || !self.nodes[i].as_ref().unwrap().alloc_report_due() {
                break;
            }
        }
    }

    /// Run an operation on node `i` until it needs nothing more.
    fn op<R>(
        &mut self,
        i: usize,
        mut f: impl FnMut(&mut Fs) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        for _ in 0..10_000 {
            let r = f(self.nodes[i].as_mut().unwrap());
            self.pump(i);
            match r {
                Err(FsError::Need) => {}
                Err(FsError::NeedAlloc) => {
                    self.alloc_sync_node(i, false);
                }
                // A disk added while mounted: open it (the kernel's
                // tess_disks_grow).
                Err(FsError::NeedDisk) => {
                    let n = self.nodes[i].as_ref().unwrap().n_mount_disks();
                    let Some(md) = self.mdisks().get(n).copied() else {
                        return Err(FsError::NeedDisk);
                    };
                    self.nodes[i].as_mut().unwrap().disk_joined(md);
                }
                Err(FsError::NeedTok) => {
                    let (k, m) = self.nodes[i].as_mut().unwrap().want_tok().unwrap();
                    self.asked.push((k, m));
                    if !self.acquire(i, k, m) {
                        return Err(FsError::NeedTok);
                    }
                    if self.prefetch && matches!(k, TokenKey::InodeRec { .. }) {
                        let extra = self.nodes[i].as_mut().unwrap().next_inode_keys(20, true);
                        for x in extra.into_iter().take(60) {
                            if self.toks.get(&x).is_none_or(|h| h.keys().all(|n| *n == i)) {
                                self.acquire(i, x, Mode::Xw);
                            }
                        }
                    }
                }
                r => return r,
            }
        }
        panic!("operation never completed");
    }

    fn mount(&mut self, i: usize) {
        let mut f = Fs::new(
            self.fs_id,
            i as u16,
            i as u32,
            self.nodes.len() as u32,
            self.mdisks(),
            64 * MB as usize,
        );
        f.set_locking(true);
        f.set_lazy_home(self.lazy);
        self.nodes[i] = Some(f);
        self.op(i, |f| f.mount(now())).unwrap();
    }

    /// Node `i` dies: its unsynced changes and its home writes in flight
    /// are lost; another node replays its journal, then its tokens go.
    fn crash_and_recover(&mut self, i: usize) {
        self.nodes[i] = None;
        self.failed.insert(i);
        let mut r = Fs::recovery(self.fs_id, i as u16, self.mdisks(), 64 * MB as usize);
        // Files it was writing (range token in XW), as the kernel takes
        // them from the token server's table (§12.4a).
        let files = self
            .toks
            .iter()
            .filter_map(|(k, h)| match (k, h.get(&i)) {
                (TokenKey::Range { ino }, Some(Mode::Xw)) => Some(*ino),
                _ => None,
            })
            .collect();
        r.set_recover_files(files);
        if let Some(d) = &self.recover_down {
            r.set_down_disks(d.clone());
        }
        loop {
            let res = r.mount(now());
            let mut any = false;
            while let Some(io) = r.pop_io() {
                any = true;
                if let Some((loc, d)) = self.exec(io) {
                    r.fill(loc, d);
                }
            }
            match res {
                Err(FsError::Need) => continue,
                Ok(()) if !any => break,
                Ok(()) => break,
                Err(e) => panic!("recovery: {e:?}"),
            }
        }
        for h in self.toks.values_mut() {
            h.remove(&i);
        }
        self.failed.remove(&i);
        self.mount(i);
    }

    fn create(&mut self, i: usize, dir: u64, name: &str, m: u32) -> Result<u64, FsError> {
        let n = NewInode {
            mode: m,
            ..NewInode::default()
        };
        self.op(i, |f| f.create(dir, name.as_bytes(), n, now()))
            .map(|a| a.ino)
    }

    fn lookup(&mut self, i: usize, dir: u64, name: &str) -> Option<u64> {
        match self.op(i, |f| f.lookup(dir, name.as_bytes())) {
            Ok(a) => a.map(|a| a.ino),
            Err(FsError::NoEnt) => None,
            Err(e) => panic!("lookup {name}: {e:?}"),
        }
    }

    fn names(&mut self, i: usize, dir: u64) -> BTreeSet<String> {
        let mut pos = 0;
        let mut out = BTreeSet::new();
        loop {
            let (v, end) = self.op(i, |f| f.readdir(dir, pos, 7)).unwrap();
            for e in &v {
                out.insert(String::from_utf8(e.name.clone()).unwrap());
                pos = e.next;
            }
            if end {
                return out;
            }
        }
    }

    fn unlink(&mut self, i: usize, dir: u64, name: &str, rmdir: bool) -> Result<(), FsError> {
        let a = self.op(i, |f| f.unlink(dir, name.as_bytes(), rmdir, now()))?;
        if a.nlink == 0 {
            self.op(i, |f| f.free_inode(a.ino))?;
        }
        Ok(())
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn neighbour_records_of_system_inodes_stay_coherent() {
    // User inodes start at a record unit boundary: the unit of the last
    // system inode (the alloc map, read by every node all the time) holds
    // no user inode, so changing users' inodes never revokes it.
    let mut c = Cluster::new(2);
    let n = NewInode {
        mode: mode::S_IFREG | 0o644,
        ..NewInode::default()
    };
    // Node 1 caches the unit first (allocating reads the alloc map).
    c.create(1, ROOT, "warm", mode::S_IFREG | 0o644).unwrap();
    // Node 0 creates in its own (first) inode region.
    let a = c.op(0, |f| f.create(ROOT, b"first", n, now())).unwrap();
    assert_eq!(
        a.ino,
        tess_core::fs::geo::sysino::FIRST_USER,
        "first user inode"
    );
    assert_eq!(c.lookup(1, ROOT, "first"), Some(a.ino));
    let b = c.op(1, |f| f.getattr(a.ino)).unwrap();
    assert_eq!(b.generation, a.generation);
}

#[test]
fn nodes_share_the_namespace_through_unit_tokens() {
    let mut c = Cluster::new(3);
    // Private directories: after the first touch, no tokens move.
    let dirs: Vec<u64> = (0..3)
        .map(|i| {
            c.create(i, ROOT, &format!("n{i}"), mode::S_IFDIR | 0o755)
                .unwrap()
        })
        .collect();
    let before = c.revokes;
    for round in 0..20 {
        for i in 0..3 {
            c.create(i, dirs[i], &format!("f{round}"), mode::S_IFREG | 0o644)
                .unwrap();
        }
    }
    let moved = c.revokes - before;
    assert!(
        moved < 30,
        "private directories should not ping-pong tokens: {moved} revokes"
    );
    for i in 0..3 {
        for j in 0..3 {
            assert_eq!(c.names(i, dirs[j]).len(), 20);
        }
    }
    // A shared directory works, with tokens moving.
    for i in 0..3 {
        c.create(i, ROOT, &format!("s{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    let want: BTreeSet<String> = ["n0", "n1", "n2", "s0", "s1", "s2"]
        .map(String::from)
        .into();
    for i in 0..3 {
        assert_eq!(c.names(i, ROOT), want);
    }
}

#[test]
fn random_namespace_ops_with_crashes_match_a_model() {
    for seed in 1..9u64 {
        let mut c = Cluster::new(3);
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // Model: two shared directories and their entries (all files).
        let a = c.create(0, ROOT, "a", mode::S_IFDIR | 0o755).unwrap();
        let b = c.create(1, ROOT, "b", mode::S_IFDIR | 0o755).unwrap();
        let dirs = [a, b];
        let mut model: [BTreeSet<String>; 2] = Default::default();
        let mut unsynced: Vec<Vec<(usize, String, bool)>> = vec![Vec::new(); 3];
        for step in 0..300 {
            let i = rng.below(3) as usize;
            let d = rng.below(2) as usize;
            let name = format!("e{}", rng.below(40));
            match rng.below(10) {
                0..=4 => {
                    let r = c.create(i, dirs[d], &name, mode::S_IFREG | 0o644);
                    if model[d].contains(&name) {
                        assert_eq!(r, Err(FsError::Exist), "seed {seed} step {step}");
                    } else {
                        r.unwrap();
                        model[d].insert(name.clone());
                        unsynced[i].push((d, name, true));
                    }
                }
                5..=6 => {
                    let r = c.unlink(i, dirs[d], &name, false);
                    if model[d].remove(&name) {
                        r.unwrap();
                        unsynced[i].push((d, name, false));
                    } else {
                        assert_eq!(r, Err(FsError::NoEnt), "seed {seed} step {step}");
                    }
                }
                7 => {
                    // Rename across the two directories.
                    let to = format!("r{}", rng.below(40));
                    let r = c.op(i, |f| {
                        f.rename(
                            dirs[d],
                            name.as_bytes(),
                            dirs[1 - d],
                            to.as_bytes(),
                            0,
                            now(),
                        )
                    });
                    if !model[d].contains(&name) {
                        assert_eq!(r.err(), Some(FsError::NoEnt));
                    } else {
                        let rn = r.unwrap();
                        if let Some(v) = rn.victim
                            && v.nlink == 0
                        {
                            c.op(i, |f| f.free_inode(v.ino)).unwrap();
                        }
                        model[d].remove(&name);
                        model[1 - d].insert(to.clone());
                        unsynced[i].push((d, name, false));
                        unsynced[i].push((1 - d, to, true));
                    }
                }
                8 => {
                    c.nodes[i].as_mut().unwrap().sync().unwrap();
                    c.pump(i);
                    unsynced[i].clear();
                }
                _ => {
                    // Every node sees the model.
                    let j = rng.below(3) as usize;
                    for (k, dir) in dirs.iter().enumerate() {
                        assert_eq!(
                            c.names(j, *dir),
                            model[k],
                            "seed {seed} step {step} node {j} dir {k}"
                        );
                        if let Some(n) = model[k].iter().next() {
                            assert!(c.lookup(j, *dir, n).is_some());
                        }
                    }
                }
            }
            if step % 97 == 96 {
                // A node crashes: its unsynced changes may be lost, but
                // only if no other node depended on them (the token moved
                // after a sync). Re-derive the model from what survives.
                let v = rng.below(3) as usize;
                let touched: BTreeSet<(usize, String)> = unsynced[v]
                    .iter()
                    .map(|(d, n, _)| (*d, n.clone()))
                    .collect();
                c.crash_and_recover(v);
                for (k, dir) in dirs.iter().enumerate() {
                    let seen = c.names((v + 1) % 3, *dir);
                    // Only names the crashed node changed without a sync
                    // (and without another node needing them since) may
                    // differ from the model.
                    for n in model[k].symmetric_difference(&seen) {
                        assert!(
                            touched.contains(&(k, n.clone())),
                            "seed {seed} step {step}: {n} in dir {k} differs after node {v} crashed"
                        );
                    }
                    model[k] = seen;
                }
                for u in unsynced.iter_mut() {
                    u.clear();
                }
                for j in 0..3 {
                    for (k, dir) in dirs.iter().enumerate() {
                        assert_eq!(
                            c.names(j, *dir),
                            model[k],
                            "seed {seed} after crash, node {j}"
                        );
                    }
                }
            }
        }
        // Tokens went with other units of their holder dirty.
        assert!(c.keyed_checkpoints > 0, "seed {seed}");
        // Clean unmount everywhere, remount, same namespace.
        for i in 0..3 {
            c.op(i, |f| f.unmount(now())).unwrap();
        }
        for h in c.toks.values_mut() {
            h.clear();
        }
        for i in 0..3 {
            c.mount(i);
        }
        for (k, dir) in dirs.iter().enumerate() {
            assert_eq!(c.names(2, *dir), model[k], "seed {seed} after remount");
        }
    }
}

#[test]
fn quotas_hold_across_nodes() {
    use tess_core::fs::quota::{Limits, kind};
    let mut c = Cluster::new(3);
    let mk = |c: &mut Cluster, i: usize, dir: u64, name: &str, uid: u32| {
        let n = NewInode {
            mode: mode::S_IFREG | 0o644,
            uid,
            gid: 100,
            ..NewInode::default()
        };
        c.op(i, |f| f.create(dir, name.as_bytes(), n, now()))
            .map(|a| a.ino)
    };
    // Usage is counted on every node and summed.
    for i in 0..3 {
        for j in 0..5 {
            mk(&mut c, i, ROOT, &format!("u{i}-{j}"), 1000).unwrap();
        }
    }
    let q = c.op(1, |f| f.get_quota(kind::USER, 1000)).unwrap();
    assert_eq!(q.used_inodes, 15);
    let g = c.op(2, |f| f.get_quota(kind::GROUP, 100)).unwrap();
    assert_eq!(g.used_inodes, 15);
    // A hard inode limit of 20 holds although three nodes create at once.
    let l = Limits {
        hard_inodes: 20,
        ..Limits::default()
    };
    c.op(0, |f| f.set_quota(kind::USER, 1000, l, now()))
        .unwrap();
    let mut made = 0;
    for round in 0..10 {
        for i in 0..3 {
            match mk(&mut c, i, ROOT, &format!("v{i}-{round}"), 1000) {
                Ok(_) => made += 1,
                Err(FsError::Quota) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
    }
    assert_eq!(made, 5, "exactly up to the limit");
    // Other users are not affected; freeing makes room again.
    mk(&mut c, 0, ROOT, "other", 1001).unwrap();
    let ino = c.lookup(2, ROOT, "u0-0").unwrap();
    c.unlink(2, ROOT, "u0-0", false).unwrap();
    let _ = ino;
    mk(&mut c, 1, ROOT, "again", 1000).unwrap();
    assert_eq!(
        c.op(0, |f| f.get_quota(kind::USER, 1000))
            .unwrap()
            .used_inodes,
        20
    );
    let rep = c.op(0, |f| f.report_quota(kind::USER)).unwrap();
    assert_eq!(
        rep.iter()
            .map(|e| (e.id, e.used_inodes))
            .collect::<Vec<_>>(),
        vec![(1000, 20), (1001, 1)]
    );
    // Clean unmount everywhere, then an offline check agrees.
    for i in 0..3 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
    for h in c.toks.values_mut() {
        h.clear();
    }
    c.mount(0);
    let r = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A metadata block freed by one node may be reused for anything: no other
/// node may keep it cached. Node 1 reads a file's xattr block; node 0
/// shrinks the list back inline (freeing the block) and reuses the block
/// for new inodes; node 1 must then read those inodes, not its stale copy.
#[test]
fn freed_xattr_block_is_not_left_cached_elsewhere() {
    let mut c = Cluster::new(2);
    let f = c.create(0, ROOT, "x", mode::S_IFREG | 0o644).unwrap();
    let big = vec![7u8; 4000];
    c.op(0, |x| x.setxattr(f, b"user.big", Some(&big), 0, now()))
        .unwrap();
    assert_eq!(c.op(1, |x| x.getxattr(f, b"user.big")).unwrap(), big);
    c.op(0, |x| x.setxattr(f, b"user.big", None, 0, now()))
        .unwrap();
    c.op(0, |x| x.sync()).unwrap();
    // Reuse freed space: directories and files on node 0.
    let mut made = Vec::new();
    for k in 0..40 {
        let d = c
            .create(0, ROOT, &format!("d{k}"), mode::S_IFDIR | 0o755)
            .unwrap();
        for j in 0..4 {
            c.create(0, d, &format!("f{j}"), mode::S_IFREG | 0o644)
                .unwrap();
        }
        made.push(d);
        c.op(0, |x| x.sync()).unwrap();
    }
    for (k, d) in made.iter().enumerate() {
        assert_eq!(c.lookup(1, ROOT, &format!("d{k}")), Some(*d));
        assert_eq!(c.names(1, *d).len(), 4, "d{k}");
    }
    assert_eq!(
        c.op(1, |x| x.getxattr(f, b"user.big")),
        Err(FsError::NoData)
    );
}

/// Byte limits across nodes with data blocks mapped, refused, trimmed and
/// freed (the harness' quota step): usage stays equal to the inodes.
#[test]
fn byte_quota_usage_stays_exact() {
    use tess_core::fs::quota::{Limits, kind};
    let mut c = Cluster::new(3);
    let bs = c.nodes[0].as_ref().unwrap().block_size();
    let l = Limits {
        hard_bytes: 8 << 20,
        hard_inodes: 30,
        ..Limits::default()
    };
    c.op(0, |f| f.set_quota(kind::USER, 4242, l, now()))
        .unwrap();
    let mut files = Vec::new();
    for i in 0..3 {
        for j in 0..12 {
            let n = NewInode {
                mode: mode::S_IFREG | 0o644,
                uid: 4242,
                gid: 4242,
                ..NewInode::default()
            };
            match c.op(i, |f| {
                f.create(ROOT, format!("q{i}-{j}").as_bytes(), n, now())
            }) {
                Ok(a) => files.push((i, a.ino)),
                Err(FsError::Quota) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
    }
    assert_eq!(files.len(), 30);
    // One file grows from another node until the byte limit refuses.
    let (_, big) = files[0];
    let mut b = 0;
    loop {
        match c.op(2, |f| f.map(big, b, true)) {
            Ok(_) => b += 1,
            Err(FsError::Quota) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(b * bs <= 8 << 20 && b > 100, "{b}");
    // Truncate it in budgeted steps from another node, then grow again.
    while !c.op(1, |f| f.trim(big, 3, 7)).unwrap() {}
    for k in 3..10 {
        c.op(0, |f| f.map(big, k, true)).unwrap();
    }
    // Unlink some files everywhere.
    for (k, (_, ino)) in files.iter().enumerate().skip(1).step_by(4) {
        let name = format!("q{}-{}", k / 12, k % 12);
        let _ = ino;
        let i = k % 3;
        if c.lookup(i, ROOT, &name).is_some() {
            c.unlink(i, ROOT, &name, false).unwrap();
        }
    }
    for i in 0..3 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
    for h in c.toks.values_mut() {
        h.clear();
    }
    c.mount(0);
    let r = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A snapshot taken on one node (barrier token in XW) is seen by the
/// others when they get the barrier back; their later writes copy on
/// write, and every node reads the old state through the snapshot.
#[test]
fn snapshot_across_nodes() {
    let mut c = Cluster::new(3);
    let n = NewInode {
        mode: mode::S_IFREG | 0o644,
        ..NewInode::default()
    };
    let a = c.op(1, |f| f.create(ROOT, b"a", n, now())).unwrap().ino;
    let (loc, _) = c.op(1, |f| f.map(a, 0, true)).unwrap().unwrap();
    c.exec(IoReq::Write {
        loc,
        data: vec![1; 65536],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    c.op(1, |f| f.sync()).unwrap();
    c.op(0, |f| f.snapshot_create(b"s", now())).unwrap();
    // Node 2 changes the file: a new block, the old one stays.
    let (loc2, _) = c.op(2, |f| f.map(a, 0, true)).unwrap().unwrap();
    assert_ne!(loc2, loc);
    c.exec(IoReq::Write {
        loc: loc2,
        data: vec![2; 65536],
        alt: tess_core::fs::cache::Alts::NONE,
    });
    c.unlink(2, ROOT, "a", false).unwrap();
    assert!(c.lookup(1, ROOT, "a").is_none());
    let sid = c.nodes[0].as_ref().unwrap().snapshot_id(b"s").unwrap();
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_view(Some(sid));
        assert_eq!(c.lookup(i, ROOT, "a"), Some(a), "node {i}");
        let (l, _) = c.op(i, |f| f.map(a, 0, false)).unwrap().unwrap();
        assert_eq!(l, loc, "node {i}");
        c.nodes[i].as_mut().unwrap().set_view(None);
    }
    while !c.op(1, |f| f.snapshot_delete_step(b"s")).unwrap() {}
    for i in 0..3 {
        c.op(i, |f| f.refresh()).unwrap();
        assert!(
            c.nodes[i].as_ref().unwrap().snapshot_id(b"s").is_none(),
            "node {i}"
        );
    }
}

/// The harness' snapshot step: a directory with a file and a name; the
/// snapshot on one node; another node overwrites part of the file,
/// removes the name and creates another; every node reads the old state.
#[test]
fn snapshot_harness_sequence() {
    let mut c = Cluster::new(3);
    let dmode = NewInode {
        mode: mode::S_IFDIR | 0o755,
        ..NewInode::default()
    };
    let fmode = NewInode {
        mode: mode::S_IFREG | 0o644,
        ..NewInode::default()
    };
    let dir = c
        .op(0, |f| f.create(ROOT, b"snapd", dmode, now()))
        .unwrap()
        .ino;
    let f = c.op(0, |x| x.create(dir, b"f", fmode, now())).unwrap().ino;
    let mut old = Vec::new();
    for b in 0..128u64 {
        let (loc, _) = c.op(0, |x| x.map(f, b, true)).unwrap().unwrap();
        c.exec(IoReq::Write {
            loc,
            data: vec![b as u8; 65536],
            alt: tess_core::fs::cache::Alts::NONE,
        });
        old.push(loc);
    }
    c.op(0, |x| {
        x.setattr(
            f,
            tess_core::fs::SetAttr {
                size: Some(8 << 20),
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    let gone = c
        .op(0, |x| x.create(dir, b"gone", fmode, now()))
        .unwrap()
        .ino;
    c.op(0, |x| x.sync()).unwrap();
    c.op(1, |x| x.snapshot_create(b"s1", now())).unwrap();
    for b in 0..32u64 {
        let (loc, _) = c.op(2, |x| x.map(f, b, true)).unwrap().unwrap();
        c.exec(IoReq::Write {
            loc,
            data: vec![0xee; 65536],
            alt: tess_core::fs::cache::Alts::NONE,
        });
    }
    c.unlink(2, dir, "gone", false).unwrap();
    c.op(2, |x| x.create(dir, b"new", fmode, now())).unwrap();
    // Access times of the live root and directory (ls on every node).
    for i in 0..3 {
        for ino in [ROOT, dir] {
            c.op(i, |x| {
                x.setattr(
                    ino,
                    tess_core::fs::SetAttr {
                        atime: Some(Ts {
                            sec: 200 + i as i64,
                            nsec: 0,
                        }),
                        ..Default::default()
                    },
                    now(),
                )
            })
            .unwrap();
        }
    }
    c.op(2, |x| x.sync()).unwrap();
    let sid = c.nodes[1].as_ref().unwrap().snapshot_id(b"s1").unwrap();
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_view(Some(sid));
        assert_eq!(c.lookup(i, ROOT, "snapd"), Some(dir), "node {i}");
        c.op(i, |x| x.getattr(ROOT)).unwrap();
        let a = c.op(i, |x| x.getattr(dir)).unwrap();
        assert_eq!(a.mode & mode::S_IFMT, mode::S_IFDIR);
        assert_eq!(c.lookup(i, dir, "gone"), Some(gone), "node {i}");
        assert_eq!(c.lookup(i, dir, "new"), None, "node {i}");
        for b in 0..128u64 {
            let (l, _) = c.op(i, |x| x.map(f, b, false)).unwrap().unwrap();
            assert_eq!(l, old[b as usize], "node {i} block {b}");
        }
        c.nodes[i].as_mut().unwrap().set_view(None);
    }
}

/// Which tokens creates and unlinks ask for on a node that is not alone
/// (informational: the per-key count of acquires).
#[test]
fn tokens_asked_by_creates() {
    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    let dir = c.create(1, ROOT, "d1", mode::S_IFDIR | 0o755).unwrap();
    c.asked.clear();
    for i in 0..200 {
        c.create(1, dir, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    let mut by: std::collections::BTreeMap<String, usize> = Default::default();
    for (k, m) in c.asked.drain(..) {
        let s = format!("{k:?}");
        let s = s.split([' ', '{']).next().unwrap_or("").to_string();
        *by.entry(format!("{s} {m:?}")).or_default() += 1;
    }
    eprintln!("200 creates: {by:?}");
    for i in 0..200 {
        c.unlink(1, dir, &format!("f{i}"), false).unwrap();
    }
    let mut by: std::collections::BTreeMap<String, usize> = Default::default();
    for (k, m) in c.asked.drain(..) {
        let s = format!("{k:?}");
        let s = s.split([' ', '{']).next().unwrap_or("").to_string();
        *by.entry(format!("{s} {m:?}")).or_default() += 1;
    }
    eprintln!("200 unlinks: {by:?}");
}

/// Two nodes creating in their own directories at once: which tokens
/// move between them (informational).
#[test]
fn tokens_moved_by_parallel_creates() {
    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    let d0 = c.create(0, ROOT, "d0", mode::S_IFDIR | 0o755).unwrap();
    let d1 = c.create(1, ROOT, "d1", mode::S_IFDIR | 0o755).unwrap();
    c.asked.clear();
    let r0 = c.revokes;
    for i in 0..600 {
        c.create(0, d0, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
        c.create(1, d1, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    let mut by: std::collections::BTreeMap<String, usize> = Default::default();
    for (k, m) in c.asked.drain(..) {
        let s = match k {
            TokenKey::InodeRec { .. } => format!("InodeRec {m:?}"),
            TokenKey::InodeObj { ino } if ino < 100 => format!("InodeObj({ino}) {m:?}"),
            TokenKey::InodeObj { .. } => format!("InodeObj(user) {m:?}"),
            k => format!("{k:?} {m:?}"),
        };
        *by.entry(s).or_default() += 1;
    }
    eprintln!(
        "1200 creates on 2 nodes: {} revokes, asked {by:?}",
        c.revokes - r0
    );
}

/// With token prefetch, a node's creates read the record units of new
/// inodes in batches (the kernel saw one 2 KiB read per unit).
#[test]
fn prefetched_creates_read_records_in_batches() {
    let mut c = Cluster::new(2);
    c.prefetch = true;
    c.mount(0);
    let d = c.create(0, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..10 {
        c.create(0, d, &format!("w{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.reads = 0;
    for i in 0..400 {
        c.create(0, d, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    eprintln!("{} reads for 400 creates", c.reads);
    assert!(c.reads < 120, "{} reads for 400 creates", c.reads);
}

/// A disk added while two nodes have the file system mounted: the adder
/// extends it under the barrier, the other node opens the disk at its
/// next operation, both allocate on it, and a fresh mount finds every
/// file and a clean file system.
#[test]
fn add_disk_while_mounted() {
    let mut c = Cluster::with_disks(2, 1);
    let a = c.create(0, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    let b = c.create(1, ROOT, "b", mode::S_IFREG | 0o644).unwrap();
    for blk in 0..8 {
        c.op(0, |f| f.map(a, blk, true)).unwrap();
        c.op(1, |f| f.map(b, blk, true)).unwrap();
    }
    let free0 = c.nodes[1].as_ref().unwrap().statfs().unwrap().free_blocks;
    let l = c.labels[1];
    let new_disk = tess_core::fs::NewDisk {
        nsd_id: l.nsd_id,
        data_start: l.data_start,
        data_end: l.data_end,
        fg: 2,
        pool: 0,
        usage: tess_format::desc::DiskUsage::DataAndMetadata,
    };
    c.op(0, |f| f.add_disk(&new_disk, now())).unwrap();
    // Its mount request reaches the other node.
    c.fs_disks = 2;
    let d1 = c.create(1, ROOT, "c", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(c.nodes[1].as_ref().unwrap().n_mount_disks(), 2);
    assert!(c.nodes[1].as_ref().unwrap().statfs().unwrap().free_blocks > free0 + 1000);
    let mut on2 = [0; 2];
    for (n, ino) in [(0, a), (1, d1)] {
        for blk in 8..48 {
            let (loc, _) = c.op(n, |f| f.map(ino, blk, true)).unwrap().unwrap();
            if tess_core::fs::split_disk(loc.disk).0 == 2 {
                on2[n] += 1;
            }
        }
    }
    assert!(
        on2[0] > 10 && on2[1] > 10,
        "blocks on the new disk: {on2:?}"
    );
    for n in 0..2 {
        c.op(n, |f| f.unmount(now())).unwrap();
    }
    c.nodes[0] = None;
    c.nodes[1] = None;
    // Unmounting gave every token up.
    c.toks.clear();
    c.mount(0);
    let names = c.names(0, ROOT);
    for n in ["a", "b", "c"] {
        assert!(names.contains(n), "{n} missing: {names:?}");
    }
    let r = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A metadata disk in the descriptor set emptied and removed while two
/// nodes mount the file system and one keeps working (§18.2): the other
/// node's journal moves too (it re-reads where its journal is when the
/// barrier comes back), its crash is recovered from where the journal is
/// now, and with the old disk gone everything is there and fsck is clean.
#[test]
fn remove_a_metadata_disk_while_mounted() {
    use tess_core::fs::MoveSel;
    use tess_format::desc::DiskStatus;
    let mut c = Cluster::new(2);
    let dir = c.create(1, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    let mut files = Vec::new();
    for i in 0..40 {
        files.push(
            c.create(1, dir, &format!("a{i}"), mode::S_IFREG | 0o644)
                .unwrap(),
        );
    }
    for (k, f) in files.iter().enumerate().take(8) {
        for blk in 0..4 {
            c.op(1, |x| x.map(*f, blk + k as u64, true)).unwrap();
        }
    }
    c.op(1, |x| x.sync()).unwrap();
    c.op(0, |x| x.set_disk_status(1, DiskStatus::Emptying))
        .unwrap();
    let mut from = Some(0);
    let mut n = 0;
    let mut step = 0;
    while let Some(f) = from {
        let (m, next) = c.op(0, |x| x.move_meta_off(1, f, u64::MAX, 16)).unwrap();
        n += m;
        from = next;
        // The other node works in between.
        c.create(1, dir, &format!("b{step}"), mode::S_IFREG | 0o644)
            .unwrap();
        step += 1;
    }
    assert!(n > 0);
    for f in &files {
        let mut from = Some(0);
        while let Some(s) = from {
            let (mv, next) = c
                .op(0, |x| x.move_alloc(*f, s, 8, MoveSel::OffDisk(1)))
                .unwrap();
            for m in &mv {
                c.exec(IoReq::Copy {
                    from: m.from,
                    from_alt: tess_core::fs::cache::Alts::NONE,
                    to: m.to,
                    alt: tess_core::fs::cache::Alts::NONE,
                    len: 64 * 1024,
                    spare: false,
                });
            }
            c.op(0, |x| x.move_switch(*f, MoveSel::OffDisk(1), &mv))
                .unwrap();
            from = next;
        }
    }
    for i in 0..20 {
        c.create(1, dir, &format!("c{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    c.op(0, |x| x.sync()).unwrap();
    assert_eq!(c.op(0, |x| x.disk_used(1)).unwrap(), 0);
    c.op(0, |x| x.set_disk_status(1, DiskStatus::Removed))
        .unwrap();
    // More work on node 1, synced, then it dies: replayed from its journal
    // where it is now.
    for i in 0..10 {
        c.create(1, dir, &format!("e{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    c.crash_and_recover(1);
    // The old disk is gone.
    c.disks[0].fill(0xa5);
    let names = c.names(0, dir);
    for want in (0..40)
        .map(|i| format!("a{i}"))
        .chain((0..20).map(|i| format!("c{i}")))
        .chain((0..10).map(|i| format!("e{i}")))
    {
        assert!(names.contains(&want), "{want} missing");
    }
    let r = c.op(0, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A mount that withdraws after a metadata I/O error (§15.5): its
/// cached metadata (dirty too) goes and every later change fails; another
/// node replays its journal and gets its tokens. What it committed is
/// there, what it had not committed is lost (as in a crash), and the
/// others go on.
#[test]
fn a_withdrawn_mount_is_recovered_by_another_node() {
    let mut c = Cluster::new(2);
    let dir = c.create(0, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..20 {
        c.create(1, dir, &format!("ok{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    c.create(1, dir, "lost", mode::S_IFREG | 0o644).unwrap();
    // The I/O error: node 1 withdraws.
    let mut w = c.nodes[1].take().unwrap();
    w.withdraw();
    assert!(w.is_failed());
    let n = NewInode {
        mode: mode::S_IFREG | 0o644,
        ..NewInode::default()
    };
    assert!(w.create(dir, b"after", n, now()).is_err());
    // Node 0's token server recovers node 1's journal; node 1 mounts
    // again later.
    c.crash_and_recover(1);
    for i in 0..20 {
        assert!(c.lookup(0, dir, &format!("ok{i}")).is_some(), "ok{i}");
    }
    assert!(c.lookup(0, dir, "lost").is_none());
    c.create(0, dir, "next", mode::S_IFREG | 0o644).unwrap();
    assert!(c.lookup(1, dir, "next").is_some());
    let r = c.op(0, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A disk added right after another node held the barrier (§18.2): the
/// adder re-reads its geometry when the barrier comes back, in the middle
/// of the add, while its disk table does not have the new disk yet (the
/// VM copies step got EINVAL there).
#[test]
fn add_disk_after_the_barrier_moved() {
    let mut c = Cluster::with_disks(2, 1);
    let a = c.create(0, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |f| f.map(a, 0, true)).unwrap();
    // Node 1 takes the barrier: node 0 re-reads its geometry next time.
    c.op(1, |f| f.move_descriptor()).unwrap();
    let l = c.labels[1];
    let new_disk = tess_core::fs::NewDisk {
        nsd_id: l.nsd_id,
        data_start: l.data_start,
        data_end: l.data_end,
        fg: 2,
        pool: 0,
        usage: tess_format::desc::DiskUsage::DataAndMetadata,
    };
    c.op(0, |f| f.add_disk(&new_disk, now())).unwrap();
    c.fs_disks = 2;
    let b = c.create(1, ROOT, "b", mode::S_IFREG | 0o644).unwrap();
    for blk in 0..16 {
        c.op(1, |f| f.map(b, blk, true)).unwrap();
    }
    let r = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// Two disks added from two nodes one after the other (§18.3, the copies
/// step's x9 then x8): node 0, which has not held the barrier since node
/// 1 added its disk, opens and joins that disk first (as the kernel does
/// before an add), then adds its own as the next one. Its disk table, as
/// of before node 1's add, is read again first: with it, the mount's disks
/// and the table differed and the add failed (EINVAL).
#[test]
fn add_disk_right_after_another_node_added_one() {
    let mut c = Cluster::build_disks(2, 3, 1, 1);
    let a = c.create(0, ROOT, "a", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |f| f.map(a, 0, true)).unwrap();
    let new = |l: tess_format::label::NsdLabel, fg: u32| tess_core::fs::NewDisk {
        nsd_id: l.nsd_id,
        data_start: l.data_start,
        data_end: l.data_end,
        fg,
        pool: 0,
        usage: tess_format::desc::DiskUsage::DataAndMetadata,
    };
    let (l1, l2) = (c.labels[1], c.labels[2]);
    c.op(1, |f| f.add_disk(&new(l1, 2), now())).unwrap();
    c.fs_disks = 2;
    let md = c.mdisks()[1];
    c.nodes[0].as_mut().unwrap().disk_joined(md);
    c.op(0, |f| f.add_disk(&new(l2, 3), now())).unwrap();
    c.fs_disks = 3;
    let b = c.create(1, ROOT, "b", mode::S_IFREG | 0o644).unwrap();
    for blk in 0..16 {
        c.op(1, |f| f.map(b, blk, true)).unwrap();
        c.op(0, |f| f.map(a, blk, true)).unwrap();
    }
    for n in 0..2 {
        assert_eq!(c.nodes[n].as_ref().unwrap().n_mount_disks(), 3, "node {n}");
    }
    let r = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
}

/// A commit made while a disk is down records misses in the node's list
/// (§12.4) without needing any token: a revoke commits, and it must not
/// wait for tokens (VM: revokes hung and nodes were expelled).
#[test]
fn a_commit_with_a_disk_down_needs_no_token() {
    let mut c = Cluster::new(2);
    let dir = c.create(1, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..5 {
        c.create(1, dir, &format!("a{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    // Disk 2 down on node 1; node 1 keeps changing its directory.
    c.nodes[1]
        .as_mut()
        .unwrap()
        .set_down_disks([2u32].into_iter().collect());
    for i in 0..5 {
        c.create(1, dir, &format!("b{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    // Node 0 takes the directory: node 1 commits inside the revoke.
    let names = c.names(0, dir);
    assert!(names.contains("b4"), "{names:?}");
}

/// The copies VM step in the core (§12.4, §12.7): with disk 2 down, node
/// 1 creates files; disk 2 comes back recovering; node 0 runs the repair
/// (raise the started generation, load the scope, metadata, data, raise
/// the completed one) while node 1 keeps its tokens. No commit may need a
/// token (it would deadlock a revoke on a VM) and the scope holds what
/// node 1 changed.
#[test]
fn repair_with_another_node_writing() {
    let mut c = Cluster::build(2, 2, 2);
    let dir = c.create(1, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    c.op(1, |x| x.sync()).unwrap();
    for i in 0..2 {
        c.nodes[i]
            .as_mut()
            .unwrap()
            .set_down_disks([2u32].into_iter().collect());
    }
    let mut files = Vec::new();
    for i in 0..20 {
        files.push(
            c.create(1, dir, &format!("f{i}"), mode::S_IFREG | 0o644)
                .unwrap(),
        );
    }
    c.op(1, |x| x.sync()).unwrap();
    // Disk 2 back, recovering.
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks([2u32].into_iter().collect());
        f.set_recovering_disks([2u32].into_iter().collect());
    }
    c.op(0, |x| x.repair_gen(2, false)).unwrap();
    let full = c.op(0, |x| x.load_repair_scope(2)).unwrap();
    assert!(!full);
    let scope = c.op(0, |x| x.repair_inodes_from(2, 0, 1000)).unwrap();
    assert!(scope.contains(&dir), "{dir} not in {scope:?}");
    let mut from = Some(0);
    while let Some(f) = from {
        from = c.op(0, |x| x.repair_meta(2, f, u64::MAX, 16)).unwrap().1;
    }
    // Node 1 keeps working meanwhile.
    c.create(1, dir, "after", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |x| x.repair_gen(2, true)).unwrap();
    assert!(c.names(0, dir).contains("after"));
    // Every node's misses were written: none left pending after a sync.
    for i in 0..2 {
        c.op(i, |x| x.sync()).unwrap();
        assert_eq!(c.nodes[i].as_ref().unwrap().pending_misses(), 0, "node {i}");
    }
}

/// Write intents (§12.4a): node 1 overwrites a block with two copies and
/// dies with only one copy written. Its intent was in its journal before
/// the write; the recovery makes the copies agree. With a disk down, the
/// file goes on the missed-update list for that disk's repair instead.
#[test]
fn write_intents_make_copies_agree_after_a_crash() {
    use tess_core::fs::bmap::Create;
    let mut c = Cluster::with_copies(2, 2);
    let f = c.create(1, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    // Range token in XW, as the kernel holds it while writing.
    assert!(c.acquire(1, TokenKey::Range { ino: f }, Mode::Xw));
    let bs = c.nodes[1].as_ref().unwrap().block_size() as usize;
    let write = |c: &mut Cluster, b: u64, v: u8, both: bool| {
        let (l, alt, _) = c
            .op(1, |x| x.map_copies(f, b, Create::Data))
            .unwrap()
            .unwrap();
        // The intent group was written by the map, before this write.
        let mut alt2 = alt;
        if !both {
            alt2 = tess_core::fs::cache::Alts::NONE;
        }
        c.exec(IoReq::Write {
            loc: l,
            data: vec![v; bs],
            alt: alt2,
        });
        (l, alt)
    };
    for b in 0..3 {
        write(&mut c, b, 1, true);
    }
    c.op(1, |x| x.sync()).unwrap();
    let st = c.nodes[1].as_ref().unwrap().intent_stats();
    assert!(
        st.0 >= 1 && st.1 >= 1,
        "intents open, groups written: {st:?}"
    );
    // Overwrite block 1, only its first copy reaches the disk: crash.
    let (l, alt) = write(&mut c, 1, 9, false);
    let read = |c: &Cluster, at: tess_core::fs::cache::Loc| {
        let d = &c.disks[tess_core::fs::split_disk(at.disk).0 as usize - 1];
        d[at.off as usize..at.off as usize + bs].to_vec()
    };
    let other = alt.0[0];
    assert_ne!(
        read(&c, l),
        read(&c, other),
        "copies differ before recovery"
    );
    c.crash_and_recover(1);
    assert_eq!(read(&c, l), read(&c, other), "copies agree after recovery");
    assert_eq!(read(&c, l)[0], 9);

    // With the second copy's disk down: no copy, the file is listed.
    assert!(c.acquire(1, TokenKey::Range { ino: f }, Mode::Xw));
    write(&mut c, 2, 5, false);
    let dd = tess_core::fs::split_disk(other.disk).0;
    c.recover_down = Some([dd].into_iter().collect());
    c.crash_and_recover(1);
    c.recover_down = None;
    for i in 0..2 {
        let x = c.nodes[i].as_mut().unwrap();
        x.set_down_disks([dd].into_iter().collect());
        x.set_recovering_disks([dd].into_iter().collect());
    }
    c.op(0, |x| x.repair_gen(dd, false)).unwrap();
    assert!(!c.op(0, |x| x.load_repair_scope(dd)).unwrap());
    let scope = c.op(0, |x| x.repair_inodes_from(dd, 0, 1000)).unwrap();
    assert!(scope.contains(&f), "{f} not in {scope:?}");
}

/// Every copy of every block of `ino` holds the same bytes.
fn assert_copies_agree(c: &mut Cluster, ino: u64) {
    let geo = c.nodes[0].as_ref().unwrap().geometry().unwrap().clone();
    let bs = c.nodes[0].as_ref().unwrap().block_size() as usize;
    for p in c.op(0, |x| x.debug_block_copies(ino)).unwrap() {
        let copies: Vec<&[u8]> = p
            .replicas()
            .map(|(_, at)| {
                let off = geo.byte_off(*at).unwrap() as usize;
                &c.disks[at.disk as usize - 1][off..off + bs]
            })
            .collect();
        assert!(
            copies.len() == 2 && copies[0] == copies[1],
            "copies of {p:?} of {ino} differ"
        );
    }
}

/// A repair that visits every inode (no scope: a list overflowed, §12.4)
/// reads each inode region's allocated inodes once (§18.2): node 1 keeps
/// creating files in its region, taking the region's token back, and node
/// 0's steps neither ask for it again at every inode nor visit the files
/// made meanwhile (written to every copy, they need no repair; read per
/// step, the repair visited each new file and never ended). The copies
/// agree after it.
#[test]
fn full_repair_reads_each_inode_region_once() {
    let mut c = Cluster::with_copies(2, 2);
    let n = 300;
    let a = c.create(1, ROOT, "a", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..n {
        c.create(1, a, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    let down = c.op(1, |x| x.debug_block_copies(a)).unwrap()[0]
        .replicas()
        .next()
        .unwrap()
        .1
        .disk;
    for i in 0..2 {
        c.nodes[i]
            .as_mut()
            .unwrap()
            .set_down_disks([down].into_iter().collect());
    }
    for i in (0..n).step_by(2) {
        c.unlink(1, a, &format!("f{i}"), false).unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks([down].into_iter().collect());
        f.set_recovering_disks([down].into_iter().collect());
    }
    c.op(0, |x| x.repair_gen(down, false)).unwrap();
    // No scope loaded: every inode is visited.
    let asked0 = c.asked.len();
    let mut from = Some(0);
    let mut k = 0;
    while let Some(f) = from {
        from = c.op(0, |x| x.repair_meta(down, f, u64::MAX, 1)).unwrap().1;
        c.create(1, a, &format!("new{k}"), mode::S_IFREG | 0o644)
            .unwrap();
        k += 1;
        assert!(k < 20_000, "the repair chases the files made meanwhile");
    }
    assert!(k > n / 2, "{k} steps");
    let region_asks = c.asked[asked0..]
        .iter()
        .filter(|(key, m)| matches!(key, TokenKey::InoRegion { .. }) && *m == Mode::Ro)
        .count();
    assert!(
        region_asks * 20 < k,
        "inode regions asked for {region_asks} times in {k} steps"
    );
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks(Default::default());
        f.set_recovering_disks(Default::default());
    }
    c.op(0, |x| x.repair_gen(down, true)).unwrap();
    for i in 0..2 {
        c.op(i, |x| x.sync()).unwrap();
    }
    assert_copies_agree(&mut c, a);
    assert_eq!(c.names(0, a).len(), n / 2 + k);
}

/// Fileset snapshots across nodes (§16.1, §16.2): node 0 makes an
/// independent fileset and, after node 1 wrote a file in it and one in the
/// root fileset, a snapshot of it. Node 1 then maps a new block for the
/// fileset's file (it knows the fileset's space: both were made under the
/// barrier) and writes the root fileset's in place; every node reads the
/// old block in the snapshot.
#[test]
fn fileset_snapshots_across_nodes() {
    let mut c = Cluster::new(3);
    let da = c.create(0, ROOT, "A", mode::S_IFDIR | 0o755).unwrap();
    let fa = c
        .op(0, |f| f.fileset_create_in(b"fa", da, true, now()))
        .unwrap();
    let a = c.create(1, da, "a", mode::S_IFREG | 0o644).unwrap();
    let r = c.create(1, ROOT, "r", mode::S_IFREG | 0o644).unwrap();
    // Becomes a dependent fileset of fa's space after the snapshot.
    let dd = c.create(1, da, "D", mode::S_IFDIR | 0o755).unwrap();
    let write = |c: &mut Cluster, node: usize, ino: u64, v: u8| {
        let (loc, _) = c.op(node, |f| f.map(ino, 0, true)).unwrap().unwrap();
        c.exec(IoReq::Write {
            loc,
            data: vec![v; 65536],
            alt: tess_core::fs::cache::Alts::NONE,
        });
        loc
    };
    let la = write(&mut c, 1, a, 1);
    let lr = write(&mut c, 1, r, 1);
    c.op(1, |f| f.sync()).unwrap();
    let sa = c
        .op(0, |f| f.snapshot_create_in(b"sa", fa, true, now()))
        .unwrap();
    assert_ne!(write(&mut c, 1, a, 2), la, "a's block is shared with sa");
    assert_eq!(write(&mut c, 1, r, 2), lr, "r is not in sa");
    // A dependent fileset made in fa now (under the barrier): node 1
    // knows its space at once, and copies D's block before adding a name.
    c.op(0, |f| f.fileset_create_in(b"fd", dd, false, now()))
        .unwrap();
    c.create(1, dd, "late", mode::S_IFREG | 0o644).unwrap();
    c.op(1, |f| f.sync()).unwrap();
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_view(Some(sa));
        assert_eq!(c.lookup(i, da, "a"), Some(a), "node {i}");
        let (l, _) = c.op(i, |f| f.map(a, 0, false)).unwrap().unwrap();
        assert_eq!(l, la, "node {i}");
        assert!(
            c.lookup(i, dd, "late").is_none(),
            "node {i} sees a later name in sa"
        );
        c.nodes[i].as_mut().unwrap().set_view(None);
        assert!(c.lookup(i, dd, "late").is_some(), "node {i}");
    }
    while !c.op(2, |f| f.snapshot_delete_step(b"sa")).unwrap() {}
    for i in 0..3 {
        c.op(i, |f| f.refresh()).unwrap();
        assert!(c.nodes[i].as_ref().unwrap().snapshot_id(b"sa").is_none());
    }
}

/// A repair step commits this node's metadata only when the inode it
/// copies has units dirty here (§12.7): node 0, writing a file of its
/// own meanwhile, repairs node 1's directory without a commit, and
/// commits before it repairs a directory it changed itself. (A commit
/// before every inode made a repair under load take an hour, chaos.)
/// The copies of both directories agree after it.
#[test]
fn repair_commits_only_for_the_inode_it_copies() {
    let mut c = Cluster::with_copies(2, 2);
    let u = c.create(0, ROOT, "u", mode::S_IFDIR | 0o755).unwrap();
    // A directory of each node and a disk both have a block copy on,
    // changed without that disk (new blocks would avoid a down disk and
    // miss nothing).
    let n = 300;
    let dir_of = |c: &mut Cluster, node: usize| -> (u64, Vec<u32>) {
        let d = c
            .create(node, ROOT, &format!("d{node}"), mode::S_IFDIR | 0o755)
            .unwrap();
        for i in 0..n {
            c.create(node, d, &format!("f{i}"), mode::S_IFREG | 0o644)
                .unwrap();
        }
        let ptrs = c.op(node, |x| x.debug_block_copies(d)).unwrap();
        let disks = ptrs
            .iter()
            .flat_map(|p| p.replicas().map(|(_, a)| a.disk).collect::<Vec<_>>())
            .collect();
        (d, disks)
    };
    let (a, on_a) = dir_of(&mut c, 1);
    let (b, on_b) = dir_of(&mut c, 0);
    let down = *on_a
        .iter()
        .find(|x| on_b.contains(x))
        .expect("the directories share a disk");
    for i in 0..2 {
        c.op(i, |x| x.sync()).unwrap();
    }
    for i in 0..2 {
        c.nodes[i]
            .as_mut()
            .unwrap()
            .set_down_disks([down].into_iter().collect());
    }
    for i in (0..n).step_by(2) {
        c.unlink(1, a, &format!("f{i}"), false).unwrap();
        c.unlink(0, b, &format!("f{i}"), false).unwrap();
    }
    for i in 0..2 {
        c.op(i, |x| x.sync()).unwrap();
    }
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks([down].into_iter().collect());
        f.set_recovering_disks([down].into_iter().collect());
    }
    c.op(0, |x| x.repair_gen(down, false)).unwrap();
    assert!(!c.op(0, |x| x.load_repair_scope(down)).unwrap());
    let scope = c.op(0, |x| x.repair_inodes_from(down, 0, 1000)).unwrap();
    assert!(scope.contains(&a) && scope.contains(&b), "{scope:?}");
    // Node 0 writes elsewhere (every copy is written: no miss).
    c.create(0, u, "u0", mode::S_IFREG | 0o644).unwrap();
    let dirty = |c: &Cluster| c.nodes[0].as_ref().unwrap().is_dirty();
    assert!(dirty(&c));
    let syncs = |c: &Cluster| c.nodes[0].as_ref().unwrap().repair_syncs();
    let s0 = syncs(&c);
    c.op(0, |x| x.repair_meta(down, a, a + 1, 1)).unwrap();
    assert!(dirty(&c), "node 0 committed for node 1's directory");
    assert_eq!(syncs(&c), s0);
    // A directory node 0 changed since its last commit: committed first.
    c.create(0, b, "new", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |x| x.repair_meta(down, b, b + 1, 1)).unwrap();
    assert_eq!(syncs(&c), s0 + 1);
    assert!(
        !dirty(&c),
        "node 0 repaired its own dirty directory uncommitted"
    );
    let mut from = Some(0);
    while let Some(f) = from {
        from = c.op(0, |x| x.repair_meta(down, f, u64::MAX, 1)).unwrap().1;
    }
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks(Default::default());
        f.set_recovering_disks(Default::default());
    }
    c.op(0, |x| x.repair_gen(down, true)).unwrap();
    for i in 0..2 {
        c.op(i, |x| x.sync()).unwrap();
    }
    for d in [a, b] {
        assert_copies_agree(&mut c, d);
    }
    assert_eq!(c.names(0, a).len(), n / 2);
    assert_eq!(c.names(0, b).len(), n / 2 + 1);
    assert!(c.names(0, u).contains("u0"));
}

/// A repair of an inode with many metadata blocks (the inode file, a big
/// directory) goes in windows of `REPAIR_WINDOW` blocks, one step each
/// (§18.2: a step that repaired the whole inode file held the mount past
/// the revoke deadline, wi15), and still repairs every copy: after it,
/// the other disk can be lost.
#[test]
fn repair_of_a_large_inode_goes_in_windows() {
    let mut c = Cluster::with_copies(2, 2);
    let dir = c.create(1, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    // Enough inodes for the inode file to span more than two windows,
    // created with every disk up (copies on all three).
    let n = 9000;
    for i in 0..n {
        c.create(1, dir, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    // Disk 2 down: every other file removed, so records all over the
    // inode file and the directory's blocks change without disk 2.
    for i in 0..2 {
        c.nodes[i]
            .as_mut()
            .unwrap()
            .set_down_disks([2u32].into_iter().collect());
    }
    for i in (0..n).step_by(2) {
        c.unlink(1, dir, &format!("f{i}"), false).unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks([2u32].into_iter().collect());
        f.set_recovering_disks([2u32].into_iter().collect());
    }
    c.op(0, |x| x.repair_gen(2, false)).unwrap();
    assert!(!c.op(0, |x| x.load_repair_scope(2)).unwrap());
    let scope = c.op(0, |x| x.repair_inodes_from(2, 0, 100_000)).unwrap();
    let mut from = Some(0);
    let (w0, _) = c.nodes[0].as_ref().unwrap().repair_windows();
    while let Some(f) = from {
        from = c.op(0, |x| x.repair_meta(2, f, u64::MAX, 1)).unwrap().1;
    }
    // The scope: the directory, and system files (the inode file, maps);
    // the inode file's ~200 changed blocks take several 64-block windows.
    assert_eq!(scope.len(), 1, "{scope:?}");
    let (w, widest) = c.nodes[0].as_ref().unwrap().repair_windows();
    assert!(w - w0 >= 4, "{} windows: the inode file in one", w - w0);
    assert!(widest <= 64, "a window of {widest} metadata blocks");
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks(Default::default());
        f.set_recovering_disks(Default::default());
    }
    c.op(0, |x| x.repair_gen(2, true)).unwrap();
    // Every copy on disk 2 is good: lose disk 1 (the descriptor keeps
    // its quorum on disks 2 and 3) and read everything.
    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
    for h in c.toks.values_mut() {
        h.clear();
    }
    let mut f = Fs::new(c.fs_id, 0, 0, 2, c.mdisks(), 64 * MB as usize);
    f.set_locking(true);
    f.set_down_disks([1u32].into_iter().collect());
    c.nodes[0] = Some(f);
    c.op(0, |f| f.mount(now())).unwrap();
    c.disks[0].fill(0xa5);
    c.lost.insert(1);
    assert_eq!(c.names(0, dir).len(), n / 2);
}

/// Metadata copies changed after creation on a shared mount while another
/// node writes (`tess fs set-copies FS 3 --meta`, release5's copies step:
/// the job failed with EIO).
#[test]
fn metadata_copies_change_while_shared() {
    let mut c = Cluster::with_copies(2, 2);
    let dir = c.create(1, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..40 {
        c.create(1, dir, &format!("f{i}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(1, |x| x.sync()).unwrap();
    for i in 0..2 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(3);
    }
    let mut from = Some(0);
    let mut k = 0;
    while let Some(f) = from {
        // Under the barrier, as the kernel runs it.
        assert!(c.acquire(0, tess_core::fs::barrier_key(), Mode::Xw));
        let r = c.op(0, |x| x.repair_meta(0, f, u64::MAX, 16));
        let (_, next) = r.unwrap_or_else(|e| panic!("step from {f}: {e:?}"));
        from = next;
        c.create(1, dir, &format!("g{k}"), mode::S_IFREG | 0o644)
            .unwrap();
        k += 1;
        assert!(k < 10_000);
    }
    assert_eq!(c.names(0, dir).len(), 40 + k);
}

impl Cluster {
    /// Node `i` reports to the allocation manager `m` (the kernel's
    /// alloc work, §10.7) until nothing more is due.
    fn alloc_report(&mut self, i: usize, m: &mut tess_core::allocmgr::AllocMgr) {
        for _ in 0..32 {
            let (id, rep) = self.op(i, |f| f.alloc_report()).unwrap();
            let toks = &self.toks;
            let sum = m.report(
                i as u32 + 1,
                &rep,
                |k| {
                    toks.get(k)
                        .and_then(|h| h.get(&i))
                        .is_some_and(|m| *m != Mode::Nl)
                },
                0,
            );
            let f = self.nodes[i].as_mut().unwrap();
            f.alloc_summary(id, Some(sum));
            if !f.alloc_report_due() {
                return;
            }
        }
        panic!("reports of node {i} never end");
    }
}

#[test]
fn free_space_and_inodes_are_counted_cluster_wide() {
    let mut c = Cluster::new(2);
    let mut m = tess_core::allocmgr::AllocMgr::new();
    for i in 0..2 {
        c.alloc_report(i, &mut m);
    }
    let st = |c: &Cluster, i: usize| c.nodes[i].as_ref().unwrap().statfs().unwrap();
    let (f0, f1) = (st(&c, 0), st(&c, 1));
    eprintln!("statfs {f0:?}");
    assert!(f0.free_files > f0.files / 2, "{f0:?}");
    assert_eq!(f0.free_blocks, f1.free_blocks);
    assert_eq!(f0.free_files, f1.free_files);
    // Node 0 creates files and gives one 200 blocks.
    let n = NewInode {
        mode: mode::S_IFREG | 0o644,
        ..NewInode::default()
    };
    let mut inos = Vec::new();
    for j in 0..5 {
        inos.push(
            c.op(0, |f| f.create(ROOT, format!("a{j}").as_bytes(), n, now()))
                .unwrap()
                .ino,
        );
    }
    c.op(0, |f| f.alloc_range(inos[0], 0, 200)).unwrap();
    c.op(0, |f| f.sync()).unwrap();
    // Node 1 sees it once node 0 reported and node 1 heard back.
    c.alloc_report(0, &mut m);
    c.alloc_report(1, &mut m);
    let g1 = st(&c, 1);
    assert!(
        g1.free_blocks + 200 <= f1.free_blocks,
        "{} then {}",
        f1.free_blocks,
        g1.free_blocks
    );
    assert_eq!(g1.free_files, f1.free_files - 5);
    assert_eq!(st(&c, 0).free_blocks, g1.free_blocks);
    // Freed on node 1: node 0 sees the blocks back.
    for j in 0..5 {
        c.op(1, |f| {
            f.unlink(ROOT, format!("a{j}").as_bytes(), false, now())
        })
        .unwrap();
    }
    // The last closer frees them (here node 1).
    for ino in &inos {
        c.op(1, |f| f.free_inode(*ino)).unwrap();
    }
    c.op(1, |f| f.sync()).unwrap();
    c.alloc_report(1, &mut m);
    c.alloc_report(0, &mut m);
    let h0 = st(&c, 0);
    assert_eq!(h0.free_files, f0.free_files);
    // As counted from the maps.
    let (_, exact) = c.op(0, |f| f.pool_stats_exact(0)).unwrap();
    assert_eq!(h0.free_blocks, exact, "{} before", f0.free_blocks);
    assert_eq!(st(&c, 1).free_blocks, exact);
    assert_eq!(c.op(0, |f| f.pool_stats(0)).unwrap().1, exact);
}

/// A metadata token none of whose units are dirty or in the giver's
/// replay goes without a commit and checkpoint (§9.3); one in the
/// replay still commits and checkpoints, and a crash of the giver never
/// reverts what the next holder changed in either case.
/// A unit of inode records a node freed every record of goes back to the
/// token server once giving it up needs no commit (its next user takes
/// it without a revoke); one with a record in use stays (§9.8).
#[test]
fn a_record_unit_freed_whole_goes_back_by_itself() {
    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    let shed = |c: &mut Cluster, i: usize| -> (Vec<TokenKey>, usize) {
        let toks = c.toks.clone();
        let (go, wait) = c.nodes[i]
            .as_mut()
            .unwrap()
            .shed_ready(|k| toks.get(k).and_then(|h| h.get(&i)) == Some(&Mode::Xw));
        for k in &go {
            c.toks.get_mut(k).unwrap().remove(&i);
        }
        (go, wait)
    };
    let geo = c.nodes[1].as_ref().unwrap().geometry().unwrap().clone();
    let per = geo.sub_size() / geo.inode_size as u64;
    let unit = |ino: u64| TokenKey::InodeRec {
        unit: geo.rec_unit(ino),
    };
    // Files of node 1 until two units are whole: `a` (all freed) and `b`
    // (one record kept).
    let mut made = Vec::new();
    for i in 0..4 * per {
        let name = format!("f{i}");
        let ino = c.create(1, ROOT, &name, mode::S_IFREG | 0o644).unwrap();
        made.push((name, ino));
    }
    c.op(1, |f| f.sync()).unwrap();
    let first = made.iter().position(|(_, i)| i % per == 0).unwrap();
    let a: Vec<_> = made[first..first + per as usize].to_vec();
    let b: Vec<_> = made[first + per as usize..first + 2 * per as usize].to_vec();
    for (name, _) in a.iter().chain(&b[1..]) {
        c.unlink(1, ROOT, name, false).unwrap();
    }
    // Dirty, then in the replay: it waits for a commit and checkpoint.
    let (go, wait) = shed(&mut c, 1);
    assert!(go.is_empty());
    assert_eq!(wait, 1, "only the unit freed whole");
    loop {
        let r = c.nodes[1].as_mut().unwrap().sync();
        c.pump(1);
        if r != Err(FsError::Need) {
            r.unwrap();
            break;
        }
    }
    c.nodes[1].as_mut().unwrap().checkpoint().unwrap();
    c.pump(1);
    let (go, wait) = shed(&mut c, 1);
    assert_eq!((go, wait), (vec![unit(a[0].1)], 0));
    assert!(
        c.toks[&unit(b[0].1)].contains_key(&1),
        "a record still used"
    );
    // Its next user has no holder to revoke, and finds the records free.
    assert!(c.toks[&unit(a[0].1)].is_empty(), "nobody holds it");
    assert!(c.op(0, |f| f.getattr(a[1].1)).is_err(), "freed");
    assert!(!c.toks[&unit(a[0].1)].contains_key(&1));
    assert!(c.op(1, |f| f.getattr(b[0].1)).is_ok());
}

/// A node shipping an unlink gives up the record unit of the inode first
/// (`Fs::drop_key`, §9.8), once that needs no commit: the metanode's
/// unlink then revokes nothing for it. Dirty, the unit stays.
#[test]
fn an_unlink_shipped_with_its_record_given_up_revokes_nothing() {
    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    let geo = c.nodes[1].as_ref().unwrap().geometry().unwrap().clone();
    let unit = |ino: u64| TokenKey::InodeRec {
        unit: geo.rec_unit(ino),
    };
    // Two files of node 1 in different record units: `kept` is revoked
    // by node 0's unlink, `given` was given up before.
    let mut made: Vec<(String, u64)> = Vec::new();
    for i in 0.. {
        if made.len() == 2 {
            break;
        }
        let name = format!("f{i}");
        let ino = c.create(1, ROOT, &name, mode::S_IFREG | 0o644).unwrap();
        if made.iter().all(|(_, i)| unit(*i) != unit(ino)) {
            made.push((name, ino));
        }
    }
    let (kept, given) = (made[0].clone(), made[1].clone());
    assert!(
        !c.nodes[1].as_mut().unwrap().drop_key(unit(given.1)),
        "dirty: it waits for a commit"
    );
    c.op(1, |f| f.sync()).unwrap();
    c.op(1, |f| f.checkpoint()).unwrap();
    assert!(c.nodes[1].as_mut().unwrap().drop_key(unit(given.1)));
    c.toks.get_mut(&unit(given.1)).unwrap().remove(&1);
    let from = c.revoked.len();
    for (name, _) in [&kept, &given] {
        let a = c
            .op(0, |f| f.unlink(ROOT, name.as_bytes(), false, now()))
            .unwrap();
        assert_eq!(a.nlink, 0);
    }
    let revoked = &c.revoked[from..];
    assert!(revoked.contains(&(1, unit(kept.1))));
    assert!(
        !revoked.iter().any(|(_, k)| *k == unit(given.1)),
        "nothing to revoke"
    );
    assert_eq!(c.toks[&unit(given.1)].get(&0), Some(&Mode::Xw));
}

/// A directory metanode gives back the record units of the inodes it
/// unlinked for the node that frees them (§9.8): after one commit and
/// checkpoint for them all, that node's frees revoke nothing.
#[test]
fn units_unlinked_for_another_node_go_back_before_its_reap() {
    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    let geo = c.nodes[1].as_ref().unwrap().geometry().unwrap().clone();
    let unit = |ino: u64| TokenKey::InodeRec {
        unit: geo.rec_unit(ino),
    };
    let mut made = Vec::new();
    for i in 0..8 {
        let name = format!("f{i}");
        made.push((
            name.clone(),
            c.create(1, ROOT, &name, mode::S_IFREG | 0o644).unwrap(),
        ));
    }
    c.op(1, |f| f.sync()).unwrap();
    // Node 0 unlinks them as node 1's metanode: the inodes are orphans
    // node 1 frees.
    let mut orphans = Vec::new();
    for (name, _) in &made {
        let a = c
            .op(0, |f| f.unlink(ROOT, name.as_bytes(), false, now()))
            .unwrap();
        assert_eq!(a.nlink, 0);
        c.nodes[0].as_mut().unwrap().give_back(a.ino);
        orphans.push(a.ino);
    }
    let units: BTreeSet<_> = orphans.iter().map(|i| unit(*i)).collect();
    let shed = |c: &mut Cluster| {
        let toks = c.toks.clone();
        let (go, wait) = c.nodes[0]
            .as_mut()
            .unwrap()
            .shed_ready(|k| toks.get(k).and_then(|h| h.get(&0)) == Some(&Mode::Xw));
        for k in &go {
            c.toks.get_mut(k).unwrap().remove(&0);
        }
        (go, wait)
    };
    // Changed by the unlinks: they wait for a commit and checkpoint.
    let (go, wait) = shed(&mut c);
    assert!(go.is_empty());
    assert_eq!(wait, units.len());
    c.op(0, |f| f.sync()).unwrap();
    c.op(0, |f| f.checkpoint()).unwrap();
    let (go, wait) = shed(&mut c);
    assert_eq!(
        (go.into_iter().collect::<BTreeSet<_>>(), wait),
        (units.clone(), 0)
    );
    for k in &units {
        assert!(c.toks[k].is_empty(), "nobody holds {k:?}");
    }
    let before = c.revokes;
    for ino in &orphans {
        c.op(1, |f| f.free_inode(*ino)).unwrap();
    }
    // Only the inode map's token, where node 0 marked the orphans.
    assert_eq!(c.revokes - before, 1);
    for (_, ino) in &made {
        assert!(c.op(0, |f| f.getattr(*ino)).is_err(), "freed");
    }
}

#[test]
fn a_clean_token_out_of_the_replay_goes_without_a_commit() {
    clean_token_revoke(false);
    clean_token_revoke(true);
}

fn clean_token_revoke(lazy: bool) {
    let mut c = Cluster::new(2);
    c.lazy = lazy;
    c.mount(0);
    c.mount(1);
    let chmod = |c: &mut Cluster, i: usize, ino: u64, m: u32| {
        let s = SetAttr {
            mode: Some(mode::S_IFREG | m),
            ..SetAttr::default()
        };
        c.op(i, |f| f.setattr(ino, s, now())).unwrap();
        c.op(i, |f| f.sync()).unwrap();
    };
    // A full group (the periodic commit's): the replay starts there.
    let full_sync = |c: &mut Cluster, i: usize| {
        let commit = c.op(i, |f| f.sync_begin(true)).unwrap().expect("dirty");
        let mut commit = commit;
        while let Some(io) = commit.pop_io() {
            assert!(c.exec(io).is_none());
        }
        c.nodes[i].as_mut().unwrap().sync_end(&commit, true);
    };
    // f1 and f2 share a record unit; `other` and `pad` another.
    let other = c.create(0, ROOT, "other", mode::S_IFDIR | 0o755).unwrap();
    c.create(0, ROOT, "pad", mode::S_IFREG | 0o644).unwrap();
    let f1 = c.create(0, ROOT, "f1", mode::S_IFREG | 0o644).unwrap();
    let f2 = c.create(0, ROOT, "f2", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |f| f.sync()).unwrap();
    // A later full group touching neither: the unit leaves the replay.
    c.create(0, other, "y1", mode::S_IFREG | 0o644).unwrap();
    c.create(0, other, "y2", mode::S_IFREG | 0o644).unwrap();
    full_sync(&mut c, 0);

    let (r0, k0) = (c.revokes, c.revoke_commits);
    assert_eq!(c.op(1, |f| f.getattr(f1)).unwrap().mode & 0o777, 0o644);
    assert!(c.revokes > r0, "node 1 took the record from node 0");
    assert_eq!(c.revoke_commits, k0, "a clean unit out of the replay");

    // Changed and committed: in the replay, the revoke commits.
    chmod(&mut c, 0, f2, 0o600);
    if lazy {
        // A lazy group after it: f2's unit stays in the replay.
        c.create(0, other, "y3", mode::S_IFREG | 0o644).unwrap();
        c.op(0, |f| f.sync()).unwrap();
    }
    let k1 = c.revoke_commits;
    assert_eq!(c.op(1, |f| f.getattr(f2)).unwrap().mode & 0o777, 0o600);
    assert!(c.revoke_commits > k1, "a unit in the replay commits");

    // Node 1 changes both; node 0 dies and its journal is replayed.
    chmod(&mut c, 1, f1, 0o640);
    chmod(&mut c, 1, f2, 0o604);
    c.crash_and_recover(0);
    for i in [0, 1] {
        assert_eq!(c.op(i, |f| f.getattr(f1)).unwrap().mode & 0o777, 0o640);
        assert_eq!(c.op(i, |f| f.getattr(f2)).unwrap().mode & 0o777, 0o604);
    }
}

#[test]
fn a_name_lookup_leaves_the_inode_record_with_its_holder() {
    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    let geo = c.nodes[1].as_ref().unwrap().geometry().unwrap().clone();
    let unit = |ino: u64| TokenKey::InodeRec {
        unit: geo.rec_unit(ino),
    };
    let ino = c.create(1, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(c.toks[&unit(ino)].get(&1), Some(&Mode::Xw));
    // Node 0 reads the directory (its token moves), not the record.
    assert_eq!(c.op(0, |f| f.lookup_ino(ROOT, b"f")).unwrap(), Some(ino));
    assert_eq!(c.op(0, |f| f.lookup_ino(ROOT, b"g")).unwrap(), None);
    assert_eq!(c.toks[&unit(ino)].get(&1), Some(&Mode::Xw));
    assert!(!c.toks[&unit(ino)].contains_key(&0));
    // A full lookup reads it.
    assert_eq!(c.op(0, |f| f.lookup(ROOT, b"f")).unwrap().unwrap().ino, ino);
    assert!(c.toks[&unit(ino)].contains_key(&0));
}

/// Log slots added while another node has the file system mounted
/// (§18.3): that node takes the new count when it gets the barrier back
/// (its quota usage covers the new slot's ledger), a third node mounts
/// with the new slot, and what it made survives its crash.
#[test]
fn log_slots_added_while_mounted_elsewhere() {
    use tess_core::fs::quota::kind;
    let mut c = Cluster::new(2);
    let mk = |c: &mut Cluster, i: usize, name: &str| {
        let n = NewInode {
            mode: mode::S_IFREG | 0o644,
            uid: 1000,
            gid: 100,
            ..NewInode::default()
        };
        c.op(i, |f| f.create(ROOT, name.as_bytes(), n, now()))
            .map(|a| a.ino)
    };
    mk(&mut c, 0, "a").unwrap();
    mk(&mut c, 1, "b").unwrap();
    // A third node: no slot for it yet.
    c.nodes.push(None);
    let mut f = Fs::new(c.fs_id, 2, 2, 3, c.mdisks(), 64 * MB as usize);
    f.set_locking(true);
    c.nodes[2] = Some(f);
    assert!(c.op(2, |f| f.mount(now())).is_err());
    c.nodes[2] = None;
    assert_eq!(c.op(0, |f| f.add_slots(3, now())), Ok(3));
    // Node 1's next operation takes the barrier back, and the count.
    mk(&mut c, 1, "b2").unwrap();
    assert_eq!(
        c.nodes[1].as_ref().unwrap().geometry().unwrap().log_slots,
        3
    );
    c.mount(2);
    for j in 0..4 {
        mk(&mut c, 2, &format!("c{j}")).unwrap();
    }
    assert!(c.names(1, ROOT).contains("c3"));
    let q = c.op(1, |f| f.get_quota(kind::USER, 1000)).unwrap();
    assert_eq!(q.used_inodes, 7);
    // Node 2 dies: its slot is replayed, its files stay.
    c.crash_and_recover(2);
    assert!(c.names(0, ROOT).contains("c3"));
    let q = c.op(0, |f| f.get_quota(kind::USER, 1000)).unwrap();
    assert_eq!(q.used_inodes, 7);
}

// Multi-node reproduction of pool 0 low-space region reclamation + Inode
// Segment Manager (§10.1, §10.6, §10.7):
// 1. Node 1 allocates 64+ metadata blocks (growing INODE_FILE in region 1)
//    and does NOT send a periodic `AllocReport`.
// 2. Node 0 fills pool 0 (`system`, `dataAndMetadata`) with file data to
//    `NoSpace`: low-space region reclamation (`NeedAlloc` + `EXT_ALLOC_HELD`
//    + recalling Node 1's `XW` `AllocRegion` to `RO`) forces Node 1 to commit
//    and report its exact counts BEFORE Node 0 crosses `pool0_meta_reserve`.
// 3. Node 2 (`for_slot` / node 2) then creates directories and files whose
//    data goes to `slow` (`pool 1`), succeeding cleanly with 0 fsck issues.
#[test]
fn low_space_region_reclamation_protects_pool0_meta_reserve() {
    use tess_core::fs::bmap::Create;

    let sizes = &[48 * MB, 96 * MB];
    let labels: Vec<NsdLabel> = sizes
        .iter()
        .enumerate()
        .map(|(i, s)| NsdLabel::new([i as u8 + 0x21; 16], [9; 16], *s, 4096, 1).unwrap())
        .collect();
    let mut c = Cluster {
        disks: sizes.iter().map(|s| vec![0; *s as usize]).collect(),
        labels,
        fs_id: [0; 16],
        nodes: Vec::new(),
        toks: BTreeMap::new(),
        recover_down: None,
        lost: BTreeSet::new(),
        failed: BTreeSet::new(),
        revokes: 0,
        revoked: Vec::new(),
        revoke_commits: 0,
        keyed_checkpoints: 0,
        lazy: false,
        asked: Vec::new(),
        reads: 0,
        prefetch: false,
        fs_disks: 2,
        alloc_mgr: Some(tess_core::allocmgr::AllocMgr::new()),
    };
    let mut p = MkfsParams::new([0x8d; 16], b"tier3", [7; 16], 3, 1_000_000_000);
    p.journal_bytes = 2 * MB;
    p.pools = vec![
        tess_core::fs::mkfs::PoolSpec {
            name: b"system".to_vec(),
        },
        tess_core::fs::mkfs::PoolSpec {
            name: b"slow".to_vec(),
        },
    ];
    p.default_pool = 1;
    let md = vec![
        MkfsDisk::new(c.labels[0], 1),
        MkfsDisk {
            pool: 1,
            usage: tess_format::desc::DiskUsage::DataOnly,
            ..MkfsDisk::new(c.labels[1], 2)
        },
    ];
    for r in mkfs(&p, &md).unwrap() {
        c.exec(r);
    }
    c.fs_id = p.fs_id;
    for _ in 0..3 {
        c.nodes.push(None);
    }
    for i in 0..3 {
        c.mount(i);
    }
    // Initial mount-time AllocReport seed across all 3 nodes (as tess_alloc_work at mount).
    for i in 0..3 {
        c.alloc_sync_node(i, true);
    }
    for i in 0..3 {
        c.alloc_sync_node(i, false);
    }

    let meta_rsv = c.nodes[0]
        .as_ref()
        .unwrap()
        .geometry()
        .unwrap()
        .pool0_meta_reserve();
    let bs = c.nodes[0].as_ref().unwrap().block_size() as usize;

    // Step 1: Node 1 creates a file in its own region -> allocates 64+ metadata blocks
    // on pool 0, WITHOUT calling `alloc_sync_node(1, ...)`!
    let n1_file = c.create(1, ROOT, "n1_hot", mode::S_IFREG | 0o644).unwrap();
    assert!((65536..131072).contains(&n1_file));

    // Step 2: Node 0 sets policy to 'system' and writes `sysfill` until NoSpace.
    let sys_pol = tess_core::policy::parse(b"RULE 'sys' SET POOL 'system'").unwrap();
    c.nodes[0].as_mut().unwrap().set_policy(sys_pol);
    let sysfill = c.create(0, ROOT, "sysfill", mode::S_IFREG | 0o644).unwrap();
    let mut blk = 0u64;
    loop {
        match c.op(0, |f| f.map_copies(sysfill, blk, Create::Whole)) {
            Ok(Some((loc, alt, _))) => {
                c.exec(IoReq::Write {
                    loc,
                    data: vec![0xaa; bs],
                    alt,
                });
                c.op(0, |f| f.written(sysfill, blk)).unwrap();
                blk += 1;
            }
            Err(FsError::NoSpace) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    c.op(0, |f| f.sync()).unwrap();
    c.alloc_sync_node(0, false);

    // Verify exact disk free blocks on pool 0 (disk 1) >= meta_rsv: zero overshoot!
    let (_, pool0_free) = c.op(0, |f| f.pool_stats(0)).unwrap();
    assert!(
        pool0_free >= meta_rsv,
        "pool 0 free blocks ({pool0_free}) dipped below metadata reserve ({meta_rsv})!"
    );

    // Step 3: Node 2 switches policy to 'slow' and creates a directory + 25 files with data!
    let slow_pol = tess_core::policy::parse(b"RULE 'slow' SET POOL 'slow'").unwrap();
    c.nodes[2].as_mut().unwrap().set_policy(slow_pol);
    let dir2 = c
        .create(2, ROOT, "after_full", mode::S_IFDIR | 0o755)
        .unwrap();
    for k in 0..25u32 {
        let f = c
            .create(2, dir2, &format!("f{k}"), mode::S_IFREG | 0o644)
            .unwrap();
        for b in 0..2u64 {
            let (loc, _) = c.op(2, |fs| fs.map(f, b, true)).unwrap().unwrap();
            assert_eq!(tess_core::fs::split_disk(loc.disk).0, 2);
            c.exec(IoReq::Write {
                loc,
                data: vec![k as u8; bs],
                alt: tess_core::fs::cache::Alts::NONE,
            });
        }
    }
    for i in 0..3 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
    let mut chk = Fs::new(c.fs_id, 0, 0, 1, c.mdisks(), 64 * MB as usize);
    loop {
        let r = chk.mount(now());
        while let Some(io) = chk.pop_io() {
            if let Some((loc, d)) = c.exec(io) {
                chk.fill(loc, d);
            }
        }
        match r {
            Err(FsError::Need) => continue,
            Ok(()) => break,
            Err(e) => panic!("mount for fsck failed: {e:?}"),
        }
    }
    loop {
        let r = chk.fsck(false);
        while let Some(io) = chk.pop_io() {
            if let Some((loc, d)) = c.exec(io) {
                chk.fill(loc, d);
            }
        }
        match r {
            Err(FsError::Need) => continue,
            Ok(rep) => {
                assert!(rep.problems.is_empty(), "{:?}", rep.problems);
                break;
            }
            Err(e) => panic!("fsck failed: {e:?}"),
        }
    }
}

#[test]
fn set_max_inodes_while_mounted_across_nodes() {
    use tess_format::inomap::INOS_PER_REGION;

    let mut c = Cluster::new(3);
    c.alloc_mgr = Some(tess_core::allocmgr::AllocMgr::new());
    for i in 0..3 {
        c.alloc_sync_node(i, true);
    }
    for i in 0..3 {
        c.alloc_sync_node(i, false);
    }

    for i in 0..3 {
        assert_eq!(
            c.nodes[i].as_ref().unwrap().statfs().unwrap().files,
            16 * u64::from(INOS_PER_REGION)
        );
    }

    // Node 0 grows max inodes from 16 regions (1M) to 48 regions (3M) while
    // nodes 1 and 2 remain mounted and active.
    let n = c.op(0, |f| f.set_max_inodes(48)).unwrap();
    assert_eq!(n, 48);
    assert_eq!(
        c.nodes[0].as_ref().unwrap().statfs().unwrap().files,
        48 * u64::from(INOS_PER_REGION)
    );

    // Nodes 1 and 2 perform operations (acquiring the barrier back ->
    // reload_geometry -> refresh_descriptor) and immediately see 48 regions.
    for i in 1..3 {
        c.create(i, ROOT, &format!("n{i}_after"), mode::S_IFREG | 0o644)
            .unwrap();
        assert_eq!(
            c.nodes[i].as_ref().unwrap().statfs().unwrap().files,
            48 * u64::from(INOS_PER_REGION)
        );
    }

    // Remount slot 2 at `node_pos = 20` (`n_nodes = 32`) while nodes 0 and 1
    // stay mounted: slot 2 allocates directly in newly added region 20, and
    // nodes 0 and 1 read that high inode coherently.
    c.op(2, |f| f.unmount(now())).unwrap();
    for h in c.toks.values_mut() {
        h.remove(&2);
    }
    let mut hi_node = Fs::new(c.fs_id, 2, 20, 32, c.mdisks(), 64 * MB as usize);
    hi_node.set_locking(true);
    c.nodes[2] = Some(hi_node);
    c.op(2, |f| f.mount(now())).unwrap();
    let hi_ino = c
        .create(2, ROOT, "n2_high_reg20", mode::S_IFREG | 0o644)
        .unwrap();
    assert!(
        (20 * u64::from(INOS_PER_REGION)..21 * u64::from(INOS_PER_REGION)).contains(&hi_ino),
        "allocated in expanded region 20: ino={hi_ino}"
    );
    assert_eq!(c.lookup(0, ROOT, "n2_high_reg20"), Some(hi_ino));
    assert_eq!(c.op(1, |f| f.getattr(hi_ino)).unwrap().ino, hi_ino);

    // Sync AllocMgr across all 3 nodes (verifying automatic seeding of regions 16..48).
    for i in 0..3 {
        c.op(i, |f| f.sync()).unwrap();
        c.alloc_sync_node(i, true);
    }
    for i in 0..3 {
        c.alloc_sync_node(i, false);
    }
    let st1 = c.nodes[1].as_ref().unwrap().statfs().unwrap();
    let st2 = c.nodes[2].as_ref().unwrap().statfs().unwrap();
    assert_eq!(st1.files, 48 * u64::from(INOS_PER_REGION));
    assert_eq!(st1.free_files, st2.free_files);

    for i in 0..3 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
    let mut chk = Fs::new(c.fs_id, 0, 0, 1, c.mdisks(), 64 * MB as usize);
    loop {
        let r = chk.mount(now());
        while let Some(io) = chk.pop_io() {
            if let Some((loc, d)) = c.exec(io) {
                chk.fill(loc, d);
            }
        }
        match r {
            Err(FsError::Need) => continue,
            Ok(()) => break,
            Err(e) => panic!("mount for fsck failed: {e:?}"),
        }
    }
    loop {
        let r = chk.fsck(false);
        while let Some(io) = chk.pop_io() {
            if let Some((loc, d)) = c.exec(io) {
                chk.fill(loc, d);
            }
        }
        match r {
            Err(FsError::Need) => continue,
            Ok(rep) => {
                assert!(rep.problems.is_empty(), "{:?}", rep.problems);
                break;
            }
            Err(e) => panic!("fsck failed: {e:?}"),
        }
    }
}

#[test]
fn fileset_junctions_and_space_limits_across_nodes() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);

    // Node 0 creates an unlinked independent fileset with max_inodes = 5 and links it at /junc1.
    let fid = c
        .op(0, |f| {
            f.fileset_create_unlinked(
                b"shared_fset",
                FilesetCreateOpts {
                    independent: true,
                    space_name: None,
                    max_inodes: 5,
                },
                now(),
            )
        })
        .unwrap();
    let jroot = c
        .op(0, |f| f.fileset_link(b"shared_fset", ROOT, b"junc1", now()))
        .unwrap()
        .ino;

    // Node 1 sees /junc1 immediately and both nodes share the 5-inode space cap (1 root + 4 files).
    assert_eq!(c.lookup(1, ROOT, "junc1"), Some(jroot));
    let f0 = c.create(0, jroot, "n0_a", mode::S_IFREG | 0o644).unwrap();
    let _f1 = c.create(1, jroot, "n1_a", mode::S_IFREG | 0o644).unwrap();
    let _f2 = c.create(0, jroot, "n0_b", mode::S_IFREG | 0o644).unwrap();
    let _f3 = c.create(1, jroot, "n1_b", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(
        c.create(0, jroot, "over_0", mode::S_IFREG | 0o644),
        Err(FsError::NoSpace)
    );
    assert_eq!(
        c.create(1, jroot, "over_1", mode::S_IFREG | 0o644),
        Err(FsError::NoSpace)
    );

    // Node 1 unlinks `shared_fset`: node 0 learns via barrier reload that `f0` is unlinked.
    c.op(1, |f| f.fileset_unlink(b"shared_fset", now()))
        .unwrap();
    assert_eq!(c.lookup(0, ROOT, "junc1"), None);
    assert!(c.op(0, |f| f.is_unlinked_ino(f0)).unwrap());

    // Node 1 relocates `shared_fset` to /junc2; node 0 sees all files under /junc2.
    c.op(1, |f| f.fileset_link(b"shared_fset", ROOT, b"junc2", now()))
        .unwrap();
    assert_eq!(c.lookup(0, ROOT, "junc2"), Some(jroot));
    assert!(!c.op(0, |f| f.is_unlinked_ino(f0)).unwrap());
    assert_eq!(c.op(0, |f| f.fileset_of(f0)).unwrap(), fid);

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
}

#[test]
fn inline_and_subblock_fragments_across_nodes() {
    use tess_core::fs::bmap::Create;

    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);

    c.op(0, |f| f.enable_subblocks()).unwrap();

    // Node 0 creates an inline regular file and writes 420 bytes into its inode tail.
    let inl = c.create(0, ROOT, "inl", mode::S_IFREG | 0o644).unwrap();
    let payload: Vec<u8> = (0..420u32).map(|i| (i * 13 + 7) as u8).collect();
    assert!(
        c.op(0, |f| {
            f.write_inline(inl, 0, &payload, 420, Some(now()), Some(now()), now())
        })
        .unwrap()
    );
    assert_eq!(c.op(0, |f| f.getattr(inl)).unwrap().blocks, 0);

    // Node 1 revokes the inode record token and reads the exact inline payload.
    let mut got = vec![0u8; 768];
    let n = c.op(1, |f| f.read_inline(inl, &mut got)).unwrap();
    assert_eq!(n, Some(420));
    assert_eq!(&got[..420], &payload[..]);
    assert_eq!(c.op(1, |f| f.getattr(inl)).unwrap().blocks, 0);

    // Node 1 promotes `inl` to a 1-subblock (2 KiB) fragment.
    let (loc, _, blen, _) = c
        .op(1, |f| f.map_copies_bytes(inl, 0, 1500, Create::Data))
        .unwrap()
        .unwrap();
    assert_eq!(blen, 2048);
    assert_eq!(c.op(1, |f| f.getattr(inl)).unwrap().blocks, 4);
    assert_eq!(c.op(0, |f| f.read_inline(inl, &mut got)).unwrap(), None);
    assert_eq!(c.op(0, |f| f.getattr(inl)).unwrap().blocks, 4);
    let disk_idx = tess_core::fs::split_disk(loc.disk).0 as usize - 1;
    assert_eq!(
        &c.disks[disk_idx][loc.off as usize..loc.off as usize + 420],
        &payload[..]
    );
    assert!(
        c.disks[disk_idx][loc.off as usize + 420..loc.off as usize + 2048]
            .iter()
            .all(|&b| b == 0)
    );

    // Both nodes allocate 16 x 2 KiB subblock files each and unmount cleanly.
    for k in 0..16 {
        for node in 0..2 {
            let fno = c
                .create(node, ROOT, &format!("s_{node}_{k}"), mode::S_IFREG | 0o644)
                .unwrap();
            let (_, _, sub_len, _) = c
                .op(node, |f| f.map_copies_bytes(fno, 0, 2048, Create::Data))
                .unwrap()
                .unwrap();
            assert_eq!(sub_len, 2048);
            assert_eq!(c.op(node, |f| f.getattr(fno)).unwrap().blocks, 4);
        }
    }

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
    let mut chk = Fs::new(c.fs_id, 0, 0, 1, c.mdisks(), 64 * MB as usize);
    loop {
        let r = chk.mount(now());
        while let Some(io) = chk.pop_io() {
            if let Some((l, d)) = c.exec(io) {
                chk.fill(l, d);
            }
        }
        match r {
            Err(FsError::Need) => continue,
            Ok(()) => break,
            Err(e) => panic!("mount for fsck failed: {e:?}"),
        }
    }
    loop {
        let r = chk.fsck(false);
        while let Some(io) = chk.pop_io() {
            if let Some((l, d)) = c.exec(io) {
                chk.fill(l, d);
            }
        }
        match r {
            Err(FsError::Need) => continue,
            Ok(rep) => {
                assert!(rep.problems.is_empty(), "{:?}", rep.problems);
                break;
            }
            Err(e) => panic!("fsck failed: {e:?}"),
        }
    }
}

/// A unit in the cache implies its token (§9.4): a read asked for under
/// a key and left queued keeps the key (a voluntary give-up waits, a
/// revoke runs the read first). Given up with the read queued, the read
/// ran later and installed a unit no token covered; it was still there
/// when the token came back, older than what the other node had written.
#[test]
fn a_token_is_kept_while_a_read_asked_under_it_is_queued() {
    let mut c = Cluster::new(2);
    let f = c.create(0, ROOT, "f", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |x| x.sync()).unwrap();

    // Node 1 asks for the record: its tokens are granted, its read stays
    // queued (another caller's reads wait in the queue like this while
    // the mount lock is dropped).
    let unit = c.nodes[1].as_ref().unwrap().geometry().unwrap().rec_unit(f);
    let key = TokenKey::InodeRec { unit };
    for _ in 0..1000 {
        match c.nodes[1].as_mut().unwrap().getattr(f) {
            Err(FsError::NeedTok) => {
                let (k, m) = c.nodes[1].as_mut().unwrap().want_tok().unwrap();
                assert!(c.acquire(1, k, m));
            }
            Err(FsError::Need) => {
                if c.nodes[1].as_ref().unwrap().tok_reads_pending(&key) {
                    break;
                }
                c.pump(1);
            }
            r => panic!("the record was cached already: {r:?}"),
        }
    }
    let n1 = c.nodes[1].as_mut().unwrap();
    assert!(n1.tok_reads_pending(&key));
    // Not given up by itself meanwhile.
    assert!(!n1.drop_key(key));
    assert!(n1.is_tok_held(&key));

    // Node 0 changes the record twice: the first change revokes node 1's
    // token (its queued read runs first, and what it installed goes with
    // the token), the second is what node 1 must see.
    for m in [0o600, 0o640] {
        let s = SetAttr {
            mode: Some(m),
            ..SetAttr::default()
        };
        c.op(0, |x| x.setattr(f, s, now())).unwrap();
    }
    assert!(!c.nodes[1].as_ref().unwrap().tok_reads_pending(&key));
    let a = c.op(1, |x| x.getattr(f)).unwrap();
    assert_eq!(a.mode & 0o777, 0o640);

    for i in 0..2 {
        c.op(i, |x| x.unmount(now())).unwrap();
    }
}

#[test]
fn revoking_meta_token_blocks_concurrent_dirtying_until_end_revoke() {
    use tess_core::fs::NewInode;
    use tess_core::fs::bmap::Create;

    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);
    c.op(0, |f| f.enable_subblocks()).unwrap();

    // Node 0 creates two 64 KiB block-mapped small files and compacts the first
    // inline, dirtying both AllocRegion bitmaps and pending quota ledgers.
    let f0 = c.create(0, ROOT, "f0", mode::S_IFREG | 0o644).unwrap();
    let f1 = c.create(0, ROOT, "f1", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |f| {
        f.setattr(
            f0,
            tess_core::fs::SetAttr {
                size: Some(5),
                truncate: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    c.op(0, |f| f.map_copies_bytes(f0, 0, 65536, Create::Data))
        .unwrap();
    c.op(0, |f| {
        f.setattr(
            f1,
            tess_core::fs::SetAttr {
                size: Some(7),
                truncate: true,
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    c.op(0, |f| f.map_copies_bytes(f1, 0, 65536, Create::Data))
        .unwrap();
    assert!(
        c.op(0, |f| f.compact_inline(f0, b"hello", 5, now()))
            .unwrap()
    );

    // Begin revoking ROOT's InodeObj and every AllocRegion held on node 0.
    let n_regions = c.nodes[0].as_ref().unwrap().geometry().unwrap().n_regions;
    let dir_key = TokenKey::InodeObj { ino: ROOT };
    {
        let fs0 = c.nodes[0].as_mut().unwrap();
        fs0.tok_changed(TokenKey::InodeObj { ino: f1 }, Mode::Xw)
            .unwrap();
        fs0.tok_revoking(dir_key);
        for pool in [0u16, 1u16] {
            for r in 0..n_regions {
                fs0.tok_revoking(TokenKey::AllocRegion { pool, region: r });
            }
        }
    }

    // Commit and checkpoint as `tess_handle_revoke` does (folding pending quota).
    c.nodes[0].as_mut().unwrap().sync().unwrap();
    while let Some(io) = c.nodes[0].as_mut().unwrap().pop_io() {
        let _ = c.exec(io);
    }
    assert!(
        c.nodes[0]
            .as_mut()
            .unwrap()
            .checkpoint_key(&dir_key)
            .unwrap()
    );
    while let Some(io) = c.nodes[0].as_mut().unwrap().pop_io() {
        let _ = c.exec(io);
    }

    // Simulate concurrent workers acquiring `s->lock` while `tess_commit_unlocked`
    // or `tess_alloc_sync` dropped it before `tok_end_revoke`: both namespace
    // mutation and `compact_inline` (freeing blocks in `AllocRegion`) must stop
    // with `NeedTok` rather than dirtying the revoking keys' units.
    {
        let fs0 = c.nodes[0].as_mut().unwrap();
        assert_eq!(
            fs0.create(
                ROOT,
                b"race",
                NewInode {
                    mode: mode::S_IFREG | 0o644,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                    for_slot: None,
                },
                now(),
            )
            .err(),
            Some(FsError::NeedTok)
        );
        assert_eq!(fs0.want_tok(), Some((dir_key, Mode::Ro)));

        assert_eq!(
            fs0.compact_inline(f1, b"world!!", 7, now()).err(),
            Some(FsError::NeedTok)
        );
        let wanted = fs0.want_tok();
        assert!(
            matches!(wanted, Some((TokenKey::AllocRegion { .. }, _))),
            "unexpected want_tok: {wanted:?}"
        );

        // Ending the revokes to `Nl` drops clean units cleanly without `Inval` or `failed`.
        fs0.tok_end_revoke(dir_key, Mode::Nl).unwrap();
        for pool in [0u16, 1u16] {
            for r in 0..n_regions {
                fs0.tok_end_revoke(TokenKey::AllocRegion { pool, region: r }, Mode::Nl)
                    .unwrap();
            }
        }
        assert!(!fs0.is_failed());
        assert!(!fs0.is_read_only());
    }
    if let Some(h) = c.toks.get_mut(&dir_key) {
        h.remove(&0);
    }
    for pool in [0u16, 1u16] {
        for r in 0..n_regions {
            if let Some(h) = c.toks.get_mut(&TokenKey::AllocRegion { pool, region: r }) {
                h.remove(&0);
            }
        }
    }

    // Subsequent cluster operations and `compact_inline` re-acquire tokens and succeed.
    assert!(
        c.op(0, |f| f.compact_inline(f1, b"world!!", 7, now()))
            .unwrap()
    );
    let mut buf = [0u8; 16];
    assert_eq!(c.op(1, |f| f.read_inline(f1, &mut buf)).unwrap(), Some(7));
    assert_eq!(&buf[..7], b"world!!");

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
}

/// A file system made on disks that held one before (§7.5): the blocks
/// its inode file grows into still hold the old one's inode records, at
/// the same place, valid by their checksums, until the transaction that
/// maps a block has zeroed it. The first create in a block made its first
/// record and read the rest of the block ahead before that; stopped on
/// `Need` (its directory block), it left those reads queued, and the
/// operation's next run found the old records cached: inodes "free" by
/// the map whose records were files with blocks. A device node made
/// there kept the old pointers, and freeing it freed blocks of the new
/// file system that were free, or another file's.
#[test]
fn a_new_inode_file_block_is_not_read_before_it_is_zeroed() {
    let mut c = Cluster::with_copies(3, 2);
    let mut old = Vec::new();
    for i in 0..20 {
        let f = c
            .create(2, ROOT, &format!("a{i}"), mode::S_IFREG | 0o644)
            .unwrap();
        for b in 0..2u64 {
            c.op(2, |x| x.map(f, b, true)).unwrap();
        }
        old.push(f);
    }
    for i in 0..3 {
        c.op(i, |x| x.unmount(now())).unwrap();
    }
    let used = c.disks.clone();
    drop(c);

    let mut c = Cluster::build_on(3, 3, 3, 2, Some(used));
    c.prefetch = true;
    let mut new = Vec::new();
    for i in 0..30 {
        let f = c
            .create(2, ROOT, &format!("b{i}"), mode::S_IFCHR | 0o644)
            .unwrap();
        // A record of its own: first generation, nothing mapped.
        let a = c.op(2, |x| x.getattr(f)).unwrap();
        assert_eq!((a.generation, a.blocks), (1, 0), "inode {f}");
        new.push(f);
    }
    // The same inodes as before, in the same blocks.
    assert_eq!(new[..old.len()], old[..]);
    assert_eq!(c.nodes[2].as_mut().unwrap().take_stale_rec(), None);
    for (i, f) in new.iter().enumerate() {
        c.unlink(2, ROOT, &format!("b{i}"), false)
            .unwrap_or_else(|e| panic!("freeing inode {f}: {e:?}"));
    }
    c.op(2, |x| x.sync()).unwrap();
    let r = c.op(2, |x| x.fsck(false)).unwrap();
    assert!(r.clean(), "{:?}", r.problems);
    for i in 0..3 {
        c.op(i, |x| x.unmount(now())).unwrap();
    }
}

/// Narrow barrier (§9.6, §12.8, §18.2): scrubbing user-inode metadata and
/// moving/re-replicating user-inode metadata use per-inode tokens and never
/// acquire the global barrier in XW.
#[test]
fn scrub_and_move_meta_off_user_inodes_avoid_barrier_xw() {
    let mut c = Cluster::build_on(2, 3, 3, 2, None);
    let mut dirs = Vec::new();
    for i in 0..12 {
        let d = c
            .create(0, ROOT, &format!("d{i}"), mode::S_IFDIR | 0o755)
            .unwrap();
        // Put enough entries so the directory has a dedicated 64 KiB metadata block.
        for j in 0..8 {
            c.create(
                0,
                d,
                &format!("file_long_name_{i}_{j}"),
                mode::S_IFREG | 0o644,
            )
            .unwrap();
        }
        dirs.push(d);
    }
    c.op(0, |x| x.sync()).unwrap();

    // Scrub every user directory's metadata on node 1 while node 0 stays mounted:
    // barrier_xw_ops must stay 0!
    let before = c.nodes[1].as_ref().unwrap().barrier_xw_ops();
    for &d in &dirs {
        let (items, _) = c.op(1, |x| x.replica_items(d, true, 0, 64)).unwrap();
        assert!(
            !items.is_empty(),
            "expected replicated meta blocks for dir {d}"
        );
    }
    assert_eq!(
        c.nodes[1].as_ref().unwrap().barrier_xw_ops(),
        before,
        "metadata scrub of user inodes must not acquire barrier XW"
    );

    // Move user-inode metadata off disk 1 (emptying) without taking barrier XW.
    c.op(1, |x| {
        x.set_disk_status(1, tess_format::desc::DiskStatus::Emptying)
    })
    .unwrap();
    let before_move = c.nodes[1].as_ref().unwrap().barrier_xw_ops();
    let mut at = tess_core::fs::geo::sysino::FIRST_USER;
    loop {
        let (_, next) = c.op(1, |x| x.move_meta_off(1, at, u64::MAX, 4)).unwrap();
        match next {
            Some(n) => at = n,
            None => break,
        }
    }
    assert_eq!(
        c.nodes[1].as_ref().unwrap().barrier_xw_ops(),
        before_move,
        "move_meta_off on user inodes must not acquire barrier XW"
    );

    // Re-replicate user-inode metadata (Repair(0)) also takes zero barrier XW.
    let before_rep = c.nodes[1].as_ref().unwrap().barrier_xw_ops();
    let mut at = tess_core::fs::geo::sysino::FIRST_USER;
    loop {
        let (_, next) = c.op(1, |x| x.repair_meta(0, at, u64::MAX, 4)).unwrap();
        match next {
            Some(n) => at = n,
            None => break,
        }
    }
    assert_eq!(
        c.nodes[1].as_ref().unwrap().barrier_xw_ops(),
        before_rep,
        "repair_meta(0) on user inodes must not acquire barrier XW"
    );
}

#[test]
fn single_copy_meta_with_dual_copy_journal_recovers_without_failed_disk() {
    // 3 disks in 3 failure groups, meta_copies = 1, default log_copies = 0
    // (auto -> min(2, 3) = 2). Verify:
    //   1. Effective log_copies is 2 in descriptor/geometry even though repl_meta == 1.
    //   2. Killing disk 3 (where slot 2's primary journal sits) still lets
    //      slot 2's journal replay succeed using its surviving replica on disk 1!
    let mut c = Cluster::with_copies(3, 1);
    assert_eq!(
        c.nodes[0].as_ref().unwrap().geometry().unwrap().repl_meta,
        1
    );
    assert_eq!(
        c.nodes[0].as_ref().unwrap().geometry().unwrap().log_copies,
        2
    );

    // Node 2 (slot 2, primary journal on disk 3, backup on disk 1) creates a file,
    // commits to journal (both copies), then crashes with disk 3 down.
    let reg = mode::S_IFREG | 0o644;
    let _ = c.create(2, ROOT, "from-slot2", reg).unwrap();
    c.op(2, |f| f.sync()).unwrap();
    c.lost.insert(3);
    c.recover_down = Some(BTreeSet::from([3]));
    c.crash_and_recover(2);
    // Surviving node 0 can see the recovered file and continue creating files.
    assert!(c.lookup(0, ROOT, "from-slot2").is_some());
    let _ = c.create(0, ROOT, "after-fail", reg).unwrap();
}

/// C7: A file system formatted with `--inode-size 2048` places one inode per
/// 2 KiB `InodeRec` unit (`rec_per_unit == 1`), expands inline capacity to
/// 1792 bytes, and allows two nodes to alternate `getattr`/`setattr` on
/// adjacent inode numbers (`ino` and `ino + 1`) with ZERO `InodeRec` handoffs.
#[test]
fn inode_size_2048_eliminates_adjacent_inorec_handoffs() {
    let sizes = [64 * MB, 64 * MB];
    let labels: Vec<NsdLabel> = sizes
        .iter()
        .enumerate()
        .map(|(i, s)| NsdLabel::new([i as u8 + 1; 16], [9; 16], *s, 4096, 1).unwrap())
        .collect();
    let mdisks: Vec<MkfsDisk> = labels
        .iter()
        .enumerate()
        .map(|(i, l)| MkfsDisk::new(*l, i as u32 + 1))
        .collect();
    let mut p = MkfsParams::new([0xc7; 16], b"ino2k", [7; 16], 2, 1_000_000_000);
    p.inode_size = 2048;
    p.journal_bytes = 2 * MB;
    let mut c = Cluster {
        disks: sizes.iter().map(|s| vec![0; *s as usize]).collect(),
        labels,
        fs_id: p.fs_id,
        nodes: Vec::new(),
        toks: BTreeMap::new(),
        recover_down: None,
        lost: BTreeSet::new(),
        failed: BTreeSet::new(),
        revokes: 0,
        revoked: Vec::new(),
        revoke_commits: 0,
        keyed_checkpoints: 0,
        lazy: false,
        asked: Vec::new(),
        reads: 0,
        prefetch: false,
        fs_disks: 2,
        alloc_mgr: None,
    };
    for r in mkfs(&p, &mdisks).unwrap() {
        c.exec(r);
    }
    for slot in 0..2 {
        c.nodes.push(None);
        c.mount(slot);
    }
    let geo = c.nodes[0].as_ref().unwrap().geometry().unwrap().clone();
    assert_eq!(geo.inode_size, 2048);
    assert_eq!(geo.sub_size() / geo.inode_size as u64, 1);

    // Enable subblocks/inline so we also verify 1500-byte inline storage in 2 KiB inodes.
    c.op(0, |f| f.enable_subblocks()).unwrap();
    let reg = mode::S_IFREG | 0o644;
    let a = c.create(0, ROOT, "adj_a", reg).unwrap();
    let b = c.create(0, ROOT, "adj_b", reg).unwrap();
    assert_eq!(b, a + 1, "expected adjacent inode numbers, got {a} and {b}");
    assert_ne!(
        geo.rec_unit(a),
        geo.rec_unit(b),
        "2048-byte inodes must map adjacent inodes to distinct InodeRec units"
    );

    // Write 1500 bytes inline into `a` (> 768 B 1 KiB limit, <= 1792 B 2 KiB limit).
    let payload = vec![0x5cu8; 1500];
    let inlined = c
        .op(0, |f| {
            f.write_inline(
                a,
                0,
                &payload,
                payload.len() as u64,
                None,
                None,
                Ts { sec: 10, nsec: 0 },
            )
        })
        .unwrap();
    assert!(
        inlined,
        "1500-byte file must fit inline in a 2048-byte inode"
    );
    let mut got = vec![0u8; 2048];
    let n = c.op(1, |f| f.read_inline(a, &mut got)).unwrap().unwrap();
    assert_eq!(&got[..n], payload.as_slice());

    // Prime each node with XW on its own inode (`a` on node 0, `b` on node 1)
    // so both hold their respective InodeRec tokens exclusively.
    let _ = c
        .op(0, |f| {
            f.setattr(
                a,
                SetAttr {
                    uid: Some(1),
                    ..SetAttr::default()
                },
                Ts { sec: 50, nsec: 0 },
            )
        })
        .unwrap();
    let _ = c
        .op(1, |f| {
            f.setattr(
                b,
                SetAttr {
                    uid: Some(2),
                    ..SetAttr::default()
                },
                Ts { sec: 50, nsec: 0 },
            )
        })
        .unwrap();

    // Alternate stat + setattr on adjacent inodes `a` (node 0) and `b` (node 1)
    // for 50 rounds: ZERO InodeRec revocations may occur!
    let before = c.revokes;
    for r in 0..50i64 {
        let ga = c.op(0, |f| f.getattr(a)).unwrap();
        assert_eq!(ga.size, 1500);
        let _ = c
            .op(0, |f| {
                f.setattr(
                    a,
                    SetAttr {
                        uid: Some(r as u32),
                        ..SetAttr::default()
                    },
                    Ts {
                        sec: 100 + r,
                        nsec: 0,
                    },
                )
            })
            .unwrap();
        let _ = c.op(1, |f| f.getattr(b)).unwrap();
        let _ = c
            .op(1, |f| {
                f.setattr(
                    b,
                    SetAttr {
                        uid: Some(r as u32),
                        ..SetAttr::default()
                    },
                    Ts {
                        sec: 100 + r,
                        nsec: 0,
                    },
                )
            })
            .unwrap();
    }
    assert_eq!(
        c.revokes, before,
        "2048-byte inodes must cause zero InodeRec handoffs on adjacent inodes"
    );

    c.op(0, |f| f.sync()).unwrap();
    c.op(1, |f| f.sync()).unwrap();
    let rep = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(
        rep.clean(),
        "fsck after 2048-byte inode test: {:?}",
        rep.problems
    );
}

/// Metadata replication (`repair_meta(0, ...)`) over a multi-block
/// `INODE_FILE` isolates block 0's barrier window from non-root blocks and
/// bounds each non-root `INODE_FILE` step to a single leaf block so a single
/// step never exceeds the kernel's per-op token-set cap (64).
#[test]
fn replicate_meta_ifile_bounds_tokens_per_step() {
    let mut c = Cluster::with_copies(3, 2);
    let dir = c.create(0, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    // Create files on all 3 nodes so INODE_FILE spans multiple non-root blocks
    // across distinct inode regions (block 1, block 16, block 32, ...).
    for node in 0..3 {
        for i in 0..80 {
            c.create(node, dir, &format!("n{node}-f{i}"), mode::S_IFREG | 0o644)
                .unwrap();
        }
        c.op(node, |f| f.sync()).unwrap();
    }
    // Bump metadata copies from 2 to 3 and replicate metadata across all inodes.
    for node in 0..3 {
        c.nodes[node].as_mut().unwrap().set_meta_copies(3);
    }
    let mut from = Some(0u64);
    let mut saw_barrier_step = false;
    let mut saw_nonroot_ifile_step = false;
    while let Some(f) = from {
        c.asked.clear();
        let (_, next) = c.op(0, |x| x.repair_meta(0, f, u64::MAX, 1)).unwrap();
        let unique: BTreeSet<TokenKey> = c.asked.iter().map(|(k, _)| *k).collect();
        assert!(
            unique.len() <= 64,
            "repair_meta step from {f} asked for {} unique tokens (> 64): {:?}",
            unique.len(),
            unique
        );
        let has_barrier = unique.contains(&TokenKey::FsGlobal {
            what: tess_core::tok::TOK_META,
        });
        let nonroot_rec_count = unique
            .iter()
            .filter(|k| matches!(k, TokenKey::InodeRec { unit } if *unit >= 32))
            .count();
        if has_barrier && f == 0 {
            saw_barrier_step = true;
            assert_eq!(
                nonroot_rec_count, 0,
                "INODE_FILE block 0 barrier step must not acquire non-root InodeRec tokens: {unique:?}"
            );
        }
        if !has_barrier && f == 1 && nonroot_rec_count > 0 {
            saw_nonroot_ifile_step = true;
            assert!(
                nonroot_rec_count <= 32,
                "non-root INODE_FILE step acquired {nonroot_rec_count} InodeRec tokens (> 32)"
            );
        }
        from = next;
    }
    assert!(saw_barrier_step, "expected INODE_FILE block 0 barrier step");
    assert!(
        saw_nonroot_ifile_step,
        "expected non-root INODE_FILE per-block step"
    );
    // Scrubbing INODE_FILE on a shared mount must also bound every step to
    // <= 64 unique tokens and isolate block 0's barrier window from non-root
    // blocks.
    let mut sfrom = Some(0u64);
    let mut scrub_barrier = false;
    let mut scrub_nonroot = false;
    while let Some(f) = sfrom {
        c.asked.clear();
        let (items, next) = c.op(0, |x| x.replica_items(1, true, f, 64)).unwrap();
        let unique: BTreeSet<TokenKey> = c.asked.iter().map(|(k, _)| *k).collect();
        assert!(
            unique.len() <= 64,
            "replica_items step from {f} asked for {} unique tokens (> 64)",
            unique.len()
        );
        let has_barrier = unique.contains(&TokenKey::FsGlobal {
            what: tess_core::tok::TOK_META,
        });
        let nonroot_rec_count = unique
            .iter()
            .filter(|k| matches!(k, TokenKey::InodeRec { unit } if *unit >= 32))
            .count();
        if f == 0 {
            scrub_barrier = true;
            assert!(
                items
                    .iter()
                    .all(|it| it.logical == 0 || it.logical == u64::MAX)
            );
            assert_eq!(nonroot_rec_count, 0);
        } else {
            scrub_nonroot = true;
            assert!(!has_barrier);
            assert!(nonroot_rec_count <= 32);
        }
        sfrom = next;
    }
    assert!(scrub_barrier && scrub_nonroot);
    for node in 0..3 {
        c.op(node, |f| f.sync()).unwrap();
    }
    let rep = c.op(0, |f| f.fsck(false)).unwrap();
    assert!(rep.clean(), "fsck after replicate_meta: {:?}", rep.problems);
}

/// `move_alloc` with `MoveSel::OffDisk` on a non-regular or stale inode when
/// no snapshots exist returns an empty batch rather than `Inval`/`Stale`.
#[test]
fn move_alloc_off_disk_nonreg_and_stale_without_snaps_is_noop() {
    let mut c = Cluster::with_copies(2, 2);
    let dir = c.create(0, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    let f = c.create(0, dir, "tmp", mode::S_IFREG | 0o644).unwrap();
    c.unlink(0, dir, "tmp", false).unwrap();
    c.op(0, |x| x.sync()).unwrap();
    let (items, next) = c
        .op(0, |x| {
            x.move_alloc(dir, 0, 16, tess_core::fs::MoveSel::OffDisk(1))
        })
        .unwrap();
    assert!(items.is_empty() && next.is_none());
    let (items, next) = c
        .op(0, |x| {
            x.move_alloc(f, 0, 16, tess_core::fs::MoveSel::OffDisk(1))
        })
        .unwrap();
    assert!(items.is_empty() && next.is_none());
}

/// Filling pool 0 with 16-block range mappings up to the metadata reserve
/// (`hard_mark`) must return `FsError::NoSpace` without livelocking in
/// `reclaim_pool` when a 16-block batch straddles `hard_mark`.
#[test]
fn reclaim_pool_multi_block_straddling_hard_mark_no_livelock() {
    let mut c = Cluster::new(3);
    c.alloc_mgr = Some(tess_core::allocmgr::AllocMgr::new());
    for i in 0..3 {
        c.alloc_sync_node(i, true);
    }
    for i in 0..3 {
        c.alloc_sync_node(i, false);
    }
    let f = c.create(0, ROOT, "sysfill", mode::S_IFREG | 0o644).unwrap();
    // Have node 1 allocate one block so node 1 holds a peer XW region.
    let f1 = c.create(1, ROOT, "peer", mode::S_IFREG | 0o644).unwrap();
    c.op(1, |x| x.map_whole_range_copies(f1, 0, 1)).unwrap();
    c.alloc_sync_node(1, false);
    c.alloc_sync_node(0, false);

    // Map 256-block batches (matching TESS_WB_GROUP) on node 0 until pool 0
    // hits the metadata reserve, straddling both `low_mark` + hysteresis and
    // `hard_mark`.
    let mut blk = 0u64;
    let mut hit_nospace = false;
    for _ in 0..100 {
        let mut need_allocs = 0usize;
        let res = loop {
            let r = c.nodes[0]
                .as_mut()
                .unwrap()
                .map_whole_range_copies(f, blk, 256);
            c.pump(0);
            match r {
                Err(FsError::Need) => {}
                Err(FsError::NeedAlloc) => {
                    need_allocs += 1;
                    assert!(
                        need_allocs <= 4,
                        "reclaim_pool livelocked on blk {blk}: {need_allocs} NeedAlloc retries"
                    );
                    c.alloc_sync_node(0, false);
                }
                Err(FsError::NeedTok) => {
                    let (k, m) = c.nodes[0].as_mut().unwrap().want_tok().unwrap();
                    assert!(c.acquire(0, k, m));
                }
                other => break other,
            }
        };
        match res {
            Ok(_) => blk += 256,
            Err(FsError::NoSpace) => {
                hit_nospace = true;
                break;
            }
            Err(e) => panic!("unexpected error at blk {blk}: {e:?}"),
        }
    }
    assert!(
        hit_nospace,
        "expected pool 0 to hit metadata reserve NoSpace"
    );
}

/// Cross-slot `dirop_lookup(..., true)` must read `JNLTAB` and journal inodes
/// under their proper RO tokens so subsequent clean unmounts by other nodes
/// invalidate cached `JNLTAB` instead of overwriting a cleanly-unmounted peer
/// slot back to `Dirty` (§9.8).
#[test]
fn dirop_lookup_preserves_jnltab_coherence_across_unmounts() {
    use tess_core::fs::DirDedupTag;
    use tess_proto::msg::dir_reply_flags;

    let mut c = Cluster::build_on(3, 3, 3, 2, None);

    // Node 0 executes a forwarded create with an atomic DirDedup entry and commits.
    c.nodes[0]
        .as_mut()
        .unwrap()
        .set_pending_dedup(Some(DirDedupTag {
            req_node: 2,
            req_inc: 7,
            req_seq: 42,
            flags: dir_reply_flags::CREATED,
        }));
    let f = c
        .create(0, ROOT, "dedup_file", mode::S_IFREG | 0o644)
        .unwrap();
    c.op(0, |x| x.sync()).unwrap();

    // Node 1 performs a full cross-slot dedup scan (reading slot 0's JNLTAB
    // entry, journal inode, and DirDedup block).
    let hit = c
        .op(1, |x| x.dirop_lookup(2, 7, 42, true))
        .unwrap()
        .expect("cross-slot dirop_lookup must find committed DirDedup entry");
    assert_eq!(hit.ino, f);
    assert_eq!(hit.flags, dir_reply_flags::CREATED);

    // Node 0 unmounts cleanly first (marking slot 0 Clean), then nodes 1 and 2
    // unmount cleanly. Node 1 must not write back a stale JNLTAB with slot 0 Dirty.
    for i in 0..3 {
        c.op(i, |x| x.unmount(now())).unwrap();
        for h in c.toks.values_mut() {
            h.remove(&i);
        }
        c.nodes[i] = None;
    }
    c.toks.clear();

    // Remount slot 1 (as offline fsck from tessera-2 does) and verify no other
    // slot was overwritten back to Dirty.
    c.mount(1);
    let dirty = c.op(1, |x| x.dirty_slots()).unwrap();
    assert!(
        dirty.is_empty(),
        "cleanly unmounted slots must not be overwritten back to Dirty: {dirty:?}"
    );
    let rep = c.op(1, |x| x.fsck(false)).unwrap();
    assert!(rep.clean(), "{:?}", rep.problems);
    c.op(1, |x| x.unmount(now())).unwrap();
}

#[test]
fn meta_pass_does_not_skip_chunk_boundary_inode_across_passes() {
    use tess_format::desc::DiskStatus;

    let mut c = Cluster::build_on(3, 3, 3, 3, None);
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(2);
    }

    // Create a directory `d` on node 1 and populate it from node 2 so `d` gets
    // a non-inline directory block while being the sole inode in `[d, d + 16384)`.
    let d = c.create(1, ROOT, "d", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..40 {
        c.create(2, d, &format!("file-{i:02}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    let chunk_to = d + 16_384;

    let dir_copies = |c: &mut Cluster| -> Vec<u32> {
        let (items, _) = c.op(0, |x| x.replica_items(d, true, 0, 64)).unwrap();
        assert_eq!(items.len(), 1, "expected 1 dir block for ino {d}");
        items[0].copies.iter().map(|l| l.disk).collect()
    };

    // Pass 1: replicate metadata to 3 copies on chunk `[d, chunk_to)` with step=1.
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(3);
    }
    let mut at = d;
    loop {
        let (_, nx) = c.op(0, |x| x.repair_meta(0, at, chunk_to, 1)).unwrap();
        match nx {
            Some(n) => at = n,
            None => break,
        }
    }
    assert_eq!(
        dir_copies(&mut c).len(),
        3,
        "pass 1 must expand dir {d} to 3 metadata copies"
    );

    // Pass 2: shrink metadata back to 2 copies on the exact same node & chunk.
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(2);
    }
    let mut at = d;
    loop {
        let (_, nx) = c.op(0, |x| x.repair_meta(0, at, chunk_to, 1)).unwrap();
        match nx {
            Some(n) => at = n,
            None => break,
        }
    }
    assert_eq!(
        dir_copies(&mut c).len(),
        2,
        "pass 2 must not skip chunk-boundary inode {d} via stale repair_resume"
    );

    // Pass 3: evacuate disk 1 on the exact same node & chunk; dir `d` must have
    // no replica left on disk 1.
    c.op(0, |x| x.set_disk_status(1, DiskStatus::Emptying))
        .unwrap();
    let mut at = d;
    loop {
        let (_, nx) = c.op(0, |x| x.move_meta_off(1, at, chunk_to, 1)).unwrap();
        match nx {
            Some(n) => at = n,
            None => break,
        }
    }
    let after_move = dir_copies(&mut c);
    assert_eq!(after_move.len(), 2);
    assert!(
        !after_move.contains(&1),
        "move_meta_off must not leave any copy of inode {d} on disk 1: {after_move:?}"
    );
}

#[test]
fn meta_pass_refreshes_region_cache_across_jobs() {
    use tess_format::desc::DiskStatus;

    let mut c = Cluster::build_on(3, 3, 3, 3, None);
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(2);
    }

    // Create `d1` on node 1 and run a metadata pass on node 0 across `[d1, d1 + 16384)`.
    let d1 = c.create(1, ROOT, "d1", mode::S_IFDIR | 0o755).unwrap();
    for i in 0..40 {
        c.create(2, d1, &format!("a-{i:02}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    let chunk_to = d1 + 16_384;
    let mut at = d1;
    loop {
        let (_, nx) = c.op(0, |x| x.repair_meta(0, at, chunk_to, 1)).unwrap();
        match nx {
            Some(n) => at = n,
            None => break,
        }
    }

    // Now node 1 creates a second directory `d2` in the same region and chunk
    // with 3 copies (guaranteed to place one replica on disk 1).
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(3);
    }
    let d2 = c.create(1, ROOT, "d2", mode::S_IFDIR | 0o755).unwrap();
    assert!(
        d2 > d1 && d2 < chunk_to,
        "expected d2 ({d2}) in same chunk [{d1}, {chunk_to})"
    );
    for i in 0..40 {
        c.create(2, d2, &format!("b-{i:02}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    for i in 0..3 {
        c.nodes[i].as_mut().unwrap().set_meta_copies(2);
    }

    // Mark disk 1 emptying and evacuate metadata on node 0: node 0 must refresh
    // its cached inode list for the region and move `d2` off disk 1.
    c.op(0, |x| x.set_disk_status(1, DiskStatus::Emptying))
        .unwrap();
    let mut at = d1;
    loop {
        let (_, nx) = c.op(0, |x| x.move_meta_off(1, at, chunk_to, 1)).unwrap();
        match nx {
            Some(n) => at = n,
            None => break,
        }
    }
    let (items, _) = c.op(0, |x| x.replica_items(d2, true, 0, 64)).unwrap();
    assert_eq!(items.len(), 1);
    let disks: Vec<u32> = items[0].copies.iter().map(|l| l.disk).collect();
    assert!(
        !disks.contains(&1),
        "newly created dir {d2} must be visited by move_meta_off and moved off disk 1: {disks:?}"
    );
}

/// Deleting an unlinked fileset from node 0 while node 1 holds >100 live inodes
/// in other filesets must not touch peer inodes or stall under `barrier XW` (§16.2).
#[test]
fn fileset_unlinked_delete_across_nodes_with_many_peer_inodes() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut c = Cluster::new(2);
    c.mount(0);
    c.mount(1);

    // Node 1 populates 120 unrelated files in ROOT (holding >64 InodeRec tokens).
    let peer_dir = c
        .create(1, ROOT, "peer_work", mode::S_IFDIR | 0o755)
        .unwrap();
    for k in 0..120 {
        c.create(1, peer_dir, &format!("p_{k:03}"), mode::S_IFREG | 0o644)
            .unwrap();
    }

    // Node 0 creates an independent fileset with nested files + an open orphan,
    // unlinks it, and deletes it in bounded steps while node 1 stays mounted.
    let (_, vroot) = c
        .op(0, |f| {
            f.fileset_create_at(
                b"victim",
                ROOT,
                b"victim",
                FilesetCreateOpts {
                    independent: true,
                    space_name: None,
                    max_inodes: 0,
                },
                now(),
            )
        })
        .unwrap();
    let sub = c
        .create(0, vroot.ino, "sub", mode::S_IFDIR | 0o755)
        .unwrap();
    for k in 0..12 {
        c.create(0, sub, &format!("v_{k:02}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    let orph = c.create(0, sub, "orph", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |f| f.unlink(sub, b"orph", false, now())).unwrap();
    let _ = orph;

    c.op(0, |f| f.fileset_unlink(b"victim", now())).unwrap();
    loop {
        let done = c.op(0, |f| f.fileset_delete_step(b"victim")).unwrap();
        if done {
            break;
        }
    }

    // Node 1's unrelated files remain intact and the fileset is gone cluster-wide.
    assert!(c.lookup(1, peer_dir, "p_000").is_some());
    assert!(c.lookup(1, peer_dir, "p_119").is_some());
    let fsets = c.op(1, |f| f.filesets()).unwrap();
    assert!(fsets.iter().all(|e| e.name != b"victim"));

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
}

/// Concurrent lockless metadata reads (`OpCtx`) must never install a stale
/// phantom unit into cache after their covering token is revoked and
/// re-acquired (`Ro -> Nl -> Ro`), whether the read was still queued in
/// `op.queue` or already in flight (`OpRead`) when the revoke ran (§9.4, §11.2).
#[test]
fn concurrent_read_after_revoke_and_reacquire_never_installs_stale_unit() {
    use tess_core::fs::{OpCtx, ReadEnd};

    let mut c = Cluster::new(2);

    let f1 = c.create(0, ROOT, "f1", mode::S_IFREG | 0o644).unwrap();
    let f2 = c.create(0, ROOT, "f2", mode::S_IFREG | 0o644).unwrap();
    c.op(0, |f| f.sync()).unwrap();

    let k1 = TokenKey::InodeRec {
        unit: c.nodes[0]
            .as_ref()
            .unwrap()
            .geometry()
            .unwrap()
            .rec_unit(f1),
    };
    let k2 = TokenKey::InodeRec {
        unit: c.nodes[0]
            .as_ref()
            .unwrap()
            .geometry()
            .unwrap()
            .rec_unit(f2),
    };

    // --- Mode A: queued read in `op.queue` skipped after `Ro -> Nl -> Ro` ---
    let _ = c.op(1, |f| f.getattr(f1)).unwrap();
    c.revoke(1, k1, Mode::Nl);
    assert!(c.acquire(1, k1, Mode::Ro));

    let mut op1 = OpCtx::new();
    let r = c.nodes[1]
        .as_ref()
        .unwrap()
        .getattr_concurrent(&mut op1, f1);
    assert_eq!(r, Err(FsError::Need));
    assert!(op1.has_io(), "expected cold record read queued in op1");

    // Revoke `k1` to `Nl` on node 1, unlink & free `f1` on node 0, commit,
    // and re-acquire `k1` in `Ro` on node 1 (new continuous-hold generation).
    c.revoke(1, k1, Mode::Nl);
    c.op(0, |f| f.unlink(ROOT, b"f1", false, now())).unwrap();
    c.op(0, |f| f.free_inode(f1)).unwrap();
    c.op(0, |f| f.sync()).unwrap();
    assert!(c.acquire(1, k1, Mode::Ro));

    // `read_begin_concurrent` must discard the stale queued read immediately.
    assert!(
        c.nodes[1]
            .as_ref()
            .unwrap()
            .read_begin_concurrent(&mut op1)
            .is_none(),
        "stale queued read in op.queue must be skipped after Ro -> Nl -> Ro"
    );
    assert_eq!(c.op(1, |f| f.getattr(f1)), Err(FsError::Stale));

    // --- Mode B: in-flight `OpRead` rejected after cache drop + `Ro -> Nl -> Ro` ---
    let _ = c.op(1, |f| f.getattr(f2)).unwrap();
    c.revoke(1, k2, Mode::Nl);
    assert!(c.acquire(1, k2, Mode::Ro));

    let mut op2 = OpCtx::new();
    let r = c.nodes[1]
        .as_ref()
        .unwrap()
        .getattr_concurrent(&mut op2, f2);
    assert_eq!(r, Err(FsError::Need));
    let (rd, req) = c.nodes[1]
        .as_ref()
        .unwrap()
        .read_begin_concurrent(&mut op2)
        .expect("in-flight read must start while k2 is held");
    let (_, old_bytes) = c.exec(req).expect("expected read bytes");

    // Simulate an in-flight read surviving cache eviction / revoke to `Nl`
    // (where `tok_changed(k2, Mode::Nl)` drops `k2`), node 0 freeing `f2` and
    // committing, and node 1 re-acquiring `k2` with a fresh `grant_gen`.
    c.nodes[1]
        .as_mut()
        .unwrap()
        .tok_changed(k2, Mode::Nl)
        .unwrap();
    c.toks.get_mut(&k2).unwrap().remove(&1);
    c.op(0, |f| f.unlink(ROOT, b"f2", false, now())).unwrap();
    c.op(0, |f| f.free_inode(f2)).unwrap();
    c.op(0, |f| f.sync()).unwrap();
    assert!(c.acquire(1, k2, Mode::Ro));

    // Completing the in-flight read with old bytes must return Stale and must
    // NOT install the stale record into cache.
    let end = c.nodes[1]
        .as_ref()
        .unwrap()
        .read_end_concurrent(rd, Some(&old_bytes));
    assert_eq!(
        end,
        ReadEnd::Stale,
        "in-flight read must be rejected as Stale after Ro -> Nl -> Ro"
    );
    assert_eq!(
        c.op(1, |f| f.getattr(f2)),
        Err(FsError::Stale),
        "cache must not hold phantom stale record for freed inode f2"
    );
    assert_eq!(
        c.nodes[1].as_mut().unwrap().take_stale_rec(),
        None,
        "no stale record warning expected"
    );

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
}

/// In-place metadata repair of a recovering disk (`!mutated`) coalesces its
/// disk flush to once at the end of the chunk (`next.is_none()`) instead of
/// issuing a synchronous `IoReq::Flush` after every 64 KiB block (§12.7, §18.2).
#[test]
fn in_place_repair_coalesces_flushes_to_chunk_end() {
    let mut c = Cluster::build_on(2, 3, 3, 2, None);
    // Grow INODE_FILE across multiple blocks so repair_meta runs multiple
    // non-root INODE_FILE windows in a single chunk.
    for i in 0..300 {
        c.create(0, ROOT, &format!("f-{i:03}"), mode::S_IFREG | 0o644)
            .unwrap();
    }
    c.op(0, |f| f.sync()).unwrap();

    // Down disk 1, unlink a file so INODE_FILE misses disk 1, then recover disk 1.
    for i in 0..2 {
        c.nodes[i]
            .as_mut()
            .unwrap()
            .set_down_disks([1u32].into_iter().collect());
    }
    c.op(0, |f| f.unlink(ROOT, b"f-000", false, now())).unwrap();
    c.op(0, |f| f.sync()).unwrap();
    for i in 0..2 {
        let f = c.nodes[i].as_mut().unwrap();
        f.set_down_disks([1u32].into_iter().collect());
        f.set_recovering_disks([1u32].into_iter().collect());
    }
    c.op(0, |f| f.repair_gen(1, false)).unwrap();
    c.op(0, |f| f.load_repair_scope(1)).unwrap();

    let mut at = 0u64;
    let mut mid_flushes = 0usize;
    let mut end_flushes = 0usize;
    let mut steps = 0usize;
    loop {
        let mut step_flushes = 0usize;
        let next = loop {
            let r = c.nodes[0].as_mut().unwrap().repair_meta(1, at, u64::MAX, 1);
            while let Some(io) = c.nodes[0].as_mut().unwrap().pop_io() {
                if matches!(io, IoReq::Flush { disk: 1 }) {
                    step_flushes += 1;
                }
                if let Some((loc, d)) = c.exec(io) {
                    c.nodes[0].as_mut().unwrap().fill(loc, d);
                }
            }
            match r {
                Ok((_, nx)) => break nx,
                Err(FsError::Need) => {}
                Err(FsError::NeedTok) => {
                    let (k, m) = c.nodes[0].as_mut().unwrap().want_tok().unwrap();
                    assert!(c.acquire(0, k, m));
                }
                Err(FsError::NeedCommit) => {
                    c.op(0, |f| f.sync()).unwrap();
                }
                Err(e) => panic!("unexpected repair_meta error: {e:?}"),
            }
        };
        steps += 1;
        match next {
            Some(n) => {
                // Skip block 0 (barrier XW + full sync); non-root in-place
                // INODE_FILE steps must not flush disk 1 mid-chunk.
                if at == 1 && n == 1 {
                    mid_flushes += step_flushes;
                }
                at = n;
            }
            None => {
                end_flushes += step_flushes;
                break;
            }
        }
    }
    assert!(steps > 2, "expected multiple INODE_FILE repair windows");
    assert_eq!(
        mid_flushes, 0,
        "mid-chunk in-place INODE_FILE repair windows must not flush per block"
    );
    assert!(
        end_flushes >= 1,
        "chunk end must flush recovering disk 1 at least once"
    );
}

/// Queuing a merged multi-unit read at `loc` followed by a single-unit read at
/// the same starting `loc` before draining must not overwrite the merged split
/// table or install an oversized unit (`FsError::Corrupt` / `-EUCLEAN`).
#[test]
fn merged_and_single_reads_at_same_loc_never_corrupt_unit_len() {
    let mut c = Cluster::new(2);
    // Create enough files in consecutive InodeRec units on node 0 so node 1 can
    // queue a merged prefetch read covering two adjacent units at `loc`.
    let mut inos = Vec::new();
    for i in 0..32 {
        inos.push(
            c.create(0, ROOT, &format!("m-{i:02}"), mode::S_IFREG | 0o644)
                .unwrap(),
        );
    }
    c.op(0, |f| f.sync()).unwrap();

    // Find two inodes in adjacent InodeRec units (u and u+1).
    let (f_a, f_b, k_a, k_b) = {
        let g = c.nodes[0].as_ref().unwrap().geometry().unwrap();
        let a = inos[0];
        let ua = g.rec_unit(a);
        let b = inos
            .iter()
            .copied()
            .find(|&x| g.rec_unit(x) == ua + 1)
            .expect("adjacent InodeRec unit");
        (
            a,
            b,
            TokenKey::InodeRec { unit: ua },
            TokenKey::InodeRec { unit: ua + 1 },
        )
    };

    // Warm INODE_FILE and both adjacent InodeRec tokens on node 1, then drop
    // their cached units and re-acquire both tokens in Ro.
    let _ = c.op(1, |f| f.getattr(f_a)).unwrap();
    let _ = c.op(1, |f| f.getattr(f_b)).unwrap();
    c.revoke(1, k_a, Mode::Nl);
    c.revoke(1, k_b, Mode::Nl);
    assert!(c.acquire(1, k_a, Mode::Ro));
    assert!(c.acquire(1, k_b, Mode::Ro));

    assert_eq!(
        c.nodes[1].as_mut().unwrap().getattr(f_a),
        Err(FsError::Need)
    );
    assert_eq!(
        c.nodes[1].as_mut().unwrap().getattr(f_b),
        Err(FsError::Need)
    );
    assert_eq!(
        c.nodes[1].as_mut().unwrap().getattr(f_a),
        Err(FsError::Need)
    );

    // Drain every queued read via `fill` and verify both inodes read cleanly
    // without `FsError::Corrupt` (`-EUCLEAN`).
    c.pump(1);
    let aa = c.op(1, |f| f.getattr(f_a)).unwrap();
    let ab = c.op(1, |f| f.getattr(f_b)).unwrap();
    assert_eq!(aa.ino, f_a);
    assert_eq!(ab.ino, f_b);

    // Also verify a merged multi-unit read (from `create` / `prefetch_recs`)
    // followed by a single-unit read at the same starting `loc` before draining.
    c.op(1, |f| f.unlink(ROOT, b"m-00", false, now())).unwrap();
    c.op(1, |f| f.free_inode(f_a)).unwrap();
    c.op(1, |f| f.sync()).unwrap();
    c.revoke(1, k_a, Mode::Nl);
    c.revoke(1, k_b, Mode::Nl);
    assert!(c.acquire(1, k_a, Mode::Xw));
    assert!(c.acquire(1, k_b, Mode::Ro));
    let _ = c.nodes[1].as_mut().unwrap().create(
        ROOT,
        b"m-reused",
        NewInode {
            mode: mode::S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            rdev: 0,
            for_slot: None,
        },
        now(),
    );
    let _ = c.nodes[1].as_mut().unwrap().getattr(f_a);
    c.pump(1);
    let ab2 = c.op(1, |f| f.getattr(f_b)).unwrap();
    assert_eq!(ab2.ino, f_b);

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
}

/// An unrelated in-flight async commit (`sync_begin`) must not force
/// `repair_meta` on `INODE_FILE` block 0, fixed system files, or unrelated
/// user inodes to return `FsError::NeedCommit` (which drops pinned tokens and
/// livelocks under concurrent load), while targeting an inode whose own units
/// are pinned in that commit must still return `FsError::NeedCommit`.
#[test]
fn repair_ignores_unrelated_open_commit_and_syncs_busy_target() {
    let mut c = Cluster::build_on(2, 3, 3, 2, None);
    let mut inos = Vec::new();
    // Create enough files to push later inodes past INODE_FILE block 0.
    for i in 0..160 {
        inos.push(
            c.create(0, ROOT, &format!("r-{i:03}"), mode::S_IFREG | 0o644)
                .unwrap(),
        );
    }
    c.op(0, |f| f.sync()).unwrap();

    // Pick two user inodes in different InodeRec units well past block 0.
    let f_dirty = *inos.last().unwrap();
    let f_clean = inos[135];
    {
        let g = c.nodes[0].as_ref().unwrap().geometry().unwrap();
        assert!(g.rec_unit(f_dirty) >= 32, "f_dirty should be past block 0");
        assert!(g.rec_unit(f_clean) >= 32, "f_clean should be past block 0");
        assert_ne!(g.rec_unit(f_dirty), g.rec_unit(f_clean));
    }

    // Dirty only `f_dirty` (chmod touches only its InodeRec unit), then start
    // an open async commit so `commit_open.is_some()` and `f_dirty`'s unit is
    // pinned in the metadata cache.
    c.op(0, |f| {
        f.setattr(
            f_dirty,
            tess_core::fs::SetAttr {
                mode: Some(0o600),
                ..Default::default()
            },
            now(),
        )
    })
    .unwrap();
    let mut commit = c
        .op(0, |f| f.sync_begin(false))
        .unwrap()
        .expect("expected open commit for f_dirty");

    // Helper: run one `repair_meta` step without ever committing; return any
    // non-Need/NeedTok error directly.
    let run_repair_step = |c: &mut Cluster, from: u64, to: u64| -> Result<(), FsError> {
        loop {
            let r = c.nodes[0].as_mut().unwrap().repair_meta(1, from, to, 1);
            c.pump(0);
            match r {
                Ok(_) => return Ok(()),
                Err(FsError::Need) => {}
                Err(FsError::NeedTok) => {
                    let (k, m) = c.nodes[0].as_mut().unwrap().want_tok().unwrap();
                    assert!(c.acquire(0, k, m));
                }
                Err(e) => return Err(e),
            }
        }
    };

    // 1. INODE_FILE block 0 must not hit NeedCommit due to unrelated f_dirty commit.
    run_repair_step(&mut c, 0, 2).expect("INODE_FILE block 0 should not NeedCommit");

    // 2. Fixed system file (DISKTAB) must not hit NeedCommit.
    run_repair_step(
        &mut c,
        tess_core::fs::geo::sysino::DISKTAB,
        tess_core::fs::geo::sysino::DISKTAB + 1,
    )
    .expect("DISKTAB should not NeedCommit");

    // 3. Unrelated user inode `f_clean` must not hit NeedCommit.
    run_repair_step(&mut c, f_clean, f_clean + 1)
        .expect("unrelated user inode should not NeedCommit");

    // 4. Target inode `f_dirty` whose InodeRec IS pinned in the open commit
    // MUST return NeedCommit until the commit completes.
    assert_eq!(
        run_repair_step(&mut c, f_dirty, f_dirty + 1),
        Err(FsError::NeedCommit),
        "inode pinned in open commit must wait for NeedCommit"
    );

    // Complete the open commit, then `f_dirty` repairs cleanly.
    while let Some(io) = commit.pop_io() {
        c.exec(io);
    }
    c.nodes[0].as_mut().unwrap().sync_end(&commit, true);
    run_repair_step(&mut c, f_dirty, f_dirty + 1)
        .expect("f_dirty should repair cleanly once its commit ends");

    for i in 0..2 {
        c.op(i, |f| f.unmount(now())).unwrap();
    }
}

/// Cross-node linked fileset deletion must see unreaped orphans created and
/// unlinked on another node (via `barrier XW` flushing peer ledgers), refuse
/// with `Busy` until they are reaped, and preserve `--max-inodes` accuracy
/// when a new independent fileset reuses the fileset ID (§16.2).
#[test]
fn cluster_fileset_delete_linked_refuses_peer_unreaped_orphans() {
    use tess_core::fs::fileset::FilesetCreateOpts;

    let mut c = Cluster::new(2);
    let ind = c.create(0, ROOT, "ind", mode::S_IFDIR | 0o755).unwrap();
    let ind_id = c
        .op(0, |f| f.fileset_create_in(b"ind", ind, true, now()))
        .unwrap();
    assert_eq!(ind_id, 1);

    // Node 1 creates 3 inodes inside `ind` and unlinks them without reaping.
    let sub = c.create(1, ind, "sub", mode::S_IFDIR | 0o755).unwrap();
    let f = c.create(1, sub, "f", mode::S_IFREG | 0o644).unwrap();
    let extra = c.create(1, ind, "new", mode::S_IFREG | 0o644).unwrap();
    c.op(1, |x| x.unlink(sub, b"f", false, now())).unwrap();
    c.op(1, |x| x.unlink(ind, b"sub", true, now())).unwrap();
    c.op(1, |x| x.unlink(ind, b"new", false, now())).unwrap();

    // Node 0 attempts linked delete while node 1's orphans are unreaped: Busy!
    assert_eq!(c.op(0, |x| x.fileset_delete(b"ind")), Err(FsError::Busy));

    // Node 1 reaps its 3 orphans; node 0's linked delete now succeeds.
    for ino in [f, sub, extra] {
        c.op(1, |x| x.free_inode(ino)).unwrap();
    }
    c.op(0, |x| x.fileset_delete(b"ind")).unwrap();
    c.op(0, |x| x.unlink(ROOT, b"ind", true, now())).unwrap();
    c.op(0, |x| x.free_inode(ind)).unwrap();

    // Node 0 creates `jset` reusing ID 1 with `--max-inodes 4`; node 1 hits NoSpace at 4.
    let jid = c
        .op(0, |x| {
            x.fileset_create_unlinked(
                b"jset",
                FilesetCreateOpts {
                    independent: true,
                    space_name: None,
                    max_inodes: 4,
                },
                now(),
            )
        })
        .unwrap();
    assert_eq!(jid, 1);
    let jroot = c
        .op(0, |x| x.fileset_link(b"jset", ROOT, b"jset", now()))
        .unwrap();
    c.create(1, jroot.ino, "a", mode::S_IFREG | 0o644).unwrap();
    c.create(1, jroot.ino, "b", mode::S_IFREG | 0o644).unwrap();
    c.create(1, jroot.ino, "c", mode::S_IFREG | 0o644).unwrap();
    assert_eq!(
        c.create(1, jroot.ino, "d", mode::S_IFREG | 0o644),
        Err(FsError::NoSpace)
    );

    for i in 0..2 {
        c.op(i, |x| x.unmount(now())).unwrap();
    }
}
