//! Shared parallel policy execution engine (§17.3, §17.4).
//!
//! Used by both `tess policy run` (full policy pass: `EXCLUDE`, `LIST`,
//! `DELETE`, `MIGRATE`, `GROUP POOL` repack) and `tesserad`'s background
//! watermark loop (`threshold_only: true`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use tess_core::policy::{Action, Attrs, Expr, GroupMember, Policy, Rule};
use tess_proto::ctl::{DscanEntry, DscanReq, IscanEntry, IscanReq, PoolReply, PoolReq, pool_op};
use tess_proto::wire::Bytes;

use crate::config::FsConfig;
use crate::genl::{Module, refused};

type BoxErr = Box<dyn std::error::Error>;

/// Options controlling one policy pass.
pub struct RunOptions<'a> {
    pub fs: &'a FsConfig,
    /// Canonical mount point of `fs` on this node.
    pub mount_root: &'a Path,
    /// Canonical directory to evaluate (`mount_root` for whole-FS runs).
    pub dir: &'a Path,
    pub dry_run: bool,
    /// Only run `MIGRATE` rules gated by `THRESHOLD(hi, lo)` (background daemon).
    pub threshold_only: bool,
    /// Concurrent migration workers (`1..=16`; `0` uses [`default_workers`]).
    pub workers: usize,
    /// Print GPFS-style `LIST` / `DELETE` / `MIGRATE` lines to stdout.
    pub verbose: bool,
    /// Optional cooperative cancellation flag (`tess job cancel`).
    pub cancel: Option<&'a AtomicBool>,
    /// Optional live progress counters reported to `tess job list` (§17.3).
    pub progress: Option<&'a PolicyProgress>,
}

/// Live atomic counters updated during a policy pass (§17.3, §18.2).
#[derive(Default)]
pub struct PolicyProgress {
    inodes: AtomicU64,
    moved: AtomicU64,
}

impl PolicyProgress {
    pub fn set_inodes(&self, n: u64) {
        self.inodes.store(n, Ordering::Relaxed);
    }

    pub fn add_moved(&self, delta: u64) {
        self.moved.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.inodes.load(Ordering::Relaxed),
            self.moved.load(Ordering::Relaxed),
        )
    }
}
/// Outcome of a policy pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunSummary {
    /// Exited before scanning because no active rule could fire (all
    /// `THRESHOLD(hi, lo)` source pools were below `hi`%).
    pub short_circuited: bool,
    pub scanned: u64,
    pub listed: u64,
    pub deleted: u64,
    pub migrated_files: u64,
    pub migrated_blocks: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PoolSpace {
    pub block_size: u64,
    pub blocks: u64,
    pub free: u64,
}

impl PoolSpace {
    pub fn fill_pct(&self) -> u8 {
        if self.blocks == 0 {
            return 100;
        }
        let used = self.blocks.saturating_sub(self.free);
        ((used.saturating_mul(100)) / self.blocks).min(100) as u8
    }

    pub fn used_blocks(&self) -> u64 {
        self.blocks.saturating_sub(self.free)
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    entry: IscanEntry,
    path: Option<PathBuf>,
    name_bytes: Option<Vec<u8>>,
    path_bytes: Option<Vec<u8>>,
}

impl Candidate {
    fn display(&self) -> String {
        match &self.path {
            Some(p) => p.display().to_string(),
            None => format!("ino {}", self.entry.ino),
        }
    }

    fn alloc_blocks(&self, block_size: u64) -> u64 {
        let bs = block_size.max(1);
        let bytes = self.entry.kb_allocated.saturating_mul(1024);
        if bytes > 0 {
            bytes.div_ceil(bs)
        } else {
            self.entry.size.div_ceil(bs)
        }
    }

    fn attrs<'a>(&'a self, pool_name: &'a [u8], now: i64) -> Attrs<'a> {
        Attrs {
            name: self.name_bytes.as_deref(),
            path: self.path_bytes.as_deref(),
            size: Some(self.entry.size),
            kb_allocated: Some(self.entry.kb_allocated),
            uid: Some(self.entry.uid),
            gid: Some(self.entry.gid),
            mode: Some(self.entry.mode),
            atime: Some(self.entry.atime),
            mtime: Some(self.entry.mtime),
            ctime: Some(self.entry.ctime),
            btime: Some(self.entry.btime),
            pool: Some(pool_name),
            fileset: Some(self.entry.fileset.0.as_slice()),
            nlink: Some(self.entry.nlink),
            file_heat: Some(self.entry.heat),
            now,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct MigrateOp {
    pub idx: usize,
    pub rule_name: String,
    pub to_pool_name: String,
    pub to_pool_id: u16,
    pub fast_blocks: u32,
    pub set_fast: bool,
}

fn pool_stat(m: &Module, mount_root: &Path, pool: u16) -> Result<PoolSpace, BoxErr> {
    let r: PoolReply = m.pool(&PoolReq {
        path: Bytes(mount_root.as_os_str().as_encoded_bytes().to_vec()),
        op: pool_op::STAT,
        pool,
        ino: 0,
        generation: 0,
        fast_blocks: 0,
        set_fast: false,
    })?;
    Ok(PoolSpace {
        block_size: r.block_size.max(4096),
        blocks: r.blocks,
        free: r.free,
    })
}

/// Resolve all pool ids covered by `spec` (either a single pool name, a
/// `GROUP POOL` name, or `None` for all pools of `fs`).
fn resolve_pools(fs: &FsConfig, pol: &Policy, spec: Option<&str>) -> Result<Vec<u16>, BoxErr> {
    let names = fs.pool_names();
    match spec {
        None => Ok((0..names.len() as u16).collect()),
        Some(s) => {
            if let Some(id) = fs.pool_id(s) {
                return Ok(vec![id]);
            }
            if let Some(members) = pol.group_of(s) {
                let mut out = Vec::with_capacity(members.len());
                for gm in members {
                    let id = fs
                        .pool_id(&gm.pool)
                        .ok_or_else(|| format!("unknown pool {}", gm.pool))?;
                    out.push(id);
                }
                return Ok(out);
            }
            Err(format!("unknown pool {s}").into())
        }
    }
}

/// Check whether a policy pass can short-circuit before scanning any inode.
/// Returns `Ok(Some(spaces))` when at least one rule may fire, or `Ok(None)`
/// when no rule can fire.
fn precheck_watermarks(
    m: &Module,
    opts: &RunOptions<'_>,
    pol: &Policy,
) -> Result<Option<BTreeMap<u16, PoolSpace>>, BoxErr> {
    let mut spaces: BTreeMap<u16, PoolSpace> = BTreeMap::new();
    let mut has_active_rule = false;
    let mut any_can_fire = false;

    for r in &pol.rules {
        match &r.action {
            Action::SetPool(_) | Action::GroupPool { .. } | Action::Exclude { .. } => {}
            Action::List(_) | Action::Delete { .. } => {
                if !opts.threshold_only {
                    has_active_rule = true;
                    any_can_fire = true;
                }
            }
            Action::Migrate {
                from, threshold, ..
            } => {
                if opts.threshold_only && threshold.is_none() {
                    continue;
                }
                has_active_rule = true;
                match threshold {
                    None => {
                        any_can_fire = true;
                    }
                    Some((hi, _)) => {
                        let pool_ids = resolve_pools(opts.fs, pol, from.as_deref())?;
                        for pid in pool_ids {
                            let sp = match spaces.get(&pid).copied() {
                                Some(s) => s,
                                None => {
                                    // A pool without disks yet cannot trigger.
                                    let Ok(s) = pool_stat(m, opts.mount_root, pid) else {
                                        continue;
                                    };
                                    spaces.insert(pid, s);
                                    s
                                }
                            };
                            if sp.fill_pct() >= *hi {
                                any_can_fire = true;
                            }
                        }
                    }
                }
            }
        }
    }
    if !has_active_rule || !any_can_fire {
        return Ok(None);
    }
    Ok(Some(spaces))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Assemble `ino -> PathBuf` in user space from `DSCAN` entries without
/// instantiating VFS dentries or inodes (§17.3).
pub(crate) fn assemble_dscan_paths(
    entries: &[DscanEntry],
    root_ino: u64,
    root_base: &Path,
) -> BTreeMap<u64, PathBuf> {
    let mut dir_parent: BTreeMap<u64, (u64, OsString)> = BTreeMap::new();
    let mut file_links: Vec<(u64, u64, OsString)> = Vec::new();
    for e in entries {
        if e.name.0 == b"." || e.name.0 == b".." || e.name.0 == b".snapshots" {
            continue;
        }
        let name = OsString::from_vec(e.name.0.clone());
        if e.ftype == tess_format::dir::ftype::DIR {
            if e.ino != root_ino {
                dir_parent.entry(e.ino).or_insert((e.dir_ino, name));
            }
        } else if e.ftype == tess_format::dir::ftype::REG
            || e.ftype == tess_format::dir::ftype::UNKNOWN
        {
            file_links.push((e.ino, e.dir_ino, name));
        }
    }

    let mut memo: BTreeMap<u64, Option<PathBuf>> = BTreeMap::new();
    memo.insert(root_ino, Some(root_base.to_path_buf()));

    fn resolve_dir(
        d: u64,
        dir_parent: &BTreeMap<u64, (u64, OsString)>,
        memo: &mut BTreeMap<u64, Option<PathBuf>>,
    ) -> Option<PathBuf> {
        if let Some(cached) = memo.get(&d) {
            return cached.clone();
        }
        let mut chain: Vec<(u64, OsString)> = Vec::new();
        let mut cur = d;
        for _ in 0..256 {
            if let Some(cached) = memo.get(&cur) {
                let mut base = cached.clone();
                for (ino, name) in chain.into_iter().rev() {
                    base = base.map(|mut p| {
                        p.push(&name);
                        p
                    });
                    memo.insert(ino, base.clone());
                }
                return base;
            }
            let Some((parent, name)) = dir_parent.get(&cur) else {
                for (ino, _) in chain {
                    memo.insert(ino, None);
                }
                memo.insert(cur, None);
                return None;
            };
            if chain.iter().any(|(seen, _)| *seen == *parent) {
                for (ino, _) in chain {
                    memo.insert(ino, None);
                }
                memo.insert(cur, None);
                return None;
            }
            chain.push((cur, name.clone()));
            cur = *parent;
        }
        None
    }

    let mut map = BTreeMap::new();
    for (ino, dir_ino, name) in file_links {
        if dir_parent.contains_key(&ino) {
            continue;
        }
        let Some(mut p) = resolve_dir(dir_ino, &dir_parent, &mut memo) else {
            continue;
        };
        p.push(name);
        match map.get(&ino) {
            Some(prev) if prev <= &p => {}
            _ => {
                map.insert(ino, p);
            }
        }
    }
    map
}

/// Stateless sequential batch `DSCAN` mapping `ino -> PathBuf` under `dir` (§17.3).
fn scan_dir_paths(
    m: &Module,
    mount_root: &Path,
    dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<BTreeMap<u64, PathBuf>, BoxErr> {
    let root_ino = if dir == mount_root {
        2u64
    } else {
        std::fs::metadata(dir)?.ino()
    };
    let root_bytes = Bytes(mount_root.as_os_str().as_encoded_bytes().to_vec());
    let mut entries = Vec::new();
    let mut from_ino = 0u64;
    let mut from_pos = 0u64;
    loop {
        if is_cancelled(cancel) {
            return Ok(BTreeMap::new());
        }
        let rep = m.dscan(&DscanReq {
            path: root_bytes.clone(),
            from_ino,
            from_pos,
            max: 128,
        })?;
        entries.extend(rep.entries);
        if rep.done {
            break;
        }
        from_ino = rep.next_ino;
        from_pos = rep.next_pos;
    }
    Ok(assemble_dscan_paths(&entries, root_ino, dir))
}

/// Scan all allocated regular files via batched `ISCAN` calls.
fn scan_inodes(
    m: &Module,
    mount_root: &Path,
    cancel: Option<&AtomicBool>,
    progress: Option<&PolicyProgress>,
) -> Result<Vec<IscanEntry>, BoxErr> {
    let root_bytes = Bytes(mount_root.as_os_str().as_encoded_bytes().to_vec());
    let mut out = Vec::new();
    let mut from_ino = 0u64;
    loop {
        if is_cancelled(cancel) {
            break;
        }
        let rep = m.iscan(&IscanReq {
            path: root_bytes.clone(),
            from_ino,
            max: 256,
        })?;
        out.extend(rep.entries);
        if let Some(p) = progress {
            p.set_inodes(out.len() as u64);
        }
        if rep.done {
            break;
        }
        from_ino = rep.next_ino;
    }
    Ok(out)
}

/// Plan `GROUP POOL` bidirectional repack (§17.4):
/// - Sort matching candidates by `weight` descending (ties broken by `ino`).
/// - Account for space already occupied by non-candidate files in each member pool.
/// - Pack hottest candidates into higher tiers up to each member's `limit`%.
/// - Emit **demotions** (moving to a lower tier, coldest first) BEFORE
///   **promotions** (moving to a higher tier, hottest first) so cold files
///   vacate fast-tier space before hot files move in.
pub(crate) fn plan_group_repack(
    rule_name: &str,
    members: &[GroupMember],
    member_ids: &[u16],
    spaces: &BTreeMap<u16, PoolSpace>,
    cands: &[(i64, usize, u16, u64, bool)], // (weight, cand_idx, cur_pool, alloc_blocks, ill_placed)
    fast_range: Option<u32>,
) -> (Vec<MigrateOp>, Vec<MigrateOp>) {
    if members.is_empty() || members.len() != member_ids.len() {
        return (Vec::new(), Vec::new());
    }
    let mut cand_blocks_per_pool: BTreeMap<u16, u64> = BTreeMap::new();
    for &(_, _, cur_pool, blks, _) in cands {
        *cand_blocks_per_pool.entry(cur_pool).or_insert(0) += blks;
    }
    let mut avail_blocks: Vec<u64> = Vec::with_capacity(members.len());
    for (gm, &pid) in members.iter().zip(member_ids.iter()) {
        let sp = spaces.get(&pid).copied().unwrap_or_default();
        let cap = (sp.blocks.saturating_mul(u64::from(gm.limit))) / 100;
        let cand_in_pool = cand_blocks_per_pool.get(&pid).copied().unwrap_or(0);
        let immovable = sp.used_blocks().saturating_sub(cand_in_pool);
        avail_blocks.push(cap.saturating_sub(immovable));
    }

    // Sort hottest first; tie-break by candidate index.
    let mut ordered = cands.to_vec();
    ordered.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut assigned_used = vec![0u64; members.len()];
    let mut demotions: Vec<(i64, MigrateOp)> = Vec::new();
    let mut promotions: Vec<(i64, MigrateOp)> = Vec::new();

    let tier_pos = |pool_id: u16| member_ids.iter().position(|p| *p == pool_id);

    for &(w, idx, cur_pool, blks, ill_placed) in &ordered {
        let mut chosen_tier = members.len() - 1;
        for t in 0..members.len() {
            let used_t = assigned_used.get(t).copied().unwrap_or(0);
            let avail_t = avail_blocks.get(t).copied().unwrap_or(0);
            let fits = if blks == 0 {
                avail_t > used_t || (avail_t > 0 && used_t == 0)
            } else {
                used_t.saturating_add(blks) <= avail_t
            };
            if fits {
                chosen_tier = t;
                break;
            }
        }
        if let Some(slot) = assigned_used.get_mut(chosen_tier) {
            *slot = slot.saturating_add(blks);
        }
        let Some(&to_pool_id) = member_ids.get(chosen_tier) else {
            continue;
        };
        let Some(gm) = members.get(chosen_tier) else {
            continue;
        };
        if to_pool_id == cur_pool && !ill_placed && fast_range.is_none() {
            continue;
        }
        let op = MigrateOp {
            idx,
            rule_name: rule_name.to_string(),
            to_pool_name: gm.pool.clone(),
            to_pool_id,
            fast_blocks: fast_range.unwrap_or(0),
            set_fast: fast_range.is_some(),
        };
        match tier_pos(cur_pool) {
            Some(cur_t) if chosen_tier > cur_t => demotions.push((w, op)),
            _ => promotions.push((w, op)),
        }
    }

    // Demote coldest files first (`w` ascending), then promote hottest first (`w` descending).
    demotions.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.idx.cmp(&b.1.idx)));
    promotions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.idx.cmp(&b.1.idx)));

    (
        demotions.into_iter().map(|(_, op)| op).collect(),
        promotions.into_iter().map(|(_, op)| op).collect(),
    )
}

/// Execute `ops` concurrently across `workers` threads via `MIGRATE_INO`.
fn execute_migrations(
    opts: &RunOptions<'_>,
    cands: &[Candidate],
    ops: &[MigrateOp],
) -> Result<(u64, u64), BoxErr> {
    if ops.is_empty() {
        return Ok((0, 0));
    }
    if opts.dry_run {
        for op in ops {
            if let Some(c) = cands.get(op.idx)
                && opts.verbose
            {
                println!(
                    "MIGRATE ({}) {} -> {}",
                    op.rule_name,
                    c.display(),
                    op.to_pool_name
                );
            }
        }
        return Ok((ops.len() as u64, 0));
    }

    let base_workers = if opts.workers == 0 {
        default_workers()
    } else {
        opts.workers
    };
    let n_workers = base_workers.clamp(1, 16).min(ops.len());
    let root_bytes = Bytes(opts.mount_root.as_os_str().as_encoded_bytes().to_vec());
    let cursor = AtomicUsize::new(0);
    let moved_files = AtomicUsize::new(0);
    let moved_blocks = AtomicU64::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let out_lock: Mutex<()> = Mutex::new(());

    std::thread::scope(|scope| {
        for _ in 0..n_workers {
            scope.spawn(|| {
                let m = match Module::open() {
                    Ok(m) => m,
                    Err(e) => {
                        if let Ok(mut g) = first_err.lock()
                            && g.is_none()
                        {
                            *g = Some(e.to_string());
                        }
                        return;
                    }
                };
                loop {
                    let i = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some(op) = ops.get(i) else { break };
                    let Some(c) = cands.get(op.idx) else { continue };
                    if is_cancelled(opts.cancel) {
                        break;
                    }
                    if first_err.lock().map_or(true, |g| g.is_some()) {
                        break;
                    }
                    let req = PoolReq {
                        path: root_bytes.clone(),
                        op: pool_op::MIGRATE_INO,
                        pool: op.to_pool_id,
                        ino: c.entry.ino,
                        generation: c.entry.generation,
                        fast_blocks: op.fast_blocks,
                        set_fast: op.set_fast,
                    };
                    match m.pool(&req) {
                        Ok(rep) => {
                            if opts.verbose
                                && let Ok(_g) = out_lock.lock()
                            {
                                println!(
                                    "MIGRATE ({}) {} -> {}",
                                    op.rule_name,
                                    c.display(),
                                    op.to_pool_name
                                );
                            }
                            moved_files.fetch_add(1, Ordering::Relaxed);
                            moved_blocks.fetch_add(rep.moved, Ordering::Relaxed);
                            if let Some(p) = opts.progress {
                                p.add_moved(rep.moved);
                            }
                        }
                        // Unlinked or generation changed since scan (`-ESTALE` / `-ENOENT`).
                        Err(e) if matches!(refused(e.as_ref()), Some(-116 | -2)) => {}
                        Err(e) => {
                            if let Ok(mut g) = first_err.lock()
                                && g.is_none()
                            {
                                *g = Some(e.to_string());
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    if let Ok(mut g) = first_err.lock()
        && let Some(e) = g.take()
    {
        return Err(e.into());
    }
    Ok((
        moved_files.load(Ordering::Relaxed) as u64,
        moved_blocks.load(Ordering::Relaxed),
    ))
}

/// Execute `DELETE` operations in parallel, sharded by parent directory so
/// workers do not contend on the same directory lock (§17.3).
fn execute_deletes(
    opts: &RunOptions<'_>,
    cands: &[Candidate],
    rule_name: &str,
    indices: &[usize],
) -> Result<u64, BoxErr> {
    if indices.is_empty() {
        return Ok(0);
    }
    if opts.dry_run {
        for &idx in indices {
            if let Some(c) = cands.get(idx)
                && let Some(p) = &c.path
                && opts.verbose
            {
                println!("DELETE ({rule_name}) {}", p.display());
            }
        }
        return Ok(indices.len() as u64);
    }

    let mut by_parent: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for &idx in indices {
        if let Some(c) = cands.get(idx)
            && let Some(p) = &c.path
        {
            let parent = p.parent().map_or_else(PathBuf::new, Path::to_path_buf);
            by_parent.entry(parent).or_default().push(p.clone());
        }
    }
    let shards: Vec<Vec<PathBuf>> = by_parent.into_values().collect();
    if shards.is_empty() {
        return Ok(0);
    }

    let base_workers = if opts.workers == 0 {
        default_workers()
    } else {
        opts.workers
    };
    let n_workers = base_workers.clamp(1, 16).min(shards.len());
    let cursor = AtomicUsize::new(0);
    let deleted = AtomicU64::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let out_lock: Mutex<()> = Mutex::new(());

    std::thread::scope(|scope| {
        for _ in 0..n_workers {
            scope.spawn(|| {
                loop {
                    let s = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some(paths) = shards.get(s) else { break };
                    for p in paths {
                        if is_cancelled(opts.cancel)
                            || first_err.lock().map_or(true, |g| g.is_some())
                        {
                            return;
                        }
                        if opts.verbose
                            && let Ok(_g) = out_lock.lock()
                        {
                            println!("DELETE ({rule_name}) {}", p.display());
                        }
                        match std::fs::remove_file(p) {
                            Ok(()) => {
                                deleted.fetch_add(1, Ordering::Relaxed);
                                if let Some(prog) = opts.progress {
                                    prog.add_moved(1);
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(format!("{}: {e}", p.display()));
                                }
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    if let Ok(mut g) = first_err.lock()
        && let Some(e) = g.take()
    {
        return Err(e.into());
    }
    Ok(deleted.load(Ordering::Relaxed))
}

/// Remove files and directory trees in parallel (`tess rm`, §18.1):
/// Phase 1 traverses directories concurrently via `getdents64` (`file_type()`
/// uses `d_type` with no `lstat` per entry), unlinking all non-directory
/// entries of each directory on the worker that popped it while pushing child
/// directories to the shared work queue; Phase 2 removes empty directories
/// bottom-up by depth in parallel. Never follows symlinks.
pub fn parallel_remove_paths(
    paths: &[PathBuf],
    recursive: bool,
    force: bool,
    workers: usize,
    verbose: bool,
) -> Result<(u64, u64), BoxErr> {
    let n_workers = if workers == 0 {
        16
    } else {
        workers.clamp(1, 64)
    };
    let mut seed_dirs: Vec<(PathBuf, usize)> = Vec::new();
    let mut files_removed = 0u64;

    for raw in paths {
        if raw.as_os_str().is_empty() || raw == Path::new("/") {
            return Err(format!("refusing to remove '{}'", raw.display()).into());
        }
        let name = raw.file_name().map(|n| n.as_encoded_bytes());
        if matches!(name, Some(b"." | b"..")) {
            return Err(format!("refusing to remove '{}'", raw.display()).into());
        }
        let meta = match std::fs::symlink_metadata(raw) {
            Ok(m) => m,
            Err(e) if force && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", raw.display()).into()),
        };
        if meta.file_type().is_dir() {
            if !recursive {
                return Err(format!(
                    "{}: is a directory (pass -r to remove recursively)",
                    raw.display()
                )
                .into());
            }
            seed_dirs.push((raw.clone(), 0));
        } else {
            match std::fs::remove_file(raw) {
                Ok(()) => {
                    if verbose {
                        println!("removed '{}'", raw.display());
                    }
                    files_removed += 1;
                }
                Err(e) if force && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", raw.display()).into()),
            }
        }
    }

    if seed_dirs.is_empty() {
        return Ok((files_removed, 0));
    }

    struct WorkQueue {
        q: VecDeque<(PathBuf, usize)>,
        active: usize,
        aborted: bool,
    }

    let state = Mutex::new(WorkQueue {
        q: seed_dirs.into_iter().collect(),
        active: 0,
        aborted: false,
    });
    let cv = Condvar::new();
    let files_atomic = AtomicU64::new(files_removed);
    let dirs_collected: Mutex<Vec<(usize, PathBuf)>> = Mutex::new(Vec::new());
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let out_lock: Mutex<()> = Mutex::new(());

    let record_err = |msg: String| {
        if let Ok(mut g) = first_err.lock()
            && g.is_none()
        {
            *g = Some(msg);
        }
        if let Ok(mut qg) = state.lock() {
            qg.aborted = true;
            cv.notify_all();
        }
    };

    std::thread::scope(|scope| {
        for _ in 0..n_workers {
            scope.spawn(|| {
                let mut local_dirs: Vec<(usize, PathBuf)> = Vec::new();
                loop {
                    let item = {
                        let mut g = match state.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        loop {
                            if g.aborted {
                                return;
                            }
                            if let Some(it) = g.q.pop_front() {
                                g.active += 1;
                                break Some(it);
                            }
                            if g.active == 0 {
                                cv.notify_all();
                                break None;
                            }
                            g = match cv.wait(g) {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                        }
                    };
                    let Some((dir, depth)) = item else { break };

                    let rd = match std::fs::read_dir(&dir) {
                        Ok(r) => Some(r),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => {
                            record_err(format!("{}: {e}", dir.display()));
                            None
                        }
                    };

                    let mut subdirs: Vec<(PathBuf, usize)> = Vec::new();
                    if let Some(rd) = rd {
                        local_dirs.push((depth, dir.clone()));
                        for ent in rd {
                            let ent = match ent {
                                Ok(e) => e,
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                                Err(e) => {
                                    record_err(format!("{}: {e}", dir.display()));
                                    break;
                                }
                            };
                            if ent.file_name().as_encoded_bytes() == b".snapshots" {
                                continue;
                            }
                            let ft = match ent.file_type() {
                                Ok(t) => t,
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                                Err(e) => {
                                    record_err(format!("{}: {e}", ent.path().display()));
                                    break;
                                }
                            };
                            let child = ent.path();
                            if ft.is_dir() {
                                subdirs.push((child, depth + 1));
                            } else {
                                match std::fs::remove_file(&child) {
                                    Ok(()) => {
                                        if verbose && let Ok(_g) = out_lock.lock() {
                                            println!("removed '{}'", child.display());
                                        }
                                        files_atomic.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(e) => {
                                        record_err(format!("{}: {e}", child.display()));
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    let mut g = match state.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    let added = subdirs.len();
                    g.q.extend(subdirs);
                    g.active -= 1;
                    if added > 1 || (g.active == 0 && g.q.is_empty()) {
                        cv.notify_all();
                    } else if added == 1 {
                        cv.notify_one();
                    }
                }
                if !local_dirs.is_empty()
                    && let Ok(mut dc) = dirs_collected.lock()
                {
                    dc.extend(local_dirs);
                }
            });
        }
    });

    if let Ok(mut g) = first_err.lock()
        && let Some(e) = g.take()
    {
        return Err(e.into());
    }

    // Phase 2: bottom-up parallel `rmdir` grouped by depth descending.
    let all_dirs = match dirs_collected.into_inner() {
        Ok(v) => v,
        Err(p) => p.into_inner(),
    };
    let mut by_depth: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
    for (depth, d) in all_dirs {
        by_depth.entry(depth).or_default().push(d);
    }

    let dirs_atomic = AtomicU64::new(0);
    for (_depth, level_dirs) in by_depth.into_iter().rev() {
        let lvl_workers = n_workers.min(level_dirs.len()).max(1);
        let cursor = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..lvl_workers {
                scope.spawn(|| {
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        let Some(d) = level_dirs.get(i) else { break };
                        if first_err.lock().map_or(true, |g| g.is_some()) {
                            return;
                        }
                        match std::fs::remove_dir(d) {
                            Ok(()) => {
                                if verbose && let Ok(_g) = out_lock.lock() {
                                    println!("removed directory '{}'", d.display());
                                }
                                dirs_atomic.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(format!("{}: {e}", d.display()));
                                }
                                return;
                            }
                        }
                    }
                });
            }
        });
        if let Ok(mut g) = first_err.lock()
            && let Some(e) = g.take()
        {
            return Err(e.into());
        }
    }

    Ok((
        files_atomic.load(Ordering::Relaxed),
        dirs_atomic.load(Ordering::Relaxed),
    ))
}
fn parse_default_workers(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .map_or(4, |n| n.clamp(1, 16))
}

/// Default policy migration worker count from `/sys/module/tessera/parameters/job_workers`
/// (GPFS `pitWorkerThreadsPerNode`), clamped to `1..=16`, falling back to `4`.
pub fn default_workers() -> usize {
    let raw = std::fs::read_to_string("/sys/module/tessera/parameters/job_workers").ok();
    parse_default_workers(raw.as_deref())
}

/// Run the policy of `opts.fs` on `opts.dir`.
pub fn run_policy(opts: &RunOptions<'_>) -> Result<RunSummary, BoxErr> {
    if opts.fs.policy.trim().is_empty() {
        return Ok(RunSummary {
            short_circuited: true,
            ..RunSummary::default()
        });
    }
    let pol = tess_core::policy::parse(opts.fs.policy.as_bytes())
        .map_err(|e| format!("policy at byte {}: {}", e.at, e.msg))?;
    let m = Module::open()?;

    // 1. Cheap O(pools) watermark short-circuit before scanning any inode or dir.
    let Some(mut spaces) = precheck_watermarks(&m, opts, &pol)? else {
        return Ok(RunSummary {
            short_circuited: true,
            ..RunSummary::default()
        });
    };

    // Ensure we know the block_size and space of every configured pool with disks.
    let pool_names = opts.fs.pool_names();
    let mut fs_block_size = 65536u64;
    for pid in 0..pool_names.len() as u16 {
        if let std::collections::btree_map::Entry::Vacant(v) = spaces.entry(pid)
            && let Ok(sp) = pool_stat(&m, opts.mount_root, pid)
        {
            fs_block_size = sp.block_size;
            v.insert(sp);
        } else if let Some(sp) = spaces.get(&pid) {
            fs_block_size = sp.block_size;
        }
    }

    // 2. Sequential batch ISCAN + optional `getdents64` path join.
    let subtree = opts.dir != opts.mount_root;
    let need_paths = subtree
        || (!opts.threshold_only && pol.scan_needs_paths())
        || (opts.threshold_only
            && pol.rules.iter().any(|r| match &r.action {
                Action::Migrate {
                    threshold: Some(_),
                    weight,
                    ..
                } => {
                    r.cond.as_ref().is_some_and(Expr::uses_name_or_path)
                        || weight.as_ref().is_some_and(Expr::uses_name_or_path)
                }
                Action::Exclude { .. } => r.cond.as_ref().is_some_and(Expr::uses_name_or_path),
                _ => false,
            }));

    let path_map = if need_paths {
        Some(scan_dir_paths(&m, opts.mount_root, opts.dir, opts.cancel)?)
    } else {
        None
    };
    if is_cancelled(opts.cancel) {
        return Ok(RunSummary::default());
    }

    let raw_entries = scan_inodes(&m, opts.mount_root, opts.cancel, opts.progress)?;
    if is_cancelled(opts.cancel) {
        return Ok(RunSummary::default());
    }
    let mut cands: Vec<Candidate> = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        if let Some(pm) = &path_map {
            let Some(p) = pm.get(&entry.ino) else {
                if subtree {
                    continue;
                }
                cands.push(Candidate {
                    entry,
                    path: None,
                    name_bytes: None,
                    path_bytes: None,
                });
                continue;
            };
            let name_b = p.file_name().map(|n| n.as_encoded_bytes().to_vec());
            let path_b = Some(p.as_os_str().as_encoded_bytes().to_vec());
            cands.push(Candidate {
                entry,
                path: Some(p.clone()),
                name_bytes: name_b,
                path_bytes: path_b,
            });
        } else {
            cands.push(Candidate {
                entry,
                path: None,
                name_bytes: None,
                path_bytes: None,
            });
        }
    }
    if path_map.is_some() {
        cands.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.entry.ino.cmp(&b.entry.ino))
        });
    } else {
        cands.sort_by_key(|c| c.entry.ino);
    }

    let mut summary = RunSummary {
        short_circuited: false,
        scanned: cands.len() as u64,
        ..RunSummary::default()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);

    let pool_bytes: Vec<Vec<u8>> = pool_names.iter().map(|s| s.as_bytes().to_vec()).collect();
    let pool_name_of = |pid: u16| -> &[u8] {
        pool_bytes
            .get(usize::from(pid))
            .map_or(b"".as_slice(), Vec::as_slice)
    };
    let matches_rule = |c: &Candidate, r: &Rule| -> bool {
        let a = c.attrs(pool_name_of(c.entry.pool), now);
        r.matches_attr(&a)
    };

    let mut done: BTreeSet<usize> = BTreeSet::new();
    for r in &pol.rules {
        match &r.action {
            Action::SetPool(_) | Action::GroupPool { .. } => {}
            Action::Exclude { from } => {
                let allowed = resolve_pools(opts.fs, &pol, from.as_deref())?;
                for (i, c) in cands.iter().enumerate() {
                    if !done.contains(&i) && allowed.contains(&c.entry.pool) && matches_rule(c, r) {
                        done.insert(i);
                    }
                }
            }
            Action::List(tag) => {
                if opts.threshold_only {
                    continue;
                }
                for (i, c) in cands.iter().enumerate() {
                    if !done.contains(&i) && matches_rule(c, r) {
                        if opts.verbose {
                            println!("LIST {tag} {}", c.display());
                        }
                        summary.listed += 1;
                    }
                }
            }
            Action::Delete { from } => {
                if opts.threshold_only {
                    continue;
                }
                let allowed = resolve_pools(opts.fs, &pol, from.as_deref())?;
                let mut del_indices = Vec::new();
                for (i, c) in cands.iter().enumerate() {
                    if is_cancelled(opts.cancel) {
                        return Ok(summary);
                    }
                    if done.contains(&i)
                        || !allowed.contains(&c.entry.pool)
                        || !matches_rule(c, r)
                        || c.path.is_none()
                    {
                        continue;
                    }
                    done.insert(i);
                    del_indices.push(i);
                }
                summary.deleted += execute_deletes(opts, &cands, &r.name, &del_indices)?;
            }
            Action::Migrate {
                from,
                to,
                limit,
                threshold,
                weight,
            } => {
                if opts.threshold_only && threshold.is_none() {
                    continue;
                }
                let from_ids = resolve_pools(opts.fs, &pol, from.as_deref())?;
                let rule_fast_blocks = r.fast_tier_range.map(|bytes| {
                    if bytes == 0 {
                        0
                    } else {
                        u32::try_from(bytes.div_ceil(fs_block_size)).unwrap_or(u32::MAX)
                    }
                });

                // Refresh pool space before planning this MIGRATE rule.
                for pid in 0..pool_names.len() as u16 {
                    if let Ok(sp) = pool_stat(&m, opts.mount_root, pid) {
                        spaces.insert(pid, sp);
                    }
                }

                // Threshold gate: at least one `from` pool must be `>= hi`%.
                if let Some((hi, _)) = threshold
                    && !from_ids
                        .iter()
                        .any(|pid| spaces.get(pid).is_some_and(|s| s.fill_pct() >= *hi))
                {
                    continue;
                }

                // Case A: `TO POOL '<group>'` bidirectional tier repack (§17.4).
                if let Some(members) = pol.group_of(to) {
                    let mut member_ids = Vec::with_capacity(members.len());
                    for gm in members {
                        let pid = opts
                            .fs
                            .pool_id(&gm.pool)
                            .ok_or_else(|| format!("unknown pool {}", gm.pool))?;
                        member_ids.push(pid);
                    }
                    let mut matched = Vec::new();
                    for (i, c) in cands.iter().enumerate() {
                        if done.contains(&i)
                            || !from_ids.contains(&c.entry.pool)
                            || !matches_rule(c, r)
                        {
                            continue;
                        }
                        let w = weight.as_ref().map_or(0, |we| {
                            let a = c.attrs(pool_name_of(c.entry.pool), now);
                            we.int(&a)
                        });
                        matched.push((
                            w,
                            i,
                            c.entry.pool,
                            c.alloc_blocks(fs_block_size),
                            c.entry.ill_placed,
                        ));
                    }
                    let (demotions, promotions) = plan_group_repack(
                        &r.name,
                        members,
                        &member_ids,
                        &spaces,
                        &matched,
                        rule_fast_blocks,
                    );
                    for &(_, idx, _, _, _) in &matched {
                        done.insert(idx);
                    }
                    // Complete all demotions before starting promotions so fast-tier
                    // space is freed before parallel promotion workers allocate there.
                    let (df, db) = execute_migrations(opts, &cands, &demotions)?;
                    let (pf, pb) = execute_migrations(opts, &cands, &promotions)?;
                    summary.migrated_files += df + pf;
                    summary.migrated_blocks += db + pb;
                    continue;
                }

                // Case B: `TO POOL '<pool>'`.
                let to_id = opts
                    .fs
                    .pool_id(to)
                    .ok_or_else(|| format!("unknown pool {to}"))?;
                let dst_sp = spaces.get(&to_id).copied().unwrap_or_default();
                if let Some(lim) = limit
                    && dst_sp.fill_pct() >= *lim
                {
                    continue;
                }
                let dst_room: Option<u64> = limit.map(|lim| {
                    let cap = (dst_sp.blocks.saturating_mul(u64::from(lim))) / 100;
                    cap.saturating_sub(dst_sp.used_blocks())
                });
                let src_shed: Option<u64> = match (threshold, from_ids.as_slice()) {
                    (Some((_, lo)), [src_id]) => {
                        let sp = spaces.get(src_id).copied().unwrap_or_default();
                        let target_used = (sp.blocks.saturating_mul(u64::from(*lo))) / 100;
                        Some(sp.used_blocks().saturating_sub(target_used))
                    }
                    _ => None,
                };

                let mut matched: Vec<(i64, usize)> = Vec::new();
                for (i, c) in cands.iter().enumerate() {
                    let needs_fast_change =
                        rule_fast_blocks.is_some_and(|fb| fb != c.entry.fast_blocks);
                    let needs_ill_fix = c.entry.ill_placed && c.entry.fast_blocks > 0;
                    if done.contains(&i)
                        || !from_ids.contains(&c.entry.pool)
                        || (c.entry.pool == to_id && !needs_fast_change && !needs_ill_fix)
                        || !matches_rule(c, r)
                    {
                        continue;
                    }
                    let w = weight.as_ref().map_or(0, |we| {
                        let a = c.attrs(pool_name_of(c.entry.pool), now);
                        we.int(&a)
                    });
                    matched.push((w, i));
                }
                matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

                let mut ops = Vec::new();
                let mut moved_est = 0u64;
                for (_, idx) in matched {
                    if let Some(shed) = src_shed
                        && moved_est >= shed
                        && shed > 0
                    {
                        break;
                    }
                    let Some(c) = cands.get(idx) else { continue };
                    let blks = c.alloc_blocks(fs_block_size);
                    if let Some(room) = dst_room
                        && moved_est.saturating_add(blks) > room
                    {
                        continue;
                    }
                    moved_est = moved_est.saturating_add(blks.max(1));
                    done.insert(idx);
                    ops.push(MigrateOp {
                        idx,
                        rule_name: r.name.clone(),
                        to_pool_name: to.clone(),
                        to_pool_id: to_id,
                        fast_blocks: rule_fast_blocks.unwrap_or(0),
                        set_fast: rule_fast_blocks.is_some(),
                    });
                    if src_shed == Some(0) {
                        break;
                    }
                }

                let (mf, mb) = execute_migrations(opts, &cands, &ops)?;
                summary.migrated_files += mf;
                summary.migrated_blocks += mb;
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn group_pool_repack_demotes_cold_before_promoting_hot() {
        let members = vec![
            GroupMember {
                pool: "fast".to_string(),
                limit: 80,
            },
            GroupMember {
                pool: "slow".to_string(),
                limit: 99,
            },
        ];
        let member_ids = vec![1u16, 2u16];
        let mut spaces = BTreeMap::new();
        // Fast has 100 blocks total (limit 80% = 80 blocks), currently 90 blocks used (all candidates).
        spaces.insert(
            1,
            PoolSpace {
                block_size: 65536,
                blocks: 100,
                free: 10,
            },
        );
        spaces.insert(
            2,
            PoolSpace {
                block_size: 65536,
                blocks: 500,
                free: 400,
            },
        );

        // Candidates:
        // idx 0: cold on fast (heat 0, 50 blocks)
        // idx 1: warm on fast (heat 100, 40 blocks)
        // idx 2: very hot on slow (heat 500, 35 blocks)
        // idx 3: cold on slow (heat 0, 65 blocks)
        let cands = vec![
            (0i64, 0usize, 1u16, 50u64, false),
            (100, 1, 1, 40, false),
            (500, 2, 2, 35, false),
            (0, 3, 2, 65, false),
        ];

        // Hottest order: idx 2 (35 blks) + idx 1 (40 blks) = 75 <= 80 -> both fit in fast!
        // idx 0 (50 blks) -> 75 + 50 > 80 -> demoted to slow!
        // idx 3 (65 blks) -> stays on slow!
        // Execution order MUST be: idx 0 demoted to slow FIRST, then idx 2 promoted to fast!
        let (dem, pro) = plan_group_repack("repack", &members, &member_ids, &spaces, &cands, None);
        assert_eq!(dem.len(), 1);
        assert_eq!(pro.len(), 1);
        assert_eq!((dem[0].idx, dem[0].to_pool_id), (0, 2));
        assert_eq!((pro[0].idx, pro[0].to_pool_id), (2, 1));
    }

    #[test]
    fn default_workers_parsing_clamps_and_falls_back() {
        assert_eq!(parse_default_workers(None), 4);
        assert_eq!(parse_default_workers(Some("")), 4);
        assert_eq!(parse_default_workers(Some("bad\n")), 4);
        assert_eq!(parse_default_workers(Some("0\n")), 1);
        assert_eq!(parse_default_workers(Some("1\n")), 1);
        assert_eq!(parse_default_workers(Some("2\n")), 2);
        assert_eq!(parse_default_workers(Some("64\n")), 16);
    }

    #[test]
    fn assemble_dscan_paths_handles_nested_hardlinks_snapshots_and_cycles() {
        let d_ent = |dir_ino, ino, ftype, name: &[u8]| DscanEntry {
            dir_ino,
            ino,
            ftype,
            name: Bytes(name.to_vec()),
        };
        let entries = vec![
            d_ent(2, 10, tess_format::dir::ftype::DIR, b"workspaces"),
            d_ent(2, 99, tess_format::dir::ftype::DIR, b".snapshots"),
            d_ent(99, 500, tess_format::dir::ftype::REG, b"snap_only.txt"),
            d_ent(10, 20, tess_format::dir::ftype::DIR, b"srv1"),
            d_ent(20, 101, tess_format::dir::ftype::REG, b"b_link.pak"),
            d_ent(10, 101, tess_format::dir::ftype::REG, b"a_link.pak"),
            d_ent(20, 102, tess_format::dir::ftype::REG, b"map.bsp"),
            // Orphan cycle `70 <-> 71` disconnected from root `2` must terminate cleanly.
            d_ent(70, 71, tess_format::dir::ftype::DIR, b"c1"),
            d_ent(71, 70, tess_format::dir::ftype::DIR, b"c0"),
            d_ent(71, 600, tess_format::dir::ftype::REG, b"orphan.bin"),
        ];

        let all = assemble_dscan_paths(&entries, 2, Path::new("/mnt/tess"));
        assert_eq!(
            all.get(&101).unwrap(),
            Path::new("/mnt/tess/workspaces/a_link.pak")
        );
        assert_eq!(
            all.get(&102).unwrap(),
            Path::new("/mnt/tess/workspaces/srv1/map.bsp")
        );
        assert!(!all.contains_key(&500));
        assert!(!all.contains_key(&600));

        // Subtree scope rooted at `srv1` (`ino = 20`) omits sibling `a_link.pak` in `10`.
        let sub = assemble_dscan_paths(&entries, 20, Path::new("/mnt/tess/workspaces/srv1"));
        assert_eq!(sub.len(), 2);
        assert_eq!(
            sub.get(&101).unwrap(),
            Path::new("/mnt/tess/workspaces/srv1/b_link.pak")
        );
        assert_eq!(
            sub.get(&102).unwrap(),
            Path::new("/mnt/tess/workspaces/srv1/map.bsp")
        );
    }

    #[test]
    fn parallel_remove_paths_removes_nested_tree_and_preserves_symlink_targets() {
        let base = std::env::temp_dir().join(format!(
            "tess-rm-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let victim = base.join("addons");
        let outside = base.join("outside_keep");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("precious.dat");
        std::fs::write(&outside_file, b"keep-me").unwrap();

        for b in 0..16 {
            let sub = victim.join(format!("obj/{b:02x}"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..8 {
                std::fs::write(sub.join(format!("blob_{f}")), b"payload").unwrap();
            }
        }
        std::os::unix::fs::symlink(&outside, victim.join("link_to_outside")).unwrap();

        // Refuses directory without `-r`.
        assert!(
            parallel_remove_paths(std::slice::from_ref(&victim), false, false, 4, false).is_err()
        );

        // Removes the entire tree with 8 workers without following `link_to_outside`.
        let (files, dirs) =
            parallel_remove_paths(std::slice::from_ref(&victim), true, false, 8, false).unwrap();
        assert_eq!(files, 16 * 8 + 1);
        assert_eq!(dirs, 1 + 1 + 16);
        assert!(!victim.exists());
        assert_eq!(std::fs::read(&outside_file).unwrap(), b"keep-me");

        // `-f` succeeds on already-removed path.
        assert_eq!(
            parallel_remove_paths(std::slice::from_ref(&victim), true, true, 4, false).unwrap(),
            (0, 0)
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
