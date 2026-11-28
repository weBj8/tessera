//! Shared parallel policy execution engine (§17.3, §17.4).
//!
//! Used by both `tess policy run` (full policy pass: `EXCLUDE`, `LIST`,
//! `DELETE`, `MIGRATE`, `GROUP POOL` repack) and `tesserad`'s background
//! watermark loop (`threshold_only: true`).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::DirEntryExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tess_core::policy::{Action, Attrs, Expr, GroupMember, Policy, Rule};
use tess_proto::ctl::{IscanEntry, IscanReq, PoolReply, PoolReq, pool_op};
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

/// Walk `dir` via `getdents64` (`DirEntry::ino()` + `DirEntry::file_type()`,
/// zero per-file `stat` or `POOL GET` calls) to map `ino -> PathBuf`.
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn walk_dir_paths(
    dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<BTreeMap<u64, PathBuf>, BoxErr> {
    let mut map = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    let mut dirs = 0usize;
    while let Some(d) = stack.pop() {
        if is_cancelled(cancel) {
            break;
        }
        dirs += 1;
        if dirs.is_multiple_of(64) {
            std::thread::yield_now();
        }
        let rd = match std::fs::read_dir(&d) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let p = ent.path();
            if ft.is_dir() {
                // Skip `.snapshots` virtual root if present.
                if ent.file_name().as_encoded_bytes() == b".snapshots" {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file() {
                // Keep lexically smallest path if hard-linked.
                let ino = ent.ino();
                match map.get(&ino) {
                    Some(prev) if prev <= &p => {}
                    _ => {
                        map.insert(ino, p);
                    }
                }
            }
        }
    }
    Ok(map)
}

/// Scan all allocated regular files via batched `ISCAN` calls.
fn scan_inodes(
    m: &Module,
    mount_root: &Path,
    cancel: Option<&AtomicBool>,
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
    let moved_blocks = std::sync::atomic::AtomicU64::new(0);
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
        Some(walk_dir_paths(opts.dir, opts.cancel)?)
    } else {
        None
    };
    if is_cancelled(opts.cancel) {
        return Ok(RunSummary::default());
    }

    let raw_entries = scan_inodes(&m, opts.mount_root, opts.cancel)?;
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
                for (i, c) in cands.iter().enumerate() {
                    if is_cancelled(opts.cancel) {
                        return Ok(summary);
                    }
                    if done.contains(&i) || !allowed.contains(&c.entry.pool) || !matches_rule(c, r)
                    {
                        continue;
                    }
                    let Some(p) = &c.path else { continue };
                    if opts.verbose {
                        println!("DELETE ({}) {}", r.name, p.display());
                    }
                    if !opts.dry_run {
                        match std::fs::remove_file(p) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    summary.deleted += 1;
                    done.insert(i);
                }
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
}
