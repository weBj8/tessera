//! Allocation manager (§10.7, GPFS's allocation manager): the token server
//! of a file system keeps an approximate, cluster-wide record of its free
//! space, from what its nodes report.
//!
//! Every node reports, with each periodic commit and before it gives up an
//! allocation region, the free blocks of the alloc map segments and the
//! used inodes of the inode regions it changed or found without room. Only
//! the node holding a region's token in `XW` can change it, so a value
//! counts only while its sender holds that token (in any mode): a late report of a node that lost the region
//! cannot overwrite its next holder's. What nobody reported yet (a new
//! manager, regions of a failed node) is filled by a *seed*, the counts one
//! node reads from disk without tokens; a seed fills only what is unknown.
//!
//! Each report is answered with a [`AllocSummary`]: per disk and region the
//! free blocks, and the used inodes. Nodes add their own changes since
//! their last report: that is `statfs`, the `ENOSPC` reserve and the
//! regions worth trying.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use tess_proto::msg::{AllocDiskFree, AllocReport, AllocSummary};
use tess_proto::types::{NodeId, TokenKey};

/// A seed asked of a node that did not send it within this long is asked
/// of the next reporter.
pub const SEED_WAIT_NS: u64 = 60_000_000_000;

const UNKNOWN: u32 = u32::MAX;

/// Minimum safety margin (physical blocks) kept ungranted by [`AllocMgr`]
/// for metadata and allocator headroom (§10.6, §10.7).
pub const DIRTY_SAFETY_MIN_BLOCKS: u64 = 64;

/// Safety margin subtracted from cluster free blocks before granting
/// unreserved dirty-data budgets (`max(64, free / 16)`, clamped to `free`).
pub fn dirty_safety_margin(free: u64) -> u64 {
    (free / 16).max(DIRTY_SAFETY_MIN_BLOCKS).min(free)
}

#[derive(Debug, Clone)]
struct Disk {
    pool: u16,
    segs_per_region: u32,
    /// Free full blocks per segment (`UNKNOWN`: not reported).
    segs: Vec<u32>,
}

/// One file system's allocation record at its token server.
#[derive(Debug, Clone, Default)]
pub struct AllocMgr {
    n_regions: u32,
    disks: BTreeMap<u32, Disk>,
    /// Used inodes per inode region (`UNKNOWN`: not reported).
    inos: Vec<u32>,
    /// The node asked for a seed, and when (it or its last seed page).
    seeder: Option<(NodeId, u64)>,
    /// Unreserved dirty-data budgets (physical blocks) granted per node (§10.6).
    dirty_grants: BTreeMap<NodeId, u64>,
}

impl AllocMgr {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adopt the reporter's geometry: disks it knows that this record does
    /// not (or with more segments: a disk grew), and the inode regions.
    fn adopt(&mut self, r: &AllocReport) {
        if r.n_regions == 0 {
            return;
        }
        if self.n_regions != r.n_regions {
            // Another layout (never changes for a file system): start over.
            self.disks.clear();
            self.n_regions = r.n_regions;
        }
        for d in &r.disks {
            let n = (u64::from(r.n_regions) * u64::from(d.segs_per_region)) as usize;
            let e = self.disks.entry(d.disk).or_insert_with(|| Disk {
                pool: d.pool,
                segs_per_region: d.segs_per_region,
                segs: Vec::new(),
            });
            if e.segs_per_region != d.segs_per_region {
                e.segs_per_region = d.segs_per_region;
                e.segs.clear();
            }
            e.pool = d.pool;
            if e.segs.len() < n {
                e.segs.resize(n, UNKNOWN);
            }
        }
        let ni = r.n_ino_regions as usize;
        if self.inos.len() < ni {
            self.inos.resize(ni, UNKNOWN);
        }
    }

    /// Apply a report from `from`; `holds` tells whether `from` holds a
    /// key here (in any mode but `NL`: nobody else can change it). Returns the summary for its disks.
    pub fn report(
        &mut self,
        from: NodeId,
        r: &AllocReport,
        holds: impl Fn(&TokenKey) -> bool,
        now_ns: u64,
    ) -> AllocSummary {
        self.report_with_budget(from, r, 0, holds, now_ns).0
    }

    /// [`Self::report`] with an unreserved dirty-data budget request
    /// (`dirty_want`, physical blocks). Returns `(summary, dirty_grant)`.
    pub fn report_with_budget(
        &mut self,
        from: NodeId,
        r: &AllocReport,
        dirty_want: u64,
        holds: impl Fn(&TokenKey) -> bool,
        now_ns: u64,
    ) -> (AllocSummary, u64) {
        self.adopt(r);
        for s in &r.segs {
            let Some(d) = self.disks.get_mut(&s.disk) else {
                continue;
            };
            let Some(v) = d.segs.get_mut(s.seg as usize) else {
                continue;
            };
            let ok = if r.seed {
                *v == UNKNOWN
            } else {
                let region = s.seg / d.segs_per_region.max(1);
                holds(&TokenKey::AllocRegion {
                    pool: d.pool,
                    region,
                })
            };
            if ok {
                *v = s.free.min(UNKNOWN - 1);
            }
        }
        for (region, used) in &r.inos {
            let Some(v) = self.inos.get_mut(*region as usize) else {
                continue;
            };
            let ok = if r.seed {
                *v == UNKNOWN
            } else {
                holds(&TokenKey::InoRegion { region: *region })
            };
            if ok {
                *v = (*used).min(UNKNOWN - 1);
            }
        }
        if r.seed && self.seeder.is_some_and(|(n, _)| n == from) {
            self.seeder = Some((from, now_ns));
        }
        let sum = self.summary(from, r, now_ns);
        let free = if sum.complete {
            // Cap the scalar dirty-data budget by the tightest storage pool
            // so buffered writes to a smaller or fuller pool cannot overcommit
            // it and defer ENOSPC to writeback (§10.6, §17.1).
            let mut by_pool: BTreeMap<u16, u64> = BTreeMap::new();
            for d in &sum.disks {
                let pool = self.disks.get(&d.disk).map_or(0, |x| x.pool);
                let entry = by_pool.entry(pool).or_insert(0);
                for &b in &d.regions {
                    if b != u64::MAX {
                        *entry = entry.saturating_add(b);
                    }
                }
            }
            by_pool.values().copied().min()
        } else {
            None
        };
        let grant = self.grant_dirty(from, dirty_want, free);
        (sum, grant)
    }

    /// Compute and record `from`'s unreserved dirty-data budget (physical blocks).
    /// Total grants across all nodes never exceed `free - dirty_safety_margin(free)`.
    /// While `free` is `None` (seeding after an allocation-manager failover),
    /// surviving nodes' reported active dirty blocks are still recorded in
    /// `dirty_grants` so peers cannot over-allocate promised space while new
    /// grants return `0`.
    fn grant_dirty(&mut self, from: NodeId, want: u64, free: Option<u64>) -> u64 {
        if want == 0 {
            self.dirty_grants.remove(&from);
            return 0;
        }
        let Some(free) = free else {
            self.dirty_grants.insert(from, want);
            return 0;
        };
        let cap = free.saturating_sub(dirty_safety_margin(free));
        let others = self.dirty_granted_others(from);
        let avail = cap.saturating_sub(others);
        let grant = want.min(avail);
        if grant == 0 {
            self.dirty_grants.remove(&from);
        } else {
            self.dirty_grants.insert(from, grant);
        }
        grant
    }

    /// Reclaim the unreserved dirty-data budget held by `node` (on node
    /// failure or mount withdrawal, §10.6).
    pub fn forget_node(&mut self, node: NodeId) {
        self.dirty_grants.remove(&node);
    }

    /// Sum of all currently granted dirty-data budgets across nodes.
    pub fn dirty_granted_total(&self) -> u64 {
        self.dirty_grants
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    /// Sum of dirty-data budgets currently granted to nodes other than `node`.
    pub fn dirty_granted_others(&self, node: NodeId) -> u64 {
        self.dirty_grants
            .iter()
            .filter(|(n, _)| **n != node)
            .map(|(_, g)| *g)
            .fold(0u64, u64::saturating_add)
    }

    /// Dirty-data budget currently granted to `node`.
    pub fn dirty_granted_of(&self, node: NodeId) -> u64 {
        self.dirty_grants.get(&node).copied().unwrap_or(0)
    }

    fn summary(&mut self, from: NodeId, r: &AllocReport, now_ns: u64) -> AllocSummary {
        let mut complete = !self.inos.is_empty() && self.inos.iter().all(|v| *v != UNKNOWN);
        let mut disks = Vec::new();
        for rd in &r.disks {
            let Some(d) = self.disks.get(&rd.disk) else {
                complete = false;
                continue;
            };
            let spr = d.segs_per_region.max(1) as usize;
            let regions: Vec<u64> = d
                .segs
                .chunks(spr)
                .map(|c| {
                    if c.contains(&UNKNOWN) {
                        u64::MAX
                    } else {
                        c.iter().map(|v| u64::from(*v)).sum()
                    }
                })
                .collect();
            if regions.contains(&u64::MAX) {
                complete = false;
            }
            disks.push(AllocDiskFree {
                disk: rd.disk,
                regions,
            });
        }
        let used_inodes = self
            .inos
            .iter()
            .filter(|v| **v != UNKNOWN)
            .map(|v| u64::from(*v))
            .sum();
        let want_seed = if complete {
            self.seeder = None;
            false
        } else {
            match self.seeder {
                Some((n, t)) if n != from && now_ns.saturating_sub(t) < SEED_WAIT_NS => false,
                Some((n, t)) if n == from => {
                    // Keep the time of its last seed page.
                    self.seeder = Some((n, t));
                    true
                }
                _ => {
                    self.seeder = Some((from, now_ns));
                    true
                }
            }
        };
        AllocSummary {
            complete,
            want_seed,
            disks,
            used_inodes,
        }
    }

    /// The counts of `keys` (regions a failed node held in `XW`: its last
    /// changes are replayed from its journal, never reported) are unknown
    /// until a seed counts them again.
    pub fn forget(&mut self, keys: &[TokenKey]) {
        for k in keys {
            match *k {
                TokenKey::AllocRegion { pool, region } => {
                    for d in self.disks.values_mut().filter(|d| d.pool == pool) {
                        let spr = d.segs_per_region as usize;
                        let a = region as usize * spr;
                        if let Some(s) = d.segs.get_mut(a..a + spr) {
                            s.fill(UNKNOWN);
                        }
                    }
                }
                TokenKey::InoRegion { region } => {
                    if let Some(v) = self.inos.get_mut(region as usize) {
                        *v = UNKNOWN;
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use tess_proto::msg::{AllocDisk, AllocSeg};

    fn report(segs: &[(u32, u32, u32)], inos: &[(u32, u32)], seed: bool) -> AllocReport {
        AllocReport {
            n_regions: 2,
            n_ino_regions: 2,
            disks: alloc::vec![
                AllocDisk {
                    disk: 1,
                    pool: 0,
                    segs_per_region: 2
                },
                AllocDisk {
                    disk: 2,
                    pool: 0,
                    segs_per_region: 1
                },
            ],
            segs: segs
                .iter()
                .map(|(disk, seg, free)| AllocSeg {
                    disk: *disk,
                    seg: *seg,
                    free: *free,
                })
                .collect(),
            inos: inos.to_vec(),
            seed,
        }
    }

    fn full_seed() -> AllocReport {
        report(
            &[
                (1, 0, 10),
                (1, 1, 10),
                (1, 2, 10),
                (1, 3, 10),
                (2, 0, 5),
                (2, 1, 5),
            ],
            &[(0, 3), (1, 0)],
            true,
        )
    }

    #[test]
    fn seed_then_holder_reports() {
        let mut m = AllocMgr::new();
        let s = m.report(1, &report(&[], &[], false), |_| false, 0);
        assert!(!s.complete);
        assert!(s.want_seed);
        // Another node is not asked while node 1 seeds.
        let s = m.report(2, &report(&[], &[], false), |_| false, 1);
        assert!(!s.want_seed);
        let s = m.report(1, &full_seed(), |_| false, 2);
        assert!(s.complete && !s.want_seed);
        assert_eq!(s.disks[0].regions, alloc::vec![20, 20]);
        assert_eq!(s.disks[1].regions, alloc::vec![5, 5]);
        assert_eq!(s.used_inodes, 3);
        // A second seed changes nothing.
        let s = m.report(2, &report(&[(1, 0, 0)], &[(0, 9)], true), |_| true, 3);
        assert_eq!(s.disks[0].regions, alloc::vec![20, 20]);
        assert_eq!(s.used_inodes, 3);
        // Only a holder of region 1 changes it.
        let holds = |k: &TokenKey| *k == TokenKey::AllocRegion { pool: 0, region: 1 };
        let s = m.report(
            2,
            &report(&[(1, 0, 0), (1, 3, 1), (2, 1, 0)], &[], false),
            holds,
            4,
        );
        assert_eq!(s.disks[0].regions, alloc::vec![20, 11]);
        assert_eq!(s.disks[1].regions, alloc::vec![5, 0]);
    }

    #[test]
    fn a_failed_holders_regions_are_seeded_again() {
        let mut m = AllocMgr::new();
        m.report(1, &full_seed(), |_| false, 0);
        m.forget(&[
            TokenKey::AllocRegion { pool: 0, region: 0 },
            TokenKey::InoRegion { region: 1 },
        ]);
        let s = m.report(2, &report(&[], &[], false), |_| false, 1);
        assert!(!s.complete);
        assert!(s.want_seed);
        assert_eq!(s.disks[0].regions, alloc::vec![u64::MAX, 20]);
        let s = m.report(
            2,
            &report(
                &[(1, 0, 1), (1, 1, 2), (2, 0, 3), (1, 2, 0)],
                &[(1, 7)],
                true,
            ),
            |_| false,
            2,
        );
        assert!(s.complete);
        assert_eq!(s.disks[0].regions, alloc::vec![3, 20]);
        assert_eq!(s.disks[1].regions, alloc::vec![3, 5]);
        assert_eq!(s.used_inodes, 10);
    }

    #[test]
    fn a_silent_seeder_is_replaced() {
        let mut m = AllocMgr::new();
        assert!(
            m.report(1, &report(&[], &[], false), |_| false, 0)
                .want_seed
        );
        assert!(
            !m.report(2, &report(&[], &[], false), |_| false, 1)
                .want_seed
        );
        assert!(
            m.report(2, &report(&[], &[], false), |_| false, SEED_WAIT_NS + 1)
                .want_seed
        );
    }

    #[test]
    fn an_added_disk_is_unknown_until_seeded() {
        let mut m = AllocMgr::new();
        assert!(m.report(1, &full_seed(), |_| false, 0).complete);
        let mut r = report(&[], &[], false);
        r.disks.push(AllocDisk {
            disk: 3,
            pool: 0,
            segs_per_region: 1,
        });
        let s = m.report(2, &r, |_| false, 1);
        assert!(!s.complete && s.want_seed);
        assert_eq!(s.disks[2].regions, alloc::vec![u64::MAX, u64::MAX]);
        // The known disks keep their counts.
        assert_eq!(s.disks[0].regions, alloc::vec![20, 20]);
        r.segs = alloc::vec![
            AllocSeg {
                disk: 3,
                seg: 0,
                free: 4
            },
            AllocSeg {
                disk: 3,
                seg: 1,
                free: 6
            },
            // Past the disk's segments: ignored.
            AllocSeg {
                disk: 3,
                seg: 2,
                free: 99
            },
        ];
        r.seed = true;
        let s = m.report(2, &r, |_| false, 2);
        assert!(s.complete && !s.want_seed);
        assert_eq!(s.disks[2].regions, alloc::vec![4, 6]);
    }

    #[test]
    fn a_grown_disk_is_counted_again() {
        let mut m = AllocMgr::new();
        m.report(1, &full_seed(), |_| false, 0);
        let mut r = report(&[], &[], false);
        r.disks[1].segs_per_region = 2;
        let s = m.report(1, &r, |_| true, 1);
        assert!(!s.complete && s.want_seed);
        assert_eq!(s.disks[1].regions, alloc::vec![u64::MAX, u64::MAX]);
        assert_eq!(s.disks[0].regions, alloc::vec![20, 20]);
    }

    #[test]
    fn eight_nodes_dirty_budget_caps_cluster_free_and_reclaims_on_fail_or_idle() {
        // Cluster has 4,000 free blocks; 8 nodes each have 1,000 blocks of RAM
        // (total RAM = 8,000 blocks = 2x cluster free space).
        let mut m = AllocMgr::new();
        let seed = report(
            &[
                (1, 0, 800),
                (1, 1, 800),
                (1, 2, 800),
                (1, 3, 800),
                (2, 0, 400),
                (2, 1, 400),
            ],
            &[(0, 10), (1, 10)],
            true,
        );
        let (sum, g0) = m.report_with_budget(1, &seed, 0, |_| false, 0);
        assert!(sum.complete);
        assert_eq!(g0, 0);

        let total_free = 4000u64;
        let max_grantable = total_free - dirty_safety_margin(total_free);
        let empty = report(&[], &[], false);

        // All 8 nodes try to draw 1,000 blocks each in 256-block chunks.
        let mut granted = [0u64; 8];
        for _round in 0..4 {
            for (idx, g) in granted.iter_mut().enumerate() {
                let node = (idx + 1) as NodeId;
                let want = (*g + 256).min(1000);
                let (_, got) = m.report_with_budget(node, &empty, want, |_| false, 1);
                *g = got;
                assert!(
                    m.dirty_granted_total() <= max_grantable,
                    "total granted {} exceeded cap {}",
                    m.dirty_granted_total(),
                    max_grantable
                );
            }
        }
        // Exactly max_grantable blocks were handed out across the 8 nodes;
        // excess requests were denied so callers fall back to immediate
        // preallocation (ENOSPC at write() rather than writeback).
        assert_eq!(m.dirty_granted_total(), max_grantable);
        assert!(granted.iter().sum::<u64>() < 8000);
        assert!(granted.iter().any(|&g| g < 1000));

        // Node 1 goes idle and returns its budget; node 8 can draw the freed share.
        let n1_had = m.dirty_granted_of(1);
        assert!(n1_had > 0);
        let (_, g1) = m.report_with_budget(1, &empty, 0, |_| false, 2);
        assert_eq!(g1, 0);
        assert_eq!(m.dirty_granted_total(), max_grantable - n1_had);
        let (_, g8) = m.report_with_budget(8, &empty, granted[7] + n1_had, |_| false, 3);
        assert_eq!(g8, granted[7] + n1_had);

        // Node 2 fails: forget_node reclaims its dirty budget immediately.
        let n2_had = m.dirty_granted_of(2);
        assert!(n2_had > 0);
        m.forget_node(2);
        assert_eq!(m.dirty_granted_of(2), 0);
        assert_eq!(m.dirty_granted_total(), max_grantable - n2_had);
    }

    #[test]
    fn multi_pool_dirty_budget_caps_by_tightest_pool() {
        let mut m = AllocMgr::new();
        let seed = AllocReport {
            n_regions: 1,
            n_ino_regions: 1,
            disks: alloc::vec![
                AllocDisk {
                    disk: 1,
                    pool: 0,
                    segs_per_region: 1,
                },
                AllocDisk {
                    disk: 2,
                    pool: 1,
                    segs_per_region: 1,
                },
            ],
            segs: alloc::vec![
                AllocSeg {
                    disk: 1,
                    seg: 0,
                    free: 200,
                },
                AllocSeg {
                    disk: 2,
                    seg: 0,
                    free: 5000,
                },
            ],
            inos: alloc::vec![(0, 10)],
            seed: true,
        };
        let (sum, grant) = m.report_with_budget(1, &seed, 1000, |_| false, 1);
        assert!(sum.complete);
        // Tightest pool (pool 0) has only 200 free blocks -> max grantable = 200 - 64 = 136,
        // NOT (200 + 5000) - margin.
        assert_eq!(grant, 200 - dirty_safety_margin(200));
    }

    #[test]
    fn dirty_granted_others_and_failover_seeding_reservation() {
        let mut m = AllocMgr::new();
        let seed = report(
            &[
                (1, 0, 500),
                (1, 1, 500),
                (1, 2, 500),
                (1, 3, 500),
                (2, 0, 500),
                (2, 1, 500),
            ],
            &[(0, 10), (1, 10)],
            true,
        );
        let (sum, g1) = m.report_with_budget(1, &seed, 400, |_| false, 1);
        assert!(sum.complete);
        assert_eq!(g1, 400);
        // Node 1 sees 0 reserved by others; Node 2 sees Node 1's 400 blocks reserved.
        assert_eq!(m.dirty_granted_others(1), 0);
        assert_eq!(m.dirty_granted_others(2), 400);

        // Fresh AllocMgr after failover (not yet seeded): when Node 1 re-reports
        // active dirty_want = 400, grant returns 0 during seeding, yet Node 1's
        // reservation is immediately tracked so Node 2 sees 400 reserved.
        let mut failover = AllocMgr::new();
        let empty = report(&[], &[], false);
        let (s_fail, g_fail) = failover.report_with_budget(1, &empty, 400, |_| false, 2);
        assert!(!s_fail.complete);
        assert_eq!(g_fail, 0);
        assert_eq!(failover.dirty_granted_of(1), 400);
        assert_eq!(failover.dirty_granted_others(2), 400);
    }
}
