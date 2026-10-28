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
        self.summary(from, r, now_ns)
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
}
