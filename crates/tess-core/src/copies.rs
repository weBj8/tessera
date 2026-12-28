//! What a write to a block with several copies does about each of them
//! (§12.3). It ends successfully only once each copy was written or its disk
//! is down in the view this node has, and the node is not behind: a repair
//! may have passed a copy skipped earlier, and its disk be read again.

/// The state of a copy's disk in the view this node has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskView {
    Up,
    Recovering,
    Down,
}

/// What to do next about a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyStep {
    /// Write it.
    Write,
    /// Look again after this many ms.
    Pause(u32),
    /// Report its disk failing, then look again.
    Report,
    /// Its disk is down: skipped, as long as [`miss_stands`].
    Missed,
    /// It cannot be written, nor skipped: the write fails.
    Fail,
}

/// How long to go on.
#[derive(Debug, Clone, Copy)]
pub struct CopyLimits {
    /// A copy on a recovering disk that fails this long is reported.
    pub report_ms: u32,
    pub fail_ms: u32,
}

/// Between two tries, and between two looks at the view.
const RETRY_MS: u32 = 100;
const VIEW_MS: u32 = 20;

/// The tries of the write of one copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopyTries {
    /// Pauses so far. Not wall time: a try may take as long as all of them,
    /// and the server of an up disk that fails is declared down only later.
    pub paused_ms: u32,
    /// Since when the copy fails on a recovering disk (0: it does not). Wall
    /// time: the disk may always be declared down, and the caller may hold
    /// the mount lock.
    pub failing_since: u64,
    pub reported_at: u64,
}

impl CopyTries {
    /// The disk is seen in state `disk`. `failed`: a try just failed;
    /// `behind`: a peer has a newer view; `stopped`: the mount does no I/O any
    /// more; `now_ms`: never 0.
    pub fn next(
        &mut self,
        disk: DiskView,
        behind: bool,
        failed: bool,
        stopped: bool,
        now_ms: u64,
        lim: CopyLimits,
    ) -> CopyStep {
        if stopped {
            return CopyStep::Fail;
        }
        if disk != DiskView::Recovering {
            self.failing_since = 0;
        }
        match disk {
            DiskView::Down if behind => self.pause(VIEW_MS, lim),
            DiskView::Down => CopyStep::Missed,
            _ if !failed => CopyStep::Write,
            DiskView::Up => self.pause(RETRY_MS, lim),
            DiskView::Recovering => {
                if self.failing_since == 0 {
                    self.failing_since = now_ms;
                    self.reported_at = now_ms;
                }
                if now_ms.saturating_sub(self.failing_since) >= u64::from(lim.fail_ms) {
                    CopyStep::Fail
                } else if now_ms.saturating_sub(self.reported_at) >= u64::from(lim.report_ms) {
                    // Again and again: a report is forgotten after a while.
                    self.reported_at = now_ms;
                    CopyStep::Report
                } else {
                    CopyStep::Pause(RETRY_MS)
                }
            }
        }
    }

    fn pause(&mut self, ms: u32, lim: CopyLimits) -> CopyStep {
        if self.paused_ms >= lim.fail_ms {
            return CopyStep::Fail;
        }
        self.paused_ms = self.paused_ms.saturating_add(ms);
        CopyStep::Pause(ms)
    }
}

/// Whether a copy may stay skipped now that the others are done; else it is
/// written after all. Asked under the lock the miss is recorded under, which
/// the barrier's revoke takes after it raised the epoch heard of: a repair
/// then either commits the miss or is seen here. `behind` must have been
/// looked at before `disk`.
pub fn miss_stands(disk: DiskView, behind: bool) -> bool {
    disk == DiskView::Down && !behind
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    const LIM: CopyLimits = CopyLimits {
        report_ms: 5_000,
        fail_ms: 30_000,
    };

    /// One copy's write as the kernel runs it: `disk(ms)` and `behind(ms)` say
    /// what the node sees, `takes(ms)` whether the disk takes a write.
    struct Run {
        now: u64,
        reports: Vec<u64>,
        written: bool,
    }

    fn run(
        now: u64,
        disk: impl Fn(u64) -> DiskView,
        behind: impl Fn(u64) -> bool,
        takes: impl Fn(u64) -> bool,
    ) -> (CopyStep, Run) {
        let mut r = Run {
            now,
            reports: Vec::new(),
            written: false,
        };
        let mut t = CopyTries::default();
        let mut failed = false;
        for _ in 0..10_000 {
            match t.next(disk(r.now), behind(r.now), failed, false, r.now, LIM) {
                CopyStep::Write if takes(r.now) => {
                    r.written = true;
                    return (CopyStep::Write, r);
                }
                CopyStep::Write => failed = true,
                CopyStep::Pause(ms) => {
                    r.now += u64::from(ms);
                    failed = false;
                }
                CopyStep::Report => r.reports.push(r.now),
                s => return (s, r),
            }
        }
        // It never ends: no caller expects that.
        (CopyStep::Pause(0), r)
    }

    #[test]
    fn a_copy_on_a_recovering_disk_is_never_given_up() {
        // Not down for 12 s after the first report: waited for.
        let disk = |ms| {
            if ms < 17_000 {
                DiskView::Recovering
            } else {
                DiskView::Down
            }
        };
        let (s, r) = run(1, disk, |_| false, |_| false);
        assert_eq!(s, CopyStep::Missed);
        assert!(r.now >= 17_000);
        assert_eq!(r.reports.len(), 3, "{:?}", r.reports);
        assert!(r.reports.first().is_some_and(|at| *at <= 5_200));

        // The repair ends instead: the copy is written, though its disk is up.
        let disk = |ms| {
            if ms < 7_000 {
                DiskView::Recovering
            } else {
                DiskView::Up
            }
        };
        let (s, r) = run(1, disk, |_| false, |ms| ms > 9_000);
        assert_eq!(s, CopyStep::Write);
        assert!(r.written && r.now > 9_000);

        // Never down: the write fails, it does not end with the copy old.
        let (s, r) = run(1, |_| DiskView::Recovering, |_| false, |_| false);
        assert_eq!(s, CopyStep::Fail);
        assert!((30_000..31_000).contains(&r.now), "{}", r.now);
    }

    #[test]
    fn a_slow_try_counts_on_a_recovering_disk_only() {
        let mut t = CopyTries::default();
        let mut step = |disk, now| t.next(disk, false, true, false, now, LIM);
        assert_eq!(step(DiskView::Up, 1), CopyStep::Pause(RETRY_MS));
        assert_eq!(step(DiskView::Up, 60_000), CopyStep::Pause(RETRY_MS));
        assert_eq!(
            step(DiskView::Recovering, 90_000),
            CopyStep::Pause(RETRY_MS)
        );
        assert_eq!(step(DiskView::Recovering, 119_999), CopyStep::Report);
        assert_eq!(step(DiskView::Recovering, 120_000), CopyStep::Fail);
        // It went down and came back: a new repair, a new count.
        assert_eq!(step(DiskView::Down, 120_001), CopyStep::Missed);
        assert_eq!(
            step(DiskView::Recovering, 120_002),
            CopyStep::Pause(RETRY_MS)
        );
    }

    #[test]
    fn a_copy_on_an_up_disk_waits_for_it_to_go_down() {
        let disk = |ms| {
            if ms < 8_000 {
                DiskView::Up
            } else {
                DiskView::Down
            }
        };
        assert_eq!(run(1, disk, |_| false, |_| false).0, CopyStep::Missed);
        let (s, r) = run(1, |_| DiskView::Up, |_| false, |_| false);
        assert_eq!(s, CopyStep::Fail);
        assert!(r.now >= 30_000 && r.reports.is_empty());
        let (s, r) = run(1, |_| DiskView::Up, |_| false, |ms| ms > 3_000);
        assert!(s == CopyStep::Write && r.now < 3_200);
    }

    #[test]
    fn a_node_that_is_behind_skips_nothing() {
        // The new view has the disk back.
        let disk = |ms| {
            if ms < 500 {
                DiskView::Down
            } else {
                DiskView::Recovering
            }
        };
        let (s, r) = run(1, disk, |ms| ms < 500, |_| true);
        assert!(s == CopyStep::Write && r.written);
        // The new view has it down still.
        let (s, r) = run(1, |_| DiskView::Down, |ms| ms < 500, |_| true);
        assert!(s == CopyStep::Missed && r.now >= 500);
        // No view comes.
        let (s, _) = run(1, |_| DiskView::Down, |_| true, |_| true);
        assert_eq!(s, CopyStep::Fail);
    }

    #[test]
    fn a_stopped_mount_writes_and_skips_nothing() {
        for disk in [DiskView::Up, DiskView::Recovering, DiskView::Down] {
            for failed in [false, true] {
                let s = CopyTries::default().next(disk, false, failed, true, 1, LIM);
                assert_eq!(s, CopyStep::Fail);
            }
        }
    }

    /// A write of two copies, disk 1 always up, against the views of disk 2 and
    /// its repair, at every time each of them can happen.
    /// `recheck`: skipped copies are looked at again at the end;
    /// `under_lock`: in one step with the record of the miss.
    /// Returns whether disk 2 comes up with the copy old and nobody told.
    fn lost(first: u64, begin: u64, gap: u64, recheck: bool, under_lock: bool) -> bool {
        // Down until `begin`: then the view with the disk recovering is heard
        // of, its repair takes the barrier (the misses recorded by then are
        // committed, it rewrites the copy), and the disk is up 10 ms later.
        let disk = |ms| {
            if ms < begin {
                DiskView::Down
            } else if ms < begin + 10 {
                DiskView::Recovering
            } else {
                DiskView::Up
            }
        };
        // The write starts at 100; the first copy takes `first` ms.
        let mut t = CopyTries::default();
        let mut now = 100;
        let mut step = |now| t.next(disk(now), false, false, false, now, LIM);
        let mut written = step(now) == CopyStep::Write;
        now += first;
        let mut recorded = None;
        while !written {
            if recheck && !miss_stands(disk(now), false) {
                written = step(now) == CopyStep::Write;
                continue;
            }
            // Without the lock the repair may come in between.
            now += if under_lock { 0 } else { gap };
            recorded = Some(now);
            break;
        }
        // Not written by the write, and not by the repair either: it did not
        // know of the miss.
        !written && recorded.is_some_and(|at| at >= begin)
    }

    #[test]
    fn a_skipped_copy_is_written_once_its_disk_is_back() {
        let any = |recheck, under_lock| {
            (0..60).any(|first| {
                (90..200)
                    .any(|begin| (0..20).any(|gap| lost(first, begin, gap, recheck, under_lock)))
            })
        };
        assert!(!any(true, true));
        // Each part of the rule is needed.
        assert!(any(false, true));
        assert!(any(true, false));
    }

    #[test]
    fn a_miss_stands_only_with_the_disk_down_in_the_newest_view() {
        assert!(miss_stands(DiskView::Down, false));
        assert!(!miss_stands(DiskView::Down, true));
        assert!(!miss_stands(DiskView::Recovering, false));
        assert!(!miss_stands(DiskView::Up, false));
    }
}
