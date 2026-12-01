//! Centralized timing and handoff policy constants (§9.3, §9.5, §9.8, §10.4).
//!
//! All millisecond thresholds governing token hold/revoke windows, directory
//! shipping, orphan reaping, membership/RPC retries, and module ticks live
//! here and are exported to the kernel C glue via `tess-kabi` so there are no
//! scattered magic timing constants in `kernel/`.

/// Centralized timing policy (milliseconds unless noted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingPolicy {
    /// Contended token hold window after grant (ms, §9.5).
    pub hold_ms: u32,
    /// Idle release cutoff for held contended `InodeRec` tokens (ms, §9.5).
    pub hold_idle_ms: u32,
    /// Maximum grace window before a revoke forces release (ms, §9.5).
    pub revoke_grace_ms: u32,
    /// Fallback poll/wait interval for token revoke events (ms, §9.5).
    pub revoke_wait_ms: u32,
    /// Periodic kernel module housekeeping tick interval (ms).
    pub tick_ms: u32,
    /// Retention period for reported failing-node/FS records (ms).
    pub failing_ms: u32,
    /// Quiet period before flushing queued unlinked inodes (ms, §10.4).
    pub reap_quiet_ms: u32,
    /// Maximum delay before forcing queued unlinked inode reap (ms, §10.4).
    pub reap_max_ms: u32,
    /// Periodic commit window for forwarded directory operations (ms, §9.8).
    pub dir_commit_ms: u32,
    /// Retry sleep for forwarded directory operations (ms, §9.8).
    pub dir_retry_ms: u32,
    /// Retry window for membership-dependent disk/NSD actions (ms).
    pub member_retry_ms: u32,
    /// Wait window for disk/block-device probe retries (ms).
    pub disk_retry_ms: u32,
    /// General RPC retry deadline (ms).
    pub call_retry_ms: u32,
    /// Recovery RPC retry deadline (ms).
    pub recovery_retry_ms: u32,
    /// Base sleep step between RPC retries (ms).
    pub retry_step_ms: u32,
    /// Backoff sleep when a token/RPC call is told to retry (ms).
    pub call_backoff_ms: u32,
    /// Retry deadline for POSIX byte-range lock acquisition (ms).
    pub plock_retry_ms: u32,
}

impl TimingPolicy {
    /// Production defaults validated across cluster benchmarks and chaos tests.
    pub const DEFAULT: Self = Self {
        hold_ms: 50,
        hold_idle_ms: 5,
        revoke_grace_ms: 100,
        revoke_wait_ms: 1,
        tick_ms: 100,
        failing_ms: 10_000,
        reap_quiet_ms: 1_000,
        reap_max_ms: 10_000,
        dir_commit_ms: 10_000,
        dir_retry_ms: 100,
        member_retry_ms: 30_000,
        disk_retry_ms: 5_000,
        call_retry_ms: 30_000,
        recovery_retry_ms: 180_000,
        retry_step_ms: 100,
        call_backoff_ms: 200,
        plock_retry_ms: 180_000,
    };
}

impl Default for TimingPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}
