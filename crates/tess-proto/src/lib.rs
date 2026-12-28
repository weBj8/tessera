//! Tessera kernel wire protocol (architecture §13.2, §13).
//!
//! `no_std` + `alloc`, no `unsafe`, no panics on data-dependent paths. The
//! same crate is linked into the kernel module (through `tess-kabi`) and
//! into `tesserad`/tools, so both sides parse frames with identical code.
//!
//! Layers:
//! - [`wire`]: primitive encoding and the [`wire::Wire`] trait, derived for
//!   message structs by `#[derive(Wire)]` (`tess-wire-derive`).
//! - [`frame`]: the 64-byte [`frame::RpcHeader`], CRC32C and TCP stream
//!   framing.
//! - [`types`], [`msg`]: common types and message bodies.
//! - [`catalog`]: `(service, op, kind)` → body type, TLV extensions.

#![no_std]

extern crate alloc;
// The `arbitrary` derive (tests/fuzzing only) expands to `::std` paths.
#[cfg(feature = "arbitrary")]
extern crate std;
// Lets `#[derive(Wire)]` refer to `::tess_proto` from inside this crate.
extern crate self as tess_proto;

pub mod auth;
pub mod catalog;
pub mod ctl;
pub mod frame;
pub mod msg;
pub mod types;
pub mod wire;

pub use catalog::{Body, Message, Op};
pub use frame::{Kind, RpcHeader, Svc};
pub use types::TessErr;
pub use wire::{Wire, WireError};

/// Wire protocol major version (§19). Peers negotiate `[proto_min,
/// proto_max]` in `Hello`; frames carry the negotiated major.
pub const PROTO_VERSION: u8 = 1;

/// Feature level of this build (§18.4): the newest wire messages and
/// on-disk features it can use. A cluster runs at its *committed* level,
/// raised by `tess upgrade commit` once every node supports it; a build
/// whose level is below the committed one cannot join. Level 2: the
/// write cache (journal records of file data, §8.6). Level 3: namespace
/// operations shipped to a directory's metanode (DIR service, §9.8).
/// Level 4: a `stat` asks a file's writer for its size and times (DIR
/// `ATTR`, §9.2). Level 5: a node writing a file another node holds the
/// block map of asks that node to map its blocks and publish its size (DIR
/// `FMAP`/`FWRITTEN`/`FSIZE`, §9.9). Level 6: the S3 gateway's `[s3]`
/// section in the configuration document (§18a). Level 7: independent
/// filesets and fileset snapshots, more than 16 snapshots, snapshot ids
/// from 2^15 on (§16.1, §16.2, descriptor bit `SNAP_SPACES`). Level 8:
/// log slot owners recorded in the configuration, log slots added while
/// mounted (`ADD_SLOTS`, §14.1, §18.3). Level 9: fast-tier pool
/// (`--fast-tier`), per-file `FAST_TIER_RANGE`, and `FILE_HEAT` tracking
/// (§6.3, §17.2, §17.4, descriptor bit `TIERING`). Level 10: manager node
/// role (`--manager`), online file system manager migration (`set-manager`),
/// 64 HRW-sharded token partitions, epoch-anchored grant sequence numbers,
/// `EXT_PART_MASK` incremental token reports, and FSM-coordinated multi-shard
/// recovery (`TokRecovered`, `TokFreezeWithdraw`, §9.7, §15.1, §15.2, §15.5).
/// Level 11: unlinked filesets, fileset junctions (`link`, `unlink`),
/// dependent sub-fileset `--inode-space` binding, independent fileset
/// `--max-inodes` limits and ledgers, and resumable non-empty fileset deletion
/// (§16.2, descriptor bit `FILESET_LINKS`). Level 12: inline regular file
/// data in the inode record tail, 2 KiB data subblock tail fragments, and
/// online `restripe`/`migrate` space compaction (§7.5, §7.6, §10.2, §10.3,
/// descriptor bit `SUBBLOCKS`). Level 13: inline directory entries in the
/// inode record tail and online `restripe` compaction of single-block
/// directories (§7.5, §7.8, §18.2, descriptor bit `DIR_INLINE`). Level 14:
/// physiological logical redo (`UnitPatch`) journal records reducing log
/// bandwidth on metadata updates (§8.1, §18.4, descriptor bit `LOGICAL_LOG`).
/// Level 15: separate membership `view_epoch`, per-entry S3 CAS, job priority
/// preemption, epoch-bound leases, independent `log_copies`, `MoveIntent`,
/// `DirDedup`, and durable `[[op]]` records (§18.4). Level 16: `Nsd/6`
/// (`NsdDiscard`), cluster space reclamation jobs (`job_kind::TRIM`), and
/// cron-scheduled automatic trim (`params.auto_trim`) (§13.5, §18.2, §18.4).
/// Level 17: the boot id a node's incarnation belongs to (§14.3).
pub const FEATURE_LEVEL: u32 = 17;
/// Oldest committed level this build can run in (mixed-version window:
/// N and N+1).
pub const MIN_FEATURE_LEVEL: u32 = 1;

/// Maximum body size (B.1).
pub const MAX_BODY: usize = 1 << 20;

/// Maximum bulk payload per frame: one 16 MiB block (largest pool block
/// size, §7.6) plus 1 MiB of headroom for batched small I/O.
pub const MAX_BULK: usize = 17 << 20;
