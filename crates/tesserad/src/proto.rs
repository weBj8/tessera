//! Messages of the config store: between daemons (admin network) and
//! between `tess` and the local daemon (Unix socket). Both use the same
//! framing: `u32 length` + Wire body.

use std::io::{self, Read, Write};

use tess_proto::wire::{Bytes, Wire};
use tess_raft::Msg;
use tess_wire_derive::Wire;

/// Admin port of `tesserad` (Raft and forwarded requests).
pub const ADMIN_PORT: u16 = 1192;
/// Local API socket.
pub const API_SOCKET: &str = "/run/tessera/tesserad.sock";
/// Largest frame accepted (a config snapshot of a big cluster fits).
pub const MAX_FRAME: usize = 64 << 20;

/// Requests to the config store.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Request {
    /// The committed configuration (TOML), read from the leader.
    Get = 0,
    /// Replace the configuration if its epoch is still `base_epoch`.
    Update { base_epoch: u64, config: Bytes } = 1,
    /// Create a cluster on this node from `config` (its first node is this
    /// node).
    Bootstrap { config: Bytes } = 2,
    /// Raft view of this daemon.
    Status = 3,
    /// Parallel admin jobs (§18.2): replicated, keep the epoch.
    Job(JobCmd) = 4,
    /// Write a fresh NSD label to `device` on node `node` (routed to that
    /// node's daemon, which writes it: `tess nsd create --server`).
    LabelDisk {
        node: u32,
        device: Bytes,
        cluster_id: [u8; 16],
        nsd_id: [u8; 16],
        force: bool,
    } = 5,
    /// S3 gateway configuration commands (§14.1, §18a): replicated without
    /// bumping `cluster.epoch` or `cluster.view_epoch`.
    S3(S3Cmd) = 6,
}

/// Per-entry S3 configuration commands (§14.1, §18a, feature level 15+).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum S3Cmd {
    /// Update S3 gateway settings (nodes, port, domains, region).
    SetSettings {
        nodes: Vec<Bytes>,
        port: u16,
        domains: Vec<Bytes>,
        region: Bytes,
    } = 0,
    /// Create or update an account (`expected_version == 0` requires absent;
    /// otherwise must match the current `account.version`).
    PutAccount {
        expected_version: u64,
        account_toml: Bytes,
    } = 1,
    /// Delete an account (must own no buckets).
    DelAccount { name: Bytes } = 2,
    /// Create or update a bucket (`expected_version == 0` requires absent;
    /// otherwise must match the current `bucket.version`).
    PutBucket {
        expected_version: u64,
        bucket_toml: Bytes,
    } = 3,
    /// Delete a bucket by name.
    DelBucket { name: Bytes } = 4,
}

/// Job commands of the config store (§18.2).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum JobCmd {
    Submit {
        fs: Bytes,
        kind: u8,
        arg: u32,
    } = 0,
    /// A chunk for `node`, which mounts the file systems `mounted`.
    Claim {
        node: u32,
        mounted: Vec<Bytes>,
    } = 1,
    Done {
        id: u64,
        node: u32,
        from: u64,
        inodes: u64,
        moved: u64,
        max_ino: u64,
    } = 2,
    Fail {
        id: u64,
        node: u32,
        from: u64,
        error: Bytes,
    } = 3,
    Cancel {
        id: u64,
    } = 4,
    /// `node` restarted: hand its chunks out again.
    Release {
        node: u32,
    } = 5,
    /// `node`'s tesserad started with this build (§18.4).
    Report {
        node: u32,
        version: Bytes,
        level: u32,
    } = 6,
    /// Active read-write mounts on `node` (§17.3).
    Mounts {
        node: u32,
        mounted: Vec<Bytes>,
    } = 7,
    /// Wake watermark policy runner for `fs` after a data-pool `NoSpace` (§17.3).
    PolicyWake {
        fs: Bytes,
    } = 8,
    /// Live progress update for a running job chunk (§17.3, §18.2).
    Progress {
        id: u64,
        node: u32,
        from: u64,
        inodes: u64,
        moved: u64,
    } = 9,
    /// `node` enrolled its per-node X25519 identity public key (§20.2).
    Pubkey {
        node: u32,
        pubkey: Bytes,
    } = 10,
    /// Module `boot` claims an incarnation of `node`, which was `inc` then
    /// (§14.3, feature level 17); `claim`: `tess_core::join::Claim`. Unlike
    /// the others it makes a new view.
    Join {
        node: u32,
        inc: u32,
        boot: u64,
        claim: u8,
    } = 11,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
pub struct RaftStatus {
    pub node: u32,
    /// 0 follower, 1 pre-candidate, 2 candidate, 3 leader, 4 not joined.
    pub role: u8,
    pub term: u64,
    pub leader: u32,
    pub commit: u64,
    pub applied: u64,
    pub voters: Vec<u32>,
    pub epoch: u64,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Response {
    /// TOML text; empty if the cluster has no configuration yet.
    Config(Bytes) = 0,
    Updated {
        epoch: u64,
    } = 1,
    /// The configuration changed since `base_epoch`: read and retry.
    Conflict = 2,
    /// Transient (no leader, leadership changed): retry.
    Retry(Bytes) = 3,
    Error(Bytes) = 4,
    Status(RaftStatus) = 5,
    /// A job command applied; `id` of a submitted job.
    JobOk {
        id: u64,
    } = 6,
    /// A chunk to process (`id` 0: none).
    JobChunk {
        id: u64,
        fs: Bytes,
        kind: u8,
        arg: u32,
        from: u64,
        to: u64,
    } = 7,
    /// Done (`LabelDisk`).
    Ok = 8,
    /// An S3 command applied; `version` is the new entry version (or `s3.rev`).
    S3Ok {
        version: u64,
    } = 9,
}

/// Daemon-to-daemon payload.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerBody {
    Raft(Msg) = 0,
    /// A request forwarded to the leader.
    Forward {
        req_id: u64,
        req: Request,
    } = 1,
    ForwardResp {
        req_id: u64,
        resp: Response,
    } = 2,
    /// Periodic kernel peer-liveness summary reported by a node's daemon to
    /// the leader (§14.3): peer ids whose kernel pings are currently `Up`
    /// vs `Down`/timed-out.
    KernelHealth {
        up: Vec<u32>,
        down: Vec<u32>,
    } = 3,
    /// Ask the receiver's daemon to withdraw a single mounted file system
    /// (`WITHDRAW_FS`, §9.3, §15.5) before escalating to node expel.
    WithdrawFs {
        fs_id: [u8; 16],
        epoch: u64,
    } = 4,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub cluster_id: [u8; 16],
    pub from: u32,
    /// Sender's admin endpoint, so a node that has not applied the
    /// configuration yet can answer.
    pub from_ip: [u8; 4],
    pub from_port: u16,
    pub to: u32,
    /// Host name of the receiver: a node that has not joined yet accepts
    /// the first message naming it (admission, §14.3).
    pub to_name: Bytes,
    pub body: PeerBody,
    /// Replay protection (§20.2): the sender's incarnation (random at its
    /// start), a number growing with every message it sends in it, and
    /// its wall clock (ms since the epoch). A receiver drops a message
    /// whose number it saw already for that incarnation, or whose time is
    /// further than [`REPLAY_WINDOW_MS`] from its own.
    pub boot: u64,
    pub seq: u64,
    pub time_ms: u64,
    /// MAC of the sender's cluster key over the envelope with this field
    /// zeroed (§20.2); zero without a key.
    pub mac: [u8; 16],
}

/// Largest clock difference an authenticated admin message may show; a
/// recorded message is not accepted again once this long has passed.
pub const REPLAY_WINDOW_MS: u64 = 60_000;

/// Replay protection of authenticated admin messages (§20.2): the highest
/// message number seen per sender incarnation `(from, boot)`, and local
/// arrival time (ms) for bounded eviction. Independent of wall-clock skew
/// between nodes so NTP steps or VM pauses never disrupt cluster traffic.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    seen: std::collections::BTreeMap<(u32, u64), (u64, u64)>,
}

impl ReplayGuard {
    /// Whether `env` (its MAC checked) has a strictly newer `seq` for
    /// `(env.from, env.boot)`. Wall-clock `env.time_ms` is ignored so clock
    /// jumps never cause false drops.
    pub fn accept(&mut self, env: &Envelope, now_ms: u64) -> bool {
        if env.seq == 0 {
            return false;
        }
        let e = self.seen.entry((env.from, env.boot)).or_insert((0, now_ms));
        if env.seq <= e.0 {
            return false;
        }
        *e = (env.seq, now_ms);
        if self.seen.len() > 128
            && let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k)
        {
            self.seen.remove(&oldest);
        }
        true
    }
}

impl Envelope {
    fn mac_of(&self, key: &tess_proto::auth::Key) -> io::Result<[u8; 16]> {
        let mut e = self.clone();
        e.mac = [0; 16];
        let b = e.to_vec().map_err(|x| io::Error::other(x.to_string()))?;
        Ok(tess_proto::auth::mac(key, &[b"tess-admin-v1", &b]))
    }

    /// Authenticate with `key` (none: leave the MAC zero).
    pub fn seal(&mut self, key: Option<&tess_proto::auth::Key>) -> io::Result<()> {
        self.mac = match key {
            Some(k) => self.mac_of(k)?,
            None => [0; 16],
        };
        Ok(())
    }

    /// Whether the envelope carries a valid MAC of `key`.
    pub fn verify(&self, key: &tess_proto::auth::Key) -> bool {
        self.mac_of(key)
            .is_ok_and(|m| tess_proto::auth::ct_eq(&m, &self.mac))
    }
}

pub fn write_frame(w: &mut impl Write, v: &impl Wire) -> io::Result<()> {
    let b = v.to_vec().map_err(|e| io::Error::other(e.to_string()))?;
    let mut f = Vec::with_capacity(b.len() + 4);
    f.extend_from_slice(&(b.len() as u32).to_le_bytes());
    f.extend_from_slice(&b);
    w.write_all(&f)?;
    w.flush()
}

pub fn read_frame<T: Wire>(r: &mut impl Read) -> io::Result<T> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h)?;
    let n = u32::from_le_bytes(h) as usize;
    if n > MAX_FRAME {
        return Err(io::Error::other("frame too large"));
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b)?;
    T::from_slice(&b).map_err(|e| io::Error::other(e.to_string()))
}

/// A config store state machine command (Raft log payload).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum ConfigCmd {
    /// Replace the configuration if its epoch is `base_epoch`; the new
    /// one gets epoch `base_epoch + 1`.
    Cas {
        base_epoch: u64,
        config: Bytes,
    } = 0,
    Job(JobCmd) = 1,
    S3(S3Cmd) = 2,
}

#[cfg(test)]
mod replay_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn env(from: u32, boot: u64, seq: u64, time_ms: u64) -> Envelope {
        Envelope {
            cluster_id: [1; 16],
            from,
            from_ip: [127, 0, 0, 1],
            from_port: 1,
            to: 2,
            to_name: Bytes::default(),
            body: PeerBody::ForwardResp {
                req_id: 1,
                resp: Response::Ok,
            },
            boot,
            seq,
            time_ms,
            mac: [0; 16],
        }
    }

    /// A message is accepted once; an old one, one from far in the past
    /// or future, are not; a restarted sender (new incarnation) starts
    /// over; the MAC covers the numbers.
    #[test]
    fn replays_are_dropped() {
        let t = 1_000_000_000;
        let mut g = ReplayGuard::default();
        assert!(g.accept(&env(1, 7, 1, t), t));
        assert!(!g.accept(&env(1, 7, 1, t), t + 10));
        assert!(g.accept(&env(1, 7, 3, t), t + 10));
        assert!(!g.accept(&env(1, 7, 2, t), t + 10));
        assert!(g.accept(&env(2, 7, 1, t), t));
        // Wall-clock jumps (+/- 5 minutes) must NOT disrupt acceptance;
        // replay protection relies on monotonic `(from, boot, seq)`.
        assert!(g.accept(&env(1, 7, 4, t + 300_000), t + 20));
        assert!(!g.accept(&env(1, 7, 4, t + 300_000), t + 25));
        assert!(g.accept(&env(1, 8, 1, t - 300_000), t + 30));
        assert!(!g.accept(&env(1, 8, 1, t - 300_000), t + 35));
        assert!(!g.accept(&env(1, 9, 0, t), t + 40));
        let k: tess_proto::auth::Key = [9; 32];
        let mut e = env(1, 7, 5, t);
        e.seal(Some(&k)).unwrap();
        assert!(e.verify(&k));
        e.seq = 6;
        assert!(!e.verify(&k));
    }
}
