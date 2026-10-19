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
    /// Parallel admin jobs (§19.3): replicated, keep the epoch.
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
    /// Make the NSD label on `device` (node `node`) name file system
    /// `fs_id` and disk `index` (a new mirror member, `tess fs
    /// set-copies`), or free it again (`fs_id` zero). Joining needs a
    /// free label of `cluster_id`/`nsd_id` whose data area ends at
    /// `min_end` or later; leaving needs one naming the file system.
    JoinDisk {
        node: u32,
        device: Bytes,
        cluster_id: [u8; 16],
        nsd_id: [u8; 16],
        fs_id: [u8; 16],
        index: u32,
        min_end: u64,
    } = 6,
    /// The NSD label on `device` (node `node`).
    ReadLabel { node: u32, device: Bytes } = 7,
}

/// Job commands of the config store (§19.3).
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
    /// `node`'s tesserad started with this build (§19.5).
    Report {
        node: u32,
        version: Bytes,
        level: u32,
    } = 6,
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
    /// Done (`LabelDisk`, `JoinDisk`).
    Ok = 8,
    /// An NSD label (`ReadLabel`).
    Label {
        nsd_id: [u8; 16],
        fs_id: [u8; 16],
        index: u32,
        data_start: u64,
        data_end: u64,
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
    /// the first message naming it (admission, §12.3).
    pub to_name: Bytes,
    pub body: PeerBody,
    /// MAC of the sender's cluster key over the envelope with this field
    /// zeroed (§20.2); zero without a key.
    pub mac: [u8; 16],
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
}
