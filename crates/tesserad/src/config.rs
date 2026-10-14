//! Cluster configuration (§12.2) as a TOML document.
//!
//! The configuration is one document, replicated by the Raft group of the
//! quorum nodes (`tesserad::daemon`); `tess` changes it with a
//! compare-and-set on `epoch`. Every committed change bumps `epoch`, which
//! is the membership epoch pushed into the module. Each daemon exports the
//! committed document to `/etc/tessera/cluster.toml` for inspection.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tess_proto::ctl::{
    Endpoint, Member, Membership, MountDisk as CtlDisk, MountPrepare, ServeNsds, ServedNsd,
};
use tess_proto::wire::Bytes;

pub const DEFAULT_PATH: &str = "/etc/tessera/cluster.toml";
/// Default kernel data port (TCP).
pub const DEFAULT_PORT: u16 = 1191;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub cluster: Cluster,
    #[serde(default, rename = "node")]
    pub nodes: Vec<NodeConfig>,
    #[serde(default, rename = "nsd")]
    pub nsds: Vec<NsdConfig>,
    #[serde(default, rename = "fs")]
    pub filesystems: Vec<FsConfig>,
    #[serde(default)]
    pub params: Params,
}

/// Cluster-wide tunables (§22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Params {
    /// Disk lease duration (§12.5): a node may issue I/O only within this
    /// long after it last heard from the config store leader.
    pub lease_ms: u64,
    /// A node the leader has not heard from for this long is declared
    /// failed (§12.3); must exceed `lease_ms` plus the longest I/O time.
    pub failure_ms: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            lease_ms: 10_000,
            failure_ms: 25_000,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// A labelled disk (§6.1). The full design gives an NSD an ordered server
/// list; this build has exactly one server, the node the disk is attached
/// to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NsdConfig {
    pub name: String,
    /// 32 hex digits, as in the NSD label.
    pub id: String,
    /// Name of the node the disk is attached to.
    pub server: String,
    /// Device path on `server`.
    pub device: String,
    /// Failure group (§6.2).
    pub fg: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsConfig {
    pub name: String,
    /// 32 hex digits.
    pub id: String,
    /// Log slots; node `i` (in node id order) mounts with slot `i`.
    pub log_slots: u32,
    /// Node running the token server of this file system (§8.3).
    pub token_server: String,
    /// NSD names in disk index order.
    pub disks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    pub name: String,
    /// 32 hex digits.
    pub id: String,
    /// Membership epoch; bumped on every change.
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub id: u32,
    /// Host name; `tesserad` finds its own entry by it.
    pub name: String,
    /// Data network endpoint (`ip:port`).
    pub data: SocketAddrV4,
    /// Quorum node: a voting member of the config store (§12.2, §12.4).
    #[serde(default)]
    pub quorum: bool,
    /// Declared failed by the config store leader (§12.3): not part of
    /// the membership pushed to the modules until it rejoins.
    #[serde(default, skip_serializing_if = "is_false")]
    pub down: bool,
    /// Bumped on every rejoin after `down` (§12.7).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub incarnation: u32,
    /// Admin port of `tesserad` (default 1192).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_port: Option<u16>,
}

impl NodeConfig {
    /// Admin endpoint of the node's `tesserad` (same address as the data
    /// network in this build).
    pub fn admin(&self) -> SocketAddrV4 {
        SocketAddrV4::new(
            *self.data.ip(),
            self.admin_port.unwrap_or(crate::proto::ADMIN_PORT),
        )
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Parse(String),
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Parse(e) => write!(f, "parse error: {e}"),
            Self::Invalid(e) => write!(f, "invalid configuration: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<std::io::Error> for ConfigError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn invalid(s: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(s.into())
}

impl ClusterConfig {
    pub fn new(name: &str, id: [u8; 16]) -> Self {
        Self {
            cluster: Cluster {
                name: name.to_owned(),
                id: hex(&id),
                epoch: 1,
            },
            nodes: Vec::new(),
            nsds: Vec::new(),
            filesystems: Vec::new(),
            params: Params::default(),
        }
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let c: Self = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        self.validate()?;
        toml::to_string(self).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Write atomically (temp file + rename) so a daemon never reads a
    /// partial file.
    pub fn store(&self, path: &Path) -> Result<(), ConfigError> {
        let text = self.to_toml()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        parse_hex16(&self.cluster.id)?;
        if self.cluster.epoch == 0 {
            return Err(invalid("epoch must be at least 1"));
        }
        if self.params.lease_ms < 1000 || self.params.failure_ms < self.params.lease_ms + 1000 {
            return Err(invalid(
                "params: need lease_ms >= 1000 and failure_ms >= lease_ms + 1000",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut addrs = BTreeSet::new();
        for n in &self.nodes {
            if n.id == 0 {
                return Err(invalid("node id 0 is reserved"));
            }
            if !ids.insert(n.id) {
                return Err(invalid(format!("duplicate node id {}", n.id)));
            }
            if n.name.is_empty() || !names.insert(n.name.as_str()) {
                return Err(invalid(format!(
                    "empty or duplicate node name {:?}",
                    n.name
                )));
            }
            if n.data.port() == 0 || n.data.ip().is_unspecified() || !addrs.insert(n.data) {
                return Err(invalid(format!("bad or duplicate data address {}", n.data)));
            }
        }
        let mut nsd_names = BTreeSet::new();
        let mut nsd_ids = BTreeSet::new();
        for d in &self.nsds {
            parse_hex16(&d.id)?;
            if d.name.is_empty() || !nsd_names.insert(d.name.as_str()) || !nsd_ids.insert(&d.id) {
                return Err(invalid(format!("empty or duplicate NSD {:?}", d.name)));
            }
            if !names.contains(d.server.as_str()) {
                return Err(invalid(format!(
                    "NSD {} has unknown server {}",
                    d.name, d.server
                )));
            }
            if !d.device.starts_with('/') {
                return Err(invalid(format!(
                    "NSD {} device must be an absolute path",
                    d.name
                )));
            }
        }
        let mut fs_names = BTreeSet::new();
        let mut used = BTreeSet::new();
        for f in &self.filesystems {
            parse_hex16(&f.id)?;
            if f.name.is_empty() || f.name.len() > 64 || !fs_names.insert(f.name.as_str()) {
                return Err(invalid(format!(
                    "bad or duplicate file system name {:?}",
                    f.name
                )));
            }
            if f.disks.is_empty() || f.log_slots == 0 {
                return Err(invalid(format!(
                    "file system {} needs disks and log slots",
                    f.name
                )));
            }
            if !names.contains(f.token_server.as_str()) {
                return Err(invalid(format!(
                    "file system {}: unknown token server {}",
                    f.name, f.token_server
                )));
            }
            for d in &f.disks {
                if !nsd_names.contains(d.as_str()) || !used.insert(d.as_str()) {
                    return Err(invalid(format!(
                        "file system {}: unknown or shared NSD {d}",
                        f.name
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn cluster_id(&self) -> Result<[u8; 16], ConfigError> {
        parse_hex16(&self.cluster.id)
    }

    pub fn node_by_name(&self, name: &str) -> Option<&NodeConfig> {
        self.nodes.iter().find(|n| n.name == name)
    }

    /// Add a node; the id defaults to the smallest unused one.
    pub fn add_node(
        &mut self,
        id: Option<u32>,
        name: &str,
        data: SocketAddrV4,
        quorum: bool,
    ) -> Result<u32, ConfigError> {
        let id = match id {
            Some(i) => i,
            None => (1..=u32::MAX)
                .find(|i| self.nodes.iter().all(|n| n.id != *i))
                .ok_or_else(|| invalid("no free node id"))?,
        };
        let mut next = self.clone();
        next.nodes.push(NodeConfig {
            id,
            name: name.to_owned(),
            data,
            quorum,
            down: false,
            incarnation: 0,
            admin_port: None,
        });
        next.nodes.sort_by_key(|n| n.id);
        next.cluster.epoch += 1;
        next.validate()?;
        *self = next;
        Ok(id)
    }

    /// Record a labelled NSD.
    pub fn add_nsd(&mut self, d: NsdConfig) -> Result<(), ConfigError> {
        let mut next = self.clone();
        next.nsds.push(d);
        next.cluster.epoch += 1;
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn node_id(&self, name: &str) -> Result<u32, ConfigError> {
        self.node_by_name(name)
            .map(|n| n.id)
            .ok_or_else(|| invalid(format!("no node {name}")))
    }

    /// The disks node `local` serves to the others (`SET_NSDS`, §11.5).
    pub fn served_nsds(&self, local: u32) -> Result<ServeNsds, ConfigError> {
        let me = self
            .nodes
            .iter()
            .find(|n| n.id == local)
            .ok_or_else(|| invalid(format!("node {local} is not a member")))?;
        let mut nsds = Vec::new();
        for d in self.nsds.iter().filter(|d| d.server == me.name) {
            nsds.push(ServedNsd {
                nsd_id: parse_hex16(&d.id)?,
                dev: Bytes(d.device.clone().into_bytes()),
            });
        }
        let s = ServeNsds { nsds };
        s.check().map_err(|_| invalid("bad NSD list"))?;
        Ok(s)
    }

    pub fn nsd(&self, name: &str) -> Result<&NsdConfig, ConfigError> {
        self.nsds
            .iter()
            .find(|d| d.name == name)
            .ok_or_else(|| invalid(format!("no NSD {name}")))
    }

    /// Record a new file system.
    pub fn add_fs(&mut self, f: FsConfig) -> Result<(), ConfigError> {
        let mut next = self.clone();
        next.filesystems.push(f);
        next.cluster.epoch += 1;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Declare node `id` failed (§12.3): it leaves the membership, and the
    /// token server role of every file system it served moves to the up
    /// node with the lowest id (§13.3).
    pub fn mark_down(&mut self, id: u32) {
        let Some(name) = self
            .nodes
            .iter()
            .find(|n| n.id == id)
            .map(|n| n.name.clone())
        else {
            return;
        };
        if let Some(n) = self.nodes.iter_mut().find(|n| n.id == id) {
            n.down = true;
        }
        let heir = self
            .nodes
            .iter()
            .filter(|n| !n.down)
            .min_by_key(|n| n.id)
            .map(|n| n.name.clone());
        if let Some(heir) = heir {
            for f in self
                .filesystems
                .iter_mut()
                .filter(|f| f.token_server == name)
            {
                f.token_server = heir.clone();
            }
        }
    }

    /// The mount request of file system `f` for node `local` (§K.3): the
    /// log slot is the node's position in node id order, and only disks
    /// attached to `local` get a device path.
    pub fn mount_prepare(&self, f: &FsConfig, local: u32) -> Result<MountPrepare, ConfigError> {
        let pos = self
            .nodes
            .iter()
            .position(|n| n.id == local)
            .ok_or_else(|| invalid(format!("node {local} is not a member")))?;
        let me = &self.nodes.get(pos).ok_or_else(|| invalid("no node"))?.name;
        if pos as u32 >= f.log_slots {
            return Err(invalid(format!(
                "file system {} has {} log slots, node {local} needs slot {pos}",
                f.name, f.log_slots
            )));
        }
        let mut disks = Vec::new();
        for (i, name) in f.disks.iter().enumerate() {
            let d = self.nsd(name)?;
            disks.push(CtlDisk {
                index: i as u32 + 1,
                nsd_id: parse_hex16(&d.id)?,
                dev: Bytes(if &d.server == me {
                    d.device.clone().into_bytes()
                } else {
                    Vec::new()
                }),
                server: self.node_id(&d.server)?,
            });
        }
        let p = MountPrepare {
            fs_name: Bytes(f.name.clone().into_bytes()),
            fs_id: parse_hex16(&f.id)?,
            local,
            token_server: self.node_id(&f.token_server)?,
            slot: pos as u16,
            node_pos: pos as u32,
            n_nodes: self.nodes.len() as u32,
            disks,
            slot_nodes: self
                .nodes
                .iter()
                .take(f.log_slots as usize)
                .map(|n| n.id)
                .collect(),
        };
        p.check()
            .map_err(|_| invalid(format!("file system {} is not mountable", f.name)))?;
        Ok(p)
    }

    pub fn remove_node(&mut self, id: u32) -> Result<(), ConfigError> {
        if let Some(n) = self.nodes.iter().find(|n| n.id == id)
            && (self.nsds.iter().any(|d| d.server == n.name)
                || self.filesystems.iter().any(|f| f.token_server == n.name))
        {
            return Err(invalid(format!("node {id} still serves NSDs or tokens")));
        }
        let before = self.nodes.len();
        self.nodes.retain(|n| n.id != id);
        if self.nodes.len() == before {
            return Err(invalid(format!("no node {id}")));
        }
        self.cluster.epoch += 1;
        Ok(())
    }

    /// The membership view for node `local` (§12.7). In this build every
    /// configured node is a member.
    pub fn membership(&self, local: u32) -> Result<Membership, ConfigError> {
        let mut members: Vec<Member> = self
            .nodes
            .iter()
            .filter(|n| !n.down)
            .map(|n| Member {
                node: n.id,
                tcp: Endpoint {
                    ipv4: n.data.ip().octets(),
                    port: n.data.port(),
                },
                incarnation: n.incarnation,
            })
            .collect();
        members.sort_by_key(|m| m.node);
        let m = Membership {
            cluster_id: self.cluster_id()?,
            epoch: self.cluster.epoch,
            local,
            members,
        };
        m.check()
            .map_err(|_| invalid(format!("node {local} is not a member")))?;
        Ok(m)
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse_hex16(s: &str) -> Result<[u8; 16], ConfigError> {
    let bad = || invalid(format!("cluster id {s:?} is not 32 hex digits"));
    if s.len() != 32 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (o, ch) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        let t = std::str::from_utf8(ch).map_err(|_| bad())?;
        *o = u8::from_str_radix(t, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// Parse `ip[:port]` with [`DEFAULT_PORT`].
pub fn parse_endpoint(s: &str) -> Result<SocketAddrV4, ConfigError> {
    if let Ok(a) = s.parse::<SocketAddrV4>() {
        return Ok(a);
    }
    s.parse::<Ipv4Addr>()
        .map(|ip| SocketAddrV4::new(ip, DEFAULT_PORT))
        .map_err(|_| invalid(format!("bad address {s:?}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn three() -> ClusterConfig {
        let mut c = ClusterConfig::new("t", [0xab; 16]);
        for i in 1..=3u8 {
            c.add_node(
                None,
                &format!("tessera-{i}"),
                parse_endpoint(&format!("10.88.0.1{i}")).unwrap(),
                true,
            )
            .unwrap();
        }
        c
    }

    #[test]
    fn roundtrip_and_epochs() {
        let c = three();
        assert_eq!(c.cluster.epoch, 4);
        let text = c.to_toml().unwrap();
        assert!(text.contains("[[node]]"));
        assert_eq!(ClusterConfig::parse(&text).unwrap(), c);
        let m = c.membership(2).unwrap();
        assert_eq!(m.members.len(), 3);
        assert_eq!(m.members[2].tcp.ipv4, [10, 88, 0, 13]);
        assert_eq!(m.members[2].tcp.port, DEFAULT_PORT);
        assert!(c.membership(9).is_err());
    }

    #[test]
    fn rejects_bad_configs() {
        let mut c = three();
        assert!(
            c.add_node(Some(2), "x", parse_endpoint("10.0.0.1").unwrap(), false)
                .is_err()
        );
        assert!(
            c.add_node(
                None,
                "tessera-1",
                parse_endpoint("10.0.0.1").unwrap(),
                false
            )
            .is_err()
        );
        assert!(
            c.add_node(None, "x", parse_endpoint("10.88.0.11").unwrap(), false)
                .is_err()
        );
        assert_eq!(c.cluster.epoch, 4, "failed adds must not bump the epoch");
        c.add_nsd(NsdConfig {
            name: "d1".into(),
            id: hex(&[1; 16]),
            server: "tessera-1".into(),
            device: "/dev/sdb".into(),
            fg: 1,
        })
        .unwrap();
        assert!(c.remove_node(1).is_err(), "node 1 serves an NSD");
        c.add_fs(FsConfig {
            name: "fs0".into(),
            id: hex(&[2; 16]),
            log_slots: 3,
            token_server: "tessera-1".into(),
            disks: vec!["d1".into()],
        })
        .unwrap();
        assert!(
            c.add_fs(FsConfig {
                name: "fs1".into(),
                id: hex(&[3; 16]),
                log_slots: 3,
                token_server: "tessera-1".into(),
                disks: vec!["d1".into()],
            })
            .is_err(),
            "NSD already used"
        );
        let f = c.filesystems[0].clone();
        let p1 = c.mount_prepare(&f, 1).unwrap();
        assert_eq!(p1.disks[0].dev.0, b"/dev/sdb");
        let p3 = c.mount_prepare(&f, 3).unwrap();
        assert_eq!((p3.slot, p3.n_nodes), (2, 3));
        assert!(p3.disks[0].dev.0.is_empty());
        assert_eq!((p3.disks[0].server, p3.token_server, p3.local), (1, 1, 3));
        assert_eq!(c.served_nsds(1).unwrap().nsds.len(), 1);
        assert!(c.served_nsds(3).unwrap().nsds.is_empty());
        assert_eq!(ClusterConfig::parse(&c.to_toml().unwrap()).unwrap(), c);
        let e = c.cluster.epoch;
        c.remove_node(2).unwrap();
        assert_eq!(c.cluster.epoch, e + 1);
        assert!(c.remove_node(2).is_err());
        assert!(ClusterConfig::parse("[cluster]\nname='a'\nid='zz'\nepoch=1\n").is_err());
        assert!(
            ClusterConfig::parse(
                "[cluster]\nname='a'\nid='00000000000000000000000000000000'\nepoch=1\nbogus=1\n"
            )
            .is_err()
        );
    }
}
