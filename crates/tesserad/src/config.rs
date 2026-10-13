//! Cluster configuration (§12.2) as a TOML document.
//!
//! The config store of the full design is a Raft group inside `tesserad`.
//! This build keeps the same records (cluster id, nodes and endpoints,
//! membership epoch) in a TOML file that is identical on every node
//! (`/etc/tessera/cluster.toml`); `tess` edits it and the operator (or
//! the VM harness) distributes it. Every change bumps `epoch`, which is the
//! membership epoch pushed into the module.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tess_proto::ctl::{Endpoint, Member, Membership};

pub const DEFAULT_PATH: &str = "/etc/tessera/cluster.toml";
/// Default kernel data port (TCP).
pub const DEFAULT_PORT: u16 = 1191;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub cluster: Cluster,
    #[serde(default, rename = "node")]
    pub nodes: Vec<NodeConfig>,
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
        });
        next.nodes.sort_by_key(|n| n.id);
        next.cluster.epoch += 1;
        next.validate()?;
        *self = next;
        Ok(id)
    }

    pub fn remove_node(&mut self, id: u32) -> Result<(), ConfigError> {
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
            .map(|n| Member {
                node: n.id,
                tcp: Endpoint {
                    ipv4: n.data.ip().octets(),
                    port: n.data.port(),
                },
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
            c.add_node(Some(2), "x", parse_endpoint("10.0.0.1").unwrap())
                .is_err()
        );
        assert!(
            c.add_node(None, "tessera-1", parse_endpoint("10.0.0.1").unwrap())
                .is_err()
        );
        assert!(
            c.add_node(None, "x", parse_endpoint("10.88.0.11").unwrap())
                .is_err()
        );
        assert_eq!(c.cluster.epoch, 4, "failed adds must not bump the epoch");
        c.remove_node(2).unwrap();
        assert_eq!(c.cluster.epoch, 5);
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
