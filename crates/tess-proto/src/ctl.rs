//! Daemon ↔ module control payloads (§12.8).
//!
//! These bodies travel as the `TESS_A_BLOB` attribute of the `tessera`
//! generic netlink family, encoded with the same [`Wire`](crate::wire::Wire)
//! rules as RPC bodies, so `tesserad` and the module decode them with
//! identical code.

use alloc::vec::Vec;
use tess_wire_derive::Wire;

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

use crate::types::NodeId;
use crate::wire::WireError;

/// Upper bound on members in one view (§G limits, cluster size).
pub const MAX_MEMBERS: usize = 16_384;

/// Generic netlink family name, version and commands.
pub mod genl {
    pub const FAMILY: &str = "tessera";
    pub const VERSION: u8 = 1;
    /// `SET_MEMBERSHIP`: blob = [`super::Membership`].
    pub const CMD_SET_MEMBERSHIP: u8 = 1;
    /// `STATS_GET`: reply blob = [`super::NodeStatus`].
    pub const CMD_STATS_GET: u8 = 2;
    /// The single attribute carrying a Wire-encoded body.
    pub const ATTR_BLOB: u16 = 1;
}

/// One data-network endpoint of a member (§11.1, TCP only for now).
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Endpoint {
    pub ipv4: [u8; 4],
    pub port: u16,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct Member {
    pub node: NodeId,
    pub tcp: Endpoint,
}

/// A membership view pushed by `tesserad` (`SET_MEMBERSHIP`, §12.7).
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[wire(check)]
pub struct Membership {
    pub cluster_id: [u8; 16],
    pub epoch: u64,
    /// This node's id; must be one of `members`.
    pub local: NodeId,
    /// Sorted by `node`, no duplicates, node ids non-zero.
    pub members: Vec<Member>,
}

impl Membership {
    pub fn check(&self) -> Result<(), WireError> {
        if self.members.len() > MAX_MEMBERS || self.epoch == 0 {
            return Err(WireError::Invalid);
        }
        let sorted = self
            .members
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.node < b.node));
        let nonzero = self.members.iter().all(|m| m.node != 0);
        let has_local = self.members.iter().any(|m| m.node == self.local);
        if sorted && nonzero && has_local {
            Ok(())
        } else {
            Err(WireError::Invalid)
        }
    }

    pub fn member(&self, node: NodeId) -> Option<&Member> {
        self.members.iter().find(|m| m.node == node)
    }
}

/// Transport state of one peer as seen by the module.
#[derive(Wire, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum PeerState {
    Down = 0,
    Connecting = 1,
    /// `Hello` exchanged; RPCs may flow.
    Up = 2,
}

#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct PeerStatus {
    pub node: NodeId,
    pub state: PeerState,
    /// Negotiated protocol major, 0 unless `Up`.
    pub proto: u8,
    pub boot_id: [u8; 16],
    /// Last measured `Ping` round trip, 0 if none yet.
    pub rtt_ns: u64,
}

/// Reply to `STATS_GET`.
#[derive(Wire, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub struct NodeStatus {
    pub boot_id: [u8; 16],
    /// 0 until the first `SET_MEMBERSHIP`.
    pub epoch: u64,
    pub local: NodeId,
    pub peers: Vec<PeerStatus>,
}
