//! Userspace side of the `tessera` generic netlink family (§14.6).

use neli::consts::nl::NlmF;
use neli::consts::socket::NlFamily;
use neli::genl::{AttrTypeBuilder, Genlmsghdr, GenlmsghdrBuilder, NlattrBuilder};
use neli::neli_enum;
use neli::nl::NlPayload;
use neli::router::synchronous::NlRouter;
use neli::types::{Buffer, GenlBuffer};
use neli::utils::Groups;
use tess_proto::ctl::{
    Membership, Mkfs as MkfsReq, MountPrepare as PrepareReq, NodeStatus, ServeNsds, genl,
};
use tess_proto::wire::Wire;

#[neli_enum(serialized_type = "u8")]
pub enum Cmd {
    Unspec = 0,
    SetMembership = 1,
    StatsGet = 2,
    MountPrepare = 3,
    Mkfs = 4,
    SetNsds = 5,
    SetLease = 6,
    Expel = 7,
    Fsck = 9,
    Quota = 10,
    Pool = 11,
    AddDisk = 12,
    Scrub = 13,
    Metrics = 14,
    JobStep = 15,
    DiskState = 16,
    Fileset = 17,
    Snapshot = 18,
    AddSlots = 19,
    Iscan = 20,
    SetMaxInodes = 21,
    Dscan = 22,
    WithdrawFs = 23,
}
impl neli::consts::genl::Cmd for Cmd {}

#[neli_enum(serialized_type = "u16")]
pub enum Attr {
    Unspec = 0,
    Blob = 1,
}
impl neli::consts::genl::NlAttrType for Attr {}

// Keep the numeric values tied to the shared constants.
const _: () = assert!(
    genl::CMD_SET_MEMBERSHIP == 1
        && genl::CMD_STATS_GET == 2
        && genl::CMD_MOUNT_PREPARE == 3
        && genl::CMD_MKFS == 4
        && genl::CMD_SET_NSDS == 5
        && genl::CMD_SET_LEASE == 6
        && genl::CMD_EXPEL == 7
        && genl::CMD_FSCK == 9
        && genl::CMD_QUOTA == 10
        && genl::CMD_POOL == 11
        && genl::CMD_ADD_DISK == 12
        && genl::CMD_SCRUB == 13
        && genl::CMD_METRICS == 14
        && genl::CMD_JOB_STEP == 15
        && genl::CMD_DISK_STATE == 16
        && genl::CMD_FILESET == 17
        && genl::CMD_SNAPSHOT == 18
        && genl::CMD_ADD_SLOTS == 19
        && genl::CMD_ISCAN == 20
        && genl::CMD_SET_MAX_INODES == 21
        && genl::CMD_DSCAN == 22
        && genl::CMD_WITHDRAW_FS == 23
);
const _: () = assert!(genl::ATTR_BLOB == 1);

type Err = Box<dyn std::error::Error>;

/// The module hit an internal error (a Rust panic, §15.6): Tessera stops
/// on this node, which must be declared failed.
#[derive(Debug)]
pub struct Poisoned;

impl std::fmt::Display for Poisoned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the tessera module hit an internal error; reboot this node")
    }
}

impl std::error::Error for Poisoned {}

/// Whether `e` says the module is poisoned.
pub fn is_poisoned(e: &(dyn std::error::Error + 'static)) -> bool {
    e.downcast_ref::<Poisoned>().is_some()
}

/// The module refused a request with `errno` (negative, as the kernel
/// returns it); shown as netlink reported it.
#[derive(Debug)]
pub struct Refused {
    pub errno: i32,
    text: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Refused {}

/// The errno the module refused a request with, if `e` is that.
pub fn refused(e: &(dyn std::error::Error + 'static)) -> Option<i32> {
    e.downcast_ref::<Refused>().map(|r| r.errno)
}

pub struct Module {
    sock: NlRouter,
    family: u16,
}

/// Maximum `TESS_A_BLOB` payload accepted by Linux generic netlink
/// (`U16_MAX - NLA_HDRLEN`, `kernel/ctl/genl.c`). `neli 0.7.4` casts
/// `nla_len` to `u16` without checking overflow, so payloads larger than this
/// must be rejected before building the attribute.
pub const MAX_BLOB_LEN: usize = u16::MAX as usize - 4;

fn build_msg(cmd: Cmd, blob: Option<Vec<u8>>) -> Result<Genlmsghdr<Cmd, Attr>, Err> {
    let mut attrs = GenlBuffer::new();
    if let Some(b) = blob {
        if b.len() > MAX_BLOB_LEN {
            return Err(format!(
                "netlink {cmd:?} payload is {} bytes, exceeds single-attribute limit of {MAX_BLOB_LEN} bytes",
                b.len()
            )
            .into());
        }
        attrs.push(
            NlattrBuilder::default()
                .nla_type(AttrTypeBuilder::default().nla_type(Attr::Blob).build()?)
                .nla_payload(Buffer::from(b))
                .build()?,
        );
    }
    Ok(GenlmsghdrBuilder::default()
        .cmd(cmd)
        .version(genl::VERSION)
        .attrs(attrs)
        .build()?)
}

impl Module {
    /// Connect to the loaded module; fails if `tessera.ko` is not loaded.
    pub fn open() -> Result<Self, Err> {
        let (sock, _) = NlRouter::connect(NlFamily::Generic, Some(0), Groups::empty())?;
        let family = sock
            .resolve_genl_family(genl::FAMILY)
            .map_err(|e| format!("tessera module not loaded? ({e})"))?;
        Ok(Self { sock, family })
    }

    fn call(&self, cmd: Cmd, blob: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, Err> {
        let msg = build_msg(cmd, blob)?;
        let recv = self.sock.send::<_, _, u16, Genlmsghdr<Cmd, Attr>>(
            self.family,
            NlmF::ACK,
            NlPayload::Payload(msg),
        )?;
        let mut out = None;
        for r in recv {
            let r = match r {
                Ok(r) => r,
                // ENOTRECOVERABLE: the module hit an internal error
                // (§15.6) and runs nothing any more.
                Err(neli::err::RouterError::Nlmsgerr(e)) if *e.error() == -131 => {
                    return Err(Box::new(Poisoned));
                }
                Err(e) => {
                    let errno = match &e {
                        neli::err::RouterError::Nlmsgerr(m) => *m.error(),
                        _ => return Err(e.into()),
                    };
                    return Err(Box::new(Refused {
                        errno,
                        text: e.to_string(),
                    }));
                }
            };
            if let Some(p) = r.get_payload()
                && let Some(a) = p.attrs().get_attr_handle().get_attribute(Attr::Blob)
            {
                out = Some(a.nla_payload().as_ref().to_vec());
            }
        }
        Ok(out)
    }

    pub fn set_membership(&self, m: &Membership) -> Result<(), Err> {
        self.call(Cmd::SetMembership, Some(m.to_vec()?))?;
        Ok(())
    }

    pub fn mount_prepare(&self, p: &PrepareReq) -> Result<(), Err> {
        self.call(Cmd::MountPrepare, Some(p.to_vec()?))?;
        Ok(())
    }

    /// Replace the disks this node serves to the others.
    pub fn set_nsds(&self, s: &ServeNsds) -> Result<(), Err> {
        self.call(Cmd::SetNsds, Some(s.to_vec()?))?;
        Ok(())
    }

    /// Format a file system; returns when all writes are durable.
    pub fn mkfs(&self, m: &MkfsReq) -> Result<(), Err> {
        self.call(Cmd::Mkfs, Some(m.to_vec()?))?;
        Ok(())
    }

    /// Renew the disk lease (§14.4).
    pub fn set_lease(&self, l: &tess_proto::ctl::Lease) -> Result<(), Err> {
        self.call(Cmd::SetLease, Some(l.to_vec()?))?;
        Ok(())
    }

    /// The node was declared failed: fail every mount (§15.5).
    pub fn expel(&self) -> Result<(), Err> {
        self.call(Cmd::Expel, None)?;
        Ok(())
    }

    /// Withdraw a single mounted file system without expelling the node or
    /// stopping its NSD servers (§15.5).
    pub fn withdraw_fs(&self, fs_id: &[u8; 16]) -> Result<(), Err> {
        let req = tess_proto::ctl::WithdrawFs { fs_id: *fs_id };
        self.call(Cmd::WithdrawFs, Some(req.to_vec()?))?;
        Ok(())
    }

    /// Check an unmounted file system (§18.5).
    pub fn fsck(&self, r: &tess_proto::ctl::Fsck) -> Result<tess_proto::ctl::FsckReport, Err> {
        let blob = self
            .call(Cmd::Fsck, Some(r.to_vec()?))?
            .ok_or("FSCK reply without payload")?;
        Ok(tess_proto::ctl::FsckReport::from_slice(&blob)?)
    }

    /// Node and mount counters (§21.1).
    pub fn metrics(&self) -> Result<tess_proto::ctl::Metrics, Err> {
        let blob = self
            .call(Cmd::Metrics, None)?
            .ok_or("METRICS reply without payload")?;
        Ok(tess_proto::ctl::Metrics::from_slice(&blob)?)
    }

    /// One chunk of a parallel admin job (§18.2).
    pub fn job_step(
        &self,
        r: &tess_proto::ctl::JobStep,
    ) -> Result<tess_proto::ctl::JobStepDone, Err> {
        let blob = self
            .call(Cmd::JobStep, Some(r.to_vec()?))?
            .ok_or("JOB_STEP reply without payload")?;
        Ok(tess_proto::ctl::JobStepDone::from_slice(&blob)?)
    }

    /// Change a disk's state on a file system mounted here (§18.2).
    pub fn disk_state(
        &self,
        r: &tess_proto::ctl::DiskState,
    ) -> Result<tess_proto::ctl::DiskStateDone, Err> {
        let blob = self
            .call(Cmd::DiskState, Some(r.to_vec()?))?
            .ok_or("DISK_STATE reply without payload")?;
        Ok(tess_proto::ctl::DiskStateDone::from_slice(&blob)?)
    }

    /// A fileset request (§16.2).
    pub fn fileset(
        &self,
        r: &tess_proto::ctl::FilesetReq,
    ) -> Result<tess_proto::ctl::FilesetReply, Err> {
        let blob = self
            .call(Cmd::Fileset, Some(r.to_vec()?))?
            .ok_or("FILESET reply without payload")?;
        Ok(tess_proto::ctl::FilesetReply::from_slice(&blob)?)
    }

    /// A snapshot request (§16.1).
    pub fn snapshot(
        &self,
        r: &tess_proto::ctl::SnapReq,
    ) -> Result<tess_proto::ctl::SnapReply, Err> {
        let blob = self
            .call(Cmd::Snapshot, Some(r.to_vec()?))?
            .ok_or("SNAPSHOT reply without payload")?;
        Ok(tess_proto::ctl::SnapReply::from_slice(&blob)?)
    }

    /// Scrub a file system mounted here (§18.5).
    pub fn scrub(&self, r: &tess_proto::ctl::Scrub) -> Result<tess_proto::ctl::ScrubDone, Err> {
        let blob = self
            .call(Cmd::Scrub, Some(r.to_vec()?))?
            .ok_or("SCRUB reply without payload")?;
        Ok(tess_proto::ctl::ScrubDone::from_slice(&blob)?)
    }

    /// Add the last disk of the request to an unmounted file system.
    pub fn add_disk(&self, r: &tess_proto::ctl::AddDisk) -> Result<(), Err> {
        self.call(Cmd::AddDisk, Some(r.to_vec()?))?;
        Ok(())
    }

    /// Grow a file system's log slots (§18.3); returns the count on disk.
    pub fn add_slots(&self, r: &tess_proto::ctl::AddSlots) -> Result<u32, Err> {
        let blob = self
            .call(Cmd::AddSlots, Some(r.to_vec()?))?
            .ok_or("ADD_SLOTS reply without payload")?;
        let b: [u8; 4] = blob
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or("ADD_SLOTS reply too short")?;
        Ok(u32::from_le_bytes(b))
    }

    /// Raise a file system's inode region count (§18.3, GPFS
    /// `mmchfs --inode-limit`); returns the `n_ino_regions` on disk.
    pub fn set_max_inodes(&self, r: &tess_proto::ctl::SetMaxInodes) -> Result<u32, Err> {
        let blob = self
            .call(Cmd::SetMaxInodes, Some(r.to_vec()?))?
            .ok_or("SET_MAX_INODES reply without payload")?;
        let b: [u8; 4] = blob
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or("SET_MAX_INODES reply too short")?;
        Ok(u32::from_le_bytes(b))
    }

    /// Storage pool of a file, pool space, or migration (§17.3).
    pub fn pool(&self, r: &tess_proto::ctl::PoolReq) -> Result<tess_proto::ctl::PoolReply, Err> {
        let blob = self
            .call(Cmd::Pool, Some(r.to_vec()?))?
            .ok_or("POOL reply without payload")?;
        Ok(tess_proto::ctl::PoolReply::from_slice(&blob)?)
    }

    /// Sequential batch scan of allocated regular inodes (§17.3).
    pub fn iscan(&self, r: &tess_proto::ctl::IscanReq) -> Result<tess_proto::ctl::IscanReply, Err> {
        let blob = self
            .call(Cmd::Iscan, Some(r.to_vec()?))?
            .ok_or("ISCAN reply without payload")?;
        Ok(tess_proto::ctl::IscanReply::from_slice(&blob)?)
    }

    /// Stateless sequential batch scan of allocated directories (§17.3).
    pub fn dscan(&self, r: &tess_proto::ctl::DscanReq) -> Result<tess_proto::ctl::DscanReply, Err> {
        let blob = self
            .call(Cmd::Dscan, Some(r.to_vec()?))?
            .ok_or("DSCAN reply without payload")?;
        Ok(tess_proto::ctl::DscanReply::from_slice(&blob)?)
    }

    /// Quota limits and usage (§16.3) of a file system mounted here.
    pub fn quota(&self, q: &tess_proto::ctl::Quota) -> Result<tess_proto::ctl::QuotaReply, Err> {
        let blob = self
            .call(Cmd::Quota, Some(q.to_vec()?))?
            .ok_or("QUOTA reply without payload")?;
        Ok(tess_proto::ctl::QuotaReply::from_slice(&blob)?)
    }

    pub fn status(&self) -> Result<NodeStatus, Err> {
        let blob = self
            .call(Cmd::StatsGet, None)?
            .ok_or("STATS_GET reply without payload")?;
        Ok(NodeStatus::from_slice(&blob)?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn no_blob_builds() {
        let msg = build_msg(Cmd::StatsGet, None).unwrap();
        assert!(
            msg.attrs()
                .get_attr_handle()
                .get_attribute(Attr::Blob)
                .is_none()
        );
    }

    #[test]
    fn blob_at_max_len_fits() {
        let msg = build_msg(Cmd::SetMembership, Some(vec![0u8; MAX_BLOB_LEN])).unwrap();
        let handle = msg.attrs().get_attr_handle();
        let attr = handle.get_attribute(Attr::Blob).unwrap();
        assert_eq!(*attr.nla_len(), u16::MAX);
        assert_eq!(attr.nla_payload().as_ref().len(), MAX_BLOB_LEN);
    }

    #[test]
    fn oversized_blob_is_rejected() {
        for len in [MAX_BLOB_LEN + 1, 71_104] {
            let err = build_msg(Cmd::SetMembership, Some(vec![0u8; len])).unwrap_err();
            let text = err.to_string();
            assert!(
                text.contains(&len.to_string()) && text.contains(&MAX_BLOB_LEN.to_string()),
                "unexpected error text: {text}"
            );
        }
    }
}
