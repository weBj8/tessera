//! Client side of the local API (`tess` → `tesserad`).

use std::error::Error;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tess_proto::wire::Bytes;

use crate::config::ClusterConfig;
use crate::proto::{API_SOCKET, RaftStatus, Request, Response, read_frame, write_frame};

type Res<T> = Result<T, Box<dyn Error>>;

/// How long transient failures (no leader yet, leader change) are retried.
const RETRY_FOR: Duration = Duration::from_secs(30);

pub struct Client {
    path: PathBuf,
    retry: Duration,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(API_SOCKET)
    }
}

fn text(b: &Bytes) -> String {
    String::from_utf8_lossy(&b.0).into_owned()
}

impl Client {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            retry: RETRY_FOR,
        }
    }

    /// Give up on transient failures after `d`.
    pub fn retry_for(mut self, d: Duration) -> Self {
        self.retry = d;
        self
    }

    pub fn call(&self, req: &Request) -> Res<Response> {
        let mut s = UnixStream::connect(&self.path)
            .map_err(|e| format!("cannot reach tesserad at {}: {e}", self.path.display()))?;
        s.set_read_timeout(Some(Duration::from_secs(60)))?;
        write_frame(&mut s, req)?;
        Ok(read_frame(&mut s)?)
    }

    /// Call, retrying transient failures.
    fn call_retry(&self, req: &Request) -> Res<Response> {
        let start = Instant::now();
        loop {
            match self.call(req)? {
                Response::Retry(why) if start.elapsed() < self.retry => {
                    let _ = why;
                    std::thread::sleep(Duration::from_millis(200));
                }
                Response::Retry(why) => {
                    return Err(format!("config store unavailable: {}", text(&why)).into());
                }
                Response::Error(e) => return Err(text(&e).into()),
                r => return Ok(r),
            }
        }
    }

    /// Label `device` on node `node` as NSD `nsd_id` of `cluster_id`
    /// (through that node's daemon).
    pub fn label_disk(
        &self,
        node: u32,
        device: &str,
        cluster_id: [u8; 16],
        nsd_id: [u8; 16],
        force: bool,
    ) -> Res<()> {
        match self.call_retry(&Request::LabelDisk {
            node,
            device: tess_proto::wire::Bytes(device.as_bytes().to_vec()),
            cluster_id,
            nsd_id,
            force,
        })? {
            Response::Ok => Ok(()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// The committed configuration, `None` if no cluster exists yet.
    pub fn get(&self) -> Res<Option<ClusterConfig>> {
        match self.call_retry(&Request::Get)? {
            Response::Config(b) if b.0.is_empty() => Ok(None),
            Response::Config(b) => Ok(Some(ClusterConfig::parse(&text(&b))?)),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    pub fn require(&self) -> Res<ClusterConfig> {
        self.get()?
            .ok_or_else(|| "no cluster: run `tess cluster create` first".into())
    }

    /// Read-modify-write: run `f` on the current configuration and commit
    /// the result; on a concurrent change, read again and rerun `f`.
    ///
    /// A proposal answered "retry" (its leader was deposed, a forward timed
    /// out) may still have been committed: the resent request then meets
    /// its own change as a conflict. If the configuration read next is the
    /// one proposed, that change went in and is not made again — rerunning
    /// a non-idempotent `f` (add an NSD, a node, a file system) on it would
    /// fail as a duplicate.
    pub fn update<T>(
        &self,
        mut f: impl FnMut(&mut ClusterConfig) -> Res<T>,
    ) -> Res<(T, ClusterConfig)> {
        let mut sent: Option<(T, ClusterConfig)> = None;
        for _ in 0..100 {
            let base = self.require()?;
            if let Some((v, next)) = sent.take()
                && same_but_epoch(&base, &next)
            {
                return Ok((v, base));
            }
            let mut next = base.clone();
            let v = f(&mut next)?;
            let req = Request::Update {
                base_epoch: base.cluster.epoch,
                config: Bytes(next.to_toml()?.into_bytes()),
            };
            match self.call_retry(&req)? {
                Response::Updated { epoch } => {
                    next.advance_epochs(&base, epoch);
                    return Ok((v, next));
                }
                Response::Conflict => sent = Some((v, next)),
                r => return Err(format!("unexpected reply {r:?}").into()),
            }
        }
        Err("too many concurrent configuration changes".into())
    }

    pub fn bootstrap(&self, c: &ClusterConfig) -> Res<u64> {
        let req = Request::Bootstrap {
            config: Bytes(c.to_toml()?.into_bytes()),
        };
        match self.call_retry(&req)? {
            Response::Updated { epoch } => Ok(epoch),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// A job command (§18.2).
    pub fn job(&self, cmd: crate::proto::JobCmd) -> Res<Response> {
        self.call_retry(&Request::Job(cmd))
    }

    /// A per-entry S3 command (§14.1, §18a, feature level 15+).
    pub fn s3(&self, cmd: crate::proto::S3Cmd) -> Res<Response> {
        self.call_retry(&Request::S3(cmd))
    }

    /// Update S3 gateway settings (uses `ConfigCmd::S3` at feature level 15+,
    /// falling back to full-document CAS below 15).
    pub fn s3_edit_settings(
        &self,
        mut f: impl FnMut(&mut ClusterConfig) -> Res<()>,
    ) -> Res<ClusterConfig> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            let (_, c) = self.update(f)?;
            return Ok(c);
        }
        let mut next = base;
        f(&mut next)?;
        let cmd = crate::proto::S3Cmd::SetSettings {
            nodes: next
                .s3
                .nodes
                .iter()
                .map(|s| Bytes(s.as_bytes().to_vec()))
                .collect(),
            port: next.s3.port,
            domains: next
                .s3
                .domains
                .iter()
                .map(|s| Bytes(s.as_bytes().to_vec()))
                .collect(),
            region: Bytes(next.s3.region.as_bytes().to_vec()),
        };
        match self.s3(cmd)? {
            Response::S3Ok { version } => {
                next.s3.rev = version;
                Ok(next)
            }
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// Create a new S3 account (`ConfigCmd::S3` at feature level 15+).
    pub fn s3_create_account(&self, acct: crate::s3::S3Account) -> Res<crate::s3::S3Account> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            let (a, _) = self.update(move |c| {
                if c.s3.account(&acct.name).is_some() {
                    return Err(format!("account {} exists", acct.name).into());
                }
                c.s3.accounts.push(acct.clone());
                Ok(acct.clone())
            })?;
            return Ok(a);
        }
        let body = toml::to_string(&acct)?;
        match self.s3(crate::proto::S3Cmd::PutAccount {
            expected_version: 0,
            account_toml: Bytes(body.into_bytes()),
        })? {
            Response::S3Ok { version } => {
                let mut a = acct;
                a.version = version;
                Ok(a)
            }
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// Update an existing S3 account with per-account version CAS (feature level 15+).
    pub fn s3_update_account(
        &self,
        name: &str,
        mut f: impl FnMut(&mut crate::s3::S3Account) -> Res<()>,
    ) -> Res<crate::s3::S3Account> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            let (a, _) = self.update(|c| {
                let a =
                    c.s3.accounts
                        .iter_mut()
                        .find(|a| a.name == name)
                        .ok_or_else(|| format!("no account {name}"))?;
                f(a)?;
                Ok(a.clone())
            })?;
            return Ok(a);
        }
        for _ in 0..100 {
            let cur = self.require()?;
            let mut acct = cur
                .s3
                .account(name)
                .ok_or_else(|| format!("no account {name}"))?
                .clone();
            let expected_version = acct.version.max(1);
            f(&mut acct)?;
            let body = toml::to_string(&acct)?;
            match self.s3(crate::proto::S3Cmd::PutAccount {
                expected_version,
                account_toml: Bytes(body.into_bytes()),
            })? {
                Response::S3Ok { version } => {
                    acct.version = version;
                    return Ok(acct);
                }
                Response::Conflict => continue,
                Response::Error(e) => return Err(text(&e).into()),
                r => return Err(format!("unexpected reply {r:?}").into()),
            }
        }
        Err("too many concurrent S3 account changes".into())
    }

    /// Delete an S3 account (`ConfigCmd::S3` at feature level 15+).
    pub fn s3_delete_account(&self, name: &str) -> Res<()> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            self.update(|c| {
                if let Some(b) = c.s3.buckets.iter().find(|b| b.account == name) {
                    return Err(
                        format!("account {name} owns bucket {}: delete it first", b.name).into(),
                    );
                }
                let before = c.s3.accounts.len();
                c.s3.accounts.retain(|a| a.name != name);
                if c.s3.accounts.len() == before {
                    return Err(format!("no account {name}").into());
                }
                Ok(())
            })?;
            return Ok(());
        }
        match self.s3(crate::proto::S3Cmd::DelAccount {
            name: Bytes(name.as_bytes().to_vec()),
        })? {
            Response::S3Ok { .. } => Ok(()),
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// Create an S3 bucket (`ConfigCmd::S3` at feature level 15+), returning
    /// the updated configuration snapshot.
    pub fn s3_create_bucket(&self, bucket: crate::s3::S3Bucket) -> Res<ClusterConfig> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            let (_, c) = self.update(move |c| {
                if c.s3.bucket(&bucket.name).is_some() {
                    return Err("the bucket exists".into());
                }
                c.s3.buckets.push(bucket.clone());
                Ok(())
            })?;
            return Ok(c);
        }
        let body = toml::to_string(&bucket)?;
        match self.s3(crate::proto::S3Cmd::PutBucket {
            expected_version: 0,
            bucket_toml: Bytes(body.into_bytes()),
        })? {
            Response::S3Ok { version } => {
                let mut next = base;
                let mut b = bucket;
                b.version = version;
                next.s3.buckets.push(b);
                next.s3.rev = next.s3.rev.saturating_add(1);
                Ok(next)
            }
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// Update an existing S3 bucket with per-bucket version CAS (feature level 15+).
    pub fn s3_update_bucket(
        &self,
        name: &str,
        mut f: impl FnMut(&mut crate::s3::S3Bucket) -> Res<()>,
    ) -> Res<ClusterConfig> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            let (_, c) = self.update(|c| {
                let b =
                    c.s3.buckets
                        .iter_mut()
                        .find(|b| b.name == name)
                        .ok_or("the bucket is gone")?;
                f(b)?;
                Ok(())
            })?;
            return Ok(c);
        }
        for _ in 0..100 {
            let mut cur = self.require()?;
            let mut bkt = cur.s3.bucket(name).ok_or("the bucket is gone")?.clone();
            let expected_version = bkt.version.max(1);
            f(&mut bkt)?;
            let body = toml::to_string(&bkt)?;
            match self.s3(crate::proto::S3Cmd::PutBucket {
                expected_version,
                bucket_toml: Bytes(body.into_bytes()),
            })? {
                Response::S3Ok { version } => {
                    bkt.version = version;
                    if let Some(slot) = cur.s3.buckets.iter_mut().find(|b| b.name == name) {
                        *slot = bkt;
                    }
                    cur.s3.rev = cur.s3.rev.saturating_add(1);
                    return Ok(cur);
                }
                Response::Conflict => continue,
                Response::Error(e) => return Err(text(&e).into()),
                r => return Err(format!("unexpected reply {r:?}").into()),
            }
        }
        Err("too many concurrent S3 bucket changes".into())
    }

    /// Delete an S3 bucket (`ConfigCmd::S3` at feature level 15+).
    pub fn s3_delete_bucket(&self, name: &str) -> Res<ClusterConfig> {
        let base = self.require()?;
        if base.cluster.level < crate::config::VIEW_EPOCH_LEVEL {
            let (_, c) = self.update(|c| {
                let before = c.s3.buckets.len();
                c.s3.buckets.retain(|b| b.name != name);
                if c.s3.buckets.len() == before {
                    return Err(format!("no bucket {name}").into());
                }
                Ok(())
            })?;
            return Ok(c);
        }
        match self.s3(crate::proto::S3Cmd::DelBucket {
            name: Bytes(name.as_bytes().to_vec()),
        })? {
            Response::S3Ok { version } => {
                let mut next = base;
                next.s3.buckets.retain(|b| b.name != name);
                next.s3.rev = version;
                Ok(next)
            }
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    pub fn status(&self) -> Res<RaftStatus> {
        match self.call(&Request::Status)? {
            Response::Status(s) => Ok(s),
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }
}

/// `a` and `b` are the same configuration but for the epochs (which a commit
/// sets itself).
fn same_but_epoch(a: &ClusterConfig, b: &ClusterConfig) -> bool {
    let mut b = b.clone();
    b.cluster.epoch = a.cluster.epoch;
    b.cluster.view_epoch = a.cluster.view_epoch;
    *a == b
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use crate::config::{NsdConfig, NsdState};
    use crate::proto::write_frame;
    use std::os::unix::net::UnixListener;

    /// An NSD added through a leader that was deposed after committing it:
    /// the answer is "retry", the resent request conflicts with its own
    /// change, and the NSD is there once — not refused as a duplicate (a
    /// benchmark's `tess nsd create` failed so).
    #[test]
    fn a_committed_change_answered_retry_is_not_made_twice() {
        let dir = std::env::temp_dir().join(format!("tess-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("api.sock");
        let l = UnixListener::bind(&sock).unwrap();
        let mut c = ClusterConfig::new("t", [0xab; 16]);
        c.add_node(
            None,
            "n1",
            crate::config::parse_endpoint("10.0.0.1").unwrap(),
            true,
        )
        .unwrap();
        let d = NsdConfig {
            full_repair: false,
            state: NsdState::Up,
            down_reason: crate::config::NsdDownReason::None,
            name: "d1".into(),
            id: "00112233445566778899aabbccddeeff".into(),
            server: "n1".into(),
            device: "/dev/vdb".into(),
            fg: 1,
        };
        let srv = std::thread::spawn({
            let c = c.clone();
            move || {
                // The committed state once the first proposal went in.
                let mut after: Option<ClusterConfig> = None;
                let mut updates = 0;
                for s in l.incoming() {
                    let mut s = s.unwrap();
                    let cur = after.clone().unwrap_or_else(|| c.clone());
                    let resp = match read_frame::<Request>(&mut s).unwrap() {
                        Request::Get => {
                            Response::Config(Bytes(cur.to_toml().unwrap().into_bytes()))
                        }
                        Request::Update { base_epoch, config } => {
                            updates += 1;
                            if base_epoch != cur.cluster.epoch {
                                Response::Conflict
                            } else {
                                let mut n =
                                    ClusterConfig::parse(&String::from_utf8_lossy(&config.0))
                                        .unwrap();
                                n.advance_epochs(&cur, base_epoch + 1);
                                after = Some(n);
                                Response::Retry(Bytes(b"leadership changed".to_vec()))
                            }
                        }
                        r => panic!("unexpected {r:?}"),
                    };
                    write_frame(&mut s, &resp).unwrap();
                    if updates == 2
                        && matches!(resp, Response::Config(_))
                        && let Some(a) = after
                    {
                        return a;
                    }
                }
                unreachable!()
            }
        });
        let (_, got) = Client::new(&sock)
            .update(|c| Ok(c.add_nsd(d.clone())?))
            .unwrap();
        let committed = srv.join().unwrap();
        assert_eq!(got, committed);
        assert_eq!(got.nsds.iter().filter(|n| n.name == "d1").count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
