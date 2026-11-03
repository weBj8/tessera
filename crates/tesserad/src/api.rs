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
                    next.cluster.epoch = epoch;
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

    pub fn status(&self) -> Res<RaftStatus> {
        match self.call(&Request::Status)? {
            Response::Status(s) => Ok(s),
            Response::Error(e) => Err(text(&e).into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }
}

/// `a` and `b` are the same configuration but for the epoch (which a commit
/// sets itself).
fn same_but_epoch(a: &ClusterConfig, b: &ClusterConfig) -> bool {
    let mut b = b.clone();
    b.cluster.epoch = a.cluster.epoch;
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
                                n.cluster.epoch = base_epoch + 1;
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
