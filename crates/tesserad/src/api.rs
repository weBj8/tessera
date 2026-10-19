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

    /// Make the label of `device` on node `node` name file system `fs_id`
    /// and disk `index`, or free it (`fs_id` zero): `Request::JoinDisk`.
    #[allow(clippy::too_many_arguments)]
    pub fn join_disk(
        &self,
        node: u32,
        device: &str,
        cluster_id: [u8; 16],
        nsd_id: [u8; 16],
        fs_id: [u8; 16],
        index: u32,
        min_end: u64,
    ) -> Res<()> {
        match self.call_retry(&Request::JoinDisk {
            node,
            device: tess_proto::wire::Bytes(device.as_bytes().to_vec()),
            cluster_id,
            nsd_id,
            fs_id,
            index,
            min_end,
        })? {
            Response::Ok => Ok(()),
            Response::Error(e) => Err(String::from_utf8_lossy(&e.0).into_owned().into()),
            r => Err(format!("unexpected reply {r:?}").into()),
        }
    }

    /// The NSD label of `device` on node `node`: (fs id, disk index, data
    /// end).
    pub fn read_label(&self, node: u32, device: &str) -> Res<([u8; 16], u32, u64)> {
        match self.call_retry(&Request::ReadLabel {
            node,
            device: tess_proto::wire::Bytes(device.as_bytes().to_vec()),
        })? {
            Response::Label {
                fs_id,
                index,
                data_end,
                ..
            } => Ok((fs_id, index, data_end)),
            Response::Error(e) => Err(String::from_utf8_lossy(&e.0).into_owned().into()),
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
    pub fn update<T>(
        &self,
        mut f: impl FnMut(&mut ClusterConfig) -> Res<T>,
    ) -> Res<(T, ClusterConfig)> {
        for _ in 0..100 {
            let base = self.require()?;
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
                Response::Conflict => continue,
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

    /// A job command (§19.3).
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
