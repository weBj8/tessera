//! The configuration as `tess-s3d` sees it: the node's copy of the
//! cluster configuration (`/etc/tessera/cluster.toml`), read again when
//! it changes (§18a.1).

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use tesserad::config::ClusterConfig;
use tesserad::s3::{S3Account, S3Bucket, S3Config};

/// What one version of the configuration says to the gateway.
#[derive(Debug, Default)]
pub struct Conf {
    pub s3: S3Config,
    /// This node is an S3 node.
    pub serving: bool,
    /// This node applies the lifecycle rules: the first S3 node not
    /// declared failed (§18a.12).
    pub lifecycle_node: bool,
    pub epoch: u64,
}

impl Conf {
    pub fn from_cluster(c: &ClusterConfig, node: &str) -> Self {
        let first_up =
            c.s3.nodes
                .iter()
                .find(|n| c.nodes.iter().any(|x| x.name == n.as_str() && !x.down));
        Self {
            lifecycle_node: first_up.is_some_and(|n| n == node),
            serving: c.s3.nodes.iter().any(|n| n == node),
            s3: c.s3.clone(),
            epoch: c.cluster.epoch,
        }
    }

    pub fn key(&self, access: &str) -> Option<(&S3Account, &str)> {
        self.s3.key(access)
    }

    pub fn bucket(&self, name: &str) -> Option<&S3Bucket> {
        self.s3.bucket(name)
    }
}

/// The current configuration, swapped whole when it changes.
pub struct Shared {
    cur: RwLock<Arc<Conf>>,
    pub path: PathBuf,
    pub node: String,
    stamp: RwLock<Option<(SystemTime, u64, u64)>>,
}

impl Shared {
    pub fn new(path: &Path, node: &str) -> Self {
        Self {
            cur: RwLock::new(Arc::new(Conf::default())),
            path: path.to_owned(),
            node: node.to_owned(),
            stamp: RwLock::new(None),
        }
    }

    pub fn get(&self) -> Arc<Conf> {
        match self.cur.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Install a configuration (one this gateway just committed, so a
    /// request that follows sees it before the file changes).
    pub fn install(&self, c: &ClusterConfig) {
        let next = Arc::new(Conf::from_cluster(c, &self.node));
        let mut g = match self.cur.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if (next.epoch, next.s3.rev) >= (g.epoch, g.s3.rev) {
            *g = next;
        }
    }

    /// Read the file again if it changed; `Err` if it can't be read or
    /// parsed (the previous configuration stays).
    pub fn reload(&self) -> Result<bool, String> {
        use std::os::unix::fs::MetadataExt;
        let m =
            std::fs::metadata(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let stamp = (
            m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            m.ino(),
            m.size(),
        );
        if *self.stamp.read().map_err(|_| "lock")? == Some(stamp) {
            return Ok(false);
        }
        let c =
            ClusterConfig::load(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.install(&c);
        if let Ok(mut s) = self.stamp.write() {
            *s = Some(stamp);
        }
        Ok(true)
    }
}
