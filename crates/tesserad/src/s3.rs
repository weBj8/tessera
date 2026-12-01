//! The S3 gateway's part of the configuration (§18a): its nodes and
//! settings, its accounts and its buckets, under `[s3]`. Read by
//! `tess-s3d` on every node, changed by `tess s3` and by `tess-s3d`
//! itself (CreateBucket, DeleteBucket).

use std::collections::BTreeSet;
use std::io::{self, Read};

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

/// Feature level that adds `[s3]` to the configuration (§18.4).
pub const S3_LEVEL: u32 = 6;
/// Default HTTP port of `tess-s3d`.
pub const DEFAULT_PORT: u16 = 6001;
/// Region reported to clients when none is set.
pub const DEFAULT_REGION: &str = "us-east-1";
/// Access keys an account may have at once (one replacing the other).
pub const MAX_KEYS: usize = 2;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Config {
    /// Monotonic S3 configuration revision, bumped by `ConfigCmd::S3` at
    /// feature level 15+ without advancing `cluster.epoch` or `view_epoch`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rev: u64,
    /// S3 nodes, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Domains of virtual-hosted-style requests (`bucket.<domain>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Region reported to clients; empty: `us-east-1`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    #[serde(default, rename = "account", skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<S3Account>,
    #[serde(default, rename = "bucket", skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<S3Bucket>,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            rev: 0,
            nodes: Vec::new(),
            port: DEFAULT_PORT,
            domains: Vec::new(),
            region: String::new(),
            accounts: Vec::new(),
            buckets: Vec::new(),
        }
    }
}

/// An S3 account (GPFS `mms3 account`): requests signed with one of its
/// keys run as its uid, gid and supplementary gids (§18a.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<u32>,
    /// Where buckets created through S3 go; empty: the account can't
    /// create buckets.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub new_buckets_path: String,
    #[serde(default, rename = "key", skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<S3Key>,
    /// The anonymous account (§18a.9): unsigned requests run as it; it has
    /// no keys. At most one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub anonymous: bool,
    /// Per-account CAS version for `ConfigCmd::S3` (feature level 15+).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Key {
    pub access: String,
    pub secret: String,
}

/// A bucket: a directory of a mounted file system, owned by an account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Bucket {
    pub name: String,
    pub account: String,
    /// Absolute path of the bucket's directory.
    pub path: String,
    /// S3 made the directory (CreateBucket): DeleteBucket removes it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created: bool,
    /// Bucket policy, JSON (§18a.9; checked by tess-s3d when set).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy: String,
    /// Versioning (§18a.11): empty (never enabled), `Enabled`, `Suspended`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub versioning: String,
    /// Lifecycle configuration, XML (§18a.12; checked by tess-s3d).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lifecycle: String,
    /// Per-bucket CAS version for `ConfigCmd::S3` (feature level 15+).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub version: u64,
}

/// Largest bucket policy (S3: 20 KiB) and lifecycle configuration.
pub const MAX_POLICY: usize = 20 << 10;
pub const MAX_LIFECYCLE: usize = 256 << 10;

fn invalid(s: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(s.into())
}

impl S3Config {
    /// Nothing configured: the document has no `[s3]`.
    pub fn is_unset(&self) -> bool {
        *self == Self::default()
    }

    pub fn region(&self) -> &str {
        if self.region.is_empty() {
            DEFAULT_REGION
        } else {
            &self.region
        }
    }

    pub fn account(&self, name: &str) -> Option<&S3Account> {
        self.accounts.iter().find(|a| a.name == name)
    }

    pub fn bucket(&self, name: &str) -> Option<&S3Bucket> {
        self.buckets.iter().find(|b| b.name == name)
    }

    /// The account and secret of access key `access`.
    pub fn key(&self, access: &str) -> Option<(&S3Account, &str)> {
        self.accounts.iter().find_map(|a| {
            a.keys
                .iter()
                .find(|k| k.access == access)
                .map(|k| (a, k.secret.as_str()))
        })
    }

    /// Check the section; `nodes` are the cluster's node names, `level`
    /// its committed feature level.
    pub fn validate(&self, nodes: &BTreeSet<&str>, level: u32) -> Result<(), ConfigError> {
        if self.is_unset() {
            return Ok(());
        }
        if level < S3_LEVEL {
            return Err(invalid(format!(
                "S3 needs feature level {S3_LEVEL} (tess upgrade commit)"
            )));
        }
        let mut seen = BTreeSet::new();
        for n in &self.nodes {
            if !nodes.contains(n.as_str()) || !seen.insert(n.as_str()) {
                return Err(invalid(format!("s3: unknown or repeated node {n:?}")));
            }
        }
        if self.port == 0 {
            return Err(invalid("s3: port 0"));
        }
        for d in &self.domains {
            if !valid_domain(d) {
                return Err(invalid(format!("s3: bad domain {d:?}")));
            }
        }
        if !self.region.is_empty() && !valid_region(&self.region) {
            return Err(invalid(format!("s3: bad region {:?}", self.region)));
        }
        let mut names = BTreeSet::new();
        let mut access = BTreeSet::new();
        for a in &self.accounts {
            if !valid_account_name(&a.name) || !names.insert(a.name.as_str()) {
                return Err(invalid(format!(
                    "s3: bad or repeated account name {:?}",
                    a.name
                )));
            }
            if a.uid == 0 {
                return Err(invalid(format!("s3 account {}: uid 0", a.name)));
            }
            if !a.new_buckets_path.is_empty() && !valid_path(&a.new_buckets_path) {
                return Err(invalid(format!(
                    "s3 account {}: new_buckets_path must be an absolute path without . or .. ",
                    a.name
                )));
            }
            if a.anonymous {
                if !a.keys.is_empty() {
                    return Err(invalid(format!(
                        "s3 account {}: the anonymous account has no keys",
                        a.name
                    )));
                }
                if self.accounts.iter().filter(|x| x.anonymous).count() > 1 {
                    return Err(invalid("s3: at most one anonymous account"));
                }
            } else if a.keys.is_empty() || a.keys.len() > MAX_KEYS {
                return Err(invalid(format!(
                    "s3 account {}: 1 to {MAX_KEYS} keys",
                    a.name
                )));
            }
            for k in &a.keys {
                if !valid_access_key(&k.access) || !valid_secret(&k.secret) {
                    return Err(invalid(format!("s3 account {}: malformed key", a.name)));
                }
                if !access.insert(k.access.as_str()) {
                    return Err(invalid(format!("s3: access key {} repeated", k.access)));
                }
            }
        }
        let mut bnames = BTreeSet::new();
        for (i, b) in self.buckets.iter().enumerate() {
            if !valid_bucket_name(&b.name) || !bnames.insert(b.name.as_str()) {
                return Err(invalid(format!(
                    "s3: bad or repeated bucket name {:?}",
                    b.name
                )));
            }
            if !names.contains(b.account.as_str()) {
                return Err(invalid(format!(
                    "s3 bucket {}: no account {}",
                    b.name, b.account
                )));
            }
            if b.policy.len() > MAX_POLICY || b.lifecycle.len() > MAX_LIFECYCLE {
                return Err(invalid(format!(
                    "s3 bucket {}: policy or lifecycle configuration too large",
                    b.name
                )));
            }
            if !matches!(b.versioning.as_str(), "" | "Enabled" | "Suspended") {
                return Err(invalid(format!(
                    "s3 bucket {}: versioning is Enabled or Suspended",
                    b.name
                )));
            }
            if !valid_path(&b.path) || b.path == "/" {
                return Err(invalid(format!(
                    "s3 bucket {}: path must be an absolute directory path without . or ..",
                    b.name
                )));
            }
            for o in self.buckets.iter().skip(i + 1) {
                if nested(&b.path, &o.path) || nested(&o.path, &b.path) {
                    return Err(invalid(format!(
                        "s3 buckets {} and {}: one's directory is inside the other's",
                        b.name, o.name
                    )));
                }
            }
        }
        Ok(())
    }
}

/// `inner` is `outer` or below it.
fn nested(outer: &str, inner: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// An absolute path in normal form: no empty, `.` or `..` component,
/// no trailing `/` (but `/` itself).
pub fn valid_path(p: &str) -> bool {
    if p == "/" {
        return true;
    }
    match p.strip_prefix('/') {
        Some(rest) => {
            p.len() <= 4096
                && !p.contains('\0')
                && rest
                    .split('/')
                    .all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= 255)
        }
        None => false,
    }
}

/// S3 bucket naming rules: 3 to 63 lowercase letters, digits, hyphens
/// and dots, starting and ending with a letter or digit, no `..`, not an
/// IPv4 address, not `xn--` or `-s3alias` (reserved by S3).
pub fn valid_bucket_name(n: &str) -> bool {
    let b = n.as_bytes();
    let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    (3..=63).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'.')
        && edge(b.first())
        && edge(b.last())
        && !n.contains("..")
        && !n.contains(".-")
        && !n.contains("-.")
        && n.parse::<std::net::Ipv4Addr>().is_err()
        && !n.starts_with("xn--")
        && !n.starts_with("sthree-")
        && !n.ends_with("-s3alias")
        && !n.ends_with("--ol-s3")
}

/// Account names: 1 to 64 letters, digits, `_`, `.`, `@`, `-`.
pub fn valid_account_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'@' | b'-'))
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

fn valid_region(r: &str) -> bool {
    r.len() <= 32
        && r.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Access key ids: 16 to 128 uppercase letters and digits.
pub fn valid_access_key(k: &str) -> bool {
    (16..=128).contains(&k.len())
        && k.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Secret keys: 40 base64 characters.
pub fn valid_secret(k: &str) -> bool {
    k.len() == 40
        && k.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

const ACCESS_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const SECRET_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn random_text(len: usize, alphabet: &[u8]) -> io::Result<String> {
    let mut out = String::with_capacity(len);
    let mut f = std::fs::File::open("/dev/urandom")?;
    // Rejection sampling keeps the characters uniform.
    let limit = 256 - 256 % alphabet.len();
    let mut buf = [0u8; 64];
    while out.len() < len {
        f.read_exact(&mut buf)?;
        for b in buf {
            if (b as usize) < limit
                && out.len() < len
                && let Some(c) = alphabet.get(b as usize % alphabet.len())
            {
                out.push(*c as char);
            }
        }
    }
    Ok(out)
}

/// A new key: a 20-character access key id and a 40-character secret.
pub fn generate_key() -> io::Result<S3Key> {
    Ok(S3Key {
        access: random_text(20, ACCESS_CHARS)?,
        secret: random_text(40, SECRET_CHARS)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn account(name: &str) -> S3Account {
        S3Account {
            name: name.into(),
            uid: 1000,
            gid: 1000,
            groups: vec![],
            new_buckets_path: "/mnt/fs1/s3".into(),
            keys: vec![generate_key().unwrap()],
            ..Default::default()
        }
    }

    #[test]
    fn bucket_names_follow_s3() {
        for ok in ["abc", "my-bucket.2", "a1b", "x".repeat(63).as_str()] {
            assert!(valid_bucket_name(ok), "{ok}");
        }
        for bad in [
            "ab",
            "Abc",
            "a_b",
            "-ab",
            "ab-",
            "a..b",
            "a.-b",
            "192.168.1.1",
            "xn--abc",
            "abc-s3alias",
            "x".repeat(64).as_str(),
        ] {
            assert!(!valid_bucket_name(bad), "{bad}");
        }
    }

    #[test]
    fn paths_are_normal_absolute_paths() {
        assert!(valid_path("/mnt/fs1/b"));
        for bad in ["mnt", "/mnt/", "/mnt//b", "/mnt/./b", "/mnt/../b", ""] {
            assert!(!valid_path(bad), "{bad}");
        }
        assert!(nested("/a/b", "/a/b/c"));
        assert!(nested("/a/b", "/a/b"));
        assert!(!nested("/a/b", "/a/bc"));
    }

    #[test]
    fn keys_are_random_and_well_formed() {
        let a = generate_key().unwrap();
        let b = generate_key().unwrap();
        assert!(valid_access_key(&a.access) && valid_secret(&a.secret));
        assert_ne!(a, b);
    }

    #[test]
    fn validation() {
        let nodes: BTreeSet<&str> = ["n1", "n2"].into();
        let mut c = S3Config {
            nodes: vec!["n1".into()],
            accounts: vec![account("alice"), account("bob")],
            buckets: vec![S3Bucket {
                name: "photos".into(),
                account: "alice".into(),
                path: "/mnt/fs1/photos".into(),
                created: false,
                ..Default::default()
            }],
            ..S3Config::default()
        };
        c.validate(&nodes, S3_LEVEL).unwrap();
        assert!(c.validate(&nodes, S3_LEVEL - 1).is_err(), "level gate");
        assert!(S3Config::default().validate(&nodes, 1).is_ok());

        let mut d = c.clone();
        d.nodes.push("n3".into());
        assert!(d.validate(&nodes, S3_LEVEL).is_err(), "unknown node");
        let mut d = c.clone();
        d.accounts[0].uid = 0;
        assert!(d.validate(&nodes, S3_LEVEL).is_err(), "root account");
        let mut d = c.clone();
        let k = d.accounts[0].keys[0].clone();
        d.accounts[1].keys.push(k);
        assert!(d.validate(&nodes, S3_LEVEL).is_err(), "shared access key");
        let mut d = c.clone();
        d.buckets.push(S3Bucket {
            name: "inner".into(),
            account: "bob".into(),
            path: "/mnt/fs1/photos/x".into(),
            created: false,
            ..Default::default()
        });
        assert!(d.validate(&nodes, S3_LEVEL).is_err(), "nested buckets");
        c.buckets[0].account = "carol".into();
        assert!(c.validate(&nodes, S3_LEVEL).is_err(), "unknown owner");
    }
}
