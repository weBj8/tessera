//! `tess s3`: the S3 gateway's nodes, settings, accounts and buckets
//! (§18a; GPFS `mms3`, `mmces`).

use std::error::Error;
use std::path::Path;

use clap::Subcommand;
use tesserad::api::Client;
use tesserad::s3::{self, S3Account, S3Bucket};

type Res = Result<(), Box<dyn Error>>;

#[derive(Subcommand)]
pub enum S3Cmd {
    /// S3 nodes, settings, accounts and buckets.
    Show,
    /// Change the gateway's settings.
    Set {
        /// HTTP port of tess-s3d on every S3 node.
        #[arg(long)]
        port: Option<u16>,
        /// Domain of virtual-hosted-style requests (`bucket.DOMAIN`); repeat
        /// for several. Replaces the list.
        #[arg(long = "domain")]
        domains: Vec<String>,
        /// Remove every domain.
        #[arg(long, conflicts_with = "domains")]
        no_domains: bool,
        /// Region reported to clients.
        #[arg(long)]
        region: Option<String>,
    },
    /// S3 nodes (GPFS `mmchnode --ces-enable`).
    #[command(subcommand)]
    Node(NodeCmd),
    /// S3 accounts (GPFS `mms3 account`).
    #[command(subcommand)]
    Account(AccountCmd),
    /// S3 buckets (GPFS `mms3 bucket`).
    #[command(subcommand)]
    Bucket(BucketCmd),
}

#[derive(Subcommand)]
pub enum NodeCmd {
    /// Serve S3 on these nodes (each runs tess-s3d).
    Add {
        names: Vec<String>,
    },
    /// Stop serving S3 on these nodes.
    Remove {
        names: Vec<String>,
    },
    List,
}

#[derive(Subcommand)]
pub enum AccountCmd {
    /// Create an account and print its keys (shown this once).
    Create {
        name: String,
        /// User the account's requests run as.
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        gid: u32,
        /// Supplementary groups, comma-separated.
        #[arg(long, value_delimiter = ',')]
        groups: Vec<u32>,
        /// Directory where buckets created through S3 go (none: the
        /// account can't create buckets).
        #[arg(long)]
        new_buckets_path: Option<String>,
        /// The anonymous account: unsigned requests run as it, and reach
        /// only buckets whose policy allows "*" (no keys; at most one).
        #[arg(long)]
        anonymous: bool,
    },
    /// Accounts, with their access key ids.
    List,
    /// Change an account.
    Update {
        name: String,
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        gid: Option<u32>,
        /// Replace the supplementary groups, comma-separated.
        #[arg(long, value_delimiter = ',')]
        groups: Option<Vec<u32>>,
        #[arg(long, conflicts_with = "no_new_buckets_path")]
        new_buckets_path: Option<String>,
        /// The account can no longer create buckets.
        #[arg(long)]
        no_new_buckets_path: bool,
        /// Add a key (at most two; print it).
        #[arg(long)]
        add_key: bool,
        /// Remove the key with this access key id.
        #[arg(long)]
        remove_key: Option<String>,
    },
    /// Delete an account that owns no bucket.
    Delete { name: String },
}

#[derive(Subcommand)]
pub enum BucketCmd {
    /// Make an existing directory a bucket of an account (GPFS `mms3
    /// bucket create --filesystemPath`).
    Create {
        name: String,
        #[arg(long)]
        account: String,
        /// Absolute path of the directory, on a Tessera file system.
        #[arg(long)]
        path: String,
    },
    List {
        #[arg(long)]
        account: Option<String>,
    },
    /// Remove a bucket from the configuration; its directory and files
    /// stay.
    Delete { name: String },
}

fn print_keys(which: &[&s3::S3Key]) {
    for k in which {
        println!("access key: {}", k.access);
        println!("secret key: {}", k.secret);
    }
    if !which.is_empty() {
        println!(
            "(the secret key is not shown again; tess s3 account list shows access key ids only)"
        );
    }
}

pub fn run(api: &Client, cmd: S3Cmd) -> Res {
    match cmd {
        S3Cmd::Show => {
            let c = api.require()?;
            let s = &c.s3;
            println!("level {} (S3 needs {})", c.cluster.level, s3::S3_LEVEL);
            println!("nodes:   {}", s.nodes.join(" "));
            println!("port:    {}", s.port);
            println!("domains: {}", s.domains.join(" "));
            println!("region:  {}", s.region());
            println!("accounts {}, buckets {}", s.accounts.len(), s.buckets.len());
        }
        S3Cmd::Set {
            port,
            domains,
            no_domains,
            region,
        } => {
            let (_, c) = api.update(|c| {
                if let Some(p) = port {
                    c.s3.port = p;
                }
                if no_domains {
                    c.s3.domains.clear();
                } else if !domains.is_empty() {
                    c.s3.domains = domains.iter().map(|d| d.to_ascii_lowercase()).collect();
                }
                if let Some(r) = &region {
                    c.s3.region = r.clone();
                }
                Ok(())
            })?;
            println!("S3 settings changed, epoch {}", c.cluster.epoch);
        }
        S3Cmd::Node(NodeCmd::Add { names }) => {
            let (_, c) = api.update(|c| {
                for n in &names {
                    if c.node_by_name(n).is_none() {
                        return Err(format!("no node {n}").into());
                    }
                    if !c.s3.nodes.contains(n) {
                        c.s3.nodes.push(n.clone());
                    }
                }
                Ok(())
            })?;
            println!(
                "S3 nodes: {} (epoch {}); tess-s3d serves on port {} there",
                c.s3.nodes.join(" "),
                c.cluster.epoch,
                c.s3.port
            );
        }
        S3Cmd::Node(NodeCmd::Remove { names }) => {
            let (_, c) = api.update(|c| {
                c.s3.nodes.retain(|n| !names.contains(n));
                Ok(())
            })?;
            println!(
                "S3 nodes: {} (epoch {})",
                c.s3.nodes.join(" "),
                c.cluster.epoch
            );
        }
        S3Cmd::Node(NodeCmd::List) => {
            for n in api.require()?.s3.nodes {
                println!("{n}");
            }
        }
        S3Cmd::Account(AccountCmd::Create {
            name,
            uid,
            gid,
            groups,
            new_buckets_path,
            anonymous,
        }) => {
            let key = s3::generate_key()?;
            let k = key.clone();
            let (a, _) = api.update(|c| {
                if c.s3.account(&name).is_some() {
                    return Err(format!("account {name} exists").into());
                }
                let a = S3Account {
                    name: name.clone(),
                    uid,
                    gid,
                    groups: groups.clone(),
                    new_buckets_path: new_buckets_path.clone().unwrap_or_default(),
                    keys: if anonymous {
                        Vec::new()
                    } else {
                        vec![k.clone()]
                    },
                    anonymous,
                };
                c.s3.accounts.push(a.clone());
                Ok(a)
            })?;
            println!(
                "created {}S3 account {} (uid {}, gid {})",
                if anonymous { "the anonymous " } else { "" },
                a.name,
                a.uid,
                a.gid
            );
            if !anonymous {
                print_keys(&[&key]);
            }
        }
        S3Cmd::Account(AccountCmd::List) => {
            let c = api.require()?;
            println!(
                "{:<20} {:>7} {:>7} {:<16} {:<24} NEW BUCKETS PATH",
                "NAME", "UID", "GID", "GROUPS", "ACCESS KEYS"
            );
            for a in &c.s3.accounts {
                let groups: Vec<String> = a.groups.iter().map(u32::to_string).collect();
                let keys: Vec<&str> = if a.anonymous {
                    vec!["(anonymous)"]
                } else {
                    a.keys.iter().map(|k| k.access.as_str()).collect()
                };
                println!(
                    "{:<20} {:>7} {:>7} {:<16} {:<24} {}",
                    a.name,
                    a.uid,
                    a.gid,
                    groups.join(","),
                    keys.join(","),
                    a.new_buckets_path
                );
            }
        }
        S3Cmd::Account(AccountCmd::Update {
            name,
            uid,
            gid,
            groups,
            new_buckets_path,
            no_new_buckets_path,
            add_key,
            remove_key,
        }) => {
            let new_key = if add_key {
                Some(s3::generate_key()?)
            } else {
                None
            };
            let (a, _) = api.update(|c| {
                let a =
                    c.s3.accounts
                        .iter_mut()
                        .find(|a| a.name == name)
                        .ok_or_else(|| format!("no account {name}"))?;
                if let Some(u) = uid {
                    a.uid = u;
                }
                if let Some(g) = gid {
                    a.gid = g;
                }
                if let Some(g) = &groups {
                    a.groups = g.clone();
                }
                if let Some(p) = &new_buckets_path {
                    a.new_buckets_path = p.clone();
                }
                if no_new_buckets_path {
                    a.new_buckets_path.clear();
                }
                if let Some(ak) = &remove_key {
                    let before = a.keys.len();
                    a.keys.retain(|k| k.access != *ak);
                    if a.keys.len() == before {
                        return Err(format!("account {name} has no key {ak}").into());
                    }
                }
                if let Some(k) = &new_key {
                    a.keys.push(k.clone());
                }
                Ok(a.clone())
            })?;
            println!("updated S3 account {}", a.name);
            if let Some(k) = &new_key {
                print_keys(&[k]);
            }
        }
        S3Cmd::Account(AccountCmd::Delete { name }) => {
            api.update(|c| {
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
            println!("deleted S3 account {name}");
        }
        S3Cmd::Bucket(BucketCmd::Create {
            name,
            account,
            path,
        }) => {
            if !s3::valid_bucket_name(&name) {
                return Err(format!(
                    "bad bucket name {name:?}: 3 to 63 lowercase letters, digits, '-' and '.'"
                )
                .into());
            }
            let p = Path::new(&path);
            if !p.is_dir() {
                return Err(format!(
                    "{path} is not a directory on this node (create it, on a mounted Tessera file system, first)"
                )
                .into());
            }
            api.update(|c| {
                if c.s3.bucket(&name).is_some() {
                    return Err(format!("bucket {name} exists").into());
                }
                c.s3.buckets.push(S3Bucket {
                    name: name.clone(),
                    account: account.clone(),
                    path: path.clone(),
                    created: false,
                    ..Default::default()
                });
                Ok(())
            })?;
            println!("created bucket {name} of account {account} at {path}");
        }
        S3Cmd::Bucket(BucketCmd::List { account }) => {
            let c = api.require()?;
            println!("{:<32} {:<20} PATH", "NAME", "ACCOUNT");
            for b in
                c.s3.buckets
                    .iter()
                    .filter(|b| account.as_ref().is_none_or(|a| *a == b.account))
            {
                println!("{:<32} {:<20} {}", b.name, b.account, b.path);
            }
        }
        S3Cmd::Bucket(BucketCmd::Delete { name }) => {
            api.update(|c| {
                let before = c.s3.buckets.len();
                c.s3.buckets.retain(|b| b.name != name);
                if c.s3.buckets.len() == before {
                    return Err(format!("no bucket {name}").into());
                }
                Ok(())
            })?;
            println!("deleted bucket {name} (its directory and files stay)");
        }
    }
    Ok(())
}
