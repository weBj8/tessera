//! `tess`: Tessera administration CLI (§19.1).
//!
//! Cluster commands edit the cluster configuration file (§12.2, TOML);
//! node commands talk to the local kernel module over generic netlink;
//! `nsd create` labels a local disk; `fs create` formats through the local
//! module.

use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod disk;
use tess_proto::ctl::{Mkfs, MkfsDisk as CtlMkfsDisk, PeerState};
use tesserad::config::{self, ClusterConfig, FsConfig, NsdConfig, hex};
use tesserad::genl::Module;

#[derive(Parser)]
#[command(name = "tess", version, about = "Tessera administration")]
struct Cli {
    /// Cluster configuration file.
    #[arg(long, global = true, default_value = config::DEFAULT_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cluster-wide configuration.
    #[command(subcommand)]
    Cluster(ClusterCmd),
    /// Cluster members.
    #[command(subcommand)]
    Node(NodeCmd),
    /// Network shared disks.
    #[command(subcommand)]
    Nsd(NsdCmd),
    /// File systems.
    #[command(subcommand)]
    Fs(FsCmd),
}

#[derive(Subcommand)]
enum NsdCmd {
    /// Label a disk attached to this node and add it to the cluster.
    Create {
        /// NSD name.
        name: String,
        /// Block device on this node.
        #[arg(long)]
        device: PathBuf,
        /// Failure group (default: this node's id).
        #[arg(long)]
        fg: Option<u32>,
        /// Overwrite an existing label.
        #[arg(long)]
        force: bool,
    },
    /// List NSDs.
    List,
}

#[derive(Subcommand)]
enum FsCmd {
    /// Create a file system over NSDs (in disk index order). The local
    /// kernel module formats it.
    Create {
        name: String,
        #[arg(long = "nsd", required = true)]
        nsds: Vec<String>,
        /// Log slots (at least the number of nodes that will mount).
        #[arg(long, default_value_t = 8)]
        slots: u32,
        /// Journal size per log slot in MiB.
        #[arg(long, default_value_t = 16)]
        journal_mib: u64,
        /// Node running the token server (default: the lowest node id).
        #[arg(long)]
        token_server: Option<String>,
    },
    /// List file systems.
    List,
    /// Mount a file system on this node.
    Mount { name: String, dir: PathBuf },
}

#[derive(Subcommand)]
enum ClusterCmd {
    /// Create a new cluster configuration with a fresh cluster id.
    Create {
        name: String,
        /// Overwrite an existing configuration.
        #[arg(long)]
        force: bool,
    },
    /// Print the configuration.
    Show,
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Add a node to the cluster.
    Add {
        /// Host name of the node.
        name: String,
        /// Data network address, `ip[:port]` (default port 1191).
        #[arg(long, value_parser = parse_ep)]
        data: SocketAddrV4,
        /// Node id (default: smallest unused).
        #[arg(long)]
        id: Option<u32>,
    },
    /// Remove a node from the cluster.
    Remove { id: u32 },
    /// List configured nodes.
    List,
    /// Show the local module's membership view and peer connections.
    Status,
}

fn parse_ep(s: &str) -> Result<SocketAddrV4, String> {
    config::parse_endpoint(s).map_err(|e| e.to_string())
}

fn hostname() -> std::io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn random_id() -> Result<[u8; 16], std::io::Error> {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

type Res = Result<(), Box<dyn std::error::Error>>;

fn run(cli: Cli) -> Res {
    let path = &cli.config;
    match cli.cmd {
        Cmd::Cluster(ClusterCmd::Create { name, force }) => {
            if path.exists() && !force {
                return Err(format!("{} exists (use --force)", path.display()).into());
            }
            let c = ClusterConfig::new(&name, random_id()?);
            c.store(path)?;
            println!("created cluster {name} id {}", c.cluster.id);
        }
        Cmd::Cluster(ClusterCmd::Show) => {
            print!("{}", ClusterConfig::load(path)?.to_toml()?);
        }
        Cmd::Node(NodeCmd::Add { name, data, id }) => {
            let mut c = ClusterConfig::load(path)?;
            let id = c.add_node(id, &name, data)?;
            c.store(path)?;
            println!("added node {id} {name} {data}, epoch {}", c.cluster.epoch);
        }
        Cmd::Node(NodeCmd::Remove { id }) => {
            let mut c = ClusterConfig::load(path)?;
            c.remove_node(id)?;
            c.store(path)?;
            println!("removed node {id}, epoch {}", c.cluster.epoch);
        }
        Cmd::Node(NodeCmd::List) => {
            let c = ClusterConfig::load(path)?;
            println!("{:>4}  {:<20} DATA", "ID", "NAME");
            for n in &c.nodes {
                println!("{:>4}  {:<20} {}", n.id, n.name, n.data);
            }
        }
        Cmd::Nsd(NsdCmd::Create {
            name,
            device,
            fg,
            force,
        }) => {
            let mut c = ClusterConfig::load(path)?;
            let host = hostname()?;
            let me = c
                .node_by_name(&host)
                .ok_or_else(|| format!("this host ({host}) is not a cluster node"))?
                .id;
            let id = random_id()?;
            disk::label(&device, c.cluster_id()?, id, force)?;
            c.add_nsd(NsdConfig {
                name: name.clone(),
                id: hex(&id),
                server: host,
                device: device.display().to_string(),
                fg: fg.unwrap_or(me),
            })?;
            c.store(path)?;
            println!("created NSD {name} id {} on {}", hex(&id), device.display());
        }
        Cmd::Nsd(NsdCmd::List) => {
            let c = ClusterConfig::load(path)?;
            println!("{:<12} {:<20} {:>3}  {:<32} DEVICE", "NAME", "SERVER", "FG", "ID");
            for d in &c.nsds {
                println!("{:<12} {:<20} {:>3}  {:<32} {}", d.name, d.server, d.fg, d.id, d.device);
            }
        }
        Cmd::Fs(FsCmd::Create {
            name,
            nsds,
            slots,
            journal_mib,
            token_server,
        }) => {
            let mut c = ClusterConfig::load(path)?;
            let ts = match token_server {
                Some(t) => t,
                None => c.nodes.first().map(|n| n.name.clone()).ok_or("the cluster has no nodes")?,
            };
            let f = FsConfig {
                name: name.clone(),
                id: hex(&random_id()?),
                log_slots: slots,
                token_server: ts,
                disks: nsds.clone(),
            };
            // Validate before touching any disk. The local module reaches
            // remote disks through their servers, which must already
            // serve them (tesserad pushes SET_NSDS).
            let mut next = c.clone();
            next.add_fs(f.clone())?;
            let me = next
                .node_by_name(&hostname()?)
                .ok_or("this host is not a cluster node")?
                .id;
            let prep = next.mount_prepare(&f, me)?;
            let mut disks = Vec::new();
            for (d, n) in prep.disks.iter().zip(&nsds) {
                disks.push(CtlMkfsDisk {
                    disk: d.clone(),
                    fg: c.nsd(n)?.fg,
                });
            }
            let req = Mkfs {
                fs_name: prep.fs_name.clone(),
                fs_id: prep.fs_id,
                local: me,
                cluster_id: c.cluster_id()?,
                hash_salt: random_id()?,
                log_slots: slots,
                journal_bytes: journal_mib << 20,
                now_ns: now_ns(),
                disks,
            };
            Module::open()?.mkfs(&req)?;
            c = next;
            c.store(path)?;
            println!("created file system {name} id {} on {} disks", f.id, nsds.len());
        }
        Cmd::Fs(FsCmd::List) => {
            let c = ClusterConfig::load(path)?;
            println!("{:<16} {:<32} {:>5}  {:<12} DISKS", "NAME", "ID", "SLOTS", "TOKENS");
            for f in &c.filesystems {
                println!(
                    "{:<16} {:<32} {:>5}  {:<12} {}",
                    f.name,
                    f.id,
                    f.log_slots,
                    f.token_server,
                    f.disks.join(",")
                );
            }
        }
        Cmd::Fs(FsCmd::Mount { name, dir }) => {
            let c = ClusterConfig::load(path)?;
            let f = c
                .filesystems
                .iter()
                .find(|f| f.name == name)
                .ok_or_else(|| format!("no file system {name}"))?;
            let me = c
                .node_by_name(&hostname()?)
                .ok_or("this host is not a cluster node")?
                .id;
            // tesserad keeps this current too; pushing it here makes the
            // mount independent of the daemon's polling interval.
            Module::open()?.mount_prepare(&c.mount_prepare(f, me)?)?;
            std::fs::create_dir_all(&dir)?;
            let st = std::process::Command::new("mount")
                .args(["-t", "tessera", &name])
                .arg(&dir)
                .status()?;
            if !st.success() {
                return Err(format!("mount failed: {st}").into());
            }
            println!("mounted {name} on {}", dir.display());
        }
        Cmd::Node(NodeCmd::Status) => {
            let st = Module::open()?.status()?;
            println!(
                "node {} epoch {} boot {}",
                st.local,
                st.epoch,
                hex(&st.boot_id)
            );
            println!(
                "{:>4}  {:<10} {:>5}  {:>10}  BOOT",
                "PEER", "STATE", "PROTO", "RTT(us)"
            );
            for p in &st.peers {
                let state = match p.state {
                    PeerState::Down => "down",
                    PeerState::Connecting => "connecting",
                    PeerState::Up => "up",
                };
                println!(
                    "{:>4}  {:<10} {:>5}  {:>10}  {}",
                    p.node,
                    state,
                    p.proto,
                    p.rtt_ns / 1000,
                    hex(&p.boot_id)
                );
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tess: {e}");
            ExitCode::FAILURE
        }
    }
}
