//! `tess`: Tessera administration CLI (§19.1).
//!
//! Cluster commands edit the cluster configuration file (§12.2, TOML);
//! node commands talk to the local kernel module over generic netlink.

use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tess_proto::ctl::PeerState;
use tesserad::config::{self, ClusterConfig, hex};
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
