//! `tesserad`: the per-node daemon (§12).
//!
//! It runs this node's member of the config store (Raft over the quorum
//! nodes, `tesserad::daemon`), serves `tess` on a local socket, and keeps
//! the kernel module's membership view, served disks (`SET_NSDS`) and
//! mount requests (`MOUNT_PREPARE`) equal to the committed configuration.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use tesserad::daemon::{Opts, run};
use tesserad::{config, proto, store};

#[derive(Parser)]
#[command(version, about = "Tessera node daemon")]
struct Args {
    /// Durable state (identity, Raft log and snapshots).
    #[arg(long, default_value = store::DEFAULT_DIR)]
    state_dir: PathBuf,
    /// Local API socket for `tess`.
    #[arg(long, default_value = proto::API_SOCKET)]
    socket: PathBuf,
    /// Export the committed configuration here (read-only copy).
    #[arg(long, default_value = config::DEFAULT_PATH)]
    export: PathBuf,
    /// This node's name (default: host name).
    #[arg(long)]
    node: Option<String>,
    /// Admin (config store) TCP port.
    #[arg(long, default_value_t = proto::ADMIN_PORT)]
    admin_port: u16,
    /// Raft tick in milliseconds (election timeout is 10–20 ticks).
    #[arg(long, default_value_t = 100)]
    tick_ms: u64,
    /// Do not drive the kernel module (config store only).
    #[arg(long)]
    no_module: bool,
    /// Prometheus metrics port (0: off).
    #[arg(long, default_value_t = tesserad::metrics::DEFAULT_PORT)]
    metrics_port: u16,
    /// Address the metrics endpoint listens on.
    #[arg(long, default_value = "0.0.0.0")]
    metrics_addr: std::net::Ipv4Addr,
    /// File whose first line is a bearer token scrapes must send
    /// (`Authorization: Bearer TOKEN`); without it anyone may scrape.
    #[arg(long)]
    metrics_token_file: Option<PathBuf>,
}

fn hostname() -> std::io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

fn main() -> ExitCode {
    let a = Args::parse();
    let name = match a.node.clone().map_or_else(hostname, Ok) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("tesserad: cannot determine host name: {e}");
            return ExitCode::FAILURE;
        }
    };
    let metrics_access = match &a.metrics_token_file {
        None => tesserad::metrics::Access::default(),
        Some(p) => match tesserad::metrics::Access::from_file(p) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("tesserad: metrics token: {e}");
                return ExitCode::FAILURE;
            }
        },
    };
    let o = Opts {
        state_dir: a.state_dir,
        socket: a.socket,
        export: Some(a.export),
        name,
        admin_port: a.admin_port,
        tick: Duration::from_millis(a.tick_ms.max(10)),
        module: !a.no_module,
        metrics_port: a.metrics_port,
        metrics_addr: a.metrics_addr,
        metrics_access,
    };
    match run(o) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tesserad: {e}");
            ExitCode::FAILURE
        }
    }
}
