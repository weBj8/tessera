//! `tesserad`: the per-node daemon (§12).
//!
//! It owns the node's view of the cluster configuration and keeps the
//! kernel module's membership view, served disks (`SET_NSDS`) and mount
//! requests (`MOUNT_PREPARE`)
//! current: on start, whenever the configuration file changes, and
//! whenever the module reports another epoch (for example after it was
//! reloaded). It polls both every `--interval` seconds.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tesserad::config::{self, ClusterConfig};
use tesserad::genl::Module;

#[derive(Parser)]
#[command(version, about = "Tessera node daemon")]
struct Args {
    /// Cluster configuration file.
    #[arg(long, default_value = config::DEFAULT_PATH)]
    config: PathBuf,
    /// This node's name in the configuration (default: host name).
    #[arg(long)]
    node: Option<String>,
    /// Seconds between configuration and module checks.
    #[arg(long, default_value_t = 1)]
    interval: u64,
}

fn hostname() -> std::io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

/// Push the view if the module's differs from the configuration.
fn sync(args: &Args, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ClusterConfig::load(&args.config)?;
    let me = cfg
        .node_by_name(name)
        .ok_or_else(|| format!("node {name:?} is not in {}", args.config.display()))?;
    let module = Module::open()?;
    let st = module.status()?;
    if st.epoch != cfg.cluster.epoch || st.local != me.id {
        // Mount requests first: they carry no epoch, so the module's epoch
        // only advances once everything of this configuration is in.
        module.set_nsds(&cfg.served_nsds(me.id)?)?;
        for f in &cfg.filesystems {
            module.mount_prepare(&cfg.mount_prepare(f, me.id)?)?;
        }
        module.set_membership(&cfg.membership(me.id)?)?;
        eprintln!(
            "tesserad: installed membership epoch {} ({} nodes, {} file systems) as node {}",
            cfg.cluster.epoch,
            cfg.nodes.len(),
            cfg.filesystems.len(),
            me.id
        );
    }
    Ok(())
}

fn main() {
    let args = Args::parse();
    let name = match args.node.clone().map_or_else(hostname, Ok) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("tesserad: cannot determine host name: {e}");
            std::process::exit(1);
        }
    };
    let mut last_err = String::new();
    loop {
        // Idempotent: one STATS_GET, and SET_MEMBERSHIP only when behind.
        match sync(&args, &name) {
            Ok(_) => last_err.clear(),
            Err(e) => {
                let e = e.to_string();
                if e != last_err {
                    eprintln!("tesserad: {e}");
                    last_err = e;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(args.interval.max(1)));
    }
}
