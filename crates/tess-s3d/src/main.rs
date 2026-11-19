//! `tess-s3d`: the S3 gateway of an S3 node (§18a).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "tess-s3d",
    version,
    about = "S3 gateway of a Tessera node (§18a)"
)]
struct Args {
    /// The node's copy of the cluster configuration.
    #[arg(long, default_value = tesserad::config::DEFAULT_PATH)]
    config: PathBuf,
    /// This node's name in the configuration (default: the host name).
    #[arg(long)]
    node: Option<String>,
    /// Address to serve S3 on (the port is the configuration's `s3.port`).
    #[arg(long, default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
    addr: IpAddr,
    /// Serve on this port instead of the configuration's.
    #[arg(long)]
    port: Option<u16>,
    /// Address of the Prometheus endpoint.
    #[arg(long, default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
    metrics_addr: IpAddr,
    /// Port of the Prometheus endpoint (0: none).
    #[arg(long, default_value_t = 9274)]
    metrics_port: u16,
    /// `tesserad`'s API socket.
    #[arg(long, default_value = tesserad::proto::API_SOCKET)]
    api_socket: PathBuf,
    /// Serve buckets on any file system, not only Tessera (testing).
    #[arg(long, hide = true)]
    any_fs: bool,
    /// Seconds between applications of lifecycle rules.
    #[arg(long, default_value_t = 3600)]
    lifecycle_interval: u64,
    /// Seconds in a lifecycle rule's day (shorter for tests).
    #[arg(long, default_value_t = 86_400)]
    lifecycle_day: i64,
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

fn main() {
    let a = Args::parse();
    let o = tess_s3d::Options {
        config: a.config,
        node: a.node.unwrap_or_else(hostname),
        addr: a.addr,
        port: a.port,
        metrics_addr: a.metrics_addr,
        metrics_port: a.metrics_port,
        api_socket: a.api_socket,
        any_fs: a.any_fs,
        lifecycle_interval: std::time::Duration::from_secs(a.lifecycle_interval.max(1)),
        lifecycle_day: a.lifecycle_day.max(1),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(256)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tess-s3d: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(tess_s3d::run(o, Arc::default())) {
        eprintln!("tess-s3d: {e}");
        std::process::exit(1);
    }
}
