//! `tess-s3d`, the S3 gateway (§18a): serves S3 over HTTP on the nodes
//! the configuration names S3 nodes, with buckets that are directories
//! and objects that are files of the node's mounted file systems.

pub mod body;
pub mod conf;
pub mod config_ops;
pub mod fsops;
pub mod ident;
pub mod lc;
pub mod metrics;
pub mod ops;
pub mod server;
pub mod versions;
pub mod vlist;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::conf::Shared;
use crate::server::State;

pub struct Options {
    /// The node's copy of the cluster configuration.
    pub config: PathBuf,
    /// This node's name (as in the configuration).
    pub node: String,
    pub addr: IpAddr,
    /// Port instead of the configuration's (tests).
    pub port: Option<u16>,
    pub metrics_addr: IpAddr,
    /// 0: no metrics endpoint.
    pub metrics_port: u16,
    pub api_socket: PathBuf,
    /// Serve buckets on any file system (tests).
    pub any_fs: bool,
    /// How often lifecycle rules are applied, and the length of their day
    /// (shorter in tests).
    pub lifecycle_interval: Duration,
    pub lifecycle_day: i64,
}

/// Accept connections on `l` until the task is aborted.
async fn serve(l: TcpListener, st: Arc<State>) {
    loop {
        let (sock, peer) = match l.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("tess-s3d: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = sock.set_nodelay(true);
        let st = st.clone();
        tokio::spawn(async move {
            let ip = Some(peer.ip().to_canonical());
            let svc = service_fn(move |req| server::handle(st.clone(), req, ip));
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(60))
                .keep_alive(true)
                .serve_connection(TokioIo::new(sock), svc)
                .await;
        });
    }
}

async fn serve_metrics(l: TcpListener, m: Arc<metrics::Metrics>) {
    loop {
        let Ok((sock, _)) = l.accept().await else {
            continue;
        };
        let m = m.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let m = m.clone();
                async move {
                    let r = if req.uri().path() == "/metrics" {
                        server::response(
                            200,
                            &[("content-type", "text/plain; version=0.0.4".into())],
                            body::full(m.render()),
                        )
                    } else {
                        server::response(404, &[], body::empty())
                    };
                    Ok::<_, std::convert::Infallible>(r)
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(sock), svc)
                .await;
        });
    }
}

/// The address `tess-s3d` serves on, once the listener is up (tests).
pub type Bound = Arc<std::sync::Mutex<Option<SocketAddr>>>;

/// Run the gateway: follow the configuration, serve while this node is
/// an S3 node.
pub async fn run(o: Options, bound: Bound) -> std::io::Result<()> {
    if !ident::init() {
        eprintln!(
            "tess-s3d: not running as root: requests run as this process's user, whatever their account"
        );
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let shared = Arc::new(Shared::new(&o.config, &o.node));
    let st = Arc::new(State {
        conf: shared.clone(),
        metrics: Arc::new(metrics::Metrics::default()),
        cache: Arc::new(fsops::DirCache::default()),
        any_fs: o.any_fs,
        api_socket: o.api_socket.clone(),
    });
    tokio::spawn(lc::run(st.clone(), o.lifecycle_interval, o.lifecycle_day));
    if o.metrics_port != 0 {
        let l = TcpListener::bind((o.metrics_addr, o.metrics_port)).await?;
        tokio::spawn(serve_metrics(l, st.metrics.clone()));
    }
    let mut running: Option<(u16, JoinHandle<()>)> = None;
    let mut warned = String::new();
    loop {
        match shared.reload() {
            Ok(true) => {
                let c = shared.get();
                eprintln!(
                    "tess-s3d: configuration epoch {}: {}",
                    c.epoch,
                    if c.serving {
                        "S3 node"
                    } else {
                        "not an S3 node"
                    }
                );
            }
            Ok(false) => {}
            Err(e) => {
                if e != warned {
                    eprintln!("tess-s3d: {e}");
                    warned = e;
                }
            }
        }
        let c = shared.get();
        let port = o.port.unwrap_or(c.s3.port);
        match (&running, c.serving) {
            (Some((p, h)), true) if *p == port && !h.is_finished() => {}
            (_, true) => {
                if let Some((_, h)) = running.take() {
                    h.abort();
                }
                match TcpListener::bind((o.addr, port)).await {
                    Ok(l) => {
                        let a = l.local_addr()?;
                        eprintln!("tess-s3d: serving S3 on {a}");
                        if let Ok(mut b) = bound.lock() {
                            *b = Some(a);
                        }
                        running = Some((port, tokio::spawn(serve(l, st.clone()))));
                    }
                    Err(e) => eprintln!("tess-s3d: cannot listen on {}:{port}: {e}", o.addr),
                }
            }
            (Some(_), false) => {
                if let Some((_, h)) = running.take() {
                    h.abort();
                    eprintln!("tess-s3d: no longer an S3 node: stopped serving");
                }
                if let Ok(mut b) = bound.lock() {
                    *b = None;
                }
            }
            (None, false) => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
