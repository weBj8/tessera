//! Prometheus exporter (§21.1): `GET /metrics` on [`DEFAULT_PORT`],
//! rendered from the module's `METRICS` reply on each scrape (no cost
//! between scrapes).

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use tess_proto::ctl::Metrics;

pub const DEFAULT_PORT: u16 = 9273;

/// Prometheus text exposition of `m`, with the cluster's NSD states and
/// job progress from `cfg` (the committed configuration, when known).
pub fn render(m: &Metrics, cfg: Option<&crate::config::ClusterConfig>) -> String {
    let mut o = String::new();
    let mut gauge = |name: &str, help: &str, kind: &str, rows: &[(String, f64)]| {
        let _ = writeln!(o, "# HELP {name} {help}");
        let _ = writeln!(o, "# TYPE {name} {kind}");
        for (labels, v) in rows {
            if labels.is_empty() {
                let _ = writeln!(o, "{name} {v}");
            } else {
                let _ = writeln!(o, "{name}{{{labels}}} {v}");
            }
        }
    };
    gauge(
        "tessera_membership_epoch",
        "Membership epoch of this node's view.",
        "gauge",
        &[(String::new(), m.epoch as f64)],
    );
    gauge(
        "tessera_lease_remaining_seconds",
        "Time the disk lease is still valid.",
        "gauge",
        &[(String::new(), m.lease_left_ns as f64 / 1e9)],
    );
    gauge(
        "tessera_rpc_calls_total",
        "Kernel RPCs waited for.",
        "counter",
        &[(String::new(), m.rpc_calls as f64)],
    );
    gauge(
        "tessera_rpc_errors_total",
        "Kernel RPCs that failed or timed out.",
        "counter",
        &[(String::new(), m.rpc_errors as f64)],
    );
    let fs = |name: &[u8]| format!("fs=\"{}\"", escape(&String::from_utf8_lossy(name)));
    let per =
        |f: &dyn Fn(&tess_proto::ctl::MountMetrics) -> Vec<(String, f64)>| -> Vec<(String, f64)> {
            m.mounts.iter().flat_map(f).collect()
        };
    gauge(
        "tessera_io_ops_total",
        "Disk I/O requests of a mount.",
        "counter",
        &per(&|x| {
            vec![
                (
                    format!("{},op=\"read\"", fs(&x.fs_name.0)),
                    x.read_ops as f64,
                ),
                (
                    format!("{},op=\"write\"", fs(&x.fs_name.0)),
                    x.write_ops as f64,
                ),
            ]
        }),
    );
    gauge(
        "tessera_io_bytes_total",
        "Bytes of disk I/O of a mount.",
        "counter",
        &per(&|x| {
            vec![
                (
                    format!("{},op=\"read\"", fs(&x.fs_name.0)),
                    x.read_bytes as f64,
                ),
                (
                    format!("{},op=\"write\"", fs(&x.fs_name.0)),
                    x.write_bytes as f64,
                ),
            ]
        }),
    );
    let one = |name: &str, help: &str, kind: &str, f: fn(&tess_proto::ctl::MountMetrics) -> f64| {
        (
            name.to_owned(),
            help.to_owned(),
            kind.to_owned(),
            m.mounts
                .iter()
                .map(|x| (fs(&x.fs_name.0), f(x)))
                .collect::<Vec<_>>(),
        )
    };
    for (name, help, kind, rows) in [
        one(
            "tessera_io_errors_total",
            "Failed disk I/O requests.",
            "counter",
            |x| x.io_errors as f64,
        ),
        one(
            "tessera_io_seconds_total",
            "Time spent in disk I/O.",
            "counter",
            |x| x.io_ns as f64 / 1e9,
        ),
        one(
            "tessera_token_acquire_total",
            "Token acquisitions from the token server.",
            "counter",
            |x| x.token_acquires as f64,
        ),
        one(
            "tessera_token_acquire_seconds_total",
            "Time spent acquiring tokens.",
            "counter",
            |x| x.token_acquire_ns as f64 / 1e9,
        ),
        one(
            "tessera_token_revokes_total",
            "Revokes of this node's tokens.",
            "counter",
            |x| x.token_revokes as f64,
        ),
        one(
            "tessera_barrier_xw_total",
            "Exclusive barrier token (FsGlobal{1} XW) acquisitions.",
            "counter",
            |x| x.barrier_xw as f64,
        ),
        one(
            "tessera_prefetch_ios_total",
            "File system blocks read ahead by the prefetch workers.",
            "counter",
            |x| x.prefetch_ios as f64,
        ),
        one(
            "tessera_prefetch_ranges_total",
            "Ranges prefetched for a detected access pattern or a hint.",
            "counter",
            |x| x.prefetch_ranges as f64,
        ),
        one(
            "tessera_token_cached",
            "Tokens this node holds.",
            "gauge",
            |x| x.tokens_cached as f64,
        ),
        one(
            "tessera_metadata_cache_bytes",
            "Metadata cached.",
            "gauge",
            |x| x.cache_bytes as f64,
        ),
        one(
            "tessera_metadata_dirty_bytes",
            "Metadata changed and not committed.",
            "gauge",
            |x| x.cache_dirty_bytes as f64,
        ),
        one(
            "tessera_journal_commits_total",
            "Journal commits.",
            "counter",
            |x| x.journal_commits as f64,
        ),
        one(
            "tessera_journal_bytes_total",
            "Metadata bytes logged.",
            "counter",
            |x| x.journal_bytes as f64,
        ),
        one(
            "tessera_fs_free_bytes",
            "Free space of the file system.",
            "gauge",
            |x| (x.free_blocks * x.block_size) as f64,
        ),
        one(
            "tessera_fs_size_bytes",
            "Size of the file system.",
            "gauge",
            |x| (x.blocks * x.block_size) as f64,
        ),
    ] {
        gauge(&name, &help, &kind, &rows);
    }
    if !m.mounts.is_empty() {
        let _ = writeln!(
            o,
            "# HELP tessera_op_retries Per-operation retry count distribution across Need/NeedTok/NeedCommit rounds."
        );
        let _ = writeln!(o, "# TYPE tessera_op_retries histogram");
        const LABELS: [&str; 6] = ["0", "1", "2", "3", "7", "+Inf"];
        for x in &m.mounts {
            let fs = escape(&String::from_utf8_lossy(&x.fs_name.0));
            let mut cum = 0u64;
            for (i, le) in LABELS.iter().enumerate() {
                cum += x.op_retries.get(i).copied().unwrap_or(0);
                let _ = writeln!(
                    o,
                    "tessera_op_retries_bucket{{fs=\"{fs}\",le=\"{le}\"}} {cum}"
                );
            }
            let _ = writeln!(o, "tessera_op_retries_count{{fs=\"{fs}\"}} {cum}");
        }
    }
    if let Some(c) = cfg {
        cluster_metrics(&mut o, c);
    }
    o
}

/// NSD availability and job progress, from the configuration (§21.1).
fn cluster_metrics(o: &mut String, c: &crate::config::ClusterConfig) {
    use crate::config::{JobState, NsdState};
    let _ = writeln!(
        o,
        "# HELP tessera_nsd_up NSD availability: 1 up, 0 down, 0.5 recovering (its repair runs)."
    );
    let _ = writeln!(o, "# TYPE tessera_nsd_up gauge");
    for n in &c.nsds {
        let v = match n.state {
            NsdState::Up => 1.0,
            NsdState::Recovering => 0.5,
            NsdState::Down => 0.0,
        };
        let _ = writeln!(o, "tessera_nsd_up{{nsd=\"{}\"}} {v}", escape(&n.name));
    }
    let _ = writeln!(
        o,
        "# HELP tessera_job_chunks_done Chunks of an admin job done."
    );
    let _ = writeln!(o, "# TYPE tessera_job_chunks_done gauge");
    let _ = writeln!(
        o,
        "# HELP tessera_job_chunks_total Chunks of an admin job (0 until the first chunk reported the inode count)."
    );
    let _ = writeln!(o, "# TYPE tessera_job_chunks_total gauge");
    let _ = writeln!(o, "# HELP tessera_job_failed 1 if an admin job failed.");
    let _ = writeln!(o, "# TYPE tessera_job_failed gauge");
    for j in &c.jobs {
        let l = format!("fs=\"{}\",job=\"{}\"", escape(&j.fs), j.id);
        let total = if j.max_ino == 0 || j.chunk == 0 {
            0
        } else {
            j.max_ino.div_ceil(j.chunk)
        };
        let _ = writeln!(o, "tessera_job_chunks_done{{{l}}} {}", j.chunks_done);
        let _ = writeln!(o, "tessera_job_chunks_total{{{l}}} {total}");
        let failed = u8::from(j.state == JobState::Failed);
        let _ = writeln!(o, "tessera_job_failed{{{l}}} {failed}");
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Who may scrape: everyone, or only requests with
/// `Authorization: Bearer TOKEN`.
#[derive(Debug, Clone, Default)]
pub struct Access {
    pub token: Option<String>,
}

impl Access {
    /// The token in the first line of `path` (surrounding whitespace
    /// ignored); an empty file is refused.
    pub fn from_file(path: &std::path::Path) -> std::io::Result<Self> {
        let t = std::fs::read_to_string(path)?;
        let t = t.lines().next().unwrap_or("").trim().to_owned();
        if t.is_empty() {
            return Err(std::io::Error::other(format!(
                "{}: empty bearer token",
                path.display()
            )));
        }
        Ok(Self { token: Some(t) })
    }

    fn allows(&self, auth: Option<&str>) -> bool {
        match &self.token {
            None => true,
            Some(t) => auth
                .and_then(|a| a.strip_prefix("Bearer "))
                .is_some_and(|got| ct_eq(got.trim().as_bytes(), t.as_bytes())),
        }
    }
}

/// Constant-time comparison (the token is a secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Serve `/metrics` on `addr`, reading the module through `get` per
/// scrape. Runs forever (its own thread).
pub fn serve(addr: SocketAddr, access: Access, get: impl Fn() -> Result<String, String>) {
    let l = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tesserad: metrics on {addr}: {e}");
            return;
        }
    };
    for s in l.incoming().flatten() {
        let _ = handle(s, &access, &get);
    }
}

fn handle(
    mut s: TcpStream,
    access: &Access,
    get: &impl Fn() -> Result<String, String>,
) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    // Headers: only Authorization matters (at most 64 lines are read).
    let mut h = String::new();
    let mut auth = None;
    for _ in 0..64 {
        h.clear();
        if r.read_line(&mut h)? <= 2 {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.trim().eq_ignore_ascii_case("authorization")
        {
            auth = Some(v.trim().to_owned());
        }
    }
    let path = line.split_whitespace().nth(1).unwrap_or("");
    let (status, body) = if !line.starts_with("GET ") {
        ("405 Method Not Allowed", String::new())
    } else if !access.allows(auth.as_deref()) {
        ("401 Unauthorized", String::new())
    } else if path != "/metrics" {
        ("404 Not Found", String::new())
    } else {
        match get() {
            Ok(t) => ("200 OK", t),
            Err(e) => ("503 Service Unavailable", format!("{e}\n")),
        }
    };
    write!(
        s,
        "HTTP/1.0 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tess_proto::ctl::MountMetrics;
    use tess_proto::wire::Bytes;

    #[test]
    fn renders_and_serves() {
        let m = Metrics {
            epoch: 7,
            lease_left_ns: 2_500_000_000,
            rpc_calls: 10,
            rpc_errors: 1,
            failing: Vec::new(),
            unresponsive: Vec::new(),
            unresponsive_fs: Vec::new(),
            nospace_fs: Vec::new(),
            mounts: vec![MountMetrics {
                fs_name: Bytes(b"fs\"3".to_vec()),
                read_ops: 4,
                read_bytes: 4096,
                write_ops: 2,
                write_bytes: 8192,
                io_errors: 0,
                io_ns: 1_000_000_000,
                token_acquires: 5,
                token_acquire_ns: 0,
                token_revokes: 3,
                barrier_xw: 2,
                prefetch_ios: 0,
                prefetch_ranges: 0,
                tokens_cached: 9,
                cache_bytes: 1,
                cache_dirty_bytes: 0,
                journal_commits: 2,
                journal_bytes: 100,
                free_blocks: 10,
                blocks: 20,
                block_size: 65536,
                op_retries: vec![10, 4, 2, 1, 0, 0],
                flags: 0,
            }],
        };
        let t = render(&m, None);
        assert!(t.contains("tessera_membership_epoch 7\n"));
        assert!(t.contains("tessera_lease_remaining_seconds 2.5\n"));
        assert!(t.contains("tessera_io_bytes_total{fs=\"fs\\\"3\",op=\"write\"} 8192\n"));
        assert!(t.contains("tessera_fs_free_bytes{fs=\"fs\\\"3\"} 655360\n"));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let mm = m.clone();
        let access = Access {
            token: Some("s3cret".into()),
        };
        std::thread::spawn(move || serve(addr, access, move || Ok(render(&mm, None))));
        let get = |hdr: &str| {
            let mut body = String::new();
            for _ in 0..50 {
                if let Ok(mut c) = TcpStream::connect(addr) {
                    write!(c, "GET /metrics HTTP/1.1\r\nHost: x\r\n{hdr}\r\n").unwrap();
                    std::io::Read::read_to_string(&mut c, &mut body).unwrap();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            body
        };
        let body = get("Authorization: Bearer s3cret\r\n");
        assert!(body.starts_with("HTTP/1.0 200 OK"), "{body}");
        assert!(body.contains("tessera_token_revokes_total{fs=\"fs\\\"3\"} 3"));
        assert!(get("").starts_with("HTTP/1.0 401"));
        assert!(get("Authorization: Bearer s3cre\r\n").starts_with("HTTP/1.0 401"));
    }

    #[test]
    fn nsd_and_job_metrics_come_from_the_configuration() {
        let c: crate::config::ClusterConfig = toml::from_str(
            r#"
            [cluster]
            id = "0123456789abcdef0123456789abcdef"
            name = "t"
            epoch = 3
            [[nsd]]
            name = "d1"
            id = "00000000000000000000000000000001"
            server = "a"
            device = "/dev/x"
            fg = 1
            state = "down"
            [[nsd]]
            name = "d2"
            id = "00000000000000000000000000000002"
            server = "b"
            device = "/dev/y"
            fg = 2
            [[job]]
            id = 7
            fs = "fs1"
            kind = 4
            arg = 1
            state = "failed"
            chunk = 100
            next_ino = 300
            max_ino = 250
            chunks_done = 2
            inodes = 0
            moved = 0
            "#,
        )
        .unwrap();
        let m = Metrics {
            epoch: 3,
            lease_left_ns: 0,
            rpc_calls: 0,
            rpc_errors: 0,
            failing: Vec::new(),
            unresponsive: Vec::new(),
            unresponsive_fs: Vec::new(),
            nospace_fs: Vec::new(),
            mounts: Vec::new(),
        };
        let t = render(&m, Some(&c));
        assert!(t.contains("tessera_nsd_up{nsd=\"d1\"} 0"), "{t}");
        assert!(t.contains("tessera_nsd_up{nsd=\"d2\"} 1"), "{t}");
        assert!(
            t.contains("tessera_job_chunks_done{fs=\"fs1\",job=\"7\"} 2"),
            "{t}"
        );
        assert!(
            t.contains("tessera_job_chunks_total{fs=\"fs1\",job=\"7\"} 3"),
            "{t}"
        );
        assert!(
            t.contains("tessera_job_failed{fs=\"fs1\",job=\"7\"} 1"),
            "{t}"
        );
    }
}
