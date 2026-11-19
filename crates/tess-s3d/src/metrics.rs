//! Counters of the gateway (§21.1), in Prometheus text on
//! `--metrics-port`.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// (operation, status) -> (requests, seconds).
type ByOp = BTreeMap<(&'static str, u16), (u64, f64)>;

#[derive(Default)]
pub struct Metrics {
    /// (operation, status) -> (requests, seconds).
    by_op: Mutex<ByOp>,
    pub received: AtomicU64,
    pub sent: AtomicU64,
    pub in_flight: AtomicI64,
}

impl Metrics {
    pub fn record(&self, op: &'static str, status: u16, secs: f64) {
        let mut m = match self.by_op.lock() {
            Ok(m) => m,
            Err(p) => p.into_inner(),
        };
        let e = m.entry((op, status)).or_insert((0, 0.0));
        e.0 += 1;
        e.1 += secs;
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let m = match self.by_op.lock() {
            Ok(m) => m.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let _ = writeln!(s, "# HELP tessera_s3_requests_total S3 requests answered.");
        let _ = writeln!(s, "# TYPE tessera_s3_requests_total counter");
        for ((op, st), (n, _)) in &m {
            let _ = writeln!(
                s,
                "tessera_s3_requests_total{{op=\"{op}\",status=\"{st}\"}} {n}"
            );
        }
        let _ = writeln!(
            s,
            "# HELP tessera_s3_request_seconds_total Time spent answering S3 requests."
        );
        let _ = writeln!(s, "# TYPE tessera_s3_request_seconds_total counter");
        for ((op, st), (_, t)) in &m {
            let _ = writeln!(
                s,
                "tessera_s3_request_seconds_total{{op=\"{op}\",status=\"{st}\"}} {t:.6}"
            );
        }
        for (name, help, v) in [
            (
                "tessera_s3_received_bytes_total",
                "Bytes of S3 request bodies received.",
                self.received.load(Ordering::Relaxed),
            ),
            (
                "tessera_s3_sent_bytes_total",
                "Bytes of object data sent.",
                self.sent.load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}");
        }
        let _ = writeln!(
            s,
            "# HELP tessera_s3_requests_in_flight S3 requests being answered.\n# TYPE tessera_s3_requests_in_flight gauge\ntessera_s3_requests_in_flight {}",
            self.in_flight.load(Ordering::Relaxed)
        );
        s
    }
}
