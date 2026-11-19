//! `tess-s3d` against a directory of the build machine's file system
//! (§23.1): requests signed with `tess-s3`'s Signature Version 4, sent
//! over plain sockets.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tess_s3::sigv4::{self, Scope};

const AK: &str = "AKIATESTTESTTEST0001";
const SK: &str = "testSECRETtestSECRETtestSECRETtestSECRET";

fn setup(dir: &Path) -> SocketAddr {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    std::fs::create_dir_all(dir.join("bucket")).unwrap();
    let cfg = format!(
        r#"[cluster]
name = "t"
id = "00112233445566778899aabbccddeeff"
epoch = 3
level = 6

[[node]]
id = 1
name = "t1"
data = "127.0.0.1:1191"
quorum = true

[s3]
nodes = ["t1"]

[[s3.account]]
name = "alice"
uid = {uid}
gid = {gid}

[[s3.account.key]]
access = "{AK}"
secret = "{SK}"

[[s3.bucket]]
name = "bkt"
account = "alice"
path = "{}"

[[s3.bucket]]
name = "vbkt"
account = "alice"
path = "{}"
versioning = "Enabled"
"#,
        dir.join("bucket").display(),
        dir.join("vbucket").display()
    );
    std::fs::create_dir_all(dir.join("vbucket")).unwrap();
    std::fs::write(dir.join("cluster.toml"), cfg).unwrap();
    let bound: tess_s3d::Bound = Arc::new(Mutex::new(None));
    let o = tess_s3d::Options {
        config: dir.join("cluster.toml"),
        node: "t1".into(),
        addr: "127.0.0.1".parse().unwrap(),
        port: Some(0),
        metrics_addr: "127.0.0.1".parse().unwrap(),
        metrics_port: 0,
        api_socket: dir.join("no-tesserad.sock"),
        any_fs: true,
        lifecycle_interval: Duration::from_secs(3600),
        lifecycle_day: 86_400,
    };
    let b = bound.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(tess_s3d::run(o, b)).unwrap();
    });
    let start = Instant::now();
    loop {
        if let Some(a) = *bound.lock().unwrap() {
            return a;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no listener");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn h(&self, n: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }
}

/// Send a request signed with `secret`.
fn call(
    a: SocketAddr,
    secret: &str,
    method: &str,
    path: &str,
    query: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let amz = tess_s3::time::amz_date(now);
    let scope = Scope {
        access_key: AK.into(),
        date: amz[..8].into(),
        region: "us-east-1".into(),
        service: "s3".into(),
    };
    let payload = sigv4::sha256_hex(body);
    let host = a.to_string();
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), host.clone()),
        ("x-amz-date".into(), amz.clone()),
        ("x-amz-content-sha256".into(), payload.clone()),
    ];
    for (k, v) in extra {
        headers.push(((*k).into(), (*v).into()));
    }
    let mut signed: Vec<String> = headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    signed.sort();
    let canon =
        sigv4::canonical_request(method, path, query, &headers, &signed, &payload, false).unwrap();
    let sig = sigv4::sign(
        &scope.signing_key(secret),
        &sigv4::string_to_sign(&amz, &scope, &canon),
    );
    let authz = format!(
        "AWS4-HMAC-SHA256 Credential={AK}/{}, SignedHeaders={}, Signature={}",
        scope.string(),
        signed.join(";"),
        tess_s3::hex(&sig)
    );
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nconnection: close\r\nauthorization: {authz}\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (k, v) in &headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(a).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    if headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v == "chunked")
    {
        body = dechunk(&body);
    }
    Resp {
        status,
        headers,
        body,
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let nl = b.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&b[..nl]).unwrap().trim(), 16).unwrap();
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[nl + 2..nl + 2 + n]);
        b = &b[nl + 4 + n..];
    }
}

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("tess-s3d-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn objects_listing_multipart_and_auth() {
    let dir = tmpdir();
    let a = setup(&dir);
    let r = call(
        a,
        SK,
        "PUT",
        "/bkt/a/b%20c.txt",
        "",
        &[("x-amz-meta-k", "v")],
        b"hello",
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.h("etag"), Some("\"5d41402abc4b2a76b9719d911017c592\""));
    assert_eq!(
        std::fs::read(dir.join("bucket/a/b c.txt")).unwrap(),
        b"hello",
        "an object is a file"
    );
    let r = call(a, SK, "GET", "/bkt/a/b%20c.txt", "", &[], b"");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
    assert_eq!(r.h("x-amz-meta-k"), Some("v"));
    let r = call(
        a,
        SK,
        "GET",
        "/bkt/a/b%20c.txt",
        "",
        &[("range", "bytes=1-3")],
        b"",
    );
    assert_eq!((r.status, r.body.as_slice()), (206, &b"ell"[..]));
    let r = call(a, SK, "GET", "/bkt", "list-type=2&delimiter=%2F", &[], b"");
    let x = String::from_utf8_lossy(&r.body);
    assert!(
        x.contains("<CommonPrefixes><Prefix>a/</Prefix></CommonPrefixes>"),
        "{x}"
    );

    // Multipart: a 5 MiB part and a small last one.
    let r = call(a, SK, "POST", "/bkt/big", "uploads", &[], b"");
    let x = String::from_utf8_lossy(&r.body).into_owned();
    let id = x
        .split("<UploadId>")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
        .to_owned();
    let p1 = vec![7u8; 5 << 20];
    let e1 = call(
        a,
        SK,
        "PUT",
        "/bkt/big",
        &format!("partNumber=1&uploadId={id}"),
        &[],
        &p1,
    );
    let e2 = call(
        a,
        SK,
        "PUT",
        "/bkt/big",
        &format!("partNumber=2&uploadId={id}"),
        &[],
        b"tail",
    );
    let doc = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        e1.h("etag").unwrap(),
        e2.h("etag").unwrap()
    );
    let r = call(
        a,
        SK,
        "POST",
        "/bkt/big",
        &format!("uploadId={id}"),
        &[],
        doc.as_bytes(),
    );
    let x = String::from_utf8_lossy(&r.body).into_owned();
    assert!(x.contains("-2&quot;</ETag>"), "{x}");
    assert_eq!(
        std::fs::metadata(dir.join("bucket/big")).unwrap().len(),
        (5 << 20) + 4
    );
    assert!(!dir.join("bucket/.tess-s3/uploads").join(&id).exists());

    // Deletes prune the directories they empty.
    let r = call(a, SK, "DELETE", "/bkt/a/b%20c.txt", "", &[], b"");
    assert_eq!(r.status, 204);
    assert!(!dir.join("bucket/a").exists());

    // Authentication and ownership.
    let r = call(
        a,
        "wrongSECRETwrongSECRETwrongSECRETwrong1",
        "GET",
        "/bkt",
        "",
        &[],
        b"",
    );
    assert_eq!(r.status, 403);
    assert!(String::from_utf8_lossy(&r.body).contains("SignatureDoesNotMatch"));
    let r = call(a, SK, "GET", "/nobucket", "", &[], b"");
    assert_eq!(r.status, 404);
    let r = call(a, SK, "GET", "/bkt/../etc/passwd", "", &[], b"");
    assert_eq!(r.status, 404, "keys can't leave the bucket");

    // A key's versions keep the order they stopped being current in,
    // whatever the clocks: v1 was retired by a node an hour ahead.
    let r = call(a, SK, "PUT", "/vbkt/k", "", &[], b"one");
    let v1 = r.h("x-amz-version-id").unwrap().to_owned();
    assert_eq!(call(a, SK, "PUT", "/vbkt/k", "", &[], b"two").status, 200);
    let vd = dir.join("vbucket/.tess-s3.versions/k");
    let p = vd.join(&v1);
    let mut buf = vec![0u8; 16 << 10];
    let n = rustix::fs::getxattr(&p, "user.s3", &mut buf[..]).unwrap();
    let mut rec = tess_s3::meta::Record::parse(&buf[..n]);
    rec.noncurrent_ns += 3_600_000_000_000;
    let flags = rustix::fs::XattrFlags::empty();
    rustix::fs::setxattr(&p, "user.s3", rec.encode().as_bytes(), flags).unwrap();
    let last = rec.noncurrent_ns.to_string();
    rustix::fs::setxattr(&vd, "user.s3.last", last.as_bytes(), flags).unwrap();
    let r = call(a, SK, "DELETE", "/vbkt/k", "", &[], b"");
    assert_eq!(r.h("x-amz-delete-marker"), Some("true"));
    let r = call(a, SK, "GET", "/vbkt", "versions", &[], b"");
    let x = String::from_utf8_lossy(&r.body).into_owned();
    let first = x.find("<DeleteMarker>").unwrap();
    assert!(first < x.find("<Version>").unwrap(), "{x}");
    let marker = &x[first..first + x[first..].find("</DeleteMarker>").unwrap()];
    assert!(marker.contains("<IsLatest>true</IsLatest>"), "{x}");
    let _ = std::fs::remove_dir_all(&dir);
}
