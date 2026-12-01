#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! The config store across real `tesserad` processes on localhost: bootstrap,
//! admission of new nodes, voter promotion, leader failure, restart.

use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tesserad::api::Client;
use tesserad::config::ClusterConfig;

struct Node {
    name: String,
    dir: PathBuf,
    admin: u16,
    child: Option<Child>,
}

impl Node {
    fn sock(&self) -> PathBuf {
        self.dir.join("api.sock")
    }
    fn client(&self) -> Client {
        Client::new(self.sock())
    }
    fn start(&mut self) {
        let c = Command::new(env!("CARGO_BIN_EXE_tesserad"))
            .args(["--no-module", "--tick-ms", "20", "--node", &self.name])
            .arg("--state-dir")
            .arg(self.dir.join("state"))
            .arg("--socket")
            .arg(self.sock())
            .arg("--export")
            .arg(self.dir.join("cluster.toml"))
            .args(["--admin-port", &self.admin.to_string()])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(c);
        let t = Instant::now();
        while !self.sock().exists() {
            assert!(t.elapsed() < Duration::from_secs(5), "daemon did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.kill().unwrap();
            c.wait().unwrap();
        }
        let _ = std::fs::remove_file(self.sock());
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.kill();
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn ep(port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new([127, 0, 0, 1].into(), port))
}

#[test]
fn bootstrap_join_failover_restart() {
    let base = std::env::temp_dir().join(format!("tess-cs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let port0 = 21000 + (std::process::id() % 2000) as u16 * 4;
    let mut nodes: Vec<Node> = (0..4)
        .map(|i| Node {
            name: format!("n{}", i + 1),
            dir: base.join(format!("n{}", i + 1)),
            admin: port0 + i,
            child: None,
        })
        .collect();
    for n in nodes.iter_mut() {
        std::fs::create_dir_all(&n.dir).unwrap();
        n.start();
    }
    // Node ids 1..=4, admin ports per node; the data endpoints are unused.
    let mut c = ClusterConfig::new("t", [7; 16]);
    c.add_node(Some(1), "n1", ep(1191), true).unwrap();
    c.nodes[0].admin_port = Some(nodes[0].admin);
    assert_eq!(nodes[0].client().bootstrap(&c).unwrap(), 1);
    assert!(nodes[1].client().get().unwrap().is_none(), "not joined yet");
    for i in 1..4 {
        let admin = nodes[i].admin;
        let name = nodes[i].name.clone();
        nodes[0]
            .client()
            .update(|c| {
                let id = c.add_node(Some(i as u32 + 1), &name, ep(1191 + i as u16), i < 3)?;
                c.nodes.iter_mut().find(|n| n.id == id).unwrap().admin_port = Some(admin);
                Ok(())
            })
            .unwrap();
    }
    // Every node joins; 1..=3 become voters, 4 stays a learner.
    wait_for("voters", || {
        nodes.iter().all(|n| {
            n.client()
                .status()
                .is_ok_and(|s| s.voters == [1, 2, 3] && s.epoch == 4)
        })
    });
    // Reads and writes through a follower are forwarded to the leader.
    let s = nodes[3].client().status().unwrap();
    assert_eq!(s.node, 4);
    let (_, after) = nodes[3]
        .client()
        .update(|c| {
            c.cluster.name = "renamed".into();
            Ok(())
        })
        .unwrap();
    assert_eq!(after.cluster.epoch, 5);
    assert_eq!(nodes[1].client().require().unwrap().cluster.name, "renamed");
    // A disk on another node is labelled by that node's daemon
    // (`tess nsd create --server`); a stranger's cluster id is refused.
    let img = base.join("disk.img");
    std::fs::File::create(&img)
        .unwrap()
        .set_len(64 << 20)
        .unwrap();
    let dev = img.to_str().unwrap();
    nodes[0]
        .client()
        .label_disk(3, dev, [7; 16], [9; 16], false)
        .unwrap();
    let raw = std::fs::read(&img).unwrap();
    let offs = tess_format::label::label_offsets(raw.len() as u64).unwrap();
    let at = offs[0] as usize;
    let (l, _) = tess_format::label::NsdLabel::choose(
        &raw[at..at + tess_format::label::LABEL_SIZE],
        &raw[offs[1] as usize..offs[1] as usize + tess_format::label::LABEL_SIZE],
    )
    .unwrap();
    assert_eq!((l.cluster_id, l.nsd_id), ([7; 16], [9; 16]));
    assert!(
        nodes[0]
            .client()
            .label_disk(3, dev, [7; 16], [10; 16], false)
            .is_err(),
        "labelled twice without --force"
    );
    assert!(
        nodes[1]
            .client()
            .label_disk(3, dev, [8; 16], [10; 16], true)
            .is_err()
    );
    // The export follows on every node.
    wait_for("export", || {
        nodes.iter().all(|n| {
            std::fs::read_to_string(n.dir.join("cluster.toml")).is_ok_and(|t| t.contains("renamed"))
        })
    });

    // With no compacted config snapshot yet, a full-cluster restart must
    // still recover the peer addresses needed to hold an election.
    for n in nodes.iter_mut() {
        n.kill();
    }
    for n in nodes.iter_mut() {
        n.start();
    }
    wait_for("election after all nodes restart", || {
        nodes.iter().all(|n| {
            n.client()
                .status()
                .is_ok_and(|s| s.leader != 0 && s.epoch == 5)
        })
    });

    // Kill the leader: the others elect a new one and keep committing.
    let leader = nodes[0].client().status().unwrap().leader as usize;
    assert!((1..=3).contains(&leader));
    nodes[leader - 1].kill();
    let alive = (1..=3).find(|i| *i != leader).unwrap();
    let (_, c6) = nodes[alive - 1]
        .client()
        .update(|c| {
            c.cluster.name = "after-failover".into();
            Ok(())
        })
        .unwrap();
    assert_eq!(c6.cluster.epoch, 6);
    // The old leader restarts from its disk and catches up.
    nodes[leader - 1].start();
    wait_for("catch up", || {
        nodes[leader - 1]
            .client()
            .status()
            .is_ok_and(|s| s.epoch == 6 && s.leader != 0)
    });
    assert_eq!(
        nodes[leader - 1].client().require().unwrap().cluster.name,
        "after-failover"
    );
    // Losing two of three voters stops writes (no quorum).
    let l2 = nodes[alive - 1].client().status().unwrap().leader as usize;
    let others: Vec<usize> = (1..=3).filter(|i| *i != l2).collect();
    nodes[others[0] - 1].kill();
    nodes[others[1] - 1].kill();
    std::thread::sleep(Duration::from_millis(1500));
    let r = nodes[3].client().retry_for(Duration::from_secs(2)).get();
    assert!(r.is_err(), "a minority must not serve reads: {r:?}");
    drop(nodes);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn failed_node_is_declared_down_and_rejoins() {
    let base = std::env::temp_dir().join(format!("tess-fd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let port0 = 25000 + (std::process::id() % 2000) as u16 * 4;
    let mut nodes: Vec<Node> = (0..3)
        .map(|i| Node {
            name: format!("m{}", i + 1),
            dir: base.join(format!("m{}", i + 1)),
            admin: port0 + i,
            child: None,
        })
        .collect();
    for n in nodes.iter_mut() {
        std::fs::create_dir_all(&n.dir).unwrap();
        n.start();
    }
    let mut c = ClusterConfig::new("t", [8; 16]);
    c.add_node(Some(1), "m1", ep(1191), true).unwrap();
    c.nodes[0].admin_port = Some(nodes[0].admin);
    c.params.lease_ms = 1000;
    c.params.failure_ms = 2500;
    nodes[0].client().bootstrap(&c).unwrap();
    for i in 1..3 {
        let admin = nodes[i].admin;
        let name = nodes[i].name.clone();
        nodes[0]
            .client()
            .update(|c| {
                let id = c.add_node(Some(i as u32 + 1), &name, ep(1191 + i as u16), true)?;
                c.nodes.iter_mut().find(|n| n.id == id).unwrap().admin_port = Some(admin);
                Ok(())
            })
            .unwrap();
    }
    wait_for("voters", || {
        nodes
            .iter()
            .all(|n| n.client().status().is_ok_and(|s| s.voters == [1, 2, 3]))
    });
    // Kill a follower: it is declared down after failure_ms.
    let leader = nodes[0].client().status().unwrap().leader;
    let victim = (1..=3u32).find(|i| *i != leader).unwrap();
    nodes[victim as usize - 1].kill();
    let other = (1..=3u32).find(|i| *i != victim).unwrap();
    let down = |nodes: &Vec<Node>| {
        nodes[other as usize - 1]
            .client()
            .require()
            .unwrap()
            .nodes
            .iter()
            .find(|n| n.id == victim)
            .map(|n| (n.down, n.incarnation))
            .unwrap()
    };
    wait_for("declared down", || down(&nodes) == (true, 0));
    // Back again: it learns it was down, is expelled and rejoins.
    nodes[victim as usize - 1].start();
    wait_for("rejoined", || down(&nodes) == (false, 1));
    // Healthy nodes are not declared down meanwhile.
    std::thread::sleep(Duration::from_secs(4));
    let cfg = nodes[other as usize - 1].client().require().unwrap();
    assert!(cfg.nodes.iter().all(|n| !n.down), "{cfg:?}");
    drop(nodes);
    let _ = std::fs::remove_dir_all(&base);
}
