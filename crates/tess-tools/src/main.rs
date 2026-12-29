//! `tess-tools`: offline disk tools (§18.1, §23): NSD labels, `mkfs` and
//! `dump` on block devices or image files.
//!
//! These run on a node that can open every disk directly; the cluster
//! management path (`tess`) drives them during file system creation.

mod io;
mod trace;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use tess_core::fs::mkfs::{MkfsDisk, MkfsParams, mkfs};
use tess_core::fs::{Fs, MountDisk};
use tess_format::inode::{Ts, mode};
use tess_format::label::NsdLabel;

use io::{DiskSet, Nsd, invalid};

#[derive(Parser)]
#[command(name = "tess-tools", version, about = "Tessera offline disk tools")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write an NSD label to a device or image file (§6.1).
    Label {
        dev: PathBuf,
        /// Cluster id (32 hex digits).
        #[arg(long)]
        cluster: String,
        /// NSD id (32 hex digits; default: random).
        #[arg(long)]
        nsd: Option<String>,
        /// Overwrite an existing label.
        #[arg(long)]
        force: bool,
    },
    /// Print the NSD label of a device.
    ShowLabel { dev: PathBuf },
    /// Check what the module's workers did, as recorded by the trace event
    /// `tessera:tessera_work` (§11.10): one file per node, a copy of
    /// `/sys/kernel/tracing/trace`.
    CheckTrace {
        #[arg(required = true)]
        traces: Vec<PathBuf>,
        /// Seconds a worker may wait at the end of the trace.
        #[arg(long, default_value_t = 60)]
        stuck: u64,
    },
    /// Create a file system over labelled NSDs (disk index = order given).
    Mkfs {
        /// File system name.
        name: String,
        /// `device[:failure-group]`, in disk index order.
        #[arg(required = true)]
        disks: Vec<String>,
        /// Log slots (maximum concurrently mounting nodes).
        #[arg(long, default_value_t = 8)]
        slots: u32,
        /// Journal size per slot in MiB.
        #[arg(long, default_value_t = 16)]
        journal_mib: u64,
    },
    /// Mount offline and list a directory tree with sizes (§23.3).
    Dump {
        /// File system id (32 hex digits).
        #[arg(long)]
        fs_id: String,
        /// Disks in index order.
        #[arg(required = true)]
        disks: Vec<PathBuf>,
        /// Log slot used for the offline mount.
        #[arg(long, default_value_t = 0)]
        slot: u16,
    },
    /// Check an unmounted file system (§18.5); exit status 1 if it is not
    /// clean.
    Fsck {
        /// File system id (32 hex digits).
        #[arg(long)]
        fs_id: String,
        /// Disks in index order.
        #[arg(required = true)]
        disks: Vec<PathBuf>,
        /// Log slot used for the offline mount.
        #[arg(long, default_value_t = 0)]
        slot: u16,
        /// Fix what can be fixed safely.
        #[arg(long)]
        repair: bool,
    },
    /// Turn quotas on or off on an unmounted file system (§16.3). On
    /// makes the quota files and counts the usage from the inodes; off
    /// frees them.
    Quota {
        /// `on` or `off`.
        #[arg(value_parser = ["on", "off"])]
        state: String,
        /// File system id (32 hex digits).
        #[arg(long)]
        fs_id: String,
        /// Disks in index order.
        #[arg(required = true)]
        disks: Vec<PathBuf>,
        /// Log slot used for the offline mount.
        #[arg(long, default_value_t = 0)]
        slot: u16,
    },
}

type Res = Result<(), Box<dyn std::error::Error>>;

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn now() -> Ts {
    let n = now_ns();
    Ts {
        sec: (n / 1_000_000_000) as i64,
        nsec: (n % 1_000_000_000) as u32,
    }
}

fn random16() -> std::io::Result<[u8; 16]> {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_hex16(s: &str) -> std::io::Result<[u8; 16]> {
    let bad = || invalid(format!("{s:?} is not 32 hex digits"));
    if s.len() != 32 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (o, ch) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        let t = std::str::from_utf8(ch).map_err(|_| bad())?;
        *o = u8::from_str_radix(t, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn print_label(l: &NsdLabel) {
    println!("nsd_id      {}", hex(&l.nsd_id));
    println!("cluster_id  {}", hex(&l.cluster_id));
    println!("fs_id       {}", hex(&l.fs_id));
    if l.disk_index == u32::MAX {
        println!("disk_index  free");
    } else {
        println!("disk_index  {}", l.disk_index);
    }
    println!("size        {}", l.size_bytes);
    println!("data        {}..{}", l.data_start, l.data_end);
    println!("label_gen   {}", l.label_gen);
}

/// Open the disks of file system `fs_id` given in index order.
fn open_fs_disks(
    fs_id: [u8; 16],
    disks: &[PathBuf],
) -> Result<(Vec<Nsd>, Vec<MountDisk>), Box<dyn std::error::Error>> {
    let mut nsds = Vec::new();
    let mut md = Vec::new();
    for (i, p) in disks.iter().enumerate() {
        let n = Nsd::open(p)?;
        let l = n.read_label()?;
        if l.fs_id != fs_id || l.disk_index != i as u32 + 1 {
            return Err(
                format!("{} is not disk {} of this file system", p.display(), i + 1).into(),
            );
        }
        md.push(MountDisk {
            index: i as u32 + 1,
            nsd_id: l.nsd_id,
            data_start: l.data_start,
        });
        nsds.push(n);
    }
    Ok((nsds, md))
}

fn dump_dir(set: &DiskSet<'_>, fs: &mut Fs, dir: u64, prefix: &str) -> Res {
    let mut pos = 0;
    loop {
        let (v, end) = set.drive(fs, |f| f.readdir(dir, pos, 64))?;
        for e in &v {
            pos = e.next;
            let name = String::from_utf8_lossy(&e.name);
            let a = set.drive(fs, |f| f.getattr(e.ino))?;
            let path = format!("{prefix}/{name}");
            println!(
                "{:>8} {:o} {:>3} {:>12} {}",
                a.ino, a.mode, a.nlink, a.size, path
            );
            if a.mode & mode::S_IFMT == mode::S_IFDIR {
                dump_dir(set, fs, e.ino, &path)?;
            }
        }
        if end {
            return Ok(());
        }
    }
}

fn run(cli: Cli) -> Res {
    match cli.cmd {
        Cmd::Label {
            dev,
            cluster,
            nsd,
            force,
        } => {
            let d = Nsd::open(&dev)?;
            if !force && d.read_label().is_ok() {
                return Err(format!("{} already has a label (use --force)", dev.display()).into());
            }
            let nsd = match nsd {
                Some(s) => parse_hex16(&s)?,
                None => random16()?,
            };
            let l = NsdLabel::new(nsd, parse_hex16(&cluster)?, d.size, 512, now_ns())
                .map_err(|e| format!("cannot label {}: {e:?}", dev.display()))?;
            d.write_label(&l)?;
            print_label(&l);
        }
        Cmd::ShowLabel { dev } => print_label(&Nsd::open(&dev)?.read_label()?),
        Cmd::CheckTrace { traces, stuck } => {
            let mut ok = true;
            for t in &traces {
                let open = || std::fs::File::open(t).map(std::io::BufReader::new);
                ok &= trace::check(&t.display().to_string(), open, stuck)?;
            }
            if !ok {
                return Err("the workers broke the rules, or nothing was recorded".into());
            }
        }
        Cmd::Mkfs {
            name,
            disks,
            slots,
            journal_mib,
        } => {
            let mut nsds = Vec::new();
            let mut md = Vec::new();
            for (i, spec) in disks.iter().enumerate() {
                let (path, fg) = match spec.rsplit_once(':') {
                    Some((p, g)) => (p, g.parse::<u32>()?),
                    None => (spec.as_str(), i as u32 + 1),
                };
                let n = Nsd::open(path.as_ref())?;
                md.push(MkfsDisk::new(n.read_label()?, fg));
                nsds.push(n);
            }
            let mut p = MkfsParams::new(random16()?, name.as_bytes(), random16()?, slots, now_ns());
            p.journal_bytes = journal_mib << 20;
            let set = DiskSet { disks: &nsds };
            for r in mkfs(&p, &md).map_err(|e| format!("mkfs: {e}"))? {
                set.exec(r)?;
            }
            println!("fs_id {}", hex(&p.fs_id));
        }
        Cmd::Fsck {
            fs_id,
            disks,
            slot,
            repair,
        } => {
            let fs_id = parse_hex16(&fs_id)?;
            let nsds = open_fs_disks(fs_id, &disks)?;
            let set = DiskSet { disks: &nsds.0 };
            let mut fs = Fs::new(fs_id, slot, 0, 1, nsds.1, 256 << 20);
            fs.set_any_member(true);
            set.drive(&mut fs, |f| f.mount(now()))?;
            let dirty = set.drive(&mut fs, Fs::dirty_slots)?;
            if !dirty.is_empty() {
                return Err(
                    format!("log slots {dirty:?} are in use: unmount everywhere first").into(),
                );
            }
            let (t, mut last) = (std::time::Instant::now(), 0);
            let r = set.drive(&mut fs, |f| {
                let r = f.fsck(repair);
                // Progress on stderr every 10 s.
                let secs = t.elapsed().as_secs();
                if secs >= last + 10 {
                    last = secs;
                    if let Some(p) = f.fsck_progress() {
                        eprintln!("{secs:>6} s  {p}");
                    }
                }
                r
            })?;
            for p in &r.problems {
                println!("{p}");
            }
            println!(
                "{} inodes, {} directories, {} blocks: {} problems, {} repaired, {} orphans",
                r.inodes,
                r.dirs,
                r.blocks,
                r.problems.len(),
                r.repaired,
                r.orphans
            );
            set.drive(&mut fs, |f| f.unmount(now()))?;
            if !r.clean() && !repair {
                std::process::exit(1);
            }
        }
        Cmd::Quota {
            state,
            fs_id,
            disks,
            slot,
        } => {
            let on = state == "on";
            let fs_id = parse_hex16(&fs_id)?;
            let nsds = open_fs_disks(fs_id, &disks)?;
            let set = DiskSet { disks: &nsds.0 };
            let mut fs = Fs::new(fs_id, slot, 0, 1, nsds.1, 256 << 20);
            fs.set_any_member(true);
            set.drive(&mut fs, |f| f.mount(now()))?;
            let dirty = set.drive(&mut fs, Fs::dirty_slots)?;
            if !dirty.is_empty() {
                return Err(
                    format!("log slots {dirty:?} are in use: unmount everywhere first").into(),
                );
            }
            let t = now();
            while !set.drive(&mut fs, |f| f.quota_switch_step(on, t))? {}
            if on {
                // The new ledgers say nothing is used: the check recounts
                // them from the inodes.
                let r = set.drive(&mut fs, |f| f.fsck(true))?;
                println!("quota usage of {} inodes counted", r.inodes);
            }
            set.drive(&mut fs, |f| f.unmount(now()))?;
            println!("quotas {state}");
        }
        Cmd::Dump { fs_id, disks, slot } => {
            let fs_id = parse_hex16(&fs_id)?;
            let nsds = open_fs_disks(fs_id, &disks)?;
            let set = DiskSet { disks: &nsds.0 };
            let mut fs = Fs::new(fs_id, slot, 0, 1, nsds.1, 256 << 20);
            fs.set_any_member(true);
            set.drive(&mut fs, |f| f.mount(now()))?;
            let st = fs.statfs().map_err(|e| format!("statfs: {e}"))?;
            println!(
                "block size {} blocks {} free {}",
                st.block_size, st.blocks, st.free_blocks
            );
            dump_dir(&set, &mut fs, 2, "")?;
            set.drive(&mut fs, |f| f.unmount(now()))?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tess-tools: {e}");
            ExitCode::FAILURE
        }
    }
}
