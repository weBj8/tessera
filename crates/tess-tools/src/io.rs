//! Userspace block I/O for the core: executes [`IoReq`]s against block
//! devices or image files opened as NSDs.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use tess_core::fs::cache::Loc;
use tess_core::fs::{Fs, FsError, IoReq};
use tess_format::label::{LABEL_SIZE, NsdLabel, label_offsets};

pub struct Nsd {
    pub path: PathBuf,
    pub file: File,
    pub size: u64,
}

impl Nsd {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        // Seek to the end works for block devices and files alike.
        let size = io::Seek::seek(&mut &file, io::SeekFrom::End(0))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            size,
        })
    }

    pub fn read_label(&self) -> io::Result<NsdLabel> {
        let offs = label_offsets(self.size).map_err(|e| invalid(format!("{e:?}")))?;
        let mut a = [0u8; LABEL_SIZE];
        let mut b = [0u8; LABEL_SIZE];
        let [oa, ob] = offs;
        self.file.read_exact_at(&mut a, oa)?;
        self.file.read_exact_at(&mut b, ob)?;
        NsdLabel::choose(&a, &b).map(|(l, _)| l).map_err(|e| {
            invalid(format!(
                "{}: no valid NSD label ({e:?})",
                self.path.display()
            ))
        })
    }

    pub fn write_label(&self, l: &NsdLabel) -> io::Result<()> {
        let bytes = l.encode_label().map_err(|e| invalid(format!("{e:?}")))?;
        for off in label_offsets(self.size).map_err(|e| invalid(format!("{e:?}")))? {
            self.file.write_all_at(&bytes, off)?;
        }
        self.file.sync_all()
    }
}

pub fn invalid(s: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}

/// Disks of a file system by index (`disks[i]` is disk `i + 1`).
pub struct DiskSet<'a> {
    pub disks: &'a [Nsd],
}

impl DiskSet<'_> {
    /// Disk `i` (an I/O disk number; image files have no mirrors, so
    /// only member 0 exists).
    fn disk(&self, i: u32) -> io::Result<&Nsd> {
        let (i, m) = tess_core::fs::split_disk(i);
        if m.is_some_and(|m| m > 0) {
            return Err(invalid(format!("disk {i} has no mirror member")));
        }
        i.checked_sub(1)
            .and_then(|i| self.disks.get(i as usize))
            .ok_or_else(|| invalid(format!("no disk {i}")))
    }

    /// Execute one request; reads return their data.
    pub fn exec(&self, r: IoReq) -> io::Result<Option<(Loc, Vec<u8>)>> {
        match r {
            IoReq::Read { loc, len } => {
                let mut b = vec![0u8; len as usize];
                self.disk(loc.disk)?.file.read_exact_at(&mut b, loc.off)?;
                Ok(Some((loc, b)))
            }
            IoReq::Write { loc, data } => {
                self.disk(loc.disk)?.file.write_all_at(&data, loc.off)?;
                Ok(None)
            }
            IoReq::Zero { loc, len } => {
                let f = &self.disk(loc.disk)?.file;
                let chunk = vec![0u8; 1 << 20];
                let mut done = 0;
                while done < len {
                    let n = (len - done).min(chunk.len() as u64) as usize;
                    f.write_all_at(chunk.get(..n).unwrap_or(&[]), loc.off + done)?;
                    done += n as u64;
                }
                Ok(None)
            }
            IoReq::Copy { from, to, len } => {
                let mut b = vec![0u8; len as usize];
                self.disk(from.disk)?.file.read_exact_at(&mut b, from.off)?;
                self.disk(to.disk)?.file.write_all_at(&b, to.off)?;
                Ok(None)
            }
            IoReq::Flush { disk } => {
                self.disk(disk)?.file.sync_data()?;
                Ok(None)
            }
        }
    }

    /// Run `f` until it no longer needs I/O.
    pub fn drive<R>(
        &self,
        fs: &mut Fs,
        mut f: impl FnMut(&mut Fs) -> Result<R, FsError>,
    ) -> io::Result<R> {
        loop {
            let r = f(fs);
            while let Some(req) = fs.pop_io() {
                if let Some((loc, d)) = self.exec(req)? {
                    fs.fill(loc, d);
                }
            }
            match r {
                Err(FsError::Need) => continue,
                Err(e) => return Err(invalid(format!("{e}"))),
                Ok(v) => return Ok(v),
            }
        }
    }
}
