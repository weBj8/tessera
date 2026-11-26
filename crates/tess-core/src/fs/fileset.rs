//! Filesets (§16.2): named directory subtrees with their own id. Every
//! inode records its fileset (`DiskInode.fileset`, inherited from the
//! directory it is created in); usage and limits per fileset are a third
//! quota kind ([`super::quota::kind::FILESET`]). Moving a name across
//! filesets fails with `EXDEV`, as does a hard link. The root of a fileset
//! is a directory flagged `FSET_ROOT` (the junction: its name in the
//! parent fileset); the root directory is fileset 0.
//!
//! The fileset table (inode 7) is one block of [`FilesetEntry`] records
//! under the `FsGlobal(TOK_FSETTAB)` token.

use alloc::vec::Vec;

use tess_format::block::BlockType;
use tess_format::inode::{Ts, iflags};
use tess_format::systab::{
    FilesetEntry, decode_table, encode_table, fset_flags, records_per_block,
};
use tess_proto::types::{Mode, TokenKey};

use super::bmap::Create;
use super::geo::sysino;
use super::ops::{Fs, barrier_key};
use super::{Ctx, FsError};

/// Longest fileset name.
pub const MAX_FSET_NAME: usize = 64;

/// A fileset as reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fileset {
    pub id: u32,
    pub name: Vec<u8>,
    /// An independent fileset: the root of an inode space (§16.2).
    pub independent: bool,
    pub root_ino: u64,
    pub parent: u32,
    pub created_ns: u64,
}

fn name_of(e: &FilesetEntry) -> Vec<u8> {
    e.name.iter().copied().take_while(|b| *b != 0).collect()
}

impl Ctx<'_> {
    fn fsettab(
        &mut self,
    ) -> Result<(tess_format::addr::BlockPtr, tess_format::block::Expect), FsError> {
        let a = self
            .bmap(sysino::FSETTAB, 0, Create::No)?
            .ok_or(FsError::Inval)?
            .ptr;
        let g = self.inode(sysino::FSETTAB)?.generation;
        Ok((a, self.expect(BlockType::FsetTab, sysino::FSETTAB, g, 0)))
    }

    /// Every fileset (the table).
    pub(crate) fn filesets(&mut self) -> Result<Vec<FilesetEntry>, FsError> {
        let (a, exp) = self.fsettab()?;
        let mut v = Vec::new();
        decode_table::<FilesetEntry>(self.block(&a, &exp)?, &mut |_, e| {
            v.push(e);
            Ok(())
        })?;
        Ok(v)
    }

    /// Name of fileset `id` (`"root"` for 0).
    pub(crate) fn fileset_name(&mut self, id: u32) -> Result<Vec<u8>, FsError> {
        if id == 0 {
            return Ok(b"root".to_vec());
        }
        let v = self.filesets()?;
        Ok(v.iter()
            .find(|e| e.id == id)
            .map_or_else(|| b"root".to_vec(), name_of))
    }

    fn put_filesets(&mut self, v: &[FilesetEntry]) -> Result<(), FsError> {
        let (a, exp) = self.fsettab()?;
        self.need(
            TokenKey::FsGlobal {
                what: crate::tok::TOK_FSETTAB,
            },
            Mode::Xw,
        )?;
        self.block_mut(&a, &exp, |pl| {
            if v.len() > records_per_block::<FilesetEntry>(pl.len()) {
                return Err(FsError::NoSpace);
            }
            encode_table(pl, v.iter())?;
            Ok(())
        })
    }
}

impl Fs {
    /// Create fileset `name` rooted at the empty directory `root` (§16.2):
    /// files created below it belong to it.
    pub fn fileset_create(&mut self, name: &[u8], root: u64, now: Ts) -> Result<u32, FsError> {
        self.fileset_create_in(name, root, false, now)
    }

    /// [`Fs::fileset_create`], `independent` (feature level 7, §18.4): the
    /// fileset and those made inside it are an inode space of their own,
    /// which fileset snapshots cover (§16.1). A fileset outside space 0
    /// changes the spaces every node copies on write by: made under the
    /// barrier, so every node reads the table again before its next
    /// operation.
    pub fn fileset_create_in(
        &mut self,
        name: &[u8],
        root: u64,
        independent: bool,
        now: Ts,
    ) -> Result<u32, FsError> {
        self.ready()?;
        if name.is_empty()
            || name.len() > MAX_FSET_NAME
            || name.contains(&0)
            || name.contains(&b'/')
        {
            return Err(FsError::Inval);
        }
        // Builds before feature level 7 must not read an independent one.
        if independent {
            self.run(|c| c.need(barrier_key(), Mode::Xw))?;
            self.need_snap_spaces()?;
        }
        let (id, v) = self.run(|c| {
            let mut v = c.filesets()?;
            if v.iter().any(|e| name_of(e) == name) {
                return Err(FsError::Exist);
            }
            let id = v.iter().map(|e| e.id).max().unwrap_or(0) + 1;
            let mut d = c.dir_inode(root)?;
            if root == sysino::ROOT || d.flags & iflags::FSET_ROOT != 0 {
                return Err(FsError::Busy);
            }
            if !c.dir_is_empty(root)? {
                return Err(FsError::NotEmpty);
            }
            let parent = d.fileset;
            if independent || c.geo.space_of_fileset(parent) != 0 {
                c.need(barrier_key(), Mode::Xw)?;
            }
            d.fileset = id;
            d.flags |= iflags::FSET_ROOT;
            d.ctime = now;
            c.put_inode(root, &d)?;
            v.push(FilesetEntry {
                id,
                flags: if independent {
                    fset_flags::INDEPENDENT
                } else {
                    0
                },
                root_ino: root,
                parent,
                created_ns: now.sec.max(0) as u64 * 1_000_000_000 + u64::from(now.nsec),
                name: super::mkfs::fset_name(name),
            });
            c.put_filesets(&v)?;
            Ok((id, v))
        })?;
        // This node's spaces now; the others read the table again with
        // the barrier. (From the table written: reading it again here
        // could need I/O, and the call would be made again.)
        self.set_fileset_spaces(&v);
        Ok(id)
    }

    fn set_fileset_spaces(&mut self, v: &[FilesetEntry]) {
        if let Some(g) = self.geo_mut() {
            g.set_spaces(None, Some(super::snap::fileset_spaces(v)));
        }
    }

    /// Every fileset.
    pub fn filesets(&mut self) -> Result<Vec<Fileset>, FsError> {
        self.ready()?;
        self.run(|c| {
            Ok(c.filesets()?
                .iter()
                .map(|e| Fileset {
                    id: e.id,
                    name: name_of(e),
                    independent: e.flags & fset_flags::INDEPENDENT != 0,
                    root_ino: e.root_ino,
                    parent: e.parent,
                    created_ns: e.created_ns,
                })
                .collect())
        })
    }

    /// Delete fileset `name`, whose root directory must be empty: its root
    /// becomes an ordinary directory of the parent fileset (then removable
    /// with `rmdir`). An independent one with snapshots can't be (§16.2);
    /// one outside space 0 goes under the barrier, as it was made.
    pub fn fileset_delete(&mut self, name: &[u8]) -> Result<(), FsError> {
        self.ready()?;
        let v = self.run(|c| {
            let mut v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| name_of(e) == name && e.id != 0)
                .ok_or(FsError::NoEnt)?;
            let e = v.remove(i);
            if c.geo.space_of_fileset(e.id) != 0 {
                c.need(barrier_key(), Mode::Xw)?;
            }
            if c.geo.snaps.iter().any(|s| s.space == e.id) {
                return Err(FsError::Busy);
            }
            if !c.dir_is_empty(e.root_ino)? {
                return Err(FsError::NotEmpty);
            }
            let mut d = c.inode(e.root_ino)?;
            d.fileset = e.parent;
            d.flags &= !iflags::FSET_ROOT;
            c.put_inode(e.root_ino, &d)?;
            c.put_filesets(&v)?;
            Ok(v)
        })?;
        self.set_fileset_spaces(&v);
        Ok(())
    }

    /// Fileset of inode `ino`.
    pub fn fileset_of(&mut self, ino: u64) -> Result<u32, FsError> {
        self.ready()?;
        self.run(|c| Ok(c.inode(ino)?.fileset))
    }
}
