//! Inode numbers used again (§10.4): which cached copies of an inode a node
//! may write, and when it may free an orphan.
//!
//! A node may have several inodes of one number cached: an old one freed
//! elsewhere, and the one that uses its number now. They differ by their
//! generation.

use tess_proto::types::Mode;

/// Whether an operation on an inode of generation `known` (0: any) is on the
/// inode that has generation `current`.
pub fn is_current(known: u32, current: u32) -> bool {
    known == 0 || known == current
}

/// What a node that gives up bytes of a file does with one cached inode of
/// the file's number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visit {
    /// It was freed: drop its pages unwritten, and write nothing of it again.
    Discard,
    /// Write its pages in the range back, and the inode; then ask
    /// [`visit_written`].
    WriteBack,
    /// Drop its pages in the range.
    Drop,
    /// Nothing more: the node may go on reading them.
    Keep,
}

/// `dead`: the inode was freed; `held`: the mode the bytes are given up from;
/// `keep`: the mode that stays.
pub fn visit(dead: bool, held: Mode, keep: Mode) -> Visit {
    if dead {
        Visit::Discard
    } else if held == Mode::Xw {
        Visit::WriteBack
    } else {
        visit_written(false, keep)
    }
}

/// After [`Visit::WriteBack`]; `stale`: writing it showed that the inode was
/// freed ([`is_current`] of its generation is false).
pub fn visit_written(stale: bool, keep: Mode) -> Visit {
    if stale {
        Visit::Discard
    } else if keep == Mode::Nl {
        Visit::Drop
    } else {
        Visit::Keep
    }
}

/// What a node that wants to free orphan `known` does next, holding the
/// number's `Range` and `Open` tokens in `XW`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeStep {
    /// It is another file by now, or has a name: leave it.
    Leave,
    /// Drop this node's own pages of it, wait for those being written, mark
    /// its cached inode dead, and look again.
    DropPages,
    /// Free its blocks and its record.
    Free,
}

/// `current` and `nlink`: of the inode that has the number; `dropped`:
/// [`FreeStep::DropPages`] was done.
pub fn free_step(known: u32, current: u32, nlink: u32, dropped: bool) -> FreeStep {
    if !is_current(known, current) || nlink != 0 {
        FreeStep::Leave
    } else if dropped {
        FreeStep::Free
    } else {
        FreeStep::DropPages
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_freed_inode_is_never_written() {
        for keep in [Mode::Nl, Mode::Ro] {
            for held in [Mode::Ro, Mode::Xw] {
                assert_eq!(visit(true, held, keep), Visit::Discard);
            }
            assert_eq!(visit(false, Mode::Xw, keep), Visit::WriteBack);
            assert_eq!(visit_written(true, keep), Visit::Discard);
        }
        assert_eq!(visit(false, Mode::Ro, Mode::Nl), Visit::Drop);
        assert_eq!(visit_written(false, Mode::Nl), Visit::Drop);
        assert_eq!(visit_written(false, Mode::Ro), Visit::Keep);
    }

    #[test]
    fn an_orphan_is_freed_once_its_own_pages_are_gone() {
        assert_eq!(free_step(5, 5, 0, false), FreeStep::DropPages);
        assert_eq!(free_step(5, 5, 0, true), FreeStep::Free);
        assert_eq!(free_step(0, 5, 0, true), FreeStep::Free);
        // Used again, or linked again.
        assert_eq!(free_step(5, 6, 0, true), FreeStep::Leave);
        assert_eq!(free_step(5, 5, 1, true), FreeStep::Leave);
    }
}
