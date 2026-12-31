//! What a writeback pass does with what it has gathered (§11.4): when its
//! open group goes out, when it waits, and which blocks count for the bound of
//! the mount.
//!
//! The folios of a pass are under writeback from when it gathers them, and
//! others may wait for them. So it never waits with an open group, and only
//! blocks handed out count: those end without any pass doing something.

/// Blocks of a group at most ([`crate::fs::BULK_MAP_BLOCKS`]).
pub const GROUP: u32 = crate::fs::BULK_MAP_BLOCKS;

/// The bounds at which passes wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Blocks of a full group.
    pub group: u32,
    /// Blocks of one pass, and of all passes of the mount, not written yet.
    pub out: u32,
    /// Blocks of the mount written but not marked written yet.
    pub marks: u32,
}

/// Two groups are out at once, so that one is written while the next is
/// gathered; 256 MiB of 64 KiB blocks wait to be marked at most.
pub const LIMITS: Limits = Limits {
    group: GROUP,
    out: 2 * GROUP,
    marks: 16 * GROUP,
};

/// Maximum coalescing delay (ms) for background `UNWRITTEN` completion
/// flushes (`ioend_work`, §11.4).
pub const IOEND_COALESCE_MS: u32 = 15;

/// Unwritten block threshold at which `ioend_work` flushes immediately
/// without waiting for the coalescing window (`2 * GROUP = 512` blocks).
pub const IOEND_FLUSH_BLOCKS: u32 = 2 * GROUP;

/// Delay (ms) before running `ioend_work` to flush `UNWRITTEN` data writes
/// and clear `UNWRITTEN` flags (§11.4). Returns `0` whenever any synchronous
/// waiter is active or `pending_blocks >= IOEND_FLUSH_BLOCKS`.
#[inline]
pub fn ioend_delay_ms(pending_blocks: u32, sync_waiters: bool) -> u32 {
    if sync_waiters || pending_blocks >= IOEND_FLUSH_BLOCKS {
        0
    } else {
        IOEND_COALESCE_MS
    }
}

/// The dirty folios a pass gathered of one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Batch {
    /// The whole block, the one after the open group's last.
    Follows,
    /// The whole block, another one.
    Block,
    /// Part of the block.
    Part,
    /// None: the pass is at its end.
    End,
    /// A trailing tail-whole subblock immediately following the open group's
    /// last block (§11.4): joins the open group when room remains, else runs
    /// alone after submitting the open group.
    Tail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Hand out the open group, then ask again.
    Submit,
    /// Wait until fewer than [`Limits::out`] blocks of this pass are out, then
    /// ask again.
    WaitPass,
    /// Wait until fewer than [`Limits::out`] blocks of the mount are out, then
    /// ask again.
    WaitMount,
    /// Wait until fewer than [`Limits::marks`] blocks are to be marked, then
    /// ask again.
    WaitMarks,
    /// Hand out the batch by itself.
    Alone,
    /// The batch joins the open group, or begins one.
    Join,
    /// Nothing is left.
    Done,
}

/// `open`: blocks in the pass's open group; `pending`: its blocks gathered in
/// groups or out; `out`, `marks`: the mount's. Also returns how many blocks
/// are out from this step on.
#[inline]
pub fn next(
    l: &Limits,
    batch: Batch,
    open: u32,
    pending: u32,
    out: u32,
    marks: u32,
) -> (Next, u32) {
    let wait = if pending >= l.out {
        Some(Next::WaitPass)
    } else if out >= l.out {
        Some(Next::WaitMount)
    } else if marks >= l.marks {
        Some(Next::WaitMarks)
    } else {
        None
    };
    if open > 0
        && (open >= l.group || !matches!(batch, Batch::Follows | Batch::Tail) || wait.is_some())
    {
        return (Next::Submit, open);
    }
    match (batch, wait) {
        (Batch::End, _) => (Next::Done, 0),
        (_, Some(w)) => (w, 0),
        (Batch::Part, None) => (Next::Alone, 1),
        (Batch::Tail, None) if open == 0 => (Next::Alone, 1),
        (Batch::Tail | Batch::Follows | Batch::Block, None) => (Next::Join, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Batch; 5] = [
        Batch::Follows,
        Batch::Block,
        Batch::Part,
        Batch::End,
        Batch::Tail,
    ];

    #[test]
    fn a_pass_never_waits_with_an_open_group() {
        let l = LIMITS;
        for batch in ALL {
            for open in [1, l.group - 1, l.group] {
                for pending in [open, l.out - 1, l.out, l.out + 1] {
                    for out in [0, l.out - 1, l.out, 3 * l.out] {
                        for marks in [0, l.marks - 1, l.marks] {
                            let n = next(&l, batch, open, pending, out, marks);
                            let full = pending >= l.out || out >= l.out || marks >= l.marks;
                            if matches!(batch, Batch::Follows | Batch::Tail)
                                && open < l.group
                                && !full
                            {
                                assert_eq!(n, (Next::Join, 0));
                            } else {
                                assert_eq!(n, (Next::Submit, open));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_pass_without_a_group_waits_at_the_bounds() {
        let l = LIMITS;
        let n = |b, pending, out, marks| next(&l, b, 0, pending, out, marks);
        for b in [Batch::Block, Batch::Part, Batch::Tail] {
            assert_eq!(n(b, l.out, 0, 0), (Next::WaitPass, 0));
            assert_eq!(n(b, l.out - 1, l.out, 0), (Next::WaitMount, 0));
            assert_eq!(n(b, 0, l.out - 1, l.marks), (Next::WaitMarks, 0));
        }
        assert_eq!(n(Batch::Block, l.out - 1, l.out - 1, 0), (Next::Join, 0));
        assert_eq!(n(Batch::Part, 0, 0, l.marks - 1), (Next::Alone, 1));
        assert_eq!(n(Batch::Tail, 0, 0, l.marks - 1), (Next::Alone, 1));
        assert_eq!(n(Batch::End, l.out, l.out, l.marks), (Next::Done, 0));
    }

    #[test]
    fn ioend_coalescing_respects_sync_waiters_and_threshold() {
        assert_eq!(ioend_delay_ms(0, false), IOEND_COALESCE_MS);
        assert_eq!(
            ioend_delay_ms(IOEND_FLUSH_BLOCKS - 1, false),
            IOEND_COALESCE_MS
        );
        assert_eq!(ioend_delay_ms(IOEND_FLUSH_BLOCKS, false), 0);
        assert_eq!(ioend_delay_ms(IOEND_FLUSH_BLOCKS + 100, false), 0);
        assert_eq!(ioend_delay_ms(0, true), 0);
        assert_eq!(ioend_delay_ms(1, true), 0);
    }
}
