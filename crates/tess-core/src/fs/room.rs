//! Room in the journal for what operations are about to change (§8.2).

use core::sync::atomic::{AtomicU64, Ordering};

/// The bytes that operations are about to add to the dirty metadata. One commit group holds all of that, so together they must not
/// outgrow the journal, however many passed the commit threshold at once.
#[derive(Debug, Default)]
pub struct Room {
    coming: AtomicU64,
}

impl Room {
    /// Room for `bytes` more, in a journal of `journal` bytes; `dirty` reads
    /// what is dirty now. If it says no, a commit comes first. The caller adds
    /// the bytes to what `dirty` reads, then calls [`Room::added`].
    pub fn take(&self, bytes: u64, journal: u64, dirty: impl Fn() -> u64) -> bool {
        let before = self.coming.fetch_add(bytes, Ordering::SeqCst);
        // Read after the line above: what others added is in one or in both.
        let there = before.saturating_add(dirty());
        // The rest is for the records around the units, and for what the
        // commit adds itself. Alone, an operation always gets on.
        let ok = there == 0 || there.saturating_add(bytes) <= journal / 4 * 3;
        if !ok {
            self.added(bytes);
        }
        ok
    }

    /// The bytes of a [`Room::take`] that said yes are dirty now, or were
    /// given up.
    pub fn added(&self, bytes: u64) {
        self.coming.fetch_sub(bytes, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_share_the_room_that_is_left() {
        let r = Room::default();
        // 50 are dirty: two of three that come at once fit into 75.
        assert!(r.take(12, 100, || 50));
        assert!(r.take(12, 100, || 50));
        assert!(!r.take(12, 100, || 50));
        // One has been added; it still counts once.
        r.added(12);
        assert!(!r.take(12, 100, || 62));
        r.added(12);
        assert!(r.take(1, 100, || 74));
    }

    #[test]
    fn one_alone_always_gets_on() {
        let r = Room::default();
        assert!(!r.take(90, 100, || 1));
        assert!(r.take(90, 100, || 0));
        assert!(!r.take(1, 100, || 0));
    }
}
