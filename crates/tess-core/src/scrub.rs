//! Which copy of a block the scrub repairs the others from (§12.8).

/// What the scrub read of one copy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CopyRead {
    pub readable: bool,
    /// Its checksum holds, or it has none.
    pub sum_ok: bool,
    /// The same bytes as the first readable copy.
    pub same: bool,
    /// On a disk the operator does not trust.
    pub excluded: bool,
    /// A metadata block's version (§7.3).
    pub version: u64,
}

/// What a repair does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repair {
    /// Every copy is readable, valid and the same, or none is readable.
    Nothing,
    /// The other copies are made like this one.
    From(usize),
    /// No copy passes its checksum: nothing tells which one is right.
    NoneValid,
    /// Data without a checksum differs: the operator says which disk to
    /// distrust.
    Undecided,
    /// Every readable copy is on a disk the operator distrusts.
    AllExcluded,
}

/// Choose the reference among `copies`. `meta`: a metadata block; `summed`:
/// data with a stored checksum; `chosen`: the operator named disks to
/// distrust, which goes before the data's checksum.
pub fn repair(meta: bool, summed: bool, chosen: bool, copies: &[CopyRead]) -> Repair {
    let Some(first) = copies.iter().position(|c| c.readable) else {
        return Repair::Nothing;
    };
    if copies.iter().all(|c| c.readable && c.same && c.sum_ok) {
        return Repair::Nothing;
    }
    let valid = |c: &CopyRead| c.readable && c.sum_ok;
    if meta {
        let mut best: Option<(usize, u64)> = None;
        for (i, c) in copies.iter().enumerate() {
            if valid(c) && best.is_none_or(|(_, v)| c.version > v) {
                best = Some((i, c.version));
            }
        }
        return best.map_or(Repair::NoneValid, |(i, _)| Repair::From(i));
    }
    // Also when the readable copies agree: they may all be wrong.
    if summed && !chosen {
        return copies
            .iter()
            .position(valid)
            .map_or(Repair::NoneValid, Repair::From);
    }
    if copies.iter().all(|c| !c.readable || c.same) {
        return Repair::From(first);
    }
    if !chosen {
        return Repair::Undecided;
    }
    copies
        .iter()
        .position(|c| c.readable && !c.excluded)
        .map_or(Repair::AllExcluded, Repair::From)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn copy(bits: u32, version: u64) -> CopyRead {
        CopyRead {
            readable: bits & 1 != 0,
            sum_ok: bits & 2 != 0,
            same: bits & 4 != 0,
            excluded: bits & 8 != 0,
            version,
        }
    }

    /// Two copies in every state and order of versions, for every kind of
    /// block, with and without the operator's choice.
    #[test]
    fn every_pair_of_copies() {
        for bits in 0u32..256 {
            for (va, vb) in [(1, 2), (2, 1), (2, 2)] {
                for kind in 0u32..6 {
                    let (meta, summed, chosen) = (kind % 3 == 0, kind % 3 == 1, kind >= 3);
                    let c = [copy(bits & 15, va), copy(bits >> 4, vb)];
                    check(meta, summed, chosen, &c, repair(meta, summed, chosen, &c));
                }
            }
        }
    }

    fn check(meta: bool, summed: bool, chosen: bool, c: &[CopyRead], got: Repair) {
        let read: Vec<&CopyRead> = c.iter().filter(|c| c.readable).collect();
        let what = (meta, summed, chosen, c, got);
        match got {
            Repair::Nothing => assert!(
                read.is_empty()
                    || (read.len() == c.len() && read.iter().all(|c| c.same && c.sum_ok)),
                "{what:?}"
            ),
            Repair::From(i) => {
                let from = c.get(i).copied().unwrap_or_default();
                assert!(from.readable, "{what:?}");
                // A block with a checksum is never written from a copy that
                // fails it, unless the operator chose.
                assert!(from.sum_ok || !(meta || (summed && !chosen)), "{what:?}");
                if meta {
                    let newer = |o: &&CopyRead| o.sum_ok && o.version > from.version;
                    assert!(!read.iter().any(newer), "{what:?}");
                } else if chosen && read.iter().any(|c| !c.same) {
                    assert!(!from.excluded, "{what:?}");
                }
            }
            Repair::NoneValid => {
                assert!(
                    (meta || summed) && !read.iter().any(|c| c.sum_ok),
                    "{what:?}"
                );
            }
            Repair::Undecided => assert!(!meta && !summed && !chosen, "{what:?}"),
            Repair::AllExcluded => {
                assert!(
                    !meta && chosen && read.iter().all(|c| c.excluded),
                    "{what:?}"
                );
            }
        }
    }

    #[test]
    fn copies_that_agree_on_wrong_bytes_are_not_a_reference() {
        let bad = CopyRead {
            readable: true,
            same: true,
            ..CopyRead::default()
        };
        assert_eq!(repair(false, true, false, &[bad, bad]), Repair::NoneValid);
        let gone = CopyRead::default();
        assert_eq!(repair(false, true, false, &[gone, bad]), Repair::NoneValid);
    }
}
