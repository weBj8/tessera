//! Which incarnation a module may join the cluster under (§14.3): one that no
//! other module had. `tesserad` asks here before it pushes a view, and every
//! replica of the configuration store applies a claim with [`claim`].

/// The module an incarnation belongs to, by its boot tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// Not recorded: an earlier module may have had it.
    Unknown,
    /// No module had it: the node was just added.
    Nobody,
    Module(u64),
}

/// What the configuration says of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Declared failed.
    pub down: bool,
    pub inc: u32,
    pub owner: Owner,
}

/// The module loaded on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Module {
    pub boot: u64,
    /// The view it is in; 0: it never was in one.
    pub epoch: u64,
    /// The incarnation it was told to expel itself for.
    pub expelled: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The configuration read so far is older than the module's view.
    Wait,
    /// The incarnation is this module's: give it the view.
    Push,
    /// It has to forget its tokens and stop its I/O first.
    Expel,
    /// Ask the configuration store for an incarnation ([`claim`]).
    Claim(Claim),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The module is in a view under this incarnation: only record it.
    Record,
    /// It was never in a view: raise the incarnation, unless no module had
    /// this one.
    Fresh,
    /// It was expelled: raise the incarnation, so that it and everyone else
    /// can tell its next life from the last.
    Expelled,
}

impl Claim {
    pub const fn code(self) -> u8 {
        match self {
            Self::Record => 0,
            Self::Fresh => 1,
            Self::Expelled => 2,
        }
    }

    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Record),
            1 => Some(Self::Fresh),
            2 => Some(Self::Expelled),
            _ => None,
        }
    }
}

/// The next step to bring module `m` into view `epoch`, in which its node is
/// `e`. `records`: the configuration records owners (feature level 17); else
/// `e.owner` is what this daemon knows of its own claims.
pub fn step(e: &Entry, m: &Module, epoch: u64, records: bool) -> Step {
    let fresh = m.epoch == 0;
    let expelled = m.expelled == Some(e.inc);
    if m.epoch > epoch {
        return Step::Wait;
    }
    if e.down {
        return if expelled {
            Step::Claim(Claim::Expelled)
        } else {
            Step::Expel
        };
    }
    match e.owner {
        Owner::Module(b) if b == m.boot => Step::Push,
        // In a view already: it joined under this incarnation, before owners
        // were recorded.
        Owner::Unknown if !fresh && records => Step::Claim(Claim::Record),
        Owner::Unknown if !fresh => Step::Push,
        _ if fresh => Step::Claim(Claim::Fresh),
        _ if expelled => Step::Claim(Claim::Expelled),
        // Another module took the incarnation while this one is running.
        _ => Step::Expel,
    }
}

/// Apply claim `c` of module `boot`, made when the node's incarnation was
/// `inc`. Returns whether the incarnation is the module's now.
pub fn claim(e: &mut Entry, c: Claim, inc: u32, boot: u64) -> bool {
    if e.inc != inc {
        // Late: another claim was first.
        return false;
    }
    if !e.down && e.owner == Owner::Module(boot) {
        return true;
    }
    match (c, e.owner) {
        (Claim::Record, Owner::Unknown) if !e.down => {}
        (Claim::Record, _) => return false,
        (Claim::Fresh, Owner::Nobody) if !e.down => {}
        _ => e.inc = e.inc.wrapping_add(1),
    }
    e.down = false;
    e.owner = Owner::Module(boot);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const RECORDS: [bool; 2] = [false, true];

    fn module(boot: u64, epoch: u64) -> Module {
        Module {
            boot,
            epoch,
            expelled: None,
        }
    }

    fn entry(inc: u32, owner: Owner) -> Entry {
        Entry {
            down: false,
            inc,
            owner,
        }
    }

    /// Run the daemon's steps until the module gets its view, as the daemon
    /// does; the steps that were taken.
    fn join(e: &mut Entry, m: &mut Module, epoch: &mut u64, records: bool) -> Vec<Step> {
        let mut steps = Vec::new();
        loop {
            let s = step(e, m, *epoch, records);
            steps.push(s);
            match s {
                Step::Wait => return steps,
                Step::Push => {
                    m.epoch = *epoch;
                    return steps;
                }
                Step::Expel => m.expelled = Some(e.inc),
                Step::Claim(c) => {
                    assert!(claim(e, c, e.inc, m.boot));
                    *epoch += 1;
                }
            }
            assert!(steps.len() < 5, "{steps:?}");
        }
    }

    /// A module that was started anew gets an incarnation of its own, also
    /// if nobody knows whether another one had the last.
    #[test]
    fn a_restarted_module_joins_as_a_new_incarnation() {
        for (owner, records) in [
            (Owner::Module(1), true),
            (Owner::Unknown, true),
            (Owner::Unknown, false),
        ] {
            let (mut e, mut m, mut epoch) = (entry(4, owner), module(2, 0), 9);
            let steps = join(&mut e, &mut m, &mut epoch, records);
            assert_eq!(steps, [Step::Claim(Claim::Fresh), Step::Push]);
            assert_eq!((e, m.epoch), (entry(5, Owner::Module(2)), 10));
        }
    }

    /// The daemon restarts, the module stays: nothing is raised.
    #[test]
    fn a_restarted_daemon_leaves_the_module_alone() {
        let m = module(1, 9);
        assert_eq!(step(&entry(4, Owner::Module(1)), &m, 9, true), Step::Push);
        assert_eq!(step(&entry(4, Owner::Unknown), &m, 9, false), Step::Push);
        // It has only read an old configuration yet, whatever that says.
        for records in RECORDS {
            for down in [false, true] {
                for owner in [Owner::Module(7), Owner::Unknown, Owner::Nobody] {
                    let e = Entry {
                        down,
                        ..entry(3, owner)
                    };
                    assert_eq!(step(&e, &m, 8, records), Step::Wait);
                }
            }
        }
    }

    /// Feature level 17 is committed while the module runs.
    #[test]
    fn a_running_module_is_recorded_without_a_new_incarnation() {
        let (mut e, mut m, mut epoch) = (entry(4, Owner::Unknown), module(1, 9), 9);
        let steps = join(&mut e, &mut m, &mut epoch, true);
        assert_eq!(steps, [Step::Claim(Claim::Record), Step::Push]);
        assert_eq!(e, entry(4, Owner::Module(1)));
    }

    #[test]
    fn the_first_module_of_a_node_takes_the_incarnation_as_it_is() {
        let (mut e, mut m, mut epoch) = (entry(0, Owner::Nobody), module(1, 0), 3);
        join(&mut e, &mut m, &mut epoch, true);
        assert_eq!(e, entry(0, Owner::Module(1)));
    }

    /// Declared failed, or its incarnation taken by another module, or the
    /// node was removed and added again: expelled first, then a new life.
    #[test]
    fn a_running_module_is_expelled_before_it_gets_a_new_incarnation() {
        for (down, owner) in [
            (true, Owner::Module(1)),
            (true, Owner::Nobody),
            (false, Owner::Module(2)),
            (false, Owner::Nobody),
        ] {
            let mut e = Entry {
                down,
                ..entry(4, owner)
            };
            let (mut m, mut epoch) = (module(1, 9), 9);
            let steps = join(&mut e, &mut m, &mut epoch, true);
            assert_eq!(
                steps,
                [Step::Expel, Step::Claim(Claim::Expelled), Step::Push]
            );
            assert_eq!(e, entry(5, Owner::Module(1)));
        }
    }

    /// No order of claims, late and repeated ones included, gives one
    /// incarnation to two modules, and a module is only given the view under
    /// an incarnation recorded as its own.
    #[test]
    fn no_two_modules_share_an_incarnation() {
        // Claims made by modules 1..=3 at any incarnation seen so far, applied
        // in every order up to a depth.
        fn go(e: Entry, had: &mut Vec<(u32, u64)>, depth: u32) {
            if let Owner::Module(b) = e.owner {
                assert!(
                    had.iter().all(|(i, o)| *i != e.inc || *o == b),
                    "{e:?} {had:?}"
                );
                had.push((e.inc, b));
            }
            if depth > 0 {
                for boot in 1..=3 {
                    for inc in 0..=e.inc {
                        for c in [Claim::Fresh, Claim::Expelled] {
                            for down in [false, true] {
                                let mut n = Entry { down, ..e };
                                let ours = claim(&mut n, c, inc, boot);
                                assert!(!ours || n.owner == Owner::Module(boot) && !n.down);
                                assert!(n.inc >= e.inc);
                                go(n, had, depth - 1);
                            }
                        }
                    }
                }
            }
            if matches!(e.owner, Owner::Module(_)) {
                had.pop();
            }
        }
        go(entry(0, Owner::Nobody), &mut Vec::new(), 3);
        // Not recorded: module 9 may have had it.
        go(entry(0, Owner::Unknown), &mut vec![(0, 9)], 3);
    }

    #[test]
    fn a_late_claim_does_nothing() {
        let mut e = entry(5, Owner::Module(2));
        for c in [Claim::Record, Claim::Fresh, Claim::Expelled] {
            assert!(!claim(&mut e, c, 4, 1));
            assert_eq!(e, entry(5, Owner::Module(2)));
            assert_eq!(Claim::from_code(c.code()), Some(c));
        }
        // Its own, again.
        assert!(claim(&mut e, Claim::Fresh, 5, 2));
        assert_eq!(e, entry(5, Owner::Module(2)));
        assert_eq!(Claim::from_code(3), None);
    }
}
