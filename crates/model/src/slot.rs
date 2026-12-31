//! A daemon's place on one machine: slot `a` or slot `b`.
//!
//! Each slot has a program, a launchd job and a control service of its own,
//! so that two versions of the daemon can run at once while one replaces the
//! other. Which slot enforces is named by a one-line file, read by
//! [`Slot::from_file`].

use std::fmt;

/// One of the two slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    /// Both slots, in the order they are named.
    pub const ALL: [Slot; 2] = [Slot::A, Slot::B];

    /// The slot's name in a path, a label and a service: `a` or `b`.
    pub const fn name(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    /// The other slot.
    pub const fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    /// The slot a name gives: exactly `a` or `b`, nothing else.
    pub fn parse(name: &str) -> Option<Slot> {
        Slot::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The slot a file names: its name and at most one newline, nothing else,
    /// so that a file with anything more in it names none.
    pub fn from_file(text: &str) -> Option<Slot> {
        Slot::parse(text.strip_suffix('\n').unwrap_or(text))
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_is_named_by_exactly_a_or_b() {
        assert_eq!(Slot::parse("a"), Some(Slot::A));
        assert_eq!(Slot::parse("b"), Some(Slot::B));
        for bad in ["", "A", "B", "c", "ab", " a", "a ", "a\n", "\na", "0", "slot a", "a\0", "а"] {
            assert_eq!(Slot::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_file_names_a_slot_by_its_name_and_one_newline_alone() {
        assert_eq!(Slot::from_file("a\n"), Some(Slot::A));
        assert_eq!(Slot::from_file("b"), Some(Slot::B));
        for bad in ["", "\n", "a\n\n", "a \n", "\na\n", "a\nb\n", "a\r\n", "c\n", "a b\n", "A\n"] {
            assert_eq!(Slot::from_file(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn each_slot_is_the_other_of_its_other() {
        for s in Slot::ALL {
            assert_ne!(s, s.other());
            assert_eq!(s.other().other(), s);
            assert_eq!(Slot::parse(s.name()), Some(s));
            assert_eq!(s.to_string(), s.name());
        }
    }
}
