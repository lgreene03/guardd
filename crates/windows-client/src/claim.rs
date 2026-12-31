//! What the observer may claim of a session, and what an event comes to.
//!
//! A session's claim is derived at the time of each event from what is known,
//! and never stored. It refuses only where Windows' own access check can, which
//! is in a session Guard started itself and read the containment back of: a job
//! that ends with Guard and cannot be left, a restricted token, and an access
//! list that names what it refuses, with no process of the session found outside
//! the job, no token of High or System integrity, the observer not blind and the
//! audit policy read back on. Anything unread is the stricter reading, which is
//! never a refusal. The core answers no event, so the one refusal an outcome
//! can be is one the system reported itself.

use model::Verdict;

use crate::os::Reported;
use crate::sessions::Origin;

/// What may be said of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Claim {
    /// Windows' own access check refuses it what Guard's access list names;
    /// the rest is told.
    Refuses,
    /// Everything it does is told after it is done, and nothing is refused.
    Tells,
    /// Guard cannot vouch for it: records are kept, and the status says so.
    Ends,
}

/// What the audit policy read back as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditState {
    On,
    Off,
    /// It could not be read.
    Unreadable,
}

/// What is known of the integrity levels of a session's tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Integ {
    /// Every token read is below High.
    Below,
    /// A token is High or System.
    Elevated,
    /// A token could not be read.
    Unknown,
}

/// Everything a claim is made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Basis {
    /// None where the session has no facts.
    pub origin: Option<Origin>,
    /// What was read back of a session Guard started: None where it could not
    /// be, else whether it held.
    pub contained: Option<bool>,
    /// A process of the session was found outside its job.
    pub escaped: bool,
    pub integrity: Integ,
    pub audit: AuditState,
    /// Events were lost and have not been read past, or tables are full.
    pub blind: bool,
    /// The machine's profiles and names were read.
    pub machine_known: bool,
}

/// The claim for a session.
pub fn claim(b: &Basis) -> Claim {
    if b.blind || b.integrity == Integ::Elevated {
        return Claim::Ends;
    }
    let verified = b.origin == Some(Origin::GuardLaunched) && b.contained == Some(true) && !b.escaped;
    if verified && b.integrity == Integ::Below && b.audit == AuditState::On && b.machine_known { Claim::Refuses } else { Claim::Tells }
}

/// How a tell is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Told {
    /// Told for what it is.
    Log,
    /// A decision to refuse that nothing here could carry out: told as would
    /// have been refused.
    WouldRefuse,
    /// Guard's access list covers the place and the act was done anyway, or the
    /// system did not say it was not: told, counted, and said to be a hole.
    Hole,
}

/// What an event comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Nothing is said: no session, or nothing to tell.
    Nothing,
    Told(Told),
    /// Windows' own access check refused it, in a session Guard started, at a
    /// place its access list covers.
    Refused,
}

/// What an event of a session comes to: a decision to refuse is a refusal only
/// where the claim is to refuse, the system reported the access denied and the
/// place is one the access list covers; reported done, or not reported, it is
/// a hole there, and told as would have been refused elsewhere. `covered` is asked
/// only where it matters.
pub fn outcome(claim: Claim, would: Verdict, reported: Reported, covered: impl FnOnce() -> bool) -> Outcome {
    match would {
        Verdict::Allow => Outcome::Nothing,
        Verdict::Log => Outcome::Told(Told::Log),
        Verdict::Deny if claim == Claim::Refuses && covered() => match reported {
            Reported::Denied => Outcome::Refused,
            Reported::Done | Reported::Unknown => Outcome::Told(Told::Hole),
        },
        Verdict::Deny => Outcome::Told(Told::WouldRefuse),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basis() -> Basis {
        Basis { origin: Some(Origin::GuardLaunched), contained: Some(true), escaped: false, integrity: Integ::Below, audit: AuditState::On, blind: false, machine_known: true }
    }

    /// Every combination of what a claim is made from, and of what an event
    /// is: a refusal is reachable in exactly one, and a hole in exactly one.
    #[test]
    fn a_refusal_is_reachable_in_exactly_one_cell() {
        let origins = [None, Some(Origin::GuardLaunched), Some(Origin::InstallScript), Some(Origin::Agent), Some(Origin::RemoteLogon)];
        let mut cells = 0;
        let (mut refused, mut holes, mut refuses) = (Vec::new(), Vec::new(), 0);
        for origin in origins {
            for contained in [None, Some(false), Some(true)] {
                for escaped in [false, true] {
                    for integrity in [Integ::Below, Integ::Elevated, Integ::Unknown] {
                        for audit in [AuditState::On, AuditState::Off, AuditState::Unreadable] {
                            for blind in [false, true] {
                                for machine_known in [false, true] {
                                    let b = Basis { origin, contained, escaped, integrity, audit, blind, machine_known };
                                    let c = claim(&b);
                                    refuses += usize::from(c == Claim::Refuses);
                                    for would in [Verdict::Allow, Verdict::Log, Verdict::Deny] {
                                        for reported in [Reported::Done, Reported::Denied, Reported::Unknown] {
                                            for covered in [false, true] {
                                                cells += 1;
                                                match outcome(c, would, reported, || covered) {
                                                    Outcome::Refused => refused.push((b, would, reported, covered)),
                                                    Outcome::Told(Told::Hole) => holes.push((b, would, reported, covered)),
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cells, 5 * 3 * 2 * 3 * 3 * 2 * 2 * 3 * 3 * 2);
        assert_eq!(refuses, 1, "one basis refuses");
        assert_eq!(refused, vec![(basis(), Verdict::Deny, Reported::Denied, true)]);
        assert_eq!(holes.len(), 2, "done, and not reported, each once");
        assert!(holes.iter().all(|(b, would, reported, covered)| *b == basis() && *would == Verdict::Deny && *covered && *reported != Reported::Denied));
    }

    /// What is unread, or not Guard's, or not whole, is never a refusal: each
    /// departure from the one basis gives a claim of telling, or of ending.
    #[test]
    fn each_departure_from_the_basis_that_refuses_demotes_it() {
        assert_eq!(claim(&basis()), Claim::Refuses);
        let tells = [
            Basis { origin: Some(Origin::Agent), ..basis() },
            Basis { origin: Some(Origin::InstallScript), ..basis() },
            Basis { origin: Some(Origin::RemoteLogon), ..basis() },
            Basis { origin: None, ..basis() },
            Basis { contained: None, ..basis() },
            Basis { contained: Some(false), ..basis() },
            Basis { escaped: true, ..basis() },
            Basis { integrity: Integ::Unknown, ..basis() },
            Basis { audit: AuditState::Off, ..basis() },
            Basis { audit: AuditState::Unreadable, ..basis() },
            Basis { machine_known: false, ..basis() },
        ];
        for b in tells {
            assert_eq!(claim(&b), Claim::Tells, "{b:?}");
        }
        for b in [Basis { integrity: Integ::Elevated, ..basis() }, Basis { blind: true, ..basis() }, Basis { origin: Some(Origin::Agent), blind: true, ..basis() }, Basis { origin: None, integrity: Integ::Elevated, ..basis() }] {
            assert_eq!(claim(&b), Claim::Ends, "{b:?}");
        }
    }

    /// A refusal needs all of a refusing claim, a decision to refuse, the system saying
    /// it refused and a covered place; each missing is told as what it is.
    #[test]
    fn what_each_missing_part_of_a_refusal_comes_to() {
        let d = |c, would, r, cov| outcome(c, would, r, move || cov);
        assert_eq!(d(Claim::Refuses, Verdict::Deny, Reported::Denied, true), Outcome::Refused);
        assert_eq!(d(Claim::Refuses, Verdict::Deny, Reported::Done, true), Outcome::Told(Told::Hole));
        assert_eq!(d(Claim::Refuses, Verdict::Deny, Reported::Unknown, true), Outcome::Told(Told::Hole));
        assert_eq!(d(Claim::Refuses, Verdict::Deny, Reported::Denied, false), Outcome::Told(Told::WouldRefuse));
        assert_eq!(d(Claim::Refuses, Verdict::Deny, Reported::Done, false), Outcome::Told(Told::WouldRefuse));
        assert_eq!(d(Claim::Tells, Verdict::Deny, Reported::Denied, true), Outcome::Told(Told::WouldRefuse));
        assert_eq!(d(Claim::Ends, Verdict::Deny, Reported::Denied, true), Outcome::Told(Told::WouldRefuse));
        for claim in [Claim::Refuses, Claim::Tells, Claim::Ends] {
            assert_eq!(d(claim, Verdict::Log, Reported::Denied, true), Outcome::Told(Told::Log));
            assert_eq!(d(claim, Verdict::Allow, Reported::Denied, true), Outcome::Nothing);
        }
    }

    /// Whether a place is covered is asked only where it can matter.
    #[test]
    fn the_place_is_asked_about_only_where_it_can_matter() {
        let asked = std::cell::Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            true
        };
        let _ = outcome(Claim::Tells, Verdict::Deny, Reported::Denied, ask);
        let _ = outcome(Claim::Refuses, Verdict::Log, Reported::Denied, ask);
        let _ = outcome(Claim::Refuses, Verdict::Allow, Reported::Denied, ask);
        assert_eq!(asked.get(), 0);
        let _ = outcome(Claim::Refuses, Verdict::Deny, Reported::Denied, ask);
        assert_eq!(asked.get(), 1);
    }
}
