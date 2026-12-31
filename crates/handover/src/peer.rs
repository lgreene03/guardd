//! Whether the process at the other end of the handover socket is the other
//! slot's daemon, from what the daemon has read of it: its audit token, its
//! standing among the sessions, its environment and its code.
//!
//! A side takes nothing the other says on trust until this passes, and a
//! process that fails it is told nothing: the connection is closed.

/// Where lineage finds a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Recorded, and in no session.
    Outside,
    /// In a session.
    InSession,
    /// Not recorded, or not known. Never taken for outside.
    Unknown,
}

/// What the daemon read of the process at the other end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The audit token's effective and real user.
    pub euid: u32,
    pub ruid: u32,
    /// The audit token's process, and the one the socket itself names.
    pub pid: i32,
    pub socket_pid: i32,
    /// The audit token's generation of the process, read before the rest and
    /// again after it.
    pub pidversion: u32,
    pub pidversion_again: u32,
    pub standing: Standing,
    /// Whether the process was started with a `DYLD_` variable.
    pub dyld_env: bool,
    /// Whether its code signature is valid now.
    pub signed: bool,
    /// The executable it runs, as the kernel names it.
    pub exe: String,
    /// Its code directory hash.
    pub cdhash: Option<[u8; 20]>,
}

/// What the other side must be: the other slot's program, at the identity the
/// installer recorded for it, and not this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    pub exe: String,
    /// The recorded code directory hash of that program. None if the
    /// installer recorded none, which admits no one.
    pub cdhash: Option<[u8; 20]>,
    pub own_pid: i32,
}

/// Why a process is not the other slot's daemon. Each is one field wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRefusal {
    /// Its effective user is not root.
    NotRoot,
    /// Its real user is not root.
    NotRealRoot,
    /// The audit token and the socket name different processes.
    WrongProcess,
    /// The process changed while it was read: its generation is not the
    /// same in both reads.
    Changed,
    /// It is this process itself.
    Myself,
    /// It is in a session.
    InSession,
    /// It is not known whether it is in a session.
    UnknownStanding,
    /// It was started with a `DYLD_` variable.
    DyldEnvironment,
    /// Its code signature is not valid.
    Unsigned,
    /// It runs another program than the other slot's.
    WrongProgram,
    /// The installer recorded no identity for the other slot's program, so
    /// none can be told from another.
    NoRecordedIdentity,
    /// Its code is not what was recorded for the other slot's program.
    WrongIdentity,
}

impl PeerRefusal {
    /// Whether the refusal may be only that a read raced the process: the
    /// other side's standing not yet recorded by lineage, its process not
    /// read whole, or the token and the socket naming two processes at once.
    /// Asked again a moment later, these can pass; every other refusal names
    /// something wrong with the process, which time does not change.
    pub fn transient(self) -> bool {
        matches!(self, PeerRefusal::UnknownStanding | PeerRefusal::Changed | PeerRefusal::WrongProcess)
    }
}

/// Whether `facts` are the other slot's daemon's, and if not, the first thing
/// that is wrong, in the order a wrong process is cheapest to find.
pub fn check(facts: &Facts, expected: &Expected) -> Result<(), PeerRefusal> {
    if facts.pid != facts.socket_pid {
        return Err(PeerRefusal::WrongProcess);
    }
    if facts.pidversion != facts.pidversion_again {
        return Err(PeerRefusal::Changed);
    }
    if facts.pid == expected.own_pid {
        return Err(PeerRefusal::Myself);
    }
    if facts.euid != 0 {
        return Err(PeerRefusal::NotRoot);
    }
    if facts.ruid != 0 {
        return Err(PeerRefusal::NotRealRoot);
    }
    match facts.standing {
        Standing::Outside => {}
        Standing::InSession => return Err(PeerRefusal::InSession),
        Standing::Unknown => return Err(PeerRefusal::UnknownStanding),
    }
    if facts.dyld_env {
        return Err(PeerRefusal::DyldEnvironment);
    }
    if !facts.signed {
        return Err(PeerRefusal::Unsigned);
    }
    if facts.exe.strip_prefix("/System/Volumes/Data").unwrap_or(&facts.exe) != expected.exe {
        return Err(PeerRefusal::WrongProgram);
    }
    match (expected.cdhash, facts.cdhash) {
        (None, _) => Err(PeerRefusal::NoRecordedIdentity),
        (Some(h), _) if h == [0; 20] => Err(PeerRefusal::NoRecordedIdentity),
        (Some(want), Some(got)) if want == got => Ok(()),
        _ => Err(PeerRefusal::WrongIdentity),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd";
    const HASH: [u8; 20] = [0xb1; 20];

    fn good() -> Facts {
        Facts {
            euid: 0,
            ruid: 0,
            pid: 812,
            socket_pid: 812,
            pidversion: 41,
            pidversion_again: 41,
            standing: Standing::Outside,
            dyld_env: false,
            signed: true,
            exe: PROGRAM.to_owned(),
            cdhash: Some(HASH),
        }
    }

    fn expected() -> Expected {
        Expected { exe: PROGRAM.to_owned(), cdhash: Some(HASH), own_pid: 700 }
    }

    #[test]
    fn the_other_slots_daemon_at_its_recorded_identity_passes() {
        assert_eq!(check(&good(), &expected()), Ok(()));
        let on_data = Facts { exe: format!("/System/Volumes/Data{PROGRAM}"), ..good() };
        assert_eq!(check(&on_data, &expected()), Ok(()), "named as the data volume names it");
    }

    /// Each field wrong, alone, is refused for that field.
    #[test]
    fn each_wrong_field_is_refused_for_itself() {
        let cases: Vec<(&str, Facts, PeerRefusal)> = vec![
            ("a user's effective uid", Facts { euid: 501, ..good() }, PeerRefusal::NotRoot),
            ("another account's", Facts { euid: 1, ..good() }, PeerRefusal::NotRoot),
            ("a real uid that is not root's", Facts { ruid: 501, ..good() }, PeerRefusal::NotRealRoot),
            ("root's effective uid over another real one", Facts { euid: 0, ruid: 502, ..good() }, PeerRefusal::NotRealRoot),
            ("an audit token of one process and a socket of another", Facts { socket_pid: 813, ..good() }, PeerRefusal::WrongProcess),
            ("a generation that changed between reads", Facts { pidversion_again: 42, ..good() }, PeerRefusal::Changed),
            ("this process itself", Facts { pid: 700, socket_pid: 700, ..good() }, PeerRefusal::Myself),
            ("a process in a session", Facts { standing: Standing::InSession, ..good() }, PeerRefusal::InSession),
            ("a process not known to be outside", Facts { standing: Standing::Unknown, ..good() }, PeerRefusal::UnknownStanding),
            ("a DYLD_ variable", Facts { dyld_env: true, ..good() }, PeerRefusal::DyldEnvironment),
            ("a signature that is not valid", Facts { signed: false, ..good() }, PeerRefusal::Unsigned),
            ("another program", Facts { exe: "/usr/bin/true".to_owned(), ..good() }, PeerRefusal::WrongProgram),
            ("the same slot's program", Facts { exe: "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd".to_owned(), ..good() }, PeerRefusal::WrongProgram),
            ("a program in the slot's folder and not its bundle", Facts { exe: "/Library/Application Support/Guard/slots/b/guardd".to_owned(), ..good() }, PeerRefusal::WrongProgram),
            ("a program in the bundle's staging folder", Facts { exe: "/Library/Application Support/Guard/slots/b/guardd.app.new/Contents/MacOS/guardd".to_owned(), ..good() }, PeerRefusal::WrongProgram),
            ("the program in bin", Facts { exe: "/Library/Application Support/Guard/bin/guardd".to_owned(), ..good() }, PeerRefusal::WrongProgram),
            ("a program of the path's look", Facts { exe: format!("/tmp{PROGRAM}"), ..good() }, PeerRefusal::WrongProgram),
            ("the path with more after it", Facts { exe: format!("{PROGRAM}2"), ..good() }, PeerRefusal::WrongProgram),
            ("another code at the right path", Facts { cdhash: Some([0xb2; 20]), ..good() }, PeerRefusal::WrongIdentity),
            ("code with no hash read", Facts { cdhash: None, ..good() }, PeerRefusal::WrongIdentity),
            ("an all-zero hash", Facts { cdhash: Some([0; 20]), ..good() }, PeerRefusal::WrongIdentity),
        ];
        for (what, facts, want) in cases {
            assert_eq!(check(&facts, &expected()), Err(want), "{what}");
        }
    }

    /// Only a read that raced the process may pass if asked again.
    #[test]
    fn only_a_read_that_raced_the_process_is_worth_asking_again() {
        let all = [
            (PeerRefusal::NotRoot, false),
            (PeerRefusal::NotRealRoot, false),
            (PeerRefusal::WrongProcess, true),
            (PeerRefusal::Changed, true),
            (PeerRefusal::Myself, false),
            (PeerRefusal::InSession, false),
            (PeerRefusal::UnknownStanding, true),
            (PeerRefusal::DyldEnvironment, false),
            (PeerRefusal::Unsigned, false),
            (PeerRefusal::WrongProgram, false),
            (PeerRefusal::NoRecordedIdentity, false),
            (PeerRefusal::WrongIdentity, false),
        ];
        for (why, again) in all {
            assert_eq!(why.transient(), again, "{why:?}");
        }
    }

    /// No recorded identity admits no one, the right program included.
    #[test]
    fn a_program_with_no_recorded_identity_admits_no_one() {
        for recorded in [None, Some([0; 20])] {
            let e = Expected { cdhash: recorded, ..expected() };
            assert_eq!(check(&good(), &e), Err(PeerRefusal::NoRecordedIdentity), "{recorded:?}");
            assert_eq!(check(&Facts { cdhash: None, ..good() }, &e), Err(PeerRefusal::NoRecordedIdentity));
        }
    }

    /// Every field is checked on its own: a process wrong in each field at
    /// once is refused, and a process right in all but one is refused for that
    /// one, whichever one it is.
    #[test]
    fn every_field_alone_is_enough_to_refuse() {
        type Break = fn(&mut Facts);
        let breaks: Vec<(&str, Break)> = vec![
            ("euid", |f| f.euid = 501),
            ("ruid", |f| f.ruid = 501),
            ("pid", |f| f.socket_pid += 1),
            ("pidversion", |f| f.pidversion_again += 1),
            ("self", |f| {
                f.pid = 700;
                f.socket_pid = 700;
            }),
            ("standing", |f| f.standing = Standing::InSession),
            ("unknown standing", |f| f.standing = Standing::Unknown),
            ("dyld", |f| f.dyld_env = true),
            ("signed", |f| f.signed = false),
            ("exe", |f| f.exe = "/bin/sh".to_owned()),
            ("cdhash", |f| f.cdhash = Some([1; 20])),
        ];
        let mut all = good();
        for (what, wrong) in &breaks {
            let mut f = good();
            wrong(&mut f);
            assert!(check(&f, &expected()).is_err(), "{what}");
            wrong(&mut all);
        }
        assert!(check(&all, &expected()).is_err());
    }
}
