//! Starting from the job's shell. The measures that need root, the
//! namespaces and dropping groups, are only had as root, and on a hosted
//! runner every step may use `sudo` without a password. So guard-session
//! started as another account starts itself again through `sudo -n`,
//! with the same arguments, if sudo
//! allows that; if it does not, the measures that need root are missing.
//!
//! sudo resets the environment it passes on: in the VM it replaced `PATH`,
//! set `HOME` to root's and removed `LD_LIBRARY_PATH`. A step must run as it
//! would have, so the cleaned environment travels whole in variables of
//! guard-session's own, which sudo is asked to keep with `--preserve-env`, and
//! which guard-session started through sudo turns back into the command's
//! environment. Nothing goes on sudo's command line but option and
//! variable names and guard-session's own arguments, so no value does.
//!
//! sudo records the account that started it in `SUDO_UID` and `SUDO_GID`,
//! over anything the caller set. Any environment can hold those names
//! though, so guard-session reads them only when it can tell that sudo
//! started it for this route: the carrying variables are there, and its
//! parent is the program at `SUDO`.
//!
//! This is the pure part, built and tested on every system.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// sudo, by this path only, never through `PATH`, which the caller sets.
pub const SUDO: &str = "/usr/bin/sudo";

/// The start of the names of the variables that carry the cleaned
/// environment through sudo, numbered from 0.
pub const CARRIER: &str = "GUARD_SESSION_ENVIRONMENT_";

/// The most one carrier holds, well under the kernel's limit for one
/// variable, 32 pages (`MAX_ARG_STRLEN`, 128 KiB with 4 KiB pages).
pub const CHUNK: usize = 64 * 1024;

type Env = Vec<(OsString, OsString)>;

/// Whether a variable is one of the carriers.
pub fn is_carrier(name: &OsStr) -> bool {
    name.as_bytes().starts_with(CARRIER.as_bytes())
}

/// Split an environment into its carriers and the rest, each in order.
pub fn split_carriers<I: IntoIterator<Item = (OsString, OsString)>>(env: I) -> (Env, Env) {
    env.into_iter().partition(|(name, _)| is_carrier(name))
}

/// One byte as the carriers write it: printable ASCII but `%` as itself,
/// any other byte, the end of each variable included, as `%` and two
/// capital hexadecimal digits.
fn escape(b: u8, out: &mut Vec<u8>) {
    if (0x21..=0x7e).contains(&b) && b != b'%' {
        out.push(b);
    } else {
        out.extend_from_slice(format!("%{b:02X}").as_bytes());
    }
}

/// The carriers for an environment: each variable as `NAME=VALUE` and a
/// NUL, escaped, cut into `CHUNK`s. The first starts with how many there
/// are and a colon, so a carrier lost on the way is noticed.
pub fn encode(env: &[(OsString, OsString)]) -> Env {
    let mut text = Vec::new();
    for (name, value) in env {
        for b in name.as_bytes().iter().chain(b"=").chain(value.as_bytes()).chain(b"\0") {
            escape(*b, &mut text);
        }
    }
    let pieces: Vec<&[u8]> = if text.is_empty() { vec![&[][..]] } else { text.chunks(CHUNK).collect() };
    let count = pieces.len();
    pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| {
            let mut value = if i == 0 { format!("{count}:").into_bytes() } else { Vec::new() };
            value.extend_from_slice(piece);
            (OsString::from(format!("{CARRIER}{i}")), OsString::from_vec(value))
        })
        .collect()
}

/// The environment the carriers hold. Every carrier must be there once,
/// numbered from 0 to one less than the count the first gives, and every
/// byte must be as `encode` writes it; anything else is refused, with why.
pub fn decode(carriers: &[(OsString, OsString)]) -> Result<Env, String> {
    let mut pieces: Vec<Option<&[u8]>> = Vec::new();
    for (name, value) in carriers {
        let index = name.as_bytes().strip_prefix(CARRIER.as_bytes()).and_then(|n| std::str::from_utf8(n).ok());
        let Some(i) = index.filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).and_then(|n| n.parse::<usize>().ok())
        else {
            return Err(format!("{} is not a carrier's name", name.to_string_lossy()));
        };
        if i >= carriers.len() {
            return Err(format!("carrier {i} is past the {} given", carriers.len()));
        }
        if pieces.len() <= i {
            pieces.resize(i + 1, None);
        }
        if pieces[i].replace(value.as_bytes()).is_some() {
            return Err(format!("carrier {i} is given twice"));
        }
    }
    let first = pieces.first().copied().flatten().ok_or("carrier 0 is missing")?;
    let colon = first.iter().position(|b| *b == b':').ok_or("carrier 0 does not start with a count")?;
    let count = std::str::from_utf8(&first[..colon]).ok().and_then(|n| n.parse::<usize>().ok()).ok_or("carrier 0's count is not a number")?;
    if count != pieces.len() || count != carriers.len() {
        return Err(format!("{} carriers were given for a count of {count}", carriers.len()));
    }
    let mut text = first[colon + 1..].to_vec();
    for (i, piece) in pieces.iter().enumerate().skip(1) {
        text.extend_from_slice(piece.ok_or(format!("carrier {i} is missing"))?);
    }
    let mut block = Vec::with_capacity(text.len());
    let mut bytes = text.iter();
    while let Some(&b) = bytes.next() {
        if b == b'%' {
            let digits = [bytes.next(), bytes.next()];
            let hex = match digits {
                [Some(h), Some(l)] => std::str::from_utf8(&[*h, *l]).ok().filter(|s| s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())).and_then(|s| u8::from_str_radix(s, 16).ok()),
                _ => None,
            };
            block.push(hex.ok_or("a carrier holds a broken escape")?);
        } else if (0x21..=0x7e).contains(&b) {
            block.push(b);
        } else {
            return Err("a carrier holds a byte it would have escaped".into());
        }
    }
    let Some(body) = block.strip_suffix(&[0]) else {
        return if block.is_empty() { Ok(Vec::new()) } else { Err("the carriers' last variable is cut off".into()) };
    };
    let mut env = Vec::new();
    for entry in body.split(|b| *b == 0) {
        // As the standard library reads an environment: the name ends at
        // the first `=` after its first byte.
        let eq = entry.iter().skip(1).position(|b| *b == b'=').map(|p| p + 1).ok_or("a carried variable has no '='")?;
        env.push((OsString::from_vec(entry[..eq].to_vec()), OsString::from_vec(entry[eq + 1..].to_vec())));
    }
    Ok(env)
}

/// sudo's arguments: no password asked for, the carriers kept, then
/// guard-session at `program` with its own arguments.
pub fn arguments(program: &OsStr, carriers: &[(OsString, OsString)], args: &[OsString]) -> Vec<OsString> {
    let names: Vec<String> = carriers.iter().map(|(n, _)| n.to_string_lossy().into_owned()).collect();
    let mut out = vec![OsString::from("-n"), OsString::from(format!("--preserve-env={}", names.join(","))), OsString::from("--")];
    out.push(program.to_os_string());
    out.extend(args.iter().cloned());
    out
}

/// Whether sudo started guard-session for this route, so that `SUDO_UID`
/// and `SUDO_GID` were set by sudo: carriers came with it, and its parent
/// runs the program at `SUDO`.
pub fn started_by_sudo(carried: bool, parent_program: Option<&Path>) -> bool {
    carried && parent_program == Some(Path::new(SUDO))
}

/// Why sudo cannot make guard-session root here, if it is plain without
/// asking sudo: already started through sudo, which then did not make it
/// root; no_new_privs, which sudo cannot pass; or no sudo.
pub fn plainly_refused(carried: bool, no_new_privs: bool, sudo_present: bool) -> Option<String> {
    if carried {
        Some("it was started through sudo already, and that did not make it root".into())
    } else if no_new_privs {
        Some("no_new_privs is set, so sudo cannot make it root".into())
    } else if !sudo_present {
        Some(format!("there is no sudo at {SUDO}"))
    } else {
        None
    }
}

/// sudo's first line on standard error, shown in guard-session's own:
/// printable ASCII only, and no longer than a line should be.
pub fn first_line(stderr: &[u8]) -> String {
    let line = stderr.split(|b| *b == b'\n').find(|l| !l.is_empty()).unwrap_or_default();
    let shown: String = line.iter().map(|b| if (0x20..=0x7e).contains(b) { *b as char } else { '?' }).take(200).collect();
    if shown.is_empty() { "sudo said nothing".into() } else { shown }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&[u8], &[u8])]) -> Env {
        pairs.iter().map(|(k, v)| (OsString::from_vec(k.to_vec()), OsString::from_vec(v.to_vec()))).collect()
    }

    /// A step's environment with what sudo would change, and odd bytes.
    fn step() -> Env {
        env(&[
            (b"PATH", b"/home/runner/.local/bin:/usr/local/bin:/usr/bin:/bin"),
            (b"HOME", b"/home/runner"),
            (b"LD_LIBRARY_PATH", b"/opt/tool/lib"),
            (b"PYTHONPATH", b"/home/runner/work/app"),
            (b"EMPTY", b""),
            (b"EQUALS", b"a=b=c"),
            (b"PERCENT", b"100%25 %"),
            (b"SPACES_AND_LINES", b" two\nlines\t "),
            (b"NOT_UTF8", &[0xff, 0xfe, b'x', 0x80]),
            (b"=ODD_NAME", b"v"),
        ])
    }

    #[test]
    fn an_environment_comes_back_whole_and_in_order() {
        let e = step();
        let carriers = encode(&e);
        assert_eq!(carriers.len(), 1);
        assert_eq!(decode(&carriers), Ok(e));
        assert_eq!(decode(&encode(&[])), Ok(Vec::new()));
        assert_eq!(encode(&[]), env(&[(b"GUARD_SESSION_ENVIRONMENT_0", b"1:")]));
    }

    #[test]
    fn the_carriers_hold_only_printable_ascii() {
        for (_, v) in encode(&step()) {
            assert!(v.as_bytes().iter().all(|b| (0x21..=0x7e).contains(b)), "{v:?}");
        }
    }

    #[test]
    fn a_large_environment_is_cut_into_carriers_and_comes_back() {
        let big = vec![b'%'; CHUNK]; // three bytes each, escaped
        let mut e = step();
        e.push((OsString::from("BIG"), OsString::from_vec(big)));
        let carriers = encode(&e);
        assert_eq!(carriers.len(), 4);
        assert!(carriers.iter().all(|(_, v)| v.len() <= CHUNK + 8));
        let names: Vec<_> = carriers.iter().map(|(n, _)| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["GUARD_SESSION_ENVIRONMENT_0", "GUARD_SESSION_ENVIRONMENT_1", "GUARD_SESSION_ENVIRONMENT_2", "GUARD_SESSION_ENVIRONMENT_3"]);
        assert_eq!(decode(&carriers), Ok(e.clone()));
        // In any order, as an environment may list them.
        let mut shuffled = carriers.clone();
        shuffled.reverse();
        assert_eq!(decode(&shuffled), Ok(e));
    }

    #[test]
    fn carriers_lost_added_or_broken_are_refused_not_guessed() {
        let mut e = step();
        e.push((OsString::from("BIG"), OsString::from_vec(vec![b'x'; 2 * CHUNK])));
        let carriers = encode(&e);
        assert_eq!(carriers.len(), 3);
        let without = |i: usize| carriers.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c.clone()).collect::<Env>();
        assert!(decode(&without(0)).is_err());
        assert!(decode(&without(1)).is_err());
        assert!(decode(&without(2)).is_err(), "the last carrier lost");
        let mut twice = carriers.clone();
        twice.push(carriers[1].clone());
        assert!(decode(&twice).is_err());
        let mut extra = carriers.clone();
        extra.push((OsString::from("GUARD_SESSION_ENVIRONMENT_3"), OsString::from("x")));
        assert!(decode(&extra).is_err());
        for (name, value) in [
            ("GUARD_SESSION_ENVIRONMENT_0", "no count"),
            ("GUARD_SESSION_ENVIRONMENT_0", "x:A=1%00"),
            ("GUARD_SESSION_ENVIRONMENT_0", "1:A=1"),
            ("GUARD_SESSION_ENVIRONMENT_0", "1:A=1%0"),
            ("GUARD_SESSION_ENVIRONMENT_0", "1:A=1%zz%00"),
            ("GUARD_SESSION_ENVIRONMENT_0", "1:A=1%0a%00"),
            ("GUARD_SESSION_ENVIRONMENT_0", "1:A=a b%00"),
            ("GUARD_SESSION_ENVIRONMENT_0", "1:NOEQUALS%00"),
            ("GUARD_SESSION_ENVIRONMENT_0", "2:A=1%00"),
            ("GUARD_SESSION_ENVIRONMENT_X", "1:A=1%00"),
            ("GUARD_SESSION_ENVIRONMENT_", "1:A=1%00"),
            ("GUARD_SESSION_ENVIRONMENT_+0", "1:A=1%00"),
        ] {
            assert!(decode(&env(&[(name.as_bytes(), value.as_bytes())])).is_err(), "{name}={value}");
        }
        assert!(decode(&[]).is_err());
        assert_eq!(decode(&env(&[(b"GUARD_SESSION_ENVIRONMENT_0", b"1:A=1%00B=%00")])), Ok(env(&[(b"A", b"1"), (b"B", b"")])));
    }

    #[test]
    fn carriers_are_split_from_the_rest_in_order() {
        let mut all = env(&[(b"A", b"1"), (b"GUARD_SESSION_ENVIRONMENT_0", b"1:"), (b"B", b"2")]);
        all.push((OsString::from("GUARD_SESSION_ENVIRONMENT_NOT_A_NUMBER"), OsString::from("x")));
        let (carriers, rest) = split_carriers(all);
        assert_eq!(rest, env(&[(b"A", b"1"), (b"B", b"2")]));
        assert_eq!(carriers.len(), 2);
        assert!(!is_carrier(OsStr::new("GUARD_SESSION")));
    }

    #[test]
    fn sudos_arguments_name_the_carriers_and_hold_no_value() {
        let secret = "kept-stand-in-value";
        let e = env(&[(b"KEPT_TOKEN", secret.as_bytes()), (b"PLAIN", b"plain")]);
        let carriers = encode(&e);
        let args = arguments(
            OsStr::new("/opt/guard/bin/guard-session"),
            &carriers,
            &[OsString::from("--keep"), OsString::from("KEPT_TOKEN"), OsString::from("bash"), OsString::from("/tmp/step.sh")],
        );
        let shown: Vec<_> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(
            shown,
            [
                "-n",
                "--preserve-env=GUARD_SESSION_ENVIRONMENT_0",
                "--",
                "/opt/guard/bin/guard-session",
                "--keep",
                "KEPT_TOKEN",
                "bash",
                "/tmp/step.sh"
            ]
        );
        assert!(shown.iter().all(|a| !a.contains(secret) && !a.contains("plain")));
        let many = encode(&env(&[(b"BIG", &vec![b'x'; 2 * CHUNK][..])]));
        let shown = arguments(OsStr::new("/p"), &many, &[]);
        assert_eq!(shown[1], OsString::from("--preserve-env=GUARD_SESSION_ENVIRONMENT_0,GUARD_SESSION_ENVIRONMENT_1,GUARD_SESSION_ENVIRONMENT_2"));
    }

    #[test]
    fn sudos_variables_are_trusted_only_when_sudo_started_this_route() {
        assert!(started_by_sudo(true, Some(Path::new("/usr/bin/sudo"))));
        assert!(!started_by_sudo(false, Some(Path::new("/usr/bin/sudo"))), "started by hand through sudo");
        assert!(!started_by_sudo(true, Some(Path::new("/usr/bin/bash"))), "carriers set by hand");
        assert!(!started_by_sudo(true, Some(Path::new("/tmp/sudo"))));
        assert!(!started_by_sudo(true, None));
    }

    #[test]
    fn sudo_is_not_asked_when_it_plainly_cannot_help() {
        assert!(plainly_refused(true, false, true).expect("carried").contains("started through sudo already"));
        assert!(plainly_refused(false, true, true).expect("nnp").contains("no_new_privs"));
        assert!(plainly_refused(false, false, false).expect("none").contains("/usr/bin/sudo"));
        assert_eq!(plainly_refused(false, false, true), None);
    }

    #[test]
    fn sudos_message_is_shown_as_one_plain_line() {
        assert_eq!(first_line(b"sudo: a password is required\n"), "sudo: a password is required");
        assert_eq!(first_line(b"\n\x1b[31mred\x07\nnext"), "?[31mred?");
        assert_eq!(first_line(b""), "sudo said nothing");
        assert_eq!(first_line(&[b'x'; 500]).len(), 200);
    }
}
