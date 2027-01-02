//! What the daemon writes of each record the programs leave: the decision
//! log's record under its rule, and a line in words, as R-027's and
//! R-013's are written (`decide::told`, `logging::Planting`): in full, each
//! value a session or a listener chose made visible, only where the records
//! go to the journal; beside a decision log by rule and reason alone. The
//! refused programs print only "Operation not permitted", so these words are
//! Guard's explanation. Told lines are limited to one a minute for each
//! session and listener, so that a session's every call on the bus does not
//! fill the journal.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use model::{AgentTag, Mode, Verdict as Would};
use policy::often::{Often, often};

use super::progs::{R_CLOSED, R_DEVICE, R_EVADE, R_GUARD, R_INPUT, R_MODULES, R_TRACE, R_MULTIPLEXER, R_OTHER_APP, R_PROC, R_REACH, R_READS, R_ROOT, R_SIGN_IN, R_SSH_AGENT, R_USER_MANAGER};
use super::record::{Event, Kind, Target, Verdict};

/// A record's session where the worker cannot name it: its caller has
/// ended and neither its cgroup nor lineage places it, which says nothing of
/// whether that session runs on.
pub const UNNAMED: &str = "a session Guard could not name";

/// The advice an R-035 line ends with: told where the setting tells, and
/// refused where it refuses.
pub const INPUT_TOLD: &str = "Guard tells a session's connection to a display, audio or accessibility server, through which what the developer sees, hears and types \
     can be reached, and lets it through; guardd-linux --input refused would refuse it";
pub const INPUT_REFUSED: &str = "Guard keeps a session from a display, audio or accessibility server, through which what the developer sees, hears and types can be reached; \
     if it was meant, run it outside the session";

/// The advice an R-035 record's line ends with, by its verdict.
pub fn input_advice(v: Verdict) -> &'static str {
    match v {
        Verdict::Told => INPUT_TOLD,
        Verdict::Refused | Verdict::WouldRefuse => INPUT_REFUSED,
    }
}

/// The advice every line ends with, the agent's explanation too.
pub const OUTSIDE: &str = "Guard keeps a session from having a program started outside itself, where nothing judges it; \
     if it was meant, run it outside the session";

/// The advice a line on a connection to a socket as good as root ends with
/// (R-027), for the sessions it is refused to and the ones it is told to.
pub const ROOT_ADVICE: &str = "Guard keeps a session from asking a service that trusts every caller with root to act, which would make the session as good as root; \
     if it was meant, run it outside the session";

pub const MULTIPLEXER_REASON: &str =
    "a terminal multiplexer's server, an ssh master or an editor's server the session did not start, which runs what it is sent outside the session";
pub const BUS_PROXY_REASON: &str = "a Flatpak app's bus proxy, through which a session reaches the session bus, which judges it as the bus is judged";
pub const SIGN_IN_REASON: &str = "this machine's own SSH server, whose sign-in starts a shell outside the session";
/// A socket an SSH login listens on, judged by its listener's process,
/// sshd's: its forwarded agent, where sshd names it, and any other.
pub const FORWARDED_AGENT_REASON: &str =
    "an SSH agent forwarded into this machine by a login, which hands a session the use of every key the far side's agent holds";
pub const FORWARDED_REASON: &str = "a socket an SSH login forwards into this machine from another, which may be an SSH agent forwarded to a path of the login's choosing, \
     or the far side's gpg-agent or Docker";

/// Whether `name` is where OpenSSH 9.6p1's sshd puts a forwarded agent,
/// `/tmp/ssh-` and ten characters, then `/agent.` and a number
/// (`session.c`), for the words alone: every socket a login listens on is
/// refused alike.
pub fn sshd_agent_name(name: &[u8]) -> bool {
    name.len() > 26 && name.starts_with(b"/tmp/ssh-") && name[19..].starts_with(b"/agent.")
}

/// How long a told line for one session and listener stays the only one.
pub const TOLD_EVERY: Duration = Duration::from_secs(60);

/// A rule's identifier, by its number.
pub fn rule_name(n: u32) -> Option<&'static str> {
    match n {
        R_SSH_AGENT => Some("R-007"),
        R_GUARD => Some(policy::guardfs::RULE),
        R_MULTIPLEXER => Some("R-016"),
        R_USER_MANAGER => Some("R-017"),
        R_ROOT => Some("R-027"),
        R_SIGN_IN => Some("R-028"),
        R_OTHER_APP => Some("R-018"),
        R_READS => Some("R-022"),
        R_CLOSED => Some("R-026"),
        R_PROC => Some("R-029"),
        R_REACH => Some(policy::reach::RULE),
        R_INPUT => Some(control::protocol::INPUT_RULE),
        R_DEVICE => Some(policy::devices::RULE),
        super::bulk::R_BULK => Some("R-014"),
        super::progs::R_NET => Some(policy::net::RULE),
        R_EVADE => Some(policy::evade::RULE),
        R_MODULES => Some(policy::modules::RULE),
        R_TRACE => Some(policy::guardfs::TRACE_RULE),
        _ => policy::held::rule(n),
    }
}

/// The server of R-016's a listener's program is, if any.
pub fn server(p: Option<super::record::Program>) -> Option<policy::outside::Server> {
    use super::record::Program;
    use policy::outside::Server;
    match p? {
        Program::Tmux | Program::Screen => Some(Server::Multiplexer),
        Program::Ssh => Some(Server::SshMaster),
        Program::Nvim => Some(Server::Neovim),
        Program::Emacs => Some(Server::Emacs),
        Program::BusProxy | Program::Sshd => None,
    }
}

/// Why, in words: the names map's reason for a listener judged by its name,
/// else the program's own rule's.
pub fn reason(e: &Event, by_name: Option<&'static str>) -> &'static str {
    match (e.kind, e.rule, by_name) {
        (Kind::Tcp, ..) => SIGN_IN_REASON,
        (_, _, Some(r)) => r,
        (_, super::progs::R_NET, None) if matches!(e.target, Target::Unix(_)) => policy::net::reason(policy::net::Class::NamesBus),
        (_, R_MULTIPLEXER, None) => MULTIPLEXER_REASON,
        (_, R_USER_MANAGER, None) if e.program == Some(super::record::Program::BusProxy) => BUS_PROXY_REASON,
        (_, R_SSH_AGENT, None) if e.program == Some(super::record::Program::Sshd) => match &e.target {
            Target::Unix(n) if sshd_agent_name(n) => FORWARDED_AGENT_REASON,
            _ => FORWARDED_REASON,
        },
        _ => "a socket Guard's tables name",
    }
}

/// The decision a record stands for. A would-be refusal is a refusal the
/// mode let through, as the decision log writes one (`Verdict::answer`).
pub fn decision(e: &Event, reason: &'static str) -> policy::Decision {
    let would = match e.verdict {
        Verdict::Told => Would::Log,
        Verdict::Refused | Verdict::WouldRefuse => Would::Deny,
    };
    policy::Decision { would, rule: rule_name(e.rule), reason }
}

/// R-023's own record's mode, for [`crate::decide::record`]'s `sent`:
/// observe mode's own shape, `sent: Allow` with `would: Deny`, whenever
/// the programs' own verdict let the connection, send or listen through
/// as one that would have been refused, whether that is because the
/// daemon is observing or because `--network told` is, which lets every
/// refusal of this layer alone through that way whatever the daemon's
/// own mode is; the daemon's real mode otherwise. Needed by both of
/// R-023's own paths through `Telling::tell`, `tell_net`'s `Kind::Net`
/// one and the generic one `names_bus`'s `Kind::Stream` records reach instead:
/// `model::Record::validate`'s own `SentDisagreesWithVerdict` allows a
/// would-be refusal no other shape under `Mode::Enforce`, so `--network
/// told`'s own refusal of a connection actually let through, recorded with the
/// daemon's real `Mode::Enforce` unchanged, would read and show as a plain
/// refusal, never as one that would have been made.
pub fn net_record_mode(verdict: Verdict, mode: Mode) -> Mode {
    if verdict == Verdict::WouldRefuse { Mode::Observe } else { mode }
}

/// Whether R-023's own decision, with the programs' verdict `verdict`
/// under the daemon's real `mode`, counts toward a session's own
/// refusal total (`control::Sessions::refused`), which `guard-session`'s
/// own CI step reads together with the daemon's real mode alone to
/// decide whether to fail it: a genuine refusal always does; a would-be
/// one only where the daemon's own mode is observing, as
/// `Sessions::refused`'s own words already say ("a refusal, or in
/// observe mode one that would have been made"); never where
/// `--network told` is what let it through while the daemon's own mode
/// is `Enforce`, as [`net_record_mode`] holds for the record: a told switch's
/// own would-be refusal is no more a real refusal to the step than observe
/// mode's own is to it, whatever the daemon's real mode says. The probing
/// tripwire's own charge is deliberately unlike this one:
/// `control::tripwire::Charge::refused` is documented as "the decision, before
/// any told switch", so a told switch's own would-be refusal still trips it.
pub fn net_counts_as_refusal(verdict: Verdict, mode: Mode) -> bool {
    match verdict {
        Verdict::Told => false,
        Verdict::Refused => true,
        Verdict::WouldRefuse => mode == Mode::Observe,
    }
}

/// Why R-023 judges `e`, to an address `names` name, the newest first: what
/// kind of service is there, where its port or the newest name says; `own` is
/// its session's own server.
pub fn net_reason(e: &Event, names: &[String], own: bool) -> &'static str {
    match &e.target {
        _ if own => policy::net::OWN_AGAIN,
        Target::Net { class, port, .. } => policy::addressed::reason(*class, *port, names),
        _ => "",
    }
}

/// How often R-023's `e`, to an address `names` name, is told
/// (`policy::often`): one the rule tells of, or a refusal `--network told`
/// lets through while the daemon enforces, and none else.
pub fn net_often(e: &Event, names: &[String], tag: Option<&AgentTag>, mode: Mode) -> Often {
    let (Some(tag), Target::Net { class, port, kind, .. }) = (tag, &e.target) else { return Often::Session };
    let through = match e.verdict {
        Verdict::Told => true,
        Verdict::WouldRefuse => mode == Mode::Enforce,
        Verdict::Refused => false,
    };
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    often(tag, through, *class, &names, *port, i32::from(*kind) == super::progs::SOCK_STREAM)
}

/// Whether what is told `how` often is told now: a place told once for each
/// account by who `account` says the caller's is, asked only then; to one
/// not known, each time.
pub fn net_told(how: &Often, account: impl FnOnce() -> Option<u32>, told: &mut policy::often::Told, now_ms: u64) -> bool {
    match how {
        Often::Session => true,
        Often::Account(places) => account().is_none_or(|a| told.first(a, places, now_ms)),
    }
}

/// What was connected to, as the decision log names it: a socket's bound
/// name, an abstract one with `@` for its first NUL, as `ss` shows it; or
/// `tcp:` with the address and port.
pub fn target_text(e: &Event) -> String {
    match &e.target {
        Target::Unix(n) => match n.split_first() {
            Some((0, rest)) => format!("@{}", String::from_utf8_lossy(rest)),
            _ => String::from_utf8_lossy(n).into_owned(),
        },
        Target::Tcp(std::net::IpAddr::V6(a), p) => format!("tcp:[{a}]:{p}"),
        Target::Tcp(a, p) => format!("tcp:{a}:{p}"),
        Target::Place { .. } => String::from_utf8_lossy(kept_end(e)).into_owned(),
        // A thread's own entry by its thread.
        Target::Proc { pid, tid, entry, .. } if *tid != 0 && tid != pid => format!("/proc/{pid}/task/{tid}/{}", entry.name()),
        Target::Proc { pid, entry, .. } => format!("/proc/{pid}/{}", entry.name()),
        Target::Reach { pid, route: policy::reach::Route::DumpSignal, signal, .. } => format!("pid {pid}, signal {signal}"),
        Target::Reach { pid, route, .. } => format!("pid {pid}, {}", route.name()),
        Target::Guard { change: policy::guardfs::Change::Signal(n), pid, .. } => format!("pid {pid}, signal {n}"),
        Target::Guard { dev, ino, .. } => format!("device {dev:#x}, inode {ino}"),
        Target::Bulk { over, source, destination, .. } => String::from_utf8_lossy(if *over { destination } else { source }).into_owned(),
        Target::Device { rdev, .. } => format!("device {}:{}", policy::devices::major(*rdev), policy::devices::minor(*rdev)),
        Target::Ask { dev, ino, .. } => format!("the build folder of device {dev:#x}, inode {ino}"),
        Target::Net { class: policy::net::Class::RawSocket, family, .. } => if i32::from(*family) == super::net::AF_PACKET { "packet socket" } else { "raw socket" }.to_owned(),
        Target::Net { addr, port, kind, protocol, .. } => net_text(*addr, *port, *kind, *protocol),
        Target::Evade { text, .. } => String::from_utf8_lossy(text).into_owned(),
        Target::Module { name } if name.is_empty() => "a module whose name could not be read".to_owned(),
        Target::Module { name } => String::from_utf8_lossy(name).into_owned(),
    }
}

/// What R-023's lines end with: why the layer judges.
pub const NET_WHY: &str = "Guard keeps each kind of session to the destinations its work needs, so what it holds cannot be sent anywhere else";

/// R-023's lines, the full one and the plain one, for a session's
/// connection or send to `target`, its destination in words.
pub fn net_lines(e: &Event, reason: &str, target: &str, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::WouldRefuse => "would have refused",
        Verdict::Told => "told of",
    };
    let what = if e.kind == Kind::ReceivedUnix {
        // `netubus`'s and `netbsend`'s own records, a Unix stream
        // socket already connected to, or connected to only after it
        // was handed over, the system bus or resolved's Varlink
        // socket: the same `Kind::ReceivedUnix` `lines`' own wording already
        // reads. The dispatch in `run.rs` sends a `Target::Unix` record of
        // R-023's here by rule number rather than by target shape, and every
        // other arm of this match reads `Target::Net` alone, so without this
        // one it would fall to the catch-all, "the connection".
        "received socket"
    } else {
        match &e.target {
            Target::Net { class: policy::net::Class::SourceRoute, .. } => "source route",
            Target::Net { class: policy::net::Class::OwnListen, .. } => "listen",
            Target::Net { class: policy::net::Class::RawSocket, .. } => target,
            // A socket received over a Unix socket or taken with
            // `pidfd_getfd`, judged by its own current peer, worded apart from
            // a connection or a send this session's own call made, and ahead
            // of the SCTP wording below: were a received SCTP socket's own
            // line to say "SCTP socket" too, it would read the same as a
            // freshly made one's own refusal at `socket_made`, and two
            // different cases would look the same in the log.
            Target::Net { received: true, .. } => "received socket",
            Target::Net { addr: None, protocol, .. } if i32::from(*protocol) == super::net::IPPROTO_SCTP => "SCTP socket",
            Target::Net { send: true, .. } => "send",
            _ => "connection",
        }
    };
    let observe = if e.verdict == Verdict::WouldRefuse { " (observe or --network told: allowed)" } else { "" };
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(&t.session)),
        None => UNNAMED.to_owned(),
    };
    // A raw socket is given no address at its making.
    let to = if what == target { String::new() } else { format!(", to {}", v(target)) };
    let full = format!("{done} the {what} of pid {} ({}), in {session}{to}, under {}: {reason}. {NET_WHY}{observe}", e.pid, v(exe), policy::net::RULE);
    let plain = format!("{done} a session's {what} under {}: {reason}. {NET_WHY}{observe}", policy::net::RULE);
    (full, plain)
}

/// A connection's or a send's destination in words: its protocol, address
/// and port, as `tcp:` names R-028's, or the socket's kind where no address
/// was read.
pub fn net_text(addr: Option<std::net::IpAddr>, port: u16, kind: u16, protocol: u16) -> String {
    let proto = match (i32::from(kind), i32::from(protocol)) {
        // SCTP's checked by its protocol before `SOCK_STREAM`'s fallback,
        // since a one-to-one SCTP socket is `SOCK_STREAM` too.
        (_, super::net::IPPROTO_SCTP) => "sctp",
        (_, super::net::IPPROTO_TCP) | (super::progs::SOCK_STREAM, _) => "tcp",
        (_, super::net::IPPROTO_UDP) => "udp",
        (super::net::SOCK_RAW, _) => "raw",
        _ => "socket",
    };
    match addr {
        Some(std::net::IpAddr::V6(a)) => format!("{proto}:[{a}]:{port}"),
        Some(a) => format!("{proto}:{a}:{port}"),
        None => format!("{proto}:(no address read)"),
    }
}

/// The full line and the plain one, for a record of the process `pid`
/// running `exe` in the session `tag`, if it is still known.
pub fn lines(e: &Event, reason: &'static str, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::WouldRefuse => "would have refused",
        Verdict::Told => "told of",
    };
    let rule = rule_name(e.rule).unwrap_or("an unknown rule");
    let observe = if e.verdict == Verdict::WouldRefuse { " (observe: allowed)" } else { "" };
    // A socket received already connected, or connected only after it
    // was handed over, worded apart from a session's own direct
    // connection to the same, which `stream` still gives this program's own
    // wording: else `netubus` and `netbsend` would share `stream`'s own "the
    // connection" wording with every direct connect `stream` itself judges.
    let what = if e.kind == Kind::ReceivedUnix { "received socket" } else { "connection" };
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(&t.session)),
        None => UNNAMED.to_owned(),
    };
    let advice = if e.rule == R_INPUT {
        input_advice(e.verdict)
    } else if e.rule == R_ROOT {
        ROOT_ADVICE
    } else {
        OUTSIDE
    };
    let full = format!(
        "{done} the {what} of pid {} ({}), in {session}, to {}, under {rule}: {reason}. {advice}{observe}",
        e.pid,
        v(exe),
        v(&target_text(e))
    );
    let plain = format!("{done} a session's {what} under {rule}: {reason}. {advice}{observe}");
    (full, plain)
}

/// The advice a place's line ends with.
pub const PLACE: &str = "Guard keeps a session from taking the place of a socket made outside itself, which the developer's own programs would then reach; \
     if it was meant, do it outside the session";

/// The advice a line on a removal or renaming of one of Guard's own files
/// ends with (R-008).
pub const GUARD_PLACE: &str = "Guard keeps a session from moving or removing its own files and folders, which guardd-linux and its installer keep; \
     if it was meant, do it outside the session";

/// The advice a closed path's place's line ends with (R-026).
pub const CLOSED_PLACE: &str = "Guard keeps a session from taking the place of a path closed to sessions, which a program outside every session reads by its path; \
     if it was meant, do it outside the session";

/// Why a place is kept, by the rule it falls under (`places::rule_of`).
pub fn place_reason(rule: u32) -> &'static str {
    match rule {
        R_SSH_AGENT => "an SSH agent's socket made outside the session, in whose place a session's listener would be handed the developer's keys",
        R_USER_MANAGER => "the account's service manager's or session bus's socket, in whose place a session's listener would be asked to start the developer's programs",
        R_MULTIPLEXER => "a terminal multiplexer's or an ssh master's socket made outside the session, in whose place a session's server would be sent the developer's commands",
        R_GUARD => "a file or folder of Guard, which guardd-linux and its installer keep, renamed or removed from a session",
        R_CLOSED => "a folder that holds a path closed to sessions, in whose place a folder of the session's own would be read by the program that reads that path, as a self-hosted runner reads its own files",
        _ => "a socket made outside the session, in whose place a session's listener would be reached by the developer's own programs",
    }
}

/// A place's record's parts: whether it was renamed over, a folder, and
/// its ends' names.
fn parts(e: &Event) -> (bool, bool, &[u8], &[u8]) {
    match &e.target {
        Target::Place { over, folder, source, destination, .. } => (*over, *folder, source, destination),
        _ => (false, false, b"", b""),
    }
}

/// The name of the end a place's record kept: the destination's for one
/// renamed over, else the source's.
pub fn kept_end(e: &Event) -> &[u8] {
    let (over, _, source, destination) = parts(e);
    if over { destination } else { source }
}

/// The full line and the plain one for a place's record, its kept end at
/// `path`.
pub fn place_lines(e: &Event, path: &[u8], reason: &'static str, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::Told => "told of",
        Verdict::WouldRefuse => "would have refused",
    };
    let rule = rule_name(e.rule).unwrap_or("an unknown rule");
    let observe = match e.verdict {
        Verdict::WouldRefuse => " (observe: allowed)",
        Verdict::Told => " (told: allowed)",
        Verdict::Refused => "",
    };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (over, folder, source, destination) = parts(e);
    let kept = format!("{}{}", if folder { "the folder " } else { "" }, v(path));
    let vacant = matches!(e.target, Target::Place { vacant: true, .. });
    let (what, act) = match (e.kind, over, vacant) {
        (Kind::Unlink, ..) => (format!("the removal of {kept}"), "removal"),
        (Kind::Make, ..) => (format!("the making of {}, where a socket made outside the session was,", v(path)), "making"),
        (_, true, true) => (format!("the renaming of {} to {}, where a socket made outside the session was,", v(source), v(path)), "renaming"),
        // Out of a vacant place, its old end.
        (_, false, true) => (format!("the renaming of {}, where a socket made outside the session was, to {}", v(path), v(destination)), "renaming"),
        (_, false, false) => (format!("the renaming of {kept} to {}", v(destination)), "renaming"),
        (_, true, false) => (format!("the renaming of {} over {kept}", v(source)), "renaming"),
    };
    // A closed path's folder (R-026) in its own words, a socket's in its.
    let (place, advice) = match e.rule {
        R_CLOSED => ("a closed path's place", CLOSED_PLACE),
        R_GUARD => ("one of Guard's own files or folders", GUARD_PLACE),
        _ => ("a socket's place", PLACE),
    };
    let full = format!("{done} {what} by pid {} ({}), in {session}, under {rule}: {reason}. {advice}{observe}", e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's {act} of {place} under {rule}: {reason}. {advice}{observe}");
    (full, plain)
}

/// The decision log's event and target for a place's record: a removal of
/// the file at `path`, or a renaming, its kept end at `path` and the other
/// by its name.
pub fn place_record(e: &Event, path: &[u8]) -> (model::EventKind, model::Target) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let (over, folder, source, destination) = parts(e);
    match e.kind {
        Kind::Unlink => return (model::EventKind::AuthUnlink, model::Target::File { path: text(path), alias_of: None }),
        Kind::Make => return (model::EventKind::AuthCreate, model::Target::File { path: text(path), alias_of: None }),
        _ => {}
    }
    let (source, destination) = if over { (text(source), text(path)) } else { (text(path), text(destination)) };
    let t = model::Target::Move { source, destination, folder: folder && !over, source_alias_of: None, destination_alias_of: None, counted_destination: false };
    (model::EventKind::AuthRename, t)
}

/// R-036's advice, which each of its lines ends with.
pub const VOLUME_ADVICE: &str = "Guard tells a session's use of a removable disk or a shared folder outside its project, once for each session and volume, and lets it through; \
     --volume-own names a volume that is yours alone, which Guard does not judge";

/// What a session did on a volume, in words after "the".
fn volume_act(act: crate::volumes::Act) -> &'static str {
    match act {
        crate::volumes::Act::Write => "write to",
        crate::volumes::Act::Open => "opening of a file on",
    }
}

/// R-036's lines, the full one and the plain one, for a session's use of the
/// volume mounted at `point`: what was done, by which process and in which
/// session, and the reason; the plain line names neither volume nor process
/// nor session.
pub fn volume_lines(act: crate::volumes::Act, class: crate::volumes::Class, point: &str, pid: u32, exe: &str, tag: &AgentTag) -> (String, String) {
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let reason = crate::volumes::reason(class, act);
    let full = format!(
        "told of the {} a {} ({}) by pid {pid} ({}), in a session started by {} ({}), under {}: {reason}. {VOLUME_ADVICE}",
        volume_act(act),
        class.words(),
        v(point),
        v(exe),
        tag.kind.describe(),
        v(&tag.session),
        control::protocol::VOLUME_RULE
    );
    let plain = format!("told of a session's {} a {} under {}: {reason}. {VOLUME_ADVICE}", volume_act(act), class.words(), control::protocol::VOLUME_RULE);
    (full, plain)
}

/// The advice a line on a change of mode, owner or size of one of Guard's
/// own files, or a signal to one of its programs, ends with (R-008).
pub const GUARD_CHANGE: &str = "Guard keeps a session from changing its own files, which guardd-linux and its installer keep, or from signalling its own programs; \
     if it was meant, do it outside the session";

/// R-008's reason for a record, the policy's own for the change it names.
/// R-102's reason for a record: the class's and the open's own
/// (`policy::devices::reason`), refused or told as its verdict says.
pub fn device_reason(e: &Event) -> &'static str {
    use policy::devices::Class;
    let (class, write) = match &e.target {
        Target::Device { raw: true, write, .. } => (Class::Raw, *write),
        _ => (Class::Capture, false),
    };
    policy::devices::reason(class, write, e.verdict != Verdict::Told)
}

/// The full line and the plain one for R-102's record: which node a session
/// opened, by its numbers, for writing or not, by whom and in which session;
/// the plain line names neither the node nor the process.
pub fn device_lines(e: &Event, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::Told => "told of",
        Verdict::WouldRefuse => "would have refused",
    };
    let note = match e.verdict {
        Verdict::Refused => "",
        Verdict::WouldRefuse => " (observe: allowed)",
        Verdict::Told => " (told: allowed)",
    };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (what, kind) = match &e.target {
        Target::Device { raw: true, write: true, .. } => ("the open for writing of", "raw"),
        Target::Device { raw: true, .. } => ("the open for reading of", "raw"),
        _ => ("the open of", "capture"),
    };
    let rule = rule_name(e.rule).unwrap_or("an unknown rule");
    let reason = device_reason(e);
    let advice = if kind == "raw" { policy::devices::TOLD } else { DEVICE_CAPTURE_ADVICE };
    let full = format!("{done} {what} {} by pid {} ({}), in {session}, under {rule}: {reason}. {advice}{note}", target_text(e), e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's open of a {kind} device under {rule}: {reason}. {advice}{note}");
    (full, plain)
}

/// What a line on a capture device ends with: it is told, since a headed
/// browser or a desktop test opens these in ordinary work.
pub const DEVICE_CAPTURE_ADVICE: &str = "Guard tells a session's open of an input, video, sound or framebuffer device, or of a node that injects input, and lets it through unless \
     --device-capture refused is set; if it was not meant, check what ran";

/// The decision log's event and target for R-102's record: an open of the
/// node, by its numbers.
pub fn device_record(e: &Event) -> (model::EventKind, model::Target) {
    (model::EventKind::AuthOpen, model::Target::File { path: target_text(e), alias_of: None })
}

pub fn guard_reason(e: &Event) -> &'static str {
    match (&e.target, e.rule) {
        (Target::Guard { change, .. }, R_TRACE) => change.trace_reason(),
        (Target::Guard { change, .. }, _) => change.reason(),
        (_, R_TRACE) => policy::guardfs::Change::Mode.trace_reason(),
        _ => policy::guardfs::Change::Mode.reason(),
    }
}

/// The advice a line on a change to a record of what happened ends with
/// (R-044).
pub const TRACE_CHANGE: &str = "Guard keeps a session from changing the times, mode, owner or size of a record of what happened, which would make it look older or newer \
     than it is; if it was meant, do it outside the session";

/// The full line and the plain one for R-008's record of a change of mode,
/// owner or size of one of Guard's own files, or a signal to one of its
/// programs: the file at `path`, or the program running `target_exe`, by
/// whom, in which session; the plain line names neither process nor file.
pub fn guard_lines(e: &Event, path: &[u8], target_exe: &str, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    use policy::guardfs::Change;
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::Told => "told of",
        Verdict::WouldRefuse => "would have refused",
    };
    let note = match e.verdict {
        Verdict::Refused => "",
        Verdict::WouldRefuse => " (observe: allowed)",
        Verdict::Told => " (told: allowed)",
    };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (what, plain_what) = match &e.target {
        Target::Guard { change: Change::Signal(n), pid, .. } => (format!("the signal {n} to pid {pid} ({})", v(target_exe.as_bytes())), "signal to one of Guard's own programs"),
        Target::Guard { change, .. } => (format!("the {} of {}", change.name(), v(path)), "change of one of Guard's own files"),
        _ => (format!("the change of {}", v(path)), "change of one of Guard's own files"),
    };
    let rule = rule_name(e.rule).unwrap_or("an unknown rule");
    let reason = guard_reason(e);
    let (advice, plain_what) = if e.rule == R_TRACE { (TRACE_CHANGE, "change to a record of what happened") } else { (GUARD_CHANGE, plain_what) };
    let full = format!("{done} {what} by pid {} ({}), in {session}, under {rule}: {reason}. {advice}{note}", e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's {plain_what} under {rule}: {reason}. {advice}{note}");
    (full, plain)
}

/// What the start says of the Guard programs' judgement of a change to a
/// record of what happened, by `--trace-programs`: off, the default, judges
/// none; told lets it through and tells it; refused refuses it; observe mode
/// refuses nothing.
pub fn trace_started(setting: policy::footholds::Setting, observe: bool) -> String {
    use policy::footholds::Setting;
    let what = "a session's change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size";
    let left = "a plain touch is let through, a rename or a removal of a record is not judged by these programs, and a process outside every session is never judged";
    match (setting, observe) {
        (Setting::Off, _) => format!("R-044: {what}, is neither told nor refused, as Guard's BPF programs for it (--trace-programs) are off, which is the default until they have been shown under a kernel's verifier"),
        (Setting::Told, _) => format!("R-044: {what}, is let through and told by Guard's BPF programs (gsetattr); {left}"),
        (Setting::Refused, true) => format!("R-044: {what}, would be refused by Guard's BPF programs (gsetattr), which in observe mode let it through and tell it; {left}"),
        (Setting::Refused, false) => format!("R-044: {what}, is refused by Guard's BPF programs (gsetattr); {left}"),
    }
}

/// The decision log's event and target for R-008's record: the change of a
/// file's mode, owner or size at `path`, or a signal to the process reached.
pub fn guard_record(e: &Event, path: &[u8], process: model::ProcessInfo) -> (model::EventKind, model::Target) {
    use policy::guardfs::Change;
    let file = || model::Target::File { path: String::from_utf8_lossy(path).into_owned(), alias_of: None };
    match &e.target {
        Target::Guard { change: Change::Signal(n), .. } => (model::EventKind::AuthSignal, model::Target::Signal { process, signal: i32::try_from(*n).unwrap_or(i32::MAX) }),
        Target::Guard { change: Change::Owner, .. } => (model::EventKind::AuthSetowner, file()),
        Target::Guard { change: Change::Size, .. } => (model::EventKind::AuthTruncate, file()),
        _ => (model::EventKind::AuthSetmode, file()),
    }
}

/// What the start says of R-008's two programs by their settings: off loads
/// none, which is the default; told lets the change through and tells it;
/// refused refuses it; observe mode refuses nothing. `files` is the setting of
/// the programs for Guard's own files, `signals` of the program for a signal.
pub fn guard_started(files: policy::footholds::Setting, signals: policy::footholds::Setting, failed: &[super::load::Group], observe: bool) -> Vec<String> {
    use super::load::Group;
    use policy::footholds::Setting;
    let what = "rename, removal and change of mode, owner or size of Guard's own files and folders";
    let sig = "signal other than 0 to one of Guard's own programs";
    let one = |setting: Setting, what: &str, name: &str, off: &str| match (setting, observe) {
        (Setting::Off, _) => off.to_owned(),
        (Setting::Told, _) => format!("R-008: a session's {what} is let through and told by Guard's BPF programs ({name}); a process outside every session is never judged"),
        (Setting::Refused, true) => format!("R-008: a session's {what} would be refused by Guard's BPF programs ({name}), which in observe mode let it through and tell it; a process outside every session is never judged"),
        (Setting::Refused, false) => format!("R-008: a session's {what} is refused by Guard's BPF programs ({name}); a process outside every session is never judged"),
    };
    let mut lines = Vec::new();
    if !failed.contains(&Group::Guard) {
        lines.push(one(files, what, "gunlink, grmdir, grename, gsetattr and ggone", "R-008: a session's rename, removal and change of mode, owner or size of Guard's own files and folders is neither told nor refused, as Guard's BPF programs for them are off, which is the default; only an open that writes one is refused"));
    }
    if !failed.contains(&Group::GuardSignals) {
        lines.push(one(signals, sig, "gsig", "R-008: a session's signal to one of Guard's own programs is neither told nor refused, as Guard's BPF program for it (gsig) is off, which is the default"));
    }
    lines
}

/// R-022's reason for a script's rename, exchange or hard link of a file it
/// names, the policy's own for a move (`policy::reads::decide_move`).
pub const READS_REASON: &str = "a .env file, history, agent configuration or saved token moved from a script's session";

/// The advice an R-022 line ends with.
pub const READS: &str = "Guard keeps an install or build script from giving a file it may not read another name, where it could read it; \
     if it was meant, do it outside the session";

/// The full line and the plain one for R-022's record: what was done to
/// which names, by whom, under R-022; the plain line names neither the
/// names nor the process.
pub fn reads_lines(e: &Event, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused | Verdict::Told => "refused",
        Verdict::WouldRefuse => "would have refused",
    };
    let observe = if e.verdict == Verdict::WouldRefuse { " (observe: allowed)" } else { "" };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (_, folder, source, destination) = parts(e);
    let (what, act) = match e.kind {
        Kind::ReadsLink => (format!("the hard link of {} at {}", v(source), v(destination)), "hard link"),
        _ => (format!("the renaming of {}{} to {}", if folder { "the folder " } else { "" }, v(source), v(destination)), "renaming"),
    };
    let full = format!("{done} {what} by pid {} ({}), in {session}, under R-022: {READS_REASON}. {READS}{observe}", e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a script's {act} under R-022: {READS_REASON}. {READS}{observe}");
    (full, plain)
}

/// The decision log's event and target for R-022's record: a rename or a
/// link, each end by the name the kernel keeps for it in its folder.
pub fn reads_record(e: &Event) -> (model::EventKind, model::Target) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let (_, folder, source, destination) = parts(e);
    let event = if e.kind == Kind::ReadsLink { model::EventKind::AuthLink } else { model::EventKind::AuthRename };
    (event, model::Target::Move { source: text(source), destination: text(destination), folder, source_alias_of: None, destination_alias_of: None, counted_destination: false })
}

/// The advice a line on what no session may move ends with.
pub const KEPT: &str = "Guard keeps a session from giving a credential, or a folder that holds one, another name or place, where it would be known by nothing, \
     and from putting anything over one; if it was meant, do it outside the session";

/// The full line and the plain one for the record of a move no session may
/// make (`kept.rs`), its refused end at `path`: under that end's own rule,
/// with the reason the policy gives.
pub fn kept_lines(e: &Event, path: &[u8], tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused | Verdict::Told => "refused",
        Verdict::WouldRefuse => "would have refused",
    };
    let rule = rule_name(e.rule).unwrap_or("an unknown rule");
    let observe = if e.verdict == Verdict::WouldRefuse { " (observe: allowed)" } else { "" };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (over, _, source, destination) = parts(e);
    let act = if e.kind == Kind::ReadsLink { "hard link" } else { "renaming" };
    let joint = match (over, act) {
        (false, "renaming") => "to",
        (false, _) => "at",
        (true, "renaming") => "over",
        (true, _) => "at",
    };
    let folder = if matches!(e.target, Target::Place { up: 0, .. }) { "the folder " } else { "" };
    let ends = if over { format!("{} {joint} {folder}{}", v(source), v(path)) } else { format!("{folder}{} {joint} {}", v(path), v(destination)) };
    let reason = policy::MOVED;
    let full = format!("{done} the {act} of {ends} by pid {} ({}), in {session}, under {rule}: {reason}. {KEPT}{observe}", e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's {act} of a credential, or of a folder that holds one, under {rule}: {reason}. {KEPT}{observe}");
    (full, plain)
}

/// Whether the record is of the rename `git credential-store` ends each
/// sign-in with, also where nothing changed: its lock file put over its own
/// file (`rewrite_credential_file` in git's `builtin/credential-store.c`). A
/// session steers what git writes there, so it is refused as any other; but
/// git goes on without it, and each fetch and push makes one, so it is
/// recorded and offered as no block. Never a script's.
pub fn git_renews(e: &Event, tag: Option<&AgentTag>) -> bool {
    const STORES: [&[u8]; 2] = [b".git-credentials", b"credentials"];
    let Target::Place { over: true, folder: false, up: 1, source, destination, .. } = &e.target else { return false };
    e.kind == Kind::ReadsMove && rule_name(e.rule) == Some(policy::GIT_CREDENTIALS.rule) && STORES.iter().any(|s| destination == s && source.strip_prefix(*s) == Some(b".lock")) && tag.is_some_and(|t| !t.kind.is_script())
}

/// What such a record is counted under in [`Limiter`], where git's own renewal
/// of its store has a share of its own: each fetch makes one, and none is to
/// hold back a refusal of the same rule that is to be told.
pub fn kept_budget(e: &Event, tag: Option<&AgentTag>) -> &'static str {
    if git_renews(e, tag) { "R-004, git's own store" } else { rule_name(e.rule).unwrap_or("an unknown rule") }
}

/// The decision log's event and target for that record: a rename or a link,
/// its refused end at `path` and the other by its name.
pub fn kept_record(e: &Event, path: &[u8]) -> (model::EventKind, model::Target) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let (over, folder, source, destination) = parts(e);
    let event = if e.kind == Kind::ReadsLink { model::EventKind::AuthLink } else { model::EventKind::AuthRename };
    let (source, destination) = if over { (text(source), text(path)) } else { (text(path), text(destination)) };
    (event, model::Target::Move { source, destination, folder, source_alias_of: None, destination_alias_of: None, counted_destination: false })
}

/// R-029's reason and advice, the policy's own (`policy::environ`).
pub const PROC_REASON: &str = policy::environ::REASON;
pub const PROC_ADVICE: &str = policy::environ::TOLD;

/// The full line and the plain one for R-029's record: which entry of which
/// process, running `target_exe`, a session read, and by whom; the plain
/// line names neither process.
pub fn proc_lines(e: &Event, target_exe: &str, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused | Verdict::Told => "refused",
        Verdict::WouldRefuse => "would have refused",
    };
    let observe = if e.verdict == Verdict::WouldRefuse { " (observe: allowed)" } else { "" };
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(&t.session)),
        None => UNNAMED.to_owned(),
    };
    let (pid, what) = match &e.target {
        Target::Proc { pid, entry, .. } => (*pid, entry.what()),
        _ => (0, policy::environ::Entry::Environ.what()),
    };
    let full = format!(
        "{done} the read of the {what} of pid {pid} ({}), outside the session, by pid {} ({}), in {session}, under R-029: {PROC_REASON}. {PROC_ADVICE}{observe}",
        v(target_exe),
        e.pid,
        v(exe)
    );
    let plain = format!("{done} a session's read of another process's {what} under R-029: {PROC_REASON}. {PROC_ADVICE}{observe}");
    (full, plain)
}

/// The decision log's event and target for R-029's record: an open of the
/// entry, by the process's number.
pub fn proc_record(e: &Event) -> (model::EventKind, model::Target) {
    (model::EventKind::AuthOpen, model::Target::File { path: target_text(e), alias_of: None })
}

/// What the start says of R-029's program once it is loaded, in observe
/// mode or not.
pub fn proc_started(observe: bool) -> &'static str {
    if observe { PROC_OBSERVED } else { PROC_REFUSED }
}

/// R-029's start line, its program loaded: refused, in part, with what is
/// left, as `guard coverage` says it.
pub const PROC_REFUSED: &str = "a session's reads of the environment and auxiliary vector of a process outside it through /proc refused by Guard's \
     BPF program (procopen), in part: command lines, which every account may read, and a session's own environment stay outside it; the attach \
     family is Yama's to refuse; a core dump of a process outside it, which a session can still have such a process make, is the account's; and a \
     script's root not yet moved into its session is judged by its parent's (R-029)";

/// The same in observe mode, which lets them through and tells them.
pub const PROC_OBSERVED: &str = "a session's reads of the environment and auxiliary vector of a process outside it through /proc would be refused \
     by Guard's BPF program (procopen), which in observe mode lets them through and tells them (R-029)";

/// R-033's reason for a record: the route's own (`policy::reach::Route`).
pub fn reach_reason(e: &Event) -> &'static str {
    match &e.target {
        Target::Reach { route, .. } => route.reason(),
        _ => policy::reach::REASON,
    }
}

/// The full line and the plain one for R-033's record: which process a
/// session attached to or signalled, running `target_exe`, and by whom, the
/// plain line naming neither process.
pub fn reach_lines(e: &Event, target_exe: &str, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    use policy::reach::Route;
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::WouldRefuse => "would have refused",
        Verdict::Told => "told of",
    };
    let note = match e.verdict {
        Verdict::Refused => "",
        Verdict::WouldRefuse => " (observe: allowed)",
        Verdict::Told => " (told: allowed)",
    };
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(&t.session)),
        None => UNNAMED.to_owned(),
    };
    let (pid, act, plain_act) = match &e.target {
        Target::Reach { pid, route: Route::DumpSignal, signal, .. } => (*pid, format!("signal {signal} to"), "dumping signal to"),
        Target::Reach { pid, .. } => (*pid, "attach to".to_owned(), "attach to"),
        _ => (0, "attach to".to_owned(), "attach to"),
    };
    let (reason, advice) = (reach_reason(e), policy::reach::TOLD);
    let full = format!(
        "{done} the {act} pid {pid} ({}), outside the session, by pid {} ({}), in {session}, under {}: {reason}. {advice}{note}",
        v(target_exe),
        e.pid,
        v(exe),
        policy::reach::RULE
    );
    let plain = format!("{done} a session's {plain_act} another process under {}: {reason}. {advice}{note}", policy::reach::RULE);
    (full, plain)
}

/// The decision log's event and target for R-033's record: a check for the
/// attach, as macOS records a task port, and a signal for a dumping signal,
/// each of the process reached.
pub fn reach_record(e: &Event, process: model::ProcessInfo) -> (model::EventKind, model::Target) {
    match &e.target {
        Target::Reach { route: policy::reach::Route::DumpSignal, signal, .. } => (model::EventKind::AuthSignal, model::Target::Signal { process, signal: i32::try_from(*signal).unwrap_or(i32::MAX) }),
        _ => (model::EventKind::AuthGetTask, model::Target::Signal { process, signal: 0 }),
    }
}

/// What the start says of R-033's dumping signal program by its setting: off
/// loads none, and is the default; told lets a signal through and tells it;
/// refused refuses it; observe mode refuses nothing.
pub fn signals_started(setting: policy::footholds::Setting, observe: bool) -> String {
    use policy::footholds::Setting;
    let ten = "SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGXCPU, SIGXFSZ and SIGSYS";
    let kept = "every other signal, SIGTERM and SIGKILL among them, is let through whatever the setting";
    // Told is judged by the same program, for every kind of session alike.
    let told = "for every kind of session, the remote, content and exposed kinds' included";
    let unseen = format!("a session can still have a process outside it dump with no signal this program sees, {}", policy::reach::DUMP_UNSEEN);
    match (setting, observe) {
        (Setting::Off, _) => "R-033: a session's signal that makes a process outside it dump its memory is neither told nor refused, as Guard's signal program (sigdump) is off, which is the default".to_owned(),
        (Setting::Told, _) => format!("R-033: a session's signal to a process outside it that makes it dump its memory ({ten}) is let through and told by Guard's BPF program (sigdump), {told}; {kept}; {unseen}"),
        (Setting::Refused, true) => format!("R-033: a session's signal to a process outside it that makes it dump its memory ({ten}) would be refused by Guard's BPF program (sigdump), which in observe mode lets it through and tells it; {kept}; {unseen}"),
        (Setting::Refused, false) => format!("R-033: a session's signal to a process outside it that makes it dump its memory ({ten}) is refused by Guard's BPF program (sigdump); {kept}; {unseen}"),
    }
}

/// What the start says of R-033's attach program by its setting, which is
/// off unless asked for: Yama alone judges the attach family then.
pub fn attach_started(setting: policy::footholds::Setting, observe: bool) -> String {
    use policy::footholds::Setting;
    let family = format!("a session's attach to a process outside it, by {}", policy::reach::ATTACH_ROUTES);
    let told = "for every kind of session, the remote, content and exposed kinds' included";
    match (setting, observe) {
        (Setting::Off, _) => format!("R-033: {family}, is Yama's to refuse alone, as Guard's attach program (attach) is off, which is the default"),
        (Setting::Told, _) => format!("R-033: {family}, is let through and told by Guard's BPF program (attach), {told}"),
        (Setting::Refused, true) => format!("R-033: {family}, would be refused by Guard's BPF program (attach), which in observe mode lets it through and tells it"),
        (Setting::Refused, false) => format!("R-033: {family}, is refused by Guard's BPF program (attach)"),
    }
}

/// What the log says when Guard's programs on attach and on signals did not
/// find a caller's cgroup, and when they did not find a target's.
pub const CALLER_UNFOUND: &str = "A CALLER'S CGROUP WAS NOT FOUND BY GUARD'S ATTACH OR SIGNAL PROGRAMS: it was judged by the daemon's own record of sessions' processes alone, so an attach or a signal of a session's may have been let through";
pub const TARGET_UNFOUND: &str =
    "A TARGET'S CGROUP WAS NOT FOUND BY GUARD'S ATTACH OR SIGNAL PROGRAMS: it was judged as in no session, so a session's attach or signal to its own process may have been told or refused (R-033)";

/// What the start warns of where more cgroup hierarchies are mounted, a line
/// each in `cgroup`, `/proc/self/cgroup`'s text, than those programs read.
pub fn hierarchies_started(cgroup: &str) -> Option<String> {
    let (mounted, read) = (cgroup.lines().count(), super::progs::LINKS);
    (mounted > read).then(|| {
        format!(
            "MORE CGROUP HIERARCHIES ARE MOUNTED THAN GUARD'S ATTACH AND SIGNAL PROGRAMS READ: {mounted}, and they read {read}, so where Guard's own is past those a session's attach or signal is let through \
             unless the daemon's own record names its caller's session, and one to its own process may be told or refused (R-033, R-008)"
        )
    })
}

/// The start's lines on R-033's two programs, the signal program's then the
/// attach program's, each said unless its group was asked for and failed,
/// which the log says in its own words. Every choice of which setting says
/// which program is made here, so that a host test holds it; the daemon's
/// start only logs the lines.
pub fn reach_started(signals: policy::footholds::Setting, attach: policy::footholds::Setting, failed: &[super::load::Group], observe: bool) -> Vec<String> {
    use super::load::Group;
    let mut lines = Vec::new();
    if !failed.contains(&Group::Signals) {
        lines.push(signals_started(signals, observe));
    }
    if !failed.contains(&Group::Attach) {
        lines.push(attach_started(attach, observe));
    }
    lines
}

/// R-046's reason for a record: the act's own (`policy::evade::Act`).
pub fn evade_reason(e: &Event) -> &'static str {
    match &e.target {
        Target::Evade { act, .. } => act.reason(),
        _ => policy::evade::Act::ExecByFd.reason(),
    }
}

/// The full line and the plain one for R-046's record: what a session did,
/// by whom, in which session, under the rule; the plain line names neither
/// the name nor the process, as every program's does beside a decision log.
pub fn evade_lines(e: &Event, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused => "refused",
        Verdict::WouldRefuse => "would have refused",
        Verdict::Told => "told of",
    };
    let note = match e.verdict {
        Verdict::Refused => "",
        Verdict::WouldRefuse => " (observe: allowed)",
        Verdict::Told => " (told: allowed)",
    };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (what, plain_what) = match &e.target {
        Target::Evade { act: policy::evade::Act::SetXattr, size, text } => (format!("the set of the file attribute {} of {size} bytes", v(text)), "set of a large file attribute"),
        Target::Evade { text, .. } => (format!("the run of a program from the open file {}", v(text)), "run of a program from an open file"),
        _ => ("the run of a program from an open file".to_owned(), "run of a program from an open file"),
    };
    let (rule, reason) = (rule_name(e.rule).unwrap_or("an unknown rule"), evade_reason(e));
    let advice = match &e.target {
        Target::Evade { act, .. } => act.advice(),
        _ => policy::evade::TOLD,
    };
    let full = format!("{done} {what} by pid {} ({}), in {session}, under {rule}: {reason}. {advice}{note}", e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's {plain_what} under {rule}: {reason}. {advice}{note}");
    (full, plain)
}

/// The decision log's event and target for R-046's record: an exec of the
/// program by the name the kernel gave it.
pub fn evade_record(e: &Event, process: model::ProcessInfo) -> (model::EventKind, model::Target) {
    match &e.target {
        // The hook gives no path cheaply: the target names the attribute.
        Target::Evade { act: policy::evade::Act::SetXattr, text, .. } => (model::EventKind::AuthSetextattr, model::Target::File { path: String::from_utf8_lossy(text).into_owned(), alias_of: None }),
        _ => (model::EventKind::AuthExec, model::Target::Process(process)),
    }
}

/// What the start says of R-046's program by its setting, which is off unless
/// asked for: nothing judges a program run from an open file then.
pub fn exec_by_fd_started(setting: policy::footholds::Setting, observe: bool) -> String {
    use policy::footholds::Setting;
    let what = "a session's run of a program from an open file, by /dev/fd/N or /proc/self/fd/N";
    let limits = policy::evade::EXEC_FD_LIMITS;
    match (setting, observe) {
        (Setting::Off, _) => format!("R-046: {what}, is neither told nor refused, as Guard's BPF program for it (fdexec) is off, which is the default until it has been shown under a kernel's verifier"),
        (Setting::Told, _) => format!("R-046: {what}, is let through and told by Guard's BPF program (fdexec); a process outside every session is never judged; {limits}"),
        (Setting::Refused, true) => format!("R-046: {what}, would be refused by Guard's BPF program (fdexec), which in observe mode lets it through and tells it; a process outside every session is never judged; {limits}"),
        (Setting::Refused, false) => format!("R-046: {what}, is refused by Guard's BPF program (fdexec); a process outside every session is never judged; {limits}"),
    }
}

/// What the start says of R-046's program for a hidden attribute by its
/// setting, which is off unless asked for and never refuses.
pub fn hidden_attributes_started(setting: policy::footholds::Setting) -> String {
    let what = "a session's set of a user. file attribute of 256 bytes or more";
    match setting {
        policy::footholds::Setting::Off => format!("R-046: {what}, is neither told nor refused, as Guard's BPF program for it (xattr) is off, which is the default until it has been shown under a kernel's verifier"),
        _ => format!("R-046: {what}, is let through and told by Guard's BPF program (xattr), which never refuses, since its hook also carries setcap and package installs; a process outside every session is never judged; {}", policy::evade::XATTR_LIMITS),
    }
}

/// The start's lines on R-046's programs, said unless their group was asked
/// for and failed, which the log says in its own words.
pub fn evade_started(exec_by_fd: policy::footholds::Setting, hidden_attributes: policy::footholds::Setting, failed: &[super::load::Group], observe: bool) -> Vec<String> {
    use super::load::Group;
    let mut lines = Vec::new();
    if !failed.contains(&Group::Evade) {
        lines.push(exec_by_fd_started(exec_by_fd, observe));
        lines.push(hidden_attributes_started(hidden_attributes));
    }
    lines
}

/// The full line and the plain one for R-047's record: which module the
/// kernel was asked for, by whom and in which session; the plain line names
/// neither the module nor the process. Both speak of the request alone, since
/// Guard does not learn whether there is such a module or whether it loads.
pub fn module_lines(e: &Event, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let (done, note, advice) = match e.verdict {
        Verdict::Refused => ("refused", "", policy::modules::REFUSED),
        Verdict::WouldRefuse => ("would have refused", " (observe: allowed)", policy::modules::TOLD),
        Verdict::Told => ("told of", " (told: allowed)", policy::modules::TOLD),
    };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (rule, reason) = (rule_name(e.rule).unwrap_or("an unknown rule"), policy::modules::REASON);
    let full = format!("{done} a request for the kernel module {} by pid {} ({}), in {session}, under {rule}: {reason}. {advice}{note}", v(target_text(e).as_bytes()), e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's request for a kernel module under {rule}: {reason}. {advice}{note}");
    (full, plain)
}

/// The decision log's event and target for R-047's record: the module by the
/// name the kernel was asked for.
pub fn module_record(e: &Event) -> (model::EventKind, model::Target) {
    (model::EventKind::AuthModuleRequest, model::Target::File { path: target_text(e), alias_of: None })
}

/// The start's line on R-047's program by its setting, said unless its group
/// was asked for and failed, which the log says in its own words.
pub fn module_loads_started(setting: policy::footholds::Setting, failed: &[super::load::Group], observe: bool) -> Option<String> {
    use policy::footholds::Setting;
    if failed.contains(&super::load::Group::Modules) {
        return None;
    }
    let what = "a request that the kernel load a module, from a remote login, a listener's or content handler's child or a package script,";
    let limits = policy::modules::LIMITS;
    Some(match (setting, observe) {
        (Setting::Off, _) => format!("R-047: {what} is neither told nor refused, as Guard's BPF program for it (modreq) is off, which is the default"),
        (Setting::Told, _) => format!("R-047: {what} is let through and told by Guard's BPF program (modreq); an agent's session and a process outside every session are never judged; {limits}"),
        (Setting::Refused, true) => format!("R-047: {what} would be refused by Guard's BPF program (modreq), which in observe mode lets it through and tells it; an agent's session and a process outside every session are never judged; {limits}"),
        (Setting::Refused, false) => format!("R-047: {what} is refused by Guard's BPF program (modreq); an agent's session and a process outside every session are never judged; {limits}"),
    })
}

/// R-014's advice, which each of its lines ends with.
pub const BULK_ADVICE: &str = "Guard stops a session that changes many of your files outside its project within seconds, for five minutes; \
     if it was meant, do it outside the session";

/// Why a folder's rename was refused where the moved map had no room to
/// mark it, failing closed.
pub const BULK_FULL_REASON: &str = "the folder could not be marked to keep its files counted wherever it goes, as the map of moved folders has no room";

/// R-014's reason for its record: the policy's own, the limit tripped or
/// the count cooling down (`policy::bulk::decide`), the moved map full, or
/// a change that could not be counted.
pub fn bulk_reason(e: &Event) -> &'static str {
    match &e.target {
        Target::Bulk { full: true, .. } => BULK_FULL_REASON,
        Target::Bulk { busy: true, .. } => crate::outside::bulk::BUSY_REASON,
        Target::Bulk { tripped: true, .. } => policy::bulk::decide(policy::bulk::Count::Tripped).reason,
        _ => policy::bulk::decide(policy::bulk::Count::Cooling).reason,
    }
}

/// R-014's record's change, its ends' names, and whether a folder and the
/// renamed-over end.
fn bulk_parts(e: &Event) -> (&[u8], &[u8], bool, bool) {
    match &e.target {
        Target::Bulk { source, destination, folder, over, .. } => (source, destination, *folder, *over),
        _ => (b"", b"", false, false),
    }
}

/// Whether `e` is the change that passed R-014's limit, not one refused after.
pub fn bulk_tripped(e: &Event) -> bool {
    matches!(e.target, Target::Bulk { tripped: true, .. })
}

/// Give R-014's record `r` of `e` to the decision log, and before it to the
/// feed if `e` passed the limit: told once for a trip, as the Mac's is.
pub fn give_bulk(e: &Event, r: model::Record, feed: impl FnOnce(&model::Record), log: impl FnOnce(model::Record)) {
    if bulk_tripped(e) {
        feed(&r);
    }
    log(r);
}

/// The full line and the plain one for R-014's record: which change of
/// which file, by whom, under R-014; the plain line names neither the file
/// nor the process.
pub fn bulk_lines(e: &Event, tag: Option<&AgentTag>, exe: &str) -> (String, String) {
    let done = match e.verdict {
        Verdict::Refused | Verdict::Told => "refused",
        Verdict::WouldRefuse => "would have refused",
    };
    let observe = if e.verdict == Verdict::WouldRefuse { " (observe: allowed)" } else { "" };
    let v = |s: &[u8]| crate::telling::visible(s);
    let session = match tag {
        Some(t) => format!("a session started by {} ({})", t.kind.describe(), v(t.session.as_bytes())),
        None => UNNAMED.to_owned(),
    };
    let (source, destination, folder, over) = bulk_parts(e);
    let kept = format!("{}{}", if folder { "the folder " } else { "" }, v(source));
    let (what, act) = match e.kind {
        Kind::BulkTrunc => (format!("the truncation of {kept}"), "truncation"),
        Kind::BulkRename if over => (format!("the renaming of {} over {}", v(source), v(destination)), "renaming"),
        Kind::BulkRename => (format!("the renaming of {kept} to {}", v(destination)), "renaming"),
        Kind::BulkLink => (format!("the hard link of {kept} at {}", v(destination)), "hard link"),
        _ => (format!("the removal of {kept}"), "removal"),
    };
    let reason = bulk_reason(e);
    let full = format!("{done} {what} by pid {} ({}), in {session}, under R-014: {reason}. {BULK_ADVICE}{observe}", e.pid, v(exe.as_bytes()));
    let plain = format!("{done} a session's {act} under R-014: {reason}. {BULK_ADVICE}{observe}");
    (full, plain)
}

/// The decision log's event and target for R-014's record: a removal or a
/// truncation of the file by its own name, or a renaming, each end by its
/// own, the renamed-over end the one counted.
pub fn bulk_record(e: &Event) -> (model::EventKind, model::Target) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let (source, destination, folder, over) = bulk_parts(e);
    match e.kind {
        Kind::BulkUnlink => (model::EventKind::AuthUnlink, model::Target::File { path: text(source), alias_of: None }),
        Kind::BulkTrunc => (model::EventKind::AuthTruncate, model::Target::File { path: text(source), alias_of: None }),
        Kind::BulkLink => (
            model::EventKind::AuthLink,
            model::Target::Move { source: text(source), destination: text(destination), folder, source_alias_of: None, destination_alias_of: None, counted_destination: false },
        ),
        _ => (
            model::EventKind::AuthRename,
            model::Target::Move { source: text(source), destination: text(destination), folder, source_alias_of: None, destination_alias_of: None, counted_destination: over },
        ),
    }
}

/// How many records, a refusal's or a told case's, each session may have
/// written for each rule in a minute, and all sessions together.
pub const RECORDS_PER_MINUTE: u32 = 6;
pub const ALL_PER_MINUTE: u32 = 60;

/// The told lines said lately, by session and listener, and the records
/// written this minute, by session and rule.
#[derive(Default)]
pub struct Limiter {
    last: HashMap<(String, String), Instant>,
    /// Lines not said for the limit, since the last stats line.
    pub held: u64,
    /// Records not written for their limit, since the start.
    pub held_records: u64,
    minute: Option<Instant>,
    written: HashMap<(String, String), u32>,
    all: u32,
    /// R-014's records this minute, a budget of their own.
    all_bulk: u32,
    held_now: std::collections::BTreeMap<(String, String), u64>,
    /// What minutes already over held back, for the next summary.
    due: std::collections::BTreeMap<(String, String), u64>,
}

impl Limiter {
    /// Whether a record for `session` under `rule` may be written now; one that
    /// may not is counted as left out, so one written whatever the limit, as a
    /// trip's is, is not asked about.
    pub fn record(&mut self, session: &str, rule: &str, now: Instant) -> bool {
        if self.minute.is_none_or(|m| now.saturating_duration_since(m) >= TOLD_EVERY) {
            // The minute over: what it held back is due, though this record
            // begins the next minute before any summary is asked for.
            self.close_minute();
            self.minute = Some(now);
            self.written.clear();
            self.all = 0;
            self.all_bulk = 0;
        }
        let key = (session.to_owned(), rule.to_owned());
        let n = self.written.entry(key.clone()).or_insert(0);
        let all = if rule == policy::bulk::RULE { &mut self.all_bulk } else { &mut self.all };
        if *n >= RECORDS_PER_MINUTE || *all >= ALL_PER_MINUTE {
            self.held_records += 1;
            *self.held_now.entry(key).or_insert(0) += 1;
            return false;
        }
        *n += 1;
        *all += 1;
        true
    }

    /// What the minute now ending held back, due for the next summary.
    fn close_minute(&mut self) {
        for (k, c) in std::mem::take(&mut self.held_now) {
            *self.due.entry(k).or_insert(0) += c;
        }
    }

    /// Once a minute is over in which records were held back, whether the
    /// next record began a new one or not, the full line and the plain one
    /// saying how many; said once.
    pub fn summary(&mut self, now: Instant) -> Option<(String, String)> {
        if self.minute.is_some_and(|m| now.saturating_duration_since(m) >= TOLD_EVERY) && !self.held_now.is_empty() {
            self.close_minute();
            self.minute = None;
        }
        if self.due.is_empty() {
            return None;
        }
        let held = std::mem::take(&mut self.due);
        let n: u64 = held.values().sum();
        let v = |s: &str| crate::telling::visible(s.as_bytes());
        let mut each: Vec<String> = held.iter().take(10).map(|((s, r), c)| format!("{} under {r}: {c}", v(s))).collect();
        if held.len() > 10 {
            each.push(format!("and {} more", held.len() - 10));
        }
        let plain = format!("held back {n} records of Guard's BPF programs in the last minute, past {RECORDS_PER_MINUTE} a minute for each session and rule and {ALL_PER_MINUTE} in all");
        Some((format!("{plain}: {}", each.join(", ")), plain))
    }

    /// Whether a told line for `session` and `listener` may be said now.
    pub fn allow(&mut self, session: &str, listener: &str, now: Instant) -> bool {
        // Bounded: those past their minute are forgotten once many are kept.
        if self.last.len() > 4096 {
            self.last.retain(|_, at| now.saturating_duration_since(*at) < TOLD_EVERY);
        }
        let key = (session.to_owned(), listener.to_owned());
        match self.last.get(&key) {
            Some(at) if now.saturating_duration_since(*at) < TOLD_EVERY => {
                self.held += 1;
                false
            }
            _ => {
                self.last.insert(key, now);
                true
            }
        }
    }
}

/// The session a refusal is told under when its process has ended before
/// the record is read: the session of the cgroup the record names, where
/// Guard's hierarchy holds it, as a `CLONE_PARENT` child of a moved script is
/// held, whatever lineage's tracker says; else the session lineage ended that
/// process in, by its `ended` record; else, where no other process has its
/// number yet, the one lineage has for the number; else none, rather than
/// another process's.
pub fn ended_caller(by_cgroup: Option<AgentTag>, ended: Option<Option<AgentTag>>, number_taken: bool, by_number: impl FnOnce() -> Option<AgentTag>) -> Option<AgentTag> {
    if by_cgroup.is_some() {
        return by_cgroup;
    }
    match ended {
        Some(tag) => tag,
        None if number_taken => None,
        None => by_number(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R-035's words: its rule's name, a line that names the rule, the
    /// socket and the reason, a plain line that names no socket or process,
    /// and advice that follows the verdict, never R-016's "run a program
    /// started outside the session" for a connection that is only told.
    #[test]
    fn r035s_lines_say_the_rule_the_socket_and_the_reason_and_advise_by_the_verdict() {
        assert_eq!(rule_name(R_INPUT), Some("R-035"));
        let at = b"/run/user/1000/wayland-0".to_vec();
        let e = |verdict| event(R_INPUT, verdict, Target::Unix(at.clone()));
        let reason = crate::outside::tables::DISPLAY_REASON;
        let (full, plain) = lines(&e(Verdict::Told), reason, Some(&tag()), "/usr/bin/zsh");
        assert!(full.starts_with("told of the connection of pid 4242 (/usr/bin/zsh), in a session started by"), "{full}");
        assert!(full.contains("to /run/user/1000/wayland-0, under R-035: a display server's socket"), "{full}");
        assert!(full.ends_with(INPUT_TOLD), "{full}");
        assert_eq!(plain, format!("told of a session's connection under R-035: {reason}. {INPUT_TOLD}"));
        assert!(!plain.contains("wayland") && !plain.contains("4242"), "the plain line names neither socket nor process: {plain}");
        let (refused, _) = lines(&e(Verdict::Refused), reason, Some(&tag()), "/usr/bin/zsh");
        assert!(refused.starts_with("refused the connection of pid 4242") && refused.ends_with(INPUT_REFUSED), "{refused}");
        let (would, _) = lines(&e(Verdict::WouldRefuse), reason, Some(&tag()), "/usr/bin/zsh");
        assert!(would.ends_with(&format!("{INPUT_REFUSED} (observe: allowed)")), "{would}");
        for l in [&full, &plain, &refused, &would, INPUT_TOLD, INPUT_REFUSED, reason, crate::outside::tables::AUDIO_VIDEO_REASON, crate::outside::tables::ACCESSIBILITY_REASON] {
            assert!(!l.contains('\u{2014}') && !l.contains('\u{2013}'), "{l}");
        }
        // Another rule's line keeps the advice it had.
        let (other, _) = lines(&event(R_USER_MANAGER, Verdict::Refused, Target::Unix(b"/run/user/1000/systemd/private".to_vec())), "why", None, "/usr/bin/zsh");
        assert!(other.contains(OUTSIDE) && !other.contains(INPUT_TOLD), "{other}");
        // The decision a told record stands for is a log, with the rule.
        let d = decision(&e(Verdict::Told), reason);
        assert_eq!((d.would, d.rule), (Would::Log, Some("R-035")));
    }

    /// R-036's words: each act on each kind of volume in its own words, the
    /// volume, the process and the session named in the full line, the rule
    /// and why in both, and none of the three in the plain line.
    #[test]
    fn r036s_lines_say_the_act_the_volume_and_the_reason() {
        use crate::volumes::{Act, Class, reason};
        let t = tag();
        for (act, class, what) in [
            (Act::Write, Class::Removable, "the write to a removable volume (/media/dev/usb)"),
            (Act::Open, Class::Removable, "the opening of a file on a removable volume (/media/dev/usb)"),
            (Act::Write, Class::Shared, "the write to a shared folder (/media/dev/usb)"),
            (Act::Open, Class::Shared, "the opening of a file on a shared folder (/media/dev/usb)"),
        ] {
            let (full, plain) = volume_lines(act, class, "/media/dev/usb", 4242, "/usr/bin/cp", &t);
            assert!(full.starts_with(&format!("told of {what} by pid 4242 (/usr/bin/cp), in a session started by")), "{full}");
            assert!(full.contains("(claude_code.200.5), under R-036: ") && full.contains(reason(class, act)) && full.ends_with(VOLUME_ADVICE), "{full}");
            assert!(plain.starts_with("told of a session's ") && plain.contains("under R-036: ") && plain.contains(reason(class, act)) && plain.ends_with(VOLUME_ADVICE), "{plain}");
            assert!(!plain.contains("/media/dev/usb") && !plain.contains("4242") && !plain.contains("claude_code.200.5") && !plain.contains("/usr/bin/cp"), "the plain line names no volume, process or session: {plain}");
            for l in [&full, &plain] {
                assert!(!l.contains('\u{2014}') && !l.contains('\u{2013}'), "{l}");
            }
        }
        // A name that is not a plain path is made visible, so a newline in a
        // mount point forges no line of the journal.
        let (full, _) = volume_lines(Act::Write, Class::Removable, "/media/a\nforged line", 1, "/bin/sh", &t);
        assert!(!full.contains('\n'), "{full}");
    }

    /// What the programs record of R-023's is told as seldom as
    /// `policy::often` says where it was let through, and each time where it
    /// was refused, would be, or whose it is is not known.
    #[test]
    fn a_package_host_and_a_port_are_told_as_seldom_as_the_policy_says() {
        use policy::net::Class;
        let tag = |kind| AgentTag { kind, session: "1.1".into(), root_token: model::ProcessToken::for_test(1, 1), outer: None };
        let (agent, script) = (tag(model::AgentKind::ClaudeCode), tag(model::AgentKind::InstallScript));
        let e = |verdict, class, port| Event {
            kind: Kind::Net,
            rule: 23,
            verdict,
            pid: 4242,
            tid: 4242,
            level: 1,
            peer: 0,
            cgid: 0x51,
            cookie: 9,
            program: None,
            window: false,
            start: 1,
            target: Target::Net { addr: Some("203.0.113.66".parse().unwrap()), port, class, send: false, received: false, family: 2, kind: 1, protocol: 6, index: 4 },
            place: None,
        };
        let names = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let (node, gh) = (names(&["nodejs.org"]), names(&["github.com"]));
        let mut told = policy::often::Told::default();
        let mut now = |event: &Event, names: &[String], tag: Option<&AgentTag>, mode, account| {
            let how = net_often(event, names, tag, mode);
            [(); 2].map(|()| net_told(&how, || account, &mut told, 1_800_000_000_000))
        };
        let other = |verdict| e(verdict, Class::Other, 443);
        assert_eq!(now(&other(Verdict::Told), &node, Some(&agent), Mode::Enforce, Some(1)), [true, false]);
        assert_eq!(now(&other(Verdict::Told), &gh, Some(&agent), Mode::Enforce, Some(1)), [true, false]);
        assert_eq!(now(&other(Verdict::WouldRefuse), &gh, Some(&script), Mode::Enforce, Some(2)), [true, false]);
        assert_eq!(now(&e(Verdict::Told, Class::Listener, 5432), &[], Some(&agent), Mode::Enforce, Some(1)), [true, false]);
        assert_eq!(now(&e(Verdict::Told, Class::Listener, 5433), &[], Some(&agent), Mode::Enforce, Some(1)), [true, false]);
        assert_eq!(now(&e(Verdict::Told, Class::OwnListen, 5432), &[], Some(&agent), Mode::Enforce, Some(1)), [true, false]);
        for (event, names, tag, mode, account) in [
            (other(Verdict::Refused), &node, Some(&agent), Mode::Enforce, Some(1)),
            (other(Verdict::Refused), &node, Some(&script), Mode::Enforce, Some(1)),
            (other(Verdict::WouldRefuse), &node, Some(&script), Mode::Observe, Some(1)),
            (other(Verdict::Told), &names(&["exfil.guard.test"]), Some(&agent), Mode::Enforce, Some(1)),
            (other(Verdict::Told), &names(&["nodejs.org", "exfil.guard.test"]), Some(&agent), Mode::Enforce, Some(1)),
            (other(Verdict::Told), &gh, None, Mode::Enforce, Some(1)),
            (other(Verdict::Told), &gh, Some(&agent), Mode::Enforce, None),
            (e(Verdict::WouldRefuse, Class::Listener, 5432), &gh, Some(&script), Mode::Enforce, Some(1)),
        ] {
            assert_eq!(now(&event, names, tag, mode, account), [true; 2], "{:?} {names:?} {mode:?}", event.verdict);
        }
        // The Linux-only teller asks before it says a line or offers a block,
        // and after a record held back, and records either way.
        let run = include_str!("run.rs");
        let body = &run[run.find("fn tell_net(").unwrap()..];
        let body = &body[..body.find("\n    }\n").unwrap()];
        let mut from = 0;
        for want in [
            "return e.verdict;",
            "let how = tell::net_often(e, &names, tag.as_ref(), mode);",
            "let told = !own && tell::net_told(&how, whose, &mut self.told, unix_ms());",
            "if told && (e.verdict != Verdict::Told",
            "log.session_line(",
            "if told {\n            to_feed(",
            "}\n        log.record(r);",
        ] {
            from += body[from..].find(want).unwrap_or_else(|| panic!("no {want} there"));
        }
    }

    /// T1021.005, T1071.002, T1071.003, T1071.005 and T1219.002: a port that
    /// makes a service plain is said, a datagram's too; and, T1567.002,
    /// T1567.003 and T1567.004, the newest name looked up; told to every
    /// session. A server of this machine, ports ordinary work uses and an
    /// older name at the same address say no more than that it is new.
    #[test]
    fn a_known_port_or_name_says_what_kind_of_service_is_there() {
        use policy::addressed::Kind as Service;
        use policy::net::{Class, reason};
        let e = |verdict, class, port, kind| Event {
            kind: Kind::Net,
            rule: 23,
            target: Target::Net { addr: Some("203.0.113.66".parse().unwrap()), port, class, send: false, received: false, family: 2, kind, protocol: 0, index: 4 },
            ..event(23, verdict, Target::Unix(Vec::new()))
        };
        let names = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        for (port, kind, n, want) in [
            (5901, 1, &[][..], Service::Screen),
            (21118, 1, &[], Service::Screen),
            (445, 1, &[], Service::Files),
            (69, 2, &[], Service::Files),
            (25, 1, &["mail.example.com"], Service::Mail),
            (8883, 1, &[], Service::Messages),
            (443, 1, &["pastebin.com"], Service::Pasted),
            (443, 1, &["hooks.slack.com", "slack.com"], Service::Webhook),
            (443, 1, &["bucket.s3.eu-west-1.amazonaws.com"], Service::Stored),
            (443, 1, &["bucket.storage.googleapis.com"], Service::Stored),
        ] {
            for verdict in [Verdict::Told, Verdict::WouldRefuse, Verdict::Refused] {
                let e = e(verdict, Class::Other, port, kind);
                assert_eq!(net_reason(&e, &names(n), false), want.reason(), "{port} {n:?}");
                assert_eq!(net_often(&e, &names(n), Some(&tag()), Mode::Enforce), Often::Session, "{port} {n:?}");
            }
        }
        for (port, n) in [(443, &["github.com"][..]), (443, &["github.com", "gist.github.com"]), (443, &[]), (22, &[]), (5432, &["db.example.com"]), (53, &[])] {
            assert_eq!(net_reason(&e(Verdict::Told, Class::Other, port, 1), &names(n), false), reason(Class::Other), "{port} {n:?}");
        }
        for class in [Class::Listener, Class::OwnPending, Class::OwnListen] {
            for port in [25, 1883, 5432, 5672, 5900] {
                assert_eq!(net_reason(&e(Verdict::Told, class, port, 1), &[], false), reason(class), "{port}");
            }
        }
        assert_eq!(net_reason(&e(Verdict::Told, Class::OwnPending, 5672, 1), &[], true), policy::net::OWN_AGAIN);
        let run = include_str!("run.rs");
        assert!(run.contains("let reason = tell::net_reason(e, &names, own);"));
    }

    /// R-023's lines: the verdict, connection or send, the destination with
    /// the name the session's lookup gave it, the rule and why; plainly
    /// beside a decision log; the destination in words by its protocol, an
    /// IPv6 address in brackets, none where none was read.
    #[test]
    fn r023s_lines_name_the_destination_and_the_rule() {
        let e = |verdict, send| Event {
            kind: Kind::Net,
            rule: 23,
            verdict,
            pid: 4242,
            tid: 4242,
            level: 1,
            peer: 0,
            cgid: 0x51,
            cookie: 9,
            program: None,
            window: false,
            start: 1,
            target: Target::Net { addr: Some("203.0.113.66".parse().unwrap()), port: 443, class: policy::net::Class::Other, send, received: false, family: 2, kind: 1, protocol: 6, index: 4 },
            place: None,
        };
        let target = format!("{} (exfil.guard.test)", target_text(&e(Verdict::Told, false)));
        assert_eq!(target, "tcp:203.0.113.66:443 (exfil.guard.test)");
        let (full, plain) = net_lines(&e(Verdict::Told, false), policy::net::reason(policy::net::Class::Other), &target, None, "/usr/bin/curl");
        assert!(full.starts_with("told of the connection of pid 4242 (/usr/bin/curl)") && full.contains("to tcp:203.0.113.66:443 (exfil.guard.test), under R-023"), "{full}");
        assert!(!plain.contains("203.0.113.66") && plain.contains("under R-023"), "{plain}");
        let (refused, _) = net_lines(&e(Verdict::Refused, true), "why", "x", None, "y");
        assert!(refused.starts_with("refused the send"));
        let (would, _) = net_lines(&e(Verdict::WouldRefuse, false), "why", "x", None, "y");
        assert!(would.starts_with("would have refused") && would.contains("allowed"));
        let listen = Event { target: Target::Net { addr: Some("0.0.0.0".parse().unwrap()), port: 8080, class: policy::net::Class::OwnListen, send: false, received: false, family: 2, kind: 1, protocol: 6, index: 4 }, ..e(Verdict::Refused, false) };
        let (listen_full, _) = net_lines(&listen, policy::net::reason(policy::net::Class::OwnListen), "tcp:0.0.0.0:8080", None, "y");
        assert!(listen_full.starts_with("refused the listen of pid 4242 (y)"), "{listen_full}");
        for (family, name) in [(super::super::net::AF_PACKET as u16, "packet socket"), (2, "raw socket")] {
            let raw = Event { target: Target::Net { addr: None, port: 0, class: policy::net::Class::RawSocket, send: false, received: false, family, kind: 3, protocol: 6, index: 4 }, ..e(Verdict::Told, false) };
            assert_eq!(target_text(&raw), name);
            let (full, plain) = net_lines(&raw, policy::net::reason(policy::net::Class::RawSocket), name, None, "/usr/bin/tcpdump");
            assert!(full.starts_with(&format!("told of the {name} of pid ")) && !full.contains(", to ") && !full.contains("address read") && full.contains("under R-023: a raw or packet socket"), "{full}");
            assert!(plain.starts_with(&format!("told of a session's {name} under R-023")), "{plain}");
        }
        // A received socket's own line, worded apart from a connection's or a
        // send's own.
        let recvd = Event { target: Target::Net { addr: Some("203.0.113.67".parse().unwrap()), port: 443, class: policy::net::Class::Other, send: false, received: true, family: 2, kind: 1, protocol: 6, index: 4 }, ..e(Verdict::Refused, false) };
        let (recvd_full, _) = net_lines(&recvd, policy::net::reason(policy::net::Class::Other), "tcp:203.0.113.67:443", None, "y");
        assert!(recvd_full.starts_with("refused the received socket of pid 4242 (y)"), "{recvd_full}");
        // A received SCTP socket's own line says "received socket" too, not
        // "SCTP socket", which would read identically to a freshly made one's
        // own refusal at `socket_made` and so could not be told apart.
        let recvd_sctp = Event {
            target: Target::Net { addr: None, port: 0, class: policy::net::Class::Other, send: false, received: true, family: 2, kind: 1, protocol: super::super::net::IPPROTO_SCTP as u16, index: 4 },
            ..e(Verdict::Refused, false)
        };
        let (recvd_sctp_full, _) = net_lines(&recvd_sctp, policy::net::reason(policy::net::Class::Other), "sctp:(no address read)", None, "y");
        assert!(recvd_sctp_full.starts_with("refused the received socket of pid 4242 (y)"), "{recvd_sctp_full}");
        // An agent's own received SCTP socket, told rather than refused,
        // where the profile's own verdict for another destination is Told.
        let recvd_sctp_told = Event {
            target: Target::Net { addr: None, port: 0, class: policy::net::Class::Other, send: false, received: true, family: 2, kind: 1, protocol: super::super::net::IPPROTO_SCTP as u16, index: 4 },
            ..e(Verdict::Told, false)
        };
        let (recvd_sctp_told_full, _) = net_lines(&recvd_sctp_told, policy::net::reason(policy::net::Class::Other), "sctp:(no address read)", None, "y");
        assert!(recvd_sctp_told_full.starts_with("told of the received socket of pid 4242 (y)"), "{recvd_sctp_told_full}");
        // `netubus`'s and `netbsend`'s own records, connected to the
        // system bus or resolved's Varlink socket, carry R-023 too, so
        // `run.rs`'s own dispatch by rule number sends them here, not to
        // `lines`: every arm above reads `Target::Net` alone, so without
        // an arm of its own a `Target::Unix` record would fall to the
        // catch-all, "the connection", which `received_bus`'s own host
        // test, checking only the record's own `kind` field, never catches.
        let recvd_unix = Event { kind: Kind::ReceivedUnix, target: Target::Unix(b"/run/dbus/system_bus_socket".to_vec()), ..e(Verdict::Refused, false) };
        let (recvd_unix_full, _) = net_lines(&recvd_unix, "the system bus or systemd-resolved's Varlink socket, so a name is asked only through the forwarder", "/run/dbus/system_bus_socket", None, "y");
        assert!(recvd_unix_full.starts_with("refused the received socket of pid 4242 (y)"), "{recvd_unix_full}");
        for l in [&full, &plain, &refused, &would, &listen_full, &recvd_full] {
            assert!(!l.contains('\u{2014}') && !l.contains('\u{2013}'));
        }
        assert_eq!(net_text(Some("2001:db8::66".parse().unwrap()), 53, 2, 17), "udp:[2001:db8::66]:53");
        assert_eq!(net_text(None, 0, 3, 255), "raw:(no address read)");
        // A one-to-one SCTP socket is `SOCK_STREAM` too, so SCTP's protocol is
        // read before `SOCK_STREAM`'s fallback.
        assert_eq!(net_text(Some("203.0.113.67".parse().unwrap()), 443, super::super::progs::SOCK_STREAM as u16, super::super::net::IPPROTO_SCTP as u16), "sctp:203.0.113.67:443");
        assert_eq!(rule_name(23), Some("R-023"));
    }
    use model::{AgentKind, EventKind, ProcessKey, ProcessToken, Users};

    fn event(rule: u32, verdict: Verdict, target: Target) -> Event {
        Event { place: None, kind: if matches!(target, Target::Tcp(..)) { Kind::Tcp } else { Kind::Stream }, rule, verdict, pid: 4242, tid: 4243, level: 1, peer: 900, cgid: 0x51, cookie: 81, program: None, window: false, start: 0, target }
    }

    fn tag() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "claude_code.200.5".into(), root_token: ProcessToken { key: ProcessKey { pid: 200, generation: 0 }, users: Users::default() }, outer: None }
    }

    /// `--network told` lets a session's connection through under the
    /// daemon's own `Mode::Enforce`, recorded by the programs as
    /// `Verdict::WouldRefuse`, the same shape observe mode's own refusal
    /// takes. Were `tell_net` to pass the daemon's real `Mode::Enforce` to
    /// `decide::record` unchanged, `decide::record`, which derives `sent`
    /// from `would.answer(mode)`, would build a record that is internally
    /// self-consistent and so still validates (`model::Record::validate`
    /// has no way to know the programs actually let the connection
    /// through; it only checks a record against its own `mode` field), but
    /// read back through `feed::block_shaped`, as `guard log` and the
    /// notifier do, it would show as a plain refusal (`Outcome::Denied`),
    /// not one that would have been made. `net_record_mode` prevents it:
    /// passed the resulting `Mode::Observe`, `decide::record` gives
    /// `sent: Allow`, which reads as `Outcome::WouldDeny`, the same outcome
    /// observe mode's own equivalent record gives.
    #[test]
    fn network_told_under_enforce_records_a_would_be_refusal_not_a_plain_one() {
        use model::Answer;
        let e = Event {
            kind: Kind::Net,
            rule: crate::outside::progs::R_NET,
            verdict: Verdict::WouldRefuse,
            pid: 4242,
            tid: 4242,
            level: 1,
            peer: 0,
            cgid: 0x51,
            cookie: 9,
            program: None,
            window: false,
            start: 1,
            target: Target::Net { addr: Some("203.0.113.67".parse().unwrap()), port: 443, class: policy::net::Class::Other, send: false, received: false, family: 2, kind: 1, protocol: 6, index: 4 },
            place: None,
        };
        let d = decision(&e, policy::net::reason(policy::net::Class::Other));
        assert_eq!(d.would, Would::Deny);
        let asked = |pid| crate::decide::Asked {
            event: EventKind::AuthUipcConnect,
            pid,
            token: ProcessToken { key: ProcessKey { pid, generation: 0 }, users: Users::default() },
            parent: None,
            exe: "/usr/bin/curl".into(),
            target: model::Target::Socket { path: "tcp:203.0.113.67:443".into(), alias_of: None },
            tag: Some(tag()),
            decision: d,
            latency_us: 0,
        };
        let seen = |r: &model::Record| crate::feed::block_shaped(r, crate::feed::Users { auid: 1000, euid: 1000 }, None, 0, false).map(|b| b.outcome);

        // What this prevents, shown directly: the daemon's real mode, passed
        // unchanged, still validates (it is self-consistent, just wrong about
        // what the programs did) but reads as a plain refusal.
        let broken = crate::decide::record("r1", 1, Mode::Enforce, asked(4242));
        assert_eq!(broken.validate(), Ok(()));
        assert_eq!((broken.sent, broken.would), (Answer::Deny, Would::Deny));
        assert_eq!(seen(&broken), Some(control::protocol::Outcome::Denied), "unchanged, told under enforce shows as a plain refusal");

        // net_record_mode's own mode validates, and reads as a would-be
        // refusal.
        let fixed_mode = net_record_mode(e.verdict, Mode::Enforce);
        assert_eq!(fixed_mode, Mode::Observe);
        let fixed = crate::decide::record("r1", 2, fixed_mode, asked(4243));
        assert_eq!(fixed.validate(), Ok(()));
        assert_eq!((fixed.sent, fixed.would), (Answer::Allow, Would::Deny));
        assert_eq!(seen(&fixed), Some(control::protocol::Outcome::WouldDeny));

        // The same shape observe mode's own equivalent record takes.
        let observed = crate::decide::record("r1", 3, Mode::Observe, asked(4244));
        assert_eq!(seen(&fixed), seen(&observed), "told under enforce now takes the same record shape as observe mode's own would-be refusal");

        // A real refusal, and observe mode itself, are untouched.
        assert_eq!(net_record_mode(Verdict::Refused, Mode::Enforce), Mode::Enforce);
        assert_eq!(net_record_mode(Verdict::WouldRefuse, Mode::Observe), Mode::Observe);
    }

    /// The session refusal count `guard-session`'s CI step reads
    /// (`control::Sessions::refused`, `session::guard::ended`'s own
    /// `s.total > 0`) needs the same care as the decision log's record in
    /// `network_told_under_enforce_records_a_would_be_refusal_not_a_plain_one`:
    /// were `tell_net` to count every would-be refusal toward the session's
    /// own total whatever the daemon's real mode is, `--network told` under
    /// `--enforce` would still fail a CI step on-block, exactly as a real
    /// refusal would, though the connection it names went through.
    /// `net_counts_as_refusal` prevents it: a would-be refusal counts only
    /// where the daemon's own mode is observing, as `Sessions::refused`'s
    /// own words already promise ("a refusal, or in observe mode one
    /// that would have been made"); a told switch's own softening is
    /// never one of those, since nothing was refused at all.
    #[test]
    fn network_told_under_enforce_does_not_count_toward_a_sessions_own_refusal_total() {
        assert!(!net_counts_as_refusal(Verdict::Told, Mode::Enforce));
        assert!(net_counts_as_refusal(Verdict::Refused, Mode::Enforce));
        assert!(net_counts_as_refusal(Verdict::Refused, Mode::Observe));
        // A told switch's own would-be refusal, under the daemon's real
        // Mode::Enforce, must not count.
        assert!(!net_counts_as_refusal(Verdict::WouldRefuse, Mode::Enforce));
        // Genuine observe mode's own would-be refusal still counts,
        // unchanged: `guard-session`'s own summary carries `mode:
        // "observe"` then, which `session::guard::ended` reads to tell
        // rather than fail, whatever the count is.
        assert!(net_counts_as_refusal(Verdict::WouldRefuse, Mode::Observe));

        // The end to end effect on the session's own count, as
        // `guard-session`'s CI step reads it back
        // (`control::Sessions::summary`).
        let mut sessions = crate::control::Sessions::default();
        sessions.add("claude_code.200.5", 200, 0, crate::wire::Job::default(), Vec::new(), Vec::new(), false);
        if net_counts_as_refusal(Verdict::WouldRefuse, Mode::Enforce) {
            sessions.refused(&tag(), "R-023", "/usr/bin/curl", b"tcp:203.0.113.67:443");
        }
        // --network told, under enforce: not counted.
        assert_eq!(sessions.summary("claude_code.200.5", "enforce").unwrap().total, 0, "told under enforce counted nothing, so guard-session's on-block fail never fires");
        if net_counts_as_refusal(Verdict::Refused, Mode::Enforce) {
            sessions.refused(&tag(), "R-023", "/usr/bin/curl", b"tcp:203.0.113.67:443");
        }
        // A real refusal: counted.
        assert_eq!(sessions.summary("claude_code.200.5", "enforce").unwrap().total, 1);
        if net_counts_as_refusal(Verdict::WouldRefuse, Mode::Observe) {
            sessions.refused(&tag(), "R-023", "/usr/bin/curl", b"tcp:203.0.113.67:443");
        }
        // Genuine observe mode: still counted, unchanged.
        assert_eq!(sessions.summary("claude_code.200.5", "enforce").unwrap().total, 2);
    }

    /// `net_record_mode` and `net_counts_as_refusal`'s own plain
    /// behaviour, for `tell_net`'s `Kind::Net` path and for `names_bus`'s
    /// `Kind::Stream` one, which reaches `Telling::tell`'s generic path
    /// instead: a real refusal and genuine observe mode are both
    /// untouched; a told switch's own would-be refusal under the
    /// daemon's real `Mode::Enforce` is the only case either function
    /// changes.
    #[test]
    fn net_record_mode_and_net_counts_as_refusal_only_change_the_told_switch_case() {
        assert_eq!(net_record_mode(Verdict::Told, Mode::Enforce), Mode::Enforce);
        assert_eq!(net_record_mode(Verdict::Refused, Mode::Enforce), Mode::Enforce);
        assert_eq!(net_record_mode(Verdict::WouldRefuse, Mode::Observe), Mode::Observe);
        assert_eq!(net_record_mode(Verdict::WouldRefuse, Mode::Enforce), Mode::Observe, "a told switch's own would-be refusal");
        assert!(!net_counts_as_refusal(Verdict::Told, Mode::Enforce));
        assert!(net_counts_as_refusal(Verdict::Refused, Mode::Enforce));
        assert!(net_counts_as_refusal(Verdict::WouldRefuse, Mode::Observe));
        assert!(!net_counts_as_refusal(Verdict::WouldRefuse, Mode::Enforce), "a told switch's own would-be refusal does not count");
    }

    /// `names_bus`'s own records are `Kind::Stream`, so they reach
    /// `Telling::tell`'s generic path, never `tell_net`'s own `Kind::Net`
    /// one. Shows for that shape what
    /// `network_told_under_enforce_records_a_would_be_refusal_not_a_plain_one`
    /// (`tell_net`'s own test) does for `Kind::Net`'s: the
    /// daemon's real mode, passed unchanged, still validates but reads
    /// as a plain refusal; `net_record_mode`'s own mode validates and
    /// reads as a would-be one instead, the same shape genuine observe
    /// mode's own equivalent record takes.
    #[test]
    fn a_told_switchs_own_refusal_of_a_stream_kind_record_is_not_shown_as_a_plain_one_either() {
        let e = event(crate::outside::progs::R_NET, Verdict::WouldRefuse, Target::Unix(crate::logind::SYSTEM_BUS.as_bytes().to_vec()));
        let d = decision(&e, policy::net::reason(policy::net::Class::NamesBus));
        assert_eq!(d.would, Would::Deny);
        let asked = |pid| crate::decide::Asked {
            event: EventKind::AuthUipcConnect,
            pid,
            token: ProcessToken { key: ProcessKey { pid, generation: 0 }, users: Users::default() },
            parent: None,
            exe: "/usr/bin/npm".into(),
            target: model::Target::Socket { path: "/run/dbus/system_bus_socket".into(), alias_of: None },
            tag: Some(tag()),
            decision: d,
            latency_us: 0,
        };
        let seen = |r: &model::Record| crate::feed::block_shaped(r, crate::feed::Users { auid: 1000, euid: 1000 }, None, 0, false).map(|b| b.outcome);
        let broken = crate::decide::record("r1", 1, Mode::Enforce, asked(4242));
        assert_eq!(broken.validate(), Ok(()));
        assert_eq!(seen(&broken), Some(control::protocol::Outcome::Denied), "for Kind::Stream too: unchanged, told under enforce shows as a plain refusal");
        let fixed_mode = net_record_mode(e.verdict, Mode::Enforce);
        let fixed = crate::decide::record("r1", 2, fixed_mode, asked(4243));
        assert_eq!(fixed.validate(), Ok(()));
        assert_eq!(seen(&fixed), Some(control::protocol::Outcome::WouldDeny));
        let observed = crate::decide::record("r1", 3, Mode::Observe, asked(4244));
        assert_eq!(seen(&fixed), seen(&observed), "the same shape genuine observe mode's own equivalent record takes");
    }

    #[test]
    fn each_record_is_a_decision_under_its_rule() {
        let private = event(17, Verdict::Refused, Target::Unix(b"/run/user/1000/systemd/private".to_vec()));
        let d = decision(&private, "why");
        assert_eq!((d.would, d.rule, d.reason), (Would::Deny, Some("R-017"), "why"));
        let bus = event(17, Verdict::Told, Target::Unix(b"/run/user/1000/bus".to_vec()));
        assert_eq!(decision(&bus, "why").would, Would::Log, "told: let through, recorded against the session");
        let observed = event(16, Verdict::WouldRefuse, Target::Unix(b"/tmp/tmux-1000/default".to_vec()));
        assert_eq!(decision(&observed, "why").would, Would::Deny, "observe mode's answer comes from the mode");
        assert_eq!(rule_name(99), None);
        assert_eq!(reason(&observed, None), MULTIPLEXER_REASON);
        assert!(MULTIPLEXER_REASON.contains("an editor's server"));
        let mut proxied = event(17, Verdict::Told, Target::Unix(b"/run/user/1000/.dbus-proxy/session-bus-proxy-A".to_vec()));
        proxied.program = Some(crate::outside::record::Program::BusProxy);
        assert_eq!(reason(&proxied, None), BUS_PROXY_REASON, "Flatpak's bus proxy, judged by its program");
        assert_eq!(reason(&private, Some("the names map's")), "the names map's");
        let ssh = event(28, Verdict::Refused, Target::Tcp("127.0.0.1".parse().unwrap(), 22));
        assert_eq!(reason(&ssh, None), SIGN_IN_REASON);
        assert_eq!(target_text(&ssh), "tcp:127.0.0.1:22");
        assert_eq!(target_text(&event(28, Verdict::Refused, Target::Tcp("::1".parse().unwrap(), 2222))), "tcp:[::1]:2222");
        assert_eq!(target_text(&private), "/run/user/1000/systemd/private");
        assert_eq!(target_text(&event(17, Verdict::Told, Target::Unix(b"\0abstract".to_vec()))), "@abstract", "an abstract name as ss shows it");
    }

    /// A session's renaming of a folder held above a path closed to sessions
    /// is told under R-026, in words of its own, not a socket's.
    #[test]
    fn a_closed_paths_folder_is_told_under_r026() {
        assert_eq!(rule_name(super::super::progs::R_CLOSED), Some("R-026"));
        let reason = place_reason(super::super::progs::R_CLOSED);
        assert!(reason.contains("closed to sessions") && !reason.contains("socket"), "{reason}");
        let mut moved = place(Kind::Rename, super::super::progs::R_CLOSED, false, true, b"r", b"r.old");
        let (full, plain) = place_lines(&moved, b"/home/runner/r", reason, Some(&tag()), "/usr/bin/mv");
        assert!(full.starts_with("refused the renaming of the folder /home/runner/r to r.old by pid 4242 (/usr/bin/mv), in a session started by Claude Code (claude_code.200.5), under R-026: "), "{full}");
        assert!(full.ends_with(CLOSED_PLACE) && !full.contains(PLACE), "{full}");
        assert_eq!(plain, format!("refused a session's renaming of a closed path's place under R-026: {reason}. {CLOSED_PLACE}"));
        moved.verdict = Verdict::WouldRefuse;
        assert!(place_lines(&moved, b"/home/runner/r", reason, None, "/usr/bin/mv").1.ends_with("(observe: allowed)"));
    }

    /// A socket an SSH login forwards here, judged by its listener's
    /// process, sshd's (R-007), and refused: its agent's, in words that say
    /// so; any other, in words that say it may be an agent, or the far side's
    /// gpg-agent or Docker.
    #[test]
    fn a_logins_forwarded_socket_is_told_in_its_own_words() {
        let mut agent = event(7, Verdict::Refused, Target::Unix(b"/tmp/ssh-AbCdEf1234/agent.4242".to_vec()));
        agent.program = Some(crate::outside::record::Program::Sshd);
        assert_eq!(reason(&agent, None), FORWARDED_AGENT_REASON);
        assert_eq!(decision(&agent, FORWARDED_AGENT_REASON).rule, Some("R-007"));
        agent.verdict = Verdict::WouldRefuse;
        assert_eq!(reason(&agent, None), FORWARDED_AGENT_REASON);
        let mut other = event(7, Verdict::Refused, Target::Unix(b"/home/dev/forwarded.sock".to_vec()));
        other.program = Some(crate::outside::record::Program::Sshd);
        assert_eq!(reason(&other, None), FORWARDED_REASON, "any other a login listens on, refused too");
        assert!(FORWARDED_AGENT_REASON.contains("forwarded into this machine") && FORWARDED_REASON.contains("Docker") && !FORWARDED_REASON.contains("told"));
        // gpg-agent's, by the names map's reason, as before.
        let gpg = event(7, Verdict::Refused, Target::Unix(b"/run/user/1000/gnupg/S.gpg-agent.ssh".to_vec()));
        assert_eq!(reason(&gpg, Some(crate::outside::tables::GPG_REASON)), crate::outside::tables::GPG_REASON);
    }

    /// The full line names the process, its program, its session and what
    /// was connected to, each made visible; the plain line names none of
    /// them, only the rule, the reason and the advice.
    #[test]
    fn the_full_line_names_what_the_plain_line_leaves_out() {
        let e = event(16, Verdict::Refused, Target::Unix(b"/tmp/tmux-1000/de\x1bfault".to_vec()));
        let (full, plain) = lines(&e, MULTIPLEXER_REASON, Some(&tag()), "/usr/bin/tm\nux");
        assert!(full.starts_with("refused the connection of pid 4242 (/usr/bin/tm\\u{A}ux), in a session started by Claude Code (claude_code.200.5), to /tmp/tmux-1000/de\\u{1B}fault, under R-016: "), "{full}");
        assert!(full.ends_with(OUTSIDE), "{full}");
        assert!(!full.chars().any(char::is_control));
        assert_eq!(plain, format!("refused a session's connection under R-016: {MULTIPLEXER_REASON}. {OUTSIDE}"));
        let told = event(17, Verdict::Told, Target::Unix(b"/run/user/1000/bus".to_vec()));
        let (full, plain) = lines(&told, "the bus", None, "/usr/bin/busctl");
        assert!(full.starts_with("told of the connection of pid 4242 (/usr/bin/busctl), in a session Guard could not name, to /run/user/1000/bus, under R-017: the bus. "), "{full}");
        assert!(plain.starts_with("told of a session's connection under R-017: the bus. "), "{plain}");
        // A received socket's own line, worded apart from `stream`'s own
        // direct connection above, which still says "connection" (`netubus`'s
        // and `netbsend`'s own `Kind::ReceivedUnix`, not `stream`'s
        // `Kind::Stream`).
        let mut received_named = event(17, Verdict::Refused, Target::Unix(b"/run/user/1000/systemd/private".to_vec()));
        received_named.kind = Kind::ReceivedUnix;
        let (full, plain) = lines(&received_named, "the user manager's own private socket", None, "/usr/bin/python3");
        assert!(full.starts_with("refused the received socket of pid 4242 (/usr/bin/python3), in a session Guard could not name, to /run/user/1000/systemd/private, under R-017: "), "{full}");
        assert!(plain.starts_with("refused a session's received socket under R-017: "), "{plain}");
        let observed = event(28, Verdict::WouldRefuse, Target::Tcp("10.0.2.15".parse().unwrap(), 22));
        let (full, plain) = lines(&observed, SIGN_IN_REASON, Some(&tag()), "/usr/bin/ssh");
        assert!(full.starts_with("would have refused the connection of pid 4242") && full.contains("to tcp:10.0.2.15:22") && full.ends_with("(observe: allowed)"), "{full}");
        assert!(plain.ends_with("(observe: allowed)") && !plain.contains("10.0.2.15"), "{plain}");
    }

    /// A connection to a socket as good as root (R-027), refused, told or
    /// observed, ends in advice of its own, and no other rule's does; the
    /// words are plain, with no dash or double space.
    #[test]
    fn a_connection_to_a_socket_as_good_as_roots_line_ends_in_its_own_advice() {
        let root = |v| event(R_ROOT, v, Target::Unix(b"/run/docker.sock".to_vec()));
        let (full, plain) = lines(&root(Verdict::Refused), crate::outside::tables::ROOT_REASON, Some(&tag()), "/usr/bin/docker");
        assert!(
            full.starts_with("refused the connection of pid 4242 (/usr/bin/docker), in a session started by Claude Code (claude_code.200.5), to /run/docker.sock, under R-027: a socket whose daemon trusts every caller with root. "),
            "{full}"
        );
        assert!(full.ends_with(ROOT_ADVICE) && !full.contains(OUTSIDE), "{full}");
        assert_eq!(plain, format!("refused a session's connection under R-027: {}. {ROOT_ADVICE}", crate::outside::tables::ROOT_REASON));
        let (full, plain) = lines(&root(Verdict::Told), crate::outside::tables::ROOT_REASON, None, "/usr/bin/docker");
        assert!(full.starts_with("told of the connection of pid 4242") && full.ends_with(ROOT_ADVICE), "{full}");
        assert!(plain.starts_with("told of a session's connection under R-027: ") && plain.ends_with(ROOT_ADVICE), "{plain}");
        let (full, plain) = lines(&root(Verdict::WouldRefuse), crate::outside::tables::ROOT_REASON, None, "/usr/bin/docker");
        assert!(full.ends_with(&format!("{ROOT_ADVICE} (observe: allowed)")) && plain.ends_with(&format!("{ROOT_ADVICE} (observe: allowed)")), "{full}");
        // Any other rule keeps the advice every line ended with.
        for rule in [R_USER_MANAGER, R_MULTIPLEXER, R_SSH_AGENT] {
            let (full, plain) = lines(&event(rule, Verdict::Refused, Target::Unix(b"/run/x.sock".to_vec())), "why", None, "/usr/bin/x");
            assert!(full.ends_with(OUTSIDE) && plain.ends_with(OUTSIDE) && !full.contains(ROOT_ADVICE), "{full}");
        }
        assert!(ROOT_ADVICE.ends_with("run it outside the session"));
        assert!(!ROOT_ADVICE.contains('\u{2014}') && !ROOT_ADVICE.contains('\u{2013}') && !ROOT_ADVICE.contains("  ") && !ROOT_ADVICE.contains('\n'), "{ROOT_ADVICE}");
    }

    #[allow(clippy::too_many_arguments)]
    fn bulk(kind: Kind, verdict: Verdict, over: bool, folder: bool, tripped: bool, full: bool, source: &[u8], destination: &[u8]) -> Event {
        let target = Target::Bulk { dev: 0x0080_0001, ino: 1050, over, folder, tripped, full, busy: false, source: source.to_vec(), destination: destination.to_vec() };
        Event { place: None, kind, rule: crate::outside::bulk::R_BULK, verdict, pid: 4242, tid: 4243, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target }
    }

    /// R-014's lines say what was done to which file, by whom, under R-014,
    /// with the policy's own reason, the limit tripped or the count cooling
    /// down, and its advice; the plain line names neither the file nor the
    /// process. Its record is a removal, a truncation or a renaming, each
    /// end by its own name, the renamed-over end the counted one.
    #[test]
    fn r014s_lines_name_the_change_and_the_rules_reason() {
        assert_eq!(rule_name(crate::outside::bulk::R_BULK), Some("R-014"));
        let tripped = bulk(Kind::BulkUnlink, Verdict::Refused, false, false, true, false, b"f50", b"");
        let (full, plain) = bulk_lines(&tripped, Some(&tag()), "/usr/bin/rm");
        let reason = policy::bulk::decide(policy::bulk::Count::Tripped).reason;
        assert_eq!(full, format!("refused the removal of f50 by pid 4242 (/usr/bin/rm), in a session started by Claude Code (claude_code.200.5), under R-014: {reason}. {BULK_ADVICE}"));
        assert_eq!(plain, format!("refused a session's removal under R-014: {reason}. {BULK_ADVICE}"));
        let d = decision(&tripped, bulk_reason(&tripped));
        assert_eq!((d.would, d.rule, d.reason), (Would::Deny, Some("R-014"), reason));
        assert_eq!(bulk_record(&tripped), (EventKind::AuthUnlink, model::Target::File { path: "f50".into(), alias_of: None }));
        let cooling = bulk(Kind::BulkTrunc, Verdict::WouldRefuse, false, false, false, false, b"report.odt", b"");
        let (full, plain) = bulk_lines(&cooling, None, "/usr/bin/truncate");
        let reason = policy::bulk::decide(policy::bulk::Count::Cooling).reason;
        assert!(full.starts_with(&format!("would have refused the truncation of report.odt by pid 4242 (/usr/bin/truncate), in a session Guard could not name, under R-014: {reason}. ")), "{full}");
        assert!(full.ends_with("(observe: allowed)") && plain.ends_with("(observe: allowed)") && !plain.contains("report.odt"), "{plain}");
        assert_eq!(bulk_record(&cooling).0, EventKind::AuthTruncate);
        let over = bulk(Kind::BulkRename, Verdict::Refused, true, false, false, false, b"x", b"notes.txt");
        assert!(bulk_lines(&over, Some(&tag()), "/usr/bin/mv").0.starts_with("refused the renaming of x over notes.txt by pid 4242"));
        assert_eq!(
            bulk_record(&over),
            (EventKind::AuthRename, model::Target::Move { source: "x".into(), destination: "notes.txt".into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: true })
        );
        let full_map = bulk(Kind::BulkRename, Verdict::Refused, false, true, false, true, b"docs", b"docs");
        let (line, _) = bulk_lines(&full_map, Some(&tag()), "/usr/bin/mv");
        assert!(line.starts_with("refused the renaming of the folder docs to docs by pid 4242") && line.contains(BULK_FULL_REASON), "{line}");
        // A hard link, its record a link; a change that could not be counted,
        // its own reason.
        let linked = bulk(Kind::BulkLink, Verdict::Refused, false, false, true, false, b"report.odt", b"r");
        let (full, plain) = bulk_lines(&linked, Some(&tag()), "/usr/bin/ln");
        assert!(full.starts_with("refused the hard link of report.odt at r by pid 4242"), "{full}");
        assert!(plain.starts_with("refused a session's hard link under R-014"), "{plain}");
        assert_eq!(bulk_record(&linked).0, EventKind::AuthLink);
        let mut busy = bulk(Kind::BulkUnlink, Verdict::Refused, false, false, false, false, b"f", b"");
        if let Target::Bulk { busy: b, .. } = &mut busy.target {
            *b = true;
        }
        assert!(bulk_lines(&busy, None, "/usr/bin/rm").0.contains(crate::outside::bulk::BUSY_REASON));
        for line in [BULK_ADVICE, BULK_FULL_REASON] {
            assert!(!line.contains('\u{2019}') && !line.contains('\u{2014}') && !line.contains("  "), "{line}");
        }
    }

    fn place(kind: Kind, rule: u32, over: bool, folder: bool, source: &[u8], destination: &[u8]) -> Event {
        let target = Target::Place { dev: 0x19, ino: 31, over, folder, vacant: false, up: 0, source: source.to_vec(), destination: destination.to_vec() };
        Event { place: None, kind, rule, verdict: Verdict::Refused, pid: 4242, tid: 4243, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target }
    }

    /// A place's line names what was done to which path, by whom, under
    /// its rule, with the place's own advice; the plain line names neither
    /// the path nor the process. Its record is a removal of a file or a
    /// renaming, its kept end at its full path and the other by its name.
    #[test]
    fn a_places_lines_name_what_was_done_to_which_path() {
        assert_eq!(rule_name(R_OTHER_APP), Some("R-018"));
        let gone = place(Kind::Unlink, R_SSH_AGENT, false, false, b"S.gpg-agent.ssh", b"");
        let path = b"/run/user/1000/gnupg/S.gpg-agent.ssh";
        assert_eq!(kept_end(&gone), b"S.gpg-agent.ssh");
        let (full, plain) = place_lines(&gone, path, place_reason(R_SSH_AGENT), Some(&tag()), "/usr/bin/rm");
        assert_eq!(
            full,
            format!("refused the removal of /run/user/1000/gnupg/S.gpg-agent.ssh by pid 4242 (/usr/bin/rm), in a session started by Claude Code (claude_code.200.5), under R-007: {}. {PLACE}", place_reason(R_SSH_AGENT))
        );
        assert_eq!(plain, format!("refused a session's removal of a socket's place under R-007: {}. {PLACE}", place_reason(R_SSH_AGENT)));
        assert_eq!(place_record(&gone, path), (EventKind::AuthUnlink, model::Target::File { path: String::from_utf8_lossy(path).into_owned(), alias_of: None }));

        let away = place(Kind::Rename, R_SSH_AGENT, false, true, b"gnupg", b"gnupg.old");
        let (full, plain) = place_lines(&away, b"/run/user/1000/gnupg", "why", None, "/usr/bin/mv");
        assert!(full.starts_with("refused the renaming of the folder /run/user/1000/gnupg to gnupg.old by pid 4242 (/usr/bin/mv), in a session Guard could not name, under R-007: why. "), "{full}");
        assert!(plain.starts_with("refused a session's renaming of a socket's place under R-007: why. "), "{plain}");
        let (kind, t) = place_record(&away, b"/run/user/1000/gnupg");
        assert_eq!(kind, EventKind::AuthRename);
        assert!(matches!(t, model::Target::Move { source, destination, folder: true, .. } if source == "/run/user/1000/gnupg" && destination == "gnupg.old"));

        let mut over = place(Kind::Rename, R_MULTIPLEXER, true, false, b"fa\x1bke", b"default");
        over.verdict = Verdict::WouldRefuse;
        assert_eq!(kept_end(&over), b"default");
        let (full, plain) = place_lines(&over, b"/tmp/tmux-1000/default", place_reason(R_MULTIPLEXER), Some(&tag()), "/usr/bin/mv");
        assert!(full.starts_with("would have refused the renaming of fa\\u{1B}ke over /tmp/tmux-1000/default by pid 4242"), "{full}");
        assert!(full.ends_with("(observe: allowed)") && !full.chars().any(char::is_control), "{full}");
        assert!(plain.ends_with("(observe: allowed)") && !plain.contains("tmux"), "{plain}");
        let (_, t) = place_record(&over, b"/tmp/tmux-1000/default");
        assert!(matches!(t, model::Target::Move { source, destination, folder: false, .. } if source == "fa\u{1b}ke" && destination == "/tmp/tmux-1000/default"));
        // A making where a socket made outside the session was.
        let mut made = place(Kind::Make, R_SSH_AGENT, false, false, b"S.gpg-agent.ssh", b"");
        if let Target::Place { vacant, .. } = &mut made.target {
            *vacant = true;
        }
        let (full, plain) = place_lines(&made, b"/run/user/1000/gnupg/S.gpg-agent.ssh", "why", Some(&tag()), "/usr/bin/python3");
        assert!(full.starts_with("refused the making of /run/user/1000/gnupg/S.gpg-agent.ssh, where a socket made outside the session was, by pid 4242"), "{full}");
        assert!(plain.starts_with("refused a session's making of a socket's place under R-007"), "{plain}");
        assert_eq!(place_record(&made, b"/run/user/1000/gnupg/S.gpg-agent.ssh").0, EventKind::AuthCreate);
        // Into a vacant place, its new end, and out of one, its old end.
        for (over, want) in [
            (true, "refused the renaming of x to /run/user/1000/gnupg/S.gpg-agent.ssh, where a socket made outside the session was, by pid"),
            (false, "refused the renaming of /run/user/1000/gnupg/S.gpg-agent.ssh, where a socket made outside the session was, to mine.sock by pid"),
        ] {
            let (source, destination): (&[u8], &[u8]) = if over { (b"x", b"S.gpg-agent.ssh") } else { (b"S.gpg-agent.ssh", b"mine.sock") };
            let mut moved = place(Kind::Rename, R_SSH_AGENT, over, false, source, destination);
            if let Target::Place { vacant, .. } = &mut moved.target {
                *vacant = true;
            }
            let (full, _) = place_lines(&moved, b"/run/user/1000/gnupg/S.gpg-agent.ssh", "why", Some(&tag()), "/usr/bin/python3");
            assert!(full.starts_with(want), "{full}");
        }
        for r in [R_SSH_AGENT, R_USER_MANAGER, R_MULTIPLEXER, R_OTHER_APP] {
            assert!(!place_reason(r).is_empty());
        }
        assert_ne!(place_reason(R_USER_MANAGER), place_reason(R_OTHER_APP));
    }

    /// A removal or a renaming of one of Guard's own files or folders is told
    /// under R-008 in words of its own: the full line names the path, the
    /// process and the session, the plain line neither; the advice is its own
    /// and a socket's place's is not; its record is the removal of a file or
    /// a renaming, and the decision refuses it under the policy's rule.
    #[test]
    fn a_removal_or_renaming_of_guards_own_file_is_told_under_r008() {
        assert_eq!(rule_name(R_GUARD), Some("R-008"));
        assert_eq!(rule_name(R_GUARD), Some(policy::tamper::RULE));
        let reason = place_reason(R_GUARD);
        assert!(reason.contains("Guard") && reason.contains("renamed or removed from a session"), "{reason}");
        let gone = place(Kind::Unlink, R_GUARD, false, false, b"setup.conf", b"");
        let (full, plain) = place_lines(&gone, b"/etc/guard-linux/setup.conf", reason, Some(&tag()), "/usr/bin/r\nm");
        assert!(
            full.starts_with("refused the removal of /etc/guard-linux/setup.conf by pid 4242 (/usr/bin/r\\u{A}m), in a session started by Claude Code (claude_code.200.5), under R-008: "),
            "{full}"
        );
        assert!(full.ends_with(GUARD_PLACE) && !full.contains(PLACE) && !full.contains(CLOSED_PLACE), "{full}");
        assert_eq!(plain, format!("refused a session's removal of one of Guard's own files or folders under R-008: {reason}. {GUARD_PLACE}"));
        assert!(!plain.contains("/etc/guard-linux") && !plain.contains("4242"), "{plain}");
        let moved = place(Kind::Rename, R_GUARD, false, true, b"guard-linux", b"gl");
        let (full, plain) = place_lines(&moved, b"/etc/guard-linux", reason, None, "/usr/bin/mv");
        assert!(full.starts_with("refused the renaming of the folder /etc/guard-linux to gl by pid 4242 (/usr/bin/mv), in a session Guard could not name, under R-008: "), "{full}");
        assert!(plain.starts_with("refused a session's renaming of one of Guard's own files or folders under R-008: "), "{plain}");
        let over = place(Kind::Rename, R_GUARD, true, false, b"x", b"setup.conf");
        let (full, _) = place_lines(&over, b"/etc/guard-linux/setup.conf", reason, Some(&tag()), "/usr/bin/mv");
        assert!(full.starts_with("refused the renaming of x over /etc/guard-linux/setup.conf by pid"), "{full}");
        let mut observed = gone.clone();
        observed.verdict = Verdict::WouldRefuse;
        let (full, plain) = place_lines(&observed, b"/etc/guard-linux/setup.conf", reason, Some(&tag()), "/usr/bin/rm");
        assert!(full.starts_with("would have refused the removal of ") && full.ends_with("(observe: allowed)") && plain.ends_with("(observe: allowed)"), "{full}");
        assert_eq!(place_record(&gone, b"/etc/guard-linux/setup.conf").0, EventKind::AuthUnlink);
        assert_eq!(place_record(&moved, b"/etc/guard-linux").0, EventKind::AuthRename);
        let d = decision(&gone, reason);
        assert_eq!((d.would, d.rule), (Would::Deny, Some("R-008")));
        // A socket's place and a closed path's keep their own words.
        let socket = place(Kind::Unlink, R_SSH_AGENT, false, false, b"S.gpg-agent.ssh", b"");
        let (full, _) = place_lines(&socket, b"/run/user/1000/gnupg/S.gpg-agent.ssh", place_reason(R_SSH_AGENT), Some(&tag()), "/usr/bin/rm");
        assert!(full.ends_with(PLACE) && !full.contains(GUARD_PLACE), "{full}");
        assert_ne!(place_reason(R_GUARD), place_reason(R_CLOSED));
        for text in [GUARD_PLACE, reason] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}') && !text.contains("  ") && !text.contains('\n'), "{text}");
        }
    }

    /// A removal or renaming of one of Guard's own files told as the setting
    /// says: refused, told of, or in observe mode a would-be refusal, each
    /// line in its own word and the note of how it was let through, the
    /// decision log's record whole in the modes it is made in.
    #[test]
    fn a_removal_of_guards_own_file_is_told_as_refused_or_told_or_would_have_been() {
        let mut e = place(Kind::Unlink, R_GUARD, false, false, b"setup.conf", b"");
        let path = b"/etc/guard-linux/setup.conf";
        let reason = place_reason(R_GUARD);
        for (verdict, done, note) in [(Verdict::Refused, "refused", ""), (Verdict::Told, "told of", " (told: allowed)"), (Verdict::WouldRefuse, "would have refused", " (observe: allowed)")] {
            e.verdict = verdict;
            let (full, plain) = place_lines(&e, path, reason, Some(&tag()), "/usr/bin/rm");
            assert_eq!(
                full,
                format!("{done} the removal of /etc/guard-linux/setup.conf by pid 4242 (/usr/bin/rm), in a session started by Claude Code (claude_code.200.5), under R-008: {reason}. {GUARD_PLACE}{note}")
            );
            assert_eq!(plain, format!("{done} a session's removal of one of Guard's own files or folders under R-008: {reason}. {GUARD_PLACE}{note}"));
        }
        for (verdict, mode) in [(Verdict::Refused, Mode::Enforce), (Verdict::Told, Mode::Enforce), (Verdict::Told, Mode::Observe), (Verdict::WouldRefuse, Mode::Observe)] {
            e.verdict = verdict;
            let (event, target) = place_record(&e, path);
            let token = ProcessToken { key: ProcessKey { pid: 4242, generation: 0 }, users: Users::default() };
            let asked = crate::decide::Asked { event, pid: 4242, token, parent: None, exe: "/usr/bin/rm".into(), target, tag: Some(tag()), decision: decision(&e, reason), latency_us: 0 };
            assert_eq!(crate::decide::record("r1", 1, mode, asked).validate(), Ok(()), "{verdict:?} in {mode:?}");
        }
    }

    fn guard(change: policy::guardfs::Change, pid: u32, verdict: Verdict) -> Event {
        Event { place: None, kind: Kind::Guard, rule: R_GUARD, verdict, pid: 4242, tid: 4243, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target: Target::Guard { dev: 0x19, ino: 31, change, pid } }
    }

    /// R-008's record of a change of mode, owner or size of one of Guard's own
    /// files, or a signal to one of its programs, told under R-008 in the
    /// policy's own words for the change: the full line names the file, or
    /// the process signalled, and who did it, each made visible; the plain
    /// line names neither; the decision log's record is the kind of change
    /// the model has, whole in every setting.
    #[test]
    fn a_change_of_guards_own_file_or_a_signal_to_its_program_is_told_under_r008() {
        use policy::guardfs::Change;
        assert_eq!(rule_name(R_GUARD), Some("R-008"));
        let path = b"/etc/guard-linux/set\x1bup.conf";
        for (change, event, what) in [
            (Change::Mode, EventKind::AuthSetmode, "the mode change of /etc/guard-linux/set\\u{1B}up.conf"),
            (Change::Owner, EventKind::AuthSetowner, "the owner change of /etc/guard-linux/set\\u{1B}up.conf"),
            (Change::Size, EventKind::AuthTruncate, "the truncation of /etc/guard-linux/set\\u{1B}up.conf"),
        ] {
            let mut e = guard(change, 0, Verdict::Refused);
            let process = model::ProcessInfo { pid: 0, token: crate::procs::token(0, 0), path: String::new(), signing_id: None, team_id: None, code: None };
            let (full, plain) = guard_lines(&e, path, "", Some(&tag()), "/usr/bin/ch\x1bmod");
            assert_eq!(
                full,
                format!("refused {what} by pid 4242 (/usr/bin/ch\\u{{1B}}mod), in a session started by Claude Code (claude_code.200.5), under R-008: {}. {GUARD_CHANGE}", change.reason()),
                "{change:?}"
            );
            assert_eq!(plain, format!("refused a session's change of one of Guard's own files under R-008: {}. {GUARD_CHANGE}", change.reason()));
            assert!(!plain.contains("/etc") && !plain.contains("4242"), "{plain}");
            assert_eq!(guard_record(&e, path, process.clone()).0, event, "{change:?}");
            assert!(matches!(guard_record(&e, path, process).1, model::Target::File { .. }));
            assert_eq!(target_text(&e), "device 0x19, inode 31");
            let d = decision(&e, guard_reason(&e));
            assert_eq!((d.would, d.rule, d.reason), (Would::Deny, Some("R-008"), change.reason()));
            for (verdict, note) in [(Verdict::Told, " (told: allowed)"), (Verdict::WouldRefuse, " (observe: allowed)")] {
                e.verdict = verdict;
                let (full, plain) = guard_lines(&e, path, "", None, "/usr/bin/chmod");
                assert!(full.ends_with(note) && plain.ends_with(note), "{full}");
                assert!(full.contains("in a session Guard could not name"), "{full}");
                assert!(full.starts_with(if verdict == Verdict::Told { "told of " } else { "would have refused " }), "{full}");
            }
        }
        // A signal to a program of Guard's.
        let mut e = guard(Change::Signal(9), 901, Verdict::Refused);
        assert_eq!(target_text(&e), "pid 901, signal 9");
        let (full, plain) = guard_lines(&e, b"", "/usr/local/sbin/guardd-linux", Some(&tag()), "/usr/bin/kill");
        assert_eq!(
            full,
            format!("refused the signal 9 to pid 901 (/usr/local/sbin/guardd-linux) by pid 4242 (/usr/bin/kill), in a session started by Claude Code (claude_code.200.5), under R-008: {}. {GUARD_CHANGE}", Change::Signal(9).reason())
        );
        assert_eq!(plain, format!("refused a session's signal to one of Guard's own programs under R-008: {}. {GUARD_CHANGE}", Change::Signal(9).reason()));
        let process = model::ProcessInfo { pid: 901, token: crate::procs::token(901, 0), path: "/usr/local/sbin/guardd-linux".into(), signing_id: None, team_id: None, code: None };
        assert_eq!(guard_record(&e, b"", process.clone()), (EventKind::AuthSignal, model::Target::Signal { process: process.clone(), signal: 9 }));
        for (verdict, mode) in [(Verdict::Refused, Mode::Enforce), (Verdict::Told, Mode::Enforce), (Verdict::Told, Mode::Observe), (Verdict::WouldRefuse, Mode::Observe)] {
            e.verdict = verdict;
            let (event, target) = guard_record(&e, b"", process.clone());
            let token = ProcessToken { key: ProcessKey { pid: 4242, generation: 0 }, users: Users::default() };
            let asked = crate::decide::Asked { event, pid: 4242, token, parent: None, exe: "/usr/bin/kill".into(), target, tag: Some(tag()), decision: decision(&e, guard_reason(&e)), latency_us: 0 };
            let r = crate::decide::record("r1", 1, mode, asked);
            assert_eq!(r.validate(), Ok(()), "{verdict:?} in {mode:?}");
            assert_eq!(serde_json::from_str::<model::Record>(&serde_json::to_string(&r).unwrap()).unwrap(), r, "the model writes it and reads it back");
        }
        assert!(!GUARD_CHANGE.contains(['\u{2014}', '\u{2013}', '\'']) && !GUARD_CHANGE.contains("  "), "{GUARD_CHANGE}");
    }

    /// What the start says of R-008's two programs by their settings: each
    /// said apart, off loading none and the default, each setting in its own
    /// words, observe mode saying a refusal would be made; a group that failed
    /// is left to the log's own words.
    #[test]
    fn the_start_says_each_of_the_two_guard_programs_by_its_setting() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let none = [];
        for observe in [false, true] {
            for (files, signals) in [(Off, Off), (Told, Off), (Off, Refused), (Refused, Told), (Told, Refused)] {
                let lines = guard_started(files, signals, &none, observe);
                assert_eq!(lines.len(), 2, "{files:?} {signals:?}");
                let said = |l: &String, setting: Setting| match (setting, observe) {
                    (Off, _) => l.contains("is neither told nor refused") && l.contains("off, which is the default"),
                    (Told, _) => l.contains("is let through and told"),
                    (Refused, false) => l.contains("is refused by"),
                    (Refused, true) => l.contains("would be refused by") && l.contains("which in observe mode let it through and tell it"),
                };
                assert!(said(&lines[0], files) && lines[0].starts_with("R-008: a session's rename, removal and change of mode, owner or size of Guard's own files and folders "), "{}", lines[0]);
                assert!(said(&lines[1], signals) && lines[1].starts_with("R-008: a session's signal "), "{}", lines[1]);
                assert!(lines.iter().all(|l| !l.contains("a session's a ")), "{lines:?}");
                assert!(lines.iter().all(|l| l.starts_with("R-008: ") && !l.contains(['\u{2014}', '\u{2013}']) && !l.contains("  ")), "{lines:?}");
            }
        }
        // A group that was asked for and failed is not said to run.
        use super::super::load::Group;
        assert_eq!(guard_started(Refused, Refused, &[Group::Guard], false).len(), 1);
        assert!(guard_started(Refused, Refused, &[Group::Guard], false)[0].contains("signal"));
        assert!(guard_started(Refused, Refused, &[Group::GuardSignals], false)[0].contains("rename, removal"));
        assert!(guard_started(Refused, Refused, &[Group::Guard, Group::GuardSignals], false).is_empty());
    }

    /// R-022's records, told under R-022 with the policy's own reason for a
    /// move, as its other refusals are: the full line names what was done
    /// to which names, by whom, the plain line neither; the record is a
    /// rename's or a link's, each end by its name.
    #[test]
    fn a_scripts_rename_or_link_is_told_under_r022() {
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        assert_eq!(rule_name(super::super::progs::R_READS), Some("R-022"));
        let policy_reason = policy::reads::decide_move_on(policy::Platform::Linux, "/home/dev/work/app/.env", "/tmp/x", false, Some(&script)).reason;
        assert_eq!(READS_REASON, policy_reason, "the policy's own words");
        let mut moved = place(Kind::ReadsMove, 22, false, false, b".env", b"x\x1b");
        let (full, plain) = reads_lines(&moved, Some(&script), "/usr/bin/mv");
        assert!(full.starts_with("refused the renaming of .env to x\\u{1B} by pid 4242 (/usr/bin/mv), in a session started by "), "{full}");
        assert!(full.contains(&format!("under R-022: {READS_REASON}. {READS}")) && !full.chars().any(char::is_control), "{full}");
        assert_eq!(plain, format!("refused a script's renaming under R-022: {READS_REASON}. {READS}"));
        let (event, target) = reads_record(&moved);
        assert_eq!(event, EventKind::AuthRename);
        assert!(matches!(target, model::Target::Move { source, destination, folder: false, .. } if source == ".env" && destination == "x\u{1b}"));
        moved.target = Target::Place { dev: 0x19, ino: 31, over: false, folder: true, vacant: false, up: 0, source: b".cursor".to_vec(), destination: b"c2".to_vec() };
        moved.verdict = Verdict::WouldRefuse;
        let (full, plain) = reads_lines(&moved, Some(&script), "/usr/bin/mv");
        assert!(full.starts_with("would have refused the renaming of the folder .cursor to c2 by pid 4242") && full.ends_with("(observe: allowed)"), "{full}");
        assert!(plain.ends_with("(observe: allowed)") && !plain.contains("cursor"), "{plain}");
        assert!(matches!(reads_record(&moved).1, model::Target::Move { folder: true, .. }));
        let linked = place(Kind::ReadsLink, 22, true, false, b"f", b".envrc");
        let (full, plain) = reads_lines(&linked, None, "/usr/bin/ln");
        assert!(full.starts_with("refused the hard link of f at .envrc by pid 4242 (/usr/bin/ln), in a session Guard could not name, under R-022"), "{full}");
        assert!(plain.starts_with("refused a script's hard link under R-022"), "{plain}");
        assert_eq!(reads_record(&linked).0, EventKind::AuthLink);
    }

    /// What no session may move, told under its own rule with the reason the
    /// policy gives for one on macOS: the full line names both ends, the one
    /// refused by its path, the plain line neither; the record is a rename's
    /// or a link's; and each rule a move is refused under has its name.
    #[test]
    fn a_move_no_session_may_make_is_told_under_its_own_rule() {
        let at = |kind, rule, over, up, source: &[u8], destination: &[u8]| {
            let mut e = place(kind, rule, over, up == 0, source, destination);
            if let Target::Place { up: u, .. } = &mut e.target {
                *u = up;
            }
            e
        };
        let policy_says = policy::decide_move_on(policy::Platform::Linux, "/home/dev/.aws", "/tmp/x", true, Some(&tag()), &policy::Code::UNKNOWN, &[]);
        assert_eq!(policy_says.reason, policy::MOVED);
        let e = at(Kind::ReadsMove, 1, false, 0, b".aws", b"x\x1b");
        assert_eq!(decision(&e, policy::MOVED), policy_says);
        let (full, plain) = kept_lines(&e, b"/home/dev/.aws", Some(&tag()), "/usr/bin/mv");
        assert!(full.starts_with("refused the renaming of the folder /home/dev/.aws to x\\u{1B} by pid 4242 (/usr/bin/mv), in a session started by "), "{full}");
        assert!(full.ends_with(&format!(", under R-001: {}. {KEPT}", policy::MOVED)), "{full}");
        assert_eq!(plain, format!("refused a session's renaming of a credential, or of a folder that holds one, under R-001: {}. {KEPT}", policy::MOVED));
        let (event, target) = kept_record(&e, b"/home/dev/.aws");
        assert_eq!(event, EventKind::AuthRename);
        assert!(matches!(target, model::Target::Move { source, destination, folder: true, counted_destination: false, .. } if source == "/home/dev/.aws" && destination == "x\u{1b}"));
        for (e, path, ends) in [
            (at(Kind::ReadsMove, 3, true, 1, b"x", b".npmrc"), "/home/dev/.npmrc", "the renaming of x over /home/dev/.npmrc by"),
            (at(Kind::ReadsMove, 6, true, 0, b"x", b".config"), "/home/dev/.config", "the renaming of x over the folder /home/dev/.config by"),
            (at(Kind::ReadsLink, 2, false, 1, b"id_work", b"k"), "/home/dev/.ssh/id_work", "the hard link of /home/dev/.ssh/id_work at k by"),
            (at(Kind::ReadsLink, 9, true, 1, b"f", b".netrc"), "/home/dev/.netrc", "the hard link of f at /home/dev/.netrc by"),
        ] {
            let mut e = e;
            let (full, plain) = kept_lines(&e, path.as_bytes(), None, "/usr/bin/mv");
            assert!(full.starts_with(&format!("refused {ends} pid 4242")) && full.contains(UNNAMED) && !plain.contains("4242") && !plain.contains(path), "{full} {plain}");
            assert_eq!(plain.contains("hard link"), e.kind == Kind::ReadsLink);
            let (event, target) = kept_record(&e, path.as_bytes());
            assert_eq!(event == EventKind::AuthLink, e.kind == Kind::ReadsLink);
            let model::Target::Move { source, destination, .. } = target else { panic!("a move") };
            let over = matches!(e.target, Target::Place { over: true, .. });
            assert_eq!(if over { destination } else { source }, path);
            e.verdict = Verdict::WouldRefuse;
            let (full, plain) = kept_lines(&e, path.as_bytes(), None, "/usr/bin/mv");
            assert!(full.starts_with("would have refused the ") && full.ends_with("(observe: allowed)") && plain.ends_with("(observe: allowed)"), "{full}");
        }
        for rule in policy::held::RULES {
            assert_eq!(rule_name(rule[2..].parse().unwrap()), Some(rule));
        }
    }

    /// The rename git ends each sign-in with, in an agent's session, is a
    /// record alone; any other name, place, kind of move, rule or session is
    /// told as before.
    #[test]
    fn only_gits_own_renewal_of_its_store_is_offered_as_no_block() {
        let at = |kind, rule, over, folder, up, source: &[u8], destination: &[u8]| {
            let mut e = place(kind, rule, over, folder, source, destination);
            if let Target::Place { up: u, .. } = &mut e.target {
                *u = up;
            }
            e
        };
        let (lock, store) = (&b".git-credentials.lock"[..], &b".git-credentials"[..]);
        let git = at(Kind::ReadsMove, 4, true, false, 1, lock, store);
        assert!(git_renews(&git, Some(&tag())));
        assert!(git_renews(&Event { verdict: Verdict::WouldRefuse, ..git.clone() }, Some(&tag())));
        assert!(!git_renews(&git, Some(&AgentTag { kind: AgentKind::InstallScript, ..tag() })), "a script's");
        assert!(!git_renews(&git, None), "a session Guard cannot name");
        assert!(git_renews(&at(Kind::ReadsMove, 4, true, false, 1, b"credentials.lock", b"credentials"), Some(&tag())), "its store in ~/.config/git");
        for (what, e) in [
            ("another file over it", at(Kind::ReadsMove, 4, true, false, 1, b"mine", store)),
            ("a name that only ends so", at(Kind::ReadsMove, 4, true, false, 1, b"x.git-credentials.lock", store)),
            ("a longer name", at(Kind::ReadsMove, 4, true, false, 1, b".git-credentials.lock2", store)),
            ("itself moved away", at(Kind::ReadsMove, 4, false, false, 1, store, lock)),
            ("its lock file as what may not move", at(Kind::ReadsMove, 4, false, false, 1, lock, store)),
            ("a hard link", at(Kind::ReadsLink, 4, true, false, 1, lock, store)),
            ("a folder", at(Kind::ReadsMove, 4, true, true, 1, lock, store)),
            ("the kept folder itself", at(Kind::ReadsMove, 4, true, false, 0, lock, store)),
            ("a folder below", at(Kind::ReadsMove, 4, true, false, 2, lock, store)),
            ("GitHub's", at(Kind::ReadsMove, 4, true, false, 1, b"hosts.yml.lock", b"hosts.yml")),
            ("another credential's", at(Kind::ReadsMove, 3, true, false, 1, b".npmrc.lock", b".npmrc")),
            ("another rule", at(Kind::ReadsMove, 3, true, false, 1, lock, store)),
            ("the AWS CLI's", at(Kind::ReadsMove, 1, true, false, 1, b"credentials.lock", b"credentials")),
            ("one store's lock over the other", at(Kind::ReadsMove, 4, true, false, 1, lock, b"credentials")),
        ] {
            assert!(!git_renews(&e, Some(&tag())), "{what}");
        }
    }

    /// However many such renames a session's git makes, each other refusal of
    /// the rule is recorded as if there were none, and told; and they are no
    /// more than any one rule's are.
    #[test]
    fn gits_own_renewals_hold_back_no_other_refusal() {
        let (lock, store) = (&b".git-credentials.lock"[..], &b".git-credentials"[..]);
        let mut git = place(Kind::ReadsMove, 4, true, false, lock, store);
        if let Target::Place { up, .. } = &mut git.target {
            *up = 1;
        }
        let mine = place(Kind::ReadsMove, 4, true, false, b"mine", store);
        let of = |e: &Event| kept_budget(e, Some(&tag()));
        assert_ne!(of(&git), "R-004");
        assert_eq!((of(&mine), of(&place(Kind::ReadsMove, 1, false, true, b".aws", b"x")), kept_budget(&git, None)), ("R-004", "R-001", "R-004"));
        let (mut l, t) = (Limiter::default(), Instant::now());
        let written = |l: &mut Limiter, e: &Event, n: u32| (0..n).filter(|_| l.record("s1", of(e), t)).count() as u32;
        assert_eq!(written(&mut l, &git, 20), RECORDS_PER_MINUTE);
        assert_eq!(written(&mut l, &mine, 20), RECORDS_PER_MINUTE, "each other refusal under the rule");
        assert_eq!(written(&mut l, &git, 1), 0);
    }

    /// The worker tells such a record by a path of its own ahead of R-022's,
    /// charges the tripwire, and offers the block; the start has the map in
    /// place before the programs attach, and the tables' thread keeps it.
    #[test]
    fn the_worker_tells_such_a_move_and_the_start_keeps_its_map() {
        let run = include_str!("run.rs");
        let tell = run.split("pub fn tell(&mut self").nth(1).expect("the worker's tell");
        let own = tell.find("&& e.rule != progs::R_READS {\n            return self.tell_kept(").expect("its dispatch");
        assert!(own < tell.find("return self.tell_reads(").expect("R-022's"));
        let body = run.split("fn tell_kept(").nth(1).and_then(|s| s.split("fn tell_reads(").next()).expect("tell_kept");
        for want in ["super::kept::told_path(dev, ino, up, tell::kept_end(e))", "sessions.refused(t, rule, &exe, &path)", "trip(procs, tag.as_ref(), d.rule", "self.limiter.record(&session, tell::kept_budget(e, tag.as_ref()), now)", "log.session_line(full, plain)", "if !tell::git_renews(e, r.agent.as_ref()) || !r.tripwire.is_empty() {\n            to_feed(e.pid, self.started(e), &r, procs);\n        }\n        log.record(r)"] {
            assert!(body.contains(want), "{want}");
        }
        let (start, thread) = run.split_once(".name(\"outside-tables\".into())").expect("the tables' thread");
        let put = start.find("for e in kept_map.sync() {").expect("put in place at the start");
        assert!(put < start.find("prepared.attach(").expect("the attachment"));
        let every = thread.split_once("std::thread::sleep(TABLES_EVERY);").expect("its loop").1;
        assert!(every.contains("for e in kept_map.sync() {"));
        // A map not written whole is tried again, and the programs without
        // the test are asked for only once those with it are refused.
        assert!(include_str!("keep.rs").contains("if errors.is_empty() {\n                self.done = turn;"));
        let load = include_str!("load.rs");
        for want in ["kernel.kept = with.kept;", "kernel.noting = with.noting;", "let (each, not_lsm, no_kept) = super::try_each(wanted, lsm, not_tried, hold, |p, form, with| this.one(p, form, with, &fds));", "not_lsm, no_kept })"] {
            assert_eq!(load.matches(want).count(), 1, "{want}");
        }
        let daemon = include_str!("../daemon.rs");
        let scan = daemon.split("\nfn scan_homes(").nth(1).and_then(|s| s.split("\n}\n").next()).expect("the walk");
        assert!(scan.contains("crate::outside::kept::note_walk(home, &found);"));
        assert!(scan.find("crate::outside::kept::homes(homes);").unwrap() < scan.find("crate::outside::kept::known(").unwrap());
        assert!(daemon.contains("report::kept_status(&mut status, r.no_kept.is_none());"));
        assert!(daemon.contains("None => log.info(crate::outside::kept::started(config.mode == Mode::Observe)),"));
        assert!(daemon.contains("take_lines().into_iter().chain(crate::outside::kept::take_lines()) {\n                        log.warning(line);"));
    }

    /// R-029's record, told under R-029 with the policy's own words: the full
    /// line names which entry of which process a session read, and by whom,
    /// each made visible; the plain line names neither; the record is an
    /// open of that entry's path, one the model writes and reads back as it
    /// is.
    #[test]
    fn a_read_of_another_processs_environment_is_told_under_r029() {
        use policy::environ::Entry;
        assert_eq!(rule_name(R_PROC), Some("R-029"));
        let mut e = Event { place: None, kind: Kind::Proc, rule: 29, verdict: Verdict::Refused, pid: 4242, tid: 4243, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target: Target::Proc { pid: 900, tid: 900, start: 7, entry: Entry::Environ } };
        assert_eq!(target_text(&e), "/proc/900/environ");
        let d = decision(&e, PROC_REASON);
        assert_eq!((d.would, d.rule, d.reason), (Would::Deny, Some("R-029"), policy::environ::REASON));
        let (full, plain) = proc_lines(&e, "/usr/bin/sle\x1bep", Some(&tag()), "/usr/bin/cat");
        assert_eq!(
            full,
            format!("refused the read of the environment of pid 900 (/usr/bin/sle\\u{{1B}}ep), outside the session, by pid 4242 (/usr/bin/cat), in a session started by Claude Code (claude_code.200.5), under R-029: {PROC_REASON}. {PROC_ADVICE}")
        );
        assert_eq!(plain, format!("refused a session's read of another process's environment under R-029: {PROC_REASON}. {PROC_ADVICE}"));
        let (event, target) = proc_record(&e);
        assert_eq!((event, &target), (EventKind::AuthOpen, &model::Target::File { path: "/proc/900/environ".into(), alias_of: None }));
        let token = ProcessToken { key: ProcessKey { pid: 4242, generation: 0 }, users: Users::default() };
        let asked = crate::decide::Asked { event, pid: 4242, token, parent: None, exe: "/usr/bin/cat".into(), target, tag: Some(tag()), decision: d, latency_us: 0 };
        let r = crate::decide::record("r1", 1, model::Mode::Enforce, asked);
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(serde_json::from_str::<model::Record>(&serde_json::to_string(&r).unwrap()).unwrap(), r, "the model writes it and reads it back");
        e.target = Target::Proc { pid: 901, tid: 901, start: 7, entry: Entry::Auxv };
        e.verdict = Verdict::WouldRefuse;
        let (full, plain) = proc_lines(&e, "(ended)", None, "/usr/bin/cat");
        assert!(full.starts_with("would have refused the read of the auxiliary vector of pid 901 ((ended)), outside the session, by pid 4242 (/usr/bin/cat), in a session Guard could not name, under R-029: "), "{full}");
        assert!(full.ends_with("(observe: allowed)") && !full.chars().any(char::is_control), "{full}");
        assert!(plain.starts_with("would have refused a session's read of another process's auxiliary vector under R-029") && plain.ends_with("(observe: allowed)"), "{plain}");
        assert_eq!(proc_record(&e).1, model::Target::File { path: "/proc/901/auxv".into(), alias_of: None });
        // A thread's own entry, by its thread.
        e.target = Target::Proc { pid: 900, tid: 902, start: 7, entry: Entry::Environ };
        assert_eq!(target_text(&e), "/proc/900/task/902/environ");
        assert_eq!(proc_record(&e).1, model::Target::File { path: "/proc/900/task/902/environ".into(), alias_of: None });
    }

    /// R-033's record is told under its rule in the route's own words: the
    /// attach and the dumping signal, refused, told, or in observe mode a
    /// would-be refusal, each line plain beside the journal's full one, the
    /// decision log's record the model writes and reads back, the process
    /// reached named in it.
    #[test]
    fn a_session_reaching_another_process_is_told_under_r033() {
        use policy::reach::Route;
        assert_eq!(rule_name(R_REACH), Some("R-033"));
        let mut e = Event { place: None, kind: Kind::Reach, rule: 33, verdict: Verdict::Refused, pid: 4242, tid: 4243, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target: Target::Reach { pid: 900, start: 7, route: Route::Attach, signal: 0 } };
        assert_eq!(target_text(&e), "pid 900, attach");
        assert_eq!(reach_reason(&e), Route::Attach.reason());
        let d = decision(&e, reach_reason(&e));
        assert_eq!((d.would, d.rule, d.reason), (Would::Deny, Some("R-033"), Route::Attach.reason()));
        let (full, plain) = reach_lines(&e, "/usr/bin/sle\x1bep", Some(&tag()), "/usr/bin/cat");
        assert_eq!(
            full,
            format!(
                "refused the attach to pid 900 (/usr/bin/sle\\u{{1B}}ep), outside the session, by pid 4242 (/usr/bin/cat), in a session started by Claude Code (claude_code.200.5), under R-033: {}. {}",
                Route::Attach.reason(),
                policy::reach::TOLD
            )
        );
        assert_eq!(plain, format!("refused a session's attach to another process under R-033: {}. {}", Route::Attach.reason(), policy::reach::TOLD));
        assert!(!plain.contains("900") && !plain.contains("/usr/bin"), "the plain line names neither process: {plain}");
        // The decision log's record, of the process reached.
        let process = model::ProcessInfo { pid: 900, token: crate::procs::token(900, 0), path: "/usr/bin/sleep".into(), signing_id: None, team_id: None, code: None };
        let (event, target) = reach_record(&e, process.clone());
        assert_eq!((event, &target), (EventKind::AuthGetTask, &model::Target::Signal { process: process.clone(), signal: 0 }));
        let token = ProcessToken { key: ProcessKey { pid: 4242, generation: 0 }, users: Users::default() };
        let asked = crate::decide::Asked { event, pid: 4242, token, parent: None, exe: "/usr/bin/cat".into(), target, tag: Some(tag()), decision: d, latency_us: 0 };
        let mut r = crate::decide::record("r1", 1, model::Mode::Enforce, asked);
        r.args = vec![Route::Attach.name().to_owned()];
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(serde_json::from_str::<model::Record>(&serde_json::to_string(&r).unwrap()).unwrap(), r, "the model writes it and reads it back");
        // A dumping signal, in observe mode a would-be refusal, told.
        e.target = Target::Reach { pid: 901, start: 7, route: Route::DumpSignal, signal: 11 };
        e.verdict = Verdict::WouldRefuse;
        assert_eq!(target_text(&e), "pid 901, signal 11");
        let (full, plain) = reach_lines(&e, "(ended)", None, "/usr/bin/cat");
        assert!(full.starts_with("would have refused the signal 11 to pid 901 ((ended)), outside the session, by pid 4242 (/usr/bin/cat), in a session Guard could not name, under R-033: "), "{full}");
        assert!(full.ends_with("(observe: allowed)") && !full.chars().any(char::is_control), "{full}");
        assert!(plain.starts_with("would have refused a session's dumping signal to another process under R-033") && plain.ends_with("(observe: allowed)"), "{plain}");
        e.verdict = Verdict::Told;
        let (full, plain) = reach_lines(&e, "/usr/bin/java", Some(&tag()), "/usr/bin/kill");
        assert!(full.starts_with("told of the signal 11 to pid 901 (/usr/bin/java)") && full.ends_with("(told: allowed)"), "{full}");
        assert!(plain.starts_with("told of a session's dumping signal to another process") && plain.ends_with("(told: allowed)"), "{plain}");
        let process = model::ProcessInfo { pid: 901, token: crate::procs::token(901, 0), path: "/usr/bin/java".into(), signing_id: None, team_id: None, code: None };
        assert_eq!(reach_record(&e, process.clone()), (EventKind::AuthSignal, model::Target::Signal { process, signal: 11 }));
        assert_eq!(decision(&e, reach_reason(&e)).would, Would::Log, "told is not a refusal");
        // A told signal's and a would-be refusal's decision log records are
        // whole, in the modes they are made in.
        for (verdict, mode) in [(Verdict::Told, model::Mode::Enforce), (Verdict::Told, model::Mode::Observe), (Verdict::WouldRefuse, model::Mode::Observe)] {
            e.verdict = verdict;
            let process = model::ProcessInfo { pid: 901, token: crate::procs::token(901, 0), path: "/usr/bin/java".into(), signing_id: None, team_id: None, code: None };
            let (event, target) = reach_record(&e, process);
            let token = ProcessToken { key: ProcessKey { pid: 4242, generation: 0 }, users: Users::default() };
            let asked = crate::decide::Asked { event, pid: 4242, token, parent: None, exe: "/usr/bin/kill".into(), target, tag: Some(tag()), decision: decision(&e, reach_reason(&e)), latency_us: 0 };
            let mut r = crate::decide::record("r1", 1, mode, asked);
            r.args = vec![Route::DumpSignal.name().to_owned()];
            assert_eq!(r.validate(), Ok(()), "{verdict:?} in {mode:?}");
        }
        e.verdict = Verdict::Told;
        for line in [full, plain] {
            assert!(!line.contains(['\u{2014}', '\u{2013}']) && !line.contains("  "), "{line}");
        }
    }

    /// R-102's record is told under its rule in the node's own words: the
    /// node by its numbers, whether a raw one was opened for writing, refused,
    /// told, or in observe mode a would-be refusal, each line plain beside the
    /// journal's full one, the decision log's record the model writes and reads
    /// back.
    #[test]
    fn a_session_opening_a_device_is_told_under_r102() {
        let node = |verdict, rdev, raw, write| Event { place: None, kind: Kind::Device, rule: R_DEVICE, verdict, pid: 4242, tid: 4243, level: 1, peer: 0, cgid: 0x51, cookie: 0, program: None, window: false, start: 0, target: Target::Device { rdev, raw, write } };
        assert_eq!((rule_name(R_DEVICE), R_DEVICE), (Some("R-102"), 102));
        assert_eq!(rule_name(R_DEVICE), Some(policy::devices::RULE));
        let write = node(Verdict::Refused, 8 << 20, true, true);
        assert_eq!(target_text(&write), "device 8:0");
        assert_eq!(device_reason(&write), policy::devices::reason(policy::devices::Class::Raw, true, true));
        let d = decision(&write, device_reason(&write));
        assert_eq!((d.would, d.rule), (Would::Deny, Some("R-102")));
        let (full, plain) = device_lines(&write, Some(&tag()), "/usr/bin/d\x1bd");
        assert_eq!(
            full,
            format!(
                "refused the open for writing of device 8:0 by pid 4242 (/usr/bin/d\\u{{1B}}d), in a session started by Claude Code (claude_code.200.5), under R-102: {}. {}",
                policy::devices::reason(policy::devices::Class::Raw, true, true),
                policy::devices::TOLD
            )
        );
        assert_eq!(plain, format!("refused a session's open of a raw device under R-102: {}. {}", policy::devices::reason(policy::devices::Class::Raw, true, true), policy::devices::TOLD));
        assert!(!plain.contains("device 8:0") && !plain.contains("pid"), "the plain line names neither node nor process: {plain}");
        let (event, target) = device_record(&write);
        assert_eq!((event, &target), (EventKind::AuthOpen, &model::Target::File { path: "device 8:0".into(), alias_of: None }));
        let token = ProcessToken { key: ProcessKey { pid: 4242, generation: 0 }, users: Users::default() };
        let asked = crate::decide::Asked { event, pid: 4242, token, parent: None, exe: "/usr/bin/dd".into(), target, tag: Some(tag()), decision: d, latency_us: 0 };
        let mut r = crate::decide::record("r1", 1, model::Mode::Enforce, asked);
        r.args = vec!["raw".into(), "write".into()];
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(serde_json::from_str::<model::Record>(&serde_json::to_string(&r).unwrap()).unwrap(), r, "the model writes it and reads it back");
        // A capture node told, a raw read told, a would-be refusal in observe mode.
        let camera = node(Verdict::Told, 81 << 20, false, false);
        assert_eq!(target_text(&camera), "device 81:0");
        let (full, plain) = device_lines(&camera, Some(&tag()), "/usr/bin/cheese");
        assert!(full.starts_with("told of the open of device 81:0 by pid 4242 (/usr/bin/cheese)") && full.ends_with(&format!("{} (told: allowed)", DEVICE_CAPTURE_ADVICE)), "{full}");
        assert!(plain.starts_with("told of a session's open of a capture device under R-102") && plain.ends_with("(told: allowed)"), "{plain}");
        assert_eq!(decision(&camera, device_reason(&camera)).would, Would::Log, "told is not a refusal");
        let read = node(Verdict::Told, 8 << 20, true, false);
        assert!(device_lines(&read, None, "/usr/bin/dd").0.starts_with("told of the open for reading of device 8:0 by pid 4242 (/usr/bin/dd), in a session Guard could not name"));
        assert_eq!(device_reason(&read), policy::devices::reason(policy::devices::Class::Raw, false, false));
        let observed = node(Verdict::WouldRefuse, 1 << 20 | 1, true, true);
        let (full, plain) = device_lines(&observed, Some(&tag()), "/usr/bin/dd");
        assert!(full.starts_with("would have refused the open for writing of device 1:1") && full.ends_with("(observe: allowed)"), "{full}");
        assert!(plain.starts_with("would have refused a session's open of a raw device under R-102") && plain.ends_with("(observe: allowed)"), "{plain}");
        assert_eq!(decision(&observed, device_reason(&observed)).would, Would::Deny);
        for line in [full, plain] {
            assert!(!line.contains(['\u{2014}', '\u{2013}']) && !line.contains("  ") && !line.chars().any(char::is_control), "{line}");
        }
    }

    /// R-102's record is told by its own path in the worker, ahead of the
    /// generic one, which would write it as a socket's: held by its source,
    /// as R-033's is.
    #[test]
    fn the_worker_tells_a_device_record_by_its_own_path_ahead_of_the_generic_one() {
        let source = include_str!("run.rs");
        let tell = source.split("pub fn tell(&mut self").nth(1).expect("the worker's tell");
        let dispatch = tell.find("record::Target::Device { .. } = e.target").expect("R-102's dispatch");
        let generic = tell.find("let (token, tag, exe) = self.caller(e, procs, cgroup);").expect("the generic path");
        assert!(dispatch < generic && tell[dispatch..generic].contains("self.tell_device("), "the dispatch comes first and tells it");
        let device = source.split("fn tell_device(").nth(1).expect("its telling");
        let device = &device[..device.find("    /// Tell R-014's record").expect("its end")];
        assert!(device.contains("tell::device_lines(") && device.contains("tell::device_record(") && device.contains("r.args = args;"), "{device}");
    }

    /// R-014's change that passed the limit is a block, whichever call made
    /// it, so that the developer and the agent are told of a removal as of an
    /// open: by the event and file the Mac's block has, and as let through in
    /// observe mode. What was refused after it, or could not be counted, says so.
    #[test]
    fn a_counted_change_past_the_limit_is_a_block_by_what_it_did() {
        use control::protocol::Outcome;
        let users = crate::feed::Users { auid: 501, euid: 501 };
        let block = |e: &Event, mode| {
            let (event, target) = bulk_record(e);
            let token = crate::procs::token(e.pid, 7);
            let asked = crate::decide::Asked { event, pid: e.pid, token, parent: None, exe: "/usr/bin/rm".into(), target, tag: Some(tag()), decision: decision(e, bulk_reason(e)), latency_us: 0 };
            let r = crate::decide::record("run", 1, mode, asked);
            let b = crate::feed::block_shaped(&r, users, None, 1, false).expect("a block");
            assert_eq!((b.rule.as_str(), b.what.as_str(), b.kind), ("R-014", policy::bulk::BULK.what, tag().kind));
            (b.outcome, b.event, b.file, b.detail)
        };
        let refused = |event: &str, file: &str, detail: Option<&str>| (Outcome::Denied, event.to_owned(), file.to_owned(), detail.map(str::to_owned));
        for (kind, over, to, want) in [
            (Kind::BulkUnlink, false, "", refused("delete", "f50", None)),
            (Kind::BulkTrunc, false, "", refused("truncate", "f50", None)),
            (Kind::BulkRename, false, "x", refused("rename", "f50", Some("rename to x"))),
            (Kind::BulkRename, true, "x", refused("rename", "x", None)),
            (Kind::BulkLink, false, "x", refused("link", "f50", Some("link to x"))),
        ] {
            let e = bulk(kind, Verdict::Refused, over, false, true, false, b"f50", to.as_bytes());
            assert_eq!(block(&e, Mode::Enforce), want);
        }
        let seen = bulk(Kind::BulkUnlink, Verdict::WouldRefuse, false, false, true, false, b"f50", b"");
        assert_eq!(block(&seen, Mode::Observe).0, Outcome::WouldDeny);
        let cooling = bulk(Kind::BulkRename, Verdict::Refused, false, false, false, false, b"f51", b"x");
        assert_eq!(block(&cooling, Mode::Enforce), refused("rename", "f51", Some(policy::bulk::COOLING)));
        let full = bulk(Kind::BulkRename, Verdict::Refused, false, true, false, true, b"docs", b"x");
        assert_eq!(block(&full, Mode::Enforce), refused("rename", "docs", Some(policy::bulk::UNCOUNTED)));
    }

    /// It is offered once for a trip: the changes refused after it, and one
    /// that could not be counted, are recorded alone, whichever call made them.
    #[test]
    fn a_trip_is_offered_once_and_every_refusal_recorded() {
        for kind in [Kind::BulkUnlink, Kind::BulkTrunc, Kind::BulkRename, Kind::BulkLink] {
            let (feed, log) = (std::cell::RefCell::new(Vec::new()), std::cell::RefCell::new(Vec::new()));
            let trip = bulk(kind, Verdict::Refused, false, false, true, false, b"f50", b"x");
            let after = (51..60).map(|n| bulk(kind, Verdict::Refused, false, false, false, n == 59, format!("f{n}").as_bytes(), b"x"));
            for (seq, e) in std::iter::once(trip).chain(after).enumerate() {
                let (event, target) = bulk_record(&e);
                let asked = crate::decide::Asked { event, pid: e.pid, token: crate::procs::token(e.pid, 7), parent: None, exe: "/usr/bin/rm".into(), target, tag: Some(tag()), decision: decision(&e, bulk_reason(&e)), latency_us: 0 };
                let r = crate::decide::record("run", seq as u64, Mode::Enforce, asked);
                give_bulk(&e, r, |r| feed.borrow_mut().push(r.seq), |r| log.borrow_mut().push(r.seq));
            }
            assert_eq!((feed.into_inner(), log.into_inner()), (vec![0], (0..10).collect()));
        }
    }

    /// And the worker, built for Linux alone, gives it so.
    #[test]
    fn the_worker_offers_the_change_that_passed_the_limit_to_the_feed() {
        let source = include_str!("run.rs");
        let own = source.split("fn tell_bulk(").nth(1).and_then(|s| s.split("fn tell_ask(").next()).expect("tell_bulk");
        assert_eq!(own.matches("to_feed(").count(), 1);
        assert!(own.contains("tell::give_bulk(e, r, |r| to_feed(e.pid, self.started(e), r, procs), |r| log.record(r));"), "{own}");
        assert_eq!(own.matches("log.record(").count(), 1);
    }

    /// R-033's record is told by its own path in the worker, ahead of the
    /// generic one, which would write it as a socket's. The worker is built
    /// for Linux alone and needs a live process table and log to run, so its
    /// dispatch is held by its source, as the Mac's subscriptions are.
    #[test]
    fn the_worker_tells_a_reach_record_by_its_own_path_ahead_of_the_generic_one() {
        let source = include_str!("run.rs");
        let tell = source.split("pub fn tell(&mut self").nth(1).expect("the worker's tell");
        let dispatch = tell.find("record::Target::Reach { pid, start, .. } = e.target").expect("R-033's dispatch");
        let generic = tell.find("let (token, tag, exe) = self.caller(e, procs, cgroup);").expect("the generic path");
        assert!(dispatch < generic && tell[dispatch..generic].contains("self.tell_reach("), "the dispatch comes first and tells it");
        // And its own path writes it by its route, as a check or a signal of
        // the process reached, and counts a told one as no refusal.
        let own = source.split("fn tell_reach(").nth(1).and_then(|s| s.split("fn tell_bulk(").next()).expect("tell_reach");
        for want in ["tell::reach_reason(e)", "tell::reach_record(e, reached)", "tell::reach_lines(e, &read", "e.verdict != Verdict::Told", "r.args = vec![route.name().to_owned()]"] {
            assert!(own.contains(want), "{want}");
        }
    }

    /// The start warns where more hierarchies are mounted than the walk of a
    /// css_set's links reads, and the daemon says both counts of those not
    /// found in the log, once a minute at most, as it says the others.
    #[test]
    fn a_cgroup_not_found_is_warned_of_at_the_start_and_counted_in_the_log() {
        let text = |n: usize| (0..n).map(|i| format!("{i}:name=h{i}:/\n")).collect::<String>();
        let read = crate::outside::progs::LINKS;
        assert_eq!((hierarchies_started(""), hierarchies_started(&text(read))), (None, None));
        let warned = hierarchies_started(&text(read + 1)).expect("one more than is read");
        assert!(warned.contains("33, and they read 32") && !warned.contains("  "), "{warned}");
        assert!([CALLER_UNFOUND, TARGET_UNFOUND].iter().all(|l| !l.contains("  ") && !l.contains(['\u{2014}', '\u{2013}'])));
        let run = include_str!("run.rs");
        for want in [
            "if let Some(line) = tell::hierarchies_started(&cgroup).filter(|_| lockless_on) {\n        log.warning(line);",
            "[(progs::CALLER_UNFOUND, tell::CALLER_UNFOUND), (progs::TARGET_UNFOUND, tell::TARGET_UNFOUND)]",
            "if now > *said_of && minute(*when) {\n                            log.warning(format!(\"{line}: {now} since Guard's programs were first loaded\"));\n                            (*said_of, *when) = (now, Some(std::time::Instant::now()));",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
    }

    /// The start says each of R-033's two programs by its setting, never a
    /// refusal in observe mode, and each program's off as the default, in
    /// plain words.
    #[test]
    fn the_start_says_r033s_programs_by_their_settings() {
        use policy::footholds::Setting::{Off, Refused, Told};
        for observe in [false, true] {
            let off = signals_started(Off, observe);
            assert!(off.contains("Guard's signal program (sigdump) is off, which is the default"), "{off}");
            assert!(off.contains("neither told nor refused") && !off.contains("--signals off was given"), "{off}");
            assert!(signals_started(Told, observe).contains("let through and told") && signals_started(Told, observe).contains("SIGTERM and SIGKILL"));
            assert!(attach_started(Off, observe).contains("Yama's to refuse alone") && attach_started(Off, observe).contains("is off, which is the default"));
            assert!(attach_started(Told, observe).contains("let through and told"));
            // Told is judged for every kind of session; each says the routes
            // it leaves.
            for told in [signals_started(Told, observe), attach_started(Told, observe)] {
                assert!(told.contains("for every kind of session, the remote, content and exposed kinds' included"), "{told}");
            }
            for started in [signals_started(Told, observe), signals_started(Refused, observe)] {
                assert!(started.contains("a session can still have a process outside it dump with no signal this program sees") && started.contains("F_SETOWN with F_SETSIG") && started.contains("CPU or file-size limit"), "{started}");
            }
            for started in [attach_started(Off, observe), attach_started(Told, observe), attach_started(Refused, observe)] {
                assert!(started.contains("/proc/PID/syscall, /proc/PID/stack or /proc/PID/personality") && started.contains("perf_event_open with sigtrap"), "{started}");
            }
        }
        assert!(signals_started(Refused, false).contains("is refused by Guard's BPF program (sigdump)"));
        assert!(signals_started(Refused, true).contains("would be refused") && !signals_started(Refused, true).contains("is refused"));
        assert!(attach_started(Refused, false).contains("is refused by Guard's BPF program (attach)"));
        assert!(attach_started(Refused, true).contains("would be refused") && !attach_started(Refused, true).contains("is refused"));
        for setting in [Off, Told, Refused] {
            for observe in [false, true] {
                for line in [signals_started(setting, observe), attach_started(setting, observe)] {
                    assert!(line.is_ascii() && !line.contains("  ") && line.starts_with("R-033: "), "{line}");
                }
            }
        }
    }

    /// Which setting says which program at the start, the signal program's
    /// line first and the attach program's second, each unless its group
    /// failed: the daemon's start only logs these lines, so a swap of the two
    /// settings is held here, over different settings for each.
    #[test]
    fn the_start_says_each_program_by_its_own_setting() {
        use super::super::load::Group;
        use policy::footholds::Setting::{Off, Refused, Told};
        for observe in [false, true] {
            for (signals, attach) in [(Told, Refused), (Refused, Told), (Off, Told), (Told, Off), (Off, Off), (Refused, Off)] {
                let lines = reach_started(signals, attach, &[], observe);
                assert_eq!(lines, [signals_started(signals, observe), attach_started(attach, observe)], "{signals:?} {attach:?}");
                assert!(lines[0].contains("(sigdump)") && lines[1].contains("(attach)"), "{lines:?}");
            }
            let (signals, attach) = (Told, Refused);
            assert_eq!(reach_started(signals, attach, &[Group::Signals], observe), [attach_started(attach, observe)], "the signal program's failed");
            assert_eq!(reach_started(signals, attach, &[Group::Attach], observe), [signals_started(signals, observe)], "the attach program's failed");
            assert!(reach_started(signals, attach, &[Group::Signals, Group::Attach], observe).is_empty());
            assert_eq!(reach_started(signals, attach, &[Group::Places], observe).len(), 2, "another group's failure is no concern of these lines");
        }
        let told_signals = reach_started(Told, Refused, &[], false);
        assert!(told_signals[0].contains("let through and told") && told_signals[1].contains("is refused by Guard's BPF program (attach)"), "{told_signals:?}");
        let swapped = reach_started(Refused, Told, &[], false);
        assert!(swapped[0].contains("is refused by Guard's BPF program (sigdump)") && swapped[1].contains("let through and told by Guard's BPF program (attach)"), "{swapped:?}");
    }

    /// A record whose session the worker cannot name, its caller ended and
    /// neither its cgroup nor lineage placing it, is told as in a session
    /// Guard could not name, not as in one that has ended, which may run on;
    /// for every kind of record alike.
    #[test]
    fn a_session_the_worker_cannot_name_is_said_so() {
        use policy::environ::Entry;
        let unnamed = "in a session Guard could not name,";
        let e = event(16, Verdict::Refused, Target::Unix(b"/tmp/tmux-1000/default".to_vec()));
        let p = place(Kind::Unlink, R_SSH_AGENT, false, false, b"S.gpg-agent.ssh", b"");
        let r = place(Kind::ReadsMove, 22, false, false, b".env", b"x");
        let mut pr = event(29, Verdict::Refused, Target::Proc { pid: 900, tid: 900, start: 7, entry: Entry::Environ });
        pr.kind = Kind::Proc;
        for full in [
            lines(&e, MULTIPLEXER_REASON, None, "/usr/bin/tmux").0,
            place_lines(&p, b"/run/user/1000/gnupg/S.gpg-agent.ssh", "why", None, "/usr/bin/rm").0,
            reads_lines(&r, None, "/usr/bin/mv").0,
            proc_lines(&pr, "/usr/bin/sleep", None, "/usr/bin/cat").0,
        ] {
            assert!(full.contains(unnamed) && !full.contains("has ended"), "{full}");
        }
    }

    /// The start's line for R-029: refused in part, with what is left, the
    /// words `outside-check.sh` looks for first; in observe mode would be
    /// refused, never said refused.
    #[test]
    fn the_start_says_r029_in_part_and_would_be_in_observe_mode() {
        let on = proc_started(false);
        assert!(on.starts_with("a session's reads of the environment and auxiliary vector of a process outside it through /proc refused by Guard's BPF program (procopen), in part:"), "{on}");
        for left in ["command lines", "own environment", "Yama", "core dump", "not yet moved", "(R-029)"] {
            assert!(on.contains(left), "{left}: {on}");
        }
        let observed = proc_started(true);
        assert!(observed.contains("would be refused") && !observed.contains("through /proc refused") && observed.contains("(R-029)"), "{observed}");
        for line in [on, observed] {
            assert!(line.is_ascii() && !line.contains("  "), "{line}");
        }
    }

    /// Records, refused and told alike, are at most six a minute for each
    /// session and rule, and sixty a minute in all, so that no session's
    /// loop can fill the journal or turn the decision log over; the rest
    /// are counted, and once the minute is over one summary line says how
    /// many were held back, by session and rule.
    #[test]
    fn records_are_limited_by_session_and_rule_and_in_all_with_a_summary() {
        let mut l = Limiter::default();
        let t = Instant::now();
        let written = (0..10).filter(|_| l.record("s1", "R-017", t)).count();
        assert_eq!(written, RECORDS_PER_MINUTE as usize);
        assert!(l.record("s1", "R-028", t), "another rule");
        assert!(l.record("s2", "R-017", t), "another session");
        assert_eq!(l.held_records, 4);
        assert_eq!(l.summary(t + Duration::from_secs(30)), None, "not before the minute is over");
        let (full, plain) = l.summary(t + TOLD_EVERY + Duration::from_secs(1)).expect("a summary");
        assert!(full.contains("4 records") && full.contains("s1 under R-017: 4"), "{full}");
        assert!(plain.contains("4 records") && !plain.contains("s1"), "{plain}");
        assert_eq!(l.summary(t + TOLD_EVERY + Duration::from_secs(2)), None, "said once");
        let later = t + TOLD_EVERY + Duration::from_secs(2);
        assert!(l.record("s1", "R-017", later), "a new minute");
        // In all: sixty a minute, however many sessions.
        let mut l = Limiter::default();
        let all = (0..200).filter(|i| l.record(&format!("s{i}"), "R-017", t)).count();
        assert_eq!(all, ALL_PER_MINUTE as usize);
        assert_eq!(l.held_records, 140);
    }

    /// A trip's record is written whatever the limit, so the limit is asked
    /// only where nothing tripped: asked first, it would count as left out a
    /// record that is written.
    #[test]
    fn a_record_a_trip_writes_is_never_counted_as_left_out() {
        let run = include_str!("run.rs");
        let asked: Vec<&str> = run.lines().filter(|l| l.contains("self.limiter.record(")).map(str::trim_start).collect();
        assert_eq!(asked.len(), 11);
        for l in asked {
            assert!(l.starts_with("if tripped.is_empty() && !self.limiter.record(") || l.starts_with("if !tripped && trips.is_empty() && !self.limiter.record("), "{l}");
        }
    }

    /// R-014's records spend sixty a minute of their own, so that sessions
    /// cooling down, refused as fast as they change files, hold back no
    /// other rule's record or told line.
    #[test]
    fn r014s_records_hold_back_no_other_rules() {
        let mut l = Limiter::default();
        let t = Instant::now();
        let bulk = (0..200).filter(|i| l.record(&format!("s{i}"), "R-014", t)).count();
        assert_eq!(bulk, ALL_PER_MINUTE as usize, "R-014's own sixty");
        assert!(l.record("other", "R-017", t), "another rule's record still written");
        let others = (0..200).filter(|i| l.record(&format!("o{i}"), "R-016", t)).count();
        assert_eq!(others, ALL_PER_MINUTE as usize - 1, "the rest of the shared sixty");
    }

    /// In the daemon's own order: the worker tells a batch's records, each
    /// through `record`, and only then asks for the summary. The first
    /// record after the minute starts a new one, and the minute it ends
    /// must still be summed, or the line never comes: outside-check's flood
    /// would then find no "held back".
    #[test]
    fn the_minute_a_new_record_ends_is_still_summed() {
        let mut l = Limiter::default();
        let t = Instant::now();
        let written = (0..10).filter(|_| l.record("s1", "R-017", t)).count();
        assert_eq!((written, l.held_records), (RECORDS_PER_MINUTE as usize, 4));
        let next = t + TOLD_EVERY + Duration::from_secs(11);
        assert!(l.record("s9", "R-017", next), "the next minute's first record is written");
        let (full, plain) = l.summary(next).expect("the minute it ended, summed");
        assert!(full.contains("4 records") && full.contains("s1 under R-017: 4") && !full.contains("s9"), "{full}");
        assert!(plain.contains("4 records"), "{plain}");
        assert_eq!(l.summary(next + Duration::from_secs(1)), None, "said once");
        // Held back in the new minute too: summed once it is over.
        let held_next = (0..10).filter(|_| !l.record("s9", "R-017", next)).count();
        assert_eq!(held_next, 10 - (RECORDS_PER_MINUTE as usize - 1));
        let after = next + TOLD_EVERY + Duration::from_secs(1);
        assert!(l.record("s1", "R-017", after));
        let (full, _) = l.summary(after).expect("the second minute, summed");
        assert!(full.contains(&format!("s9 under R-017: {held_next}")) && !full.contains("s1 under"), "{full}");
    }

    #[test]
    fn told_lines_are_one_a_minute_for_each_session_and_listener() {
        let mut l = Limiter::default();
        let t = Instant::now();
        assert!(l.allow("s1", "/run/user/1000/bus", t));
        assert!(!l.allow("s1", "/run/user/1000/bus", t + Duration::from_secs(10)));
        assert!(l.allow("s2", "/run/user/1000/bus", t + Duration::from_secs(10)), "another session");
        assert!(l.allow("s1", "/var/run/docker.sock", t + Duration::from_secs(10)), "another listener");
        assert!(l.allow("s1", "/run/user/1000/bus", t + TOLD_EVERY + Duration::from_secs(1)), "a minute later");
        assert_eq!(l.held, 1);
    }

    /// A refusal by a process that has ended is told under its cgroup's
    /// session first, then its own ended record, then its number while no
    /// other process has it, and never another's.
    #[test]
    fn an_ended_callers_refusal_is_told_under_its_own_session() {
        use model::{AgentKind, ProcessKey, ProcessToken, Users};
        let tag = |pid: u32| AgentTag { kind: AgentKind::InstallScript, session: format!("{pid}.1"), root_token: ProcessToken { key: ProcessKey { pid, generation: 1 }, users: Users::default() }, outer: None };
        let none = || None;
        assert_eq!(ended_caller(Some(tag(1)), Some(None), true, || Some(tag(3))), Some(tag(1)), "the cgroup's");
        assert_eq!(ended_caller(None, Some(Some(tag(2))), true, || Some(tag(3))), Some(tag(2)), "its ended record's");
        assert_eq!(ended_caller(None, Some(None), false, || Some(tag(3))), None, "ended in no session");
        assert_eq!(ended_caller(None, None, false, || Some(tag(3))), Some(tag(3)), "by number, its exit not read yet");
        assert_eq!(ended_caller(None, None, true, || Some(tag(3))), None, "the number another's");
        assert_eq!(ended_caller(None, None, false, none), None);
    }
    /// An R-046 record, as the programs write one for a run by descriptor.
    fn evade_event(verdict: Verdict, text: &[u8]) -> Event {
        Event {
            place: None,
            kind: Kind::Evade,
            rule: R_EVADE,
            verdict,
            pid: 4242,
            tid: 4243,
            level: 1,
            peer: 0,
            cgid: 0x51,
            cookie: 0,
            program: None,
            window: false,
            start: 0,
            target: Target::Evade { act: policy::evade::Act::ExecByFd, size: 0, text: text.to_vec() },
        }
    }

    /// R-046's lines name the rule, the act and the reason, the full line the
    /// name the program was given and who ran it and in which session, the
    /// plain one none of them; each verdict says what was done; what a session
    /// chose is made visible; and the decision log's record is an exec.
    #[test]
    fn r046s_lines_name_the_rule_the_act_and_the_reason_and_the_plain_line_nothing_else() {
        assert_eq!(rule_name(R_EVADE), Some(policy::evade::RULE));
        for (verdict, done, note) in [(Verdict::Refused, "refused", ""), (Verdict::Told, "told of", " (told: allowed)"), (Verdict::WouldRefuse, "would have refused", " (observe: allowed)")] {
            let e = evade_event(verdict, b"/dev/fd/5");
            let (full, plain) = evade_lines(&e, Some(&tag()), "/usr/bin/ch\x1bmod");
            assert!(full.starts_with(&format!("{done} the run of a program from the open file /dev/fd/5 by pid 4242 (")), "{full}");
            assert!(full.contains("in a session started by") && full.contains(policy::evade::RULE) && full.contains(policy::evade::Act::ExecByFd.reason()), "{full}");
            assert!(full.ends_with(&format!("{}{note}", policy::evade::TOLD)), "{full}");
            assert!(!full.contains('\x1b'), "what a session chose is made visible: {full:?}");
            assert_eq!(plain, format!("{done} a session's run of a program from an open file under {}: {}. {}{note}", policy::evade::RULE, policy::evade::Act::ExecByFd.reason(), policy::evade::TOLD));
            assert!(!plain.contains("/dev/fd") && !plain.contains("4242") && !plain.contains("chmod"), "{plain}");
            for line in [&full, &plain] {
                assert!(!line.contains('\u{2014}') && !line.contains('\u{2013}'), "{line}");
            }
            let (event, target) = evade_record(&e, model::ProcessInfo { pid: 4242, token: crate::procs::token(4242, 0), path: "/dev/fd/5".into(), signing_id: None, team_id: None, code: None });
            assert_eq!(event, model::EventKind::AuthExec);
            assert!(matches!(target, model::Target::Process(p) if p.path == "/dev/fd/5"));
            assert_eq!(decision(&e, evade_reason(&e)).rule, Some(policy::evade::RULE));
        }
        let (full, _) = evade_lines(&evade_event(Verdict::Told, b"/dev/fd/5"), None, "/usr/bin/x");
        assert!(full.contains(UNNAMED), "{full}");
        // The name a session chose is written out visibly.
        let (full, plain) = evade_lines(&evade_event(Verdict::Told, b"/dev/fd/\x1b[2J"), Some(&tag()), "/usr/bin/x");
        assert!(!full.contains('\x1b') && !plain.contains('\x1b') && full.contains("/dev/fd/"), "{full:?}");
        assert_eq!(target_text(&evade_event(Verdict::Told, b"/proc/self/fd/7")), "/proc/self/fd/7");
    }

    fn module_event(verdict: Verdict, name: &[u8]) -> Event {
        Event { kind: Kind::Module, rule: R_MODULES, target: Target::Module { name: name.to_vec() }, ..evade_event(verdict, b"") }
    }

    /// R-047's lines name the module, who asked, the session and the reason,
    /// and a refusal what the program sees; the plain line names neither module
    /// nor process; what a session chose is made visible; and the decision
    /// log's record is a request for the module.
    #[test]
    fn a_request_for_a_module_is_told_under_r047() {
        use policy::modules::{REASON, REFUSED, TOLD};
        for (verdict, done, advice, note) in [
            (Verdict::Refused, "refused", REFUSED, ""),
            (Verdict::Told, "told of", TOLD, " (told: allowed)"),
            (Verdict::WouldRefuse, "would have refused", TOLD, " (observe: allowed)"),
        ] {
            let e = module_event(verdict, b"net-pf-29");
            let (full, plain) = module_lines(&e, Some(&tag()), "/usr/bin/x\x1b");
            assert!(full.starts_with(&format!("{done} a request for the kernel module net-pf-29 by pid 4242 (/usr/bin/x\\u{{1B}}), in a session started by ")), "{full}");
            assert!(full.ends_with(&format!("under R-047: {REASON}. {advice}{note}")), "{full}");
            assert_eq!(plain, format!("{done} a session's request for a kernel module under R-047: {REASON}. {advice}{note}"));
            for text in [&full, &plain] {
                assert!(!text.contains("not loaded") && !text.contains("was loaded"), "Guard knows of the request alone: {text}");
            }
            assert!(!full.contains(['\u{2014}', '\u{2013}', '\u{1b}']), "{full}");
            let (event, target) = module_record(&e);
            assert_eq!((event, target), (EventKind::AuthModuleRequest, model::Target::File { path: "net-pf-29".into(), alias_of: None }));
            assert_eq!(decision(&e, REASON).rule, Some("R-047"));
        }
        assert!(module_lines(&module_event(Verdict::Refused, b""), None, "/usr/bin/x").0.contains("a module whose name could not be read"));
        assert!(!module_lines(&module_event(Verdict::Refused, b"\x1b[2J"), None, "/usr/bin/x").0.contains('\x1b'));
    }

    /// A session asking for one module over and over has one told line a minute
    /// and no more records than the rule's bound; and the worker tells an R-047
    /// record as R-046's, ahead of the generic one, counting a told one as no
    /// refusal, to the session or the tripwire.
    #[test]
    fn a_session_asking_for_modules_over_and_over_is_told_within_bounds() {
        let (mut l, t) = (Limiter::default(), Instant::now());
        assert_eq!((0..50).filter(|_| l.allow("remote.100.1", "net-pf-29", t)).count(), 1);
        assert!(l.allow("remote.100.1", "net-pf-21", t), "another module");
        assert_eq!((0..50).filter(|_| l.record("remote.100.1", "R-047", t)).count(), RECORDS_PER_MINUTE as usize);
        let source = include_str!("run.rs");
        let tell = source.split("pub fn tell(&mut self").nth(1).expect("the worker's tell");
        let dispatch = tell.find("record::Target::Module { .. } | record::Target::Evade { .. } = e.target").expect("R-047's dispatch");
        assert!(dispatch < tell.find("let (token, tag, exe) = self.caller(e, procs, cgroup);").expect("the generic path"));
        let own = source.split("fn tell_evade(").nth(1).and_then(|s| s.split("fn tell_device(").next()).expect("tell_evade");
        for want in [
            "self.limiter.record(",
            "&& e.verdict != Verdict::Told\n        {\n            sessions.refused(",
            "e.pid, e.place, e.verdict != Verdict::Told);",
            "tell::module_lines(e, tag.as_ref(), &exe)",
            "tell::module_record(e)",
            "to_feed(e.pid, self.started(e), &r, procs)",
        ] {
            assert!(own.contains(want), "{want}");
        }
    }

    /// The start says R-047's program by its setting, and nothing of a group
    /// that failed.
    #[test]
    fn the_start_says_r047s_program_by_its_setting() {
        use policy::footholds::Setting::{Off, Refused, Told};
        use super::super::load::Group;
        let said = |s, observe| module_loads_started(s, &[], observe).expect("said");
        assert!(said(Off, false).contains("neither told nor refused") && said(Off, false).contains("(modreq) is off, which is the default"));
        assert!(said(Told, false).contains("is let through and told"));
        assert!(said(Refused, false).contains("is refused by") && said(Refused, true).contains("would be refused by"));
        for line in [said(Told, false), said(Refused, false), said(Refused, true)] {
            assert!(line.starts_with("R-047: ") && line.contains(policy::modules::LIMITS) && line.contains("never judged") && line.is_ascii(), "{line}");
        }
        assert_eq!(module_loads_started(Refused, &[Group::Modules], false), None);
        assert!(module_loads_started(Refused, &[Group::Evade], false).is_some());
    }

    /// The start says R-046's program by its setting: off, which is the
    /// default, names the program and that it has not been shown in a
    /// virtual machine's verifier; told and refused say what is left; observe
    /// mode refuses nothing; and nothing is said of a group that failed, whose
    /// log line says why.
    #[test]
    fn the_start_says_r046s_program_by_its_setting() {
        use policy::footholds::Setting::{Off, Refused, Told};
        for observe in [false, true] {
            let off = exec_by_fd_started(Off, observe);
            assert!(off.starts_with("R-046:") && off.contains("neither told nor refused") && off.contains("(fdexec) is off, which is the default"), "{off}");
            let told = exec_by_fd_started(Told, observe);
            assert!(told.contains("let through and told") && told.contains("never judged") && told.contains(policy::evade::EXEC_FD_LIMITS), "{told}");
            let refused = exec_by_fd_started(Refused, observe);
            assert_eq!(refused.contains("would be refused"), observe, "{refused}");
            assert_eq!(refused.contains("is refused by"), !observe, "{refused}");
            assert!(refused.contains(policy::evade::EXEC_FD_LIMITS), "{refused}");
            assert_eq!(evade_started(Told, Off, &[], observe), vec![told.clone(), hidden_attributes_started(Off)]);
            assert!(evade_started(Refused, Told, &[super::super::load::Group::Evade], observe).is_empty(), "a group that failed is said by its own line");
            assert_eq!(evade_started(Told, Told, &[super::super::load::Group::Guard], observe).len(), 2, "another group's failure is no concern");
            for line in [&off, &told, &refused] {
                assert!(line.is_ascii() && !line.contains('\u{2014}'), "{line}");
            }
        }
    }

    /// Every place that records a refused connection offers its block: the
    /// programs' records here, and the two proxies' in the daemon. A bus of
    /// R-023's, asked for every name, is in the log alone.
    #[test]
    fn a_refused_connection_is_offered_wherever_it_is_recorded() {
        let source = include_str!("run.rs");
        let tell = source.split("pub fn tell(&mut self").nth(1).and_then(|s| s.split("\nimpl Telling {").next()).expect("the worker's tell");
        assert!(tell.contains("if e.rule != progs::R_NET {\n            to_feed(e.pid, self.started(e), &r, procs);"));
        assert!(tell.contains("r.args = tell::server(e.program)"));
        let daemon = include_str!("../daemon.rs");
        for (start, record) in [("\nfn answer_agent(", "offer(procs, pid, &r);"), ("\nfn answer_bus(", "offer(procs, pid, &record);")] {
            let body = daemon.split(start).nth(1).and_then(|s| s.split("\n}\n").next()).expect(start);
            assert!(body.contains(record), "{start}");
        }
        assert_eq!(server(Some(super::super::record::Program::Ssh)), Some(policy::outside::Server::SshMaster));
        assert_eq!(server(Some(super::super::record::Program::Sshd)), None);
    }

    /// The worker tells an R-046 record by its own path ahead of the generic
    /// one: its lines, its decision log record, its tripwire charge only for a
    /// refusal, its arguments the act's name.
    #[test]
    fn the_worker_tells_an_r046_record_by_its_own_path_ahead_of_the_generic_one() {
        let source = include_str!("run.rs");
        let tell = source.split("pub fn tell(&mut self").nth(1).expect("the worker's tell");
        let dispatch = tell.find("record::Target::Evade { .. } = e.target").expect("R-046's dispatch");
        let generic = tell.find("let (token, tag, exe) = self.caller(e, procs, cgroup);").expect("the generic path");
        assert!(dispatch < generic && tell[dispatch..generic].contains("self.tell_evade("), "the dispatch comes first and tells it");
        let own = source.split("fn tell_evade(").nth(1).and_then(|s| s.split("fn tell_bulk(").next()).expect("tell_evade");
        for want in ["tell::evade_reason(e)", "tell::evade_record(e, program)", "tell::evade_lines(e, tag.as_ref(), &exe)", "e.verdict != Verdict::Told", "r.args = if *act == policy::evade::Act::SetXattr { vec![act.name().to_owned(), size.to_string()] } else { vec![act.name().to_owned()] }", "to_feed(e.pid, self.started(e), &r, procs)"] {
            assert!(own.contains(want), "{want}");
        }
    }

    /// R-046's record of a large attribute: the lines name the attribute and
    /// its size and no file, the plain line neither, each verdict says what was
    /// done, and the decision log's record is a set of an attribute named by
    /// its name.
    #[test]
    fn r046s_lines_for_a_hidden_attribute_name_the_attribute_and_its_size_and_no_file() {
        let attr = |verdict, name: &[u8], size| Event { target: Target::Evade { act: policy::evade::Act::SetXattr, size, text: name.to_vec() }, ..evade_event(verdict, b"") };
        for (verdict, done, note) in [(Verdict::Told, "told of", " (told: allowed)"), (Verdict::WouldRefuse, "would have refused", " (observe: allowed)"), (Verdict::Refused, "refused", "")] {
            let e = attr(verdict, b"user.pay\x1bload", 300);
            let (full, plain) = evade_lines(&e, Some(&tag()), "/usr/bin/setfattr");
            assert!(full.starts_with(&format!("{done} the set of the file attribute user.pay")), "{full}");
            assert!(full.contains("of 300 bytes by pid 4242 (/usr/bin/setfattr)") && !full.contains('\x1b'), "{full:?}");
            assert!(full.contains(policy::evade::Act::SetXattr.reason()) && full.ends_with(&format!("{}{note}", policy::evade::XATTR_TOLD)), "{full}");
            assert_eq!(plain, format!("{done} a session's set of a large file attribute under {}: {}. {}{note}", policy::evade::RULE, policy::evade::Act::SetXattr.reason(), policy::evade::XATTR_TOLD));
            assert!(!plain.contains("300") && !plain.contains("user.") && !plain.contains("4242"), "{plain}");
        }
        let e = attr(Verdict::Told, b"user.payload", 300);
        let (event, target) = evade_record(&e, model::ProcessInfo { pid: 4242, token: crate::procs::token(4242, 0), path: String::new(), signing_id: None, team_id: None, code: None });
        assert_eq!((event, target), (model::EventKind::AuthSetextattr, model::Target::File { path: "user.payload".into(), alias_of: None }));
        assert_eq!(target_text(&e), "user.payload");
        let off = hidden_attributes_started(policy::footholds::Setting::Off);
        assert!(off.contains("(xattr) is off, which is the default") && off.contains("neither told nor refused"), "{off}");
        let told = hidden_attributes_started(policy::footholds::Setting::Told);
        assert!(told.contains("let through and told") && told.contains("never refuses") && told.contains(policy::evade::XATTR_LIMITS), "{told}");
        assert!(off.is_ascii() && told.is_ascii() && !told.contains('\u{2014}'));
    }

    /// R-044's record of a change to a record of what happened: its own rule,
    /// its own reason and advice, the times a session named said as such, the
    /// plain line naming no file, and the decision log's record that of a
    /// change of mode, owner, size; the start says it by its setting.
    #[test]
    fn a_change_to_a_record_of_what_happened_is_told_under_its_own_rule_in_its_own_words() {
        use policy::guardfs::Change;
        assert_eq!(rule_name(R_TRACE), Some(policy::guardfs::TRACE_RULE));
        assert_ne!(rule_name(R_TRACE), rule_name(R_GUARD));
        for (change, said) in [(Change::Times, "the change of times of /home/dev/.bash_history"), (Change::Mode, "the mode change of /home/dev/.bash_history"), (Change::Size, "the truncation of /home/dev/.bash_history")] {
            for (verdict, done, note) in [(Verdict::Refused, "refused", ""), (Verdict::Told, "told of", " (told: allowed)"), (Verdict::WouldRefuse, "would have refused", " (observe: allowed)")] {
                let e = Event { rule: R_TRACE, target: Target::Guard { dev: 1, ino: 80, change, pid: 0 }, ..guard(change, 0, verdict) };
                let (full, plain) = guard_lines(&e, b"/home/dev/.bash_history", "", Some(&tag()), "/usr/bin/to\x1buch");
                assert!(full.starts_with(&format!("{done} {said} by pid 4242 (")), "{full}");
                assert!(full.contains(&format!("under {}: {}. {TRACE_CHANGE}{note}", policy::guardfs::TRACE_RULE, change.trace_reason())), "{full}");
                assert!(!full.contains('\x1b') && !full.contains(GUARD_CHANGE), "{full:?}");
                assert_eq!(plain, format!("{done} a session's change to a record of what happened under {}: {}. {TRACE_CHANGE}{note}", policy::guardfs::TRACE_RULE, change.trace_reason()));
                assert!(!plain.contains("/home") && !plain.contains("4242"), "{plain}");
            }
        }
        // Guard's own file keeps its words.
        let own = guard(Change::Mode, 0, Verdict::Refused);
        let (full, _) = guard_lines(&own, b"/etc/guard-linux/setup.conf", "", Some(&tag()), "/usr/bin/chmod");
        assert!(full.contains("under R-008") && full.contains(GUARD_CHANGE) && !full.contains(TRACE_CHANGE), "{full}");
        assert_eq!(guard_reason(&Event { rule: R_TRACE, ..own.clone() }), Change::Mode.trace_reason());
        assert_eq!(guard_reason(&own), Change::Mode.reason());
        let off = trace_started(policy::footholds::Setting::Off, false);
        assert!(off.starts_with("R-044:") && off.contains("neither told nor refused") && off.contains("(--trace-programs) are off, which is the default"), "{off}");
        let told = trace_started(policy::footholds::Setting::Told, true);
        assert!(told.contains("let through and told") && told.contains("a plain touch is let through") && told.contains("never judged"), "{told}");
        let refused = trace_started(policy::footholds::Setting::Refused, false);
        let observed = trace_started(policy::footholds::Setting::Refused, true);
        assert!(refused.contains("is refused by Guard's BPF programs (gsetattr)") && observed.contains("would be refused"), "{refused} {observed}");
        for line in [&off, &told, &refused, &observed, &TRACE_CHANGE.to_owned()] {
            assert!(line.is_ascii() && !line.contains('\u{2014}') && !line.contains('\u{2013}'), "{line}");
        }
    }
}
