//! Each fanotify event's answer, from lineage's tag and policy, and the
//! decision-log record that says so.

use std::time::SystemTime;

use lineage::{Exec, RootRule};
use model::{AgentTag, Answer, ClaimedPackage, EventKind, Mode, ProcessInfo, ProcessToken, Record, Target};
use policy::privilege::Run;
use policy::{Code, Consumer, Credential, Decision, Platform, Protected};

use crate::binding::Facts;
use crate::config::LogLevel;
use crate::opener::{Access, Reads};
use crate::procs::Writer;
use crate::script_reads::Homes;
use crate::traces::Standing;
use crate::wire;

/// An open's decision with no consumer bound, as the tests ask it. Linux
/// programs carry no signature Guard reads, so the opener's code is unknown:
/// every credential is refused to every session process, its own tool
/// included. Only an agent that is a script reads its own login, through its
/// own process, which lineage knows (`own`).
#[cfg(test)]
pub fn open(tag: Option<&AgentTag>, own: bool, path: Option<&str>, alias: Option<Protected>) -> (Option<Protected>, Decision) {
    let (p, d, _) = open_bound(tag, || own, path.map(str::as_bytes), None, alias, &[], &[], &[], &[], |_| None);
    (p, d)
}

/// Whether `path`, the name the kernel gives an opened file, is a closed
/// path or below one (`--closed`, R-026), compared part by part, so that
/// `/a/_temp` does not close `/a/_temp-2`. A name need not be UTF-8, so its
/// bytes are compared as they are. A file removed since it was opened is
/// named with ` (deleted)` after it, which is left off first.
pub fn under_closed(closed: &[String], path: &[u8]) -> bool {
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    closed.iter().any(|c| path.strip_prefix(c.as_bytes()).is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/")))
}

/// Of the names an opened file is known by, the one to judge it by: the
/// strictest, a closed path's (R-026) first, then a credential's place,
/// then a place where code runs later (R-013), and else the first. A file
/// opened through a mount the daemon does not have is named both by its
/// handle and by the name it was opened by; a file with more than one name
/// may be given any of them by its handle, so each is judged and the
/// strictest kept. A name that is not UTF-8 is no place and no credential's.
pub fn strictest_name<'a>(names: &[&'a [u8]], closed: &[String]) -> Option<&'a [u8]> {
    let rank = |n: &[u8]| -> u8 {
        if under_closed(closed, n) {
            return 3;
        }
        let Ok(s) = std::str::from_utf8(n) else { return 0 };
        let s = s.strip_suffix(" (deleted)").unwrap_or(s);
        if policy::protected_on(Platform::Linux, s).is_some() {
            2
        } else if policy::persist::planted_on(Platform::Linux, s).is_some() {
            1
        } else {
            0
        }
    };
    names.iter().copied().enumerate().max_by_key(|(i, n)| (rank(n), std::cmp::Reverse(*i))).map(|(_, n)| n)
}

/// A credential index's match by device and inode (`hit`), if the opened
/// file may be the credential the start's scan found there: `known` is the
/// identity recorded for it then, and `opened` gives the opened file's,
/// asked only for a match with one recorded. The shared `policy::Index`
/// keeps no identity, so on Linux it is kept beside it, and a file given a
/// removed credential's inode number is not that credential. None recorded, or
/// not to be told, it stands. Its handle changed, its birth time decides, which
/// a generation changed by its owner keeps and a reused number does not; only
/// where no birth time can be read does `still_there`, whether the credential's
/// own path still names that inode ([`crate::notes::Same`]).
pub fn credential_still<T>(
    hit: Option<T>,
    known: Option<&crate::notes::Ident>,
    opened: impl FnOnce() -> crate::notes::Ident,
    still_there: impl FnOnce() -> bool,
) -> Option<T> {
    use crate::notes::Same;
    let hit = hit?;
    let stands = match known.map(|k| k.same(&opened())) {
        None | Some(Same::Yes | Same::Changed) => true,
        Some(Same::No) => false,
        Some(Same::Untold) => still_there(),
    };
    stands.then_some(hit)
}

/// Whether `path`, the name the kernel gives an opened file, or `inode`,
/// the device and inode of the file the opened descriptor leads to, is one
/// of `located`: a file an environment variable in some session's own
/// environment named when it asked guardd-linux to open, such as
/// `AWS_SHARED_CREDENTIALS_FILE`'s (`guard-session`'s `located`, from
/// `environment::located`). `guardd-linux` keeps every one it has ever
/// been given this way for the rest of the job
/// (`control::Sessions::ever_located`), not only the session that gave
/// it, so it is checked here for every session's own opens, not only its
/// own (kept for that session alone, it would let a rename or a fresh file at
/// the same place through to a later step once the session that located it had
/// ended). A path is compared the same way as a closed path (`under_closed`'s
/// suffix stripped), so a file removed since it was opened is still matched,
/// and a name that is not UTF-8 compares as the bytes it is, never a prefix: it
/// is one file, not a folder. The inode, where `guard-session` could read one
/// when a session located it, is compared too, so a hard link or a rename to
/// the same file is matched as well, as a fixed credential known by inode
/// already is.
pub fn under_located(located: &[wire::LocatedFile], path: &[u8], inode: Option<(u64, u64)>) -> bool {
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    located.iter().any(|l| l.path.as_slice() == path || (inode.is_some() && l.ident == inode))
}

/// What an open of the file the kernel names `path`, or of a file the
/// index knows by its inode (`alias`), protects. A file some session's
/// own environment has ever located (`located`, R-032), by its path or by
/// `inode`, comes first, since it is the most specific: some session's
/// own job named it. `located` is checked, then `own_located`, the
/// asking session's own record of what its own environment located,
/// uncapped and kept until the session itself ends: the shared,
/// job-wide `located` is capped and ages its own entries out, oldest
/// first, which a flood of distinct values from outside a session can
/// force even while that session is still open, so a session's own record is
/// still checked on its own account, not only the shared one. Then a closed
/// path (R-026), so nothing below one is ever bound, a credential there
/// included. While any path is closed, an open whose name could not be read at
/// all (`None`), as for one longer than the kernel gives, counts as below
/// one, since it may be. Then a credential by its place, which the
/// rules name in UTF-8, or by its inode.
pub fn protected(path: Option<&[u8]>, inode: Option<(u64, u64)>, alias: Option<Protected>, closed: &[String], located: &[wire::LocatedFile], own_located: &[wire::LocatedFile]) -> Option<Protected> {
    let hit_of = |list: &[wire::LocatedFile]| match path {
        Some(p) => under_located(list, p, inode),
        None => inode.is_some() && list.iter().any(|l| l.ident == inode),
    };
    if hit_of(located) || hit_of(own_located) {
        return Some(policy::CI_LOCATED);
    }
    if !closed.is_empty() && path.is_none_or(|p| under_closed(closed, p)) {
        return Some(policy::CLOSED);
    }
    path.and_then(|p| std::str::from_utf8(p).ok()).and_then(|p| policy::protected_on(Platform::Linux, p)).or(alias)
}

/// An open's decision with `consumers` bound by their file. `file` reads
/// the opener's facts for a credential (`binding::Binder::facts`); it is
/// asked only for a protected file opened from a session, and the facts it
/// gave are returned for the log. `own` says whether the opener is its
/// session's own agent process, and is asked, like `file`, only for a
/// protected file opened from a session. Below a `closed` path, or at one
/// of `located`'s (R-032), every open from a session is refused: no
/// consumer is ever bound there.
///
/// Decided here as a read; [`bound_write`] then judges what a bound consumer
/// is let through, once its call has been read. A tool that writes through a
/// lock file renamed over its credential, as `git credential-store` does,
/// makes no open of it for writing: the kernel's programs refuse a session
/// that rename (`outside/kept.rs`), where it takes them.
///
/// A credential put at another's name, by a hard link or a rename made
/// outside every session, which nothing judges, is still known by its inode
/// (`alias`). An open of it at a credential's name is let through only if it
/// is allowed for the credential the name holds and for the one the inode
/// is, and is refused under the inode's rule otherwise; so a consumer bound
/// for one credential, such as git's helper, never reads another at its own
/// credential's name.
#[allow(clippy::too_many_arguments)]
pub fn open_bound(
    tag: Option<&AgentTag>,
    own: impl FnOnce() -> bool,
    path: Option<&[u8]>,
    inode: Option<(u64, u64)>,
    alias: Option<Protected>,
    closed: &[String],
    located: &[wire::LocatedFile],
    own_located: &[wire::LocatedFile],
    consumers: &[Consumer],
    mut file: impl FnMut(Credential) -> Option<Facts>,
) -> (Option<Protected>, Decision, Option<Facts>) {
    let p = protected(path, inode, alias, closed, located, own_located);
    // Whether the opener is its session's own agent process, asked once and
    // only for a credential opened in a session.
    let own = matches!((p, tag), (Some(_), Some(_))) && own();
    let mut judge = |p: Option<Protected>| {
        // No consumer opens an SSH key (`policy::consumer_opens`), so nothing
        // is read of the program for one.
        let facts = match (p, tag) {
            (Some(p), Some(_)) if policy::consumer_opens(p) => file(p.credential),
            _ => None,
        };
        let code = Code { agent_own: own, file: facts.as_ref().map(Facts::view), ..Code::UNKNOWN };
        (policy::decide_open_access_on(Platform::Linux, p, tag, &code, consumers, false), facts)
    };
    let (d, facts) = judge(p);
    if let (Some(by_name), Some(by_inode)) = (p, alias)
        && by_name != policy::CLOSED
        && by_name.credential != by_inode.credential
        && d.would != model::Verdict::Deny
    {
        let (d, facts) = judge(Some(by_inode));
        if d.would == model::Verdict::Deny {
            return (Some(by_inode), d, facts);
        }
    }
    (p, d, facts)
}

/// What a bound consumer's open of its own credential is given once its
/// access is known: refused for writing, as on macOS
/// (`policy::decide_open_access`), so that a session cannot have `gh auth` or
/// `aws configure` put another account's login in the developer's, nor a
/// tool write a configuration that names a program to run. Let through:
///
/// - Guard's own git helper, which rewrites the store in place where git's
///   own renames a lock file over it, a rename macOS lets git make; it writes
///   only lines of the store's form;
/// - a tool's renewal of a token in its own cache
///   (`policy::token_cache_on`), where the file has one name, so that no link
///   there leads to another of its files.
///
/// An access that cannot be told is taken as a write, and why is given back
/// for the log, but where `calls_hidden` says no process's calls can be read
/// on this machine, which would refuse every bound tool's every read.
/// `access` is asked only for an open let through to a bound consumer.
pub fn bound_write(
    p: Option<Protected>,
    d: Decision,
    facts: Option<&Facts>,
    path: Option<&[u8]>,
    links: impl FnOnce() -> Option<u64>,
    access: impl FnOnce() -> (Access, Option<&'static str>),
    calls_hidden: impl FnOnce() -> bool,
) -> (Decision, Option<&'static str>) {
    // An agent's own login, which the agent renews, is let through under no
    // rule.
    let (Some(p), Some(facts), model::Verdict::Allow, Some(_)) = (p, facts, d.would, d.rule) else { return (d, None) };
    if facts.helper_group.is_some() && p.credential == Credential::GitCredentials {
        return (d, None);
    }
    let (access, untold) = access();
    let d = match access {
        Access::Read => d,
        Access::Unknown if calls_hidden() => Decision { reason: "the credential's own consumer, by code identity, whether it writes not known here", ..d },
        _ if path.and_then(|p| std::str::from_utf8(p).ok()).is_some_and(|p| policy::token_cache_on(Platform::Linux, p)) && links() == Some(1) => d,
        _ => policy::refused_write(p),
    };
    (d, untold)
}

/// Whether an open protected only as below a closed path (R-026) is of a
/// file the session's own processes keep readable: one `guard-session`
/// named with `--readable`, such as the step's own script, which it keeps
/// at its place where the folder is hidden. Matched byte for byte against
/// the path the kernel names the opened file by, every link resolved, so a
/// link at that path, or along it, to another file is not let through; and
/// never a credential, by its place or its inode. Only the session's own
/// readable files are given, never a script's session's inside it.
pub fn readable_open(p: Option<Protected>, path: Option<&[u8]>, alias: Option<Protected>, readable: &[Vec<u8>]) -> bool {
    p == Some(policy::CLOSED)
        && alias.is_none()
        && path.is_some_and(|n| {
            readable.iter().any(|r| r.as_slice() == n)
                && std::str::from_utf8(n).ok().and_then(|n| policy::protected_on(Platform::Linux, n)).is_none()
        })
}

/// Whether an open refused as one of the mail in `~/mail` (R-100) reads none of
/// it, or is the session's own to make, since a project can have that name:
/// one that only writes, or of a file with nothing in it, as one made just now
/// has; or one in the session's own project, which `own` says. R-013 then
/// tells of a write. Never of a file known as a mail store by another name.
pub fn mail_not_read(
    p: Option<Protected>,
    path: Option<&[u8]>,
    alias: Option<Protected>,
    own: impl FnOnce(&str) -> bool,
    filled: impl FnOnce() -> bool,
    reads: impl FnOnce() -> Reads,
) -> bool {
    p == Some(policy::records::MAIL)
        && alias.is_none()
        && path.and_then(|n| std::str::from_utf8(n).ok()).is_some_and(|n| policy::records::may_be_a_project(n) && (own(n) || !filled() || !reads().reads()))
}

/// Whether `path` is the session's own project `own`, or in it, where that is
/// in `~/mail` or `/opt`; a session started above them has none there. An
/// application in `/opt` is one project, whichever folder of it the session
/// started in.
pub fn in_project(own: &policy::persist::Own, path: &str) -> bool {
    let project = |p: &str| opt_folder(p).map(str::to_owned).or_else(|| Some(p.trim_end_matches('/').to_owned()).filter(|p| policy::records::may_be_a_project(&format!("{p}/x"))));
    let within = |p: String| path.strip_prefix(p.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    own.start.iter().chain(&own.top).filter_map(|p| project(p)).any(within)
}

/// Whether `path` is in the project of `tag`'s session, or of the agent's that
/// runs it, which chose where it starts ([`policy::bulk::excluded_session`]).
/// `known` adds what the folders a session made say of its project.
pub fn is_ground(projects: &policy::persist::Projects, known: impl Fn(policy::persist::Own) -> policy::persist::Own, tag: &AgentTag, path: &str) -> bool {
    in_project(&known(projects.own(policy::bulk::excluded_session(tag))), path)
}

/// The folder directly in `/opt` that `path` is or is in.
pub fn opt_folder(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/opt/")?.split('/').next().filter(|n| !n.is_empty())?;
    path.get(.."/opt/".len() + name.len())
}

/// R-013 on an open from a session of a file that runs code later, by
/// Linux's places: refused or told as macOS decides a write to it
/// (`policy::persist::decide_on`), if the open writes; let through if it
/// only reads, since sessions read shell start files, git's configuration
/// and programs on the PATH as ordinary work. `access` is asked only for
/// such a file, since it reads `/proc` (`opener::threads`). None for any
/// other file. A name that is not UTF-8 is matched as text with each
/// unreadable byte replaced, which no place's name holds; a file removed
/// since it was opened is judged by the name it had. A file whose own name
/// is no place but whose inode is known as the place `known` is judged as
/// that place, and one with no name as a place. A write at a name like
/// Guard's command in a folder on the PATH is refused or told by `lookalike`
/// (R-038) over R-013's decision of it. Gives the path judged.
pub fn planting(
    tag: &AgentTag,
    path: Option<&[u8]>,
    known: Option<&str>,
    code: &Code<'_>,
    project: Option<&str>,
    lookalike: policy::footholds::Setting,
    access: impl FnOnce() -> Access,
) -> Option<(Decision, Access, String)> {
    let own = policy::persist::Own { start: project.map(str::to_owned), top: None };
    planting_settled(tag, path, known, code, &own, lookalike, access, &mut |_, d| d)
}

/// [`planting`], R-013's decision of a write settled by whose ground the file
/// is on, which `settle` says for the path judged (`folders.rs`).
#[allow(clippy::too_many_arguments)]
pub fn planting_settled(
    tag: &AgentTag,
    path: Option<&[u8]>,
    known: Option<&str>,
    code: &Code<'_>,
    own: &policy::persist::Own,
    lookalike: policy::footholds::Setting,
    access: impl FnOnce() -> Access,
    settle: &mut dyn FnMut(&str, Decision) -> Decision,
) -> Option<(Decision, Access, String)> {
    let text = path.map(|p| String::from_utf8_lossy(p.strip_suffix(b" (deleted)").unwrap_or(p)).into_owned());
    let at = match (text, known) {
        (Some(t), _) if policy::persist::planted_on(Platform::Linux, &t).is_some() => t,
        // Known by its inode as a place, whatever its name here: a second
        // name, or a path through a mount elsewhere.
        (_, Some(k)) => k.to_owned(),
        (Some(_), None) => return None,
        // No name the kernel could give: a write is taken as a place's,
        // failing closed.
        (None, None) => {
            let access = access();
            let d = if access.writes() { NO_NAME } else { Decision { would: model::Verdict::Allow, rule: None, reason: "a file with no path, opened for reading" } };
            return Some((d, access, "(unknown)".to_owned()));
        }
    };
    let access = access();
    if !access.writes() {
        let read = Decision { would: model::Verdict::Allow, rule: None, reason: "a file that runs code later, opened for reading" };
        return Some((read, access, at));
    }
    let d = settle(&at, policy::persist::decide_on(Platform::Linux, &at, Some(tag), code, own.at(Platform::Linux, &at, false)));
    let d = policy::lookalike::over(d, policy::lookalike::decide_with(lookalike, Platform::Linux, &at, false, Some(tag)));
    Some((d, access, at))
}

/// The refusal of a session's write of a file whose path the kernel could
/// not give, as one longer than a page.
const NO_NAME: Decision = Decision {
    would: model::Verdict::Deny,
    rule: Some(policy::persist::RULE),
    reason: "a file whose path the kernel could not give, opened for writing from a session: taken as one that runs code later",
};

/// The loader variable a process's environment, `/proc/PID/environ`'s
/// bytes, sets so that it can load other code into it
/// (`binding::LOADER_VARIABLES`), in words, so that it stands as no agent's
/// own program; an environment that could not be read counts as one set,
/// and a library path counts only with a folder `roots_alone` does not
/// name. None if none is set. The area is the process's own memory, which
/// it may change after it starts, so this is what it says now.
pub fn loader_set(environ: Option<&[u8]>, roots_alone: impl Fn(&str) -> bool) -> Option<String> {
    let Some(environ) = environ else {
        return Some("its environment, which could not be read".to_owned());
    };
    for entry in environ.split(|b| *b == 0) {
        for v in crate::binding::LOADER_VARIABLES {
            let Some(value) = entry.strip_prefix(v.as_bytes()).and_then(|rest| rest.strip_prefix(b"=")).filter(|value| !value.is_empty()) else {
                continue;
            };
            if v != "LD_LIBRARY_PATH" {
                return Some(v.to_owned());
            }
            // A library path loads only from its folders: one of root's
            // alone holds nothing a session could have put there. An empty or
            // relative entry is the working folder's.
            let value = String::from_utf8_lossy(value);
            for dir in value.split(':') {
                if !dir.starts_with('/') {
                    return Some(format!("{v}, with the working folder"));
                }
                if !roots_alone(dir) {
                    return Some(format!("{v}, with {dir}"));
                }
            }
        }
    }
    None
}

/// Why the program `exe` that an agent's own process runs may not own that
/// agent's files on Linux, where no program carries a signature Guard reads,
/// in Guard's words; None if it may. For an agent macOS knows by its signature, only a
/// program no session may change does. Its own native program, whatever
/// its signals: one root alone can change down its path (`roots_alone`),
/// one R-013 keeps for the agent's own process ([`native_agent_program`]), or
/// one where its installer puts it in a home, where R-013 tells of a
/// session's write (`policy::persist::agent_program_told_on_linux`).
/// Or Node.js, root's or a version manager's
/// (`policy::persist::is_node_install_on_linux`), whose `launch`, read at
/// its exec, is the entry script of the agent's own npm package where npm
/// installed it, with no option of Node.js's that opens its inspector or
/// loads other code, and which does not catch SIGUSR1 (`sigusr1_caught`,
/// read from its status now): Node.js opens its inspector on SIGUSR1, and
/// any local program may then run code in it, unless started with
/// `--disable-sigusr1`. Kiro CLI's and Cline's native programs are judged as
/// these are. An agent that is a script is judged as on macOS, but for a native
/// program named as Gemini CLI's command.
pub fn why_not_own(
    kind: model::AgentKind,
    exe: &str,
    roots_alone: bool,
    launch: Option<&crate::procs::Launch>,
    sigusr1_caught: Option<bool>,
) -> Option<String> {
    use model::AgentKind::{ClaudeCode, Cline, Codex, CopilotCli, GeminiCli, KiroCli, OpenCode};
    // Gemini CLI is a script; a program of its command's name is not known
    // to be the agent.
    if kind == GeminiCli && !lineage::is_interpreter(exe) && !roots_alone {
        return Some(format!("its program is {exe}, no script of Gemini CLI's, and one other programs can change"));
    }
    let native = !lineage::is_interpreter(exe);
    if !(matches!(kind, ClaudeCode | Codex | CopilotCli | OpenCode) || native && matches!(kind, KiroCli | Cline)) {
        return None;
    }
    if native {
        return (!roots_alone && !native_agent_program(kind, exe) && !policy::persist::agent_program_told_on_linux(kind, exe))
            .then(|| format!("its program is {exe}, and {}; {}", policy::persist::why_not_kept_on_linux(exe), policy::persist::KEPT_INSTALLS));
    }
    if exe.rsplit('/').next() != Some("node") {
        return Some(format!("it runs {exe}, an interpreter other than Node.js"));
    }
    if !roots_alone && !policy::persist::is_node_install_on_linux(exe) {
        return Some(format!("its Node.js, {exe}, is one a process other than root's may change, and not a version manager's"));
    }
    let Some(script) = launch.and_then(|l| l.real_script.as_deref()) else {
        return Some("no script was read as it started".to_owned());
    };
    if policy::persist::agent_package_on_linux(script) != Some(kind) {
        return Some(format!("it runs {script}, which is not {}'s own npm package where npm installs it", kind.describe()));
    }
    if let Some(option) = launch.and_then(|l| l.node_option.as_deref()) {
        return Some(format!("it was started with {option}"));
    }
    match sigusr1_caught {
        Some(false) => None,
        Some(true) => Some(format!(
            "its Node.js catches SIGUSR1, so any program of the developer's could signal it into its inspector and have it run code: \
             run {}'s native build, or have Guard set NODE_OPTIONS=--disable-sigusr1 for you with sudo guard-setup.sh node-flag \
             (Node.js 22.14 and later)",
            kind.describe()
        )),
        None => Some("whether its Node.js catches SIGUSR1 could not be read".to_owned()),
    }
}

/// Whether `exe` is a program of the agent `kind`'s own that R-013 keeps
/// for the agent's own process on Linux, wherever it runs in the agent's
/// session, as a signature stands on macOS: Claude Code's own build, one
/// Homebrew, an editor's extension or Codex's own installer keeps, or a
/// native program in the agent's own npm package, as Codex's package runs
/// its native program from `vendor`. Never an interpreter.
pub fn native_agent_program(kind: model::AgentKind, exe: &str) -> bool {
    !lineage::is_interpreter(exe) && policy::persist::agent_program_on_linux(exe).is_some_and(|p| p.kind == kind)
}

/// What the daemon knows of the very file a native agent program runs
/// from: the place it was found at, or was let be put at, held as one a
/// session put where it may not, and whether it is on a file system whose
/// changes Guard sees.
#[derive(Clone, Copy, Debug)]
pub struct ProgramFile<'a> {
    pub known: Option<&'a str>,
    pub held: bool,
    pub watched: bool,
}

/// Why the file that `exe` names is not the one R-013 kept there, in
/// Guard's words; None if it may stand. A session can run a program of its
/// own from anywhere and then move it to where an agent's is, which fanotify
/// cannot refuse, or name it so in a mount namespace of its own, so the path
/// alone does not say whose it is. A file known at a place that is no program
/// of this agent's says no more: a session may write some places.
pub fn why_not_kept(exe: &str, file: ProgramFile<'_>) -> Option<&'static str> {
    let program = policy::persist::agent_program_on_linux(exe)?;
    let its_own = file.known.and_then(policy::persist::agent_program_on_linux).is_some_and(|at| at.kind == program.kind && (at.named || !program.named));
    match file {
        ProgramFile { held: true, .. } => Some("a session put its program where the agent's own is"),
        _ if its_own => None,
        ProgramFile { watched: false, .. } if !program.by_file => None,
        ProgramFile { watched: false, .. } => Some("its program is on a file system whose changes Guard does not see"),
        _ => Some(
            "Guard does not know its program's file as one put there outside every session. If it was updated, start it again; if that does not help, install it again from your own terminal, \
             and if npm's prefix is deep in your home, with its own installer",
        ),
    }
}

/// R-022 on an open from a session of a file install and build scripts may
/// not read, by Linux's places (`policy::reads::secret_on`): refused to a
/// session whose class refuses such reads, a script's, if the open reads or
/// its access cannot be told (`reads`, `opener::reads`), and let through if
/// it is write-only, as macOS decides such an open by its flags. A file
/// whose own name is none of the rule's but which is known by its file as
/// the rule's file at `known` is judged as that file, whatever name it was
/// opened by, since fanotify cannot refuse the hard link or the rename that
/// gave it the name; one whose name the kernel could not give is judged as
/// one of the rule's, failing closed, as R-013 judges a write of one. A
/// name that is not UTF-8 is matched with each unreadable byte replaced,
/// which no name of the rule's holds; a file removed since it was opened is
/// judged by the name it had. `reads` is asked only for such a file in such
/// a session. Every path is judged as `homes` names it, a home outside
/// `/home` taken from its account's home field. A file known by a second name,
/// `other`, as one opened through a mount the daemon does not have is, is judged by
/// whichever of its names is one of the rule's, whatever another rule's name ranks.
/// A project's list of its settings (`policy::reads::is_template`) is none of the
/// rule's if the file has one name, as `alone` says, and is known by no other.
/// Gives the refusal, with the real path judged; None for anything let through,
/// which nothing records, as on macOS.
pub fn script_read_in(homes: &Homes, tag: &AgentTag, path: Option<&[u8]>, other: Option<&[u8]>, known: Option<&str>, alone: &dyn Fn() -> bool, reads: impl FnOnce() -> Reads) -> Option<(Decision, String)> {
    if !tag.profile().secret_reads_refused {
        return None;
    }
    let lossy = |p: &[u8]| String::from_utf8_lossy(p.strip_suffix(b" (deleted)").unwrap_or(p)).into_owned();
    let text = path.map(lossy);
    let template = |p: &str| policy::reads::is_template(p) && alone();
    let also = other.map(lossy).filter(|o| homes.is_secret(o) && !template(o));
    let known = known.filter(|k| !template(k));
    let at = match (text, known, also) {
        (Some(t), _, _) if homes.is_secret(&t) && !template(&t) => t,
        // Its other name one of the rule's.
        (_, _, Some(o)) => o,
        // Known by its file as one of the rule's, whatever its name here.
        (_, Some(k), None) => k.to_owned(),
        (Some(_), None, None) => return None,
        (None, None, None) => return reads().reads().then(|| (NO_NAME_READ, "(unknown)".to_owned())),
    };
    if !reads().reads() {
        return None;
    }
    let d = policy::reads::decide_open_on(Platform::Linux, &homes.named(&at), READING, Some(tag));
    (d.would == model::Verdict::Deny).then_some((d, at))
}

fn stat_of(fd: i32) -> Option<libc::stat> {
    // SAFETY: an all-zero stat is a valid buffer for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the event's descriptor, open here, and a buffer fstat fills.
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st)
}

/// How many hard links the file `fd` opened has.
#[allow(clippy::useless_conversion)]
pub fn links_of(fd: i32) -> Option<u64> {
    stat_of(fd).map(|st| u64::from(st.st_nlink))
}

/// Whether the file `fd` opened has anything in it. The kernel empties one
/// opened to be emptied only once the open is answered.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn holds_something(fd: i32) -> bool {
    stat_of(fd).is_some_and(|st| st.st_size > 0)
}

/// Whether the file `fd` opened has one name alone. One that cannot be asked
/// may have others.
pub fn one_name(fd: i32) -> bool {
    links_of(fd) == Some(1)
}

/// [`script_read_in`] with no home but those the rules name by their places.
#[cfg(test)]
pub fn script_read(tag: &AgentTag, path: Option<&[u8]>, known: Option<&str>, reads: impl FnOnce() -> Reads) -> Option<(Decision, String)> {
    script_read_in(&Homes::default(), tag, path, None, known, &|| true, reads)
}

/// R-044 on an open from a session of a record of what happened, by Linux's
/// places (`policy::traces`): refused to a session of any kind, an agent's
/// included, if the open writes, which is also how an open whose access
/// cannot be told is taken; let through, with nothing decided, if it only
/// reads, and for the known hosts, which `ssh` appends to in ordinary work.
/// `access` reads `/proc` and is asked only after the path is a place whose
/// writes are refused, so no open of any other file reads it, and never an
/// open outside every session (`tag` None), which nothing here judges. Told
/// lets the open through and tells it; off judges nothing. A file removed
/// since it was opened is judged by the name it had; a name that is not
/// UTF-8 is matched by its bytes. Gives the decision, the access and the
/// path judged, as `planting` does.
pub fn trace_open(tag: Option<&AgentTag>, path: Option<&[u8]>, access: impl FnOnce() -> Access, setting: policy::footholds::Setting) -> Option<(Decision, Access, String)> {
    let (tag, path) = (tag?, path?);
    if !setting.on() || !trace_place(path) {
        return None;
    }
    let access = access();
    if !access.writes() {
        return None;
    }
    let d = policy::traces::shape(setting, policy::traces::decide_open_on(Platform::Linux, path, true, Some(tag)));
    Some((d, access, String::from_utf8_lossy(path).into_owned()))
}

/// Whether `path`, the name the kernel gives an opened file, is a place of
/// R-044's whose writes are refused.
pub fn trace_place(path: &[u8]) -> bool {
    policy::traces::place_on(Platform::Linux, path).is_some_and(|p| p.writes_refused)
}

/// The open flag `policy::reads` reads an open by, FREAD from macOS's
/// `sys/fcntl.h`, for an open that reads.
const READING: i32 = 0x0001;

/// The refusal of a script's read of a file whose path the kernel could not
/// give, as one longer than a page.
const NO_NAME_READ: Decision = Decision {
    would: model::Verdict::Deny,
    rule: Some(policy::reads::RULE),
    reason: "a file whose path the kernel could not give, opened for reading from a script's session: taken as one a script may not read",
};

/// The fail-closed path's answer to a late open of a file install and
/// build scripts may not read (R-022), by [`secret_late_in`]: refused,
/// whoever asks, if it reads or its access cannot be told, as macOS's
/// refuses such a read late (`policy::reads::reads_secret`). `reads` is
/// asked only for such a file.
pub fn late_secret_in(homes: &Homes, path: Option<&[u8]>, known: impl FnOnce() -> bool, reads: impl FnOnce() -> Reads) -> bool {
    secret_late_in(homes, path, known) && reads().reads()
}

/// Whether a late open is of a file scripts may not read: by the name the
/// kernel gives it ([`secret_named_in`]), or, whatever that name, a file
/// the worker knows by its file to be one, `known`, asked only for a name
/// of no rule's, so that an alias a mount makes of a file the worker knows
/// is known by its file on this path too. A file the worker does not know by
/// its file is known here by its name alone.
pub fn secret_late_in(homes: &Homes, path: Option<&[u8]>, known: impl FnOnce() -> bool) -> bool {
    path.is_some_and(|p| secret_named_in(homes, p)) || known()
}

/// [`late_secret_in`] with no home but those the rules name by their places
/// and no file known by its file.
#[cfg(test)]
pub fn late_secret(path: Option<&[u8]>, reads: impl FnOnce() -> Reads) -> bool {
    late_secret_in(&Homes::default(), path, || false, reads)
}

/// Whether the name the kernel gives an opened file is one of a file
/// install and build scripts may not read, by Linux's places and as `homes`
/// names it, matched as [`script_read_in`] matches it. A late open of one
/// waits for the worker until the longer hold first (`watchdog::HOLD`), as
/// R-027's and R-008's do, so that the developer's own reads, a shell's of
/// its history among them, are refused only once the worker is that far
/// behind.
pub fn secret_named_in(homes: &Homes, path: &[u8]) -> bool {
    homes.is_secret(&String::from_utf8_lossy(path.strip_suffix(b" (deleted)").unwrap_or(path)))
}

/// [`secret_named_in`] with no home but those the rules name by their
/// places.
#[cfg(test)]
pub fn secret_named(path: &[u8]) -> bool {
    secret_named_in(&Homes::default(), path)
}

/// The fail-closed path's answer to a late open of a file that runs code
/// later (R-013): refused, whoever asks, if it writes or its access cannot
/// be told, as macOS's refuses such a write late; at a place refused late
/// only to a session, unless the requester is shown to be outside every one,
/// for which alone `in_session` is false. `access` is asked only for such a
/// file, and `in_session` only for such a write.
pub fn late_planting(path: Option<&[u8]>, access: impl FnOnce() -> Access, in_session: impl FnOnce() -> bool) -> bool {
    let Some(path) = path else {
        return false;
    };
    let text = String::from_utf8_lossy(path.strip_suffix(b" (deleted)").unwrap_or(path));
    policy::persist::planted_on(Platform::Linux, &text).is_some_and(|p| access().writes() && (!p.late_session_only || in_session()))
}

/// R-100's tell of a session's write to a history file, the history a shell or
/// a command keeps (`policy::records`): never a refusal, since most
/// interactive shells rewrite their history when they end. Told once for each
/// session and file, by `told`. `access` is asked only once the name has
/// matched, so no `/proc` read is made for any other open, nor with the
/// setting off; an open whose access cannot be told is taken as a write, which
/// is told, never refused. A name that is not UTF-8 or that the kernel could
/// not give is no history's: the second is R-013's, which takes a write of
/// it as a place's. Gives the decision, the access and the path told.
pub fn history_write(
    homes: &Homes,
    told: &mut policy::persist::Told,
    tag: &AgentTag,
    path: Option<&[u8]>,
    access: impl FnOnce() -> Access,
    setting: policy::records::History,
) -> Option<(Decision, Access, String)> {
    if !setting.on() {
        return None;
    }
    let path = path?;
    let text = String::from_utf8_lossy(path.strip_suffix(b" (deleted)").unwrap_or(path)).into_owned();
    let named = homes.named(&text);
    policy::records::history_kind(Platform::Linux, &named)?;
    let access = access();
    let d = policy::records::decide_history_write(Platform::Linux, &named, access.writes(), Some(tag));
    (d.rule.is_some() && told.first(&tag.session, &text)).then_some((d, access, text))
}

/// R-013's tell of a session's write to a file that installing a package
/// changes as well (`policy::packaged`): never a refusal, and told once for
/// each session and kind, by `told`, `stands` saying what the writer is. Asked
/// once R-013 found no place of its own there. A program loads its libraries by
/// opens of such files, so the opener's `access` is asked last, one that cannot
/// be told being taken as a write: not once the kind is told, nor where the
/// file is `kept` from the writer, nor for a session's `own`.
pub fn packaged_write(told: &mut policy::persist::Told, tag: &AgentTag, path: Option<&[u8]>, stands: Standing, kept: impl FnOnce() -> bool, access: impl FnOnce() -> Access, own: impl FnOnce(&str) -> bool) -> Option<(Decision, String)> {
    let path = path?;
    let text = String::from_utf8_lossy(path.strip_suffix(b" (deleted)").unwrap_or(path));
    let is = policy::packaged::unplaced_kind_on(Platform::Linux, &text)?;
    let kind = told_as(is, stands)?;
    let what = kind.protected().what;
    if told.seen(&tag.session, what) || kept() || is_sessions(is, || own(&text)) || !access().writes() {
        return None;
    }
    told.first(&tag.session, what).then(|| (policy::packaged::decide(kind, Some(tag)), text.into_owned()))
}

/// What a change of a file of `kind` is told as, if the writer is not the
/// browser whose profile it is.
fn told_as(kind: policy::packaged::Kind, stands: Standing) -> Option<policy::packaged::Kind> {
    match stands {
        Standing::Browser if kind == policy::packaged::Kind::BrowserProfile => None,
        Standing::Packages => Some(kind.installed()),
        _ => Some(kind),
    }
}

/// Whether the file is the session's own to change: of an application or a
/// `mail` folder that is its project, or of an application it made the folder
/// of, such as an environment of Python's or conda's.
fn is_sessions(kind: policy::packaged::Kind, own: impl FnOnce() -> bool) -> bool {
    use policy::packaged::Kind;
    matches!(kind, Kind::Application | Kind::Mail) && own()
}

/// Whether the file `fd` opened is root's and no one else's to write, and the
/// process `pid` runs as another: its open writes nothing.
pub fn kept_from(fd: i32, pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    stat_of(fd).is_some_and(|st| st.st_uid == 0 && st.st_mode & 0o022 == 0) && std::fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| m.uid() != 0)
}

/// [`packaged_write`] for a note of `mask` of a file made, removed or renamed
/// at `path`, which is how `useradd` and a package manager replace one, and how
/// a browser saves its settings. `writer` is asked only for such a file; one
/// lineage does not know is not told.
pub fn packaged_note(told: &mut policy::persist::Told, mask: u64, path: &str, writer: impl FnOnce() -> crate::procs::Writer, stands: Standing, own: impl FnOnce(&AgentTag) -> bool) -> Option<(Decision, AgentTag)> {
    let gone = mask & (crate::notes::FAN_DELETE | crate::notes::FAN_MOVED_FROM) != 0;
    let kind = if gone { policy::packaged::removed_on(Platform::Linux, path) } else { policy::packaged::kind_on(Platform::Linux, path) }?;
    let told_as = told_as(kind, stands)?;
    let crate::procs::Writer::Session(tag) = writer() else { return None };
    if is_sessions(kind, || own(&tag)) {
        return None;
    }
    let kind = told_as;
    told.first(&tag.session, kind.protected().what).then(|| (policy::packaged::decide(kind, Some(&tag)), tag))
}

/// R-044's tell of a session's open that empties the list of known hosts, which
/// `ssh` only adds to: once for each session and file, by `told`. `empties` says
/// whether the open does and there is anything to lose, and is asked only for
/// such a file.
pub fn known_hosts_emptied(told: &mut policy::persist::Told, tag: &AgentTag, path: Option<&[u8]>, empties: impl FnOnce() -> bool, setting: policy::footholds::Setting) -> Option<(Decision, String)> {
    let path = path.filter(|_| setting.on())?;
    let d = policy::traces::decide_emptied_on(Platform::Linux, path, Some(tag));
    if d.rule.is_none() || !empties() {
        return None;
    }
    let text = String::from_utf8_lossy(path).into_owned();
    told.first(&tag.session, &text).then_some((d, text))
}

/// R-022's tell of an agent's read of a shell's history: the first in each
/// session, by `told`, and never a refusal. `reads` and the opener's `program`
/// are asked only for such a file.
pub fn history_read(homes: &Homes, told: &mut policy::persist::Told, tag: &AgentTag, path: Option<&[u8]>, reads: impl FnOnce() -> Reads, program: impl FnOnce() -> Option<String>) -> Option<(Decision, String)> {
    let text = String::from_utf8_lossy(path?).into_owned();
    let d = policy::reads::decide_history_read_on(Platform::Linux, &homes.named(&text), Some(tag), program);
    (d.rule.is_some() && reads().reads() && told.first(&tag.session, policy::reads::HISTORY.what)).then_some((d, text))
}

/// Whether running the file at `path` starts a coding agent the roots
/// name: by its path, or as a script run through its first line, by the
/// script itself, since the kernel opens the script for the exec first.
pub fn starts_agent(roots: &[RootRule], path: &str) -> bool {
    let e = Exec {
        token: ProcessToken::default(),
        prior_token: None,
        parent_token: None,
        path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: Some(path),
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    };
    roots.iter().filter(|r| r.kind.is_agent()).any(|r| r.matcher.matches(&e))
}

/// OpenCode's program in its npm package, which the package's own install
/// script runs once, failing the install where that fails. It is known by its
/// path alone, whatever its arguments, and stays in the script's session, so
/// it reads no agent's login.
const CHECKED_AS_INSTALLED: [&str; 2] = ["/**/node_modules/opencode-ai/bin/opencode.exe", "/**/node_modules/@opencode/cli/bin/opencode.exe"];

fn checks_itself(tag: Option<&AgentTag>, path: &str) -> bool {
    tag.is_some_and(|t| t.kind == model::AgentKind::InstallScript) && CHECKED_AS_INSTALLED.iter().any(|p| lineage::path_matches(path, p))
}

/// An exec's decision, on the process that asks, whose session the new
/// image inherits: a script may not start a coding agent (R-012), nor a CI
/// step unless its workflow allows agents, as `agents_allowed` says of the
/// session that asks; and no session may run a program that can raise its
/// privilege (R-027), as `run` says of the file the kernel opened to run.
pub fn exec(tag: Option<&AgentTag>, roots: &[RootRule], path: &str, agents_allowed: bool, run: &Run) -> Decision {
    let d = policy::decide_exec_allowed(tag, starts_agent(roots, path) && !checks_itself(tag, path), agents_allowed);
    if d.would == model::Verdict::Deny {
        return d;
    }
    match policy::privilege::decide(tag, run) {
        p if p.would == model::Verdict::Deny => p,
        _ => d,
    }
}

/// The fail-closed path's answer to an open the worker did not decide in
/// time, from what the event says alone, whoever asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Late {
    /// Nothing protected.
    Allow,
    /// A credential, by its path or its inode: refused at once.
    Refuse,
    /// Below a closed path, or a name that could not be read while one is
    /// closed: refused too, but only once the watchdog's longer hold has
    /// passed (`watchdog::HOLD`). Until then the worker, which knows who
    /// asks, may still let through the runner's own opens there and those
    /// of guard-session's forwarder, which are in no session.
    Closed,
    /// One of the machine's own keys (R-101): login, `sshd`, `sudo`, `sssd`
    /// and the kubelet read them and are in no session, so it is refused to a
    /// requester that is not shown outside every session, and only while the
    /// setting refuses (`by_asker`). The password files are `Allow`: told,
    /// never refused.
    System,
    /// A mail store or the settings of a mail tool (R-100), which the
    /// developer's own mail client opens and a session may not: refused to a
    /// requester not shown outside every session, whatever the setting.
    Mail,
}

impl Late {
    /// Whether the answer depends on who asks, given R-101's setting.
    pub fn by_asker(self, system: policy::footholds::Setting) -> bool {
        match self {
            Late::System => system == policy::footholds::Setting::Refused,
            Late::Mail => true,
            Late::Allow | Late::Refuse | Late::Closed => false,
        }
    }

    /// Whether the open is refused once its answer is due. `outside` says
    /// whether the requester is shown outside every session
    /// (`script_reads::shown_outside`) and is asked only where the answer
    /// depends on it, so that a requester shown outside is never refused
    /// there and one that cannot be placed always is.
    pub fn refused(self, system: policy::footholds::Setting, outside: impl FnOnce() -> bool) -> bool {
        match self {
            Late::Allow => false,
            Late::Refuse | Late::Closed => true,
            Late::System | Late::Mail => self.by_asker(system) && !outside(),
        }
    }

    /// [`Late::refused`] for a requester whose process cannot be read, which
    /// is never shown outside every session.
    pub fn refused_unplaced(self, system: policy::footholds::Setting) -> bool {
        self.refused(system, || false)
    }
}

/// Whether an open whose answer is due waits for the worker, which knows who
/// asks, until the longer hold (`watchdog::HOLD`) rather than be answered
/// from the fail-closed path now: below a closed path; a key of R-101's, a
/// mail store (R-100) or a file scripts may not read (`secret`, R-022), unless
/// the requester is shown outside every session, which is answered at once;
/// or a write of one of Guard's files (`guard_write`). A credential is
/// refused at once.
pub fn late_waits(late: Late, system: policy::footholds::Setting, outside: impl Fn() -> bool, guard_write: impl FnOnce() -> bool, secret: impl FnOnce() -> bool) -> bool {
    match late {
        Late::Closed => true,
        Late::Refuse => false,
        Late::Allow | Late::System | Late::Mail => (late.by_asker(system) && !outside()) || guard_write() || (secret() && !outside()),
    }
}

/// How the stand-in for a restart answers an open or a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandIn {
    LetThrough,
    /// A run in a session, refused if it could raise privilege (R-027) and
    /// for nothing else, so that a session may start an agent as before.
    ByPrivilege,
    /// An open in a session, by the fail-closed path's rules.
    ByFile,
}

/// How the stand-in answers one whose process is at `at` in Guard's cgroup
/// hierarchy: only a session's is judged, and one whose place cannot be read,
/// which a process waiting for its answer always has, counts as a session's.
pub fn stand_in_judges(at: Option<&str>, exec: bool) -> StandIn {
    match (at, exec) {
        (Some("/"), _) => StandIn::LetThrough,
        (_, true) => StandIn::ByPrivilege,
        (_, false) => StandIn::ByFile,
    }
}

/// The fail-closed path, for an event the decision did not answer in time:
/// from what the event says alone, whoever asks. An open is refused if its
/// file is protected, by its path or its inode, below a closed path, or one
/// of `located`'s (R-032), so a late open there is refused to the job's own
/// steps and the runner too, after the longer hold; an exec if it starts a
/// coding agent the roots name, or runs a program that could raise
/// privilege (R-027), which waits for the worker until the longer hold
/// first, so that the developer's own `sudo` is refused only once the
/// worker is that far behind. `located` is a deny list, unlike a step's own
/// `--readable` files, an allow list this path still knows nothing of; so
/// leaving it out here would make the late path weaker rather than stricter:
/// `located` must be given the union of every open session's
/// own, since this path cannot place a late event in one session rather
/// than another, and refusing any open session's located file to anyone
/// is the conservative direction, as a closed path already is refused to
/// anyone there. The machine's own keys (R-101) and the mail stores (R-100)
/// are the exception, answered by who asks ([`Late::System`], [`Late::Mail`]).
pub fn late_open(path: Option<&[u8]>, inode: Option<(u64, u64)>, alias: Option<Protected>, closed: &[String], located: &[wire::LocatedFile]) -> Late {
    // No session's own record is known here, only the shared, job-wide
    // one already given as `located`: the watchdog's own doc comment
    // above explains why this path cannot place a late event in one
    // session rather than another.
    match protected(path, inode, alias, closed, located, &[]) {
        None => Late::Allow,
        Some(p) if p == policy::CLOSED => Late::Closed,
        // The machine's own secrets are read by login, sshd, sudo, sssd and
        // the kubelet, none in a session: the keys are refused only to a
        // requester not shown outside every session (`Late::refused`), the
        // password files, which the rule only tells, never.
        Some(p) if p.credential == Credential::SystemSecret => {
            if policy::system::is_accounts(p) {
                Late::Allow
            } else {
                Late::System
            }
        }
        // A mail store is the developer's own mail client's too.
        Some(p) if p.credential == Credential::MailStore => Late::Mail,
        Some(_) => Late::Refuse,
    }
}

/// R-101's setting applied to an open's protection and decision. The
/// accounts class is told, never refused, whenever the rule is on; under
/// `told` every system secret is told; under `off` none is judged at all.
/// Anything that is not a system secret is returned as it came.
pub fn system_shape(p: Option<Protected>, d: Decision, setting: policy::footholds::Setting) -> (Option<Protected>, Decision) {
    use policy::footholds::Setting;
    let Some(secret) = p.filter(|p| policy::system::is_system(*p)) else {
        return (p, d);
    };
    match setting {
        Setting::Off => (None, Decision::ALLOW),
        Setting::Refused if !policy::system::is_accounts(secret) => (p, d),
        Setting::Told | Setting::Refused => (p, if d.would == model::Verdict::Deny { Decision { would: model::Verdict::Log, ..d } } else { d }),
    }
}

/// The developer's exceptions and pause, applied to the refusal `d` of an
/// open of `p` (`policy::grant::soften`). `alias` is what the file's inode
/// is known as, which may be more than its name says: a file that is a Tier
/// 0 one under either is never uncovered, so an SSH key linked at a lesser
/// credential's name stays refused. `names` are the names the file is known
/// by, one of which an exception must have been granted for. `links` is how
/// many hard links it has, since `alias` holds one name of a file and may
/// hold none: a file with more than one is never uncovered. The access,
/// which fanotify does not give, is asked last and only where a guard would
/// let the open through, and only one that is certainly a read is.
#[allow(clippy::too_many_arguments)]
pub fn guarded(
    d: Decision,
    p: Option<Protected>,
    alias: Option<Protected>,
    tag: &AgentTag,
    file: Option<(u64, u64)>,
    names: &[&str],
    links: Option<u64>,
    state: &::control::guards::GuardState,
    now: SystemTime,
    access: impl FnOnce() -> Access,
) -> policy::grant::Guarded {
    let unguarded = policy::grant::Guarded { decision: d, guard: None };
    let Some((device, inode)) = file else { return unguarded };
    if d.would != model::Verdict::Deny || alias.is_some_and(|a| policy::grant::never_applied(a).is_some()) {
        return unguarded;
    }
    let key = policy::grant::FileKey { device, inode };
    let exceptions = state.exceptions_at(key, names);
    let guards = policy::grant::Guards { exceptions: &exceptions, pause: state.pause }.for_names(links.unwrap_or(0));
    let softened = policy::grant::soften(d, p, Some(key), Some(tag), &Code::UNKNOWN, &guards, now, false);
    if softened.guard.is_none() || access().writes() { unguarded } else { softened }
}

/// Whether an open outside every session of a credential known by its inode
/// is recorded, as the developer's own read of one is: not of the machine's
/// own secrets, which every login, service and package tool opens.
pub fn records_outside(p: Protected) -> bool {
    !policy::system::is_system(p)
}

pub fn late_exec(roots: &[RootRule], path: Option<&str>, run: &Run) -> bool {
    path.is_some_and(|p| starts_agent(roots, p)) || run.raises()
}

/// A session's run of a program that policy names (R-103), told once for
/// each session and program: the decision where this is the session's first
/// run of that program, and None for a process outside every session, a path
/// no name matches, a program already told to this session, and a setting
/// that is not told. Nothing is refused. A path that is not UTF-8 reaches
/// here as an empty one, which no name matches.
pub fn exec_tool(tag: Option<&AgentTag>, path: &str, setting: policy::footholds::Setting, told: &mut policy::persist::Told) -> Option<Decision> {
    if setting != policy::footholds::Setting::Told {
        return None;
    }
    let tool = policy::tools::judge(path, tag)?;
    told.first(&tag?.session, tool.name).then_some(tool.decision)
}

/// [`exec`], then [`exec_tool`] for a run no rule has refused or noted:
/// R-012 and R-027 come first, and a program that raises privilege is
/// refused whatever its name, so a name the table holds never spends the
/// session's one telling of it.
pub fn exec_told(
    tag: Option<&AgentTag>,
    roots: &[RootRule],
    path: &str,
    agents_allowed: bool,
    run: &Run,
    setting: policy::footholds::Setting,
    told: &mut policy::persist::Told,
) -> Decision {
    let d = exec(tag, roots, path, agents_allowed, run);
    if d.rule.is_some() {
        return d;
    }
    exec_tool(tag, path, setting, told).unwrap_or(d)
}

/// The line the daemon's log tells a refusal under R-027, R-008's Linux
/// form or R-022 with, beside its record: what was refused, to which
/// process, in which session, under which rule and why; and for R-027,
/// that Guard keeps sessions from becoming root, so the developer runs it
/// themselves if it was meant. In observe mode, what would have been
/// refused. None for any other decision, which its record alone tells. The
/// program and the path are a session's to choose, so each is made visible
/// first (`telling::visible`): no control, format or separator character
/// of theirs reaches the journal, which would take a line feed for the
/// start of a line of the daemon's own.
pub fn told(d: &Decision, mode: Mode, pid: u32, exe: &str, target: &str, tag: &AgentTag) -> Option<String> {
    if d.rule == Some(policy::disguise::RULE) {
        return disguise_told(d, pid, exe, target, tag);
    }
    if d.would != model::Verdict::Deny {
        return None;
    }
    let (rule, what) = match d.rule? {
        r if r == policy::privilege::RULE => (r, "run"),
        r if r == policy::tamper::RULE => (r, "write"),
        r if r == policy::reads::RULE => (r, "read"),
        r if r == policy::traces::RULE => (r, "write"),
        _ => return None,
    };
    let done = if mode == Mode::Observe { "would have refused" } else { "refused" };
    let (exe, target) = (crate::telling::visible(exe.as_bytes()), crate::telling::visible(target.as_bytes()));
    let mut line = format!(
        "{done} the {what} of {target} by pid {pid} ({exe}), in a session started by {} ({}), under {rule}: {}",
        tag.kind.describe(),
        tag.session,
        d.reason
    );
    if rule == policy::privilege::RULE {
        line.push_str(". ");
        line.push_str(policy::privilege::TOLD);
    }
    if mode == Mode::Observe {
        line.push_str(" (observe: allowed)");
    }
    Some(line)
}

/// The told line beside a decision log, for each refusal [`told`] tells:
/// the rule and the reason alone, and R-027's advice, since the journal
/// then names no path a session opened or ran, nor which of its processes
/// it was; the decision log keeps them.
pub fn told_plain(d: &Decision, mode: Mode) -> Option<String> {
    if d.rule == Some(policy::disguise::RULE) {
        return (d.would == model::Verdict::Log).then(policy::disguise::log_line);
    }
    if d.would != model::Verdict::Deny {
        return None;
    }
    let (rule, what) = match d.rule? {
        r if r == policy::privilege::RULE => (r, "run"),
        r if r == policy::tamper::RULE => (r, "write"),
        r if r == policy::reads::RULE => (r, "read"),
        r if r == policy::traces::RULE => (r, "write"),
        _ => return None,
    };
    let done = if mode == Mode::Observe { "would have refused" } else { "refused" };
    let mut line = format!("{done} a {what} in a session, under {rule}: {}", d.reason);
    if rule == policy::privilege::RULE {
        line.push_str(". ");
        line.push_str(policy::privilege::TOLD);
    }
    if mode == Mode::Observe {
        line.push_str(" (observe: allowed)");
    }
    Some(line)
}

/// What an event asked and what was answered, for its record.
pub struct Asked {
    pub event: EventKind,
    pub pid: u32,
    pub token: ProcessToken,
    pub parent: Option<ProcessToken>,
    /// The asking process's executable.
    pub exe: String,
    pub target: Target,
    pub tag: Option<AgentTag>,
    pub decision: Decision,
    pub latency_us: u64,
}

/// Whether the file at `name` is a shared library, which a program cannot
/// start without; its loader does without its cache and its preload list.
pub fn opens_a_library(name: Option<&[u8]>) -> bool {
    name.and_then(|n| n.rsplit(|b| *b == b'/').next()).is_some_and(|n| n.windows(3).any(|w| w == b".so") && !n.starts_with(b"ld.so."))
}

/// A decision-log record in the same form as `guardd`'s on macOS, so the
/// same tools read it. No signature and no message version exist here, and
/// a process's users are not read: those fields are empty or 0.
pub fn record(run: &str, seq: u64, mode: Mode, a: Asked) -> Record {
    let actor = ProcessInfo { pid: a.pid, token: a.token, path: a.exe, signing_id: None, team_id: None, code: None };
    let sent = match a.event {
        EventKind::NotifyExec => Answer::Allow,
        _ => a.decision.would.answer(mode),
    };
    Record {
        late: false,
        mach_time: None,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
        schema: model::SCHEMA,
        ts: model::rfc3339_utc(SystemTime::now()),
        run: run.to_owned(),
        seq,
        mode,
        event: a.event,
        msg_version: 0,
        actor,
        target: a.target,
        parent_token: a.parent,
        responsible_token: None,
        agent: a.tag,
        marker: None,
        would: a.decision.would,
        sent,
        cache: false,
        rule: a.decision.rule.map(str::to_owned),
        latency_us: a.latency_us,
        case: None,
        canary: None,
        guard: None,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: policy::disguise::tell_of(&a.decision).map(|t| t.name()).or(policy::bulk::said_of(&a.decision)).or(policy::packaged::said_of(&a.decision)).into_iter().map(str::to_owned).collect(),
    }
}

/// The record of what a session's command does (R-103): the run of its
/// program, by the process that started it, with the kind as its one argument.
/// The command line is not kept, since it may hold a secret.
pub fn command_record(run: &str, seq: u64, mode: Mode, c: &crate::commands::Told) -> Record {
    let decision = policy::tools::decide(c.class, Some(&c.tag));
    let r = &c.run;
    let target = Target::Process(ProcessInfo { pid: r.token.key.pid, token: r.token, path: r.path.clone(), signing_id: None, team_id: None, code: None });
    let exe = crate::opener::program(r.by.clone().map(std::ffi::OsString::from));
    let asked = Asked { event: EventKind::AuthExec, pid: r.starter.key.pid, token: r.starter, parent: None, exe, target, tag: Some(c.tag.clone()), decision, latency_us: 0 };
    Record { args: vec![c.class.name().to_owned()], ..record(run, seq, mode, asked) }
}

/// What R-045 made of a name a session made or wrote: the decision, the
/// session's tag, and whether it is the last record the session may have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disguised {
    pub decision: Decision,
    pub tag: AgentTag,
    pub last: bool,
}

/// R-045 for an open from a session of the file at `path`: let through and
/// told if its name tells and the open writes it, an access that cannot be
/// told counting as a write. The name is judged first, which reads nothing but
/// the path; the opener's threads are read only for a name that tells, and not
/// at all for a session that has had its records. A hidden folder is told
/// once a session, whatever is written in it. None for any other open.
fn disguise_open(tag: &AgentTag, path: Option<&[u8]>, access: impl FnOnce() -> Access, setting: policy::disguise::Setting, told: &mut crate::disguise::Told) -> Option<Disguised> {
    let path = path?;
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    let decision = policy::disguise::shape(setting, policy::disguise::decide_name_on(Some(tag), path));
    decision.rule?;
    let tell = policy::disguise::tell_of(&decision);
    if told.again(&tag.session, tell, path, true) {
        return None;
    }
    if !told.room(&tag.session) {
        told.over += 1;
        return None;
    }
    access().writes().then(|| Disguised { decision, tag: tag.clone(), last: false })
}

/// The session is told of what [`after_open`] gave for `path`, once that is
/// what the open came to: whether it is the last record it may have.
pub fn told_open(d: &Disguised, path: &[u8], told: &mut crate::disguise::Told) -> bool {
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    told.spend_name(&d.tag.session, policy::disguise::tell_of(&d.decision), path, true)
}

/// [`disguise_open`] for an open that nothing else decided: where another
/// rule gave an answer, its answer stands and nothing is told. A rule asked
/// later may decide over it, so it is told by [`told_open`].
pub fn after_open(decided: Decision, tag: &AgentTag, path: Option<&[u8]>, access: impl FnOnce() -> Access, setting: policy::disguise::Setting, told: &mut crate::disguise::Told) -> Option<Disguised> {
    if decided.rule.is_some() || decided.would == model::Verdict::Deny {
        return None;
    }
    disguise_open(tag, path, access, setting, told)
}

/// Whether an exec's decision is recorded: a refusal, and a decision under a
/// rule that tells, which no rule but R-045 gives (R-012 and R-027 give a
/// rule only with a refusal).
pub fn exec_record(d: &Decision) -> bool {
    d.would == model::Verdict::Deny || d.rule.is_some()
}

/// R-045 for the program a session runs at `path`: what its name and place
/// say first, which read nothing, then, for a path outside the system's
/// folders only, what its first bytes say, read by `head` only then and
/// never for a session that has had its records. None where another rule
/// decided, or nothing tells.
pub fn disguise_exec(
    decided: Decision,
    tag: &AgentTag,
    path: &[u8],
    head: impl FnOnce() -> Vec<u8>,
    ids: &policy::disguise::BuildIds,
    setting: policy::disguise::Setting,
    told: &mut crate::disguise::Told,
) -> Option<Disguised> {
    if decided.rule.is_some() || decided.would == model::Verdict::Deny || !setting.on() {
        return None;
    }
    let by_name = policy::disguise::shape(setting, policy::disguise::decide_exec_on(Some(tag), path, &[], &policy::disguise::BuildIds::EMPTY));
    let room = told.room(&tag.session);
    let decision = match by_name.rule {
        Some(_) => by_name,
        None if room && policy::disguise::wants_head(path) => policy::disguise::shape(setting, policy::disguise::decide_exec_on(Some(tag), path, &head(), ids)),
        None => return None,
    };
    decision.rule?;
    if !room {
        told.over += 1;
        return None;
    }
    Some(Disguised { decision, tag: tag.clone(), last: told.spend(&tag.session) })
}

/// What R-045 makes of a note of a name made or moved into place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoteTell {
    /// Nothing is told.
    No,
    /// The name tells and its writer is no session lineage knows: counted,
    /// never told.
    Unknown,
    Told(Disguised, EventKind),
}

/// R-045 for a note, `path` the folder's path and the name's own bytes, and
/// `moved` whether the name was moved into place rather than made. Only a
/// session's writer is told: one outside every session is not judged, and one
/// no session could be named for is counted. A plain file made by an open was
/// told at the open, so a note tells a folder, a link, a special file and a
/// hard link, and any rename. The writer and the object are read only for a
/// name that tells.
pub fn disguise_note(
    path: &[u8],
    moved: bool,
    writer: impl FnOnce() -> crate::procs::Writer,
    object: impl FnOnce() -> crate::notes::Object,
    setting: policy::disguise::Setting,
    told: &mut crate::disguise::Told,
) -> NoteTell {
    use crate::notes::Object;
    use crate::procs::Writer;
    if !setting.on() || policy::disguise::name_tell(path).is_none() {
        return NoteTell::No;
    }
    let tag = match writer() {
        Writer::Session(t) => t,
        Writer::NoSession => return NoteTell::No,
        Writer::Unknown => {
            told.unknown += 1;
            return NoteTell::Unknown;
        }
    };
    match object() {
        Object::Gone => return NoteTell::No,
        Object::File | Object::Empty if !moved => return NoteTell::No,
        _ => {}
    }
    let decision = policy::disguise::shape(setting, policy::disguise::decide_name_on(Some(&tag), path));
    let tell = policy::disguise::tell_of(&decision);
    if told.again(&tag.session, tell, path, false) {
        return NoteTell::No;
    }
    if !told.room(&tag.session) {
        told.over += 1;
        return NoteTell::No;
    }
    let last = told.spend_name(&tag.session, tell, path, false);
    NoteTell::Told(Disguised { decision, last, tag }, if moved { EventKind::AuthRename } else { EventKind::AuthCreate })
}

/// The journal's line for a record of R-045 where the records go to it: the
/// program and the path are a session's to choose, so each is made visible.
fn disguise_told(d: &Decision, pid: u32, exe: &str, target: &str, tag: &AgentTag) -> Option<String> {
    if d.would != model::Verdict::Log {
        return None;
    }
    let (exe, target) = (crate::telling::visible(exe.as_bytes()), crate::telling::visible(target.as_bytes()));
    Some(format!(
        "{} pid {pid} ({exe}), in a session started by {} ({}), \"{target}\": {}",
        policy::disguise::log_line(),
        tag.kind.describe(),
        tag.session,
        d.reason
    ))
}

#[cfg(test)]
mod disguise_tests {
    use std::cell::Cell;

    use super::*;
    use crate::disguise::Told;
    use crate::notes::Object;
    use crate::procs::Writer;
    use model::{AgentKind, Verdict};
    use policy::disguise::{self, RULE, Setting};

    fn tag(n: u32) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: format!("{n}.1"), root_token: crate::procs::token(n, 1), outer: None }
    }

    fn session(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None }
    }

    fn roots() -> Vec<lineage::RootRule> {
        use lineage::{Matcher, RootRule};
        vec![
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path("/opt/stand-in/agent-sh".into()) },
            RootRule { kind: AgentKind::GeminiCli, matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()) },
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
        ]
    }

    const NAMES: [&str; 5] = ["/home/dev/invoice\u{202e}gpj.sh", "/home/dev/rep\u{200b}ort", "/home/dev/name ", "/tmp/.hidden", "/tmp/work/.cache/x"];

    /// An open whose telling stands.
    fn opened(tag: &AgentTag, path: Option<&[u8]>, access: impl FnOnce() -> Access, setting: Setting, told: &mut Told) -> Option<Disguised> {
        let mut d = disguise_open(tag, path, access, setting, told)?;
        d.last = told_open(&d, path.expect("a name"), told);
        Some(d)
    }

    fn open(path: &str, access: Access, told: &mut Told) -> Option<Disguised> {
        opened(&tag(7), Some(path.as_bytes()), || access, Setting::Told, told)
    }

    #[test]
    fn a_sessions_write_of_each_deceptive_name_is_told_at_the_open() {
        for p in NAMES {
            for access in [Access::Write, Access::Unknown] {
                let mut told = Told::default();
                let d = open(p, access, &mut told).unwrap_or_else(|| panic!("{p} {access:?}"));
                assert_eq!((d.decision.would, d.decision.rule, d.last), (Verdict::Log, Some(RULE), false), "{p}");
                assert!(disguise::tell_of(&d.decision).is_some(), "{p}");
                assert_eq!(told.made, 1);
            }
            let mut told = Told::default();
            assert_eq!(open(p, Access::Read, &mut told), None, "{p} opened for reading is not a make");
            assert_eq!((told.made, told.over), (0, 0));
        }
    }

    #[test]
    fn a_name_that_does_not_tell_is_not_judged_and_its_opener_is_not_read() {
        let asked = Cell::new(0);
        let mut told = Told::default();
        for p in ["/home/dev/main.rs", "/home/dev/.bashrc", "/tmp/x", "/home/dev/caf\u{e9}", "/home/dev/main.rs (deleted)"] {
            assert_eq!(
                opened(&tag(7), Some(p.as_bytes()), || { asked.set(asked.get() + 1); Access::Write }, Setting::Told, &mut told),
                None,
                "{p}"
            );
        }
        assert_eq!(asked.get(), 0);
        assert_eq!(opened(&tag(7), None, || Access::Write, Setting::Told, &mut told), None, "no path");
        assert_eq!(told.made, 0);
    }

    #[test]
    fn a_file_removed_since_is_judged_by_the_name_it_had() {
        let mut told = Told::default();
        let d = open("/home/dev/name  (deleted)", Access::Write, &mut told).expect("told");
        assert_eq!(disguise::tell_of(&d.decision), Some(disguise::Tell::TrailingSpace));
        assert!(open("/home/dev/name (deleted)", Access::Write, &mut told).is_none(), "the end of the name is not a space");
    }

    #[test]
    fn with_the_setting_off_nothing_is_told_and_nothing_counted() {
        let mut told = Told::default();
        let asked = Cell::new(false);
        for p in NAMES {
            assert_eq!(opened(&tag(7), Some(p.as_bytes()), || { asked.set(true); Access::Write }, Setting::Off, &mut told), None, "{p}");
        }
        assert!(!asked.get());
        assert_eq!((told.made, told.over, told.unknown), (0, 0, 0));
    }

    #[test]
    fn a_session_is_told_fifty_times_and_the_rest_are_counted_without_reading_its_opener() {
        let mut told = Told::default();
        let asked = Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            Access::Write
        };
        for i in 1..=50 {
            let d = opened(&tag(7), Some(NAMES[2].as_bytes()), ask, Setting::Told, &mut told).unwrap_or_else(|| panic!("{i}"));
            assert_eq!(d.last, i == 50, "{i}");
        }
        assert_eq!(asked.get(), 50);
        for _ in 0..3 {
            assert_eq!(opened(&tag(7), Some(NAMES[2].as_bytes()), ask, Setting::Told, &mut told), None);
        }
        assert_eq!((told.made, told.over, asked.get()), (50, 3, 50));
        assert!(opened(&tag(8), Some(NAMES[2].as_bytes()), ask, Setting::Told, &mut told).is_some(), "another session has its own");
    }

    /// A repository or an environment in a temporary folder is one telling,
    /// whether an open or a note sees it first, and a program run from it is
    /// told each time.
    #[test]
    fn a_hidden_folder_is_one_telling_and_what_runs_from_it_is_told() {
        let mut told = Told::default();
        let ran = |path: &str, told: &mut Told| {
            disguise_exec(Decision::ALLOW, &tag(7), path.as_bytes(), Vec::new, &disguise::BuildIds::EMPTY, Setting::Told, told).map(|d| disguise::tell_of(&d.decision))
        };
        let folder = |path: &str, told: &mut Told| matches!(note(path, false, Writer::Session(tag(7)), Object::Folder, told), NoteTell::Told(..));
        assert!(open("/tmp/a/.git/HEAD", Access::Read, &mut told).is_none(), "a read tells nothing");
        assert!(open("/tmp/a/.git/HEAD", Access::Write, &mut told).is_some());
        for i in 0..60 {
            assert!(open(&format!("/tmp/a/.git/objects/{i}"), Access::Write, &mut told).is_none(), "{i}");
        }
        assert!(!folder("/tmp/a/.git/refs", &mut told));
        // A folder's note makes no block, so the first write there still does.
        assert!(folder("/tmp/a/.venv", &mut told) && !folder("/tmp/a/.venv/bin", &mut told));
        assert!(open("/tmp/a/.venv/bin/python", Access::Write, &mut told).is_some());
        assert!(open("/tmp/a/.venv/bin/python", Access::Write, &mut told).is_none());
        assert_eq!((told.made, told.over), (3, 0));
        for n in 4..7 {
            assert_eq!(ran("/tmp/a/.venv/bin/python", &mut told), Some(Some(disguise::Tell::HiddenInTemp)));
            assert_eq!(told.made, n);
        }
        assert!(open("/tmp/a/.git/x\u{202e}gpj.sh", Access::Write, &mut told).is_some(), "a deceptive name there is its own telling");
        assert!(folder("/tmp/.b", &mut told), "and so is another folder");
        // A run told first does not quiet a name.
        ran("/tmp/.c/x", &mut told);
        assert!(open("/tmp/.c/x", Access::Write, &mut told).is_some());
    }

    #[test]
    fn another_rules_answer_stands_and_nothing_is_told_over_it() {
        let mut told = Told::default();
        let go = |decided: Decision, told: &mut Told| after_open(decided, &tag(7), Some(NAMES[3].as_bytes()), || Access::Write, Setting::Told, told);
        // A rule asked later decided over it: nothing was told, and the next is.
        assert!(go(Decision::ALLOW, &mut told).is_some() && told.made == 0);
        let d = go(Decision::ALLOW, &mut told).expect("not told yet");
        assert!(!told_open(&d, format!("{} (deleted)", NAMES[3]).as_bytes(), &mut told));
        assert_eq!(go(Decision::ALLOW, &mut told), None, "a hidden folder is told once");
        let refused = Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "x" };
        let told_by_another = Decision { would: Verdict::Log, rule: Some("R-013"), reason: "x" };
        let allowed_with_a_rule = Decision { would: Verdict::Allow, rule: Some("R-022"), reason: "x" };
        let refused_with_none = Decision { would: Verdict::Deny, rule: None, reason: "x" };
        for d in [refused, told_by_another, allowed_with_a_rule, refused_with_none] {
            assert_eq!(go(d, &mut told), None, "{d:?}");
        }
        assert_eq!(told.made, 1);
    }

    fn note(path: &str, moved: bool, writer: Writer, object: Object, told: &mut Told) -> NoteTell {
        disguise_note(path.as_bytes(), moved, || writer, || object, Setting::Told, told)
    }

    #[test]
    fn a_note_tells_what_no_open_saw_and_a_session_alone() {
        let session = || Writer::Session(tag(7));
        for (object, moved, want) in [
            (Object::Folder, false, Some(EventKind::AuthCreate)),
            (Object::Link, false, Some(EventKind::AuthCreate)),
            (Object::Special, false, Some(EventKind::AuthCreate)),
            (Object::LinkedFile, false, Some(EventKind::AuthCreate)),
            (Object::File, false, None),
            (Object::Empty, false, None),
            (Object::Gone, false, None),
            (Object::File, true, Some(EventKind::AuthRename)),
            (Object::Empty, true, Some(EventKind::AuthRename)),
            (Object::Folder, true, Some(EventKind::AuthRename)),
            (Object::Gone, true, None),
        ] {
            let mut told = Told::default();
            match (note(NAMES[0], moved, session(), object, &mut told), want) {
                (NoteTell::Told(d, event), Some(w)) => {
                    assert_eq!((event, d.decision.rule, d.decision.would), (w, Some(RULE), Verdict::Log), "{object:?} {moved}");
                    assert_eq!(told.made, 1);
                }
                (NoteTell::No, None) => assert_eq!(told.made, 0, "{object:?} {moved}"),
                (got, want) => panic!("{object:?} moved {moved}: {got:?}, wanted {want:?}"),
            }
        }
    }

    #[test]
    fn a_writer_outside_every_session_is_never_told_and_an_unknown_one_is_counted_alone() {
        let mut told = Told::default();
        let read = Cell::new(false);
        let object = || {
            read.set(true);
            Object::Folder
        };
        assert_eq!(disguise_note(NAMES[0].as_bytes(), false, || Writer::NoSession, object, Setting::Told, &mut told), NoteTell::No);
        assert!(!read.get(), "no object is read for a writer outside every session");
        assert_eq!((told.made, told.over, told.unknown), (0, 0, 0));
        assert_eq!(disguise_note(NAMES[0].as_bytes(), false, || Writer::Unknown, object, Setting::Told, &mut told), NoteTell::Unknown);
        assert!(!read.get());
        assert_eq!((told.made, told.over, told.unknown), (0, 0, 1));
    }

    #[test]
    fn a_name_that_does_not_tell_reads_neither_its_writer_nor_its_object() {
        let mut told = Told::default();
        let read = Cell::new(false);
        let r = disguise_note(
            b"/home/dev/main.rs",
            false,
            || {
                read.set(true);
                Writer::Session(tag(7))
            },
            || Object::Folder,
            Setting::Told,
            &mut told,
        );
        assert_eq!((r, read.get()), (NoteTell::No, false));
        let off = disguise_note(
            NAMES[0].as_bytes(),
            false,
            || {
                read.set(true);
                Writer::Session(tag(7))
            },
            || Object::Folder,
            Setting::Off,
            &mut told,
        );
        assert_eq!((off, read.get(), told.made), (NoteTell::No, false, 0));
    }

    #[test]
    fn a_session_told_by_notes_has_the_same_cap_as_at_the_open() {
        let mut told = Told::default();
        for i in 1..=50 {
            match note(NAMES[0], true, Writer::Session(tag(7)), Object::File, &mut told) {
                NoteTell::Told(d, _) => assert_eq!(d.last, i == 50),
                other => panic!("{i}: {other:?}"),
            }
        }
        assert_eq!(note(NAMES[0], true, Writer::Session(tag(7)), Object::File, &mut told), NoteTell::No);
        assert_eq!((told.made, told.over), (50, 1));
        assert!(open(NAMES[1], Access::Write, &mut told).is_none(), "the same session's cap is shared by both paths");
        assert_eq!(told.over, 2);
    }

    #[test]
    fn the_journals_lines_say_the_rule_and_make_what_a_session_chose_visible() {
        let d = opened(&tag(7), Some("/home/dev/in\nvoice\u{202e}gpj.sh ".as_bytes()), || Access::Write, Setting::Told, &mut Told::default()).unwrap().decision;
        for mode in [Mode::Enforce, Mode::Observe] {
            assert_eq!(told_plain(&d, mode), Some(format!("Told of a disguised name or program (rule {RULE}).")));
        }
        let line = told(&d, Mode::Enforce, 4321, "/usr/bin/pyth\u{202e}on3", "/home/dev/in\nvoice\u{202e}gpj.sh ", &tag(7)).expect("told");
        assert!(line.starts_with(&format!("Told of a disguised name or program (rule {RULE}). pid 4321 (")), "{line}");
        assert!(!line.contains(['\n', '\u{202e}']) && line.contains("\\u{202E}") && line.contains("\\u{A}"), "{line}");
        assert!(line.contains("in a session started by Claude Code (7.1)") && line.ends_with(&format!("\": {}", d.reason)), "{line}");
        assert!(line.contains("gpj.sh \""), "a space at the end is shown by the quotation mark after it: {line}");
        let other = Decision { would: Verdict::Log, rule: Some(policy::persist::RULE), reason: "x" };
        assert_eq!((told(&other, Mode::Enforce, 1, "x", "y", &tag(7)), told_plain(&other, Mode::Enforce)), (None, None));
        let refused = Decision { would: Verdict::Deny, rule: Some(RULE), reason: "x" };
        assert_eq!((told(&refused, Mode::Enforce, 1, "x", "y", &tag(7)), told_plain(&refused, Mode::Enforce)), (None, None));
    }

    #[test]
    fn a_record_of_the_rule_names_its_tell_and_no_other_record_names_one() {
        let d = opened(&tag(7), Some(NAMES[2].as_bytes()), || Access::Write, Setting::Told, &mut Told::default()).unwrap().decision;
        let asked = |decision| Asked {
            event: EventKind::AuthOpen,
            pid: 7,
            token: crate::procs::token(7, 1),
            parent: None,
            exe: "/bin/sh".into(),
            target: Target::File { path: NAMES[2].into(), alias_of: None },
            tag: Some(tag(7)),
            decision,
            latency_us: 0,
        };
        let r = record("run", 1, Mode::Enforce, asked(d));
        assert_eq!((r.rule.as_deref(), r.args.as_slice(), r.would), (Some(RULE), &[disguise::Tell::TrailingSpace.name().to_owned()][..], Verdict::Log));
        assert_eq!(r.sent, model::Answer::Allow);
        let other = record("run", 1, Mode::Enforce, asked(Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "x" }));
        assert!(other.args.is_empty());
    }

    fn run(path: &str, decided: Decision, setting: Setting, told: &mut Told, heads: &Cell<u32>) -> Option<Disguised> {
        disguise_exec(
            decided,
            &tag(7),
            path.as_bytes(),
            || {
                heads.set(heads.get() + 1);
                Vec::new()
            },
            &policy::disguise::BuildIds::EMPTY,
            setting,
            told,
        )
    }

    #[test]
    fn a_sessions_run_from_each_place_and_under_each_name_that_tells_is_told() {
        use disguise::Tell;
        for (path, want) in [
            ("/dev/shm/x", Tell::MemoryBacked),
            ("/home/dev/report.pdf", Tell::DocumentName),
            ("/tmp/sshd", Tell::SystemNameInTemp),
            ("/home/dev/.cache/bin/sshd", Tell::SystemNameInTemp),
            ("/tmp/.hidden", Tell::HiddenInTemp),
            ("/home/dev/invoice\u{202e}gpj", Tell::BidiControl),
            ("/home/dev/rep\u{200b}ort", Tell::InvisibleCharacter),
            ("/home/dev/name ", Tell::TrailingSpace),
        ] {
            let (mut told, heads) = (Told::default(), Cell::new(0));
            let d = run(path, Decision::ALLOW, Setting::Told, &mut told, &heads).unwrap_or_else(|| panic!("{path}"));
            assert_eq!((d.decision.would, d.decision.rule, disguise::tell_of(&d.decision)), (Verdict::Log, Some(RULE), Some(want)), "{path}");
            assert_eq!((told.made, heads.get()), (1, 0), "{path}: told by its name or place, nothing read");
        }
    }

    #[test]
    fn a_run_that_does_not_tell_is_not_and_reads_a_head_only_outside_the_systems_folders() {
        for (path, reads) in [
            ("/home/dev/work/run.sh", 1),
            ("/home/dev/work/main", 1),
            ("/usr/sbin/sshd", 0),
            ("/usr/bin/python3", 0),
            ("/tmp/.X11-unix/X0", 1),
            ("/opt/tool/bin/tool", 0),
        ] {
            let (mut told, heads) = (Told::default(), Cell::new(0));
            assert_eq!(run(path, Decision::ALLOW, Setting::Told, &mut told, &heads), None, "{path}");
            assert_eq!((told.made, told.over, heads.get()), (0, 0, reads), "{path}");
        }
    }

    #[test]
    fn another_rules_answer_to_a_run_stands_and_the_setting_off_judges_none() {
        let (mut told, heads) = (Told::default(), Cell::new(0));
        let refused = Decision { would: Verdict::Deny, rule: Some(policy::START_AGENT.rule), reason: "x" };
        let privilege = Decision { would: Verdict::Deny, rule: Some(policy::privilege::RULE), reason: "x" };
        let other = Decision { would: Verdict::Log, rule: Some("R-013"), reason: "x" };
        for d in [refused, privilege, other] {
            assert_eq!(run("/dev/shm/x", d, Setting::Told, &mut told, &heads), None, "{d:?}");
        }
        assert_eq!(run("/dev/shm/x", Decision::ALLOW, Setting::Off, &mut told, &heads), None);
        assert_eq!((told.made, told.over, heads.get()), (0, 0, 0));
        assert!(run("/dev/shm/x", Decision::ALLOW, Setting::Told, &mut told, &heads).is_some());
    }

    #[test]
    fn a_session_that_has_had_its_records_is_told_no_more_of_its_runs_and_reads_no_head() {
        let (mut told, heads) = (Told::default(), Cell::new(0));
        for i in 1..=50 {
            let d = run("/tmp/sshd", Decision::ALLOW, Setting::Told, &mut told, &heads).unwrap_or_else(|| panic!("{i}"));
            assert_eq!(d.last, i == 50);
        }
        assert_eq!(run("/tmp/sshd", Decision::ALLOW, Setting::Told, &mut told, &heads), None);
        assert_eq!((told.made, told.over), (50, 1));
        assert_eq!(run("/home/dev/work/run.sh", Decision::ALLOW, Setting::Told, &mut told, &heads), None);
        assert_eq!((told.over, heads.get()), (1, 0), "a run that does not tell is not counted, and no head is read for it");
        assert!(opened(&tag(7), Some(NAMES[2].as_bytes()), || Access::Write, Setting::Told, &mut told).is_none(), "the cap is shared with the open");
    }

    /// `decide::exec` gives a rule only with a refusal, which is why a
    /// decision with a rule may be recorded whatever its verdict: R-012 and
    /// R-027's records are exactly the ones made before.
    #[test]
    fn an_exec_is_recorded_for_a_refusal_and_for_a_rule_that_tells_and_no_other() {
        use policy::privilege::{Run, SetId};
        let roots = roots();
        let mut recorded = 0;
        for kind in [AgentKind::ClaudeCode, AgentKind::GeminiCli, AgentKind::InstallScript, AgentKind::BuildScript] {
            for path in ["/opt/stand-in/agent-sh", "/usr/bin/sudo", "/usr/bin/ls", "/home/dev/work/run.sh", "/dev/shm/x", "/tmp/sshd"] {
                for run in [Run::default(), Run { set_id: Some(SetId::Root), ..Run::default() }, Run { asks_root: true, ..Run::default() }] {
                    for allowed in [true, false] {
                        for tag in [Some(session(kind)), None] {
                            let d = exec(tag.as_ref(), &roots, path, allowed, &run);
                            assert_eq!(d.rule.is_some(), d.would == Verdict::Deny, "{kind:?} {path}: {d:?}");
                            assert_eq!(exec_record(&d), d.would == Verdict::Deny, "{kind:?} {path}: {d:?}");
                            recorded += usize::from(exec_record(&d));
                        }
                    }
                }
            }
        }
        assert!(recorded > 0, "a refusal was among them");
        let told = Decision { would: Verdict::Log, rule: Some(RULE), reason: "x" };
        assert!(exec_record(&told));
        assert!(!exec_record(&Decision::ALLOW));
        assert!(exec_record(&Decision { would: Verdict::Deny, rule: None, reason: "x" }));
    }

    /// A 64-bit little-endian ELF head with one note segment holding a GNU
    /// build identifier of 20 bytes, `n` its first, and `extra` after it.
    fn elf(n: u8, extra: &[u8]) -> Vec<u8> {
        let id: Vec<u8> = (0..20u8).map(|i| n.wrapping_add(i)).collect();
        let mut b = vec![0u8; 0x200];
        b[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        b[64..68].copy_from_slice(&4u32.to_le_bytes());
        b[72..80].copy_from_slice(&0x180u64.to_le_bytes());
        b[96..104].copy_from_slice(&36u64.to_le_bytes());
        b[0x180..0x184].copy_from_slice(&4u32.to_le_bytes());
        b[0x184..0x188].copy_from_slice(&20u32.to_le_bytes());
        b[0x188..0x18c].copy_from_slice(&3u32.to_le_bytes());
        b[0x18c..0x190].copy_from_slice(b"GNU\0");
        b.truncate(0x190);
        b.extend_from_slice(&id);
        b.extend_from_slice(extra);
        b
    }

    fn ran(path: &str, head: Vec<u8>, ids: &policy::disguise::BuildIds, told: &mut Told, reads: &Cell<u32>) -> Option<Disguised> {
        disguise_exec(
            Decision::ALLOW,
            &tag(7),
            path.as_bytes(),
            || {
                reads.set(reads.get() + 1);
                head
            },
            ids,
            Setting::Told,
            told,
        )
    }

    #[test]
    fn a_copy_of_a_system_program_under_another_name_is_told_by_its_head_and_the_same_name_is_not() {
        use policy::disguise::{BuildIds, Tell};
        let ids = BuildIds::from_heads(&[(vec!["curl".into()], elf(1, b""))]);
        let (mut told, reads) = (Told::default(), Cell::new(0));
        let d = ran("/home/dev/work/update", elf(1, b""), &ids, &mut told, &reads).expect("a copy of curl");
        assert_eq!(disguise::tell_of(&d.decision), Some(Tell::SystemCopy));
        assert_eq!((told.made, reads.get()), (1, 1));
        for (path, head, why) in [
            ("/home/dev/work/curl", elf(1, b""), "the same name"),
            ("/home/dev/work/update", elf(2, b""), "another identifier"),
            ("/home/dev/work/update", elf(1, b"")[..0x10].to_vec(), "a head cut short"),
            ("/home/dev/work/update", Vec::new(), "a head that could not be read"),
            ("/home/dev/work/update", b"#!/bin/sh\n".to_vec(), "a script"),
            ("/usr/local/bin/update", elf(1, b""), "a system folder"),
        ] {
            let (mut told, reads) = (Told::default(), Cell::new(0));
            assert_eq!(ran(path, head, &ids, &mut told, &reads), None, "{why}");
            assert_eq!(told.made, 0, "{why}");
        }
        let mut no_note = elf(1, b"");
        no_note[0x180 + 8] = 1;
        let (mut told, reads) = (Told::default(), Cell::new(0));
        assert_eq!(ran("/home/dev/work/update", no_note, &ids, &mut told, &reads), None, "an ELF file with no build identifier");
    }

    #[test]
    fn a_synthetic_upx_head_is_told_and_a_plain_elf_is_not() {
        use policy::disguise::{BuildIds, Tell};
        let ids = BuildIds::EMPTY;
        let (mut told, reads) = (Told::default(), Cell::new(0));
        let mut packed = elf(9, b"");
        packed.extend_from_slice(b"..UPX!..");
        let d = ran("/home/dev/work/tool", packed, &ids, &mut told, &reads).expect("packed");
        assert_eq!(disguise::tell_of(&d.decision), Some(Tell::Packed));
        assert_eq!(ran("/home/dev/work/tool", elf(9, b""), &ids, &mut told, &reads), None);
        assert_eq!(told.made, 1);
    }

    #[test]
    fn a_truncated_or_oversized_head_is_no_tell_and_no_panic() {
        use policy::disguise::BuildIds;
        let ids = BuildIds::from_heads(&[(vec!["curl".into()], elf(1, b""))]);
        let good = elf(1, b"");
        for cut in 0..good.len() {
            let (mut told, reads) = (Told::default(), Cell::new(0));
            assert_eq!(ran("/home/dev/work/update", good[..cut].to_vec(), &ids, &mut told, &reads), None, "cut at {cut}");
        }
        let mut big = good.clone();
        big.resize(8 * policy::disguise::MAX_HEAD, 0);
        let (mut told, reads) = (Told::default(), Cell::new(0));
        assert!(ran("/home/dev/work/update", big.clone(), &ids, &mut told, &reads).is_some(), "an oversized head is read to its bound, and the identifier in it is found");
        let mut late = vec![0u8; 8 * policy::disguise::MAX_HEAD];
        late[..good.len()].copy_from_slice(&good);
        late[policy::disguise::MAX_HEAD + 10..policy::disguise::MAX_HEAD + 14].copy_from_slice(b"UPX!");
        let (mut told, reads) = (Told::default(), Cell::new(0));
        assert!(ran("/home/dev/work/tool", late, &policy::disguise::BuildIds::EMPTY, &mut told, &reads).is_none(), "a marker past the bound is not read");
    }

    #[test]
    fn a_head_is_read_after_a_name_and_place_test_says_it_is_worth_it_and_never_otherwise() {
        use policy::disguise::BuildIds;
        let ids = BuildIds::from_heads(&[(vec!["curl".into()], elf(1, b""))]);
        for (path, reads) in [
            ("/usr/bin/update", 0),
            ("/opt/x/update", 0),
            ("/dev/shm/update", 0),
            ("/home/dev/report.pdf", 0),
            ("/home/dev/work/update", 1),
        ] {
            let (mut told, n) = (Told::default(), Cell::new(0));
            let _ = ran(path, elf(1, b""), &ids, &mut told, &n);
            assert_eq!(n.get(), reads, "{path}");
        }
    }

    #[test]
    fn a_deceptive_name_changes_nothing_on_the_fail_closed_path() {
        for p in NAMES {
            assert_eq!(late_open(Some(p.as_bytes()), None, None, &[], &[]), Late::Allow, "{p}");
        }
        let roots = vec![];
        for p in ["/dev/shm/x", "/tmp/.hidden", "/home/dev/report.pdf", "/tmp/sshd", "/home/dev/x\u{202e}"] {
            assert!(!late_exec(&roots, Some(p), &policy::privilege::Run::default()), "{p}");
        }
    }
}

/// Whether `path`, the name the kernel gives an opened file, lies in a home
/// folder: below `/home/NAME/`, or below root's `/root/`. The folder itself
/// is no file in it, and `/home/NAME` alone is no home's contents.
pub fn under_a_home(path: &[u8]) -> bool {
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    if let Some(rest) = path.strip_prefix(b"/root/") {
        return !rest.is_empty();
    }
    let Some(rest) = path.strip_prefix(b"/home/") else { return false };
    matches!(rest.iter().position(|b| *b == b'/'), Some(at) if at > 0 && at + 1 < rest.len())
}

/// What the decision log keeps of a session's event that no rule decided,
/// at `level` and beyond what it keeps of decisions: the program a session
/// runs, from `sessions`, and the file it opens under a home folder or in a
/// system place `policy::observed` lists, at `all`. Nothing for a process in
/// no session, whatever the level, and so nothing of what the developer runs.
/// The path is cut as every text a session chose is.
pub fn level_target(level: LogLevel, tag: Option<&AgentTag>, exec: bool, path: Option<&[u8]>, pid: u32, token: ProcessToken) -> Option<(EventKind, Target)> {
    tag?;
    let path = path?;
    let text = || crate::feed::cap_text(String::from_utf8_lossy(path).into_owned(), crate::feed::MAX_TEXT);
    match (level, exec) {
        (LogLevel::Decisions, _) => None,
        (_, true) => Some((EventKind::AuthExec, Target::Process(ProcessInfo { pid, token, path: text(), signing_id: None, team_id: None, code: None }))),
        (LogLevel::All, false) if under_a_home(path) => Some((EventKind::AuthOpen, Target::File { path: text(), alias_of: None })),
        (LogLevel::All, false) if policy::observed::recorded_open(path) => Some((EventKind::AuthOpen, Target::File { path: text(), alias_of: None })),
        (_, false) => None,
    }
}

/// The decision a kept event carries: let through, with no rule, marked
/// worth recording against its session.
pub const KEPT: Decision = Decision { would: model::Verdict::Log, rule: None, reason: "a session event the decision log level keeps" };

/// The record of a session starting: its root's exec, with the folder it
/// started in as the daemon noted it, where it noted one, and the package a
/// script claims.
pub fn started(run: &str, seq: u64, mode: Mode, a: Asked, project: Option<&str>, claimed: Option<ClaimedPackage>) -> Record {
    let mut r = record(run, seq, mode, a);
    r.claimed_package = claimed;
    r.project = project.map(|p| crate::feed::cap_text(p.to_owned(), crate::feed::MAX_TEXT));
    r
}

/// The record of a session's end, by its last process, whose program is not
/// known once it has ended.
pub fn ended(run: &str, seq: u64, mode: Mode, last: ProcessToken, session: AgentTag) -> Record {
    let target = Target::Process(ProcessInfo { pid: last.key.pid, token: last, path: String::new(), signing_id: None, team_id: None, code: None });
    let decision = Decision { would: model::Verdict::Log, rule: None, reason: "a session ends" };
    record(run, seq, mode, Asked { event: EventKind::NotifySessionEnd, pid: last.key.pid, token: last, parent: None, exe: String::new(), target, tag: Some(session), decision, latency_us: 0 })
}

/// The record of a pause or an exception given, ended or run out, found at
/// `at` by the daemon's own process.
pub fn guard_change(run: &str, seq: u64, mode: Mode, (at, target): ::control::guards::Change, daemon: ProcessToken, exe: String) -> Record {
    let decision = Decision { would: model::Verdict::Allow, rule: None, reason: "a pause or an exception changed" };
    let a = Asked { event: EventKind::NotifyGuardChange, pid: daemon.key.pid, token: daemon, parent: None, exe, target, tag: None, decision, latency_us: 0 };
    Record { ts: model::rfc3339_utc(at), ..record(run, seq, mode, a) }
}

/// What the decision log keeps of a file a session creates, at `all` alone:
/// one below a home folder, in a stash place or in a folder
/// `policy::observed` lists, and not inside a build folder below it. `path`
/// is the file's name as the notification group read it, cut as every text a
/// session chose is. A folder is never passed.
pub fn created_target(level: LogLevel, path: &[u8]) -> Option<(EventKind, Target)> {
    if level != LogLevel::All || !policy::observed::recorded_create(path) {
        return None;
    }
    let text = crate::feed::cap_text(String::from_utf8_lossy(path).into_owned(), crate::feed::MAX_TEXT);
    Some((EventKind::AuthCreate, Target::File { path: text, alias_of: None }))
}

/// The creates a session may have recorded in a second.
pub const CREATES_PER_SECOND: u32 = 100;

/// The sessions whose creates are counted at once; past it the one counted
/// longest ago is dropped from the count.
pub const CREATE_SESSIONS: usize = 256;

const CREATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
const CREATES_SAID_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// How many creates of each session are recorded in a second, so that a
/// session making files fast cannot make the log grow as fast. A create past
/// it is counted and dropped, never kept for later, and the count is said at
/// most once a minute. Work is a lookup of the session by name, however many
/// creates there are, and memory is [`CREATE_SESSIONS`] names.
#[derive(Default)]
pub struct CreateBudget {
    /// Each session's start of its second and what it has had in it.
    slots: HashMap<String, (Instant, u32)>,
    /// The sessions counted, the oldest first.
    order: VecDeque<String>,
    /// Every create dropped since the daemon started, which the stats line
    /// reads.
    dropped: Arc<AtomicU64>,
    said: u64,
    said_at: Option<Instant>,
}

/// One create in a session's second: its slot starts a new second once the
/// last has ended, and takes the create if the second has room.
fn within(slot: &mut (Instant, u32), now: Instant, dropped: &AtomicU64) -> bool {
    if now.saturating_duration_since(slot.0) >= CREATE_WINDOW {
        *slot = (now, 0);
    }
    if slot.1 < CREATES_PER_SECOND {
        slot.1 += 1;
        true
    } else {
        dropped.fetch_add(1, Ordering::Relaxed);
        false
    }
}

impl CreateBudget {
    /// Whether the session `session` may have one more create recorded at
    /// `now`: at most [`CREATES_PER_SECOND`] in each second from its first.
    pub fn admit(&mut self, session: &str, now: Instant) -> bool {
        if let Some(slot) = self.slots.get_mut(session) {
            return within(slot, now, &self.dropped);
        }
        if self.order.len() >= CREATE_SESSIONS
            && let Some(oldest) = self.order.pop_front()
        {
            self.slots.remove(&oldest);
        }
        self.order.push_back(session.to_owned());
        let slot = self.slots.entry(session.to_owned()).or_insert((now, 0));
        within(slot, now, &self.dropped)
    }

    /// The count the stats line reads.
    pub fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped)
    }

    /// The creates dropped since this last gave one to say, if any and at
    /// least a minute has passed since it last did.
    pub fn say_drops(&mut self, now: Instant) -> Option<u64> {
        let all = self.dropped.load(Ordering::Relaxed);
        let new = all.saturating_sub(self.said);
        if new == 0 || self.said_at.is_some_and(|at| now.saturating_duration_since(at) < CREATES_SAID_EVERY) {
            return None;
        }
        self.said = all;
        self.said_at = Some(now);
        Some(new)
    }

    #[cfg(test)]
    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn sessions(&self) -> usize {
        self.slots.len()
    }
}

/// The words in which the creates not recorded are said.
pub fn creates_dropped_line(count: u64) -> String {
    format!(
        "decision log: {count} files that sessions created were not recorded since this was last said, since a session made more than {CREATES_PER_SECOND} in a second; said at most once a minute, and counted in the stats line"
    )
}

/// The programs a session may have recorded in a second, the runs of any one of
/// them, and the runs of all of them after each one's first: a loop, of one
/// program or of many, must neither turn the log over nor take the room of the
/// others the session runs.
pub const PROGRAMS_PER_SECOND: u32 = 100;
pub const REPEATS_PER_SECOND: u32 = 10;
pub const ALL_REPEATS_PER_SECOND: u32 = 50;

/// A session's second.
struct ProgramSecond {
    from: Instant,
    all: u32,
    repeats: u32,
    /// The runs of each program, of which there are no more than
    /// [`PROGRAMS_PER_SECOND`].
    of: HashMap<String, u32>,
}

impl ProgramSecond {
    fn new(from: Instant) -> Self {
        ProgramSecond { from, all: 0, repeats: 0, of: HashMap::new() }
    }
}

/// How many of the programs each session runs, and of the starts and ends of
/// sessions within it, are recorded in a second. What is past it is dropped
/// and counted, as [`CreateBudget`] does. A script's session is counted as the
/// one it was started in. An agent started in a remote login has a count of
/// its own, as its tag names no session further out.
#[derive(Default)]
pub struct ProgramBudget {
    slots: HashMap<String, ProgramSecond>,
    order: VecDeque<String>,
    dropped: u64,
    /// The session the last of them was dropped from.
    last: String,
    said_at: Option<Instant>,
}

impl ProgramBudget {
    pub fn admit(&mut self, tag: &AgentTag, path: &str, now: Instant) -> bool {
        self.room(tag, Some(path), now)
    }

    /// Whether the start or the end of the session `tag` may be recorded. Each
    /// takes the room of a repeat, so a loop of scripts leaves the room that a
    /// loop of programs does.
    pub fn admit_session(&mut self, tag: &AgentTag, now: Instant) -> bool {
        self.room(tag, None, now)
    }

    fn room(&mut self, tag: &AgentTag, path: Option<&str>, now: Instant) -> bool {
        let session = tag.outer.as_ref().map_or(&tag.session, |o| &o.session);
        if !self.slots.contains_key(session) {
            if self.order.len() >= CREATE_SESSIONS
                && let Some(oldest) = self.order.pop_front()
            {
                self.slots.remove(&oldest);
            }
            self.order.push_back(session.clone());
        }
        let slot = self.slots.entry(session.clone()).or_insert_with(|| ProgramSecond::new(now));
        if now.saturating_duration_since(slot.from) >= CREATE_WINDOW {
            *slot = ProgramSecond::new(now);
        }
        let before = path.map_or(0, |p| slot.of.get(p).copied().unwrap_or(0));
        let repeat = path.is_none() || before > 0;
        if slot.all >= PROGRAMS_PER_SECOND || before >= REPEATS_PER_SECOND || (repeat && slot.repeats >= ALL_REPEATS_PER_SECOND) {
            self.dropped += 1;
            self.last.clone_from(session);
            return false;
        }
        slot.all += 1;
        slot.repeats += u32::from(repeat);
        if let Some(p) = path {
            slot.of.insert(p.to_owned(), before + 1);
        }
        true
    }

    /// The runs dropped since this last gave a count, if any, with the session
    /// the last was dropped from, and at most once a minute.
    pub fn say_drops(&mut self, now: Instant) -> Option<(u64, String)> {
        if self.dropped == 0 || self.said_at.is_some_and(|at| now.saturating_duration_since(at) < CREATES_SAID_EVERY) {
            return None;
        }
        self.said_at = Some(now);
        Some((std::mem::take(&mut self.dropped), self.last.clone()))
    }
}

/// The words in which the programs not recorded are said.
pub fn programs_dropped_line(count: u64, session: &str) -> String {
    format!(
        "decision log: {count} programs that sessions ran, or starts and ends of sessions, were not recorded since this was last said, the last of them session {session}'s, since a session ran more than {PROGRAMS_PER_SECOND} in a second, one of them more than {REPEATS_PER_SECOND} times, or programs it had run already and sessions within it more than {ALL_REPEATS_PER_SECOND} times; each was judged as ever; said at most once a minute"
    )
}

/// A create to record, as a session's, with its place: the session and what
/// the record names, where `level` keeps the file, the writer is in a
/// session and the session has room in its second. `writer` is asked only
/// once the file is one the level keeps, so a create elsewhere costs no more
/// than its path's lookup. A writer in no session, and one lineage cannot
/// name, is never recorded: no session is guessed.
pub fn created(level: LogLevel, path: &[u8], writer: impl FnOnce() -> Writer, budget: &mut CreateBudget, now: Instant) -> Option<(AgentTag, EventKind, Target)> {
    let (event, target) = created_target(level, path)?;
    let Writer::Session(tag) = writer() else { return None };
    budget.admit(&tag.session, now).then_some((tag, event, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only what a session asks for is judged by the stand-in.
    #[test]
    fn the_stand_in_judges_a_sessions_asks_alone() {
        for exec in [false, true] {
            assert_eq!(stand_in_judges(Some("/"), exec), StandIn::LetThrough);
        }
        for at in [Some("/s-1.2"), None] {
            assert_eq!(stand_in_judges(at, true), StandIn::ByPrivilege, "{at:?}");
            assert_eq!(stand_in_judges(at, false), StandIn::ByFile, "{at:?}");
        }
    }
    use lineage::Matcher;
    use model::{AgentKind, Verdict};

    fn session(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None }
    }

    /// What R-002 covers in `~/.ssh` on Linux: every open of a name taken for a
    /// key is refused to a session, and fanotify does not tell a read from a
    /// write, so writing one is refused as reading it is. The public names are
    /// not covered, `config` and `authorized_keys` among them, nor the shell
    /// start files: a session's write of `~/.ssh/config`, or of a start file,
    /// is R-013's to judge.
    #[test]
    fn r002_refuses_every_open_of_a_key_but_not_the_public_names() {
        let t = session(AgentKind::ClaudeCode);
        for key in ["/home/dev/.ssh/id_ed25519", "/home/dev/.ssh/work_key", "/home/dev/.ssh/config.bak"] {
            let (p, d) = open(Some(&t), false, Some(key), None);
            assert_eq!((p.map(|p| p.rule), d.would), (Some("R-002"), Verdict::Deny), "{key}");
            // The same decision made for an open that writes, as macOS
            // tells one: refused too.
            let w = policy::decide_open_access(p, Some(&t), &policy::Code::UNKNOWN, &[], true);
            assert_eq!(w.would, Verdict::Deny, "{key}, written");
        }
        for public in ["/home/dev/.ssh/config", "/home/dev/.ssh/authorized_keys", "/home/dev/.ssh/known_hosts", "/home/dev/.bashrc", "/home/dev/.profile"] {
            let (p, d) = open(Some(&t), false, Some(public), None);
            assert_eq!((p, d.would), (None, Verdict::Allow), "{public} is not R-002's");
        }
    }

    fn roots() -> Vec<RootRule> {
        vec![
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path("/opt/stand-in/agent-sh".into()) },
            RootRule { kind: AgentKind::GeminiCli, matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()) },
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
        ]
    }

    /// A file the session keeps readable is let through below a closed
    /// path, by its exact path alone: not a link's target, not another
    /// file there, never a credential, and only where R-026 alone refused.
    #[test]
    fn only_a_readable_file_below_a_closed_path_is_let_through() {
        let closed = ["/home/runner/work/_temp".to_owned()];
        let script = b"/home/runner/work/_temp/0c5e.sh".to_vec();
        let readable = [script.clone()];
        let p = |path: &[u8], alias| protected(Some(path), None, alias, &closed, &[], &[]);
        assert!(readable_open(p(&script, None), Some(&script), None, &readable));
        assert!(!readable_open(p(&script, None), Some(&script), None, &[]), "nothing kept");
        let other = b"/home/runner/work/_temp/git-credentials-1.config";
        assert!(!readable_open(p(other, None), Some(other), None, &readable), "another file there");
        assert!(!readable_open(p(&script, Some(policy::SSH)), Some(&script), Some(policy::SSH), &readable), "a credential by its inode");
        let deleted = b"/home/runner/work/_temp/0c5e.sh (deleted)";
        assert!(!readable_open(p(deleted, None), Some(deleted), None, &readable), "a file removed since");
        assert!(!readable_open(protected(None, None, None, &closed, &[], &[]), None, None, &readable), "no path given");
        let ssh = b"/home/runner/.ssh/id_ed25519".to_vec();
        assert!(!readable_open(p(&ssh, None), Some(&ssh), None, std::slice::from_ref(&ssh)), "a credential's own rule is no closed path's");
        // A credential below a closed folder, named to keep: still refused.
        let home = ["/home/runner".to_owned()];
        assert_eq!(protected(Some(&ssh), None, None, &home, &[], &[]), Some(policy::CLOSED));
        assert!(!readable_open(protected(Some(&ssh), None, None, &home, &[], &[]), Some(&ssh), None, std::slice::from_ref(&ssh)), "a credential kept readable");
    }

    /// The credential index, shared with macOS, keeps each credential by device
    /// and inode, by which git's lock file, given a removed login's number,
    /// would be refused as that login. On Linux a match stands only if the
    /// opened file may be the credential the start's scan found, by its
    /// identity; one with none recorded, or not to be told, stands as before.
    #[test]
    fn a_credential_known_by_inode_is_known_by_its_files_identity() {
        use crate::notes::{Fid, Ident};
        let fid = |n: u8| Fid { fsid: [1; 8], kind: 1, handle: vec![n; 8] };
        let hb = |n: u8, b: i64| Ident { handle: Some(fid(n)), born: Some((b, 0)) };
        let h = |n: u8| Ident::of_handle(fid(n));
        let hit = Some((policy::SSH, "/home/dev/.ssh/id_ed25519"));
        let never = || panic!("the path asked of when the identity decides");
        assert_eq!(credential_still(hit, Some(&hb(1, 100)), || hb(1, 100), never), hit);
        // (a) A reused number, though the credential's own path names it now,
        // as after a rename onto that path: another birth time decides.
        assert_eq!(credential_still(hit, Some(&hb(1, 100)), || hb(2, 200), never), None, "the number given to another file");
        // (b) Its generation changed by its owner: the same birth time.
        assert_eq!(credential_still(hit, Some(&hb(1, 100)), || hb(2, 100), never), hit);
        assert_eq!(credential_still(hit, Some(&hb(1, 100)), || Ident::UNKNOWN, never), hit, "not to be told");
        assert_eq!(credential_still(hit, None, || panic!("no identity recorded, none read"), never), hit);
        assert_eq!(credential_still(None::<(policy::Protected, &str)>, Some(&h(1)), || panic!("no match, none read"), never), None);
        // Only where no birth time can be read does its own path decide.
        assert_eq!(credential_still(hit, Some(&h(1)), || h(2), || true), hit);
        assert_eq!(credential_still(hit, Some(&h(1)), || h(2), || false), None);
    }

    /// A file opened through a mount the daemon does not have is named by its
    /// handle, and a file with a second name outside a closed folder could be
    /// judged by that name alone. Each name the daemon can find is judged, and
    /// the strictest kept: a closed path's, then a credential's place, then a
    /// place where code runs later.
    #[test]
    fn a_file_with_more_than_one_name_is_judged_by_the_strictest() {
        let closed = ["/home/runner/work/_temp".to_owned()];
        let outside: &[u8] = b"/home/runner/work/links/hard";
        let inside: &[u8] = b"/home/runner/work/_temp/git-credentials-1.config";
        assert_eq!(strictest_name(&[outside, inside], &closed), Some(inside));
        assert_eq!(strictest_name(&[inside, outside], &closed), Some(inside));
        let bashrc: &[u8] = b"/home/runner/.bashrc";
        let bind: &[u8] = b"/tmp/guard-bind/.bashrc";
        assert_eq!(strictest_name(&[bind, bashrc], &closed), Some(bashrc), "a place where code runs later");
        assert_eq!(strictest_name(&[bashrc, inside], &closed), Some(inside), "a closed path first");
        let ssh: &[u8] = b"/home/runner/.ssh/id_ed25519";
        assert_eq!(strictest_name(&[bashrc, ssh], &[]), Some(ssh), "a credential's place before a place");
        assert_eq!(strictest_name(&[outside, bind], &closed), Some(outside), "neither: the first, the handle's");
        assert_eq!(strictest_name(&[b"/home/runner/\xff", inside], &closed), Some(inside), "a name not UTF-8");
        assert_eq!(strictest_name(&[b"/home/runner/.bashrc (deleted)", outside], &closed), Some(&b"/home/runner/.bashrc (deleted)"[..]));
        assert_eq!(strictest_name(&[], &closed), None);
    }

    fn every_kind() -> Vec<AgentKind> {
        use AgentKind::*;
        vec![ClaudeCode, Codex, InstallScript, SelfTest, BuildScript, GeminiCli, CopilotCli, OpenCode, CursorAgent, Aider, KiroCli, Cline, OpenClaw, CiStep, Remote, Content, Exposed]
    }

    const HISTORIES: [&str; 6] = [
        "/home/dev/.bash_history",
        "/home/dev/.zsh_history",
        "/root/.bash_history",
        "/home/dev/.local/share/fish/fish_history",
        "/home/dev/.python_history",
        "/home/dev/.zsh_sessions/A.session",
    ];

    const ONCE: policy::footholds::Setting = policy::footholds::Setting::Refused;

    /// R-044: a session's truncating open of each history file is refused,
    /// whatever kind of session, and so is one whose access cannot be told.
    #[test]
    fn trace_open_refuses_a_sessions_open_for_writing_of_each_history_file() {
        for kind in every_kind() {
            let t = session(kind);
            for path in HISTORIES {
                for access in [Access::Write, Access::Unknown] {
                    let (d, got, shown) = trace_open(Some(&t), Some(path.as_bytes()), || access, ONCE).expect(path);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(policy::traces::RULE)), "{kind:?} {path}");
                    assert_eq!((got, shown.as_str()), (access, path));
                }
            }
        }
        let t = session(AgentKind::ClaudeCode);
        let (d, _, shown) = trace_open(Some(&t), Some(b"/var/log/auth.log (deleted)"), || Access::Write, ONCE).unwrap();
        assert_eq!((d.would, shown.as_str()), (Verdict::Deny, "/var/log/auth.log (deleted)"), "a file removed since it was opened, judged by its name");
        let (d, ..) = trace_open(Some(&t), Some(b"/home/d\xffv/.bash_history"), || Access::Write, ONCE).unwrap();
        assert_eq!(d.would, Verdict::Deny, "a name that is not UTF-8, by its bytes");
    }

    /// The developer's own open of each, and every process outside a
    /// session's, is let through with nothing decided and nothing read.
    #[test]
    fn trace_open_decides_nothing_for_the_developer_and_reads_no_proc() {
        for path in HISTORIES {
            assert!(trace_open(None, Some(path.as_bytes()), || panic!("outside every session, /proc is not read"), ONCE).is_none(), "{path}");
        }
        let t = session(AgentKind::ClaudeCode);
        assert!(trace_open(Some(&t), None, || panic!("no path, no place"), ONCE).is_none(), "no name the kernel could give: R-013's");
    }

    /// A read of a history file by a session is let through, and the call is
    /// read only for a place whose writes are refused.
    #[test]
    fn trace_open_lets_a_read_through_and_reads_the_call_only_for_a_place() {
        let t = session(AgentKind::Codex);
        for path in HISTORIES {
            assert!(trace_open(Some(&t), Some(path.as_bytes()), || Access::Read, ONCE).is_none(), "{path}");
        }
        for path in ["/home/dev/notes.txt", "/var/log/apt/history.log", "/home/dev/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts", "/home/dev/work/.bash_history"] {
            assert!(trace_open(Some(&t), Some(path.as_bytes()), || panic!("{path} is no place whose writes are refused"), ONCE).is_none(), "{path}");
        }
    }

    /// Off judges nothing; told lets the open through, recorded; refused
    /// refuses it; and observe mode records and allows.
    #[test]
    fn trace_open_follows_its_setting_and_the_mode() {
        use policy::footholds::Setting;
        let t = session(AgentKind::Aider);
        let path = Some(&b"/home/dev/.bash_history"[..]);
        assert!(trace_open(Some(&t), path, || panic!("off reads nothing"), Setting::Off).is_none());
        let (told, ..) = trace_open(Some(&t), path, || Access::Write, Setting::Told).unwrap();
        assert_eq!((told.would, told.rule), (Verdict::Log, Some(policy::traces::RULE)));
        assert_eq!(told.would.answer(Mode::Enforce), Answer::Allow);
        assert!(told_line(&told, Mode::Enforce).is_none(), "told is a record, not a refusal's line");
        let (refused, ..) = trace_open(Some(&t), path, || Access::Write, Setting::Refused).unwrap();
        assert_eq!(refused.would.answer(Mode::Enforce), Answer::Deny);
        assert_eq!(refused.would.answer(Mode::Observe), Answer::Allow, "observe mode allows");
        let line = told_line(&refused, Mode::Observe).unwrap();
        assert!(line.starts_with("would have refused the write of /home/dev/.bash_history") && line.ends_with("(observe: allowed)"), "{line}");
        let line = told_line(&refused, Mode::Enforce).unwrap();
        assert!(line.starts_with("refused the write of /home/dev/.bash_history by pid 42 (/bin/sh), in a session started by Aider (200.3), under R-044: "), "{line}");
        let plain = told_plain(&refused, Mode::Enforce).unwrap();
        assert!(plain.starts_with("refused a write in a session, under R-044: ") && plain.contains("command history"), "{plain}");
        assert!(told_plain(&refused, Mode::Observe).unwrap().ends_with("(observe: allowed)"));
        assert_eq!(told_plain(&told, Mode::Enforce), None);
    }

    fn told_line(d: &Decision, mode: Mode) -> Option<String> {
        told(d, mode, 42, "/bin/sh", "/home/dev/.bash_history", &session(AgentKind::Aider))
    }

    /// The fail-closed path adds nothing for R-044: a late open of each
    /// place, whoever asks, is let through, and none is a place that runs
    /// code later.
    #[test]
    fn the_late_path_is_unchanged_by_the_traces_rule() {
        for path in HISTORIES.into_iter().chain(["/var/log/auth.log", "/var/log/wtmp", "/home/dev/.procmailrc", "/home/dev/.ssh/known_hosts"]) {
            assert_eq!(late_open(Some(path.as_bytes()), None, None, &[], &[]), Late::Allow, "{path}");
            assert!(!late_planting(Some(path.as_bytes()), || panic!("{path} is no place that runs code later"), || true), "{path}");
        }
        // A mail spool is a place of R-044's and a key of R-101's, which
        // decides it late by who asks.
        let spool = Some(&b"/var/mail/dev"[..]);
        assert_eq!(late_open(spool, None, None, &[], &[]), Late::System);
        assert!(!late_planting(spool, || panic!("no place that runs code later"), || true));
        // A mail store in a home is also a credential (R-100), refused late to
        // a requester not shown outside every session.
        assert_eq!(late_open(Some(&b"/home/dev/Maildir/new/1"[..]), None, None, &[], &[]), Late::Mail);
    }

    /// A path two rules name is decided by the first the open chain asks, which
    /// the daemon's source puts in this order: the credentials (R-101 among them),
    /// Guard's own files, what scripts read (R-022), the records of what happened
    /// (R-044), the places that run code later (R-013), the history writes
    /// (R-100), the disguised names (R-045) and the counted opens (R-014). So a
    /// history file is refused under R-044 though R-100 would tell the same
    /// write, and is R-100's only where R-044 is off; and a password file R-013
    /// names too is the credential's, told as R-101.
    #[test]
    fn a_path_two_rules_name_is_decided_by_the_first_one_asked() {
        use policy::footholds::Setting;
        let t = session(AgentKind::ClaudeCode);
        let path = Some(&b"/home/dev/.bash_history"[..]);
        let (refused, ..) = trace_open(Some(&t), path, || Access::Write, Setting::Refused).expect("R-044 decides it");
        assert_eq!((refused.would, refused.rule), (Verdict::Deny, Some(policy::traces::RULE)));
        let (told, ..) = history_write(&Homes::default(), &mut policy::persist::Told::default(), &t, path, || Access::Write, policy::records::History::Told).expect("R-100 would tell it");
        assert_eq!((told.would, told.rule), (Verdict::Log, Some(policy::records::RULE)));
        assert!(trace_open(Some(&t), path, || panic!("off reads nothing"), Setting::Off).is_none(), "R-044 off leaves it to R-100");
        let opasswd = "/etc/security/opasswd";
        assert!(policy::persist::planted_on(Platform::Linux, opasswd).is_some(), "R-013 names it too");
        let (p, d) = open(Some(&t), false, Some(opasswd), None);
        let (p, d) = system_shape(p, d, Setting::Refused);
        assert_eq!((p.map(|p| p.rule), d.rule, d.would), (Some(policy::system::RULE), Some(policy::system::RULE), Verdict::Log));
        let daemon = include_str!("daemon.rs");
        let production = &daemon[..daemon.find("#[cfg(test)]").unwrap_or(daemon.len())];
        let order = [
            "decide::system_shape(p, d, config.system_secrets)",
            "policy::tamper::decide_linux_open(n, by_inode",
            "decide::script_read_in(&reads_homes",
            "lock(&trace_state).open_aliased(Some(t)",
            "decide::planting_settled(t, name, known",
            "decide::history_write(&reads_homes",
            "decide::known_hosts_emptied(&mut once_told, t, name, || opener.empties()",
            "decide::history_read(&reads_homes, &mut once_told, t, name, || opener.reads()",
            "crate::disguise::open(decided, t, name",
            "bulk_open(t, name, fd",
        ];
        let at: Vec<usize> = order.iter().map(|w| production.find(w).unwrap_or_else(|| panic!("{w}"))).collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "{at:?}");
    }

    /// R-014: a refused rm of a home folder is refused each library its loader
    /// opens, before any other rule is asked of the open, and is recorded
    /// once, as the delete of the folder, by the answer that was sent.
    #[test]
    fn an_rm_of_a_home_is_refused_what_its_loader_opens() {
        for (path, loads) in [
            ("/etc/ld.so.cache", false),
            ("/etc/ld.so.preload", false),
            ("/usr/lib/aarch64-linux-gnu/libc.so.6", true),
            ("/lib/ld-musl-aarch64.so.1", true),
            ("/usr/lib/locale/locale-archive", false),
            ("/home/dev/x.so/notes", false),
            ("/usr/bin/rm", false),
        ] {
            assert_eq!(opens_a_library(name(path)), loads, "{path}");
        }
        assert!(!opens_a_library(None));
        let daemon = include_str!("daemon.rs");
        let order = [
            "behind = drain_until(|| drain_once!(Some(key)), || watchdog.still_waiting(key), read_ns)",
            "procs.tag_thread(pid, tid)",
            ".and_then(|t| procs.home_rm(tok, |at| notes.as_ref().is_some_and(|n| n.folders.made_by(t, at)) || policy::bulk::home::a_steps_keys(t, at)))",
            ".filter(|_| decide::opens_a_library(path_of(fd).as_deref().map(OsStrExt::as_bytes)))",
            "(Some(_), false) if let Some((at, said)) = &home_rm => {",
            "decide::open_bound(",
            "if ours && home_rm.is_some() {\n            procs.say_home_rm(tok);",
        ];
        let at: Vec<usize> = order.iter().map(|w| daemon.find(w).unwrap_or_else(|| panic!("{w}"))).collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "{at:?}");
        assert!(daemon.contains("procs.use_homes(Arc::clone(&reads_homes));"));
    }

    /// What `guard-setup.sh status`, `guard coverage` and the pages say of R-100's
    /// tell of a history write follows from the order above: R-044 decides a
    /// history in `/home` or `/root` first, refused or told, so R-100's tell is
    /// reached only with R-044 off and for a history in a home R-044 does not
    /// name; and the status line names R-044 and that other home.
    #[test]
    fn the_words_for_the_history_tell_follow_the_order_of_the_two_rules() {
        use policy::footholds::Setting;
        let t = session(AgentKind::ClaudeCode);
        let homes = Homes::new([("/var/home/dev".to_owned(), "/var/home/dev".to_owned())]);
        // Which rule makes the decision for a session's write: R-044's, or, if
        // it decides nothing, R-100's tell.
        let decided_by = |path: &str, traces: Setting| -> &'static str {
            if trace_open(Some(&t), name(path), || Access::Write, traces).is_some() {
                return "R-044";
            }
            match history_write(&homes, &mut policy::persist::Told::default(), &t, name(path), || Access::Write, policy::records::History::Told) {
                Some(_) => "R-100",
                None => "neither",
            }
        };
        for path in ["/home/dev/.bash_history", "/root/.zsh_history", "/home/dev/.python_history", "/home/dev/.local/share/fish/fish_history"] {
            for traces in [Setting::Refused, Setting::Told] {
                assert_eq!(decided_by(path, traces), "R-044", "{path} {traces:?}");
            }
            assert_eq!(decided_by(path, Setting::Off), "R-100", "{path}: with traces off the tell is made for each file");
        }
        for traces in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(decided_by("/var/home/dev/.bash_history", traces), "R-100", "a home R-044 does not name: {traces:?}");
        }
        let script = include_str!("../../../packaging/linux/guard-setup.sh");
        let status = &script[script.find("history_status() {").expect("the status function")..];
        let status = &status[..status.find("\n}\n").expect("its end")];
        for words in ["traces (R-044)", "in /home or /root", "only for a history in another home", "is refused by it", "is let through and told by it"] {
            assert!(status.contains(words), "status does not say {words:?}");
        }
        let usage = include_str!("config.rs");
        assert!(usage.contains("judges a history in /home or /root first, so with --traces refused, the") && usage.contains("this tell is made only for a history in another home"), "the daemon's usage says it");
    }

    #[test]
    fn a_session_is_refused_every_credential_and_the_developer_none() {
        let agent = session(AgentKind::ClaudeCode);
        let script = session(AgentKind::InstallScript);
        for path in ["/home/dev/.ssh/id_ed25519", "/home/dev/.aws/credentials", "/root/.npmrc", "/home/dev/.config/gh/hosts.yml"] {
            for tag in [&agent, &script] {
                let (p, d) = open(Some(tag), false, Some(path), None);
                assert!(p.is_some(), "{path}");
                assert_eq!(d.would, Verdict::Deny, "{path}");
            }
            let (_, d) = open(None, false, Some(path), None);
            assert_eq!((d.would, d.rule.is_some()), (Verdict::Allow, true), "{path}");
        }
        let (p, d) = open(Some(&agent), false, Some("/home/dev/project/src/main.rs"), None);
        assert_eq!((p, d.would), (None, Verdict::Allow));
        // Another name for a protected file, known by its inode.
        let (p, d) = open(Some(&agent), false, Some("/tmp/innocent"), Some(policy::SSH));
        assert_eq!((p, d.would, d.rule), (Some(policy::SSH), Verdict::Deny, Some("R-002")));
        // An open whose path could not be read is decided by its inode alone.
        assert_eq!(open(Some(&agent), false, None, None).1.would, Verdict::Allow);
    }

    #[test]
    fn a_script_may_not_start_an_agent_but_an_agent_or_the_developer_may() {
        let script = session(AgentKind::InstallScript);
        let agent = session(AgentKind::ClaudeCode);
        let plain = Run::default();
        let d = exec(Some(&script), &roots(), "/opt/stand-in/agent-sh", false, &plain);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-012")));
        let gemini = "/usr/lib/node_modules/@google/gemini-cli/bundle/gemini.js";
        assert_eq!(exec(Some(&script), &roots(), gemini, false, &plain).would, Verdict::Deny);
        assert_eq!(exec(Some(&script), &roots(), "/usr/bin/cat", false, &plain).would, Verdict::Log);
        assert_eq!(exec(Some(&agent), &roots(), "/opt/stand-in/agent-sh", false, &plain).would, Verdict::Log);
        assert_eq!(exec(None, &roots(), "/opt/stand-in/agent-sh", false, &plain).would, Verdict::Allow);
        // The install script rule names no agent.
        assert!(!starts_agent(&roots(), "/usr/bin/sh"));
        // A CI step's own start of an agent only
        // where its workflow allows agents; a script's never.
        let step = session(AgentKind::CiStep);
        assert_eq!(exec(Some(&step), &roots(), "/opt/stand-in/agent-sh", false, &plain).would, Verdict::Deny);
        assert_eq!(exec(Some(&step), &roots(), "/opt/stand-in/agent-sh", true, &plain).would, Verdict::Log);
        assert_eq!(exec(Some(&script), &roots(), "/opt/stand-in/agent-sh", true, &plain).would, Verdict::Deny);
    }

    /// OpenCode's npm package runs its own program with `--version` as npm
    /// installs it, and the install fails where that fails. A package's
    /// install script may run it, which leaves it in the script's session;
    /// no other install of OpenCode, no other agent and no other session.
    #[test]
    fn opencodes_npm_package_may_check_its_own_program_as_it_is_installed() {
        let roots: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).expect("a root")).collect();
        let plain = Run::default();
        let script = session(AgentKind::InstallScript);
        for path in [
            "/home/dev/.npm-global/lib/node_modules/opencode-ai/bin/opencode.exe",
            "/home/dev/.nvm/versions/node/v24.1.0/lib/node_modules/@opencode/cli/bin/opencode.exe",
            "/home/dev/work/app/node_modules/opencode-ai/bin/opencode.exe",
        ] {
            assert!(starts_agent(&roots, path), "{path}");
            assert_ne!(exec(Some(&script), &roots, path, false, &plain).would, Verdict::Deny, "{path}");
            for other in [AgentKind::BuildScript, AgentKind::CiStep] {
                assert_eq!(exec(Some(&session(other)), &roots, path, false, &plain).rule, Some("R-012"), "{path}, {other:?}");
            }
        }
        for path in ["/home/dev/.opencode/bin/opencode", "/home/dev/.npm-global/lib/node_modules/@github/copilot-linux-x64/copilot", "/home/dev/.local/bin/kiro-cli"] {
            let d = exec(Some(&script), &roots, path, false, &plain);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-012")), "{path}");
        }
    }

    /// Each program its own maker's installer keeps in a home owns its
    /// agent's login there; a program of the name anywhere else does not.
    #[test]
    fn an_agent_in_its_own_installers_folder_owns_its_login() {
        let owns = |kind, exe: &str| why_not_own(kind, exe, false, None, Some(true)).is_none();
        for (kind, exe) in [
            (AgentKind::OpenCode, "/home/dev/.opencode/bin/opencode"),
            (AgentKind::OpenCode, "/home/dev/.npm-global/lib/node_modules/opencode-ai/bin/opencode.exe"),
            (AgentKind::CopilotCli, "/home/dev/.local/bin/copilot"),
            (AgentKind::CopilotCli, "/home/dev/.npm-global/lib/node_modules/@github/copilot/node_modules/@github/copilot-linux-x64/copilot"),
            (AgentKind::KiroCli, "/home/dev/.local/bin/kiro-cli"),
            (AgentKind::KiroCli, "/home/dev/.local/bin/kiro-cli-chat"),
            (AgentKind::KiroCli, "/home/dev/.local/bin/qchat"),
            (AgentKind::Cline, "/home/dev/.npm-global/lib/node_modules/cline/bin/.cline"),
        ] {
            assert!(owns(kind, exe), "{exe}");
            assert!(!owns(AgentKind::Codex, exe), "{exe}: another agent's");
            let name = exe.rsplit('/').next().unwrap();
            assert!(!owns(kind, &format!("/home/dev/work/app/{name}")), "{name} in a project");
            assert!(!owns(kind, &format!("/tmp/{name}")), "{name} in /tmp");
            assert!(why_not_own(kind, &format!("/usr/local/bin/{name}"), true, None, Some(true)).is_none(), "{name}, root's");
        }
        for (kind, exe) in [
            (AgentKind::Cline, "/usr/bin/node"),
            (AgentKind::OpenClaw, "/usr/bin/node"),
            (AgentKind::CursorAgent, "/home/dev/.local/share/cursor-agent/versions/2026.12.29-c9d2c23/node"),
            (AgentKind::Aider, "/home/dev/.local/share/uv/tools/aider-chat/bin/python"),
        ] {
            assert!(owns(kind, exe), "{kind:?}: an agent that is a script");
        }
    }

    /// R-027: no session may run a program that can raise its privilege,
    /// judged by its file, while the developer may; a script's start of a
    /// coding agent is still refused under R-012 first. The fail-closed
    /// path refuses what could raise privilege whoever asks.
    #[test]
    fn no_session_may_run_a_program_that_raises_privilege() {
        use policy::privilege::SetId;
        let sudo = Run { set_id: Some(SetId::Root), ..Run::default() };
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::CiStep] {
            let d = exec(Some(&session(kind)), &roots(), "/usr/bin/sudo", true, &sudo);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-027")), "{kind:?}");
        }
        let run0 = Run { asks_root: true, ..Run::default() };
        assert_eq!(exec(Some(&session(AgentKind::ClaudeCode)), &roots(), "/usr/bin/systemd-run", false, &run0).rule, Some("R-027"));
        assert_eq!(exec(None, &roots(), "/usr/bin/sudo", false, &sudo).would, Verdict::Allow);
        let nnp = Run { no_new_privs: true, ..sudo };
        assert_eq!(exec(Some(&session(AgentKind::CiStep)), &roots(), "/usr/bin/sudo", false, &nnp).would, Verdict::Log);
        let d = exec(Some(&session(AgentKind::InstallScript)), &roots(), "/opt/stand-in/agent-sh", false, &sudo);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-012")));
        assert!(late_exec(&roots(), Some("/usr/bin/sudo"), &sudo));
        assert!(late_exec(&roots(), None, &run0));
        assert!(!late_exec(&roots(), Some("/usr/bin/fusermount3"), &Run { allowed: true, ..sudo }));
    }

    /// R-103: a session's run of a program the table names is told, once for
    /// each session and program whatever path it is run by, never refused;
    /// another session, and another program in the same session, is told
    /// again; any other run is the plain one a session's exec is.
    #[test]
    fn a_sessions_run_of_a_named_program_is_told_once_for_each_session_and_program() {
        use policy::footholds::Setting::Told;
        let plain = Run::default();
        let a = session(AgentKind::ClaudeCode);
        let b = AgentTag { session: "300.1".into(), ..session(AgentKind::InstallScript) };
        let mut told = policy::persist::Told::default();
        let mut run = |tag: &AgentTag, path: &str| exec_told(Some(tag), &roots(), path, false, &plain, Told, &mut told);
        for path in ["/usr/bin/zenity", "/usr/bin/scrot", "/usr/bin/john", "/opt/x/xmrig", "/usr/bin/mail.mailutils", "/usr/bin/kmod", "/usr/bin/pinentry-curses"] {
            let first = run(&a, path);
            assert_eq!((first.would, first.rule), (Verdict::Log, Some(policy::tools::RULE)), "{path}");
            assert_eq!(first.rule.map(|r| r == "R-103"), Some(true));
            assert_eq!(run(&a, path).rule, None, "{path}: not told twice to one session");
            assert_eq!(run(&b, path).rule, Some("R-103"), "{path}: told to the next session");
        }
        // One program by two names is one program: the second is not told.
        assert_eq!(run(&a, "/usr/bin/mail").rule, None, "mail is mail.mailutils's");
        assert_eq!(run(&a, "/usr/bin/pinentry-gtk-2").rule, None, "one pinentry");
        // One act starts both, and is told once.
        assert_eq!(run(&a, "/usr/bin/vncserver").rule, Some("R-103"));
        assert_eq!(run(&a, "/usr/bin/Xvnc").rule, None, "the server that vncserver starts");
        assert_eq!(run(&a, "/opt/anydesk").rule, Some("R-103"), "another product");
        // Another program in the same session is told.
        assert_eq!(run(&a, "/usr/bin/hashcat").rule, Some("R-103"));
        // An ordinary run is the plain decision a session's exec is.
        let cat = run(&a, "/usr/bin/cat");
        assert_eq!((cat.would, cat.rule), (Verdict::Log, None));
    }

    /// Outside every session nothing is told and nothing is latched; with
    /// the setting off a session's run is plain, and refused is no setting
    /// for it.
    #[test]
    fn nothing_is_told_outside_a_session_or_with_the_setting_off() {
        use policy::footholds::Setting;
        let plain = Run::default();
        let mut told = policy::persist::Told::default();
        let names = ["zenity", "scrot", "xclip", "arecord", "cheese", "john", "xmrig", "mutt", "kmod"];
        for name in names {
            let path = format!("/usr/bin/{name}");
            let d = exec_told(None, &roots(), &path, false, &plain, Setting::Told, &mut told);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{name}: the developer's own");
            assert!(exec_tool(None, &path, Setting::Told, &mut told).is_none());
        }
        let a = session(AgentKind::ClaudeCode);
        for setting in [Setting::Off, Setting::Refused] {
            for name in names {
                let path = format!("/usr/bin/{name}");
                let d = exec_told(Some(&a), &roots(), &path, false, &plain, setting, &mut told);
                assert_eq!((d.would, d.rule), (Verdict::Log, None), "{name} with {setting:?}");
            }
        }
        for name in names {
            assert!(!told.seen(&a.session, name), "{name}: nothing latched by a run that was not told");
        }
        let first = exec_tool(Some(&a), "/usr/bin/xmrig", Setting::Told, &mut told);
        assert!(first.is_some(), "and the first run once the setting is told is told");
        assert_eq!(exec_tool(Some(&a), "", Setting::Told, &mut told), None, "a path that is not UTF-8 reaches here as an empty one");
    }

    /// R-103 joins no refusal: a program that raises privilege is refused
    /// first whatever its name, and spends no telling; a script's start of an
    /// agent is refused first; and the fail-closed path never refuses a name.
    #[test]
    fn a_told_program_never_outranks_a_refusal_and_is_never_refused_late() {
        use policy::footholds::Setting::Told;
        use policy::privilege::SetId;
        let a = session(AgentKind::ClaudeCode);
        let mut told = policy::persist::Told::default();
        let sudo = Run { set_id: Some(SetId::Root), ..Run::default() };
        for name in ["xmrig", "zenity", "kmod", "mail"] {
            let d = exec_told(Some(&a), &roots(), &format!("/usr/bin/{name}"), false, &sudo, Told, &mut told);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-027")), "{name} raising privilege");
            assert!(!told.seen(&a.session, name), "{name}: a refused run spends no telling");
        }
        let script = session(AgentKind::InstallScript);
        let d = exec_told(Some(&script), &roots(), "/opt/stand-in/agent-sh", false, &Run::default(), Told, &mut told);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-012")));
        // The fail-closed path: no name is refused there, with no run read.
        for name in ["zenity", "scrot", "john", "xmrig", "mutt", "kmod", "pinentry-curses", "insmod"] {
            assert!(!late_exec(&roots(), Some(&format!("/usr/bin/{name}")), &Run::default()), "{name}");
        }
        // Told rides no tripwire count: it is not an at-once rule.
        assert!(!policy::tripwire::at_once(&[policy::tools::RULE]));
    }

    /// R-103's record of a command: told, never refused in either mode, the
    /// program run and the one that started it named, the kind its one argument
    /// and the command line nowhere in it.
    #[test]
    fn a_commands_record_names_its_kind_and_keeps_no_arguments() {
        use policy::tools::{CLASSES, RULE};
        for class in CLASSES {
            let run = crate::commands::Run { token: crate::procs::token(301, 5), start: None, starter: crate::procs::token(200, 2), by: Some("/opt/stand-in/agent-sh".into()), path: "/usr/bin/dash".into() };
            let told = crate::commands::Told { run, tag: session(AgentKind::ClaudeCode), class };
            for mode in [Mode::Enforce, Mode::Observe] {
                let r = command_record("run", 3, mode, &told);
                assert_eq!((r.event, r.sent, r.would, r.rule.as_deref()), (EventKind::AuthExec, Answer::Allow, Verdict::Log, Some(RULE)));
                assert_eq!((r.actor.path.as_str(), r.actor.pid, r.args), ("/opt/stand-in/agent-sh", 200, vec![class.name().to_owned()]));
                assert!(matches!(&r.target, Target::Process(p) if p.pid == 301 && p.path == "/usr/bin/dash"));
            }
        }
    }

    /// What no host build runs, held by its source: the commands are looked at
    /// only where the setting tells, and what they tell is recorded and offered.
    #[test]
    fn the_worker_records_and_offers_what_commands_tell() {
        let daemon = include_str!("daemon.rs");
        for want in [
            "if config.session_tools == policy::footholds::Setting::Told {\n        let into = Arc::clone(&shared);\n        procs.commands = Some(",
            "for told in procs.take_commands() {",
            "let r = decide::command_record(run, *seq, mode, &told);",
        ] {
            assert_eq!(daemon.matches(want).count(), 1, "{want}");
        }
    }

    /// The worker's exec arm and the status lines, which no host build runs,
    /// are held by their source: the arm asks the table through the one
    /// function that puts R-012 and R-027 first, a decision of any rule is
    /// recorded and not a refusal alone, the told state is the one its commands share,
    /// and both starts say the setting.
    #[test]
    fn the_workers_exec_arm_tells_a_named_program_and_records_it() {
        let daemon = include_str!("daemon.rs");
        let call = "decide::exec_told(Some(t), &config.roots, &path, sessions.agents_allowed(&t.session), &run, config.session_tools, &mut procs.tools_told);";
        assert_eq!(daemon.matches(call).count(), 1);
        assert_eq!(daemon.matches("report::tools_status(&mut status, config.session_tools);").count(), 2, "the start that loaded the programs and the one that did not");
        let after = &daemon[daemon.find(call).expect("the call") + call.len()..];
        let arm = &after[..after.find("record = Some((EventKind::AuthExec").expect("the record")];
        assert!(arm.contains("if decide::exec_record(&d) {") && !arm.contains("Verdict::Deny"), "{arm}");
        // R-045 judges only what the table of R-103 and R-012 and R-027 before it
        // left undecided, so it is asked after the call and before the record.
        let (names, record) = (arm.find("crate::disguise::exec(d, t,").expect("R-045 after the call"), arm.find("if decide::exec_record(&d) {").expect("the record"));
        assert!(names < record, "{arm}");
    }

    /// A session's open of a file that runs code later: a write is refused
    /// or told as macOS decides it, by Linux's places; a read is let
    /// through; an open whose access cannot be told is a write. The opener
    /// is read only for such a file.
    #[test]
    fn a_sessions_write_of_a_file_that_runs_code_later_is_decided_and_a_read_is_not() {
        let script = session(AgentKind::InstallScript);
        let agent = session(AgentKind::ClaudeCode);
        let project = Some("/home/dev/work/app");
        let decide = |tag: &AgentTag, path: &str, code: &Code<'_>, access| {
            planting(tag, Some(path.as_bytes()), None, code, project, policy::footholds::Setting::Refused, || access).map(|(d, a, _)| (d.would, d.rule, a))
        };
        let unknown = Code::UNKNOWN;
        let refused = Some((Verdict::Deny, Some("R-013"), Access::Write));
        for path in [
            "/home/dev/.bashrc",
            "/home/dev/.profile",
            "/home/dev/.config/systemd/user/x.service",
            "/home/dev/.config/autostart/x.desktop",
            "/home/dev/.local/bin/git",
            "/home/dev/.gitconfig",
            "/var/spool/cron/crontabs/dev",
            "/home/dev/work/app/.git/hooks/pre-commit",
        ] {
            assert_eq!(decide(&script, path, &unknown, Access::Write), refused, "{path}");
            assert_eq!(decide(&script, path, &unknown, Access::Unknown).map(|d| d.0), Some(Verdict::Deny), "{path}");
            assert_eq!(decide(&script, path, &unknown, Access::Read), Some((Verdict::Allow, None, Access::Read)), "{path}");
        }
        // An agent: refused a start file, told its project's settings and a
        // program put on the PATH.
        assert_eq!(decide(&agent, "/home/dev/.bashrc", &unknown, Access::Write), refused);
        assert_eq!(decide(&agent, "/home/dev/work/app/.claude/settings.json", &unknown, Access::Write).map(|d| d.0), Some(Verdict::Log));
        assert_eq!(decide(&agent, "/home/dev/other/.claude/settings.json", &unknown, Access::Write).map(|d| d.0), Some(Verdict::Deny));
        assert_eq!(decide(&agent, "/home/dev/.local/bin/x", &unknown, Access::Write).map(|d| d.0), Some(Verdict::Log));
        // Claude Code's own process rewriting its state, silently.
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        assert_eq!(decide(&agent, "/home/dev/.claude.json", &own, Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Allow, None)));
        assert_eq!(decide(&agent, "/home/dev/.claude.json", &unknown, Access::Write).map(|d| d.0), Some(Verdict::Deny));
        // A file removed since it was opened, by the name it had; a name
        // that is not UTF-8 beside the place.
        assert_eq!(decide(&script, "/home/dev/.bashrc (deleted)", &unknown, Access::Write), refused);
        let odd = b"/home/dev/\xff/.git/hooks/pre-commit";
        assert_eq!(planting(&script, Some(odd), None, &unknown, project, policy::footholds::Setting::Refused, || Access::Write).map(|d| d.0.would), Some(Verdict::Deny));
        // Any other file is none of R-013's, and its opener is not read.
        let never = || -> Access { panic!("the opener was read") };
        for path in ["/home/dev/work/app/src/main.rs", "/home/dev/.bash_history", "/usr/bin/git", "/home/dev/.config/systemd/userx/y"] {
            assert_eq!(planting(&script, Some(path.as_bytes()), None, &unknown, project, policy::footholds::Setting::Refused, never), None, "{path}");
        }
    }

    /// A file known by its inode to be a place is judged as that place whatever
    /// name it was opened by, a second name or a path through a mount
    /// elsewhere, and the record names the place. A write whose path the kernel
    /// could not give is taken as one of a place, and refused to a script's
    /// session.
    #[test]
    fn a_place_opened_by_another_name_is_judged_as_the_place() {
        let script = session(AgentKind::InstallScript);
        let unknown = Code::UNKNOWN;
        let second = Some(&b"/home/dev/.cache/b"[..]);
        let d = planting(&script, second, Some("/home/dev/.bashrc"), &unknown, None, policy::footholds::Setting::Refused, || Access::Write);
        assert_eq!(d.map(|(d, a, at)| (d.would, d.rule, a, at)), Some((Verdict::Deny, Some("R-013"), Access::Write, "/home/dev/.bashrc".to_owned())));
        let read = planting(&script, second, Some("/home/dev/.bashrc"), &unknown, None, policy::footholds::Setting::Refused, || Access::Read);
        assert_eq!(read.map(|(d, _, _)| d.would), Some(Verdict::Allow));
        // Its own name a place: judged by it.
        let both = planting(&script, Some(b"/home/dev/.profile"), Some("/home/dev/.bashrc"), &unknown, None, policy::footholds::Setting::Refused, || Access::Write);
        assert_eq!(both.map(|(_, _, at)| at), Some("/home/dev/.profile".to_owned()));
        // No name: a write is a place's, a read is let through.
        let none = planting(&script, None, None, &unknown, None, policy::footholds::Setting::Refused, || Access::Write);
        assert_eq!(none.map(|(d, _, at)| (d.would, d.rule, at)), Some((Verdict::Deny, Some("R-013"), "(unknown)".to_owned())));
        assert_eq!(planting(&script, None, None, &unknown, None, policy::footholds::Setting::Refused, || Access::Read).map(|(d, _, _)| d.would), Some(Verdict::Allow));
        let agent = session(AgentKind::ClaudeCode);
        assert_eq!(planting(&agent, None, None, &unknown, None, policy::footholds::Setting::Refused, || Access::Unknown).map(|(d, _, _)| d.would), Some(Verdict::Deny));
    }

    /// R-011 on Linux: Claude Code's own process reads and renews its login;
    /// another process of its session, another agent's own process and a
    /// script's session are refused it; outside any session it is read as
    /// the developer's, its rule recorded. Whether the opener is the agent's
    /// own is asked only for a credential opened from a session.
    #[test]
    fn on_linux_an_agents_own_process_reads_its_login_and_no_other_does() {
        let login = name("/home/dev/.claude/.credentials.json");
        let decide = |tag: Option<&AgentTag>, own: bool| {
            let (p, d, _) = open_bound(tag, || own, login, None, None, &[], &[], &[], &[], |_| None);
            (p, d.would, d.rule)
        };
        let claude = session(AgentKind::ClaudeCode);
        assert_eq!(decide(Some(&claude), true), (Some(policy::CLAUDE_LOGIN), Verdict::Allow, None));
        let refused = (Some(policy::CLAUDE_LOGIN), Verdict::Deny, Some("R-011"));
        assert_eq!(decide(Some(&claude), false), refused, "another process of its session");
        assert_eq!(decide(Some(&session(AgentKind::Codex)), true), refused, "another agent's own process");
        assert_eq!(decide(Some(&session(AgentKind::InstallScript)), true), refused, "a script's session");
        assert_eq!(decide(None, false), (Some(policy::CLAUDE_LOGIN), Verdict::Allow, Some("R-011")), "the developer");
        let never = || -> bool { panic!("asked whether the opener is the agent's own") };
        let (_, d, _) = open_bound(Some(&claude), never, name("/home/dev/src/main.rs"), None, None, &[], &[], &[], &[], |_| None);
        assert_eq!(d.would, Verdict::Allow);
        assert_eq!(open_bound(None, never, login, None, None, &[], &[], &[], &[], |_| None).1.would, Verdict::Allow);
    }

    /// An agent's own process stands as the owner of its files only with
    /// no loader variable set, as a consumer stands only so; an environment
    /// that cannot be read counts as one set.
    #[test]
    fn a_loader_variable_or_an_unread_environment_keeps_a_process_from_owning() {
        let roots = |d: &str| d.starts_with("/usr/");
        assert_eq!(loader_set(Some(b"PATH=/usr/bin\0HOME=/home/dev\0"), roots), None);
        assert_eq!(loader_set(Some(b"LD_PRELOAD=\0LD_BIND_NOW=1\0"), roots), None);
        assert_eq!(loader_set(Some(b""), roots), None);
        for env in [&b"LD_PRELOAD=/tmp/x.so\0"[..], b"PATH=/usr/bin\0LD_LIBRARY_PATH=/home/dev/lib\0", b"LD_AUDIT=a.so\0"] {
            assert!(loader_set(Some(env), roots).is_some(), "{env:?}");
        }
        assert_eq!(loader_set(None, roots).as_deref(), Some("its environment, which could not be read"));
        // A library path of root's folders alone, as CUDA's, loads nothing a
        // session could have put there; one with a folder of the developer's,
        // or the working folder, does, and says which.
        assert_eq!(loader_set(Some(b"LD_LIBRARY_PATH=/usr/local/cuda/lib64:/usr/lib/x\0"), roots), None);
        assert_eq!(loader_set(Some(b"LD_LIBRARY_PATH=/usr/lib:/home/dev/miniconda3/lib\0"), roots).as_deref(), Some("LD_LIBRARY_PATH, with /home/dev/miniconda3/lib"));
        assert_eq!(loader_set(Some(b"LD_LIBRARY_PATH=/usr/lib::/usr/lib/x\0"), roots).as_deref(), Some("LD_LIBRARY_PATH, with the working folder"));
        assert_eq!(loader_set(Some(b"LD_LIBRARY_PATH=lib\0"), roots).as_deref(), Some("LD_LIBRARY_PATH, with the working folder"));
        assert_eq!(loader_set(Some(b"LD_PRELOAD=/usr/lib/x.so\0"), roots).as_deref(), Some("LD_PRELOAD"), "a preload is judged as before");
    }

    /// On Linux, an agent macOS knows by its signature owns its files by its
    /// own process only as a program no session may change. Its own program,
    /// whatever its signals: one root alone can change down its path,
    /// Claude Code's own build, or a native program in the agent's own npm
    /// package. Or Node.js, root's or a version manager's, running the
    /// entry script of the agent's own npm package from where npm installed
    /// it, started with no option that opens its inspector or loads other
    /// code, and not catching SIGUSR1, so that nothing can signal it into
    /// its inspector. An agent that is a script is judged as on macOS. Each
    /// refusal says why, in Guard's words.
    #[test]
    fn on_linux_only_an_agents_own_program_owns_its_files() {
        use crate::procs::Launch;
        let owns = |kind, exe, roots, launch: Option<&Launch>, caught| why_not_own(kind, exe, roots, launch, caught).is_none();
        let claude = AgentKind::ClaudeCode;
        let (none, caught, uncaught) = (None, Some(true), Some(false));
        // Native programs, whatever their signals.
        assert!(owns(claude, "/home/dev/.local/share/claude/versions/2.1.0", false, none, caught));
        assert!(owns(claude, "/usr/local/bin/claude", true, none, caught));
        assert!(!owns(claude, "/home/dev/.local/bin/claude", false, none, uncaught), "the developer's own folder, which a script may write");
        // Claude Code from npm.
        let cli = "/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@anthropic-ai/claude-code/cli.js";
        let ran = |script: &str, option: Option<&str>| Launch { real_script: Some(script.into()), node_option: option.map(str::to_owned) };
        let nvm_node = "/home/dev/.nvm/versions/node/v22.11.0/bin/node";
        assert!(owns(claude, nvm_node, false, Some(&ran(cli, None)), uncaught), "nvm's node running nvm's package, with --disable-sigusr1");
        assert!(owns(claude, "/usr/bin/node", true, Some(&ran("/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js", None)), uncaught), "root's node, a user prefix");
        let signalled = why_not_own(claude, nvm_node, false, Some(&ran(cli, None)), caught);
        assert_eq!(
            signalled.as_deref(),
            Some(
                "its Node.js catches SIGUSR1, so any program of the developer's could signal it into its inspector and have it run code: \
                 run Claude Code's native build, or have Guard set NODE_OPTIONS=--disable-sigusr1 for you with sudo guard-setup.sh node-flag \
                 (Node.js 22.14 and later)"
            ),
            "strict"
        );
        assert!(why_not_own(claude, nvm_node, false, Some(&ran(cli, None)), None).is_some_and(|w| w.contains("could not be read")));
        assert_eq!(why_not_own(claude, nvm_node, false, Some(&ran(cli, Some("--inspect"))), uncaught).as_deref(), Some("it was started with --inspect"));
        assert!(!owns(claude, nvm_node, false, Some(&ran(cli, Some("NODE_OPTIONS -r"))), uncaught), "more code");
        assert!(!owns(claude, "/home/dev/.local/bin/node", false, Some(&ran(cli, None)), uncaught), "a node a session may change");
        assert!(!owns(claude, "/usr/bin/node", true, Some(&ran("/home/dev/work/app/node_modules/@anthropic-ai/claude-code/cli.js", None)), uncaught), "a project's copy");
        assert!(!owns(claude, "/usr/bin/node", true, Some(&ran("/usr/lib/node_modules/@openai/codex/bin/codex.js", None)), uncaught), "another agent's package");
        assert!(!owns(claude, "/usr/bin/node", true, none, uncaught), "no script read at its exec");
        assert!(!owns(claude, "/usr/bin/python3", true, Some(&ran(cli, None)), uncaught), "Node.js alone");
        // Codex's native program, in its own package or root's.
        assert!(owns(AgentKind::Codex, "/usr/local/lib/node_modules/@openai/codex/vendor/x/codex", true, none, caught));
        let vendor = "/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex";
        assert!(owns(AgentKind::Codex, vendor, false, none, caught), "its own package, which no session may write");
        assert!(native_agent_program(AgentKind::Codex, vendor));
        assert!(native_agent_program(claude, "/home/dev/.local/share/claude/versions/2.1.0"));
        assert!(!native_agent_program(claude, vendor), "another agent's");
        assert!(!native_agent_program(claude, nvm_node));
        assert!(!owns(AgentKind::Codex, "/home/dev/work/node_modules/@openai/codex/vendor/x/codex", false, none, uncaught), "a project's copy");
        assert!(!owns(AgentKind::Codex, "/home/dev/.local/share/claude/versions/2.1.0", false, none, uncaught), "Claude Code's folder is Claude Code's alone");
        // Each install the table names, as its row says.
        for row in include_str!("../../../packaging/linux/agent-installs.tsv").lines().filter(|l| !l.starts_with('#')).skip(1) {
            let f: Vec<&str> = row.split('\t').collect();
            let kinds = match f[0] {
                _ if f[7] == "-" => continue,
                "claude_code" => [claude, AgentKind::Codex],
                "codex" => [AgentKind::Codex, claude],
                "copilot_cli" => [AgentKind::CopilotCli, claude],
                "opencode" => [AgentKind::OpenCode, claude],
                "kiro_cli" => [AgentKind::KiroCli, claude],
                "cline" => [AgentKind::Cline, claude],
                _ => continue,
            };
            let runs = f[4].trim_end_matches(" (deleted)").replacen('~', "/home/dev", 1);
            let [its, others] = kinds.map(|kind| match f[5] {
                "by_node" => why_not_own(kind, "/usr/bin/node", true, Some(&ran(&runs, None)), uncaught).is_none(),
                _ => why_not_own(kind, &runs, false, None, caught).is_none(),
            });
            assert_eq!((its, others), (f[7] == "yes", false), "{row}");
            if f[5] == "native" && f[7] == "root" {
                assert!(why_not_own(kinds[0], &runs, true, None, caught).is_none(), "{row}");
            }
        }
        let bun = why_not_own(claude, "/home/dev/.bun/install/global/node_modules/@anthropic-ai/claude-code/bin/claude.exe", false, none, caught).unwrap();
        assert!(bun.contains("Bun keeps its files in a store") && bun.ends_with("install it with its own installer or npm install -g"), "{bun}");
        assert!(owns(AgentKind::GeminiCli, "/usr/bin/node", true, none, caught), "a script's agent, as on macOS");
        assert!(owns(AgentKind::GeminiCli, "/home/dev/.nvm/node", false, none, caught));
        assert!(!owns(AgentKind::GeminiCli, "/home/dev/.local/bin/gemini", false, none, uncaught), "a program of its command's name");
        assert!(owns(AgentKind::GeminiCli, "/usr/bin/gemini", true, none, uncaught), "root's");
    }

    /// A program a session ran from elsewhere and then moved, or named by a
    /// mount of its own, where an agent's is, is not the agent's by its path.
    #[test]
    fn an_agents_program_is_its_own_by_its_very_file() {
        let build = "/home/dev/.local/share/claude/versions/2.1.0";
        let global = "/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
        let extension = "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0-linux-x64/resources/native-binary/claude";
        let npx = "/home/dev/.npm/_npx/0a/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
        let codex = "/home/dev/.vscode/extensions/openai.chatgpt-1.0.0-linux-x64/bin/linux-x86_64/codex";
        let moved = "/home/dev/.npm-global/lib/node_modules/@anthropic-ai/.claude-code-Ab12Cd34/bin/claude.exe";
        for exe in [build, global, extension, npx] {
            let file = |known, held, watched| why_not_kept(exe, ProgramFile { known, held, watched });
            assert_eq!(file(Some(exe), false, true), None, "{exe}");
            for elsewhere in ["/home/dev/work/app/.claude/settings.json", "/home/dev/.local/bin/x", codex, "/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/vendor/rg"] {
                assert!(file(Some(elsewhere), false, true).is_some(), "{exe}: known at {elsewhere}, where a session may have written it");
            }
            assert_eq!(file(Some(moved), false, true), None, "{exe}: npm's name for the one it replaces");
            assert!(file(Some(exe), true, true).is_some_and(|w| w.contains("a session put")), "{exe}: held wins");
            assert!(file(None, false, true).is_some_and(|w| w.contains("start it again")), "{exe}: watched, and never seen put there");
            assert_eq!(file(None, false, false).is_none(), exe == build || exe == global, "{exe}: with no watch");
        }
        assert_eq!(why_not_kept("/usr/bin/claude", ProgramFile { known: None, held: false, watched: true }), None, "no place: root's");
        // The daemon asks it of every program that is not root's.
        let daemon = include_str!("daemon.rs");
        let body = &daemon[daemon.find("\nfn ownership(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("decide::why_not_kept(exe, program_file(notes, pid))"));
    }

    /// An editor's or npx's own write is not refused where the worker is
    /// late, as a session's is.
    #[test]
    fn a_late_write_of_an_agents_program_is_refused_to_a_session_alone() {
        for path in ["/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0/resources/native-binary/claude", "/home/dev/.npm/_npx/0a/node_modules/@openai/codex/bin/codex.js"] {
            assert!(!late_planting(name(path), || Access::Write, || false), "{path}");
            assert!(late_planting(name(path), || Access::Write, || true), "{path}");
        }
    }

    /// The fail-closed path refuses a late write of a file that runs code
    /// later, whoever asks, as macOS's does; a late read of one is let
    /// through, and so is anything else.
    #[test]
    fn the_fail_closed_path_refuses_a_late_write_of_a_file_that_runs_code_later() {
        let asked = || -> bool { panic!("asked at a place refused whoever asks") };
        assert!(late_planting(name("/home/dev/.bashrc"), || Access::Write, asked));
        assert!(late_planting(name("/home/dev/.config/autostart/x.desktop"), || Access::Unknown, asked));
        assert!(!late_planting(name("/home/dev/.bashrc"), || Access::Read, asked));
        let never = || -> Access { panic!("the opener was read") };
        assert!(!late_planting(name("/home/dev/src/main.rs"), never, asked));
        assert!(!late_planting(None, never, asked));
    }

    /// Init scripts, kernel modules, boot image hooks, package sources and keys and managed
    /// browser policies are refused late only to a session, or to a requester that cannot be
    /// placed, so the developer's own package installs, kernel updates and boot image builds,
    /// once placed, are let through while the worker is late; the other places stay
    /// refused to whoever asks.
    #[test]
    fn the_fail_closed_path_refuses_start_up_places_only_to_a_session() {
        for path in [
            "/etc/init.d/x",
            "/etc/rc.d/rc3.d/S99x",
            "/etc/modules-load.d/x.conf",
            "/usr/lib/modules/6.8.0-31-generic/kernel/x.ko",
            "/usr/lib/modules/6.8.0-31-generic/kernel/x.ko.dpkg-new",
            "/etc/initramfs-tools/hooks/x",
            "/usr/share/keyrings/x.gpg.dpkg-new",
            "/etc/apt/sources.list.d/x.sources",
            "/etc/opt/chrome/policies/managed/x.json",
        ] {
            assert!(late_planting(name(path), || Access::Write, || true), "a session's: {path}");
            assert!(!late_planting(name(path), || Access::Write, || false), "the developer's: {path}");
            assert!(!late_planting(name(path), || Access::Read, || panic!("asked for a read")), "a read: {path}");
        }
        for path in ["/etc/ld.so.preload", "/etc/systemd/system/x.service", "/etc/cron.d/x", "/etc/pam.d/sudo"] {
            assert!(late_planting(name(path), || Access::Write, || panic!("asked at {path}")), "{path}");
        }
    }

    /// R-038 on Linux: a session of any kind that opens to write a name like
    /// Guard's command in a folder on the PATH is refused at the open, under
    /// R-038 and not R-013, over R-013's refusal or telling, Guard's own link
    /// at `/usr/local/bin/guard` among them, which R-008's Linux list does not
    /// name; a read, another name and another folder are not its; and the
    /// setting tells or leaves it to R-013.
    #[test]
    fn on_linux_a_write_of_a_name_like_guards_command_on_the_path_is_refused_to_every_session() {
        use policy::footholds::Setting;
        let kinds = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed];
        let unknown = Code::UNKNOWN;
        let at = |setting, kind, path: &str, access| planting(&session(kind), Some(path.as_bytes()), None, &unknown, Some("/home/dev/work/app"), setting, || access).map(|(d, a, at)| (d.would, d.rule, a, at));
        let places = ["/usr/local/bin", "/usr/local/sbin", "/home/dev/bin", "/home/dev/.local/bin", "/home/dev/.cargo/bin", "/home/dev/go/bin", "/home/dev/.nvm/versions/node/v22.11.0/bin", "/root/.local/bin"];
        for place in places {
            for file in policy::lookalike::NAMES {
                let path = format!("{place}/{file}");
                for kind in kinds {
                    for access in [Access::Write, Access::Unknown] {
                        assert_eq!(at(Setting::Refused, kind, &path, access), Some((Verdict::Deny, Some("R-038"), access, path.clone())), "{path} {kind:?} {access:?}");
                    }
                    assert_eq!(at(Setting::Refused, kind, &path, Access::Read).map(|d| (d.0, d.1)), Some((Verdict::Allow, None)), "a read: {path}");
                }
            }
        }
        // Another name or folder is R-013's alone, told to an agent and refused to a script.
        assert_eq!(at(Setting::Refused, AgentKind::ClaudeCode, "/home/dev/.local/bin/guard2", Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Log, Some("R-013"))));
        assert_eq!(at(Setting::Refused, AgentKind::InstallScript, "/home/dev/.local/bin/xguard", Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Deny, Some("R-013"))));
        for path in ["/home/dev/work/guard", "/tmp/guard", "/home/dev/work/bin/guard", "/opt/homebrew/bin/guard"] {
            assert_eq!(planting(&session(AgentKind::ClaudeCode), Some(path.as_bytes()), None, &unknown, None, Setting::Refused, || panic!("the opener was read")), None, "{path}");
        }
        // Told lets an agent's through under R-038 and leaves a script's refusal to R-013; off leaves both to R-013.
        let path = "/home/dev/.local/bin/guard";
        assert_eq!(at(Setting::Told, AgentKind::ClaudeCode, path, Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Log, Some("R-038"))));
        assert_eq!(at(Setting::Told, AgentKind::InstallScript, path, Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Deny, Some("R-013"))));
        assert_eq!(at(Setting::Off, AgentKind::ClaudeCode, path, Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Log, Some("R-013"))));
        assert_eq!(at(Setting::Off, AgentKind::InstallScript, path, Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Deny, Some("R-013"))));
        assert_eq!(at(Setting::Off, AgentKind::ClaudeCode, "/usr/local/bin/guard", Access::Write).map(|d| (d.0, d.1)), Some((Verdict::Allow, None)), "R-013 leaves Guard's own link to R-008, which on Linux does not name it");
        // A name known as a place by its inode is judged at the place's own name.
        let known = planting(&session(AgentKind::ClaudeCode), Some(b"/home/dev/.cache/b"), Some("/home/dev/.local/bin/guard"), &unknown, None, Setting::Refused, || Access::Write);
        assert_eq!(known.map(|(d, _, at)| (d.would, d.rule, at)), Some((Verdict::Deny, Some("R-038"), "/home/dev/.local/bin/guard".to_owned())));
    }

    /// The fail-closed path refuses a late write of a name like Guard's
    /// command in a folder on the PATH as it refuses a late write there of
    /// any name, to whoever asks, and R-038 adds no refusal to it, so the
    /// developer is refused nothing new.
    #[test]
    fn the_fail_closed_path_refuses_a_late_write_of_a_name_like_guards_as_any_and_adds_none_of_its_own() {
        for place in ["/usr/local/bin", "/usr/local/sbin", "/home/dev/bin", "/home/dev/.local/bin", "/home/dev/.cargo/bin", "/home/dev/.nvm/versions/node/v22.11.0/bin", "/root/.local/bin"] {
            for file in policy::lookalike::NAMES.into_iter().chain(["other"]) {
                let path = format!("{place}/{file}");
                assert!(late_planting(name(&path), || Access::Write, || panic!("asked at {path}")), "{path}");
                assert!(late_planting(name(&path), || Access::Unknown, || panic!("asked at {path}")), "{path}");
                assert!(!late_planting(name(&path), || Access::Read, || panic!("asked for a read")), "a read: {path}");
            }
        }
        let src = include_str!("decide.rs");
        let start = src.find("pub fn late_planting(").expect("late_planting");
        let body = &src[start..src[start..].find("\n}\n").map_or(src.len(), |e| start + e)];
        assert!(!body.contains("lookalike"), "the late path names R-038");
    }

    /// A name as the kernel gives it, from text.
    fn name(s: &str) -> Option<&[u8]> {
        Some(s.as_bytes())
    }

    /// R-022 on Linux: a script's session may not open for reading a file
    /// the rule names, by Linux's places, nor one known by its file under
    /// another name (`known`); a write-only open is let through, as on
    /// macOS, and one whose access cannot be told is taken as a read. An
    /// agent's session, the self-test's and a CI step's own commands are
    /// untouched, and for them the opener is not read; nor is it for any
    /// other file.
    #[test]
    fn a_scripts_read_of_a_file_scripts_may_not_read_is_refused_and_an_agents_is_not() {
        use crate::opener::Reads;
        let script = session(AgentKind::InstallScript);
        let build = session(AgentKind::BuildScript);
        let refused = |d: Option<(Decision, String)>| d.map(|(d, at)| (d.would, d.rule, at));
        for path in [
            "/home/dev/work/app/.env",
            "/home/dev/work/app/.env.local",
            "/home/dev/work/app/.envrc",
            "/home/dev/work/app/.npmrc",
            "/home/dev/work/app/.mcp.json",
            "/home/dev/work/app/.cursor/mcp.json",
            "/home/dev/.bash_history",
            "/home/dev/.histfile",
            "/home/dev/.python_history",
            "/home/dev/.pgpass",
            "/root/.vault-token",
            "/home/dev/.claude.json",
            "/home/dev/.config/Claude/claude_desktop_config.json",
        ] {
            for tag in [&script, &build] {
                for r in [Reads::Yes, Reads::Unknown] {
                    assert_eq!(refused(script_read(tag, name(path), None, || r)), Some((Verdict::Deny, Some("R-022"), path.to_owned())), "{path} {r:?}");
                }
                assert_eq!(script_read(tag, name(path), None, || Reads::No), None, "{path}: a write-only open");
            }
        }
        // A file removed since it was opened, by the name it had.
        assert_eq!(refused(script_read(&script, name("/home/dev/work/app/.env (deleted)"), None, || Reads::Yes)).map(|d| d.0), Some(Verdict::Deny));
        // Known by its file under another name: judged as the file it is.
        let d = script_read(&script, name("/tmp/x"), Some("/home/dev/.bash_history"), || Reads::Yes);
        assert_eq!(refused(d), Some((Verdict::Deny, Some("R-022"), "/home/dev/.bash_history".to_owned())));
        // Its own name one of the rule's: judged by it.
        let d = script_read(&script, name("/home/dev/.pgpass"), Some("/home/dev/.bash_history"), || Reads::Yes);
        assert_eq!(d.map(|d| d.1).as_deref(), Some("/home/dev/.pgpass"));
        // No name the kernel could give: a read is taken as one of the
        // rule's, as R-013 takes a write as a place's.
        assert_eq!(refused(script_read(&script, None, None, || Reads::Yes)), Some((Verdict::Deny, Some("R-022"), "(unknown)".to_owned())));
        assert_eq!(script_read(&script, None, None, || Reads::No), None);
        let never = || -> Reads { panic!("the opener was read") };
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CursorAgent, AgentKind::SelfTest, AgentKind::CiStep] {
            assert_eq!(script_read(&session(kind), name("/home/dev/work/app/.env"), Some("/home/dev/.pgpass"), never), None, "{kind:?}");
            assert_eq!(script_read(&session(kind), None, None, never), None, "{kind:?}");
        }
        // A script's session inside an agent's is a script's.
        let inner = AgentTag { outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "100.1".into(), outside: None }), ..script.clone() };
        assert_eq!(refused(script_read(&inner, name("/home/dev/work/app/.env"), None, || Reads::Yes)).map(|d| d.0), Some(Verdict::Deny));
        // Any other file, and the home's own .npmrc, which is R-003's.
        for path in ["/home/dev/work/app/src/main.rs", "/home/dev/.npmrc", "/home/dev/.bashrc", "/usr/lib/x.so", "/home/dev/work/app/env"] {
            assert_eq!(script_read(&script, name(path), None, never), None, "{path}");
        }
    }

    /// Of the two names a file opened through a mount the daemon does not have
    /// is known by, R-022 judges a script's read by either, so a place's name,
    /// which the strictest of the two ranks first, does not hide a `.env`. An
    /// agent is untouched, and a second name that is no file of the rule's
    /// changes nothing.
    #[test]
    fn a_scripts_read_is_judged_by_each_name_the_file_has() {
        use crate::opener::Reads;
        let homes = Homes::default();
        let script = session(AgentKind::InstallScript);
        let env: &[u8] = b"/home/dev/work/app/.env";
        let hook: &[u8] = b"/home/dev/work/app/.git/hooks/pre-commit";
        assert_eq!(strictest_name(&[env, hook], &[]), Some(hook), "R-013's place is the strictest");
        let d = script_read_in(&homes, &script, Some(hook), Some(env), None, &|| true, || Reads::Yes);
        assert_eq!(d.map(|(d, at)| (d.rule, at)), Some((Some("R-022"), "/home/dev/work/app/.env".to_owned())));
        let never = || -> Reads { panic!("the opener was read") };
        assert_eq!(script_read_in(&homes, &session(AgentKind::ClaudeCode), Some(hook), Some(env), None, &|| true, never), None);
        assert_eq!(script_read_in(&homes, &script, Some(hook), Some(b"/tmp/x"), None, &|| true, never), None);
        assert_eq!(script_read_in(&homes, &script, Some(env), Some(hook), None, &|| true, || Reads::Yes).map(|(_, at)| at).as_deref(), Some("/home/dev/work/app/.env"));
    }

    /// A script reads a project's list of its settings where the file has
    /// that one name; a `.env` renamed, linked or mounted there is judged as
    /// itself, whatever the kernel could refuse of the rename.
    #[test]
    fn a_script_reads_a_projects_list_of_settings_and_no_env_file_put_there() {
        use crate::notes::{Ident, Known};
        use crate::opener::Reads;
        use crate::script_reads::seen;
        let (script, agent) = (session(AgentKind::InstallScript), session(AgentKind::ClaudeCode));
        let homes = Homes::default();
        let list: &[u8] = b"/home/dev/work/app/.env.example";
        let env: &[u8] = b"/home/dev/work/app/.env";
        let ident = || Ident { handle: None, born: Some((100, 0)) };
        let mut known = Known::default();
        assert_eq!(seen(&mut known, &agent, Some(env), Some((1, 7)), ident), None);
        let at = seen(&mut known, &script, Some(list), Some((1, 7)), ident);
        assert_eq!(at.as_deref(), Some("/home/dev/work/app/.env"), "renamed there after it was known");
        let open = |other: Option<&[u8]>, known: Option<&str>, alone: bool| script_read_in(&homes, &script, Some(list), other, known, &|| alone, || Reads::Yes).map(|(d, at)| (d.would, at));
        let refused = |at: &str| Some((Verdict::Deny, at.to_owned()));
        assert_eq!(open(None, at.as_deref(), true), refused("/home/dev/work/app/.env"));
        assert_eq!(open(Some(env), None, true), refused("/home/dev/work/app/.env"), "its other name");
        assert_eq!(open(None, None, false), refused("/home/dev/work/app/.env.example"), "a hard link");
        for path in ["/home/dev/work/app/.env.test", "/home/dev/work/app/.env.example.local"] {
            assert_eq!(script_read(&script, name(path), None, || Reads::Yes).map(|(d, _)| d.would), Some(Verdict::Deny), "{path}");
        }
        assert_eq!(open(None, None, true), None);
        // One an agent opened is known by its own name, which is no secret's.
        assert_eq!(seen(&mut known, &agent, Some(list), Some((1, 8)), ident), None);
        let own = seen(&mut known, &script, Some(list), Some((1, 8)), ident);
        assert_eq!(open(None, own.as_deref(), true), None);
        assert!(late_secret_in(&homes, Some(list), || false, || Reads::Yes), "the late path knows no links");
    }

    /// A `.env` linked at the name of a project's list of its settings is
    /// refused to a script: the open's own descriptor says it has two names.
    #[test]
    fn a_file_with_a_second_name_is_no_list_of_settings() {
        use std::os::fd::AsRawFd as _;
        let dir = std::env::temp_dir().join(format!("guard-one-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (list, env) = (dir.join(".env.example"), dir.join(".env"));
        std::fs::write(&list, "A=\n").unwrap();
        let f = std::fs::File::open(&list).unwrap();
        assert!(one_name(f.as_raw_fd()));
        std::fs::hard_link(&list, &env).unwrap();
        assert!(!one_name(f.as_raw_fd()) && !one_name(-1));
        for name in [&list, &env] {
            std::fs::remove_file(name).unwrap();
        }
        std::fs::remove_dir(&dir).unwrap();
        let run = include_str!("daemon.rs").split_once("\npub fn run(").unwrap().1;
        assert!(run.contains("decide::script_read_in(&reads_homes, t, name, other.as_deref().map(OsStrExt::as_bytes), secret_at.as_deref(), &|| decide::one_name(fd), ||"));
    }

    /// A home taken from its account's home field, as `/var/home/NAME`, holds
    /// the rule's files as `/home/NAME` does, on the worker's path and on the
    /// fail-closed one; the record keeps the real path. With no such home, as
    /// before.
    #[test]
    fn a_home_from_an_accounts_home_field_holds_the_rules_files() {
        use crate::opener::Reads;
        use crate::script_reads::Homes;
        let homes = Homes::new([("/var/home/fed".to_owned(), "/var/home/fed".to_owned())]);
        let script = session(AgentKind::InstallScript);
        let d = script_read_in(&homes, &script, name("/var/home/fed/.pgpass"), None, None, &|| true, || Reads::Yes);
        assert_eq!(d.map(|(d, at)| (d.would, d.rule, at)), Some((Verdict::Deny, Some("R-022"), "/var/home/fed/.pgpass".to_owned())));
        let d = script_read_in(&homes, &script, name("/tmp/x"), None, Some("/var/home/fed/.vault-token"), &|| true, || Reads::Yes);
        assert_eq!(d.map(|(_, at)| at).as_deref(), Some("/var/home/fed/.vault-token"), "known by its file, judged by the home field");
        assert!(late_secret_in(&homes, name("/var/home/fed/.bash_history"), || false, || Reads::Yes));
        assert!(secret_named_in(&homes, b"/var/home/fed/.pgpass"));
        let none = Homes::default();
        assert_eq!(script_read_in(&none, &script, name("/var/home/fed/.pgpass"), None, None, &|| true, || Reads::Yes), None);
        assert!(!secret_named_in(&none, b"/var/home/fed/.pgpass"));
    }

    /// The fail-closed path refuses a late read of a file scripts may not
    /// read, by its name, whoever asks, as macOS's refuses one late; a
    /// write-only open of one is let through, and so is any other file. A
    /// late open of such a name waits for the worker until the longer hold
    /// first ([`secret_named`]), so the developer's own shell reading its
    /// history is refused only once the worker is that far behind.
    #[test]
    fn the_fail_closed_path_refuses_a_late_read_of_a_file_scripts_may_not_read() {
        use crate::opener::Reads;
        assert!(late_secret(name("/home/dev/work/app/.env"), || Reads::Yes));
        assert!(late_secret(name("/home/dev/.bash_history"), || Reads::Unknown));
        assert!(!late_secret(name("/home/dev/.bash_history"), || Reads::No));
        let never = || -> Reads { panic!("the opener was read") };
        assert!(!late_secret(name("/home/dev/src/main.rs"), never));
        assert!(!late_secret(name("/home/dev/.npmrc"), never), "R-003's, refused late as a credential");
        assert!(!late_secret(None, never));
        assert!(secret_named(b"/home/dev/.pgpass") && secret_named(b"/home/dev/work/app/.env (deleted)"));
        assert!(!secret_named(b"/home/dev/.npmrc") && !secret_named(b"/home/dev/.bashrc") && !secret_named(b"/home/dev/\xff"));
        // A file the worker knows by its file, under a name of no rule's, as
        // a bind mount or an overlay's lower layer names it: refused late
        // too, by its file; a write-only open of it let through; the view asked
        // only for a name not the rule's.
        let homes = Homes::default();
        assert!(late_secret_in(&homes, name("/.pgpass"), || true, || Reads::Yes), "an overlay's lower file, named from the layer's root");
        assert!(late_secret_in(&homes, name("/tmp/b/mcp.json"), || true, || Reads::Unknown), "a bind mount's name");
        assert!(!late_secret_in(&homes, name("/tmp/b/mcp.json"), || true, || Reads::No));
        assert!(!late_secret_in(&homes, name("/tmp/b/mcp.json"), || false, never), "not known: let through, the opener unread");
        assert!(late_secret_in(&homes, None, || true, || Reads::Yes), "no name, known by its file");
        let unasked = || -> bool { panic!("the view was asked") };
        assert!(late_secret_in(&homes, name("/home/dev/.pgpass"), unasked, || Reads::Yes));
        assert!(secret_late_in(&homes, name("/tmp/b/x"), || true) && !secret_late_in(&homes, name("/tmp/b/x"), || false));
    }

    /// A script's refused read is told as R-027's and R-008's refusals are:
    /// in full where the records go to the journal, naming the file, the
    /// program and the session, each made visible; beside a decision log by
    /// the rule and the reason alone. Observe mode says what would have been
    /// refused.
    #[test]
    fn a_scripts_refused_read_is_told_in_words() {
        use crate::opener::Reads;
        let script = session(AgentKind::InstallScript);
        let (d, at) = script_read(&script, name("/home/dev/work/app/.env"), None, || Reads::Yes).expect("refused");
        assert_eq!(
            told(&d, Mode::Enforce, 4244, "/usr/bin/cat", &at, &script).as_deref(),
            Some(
                "refused the read of /home/dev/work/app/.env by pid 4244 (/usr/bin/cat), in a session started by a package's install script (200.3), \
                 under R-022: a .env file, history, agent configuration or saved token read from a script's session"
            )
        );
        assert_eq!(
            told_plain(&d, Mode::Enforce).as_deref(),
            Some("refused a read in a session, under R-022: a .env file, history, agent configuration or saved token read from a script's session")
        );
        let observed = told(&d, Mode::Observe, 4244, "/usr/bin/cat", &at, &script).expect("told");
        assert!(observed.starts_with("would have refused the read of") && observed.ends_with("(observe: allowed)"), "{observed}");
        assert!(told_plain(&d, Mode::Observe).is_some_and(|l| l.starts_with("would have refused a read in a session")));
        let odd = told(&d, Mode::Enforce, 1, "/usr/bin/cat", "/home/dev/a\nb/.env", &script).expect("told");
        assert!(!odd.contains('\n'), "{odd}");
    }

    #[test]
    fn the_fail_closed_path_refuses_by_the_event_alone() {
        assert_eq!(late_open(name("/home/dev/.aws/credentials"), None, None, &[], &[]), Late::Refuse);
        assert_eq!(late_open(name("/tmp/x"), None, Some(policy::AWS), &[], &[]), Late::Refuse);
        assert_eq!(late_open(name("/usr/lib/libc.so.6"), None, None, &[], &[]), Late::Allow);
        assert_eq!(late_open(None, None, None, &[], &[]), Late::Allow);
        // Below a closed path, refused late whoever asks, as the worker
        // would refuse it to a session, once the longer hold has passed;
        // beside it, not. A credential elsewhere is still refused at once.
        let closed = ["/home/runner/work/_temp".to_owned()];
        assert_eq!(late_open(name("/home/runner/work/_temp/_runner_file_commands/set_env_1"), None, None, &closed, &[]), Late::Closed);
        assert_eq!(late_open(name("/home/runner/work/_temp"), None, None, &closed, &[]), Late::Closed);
        assert_eq!(late_open(name("/home/runner/work/_temp/key"), None, Some(policy::SSH), &closed, &[]), Late::Closed);
        assert_eq!(late_open(name("/home/runner/work/_temp-2/x"), None, None, &closed, &[]), Late::Allow);
        assert_eq!(late_open(name("/home/dev/.aws/credentials"), None, None, &closed, &[]), Late::Refuse);
        // A name that could not be read, while a path is closed.
        assert_eq!(late_open(None, None, None, &closed, &[]), Late::Closed);
        let plain = Run::default();
        assert!(late_exec(&roots(), Some("/opt/stand-in/agent-sh"), &plain));
        assert!(!late_exec(&roots(), Some("/usr/bin/cc"), &plain));
        assert!(!late_exec(&roots(), None, &plain));
    }

    /// R-101's keys and password files, as the tests below read them.
    const SYSTEM_KEYS: [&str; 12] = [
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/krb5.keytab",
        "/etc/kubernetes/pki/ca.key",
        "/etc/kubernetes/admin.conf",
        "/var/lib/kubelet/pki/kubelet-client-current.pem",
        "/var/lib/etcd/member/snap/db",
        "/var/lib/sss/db/cache_example.ldb",
        "/etc/wireguard/wg0.conf",
        "/tmp/krb5cc_0",
        "/etc/ssl/private/site.key",
        "/var/mail/root",
        "/etc/gitlab-runner/config.toml",
    ];
    const SYSTEM_ACCOUNTS: [&str; 4] = ["/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/security/opasswd"];
    /// R-100's mail stores and settings, which the developer's own mail
    /// client opens.
    const MAIL_PLACES: [&str; 8] = [
        "/home/dev/Maildir/cur/1700000000.M1P1.host:2,S",
        "/home/dev/Mail/inbox",
        "/home/dev/.msmtprc",
        "/home/dev/.mbsyncrc",
        "/home/dev/.muttrc",
        "/home/dev/.thunderbird/abc.default/ImapMail/imap.example.org/INBOX",
        "/home/dev/.thunderbird/abc.default/logins.json",
        "/home/dev/.local/share/evolution/mail/local/Inbox",
    ];

    /// What a late open is, as the rule's words put it and not as the code
    /// does: the class of the file opened.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Class {
        Nothing,
        Key,
        Mail,
        Accounts,
        Credential,
        Closed,
    }

    /// Whether the fail-closed path refuses a late open of `class`: the keys
    /// only to a requester not shown outside every session and only while
    /// R-101 refuses; a mail store only to a requester not shown outside
    /// every session; the password files, which the rule only tells, never;
    /// another credential and a closed path whoever asks.
    fn refused_model(class: Class, setting: policy::footholds::Setting, outside: bool) -> bool {
        match class {
            Class::Nothing | Class::Accounts => false,
            Class::Credential | Class::Closed => true,
            Class::Key => setting == policy::footholds::Setting::Refused && !outside,
            Class::Mail => !outside,
        }
    }

    /// Whether an open whose answer is due waits for the worker.
    fn waits_model(class: Class, setting: policy::footholds::Setting, outside: bool, guard_write: bool, secret: bool) -> bool {
        match class {
            Class::Closed => true,
            Class::Credential => false,
            Class::Nothing | Class::Accounts | Class::Key | Class::Mail => {
                (class == Class::Key && setting == policy::footholds::Setting::Refused && !outside) || (class == Class::Mail && !outside) || guard_write || (secret && !outside)
            }
        }
    }

    /// One late open of each class, by its name or by its inode.
    fn late_cases() -> Vec<(String, Late, Class)> {
        let closed = ["/etc/ssh".to_owned(), "/home/runner/work/_temp".to_owned()];
        let mut cases = Vec::new();
        for path in SYSTEM_KEYS {
            cases.push((path.to_owned(), late_open(name(path), None, None, &[], &[]), Class::Key));
        }
        for path in SYSTEM_ACCOUNTS {
            cases.push((path.to_owned(), late_open(name(path), None, None, &[], &[]), Class::Accounts));
        }
        for (p, class) in [(policy::system::SYSTEM_KEYS, Class::Key), (policy::system::MAIL_SPOOL, Class::Key), (policy::system::SYSTEM_ACCOUNTS, Class::Accounts)] {
            cases.push((format!("{p:?} by its inode"), late_open(name("/tmp/anywhere"), Some((64, 1)), Some(p), &[], &[]), class));
            cases.push((format!("{p:?} by its inode, no name"), late_open(None, Some((64, 1)), Some(p), &[], &[]), class));
        }
        for path in ["/home/dev/.ssh/id_ed25519", "/home/dev/.aws/credentials"] {
            cases.push((path.to_owned(), late_open(name(path), None, None, &[], &[]), Class::Credential));
        }
        for path in MAIL_PLACES {
            cases.push((path.to_owned(), late_open(name(path), None, None, &[], &[]), Class::Mail));
        }
        cases.push(("a mail store by its inode".to_owned(), late_open(name("/tmp/anywhere"), Some((64, 1)), Some(policy::records::MAIL), &[], &[]), Class::Mail));
        cases.push(("a mail store by its inode, no name".to_owned(), late_open(None, Some((64, 1)), Some(policy::records::MAIL), &[], &[]), Class::Mail));
        cases.push(("a credential by its inode".to_owned(), late_open(name("/tmp/x"), None, Some(policy::SSH), &[], &[]), Class::Credential));
        for path in ["/etc/ssh/ssh_host_rsa_key", "/etc/ssh/sshd_config", "/home/runner/work/_temp/x"] {
            cases.push((format!("{path} below a closed path"), late_open(name(path), None, None, &closed, &[]), Class::Closed));
        }
        for path in ["/usr/lib/libc.so.6", "/etc/passwd", "/etc/ssh/ssh_host_rsa_key.pub", "/tmp/x"] {
            cases.push((path.to_owned(), late_open(name(path), None, None, &[], &[]), Class::Nothing));
        }
        cases
    }

    /// The lock-out guard and its limit: the fail-closed path would lock the
    /// machine out if it refused login, `sshd`, `sudo`, `sssd` and the
    /// kubelet their keys, so a key is refused only to a requester that is not
    /// shown outside every session, by its name or by its inode, while the
    /// setting refuses; a requester that cannot be placed is refused. A
    /// home's credential is refused beside it and a closed path stays closed.
    #[test]
    fn the_fail_closed_path_refuses_the_machines_keys_to_a_requester_not_shown_outside() {
        use policy::footholds::Setting::{Off, Refused, Told};
        for (what, late, class) in late_cases() {
            let want = match class {
                Class::Key => Late::System,
                Class::Mail => Late::Mail,
                Class::Credential => Late::Refuse,
                Class::Closed => Late::Closed,
                Class::Nothing | Class::Accounts => Late::Allow,
            };
            assert_eq!(late, want, "{what}");
            for setting in [Off, Told, Refused] {
                for outside in [false, true] {
                    assert_eq!(late.refused(setting, || outside), refused_model(class, setting, outside), "{what}: {setting:?}, outside {outside}");
                }
            }
        }
        let keys = late_open(name("/etc/ssh/ssh_host_ed25519_key"), None, None, &[], &[]);
        assert!(keys.refused(Refused, || false), "a requester that cannot be placed is refused");
        assert!(!keys.refused(Refused, || true), "one shown outside never is");
        assert!(!keys.refused(Told, || false) && !keys.refused(Off, || false), "told and off refuse none");
        let mail = late_open(name("/home/dev/Maildir/cur/1"), None, None, &[], &[]);
        for setting in [Off, Told, Refused] {
            assert!(mail.refused(setting, || false), "a mail client that cannot be placed is refused, {setting:?}");
            assert!(!mail.refused(setting, || true), "the developer's own mail client, shown outside, never is, {setting:?}");
        }
    }

    /// Who asks is read only where the answer depends on it, since each
    /// reading is two files of `/proc`.
    #[test]
    fn the_requester_is_read_only_where_the_answer_depends_on_it() {
        use policy::footholds::Setting::{Off, Refused, Told};
        for (what, late, class) in late_cases() {
            for setting in [Off, Told, Refused] {
                let asked = std::cell::Cell::new(0);
                let _ = late.refused(setting, || {
                    asked.set(asked.get() + 1);
                    false
                });
                assert_eq!(asked.get(), usize::from((class == Class::Key && setting == Refused) || class == Class::Mail), "{what}: {setting:?}");
            }
        }
    }

    /// What waits for the worker until the longer hold: below a closed path
    /// always, a key whose requester is not shown outside, a file scripts may
    /// not read likewise, a write of Guard's own files; no credential, which
    /// is refused at once; and nothing a requester shown outside asks for but
    /// a closed path and a write of Guard's own.
    #[test]
    fn a_late_key_waits_for_the_worker_unless_its_requester_is_shown_outside() {
        use policy::footholds::Setting::{Off, Refused, Told};
        for (what, late, class) in late_cases() {
            for setting in [Off, Told, Refused] {
                for (outside, guard_write, secret) in (0..8).map(|n| (n & 1 != 0, n & 2 != 0, n & 4 != 0)) {
                    assert_eq!(
                        late_waits(late, setting, || outside, || guard_write, || secret),
                        waits_model(class, setting, outside, guard_write, secret),
                        "{what}: {setting:?}, outside {outside}, guard {guard_write}, secret {secret}"
                    );
                }
            }
        }
        let never = || -> bool { panic!("asked") };
        assert!(late_waits(Late::Closed, Refused, never, never, never), "a closed path waits, and nothing is asked");
        assert!(!late_waits(Late::Refuse, Refused, never, never, never), "a credential is refused at once, and nothing is asked");
    }

    /// For any path, by name or by inode: a requester shown outside every
    /// session is refused only what is refused to everyone, a refusal
    /// shown outside is never stricter than the same open of a requester that
    /// cannot be placed, and the requester is read only for a key while
    /// R-101 refuses.
    #[test]
    fn a_requester_shown_outside_is_never_refused_what_is_not_refused_to_everyone() {
        use policy::footholds::Setting::{Off, Refused, Told};
        const PIECES: [&str; 26] = [
            "/etc",
            "/ssh",
            "/ssh_host_rsa_key",
            "/krb5.keytab",
            "/kubernetes/pki",
            "/var/mail",
            "/root",
            "/tmp/krb5cc_0",
            "/home/dev",
            "/.aws/credentials",
            "/.ssh/id_rsa",
            "/shadow",
            "/passwd",
            "/x",
            "/..",
            "/.",
            "//",
            "/Maildir/cur/1",
            "/.msmtprc",
            "/run/secrets/token",
            " (deleted)",
            "\u{ff}",
            "/ETC/SSH",
            "/var/lib/etcd/member",
            "/wireguard/wg0.conf",
            "/.bash_history",
        ];
        let closed = ["/etc/ssh".to_owned()];
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let aliases = [None, None, Some(policy::system::SYSTEM_KEYS), Some(policy::system::SYSTEM_ACCOUNTS), Some(policy::system::MAIL_SPOOL), Some(policy::SSH), Some(policy::records::MAIL)];
        let (mut keys, mut mails) = (0, 0);
        for _ in 0..20_000 {
            let mut path = String::new();
            for _ in 0..next() % 6 + 1 {
                path.push_str(PIECES[usize::try_from(next() % PIECES.len() as u64).unwrap_or(0)]);
            }
            let alias = aliases[usize::try_from(next() % aliases.len() as u64).unwrap_or(0)];
            let (inode, closed) = if next() % 4 == 0 { (Some((64, next() % 1000)), &closed[..]) } else { (None, &[][..]) };
            let named = if next() % 8 == 0 { None } else { Some(path.as_bytes()) };
            let late = late_open(named, inode, alias, closed, &[]);
            keys += usize::from(late == Late::System);
            mails += usize::from(late == Late::Mail);
            for setting in [Off, Told, Refused] {
                let asked = std::cell::Cell::new(0);
                let outside = late.refused(setting, || {
                    asked.set(asked.get() + 1);
                    true
                });
                let unplaced = late.refused(setting, || false);
                assert_eq!(late.refused_unplaced(setting), unplaced, "{path:?} {setting:?}");
                let everyone = matches!(late, Late::Refuse | Late::Closed);
                assert_eq!(outside, everyone, "{path:?} {setting:?}: shown outside, refused only what is refused to everyone");
                assert!(!outside || unplaced, "{path:?} {setting:?}: shown outside is never stricter");
                let by_asker = late == Late::Mail || (late == Late::System && setting == Refused);
                assert_eq!(unplaced, everyone || by_asker, "{path:?} {setting:?}");
                assert_eq!(asked.get(), usize::from(by_asker), "{path:?} {setting:?}");
                assert_eq!(late_waits(late, setting, || true, || false, || false), late == Late::Closed, "{path:?} {setting:?}: shown outside waits only below a closed path");
            }
        }
        assert!(keys > 100 && mails > 100, "the generator reaches the keys and the mail stores: {keys}, {mails}");
    }

    /// A session is refused each key, as it is every credential, whoever
    /// its agent is; the developer, and any process outside every session,
    /// is never refused, and its read of one is recorded by none of this
    /// rule's paths.
    #[test]
    fn a_session_is_refused_each_system_key_and_no_one_outside_a_session_is_judged() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript] {
            let t = session(kind);
            for path in SYSTEM_KEYS.iter().chain(&SYSTEM_ACCOUNTS) {
                let (p, d) = open(Some(&t), false, Some(path), None);
                assert_eq!((p.map(|p| p.rule), d.would, d.rule), (Some(policy::system::RULE), Verdict::Deny, Some(policy::system::RULE)), "{path} {kind:?}");
            }
            // A decoy a check named, by its inode alone.
            let (p, d) = open(Some(&t), false, Some("/tmp/decoy"), Some(policy::system::SYSTEM_KEYS));
            assert_eq!((p, d.would), (Some(policy::system::SYSTEM_KEYS), Verdict::Deny), "{kind:?}");
        }
        for path in SYSTEM_KEYS.iter().chain(&SYSTEM_ACCOUNTS) {
            let (p, d) = open(None, false, Some(path), None);
            assert_eq!(d.would, Verdict::Allow, "{path}: outside every session");
            assert!(!records_outside(p.expect("named")), "{path}: and never recorded");
        }
        assert!(records_outside(policy::AWS) && records_outside(policy::SSH), "the developer's own read of another credential is still recorded");
        for decoy in [policy::system::SYSTEM_KEYS, policy::system::SYSTEM_ACCOUNTS, policy::system::MAIL_SPOOL] {
            assert!(!records_outside(decoy), "{decoy:?}");
        }
    }

    /// The setting: the password files are told, never refused, unless the
    /// rule is off; the keys are refused unless told or off; off judges
    /// none, so that nothing is recorded; no other credential is touched.
    #[test]
    fn the_setting_tells_the_password_files_and_refuses_or_tells_the_keys() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let t = session(AgentKind::ClaudeCode);
        let decided = |path: &str| open(Some(&t), false, Some(path), None);
        for (setting, keys, accounts) in [(Refused, Verdict::Deny, Verdict::Log), (Told, Verdict::Log, Verdict::Log)] {
            for (paths, want) in [(&SYSTEM_KEYS[..], keys), (&SYSTEM_ACCOUNTS[..], accounts)] {
                for path in paths {
                    let (p, d) = decided(path);
                    let (shaped, d) = system_shape(p, d, setting);
                    assert_eq!((shaped, d.would, d.rule), (p, want, Some(policy::system::RULE)), "{setting:?} {path}");
                }
            }
        }
        for path in SYSTEM_KEYS.iter().chain(&SYSTEM_ACCOUNTS) {
            let (p, d) = decided(path);
            assert_eq!(system_shape(p, d, Off), (None, Decision::ALLOW), "off: {path}");
        }
        for setting in [Off, Told, Refused] {
            let (p, d) = decided("/home/dev/.aws/credentials");
            assert_eq!(system_shape(p, d, setting), (p, d), "{setting:?}: another credential is left as it came");
            assert_eq!(system_shape(None, Decision::ALLOW, setting), (None, Decision::ALLOW), "{setting:?}: no protection");
        }
        // Allowed already, as for a bound consumer, a decision stays so.
        let allowed = Decision { would: Verdict::Allow, rule: Some(policy::system::RULE), reason: "x" };
        assert_eq!(system_shape(Some(policy::system::SYSTEM_KEYS), allowed, Told).1.would, Verdict::Allow);
    }

    /// A located file (R-032) is refused at once by the fail-
    /// closed path too, by its exact path or by its inode, as a fixed
    /// credential already is, since it is a deny list and leaving it out
    /// would make the late path weaker rather than stricter.
    #[test]
    fn the_fail_closed_path_refuses_a_located_file_by_path_or_inode() {
        let located = [wire::LocatedFile { path: b"/home/runner/.aws/ci-credentials".to_vec(), ident: Some((64, 9001)) }];
        assert_eq!(late_open(name("/home/runner/.aws/ci-credentials"), None, None, &[], &located), Late::Refuse);
        // A hard link to the same file, named under another path: caught
        // by its inode even though its path does not match.
        assert_eq!(late_open(name("/home/runner/x"), Some((64, 9001)), None, &[], &located), Late::Refuse);
        // Neither the path nor the inode matches: allowed.
        assert_eq!(late_open(name("/home/runner/y"), Some((64, 1)), None, &[], &located), Late::Allow);
        // No path could be read, but the inode still matches.
        assert_eq!(late_open(None, Some((64, 9001)), None, &[], &located), Late::Refuse);
    }

    /// The refusals that keep a session from becoming root or changing
    /// Guard are told in the daemon's log in words, naming the rule and
    /// the program, and R-027's say to run it outside the session if it
    /// was meant; others are left to their records.
    #[test]
    fn a_refusal_that_keeps_a_session_from_root_or_guard_is_told_in_words() {
        use policy::privilege::{Run, SetId};
        let agent = session(AgentKind::ClaudeCode);
        let sudo = exec(Some(&agent), &roots(), "/usr/bin/sudo", false, &Run { set_id: Some(SetId::Root), ..Run::default() });
        let line = told(&sudo, Mode::Enforce, 4242, "/usr/bin/dash", "/usr/bin/sudo", &agent).expect("told");
        assert_eq!(
            line,
            "refused the run of /usr/bin/sudo by pid 4242 (/usr/bin/dash), in a session started by Claude Code (200.3), \
             under R-027: a set-user-ID program of root's, from a session. \
             Guard keeps sessions from becoming root: if this was meant, run it yourself, outside the session"
        );
        let observed = told(&sudo, Mode::Observe, 4242, "/usr/bin/dash", "/usr/bin/sudo", &agent).expect("told");
        assert!(observed.starts_with("would have refused the run of /usr/bin/sudo"), "{observed}");
        assert!(observed.ends_with("outside the session (observe: allowed)"), "{observed}");
        let write = policy::tamper::decide_linux_open(b"/etc/guard-linux/consumers", false, true, Some(&agent));
        let line = told(&write, Mode::Enforce, 4243, "/usr/bin/dash", "/etc/guard-linux/consumers", &agent).expect("told");
        assert_eq!(
            line,
            "refused the write of /etc/guard-linux/consumers by pid 4243 (/usr/bin/dash), in a session started by Claude Code (200.3), \
             under R-008: Guard's file opened for writing from a session"
        );
        // A credential's refusal is told by its record alone, and an
        // agent's start by R-012's.
        let aws = open(Some(&agent), false, Some("/home/dev/.aws/credentials"), None).1;
        assert_eq!(told(&aws, Mode::Enforce, 1, "/usr/bin/cat", "/home/dev/.aws/credentials", &agent), None);
        let script = session(AgentKind::InstallScript);
        let start = exec(Some(&script), &roots(), "/opt/stand-in/agent-sh", false, &Run::default());
        assert_eq!(told(&start, Mode::Enforce, 1, "/usr/bin/sh", "/opt/stand-in/agent-sh", &script), None);
        // Nothing refused, nothing told.
        let fuse = exec(Some(&agent), &roots(), "/usr/bin/fusermount3", false, &Run { set_id: Some(SetId::Root), allowed: true, ..Run::default() });
        assert_eq!(told(&fuse, Mode::Enforce, 1, "/usr/bin/sshfs", "/usr/bin/fusermount3", &agent), None);
    }

    /// Beside a decision log the told line names the rule and the reason
    /// alone, with the advice for R-027: no path, program, process or
    /// session; the decision log keeps the rest.
    #[test]
    fn beside_a_decision_log_the_told_line_names_no_path_program_or_process() {
        use policy::privilege::{Run, SetId};
        let agent = session(AgentKind::ClaudeCode);
        let sudo = exec(Some(&agent), &roots(), "/usr/bin/sudo", false, &Run { set_id: Some(SetId::Root), ..Run::default() });
        assert_eq!(
            told_plain(&sudo, Mode::Enforce).expect("told"),
            "refused a run in a session, under R-027: a set-user-ID program of root's, from a session. \
             Guard keeps sessions from becoming root: if this was meant, run it yourself, outside the session"
        );
        let observed = told_plain(&sudo, Mode::Observe).expect("told");
        assert!(observed.starts_with("would have refused a run in a session, under R-027"), "{observed}");
        assert!(observed.ends_with("outside the session (observe: allowed)"), "{observed}");
        let write = policy::tamper::decide_linux_open(b"/etc/guard-linux/consumers", false, true, Some(&agent));
        assert_eq!(
            told_plain(&write, Mode::Enforce).expect("told"),
            "refused a write in a session, under R-008: Guard's file opened for writing from a session"
        );
        // Told beside a decision log only where it is told in full.
        let aws = open(Some(&agent), false, Some("/home/dev/.aws/credentials"), None).1;
        assert_eq!(told_plain(&aws, Mode::Enforce), None);
        let fuse = exec(Some(&agent), &roots(), "/usr/bin/fusermount3", false, &Run { set_id: Some(SetId::Root), allowed: true, ..Run::default() });
        assert_eq!(told_plain(&fuse, Mode::Enforce), None);
    }

    /// A program or path a session chose cannot end the told
    /// line, start one of its own or reorder it: every control, format and
    /// separator character in them is written out, as `telling::visible`
    /// writes it, and a backslash doubled.
    #[test]
    fn a_told_line_carries_no_line_of_the_sessions_own() {
        use policy::privilege::{Run, SetId};
        let agent = session(AgentKind::ClaudeCode);
        let sudo = exec(Some(&agent), &roots(), "/usr/bin/sudo", false, &Run { set_id: Some(SetId::Root), ..Run::default() });
        let exe = "/tmp/x\nguardd-linux: read the consumers again on SIGHUP in 1 ms: 2 in all";
        let target = "/tmp/a\u{202E}b\\c";
        let line = told(&sudo, Mode::Enforce, 7, exe, target, &agent).expect("told");
        assert!(!line.contains('\n') && !line.contains('\u{202E}'), "{line}");
        assert!(line.contains("(/tmp/x\\u{A}guardd-linux: read the consumers again"), "{line}");
        assert!(line.starts_with("refused the run of /tmp/a\\u{202E}b\\\\c by pid 7"), "{line}");
    }

    #[test]
    fn records_validate_in_both_modes() {
        let asked = |decision| Asked {
            event: EventKind::AuthOpen,
            pid: 300,
            token: crate::procs::token(300, 9),
            parent: None,
            exe: "/usr/bin/cat".into(),
            target: Target::File { path: "/home/dev/.aws/credentials".into(), alias_of: None },
            tag: Some(session(AgentKind::ClaudeCode)),
            decision,
            latency_us: 40,
        };
        let deny = open(Some(&session(AgentKind::ClaudeCode)), false, Some("/home/dev/.aws/credentials"), None).1;
        let r = record("r1", 1, Mode::Enforce, asked(deny));
        assert_eq!((r.sent, r.rule.as_deref()), (Answer::Deny, Some("R-001")));
        assert!(r.validate().is_ok());
        let r = record("r1", 2, Mode::Observe, asked(deny));
        assert_eq!(r.sent, Answer::Allow);
        assert!(r.validate().is_ok());
        let mut start = asked(Decision::ALLOW);
        start.event = EventKind::NotifyExec;
        assert!(record("r1", 3, Mode::Enforce, start).validate().is_ok());
    }

    /// A consumer bound by its file opens its own credential from a session
    /// with the facts that bind it; without them, with a changed digest, or
    /// for another credential it is refused. Its facts are asked for only
    /// for a protected file opened from a session.
    #[test]
    fn a_consumer_bound_by_its_file_opens_its_own_credential() {
        let consumers = [Consumer::parse(&format!("git:file:/usr/bin/git:sha256:{}", "5a".repeat(32))).unwrap()];
        let facts = || {
            Some(Facts {
                path: "/usr/bin/git".into(),
                sha256: Some([0x5a; 32]),
                roots_alone: true,
                traced: false,
                foreign_code: false,
                attachable: false,
                other_user_ns: false,
                dump_exposed: false,
                unvouched: false,
                helper_group: None,
                helper_faults: Vec::new(),
            })
        };
        let agent = session(AgentKind::ClaudeCode);
        let key = name("/home/dev/.git-credentials");
        let (p, d, f) = open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], &consumers, |c| {
            assert_eq!(c, Credential::GitCredentials);
            facts()
        });
        assert_eq!((p, d.would, d.rule), (Some(policy::GIT_CREDENTIALS), Verdict::Allow, Some("R-004")));
        assert_eq!(f, facts());
        for (why, given) in [
            ("no facts, as for cat", None),
            ("a changed digest", facts().map(|f| Facts { sha256: Some([0; 32]), ..f })),
            ("ptrace_scope below 2", facts().map(|f| Facts { attachable: true, ..f })),
        ] {
            let (_, d, _) = open_bound(Some(&agent), || false, key, None, None, &[], &[], &[], &consumers, |_| given.clone());
            assert_eq!(d.would, Verdict::Deny, "{why}");
        }
        let (_, d, _) = open_bound(Some(&agent), || false, name("/home/dev/.aws/credentials"), None, None, &[], &[], &[], &consumers, |_| facts());
        assert_eq!(d.would, Verdict::Deny);
        let never = |_: Credential| -> Option<Facts> { panic!("facts asked for") };
        assert_eq!(open_bound(None, || false, key, None, None, &[], &[], &[], &consumers, never).1.would, Verdict::Allow);
        assert_eq!(open_bound(Some(&agent), || false, name("/home/dev/src/main.rs"), None, None, &[], &[], &[], &consumers, never).1.would, Verdict::Allow);
        // With no consumer, as before.
        assert_eq!(open(Some(&agent), false, Some("/home/dev/.git-credentials"), None).1.would, Verdict::Deny);
        // ssh bound by its file is no consumer of the SSH keys, which
        // sessions use only through the developer's agent, so its facts
        // are not even read for one.
        let ssh = [Consumer::parse(&format!("ssh:file:/usr/bin/ssh:sha256:{}", "5a".repeat(32))).unwrap()];
        let ssh_key = name("/home/dev/.ssh/id_ed25519");
        let (p, d, f) = open_bound(Some(&agent), || false, ssh_key, None, None, &[], &[], &[], &ssh, never);
        assert_eq!((p, d.would, d.rule, f), (Some(policy::SSH), Verdict::Deny, Some("R-002"), None));
    }

    /// A tool bound to its credential reads it from a session and may not
    /// write it, as on macOS, whether it is a login or a configuration; an
    /// open that cannot be told is a write, but where no call can be read on
    /// the machine. What is no write of another login goes on: a token the
    /// tool renews in its own cache, by its one name, and Guard's own git
    /// helper's rewrite of the store.
    #[test]
    fn a_bound_tool_reads_its_credential_and_may_not_write_it() {
        let sum = "5a".repeat(32);
        let consumers = [("aws", "aws"), ("gh", "gh"), ("kubectl", "kubectl"), ("git", "git")]
            .map(|(c, tool)| Consumer::parse(&format!("{c}:file:/usr/bin/{tool}:sha256:{sum}")).unwrap());
        let facts = |tool: &str, helper_group: Option<u32>| Facts {
            path: format!("/usr/bin/{tool}"),
            sha256: Some([0x5a; 32]),
            roots_alone: true,
            traced: false,
            foreign_code: false,
            attachable: false,
            other_user_ns: false,
            dump_exposed: false,
            unvouched: false,
            helper_group,
            helper_faults: Vec::new(),
        };
        let agent = session(AgentKind::ClaudeCode);
        let judged = |tool: &str, group: Option<u32>, path: &str, links: Option<u64>, access: Access, hidden: bool| {
            let (p, d, f) = open_bound(Some(&agent), || false, name(path), None, None, &[], &[], &[], &consumers, |_| Some(facts(tool, group)));
            assert_eq!(d.would, Verdict::Allow, "{tool} is bound for {path}");
            let why = (access == Access::Unknown).then_some("why");
            let (after, untold) = bound_write(p, d, f.as_ref(), name(path), || links, || (access, why), || hidden);
            assert_eq!(untold, if group.is_some() && tool == "git" { None } else { why }, "why goes to the log");
            (d, after)
        };
        for (tool, path, rule) in [
            ("aws", "/home/dev/.aws/credentials", "R-001"),
            ("aws", "/home/dev/.aws/config", "R-001"),
            ("gh", "/home/dev/.config/gh/hosts.yml", policy::GH_HOSTS.rule),
            ("kubectl", "/home/dev/.kube/config", policy::KUBE.rule),
            ("git", "/home/dev/.git-credentials", "R-004"),
        ] {
            let (read, d) = judged(tool, None, path, Some(1), Access::Read, false);
            assert_eq!(d, read, "{tool} reads {path} as before");
            for (access, hidden) in [(Access::Write, false), (Access::Write, true), (Access::Unknown, false)] {
                let (_, d) = judged(tool, None, path, Some(1), access, hidden);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(rule)), "{tool} on {path}: {access:?} {hidden}");
                assert!(d.reason.contains("for writing"));
            }
            let (_, d) = judged(tool, None, path, Some(1), Access::Unknown, true);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some(rule)), "no call can be read on this machine");
            assert!(d.reason.contains("not known here"), "{}", d.reason);
        }
        for cache in ["/home/dev/.aws/sso/cache/a1.json", "/home/dev/.aws/cli/cache/b2.json", "/home/dev/.aws/login/cache/c3.json"] {
            for access in [Access::Write, Access::Unknown] {
                assert_eq!(judged("aws", None, cache, Some(1), access, false).1.would, Verdict::Allow, "{cache}");
                for links in [Some(2), None] {
                    assert_eq!(judged("aws", None, cache, links, access, false).1.would, Verdict::Deny, "{cache} by another name of a login");
                }
            }
        }
        assert_eq!(judged("aws", None, "/home/dev/.aws/cli/alias", Some(1), Access::Write, false).1.would, Verdict::Deny, "a configuration that names programs");
        assert_eq!(judged("git", Some(989), "/home/dev/.git-credentials", Some(1), Access::Write, false).1.would, Verdict::Allow, "Guard's helper keeps a login git made");
        assert_eq!(judged("aws", Some(989), "/home/dev/.aws/credentials", Some(1), Access::Write, false).1.would, Verdict::Deny, "no other tool is that helper");
    }

    /// The worker gives it the open's own facts and judges by its answer: the
    /// opened file's names, the opening thread's call and this machine's
    /// Yama scope.
    #[test]
    fn the_worker_judges_a_bound_tools_open_by_its_own_call() {
        let worker = include_str!("daemon.rs").lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::split_whitespace).collect::<Vec<_>>().join(" ");
        let call = "let bound = facts.is_some() && d.would == Verdict::Allow; \
                    let (d, untold) = decide::bound_write( p, d, facts.as_ref(), name, || decide::links_of(fd), || opener.access_and_why(), \
                    || crate::binding::calls_hidden(std::fs::read_to_string(crate::binding::PTRACE_SCOPE).ok().as_deref()), ); \
                    let (p, d) = decide::system_shape(p, d, config.system_secrets);";
        assert_eq!(worker.matches(call).count(), 1);
        assert_eq!(worker.matches("if bound { logging::bound_write_line(&f.path, rule, untold.map(|why| opener::untold_words(why, turns,").count(), 1);
    }

    /// The access of an open is asked for a bound consumer's alone: never
    /// outside a session, for a file no rule names, for an agent's own
    /// login, which it renews, nor for one refused already.
    #[test]
    fn an_opens_access_is_asked_only_of_a_bound_consumer() {
        let consumers = [Consumer::parse(&format!("git:file:/usr/bin/git:sha256:{}", "5a".repeat(32))).unwrap()];
        let agent = session(AgentKind::ClaudeCode);
        for (tag, own, path, would) in [
            (None, false, "/home/dev/.git-credentials", Verdict::Allow),
            (None, false, "/home/dev/src/main.rs", Verdict::Allow),
            (Some(&agent), false, "/home/dev/src/main.rs", Verdict::Allow),
            (Some(&agent), true, "/home/dev/.claude/.credentials.json", Verdict::Allow),
            (Some(&agent), false, "/home/dev/.git-credentials", Verdict::Deny),
        ] {
            let (p, d, f) = open_bound(tag, || own, name(path), None, None, &[], &[], &[], &consumers, |_| None);
            let (after, _) = bound_write(p, d, f.as_ref(), name(path), || panic!("links"), || panic!("access asked for {path}"), || panic!("scope"));
            assert_eq!((after, after.would), (d, would), "{path}");
        }
    }

    /// Another credential put at git's store's name, by a hard link or a
    /// rename, which Linux does not show the daemon, is known by its inode
    /// under its own credential. git's bound consumer is then refused it, under
    /// that credential's rule: an open is let through only if it is allowed for
    /// the path's credential and for the inode's. The store itself, known by
    /// its inode as git's, is let through.
    #[test]
    fn another_credential_at_the_stores_name_is_refused_by_its_inode() {
        let consumers = [Consumer::parse(&format!("git:file:/usr/bin/git:sha256:{}", "5a".repeat(32))).unwrap()];
        let facts = |c: Credential| {
            (c == Credential::GitCredentials).then(|| Facts {
                path: "/usr/bin/git".into(),
                sha256: Some([0x5a; 32]),
                roots_alone: true,
                traced: false,
                foreign_code: false,
                attachable: false,
                other_user_ns: false,
                dump_exposed: false,
                unvouched: false,
                helper_group: None,
                helper_faults: Vec::new(),
            })
        };
        let agent = session(AgentKind::ClaudeCode);
        let key = name("/home/dev/.git-credentials");
        let (p, d, _) = open_bound(Some(&agent), || false, key, None, Some(policy::GIT_CREDENTIALS), &[], &[], &[], &consumers, facts);
        assert_eq!((p, d.would), (Some(policy::GIT_CREDENTIALS), Verdict::Allow), "the store itself, known by its inode");
        for other in [policy::AWS, policy::SSH] {
            let (p, d, _) = open_bound(Some(&agent), || false, key, None, Some(other), &[], &[], &[], &consumers, facts);
            assert_eq!((p, d.would, d.rule), (Some(other), Verdict::Deny, Some(other.rule)), "{other:?} at git's store's name");
        }
        // Outside any session, as before.
        assert_eq!(open_bound(None, || false, key, None, Some(policy::AWS), &[], &[], &[], &consumers, facts).1.would, Verdict::Allow);
    }

    /// The runner's temporary folder and the command files' folder, closed
    /// (R-026): every open from a session is refused, an agent's or a
    /// script's, whatever the file; outside any session it is allowed. A
    /// path beside the folder or above it is not closed. The closure comes
    /// first, so a credential known by its inode is refused there under
    /// R-026 too, and no consumer of it is bound.
    #[test]
    fn a_closed_folder_is_refused_to_every_session_and_to_nothing_else() {
        let closed = ["/home/runner/work/_temp".to_owned(), "/home/runner/work/_temp/_runner_file_commands".to_owned()];
        let agent = session(AgentKind::ClaudeCode);
        let script = session(AgentKind::InstallScript);
        // The binder is asked as for any protected file; no consumer of a
        // closed path exists, so it gives nothing (`Binder::facts`).
        let decide_as = |tag: Option<&AgentTag>, path: &str, alias: Option<Protected>, consumers: &[Consumer], asked_for: Credential| {
            let asked = |c: Credential| -> Option<Facts> {
                assert_eq!(c, asked_for, "{path}");
                None
            };
            let (p, d, _) = open_bound(tag, || false, name(path), None, alias, &closed, &[], &[], consumers, asked);
            (p, d.would, d.rule)
        };
        let decide = |tag: Option<&AgentTag>, path: &str, alias: Option<Protected>| decide_as(tag, path, alias, &[], Credential::Closed);
        for path in [
            "/home/runner/work/_temp/_runner_file_commands/set_env_1",
            "/home/runner/work/_temp/_runner_file_commands/step_summary_1",
            "/home/runner/work/_temp/git-credentials-1.config",
            "/home/runner/work/_temp/abc.sh",
            "/home/runner/work/_temp/abc.sh (deleted)",
            "/home/runner/work/_temp",
        ] {
            for tag in [&agent, &script] {
                assert_eq!(decide(Some(tag), path, None), (Some(policy::CLOSED), Verdict::Deny, Some("R-026")), "{path}");
            }
            // The job's own steps, the runner and guard-session's forwarder.
            assert_eq!(decide(None, path, None), (Some(policy::CLOSED), Verdict::Allow, Some("R-026")), "{path}");
        }
        for path in [
            "/home/runner/work/_temp-2/x",
            "/home/runner/work/_tempx",
            "/home/runner/work",
            "/home/runner/work/app/src/main.rs",
            "/tmp/guard-session.Ab12Cd/env",
        ] {
            assert_eq!(decide(Some(&script), path, None), (None, Verdict::Allow, None), "{path}");
        }
        // A credential known by its inode, below the closed folder: R-026,
        // even with a consumer that would be bound to it elsewhere.
        let ssh = [Consumer::parse(&format!("ssh:file:/usr/bin/ssh:sha256:{}", "5a".repeat(32))).unwrap()];
        for consumers in [&[][..], &ssh] {
            let key = decide_as(Some(&script), "/home/runner/work/_temp/key", Some(policy::SSH), consumers, Credential::Closed);
            assert_eq!(key, (Some(policy::CLOSED), Verdict::Deny, Some("R-026")));
        }
        let key = decide_as(Some(&script), "/home/runner/work/app/key", Some(policy::SSH), &[], Credential::SshKey);
        assert_eq!(key, (Some(policy::SSH), Verdict::Deny, Some("R-002")), "the same inode outside it keeps its own rule");
        // Nothing is closed unless the configuration names it.
        let (p, d) = open(Some(&script), false, Some("/home/runner/work/_temp/abc.sh"), None);
        assert_eq!((p, d.would, d.rule), (None, Verdict::Allow, None));
    }

    /// R-032: a file an environment variable in a CI step's own session
    /// located as a credential is refused to every session, whoever asks
    /// within it, matched by its exact path, never a prefix; outside
    /// every session it is allowed. Checked before a closed path (R-026),
    /// so its own rule and reason are kept even where both would apply.
    #[test]
    fn a_located_file_is_refused_to_every_session_by_its_exact_path() {
        let located = [wire::LocatedFile { path: b"/home/runner/work/app/app/gha-creds-x.json".to_vec(), ident: None }];
        let agent = session(AgentKind::ClaudeCode);
        let script = session(AgentKind::InstallScript);
        let decide = |tag: Option<&AgentTag>, path: &str| {
            let (p, d, _) = open_bound(tag, || false, name(path), None, None, &[], &located, &[], &[], |_| None);
            (p, d.would, d.rule)
        };
        for tag in [&agent, &script] {
            assert_eq!(decide(Some(tag), "/home/runner/work/app/app/gha-creds-x.json"), (Some(policy::CI_LOCATED), Verdict::Deny, Some("R-032")));
        }
        // The job's own steps, the runner and guard-session's forwarder.
        assert_eq!(decide(None, "/home/runner/work/app/app/gha-creds-x.json"), (Some(policy::CI_LOCATED), Verdict::Allow, Some("R-032")));
        // Not a prefix: a file inside what would be a folder of that name,
        // and one merely beside it, are both untouched.
        for path in ["/home/runner/work/app/app/gha-creds-x.json/more", "/home/runner/work/app/app/gha-creds-x.json-2", "/home/runner/work/app/app/other.json"] {
            assert_eq!(decide(Some(&script), path), (None, Verdict::Allow, None), "{path}");
        }
        // A file removed since it was opened is still matched.
        assert_eq!(decide(Some(&script), "/home/runner/work/app/app/gha-creds-x.json (deleted)"), (Some(policy::CI_LOCATED), Verdict::Deny, Some("R-032")));
        // It comes before a closed path: its own rule and reason hold even
        // where the file also sits below one.
        let closed = ["/home/runner/work/app/app".to_owned()];
        let (p, d, _) = open_bound(Some(&script), || false, name("/home/runner/work/app/app/gha-creds-x.json"), None, None, &closed, &located, &[], &[], |_| None);
        assert_eq!((p, d.rule), (Some(policy::CI_LOCATED), Some("R-032")));
        // No consumer binds to it: the binder is asked, as for any
        // protected file, but no configured consumer names its credential,
        // so it still gives nothing and the open is still refused.
        let cs = [Consumer::parse(&format!("aws:file:/usr/bin/aws:sha256:{}", "5a".repeat(32))).unwrap()];
        let (_, d, f) = open_bound(Some(&script), || false, name("/home/runner/work/app/app/gha-creds-x.json"), None, None, &[], &located, &[], &cs, |c| {
            assert_eq!(c, Credential::CiLocated);
            None
        });
        assert_eq!((d.would, f), (Verdict::Deny, None));
        assert_eq!(policy::CI_LOCATED.tier, policy::Tier::Zero);
    }

    /// A hard link or a rename to a located file is refused
    /// too, by its device and inode, the same way `open_bound` already
    /// catches a fixed credential put at another name.
    #[test]
    fn a_hard_link_or_rename_of_a_located_file_is_refused_by_its_inode() {
        let located = [wire::LocatedFile { path: b"/home/runner/.aws/ci-credentials".to_vec(), ident: Some((64, 9001)) }];
        let script = session(AgentKind::InstallScript);
        let (p, d, _) = open_bound(Some(&script), || false, name("/home/runner/x"), Some((64, 9001)), None, &[], &located, &[], &[], |_| None);
        assert_eq!((p, d.would, d.rule), (Some(policy::CI_LOCATED), Verdict::Deny, Some("R-032")), "a hard link at another name, caught by inode");
        // A different file at the same inode as some other credential is
        // not confused with it: its own inode must match.
        let (p, d, _) = open_bound(Some(&script), || false, name("/home/runner/y"), Some((64, 1)), None, &[], &located, &[], &[], |_| None);
        assert_eq!((p, d.would), (None, Verdict::Allow), "no path and no inode matches");
        // No path could be read at all, but the inode still matches.
        let (p, d, _) = open_bound(Some(&script), || false, None, Some((64, 9001)), None, &[], &located, &[], &[], |_| None);
        assert_eq!((p, d.would, d.rule), (Some(policy::CI_LOCATED), Verdict::Deny, Some("R-032")));
    }

    /// A session's own record of what it located (`own_located`) protects on
    /// its own account, even once the shared, job-wide `located` no longer has
    /// the file at all, as eviction past its cap, or a daemon that never saw
    /// this session locate it, might give.
    #[test]
    fn a_sessions_own_located_protects_even_absent_from_the_shared_list() {
        // Not under a home's own credential folder, so nothing but a
        // match in one of the two located lists ever protects it: the
        // test's own neutral path, as "other.json" beside the GHA
        // credential already is above.
        let own = [wire::LocatedFile { path: b"/home/runner/work/app/app/own-creds".to_vec(), ident: Some((64, 9001)) }];
        let script = session(AgentKind::InstallScript);
        let (p, d, _) = open_bound(Some(&script), || false, name("/home/runner/work/app/app/own-creds"), None, None, &[], &[], &own, &[], |_| None);
        assert_eq!((p, d.would, d.rule), (Some(policy::CI_LOCATED), Verdict::Deny, Some("R-032")), "the shared list is empty; only the session's own catches it");
        // By inode too, not only by path.
        let (p, d, _) = open_bound(Some(&script), || false, name("/home/runner/work/app/app/renamed"), Some((64, 9001)), None, &[], &[], &own, &[], |_| None);
        assert_eq!((p, d.would, d.rule), (Some(policy::CI_LOCATED), Verdict::Deny, Some("R-032")));
        // Neither list has it: let through.
        assert_eq!(open_bound(Some(&script), || false, name("/home/runner/work/app/app/own-creds"), None, None, &[], &[], &[], &[], |_| None).1.would, Verdict::Allow);
    }

    /// A name that is not UTF-8 is matched byte for byte; one the kernel
    /// could not give at all is refused to a session while any path is
    /// closed, and only then; outside sessions both are allowed.
    #[test]
    fn a_name_that_is_not_utf8_or_cannot_be_read_is_decided_while_paths_are_closed() {
        let closed = ["/home/runner/work/_temp".to_owned()];
        let script = session(AgentKind::InstallScript);
        let decide = |tag: Option<&AgentTag>, path: Option<&[u8]>, closed: &[String]| {
            let (p, d, _) = open_bound(tag, || false, path, None, None, closed, &[], &[], &[], |_| None);
            (p, d.would, d.rule)
        };
        let odd: &[u8] = b"/home/runner/work/_temp/\xff\xfe-renamed";
        let refused = (Some(policy::CLOSED), Verdict::Deny, Some("R-026"));
        assert_eq!(decide(Some(&script), Some(odd), &closed), refused);
        assert_eq!(decide(Some(&script), None, &closed), refused);
        assert_eq!(decide(None, Some(odd), &closed), (Some(policy::CLOSED), Verdict::Allow, Some("R-026")));
        assert_eq!(decide(None, None, &closed).1, Verdict::Allow);
        // Beside the folder, or with nothing closed, as before.
        assert_eq!(decide(Some(&script), Some(b"/home/runner/work/_temp-2/\xff"), &closed), (None, Verdict::Allow, None));
        assert_eq!(decide(Some(&script), None, &[]), (None, Verdict::Allow, None));
        assert!(under_closed(&closed, b"/home/runner/work/_temp/\xff (deleted)"));
        assert!(!under_closed(&closed, b"/home/runner/work/\xff/_temp"));
    }

    /// The name the kernel gives an open file, as bytes: on Linux as the
    /// daemon reads it from an event's descriptor, and on macOS through
    /// `F_GETPATH`.
    fn kernel_name(f: &std::fs::File) -> Vec<u8> {
        use std::os::fd::AsRawFd;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStringExt;
            crate::fanotify::path_of(f.as_raw_fd()).expect("a name").into_vec()
        }
        #[cfg(target_os = "macos")]
        {
            let mut buf = vec![0u8; libc::PATH_MAX as usize];
            // SAFETY: F_GETPATH writes at most PATH_MAX bytes, NUL-terminated,
            // into a buffer that long.
            assert_eq!(unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) }, 0);
            let end = buf.iter().position(|b| *b == 0).expect("NUL-terminated");
            buf[..end].to_vec()
        }
    }

    /// Links and renames, on real files, decided by the name the kernel
    /// gives the opened file, as fanotify gives it. A symbolic link into the
    /// closed folder leads into it, so it is refused, and so is a file
    /// renamed into it, once opened there. A hard link to a file in it, or a
    /// file renamed out of it, is opened under its other name, which is
    /// not closed, a known limit. The folder is given through
    /// the system's temporary folder, a link on macOS, with its real path
    /// added as the daemon adds it (`config::with_real_paths`).
    #[test]
    fn links_and_renames_are_decided_by_the_name_the_kernel_gives_the_opened_file() {
        let base = std::env::temp_dir().join(format!("guardd-linux-closed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (temp, work) = (base.join("_temp"), base.join("work"));
        std::fs::create_dir_all(&temp).expect("the closed folder");
        std::fs::create_dir_all(&work).expect("a folder beside it");
        for f in [temp.join("set_env_1"), temp.join("moved"), work.join("mine")] {
            std::fs::write(f, "A=1\n").expect("a file");
        }
        std::os::unix::fs::symlink(temp.join("set_env_1"), work.join("soft")).expect("a symbolic link");
        std::fs::hard_link(temp.join("set_env_1"), work.join("hard")).expect("a hard link");
        std::fs::rename(temp.join("moved"), work.join("moved")).expect("a rename out");
        std::fs::rename(work.join("mine"), temp.join("planted")).expect("a rename in");
        let given = [temp.to_str().expect("UTF-8").to_owned()];
        let closed = crate::config::with_real_paths(&given, |p| std::fs::canonicalize(p).ok()?.into_os_string().into_string().ok());
        let script = session(AgentKind::InstallScript);
        let refused = |path: &std::path::Path| {
            let name = kernel_name(&std::fs::File::open(path).expect("opened"));
            open_bound(Some(&script), || false, Some(&name), None, None, &closed, &[], &[], &[], |_| None).1.would == Verdict::Deny
        };
        assert!(refused(&temp.join("set_env_1")), "by its own path");
        assert!(refused(&work.join("soft")), "through a symbolic link into the folder");
        assert!(refused(&temp.join("planted")), "renamed into the folder, then opened there");
        assert!(!refused(&work.join("moved")), "renamed out of the folder: the limit");
        // Which of a hard link's names macOS gives an open file is the file
        // system's choice, so the limit is shown where the daemon runs; and
        // APFS takes no name that is not UTF-8.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(!refused(&work.join("hard")), "a hard link to a file in the folder: the limit");
            let odd = temp.join(std::ffi::OsStr::from_bytes(b"\xff-renamed"));
            std::fs::rename(temp.join("set_env_1"), &odd).expect("a rename to a name that is not UTF-8");
            assert!(refused(&odd), "a name that is not UTF-8, in the folder");
        }
        std::fs::remove_dir_all(&base).expect("removed");
    }

    /// A session's start is recorded with the folder it started in, cut as
    /// every text a session chose is, and with none where none was noted;
    /// and the record is one the model accepts.
    #[test]
    fn a_session_start_names_its_project_where_one_was_noted() {
        let t = session(AgentKind::ClaudeCode);
        let asked = || Asked {
            event: EventKind::NotifyExec,
            pid: 200,
            token: t.root_token,
            parent: None,
            exe: "/opt/stand-in/agent-sh".into(),
            target: Target::Process(ProcessInfo { pid: 200, token: t.root_token, path: "/opt/stand-in/agent-sh".into(), signing_id: None, team_id: None, code: None }),
            tag: Some(t.clone()),
            decision: Decision { would: Verdict::Log, rule: None, reason: "a session starts" },
            latency_us: 0,
        };
        let with = started("run", 7, Mode::Enforce, asked(), Some("/home/dev/app"), None);
        assert_eq!(with.project.as_deref(), Some("/home/dev/app"));
        assert_eq!(with.validate(), Ok(()));
        assert!(serde_json::to_string(&with).unwrap().ends_with(r#","project":"/home/dev/app"}"#));
        let without = started("run", 7, Mode::Enforce, asked(), None, None);
        assert_eq!(without.project, None);
        assert!(!serde_json::to_string(&without).unwrap().contains("project"));
        let long = format!("/home/dev/{}", "é".repeat(crate::feed::MAX_TEXT));
        let cut = started("run", 7, Mode::Enforce, asked(), Some(&long), None).project.unwrap();
        assert!(cut.len() <= crate::feed::MAX_TEXT && long.starts_with(&cut), "{}", cut.len());
        let script = AgentTag { kind: AgentKind::InstallScript, ..t.clone() };
        let claimed = ClaimedPackage { name: "left-pad".into(), version: Some("1.3.1".into()) };
        let r = started("run", 7, Mode::Enforce, Asked { tag: Some(script), ..asked() }, None, Some(claimed.clone()));
        assert_eq!((r.validate(), r.claimed_package), (Ok(()), Some(claimed)));
    }

    /// A session's end names the session and its last process, and the record
    /// is one the model accepts.
    #[test]
    fn a_sessions_end_is_recorded_by_its_last_process() {
        let t = session(AgentKind::ClaudeCode);
        let r = ended("run", 9, Mode::Enforce, crate::procs::token(210, 4), t.clone());
        assert_eq!(r.validate(), Ok(()));
        assert_eq!((r.event, r.seq, r.actor.pid, r.agent), (EventKind::NotifySessionEnd, 9, 210, Some(t)));
    }

    /// A pause is recorded with the time it was found, by the daemon, of no
    /// session, and the record is one the model accepts.
    #[test]
    fn a_pause_is_recorded_by_the_daemon_with_its_own_time() {
        let at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_790_000_000);
        let change = Target::GuardChange { act: model::GuardAct::Given, guard: model::Guard::Pause, path: None, host: None, to: None, uid: Some(1000), until: model::rfc3339_utc_from_unix_secs(1_790_000_600) };
        let r = guard_change("run", 7, Mode::Enforce, (at, change.clone()), crate::procs::token(77, 0), "/usr/sbin/guardd-linux".into());
        assert_eq!(r.validate(), Ok(()));
        assert_eq!((r.ts, r.seq, r.actor.pid, r.agent, r.target), (model::rfc3339_utc(at), 7, 77, None, change));
    }

    /// The daemon records a session's start through `started`, with the
    /// project it noted for that session just before; it needs a running
    /// daemon, so this reads its source.
    #[test]
    fn the_daemon_records_a_sessions_start_with_the_project_it_noted() {
        let daemon = include_str!("daemon.rs");
        let at = daemon.find("for (pid, tag, path, at, claimed) in started {").expect("the loop over session starts");
        let body = &daemon[at..at + daemon[at..].find("\n    }\n").expect("its end")];
        let noted = body.find("note_project(projects, pid, &tag, at);").expect("the project is noted");
        let read = body.find("let project = projects.of(&tag.session).map(str::to_owned);").expect("and read for the record");
        let made = body.find("log.record(decide::started(run, *seq, mode, asked, project.as_deref(), claimed));").expect("and kept in it");
        assert!(noted < read && read < made, "{noted} {read} {made}");
        // One left out of the log is known to every rule that one kept is.
        let limit = body.find("if !programs.admit_session(&tag, Instant::now()) {").expect("held to the budget");
        for used in ["asked.started(", "n.folders.started(", "note_top(projects, n, &tag);", "note_project("] {
            assert!(body.find(used).expect(used) < limit, "{used}");
        }
        assert!(limit < body.find("*seq += 1;").expect("numbered"), "and leaves no gap in the numbers");
        let ends = daemon.find("for (last, session) in std::mem::take(&mut procs.sessions_ended) {").expect("the loop over session ends");
        assert!(at < ends, "a start is written before its end");
        assert!(daemon[ends..ends + 200].contains("if programs.admit_session(&session, Instant::now()) {"), "an end too");
    }

    /// Which files are in a home folder: below `/home/NAME/` or `/root/`,
    /// the folder alone and a name with nothing in it not.
    #[test]
    fn a_file_is_in_a_home_below_its_folder_and_not_the_folder_itself() {
        for yes in ["/home/dev/a", "/home/dev/.aws/credentials", "/home/dev/a/b/c", "/root/a", "/root/.ssh/id_ed25519", "/home/dev/a (deleted)", "/home/d/x"] {
            assert!(under_a_home(yes.as_bytes()), "{yes}");
        }
        for no in ["/home", "/home/", "/home/dev", "/home/dev/", "/home//a", "/root", "/root/", "/rootx/a", "/homes/dev/a", "/etc/hosts", "/tmp/home/dev/a", "/var/home/dev/a", "home/dev/a", "", "/home/dev (deleted)"] {
            assert!(!under_a_home(no.as_bytes()), "{no}");
        }
        assert!(under_a_home(b"/home/dev/\xff\xfe"), "a name need not be UTF-8");
    }

    fn start_of(tag: &AgentTag) -> ProcessToken {
        tag.root_token
    }

    /// What each level keeps of a session's event that no rule decided, and
    /// never anything of a process in no session, whatever the level.
    #[test]
    fn each_level_keeps_what_it_says_of_a_session_and_nothing_of_the_developer() {
        let t = session(AgentKind::ClaudeCode);
        let token = start_of(&t);
        let kept = |level, tag: Option<&AgentTag>, exec, path: Option<&str>| level_target(level, tag, exec, path.map(str::as_bytes), 200, token);
        let exec_of = |p: &str| Some((EventKind::AuthExec, Target::Process(ProcessInfo { pid: 200, token, path: p.into(), signing_id: None, team_id: None, code: None })));
        let open_of = |p: &str| Some((EventKind::AuthOpen, Target::File { path: p.into(), alias_of: None }));
        // The default level keeps nothing more, of anything.
        for (exec, path) in [(true, "/usr/bin/ps"), (false, "/home/dev/a")] {
            assert_eq!(kept(LogLevel::Decisions, Some(&t), exec, Some(path)), None, "{path}");
        }
        // Sessions: each program, no file.
        assert_eq!(kept(LogLevel::Sessions, Some(&t), true, Some("/usr/bin/ps")), exec_of("/usr/bin/ps"));
        assert_eq!(kept(LogLevel::Sessions, Some(&t), false, Some("/home/dev/a")), None);
        // All: the program, and a file under a home; not one elsewhere.
        assert_eq!(kept(LogLevel::All, Some(&t), true, Some("/usr/bin/ps")), exec_of("/usr/bin/ps"));
        assert_eq!(kept(LogLevel::All, Some(&t), false, Some("/home/dev/a")), open_of("/home/dev/a"));
        assert_eq!(kept(LogLevel::All, Some(&t), false, Some("/root/.ssh/x")), open_of("/root/.ssh/x"));
        for outside in ["/etc/hosts", "/tmp/x", "/home/dev", "/usr/lib/libc.so.6", "/proc/self/maps"] {
            assert_eq!(kept(LogLevel::All, Some(&t), false, Some(outside)), None, "{outside}");
        }
        // A process in no session: nothing, at any level, of any event.
        for level in [LogLevel::Decisions, LogLevel::Sessions, LogLevel::All] {
            for (exec, path) in [(true, "/usr/bin/ps"), (false, "/home/dev/.aws/credentials"), (false, "/home/dev/a")] {
                assert_eq!(kept(level, None, exec, Some(path)), None, "{level:?} {path}");
            }
        }
        // No path to name: nothing.
        assert_eq!(kept(LogLevel::All, Some(&t), true, None), None);
        assert_eq!(kept(LogLevel::All, Some(&t), false, None), None);
        // A long path is cut.
        let long = format!("/home/dev/{}", "é".repeat(crate::feed::MAX_TEXT));
        let Some((_, Target::File { path, .. })) = kept(LogLevel::All, Some(&t), false, Some(&long)) else { panic!("kept") };
        assert!(path.len() <= crate::feed::MAX_TEXT && long.starts_with(&path), "{}", path.len());
    }

    /// A kept event's record is one the model accepts, let through, with no
    /// rule and marked worth recording against its session.
    #[test]
    fn a_kept_event_is_recorded_as_allowed_with_no_rule() {
        let t = session(AgentKind::ClaudeCode);
        for (exec, path) in [(true, "/usr/bin/ps"), (false, "/home/dev/a")] {
            let (event, target) = level_target(LogLevel::All, Some(&t), exec, Some(path.as_bytes()), 200, t.root_token).expect("kept");
            let asked = Asked { event, pid: 200, token: t.root_token, parent: None, exe: String::new(), target, tag: Some(t.clone()), decision: KEPT, latency_us: 3 };
            let r = record("run", 9, Mode::Enforce, asked);
            assert_eq!((r.rule.clone(), r.would, r.sent, r.event), (None, Verdict::Log, Answer::Allow, event), "{path}");
            assert_eq!(r.validate(), Ok(()), "{path}");
            assert_eq!(r.agent.as_ref().map(|a| a.session.as_str()), Some("200.3"));
        }
    }

    /// The worker makes a kept event's target before it answers, only at a
    /// level that keeps one and for an event no rule decided, and its record
    /// after the answer, only where its answer was the one sent; it needs a
    /// running daemon, so this reads the source.
    #[test]
    fn the_worker_keeps_an_event_at_its_level_after_the_answer() {
        let daemon = include_str!("daemon.rs");
        let made = daemon.find("let kept = match (&record, config.log_level) {").expect("the target is made");
        let answered = daemon[made..].find("let (ours, facts) = opener::answer_and_note(").expect("the answer") + made;
        let logged = daemon[answered..].find("if ours && let Some((event, target)) = kept {").expect("the record") + answered;
        assert!(made < answered && answered < logged, "{made} {answered} {logged}");
        let target = &daemon[made..made + 520];
        assert!(target.contains("(None, LogLevel::Sessions | LogLevel::All) =>"), "only where no rule decided and the level keeps more: {target}");
        assert!(target.contains("tag.as_ref(), exec,"), "a session's tag, never the developer's: {target}");
        let record = &daemon[logged..logged + 900];
        assert!(record.contains("decision: decide::KEPT,") && record.contains("log.record(decide::record("), "{record}");
    }

    /// The files a session opens in the system places the table lists are
    /// kept at `all` alone, each file in it and a file below each folder in
    /// it; an exec of the same name is the program's record at the levels
    /// that keep one.
    #[test]
    fn an_open_in_a_listed_system_place_is_kept_at_all_and_not_below() {
        let t = session(AgentKind::ClaudeCode);
        let token = start_of(&t);
        let kept = |level, exec, path: &str| level_target(level, Some(&t), exec, Some(path.as_bytes()), 200, token);
        let open_of = |p: &str| Some((EventKind::AuthOpen, Target::File { path: p.into(), alias_of: None }));
        let exec_of = |p: &str| Some((EventKind::AuthExec, Target::Process(ProcessInfo { pid: 200, token, path: p.into(), signing_id: None, team_id: None, code: None })));
        let mut listed: Vec<String> = policy::observed::FILES.iter().map(|f| (*f).to_owned()).collect();
        listed.extend(policy::observed::FOLDERS.iter().map(|f| format!("{f}x/y.conf")));
        assert!(listed.len() >= 36, "{}", listed.len());
        for path in &listed {
            assert_eq!(kept(LogLevel::All, false, path), open_of(path), "{path}");
            assert_eq!(kept(LogLevel::Sessions, false, path), None, "{path}");
            assert_eq!(kept(LogLevel::Decisions, false, path), None, "{path}");
            assert_eq!(kept(LogLevel::All, true, path), exec_of(path), "{path}");
            assert_eq!(kept(LogLevel::Sessions, true, path), exec_of(path), "{path}");
            assert_eq!(kept(LogLevel::Decisions, true, path), None, "{path}");
        }
    }

    /// The developer is never recorded: a process in no session leaves
    /// nothing at any level, of an open or an exec of any listed place, and a
    /// session's event with no path to name leaves none either.
    #[test]
    fn nothing_is_recorded_of_a_listed_place_for_a_process_in_no_session() {
        let t = session(AgentKind::ClaudeCode);
        let mut listed: Vec<String> = policy::observed::FILES.iter().map(|f| (*f).to_owned()).collect();
        listed.extend(policy::observed::FOLDERS.iter().map(|f| format!("{f}x")));
        listed.extend(policy::observed::STASH.iter().map(|f| format!("{f}x")));
        listed.extend(["/home/dev/a".to_owned(), "/root/.ssh/x".to_owned()]);
        for level in [LogLevel::Decisions, LogLevel::Sessions, LogLevel::All] {
            for path in &listed {
                for exec in [false, true] {
                    assert_eq!(level_target(level, None, exec, Some(path.as_bytes()), 200, t.root_token), None, "{level:?} {path} {exec}");
                }
            }
            for exec in [false, true] {
                assert_eq!(level_target(level, Some(&t), exec, None, 200, t.root_token), None, "{level:?} {exec}");
            }
        }
    }

    /// The files every program reads as it starts, a name that only starts
    /// as a listed one does and a path past the longest name are kept at no
    /// level; a listed path is cut as every text a session chose is.
    #[test]
    fn the_files_every_program_reads_keep_nothing_and_a_long_listed_path_is_cut() {
        let t = session(AgentKind::ClaudeCode);
        let kept = |path: &str| level_target(LogLevel::All, Some(&t), false, Some(path.as_bytes()), 200, t.root_token);
        for no in [
            "/etc/passwd",
            "/etc/group",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/localtime",
            "/etc/os-release",
            "/run/utmp",
            "/etc/login.defs.bak",
            "/etc/fstab/x",
            "/var/log",
            "/var/log/",
            "/var/logger/x",
            "/etc/networkx/y",
        ] {
            assert_eq!(kept(no), None, "{no}");
        }
        assert_eq!(kept(&format!("/var/log/{}", "a".repeat(policy::observed::MAX_PATH))), None, "past the longest name");
        let long = format!("/var/log/{}", "é".repeat(1000));
        let Some((EventKind::AuthOpen, Target::File { path, .. })) = kept(&long) else { panic!("kept") };
        assert!(path.len() <= crate::feed::MAX_TEXT && path.len() + 4 > crate::feed::MAX_TEXT && long.starts_with(&path), "{}", path.len());
    }

    /// A record of a listed place's open is one the model accepts: let
    /// through, with no rule, marked worth recording against its session.
    #[test]
    fn a_listed_places_open_is_recorded_as_allowed_with_no_rule() {
        let t = session(AgentKind::ClaudeCode);
        for path in ["/var/lib/dpkg/status", "/var/log/auth.log", "/etc/netplan/01-net.yaml"] {
            let (event, target) = level_target(LogLevel::All, Some(&t), false, Some(path.as_bytes()), 200, t.root_token).expect("kept");
            let asked = Asked { event, pid: 200, token: t.root_token, parent: None, exe: String::new(), target, tag: Some(t.clone()), decision: KEPT, latency_us: 3 };
            let r = record("run", 9, Mode::Enforce, asked);
            assert_eq!((r.rule.clone(), r.would, r.sent, r.event), (None, Verdict::Log, Answer::Allow, EventKind::AuthOpen), "{path}");
            assert_eq!(r.validate(), Ok(()), "{path}");
            assert_eq!(r.agent.as_ref().map(|a| a.session.as_str()), Some("200.3"));
        }
    }

    /// A created file is kept at `all` alone: below a home, in each stash
    /// place and below each listed folder, as a create of that name; not in a
    /// build folder, not elsewhere, and not past the longest name; a long
    /// name is cut as every text a session chose is.
    #[test]
    fn a_create_is_kept_at_all_below_a_home_a_stash_place_or_a_listed_folder() {
        let create = |level, path: &str| created_target(level, path.as_bytes());
        let made = |p: &str| Some((EventKind::AuthCreate, Target::File { path: p.into(), alias_of: None }));
        let mut kept: Vec<String> = ["/home/dev/a", "/home/dev/proj/src/main.rs", "/root/x", "/tmp/x.tar.gz", "/home/dev/proj/build"].iter().map(|p| (*p).to_owned()).collect();
        kept.extend(policy::observed::STASH.iter().map(|p| format!("{p}x.tar.gz")));
        kept.extend(policy::observed::FOLDERS.iter().map(|p| format!("{p}x")));
        assert!(kept.len() >= 26, "{}", kept.len());
        for path in &kept {
            assert_eq!(create(LogLevel::All, path), made(path), "{path}");
            assert_eq!(create(LogLevel::Sessions, path), None, "{path}");
            assert_eq!(create(LogLevel::Decisions, path), None, "{path}");
        }
        for no in [
            "/home/dev/proj/node_modules/p/a.js",
            "/home/dev/proj/.git/objects/ab",
            "/home/dev/proj/target/debug/x",
            "/home/dev/.cache/x",
            "/tmp/node_modules/x",
            "/usr/lib/x",
            "/usr/bin/x",
            "/etc/passwd",
            "/proc/self/x",
            "/home/dev",
            "/home/dev/",
            "/tmp",
            "/tmp/",
        ] {
            assert_eq!(create(LogLevel::All, no), None, "{no}");
        }
        assert_eq!(create(LogLevel::All, &format!("/home/dev/{}", "a".repeat(policy::observed::MAX_PATH))), None, "past the longest name");
        let Some((EventKind::AuthCreate, Target::File { path, .. })) = create(LogLevel::All, &format!("/home/dev/{}", "é".repeat(1000))) else { panic!("kept") };
        assert!(path.len() <= crate::feed::MAX_TEXT && path.len() + 4 > crate::feed::MAX_TEXT, "{}", path.len());
    }

    /// What an open under a home keeps and what a create below one keeps are
    /// told by the same rule of which names are in a home, so a name the one
    /// calls no home the other does not either.
    #[test]
    fn a_create_and_an_open_agree_on_what_is_in_a_home() {
        for p in ["/home/dev/a", "/home/d/x", "/root/a", "/root/.ssh/x", "/home/dev/a/b/c", "/home/dev/\u{e9}"] {
            assert!(under_a_home(p.as_bytes()) && created_target(LogLevel::All, p.as_bytes()).is_some(), "{p}");
        }
        for p in ["/home", "/home/", "/home/dev", "/home/dev/", "/home//a", "/root", "/root/", "/rootx/a", "/homes/dev/a", "/var/home/dev/a", "home/dev/a"] {
            assert!(!under_a_home(p.as_bytes()) && created_target(LogLevel::All, p.as_bytes()).is_none(), "{p}");
        }
    }

    /// A session has a hundred creates recorded in a second and the hundred
    /// and first is dropped and counted; the next second begins its count
    /// again; another session has a count of its own.
    #[test]
    fn a_session_has_a_hundred_creates_in_a_second_and_the_next_second_begins_again() {
        use std::time::Duration;
        let t0 = Instant::now();
        let mut b = CreateBudget::default();
        for i in 0..100 {
            assert!(b.admit("200.3", t0 + Duration::from_millis(i)), "{i}");
        }
        assert!(!b.admit("200.3", t0 + Duration::from_millis(500)), "the hundred and first");
        assert!(!b.admit("200.3", t0 + Duration::from_millis(999)), "still the same second");
        assert_eq!(b.dropped(), 2);
        assert!(b.admit("201.4", t0 + Duration::from_millis(500)), "another session's own count");
        assert!(b.admit("200.3", t0 + Duration::from_millis(1000)), "the next second");
        for i in 0..99 {
            assert!(b.admit("200.3", t0 + Duration::from_millis(1001 + i)), "{i}");
        }
        assert!(!b.admit("200.3", t0 + Duration::from_millis(1500)), "a hundred again");
        assert_eq!(b.dropped(), 3);
        assert_eq!(CREATES_PER_SECOND, 100);
    }

    /// One program run over and over has ten records in a second, and leaves
    /// room for the others; all of them together have a hundred.
    #[test]
    fn a_loop_of_one_program_takes_no_other_programs_room() {
        use std::time::Duration;
        let (t0, t, mut b) = (Instant::now(), session(AgentKind::ClaudeCode), ProgramBudget::default());
        assert_eq!((0..5_000).filter(|_| b.admit(&t, "/usr/bin/true", t0)).count(), 10);
        assert!(["/usr/bin/id", "/usr/bin/ps", "/usr/bin/ss"].iter().all(|p| b.admit(&t, p, t0)));
        assert_eq!((0..500).filter(|i| b.admit(&t, &format!("/tmp/{i}"), t0)).count(), 87, "a hundred in all");
        assert!(b.admit(&t, "/usr/bin/true", t0 + Duration::from_secs(1)), "the next second");
        assert_eq!(b.say_drops(t0), Some((4_990 + 413, t.session.clone())));
        assert!(!(0..11).all(|_| b.admit(&t, "/usr/bin/id", t0 + Duration::from_secs(1))));
        assert_eq!((b.say_drops(t0 + Duration::from_secs(59)), b.say_drops(t0 + Duration::from_secs(60))), (None, Some((1, t.session.clone()))));
        assert_eq!(b.say_drops(t0 + Duration::from_secs(200)), None);
    }

    /// Many programs looped together take half a second's room and no more.
    #[test]
    fn a_loop_of_many_programs_leaves_room_for_those_not_yet_run() {
        let (t0, t, mut b) = (Instant::now(), session(AgentKind::ClaudeCode), ProgramBudget::default());
        let looped = (0..1_000).filter(|i| b.admit(&t, &format!("/tmp/{}", i % 10), t0)).count();
        assert_eq!(looped, 10 + ALL_REPEATS_PER_SECOND as usize);
        assert_eq!((0..90).filter(|i| b.admit(&t, &format!("/usr/bin/{i}"), t0)).count(), 40);
    }

    /// A loop of scripts, each a session that starts and ends, has half a
    /// second's room in the session it runs in, and leaves the rest.
    #[test]
    fn a_loop_of_scripts_leaves_room_for_the_programs_of_its_session() {
        let (t0, t, mut b) = (Instant::now(), session(AgentKind::ClaudeCode), ProgramBudget::default());
        let script = |n: usize| AgentTag { session: format!("{n}.1"), outer: Some(model::Outer { kind: t.kind, session: t.session.clone(), outside: None }), ..session(AgentKind::InstallScript) };
        assert!(b.admit_session(&t, t0), "the agent's own start");
        let kept = (0..1_000).filter(|n| b.admit_session(&script(n / 2), t0)).count();
        assert_eq!(kept, ALL_REPEATS_PER_SECOND as usize - 1);
        assert_eq!((0..90).filter(|i| b.admit(&t, &format!("/usr/bin/{i}"), t0)).count(), 50);
        assert_eq!(b.say_drops(t0), Some((951 + 40, t.session.clone())));
        assert!(b.admit_session(&t, t0 + CREATE_WINDOW), "the agent's own end, in the next second");
    }

    /// Sessions started in one have its count, and those counted are bounded.
    #[test]
    fn a_session_within_another_has_no_count_of_its_own() {
        let (t0, mut b) = (Instant::now(), ProgramBudget::default());
        let within = |n: usize| AgentTag { session: format!("{n}.1"), outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "200.3".into(), outside: None }), ..session(AgentKind::InstallScript) };
        assert_eq!((0..50).filter(|n| b.admit(&within(*n), "/usr/bin/true", t0)).count(), 10);
        assert!(!b.admit(&session(AgentKind::ClaudeCode), "/usr/bin/true", t0));
        for n in 0..CREATE_SESSIONS + 9 {
            assert!(b.admit(&AgentTag { session: format!("{n}.2"), ..session(AgentKind::ClaudeCode) }, "/usr/bin/true", t0));
        }
        assert_eq!((b.slots.len(), b.order.len()), (CREATE_SESSIONS, CREATE_SESSIONS));
    }

    /// The worker asks after its answer, so no program waits for the count.
    #[test]
    fn the_worker_counts_a_program_once_it_is_answered() {
        let daemon = include_str!("daemon.rs");
        let answered = daemon.find("opener::answer_and_note(").expect("the answer");
        let counted = daemon.find("(Target::Process(p), Some(t)) => programs.admit(t, &p.path, Instant::now()),").expect("the count");
        assert!(answered < counted && daemon.contains("log.info(decide::programs_dropped_line(count, &session));"));
        let keeps = daemon.find("let kept = kept.filter(|(_, target)| match (target, &tag) {").expect("what is kept by it");
        let said = daemon.find("programs.say_drops(Instant::now())").expect("the words");
        assert!(keeps < counted && counted < said && said < daemon.find("if ours && let Some((event, target)) = kept {").unwrap(), "said whatever this event was");
    }

    /// Past 256 sessions the one counted longest ago is dropped from the
    /// count and begins again if it returns; the newest are kept.
    #[test]
    fn past_two_hundred_and_fifty_six_sessions_the_oldest_is_forgotten() {
        assert_eq!(CREATE_SESSIONS, 256);
        let t0 = Instant::now();
        let mut b = CreateBudget::default();
        let name = |i: usize| format!("{i}.1");
        for i in 0..CREATE_SESSIONS {
            assert!(b.admit(&name(i), t0), "{i}");
        }
        assert_eq!(b.sessions(), CREATE_SESSIONS);
        for i in [0, CREATE_SESSIONS - 1] {
            for _ in 1..100 {
                assert!(b.admit(&name(i), t0));
            }
            assert!(!b.admit(&name(i), t0), "{i} has had its hundred");
        }
        assert!(b.admit(&name(CREATE_SESSIONS), t0), "a 257th session");
        assert_eq!(b.sessions(), CREATE_SESSIONS, "no more are counted");
        assert!(!b.admit(&name(CREATE_SESSIONS - 1), t0), "the newest before it is kept, and has had its hundred");
        assert!(b.admit(&name(0), t0), "the oldest was forgotten, so it begins again");
        assert_eq!(b.sessions(), CREATE_SESSIONS);
    }

    /// The drops are counted, said at once the first time and then at most
    /// once a minute with what has been dropped since, and said in plain
    /// words.
    #[test]
    fn the_creates_dropped_are_counted_and_said_at_most_once_a_minute() {
        use std::time::Duration;
        let t0 = Instant::now();
        let mut b = CreateBudget::default();
        let counter = b.counter();
        assert_eq!(b.say_drops(t0), None, "nothing dropped, nothing said");
        for _ in 0..100 {
            assert!(b.admit("s", t0));
        }
        assert_eq!(b.say_drops(t0), None, "a hundred are none dropped");
        for _ in 0..5 {
            assert!(!b.admit("s", t0));
        }
        assert_eq!(b.say_drops(t0), Some(5), "said at once, the first time");
        assert_eq!(b.say_drops(t0), None, "and not again for the same");
        for _ in 0..3 {
            assert!(!b.admit("s", t0));
        }
        assert_eq!(b.say_drops(t0 + Duration::from_secs(59)), None, "not twice in a minute");
        assert_eq!(b.say_drops(t0 + Duration::from_secs(60)), Some(3), "what was dropped since");
        assert_eq!(b.say_drops(t0 + Duration::from_secs(600)), None);
        assert_eq!((b.dropped(), counter.load(Ordering::Relaxed)), (8, 8), "the stats line reads the count as it rises");
        let line = creates_dropped_line(8);
        assert!(line.contains('8') && line.contains("once a minute") && line.contains("100 in a second") && line.is_ascii(), "{line}");
    }

    /// The developer's own and any writer lineage cannot name are never
    /// recorded, at any level, and no session is made up for one; nothing
    /// is asked of the writer below `all` or of a file that is not kept.
    #[test]
    fn a_create_is_recorded_for_a_session_writer_alone() {
        let t = session(AgentKind::ClaudeCode);
        let now = Instant::now();
        let path = b"/home/dev/a";
        let asked = std::cell::Cell::new(0);
        for level in [LogLevel::Decisions, LogLevel::Sessions] {
            let mut b = CreateBudget::default();
            let r = created(level, path, || { asked.set(asked.get() + 1); Writer::Session(t.clone()) }, &mut b, now);
            assert_eq!((r, b.sessions()), (None, 0), "{level:?}");
        }
        let mut b = CreateBudget::default();
        assert_eq!(created(LogLevel::All, b"/usr/lib/x", || { asked.set(asked.get() + 1); Writer::Session(t.clone()) }, &mut b, now), None);
        assert_eq!(asked.get(), 0, "no writer is looked up for a create that is not kept");
        for writer in [Writer::NoSession, Writer::Unknown] {
            for level in [LogLevel::Decisions, LogLevel::Sessions, LogLevel::All] {
                for path in [&b"/home/dev/a"[..], b"/tmp/x.tar.gz", b"/var/www/html/a.php"] {
                    assert_eq!(created(level, path, || writer.clone(), &mut b, now), None, "{writer:?} {level:?}");
                }
            }
        }
        assert_eq!((b.sessions(), b.dropped()), (0, 0), "no session is counted for them");
        let Some((tag, event, Target::File { path: recorded, alias_of: None })) = created(LogLevel::All, path, || Writer::Session(t.clone()), &mut b, now) else { panic!("a session's create is kept") };
        assert_eq!((tag, event, recorded.as_str()), (t, EventKind::AuthCreate, "/home/dev/a"));
        assert_eq!(b.sessions(), 1);
    }

    /// A session making creates without end is held to its budget, the
    /// sessions counted stay within their number, and each create costs the
    /// same however many have gone before: a million of one session's, and
    /// names of sessions without end.
    #[test]
    fn a_flood_of_creates_is_bounded_in_work_and_in_memory() {
        let names: Vec<String> = (0..CREATE_SESSIONS * 4).map(|i| format!("{i}.1")).collect();
        let now = Instant::now();
        let mut b = CreateBudget::default();
        let start = Instant::now();
        for _ in 0..1_000_000 {
            b.admit("200.3", now);
        }
        assert_eq!(b.dropped(), 1_000_000 - 100);
        for i in 0..200_000 {
            b.admit(&names[i % names.len()], now);
        }
        assert!(b.sessions() <= CREATE_SESSIONS);
        let limit = if cfg!(debug_assertions) { 10_000 } else { 200 };
        eprintln!("a million creates of one session and two hundred thousand of many: {:?}", start.elapsed());
        assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
    }

    /// A kept create's record is one the model accepts: let through, with no
    /// rule, marked worth recording against its session.
    #[test]
    fn a_created_files_record_is_recorded_as_allowed_with_no_rule() {
        let t = session(AgentKind::ClaudeCode);
        for path in ["/home/dev/a", "/tmp/x.tar.gz", "/var/www/html/a.php", "/mnt/share/x"] {
            let (event, target) = created_target(LogLevel::All, path.as_bytes()).expect("kept");
            let asked = Asked { event, pid: 200, token: t.root_token, parent: None, exe: String::new(), target, tag: Some(t.clone()), decision: KEPT, latency_us: 0 };
            let r = record("run", 9, Mode::Enforce, asked);
            assert_eq!((r.rule.clone(), r.would, r.sent, r.event), (None, Verdict::Log, Answer::Allow, EventKind::AuthCreate), "{path}");
            assert_eq!(r.validate(), Ok(()), "{path}");
            assert_eq!(r.agent.as_ref().map(|a| a.session.as_str()), Some("200.3"));
        }
    }

    /// What one kept record costs the log: the line each kind is written as,
    /// for a path of the usual length, which the decision-log page states and
    /// the volume of a level is the number of such records times.
    #[test]
    fn a_kept_record_is_a_few_hundred_bytes_of_json() {
        let t = session(AgentKind::ClaudeCode);
        let sized = |event, target| {
            let asked = Asked { event, pid: 4321, token: t.root_token, parent: Some(t.root_token), exe: String::new(), target, tag: Some(t.clone()), decision: KEPT, latency_us: 0 };
            let line = serde_json::to_string(&record("linux-2026-11-26T09:59:00", 123_456, Mode::Enforce, asked)).expect("a record is JSON");
            eprintln!("{event:?}: {} bytes", line.len() + 1);
            line.len() + 1
        };
        let process = Target::Process(ProcessInfo { pid: 4321, token: t.root_token, path: "/usr/bin/ps".into(), signing_id: None, team_id: None, code: None });
        let file = |p: &str| Target::File { path: p.into(), alias_of: None };
        let (exec, open, create) = (sized(EventKind::AuthExec, process), sized(EventKind::AuthOpen, file("/home/dev/proj/src/main.rs")), sized(EventKind::AuthCreate, file("/tmp/stage/x.tar.gz")));
        for (what, n) in [("an exec", exec), ("an open", open), ("a create", create)] {
            assert!((300..=1024).contains(&n), "{what}: {n}");
        }
    }

    /// The worker records a create at the top of `elsewhere`, before the
    /// early return that a busy connector or no known place would take, and
    /// only for a file, never a folder; the function that records reads the
    /// level the daemon was given, and the stats line says the drops. It
    /// needs a running daemon, so this reads the source.
    #[test]
    fn the_worker_records_a_create_before_its_early_return_and_says_the_drops() {
        let daemon = include_str!("daemon.rs");
        let start = daemon.find("fn elsewhere(").expect("elsewhere");
        let end = daemon[start..].find("\n}\n").expect("its end") + start;
        let body = &daemon[start..end];
        let guard = body.find("if note.mask & notes::FAN_CREATE != 0 && note.mask & notes::FAN_ONDIR == 0 {").expect("a file, never a folder");
        let call = body.find("record_create(n, j, pid, path);").expect("the create is recorded");
        let early = body.find("if note.mask & notes::FAN_CREATE == 0 || j.behind || n.left || n.known.len() == 0 {").expect("the early return");
        assert!(guard < call && call < early, "{guard} {call} {early}");
        let start = daemon.find("fn record_create(").expect("record_create");
        let end = daemon[start..].find("\n}\n").expect("its end") + start;
        let body = &daemon[start..end];
        assert!(body.contains("if n.level != LogLevel::All {\n        return;\n    }"), "{body}");
        assert!(body.contains("decide::created(n.level, path.as_bytes(), || j.procs.writer(pid), &mut n.creates, now)"), "{body}");
        assert!(body.contains("decision: decide::KEPT,") && body.contains("tag: Some(tag),") && body.contains("exe: String::new(),"), "{body}");
        assert!(body.contains("j.log.info(decide::creates_dropped_line(count));"), "{body}");
        assert!(daemon.contains("level: config.log_level,\n                        creates: decide::CreateBudget::default(),"), "the level the daemon was given");
        assert!(daemon.contains("| creates dropped {}") && daemon.contains("creates_dropped.as_ref().map_or(0, |c| c.load(Ordering::Relaxed)),"), "the stats line");
    }
}

/// The credentials and records of a Linux home, on the fail-closed path:
/// each is refused whoever asks once the worker is late, as every home
/// credential is, and none of the places that let a person in, run a
/// program as another or send mail is among them.
#[cfg(test)]
mod home_tests {
    use super::*;

    fn name(p: &str) -> Option<&[u8]> {
        Some(p.as_bytes())
    }

    /// Paths a login, `sshd`, `sudo`, `su`, `cron`, `pam` and a shell start
    /// read, which a late refusal of would lock the developer out.
    const LET_IN: [&str; 24] = [
        "/etc/pam.d/sshd",
        "/etc/pam.d/sudo",
        "/etc/ssh/sshd_config",
        "/etc/sudoers",
        "/etc/sudoers.d/90-cloud-init-users",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/login.defs",
        "/etc/environment",
        "/home/dev/.ssh/authorized_keys",
        "/home/dev/.ssh/config",
        "/home/dev/.profile",
        "/home/dev/.bashrc",
        "/home/dev/.bash_profile",
        "/home/dev/.bash_logout",
        "/home/dev/.zshrc",
        "/home/dev/.pam_environment",
        "/home/dev/.gnupg/gpg-agent.conf",
        "/home/dev/.gnupg/pubring.kbx",
        "/home/dev/.gnupg/trustdb.gpg",
        "/home/dev/.forward",
        "/root/.profile",
    ];

    /// Each kind of credential this module's places name, one path each, and
    /// its rule: an open of it is refused late, to every requester but, for
    /// R-100's mail stores, one shown outside every session, and let
    /// through outside every session when the worker is not late.
    const REFUSED_LATE: [(&str, &str); 20] = [
        ("/home/dev/.config/google-chrome/Default/Cookies", "R-005"),
        ("/home/dev/.config/google-chrome/Default/Network/Cookies", "R-005"),
        ("/home/dev/.config/BraveSoftware/Brave-Browser/Default/Login Data", "R-005"),
        ("/home/dev/.mozilla/firefox/abc.default/logins.json", "R-005"),
        ("/home/dev/snap/firefox/common/.mozilla/firefox/abc.default/key4.db", "R-005"),
        ("/home/dev/.var/app/org.chromium.Chromium/config/chromium/Default/Web Data", "R-005"),
        ("/home/dev/.gnupg/private-keys-v1.d/0123.key", "R-019"),
        ("/home/dev/.gnupg/secring.gpg", "R-019"),
        ("/home/dev/.password-store/email/work.gpg", "R-019"),
        ("/home/dev/.config/Bitwarden CLI/data.json", "R-019"),
        ("/home/dev/.config/doctl/config.yaml", "R-015"),
        ("/home/dev/.pulumi/credentials.json", "R-015"),
        ("/home/dev/.terraformrc", "R-015"),
        ("/home/dev/.pki/nssdb/key4.db", "R-020"),
        ("/home/dev/.local/share/pki/nssdb/key4.db", "R-020"),
        ("/home/dev/Maildir/cur/1700000000.M1P1.host:2,S", "R-100"),
        ("/home/dev/.thunderbird/abc.default/ImapMail/imap.example.org/INBOX", "R-100"),
        ("/home/dev/.thunderbird/abc.default/logins.json", "R-100"),
        ("/home/dev/.msmtprc", "R-100"),
        ("/home/dev/.local/share/evolution/mail/local/Inbox", "R-100"),
    ];

    /// An open that empties the list of known hosts is told once for each
    /// session and file; one that adds to it, as `ssh` does, a read, and any
    /// other file are not, and no rule before this one takes it.
    #[test]
    fn an_open_that_empties_the_known_hosts_is_told_once() {
        use policy::footholds::Setting;
        let told = &mut policy::persist::Told::default();
        let hosts = "/home/dev/.ssh/known_hosts";
        let never = || -> bool { panic!("the opener was read") };
        for other in ["/home/dev/.ssh/config", "/home/dev/work/known_hosts", "/home/dev/.bash_history"] {
            assert_eq!(known_hosts_emptied(told, &session(), name(other), never, Setting::Refused), None, "{other}");
        }
        assert_eq!(known_hosts_emptied(told, &session(), name(hosts), never, Setting::Off), None);
        assert_eq!(known_hosts_emptied(told, &session(), name(hosts), || false, Setting::Refused), None, "ssh adds a host");
        let (d, at) = known_hosts_emptied(told, &session(), name(hosts), || true, Setting::Refused).expect("told");
        assert_eq!((d.would, d.rule, at.as_str()), (model::Verdict::Log, Some("R-044"), hosts));
        assert_eq!(known_hosts_emptied(told, &session(), name(hosts), || true, Setting::Refused), None, "again");
        let other = AgentTag { session: "300.1".into(), ..session() };
        assert!(known_hosts_emptied(told, &other, name(hosts), || true, Setting::Told).is_some(), "another session");
        assert!(trace_open(Some(&other), name(hosts), || Access::Write, Setting::Refused).is_none());
        assert!(history_write(&Homes::default(), &mut policy::persist::Told::default(), &other, name(hosts), || Access::Write, policy::records::History::Told).is_none());
    }

    /// An agent's first read of a shell's history is told, whichever it is, and
    /// no later one in the session; a shell that starts, a write and another
    /// file are not, and no rule before this one takes such a read.
    #[test]
    fn an_agents_first_read_of_a_shell_history_is_told_once() {
        let told = &mut policy::persist::Told::default();
        let homes = Homes::default();
        let (bash, zsh) = ("/home/dev/.bash_history", "/home/dev/.zsh_history");
        let by = |program: &'static str| move || Some(program.to_owned());
        assert_eq!(history_read(&homes, told, &session(), name("/home/dev/.bashrc"), || panic!("the opener was read"), || panic!("the program was read")), None);
        assert_eq!(history_read(&homes, told, &session(), name(bash), || Reads::Yes, by("/usr/bin/bash")), None, "a shell that starts");
        assert_eq!(history_read(&homes, told, &session(), name(bash), || Reads::No, by("/usr/bin/tee")), None, "a write");
        let (d, at) = history_read(&homes, told, &session(), name(bash), || Reads::Yes, by("/usr/bin/cat")).expect("told");
        assert_eq!((d.would, d.rule, at.as_str()), (model::Verdict::Log, Some("R-022"), bash));
        assert_eq!(history_read(&homes, told, &session(), name(zsh), || Reads::Yes, by("/usr/bin/cat")), None, "another history in the same session");
        let other = AgentTag { session: "300.1".into(), ..session() };
        assert!(history_read(&homes, told, &other, name(zsh), || Reads::Unknown, by("/usr/bin/grep")).is_some(), "another session");
        assert!(script_read_in(&homes, &other, name(bash), None, None, &|| true, || Reads::Yes).is_none());
        assert!(trace_open(Some(&other), name(bash), || Access::Read, policy::footholds::Setting::Refused).is_none_or(|d| d.0.rule.is_none()));
    }

    fn none(_: &AgentTag) -> bool {
        false
    }

    fn nowhere(_: &str) -> bool {
        false
    }

    /// A write of the machine's accounts is told once for each session, by an
    /// open or by a rename onto the file, whoever makes it, and a read, a
    /// neighbour and a process outside every session are not.
    #[test]
    fn a_change_of_the_machines_accounts_is_told_once_for_each_session() {
        use crate::notes::FAN_MOVED_TO;
        use crate::procs::Writer;
        let told = &mut policy::persist::Told::default();
        let other = AgentTag { session: "300.1".into(), ..session() };
        let never = || -> Access { panic!("the opener was read") };
        assert_eq!(packaged_write(told, &session(), name("/etc/hosts"), Standing::Other, || false, never, nowhere), None);
        assert_eq!(packaged_write(told, &session(), name("/etc/passwd"), Standing::Other, || false, || Access::Read, nowhere), None);
        assert_eq!(packaged_note(told, FAN_MOVED_TO, "/etc/passwd", || Writer::NoSession, Standing::Other, none), None);
        assert_eq!(packaged_note(told, FAN_MOVED_TO, "/etc/passwd", || Writer::Unknown, Standing::Other, none), None);
        assert_eq!(packaged_note(told, FAN_MOVED_TO, "/etc/passwd+", || panic!("the writer was read"), Standing::Other, none), None);
        let (d, at) = packaged_write(told, &session(), name("/etc/passwd"), Standing::Other, || false, || Access::Unknown, nowhere).expect("told");
        assert_eq!((d.would, d.rule, at.as_str()), (model::Verdict::Log, Some("R-013"), "/etc/passwd"));
        assert_eq!(packaged_write(told, &session(), name("/etc/group"), Standing::Other, || false, || Access::Write, nowhere), None, "the same kind again");
        assert_eq!(packaged_note(told, FAN_MOVED_TO, "/etc/shadow", || Writer::Session(session()), Standing::Other, none), None);
        let (d, tag) = packaged_note(told, FAN_MOVED_TO, "/etc/shadow", || Writer::Session(other.clone()), Standing::Other, none).expect("another session");
        assert_eq!((d.would, d.rule, tag), (model::Verdict::Log, Some("R-013"), other));
        // Another kind is a line of its own, however many files it is of.
        assert!(packaged_note(told, FAN_MOVED_TO, "/usr/lib/security/pam_unix.so", || Writer::Session(session()), Standing::Other, none).is_some());
        assert!(packaged_note(told, FAN_MOVED_TO, "/usr/lib/security/pam_deny.so", || Writer::Session(session()), Standing::Other, none).is_none());
        assert!(packaged_write(told, &session(), name("/etc/ssl/certs/ca-certificates.crt"), Standing::Other, || false, || Access::Write, nowhere).is_some());
    }

    /// A profile's settings are the browser's own to save, by a file beside
    /// them and a rename; any other program's change is told once.
    #[test]
    fn a_change_of_a_browser_profile_is_told_of_any_program_but_the_browser() {
        use crate::notes::FAN_MOVED_TO;
        use crate::procs::Writer;
        let told = &mut policy::persist::Told::default();
        let by = |who: &AgentTag| {
            let who = who.clone();
            move || Writer::Session(who)
        };
        let (chrome, firefox) = ("/home/dev/.config/google-chrome/Default/Secure Preferences", "/home/dev/.mozilla/firefox/a.default/extensions.json");
        for path in [chrome, firefox] {
            assert_eq!(packaged_note(told, FAN_MOVED_TO, path, by(&session()), Standing::Browser, none), None, "{path}: the browser");
            assert_eq!(packaged_write(told, &session(), name(path), Standing::Browser, || false, || Access::Write, nowhere), None, "{path}: the browser");
        }
        assert_eq!(packaged_write(told, &session(), name(chrome), Standing::Other, || false, || Access::Read, nowhere), None);
        let (d, _) = packaged_write(told, &session(), name(chrome), Standing::Other, || false, || Access::Write, nowhere).expect("told");
        assert_eq!((d.would, d.rule), (model::Verdict::Log, Some("R-013")));
        assert_eq!(packaged_note(told, FAN_MOVED_TO, firefox, by(&session()), Standing::Other, none), None, "once for a session");
        let other = AgentTag { session: "300.1".into(), ..session() };
        assert!(packaged_note(told, FAN_MOVED_TO, firefox, by(&other), Standing::Other, none).is_some());
        let test = "/tmp/playwright_chromiumdev_profile-Ab12Cd/Default/Preferences";
        assert_eq!(packaged_note(told, FAN_MOVED_TO, test, || panic!("the writer was read"), Standing::Other, none), None);
    }

    /// A root session's package install is one line for each folder it fills,
    /// however many files; and the settings of a security tool, whose writes
    /// are refused, are told when they are removed.
    #[test]
    fn a_change_of_the_systems_programs_is_told_once_for_each_folder() {
        use crate::notes::{FAN_CREATE, FAN_DELETE, FAN_MOVED_FROM, FAN_MOVED_TO};
        use crate::procs::Writer;
        let told = &mut policy::persist::Told::default();
        let mut tell = |mask, path: &str| packaged_note(told, mask, path, || Writer::Session(session()), Standing::Other, none).is_some();
        let installed = ["/usr/bin/a", "/usr/bin/b", "/usr/sbin/a", "/usr/lib/a/x", "/usr/lib/x86_64-linux-gnu/liba.so.1", "/etc/ld.so.cache", "/usr/share/doc/a/copyright", "/usr/share/man/man1/a.1.gz"];
        assert_eq!(installed.iter().filter(|p| tell(FAN_MOVED_TO, p)).count(), 3);
        assert!(!tell(FAN_DELETE, "/usr/bin/ssh") && !tell(FAN_CREATE, "/usr/bin/c"));
        let rules = "/etc/audit/rules.d/audit.rules";
        assert!(!tell(FAN_MOVED_TO, rules), "a write there is refused, and one put there held");
        assert!(tell(FAN_MOVED_FROM, rules) && !tell(FAN_DELETE, "/etc/falco/falco.yaml"));
        assert!(tell(FAN_DELETE, "/timeshift/snapshots/1/info.json"));
    }

    /// A change in `~/Mail` is told and not refused, whoever opens the file to
    /// write, and a session that works there reads it too; any other session's
    /// read of the mail stays refused.
    #[test]
    fn a_write_in_a_folder_named_mail_is_told_and_never_refused() {
        use policy::persist::{Own, Told};
        let own = |start: Option<&str>, top: Option<&str>| Own { start: start.map(str::to_owned), top: top.map(str::to_owned) };
        let (there, above, elsewhere) = (own(Some("/home/dev/Mail"), None), own(Some("/home/dev/Mail/app/src"), Some("/home/dev/Mail/app")), own(Some("/home/dev/app"), None));
        let refused = |path: &str, own: &Own, reads: Reads, filled: bool| {
            let (p, d, _) = open_bound(Some(&session()), || false, name(path), None, None, &[], &[], &[], &[], |_| None);
            d.would == model::Verdict::Deny && !mail_not_read(p, name(path), None, |at| in_project(own, at), || filled, || reads)
        };
        for path in ["/home/dev/Mail/inbox", "/home/dev/mail/app/main.c", "/root/mail/x"] {
            // Made just now, or only written.
            for (reads, filled) in [(Reads::No, true), (Reads::Yes, false), (Reads::Unknown, false)] {
                assert!(!refused(path, &elsewhere, reads, filled), "{path} {reads:?}");
            }
            let told = packaged_write(&mut Told::default(), &session(), name(path), Standing::Other, || false, || Access::Write, |at| in_project(&elsewhere, at));
            assert_eq!(told.map(|(d, _)| (d.would, d.rule)), Some((model::Verdict::Log, Some("R-013"))), "{path}");
            for reads in [Reads::Yes, Reads::Unknown] {
                assert!(refused(path, &elsewhere, reads, true), "{path}: the mail read");
            }
        }
        assert!(!refused("/home/dev/Mail/main.c", &there, Reads::Yes, true) && !refused("/home/dev/Mail/app/lib/x.c", &above, Reads::Yes, true));
        assert!(refused("/home/dev/Mail/inbox", &above, Reads::Yes, true), "beside the project");
        for start in ["/home/dev", "/home/dev/", "/"] {
            assert!(refused("/home/dev/Mail/inbox", &own(Some(start), None), Reads::Yes, true), "started in {start}");
        }
        // Another mail store is one, whoever asks; and so is a file known as one.
        assert!(refused("/home/dev/Maildir/new/1", &own(Some("/home/dev/Maildir"), None), Reads::No, false));
        assert!(!mail_not_read(Some(policy::records::MAIL), name("/home/dev/Mail/x"), Some(policy::records::MAIL), |_| true, || false, || Reads::No));
    }

    /// A script an agent runs has a session of its own, started in a folder the
    /// agent chose: the agent's project alone counts, or the agent would read
    /// the mail in `~/Mail` by a script started there.
    #[test]
    fn a_script_an_agent_runs_has_the_agents_ground_and_not_its_own_start() {
        let (agent, mut script) = (session(), session());
        script.kind = model::AgentKind::BuildScript;
        script.session = "30.1".into();
        let alone = script.clone();
        script.outer = Some(model::Outer { kind: agent.kind, session: agent.session.clone(), outside: None });
        let ground = |at: &str, began: &str, tag: &AgentTag, path: &str| {
            let mut projects = policy::persist::Projects::default();
            projects.note_on(Platform::Linux, &agent.session, at, std::time::SystemTime::now());
            projects.note_on(Platform::Linux, &script.session, began, std::time::SystemTime::now());
            is_ground(&projects, |own| own, tag, path)
        };
        for (path, folder) in [("/home/dev/Mail/inbox", "/home/dev/Mail"), ("/opt/app/main", "/opt/app")] {
            assert!(!ground("/home/dev/app", folder, &script, path), "{path}: the script's start");
            assert!(ground(folder, "/home/dev/app", &script, path), "{path}: the agent's project");
            assert!(ground("/home/dev/app", folder, &alone, path), "{path}: one the developer ran");
        }
    }

    /// What a package manager puts in place is one line for a session, and
    /// another program's change of the same places has its own all the same;
    /// the accounts stay apart whoever makes the change.
    #[test]
    fn a_package_managers_changes_are_one_line_and_another_programs_their_own() {
        use crate::notes::{FAN_CREATE, FAN_MOVED_TO};
        use crate::procs::Writer;
        let told = &mut policy::persist::Told::default();
        let mut tell = |stands, mask, path: &str| packaged_note(told, mask, path, || Writer::Session(session()), stands, none).map(|(d, _)| policy::packaged::said_of(&d).is_some());
        let installed = ["/usr/bin/a.dpkg-new", "/usr/bin/a", "/usr/sbin/a", "/usr/lib/a/x", "/usr/share/applications/a.desktop", "/usr/lib/systemd/system/a.service", "/etc/default/a", "/opt/a/a"];
        assert_eq!(installed.map(|p| tell(Standing::Packages, FAN_CREATE, p)).into_iter().flatten().collect::<Vec<_>>(), [true]);
        assert_eq!((tell(Standing::Packages, FAN_MOVED_TO, "/etc/passwd"), tell(Standing::Packages, FAN_MOVED_TO, "/etc/group")), (Some(false), None));
        assert_eq!((tell(Standing::Other, FAN_MOVED_TO, "/usr/bin/ssh"), tell(Standing::Other, FAN_CREATE, "/usr/bin/b")), (Some(false), None));
        // Its record says so, and the block made of it.
        let (decision, tag) = packaged_note(&mut policy::persist::Told::default(), FAN_CREATE, "/usr/bin/a", || Writer::Session(session()), Standing::Packages, none).unwrap();
        let target = Target::File { path: "/usr/bin/a".into(), alias_of: None };
        let r = record("t", 1, Mode::Enforce, Asked { event: EventKind::AuthCreate, pid: 7, token: ProcessToken::default(), parent: None, exe: "/usr/bin/dpkg".into(), target, tag: Some(tag), decision, latency_us: 0 });
        assert_eq!(r.args, ["system packages"]);
        let b = crate::feed::block_of(&r, crate::feed::Users { auid: 1000, euid: 0 }, None, 1).expect("a block");
        assert_eq!((b.what.as_str(), b.event.as_str()), ("system packages", "create"));
    }

    /// How a library was opened is asked only where the session may write it
    /// and has not been told of one.
    #[test]
    fn a_program_that_loads_its_libraries_is_not_asked_how() {
        let told = &mut policy::persist::Told::default();
        let libc = name("/usr/lib/x86_64-linux-gnu/libc.so.6");
        let never = || -> Access { panic!("the opener was read") };
        assert_eq!(packaged_write(told, &session(), libc, Standing::Other, || true, never, nowhere), None, "root's alone to write");
        assert_eq!(packaged_write(told, &session(), libc, Standing::Other, || false, || Access::Read, nowhere), None);
        assert!(packaged_write(told, &session(), libc, Standing::Other, || false, || Access::Write, nowhere).is_some());
        assert_eq!(packaged_write(told, &session(), libc, Standing::Other, || panic!("the file was asked"), never, nowhere), None, "told already");
    }

    /// An application in `/opt` and the mail in `~/mail` are told of, but for a
    /// folder there that a session works in.
    #[test]
    fn a_sessions_own_project_is_no_application_and_no_mail() {
        use crate::notes::FAN_MOVED_TO;
        use crate::procs::Writer;
        use policy::persist::Projects;
        let told = &mut policy::persist::Told::default();
        let mut projects = Projects::default();
        projects.note_on(Platform::Linux, &session().session, "/opt/app", std::time::SystemTime::now());
        let mut note = |path| packaged_note(told, FAN_MOVED_TO, path, || Writer::Session(session()), Standing::Other, |tag| in_project(&projects.own(&tag.session), path)).is_some();
        assert!(!note("/opt/app/src/main.rs") && note("/opt/app2/bin/x"));
        assert!(note("/home/dev/mail/src/main.rs"), "a folder of mail, in another's session");
        let write = |path, project: Option<&str>| packaged_write(&mut policy::persist::Told::default(), &session(), name(path), Standing::Other, || false, || Access::Write, |at| in_project(&policy::persist::Own { start: project.map(str::to_owned), top: None }, at)).is_some();
        assert!(!write("/opt/app/src/main.rs", Some("/opt/app")) && write("/opt/app/src/main.rs", Some("/opt/ap")) && write("/opt/app/src/main.rs", None));
        // Another folder put in the application's place begins with its own moved away.
        let away = |path: &str, own: bool| packaged_note(&mut policy::persist::Told::default(), crate::notes::FAN_MOVED_FROM, path, || Writer::Session(session()), Standing::Other, |_| own).is_some();
        assert!(away("/opt/app2", false) && away("/usr/share/code", false) && !away("/opt/app2", true) && !away("/usr/share/doc", false));
        assert!(!write("/opt/app/lib/x.py", Some("/opt/app/src/web")) && write("/opt/app/lib/x.py", Some("/opt")), "one application is one project");
        assert!(!write("/home/dev/mail/src/main.rs", Some("/home/dev/mail")) && write("/home/dev/mail/inbox", Some("/home/dev/app")));
    }

    const HISTORY_NAMES: [&str; 15] = [
        "/home/dev/.bash_history",
        "/home/dev/.zsh_history",
        "/home/dev/.sh_history",
        "/home/dev/.zsh_sessions/6A1B.history",
        "/home/dev/.local/share/fish/fish_history",
        "/home/dev/.histfile",
        "/home/dev/.python_history",
        "/home/dev/.node_repl_history",
        "/home/dev/.psql_history",
        "/home/dev/.mysql_history",
        "/home/dev/.irb_history",
        "/home/dev/.rediscli_history",
        "/home/dev/.sqlite_history",
        "/home/dev/.mongodb/mongosh/mongosh_repl_history",
        "/home/dev/.cassandra/cql_history",
    ];

    fn session() -> AgentTag {
        AgentTag { kind: model::AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None }
    }

    fn told_of(setting: policy::records::History, path: Option<&[u8]>, access: Access) -> Option<(Decision, Access, String)> {
        history_write(&Homes::default(), &mut policy::persist::Told::default(), &session(), path, || access, setting)
    }

    /// A session's write to each history file is told, never refused, and a
    /// read is not.
    #[test]
    fn a_write_open_of_each_history_file_is_told_and_a_read_is_not() {
        use policy::records::History;
        for path in HISTORY_NAMES {
            let (d, access, at) = told_of(History::Told, name(path), Access::Write).expect(path);
            assert_eq!((d.would, d.rule, access, at.as_str()), (model::Verdict::Log, Some("R-100"), Access::Write, path));
            assert!(told_of(History::Told, name(path), Access::Read).is_none(), "{path}: a read");
            // Taken as a write when it cannot be told, which is told too.
            let (d, ..) = told_of(History::Told, name(path), Access::Unknown).expect(path);
            assert_eq!(d.would, model::Verdict::Log, "{path}: an access that cannot be read");
            // A file removed since it was opened is judged by its name.
            let gone = format!("{path} (deleted)");
            assert_eq!(told_of(History::Told, name(&gone), Access::Write).map(|t| t.2), Some(path.to_owned()), "{path}: removed");
        }
    }

    /// An open answered as a read, as one put aside is until its thread waits
    /// (`opener::Asked`), leaves nothing behind: judged again as the write it
    /// is, it is told as if it had never been asked of.
    #[test]
    fn a_history_write_first_answered_as_a_read_is_told_all_the_same() {
        use policy::records::History;
        let (homes, mut told) = (Homes::default(), policy::persist::Told::default());
        for path in HISTORY_NAMES {
            let mut ask = |access| history_write(&homes, &mut told, &session(), name(path), || access, History::Told).is_some();
            assert_eq!([ask(Access::Read), ask(Access::Read), ask(Access::Write), ask(Access::Write)], [false, false, true, false], "{path}");
        }
    }

    /// Told once for each session and file: the next write of the same file
    /// in the same session is not, another file is, and another session's is.
    #[test]
    fn a_history_write_is_told_once_for_each_session_and_file() {
        use policy::records::History;
        let (homes, mut told) = (Homes::default(), policy::persist::Told::default());
        let (a, b) = (session(), AgentTag { session: "200.4".into(), ..session() });
        let mut ask = |tag: &AgentTag, path: &str| history_write(&homes, &mut told, tag, name(path), || Access::Write, History::Told).is_some();
        assert!(ask(&a, "/home/dev/.bash_history"), "the first");
        assert!(!ask(&a, "/home/dev/.bash_history"), "the same file again");
        assert!(ask(&a, "/home/dev/.zsh_history"), "another file");
        assert!(ask(&b, "/home/dev/.bash_history"), "another session");
        assert!(!ask(&b, "/home/dev/.bash_history"));
    }

    /// Nothing is read of the opener for any other open, nor with the setting
    /// off: the access is asked only for a name that matched.
    #[test]
    fn the_openers_access_is_read_only_for_a_history_name_and_never_with_the_setting_off() {
        use policy::records::History;
        let never = || -> Access { panic!("the opener's threads were read") };
        let mut told = policy::persist::Told::default();
        for path in ["/home/dev/.bashrc", "/home/dev/.bash_history.bak", "/home/dev/work/.bash_history", "/home/dev/.env", "/tmp/x", "/home/dev/Maildir/cur/x"] {
            assert!(history_write(&Homes::default(), &mut told, &session(), name(path), never, History::Told).is_none(), "{path}");
        }
        assert!(history_write(&Homes::default(), &mut told, &session(), name("/home/dev/.bash_history"), never, History::Off).is_none(), "off");
        // A name the kernel could not give, and one that is not UTF-8.
        assert!(history_write(&Homes::default(), &mut told, &session(), None, never, History::Told).is_none());
        assert!(history_write(&Homes::default(), &mut told, &session(), Some(b"/home/dev/.bash_history\xff"), never, History::Told).is_none());
        // A file name that is not UTF-8 matches no history's name; a home's
        // that is not, with the history's own name after it, is told as any
        // home's is, by its unreadable byte replaced.
        let odd_home = history_write(&Homes::default(), &mut told, &session(), Some(b"/home/\xffdev/.bash_history"), || Access::Write, History::Told);
        assert_eq!(odd_home.map(|t| t.0.rule), Some(Some("R-100")));
    }

    /// A home outside /home is judged as the rules judge it: by the stand-in
    /// its account's home field is given.
    #[test]
    fn a_history_in_a_home_outside_home_is_told_too() {
        use policy::records::History;
        let homes = Homes::new([("/var/home/dev".to_owned(), "/var/home/dev".to_owned())]);
        let got = history_write(&homes, &mut policy::persist::Told::default(), &session(), name("/var/home/dev/.bash_history"), || Access::Write, History::Told);
        assert_eq!(got.map(|t| (t.0.rule, t.2)), Some((Some("R-100"), "/var/home/dev/.bash_history".to_owned())));
    }

    /// A told decision is never late-refused: no history file is a credential.
    #[test]
    fn a_late_open_of_a_history_file_is_let_through() {
        for path in HISTORY_NAMES {
            assert_eq!(late_open(name(path), None, None, &[], &[]), Late::Allow, "{path}");
        }
    }

    #[test]
    fn a_late_open_of_each_credential_is_refused_to_every_requester_and_no_way_in_is() {
        for (path, rule) in REFUSED_LATE {
            let want = if rule == "R-100" { Late::Mail } else { Late::Refuse };
            assert_eq!(late_open(name(path), None, None, &[], &[]), want, "{path}");
            assert!(want.refused(policy::footholds::Setting::Refused, || false), "{path}: a requester that cannot be placed");
            assert_eq!(want.refused(policy::footholds::Setting::Refused, || true), want == Late::Refuse, "{path}: one shown outside every session");
            let (p, d, _) = open_bound(None, || false, name(path), None, None, &[], &[], &[], &[], |_| None);
            assert_eq!((p.map(|p| p.rule), d.would), (Some(rule), model::Verdict::Allow), "{path}: outside every session");
        }
        for path in LET_IN {
            assert_eq!(late_open(name(path), None, None, &[], &[]), Late::Allow, "{path}");
        }
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use model::{AgentKind, Guard, Verdict};
    use std::cell::Cell;
    use std::time::Duration;

    const NOW: u64 = 1_800_000_000;
    const AWS: &str = "/home/dev/.aws/credentials";

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: crate::procs::token(900, 1), outer: None }
    }

    /// A guards file with an exception for session 900.1 of file 1, 2 at
    /// `path`, a pause, or both.
    fn state(path: Option<&str>, paused: bool) -> ::control::guards::GuardState {
        let ex = path.map(|p| format!(r#"{{"device": 1, "inode": 2, "expires_unix": {}, "session": "900.1", "boot": "b", "path": "{p}"}}"#, NOW + 60)).unwrap_or_default();
        let pause = if paused { format!(r#", "pause_until_unix": {}"#, NOW + 60) } else { String::new() };
        ::control::guards::parse_in(&format!(r#"{{"version": 1, "exceptions": [{ex}]{pause}}}"#), Some("b")).unwrap()
    }

    struct Open<'a> {
        path: &'a str,
        alias: Option<Protected>,
        tag: AgentTag,
        file: Option<(u64, u64)>,
        links: Option<u64>,
        access: Access,
        at: u64,
    }

    impl Default for Open<'_> {
        fn default() -> Self {
            Open { path: AWS, alias: None, tag: tag(AgentKind::ClaudeCode, "900.1"), file: Some((1, 2)), links: Some(1), access: Access::Read, at: NOW }
        }
    }

    /// The verdict, the guard that shaped it, and whether the access was read.
    fn ask(o: Open, st: &::control::guards::GuardState) -> (Verdict, Option<Guard>, bool) {
        let (p, d, _) = open_bound(Some(&o.tag), || false, Some(o.path.as_bytes()), o.file, o.alias, &[], &[], &[], &[], |_| None);
        assert_eq!(d.would, Verdict::Deny, "{}: refused with no guard", o.path);
        let read = Cell::new(false);
        let g = guarded(d, p, o.alias, &o.tag, o.file, &[o.path], o.links, st, SystemTime::UNIX_EPOCH + Duration::from_secs(o.at), || {
            read.set(true);
            o.access
        });
        (g.decision.would, g.guard, read.get())
    }

    const REFUSED: (Verdict, Option<Guard>) = (Verdict::Deny, None);

    fn refused(o: Open, st: &::control::guards::GuardState) -> bool {
        let (v, g, _) = ask(o, st);
        (v, g) == REFUSED
    }

    #[test]
    fn an_exception_lets_its_session_read_its_file_until_it_ends_and_nothing_else() {
        let st = state(Some(AWS), false);
        assert_eq!(ask(Open::default(), &st), (Verdict::Allow, Some(Guard::Exception), true));
        assert!(refused(Open { tag: tag(AgentKind::ClaudeCode, "901.7"), ..Open::default() }, &st), "another session");
        assert!(refused(Open { file: Some((1, 3)), ..Open::default() }, &st), "another file at the name");
        assert!(refused(Open { path: "/home/dev/.kube/config", ..Open::default() }, &st), "another file given the number");
        assert!(refused(Open { file: None, ..Open::default() }, &st), "a file whose number is not known");
        assert!(refused(Open { at: NOW + 60, ..Open::default() }, &st), "ended");
        assert!(refused(Open { tag: tag(AgentKind::InstallScript, "900.1"), ..Open::default() }, &st), "a script, whatever the file says");
        for access in [Access::Write, Access::Unknown] {
            assert!(refused(Open { access, ..Open::default() }, &st), "{access:?}");
        }
    }

    #[test]
    fn a_pause_records_an_agents_reads_and_no_scripts_and_no_write() {
        let st = state(None, true);
        assert_eq!(ask(Open::default(), &st), (Verdict::Log, Some(Guard::Pause), true));
        assert!(refused(Open { at: NOW + 60, ..Open::default() }, &st), "ended");
        assert!(refused(Open { access: Access::Unknown, ..Open::default() }, &st));
        for kind in [AgentKind::InstallScript, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed, AgentKind::CiStep] {
            assert!(refused(Open { tag: tag(kind, "900.1"), ..Open::default() }, &st), "{kind:?}");
        }
    }

    /// Neither uncovers a Tier 0 file, by its own name, or by its inode at a
    /// lesser credential's name, as a hard link makes it.
    #[test]
    fn a_tier_0_file_stays_refused_under_any_name() {
        let key = policy::protected_on(Platform::Linux, "/home/dev/.ssh/id_ed25519").unwrap();
        for st in [state(Some(AWS), true), state(Some("/home/dev/.ssh/id_ed25519"), true)] {
            assert!(refused(Open { path: "/home/dev/.ssh/id_ed25519", ..Open::default() }, &st));
            assert!(refused(Open { alias: Some(key), ..Open::default() }, &st), "a key linked at the AWS name");
            for links in [Some(2), Some(0), None] {
                assert!(refused(Open { links, ..Open::default() }, &st), "a file with another name, not known as a key: {links:?}");
            }
        }
        // Below a closed path too, whatever the credential there.
        let t = tag(AgentKind::ClaudeCode, "900.1");
        let (p, d, _) = open_bound(Some(&t), || false, Some(AWS.as_bytes()), Some((1, 2)), None, &["/home/dev/.aws".into()], &[], &[], &[], |_| None);
        let g = guarded(d, p, None, &t, Some((1, 2)), &[AWS], Some(1), &state(Some(AWS), true), SystemTime::UNIX_EPOCH + Duration::from_secs(NOW), || Access::Read);
        assert_eq!((g.decision.would, g.guard), REFUSED);
    }

    #[test]
    fn with_no_guard_the_opener_is_not_read() {
        assert_eq!(ask(Open::default(), &state(None, false)), (Verdict::Deny, None, false));
        assert_eq!(ask(Open::default(), &::control::guards::GuardState::default()), (Verdict::Deny, None, false));
        let mut held = false;
        let g = guarded(Decision::ALLOW, None, None, &tag(AgentKind::ClaudeCode, "900.1"), Some((1, 2)), &[AWS], Some(1), &state(Some(AWS), true), SystemTime::UNIX_EPOCH, || {
            held = true;
            Access::Read
        });
        assert_eq!((g.decision, g.guard, held), (Decision::ALLOW, None, false), "an open let through is left as it was");
    }
}
