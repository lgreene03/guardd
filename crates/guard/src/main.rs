//! `guard`: see what Guard blocked, and let one thing through for a while.
//! The library (`guard_cli`) holds the parts; this file reads the command
//! line and prints.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::ExitCode;

use control::guardfile::{Entry, Grantee};
use control::protocol::{self, Block, CallError, Op, Reply, Request, Status};
use guard_cli::cli::{self, AllowArgs, Command, HostArgs, LogArgs, LogView};
use guard_cli::grant::{self, MAX_ALLOW};
use guard_cli::time;
use guard_cli::timeline::{self, Scope};
use guard_cli::words::{self, tilde};
use guard_cli::{admin, answer, channel, hook, notify, ran, selftest, why};
use policy::Platform;

const USAGE: &str = "\
usage: guard status [--json] [--daemon a|b]
       guard get [NAME] [--json]
       guard why [--json]
       guard log [-n COUNT] [--json [--words]]
       guard log --sessions [-n COUNT] [--json]
       guard log --session ID [--run RUN] [-n COUNT] [--json]
       guard log --findings [-n COUNT] [--json]
       guard ran NAME[@VERSION] [--json]
       guard allow FILE --tool PROGRAM [--for DURATION] [--block N --grantee WHO]
       guard allow --host HOST [--kind] [--for DURATION] [--block N --grantee WHO]
       guard revoke FILE
       guard revoke --host HOST
       guard pause DURATION
       guard resume
       guard tripwire [resume SESSION]
       guard phrase [--json | --rotate]
       guard self-test [--json] [--daemon a|b]
       guard exposure [--json]
       guard coverage [--json]
       guard diagnose [--out DIR]
       guard canaries list|on|off|reader add|remove IDENTITY
       guard broker add LABEL --scope JSON
       guard broker remove LABEL
       guard --version

  status    whether Guard is running, what it enforces, the guards in force
  get        the settings you may want to change, such as what happens when an
             agent changes your shell history: what each is now, what that
             means and which are not the usual ones. With NAME, that one, and
             how to change it. Not shown inside a session
  why        after a command failed: what Guard refused you in the last ten
             minutes, the newest three, with how to go on from each, or the
             last refusal before that. Run it as root (sudo guard why), for
             every account, to have the refusals that only the decision log
             holds, and to be told where Guard refused nothing in that time
  log        recent blocks, in plain words (default the last 20); --json for
             the blocks themselves, and --words with it for what the menu bar
             app says of each. --sessions lists the agent and script
             sessions you may see, most recently seen last (default 20),
             each with its blocks by outcome. --session ID shows one session
             and the scripts started in it, in time order (default the last
             1000 entries): its blocks and the changes let through and told,
             from the blocks guardd keeps for you, the newest 1000 of every
             account. Run as root (sudo guard log ...), both also read the
             decision log, which only root can read, for when each session
             started, the programs it ran and the refusals guardd no longer
             keeps; it keeps programs only at log level sessions or all. A
             session ID can recur after a restart: as root, each run of
             guardd is kept apart, --session shows the newest run that holds
             the ID, and --run RUN another. Each view says where it was cut
             and why. --findings
             shows what the analyser judged suspicious
             (default the last 20), always labelled as words of a model, not
             of Guard, and what its own rules found in a session or outside
             every one; root only, since a finding does not say whose session
             it was. Run as root, --session and --sessions show them too.
             Inside an agent session, only that session is shown
  ran        when you read that a package was harmful: whether its install or
             build script ran here, what it was refused, what was let through
             or open to it, what Guard cannot say, and what to change first.
             NAME alone lists the versions seen. Root only, since it is read
             from the decision log
  allow      let PROGRAM read FILE, which Guard blocked, for DURATION
             (default and longest 8h); an interpreter such as python3, or a
             tool such as cat or curl, only inside the agent session that
             asked; --block and --grantee, as guard log --json --words gives
             them, hold it to that block and that grantee. With --host, let
             the agent session Guard last refused or told of reaching HOST
             reach it without telling you, or with --kind every session of
             that agent; never a script's session
  revoke     end every exception for FILE, or for HOST, now
  pause      let agents read most credential files, each read recorded, and tell an
             agent session's refused connections rather than refuse them,
             for DURATION (longest 4h); install scripts stay blocked,
             and so do SSH keys and other secrets Guard never lets through
  resume     end a pause now
  tripwire   the sessions refused so many different things that Guard took
             them to be searching for a gap, each told, or paused or stopped
             as guardd's tripwire setting says; resume SESSION continues one
             held paused, from outside every session
  phrase     the four words every Guard confirmation and password prompt
             starts with: one that does not is not Guard's, so do not type
             your password into it. Only outside an agent session is it
             shown; --rotate gives you four new ones
  self-test  open a sentinel in each protected location as an agent and as
             an install script, and show each one denied; with --daemon a
             or b, as the daemon in that slot alone and by its own record
             (status with --daemon asks the same daemon alone)
  exposure   what an agent could read here before Guard: your credential
             files, the agents and install tools present, and the hooks and
             MCP servers they run; reads no credential. Then each recognised
             agent's MCP servers, hooks, and settings and instruction files,
             in your home folder and this folder, with their owners and
             dates; names and programs only, never an argument, value or
             token. Then what this Mac offers the network: what listens
             beyond loopback, risky listeners on loopback, the sharing
             services and the firewall, with what you can do about each
             risky one
  coverage   for each credential, whether agents may read it and use it,
             and why; the agents and tools recognised and not; known gaps
  diagnose   write a folder for a bug report: versions, status, coverage,
             configuration, job states and recent log lines, with no
             credential and no file content; sudo adds root's logs
  canaries   decoy credentials nothing legitimate reads, whose every touch
             is told: list where they are, turn them on or off, or name a
             known reader by code identity (guard canaries help)
  broker     add or remove a credential in Guard's own store, from your own
             terminal; add records your account and the scope given, one
             credential per provider, and remove hands the secret back to
             that account. The store is refused to every program but
             guard-broker and guard, root included (R-008). guard-broker,
             installed with guard-setup install --broker, reads it to
             answer your own git and AWS tools through guard-cred, and
             refuses every session; for now it issues stand-in tokens only

allow, revoke, pause, resume, tripwire resume, phrase --rotate and broker
add/remove change the root-only guards file, phrase file or store, so they
ask for your password or Touch ID every time.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if cli::asks_how(&args, Platform::HOST) && admin::status().is_ok_and(|s| s.caller.kind.is_some()) {
        if cli::parse(&args, Platform::HOST) == Ok(Command::Help) {
            println!("{}", cli::HELP_IN_SESSION);
            return ExitCode::SUCCESS;
        }
        if let Some(wrong) = cli::wrong_in_session(&args, Platform::HOST) {
            eprintln!("guard: {wrong}\n");
        }
        eprintln!("{}", cli::HELP_IN_SESSION);
        return ExitCode::FAILURE;
    }
    let result = if cfg!(target_os = "linux") {
        linux_command(&args).map_err(|e| guard_cli::linux::with_next_step(&e, Path::new(guard_cli::linux::SETUP_CONF).exists()))
    } else {
        mac_command(&args)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("guard: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

/// `guard` on Linux: status, log and coverage read `guardd-linux`, which
/// answers the same report protocol as `guardd`; the notifier watches it;
/// `canaries` (R-030) is `guard_cli::canaries::run`, shared with macOS;
/// every other command says why it has no meaning there yet, before
/// anything is asked (`guard_cli::cli::parse`).
fn linux_command(args: &[String]) -> Result<(), String> {
    use guard_cli::linux;
    match cli::parse(args, Platform::Linux)? {
        Command::Status { json, .. } => linux_status(json),
        Command::Log(l) => log_on(l, Platform::Linux),
        Command::Coverage { json } => linux_coverage(json),
        Command::Exposure { json } => linux_exposure(json),
        Command::SelfTest { json, .. } => run_self_test(json, None),
        #[cfg(target_os = "linux")]
        Command::Probe => {
            guard_cli::probe_run::report(args[1..].iter().cloned());
            Ok(())
        }
        Command::Network { json } => network_cmd(json),
        Command::Notify => notify::run_linux(words::home()),
        Command::Help => {
            println!("{}", linux::USAGE);
            Ok(())
        }
        Command::Unknown(name) => Err(cli::no_such(&name, Platform::Linux)),
        Command::Missing => Err(linux::USAGE.to_owned()),
        shared => shared_command(shared, &args[1..], Platform::Linux),
    }
}

/// A command that does the same on both systems. `rest` is what followed its
/// name.
fn shared_command(command: Command, rest: &[String], platform: Platform) -> Result<(), String> {
    match command {
        Command::Get { name, json } => get(name.as_deref(), json, platform),
        Command::Set { name, value } => set(&name, &value, platform),
        Command::Why { json } => why_cmd(json, platform),
        Command::Ran { asked, json } => ran_cmd(&asked, json, platform),
        Command::Version => {
            println!("guard {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Allow(a) => allow(a),
        Command::AllowHost(a) => allow_host(a),
        Command::Revoke(file) => revoke(&file),
        Command::RevokeHost(host) => revoke_host(&host),
        Command::Pause(secs) => pause(secs),
        Command::Resume => resume(),
        Command::Tripwire => tripwire_list(platform),
        Command::TripwireResume(session) => tripwire_resume(&session, platform),
        Command::Phrase => guard_cli::phrase::run(rest),
        Command::Canaries => guard_cli::canaries::run(rest),
        Command::Diagnose => guard_cli::diagnose::run(rest),
        Command::Hook(agent) => {
            hook::run(agent);
            Ok(())
        }
        other => Err(format!("{other:?} does nothing on this system")),
    }
}

/// `guard get`, on both systems.
fn get(name: Option<&str>, json: bool, platform: Platform) -> Result<(), String> {
    use guard_cli::{settings, sshagent};
    let st = status()?;
    let v = settings::view(platform, &st, &settings::Record::read(platform), sshagent::caller_uid(), name)?;
    if json {
        println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
    } else {
        print!("{}", settings::text(&v, name));
    }
    Ok(())
}

/// `guard set`, which changes a setting on Linux alone.
fn set(name: &str, value: &str, platform: Platform) -> Result<(), String> {
    use guard_cli::{set, settings, sshagent};
    let st = status()?;
    let change = match set::plan(platform, &st, &settings::Record::read(platform), sshagent::caller_uid(), name, value)? {
        set::Plan::Same(said) => {
            println!("{said}");
            return Ok(());
        }
        set::Plan::Change(c) => c,
    };
    print!("{}", change.before);
    if !admin::is_root() {
        return Err(format!("This needs an administrator, and nothing has changed yet. Run: sudo guard set {} {}", change.name, change.value));
    }
    let mut run = set::command(admin::installed, |k| std::env::var_os(k), change.name, change.value)?;
    if !run.status().map_err(|e| format!("cannot run {}: {e}", set::SETUP))?.success() {
        // It has said why.
        return Err(String::new());
    }
    let after = change.after(set::packaged());
    if !after.is_empty() {
        println!("{after}");
    }
    Ok(())
}

/// `guard self-test`, on both systems.
fn run_self_test(json: bool, slot: Option<model::Slot>) -> Result<(), String> {
    match words::home() {
        Some(h) if self_test(Path::new(&h), json, slot) => Ok(()),
        Some(_) => Err(String::new()),
        None => Err("HOME is not set".into()),
    }
}

/// `guard status` on Linux.
fn linux_status(json: bool) -> Result<(), String> {
    use guard_cli::linux_ssh;
    let st = status()?;
    let setup = fs::read_to_string(guard_cli::linux::SETUP_CONF).ok();
    // Guard's SSH agent, and the warning guard-setup.sh status gives of a
    // key in it that would sign in here: the keys are asked for only
    // outside a session, whose connection the agent refuses.
    let in_session = st.caller.session.is_some();
    let agents = guard_cli::agents::here(&st);
    if json {
        // The daemon's status as it gave it, with the agent's lines beside.
        let mut v = serde_json::to_value(&st).map_err(|e| e.to_string())?;
        if let Some(o) = v.as_object_mut() {
            o.insert("agents_found".into(), guard_cli::agents::json(&agents));
            o.insert("ssh_agent".into(), linux_ssh::json(setup.as_deref(), &linux_ssh::Real, in_session));
        }
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    if let Some(line) = guard_cli::phrase::status_line() {
        println!("{line}");
    }
    print!("{}", guard_cli::linux::status_text_with(&st, setup.as_deref(), Some(&agents)));
    for line in linux_ssh::caller_lines(setup.as_deref(), &linux_ssh::Real, in_session) {
        println!("{line}");
    }
    Ok(())
}

/// `guard coverage` on Linux: what `guardd-linux` refuses and lets through,
/// gaps included, in the Mac's layout.
fn linux_coverage(json: bool) -> Result<(), String> {
    use guard_cli::coverage::{Hook, HookFile};
    let st = admin::ask();
    let setup = fs::read_to_string(guard_cli::linux::SETUP_CONF).ok();
    let os = fs::read_to_string("/etc/os-release").ok();
    let view = guard_cli::linux::coverage_view(
        st.as_ref().ok(),
        setup.as_deref(),
        os.as_deref(),
        Hook::read(Path::new(guard_cli::linux::CLAUDE_HOOK), HookFile::Claude),
        Hook::read(Path::new(guard_cli::coverage::CODEX_REQUIREMENTS), HookFile::Codex),
    );
    print_coverage(view, st.as_ref().err(), json)
}

/// Print `view`, drawn with no status where `unanswered` says why there is none.
fn print_coverage(view: guard_cli::coverage::View, unanswered: Option<&CallError>, json: bool) -> Result<(), String> {
    let (out, err) = answer::coverage_printed(view, answer::DAEMON, unanswered, json).map_err(|e| e.to_string())?;
    print!("{out}");
    if let Some(e) = err {
        eprintln!("guard: {e}");
    }
    Ok(())
}

/// `guard exposure` on Linux: what this machine offers the network, from
/// `guardd-linux`'s listing of every account's, shown as this account may
/// see it, systemd's socket units by `systemctl list-sockets`, and ufw's
/// state by its configuration. It changes nothing.
fn linux_exposure(json: bool) -> Result<(), String> {
    use guard_cli::linux_net;
    let listing = match channel::call(&Request::new(Op::Exposure), LISTING_CALL) {
        Ok(Reply::Exposure(l)) => Ok(l),
        Ok(other) => Err(format!("guardd-linux answered with {other:?}")),
        Err(CallError::Refused(error)) => Err(format!("guardd-linux refused it: {error}")),
        Err(e) => Err(e.to_string().replacen("guardd is not answering", "guardd-linux is not answering", 1)),
    };
    let sockets = std::process::Command::new("/usr/bin/systemctl")
        .args(["list-sockets", "--all", "--full", "--no-legend", "--no-pager"])
        .output()
        .map_err(|e| format!("systemctl could not be run: {e}"))
        .and_then(|o| {
            if o.status.success() {
                Ok(linux_net::parse_sockets(&String::from_utf8_lossy(&o.stdout)))
            } else {
                Err(format!("systemctl list-sockets ended with {}", o.status))
            }
        });
    let ufw = linux_net::parse_ufw(fs::read_to_string(linux_net::UFW_CONF).ok().as_deref(), Path::new(linux_net::UFW).exists());
    let view = linux_net::view(&linux_net::Network { listing, sockets, ufw }, &guard_cli::network::account_name);
    if json {
        println!("{}", serde_json::to_string(&view).map_err(|e| e.to_string())?);
    } else {
        print!("{}", linux_net::text(&view));
    }
    Ok(())
}

/// `guard network` on Linux: for each session in the decision log that
/// the caller may see, the lists the network layer (R-023) gives its
/// kind untold, what it reached beyond them and was told, and what it
/// was refused. Root only, since it is read from the decision log, as
/// `guard log --session` is.
fn network_cmd(json: bool) -> Result<(), String> {
    use guard_cli::timeline::{self, Scope};
    let st = status()?;
    let scope = Scope::of(&st.caller, &st.run);
    if !scope.is_root() {
        return Err(words::NETWORK_ROOT_ONLY.into());
    }
    let v = timeline::network(&scope, &installed_logs_on(Platform::Linux));
    if json {
        println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
    } else {
        print!("{}", words::network_list(&v));
    }
    Ok(())
}

/// `guard` on macOS.
fn mac_command(args: &[String]) -> Result<(), String> {
    match cli::parse(args, Platform::MacOs)? {
        Command::Status { json, daemon } => status_cmd(json, daemon),
        Command::Log(l) => log_on(l, Platform::MacOs),
        Command::SelfTest { json, daemon } => run_self_test(json, daemon),
        Command::Exposure { json } => exposure(json),
        Command::Coverage { json } => coverage(json),
        Command::Update => guard_cli::update::run(&args[1..]),
        Command::Broker => guard_cli::broker::run(&args[1..]),
        Command::Notify => notify::run(words::home()),
        Command::LoginSession => login_session(),
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Unknown(name) => Err(cli::no_such(&name, Platform::MacOs)),
        Command::Missing => Err(USAGE.to_owned()),
        shared => shared_command(shared, &args[1..], Platform::MacOs),
    }
}

/// `guard login-session`, for the installer: whether this process's own
/// audit session is one sshd made for a remote login, as `remote ASID` or
/// `local ASID`.
fn login_session() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        println!("{}", guard_cli::login_session::own()?.word());
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    Err("guard login-session is for macOS".to_owned())
}

/// `guard tripwire`: the sessions that tripped the probing tripwire since
/// the daemon started, or that it holds paused.
fn tripwire_list(platform: Platform) -> Result<(), String> {
    let in_session = status()?.caller.session.is_some();
    match channel::call(&Request::new(Op::Tripwire), admin::CALL).map_err(|e| e.to_string())? {
        Reply::Tripwire { sessions } if sessions.is_empty() => {
            println!("No session has tripped the probing tripwire since Guard started.");
            Ok(())
        }
        Reply::Tripwire { sessions } => {
            for v in &sessions {
                println!("{}", words::trip_line_on(v, platform, in_session));
            }
            Ok(())
        }
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// `guard tripwire resume SESSION`, which continues a session held paused. On
/// Linux the daemon is asked over its socket, which serves a resume only to
/// root outside every session, as `sudo guard tripwire resume` from the
/// console; on macOS a resume goes through the guards file as every change
/// does.
fn tripwire_resume(session: &str, platform: Platform) -> Result<(), String> {
    if platform != Platform::Linux {
        return trip_resume_mac(session);
    }
    match channel::call(&Request::resume(session), admin::CALL).map_err(|e| e.to_string())? {
        Reply::Resumed { session, processes } => {
            println!("Resumed {session}: {processes} processes continued, and its count of refusals starts again.");
            Ok(())
        }
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// `guard tripwire resume SESSION` on macOS: written to the guards file as
/// root, through sudo, refused inside a session, as every change is.
fn trip_resume_mac(session: &str) -> Result<(), String> {
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        println!("This continues the session {session}, which Guard's probing tripwire holds paused.");
        return Err(admin::as_root(&["tripwire".into(), "resume".into(), session.into()]));
    }
    let st = status()?;
    admin::refuse_in_session(&st)?;
    // Only a session held now, by its name as listed, which root sees
    // whatever came after it; the trip that holds
    // it, by its time, which alone the resume releases.
    let held = |name: &str| match channel::call(&Request::new(Op::Tripwire), admin::CALL) {
        Ok(Reply::Tripwire { sessions }) => Some(sessions.iter().find(|v| v.session == name && v.held).map(|v| v.unix_ms)),
        _ => None,
    };
    let trip_ms = match held(session) {
        Some(Some(t)) => t,
        Some(None) => return Err(format!("{}: {session}", control::tripwire::RESUME_NOT_HELD)),
        None => return Err("guardd did not say which trip holds the session; ask again".into()),
    };
    let now = time::now_unix();
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(now);
    f.resume_session(session, now_ms, trip_ms);
    admin::write_guards(&f)?;
    drop(lock);
    // guardd reads the guards file within a second; it lets the session go
    // once it has continued it.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(6);
    while std::time::Instant::now() < until {
        if held(session) == Some(None) {
            println!("Resumed {session}: its processes continue, and its count of refusals starts again.");
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err(format!("the resume of {session} is written, but guardd still holds it paused; guard tripwire shows it"))
}

/// `n` and the noun, singular or plural.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Claude Code's managed settings folder, where Guard's hook lives.
const CLAUDE_MANAGED: &str = "/Library/Application Support/ClaudeCode";

fn path_dirs() -> Vec<std::path::PathBuf> {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default()
}

fn exposure_report(home: &Path) -> guard_cli::exposure::Report {
    let host = guard_cli::exposure::Host {
        home,
        path_dirs: path_dirs(),
        env_names: std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect(),
        managed_dir: CLAUDE_MANAGED.into(),
    };
    guard_cli::exposure::scan(&host)
}

/// How long `guard exposure` waits for `guardd`'s listing, which reads
/// every process's sockets.
const LISTING_CALL: std::time::Duration = std::time::Duration::from_secs(6);

/// The network part of the report, read without changing anything.
fn network() -> guard_cli::network::Network {
    use guard_cli::network;
    let listing = network::listing_from(channel::call(&Request::new(Op::Exposure), LISTING_CALL), || {
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        control::listening::list(sockets::Whose::User(me), &|_| None)
    });
    let overrides = network::read_overrides();
    let sharing = network::sharing(overrides.as_deref(), network::remote_management_flag(), listing.as_ref().ok());
    network::Network { listing, sharing, firewall: network::read_firewall() }
}

/// The current folder, for a project's own agent files, unless it is the
/// home folder or above, which is no project (`policy::persist::project_of`).
fn project_folder(home: &Path) -> Option<std::path::PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    (cwd != home && cwd.to_str().and_then(policy::persist::project_of).is_some()).then_some(cwd)
}

/// Who last changed each file the agents' inventory lists, read as `guard
/// log` reads it: the blocks `guardd` gives this caller, and for root the
/// decision log too (`guard_cli::writes`).
fn last_writes(inv: &guard_cli::extensions::Inventory, st: Result<&Status, &CallError>) -> guard_cli::writes::Writes {
    use guard_cli::writes;
    let wanted = writes::wanted(inv);
    let st = match st {
        Ok(st) => st,
        Err(e) => return writes::Writes::not_read(&wanted, &writes::no_status(answer::DAEMON, e)),
    };
    let scope = Scope::of(&st.caller, &st.run);
    let given = blocks_and_total(protocol::MAX_LIMIT);
    let blocks = given.as_ref().map(|(b, total)| (b.as_slice(), *total)).map_err(Clone::clone);
    let logs = installed_logs();
    writes::last(&wanted, &scope, blocks, Some((logs.decisions.as_path(), logs.open)))
}

fn exposure(json: bool) -> Result<(), String> {
    let home = words::home().ok_or("HOME is not set")?;
    let home = Path::new(&home);
    // Asked first: inside a script's session Guard refuses this command's
    // reads of agent configuration (R-022), which the report then says.
    let st = admin::ask();
    let mut report = exposure_report(home);
    let project = project_folder(home);
    let mut agents = guard_cli::extensions::scan(&guard_cli::extensions::Places {
        home,
        project: project.as_deref(),
        managed_dir: Path::new(CLAUDE_MANAGED),
        in_script_session: st.as_ref().is_ok_and(|s| guard_cli::extensions::script_session(&s.caller)),
    });
    agents.writes = Some(last_writes(&agents, st.as_ref()));
    report.agents = Some(agents);
    report.network = Some(network());
    let state = guard_cli::exposure::GuardState::of(st.as_ref(), time::now_unix());
    let view = guard_cli::exposure::view(&report, home, state);
    if json {
        println!("{}", serde_json::to_string(&view).map_err(|e| e.to_string())?);
    } else {
        print!("{}", guard_cli::exposure::text(&view));
    }
    Ok(())
}

/// The running macOS's version, as `sw_vers` gives it.
fn macos_version() -> Option<String> {
    let out = std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion").output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !v.is_empty()).then_some(v)
}

fn coverage(json: bool) -> Result<(), String> {
    use guard_cli::coverage;
    let home = words::home().ok_or("HOME is not set")?;
    let home = Path::new(&home);
    let st = admin::ask();
    let found = exposure_report(home);
    let unrecognised = found.tools.iter().filter(|t| !t.recognised).map(|t| (t.name, t.agent)).collect();
    let claude_versions = fs::read_dir(home.join(".local/share/claude/versions"))
        .map(|d| d.flatten().filter_map(|e| e.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    let inputs = coverage::Inputs {
        status: st.as_ref().ok(),
        now_unix: time::now_unix(),
        path_dirs: path_dirs(),
        sig: &coverage::read_sig,
        unrecognised,
        claude_versions,
        claude_hook: coverage::Hook::read(&Path::new(CLAUDE_MANAGED).join("managed-settings.d/50-guard.json"), coverage::HookFile::Claude),
        codex_hook: coverage::Hook::read(Path::new(coverage::CODEX_REQUIREMENTS), coverage::HookFile::Codex),
        macos: macos_version(),
        last_self_test: selftest::load(home),
        // Through the proxy only for an account guardd's configuration puts
        // behind it: the caller's, or under sudo the account that ran sudo.
        ssh_agent: Path::new(guard_cli::sshagent::PROXY_JOB).exists()
            && guard_cli::sshagent::fronted(control::paths::CONFIG).is_some_and(|a| a.contains(&guard_cli::sshagent::caller_uid())),
        // macOS's own list of system extensions, for whether guard-filter
        // is approved (R-023).
        filter: std::process::Command::new("/usr/bin/systemextensionsctl")
            .arg("list")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| coverage::filter_state(&String::from_utf8_lossy(&o.stdout))),
    };
    print_coverage(coverage::view(&inputs), st.as_ref().err(), json)
}

fn status() -> Result<Status, String> {
    admin::ask().map_err(|e| answer::status_words(answer::DAEMON, &e))
}

fn blocks(limit: usize) -> Result<Vec<Block>, String> {
    blocks_and_total(limit).map(|(blocks, _)| blocks)
}

/// The newest `limit` blocks the caller may see, and the latest block's
/// seq of every account, which says how many `guardd` no longer keeps.
fn blocks_and_total(limit: usize) -> Result<(Vec<Block>, u64), String> {
    let mut req = Request::new(Op::Blocks);
    req.limit = Some(limit);
    // On standard error, so that what `--json` prints stays as it is.
    answer::blocks_from(channel::call(&req, admin::CALL), |line| eprintln!("guard: {line}"))
}

/// FILE as an absolute path, with `~/` for the home folder.
fn absolute(file: &str) -> Result<String, String> {
    if file.starts_with('/') {
        return Ok(file.to_owned());
    }
    if let Some(rest) = file.strip_prefix("~/") {
        let home = words::home().ok_or("HOME is not set")?;
        return Ok(format!("{}/{rest}", home.trim_end_matches('/')));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    Ok(cwd.join(file).display().to_string())
}

/// The self-test, of the daemon `guard` finds, or of the one in `slot` alone.
fn self_test(home: &Path, json: bool, slot: Option<model::Slot>) -> bool {
    match slot {
        None => selftest::run(home, json),
        Some(s) => selftest::run_slot(home, json, s),
    }
}

fn retired() -> control::protocol::HandoverStatus {
    control::protocol::HandoverStatus { seeded: false, role: protocol::ROLE_RETIRED.to_owned(), takes_order: None }
}

/// What `--json` prints of a daemon that has retired: its part in the
/// handover, and, as every status has, its log's counts, not known.
fn retired_json(retired: &control::protocol::HandoverStatus) -> String {
    serde_json::json!({ "handover": retired, "decision_log": null }).to_string()
}

fn status_cmd(json: bool, daemon: Option<model::Slot>) -> Result<(), String> {
    let st = match daemon {
        None => status()?,
        Some(slot) => match admin::status_at(slot) {
            Ok(st) => st,
            // A daemon that has retired answers that alone, and says so.
            Err(e) if e == protocol::RETIRED => {
                let retired = retired();
                if json {
                    println!("{}", retired_json(&retired));
                } else {
                    println!("{}", words::handover_line(&retired));
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        },
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
        return Ok(());
    }
    let home = words::home();
    let now = time::now_unix();
    if let Some(line) = guard_cli::phrase::status_line() {
        println!("{line}");
    }
    println!(
        "Guard is running and {} (guardd pid {}, since {}, run {}).",
        // A network connection guardd cannot judge, in doubt of its
        // session or before its seed, stays refused in either mode: a late
        // decision closes, whatever the mode.
        if st.mode == "enforce" { "enforcing" } else { "only observing: it refuses nothing it judges, though a network connection it cannot judge is still refused" },
        st.pid,
        time::stamp(st.started_unix),
        st.run
    );
    if let Some(h) = &st.handover {
        println!("{}", words::handover_line(h));
    }
    match st.protected_known {
        Some(n) => println!(
            "Rules: {}, {}, {} known by inode.",
            count(st.roots.len(), "agent root", "agent roots"),
            count(st.consumers.len(), "consumer", "consumers"),
            count(n, "protected file", "protected files")
        ),
        None => println!(
            "Rules: {}, {}, protected files known by inode not shown to a session.",
            count(st.roots.len(), "agent root", "agent roots"),
            count(st.consumers.len(), "consumer", "consumers")
        ),
    }
    for r in &st.roots {
        println!("  agent root  {r}");
    }
    for c in &st.consumers {
        println!("  consumer    {c}");
    }
    if let Some(k) = &st.identity_keys {
        println!("{}", words::identity_keys_line(k));
    }
    if let Some(a) = &st.analyser {
        println!("{}", words::analyser_line(a));
        for line in [words::decision_log_line(a), words::starved_line(a), words::outside_line(a)].into_iter().flatten() {
            println!("{line}");
        }
    }
    for line in [words::log_missing_line(st.decision_log.as_deref(), &st.mode), words::log_held_back_line(st.decision_log.as_deref())].into_iter().flatten() {
        println!("{line}");
    }
    if let Some(line) = st.network.as_ref().and_then(|n| words::messages_lost_line(n.lost_since_unix)) {
        println!("{line}");
    }
    if st.self_protection {
        println!("Self-protection: on. No agent session may stop, unload or change Guard (rule R-008).");
    } else if st.self_protection_note.is_empty() {
        println!("Self-protection: off. This guardd does not report it; it may be older than the guard command.");
    } else {
        println!("Self-protection: off ({}). An agent session with root could stop or change Guard.", st.self_protection_note);
    }
    if let Some(line) = words::other_process_line(st.other_process.as_deref()) {
        println!("{line}");
    }
    if let Some(line) = words::session_root_line(st.session_root.as_deref()) {
        println!("{line}");
    }
    if let Some(line) = words::session_tools_line(st.session_tools.as_deref().map(|t| t.setting.as_str())) {
        println!("{line}");
    }
    if let Some(line) = words::records_line(st.records.as_deref().map(|t| t.setting.as_str())) {
        println!("{line}");
    }
    if let Some(line) = words::disguise_line(st.disguise.as_deref().map(|t| t.setting.as_str())) {
        println!("{line}");
    }
    if let Some(line) = words::path_lookalike_line(st.path_lookalike.as_deref().map(|p| p.setting.as_str())) {
        println!("{line}");
    }
    for line in words::canary_lines(st.canaries.as_deref(), words::home().as_deref()) {
        println!("{line}");
    }
    let g = &st.guards;
    match g.source {
        protocol::GuardsSource::Refused => println!("Guards: none apply, because the guards file was refused: {}", g.note),
        protocol::GuardsSource::Unread => println!("Guards: none apply. {}.", g.note),
        protocol::GuardsSource::None => println!("Guards: none; no guards file is configured."),
        _ => {
            match g.pause_until_unix {
                Some(t) => println!(
                    "Paused until {} ({} left). Agents may read most credential files, and each read is recorded; an agent session's refused connections are told instead; install scripts stay blocked.",
                    time::clock(t),
                    time::duration_words(t.saturating_sub(now))
                ),
                None => println!("Not paused."),
            }
            for h in &g.hosts {
                println!("{}", words::host_exception_line(h, now));
            }
            if g.exceptions.is_empty() && g.hosts.is_empty() && g.unattributed.is_none() {
                println!("No exceptions.");
            }
            match g.unattributed {
                Some(1) => println!(
                    "1 exception granted by an earlier version of Guard names no account, so only root sees it: sudo guard status lists it."
                ),
                Some(n) => println!(
                    "{n} exceptions granted by an earlier version of Guard name no account, so only root sees them: sudo guard status lists them."
                ),
                None => {}
            }
            for e in &g.exceptions {
                println!("{}", words::exception_line(e, home.as_deref(), now));
            }
        }
    }
    if let (Some(s), Some(kind)) = (&st.caller.session, st.caller.kind) {
        println!("This command runs inside a session started by {} ({s}), so it is shown only that session's blocks.", kind.describe());
    }
    if st.caller.session.as_deref() == Some(control::protocol::UNPLACED) {
        println!("guardd cannot yet tell whether this command runs inside an agent session, so it is shown what a session is: run it again in a moment.");
    }
    if st.caller.session.as_deref() == Some(control::protocol::UNPROVEN) {
        println!(
            "guardd cannot show that this command runs outside every agent session: it was started below a process left running before guardd restarted, so it is shown what a session is until it exits. Run it from a new terminal."
        );
    }
    // Guard's SSH agent: each login's SSH_AUTH_SOCK, read in its own
    // context, and the far side's sign-in to this Mac.
    #[cfg(target_os = "macos")]
    for l in guard_cli::sshagent::lines(&guard_cli::sshagent::read()) {
        println!("{l}");
    }
    // A daemon that could not listen runs on without its socket.
    #[cfg(target_os = "macos")]
    {
        use guard_cli::daemon_sockets as ds;
        let config = fs::read_to_string(control::paths::CONFIG).ok().and_then(|t| serde_json::from_str(&t).ok());
        for l in ds::missing(&ds::expected(config.as_ref(), Path::new(ds::BROKER_JOB).exists()), ds::is_socket) {
            println!("{l}");
        }
    }
    #[cfg(target_os = "macos")]
    if st.caller.session.is_none() {
        for l in guard_cli::coverage::unbound_tools(&st, &path_dirs(), &|p| fs::canonicalize(&p).unwrap_or(p), &guard_cli::coverage::read_sig) {
            println!("{l}");
        }
    }
    println!("Blocks since guardd started: {}. guard log shows yours.", st.blocks_since_start);
    Ok(())
}

/// Every phrase the menu bar app shows for a block, so that the words live
/// in one place, here: the notification's title and body, the log line, the
/// way forward if one is offered and the scope it would have, or why none is,
/// and who tried and why Guard stops it, which an alert leaves out.
/// A caller in a session is given what its agent is told, with no limit, no
/// reason and no command.
fn block_words_on(b: &Block, home: Option<&str>, platform: Platform, in_session: bool) -> serde_json::Value {
    let (title, body) = words::notification_to(b, home, platform, in_session);
    let line = words::log_line_to(b, home, platform, in_session);
    if in_session {
        return serde_json::json!({
            "title": title,
            "body": body,
            "who": words::who_tried(b),
            "why": null,
            "line": line,
            "allow_hint": null,
            "refusal": null,
            "tool": grant::tool_name(b),
            "file": b.protected_path(),
            "scope": null,
            "grantee": null,
        });
    }
    let why = words::reason(b, platform);
    // The analyser's block refused nothing, so there is nothing to allow; its
    // file column is the ATT&CK ids, which History lists.
    if let Some(note) = b.analyser.as_ref().filter(|_| words::analyser_words(b).is_some()) {
        return serde_json::json!({
            "title": title,
            "body": body,
            "who": words::ANALYSER,
            "why": null,
            "line": line,
            "allow_hint": null,
            "refusal": words::ANALYSER_NO_EXCEPTION,
            "tool": "guard-analyse",
            "file": note.techniques.join(", "),
            "scope": null,
            "grantee": null,
        });
    }
    let hint = words::allow_hint_on(b, home, platform);
    // A network refusal's exception names its host and the session, not a
    // file and a program (R-023).
    let host = (b.rule == policy::net::RULE).then(|| grant::host_of(b)).flatten();
    if let Some(h) = host.as_ref().filter(|_| platform == Platform::MacOs) {
        let g = grant::host_grantee(b, false);
        return serde_json::json!({
            "title": title,
            "body": body,
            "who": words::who_tried(b),
            "why": why,
            "line": line,
            "allow_hint": hint,
            "refusal": grant::host_refusal(b, false),
            "tool": grant::tool_name(b),
            "file": b.file,
            "host": h,
            "scope": hint.as_ref().map(|_| grant::host_scope(b, &g, h, MAX_ALLOW)),
            "grantee": hint.as_ref().map(|_| grant::host_grantee_arg(&g)),
        });
    }
    let scope = hint.as_ref().map(|_| scope(b, home, &grant::grantee_for(b), b.protected_path(), MAX_ALLOW));
    let grantee = hint.as_ref().map(|_| grant::grantee_arg(&grant::grantee_for(b)));
    let refusal = grant::refusal(b).or_else(|| words::no_command(b, home));
    serde_json::json!({
        "title": title,
        "body": body,
        "who": words::who_tried(b),
        "why": why,
        "line": line,
        "allow_hint": hint,
        "refusal": refusal,
        "tool": grant::tool_name(b),
        "file": b.protected_path(),
        "scope": scope,
        "grantee": grantee,
    })
}

/// `guard log`, reading the daemon of `platform`.
fn log_on(l: LogArgs, platform: Platform) -> Result<(), String> {
    match l.view {
        LogView::Blocks => blocks_log(l.count.unwrap_or(20), l.json, l.words, platform),
        LogView::Sessions => sessions_log(l.count.unwrap_or(20), l.json),
        LogView::Session(id) => session_log(&id, l.run.as_deref(), l.count.unwrap_or(timeline::MAX_ENTRIES), l.json),
        LogView::Findings => findings_log(l.count.unwrap_or(20), l.json),
    }
}

/// What `guardd` gives a caller, `blocks` the newest it may see, and how
/// far that reaches back.
fn given<'a>(st: &Status, blocks: &'a [Block], total: u64) -> timeline::Given<'a> {
    timeline::Given { blocks, total, started_ms: st.started_unix.saturating_mul(1000) }
}

/// Where root reads the decision log and the analyser's findings: Guard's
/// log folder, each file opened only if root alone can have written it. On
/// Linux, the decision log is the file the installer names with
/// `guardd-linux --decision-log`, never the journal; the analyser's findings
/// are in the folder of the same daemon's own on Linux (`control::paths::FINDINGS`).
fn installed_logs() -> timeline::Source<'static> {
    installed_logs_on(Platform::HOST)
}

fn installed_logs_on(platform: Platform) -> timeline::Source<'static> {
    let decisions = if platform == Platform::Linux { control::paths::LINUX_DECISION_LOG } else { timeline::DECISIONS };
    timeline::Source { decisions: decisions.into(), findings: timeline::FINDINGS.into(), open: &control::trust::open_trusted }
}

/// `guard log --findings`: root only, since a finding does not record whose
/// session it was.
fn findings_log(n: usize, json: bool) -> Result<(), String> {
    let st = status()?;
    let scope = Scope::of(&st.caller, &st.run);
    if !scope.is_root() {
        return Err(words::FINDINGS_ROOT_ONLY.into());
    }
    let list = timeline::findings(n, &scope, &installed_logs());
    let home = words::home();
    if json {
        println!("{}", serde_json::to_string(&timeline::findings_json(&list, &scope, home.as_deref())).map_err(|e| e.to_string())?);
    } else {
        print!("{}", words::findings_list(&list, &scope, home.as_deref()));
    }
    Ok(())
}

/// `guard log --session ID [--run RUN]`.
fn session_log(id: &str, run: Option<&str>, limit: usize, json: bool) -> Result<(), String> {
    let st = status()?;
    let scope = Scope::of(&st.caller, &st.run);
    if run.is_some() && !scope.is_root() {
        return Err(words::RUN_ROOT_ONLY.into());
    }
    let (blocks, total) = blocks_and_total(protocol::MAX_LIMIT)?;
    let t = timeline::session(id, run, limit, &scope, &given(&st, &blocks, total), &installed_logs());
    let home = words::home();
    if json {
        println!("{}", serde_json::to_string(&timeline::timeline_json(&t, &scope, home.as_deref())).map_err(|e| e.to_string())?);
    } else {
        print!("{}", words::timeline(&t, &scope, home.as_deref()));
    }
    Ok(())
}

/// `guard log --sessions`.
fn sessions_log(n: usize, json: bool) -> Result<(), String> {
    let st = status()?;
    let scope = Scope::of(&st.caller, &st.run);
    let (blocks, total) = blocks_and_total(protocol::MAX_LIMIT)?;
    let listing = timeline::sessions(n, &scope, &given(&st, &blocks, total), &installed_logs());
    if json {
        println!("{}", serde_json::to_string(&timeline::listing_json(&listing, &scope)).map_err(|e| e.to_string())?);
    } else {
        print!("{}", words::session_list(&listing, &scope));
    }
    Ok(())
}

/// `guard log`: recent blocks.
fn blocks_log(n: usize, json: bool, with_words: bool, platform: Platform) -> Result<(), String> {
    let caller = status()?.caller;
    let in_session = caller.session.is_some();
    let blocks = blocks(n)?;
    let home = words::home();
    if json {
        for b in &blocks {
            let line = if with_words {
                serde_json::to_string(&serde_json::json!({"block": b, "words": block_words_on(b, home.as_deref(), platform, in_session)}))
            } else {
                serde_json::to_string(b)
            };
            println!("{}", line.unwrap_or_default());
        }
        return Ok(());
    }
    // The pauses and exceptions since the oldest block shown are in the
    // decision log, which only root reads, and are no session's to know.
    let (changes, left_out, read) = if caller.uid == 0 && !in_session {
        let since = blocks.first().filter(|_| blocks.len() >= n).map_or(0, |b| b.unix_ms);
        timeline::guard_changes_since(since, n, &installed_logs_on(platform))
    } else {
        Default::default()
    };
    let changed = changes.iter().map(|c| (c.unix_ms, words::change_line(c, home.as_deref(), &guard_cli::network::account_name)));
    let mut lines: Vec<(u64, String)> = blocks.iter().map(|b| (b.unix_ms, words::log_entry(b, home.as_deref(), platform, in_session))).chain(changed).collect();
    lines.sort_by_key(|(at, _)| *at);
    for (_, line) in &lines {
        println!("{line}");
    }
    if left_out > 0 {
        println!("Earlier records of pauses and exceptions not shown: {left_out}.");
    }
    for note in words::read_notes("decision log", &read) {
        println!("{note}");
    }
    if blocks.is_empty() {
        println!("Nothing blocked yet.");
        return Ok(());
    }
    if let Some(way) = words::log_way(&blocks, home.as_deref(), platform, in_session) {
        println!("{way}");
    }
    Ok(())
}

/// `guard why`: what Guard refused the caller lately, and whether it can
/// say that it refused nothing.
fn why_cmd(json: bool, platform: Platform) -> Result<(), String> {
    let st = admin::ask().map_err(|e| why::unanswered(answer::DAEMON, &e))?;
    why::placed(&st.caller)?;
    let mut req = Request::new(Op::Blocks);
    req.limit = Some(protocol::MAX_LIMIT);
    let mut cut = false;
    let (blocks, total) = answer::blocks_from(channel::call(&req, admin::CALL), |_| cut = true).map_err(|e| why::not_settled(&e))?;
    let now_ms = time::now_ms();
    let reads_log = st.caller.uid == 0 && st.caller.session.is_none();
    let log = reads_log.then(|| timeline::unmatched_since(why::since(now_ms), why::LOOKED_THROUGH, &blocks, &installed_logs_on(platform)));
    let home = words::home();
    let w = why::why(&why::Seen { status: &st, blocks: &blocks, cut, total, log: log.as_ref(), now_ms, platform });
    if json {
        let in_session = st.caller.session.is_some();
        println!("{}", w.json(&|b| block_words_on(b, home.as_deref(), platform, in_session)));
    } else {
        print!("{}", w.text(home.as_deref()));
    }
    Ok(())
}

/// `guard ran`, on both systems.
fn ran_cmd(asked: &ran::Asked, json: bool, platform: Platform) -> Result<(), String> {
    let st = status().map_err(|e| ran::unanswered(&e))?;
    let home = words::home();
    let answer = ran::look(asked, &st, &installed_logs_on(platform), platform, home.as_deref())?;
    if json {
        println!("{}", answer.json()?);
    } else {
        print!("{}", answer.text(home.as_deref()));
    }
    Ok(())
}

/// The scope of an exception, said before it is granted.
fn scope(b: &Block, home: Option<&str>, grantee: &Grantee, file: &str, secs: u64) -> String {
    grant::scope(b, grantee, &words::clean_path(&tilde(file, home)), secs)
}

/// The refusal to allow: block `seq` when it is given, else the latest
/// refusal of `tool` reading `file`.
fn find_block(file: &str, tool: &str, seq: Option<u64>) -> Result<Block, String> {
    let all = blocks(protocol::MAX_LIMIT)?;
    let (shown_tool, shown_file) = (words::clean(tool, words::NAME_LEN), words::clean_path(file));
    let found = match seq {
        Some(n) => grant::find_seq(&all, n, file, tool).ok_or_else(|| {
            format!(
                "Block {n} is not among Guard's recent refusals of {shown_tool} reading {shown_file}, so nothing was allowed. Run the step once more, then try again."
            )
        })?,
        None => grant::find(&all, file, tool).ok_or_else(|| {
            format!(
                "Guard has not blocked {shown_tool} reading {shown_file} recently, so there is nothing to allow. Run the step once more, then try again."
            )
        })?,
    };
    if let Some(why) = grant::refusal(found) {
        return Err(format!("No exception is offered for this: {why}."));
    }
    Ok(found.clone())
}

/// `guard allow --host HOST`: an exception for one agent session, or with
/// `--kind` every session of its agent, to reach HOST untold, for at most
/// eight hours (R-023). It is for the session and kind of a network block
/// Guard made naming HOST, never what was typed, and never a script's; the
/// stage that runs as root finds that same block by its number and refuses
/// if it would grant anything else.
fn allow_host(a: HostArgs) -> Result<(), String> {
    let all = blocks(protocol::MAX_LIMIT)?;
    let shown = words::clean(&a.host, control::guardfile::MAX_HOST);
    let b = match a.seq {
        Some(n) => grant::find_host_seq(&all, n, &a.host)
            .ok_or_else(|| format!("Block {n} is not among Guard's recent refusals or told connections to {shown}, so nothing was allowed."))?,
        None => grant::find_host(&all, &a.host)
            .ok_or_else(|| format!("Guard has not refused or told a session reaching {shown} recently, so there is nothing to allow."))?,
    };
    if let Some(why) = grant::host_refusal(b, a.kind_wide) {
        return Err(format!("No exception is offered for this: {why}."));
    }
    let grantee = grant::host_grantee(b, a.kind_wide);
    let grantee_arg = grant::host_grantee_arg(&grantee);
    if a.want.as_ref().is_some_and(|w| *w != grantee_arg) {
        return Err("This exception would now be for another session or kind than you were shown, so nothing was allowed. Run your guard allow command again to see what it would cover.".into());
    }
    let scope = grant::host_scope(b, &grantee, &a.host, a.secs);
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        println!("{scope}");
        let mut root = vec!["allow".into(), "--host".into(), a.host.clone(), "--for".into(), format!("{}s", a.secs), "--block".into(), b.seq.to_string(), "--grantee".into(), grantee_arg];
        if a.kind_wide {
            root.push("--kind".into());
        }
        return Err(admin::as_root(&root));
    }
    let st = status()?;
    admin::refuse_in_session(&st)?;
    let boot = session_life(&st);
    if matches!(grantee, policy::net::HostGrantee::Session(_)) && boot.is_none() {
        return Err("Guard cannot name this boot of the Mac, so an exception for one session could outlive it. Nothing was allowed.".into());
    }
    eprintln!("Granting as root: {scope}");
    let now = time::now_unix();
    let until = now + a.secs;
    let mut entry = control::guardfile::HostEntry::new(&a.host, until, &grantee);
    entry.granted_unix = Some(now);
    entry.uid = admin::granting_uid();
    if matches!(grantee, policy::net::HostGrantee::Session(_)) {
        entry.boot = boot.clone();
    }
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(now);
    if let Some(boot) = &boot {
        f.hosts.retain(|h| h.holds_in(Some(boot)));
    }
    f.add_host(entry)?;
    admin::write_guards(&f)?;
    drop(lock);
    admin::wait_in_force(|g| g.hosts.iter().any(|h| h.host == a.host && h.expires_unix == until))?;
    println!("Done. {} may reach {shown} until {} ({}).", words::clean(&control::guardfile::HostEntry::new(&a.host, until, &grantee).describe(), words::NAME_LEN * 2), time::clock(until), time::duration_words(a.secs));
    Ok(())
}

/// `guard revoke --host HOST`: every host exception for HOST ended now.
fn revoke_host(host: &str) -> Result<(), String> {
    let host = policy::net::canonical(host);
    let shown = words::clean(&host, control::guardfile::MAX_HOST);
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        println!("This ends every exception for {shown} now.");
        return Err(admin::as_root(&["revoke".into(), "--host".into(), host]));
    }
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(time::now_unix());
    let n = f.revoke_host(&host);
    if n == 0 {
        println!("No exception was in force for {shown}.");
        return Ok(());
    }
    admin::write_guards(&f)?;
    drop(lock);
    admin::wait_in_force(|g| !g.hosts.iter().any(|h| h.host == host))?;
    println!("Revoked {n} exception{} for {shown}.", if n == 1 { "" } else { "s" });
    Ok(())
}

fn allow(a: AllowArgs) -> Result<(), String> {
    let AllowArgs { file, tool, secs, seq, want } = a;
    let file = absolute(&file)?;
    let b = find_block(&file, &tool, seq)?;
    if fs::metadata(&file).is_ok_and(|m| m.nlink() > 1) {
        return Err(format!(
            "{file} has another name, a hard link, so it could be another credential too, and Guard lets no exception cover it. Replace it with a copy of its own, then try again."
        ));
    }
    let grantee = grant::grantee_for(&b);
    let grantee_arg = grant::grantee_arg(&grantee);
    if want.as_ref().is_some_and(|w| *w != grantee_arg) {
        return Err(format!(
            "This exception would now be for {}, not for what you were shown, so nothing was allowed. Run your guard allow command again to see what it would cover.",
            words::clean(&grantee.describe(), words::NAME_LEN * 2)
        ));
    }
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        println!("{}", scope(&b, words::home().as_deref(), &grantee, &file, secs));
        // The root stage finds this same block by its number and refuses if
        // it would grant anything else.
        return Err(admin::as_root(&[
            "allow".into(),
            file,
            "--tool".into(),
            tool,
            "--for".into(),
            format!("{secs}s"),
            "--block".into(),
            b.seq.to_string(),
            "--grantee".into(),
            grantee_arg,
        ]));
    }
    let st = status()?;
    admin::refuse_in_session(&st)?;
    if cfg!(target_os = "linux") && matches!(grantee, Grantee::Session(_)) && grant::before(&b, st.started_unix) {
        return Err("Guard has restarted since it refused this, and an exception for a session lasts only until then. Run the step once more, then try again.".into());
    }
    let m = fs::metadata(&file).map_err(|e| format!("{file}: {e}"))?;
    if (Some(m.dev()), Some(m.ino())) != (b.device, b.inode) {
        return Err(format!("{file} is no longer the file Guard blocked. Run the step once more, then try again."));
    }
    // A session's name can recur after a reboot, and on Linux after a
    // restart of guardd-linux, so its exception holds until then only
    // (`Entry::boot`).
    let boot = session_life(&st);
    if matches!(grantee, Grantee::Session(_)) && boot.is_none() {
        return Err("Guard cannot name this boot of the computer, so an exception for one session could outlive it. Nothing was allowed.".into());
    }
    // Said by the stage that writes, so what the first stage showed cannot
    // stand in for it.
    eprintln!("Granting as root: {}", scope(&b, words::home().as_deref(), &grantee, &file, secs));
    let now = time::now_unix();
    let until = now + secs;
    let who = match &grantee {
        Grantee::Session(s) => format!("Any program in the {} session {s}", b.kind.describe()),
        _ => words::program(&b).to_string(),
    };
    let mut entry = Entry::new(m.dev(), m.ino(), until, &grantee);
    entry.path = Some(grant::path_blocked(&b, &file).to_owned());
    entry.granted_unix = Some(now);
    entry.uid = admin::granting_uid();
    if matches!(grantee, Grantee::Session(_)) {
        entry.boot = boot.clone();
    }
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(now);
    if let Some(boot) = &boot {
        f.exceptions.retain(|e| e.holds_in(Some(boot)));
    }
    f.add(entry)?;
    admin::write_guards(&f)?;
    drop(lock);
    admin::wait_in_force(|g| {
        g.exceptions.iter().any(|e| e.device == m.dev() && e.inode == m.ino() && e.expires_unix == until)
    })?;
    println!(
        "Done. {who} may read {file} until {} ({}).",
        time::clock(until),
        time::duration_words(secs)
    );
    Ok(())
}

/// What a session's name is unique within, as `guardd` compares it with a
/// session exception's: this boot, and on Linux this run of `guardd-linux`
/// too (`control::guards::linux_life`).
fn session_life(st: &protocol::Status) -> Option<String> {
    let boot = control::guards::current_boot()?;
    Some(if cfg!(target_os = "linux") { control::guards::linux_life(&boot, &st.run, st.pid, st.started_unix) } else { boot })
}

fn revoke(file: &str) -> Result<(), String> {
    let file = absolute(file)?;
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        println!("This ends every exception for {file} now.");
        return Err(admin::as_root(&["revoke".into(), file]));
    }
    let now = time::now_unix();
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(now);
    let mut n = 0;
    let id = fs::metadata(&file).ok().map(|m| (m.dev(), m.ino()));
    if let Some((d, i)) = id {
        n += f.revoke(d, i);
    }
    let before = f.exceptions.len();
    f.exceptions.retain(|e| e.path.as_deref().is_none_or(|p| !policy::same_path(p, &file)));
    n += before - f.exceptions.len();
    if n == 0 {
        println!("No exception was in force for {file}.");
        return Ok(());
    }
    admin::write_guards(&f)?;
    drop(lock);
    admin::wait_in_force(|g| {
        !g.exceptions.iter().any(|e| {
            id == Some((e.device, e.inode)) || e.path.as_deref().is_some_and(|p| policy::same_path(p, &file))
        })
    })?;
    println!("Revoked {n} exception{} for {file}.", if n == 1 { "" } else { "s" });
    Ok(())
}

fn pause(secs: u64) -> Result<(), String> {
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        let what = if cfg!(target_os = "linux") { guard_cli::linux::PAUSE } else {
            "agents may read most of your credential files and connect anywhere, and Guard records each time. Your SSH keys, Guard itself and other secrets Guard never lets through stay protected, and install scripts are still stopped."
        };
        println!("This pauses Guard for {}: {what}", time::duration_words(secs));
        return Err(admin::as_root(&["pause".into(), format!("{secs}s")]));
    }
    let st = status()?;
    admin::refuse_in_session(&st)?;
    let now = time::now_unix();
    let until = now + secs;
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(now);
    f.pause_until_unix = Some(until);
    admin::write_guards(&f)?;
    drop(lock);
    admin::wait_in_force(|g| g.pause_until_unix == Some(until))?;
    println!("Paused until {}. guard resume ends it sooner.", time::clock(until));
    Ok(())
}

fn resume() -> Result<(), String> {
    let st = status()?;
    if st.guards.pause_until_unix.is_none() {
        println!("Guard is not paused.");
        return Ok(());
    }
    if !admin::is_root() {
        guard_cli::phrase::lead()?;
        println!("This ends the pause now.");
        return Err(admin::as_root(&["resume".into()]));
    }
    let lock = admin::lock_guards()?;
    let mut f = admin::read_guards()?;
    f.prune(time::now_unix());
    f.pause_until_unix = None;
    admin::write_guards(&f)?;
    drop(lock);
    admin::wait_in_force(|g| g.pause_until_unix.is_none())?;
    println!("Guard is enforcing again.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a retired daemon's status prints holds its log's counts as not
    /// known, so that a reader finds the part in every status.
    #[test]
    fn a_retired_daemons_status_says_its_logs_counts_are_not_known() {
        let said: serde_json::Value = serde_json::from_str(&retired_json(&retired())).unwrap();
        assert_eq!(said["handover"]["role"], protocol::ROLE_RETIRED);
        assert_eq!(said.get("decision_log"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn a_count_agrees_with_its_noun() {
        assert_eq!(count(1, "agent root", "agent roots"), "1 agent root");
        assert_eq!(count(2, "agent root", "agent roots"), "2 agent roots");
    }

    /// The blocks the menu bar app's tests read are what this program prints
    /// for them. GUARD_WRITE_WORDS writes the words anew.
    #[test]
    fn the_apps_test_blocks_are_what_guard_prints() {
        let held = include_str!("../../../app/Tests/blocks.json");
        let mut all: serde_json::Map<String, serde_json::Value> = serde_json::from_str(held).unwrap();
        for e in all.values_mut() {
            let b: Block = serde_json::from_value(e["block"].clone()).unwrap();
            let mut words = block_words_on(&b, Some("/Users/e2"), Platform::MacOs, false);
            // The time is this machine's own zone's.
            words["line"] = format!("9 Nov 21:32:05  {}", words["line"].as_str().unwrap().split_once("  ").unwrap().1).into();
            *e = serde_json::json!({"block": b, "words": words});
        }
        let now = serde_json::to_string_pretty(&all).unwrap() + "\n";
        if let Ok(to) = std::env::var("GUARD_WRITE_WORDS") {
            std::fs::write(to, &now).unwrap();
        }
        assert!(all.len() >= 10 && now == held, "app/Tests/blocks.json is not what guard prints now:\n{now}");
    }

    /// The words given to a caller in a session say no limit of R-014's; the
    /// developer's own do.
    #[test]
    fn a_session_is_given_no_limit_with_a_blocks_words() {
        let b: Block = serde_json::from_value(serde_json::json!({
            "seq": 12, "ts": "2026-12-12T10:00:00Z", "unix_ms": 1, "event": "delete", "outcome": "denied",
            "rule": "R-014", "what": "files outside the session's project", "credential": "files", "tier": 0,
            "file": "/Users/e2/Documents/a.txt", "process": "/bin/rm", "pid": 9, "auid": 501, "euid": 501,
            "platform": true, "session": "200.3", "kind": "claude_code"
        }))
        .unwrap();
        let limits = [policy::bulk::LIMIT.to_string(), format!("{} seconds", policy::bulk::WINDOW.as_secs()), "five minutes".to_owned()];
        let (own, theirs) = (block_words_on(&b, None, Platform::MacOs, false), block_words_on(&b, None, Platform::MacOs, true));
        for limit in &limits {
            assert!(own.to_string().contains(limit), "{limit}: {own}");
            assert!(!theirs.to_string().contains(limit), "{limit}: {theirs}");
        }
        assert_eq!(theirs["title"], own["title"]);
        assert!(theirs["why"].is_null() && own["why"].is_string(), "{theirs}");
    }

    /// The tripwire's count and window are the developer's: no word a session
    /// is given beside the record has them, on either system.
    #[test]
    fn a_session_is_given_no_count_with_a_trips_words() {
        for (action, count, window_s, window) in [
            (model::TripAction::Told, 5, 600, "10 minutes"),
            (model::TripAction::Paused, 7, 60, "a minute"),
            (model::TripAction::Stopped, 9, 45, "45 seconds"),
        ] {
            let b = control::tripwire::block(&control::tripwire::Facts {
                tripped: &model::Tripped { session: "800.2".into(), kind: model::AgentKind::ClaudeCode, action, count, threshold: count, window_s, processes: 3, from_canary: false, by: None },
                outer: None,
                rule: "R-001",
                program: "/bin/cat",
                target: "/Users/e2/.aws/credentials",
                pid: 9,
                auid: 501,
                euid: 501,
                ts: "2026-12-18T10:00:00.000000Z",
                unix_ms: 1_794_259_925_000,
            });
            for platform in [Platform::MacOs, Platform::Linux] {
                let (own, theirs) = (block_words_on(&b, None, platform, false), block_words_on(&b, None, platform, true));
                let entry = |in_session| words::log_entry(&b, None, platform, in_session);
                for limit in [format!("{count} things"), format!("{count} different"), window.to_owned()] {
                    assert!(own.to_string().contains(&limit), "{limit}: {own}");
                    let said = [&theirs["title"], &theirs["body"], &theirs["line"]].map(|t| t.as_str().unwrap().to_owned());
                    assert!(!said.iter().chain([&entry(true)]).any(|t| t.contains(&limit)), "{limit}: {theirs}");
                }
                assert!(entry(false).contains(window) && entry(true) == theirs["line"].as_str().unwrap());
                assert_eq!(theirs["body"], words::agent_message(&b, None));
            }
        }
    }

    /// Where no command is given for a path not shown whole, the app is given
    /// the reason, as for a block no exception covers.
    #[test]
    fn a_path_not_shown_whole_is_given_a_reason_and_no_command() {
        let b: Block = serde_json::from_value(serde_json::json!({
            "seq": 12, "ts": "2026-12-12T10:00:00Z", "unix_ms": 1, "event": "open", "outcome": "denied",
            "rule": "R-001", "what": "AWS credentials", "credential": "aws", "tier": 1,
            "file": "/Users/e2/.aws/a\nb", "device": 1, "inode": 42, "process": "/bin/cat", "pid": 9, "auid": 501, "euid": 501,
            "platform": true, "session": "200.3", "kind": "claude_code"
        }))
        .unwrap();
        let w = block_words_on(&b, None, Platform::MacOs, false);
        assert!(w["allow_hint"].is_null() && w["scope"].is_null() && w["grantee"].is_null(), "{w}");
        assert!(w["refusal"].as_str().unwrap().contains("could name another"), "{w}");
        let w = block_words_on(&Block { file: "/Users/e2/.aws/ab".into(), ..b }, None, Platform::MacOs, false);
        assert!(w["refusal"].is_null() && !w["allow_hint"].is_null(), "{w}");
    }

    /// What the menu bar app is given for a network block: the host and the
    /// session an exception would name, and its scope, for an agent's
    /// refusal; for a script's, why none is offered, and no host form.
    #[test]
    fn a_network_blocks_words_give_the_app_its_host_form() {
        let block = |kind: &str| -> Block {
            serde_json::from_value(serde_json::json!({
                "seq": 12, "ts": "2026-12-12T10:00:00Z", "unix_ms": 1, "event": "connect", "outcome": "denied",
                "rule": "R-023", "what": "network connection", "credential": "network", "tier": 0,
                "file": "203.0.113.9:443 (exfil.example)", "process": "/usr/bin/curl", "pid": 9, "auid": 501, "euid": 501,
                "platform": true, "session": "200.3", "kind": kind,
                "detail": "a destination beyond this machine that is on none of the session's lists"
            }))
            .unwrap()
        };
        let w = block_words_on(&block("claude_code"), None, Platform::MacOs, false);
        assert_eq!(w["host"], "exfil.example");
        assert_eq!(w["allow_hint"], "guard allow --host exfil.example");
        assert_eq!(w["grantee"], "session:200.3");
        assert!(w["refusal"].is_null());
        assert!(w["scope"].as_str().unwrap().contains("reach exfil.example for 8 hours"), "{w}");
        let w = block_words_on(&block("install_script"), None, Platform::MacOs, false);
        assert!(w["allow_hint"].is_null() && w["scope"].is_null() && w["grantee"].is_null(), "{w}");
        assert!(w["refusal"].as_str().unwrap().contains("install or build script"), "{w}");
    }

    /// `guard status --daemon` and `guard self-test --daemon` are in the usage
    /// text, and the self-test, the status and the blocks it reads ask the
    /// slot's own service alone when a slot is named, by the one function
    /// that does, and the status of one daemon is the one the line names.
    #[test]
    fn the_usage_names_the_daemon_flag_and_the_self_test_asks_the_slot_alone() {
        assert!(USAGE.contains("guard status [--json] [--daemon a|b]") && USAGE.contains("guard self-test [--json] [--daemon a|b]"));
        assert!(USAGE.contains("with --daemon a\n             or b"), "the commands' own lines say what it does");
        let selftest = include_str!("selftest.rs");
        assert!(selftest.contains("Target::Slot(s) => admin::status_at(s),"), "the status is the slot's own");
        assert!(selftest.contains("Target::Slot(s) => crate::channel::call_slot(s, &req, admin::CALL),"), "and so are the blocks, never the socket's");
        assert!(selftest.contains("blocks_after(target, after)") && selftest.contains("let st = match status_of(target) {"));
        let main = include_str!("main.rs");
        assert!(main.contains("Some(s) => selftest::run_slot(home, json, s),") && main.contains("None => selftest::run(home, json),"));
        assert!(main.contains("Some(slot) => match admin::status_at(slot) {"), "the status of a slot is the slot's own");
    }

    #[test]
    fn the_usage_of_each_system_names_guard_why_and_the_version() {
        for usage in [USAGE, guard_cli::linux::USAGE] {
            assert!(usage.contains("\n       guard why [--json]\n") && usage.contains("\n       guard --version\n") && usage.contains("\n  why  "), "{usage}");
        }
    }

    /// On Linux, each command with no meaning there yet says so before
    /// anything is asked of `guardd-linux`; the hook says so and lets the
    /// agent go on. `--findings` is not one: the analyser's findings are read
    /// on Linux as on the Mac.
    #[test]
    fn on_linux_the_commands_without_meaning_say_so_before_asking_anything() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for cmd in ["allow", "revoke"] {
            assert_eq!(linux_command(&args(&[cmd, "--host", "example.com"])), Err(guard_cli::linux::NO_HOST.to_owned()), "{cmd}");
            assert!(linux_command(&args(&[cmd])).unwrap_err().starts_with(&format!("usage: guard {cmd} FILE")), "{cmd}");
        }
        assert!(linux_command(&args(&["pause", "5h"])).unwrap_err().starts_with("a pause lasts at most"));
        assert_eq!(linux_command(&args(&["resume", "now"])), Err("usage: guard resume".to_owned()));
        for cmd in ["update", "broker"] {
            let said = guard_cli::linux::not_on_linux(cmd).expect("says why");
            assert_eq!(linux_command(&args(&[cmd, "~/.aws/credentials"])), Err(said.to_owned()), "{cmd}");
        }
        assert!(linux_command(&args(&["self-test", "--bogus"])).unwrap_err().contains("guard self-test [--json]"));
        for said in [linux_command(&args(&["bogus"])), mac_command(&args(&["bogus"]))] {
            assert_eq!(said, Err("unknown command \"bogus\". guard help lists them all.".to_owned()));
        }
        assert_eq!(linux_command(&[]), Err(guard_cli::linux::USAGE.to_owned()));
        // The forms themselves are refused as on macOS.
        assert!(linux_command(&args(&["log", "--bogus"])).unwrap_err().starts_with("usage: guard log"));
    }

    /// `guard canaries` is built on Linux, shared with macOS
    /// (`guard_cli::canaries::run`): `not_on_linux` does not name it, and the
    /// Linux dispatch reaches the real command, never the
    /// not-built message.
    #[test]
    fn guard_canaries_on_linux_dispatches_to_the_shared_command_not_the_not_built_message() {
        assert_eq!(guard_cli::linux::not_on_linux("canaries"), None, "canaries has a real command now");
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let said = linux_command(&args(&["canaries"])).unwrap_err();
        assert_eq!(said, guard_cli::canaries::USAGE, "with no sub-command, canaries::run gives its own usage, never not_on_linux's words");
    }

    /// The words the app is given for an analyser's block offer nothing to
    /// allow, say why, and list the ATT&CK ids where a refusal names its
    /// file, whichever platform.
    #[test]
    fn the_words_of_an_analysers_block_offer_nothing_and_list_the_techniques() {
        let alert = control::alert::Alert {
            id: 1,
            ts: "2026-12-18T10:00:00.000000Z".into(),
            run: "r".into(),
            session: "800.2".into(),
            kind: model::AgentKind::ClaudeCode,
            outer: None,
            uid: 501,
            detector: "staging".into(),
            rule: control::alert::ALERT_RULE.into(),
            state: control::alert::AlertState::Told,
            techniques: vec!["T1074".into(), "T1119".into()],
            reason: "In about a minute this session made 7 files named like files it had just read.".into(),
            count: 7,
            threshold: 6,
            evidence: vec![],
        };
        let b = control::intake::block(&alert, "2026-12-18T10:00:00.000000Z", 1);
        for platform in [Platform::MacOs, Platform::Linux] {
            let w = block_words_on(&b, None, platform, false);
            assert_eq!((w["title"].as_str(), w["who"].as_str()), (Some("Claude Code did something unusual"), Some("Guard's analyser")));
            assert_eq!((w["allow_hint"].is_null(), w["scope"].is_null(), w["grantee"].is_null()), (true, true, true));
            assert_eq!((w["file"].as_str(), w["refusal"].as_str(), w["tool"].as_str()), (Some("T1074, T1119"), Some(words::ANALYSER_NO_EXCEPTION), Some("guard-analyse")));
            assert!(w["body"].as_str().unwrap().contains("made 7 files named like files it had just read"), "{w}");
        }
    }

    /// Root reads the analyser's findings from the file the analyser writes
    /// them to on this platform: the Mac's log folder, or on Linux the
    /// analyser's own folder inside the daemon's, which holds the decision
    /// log, both of root's; `--findings` is not refused on Linux.
    #[test]
    fn root_reads_the_findings_from_the_platforms_own_file() {
        let want = if cfg!(target_os = "linux") { "/var/lib/guard-linux/analyse/findings.jsonl" } else { "/Library/Logs/Guard/findings.jsonl" };
        assert_eq!(timeline::FINDINGS, want);
        assert_eq!(installed_logs_on(Platform::Linux).findings, std::path::PathBuf::from(want));
        assert_eq!(control::paths::LINUX_FINDINGS, "/var/lib/guard-linux/analyse/findings.jsonl");
        let linux_decisions = installed_logs_on(Platform::Linux).decisions;
        assert_eq!(linux_decisions.parent(), std::path::Path::new(control::paths::LINUX_FINDINGS_DIR).parent(), "the analyser's folder is inside the decision log's on Linux");
    }

    /// Root reads the decision log from the file each daemon writes it to:
    /// on Linux, the one the installer names with `--decision-log`, never
    /// the journal; its findings are in a file beside it.
    #[test]
    fn root_reads_each_daemons_own_decision_log_file() {
        let linux = installed_logs_on(Platform::Linux);
        assert_eq!(linux.decisions, std::path::Path::new(control::paths::LINUX_DECISION_LOG));
        assert_eq!(linux.decisions, std::path::Path::new("/var/lib/guard-linux/decisions.jsonl"));
        let mac = installed_logs_on(Platform::MacOs);
        assert_eq!(mac.decisions, std::path::Path::new("/Library/Logs/Guard/decisions.jsonl"));
        // The findings' path is the one of the platform built for.
        #[cfg(target_os = "macos")]
        assert_eq!(mac.findings, std::path::Path::new("/Library/Logs/Guard/findings.jsonl"));
    }
}
