//! The self-protection client, rule R-008: a second Endpoint Security
//! client whose target-path muting is inverted on Guard's own paths, so the
//! kernel sends it only events aimed at Guard (`policy::tamper`). It shares
//! the main client's lineage, decision log and block feed; an attempt is
//! refused only from an agent session or a script, but an open, change or
//! move of the broker store and its key, or a move of a folder above them,
//! refused to all but their keepers (`policy::tamper::decide_store`).
//! Program runs, launchctl and shutdown among them, are the main client's
//! to judge, since it sees every exec whatever the program's path.
//!
//! The SSH agents' programs are selected too (`policy::ssh_agent_targets`),
//! so that a signal from a session to the developer's SSH agent is judged
//! here, under R-007: the kernel sends this client a signal only when it is
//! aimed at a selected program, where the main client, subscribed to
//! AUTH_SIGNAL, would have every signal on the Mac queued behind its file
//! decisions to find those few. So are the programs of the servers R-016 keeps
//! (`policy::outside::server_targets`), so that a session cannot end the
//! developer's `ssh` master, tmux, Neovim or Emacs and take the path its socket
//! leaves.

use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::time::{Instant, SystemTime};

use endpoint_sec::sys::{es_event_type_t, es_mute_inversion_type_t, es_mute_path_type_t};
use endpoint_sec::{AuditToken, Client, Event, EventCreateDestinationFile, Message, Process};
use lineage::Tracker;
use model::{Answer, EventKind, Target};
use policy::tamper::{self, Act};

use super::{Ctx, RawClient, is_folder, join, lock, model_token, process_info, record, rename_destination, reply_auth, reply_open};
use crate::edges;
use crate::record::{Outcome, SeenTamper};

/// The events this client is sent, all AUTH, all only when aimed at Guard. The
/// task read port too, from macOS 11.3 (ESTypes.h).
pub(super) const EVENTS: [es_event_type_t; 20] = [
    es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN,
    es_event_type_t::ES_EVENT_TYPE_AUTH_UNLINK,
    es_event_type_t::ES_EVENT_TYPE_AUTH_CREATE,
    es_event_type_t::ES_EVENT_TYPE_AUTH_TRUNCATE,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETMODE,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETOWNER,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETFLAGS,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETEXTATTR,
    es_event_type_t::ES_EVENT_TYPE_AUTH_DELETEEXTATTR,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETACL,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST,
    es_event_type_t::ES_EVENT_TYPE_AUTH_COPYFILE,
    es_event_type_t::ES_EVENT_TYPE_AUTH_RENAME,
    es_event_type_t::ES_EVENT_TYPE_AUTH_LINK,
    es_event_type_t::ES_EVENT_TYPE_AUTH_CLONE,
    es_event_type_t::ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SIGNAL,
    es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME,
    es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK,
    es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ,
];

/// The events of [`EVENTS`] a record of what happened is selected for, the
/// same that [`locks`] names.
const LOCKS: [es_event_type_t; 5] = [
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETMODE,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETOWNER,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETFLAGS,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETACL,
    es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST,
];

/// `FWRITE` from `sys/fcntl.h`: the open asks to write.
const FWRITE: i32 = 0x0002;

// The store gate's allow to `guard-broker` or `guard` must never be cached:
// AUTH_OPEN's cache key is the executable file and the file opened, not the
// user or the session, so another run of the same program would reuse it.
const _: () = assert!(!record::CACHE);

/// Create the self-protection client: mute guardd itself, unmute the tools
/// in Endpoint Security's default mute set, select only Guard's paths by
/// inverting target-path muting, then subscribe. Must run on the thread
/// that will delete it. On any failure the client is deleted and the reason
/// returned; the main client enforces on regardless. `keep_default_mutes`
/// is the test-only flag that leaves the default set as it is.
pub(super) fn start(ctx: &Ctx, keep_default_mutes: bool) -> Result<(Client<'_>, crate::mutes::Undone), String> {
    let shared = AssertUnwindSafe(ctx);
    let mut client = Client::new(move |client, msg| {
        let ctx: &Ctx = &shared;
        super::take(ctx, super::SELF_PROTECTION, client, msg);
    })
    .map_err(|e| format!("cannot create the self-protection client: {e}"))?;
    let set_up = (|| -> Result<crate::mutes::Undone, String> {
        let me = i32::try_from(ctx.own_pid)
            .ok()
            .and_then(|p| AuditToken::from_pid(p).ok())
            .ok_or("cannot read guardd's own audit token")?;
        client.mute_process(&me).map_err(|e| format!("cannot mute guardd: {e}"))?;
        // The default set's program paths mute their events here too, whatever
        // is aimed at, since path muting is applied before target muting
        // (ESClient.h, es_invert_muting), so a session's sample writing one of
        // Guard's files would never reach this client. Its target entries go
        // with the clearing below. Here the preferences daemon is unmuted too,
        // so that what it writes for whoever asks into Guard's files, and into
        // the places selected below, is judged where it lands (`deputy`).
        let undone = super::undo_default_mutes(&mut client, "self-protection", keep_default_mutes, &crate::deputy::DEPUTIES);
        // Inversion must come before any AUTH subscription, and from a clean
        // target mute set (ESClient.h, es_invert_muting).
        client.unmute_all_target_paths().map_err(|e| format!("cannot clear target muting: {e}"))?;
        client
            .invert_muting(es_mute_inversion_type_t::ES_MUTE_INVERSION_TYPE_TARGET_PATH)
            .map_err(|e| format!("cannot invert target-path muting: {e}"))?;
        for p in tamper::mute_prefixes() {
            client
                .mute_path(p.as_ref(), es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX)
                .map_err(|e| format!("cannot select {p}: {e}"))?;
        }
        for p in tamper::mute_literals() {
            client
                .mute_path(p.as_ref(), es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_LITERAL)
                .map_err(|e| format!("cannot select {p}: {e}"))?;
        }
        // The launchd job folders, the account records and launchd's record of
        // switched-off jobs, where the preferences daemon may write for no one,
        // judged as Guard's own.
        for p in crate::deputy::selected(&homes()) {
            client
                .mute_path(p.as_ref(), es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX)
                .map_err(|e| format!("cannot select {p}: {e}"))?;
        }
        // The SSH agents' programs. Guard's own protection does not
        // depend on these, so one that cannot be selected is said and passed
        // over.
        let (literals, prefixes) = policy::ssh_agent_targets();
        let agents = literals
            .iter()
            .map(|p| (p, es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_LITERAL))
            .chain(prefixes.iter().map(|p| (p, es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX)));
        for (p, kind) in agents {
            if let Err(e) = client.mute_path(p.as_ref(), kind) {
                model::stderr_line!("guardd: self-protection cannot select {p}, so a session's signal to an SSH agent there is not judged: {e}");
            }
        }
        // The servers R-016 keeps, likewise.
        let (literals, prefixes) = policy::outside::server_targets();
        let servers = literals
            .iter()
            .map(|p| (p, es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_LITERAL))
            .chain(prefixes.iter().map(|p| (p, es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX)));
        for (p, kind) in servers {
            if let Err(e) = client.mute_path(p.as_ref(), kind) {
                model::stderr_line!("guardd: self-protection cannot select {p}, so a session's signal to a server there is not judged: {e}");
            }
        }
        // The records of what happened, for their modes, owners, flags and
        // access lists (R-044), and for no other event: the main client judges
        // the rest, and a shell's every command would wait on this one too.
        if ctx.layers.traces != policy::footholds::Setting::Off {
            for (p, below) in policy::traces::mac::watched(&homes()) {
                let kind = if below { es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX } else { es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_LITERAL };
                if let Err(e) = client.mute_path_events(p.as_ref(), kind, &LOCKS) {
                    model::stderr_line!("guardd: self-protection cannot select {p}, so a session's change of its mode or flags is not judged: {e}");
                }
            }
        }
        client.subscribe(&EVENTS).map_err(|e| format!("cannot subscribe: {e}"))?;
        Ok(undone)
    })();
    match set_up {
        Ok(undone) => Ok((client, undone)),
        Err(e) => {
            let _ = client.delete();
            Err(e)
        }
    }
}

/// Whether to mute the asker on both clients before answering, because it is
/// let take `guardd`'s own task port, or suspend it, from outside every
/// session. `sample` and `heap` suspend what they look at, and an event of
/// theirs `guardd` then waits on, unmuted, ends it at Endpoint Security's
/// deadline, as the developer's own `sample` of `guardd` did on macOS 27.
/// Muted, they are as the default set had them; a session's request is refused,
/// never muted. `verdict` is the decision and not what was sent, so that
/// observe mode, which lets a refusal through, does not mute whoever would be
/// refused: a process lineage has not recorded yet may be a session's.
fn quiets_asker(act: Act, verdict: model::Verdict, in_session: bool, target_pid: Option<u32>, own_pid: u32) -> bool {
    act == Act::Control && verdict != model::Verdict::Deny && !in_session && target_pid == Some(own_pid)
}

/// Mutes the process `token` on the self-protection client `own` and on
/// the main client, if it is known yet; what failed is said.
fn quiet(ctx: &Ctx, own: RawClient, token: &endpoint_sec::AuditToken) {
    let clients = std::iter::once(("self-protection", Some(own))).chain(std::iter::once(("the main client", ctx.main_client.get().copied())));
    for (whose, c) in clients {
        let Some(c) = c else {
            continue;
        };
        // SAFETY: the client's pointer is live until both workers have
        // stopped (`serve`), and the token is a valid audit token borrowed
        // for the call.
        let r = unsafe { endpoint_sec::sys::es_mute_process(c.0.as_ptr(), token.raw_token()) };
        if r != endpoint_sec::sys::es_return_t::ES_RETURN_SUCCESS {
            model::stderr_line!("guardd: {whose} cannot mute pid {}, let suspend guardd, so guardd may wait on it", token.pid());
        }
    }
}

/// The names of the folders under `/Users` at the start, each a home whose
/// `Library/LaunchAgents` self-protection selects (`deputy::selected`).
fn homes() -> Vec<String> {
    std::fs::read_dir("/Users")
        .map(|d| {
            d.filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default()
}

/// One attempt, in the terms policy decides on.
struct Attempt {
    act: Act,
    event: EventKind,
    /// The files involved, or the target process's executable.
    paths: Vec<String>,
    /// For a signal or control: the target process, as the record keeps it,
    /// and its lineage tokens, to ask whether it is in a session itself.
    target_process: Option<(model::ProcessInfo, model::ProcessToken, Option<model::ProcessToken>)>,
    /// The answer is a flags answer (an open).
    open: bool,
    /// A folder is an end of the move, or what a change is made to.
    folder: bool,
}

/// Whether an event changes who may use a file, or whether it can change.
fn locks(event: EventKind) -> bool {
    use EventKind::{AuthSetacl, AuthSetattrlist, AuthSetflags, AuthSetmode, AuthSetowner};
    matches!(event, AuthSetmode | AuthSetowner | AuthSetflags | AuthSetacl | AuthSetattrlist)
}

fn file_path(f: &endpoint_sec::File<'_>) -> String {
    record::lossy(f.path())
}

fn target_of(p: &Process<'_>) -> (model::ProcessInfo, model::ProcessToken, Option<model::ProcessToken>) {
    let token = model_token(&p.audit_token());
    (process_info(p), token, p.parent_audit_token().map(|t| model_token(&t)))
}

fn attempt(msg: &Message) -> Option<Attempt> {
    let plain = |act, event, paths: Vec<String>| Attempt {
        act,
        event,
        paths,
        target_process: None,
        open: false,
        folder: false,
    };
    let change = |event, f: &endpoint_sec::File<'_>| Attempt { folder: is_folder(f), ..plain(Act::Change, event, vec![file_path(f)]) };
    Some(match msg.event()? {
        Event::AuthOpen(o) => {
            let mut a = plain(Act::Write, EventKind::AuthOpen, vec![file_path(&o.file())]);
            a.open = true;
            if o.fflag() & FWRITE == 0 {
                // A read: refused only for whatever `policy::tamper::secret`
                // names (the register of decoys, the self-test's own
                // sentinel, and the broker's own store) and the logs that
                // can name a decoy, as the caller judges by
                // `policy::tamper::read_act`.
                a.act = Act::Read;
            }
            a
        }
        Event::AuthUnlink(u) => {
            let mut a = plain(Act::Delete, EventKind::AuthUnlink, vec![file_path(&u.target())]);
            a.folder = is_folder(&u.target());
            a
        }
        Event::AuthCreate(c) => {
            let path = match c.destination() {
                Some(EventCreateDestinationFile::ExistingFile { file, .. }) => file_path(&file),
                Some(EventCreateDestinationFile::NewPath { directory, filename, .. }) => join(&directory, filename),
                _ => return None,
            };
            plain(Act::Create, EventKind::AuthCreate, vec![path])
        }
        Event::AuthTruncate(t) => plain(Act::Change, EventKind::AuthTruncate, vec![file_path(&t.target())]),
        Event::AuthSetMode(s) => change(EventKind::AuthSetmode, &s.target()),
        Event::AuthSetOwner(s) => change(EventKind::AuthSetowner, &s.target()),
        Event::AuthSetFlags(s) => change(EventKind::AuthSetflags, &s.target()),
        Event::AuthSetExtAttr(s) => plain(Act::Change, EventKind::AuthSetextattr, vec![file_path(&s.target())]),
        Event::AuthDeleteExtAttr(s) => plain(Act::Change, EventKind::AuthDeleteextattr, vec![file_path(&s.target())]),
        Event::AuthSetAcl(s) => change(EventKind::AuthSetacl, &s.target()),
        Event::AuthSetAttrlist(s) => change(EventKind::AuthSetattrlist, &s.target()),
        Event::AuthCopyFile(c) => {
            // Copying one of Guard's files out reads it, which is harmless;
            // copying over one writes it.
            let to = match c.target_file() {
                Some(f) => file_path(&f),
                None => join(&c.target_dir(), c.target_name()),
            };
            plain(Act::Create, EventKind::AuthCopyfile, vec![to])
        }
        Event::AuthRename(r) => {
            let mut a = plain(Act::Move, EventKind::AuthRename, vec![file_path(&r.source()), rename_destination(&r).0]);
            a.folder = is_folder(&r.source());
            a
        }
        Event::AuthLink(l) => plain(
            Act::Move,
            EventKind::AuthLink,
            vec![file_path(&l.source()), join(&l.target_dir(), l.target_filename())],
        ),
        Event::AuthClone(c) => {
            let mut a = plain(
                Act::Move,
                EventKind::AuthClone,
                vec![file_path(&c.source()), join(&c.target_dir(), c.target_name())],
            );
            a.folder = is_folder(&c.source());
            a
        }
        Event::AuthExchangeData(x) => plain(
            Act::Move,
            EventKind::AuthExchangedata,
            vec![file_path(&x.file1()), file_path(&x.file2())],
        ),
        Event::AuthSignal(s) => {
            let target = s.target();
            let mut a = plain(Act::Signal(s.sig()), EventKind::AuthSignal, vec![record::lossy(target.executable().path())]);
            a.target_process = Some(target_of(&target));
            a
        }
        Event::AuthProcSuspendResume(s) => {
            let target = s.target()?;
            let mut a = plain(Act::Control, EventKind::AuthProcSuspendResume, vec![record::lossy(target.executable().path())]);
            a.target_process = Some(target_of(&target));
            a
        }
        Event::AuthGetTask(g) => {
            let target = g.target();
            let mut a = plain(Act::Control, EventKind::AuthGetTask, vec![record::lossy(target.executable().path())]);
            a.target_process = Some(target_of(&target));
            a
        }
        // Recorded as a task-port request, as the record format has no
        // kind of its own for the read port.
        Event::AuthGetTaskRead(g) => {
            let target = g.target();
            let mut a = plain(Act::Control, EventKind::AuthGetTask, vec![record::lossy(target.executable().path())]);
            a.target_process = Some(target_of(&target));
            a
        }
        _ => return None,
    })
}

/// A session no one is known to be in, for asking what a session would be
/// refused.
fn anyone() -> model::AgentTag {
    model::AgentTag {
        kind: model::AgentKind::ClaudeCode,
        session: String::new(),
        root_token: model::ProcessToken::default(),
        outer: None,
    }
}

/// Whether a process, as the record keeps it, runs an SSH agent: by its
/// executable's path, or by the signing identifier and platform status the
/// kernel loaded it with (`policy::ssh_agent_program`).
fn runs_ssh_agent(p: &model::ProcessInfo) -> bool {
    policy::ssh_agent_program(&p.path, p.signing_id.as_deref(), p.code.as_ref().is_some_and(|c| c.platform))
}

/// The fail-closed answer for a message the worker has not decided in
/// time, or that its queue would not take: refused if a session would be
/// refused it, whoever asked. So a signal to an SSH agent but signal 0 is
/// refused, from all but launchd, pid 1, which is never in a session
/// and stops the developer's agent's job at logout. What the store gate
/// judges is decided as the worker decides it, with lineage if it is had by
/// `until`. Also whether lineage was had, where it was needed.
pub(super) fn late_refused(ctx: &Ctx, msg: &Message, until: Instant) -> (bool, bool) {
    let Some(a) = attempt(msg) else {
        return (false, true);
    };
    let actor = msg.process();
    let exe = record::lossy(actor.executable().path());
    late_verdict(&a, &asking(&actor, &exe), &keepers(ctx), || super::lock_until(&ctx.tracker, until))
}

/// [`late_refused`]'s answer on the attempt `a` from `who`, with lineage
/// from `tracker` where the store gate needs it.
fn late_verdict<G: std::ops::Deref<Target = Tracker>>(
    a: &Attempt,
    who: &Asking<'_>,
    keepers: &tamper::StoreKeepers,
    tracker: impl FnOnce() -> Option<G>,
) -> (bool, bool) {
    let paths: Vec<&str> = a.paths.iter().map(String::as_str).collect();
    let (refused, had) = late_decision(a, who, keepers, tracker);
    if refused {
        return (true, had);
    }
    // The preferences daemon's write into a place it may write for
    // no one, which turns on no session.
    if crate::deputy::decide(who.exe, a.act, &paths, None).would == model::Verdict::Deny {
        return (true, had);
    }
    let refused = match (a.act, &a.target_process) {
        (Act::Signal(sig), Some((target, _, _))) => {
            let pid = who.token.key.pid as i32;
            late_agent_signal_refused(sig, target, pid) || late_server_signal_refused(sig, target, pid)
        }
        _ => false,
    };
    (refused, had)
}

/// On the late path: whether a signal `sig` from the process `pid` to
/// the process `target` is refused because `target` runs an SSH agent.
fn late_agent_signal_refused(sig: i32, target: &model::ProcessInfo, pid: i32) -> bool {
    pid != 1 && runs_ssh_agent(target) && policy::decide_signal_agent(sig, Some(&anyone()), false).would == model::Verdict::Deny
}

/// The decision on a signal `sig` to an SSH agent's process, whose own
/// session is `target` (None outside any), sent from the session `agent`
/// (None outside any), or from a process lineage has not recorded yet
/// (`unrecorded`), whose session cannot be told. A session may signal its
/// own root session's agent, and an unrecorded process an agent in some
/// session, as self-protection lets it signal a process in one; neither may
/// signal the developer's (`policy::decide_signal_agent`).
fn agent_signal(sig: i32, agent: Option<&model::AgentTag>, unrecorded: bool, target: Option<&model::AgentTag>) -> policy::Decision {
    match (agent, unrecorded) {
        (Some(t), _) => {
            let same = target.is_some_and(|g| super::root_session(g) == super::root_session(t));
            policy::decide_signal_agent(sig, Some(t), same)
        }
        (None, true) => match policy::decide_signal_agent(sig, Some(&anyone()), target.is_some()) {
            d if d.would == model::Verdict::Deny => policy::Decision {
                reason: "a signal to an SSH agent from a process whose session is not yet known",
                ..d
            },
            d => d,
        },
        (None, false) => policy::decide_signal_agent(sig, None, false),
    }
}

/// The server R-016 keeps that a process, as the record keeps it, runs, by its
/// executable's path or signing identifier (`policy::outside::server_program`).
fn runs_server(p: &model::ProcessInfo) -> Option<policy::outside::Server> {
    policy::outside::server_program(&p.path, p.signing_id.as_deref())
}

/// The decision on a signal `sig` to a process that runs a server R-016 keeps,
/// whose own session is `target`, from the session `agent`, or from a process
/// lineage has not recorded yet (`unrecorded`), as [`agent_signal`] decides one
/// to an SSH agent.
fn server_signal(sig: i32, agent: Option<&model::AgentTag>, unrecorded: bool, target: Option<&model::AgentTag>) -> policy::Decision {
    match (agent, unrecorded) {
        (Some(t), _) => {
            let same = target.is_some_and(|g| super::root_session(g) == super::root_session(t));
            policy::outside::decide_signal_server(sig, Some(t), same)
        }
        (None, true) => match policy::outside::decide_signal_server(sig, Some(&anyone()), target.is_some()) {
            d if d.would == model::Verdict::Deny => policy::Decision {
                reason: "a signal to a server R-016 keeps from a process whose session is not yet known",
                ..d
            },
            d => d,
        },
        (None, false) => policy::outside::decide_signal_server(sig, None, false),
    }
}

/// Whether a signal to `target` from a session is this client's to refuse: to
/// Guard's own program, or to an SSH agent or a server R-016 keeps at a path
/// this client is sent the signals of.
pub(super) fn keeps(target: &model::ProcessInfo) -> bool {
    let sent = |(literals, prefixes): (Vec<String>, Vec<String>)| literals.contains(&target.path) || prefixes.iter().any(|p| target.path.starts_with(p.as_str()));
    tamper::is_guard(&target.path) || (runs_ssh_agent(target) && sent(policy::ssh_agent_targets())) || (runs_server(target).is_some() && sent(policy::outside::server_targets()))
}

/// On the late path: whether a signal `sig` from the process `pid` to the
/// process `target` is refused because `target` runs a server R-016 keeps:
/// whoever asks but launchd, pid 1, as for an SSH agent, so that the
/// developer's own signal to one of them while `guardd` is late is refused too.
fn late_server_signal_refused(sig: i32, target: &model::ProcessInfo, pid: i32) -> bool {
    pid != 1 && runs_server(target).is_some() && policy::outside::decide_signal_server(sig, Some(&anyone()), false).would == model::Verdict::Deny
}

/// The process asking, as its message names it, with its executable's
/// device and inode.
struct Asking<'a> {
    token: model::ProcessToken,
    parent: Option<model::ProcessToken>,
    code: policy::Code<'a>,
    exe: &'a str,
    file: Option<(u64, u64)>,
}

fn asking<'a>(p: &Process<'_>, exe: &'a str) -> Asking<'a> {
    Asking {
        token: model_token(&p.audit_token()),
        parent: p.parent_audit_token().map(|t| model_token(&t)),
        code: super::code_of(p, "", ""),
        exe,
        file: Some(super::file_id(&p.executable())),
    }
}

/// Who may read and move the broker store, as `guardd` is configured, and
/// the file installed as `guard-broker` now.
fn keepers(ctx: &Ctx) -> tamper::StoreKeepers {
    keepers_of(ctx.broker_cdhash, ctx.guard_cdhash, file_at)
}

/// [`keepers`] from the two configured cdhashes, the installed
/// `guard-broker`'s file read from its path by `stat`.
fn keepers_of(broker: Option<[u8; 20]>, guard: Option<[u8; 20]>, stat: impl Fn(&Path) -> Option<(u64, u64)>) -> tamper::StoreKeepers {
    tamper::StoreKeepers { broker, guard, broker_file: stat(Path::new(tamper::BROKER_PROGRAM)) }
}

/// The device and inode of the file at `path`, if it can be read.
fn file_at(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Whether the image `token` names has no standing with the store gate:
/// lineage saw it start with a `DYLD_` variable that can load other code,
/// or has not recorded it, so cannot say how it started.
fn no_standing(tr: &Tracker, token: model::ProcessToken) -> bool {
    !tr.recorded(token.key) || tr.started_with_dyld(token.key)
}

/// R-008's decision, the store gate's included, for `who`, whom lineage
/// finds in `agent`'s session or outside any, with `no_standing` as
/// [`no_standing`] says: the worker's, and the late path's for what the
/// store gate judges.
fn decide_known(
    act: Act,
    paths: &[&str],
    agent: Option<&model::AgentTag>,
    target_in_session: bool,
    who: &Asking<'_>,
    no_standing: bool,
    keepers: &tamper::StoreKeepers,
) -> policy::Decision {
    let actor = tamper::Actor {
        code: policy::Code { dyld_env: no_standing, ..who.code },
        path: who.exe,
        file: who.file,
        euid: who.token.users.euid,
        in_session: agent.is_some(),
    };
    tamper::decide_with_store(act, paths, agent, target_in_session, &actor, keepers)
}

/// The store gate on the late path: the worker's own decision, from
/// lineage `tr`, or a refusal where lineage was not had in time.
fn late_store_refused(tr: Option<&Tracker>, act: Act, paths: &[&str], who: &Asking<'_>, keepers: &tamper::StoreKeepers) -> bool {
    let Some(tr) = tr else {
        return true;
    };
    let agent = tr.attribute(who.token, who.parent);
    decide_known(act, paths, agent.as_ref(), false, who, no_standing(tr, who.token), keepers).would == model::Verdict::Deny
}

/// R-008 on the late path, for [`late_refused`]: refused if a session would
/// be refused it, whoever asked, but what the store gate judges, which is
/// decided with lineage if `tracker` gives it in time. Also whether lineage
/// was had, where it was needed.
fn late_decision<G: std::ops::Deref<Target = Tracker>>(
    a: &Attempt,
    who: &Asking<'_>,
    keepers: &tamper::StoreKeepers,
    tracker: impl FnOnce() -> Option<G>,
) -> (bool, bool) {
    let paths: Vec<&str> = a.paths.iter().map(String::as_str).collect();
    // A read is refused here, to anyone, for whatever
    // `policy::tamper::secret` names but the broker store and its key: the
    // logs are read late, root's own `guard log` and the uninstall's copy among
    // them.
    let act = if a.act == Act::Read { tamper::read_act(&paths, false) } else { a.act };
    if tamper::store_gated(act, &paths) {
        let tracker = tracker();
        (late_store_refused(tracker.as_deref(), act, &paths, who, keepers), tracker.is_some())
    } else {
        (tamper::decide(act, &paths, Some(&anyone()), false).would == model::Verdict::Deny, true)
    }
}

/// R-008 on the worker, for [`handle`], from lineage `tr`: who asks, the
/// session of the process aimed at, if any, and the decision.
fn worker_decision(tr: &Tracker, queued: edges::View<'_>, a: &Attempt, who: &Asking<'_>, keepers: &tamper::StoreKeepers) -> (Asker, Option<model::AgentTag>, policy::Decision) {
    let asker = asker(tr, queued, who.token, who.parent, a.target_process.is_some());
    let target = a.target_process.as_ref().and_then(|(_, t, p)| tr.attribute(*t, *p));
    let paths: Vec<&str> = a.paths.iter().map(String::as_str).collect();
    let decision = match &asker {
        Asker::Known(agent) => decide_known(a.act, &paths, agent.as_ref(), target.is_some(), who, no_standing(tr, who.token), keepers),
        Asker::Unrecorded => tamper::decide_unrecorded(a.act, &paths, target.is_some()),
    };
    (asker, target, decision)
}

/// Who asks, as self-protection judges it.
#[derive(Debug, PartialEq, Eq)]
enum Asker {
    /// The session lineage finds for the actor, or its parent; none for a
    /// process outside any session.
    Known(Option<model::AgentTag>),
    /// A process lineage has not recorded yet, signalling or controlling a
    /// process, whose session cannot be told (`tamper::decide_unrecorded`).
    Unrecorded,
}

/// Who asks: the session lineage attributes the actor to, as before; or, for
/// a signal, suspend or task-port request on a process (`on_process`) from an
/// actor the tracker has not recorded, which lineage finds no session for,
/// a process whose session is not yet known. Root's and launchd's
/// management of Guard outside any session is told apart from a session's
/// by lineage alone, so those two are never taken for an unknown session:
/// launchd by its pid, 1, and root by its effective user.
///
/// A root process not recorded yet, and any other's act on a file, is a
/// session's where the forks and execs `queued` for the main worker show that
/// it came from one, and is otherwise outside: the table answers with a
/// session or not at all, so it never refuses the developer's `sudo` or the
/// installer. A process it came from that has since ended or run another
/// program is still found for a while (`Tracker::placed_recent`). One the
/// table cannot place is still judged as outside: its fork has not reached the
/// main client, or was dropped or turned away; its slot was taken by a later
/// process of the same id; the chain is longer than the anchors kept; it leads
/// back only to processes lineage never recorded, or removed longer ago, or
/// forgot for room; or the exec that starts the session is itself still queued.
fn asker(tracker: &Tracker, queued: edges::View<'_>, token: model::ProcessToken, parent: Option<model::ProcessToken>, on_process: bool) -> Asker {
    match tracker.attribute(token, parent) {
        None if !tracker.recorded(token.key) && token.key.pid != 1 => {
            if on_process && token.users.euid != 0 {
                Asker::Unrecorded
            } else {
                let now = std::time::Instant::now();
                Asker::Known(queued.comes_from(token.key, |k| tracker.placed_recent(k, now)))
            }
        }
        agent => Asker::Known(agent),
    }
}

/// [`handle`]'s decision on the attempt `a` from `who`, and the session
/// lineage puts `who` in: R-008's, the store gate's included, with the
/// lineage `tracker` gives held only for that; then H1's and R-016's on a
/// signal, and the preferences daemon's, where R-008 lets it through.
fn worker_verdict<G: std::ops::Deref<Target = Tracker>>(
    a: &Attempt,
    who: &Asking<'_>,
    keepers: &tamper::StoreKeepers,
    queued: edges::View<'_>,
    traces: policy::footholds::Setting,
    tracker: impl FnOnce() -> G,
) -> (Option<model::AgentTag>, policy::Decision) {
    let (asker, target, decision) = worker_decision(&tracker(), queued, a, who, keepers);
    let paths: Vec<&str> = a.paths.iter().map(String::as_str).collect();
    let unrecorded = asker == Asker::Unrecorded;
    let agent = match asker {
        Asker::Known(agent) => agent,
        Asker::Unrecorded => None,
    };
    // A signal to an SSH agent, unless already refused for Guard's sake; or to
    // a server R-016 keeps.
    let decision = match (a.act, &a.target_process) {
        (Act::Signal(sig), Some((p, _, _))) if decision.would != model::Verdict::Deny && runs_ssh_agent(p) => {
            agent_signal(sig, agent.as_ref(), unrecorded, target.as_ref())
        }
        (Act::Signal(sig), Some((p, _, _))) if decision.would != model::Verdict::Deny && runs_server(p).is_some() => {
            server_signal(sig, agent.as_ref(), unrecorded, target.as_ref())
        }
        _ => decision,
    };
    // The preferences daemon's change to Guard's files, a launchd job folder,
    // the account records or launchd's record, made for whoever asked it, which
    // lineage cannot name; and a session's change to launchd's record.
    let decision = match decision.would {
        model::Verdict::Deny => decision,
        _ => match crate::deputy::decide(who.exe, a.act, &paths, agent.as_ref()) {
            d if d.would == model::Verdict::Deny => d,
            _ => decision,
        },
    };
    // R-044: a record of what happened locked, or its mode or owner changed.
    let decision = match (decision.would, a.paths.first()) {
        (model::Verdict::Allow, Some(p)) if locks(a.event) => policy::traces::shape(traces, policy::traces::mac::decide_write(p, a.folder, agent.as_ref())),
        _ => decision,
    };
    (agent, decision)
}

/// The decision on one message, on self-protection's worker (`super::work`);
/// `entry` is when its handler took it.
pub(super) fn handle(ctx: &Ctx, client: RawClient, msg: &Message, entry: Instant) {
    let Some(mut a) = attempt(msg) else {
        super::allow_unexpected(ctx, client, msg);
        return;
    };
    if a.act == Act::Read {
        let paths: Vec<&str> = a.paths.iter().map(String::as_str).collect();
        a.act = tamper::read_act(&paths, lock(&ctx.canaries).register);
    }
    let reads_task = matches!(msg.event(), Some(Event::AuthGetTaskRead(_)));
    let actor = msg.process();
    let exe = record::lossy(actor.executable().path());
    let who = asking(&actor, &exe);
    let (token, parent_token) = (who.token, who.parent);
    let (agent, decision) = worker_verdict(&a, &who, &keepers(ctx), ctx.edge_view(), ctx.layers.traces, || lock(&ctx.tracker));
    // The server's name, for its block's words, where it is no multiplexer.
    let server_named = match (&a.target_process, decision.rule) {
        (Some((p, _, _)), Some(policy::outside::TERMINAL_RULE)) => runs_server(p).and_then(policy::outside::Server::named),
        _ => None,
    };
    // R-008's refusals stay refusals in every session; a told kind's R-007
    // is told (`policy::footholds`).
    let (decision, refused) = super::judged(&ctx.footholds, decision, agent.as_ref());
    let sent = decision.would.answer(ctx.mode);
    // A process let suspend guardd is muted before it may.
    let target_pid = a.target_process.as_ref().map(|(p, _, _)| p.pid);
    if quiets_asker(a.act, decision.would, agent.is_some(), target_pid, ctx.own_pid) {
        quiet(ctx, client, &actor.audit_token());
    }
    let answered = if a.open {
        reply_open(ctx, client, msg, sent)
    } else {
        reply_auth(ctx, client, msg, sent)
    };
    if !answered {
        return;
    }
    let latency_us = record::micros(entry.elapsed());
    // Only refusals, and refusals observe mode let through, are recorded:
    // the installer and launchd touch Guard's files all the time. But for a
    // launchd job put in place from outside every session, let through and
    // told to no one, which the analyser reads.
    let job = decision.rule.is_none() && agent.is_none() && crate::deputy::puts_job(a.act, a.event, &a.paths);
    let rule = decision.rule.or(job.then_some(policy::persist::RULE));
    if rule.is_none() {
        return;
    }
    if sent == Answer::Deny {
        model::stderr_line!(
            "guardd: refused {} by pid {} ({}) in session {}: {}",
            a.act.word(),
            token.key.pid,
            record::lossy(actor.executable().path()),
            agent.as_ref().map(|t| t.session.as_str()).unwrap_or("-"),
            a.paths.join(" -> ")
        );
    }
    let target = match (a.event, a.target_process) {
        // A suspend or task-port request is recorded as signal 0, as the
        // record format has it.
        (_, Some((p, _, _))) => Target::Signal {
            process: p,
            signal: match a.act {
                Act::Signal(s) => s,
                _ => 0,
            },
        },
        (EventKind::AuthOpen | EventKind::AuthUnlink | EventKind::AuthCreate | EventKind::AuthCopyfile, None)
        | (EventKind::AuthTruncate | EventKind::AuthSetmode | EventKind::AuthSetowner | EventKind::AuthSetflags, None)
        | (EventKind::AuthSetextattr | EventKind::AuthDeleteextattr | EventKind::AuthSetacl | EventKind::AuthSetattrlist, None) => {
            Target::File {
                path: a.paths.first().cloned().unwrap_or_default(),
                alias_of: None,
            }
        }
        (_, None) => Target::Move {
            source: a.paths.first().cloned().unwrap_or_default(),
            destination: a.paths.get(1).cloned().unwrap_or_default(),
            folder: a.folder,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        },
    };
    let seen = SeenTamper {
        event: a.event,
        msg_version: msg.version(),
        actor: process_info(&actor),
        target,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule,
        guard: None,
        latency_us,
    };
    let mut rec = record::build_tamper(super::stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now())), seen, outcome);
    if let Some(name) = server_named {
        rec.args = vec![name.to_owned()];
    }
    rec.wrote = job && a.open;
    // A record of what happened is told as the main client tells one.
    let tell = !job && !lists(&rec, reads_task) && (rec.rule.as_deref() != Some(policy::traces::RULE) || record_told(ctx, &rec));
    if tell {
        super::trip(ctx, &mut rec, refused);
        lock(&ctx.feed).offer(&rec, None);
    }
    super::write(ctx, rec);
}

/// Whether a refusal under R-008 is `ps` or `top` listing Guard's processes
/// among all the others: a request for the port that reads one
/// (`reads_task`), by either as Apple signed it. It is refused and recorded,
/// and not told or counted as probing, since any agent lists processes and
/// neither can be made to read what the port gives.
fn lists(rec: &model::Record, reads_task: bool) -> bool {
    reads_task
        && rec.rule.as_deref() == Some(tamper::RULE)
        && policy::reach::lists(rec.actor.code.as_ref().is_some_and(|c| c.platform), rec.actor.signing_id.as_deref())
}

/// Whether R-044's record is told: the main client's answer for the same file
/// (`super::tells_record`).
fn record_told(ctx: &Ctx, rec: &model::Record) -> bool {
    match (&rec.target, &rec.agent) {
        (Target::File { path, .. }, _) if rec.event == EventKind::AuthOpen && policy::traces::mac::reads_logins(path, rec.actor.token.users.euid) => false,
        (Target::File { path, .. }, Some(tag)) => super::tells_record(&ctx.layers, rec.would, path, &tag.session),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lineage::{Exec, Matcher, RootRule};
    use model::{AgentKind, ProcessToken, Verdict};

    /// A token with its effective user, pid and pidversion.
    fn token(euid: u32, pid: u32, version: u32) -> ProcessToken {
        ProcessToken::from_fields([501, euid, 20, euid, 20, pid, 100_000, version])
    }

    /// A tracker holding a Claude Code session whose root is pid 700, and the
    /// developer's shell, pid 650, recorded outside any session.
    fn tracker() -> Tracker {
        tracker_of(AgentKind::ClaudeCode)
    }

    /// The same, the session of `kind`.
    fn tracker_of(kind: AgentKind) -> Tracker {
        let mut tr = Tracker::new(vec![RootRule { kind, matcher: Matcher::FileName("claude".into()) }]);
        tr.on_exec(&Exec {
            token: token(501, 700, 2),
            prior_token: None,
            parent_token: None,
            path: "/usr/local/bin/claude",
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        });
        tr.on_fork(token(501, 650, 1), token(501, 1, 1));
        tr
    }

    /// A table with no fork or exec in it.
    fn nothing_queued() -> edges::View<'static> {
        static EMPTY: std::sync::LazyLock<edges::Edges> = std::sync::LazyLock::new(|| edges::Edges::small(8));
        edges::View::new(&EMPTY, 0)
    }

    /// The decision self-protection makes for `act` on `paths` from `actor`,
    /// whose parent is `parent`.
    fn judged(tr: &Tracker, actor: ProcessToken, parent: Option<ProcessToken>, act: Act, paths: &[&str], target_in_session: bool) -> Verdict {
        let on_process = matches!(act, Act::Signal(_) | Act::Control);
        match asker(tr, nothing_queued(), actor, parent, on_process) {
            Asker::Known(agent) => tamper::decide(act, paths, agent.as_ref(), target_in_session).would,
            Asker::Unrecorded => tamper::decide_unrecorded(act, paths, target_in_session).would,
        }
    }

    /// An actor lineage has not recorded yet, such as a process forked twice
    /// while the main worker lags, whose parent is now launchd, is refused a
    /// signal to, a suspend of or the task port of Guard's processes, as a
    /// session would be. Root's and launchd's own management of Guard outside a
    /// session goes on as before, and so does a recorded process outside any
    /// session; a session's process, known by itself or its parent, is refused
    /// as before.
    #[test]
    fn an_actor_not_yet_recorded_may_not_signal_or_control_guards_processes() {
        let tr = tracker();
        let launchd = token(0, 1, 1);
        let guardd = ["/Library/Application Support/Guard/bin/guardd"];
        let notifier = ["/Library/Application Support/Guard/bin/guard"];
        let app = ["/Applications/Guard.app/Contents/MacOS/Guard"];
        let unrecorded = token(501, 912, 1);
        assert!(!tr.recorded(unrecorded.key));
        assert_eq!(asker(&tr, nothing_queued(), unrecorded, Some(launchd), true), Asker::Unrecorded);
        for (act, paths) in [(Act::Signal(15), &notifier), (Act::Signal(9), &app), (Act::Control, &guardd), (Act::Control, &app)] {
            assert_eq!(judged(&tr, unrecorded, Some(launchd), act, paths, false), Verdict::Deny, "{act:?} {paths:?}");
            assert_eq!(judged(&tr, unrecorded, None, act, paths, false), Verdict::Deny, "no parent: {act:?}");
        }
        // Asking whether it runs, a hook inside a session, another process.
        assert_eq!(judged(&tr, unrecorded, Some(launchd), Act::Signal(0), &notifier, false), Verdict::Allow);
        assert_eq!(judged(&tr, unrecorded, Some(launchd), Act::Signal(15), &notifier, true), Verdict::Allow);
        assert_eq!(judged(&tr, unrecorded, Some(launchd), Act::Signal(15), &["/bin/sleep"], false), Verdict::Allow);
        // Its file acts are not this rule's to change.
        assert_eq!(asker(&tr, nothing_queued(), unrecorded, Some(launchd), false), Asker::Known(None));
        // launchd, and root, unrecorded or not, outside any session.
        for actor in [launchd, token(0, 913, 1)] {
            assert_eq!(asker(&tr, nothing_queued(), actor, Some(launchd), true), Asker::Known(None), "{actor:?}");
            assert_eq!(judged(&tr, actor, Some(launchd), Act::Signal(15), &guardd, false), Verdict::Allow, "{actor:?}");
            assert_eq!(judged(&tr, actor, Some(launchd), Act::Control, &app, false), Verdict::Allow, "{actor:?}");
        }
        // The developer's own recorded shell outside any session.
        let shell = token(501, 650, 1);
        assert!(tr.recorded(shell.key));
        assert_eq!(judged(&tr, shell, Some(launchd), Act::Signal(15), &app, false), Verdict::Allow);
        // A session's process: its root, and an unrecorded child of it.
        let root = token(501, 700, 2);
        assert_eq!(judged(&tr, root, None, Act::Signal(15), &notifier, false), Verdict::Deny);
        let child = token(501, 914, 1);
        assert!(matches!(asker(&tr, nothing_queued(), child, Some(root), true), Asker::Known(Some(_))));
        assert_eq!(judged(&tr, child, Some(root), Act::Signal(15), &notifier, false), Verdict::Deny);
    }

    /// A root process lineage has not recorded yet, its parent now launchd, is
    /// a session's where the queued forks and execs lead back to one, through
    /// any number of them: it may not suspend, control or signal `guardd`, nor
    /// write Guard's files, and is not muted. One that leads back to the
    /// developer's shell, or that the table does not hold, is let through. A
    /// remote login's is no different, though sessions may start inside it.
    #[test]
    fn a_root_process_not_yet_recorded_is_placed_by_the_queued_forks_and_execs() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Remote] {
            placed_by_the_queue(kind);
        }
    }

    fn placed_by_the_queue(kind: AgentKind) {
        use edges::Edge::{Exec, Fork};
        let tr = tracker_of(kind);
        assert_eq!(tr.placed(token(501, 700, 2).key).flatten().map(|t| t.kind), Some(kind));
        let launchd = token(0, 1, 1);
        let guardd = "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd";
        let config = "/Library/Application Support/Guard/guardd.json";
        let table = edges::Edges::small(1000);
        // Each: its shell forks, the child becomes root's program, which forks twice.
        for (seq, from, pid) in [(1, token(501, 700, 2), 920), (5, token(501, 650, 1), 930)] {
            table.publish(seq, 0, Fork { child: token(501, pid, 1).key, forker: from.key });
            table.publish(seq + 1, 0, Exec { image: token(0, pid, 2).key, prior: token(501, pid, 1).key, parent: Some(from.key) });
            table.publish(seq + 2, 0, Fork { child: token(0, pid + 1, 1).key, forker: token(0, pid, 2).key });
            table.publish(seq + 3, 0, Fork { child: token(0, pid + 2, 1).key, forker: token(0, pid + 1, 1).key });
        }
        let run = |act: Act, path: &str, actor: ProcessToken, queued| {
            let a = Attempt { act, event: EventKind::AuthSignal, paths: vec![path.to_owned()], target_process: act_on_process(act, path), open: false, folder: false };
            let who = Asking { parent: Some(launchd), ..who(actor, signed([1; 20]), "/bin/kill") };
            worker_verdict(&a, &who, &KEEPERS, queued, policy::footholds::Setting::Refused, || &tr)
        };
        let acts = [(Act::Control, guardd), (Act::Signal(9), guardd), (Act::Signal(17), guardd), (Act::Write, config), (Act::Delete, config), (Act::Move, config)];
        for (act, path) in acts {
            for actor in [token(0, 920, 2), token(0, 921, 1), token(0, 922, 1)] {
                assert!(!tr.recorded(actor.key));
                let (agent, d) = run(act, path, actor, edges::View::new(&table, 0));
                assert_eq!((d.would, agent.is_some()), (Verdict::Deny, true), "{act:?} {actor:?}");
                assert!(!quiets_asker(act, d.would, agent.is_some(), Some(812), 812));
            }
            for actor in [token(0, 930, 2), token(0, 931, 1), token(0, 932, 1), token(0, 940, 1)] {
                let (agent, d) = run(act, path, actor, edges::View::new(&table, 0));
                assert_eq!((d.would, agent), (Verdict::Allow, None), "{act:?} {actor:?} from the developer's shell, or in no entry");
            }
        }
        // Another process of the same id, and an entry the worker has finished.
        assert_eq!(asker(&tr, edges::View::new(&table, 0), token(0, 922, 7), Some(launchd), true), Asker::Known(None));
        assert_eq!(asker(&tr, edges::View::new(&table, 9), token(0, 922, 1), Some(launchd), true), Asker::Known(None));
        // An account's own process is refused as one not yet known, placed or not.
        table.publish(9, 0, Fork { child: token(501, 950, 1).key, forker: token(501, 700, 2).key });
        assert_eq!(asker(&tr, edges::View::new(&table, 0), token(501, 950, 1), Some(launchd), true), Asker::Unrecorded);
        assert!(matches!(asker(&tr, edges::View::new(&table, 0), token(501, 950, 1), Some(launchd), false), Asker::Known(Some(_))));
        assert_eq!(run(Act::Write, config, token(501, 950, 1), edges::View::new(&table, 0)).1.would, Verdict::Deny);
        // The developer's SSH agent, as for Guard's own processes.
        for (pid, want) in [(922, Verdict::Deny), (932, Verdict::Allow)] {
            assert_eq!(run(Act::Signal(15), "/usr/bin/ssh-agent", token(0, pid, 1), edges::View::new(&table, 0)).1.would, want, "{pid}");
        }
    }

    /// A process of the session's that ended, or ran another program, after
    /// the queued forks were read still places what came from it; one of the
    /// developer's leaves its descendant outside, as before.
    #[test]
    fn a_root_process_is_placed_by_one_of_the_sessions_that_has_since_ended() {
        use edges::Edge::Fork;
        for ended in [true, false] {
            let mut tr = tracker();
            let (root, shell) = (token(501, 700, 2), token(501, 650, 1));
            let table = edges::Edges::small(1000);
            for (seq, from, pid) in [(1, root, 920), (3, shell, 930)] {
                tr.on_fork(token(501, pid, 1), from);
                table.publish(seq, 0, Fork { child: token(0, pid + 1, 1).key, forker: token(501, pid, 1).key });
                table.publish(seq + 1, 0, Fork { child: token(0, pid + 2, 1).key, forker: token(0, pid + 1, 1).key });
                if ended {
                    tr.on_exit(token(501, pid, 1).key);
                } else {
                    tr.on_exec(&Exec {
                        token: token(501, pid, 2),
                        prior_token: Some(token(501, pid, 1)),
                        parent_token: Some(from),
                        path: "/bin/sleep",
                        signing_id: None,
                        team_id: None,
                        npm_lifecycle_event: None,
                        build_env: None,
                        script: None,
                        real_script: None,
                        dyld_env: false,
                        platform: false,
                        file: None,
                    });
                }
                assert!(!tr.recorded(token(501, pid, 1).key));
            }
            for on_process in [true, false] {
                let of = |pid| asker(&tr, edges::View::new(&table, 0), token(0, pid, 1), Some(token(0, 1, 1)), on_process);
                assert!(matches!(of(922), Asker::Known(Some(_))), "ended {ended}");
                assert_eq!(of(932), Asker::Known(None), "ended {ended}");
            }
        }
    }

    /// The process a signal or control is aimed at, in no session.
    fn act_on_process(act: Act, path: &str) -> Option<(model::ProcessInfo, ProcessToken, Option<ProcessToken>)> {
        matches!(act, Act::Signal(_) | Act::Control).then(|| (target(path, None, false), token(0, 812, 1), None))
    }

    /// Each slot's job, the file that names the active slot, the socket a
    /// handover is made on and each slot's program are refused to a session's
    /// process, whatever it does to them, and its signal to either slot's
    /// daemon, as to a process lineage has not recorded yet; the developer's
    /// own shell is let through.
    #[test]
    fn the_slots_files_and_daemons_are_refused_to_a_session_and_to_the_not_yet_recorded() {
        let tr = tracker();
        let launchd = token(0, 1, 1);
        let (root, shell, unrecorded) = (token(501, 700, 2), token(501, 650, 1), token(501, 912, 1));
        assert!(!tr.recorded(unrecorded.key));
        let files = [
            "/Library/LaunchDaemons/local.guard.guardd.a.plist",
            "/Library/LaunchDaemons/local.guard.guardd.b.plist",
            "/Library/Application Support/Guard/active-slot",
            "/private/var/run/guard/handover.sock",
            "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd",
            "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd",
        ];
        for file in files {
            for act in [Act::Write, Act::Create, Act::Delete, Act::Change, Act::Move] {
                assert_eq!(judged(&tr, root, None, act, &[file], false), Verdict::Deny, "{act:?} {file}");
                assert_eq!(judged(&tr, shell, Some(launchd), act, &[file], false), Verdict::Allow, "{act:?} {file} by the developer's shell");
            }
        }
        for daemon in &files[4..] {
            for act in [Act::Signal(15), Act::Signal(9), Act::Control] {
                assert_eq!(judged(&tr, root, None, act, &[daemon], false), Verdict::Deny, "{act:?} {daemon}");
                assert_eq!(judged(&tr, unrecorded, Some(launchd), act, &[daemon], false), Verdict::Deny, "{act:?} {daemon} by one not yet recorded");
                assert_eq!(judged(&tr, shell, Some(launchd), act, &[daemon], false), Verdict::Allow, "{act:?} {daemon} by the developer's shell");
            }
        }
    }

    const STORE: &str = "/Library/Application Support/Guard/broker-store.json";
    const STORE_TEMP: &str = "/Library/Application Support/Guard/.broker-store.json.4242";
    const KEY: &str = "/private/var/db/guard/broker-key";
    const KEPT_FOLDER: &str = "/private/var/db/guard-broker-kept-1797457583-50980-0123456789abcdef0123456789abcdef";
    const KEPT: &str = "/private/var/db/guard-broker-kept-1797457583-50980-0123456789abcdef0123456789abcdef/broker-key";
    const BROKER_HASH: [u8; 20] = [0xb1; 20];
    const GUARD_HASH: [u8; 20] = [0x9a; 20];
    const BROKER_FILE: (u64, u64) = (16_777_233, 4242);
    const KEEPERS: tamper::StoreKeepers = tamper::StoreKeepers { broker: Some(BROKER_HASH), guard: Some(GUARD_HASH), broker_file: Some(BROKER_FILE) };
    const GUARD: &str = "/Library/Application Support/Guard/bin/guard";

    fn signed(cdhash: [u8; 20]) -> policy::Code<'static> {
        policy::Code { cdhash, cs_flags: policy::CS_VALID, ..policy::Code::UNKNOWN }
    }

    /// `exe` asking, its file the installed `guard-broker`'s where it is
    /// named so, as a hard link to it would be by another name.
    fn who(token: ProcessToken, code: policy::Code<'static>, exe: &'static str) -> Asking<'static> {
        let file = Some(if exe == tamper::BROKER_PROGRAM { BROKER_FILE } else { (1, 2) });
        Asking { token, parent: None, code, exe, file }
    }

    /// A message of `act` on `paths`, as `attempt` reads one.
    fn message(act: Act, paths: &[&str]) -> Attempt {
        let event = match act {
            Act::Read | Act::Write => EventKind::AuthOpen,
            Act::Change => EventKind::AuthSetmode,
            Act::Delete => EventKind::AuthUnlink,
            _ => EventKind::AuthRename,
        };
        Attempt {
            act,
            event,
            paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            target_process: None,
            open: matches!(act, Act::Read | Act::Write),
            folder: false,
        }
    }

    /// The worker's decision on a file act from `who`, as `handle` makes it.
    fn worker(tr: &Tracker, act: Act, paths: &[&str], who: &Asking<'_>, keepers: &tamper::StoreKeepers) -> Verdict {
        worker_decision(tr, nothing_queued(), &message(act, paths), who, keepers).2.would
    }

    /// Whether `late_refused` refuses it, with lineage `tr` had in time.
    fn late(tr: &Tracker, act: Act, paths: &[&str], who: &Asking<'_>, keepers: &tamper::StoreKeepers) -> bool {
        let (refused, had) = late_decision(&message(act, paths), who, keepers, || Some(tr));
        assert!(had);
        refused
    }

    /// A tracker with, besides [`tracker`]'s, root's processes 660 to 663
    /// recorded outside every session, 720 recorded in the session rooted
    /// at 700, and 670 recorded as started with a `DYLD_` variable.
    fn store_tracker() -> Tracker {
        let mut tr = tracker();
        let launchd = token(0, 1, 1);
        for pid in 660..=663 {
            tr.on_fork(token(0, pid, 1), launchd);
        }
        tr.on_fork(token(0, 720, 1), token(501, 700, 2));
        tr.on_exec(&Exec {
            token: token(0, 670, 2),
            prior_token: None,
            parent_token: None,
            path: tamper::BROKER_PROGRAM,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: true,
            platform: false,
            file: None,
        });
        tr
    }

    /// The store gate decides every case the same on the worker and on the
    /// late path, once the late path has lineage: root outside every
    /// session refused any open, change or move of the store and key, and
    /// any move of a folder above them; `guard-broker` let read them outside
    /// every session, but in one, or with another cdhash, an untrustworthy
    /// signature, a `DYLD_` start or not as root, refused; `guard` let do
    /// what `guard broker` does as root outside every session, but in one,
    /// or not as root, refused; a process lineage has not recorded, whose
    /// start it cannot vouch for, refused; and with no keeper configured,
    /// everyone refused.
    #[test]
    fn the_store_gate_decides_alike_on_the_worker_and_the_late_path() {
        use Verdict::{Allow, Deny};
        let tr = store_tracker();
        let root = who(token(0, 660, 1), signed([7; 20]), "/bin/cat");
        let broker = who(token(0, 661, 1), signed(BROKER_HASH), tamper::BROKER_PROGRAM);
        let broker_in = who(token(0, 720, 1), signed(BROKER_HASH), tamper::BROKER_PROGRAM);
        let guard = who(token(0, 662, 1), signed(GUARD_HASH), GUARD);
        let guard_in = who(token(0, 720, 1), signed(GUARD_HASH), GUARD);
        let reads: &[&[&str]] = &[&[STORE], &[KEY], &[STORE_TEMP]];
        let writes: &[&[&str]] = &[&[STORE], &[KEY], &[STORE_TEMP]];
        let changes: &[&[&str]] = &[&[STORE], &[KEY], &[STORE_TEMP], &["/private/var/db/guard"]];
        let moves: &[&[&str]] = &[
            &[STORE, "/tmp/x"],
            &["/tmp/x", KEY],
            &["/private/var/db/guard", "/tmp/x"],
            &[STORE_TEMP, STORE],
            &["/Library/Application Support/Guard", "/tmp/x"],
            &["/Library", "/tmp/x"],
            &["/private/var/db", "/tmp/x"],
            &["/tmp/x", "/var"],
        ];
        type Case<'a> = (&'a str, &'a Asking<'a>, Act, &'a [&'a str], &'a tamper::StoreKeepers, Verdict);
        let mut cases: Vec<Case<'_>> = Vec::new();
        for p in reads {
            cases.push(("root", &root, Act::Read, p, &KEEPERS, Deny));
            cases.push(("guard-broker", &broker, Act::Read, p, &KEEPERS, Allow));
            cases.push(("guard-broker in a session", &broker_in, Act::Read, p, &KEEPERS, Deny));
            cases.push(("guard", &guard, Act::Read, p, &KEEPERS, Allow));
            cases.push(("guard in a session", &guard_in, Act::Read, p, &KEEPERS, Deny));
        }
        for p in writes {
            cases.push(("root", &root, Act::Write, p, &KEEPERS, Deny));
            cases.push(("guard in a session", &guard_in, Act::Write, p, &KEEPERS, Deny));
        }
        for p in changes {
            cases.push(("root", &root, Act::Change, p, &KEEPERS, Deny));
            cases.push(("guard", &guard, Act::Change, p, &KEEPERS, Allow));
            cases.push(("guard in a session", &guard_in, Act::Change, p, &KEEPERS, Deny));
        }
        for p in moves {
            cases.push(("root", &root, Act::Move, p, &KEEPERS, Deny));
            cases.push(("guard-broker in a session", &broker_in, Act::Move, p, &KEEPERS, Deny));
            cases.push(("guard in a session", &guard_in, Act::Move, p, &KEEPERS, Deny));
        }
        cases.push(("guard", &guard, Act::Move, &[STORE_TEMP, STORE], &KEEPERS, Allow));
        // What uninstall kept for root: refused to everyone, the keepers too.
        let kept: [(Act, &[&str]); 5] =
            [(Act::Read, &[KEPT]), (Act::Write, &[KEPT]), (Act::Change, &[KEPT_FOLDER]), (Act::Move, &[KEPT, "/tmp/x"]), (Act::Move, &[KEPT_FOLDER, "/tmp/x"])];
        for (act, p) in kept {
            for (why, w) in [("root", &root), ("guard-broker", &broker), ("guard", &guard), ("guard in a session", &guard_in)] {
                cases.push((why, w, act, p, &KEEPERS, Deny));
            }
        }
        let other = who(token(0, 661, 1), signed([7; 20]), tamper::BROKER_PROGRAM);
        let untrusted = who(token(0, 661, 1), policy::Code { cs_flags: policy::CS_VALID | policy::CS_GET_TASK_ALLOW, ..signed(BROKER_HASH) }, tamper::BROKER_PROGRAM);
        let dyld = who(token(0, 670, 2), signed(BROKER_HASH), tamper::BROKER_PROGRAM);
        let broker_501 = who(token(501, 661, 1), signed(BROKER_HASH), tamper::BROKER_PROGRAM);
        let guard_501 = who(token(501, 662, 1), signed(GUARD_HASH), GUARD);
        let unrecorded = who(token(0, 990, 1), signed(GUARD_HASH), GUARD);
        let none = tamper::StoreKeepers::default();
        let zero = tamper::StoreKeepers { broker: Some([0; 20]), guard: Some([0; 20]), broker_file: Some(BROKER_FILE) };
        let linked = Asking { exe: "/Users/Shared/another-name", ..who(token(0, 661, 1), signed(BROKER_HASH), tamper::BROKER_PROGRAM) };
        let other_file = Asking { file: Some((1, 2)), ..who(token(0, 661, 1), signed(BROKER_HASH), tamper::BROKER_PROGRAM) };
        cases.push(("guard-broker by another of its names", &linked, Act::Read, &[STORE], &KEEPERS, Allow));
        cases.push(("another file at guard-broker's name", &other_file, Act::Read, &[STORE], &KEEPERS, Deny));
        for (why, w) in [("another cdhash", &other), ("untrustworthy", &untrusted), ("a DYLD_ start", &dyld), ("not root", &broker_501), ("not root", &guard_501), ("unrecorded", &unrecorded)] {
            cases.push((why, w, Act::Read, &[STORE], &KEEPERS, Deny));
        }
        for k in [&none, &zero] {
            cases.push(("no keeper configured", &broker, Act::Read, &[STORE], k, Deny));
            cases.push(("no keeper configured", &guard, Act::Read, &[KEY], k, Deny));
        }
        assert!(tr.started_with_dyld(dyld.token.key) && !tr.recorded(unrecorded.token.key));
        for (why, w, act, paths, keepers, want) in cases {
            assert!(tamper::store_gated(act, paths), "{why}: {act:?} {paths:?}");
            assert_eq!(worker(&tr, act, paths, w, keepers), want, "worker, {why}: {act:?} {paths:?}");
            assert_eq!(late(&tr, act, paths, w, keepers), want == Deny, "late path, {why}: {act:?} {paths:?}");
        }
        // Unlinks are not the gate's: root outside every session still
        // removes both, and the key's folder, as uninstall does.
        for p in [STORE, KEY, "/private/var/db/guard"] {
            assert!(!tamper::store_gated(Act::Delete, &[p]));
            assert_eq!(worker(&tr, Act::Delete, &[p], &root, &KEEPERS), Allow, "{p}");
        }
    }

    /// `handle` and `late_refused` each decide a gated message through the
    /// store gate, by the functions they call: the worker with the asker's
    /// own session and standing, and the late path with lineage where it
    /// is had, asked for only when the gate judges the message.
    #[test]
    fn the_worker_and_the_late_path_each_decide_through_the_store_gate() {
        let tr = store_tracker();
        let read = message(Act::Read, &[STORE]);
        let guard = who(token(0, 662, 1), signed(GUARD_HASH), GUARD);
        let guard_in = who(token(0, 720, 1), signed(GUARD_HASH), GUARD);
        let dyld = who(token(0, 670, 2), signed(BROKER_HASH), tamper::BROKER_PROGRAM);
        let on_worker = |w: &Asking<'_>| worker_decision(&tr, nothing_queued(), &read, w, &KEEPERS).2.would;
        assert_eq!(on_worker(&guard), Verdict::Allow);
        assert_eq!(on_worker(&guard_in), Verdict::Deny, "in a session");
        assert_eq!(on_worker(&dyld), Verdict::Deny, "started with a DYLD_ variable");
        assert_eq!(late_decision(&read, &guard, &KEEPERS, || Some(&tr)), (false, true));
        assert_eq!(late_decision(&read, &guard, &KEEPERS, || None::<&Tracker>), (true, false));
        assert_eq!(late_decision(&read, &guard_in, &KEEPERS, || Some(&tr)), (true, true));
        let ungated = message(Act::Write, &["/Library/Application Support/Guard/guards.json"]);
        let unasked = || -> Option<&Tracker> { panic!("lineage asked for a message the gate does not judge") };
        assert_eq!(late_decision(&ungated, &guard, &KEEPERS, unasked), (true, true));
    }

    /// The answers `handle` and `late_refused` send, which they take
    /// whole from these two, go through the store gate: `guard` as root
    /// outside every session is let read the store, which R-008 alone
    /// refuses a session, and another root process is refused it, which
    /// R-008 alone lets through outside every session.
    #[test]
    fn the_worker_and_the_late_path_answer_through_the_store_gate() {
        let tr = store_tracker();
        let read = message(Act::Read, &[STORE]);
        let guard = who(token(0, 662, 1), signed(GUARD_HASH), GUARD);
        let guard_in = who(token(0, 720, 1), signed(GUARD_HASH), GUARD);
        let root = who(token(0, 660, 1), signed([7; 20]), "/bin/cat");
        let on_worker = |w: &Asking<'_>| worker_verdict(&read, w, &KEEPERS, nothing_queued(), policy::footholds::Setting::Refused, || &tr).1.would;
        assert_eq!(on_worker(&guard), Verdict::Allow);
        assert_eq!(on_worker(&root), Verdict::Deny);
        assert_eq!(on_worker(&guard_in), Verdict::Deny, "in a session");
        assert!(worker_verdict(&read, &guard_in, &KEEPERS, nothing_queued(), policy::footholds::Setting::Refused, || &tr).0.is_some(), "the session is the asker's");
        assert_eq!(late_verdict(&read, &guard, &KEEPERS, || Some(&tr)), (false, true));
        assert_eq!(late_verdict(&read, &root, &KEEPERS, || Some(&tr)), (true, true));
        assert_eq!(late_verdict(&read, &guard, &KEEPERS, || None::<&Tracker>), (true, false));
    }

    /// `handle` and `late_refused` need Endpoint Security, so their
    /// source is read: each sends exactly what its verdict answers, and
    /// nothing between the verdict and the reply binds another.
    #[test]
    fn handle_and_late_refused_send_what_their_verdicts_answer() {
        let src = include_str!("tamper.rs");
        let body = |head: &str| -> Vec<&'static str> {
            let start = src.find(head).unwrap_or_else(|| panic!("no {head}"));
            let end = src[start..].find("\n}\n").map_or(src.len(), |e| start + e);
            src[start..end].lines().map(str::trim).collect()
        };
        let late = body("pub(super) fn late_refused(");
        assert_eq!(late.last(), Some(&"late_verdict(&a, &asking(&actor, &exe), &keepers(ctx), || super::lock_until(&ctx.tracker, until))"), "{late:#?}");
        let handle = body("pub(super) fn handle(");
        let at = |line: &str| handle.iter().position(|l| *l == line).unwrap_or_else(|| panic!("handle no longer has {line}"));
        let verdict = at("let (agent, decision) = worker_verdict(&a, &who, &keepers(ctx), ctx.edge_view(), ctx.layers.traces, || lock(&ctx.tracker));");
        let judged = at("let (decision, refused) = super::judged(&ctx.footholds, decision, agent.as_ref());");
        let sent = at("let sent = decision.would.answer(ctx.mode);");
        assert!(verdict < judged && judged < sent);
        for (i, line) in handle.iter().enumerate().skip(verdict + 1).filter(|(i, _)| ![judged, sent].contains(i)) {
            let bound = line.strip_prefix("let ").and_then(|l| l.split_once(" = ")).map_or("", |(b, _)| b);
            let words: Vec<&str> = bound.split(|c: char| !c.is_alphanumeric() && c != '_').collect();
            assert!(!["decision", "agent", "sent"].iter().any(|w| words.contains(w)), "handle binds its verdict again at line {i}: {line}");
        }
        // A launchd job is recorded only from outside every session and where
        // no rule decided it, after the answer, and is told to no one.
        let job = at("let job = decision.rule.is_none() && agent.is_none() && crate::deputy::puts_job(a.act, a.event, &a.paths);");
        assert!(sent < job && at("let rule = decision.rule.or(job.then_some(policy::persist::RULE));") > job && at("rule,") > job);
        assert!(at("let tell = !job && !lists(&rec, reads_task) && (rec.rule.as_deref() != Some(policy::traces::RULE) || record_told(ctx, &rec));") > job);
        let replies = ["reply_open(ctx, client, msg, sent)", "reply_auth(ctx, client, msg, sent)"];
        for reply in replies {
            assert!(handle.contains(&reply), "handle no longer sends {reply}");
        }
        // From its head, its only answers are those two and the early one for a
        // message it does not judge, and nothing else returns before them.
        assert_eq!(handle[1..5], ["let Some(mut a) = attempt(msg) else {", "super::allow_unexpected(ctx, client, msg);", "return;", "};"]);
        let answered = at("let answered = if a.open {");
        for (i, line) in handle.iter().enumerate().skip(5) {
            let answers = ["reply_", "allow_unexpected(", "respond("].iter().any(|r| line.contains(r));
            assert!(!answers || replies.contains(line), "handle answers otherwise at line {i}: {line}");
            assert!(i > answered || !line.starts_with("return"), "handle returns before it answers, at line {i}: {line}");
        }
    }

    /// R-044: a session's change of the mode, owner, flags or access list of a
    /// record of what happened is refused, or told as the setting says; the
    /// developer's is not judged, and nothing else of a record's is judged here.
    #[test]
    fn a_session_may_not_lock_a_record_of_what_happened() {
        use policy::footholds::Setting;
        let tr = tracker();
        let run = |event, path: &str, folder, from: u32, setting| {
            let a = Attempt { act: Act::Change, event, paths: vec![path.to_owned()], target_process: None, open: false, folder };
            let who = who(token(501, from, if from == 700 { 2 } else { 1 }), signed([1; 20]), "/usr/bin/chflags");
            let d = worker_verdict(&a, &who, &KEEPERS, nothing_queued(), setting, || &tr).1;
            (d.would, d.rule)
        };
        let history = "/Users/dev/.zsh_history";
        let none = (Verdict::Allow, None);
        for event in [EventKind::AuthSetmode, EventKind::AuthSetowner, EventKind::AuthSetflags, EventKind::AuthSetacl, EventKind::AuthSetattrlist] {
            assert_eq!(run(event, history, false, 700, Setting::Refused), (Verdict::Deny, Some("R-044")), "{event:?}");
            assert_eq!(run(event, "/Users/dev/.zsh_sessions", true, 700, Setting::Refused), (Verdict::Deny, Some("R-044")), "{event:?}");
            assert_eq!(run(event, history, false, 700, Setting::Told), (Verdict::Log, Some("R-044")), "{event:?}");
            assert_eq!(run(event, history, false, 700, Setting::Off), none, "{event:?}");
            assert_eq!(run(event, history, false, 650, Setting::Refused), none, "the developer's own {event:?}");
        }
        for event in [EventKind::AuthTruncate, EventKind::AuthOpen, EventKind::AuthSetextattr] {
            assert_eq!(run(event, history, false, 700, Setting::Refused), none, "the main client's, or no lock: {event:?}");
        }
        let guard = "/Library/Application Support/Guard/guardd.json";
        assert_eq!(run(EventKind::AuthSetmode, guard, false, 700, Setting::Refused).1, Some("R-008"));
    }

    /// The installed `guard-broker` is known by its device and inode, as
    /// a hard link to it has them too; nothing at the name is none.
    #[test]
    fn the_installed_broker_is_known_by_its_file() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("guardd-broker-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (program, link) = (dir.join("guard-broker"), dir.join("another-name"));
        std::fs::write(&program, "a stand-in").unwrap();
        std::fs::hard_link(&program, &link).unwrap();
        let m = std::fs::metadata(&program).unwrap();
        assert_eq!(file_at(&program), Some((m.dev(), m.ino())));
        assert_eq!(file_at(&link), file_at(&program));
        assert_eq!(file_at(&dir.join("nothing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The store gate's two files are read where they come from, the
    /// installed `guard-broker`'s at its own path and the configured hashes
    /// as they are given, and `keepers`, which needs `guardd`'s context, does
    /// nothing else, so its source is read.
    #[test]
    fn the_installed_brokers_file_is_read_from_its_path() {
        let asked = std::cell::RefCell::new(Vec::new());
        let stat = |p: &Path| {
            asked.borrow_mut().push(p.to_owned());
            (p == Path::new(tamper::BROKER_PROGRAM)).then_some(BROKER_FILE)
        };
        let k = keepers_of(Some(BROKER_HASH), Some(GUARD_HASH), stat);
        assert_eq!((k.broker, k.guard, k.broker_file), (Some(BROKER_HASH), Some(GUARD_HASH), Some(BROKER_FILE)));
        assert_eq!(*asked.borrow(), [Path::new(tamper::BROKER_PROGRAM)]);
        assert_eq!(keepers_of(None, None, |_| None), tamper::StoreKeepers::default(), "nothing installed, nothing configured");
        let src = include_str!("tamper.rs");
        let start = src.find("fn keepers(ctx").expect("no keepers");
        let body: Vec<&str> = src[start..src[start..].find("\n}\n").map_or(src.len(), |e| start + e)].lines().map(str::trim).collect();
        assert_eq!(body, ["fn keepers(ctx: &Ctx) -> tamper::StoreKeepers {", "keepers_of(ctx.broker_cdhash, ctx.guard_cdhash, file_at)"]);
    }

    /// The asker is known by the device and inode Endpoint Security
    /// gives for its own executable, not a constant or another file's.
    #[test]
    fn the_asker_is_known_by_the_file_its_message_gives_for_its_executable() {
        use endpoint_sec::sys::{ShouldNotBeNull, audit_token_t, es_file_t, es_process_t};
        let known = |dev: u64, ino: u64| {
            // SAFETY: both are plain C structs, for which all zeroes is a valid value.
            let mut file: es_file_t = unsafe { std::mem::zeroed() };
            file.stat.st_dev = dev as _;
            file.stat.st_ino = ino;
            let mut raw: es_process_t = unsafe { std::mem::zeroed() };
            raw.audit_token = audit_token_t { val: [501, 0, 20, 0, 20, 661, 100_000, 1] };
            raw.executable = ShouldNotBeNull::new(&mut file);
            asking(&Process::new(&raw, 4), "/some/where").file
        };
        assert_eq!(known(BROKER_FILE.0, BROKER_FILE.1), Some(BROKER_FILE));
        assert_eq!(known(1, 2), Some((1, 2)));
    }

    /// Without lineage in time, the late path refuses even a keeper.
    #[test]
    fn the_late_store_gate_refuses_everyone_without_lineage() {
        let guard = who(token(0, 662, 1), signed(GUARD_HASH), GUARD);
        let broker = who(token(0, 661, 1), signed(BROKER_HASH), tamper::BROKER_PROGRAM);
        for w in [&guard, &broker] {
            assert!(late_store_refused(None, Act::Read, &[STORE], w, &KEEPERS));
        }
        let tr = store_tracker();
        assert!(!no_standing(&tr, token(0, 662, 1)), "recorded, with no DYLD_ start");
        assert!(no_standing(&tr, token(0, 670, 2)), "started with a DYLD_ variable");
        assert!(no_standing(&tr, token(0, 990, 1)), "never recorded");
    }

    /// The process a signal is aimed at, as the record keeps it.
    fn target(path: &str, signing_id: Option<&str>, platform: bool) -> model::ProcessInfo {
        let info = crate::record::process_info(token(501, 650, 1), path.into(), signing_id.map(str::to_owned), None);
        model::ProcessInfo { code: Some(crate::record::code_info(&[0; 20], platform, 0)), ..info }
    }

    /// A session may not end the developer's SSH agent, which would remove its
    /// socket for the session to listen in its place, nor another session's; it
    /// may signal its own root session's, and ask whether any runs (signal 0).
    /// A process not yet recorded may not signal the developer's. Outside any
    /// session nothing changes. On the late path every signal but 0 to an SSH
    /// agent is refused, but launchd's. The agent is known by its path or its
    /// platform signature.
    #[test]
    fn a_session_may_not_signal_an_ssh_agent_not_its_own() {
        let apple = target("/usr/bin/ssh-agent", Some(policy::SSH_AGENT_ID), true);
        let copy = target("/private/tmp/agent-copy", Some(policy::SSH_AGENT_ID), true);
        let brew = target("/opt/homebrew/Cellar/openssh/10.2p1/bin/ssh-agent", None, false);
        let claim = target("/private/tmp/agent-copy", Some(policy::SSH_AGENT_ID), false);
        let sleep = target("/bin/sleep", Some("com.apple.sleep"), true);
        assert!(runs_ssh_agent(&apple) && runs_ssh_agent(&copy) && runs_ssh_agent(&brew));
        assert!(!runs_ssh_agent(&claim) && !runs_ssh_agent(&sleep), "an ad hoc claim, another program");
        let tag = |session: &str| model::AgentTag {
            kind: AgentKind::ClaudeCode,
            session: session.into(),
            root_token: token(501, 700, 2),
            outer: None,
        };
        let (mine, other) = (tag("700.2"), tag("800.1"));
        let script = model::AgentTag {
            kind: AgentKind::InstallScript,
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "700.2".into(), outside: None }),
            ..tag("900.1")
        };
        let verdict = |sig, agent, unrecorded, target| {
            let d = agent_signal(sig, agent, unrecorded, target);
            (d.would, d.rule)
        };
        let refused = (Verdict::Deny, Some("R-007"));
        for sig in [libc::SIGTERM, libc::SIGKILL, libc::SIGHUP] {
            assert_eq!(verdict(sig, Some(&mine), false, None), refused, "the developer's: {sig}");
            assert_eq!(verdict(sig, Some(&mine), false, Some(&other)), refused, "another session's: {sig}");
            assert_eq!(verdict(sig, None, true, None), refused, "unrecorded: {sig}");
            assert_eq!(verdict(sig, Some(&mine), false, Some(&mine)).0, Verdict::Allow, "its own: {sig}");
            assert_eq!(verdict(sig, Some(&script), false, Some(&mine)).0, Verdict::Allow, "its root session's: {sig}");
            assert_eq!(verdict(sig, None, true, Some(&mine)).0, Verdict::Allow, "unrecorded, an agent in a session: {sig}");
            assert_eq!(verdict(sig, None, false, None).0, Verdict::Allow, "the developer: {sig}");
            assert!(late_agent_signal_refused(sig, &apple, 812) && late_agent_signal_refused(sig, &brew, 650), "late: {sig}");
            assert!(!late_agent_signal_refused(sig, &apple, 1), "launchd: {sig}");
            assert!(!late_agent_signal_refused(sig, &sleep, 812), "not an agent: {sig}");
        }
        assert_eq!(verdict(0, Some(&mine), false, None).0, Verdict::Allow, "whether it runs");
        assert!(!late_agent_signal_refused(0, &apple, 812));
        let d = agent_signal(libc::SIGTERM, None, true, None);
        assert_eq!(d.reason, "a signal to an SSH agent from a process whose session is not yet known");
    }

    /// The layers after R-008, as `handle` and `late_refused` answer
    /// through their verdicts: the preferences daemon's write into a launchd
    /// job folder, made for whoever asked it, refused on both paths by the
    /// asker's own program and for no other; and on the late path, a signal
    /// to the developer's SSH agent refused from the asker's own pid but
    /// launchd's.
    #[test]
    fn the_layers_after_r008_judge_the_askers_own_program_and_pid() {
        let tr = store_tracker();
        let job = message(Act::Write, &["/Library/LaunchDaemons/com.example.job.plist"]);
        let prefs = who(token(0, 660, 1), signed([7; 20]), crate::deputy::DEPUTIES[0]);
        let other = who(token(0, 660, 1), signed([7; 20]), "/usr/bin/defaults");
        let worker = |w: &Asking<'_>| worker_verdict(&job, w, &KEEPERS, nothing_queued(), policy::footholds::Setting::Refused, || &tr).1;
        assert_eq!((worker(&prefs).would, worker(&prefs).rule), (Verdict::Deny, Some(policy::persist::RULE)));
        assert_eq!(worker(&other).would, Verdict::Allow);
        assert_eq!(late_verdict(&job, &prefs, &KEEPERS, || Some(&tr)), (true, true));
        assert_eq!(late_verdict(&job, &other, &KEEPERS, || Some(&tr)), (false, true));
        let apple = target("/usr/bin/ssh-agent", Some(policy::SSH_AGENT_ID), true);
        let term = Attempt {
            act: Act::Signal(libc::SIGTERM),
            event: EventKind::AuthSignal,
            paths: vec!["/usr/bin/ssh-agent".into()],
            target_process: Some((apple, token(501, 680, 1), None)),
            open: false,
            folder: false,
        };
        let launchd = who(token(0, 1, 1), signed([7; 20]), "/sbin/launchd");
        let shell = who(token(501, 650, 1), signed([7; 20]), "/bin/zsh");
        assert!(!late_verdict(&term, &launchd, &KEEPERS, || Some(&tr)).0, "launchd");
        assert!(late_verdict(&term, &shell, &KEEPERS, || Some(&tr)).0, "any other process, the developer's own included");
    }

    /// A session may not end a server R-016 keeps that it did not start, the
    /// developer's `ssh` master, tmux, Neovim or Emacs, which would remove its
    /// socket for the session's own to listen in its place, nor another
    /// session's; it may end its own root session's, and ask whether one runs
    /// (signal 0); a process not yet recorded may not end the developer's; the
    /// developer is not judged. On the late path every signal but 0 to one is
    /// refused, but launchd's. Each program selected for this client is one,
    /// and its signals are judged so. The developer's own `sample` of `guardd`
    /// on macOS 27 ended it, its events waiting on a `guardd` it had
    /// suspended. A process outside every session let take `guardd`'s own
    /// task port, or suspend it, is muted on both clients first; a
    /// session's, refused, is not, nor a request aimed at another process.
    #[test]
    fn a_process_let_suspend_guardd_is_quieted_first() {
        use model::Verdict::{Allow, Deny};
        assert!(quiets_asker(Act::Control, Allow, false, Some(812), 812));
        assert!(!quiets_asker(Act::Control, Deny, true, Some(812), 812), "a session's, refused");
        assert!(!quiets_asker(Act::Control, Allow, true, Some(812), 812), "a session's never");
        assert!(!quiets_asker(Act::Control, Allow, false, Some(813), 812), "another process");
        assert!(!quiets_asker(Act::Signal(15), Allow, false, Some(812), 812), "a signal suspends nothing");
        assert!(!quiets_asker(Act::Control, Allow, false, None, 812));
        // Not yet recorded, so in no session anyone can name: refused, and in
        // observe mode let through, but not muted.
        let unrecorded = tamper::decide_unrecorded(Act::Control, &["/Library/Application Support/Guard/bin/guardd"], false);
        assert_eq!(unrecorded.would, Deny);
        assert!(!quiets_asker(Act::Control, unrecorded.would, false, Some(812), 812));
        let handle = include_str!("tamper.rs").split("pub(super) fn handle(").nth(1).unwrap();
        assert!(handle.contains("quiets_asker(a.act, decision.would, agent.is_some(), target_pid, ctx.own_pid)"));
    }

    #[test]
    fn ps_and_top_listing_guards_processes_are_refused_and_not_told() {
        let rec = |path: &str, id: &str, platform| {
            record::build_tamper(
                record::Stamp { run: "r", mode: model::Mode::Enforce, seq: 1, ts: String::new(), mach_time: None },
                SeenTamper {
                    event: EventKind::AuthGetTask,
                    msg_version: 8,
                    actor: target(path, Some(id), platform),
                    target: Target::Signal { process: target("/Library/Application Support/Guard/bin/guardd", None, false), signal: 0 },
                    parent_token: None,
                    responsible_token: None,
                },
                Outcome { agent: None, would: Verdict::Deny, sent: Answer::Deny, rule: Some(tamper::RULE), guard: None, latency_us: 1 },
            )
        };
        for (path, id) in [("/bin/ps", "com.apple.ps"), ("/usr/bin/top", "com.apple.top")] {
            assert!(lists(&rec(path, id, true), true), "{path}");
            assert!(!lists(&rec(path, id, true), false), "{path} asking for the control port or a suspend");
            assert!(!lists(&rec("/tmp/ps", id, false), true), "a program that only claims to be {path}");
        }
        assert!(!lists(&rec("/usr/bin/vmmap", "com.apple.vmmap", true), true), "a tool that reads what it is pointed at");
    }

    /// Self-protection is sent the requests for Guard's processes' task ports,
    /// the control port, which `sample` and `heap` take to suspend what they
    /// look at, and the read port, and suspends and resumes, so a session's run
    /// of either against `guardd` is refused under R-008 as a control of it.
    #[test]
    fn self_protection_is_sent_every_task_port_request_and_suspend() {
        for e in [
            es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ,
            es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME,
        ] {
            assert!(EVENTS.contains(&e), "{e:?}");
        }
        let d = tamper::decide(Act::Control, &["/Library/Application Support/Guard/bin/guardd"], Some(&model::AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "700.2".into(),
            root_token: token(501, 700, 2),
            outer: None,
        }), false);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")));
    }

    #[test]
    fn a_session_may_not_signal_a_server_r016_keeps_not_its_own() {
        use policy::outside::Server;
        let ssh = target("/usr/bin/ssh", Some("com.apple.ssh"), true);
        let tmux = target("/opt/homebrew/Cellar/tmux/3.5a/bin/tmux", Some("tmux"), false);
        let nvim = target("/opt/homebrew/Cellar/neovim/0.11.0/bin/nvim", Some("nvim"), false);
        let emacs = target("/Applications/Emacs.app/Contents/MacOS/Emacs", None, false);
        let sleep = target("/bin/sleep", Some("com.apple.sleep"), true);
        let agent = target("/usr/bin/ssh-agent", Some(policy::SSH_AGENT_ID), true);
        assert_eq!(
            (runs_server(&ssh), runs_server(&tmux), runs_server(&nvim), runs_server(&emacs)),
            (Some(Server::SshMaster), Some(Server::Multiplexer), Some(Server::Neovim), Some(Server::Emacs))
        );
        assert_eq!((runs_server(&sleep), runs_server(&agent)), (None, None));
        let tag = |session: &str| model::AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: token(501, 700, 2), outer: None };
        let (mine, other) = (tag("700.2"), tag("800.1"));
        let script = model::AgentTag {
            kind: AgentKind::InstallScript,
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "700.2".into(), outside: None }),
            ..tag("900.1")
        };
        let verdict = |sig, agent, unrecorded, target| {
            let d = server_signal(sig, agent, unrecorded, target);
            (d.would, d.rule)
        };
        let refused = (Verdict::Deny, Some("R-016"));
        for sig in [libc::SIGTERM, libc::SIGKILL, libc::SIGHUP, libc::SIGINT] {
            assert_eq!(verdict(sig, Some(&mine), false, None), refused, "the developer's: {sig}");
            assert_eq!(verdict(sig, Some(&mine), false, Some(&other)), refused, "another session's: {sig}");
            assert_eq!(verdict(sig, None, true, None), refused, "unrecorded: {sig}");
            assert_eq!(verdict(sig, Some(&mine), false, Some(&mine)).0, Verdict::Allow, "its own: {sig}");
            assert_eq!(verdict(sig, Some(&script), false, Some(&mine)).0, Verdict::Allow, "its root session's: {sig}");
            assert_eq!(verdict(sig, None, true, Some(&mine)).0, Verdict::Allow, "unrecorded, a server in a session: {sig}");
            assert_eq!(verdict(sig, None, false, None).0, Verdict::Allow, "the developer: {sig}");
            for p in [&ssh, &tmux, &nvim, &emacs] {
                assert!(late_server_signal_refused(sig, p, 812), "late: {sig} {}", p.path);
                assert!(!late_server_signal_refused(sig, p, 1), "launchd: {sig}");
            }
            assert!(!late_server_signal_refused(sig, &sleep, 812), "not a server: {sig}");
        }
        assert_eq!(verdict(0, Some(&mine), false, None).0, Verdict::Allow, "whether it runs");
        assert!(!late_server_signal_refused(0, &ssh, 812));
        let d = server_signal(libc::SIGTERM, None, true, None);
        assert_eq!(d.reason, "a signal to a server R-016 keeps from a process whose session is not yet known");
        for p in [&ssh, &tmux, &nvim, &emacs, &agent, &target("/Library/Application Support/Guard/bin/guardd", None, false)] {
            assert!(keeps(p), "{}", p.path);
        }
        // A server at a path this client is sent no signal of is not refused.
        for p in [&sleep, &target("/Users/dev/nvim-macos/bin/nvim", Some("nvim"), false), &target("/opt/homebrew/Cellar/tmux/3.5a/bin/other", None, false)] {
            assert!(!keeps(p), "{}", p.path);
        }
        let (literals, prefixes) = policy::outside::server_targets();
        for p in &literals {
            assert!(runs_server(&target(p, None, true)).is_some(), "{p}");
        }
        assert!(prefixes.iter().all(|p| p.starts_with('/') && p.len() > 1));
    }
}
