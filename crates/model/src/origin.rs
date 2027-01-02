//! Origins: where a session's code came from, and how far the rules trust it.
//!
//! An origin is a class and a source. The source is the session's
//! [`AgentKind`]: which program started it, for the developer's words, the
//! log, an agent's own login (R-011) and its own processes. The class,
//! [`OriginClass`], says how far the session is trusted, as a [`Profile`]
//! the rules read instead of a check on kinds written into each rule. A new
//! class is one more row: a variant, its profile, and the kinds that start
//! it.
//!
//! | Class | Exceptions and pause | Offered one | May start an agent (R-012) | R-022, R-021, any mount (R-013) | Planting (R-013) | Nests | Notified | Analysed |
//! |---|---|---|---|---|---|---|---|---|
//! | `agent` | Yes | Yes | Yes | Not applied | Told, some refused | No | Once per file | Yes |
//! | `package` | Never | Never | Never | Refused | Refused, but its own build | Yes | Every block | Yes |
//! | `probe` | Yes | Never | Not applied | Not applied | Refused | No | Never | No |
//! | `pipeline` | Never | Never | If its workflow allows it | R-022 not applied, the rest refused | Refused, but its own build | No | Every block | Yes |
//! | `remote` | Never | Never | Yes, in a session of its own held by the stricter of both profiles | Not applied | Told, some refused | No | Once per file | Yes |
//! | `content` | Never | Never | Never | Refused | Refused | No | Every block | Yes |
//! | `exposed` | Never | Never | Never | R-022 not applied, the rest refused | Refused | No | Once per file | Yes |
//!
//! The roots for code from outside add four columns, false for every other
//! class: whether an agent's root, or the probe's, started inside a session
//! of the class starts a session of its own, as outside any session
//! (`remote` only); whether, having no project, its changes count against
//! the bulk limit wherever they fall (R-014; `remote`, `content` and
//! `exposed`); and whether its asking another application to act is refused
//! under R-018 rather than told (`remote`, `content` and `exposed`); and, on
//! Linux, whether its connection to a socket as good as root is refused
//! rather than told (`content` and `exposed`). Their sessions start only
//! while their switch is on, off by default.
//!
//! One more column, `capture_refused`, is true for every class but `agent`
//! and `probe`: on macOS their run of `screencapture` or `pbpaste` is refused
//! (R-035), where an agent's is told. Another, `volume_refused`, is true for
//! the classes of code from outside but `remote`: package, pipeline, content
//! and exposed, whose write to a removable or shared volume, outside their
//! project, is refused (R-036) where the setting says so, an agent's, the
//! probe's and a login's being told. The last, `wide_refused`, is true for
//! `package`, and for `content` and `exposed`, which take after it: the bulk
//! changes of its session started in a home folder are refused (R-014),
//! where an agent's, a CI step's and the probe's are told.
//!
//! On Linux, `module_loads_judged` is true for `package`, `remote`, `content`
//! and `exposed`, whose having the kernel load a module is told or refused
//! (R-047) as the daemon's setting says.
//!
//! Nothing here is serialised. A record names its session's kind and the
//! class follows from it, so a recorded log reads as it always has.

use crate::{AgentKind, AgentTag};

/// How far a session is trusted, by where its code came from.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum OriginClass {
    /// A coding agent, which the developer started and which decides for
    /// itself what to run.
    Agent,
    /// Code a package brought with it, run while it is installed or built:
    /// an install script or a build script.
    Package,
    /// `guard self-test`'s probe, which stands in for an untrusted session
    /// so the developer can see the boundary hold.
    Probe,
    /// A CI job's step: the pipeline author's own commands, confined only
    /// because they run package code. Proposed as a row of its own; that it
    /// is one is not decided yet.
    Pipeline,
    /// What a remote login runs: perhaps the developer's own work over SSH,
    /// perhaps someone with a stolen key or password, which Guard cannot
    /// tell apart.
    Remote,
    /// What a content handler starts that is not its own code: perhaps the
    /// developer's, perhaps what a page or a document made it run.
    Content,
    /// What a process listening beyond loopback starts: most likely a
    /// development server's compilers and watchers, perhaps what someone
    /// who reached it made it run.
    Exposed,
}

/// Whether a session may start a coding agent (R-012).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartsAgent {
    Yes,
    No,
    /// Only where its workflow allows it, as a CI step's session is told
    /// when it is opened.
    IfAllowed,
}

impl StartsAgent {
    /// Whether a session may start one, given whether its workflow allows
    /// agents; where nothing can allow them, as on macOS, `allowed` is
    /// false.
    pub const fn lets(self, allowed: bool) -> bool {
        match self {
            StartsAgent::Yes => true,
            StartsAgent::No => false,
            StartsAgent::IfAllowed => allowed,
        }
    }
}

/// How a session's blocks reach the developer as notifications.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notified {
    /// Never: the probe's refusals are the self-test working.
    Never,
    /// Once per file per session, and once for a session stopped for bulk
    /// changes.
    Once,
    /// Every block has a notification of its own.
    Every,
}

/// What the rules decide by a session's class: plain data, one row per
/// class. Each field is read where a rule, or how a block is handled, turns
/// on where the session's code came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Profile {
    /// A scoped exception the developer granted may let one of its refused
    /// reads through, never of a Tier 0 file (`policy::grant`).
    pub exception: bool,
    /// `guard allow` offers an exception for one of its blocks.
    pub exception_offered: bool,
    /// A pause may let its reads of Tier 1 files through, observed.
    pub pause: bool,
    /// Whether it may start a coding agent; if not, that exec is refused
    /// (R-012).
    pub may_start_agent: StartsAgent,
    /// Its reads, and its moves, of `.env` files, history, agent
    /// configuration and saved tokens are refused (R-022).
    pub secret_reads_refused: bool,
    /// Its runs of `osascript` are refused (R-021); otherwise R-018 tells
    /// them.
    pub osascript_refused: bool,
    /// Every mount it makes is refused (R-013), not only one over a
    /// protected or startup place, which every session is refused.
    pub mounts_refused: bool,
    /// Its writes of files that run code later are refused (R-013), where an
    /// agent's are in part let through and told.
    pub planting_refused: bool,
    /// Where planting is refused: installed code it writes inside its own
    /// project is its own build, let through, or told when its session is
    /// inside an agent's (R-013).
    pub builds_in_project: bool,
    /// Its root starts a session of its own even inside another session,
    /// which it keeps as its outer one, unless that session nests too; so it
    /// never borrows another session's exception or pause.
    pub nests: bool,
    /// How its blocks are notified.
    pub notified: Notified,
    /// `guard-analyse` summarises its sessions.
    pub analysed: bool,
    /// Inside one of its sessions, a coding agent's root, or the probe's,
    /// starts a session of its own, with this one as its outer session, held
    /// by the stricter of the two profiles ([`held_by`]).
    pub roots_start_sessions: bool,
    /// It has no project, so each of its changes counts against the bulk
    /// limit wherever it falls (R-014); for every other class, a session
    /// whose project is not known is not counted.
    pub counted_without_project: bool,
    /// Its asking another application to act (R-018), through `osascript`
    /// or an `open` that names an application or opens something that runs
    /// commands, is refused rather than told: what the application runs has
    /// launchd or the application as its parent, outside every session, and
    /// for code from outside nothing tells it apart from laundering.
    pub asking_refused: bool,
    /// On Linux, its connection to a socket as good as root, `docker`'s,
    /// `lxd`'s, `incus`'s or `libvirt`'s, is refused by Guard's BPF programs,
    /// where every other session's is told: such a session has no ordinary
    /// need of one. True for an install or build script's, a content
    /// handler's child's and a listener's child's; an agent's, a CI step's,
    /// the probe's and a remote login's stay told, unless the daemon is asked
    /// to refuse them too (`--root-sockets all`).
    pub root_sockets_refused: bool,
    /// On macOS, its run of `screencapture` or `pbpaste`, which watch the
    /// screen and the clipboard, is refused (R-035) rather than told.
    pub capture_refused: bool,
    /// On macOS, its write to a removable or shared volume, outside its
    /// project, is refused (R-036) where the developer's setting for volumes
    /// is `refused`, rather than told.
    pub volume_refused: bool,
    /// Started in a home folder or above, which is no project, its session's
    /// bulk changes are refused (R-014), as those of a session with no
    /// project are, rather than told. Asked only of a class whose sessions
    /// have a project (`counted_without_project`).
    pub wide_refused: bool,
    /// On Linux, its having the kernel load a module is judged (R-047), as the
    /// daemon's setting says: told or refused.
    pub module_loads_judged: bool,
}

/// A coding agent: trusted as far as the developer chose to trust it.
const AGENT: Profile = Profile {
    exception: true,
    exception_offered: true,
    pause: true,
    may_start_agent: StartsAgent::Yes,
    secret_reads_refused: false,
    osascript_refused: false,
    mounts_refused: false,
    planting_refused: false,
    builds_in_project: false,
    nests: false,
    notified: Notified::Once,
    analysed: true,
    roots_start_sessions: false,
    counted_without_project: false,
    asking_refused: false,
    root_sockets_refused: false,
    capture_refused: false,
    volume_refused: false,
    wide_refused: false,
    module_loads_judged: false,
};

/// A package's code: never routine to read a credential, so never covered
/// by an exception or a pause, and always notified. Nor does an install or
/// build script have an ordinary need of a socket as good as root.
const PACKAGE: Profile = Profile {
    exception: false,
    exception_offered: false,
    pause: false,
    may_start_agent: StartsAgent::No,
    secret_reads_refused: true,
    osascript_refused: true,
    mounts_refused: true,
    planting_refused: true,
    builds_in_project: true,
    nests: true,
    notified: Notified::Every,
    analysed: true,
    roots_start_sessions: false,
    counted_without_project: false,
    asking_refused: false,
    root_sockets_refused: true,
    capture_refused: true,
    volume_refused: true,
    wide_refused: true,
    module_loads_judged: true,
};

/// The probe meets the credential boundary as an agent does, so a guard
/// that matched it would apply as to an agent; but it is never offered an
/// exception, it is held to a package's line on files that run code later,
/// and its blocks are neither notified nor analysed.
const PROBE: Profile = Profile {
    exception: true,
    exception_offered: false,
    pause: true,
    may_start_agent: StartsAgent::Yes,
    secret_reads_refused: false,
    osascript_refused: false,
    mounts_refused: false,
    planting_refused: true,
    builds_in_project: false,
    nests: false,
    notified: Notified::Never,
    analysed: false,
    roots_start_sessions: false,
    counted_without_project: false,
    asking_refused: false,
    root_sockets_refused: false,
    capture_refused: false,
    volume_refused: false,
    wide_refused: false,
    module_loads_judged: false,
};

/// A CI job's step: a package's profile with these differences. It may
/// start a coding agent if its workflow allows it,
/// since a review job may run one; what scripts may read
/// (R-022) is refused to the scripts found inside it, not to the step's
/// own commands; it does not nest, so an install or build script inside
/// it starts a script session of its own, which keeps the step's as its
/// outer one and is refused what scripts are refused, an agent's start
/// among them, whatever the workflow allows; and the step's own commands
/// are not refused the sockets as good as root, nor judged for a module the
/// kernel loads (R-047), as a script inside it is, being held by a package's
/// profile.
///
/// On Linux, where only `guardd-linux` opens such sessions, the scripts'
/// sessions inside one are held to R-022 as on macOS, so the second
/// difference holds there too. The first, where the workflow allows it,
/// covers all package code the step's own processes load or run, not only the
/// pipeline author's commands: code a test runner loads, a package's
/// program run through `npx`, or code an install script wrote into the
/// project for a later command of the step; which is why it is off unless
/// the workflow turns it on. Every credential and closed folder is refused
/// to both classes alike.
const PIPELINE: Profile = Profile {
    exception: false,
    exception_offered: false,
    pause: false,
    may_start_agent: StartsAgent::IfAllowed,
    secret_reads_refused: false,
    osascript_refused: true,
    mounts_refused: true,
    planting_refused: true,
    builds_in_project: true,
    nests: false,
    notified: Notified::Every,
    analysed: true,
    roots_start_sessions: false,
    counted_without_project: false,
    asking_refused: false,
    root_sockets_refused: false,
    capture_refused: true,
    volume_refused: true,
    wide_refused: false,
    module_loads_judged: false,
};

/// A remote login's session, held as an agent's but for these differences. No
/// exception or pause covers it, and none is offered, since the developer
/// cannot be told from someone with a stolen key. It has no
/// project, so its changes count against the bulk limit wherever they fall
/// (R-014). Its asking another application to act is refused (R-018), and
/// so is its watching the screen or the clipboard (R-035), since a login has
/// no display. On Linux its having the kernel load a module is judged (R-047).
/// And
/// it may start a coding agent (R-012 is not applied), since the developer's
/// remote work may start one; the agent's session is its own, with the
/// login as its outer session, held by the stricter of the two profiles
/// ([`held_by`]), so it borrows nothing the login is not given.
const REMOTE: Profile = Profile {
    exception: false,
    exception_offered: false,
    pause: false,
    may_start_agent: StartsAgent::Yes,
    secret_reads_refused: false,
    osascript_refused: false,
    mounts_refused: false,
    planting_refused: false,
    builds_in_project: false,
    nests: false,
    notified: Notified::Once,
    analysed: true,
    roots_start_sessions: true,
    counted_without_project: true,
    asking_refused: true,
    root_sockets_refused: false,
    capture_refused: true,
    volume_refused: false,
    wide_refused: false,
    module_loads_judged: true,
};

/// What a content handler starts: held as a package's code is.
/// No exception or pause, and none
/// offered; it may not start a coding agent
/// (R-012); what scripts may read is refused to it (R-022), and so are
/// `osascript` and every other ask of another application (R-018, before
/// R-021 is reached) but an `open` of what only connects elsewhere, every mount and every write of a file that runs code
/// later (R-013); every block notifies. Unlike a package's code it has
/// no project, so it has no build of its own and every change counts
/// (R-014), and an install script inside it is a session of its own.
const CONTENT: Profile = Profile {
    exception: false,
    exception_offered: false,
    pause: false,
    may_start_agent: StartsAgent::No,
    secret_reads_refused: true,
    osascript_refused: true,
    mounts_refused: true,
    planting_refused: true,
    builds_in_project: false,
    nests: false,
    notified: Notified::Every,
    analysed: true,
    roots_start_sessions: false,
    counted_without_project: true,
    asking_refused: true,
    root_sockets_refused: true,
    capture_refused: true,
    volume_refused: true,
    wide_refused: true,
    module_loads_judged: true,
};

/// What a listener beyond loopback starts: a content handler's child's
/// profile but for what scripts may read
/// (R-022), not applied, since a development server's children read `.env`
/// files by design, and notifications once per file per session, as an
/// agent's, since its sessions are many.
const EXPOSED: Profile = Profile {
    secret_reads_refused: false,
    notified: Notified::Once,
    ..CONTENT
};

impl OriginClass {
    /// What the rules decide for a session of this class.
    pub const fn profile(self) -> Profile {
        match self {
            OriginClass::Agent => AGENT,
            OriginClass::Package => PACKAGE,
            OriginClass::Probe => PROBE,
            OriginClass::Pipeline => PIPELINE,
            OriginClass::Remote => REMOTE,
            OriginClass::Content => CONTENT,
            OriginClass::Exposed => EXPOSED,
        }
    }
}

impl AgentKind {
    /// The class of the sessions this kind starts.
    pub const fn class(self) -> OriginClass {
        match self {
            AgentKind::ClaudeCode
            | AgentKind::Codex
            | AgentKind::GeminiCli
            | AgentKind::CopilotCli
            | AgentKind::OpenCode
            | AgentKind::CursorAgent
            | AgentKind::Aider
            | AgentKind::KiroCli
            | AgentKind::Cline
            | AgentKind::OpenClaw => OriginClass::Agent,
            AgentKind::InstallScript | AgentKind::BuildScript => OriginClass::Package,
            AgentKind::SelfTest => OriginClass::Probe,
            AgentKind::CiStep => OriginClass::Pipeline,
            AgentKind::Remote => OriginClass::Remote,
            AgentKind::Content => OriginClass::Content,
            AgentKind::Exposed => OriginClass::Exposed,
        }
    }

    /// What the rules decide for its sessions: its class's profile.
    pub const fn profile(self) -> Profile {
        self.class().profile()
    }
}

impl StartsAgent {
    /// How strict it is: never, then only where allowed, then always.
    const fn rank(self) -> u8 {
        match self {
            StartsAgent::No => 0,
            StartsAgent::IfAllowed => 1,
            StartsAgent::Yes => 2,
        }
    }
}

impl Notified {
    /// How strict it is: every block, then once per file, then never.
    const fn rank(self) -> u8 {
        match self {
            Notified::Every => 0,
            Notified::Once => 1,
            Notified::Never => 2,
        }
    }
}

impl Profile {
    /// The stricter of this profile and `other`, column by column: an
    /// exception, an offer of one, a pause, a build of its own only where
    /// both have it; a refusal where either refuses; an agent started only
    /// as far as both allow; notified and analysed, and counted with no
    /// project, as the more watchful of the two. Its shape, whether it nests
    /// and whether roots start sessions inside it, stays its own.
    pub fn stricter(self, other: Profile) -> Profile {
        Profile {
            exception: self.exception && other.exception,
            exception_offered: self.exception_offered && other.exception_offered,
            pause: self.pause && other.pause,
            may_start_agent: if other.may_start_agent.rank() < self.may_start_agent.rank() { other.may_start_agent } else { self.may_start_agent },
            secret_reads_refused: self.secret_reads_refused || other.secret_reads_refused,
            osascript_refused: self.osascript_refused || other.osascript_refused,
            mounts_refused: self.mounts_refused || other.mounts_refused,
            planting_refused: self.planting_refused || other.planting_refused,
            builds_in_project: self.builds_in_project && other.builds_in_project,
            nests: self.nests,
            notified: if other.notified.rank() < self.notified.rank() { other.notified } else { self.notified },
            analysed: self.analysed || other.analysed,
            roots_start_sessions: self.roots_start_sessions,
            counted_without_project: self.counted_without_project || other.counted_without_project,
            asking_refused: self.asking_refused || other.asking_refused,
            root_sockets_refused: self.root_sockets_refused || other.root_sockets_refused,
            capture_refused: self.capture_refused || other.capture_refused,
            volume_refused: self.volume_refused || other.volume_refused,
            wide_refused: self.wide_refused || other.wide_refused,
            module_loads_judged: self.module_loads_judged || other.module_loads_judged,
        }
    }
}

/// The profile a session of `kind` is held by, started inside a session of
/// `outer`'s kind, if any. An agent's or the probe's session started inside
/// a session whose roots start sessions of their own, a remote login's, is
/// held by the stricter of its own profile and the login's:
/// it is a session of its own, as at the Mac, but borrows no exception,
/// pause or project the login is not given. A script's session inside a
/// session of code from outside, a remote login's, a content handler's
/// child's or a listener's child's, is held by the stricter of the two as
/// well: such a session can start a script's at will, by a variable or a
/// program's name, in a folder it chooses, so the script is refused another
/// application, has no build of its own in that folder, and is refused the
/// sockets as good as root where the session is. Every other session, a
/// script's inside an agent's among them, is held by its own kind's profile.
pub fn held_by(kind: AgentKind, outer: Option<AgentKind>) -> Profile {
    let own = kind.profile();
    match outer.map(AgentKind::profile) {
        Some(o) if (!own.nests && o.roots_start_sessions) || o.asking_refused => own.stricter(o),
        _ => own,
    }
}

/// The profile a session of `kind` inside `outer` is held by ([`held_by`]);
/// and, where that outer session is itself inside a session of code from
/// outside, the stricter of that one's too, so a session two deep, a
/// script's inside an agent's inside a remote login, borrows nothing the
/// login is not given. Its shape stays its own. The one reading of a session's
/// chain, for the daemons' tags and for a block the command reads alike.
pub fn held_within(kind: AgentKind, outer: Option<&crate::Outer>) -> Profile {
    let held = held_by(kind, outer.map(|o| o.kind));
    match outer.and_then(|o| o.outside) {
        Some(outside) => held.stricter(outside.profile()),
        None => held,
    }
}

impl AgentTag {
    /// The profile its session is held by ([`held_within`]): what every
    /// rule that turns on where a session's code came from reads.
    pub fn profile(&self) -> Profile {
        held_within(self.kind, self.outer.as_ref())
    }

    /// The kind of the session of code from outside this session is inside,
    /// its outer session's or one further out, if any: what a session
    /// started inside this one keeps in its [`crate::Outer::outside`].
    pub fn outside_above(&self) -> Option<AgentKind> {
        let o = self.outer.as_ref()?;
        o.outside.or_else(|| o.kind.profile().asking_refused.then_some(o.kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Outer;

    /// Every kind that existed before classes, each named once: the match
    /// fails to build when a kind is added, so the list below is kept whole,
    /// and a kind added since is named in the match alone.
    fn every_kind() -> Vec<AgentKind> {
        let all = vec![
            AgentKind::ClaudeCode,
            AgentKind::Codex,
            AgentKind::InstallScript,
            AgentKind::SelfTest,
            AgentKind::BuildScript,
            AgentKind::GeminiCli,
            AgentKind::CopilotCli,
            AgentKind::OpenCode,
            AgentKind::CursorAgent,
            AgentKind::Aider,
            AgentKind::KiroCli,
            AgentKind::Cline,
            AgentKind::OpenClaw,
        ];
        for kind in &all {
            match kind {
                AgentKind::ClaudeCode
                | AgentKind::Codex
                | AgentKind::InstallScript
                | AgentKind::SelfTest
                | AgentKind::BuildScript
                | AgentKind::GeminiCli
                | AgentKind::CopilotCli
                | AgentKind::OpenCode
                | AgentKind::CursorAgent
                | AgentKind::Aider
                | AgentKind::KiroCli
                | AgentKind::Cline
                | AgentKind::OpenClaw => {}
                // Decided by class alone, so with no check by kind to match:
                // each one's profile is pinned below.
                AgentKind::CiStep | AgentKind::Remote | AgentKind::Content | AgentKind::Exposed => {}
            }
        }
        all
    }

    /// The checks the rules made on kinds before classes, word for word.
    fn old_is_script(kind: AgentKind) -> bool {
        matches!(kind, AgentKind::InstallScript | AgentKind::BuildScript)
    }

    fn old_is_agent(kind: AgentKind) -> bool {
        !old_is_script(kind) && kind != AgentKind::SelfTest
    }

    /// For every kind, the profile answers each decision exactly as a check of
    /// the kind itself would, and the kind keeps the name
    /// it is logged under.
    #[test]
    fn every_kind_is_decided_as_a_check_of_its_kind_decides() {
        for kind in every_kind() {
            let (script, agent, probe) = (old_is_script(kind), old_is_agent(kind), kind == AgentKind::SelfTest);
            let p = kind.profile();
            // policy::grant::decide_open_guarded: `!tag.kind.is_script()`,
            // for an exception and for a pause.
            assert_eq!(p.exception, !script, "{kind:?} exception");
            assert_eq!(p.pause, !script, "{kind:?} pause");
            // guard's `grant::refusal`: a script, then the self-test.
            assert_eq!(p.exception_offered, !script && !probe, "{kind:?} offered");
            // policy::decide_exec and es.rs `exec_decision`: R-012.
            assert_eq!(p.may_start_agent, if script { StartsAgent::No } else { StartsAgent::Yes }, "{kind:?} R-012");
            // policy::reads (R-022), policy::prompt's osascript (R-021),
            // policy::mount's mounts from a script (R-013).
            assert_eq!(p.secret_reads_refused, script, "{kind:?} R-022");
            assert_eq!(p.osascript_refused, script, "{kind:?} R-021");
            assert_eq!(p.mounts_refused, script, "{kind:?} mounts");
            // R-035, added since: a script's refused, an agent's and the
            // probe's told.
            assert_eq!(p.capture_refused, script, "{kind:?} R-035");
            // policy::persist::judge and words.rs `layer_why`:
            // `is_script() || kind == SelfTest`, then `is_script()` inside it.
            assert_eq!(p.planting_refused, script || probe, "{kind:?} planting");
            assert_eq!(p.builds_in_project, script, "{kind:?} own build");
            // lineage's `matched` and `start`, and `Record::validate`.
            assert_eq!(p.nests, script, "{kind:?} nests");
            // guard's notify `Grouper::decide`: the self-test skipped, an
            // agent's grouped, a script's each posted.
            let notified = if probe {
                Notified::Never
            } else if script {
                Notified::Every
            } else {
                Notified::Once
            };
            assert_eq!(p.notified, notified, "{kind:?} notified");
            // analyse's `session_tag`: `is_agent() || is_script()`.
            assert_eq!(p.analysed, agent || script, "{kind:?} analysed");
            // The class tests that remain.
            assert_eq!((kind.is_script(), kind.is_agent()), (script, agent), "{kind:?} class");
            // The foothold columns, added since, change nothing for these.
            assert!(!p.roots_start_sessions && !p.counted_without_project && !p.asking_refused, "{kind:?} foothold columns");
            // Linux's sockets as good as root: refused to a script's
            // session, told to every other kind of these.
            assert_eq!(p.root_sockets_refused, script, "{kind:?} sockets as good as root");
        }
        let step = AgentKind::CiStep.profile();
        assert!(!step.roots_start_sessions && !step.counted_without_project && !step.asking_refused && !step.root_sockets_refused);
    }

    /// A remote login: an agent's profile but for no exception or pause,
    /// no project, and an agent's root inside it starting a session of its own.
    #[test]
    fn a_remote_login_is_an_agent_with_no_guard_no_project_and_agents_of_their_own() {
        let (remote, agent) = (AgentKind::Remote.profile(), AgentKind::ClaudeCode.profile());
        assert_eq!(AgentKind::Remote.class(), OriginClass::Remote);
        assert_eq!(
            remote,
            Profile {
                exception: false,
                exception_offered: false,
                pause: false,
                roots_start_sessions: true,
                counted_without_project: true,
                asking_refused: true,
                capture_refused: true,
                module_loads_judged: true,
                ..agent
            }
        );
        assert!(remote.may_start_agent.lets(false), "R-012 is not applied");
        assert!(!remote.root_sockets_refused, "the sockets as good as root told, as in any session");
        assert_eq!(serde_json::to_value(AgentKind::Remote).unwrap(), "remote");
    }

    /// An agent, or the probe, started inside a remote login is a session of
    /// its own whose outer session is the login, and is held by the stricter of
    /// the two profiles, column by column, so it borrows no exception, pause or
    /// project the login is not given, and the probe's blocks are not silent.
    /// Every other tag is held by its own kind's profile, a script
    /// inside an agent's among them.
    #[test]
    fn an_agent_inside_a_remote_login_is_held_by_the_stricter_of_both() {
        let remote = Outer { kind: AgentKind::Remote, session: "500.2".into(), outside: None };
        let tag = |kind, outer: Option<Outer>| AgentTag { kind, session: "600.2".into(), root_token: crate::ProcessToken::for_test(600, 2), outer };
        let agent = AgentKind::ClaudeCode.profile();
        let held = tag(AgentKind::ClaudeCode, Some(remote.clone())).profile();
        assert_eq!(
            held,
            Profile { exception: false, exception_offered: false, pause: false, counted_without_project: true, asking_refused: true, capture_refused: true, module_loads_judged: true, ..agent }
        );
        let probe = tag(AgentKind::SelfTest, Some(remote.clone())).profile();
        assert_eq!(
            probe,
            Profile {
                exception: false,
                pause: false,
                notified: Notified::Once,
                analysed: true,
                counted_without_project: true,
                asking_refused: true,
                capture_refused: true,
                module_loads_judged: true,
                ..AgentKind::SelfTest.profile()
            }
        );
        assert_eq!(tag(AgentKind::ClaudeCode, None).profile(), agent);
        let script = tag(AgentKind::InstallScript, Some(Outer { kind: AgentKind::ClaudeCode, session: "500.2".into(), outside: None }));
        assert_eq!(script.profile(), AgentKind::InstallScript.profile(), "a script is its own");
        // A script inside a session of code from outside is held by the
        // stricter of its own profile and that session's: it is refused another
        // application, so it cannot ask one on the session's behalf; it has no
        // build of its own, since the project it would build in is one the
        // session chose; and, inside a content handler's or a listener's child,
        // the sockets as good as root are refused it as they are the session.
        // Any session of code from outside can start a script's session at
        // will, by a variable or a program's name, so the script borrows
        // nothing the session is not given.
        for outside in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            for script in [AgentKind::InstallScript, AgentKind::BuildScript] {
                let in_it = tag(script, Some(Outer { kind: outside, session: "500.2".into(), outside: None })).profile();
                assert_eq!(in_it, script.profile().stricter(outside.profile()), "{script:?} inside {outside:?}");
                assert!(in_it.asking_refused && in_it.planting_refused && !in_it.builds_in_project, "{script:?} inside {outside:?}");
                // Having no project of its own, every change it makes counts
                // against the bulk limit, which on the Mac is the daemon's
                // note of its session (es.rs).
                assert!(in_it.counted_without_project, "{script:?} inside {outside:?}: R-014 counts its every change");
                assert!(in_it.root_sockets_refused, "{script:?} inside {outside:?}: the sockets as good as root");
                assert!(in_it.nests && !in_it.roots_start_sessions, "{script:?} inside {outside:?} keeps its own shape");
            }
        }
        let _ = remote;
        // Stricter is column by column and keeps its own shape.
        let strict = AgentKind::ClaudeCode.profile().stricter(AgentKind::Content.profile());
        assert_eq!((strict.nests, strict.roots_start_sessions, strict.may_start_agent), (false, false, StartsAgent::No));
        assert!(strict.secret_reads_refused && strict.planting_refused && !strict.exception && strict.notified == Notified::Every);
        assert!(strict.root_sockets_refused, "refused where either refuses");
        assert!(strict.capture_refused, "refused where either refuses");
        let held = tag(AgentKind::ClaudeCode, Some(Outer { kind: AgentKind::Remote, session: "500.2".into(), outside: None })).profile();
        assert!(!held.root_sockets_refused, "an agent inside a login: told, as in both");
        assert!(held.capture_refused, "an agent inside a login: refused, as the login is");
    }

    /// R-035: every class refuses `screencapture` and `pbpaste` but an
    /// agent and the probe, which are told, and the column is refused wherever
    /// either of two profiles refuses.
    #[test]
    fn watching_the_screen_is_refused_to_every_class_but_an_agent_and_the_probe() {
        for (class, refused) in [
            (OriginClass::Agent, false),
            (OriginClass::Probe, false),
            (OriginClass::Package, true),
            (OriginClass::Pipeline, true),
            (OriginClass::Remote, true),
            (OriginClass::Content, true),
            (OriginClass::Exposed, true),
        ] {
            assert_eq!(class.profile().capture_refused, refused, "{class:?}");
        }
        let (agent, package) = (OriginClass::Agent.profile(), OriginClass::Package.profile());
        assert!(agent.stricter(package).capture_refused && package.stricter(agent).capture_refused);
        assert!(!agent.stricter(OriginClass::Probe.profile()).capture_refused);
        // A script inside an agent's session is its own kind's: refused.
        let script = AgentTag {
            kind: AgentKind::InstallScript,
            session: "600.2".into(),
            root_token: crate::ProcessToken::for_test(600, 2),
            outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "500.2".into(), outside: None }),
        };
        assert!(script.profile().capture_refused);
    }

    /// R-014: a session started in a home folder has its bulk changes
    /// refused where a package brought its code, and told where an agent, a
    /// CI step or the probe runs; the column is refused wherever either of
    /// two profiles refuses.
    #[test]
    fn a_session_started_in_a_home_is_refused_its_bulk_changes_only_with_a_packages_code() {
        for (class, refused) in [
            (OriginClass::Agent, false),
            (OriginClass::Probe, false),
            (OriginClass::Pipeline, false),
            (OriginClass::Package, true),
            (OriginClass::Content, true),
            (OriginClass::Exposed, true),
        ] {
            assert_eq!(class.profile().wide_refused, refused, "{class:?}");
        }
        let (agent, package) = (OriginClass::Agent.profile(), OriginClass::Package.profile());
        assert!(agent.stricter(package).wide_refused && package.stricter(agent).wide_refused);
        assert!(!agent.stricter(OriginClass::Pipeline.profile()).wide_refused);
    }

    /// R-036: the classes of code from outside but a login have their write
    /// to another volume refused where the setting says so, and an agent, the
    /// probe and a login have it told; the column is refused wherever either
    /// of two profiles refuses.
    #[test]
    fn writing_to_another_volume_is_refused_to_code_from_outside_but_a_login() {
        for (class, refused) in [
            (OriginClass::Agent, false),
            (OriginClass::Probe, false),
            (OriginClass::Remote, false),
            (OriginClass::Package, true),
            (OriginClass::Pipeline, true),
            (OriginClass::Content, true),
            (OriginClass::Exposed, true),
        ] {
            assert_eq!(class.profile().volume_refused, refused, "{class:?}");
        }
        let (agent, package) = (OriginClass::Agent.profile(), OriginClass::Package.profile());
        assert!(agent.stricter(package).volume_refused && package.stricter(agent).volume_refused);
        assert!(!agent.stricter(OriginClass::Remote.profile()).volume_refused);
        // A script inside a content handler's session is its own: refused, as
        // an agent's own session inside one is.
        let inside = |kind, outside| AgentTag {
            kind,
            session: "600.2".into(),
            root_token: crate::ProcessToken::for_test(600, 2),
            outer: Some(Outer { kind: outside, session: "500.2".into(), outside: None }),
        };
        assert!(inside(AgentKind::InstallScript, AgentKind::ClaudeCode).profile().volume_refused);
        assert!(inside(AgentKind::ClaudeCode, AgentKind::Content).profile().volume_refused, "held by the stricter of both");
        assert!(!inside(AgentKind::ClaudeCode, AgentKind::Remote).profile().volume_refused);
    }

    /// The stricter hold of [`held_by`] reaches scripts inside a
    /// session of code from outside alone. Every kind inside every session
    /// that is not a remote login's, a content handler's child's or a
    /// listener's child's, and every kind with no outer session, is held by
    /// its own kind's profile, on the Mac as on Linux.
    #[test]
    fn inside_any_other_session_every_kind_is_held_by_its_own_profile_as_before() {
        let outside = [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed];
        for kind in every_kind() {
            assert_eq!(held_by(kind, None), kind.profile(), "{kind:?} alone");
            for outer in every_kind().into_iter().filter(|o| !outside.contains(o)) {
                assert_eq!(held_by(kind, Some(outer)), kind.profile(), "{kind:?} inside {outer:?}");
            }
        }
        // And the remote login's agents: the stricter of both.
        for kind in every_kind().into_iter().filter(|k| !k.profile().nests) {
            assert_eq!(held_by(kind, Some(AgentKind::Remote)), kind.profile().stricter(AgentKind::Remote.profile()), "{kind:?} inside a login");
        }
        // Two deep, a tag whose outer session has no session of code from
        // outside further out is held by its own kind's profile.
        let tag = |kind, outer: AgentKind, outside: Option<AgentKind>| AgentTag {
            kind,
            session: "600.2".into(),
            root_token: crate::ProcessToken::for_test(600, 2),
            outer: Some(Outer { kind: outer, session: "500.2".into(), outside }),
        };
        for kind in every_kind() {
            for outer in every_kind().into_iter().filter(|o| !outside.contains(o)) {
                assert_eq!(tag(kind, outer, None).profile(), kind.profile(), "{kind:?} inside {outer:?}, nothing further out");
            }
        }
    }

    /// A session two deep, inside a session that is itself inside one of code
    /// from outside, as a script inside an agent's session inside a remote
    /// login, is held by the stricter of its own profile, its outer session's
    /// and that one's, as one deep is.
    #[test]
    fn two_deep_below_code_from_outside_a_session_is_held_by_the_stricter_of_all() {
        for outside in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            for script in [AgentKind::InstallScript, AgentKind::BuildScript] {
                let deep = AgentTag {
                    kind: script,
                    session: "700.2".into(),
                    root_token: crate::ProcessToken::for_test(700, 2),
                    outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "600.2".into(), outside: Some(outside) }),
                };
                assert_eq!(deep.profile(), script.profile().stricter(outside.profile()), "{script:?} two deep below {outside:?}");
                assert!(deep.profile().asking_refused && !deep.profile().builds_in_project && deep.profile().counted_without_project, "{script:?} below {outside:?}");
            }
        }
        // The agent's session in between keeps its own place in the chain:
        // an agent inside a login knows the login as its outer session.
        let agent = AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "600.2".into(),
            root_token: crate::ProcessToken::for_test(600, 2),
            outer: Some(Outer { kind: AgentKind::Remote, session: "500.2".into(), outside: None }),
        };
        assert_eq!(agent.outside_above(), Some(AgentKind::Remote));
        assert_eq!(AgentTag { outer: None, ..agent.clone() }.outside_above(), None);
    }

    /// A content handler's child: a package's profile but for having no
    /// project, so no build of its own and every change counted, and not
    /// nesting, so a script inside it is a session of its own.
    #[test]
    fn a_content_handlers_child_is_a_package_with_no_project() {
        let (content, package) = (AgentKind::Content.profile(), AgentKind::InstallScript.profile());
        assert_eq!(AgentKind::Content.class(), OriginClass::Content);
        assert_eq!(content, Profile { builds_in_project: false, nests: false, counted_without_project: true, asking_refused: true, root_sockets_refused: true, ..package });
        assert!(!content.may_start_agent.lets(true), "R-012 refused");
        assert_eq!(serde_json::to_value(AgentKind::Content).unwrap(), "content");
    }

    /// A listener's child: a content handler's child's profile but for
    /// R-022, not applied, and one notification per file per session.
    #[test]
    fn a_listeners_child_is_a_content_child_that_reads_env_files_and_notifies_once() {
        let (exposed, content) = (AgentKind::Exposed.profile(), AgentKind::Content.profile());
        assert_eq!(AgentKind::Exposed.class(), OriginClass::Exposed);
        assert_eq!(exposed, Profile { secret_reads_refused: false, notified: Notified::Once, ..content });
        assert!(exposed.osascript_refused && !exposed.may_start_agent.lets(true), "R-021 and R-012 refused");
        // On Linux, the sockets as good as root refused, where every other
        // session but a content handler's child is told.
        assert!(exposed.root_sockets_refused && content.root_sockets_refused);
        assert_eq!(serde_json::to_value(AgentKind::Exposed).unwrap(), "exposed");
    }

    /// On Linux, the sockets as good as root are refused to an install or
    /// build script's session, a content handler's child's and a listener's
    /// child's, and told to every other class: the table over all seven. The
    /// match fails to build when a class is added.
    #[test]
    fn the_sockets_as_good_as_root_are_refused_to_three_classes_of_seven() {
        let table = [
            (OriginClass::Agent, false),
            (OriginClass::Package, true),
            (OriginClass::Probe, false),
            (OriginClass::Pipeline, false),
            (OriginClass::Remote, false),
            (OriginClass::Content, true),
            (OriginClass::Exposed, true),
        ];
        for (class, refused) in table {
            match class {
                OriginClass::Agent | OriginClass::Package | OriginClass::Probe | OriginClass::Pipeline | OriginClass::Remote | OriginClass::Content | OriginClass::Exposed => {}
            }
            assert_eq!(class.profile().root_sockets_refused, refused, "{class:?}");
        }
        assert_eq!(table.iter().filter(|(_, r)| *r).count(), 3);
        // Each kind has its class's column, so an install script is refused
        // and a coding agent is not.
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::Content, AgentKind::Exposed] {
            assert!(kind.profile().root_sockets_refused, "{kind:?}");
        }
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CopilotCli, AgentKind::OpenCode, AgentKind::CursorAgent, AgentKind::Aider, AgentKind::KiroCli, AgentKind::Cline, AgentKind::OpenClaw, AgentKind::SelfTest, AgentKind::CiStep, AgentKind::Remote] {
            assert!(!kind.profile().root_sockets_refused, "{kind:?}");
        }
    }

    /// On Linux, having the kernel load a module is judged (R-047) for the
    /// four classes of code from outside, and for no agent, step or probe; an
    /// agent's session inside a login's is judged as the login is.
    #[test]
    fn a_module_load_is_judged_for_code_from_outside_and_for_no_agent() {
        for (class, judged) in [
            (OriginClass::Agent, false),
            (OriginClass::Package, true),
            (OriginClass::Probe, false),
            (OriginClass::Pipeline, false),
            (OriginClass::Remote, true),
            (OriginClass::Content, true),
            (OriginClass::Exposed, true),
        ] {
            assert_eq!(class.profile().module_loads_judged, judged, "{class:?}");
        }
        assert!(held_by(AgentKind::ClaudeCode, Some(AgentKind::Remote)).module_loads_judged, "an agent inside a login");
        assert!(held_by(AgentKind::InstallScript, Some(AgentKind::ClaudeCode)).module_loads_judged, "a script inside an agent's");
        assert!(!held_by(AgentKind::ClaudeCode, Some(AgentKind::CiStep)).module_loads_judged);
    }

    /// A script's session inside an agent's, a CI step's, the probe's or a
    /// login's is refused the sockets as good as root, held by its own
    /// kind's profile or the stricter of both, while the agent, the step, the
    /// probe and the login are not. Held beside no session, a script is
    /// refused too.
    #[test]
    fn a_script_is_refused_the_sockets_as_good_as_root_inside_any_session_and_its_outer_one_is_not() {
        for script in [AgentKind::InstallScript, AgentKind::BuildScript] {
            assert!(held_by(script, None).root_sockets_refused, "{script:?} alone");
            for outer in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::SelfTest, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
                assert!(held_by(script, Some(outer)).root_sockets_refused, "{script:?} inside {outer:?}");
            }
        }
        for agent in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::OpenCode] {
            assert!(!held_by(agent, None).root_sockets_refused, "{agent:?} alone");
            assert!(!held_by(agent, Some(AgentKind::Remote)).root_sockets_refused, "{agent:?} inside a login");
            assert!(!held_by(agent, Some(AgentKind::CiStep)).root_sockets_refused, "{agent:?} inside a step");
        }
        let tag = |kind, outer: Option<Outer>| AgentTag { kind, session: "600.2".into(), root_token: crate::ProcessToken::for_test(600, 2), outer };
        let agent = Outer { kind: AgentKind::ClaudeCode, session: "500.2".into(), outside: None };
        assert!(tag(AgentKind::InstallScript, Some(agent.clone())).profile().root_sockets_refused);
        assert!(!tag(AgentKind::ClaudeCode, None).profile().root_sockets_refused);
        // Two deep, a script inside an agent inside a login.
        let deep = Outer { outside: Some(AgentKind::Remote), ..agent };
        assert!(tag(AgentKind::BuildScript, Some(deep.clone())).profile().root_sockets_refused);
        assert!(!tag(AgentKind::ClaudeCode, Some(deep)).profile().root_sockets_refused, "an agent inside an agent inside a login stays told");
    }

    /// A CI job's step: a package's profile but for starting an agent,
    /// which its workflow may allow, R-022 and
    /// nesting, so a script inside it is a session of its own.
    #[test]
    fn a_ci_step_is_a_package_but_may_start_an_agent_if_allowed_reads_freely_and_does_not_nest() {
        let (step, package) = (AgentKind::CiStep.profile(), AgentKind::InstallScript.profile());
        assert_eq!(AgentKind::CiStep.class(), OriginClass::Pipeline);
        assert_eq!(step, Profile { may_start_agent: StartsAgent::IfAllowed, secret_reads_refused: false, nests: false, root_sockets_refused: false, wide_refused: false, module_loads_judged: false, ..package });
        assert!(!step.may_start_agent.lets(false) && step.may_start_agent.lets(true));
        assert!(!package.may_start_agent.lets(true));
        assert_eq!(serde_json::to_value(AgentKind::CiStep).unwrap(), "ci_step");
    }

    /// The class and its profile add nothing to a record: each kind is
    /// written, and read back, under the name it always had.
    #[test]
    fn every_kind_keeps_its_logged_name() {
        let names = [
            "claude_code",
            "codex",
            "install_script",
            "self_test",
            "build_script",
            "gemini_cli",
            "copilot_cli",
            "opencode",
            "cursor_agent",
            "aider",
            "kiro_cli",
            "cline",
            "openclaw",
        ];
        for (kind, name) in every_kind().into_iter().zip(names) {
            assert_eq!(serde_json::to_value(kind).unwrap(), name);
            assert_eq!(serde_json::from_value::<AgentKind>(name.into()).unwrap(), kind);
        }
    }
}
