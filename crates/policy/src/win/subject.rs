//! Who a decision is for: a session, held by a profile that may be stricter than its tag's.
//!
//! A tag says which session a process is in and, through its kind and the session it is inside,
//! how far that session is trusted. A process that one process made and another named as its
//! parent is held by both, column by column, and no tag says what that comes to where each is
//! stricter than the other in some column. So a decision is not asked of a tag: it is asked of
//! a [`Subject`], the tag and the profile the process is held by, and every rule that turns on
//! how far a session is trusted reads the profile. A decider of the places and the registry that
//! takes a tag reads one that [`Subject::tag_at_least`] makes: a tag of the same session no looser
//! than the profile in any column, the least strict there is.

use model::origin::held_within;
use model::{AgentKind, AgentTag, Notified, Profile, StartsAgent};

/// Every kind of session. The match below fails to build when a kind is added, so that this
/// list is kept whole.
pub const KINDS: [AgentKind; 17] = [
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
    AgentKind::CiStep,
    AgentKind::Remote,
    AgentKind::Content,
    AgentKind::Exposed,
];

/// A kind's place in [`KINDS`], by a match that names every kind.
pub const fn kind_index(k: AgentKind) -> usize {
    match k {
        AgentKind::ClaudeCode => 0,
        AgentKind::Codex => 1,
        AgentKind::InstallScript => 2,
        AgentKind::SelfTest => 3,
        AgentKind::BuildScript => 4,
        AgentKind::GeminiCli => 5,
        AgentKind::CopilotCli => 6,
        AgentKind::OpenCode => 7,
        AgentKind::CursorAgent => 8,
        AgentKind::Aider => 9,
        AgentKind::KiroCli => 10,
        AgentKind::Cline => 11,
        AgentKind::OpenClaw => 12,
        AgentKind::CiStep => 13,
        AgentKind::Remote => 14,
        AgentKind::Content => 15,
        AgentKind::Exposed => 16,
    }
}

/// Whether `a` is no looser than `b` in any column: every refusal `b` makes it makes, every
/// allowance it has `b` has, it notifies and starts agents no more freely than `b`, and its
/// shape, whether it nests and whether roots start sessions in it, is one the columns do not
/// order and is not compared.
pub fn at_least_as_strict(a: &Profile, b: &Profile) -> bool {
    let starts = |p: &Profile| match p.may_start_agent {
        StartsAgent::No => 0,
        StartsAgent::IfAllowed => 1,
        StartsAgent::Yes => 2,
    };
    let watched = |p: &Profile| match p.notified {
        Notified::Every => 0,
        Notified::Once => 1,
        Notified::Never => 2,
    };
    (!a.exception || b.exception)
        && (!a.exception_offered || b.exception_offered)
        && (!a.pause || b.pause)
        && (a.secret_reads_refused || !b.secret_reads_refused)
        && (a.osascript_refused || !b.osascript_refused)
        && (a.mounts_refused || !b.mounts_refused)
        && (a.planting_refused || !b.planting_refused)
        && (!a.builds_in_project || b.builds_in_project)
        && (a.analysed || !b.analysed)
        && (a.counted_without_project || !b.counted_without_project)
        && (a.asking_refused || !b.asking_refused)
        && (a.root_sockets_refused || !b.root_sockets_refused)
        && starts(a) <= starts(b)
        && watched(a) <= watched(b)
}

/// How much a profile restrains, as a number to order two by: one for each refusal it makes and
/// each allowance it withholds, more for a program it may never start and for notifying every
/// block. A profile no looser in every column ([`at_least_as_strict`]) never restrains less.
pub fn restraint(p: &Profile) -> u32 {
    let may_start = match p.may_start_agent {
        StartsAgent::No => 2,
        StartsAgent::IfAllowed => 1,
        StartsAgent::Yes => 0,
    };
    let notified = match p.notified {
        Notified::Every => 2,
        Notified::Once => 1,
        Notified::Never => 0,
    };
    [!p.exception, !p.exception_offered, !p.pause, p.secret_reads_refused, p.osascript_refused, p.mounts_refused, p.planting_refused, !p.builds_in_project, p.analysed, p.counted_without_project, p.asking_refused, p.root_sockets_refused]
        .iter()
        .map(|b| u32::from(*b))
        .sum::<u32>()
        + may_start
        + notified
}

/// A process in a session, and the profile it is held by: its tag's, or the stricter of its tag's
/// and another's where it was made by one process that named another as its parent.
#[derive(Clone, Debug)]
pub struct Subject<'a> {
    pub tag: &'a AgentTag,
    pub profile: Profile,
}

impl<'a> Subject<'a> {
    /// A process held by its session's tag alone.
    pub fn of(tag: &'a AgentTag) -> Subject<'a> {
        Subject { tag, profile: tag.profile() }
    }

    /// A process held by its tag and by `also` as well: never looser than either in any column.
    pub fn held(tag: &'a AgentTag, also: Profile) -> Subject<'a> {
        Subject { tag, profile: tag.profile().stricter(also) }
    }

    /// A process held by two sessions, as a process made by one and naming a parent in the other
    /// is: the first's tag, and the two profiles put together.
    pub fn both(creator: &'a AgentTag, named: &AgentTag) -> Subject<'a> {
        Subject::held(creator, named.profile())
    }

    /// A tag of this subject's session that no column of the profile is looser than: its own if
    /// that is so, else the same session, root and outer session under the kind whose profile
    /// is no looser and restrains least (the first, where two restrain as much). For a decider that
    /// reads a tag. What such a decider reads of a tag other than its profile, as its kind, is
    /// the chosen kind's: a decider that is to read the profile and the session alone needs no
    /// such tag.
    pub fn tag_at_least(&self) -> AgentTag {
        if at_least_as_strict(&self.tag.profile(), &self.profile) {
            return self.tag.clone();
        }
        let held = |k: AgentKind| held_within(k, self.tag.outer.as_ref());
        let best = KINDS.iter().copied().filter(|&k| at_least_as_strict(&held(k), &self.profile)).min_by_key(|&k| (restraint(&held(k)), kind_index(k)));
        match best {
            Some(kind) => AgentTag { kind, ..self.tag.clone() },
            // No kind is as strict in every column: the strictest there is.
            None => AgentTag { kind: *KINDS.iter().max_by_key(|&&k| restraint(&held(k))).unwrap_or(&self.tag.kind), ..self.tag.clone() },
        }
    }
}
