//! The credential broker's policy (R-031), as pure functions: who may ask
//! for a short-lived credential and what they get by default; a grant the
//! developer made, for whom, and for how long; and how a request's own
//! scope is narrowed to a grant's and to what was actually moved in.
//! Nothing here reads a real secret, calls a provider or touches a file:
//! a later part of the broker holds the long lived secret and does the
//! actual issuing, built on top of what this module decides.
//!
//! Nothing outranks the developer, and nothing a grant hands out can
//! exceed what the developer actually moved in: if nothing was ever moved
//! in for a provider at all, every asker, the developer included, is
//! refused. Where something was moved in, only two askers ever get
//! anything. The developer, from their own terminal and outside any
//! session, gets back exactly that scope, never whatever it happens to
//! ask for, and never narrowed; a request naming a different provider
//! from what was moved in is refused, not blindly allowed. A session
//! whose own profile may hold a scoped exception (the same test this
//! project's own file and host exceptions already use, so an agent
//! nested inside a remote login, or any other session held stricter
//! through nesting, is held to that too) gets nothing without a live
//! grant named for it, and then only the overlap of what the grant
//! allows, what it asked for, and what was actually moved in: a grant
//! conceptually comes from the developer's own authority, so it can
//! never hand out more than the developer themselves could have. Every
//! other session, an install or build script's, a CI step's, a content
//! handler's or a listener's child's, a remote login's, and a session
//! this module could not identify at all, is refused outright: a grant
//! is never even looked at, and a gap in telling who asks narrows toward
//! refusal, never toward the developer's own trust.
//!
//! A grant names one grantee (one session, or one tool: `Grant::new` refuses to
//! make the latter kind until a helper's own code identity actually reaches
//! this layer, so a grant that could never be honoured is never silently
//! sitting there) and carries one provider's own tag and that provider's
//! own shape of scope: an AWS role and an opaque session policy
//! document, a GitHub installation's repositories and permissions, or a
//! list of SSH principals. The three shapes share no schema, since the
//! providers themselves do not agree on one. Narrowing one scope to
//! another ([`narrow`]) is a structural overlap: set intersection for
//! GitHub and SSH; for AWS, the role must match exactly, and if both
//! sides carry their own session policy document, they must be the same
//! document byte for byte, since AWS intersects the role's own
//! permissions with whatever document is actually sent to it, not with
//! "the other side's document specifically", so one side's document
//! silently standing in for the other's would let the other's own
//! narrowing never reach AWS at all. Where one side names no document of
//! its own, the other's is passed through unexamined: a session policy
//! can only ever narrow a role's own permissions, never widen them, so
//! there is nothing for it to escape. An empty overlap, a different
//! provider, a different AWS role, or a different AWS session policy
//! document, is refused outright rather than guessed at.

use std::time::{Duration, SystemTime};

use model::{AgentKind, AgentTag, Outer, Verdict};
use serde::{Deserialize, Serialize};

use crate::grant::Grantee;
use crate::{Credential, Protected, Tier};

/// The rule every broker decision, allowed or refused, is recorded under.
pub const RULE: &str = "R-031";

/// What a block of a session's request the broker refused names. Tier 1:
/// a grant the developer makes can let a session have the credential.
pub const BROKER: Protected = Protected {
    rule: RULE,
    what: "Guard's credential broker",
    credential: Credential::Broker,
    tier: Tier::One,
};

/// The longest a grant lasts from when it was made, whatever lifetime is
/// asked for it: eight hours, the same ceiling already used for a file's
/// own scoped exception (`crate::grant`'s `MAX_ALLOW`, kept by the
/// command line that writes one) and for a host's network exception
/// (`crate::net::MAX_EXCEPTION_SECS`). Mirrored here rather than shared,
/// since this crate is a dependency of the command line, not the other
/// way round.
pub const MAX_GRANT_SECS: u64 = 8 * 3600;

/// Which provider a grant or a request's scope belongs to. [`narrow`]
/// only ever weighs two scopes of the same provider against each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Provider {
    Aws,
    GitHub,
    Ssh,
}

/// An AWS role, named exactly as given (an identifier such as an ARN,
/// left as the caller's own string since this module never parses or
/// signs one), and the opaque session policy document to narrow it with,
/// if any. Its content is never read here: kept exactly as handed in and
/// handed on unexamined. Shape is not validated here either (an empty
/// role, an empty document): that is left to the steps that actually
/// reach a provider, which know what shape it must have.
/// Serialised so that `broker-wire`'s own socket can carry a scope on the wire
/// exactly as this module defines it, rather than a parallel shape;
/// `deny_unknown_fields` protects that same boundary, matching
/// `control::agent`'s own wire types.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsScope {
    pub role: String,
    pub session_policy: Option<String>,
}

/// A GitHub App installation's own repositories and permissions. Shape
/// (an empty list, a duplicate entry) is not validated here; left to the
/// steps that actually reach GitHub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubScope {
    pub repositories: Vec<String>,
    pub permissions: Vec<String>,
}

/// The SSH principals a certificate may be signed for. Shape is not
/// validated here either, for the same reason as [`GitHubScope`]'s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshScope {
    pub principals: Vec<String>,
}

/// A grant's, a request's or the move-in record's own scope: one
/// provider's tag and that provider's own shape, never a shape shared
/// across providers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum Scope {
    Aws(AwsScope),
    #[serde(rename = "github")]
    GitHub(GitHubScope),
    Ssh(SshScope),
}

impl Scope {
    /// Which provider this scope belongs to.
    pub fn provider(&self) -> Provider {
        match self {
            Scope::Aws(_) => Provider::Aws,
            Scope::GitHub(_) => Provider::GitHub,
            Scope::Ssh(_) => Provider::Ssh,
        }
    }
}

/// A grant the developer made: one grantee, one provider's scope,
/// standing for at most [`MAX_GRANT_SECS`] from when it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    scope: Scope,
    grantee: Grantee,
    made: SystemTime,
    expires: SystemTime,
    made_by: String,
}

impl Grant {
    /// A new grant for `scope`, naming `grantee` (who may use it), made at
    /// `made` by `made_by` (the developer's own account, since nothing but
    /// the developer, from outside any session, can make one), lasting
    /// `lifetime` from `made`, capped at [`MAX_GRANT_SECS`] whatever is
    /// asked: a grant can never be made to outlast that ceiling, not
    /// merely refused for asking. `move_in` is the developer's own
    /// move-in scope for `scope`'s provider, if there is one, checked
    /// only to refuse a grant that could never do anything useful, never
    /// to narrow this grant's own scope: narrowing against it happens
    /// again, every time, in [`decide`], since it can change after a
    /// grant is made and this check must not go stale.
    ///
    /// Refuses, rather than panics, where `made` plus the capped lifetime
    /// cannot be represented as a time at all. Refuses a tool-scoped
    /// `grantee` outright: no code identity reaches this policy layer yet
    /// to ever confirm one (`guardd`'s own job, not built), so a grant that
    /// named one could never be honoured, and making it anyway would only sit
    /// there looking valid while doing nothing; a session-scoped grantee is the
    /// only kind that can be made good on. Refuses, for the same reason, an AWS
    /// grant whose own session policy document can never agree with what was
    /// moved in: both naming one, and naming different ones, means every
    /// request against this grant would be refused forever, the developer's own
    /// eventual retry included, so it is refused at the moment it would be made
    /// rather than left looking usable.
    pub fn new(scope: Scope, made: SystemTime, lifetime: Duration, made_by: impl Into<String>, grantee: Grantee, move_in: Option<&Scope>) -> Result<Grant, &'static str> {
        if matches!(grantee, Grantee::Tool(_)) {
            return Err("a tool-scoped grant cannot be made yet: no code identity reaches this policy layer to ever confirm one");
        }
        if let (Scope::Aws(g), Some(Scope::Aws(m))) = (&scope, move_in)
            && let (Some(gp), Some(mp)) = (&g.session_policy, &m.session_policy)
            && gp != mp
        {
            return Err("a grant whose own AWS session policy document can never agree with what was moved in cannot be made: every request against it would be refused for that reason alone, the developer's own eventual retry included");
        }
        let capped = lifetime.min(Duration::from_secs(MAX_GRANT_SECS));
        let expires = made.checked_add(capped).ok_or("a grant's own expiry cannot be represented")?;
        Ok(Grant {
            scope,
            grantee,
            made,
            expires,
            made_by: made_by.into(),
        })
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn grantee(&self) -> &Grantee {
        &self.grantee
    }

    pub fn made(&self) -> SystemTime {
        self.made
    }

    pub fn expires(&self) -> SystemTime {
        self.expires
    }

    pub fn made_by(&self) -> &str {
        &self.made_by
    }

    /// Whether this grant currently stands: at or after it was made,
    /// strictly before its own expiry. Before `made`, or at or past
    /// `expires`, [`decide`] treats a request exactly as if no grant
    /// existed at all, never as a weaker one that still allows something.
    fn active(&self, now: SystemTime) -> bool {
        self.made <= now && now < self.expires
    }

    /// Whether `tag` is who this grant was made for: the session it
    /// names, exactly. (`Grant::new` already refuses ever making a
    /// tool-scoped grant, so `self.grantee` is always a session here; the
    /// match stays total in case that changes, and still refuses rather
    /// than guess a match it cannot confirm.)
    fn covers(&self, tag: &AgentTag) -> bool {
        match &self.grantee {
            Grantee::Session(session) => &tag.session == session,
            Grantee::Tool(_) => false,
        }
    }

    /// Why this grant does not stand for `tag` right now, for when
    /// [`active`](Self::active) or [`covers`](Self::covers) says it does
    /// not, checked in this order: made for a different session, not yet
    /// begun, or already past its own expiry. The grantee is checked
    /// first so that a session handed a reference to a grant that was
    /// never its own (which should never happen, but this module is the
    /// last line of defence) learns nothing of that grant's own timing
    /// before being refused for not being its own at all.
    fn refusal(&self, tag: &AgentTag, now: SystemTime) -> &'static str {
        if !self.covers(tag) {
            WRONG_GRANTEE_REASON
        } else if now < self.made {
            NOT_YET_REASON
        } else {
            debug_assert!(now >= self.expires);
            EXPIRED_REASON
        }
    }
}

/// Who is asking the broker for a credential, as far as this module can
/// tell. `Unknown` is a request whose session could not be identified at
/// all: [`decide`] refuses it outright, exactly as it refuses a session
/// whose own profile holds no scoped exception, never folding it into the
/// ordinary "nothing without a grant, something with one" case, and never
/// treating it as [`Asker::Developer`]'s.
#[derive(Clone, Copy, Debug)]
pub enum Asker<'a> {
    /// The developer, at their own terminal, outside any session.
    Developer,
    /// A session whose kind is known.
    Session(&'a AgentTag),
    /// A session whose kind could not be identified.
    Unknown,
}

/// Who asked, kept as an owned value for a record: [`Asker`] only borrows
/// a session's tag for the moment of the decision. `outer` keeps a
/// nested session's own chain (a script's or an agent's held inside
/// another session of code from outside), so a future record of a
/// refused nested session still shows that it was nested, not a plain,
/// un-nested one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskerRecord {
    Developer,
    Session { kind: AgentKind, session: String, outer: Option<Outer> },
    Unknown,
}

impl From<Asker<'_>> for AskerRecord {
    fn from(asker: Asker<'_>) -> AskerRecord {
        match asker {
            Asker::Developer => AskerRecord::Developer,
            Asker::Session(tag) => AskerRecord::Session {
                kind: tag.kind,
                session: tag.session.clone(),
                outer: tag.outer.clone(),
            },
            Asker::Unknown => AskerRecord::Unknown,
        }
    }
}

/// What this module decided about one request: everything a future
/// decision-log record needs, with no secret in any of it. `given` is
/// `Some` exactly when `would` is [`Verdict::Allow`]. `expires` is the
/// grant's own expiry behind a session's allow; `None` for the
/// developer's own long-lived access (which this layer models with no
/// expiry of its own) and for any refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    pub would: Verdict,
    pub rule: &'static str,
    pub reason: &'static str,
    pub asked_by: AskerRecord,
    pub provider: Provider,
    pub asked: Scope,
    pub given: Option<Scope>,
    pub expires: Option<SystemTime>,
}

const DEVELOPER_REASON: &str = "the developer, outside any session: the scope set when the credential was moved in";
const DEVELOPER_PROVIDER_MISMATCH_REASON: &str = "the developer's own request names a different provider from what was moved in";
const NO_MOVE_IN_REASON: &str = "nothing was ever moved in for this provider";
const NOT_ELIGIBLE_REASON: &str = "a session whose own profile allows no scoped exception, or one this module could not identify: never given a credential, a grant never even weighed";
const NO_GRANT_REASON: &str = "no grant stands for this provider";
const NOT_YET_REASON: &str = "the grant for this provider is not active yet";
const EXPIRED_REASON: &str = "the grant for this provider has expired";
const WRONG_GRANTEE_REASON: &str = "the grant for this provider was not made for this session";
const NARROWED_REASON: &str = "narrowed to the overlap of the grant, the request and what was moved in";
const EXCEEDS_MOVE_IN_REASON: &str = "narrowed by the grant and the request, but still wider than what was ever moved in for this provider: a grant can never hand out more than the developer themselves could";
const AWS_ROLE_MISMATCH_REASON: &str = "the two sides name different AWS roles";
const AWS_POLICY_MISMATCH_REASON: &str = "the two sides name different AWS session policy documents";
const GITHUB_EMPTY_OVERLAP_REASON: &str = "no repository, or no permission, in both";
const SSH_EMPTY_OVERLAP_REASON: &str = "no SSH principal in both";
const PROVIDER_MISMATCH_REASON: &str = "the two sides name different providers";

/// Why [`decide`] refused, from a closed set, so that later code never
/// matches on a reason's own words. `NotEligible` is named as
/// `broker-wire`'s own `Reason::NotEligible` is. Written by
/// [`name`](Refusal::name), on a wire and in a record alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    DeveloperProviderMismatch,
    NothingMovedIn,
    NotEligible,
    NoGrant,
    NotYet,
    Expired,
    WrongGrantee,
    ExceedsMoveIn,
    AwsRoleMismatch,
    AwsPolicyMismatch,
    #[serde(rename = "github_empty_overlap")]
    GitHubEmptyOverlap,
    SshEmptyOverlap,
    ProviderMismatch,
}

impl Refusal {
    pub const ALL: [Refusal; 13] = [
        Refusal::DeveloperProviderMismatch,
        Refusal::NothingMovedIn,
        Refusal::NotEligible,
        Refusal::NoGrant,
        Refusal::NotYet,
        Refusal::Expired,
        Refusal::WrongGrantee,
        Refusal::ExceedsMoveIn,
        Refusal::AwsRoleMismatch,
        Refusal::AwsPolicyMismatch,
        Refusal::GitHubEmptyOverlap,
        Refusal::SshEmptyOverlap,
        Refusal::ProviderMismatch,
    ];

    /// The reason a [`Judgement`] of this kind carries, word for word.
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::DeveloperProviderMismatch => DEVELOPER_PROVIDER_MISMATCH_REASON,
            Refusal::NothingMovedIn => NO_MOVE_IN_REASON,
            Refusal::NotEligible => NOT_ELIGIBLE_REASON,
            Refusal::NoGrant => NO_GRANT_REASON,
            Refusal::NotYet => NOT_YET_REASON,
            Refusal::Expired => EXPIRED_REASON,
            Refusal::WrongGrantee => WRONG_GRANTEE_REASON,
            Refusal::ExceedsMoveIn => EXCEEDS_MOVE_IN_REASON,
            Refusal::AwsRoleMismatch => AWS_ROLE_MISMATCH_REASON,
            Refusal::AwsPolicyMismatch => AWS_POLICY_MISMATCH_REASON,
            Refusal::GitHubEmptyOverlap => GITHUB_EMPTY_OVERLAP_REASON,
            Refusal::SshEmptyOverlap => SSH_EMPTY_OVERLAP_REASON,
            Refusal::ProviderMismatch => PROVIDER_MISMATCH_REASON,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Refusal::DeveloperProviderMismatch => "developer_provider_mismatch",
            Refusal::NothingMovedIn => "nothing_moved_in",
            Refusal::NotEligible => "not_eligible",
            Refusal::NoGrant => "no_grant",
            Refusal::NotYet => "not_yet",
            Refusal::Expired => "expired",
            Refusal::WrongGrantee => "wrong_grantee",
            Refusal::ExceedsMoveIn => "exceeds_move_in",
            Refusal::AwsRoleMismatch => "aws_role_mismatch",
            Refusal::AwsPolicyMismatch => "aws_policy_mismatch",
            Refusal::GitHubEmptyOverlap => "github_empty_overlap",
            Refusal::SshEmptyOverlap => "ssh_empty_overlap",
            Refusal::ProviderMismatch => "provider_mismatch",
        }
    }

    pub fn parse(s: &str) -> Option<Refusal> {
        Refusal::ALL.into_iter().find(|r| r.name() == s)
    }
}

impl Judgement {
    /// Why this was refused; `None` when it was allowed. Every refusal
    /// [`decide`] makes has a kind.
    pub fn refusal(&self) -> Option<Refusal> {
        if self.would == Verdict::Allow {
            return None;
        }
        Refusal::ALL.into_iter().find(|r| r.reason() == self.reason)
    }
}

/// A refusal of `requested`, for the record: `given` and `expires` are
/// always absent.
fn deny(reason: &'static str, asked_by: AskerRecord, provider: Provider, asked: Scope) -> Judgement {
    Judgement { would: Verdict::Deny, rule: RULE, reason, asked_by, provider, asked, given: None, expires: None }
}

/// The policy's one decision: whether `asker` may have `requested`, given
/// `grant` (the grant in force for that provider, if any, already picked
/// out for this one asker and provider; searching among several is the caller's
/// own job) and `move_in` (the scope actually set when the
/// credential was moved in, or `None` where nothing was ever moved in for
/// this provider at all) at `now`.
///
/// The developer gets `move_in` exactly, never `requested`, and never
/// narrowed, as long as something was moved in at all for the provider
/// they ask of and it is that same provider; a request for a different
/// one, or for a provider nothing was ever moved in for, is refused
/// outright, developer included: there is nothing to give. A session
/// whose own profile holds no scoped exception, and a session this
/// module could not identify, are refused outright too, before this
/// module even checks whether anything was moved in, so a refusal never
/// tells an ineligible session something real about another provider it
/// has no standing to ask about in the first place. Every other session
/// gets nothing without a grant that is live and named for it, and then
/// the overlap ([`narrow`]) of the grant, the request and `move_in`
/// together, so a grant can never hand out more than the developer
/// themselves could have, the same ceiling the developer's own path
/// already holds to.
pub fn decide(asker: Asker<'_>, requested: &Scope, grant: Option<&Grant>, move_in: Option<&Scope>, now: SystemTime) -> Judgement {
    let asked_by = AskerRecord::from(asker);
    let provider = requested.provider();
    let asked = requested.clone();

    // Checked in this order: the developer, first, since nothing outranks
    // them; eligibility, so an ineligible session or one this module
    // could not identify is refused for that alone, never leaking
    // whether anything was even moved in for this provider; only then
    // whether anything was moved in at all; and only then the grant and
    // the narrowing. The developer must come before eligibility, not
    // after: the eligibility match's own catch-all arm below says
    // nothing of `Asker::Developer`, so swapping the two would run the
    // developer through it and turn their own allow into a refusal, not
    // just change its reason. Only the last two steps can be swapped for
    // free: the narrowing below gives the same result whichever of the grant or
    // move-in runs first, so that part of the order is the one that gives the
    // clearest reason, not the only one that is correct.
    if let Asker::Developer = asker {
        let Some(move_in) = move_in else {
            return deny(NO_MOVE_IN_REASON, asked_by, provider, asked);
        };
        if provider != move_in.provider() {
            return deny(DEVELOPER_PROVIDER_MISMATCH_REASON, asked_by, provider, asked);
        }
        return Judgement {
            would: Verdict::Allow,
            rule: RULE,
            reason: DEVELOPER_REASON,
            asked_by,
            provider,
            asked,
            given: Some(move_in.clone()),
            expires: None,
        };
    }

    // A session whose own profile may hold a scoped exception
    // (`AgentTag::profile`, which already reads the outer-session chain,
    // so an agent nested inside a remote login or any other session held
    // stricter through nesting is held to this too); every other session,
    // and a session this module could not identify at all, is refused
    // outright, a grant never even looked at.
    let tag = match asker {
        Asker::Session(tag) if tag.profile().exception => tag,
        _ => return deny(NOT_ELIGIBLE_REASON, asked_by, provider, asked),
    };

    let Some(move_in) = move_in else {
        return deny(NO_MOVE_IN_REASON, asked_by, provider, asked);
    };

    let g = match grant {
        None => return deny(NO_GRANT_REASON, asked_by, provider, asked),
        Some(g) if g.active(now) && g.covers(tag) => g,
        Some(g) => return deny(g.refusal(tag, now), asked_by, provider, asked),
    };

    // The overlap of the grant and the request, then narrowed again
    // against what was actually moved in: a grant is the developer's own
    // authority delegated, so it can never hand out more than the
    // developer themselves could have asked for, whatever the grant and
    // the request would otherwise agree to between themselves.
    let given = narrow(g.scope(), requested).and_then(|scope| narrow(move_in, &scope).map_err(|_| EXCEEDS_MOVE_IN_REASON));

    match given {
        Ok(scope) => Judgement {
            would: Verdict::Allow,
            rule: RULE,
            reason: NARROWED_REASON,
            asked_by,
            provider,
            asked,
            given: Some(scope),
            expires: Some(g.expires()),
        },
        Err(reason) => deny(reason, asked_by, provider, asked),
    }
}

/// The structural overlap of `a` and `b`, of the same provider: set
/// intersection of repositories and permissions for GitHub, of
/// principals for SSH; for AWS, the role matched exactly, and the
/// session policy document passed through unexamined where one side
/// names none, else required to be the same document byte for byte.
/// Refuses, rather than guesses, on a different provider, a different AWS
/// role, a different AWS session policy document, or an intersection
/// left with nothing in it. Used both to narrow a grant's scope to a
/// request's and, again, to narrow the result to what was moved in
/// ([`decide`]), so "a" and "b" are deliberately symmetric names rather
/// than "grant" and "request".
pub fn narrow(a: &Scope, b: &Scope) -> Result<Scope, &'static str> {
    match (a, b) {
        (Scope::Aws(x), Scope::Aws(y)) => {
            if x.role != y.role {
                return Err(AWS_ROLE_MISMATCH_REASON);
            }
            let session_policy = match (&x.session_policy, &y.session_policy) {
                // One side names no restriction of its own: whatever the
                // other names can only narrow the role's own permissions
                // further, never widen them, so it is safe to pass
                // through exactly as the restricting side's would be.
                (None, _) => y.session_policy.clone(),
                (Some(xp), None) => Some(xp.clone()),
                (Some(xp), Some(yp)) if xp == yp => Some(xp.clone()),
                (Some(_), Some(_)) => return Err(AWS_POLICY_MISMATCH_REASON),
            };
            Ok(Scope::Aws(AwsScope { role: x.role.clone(), session_policy }))
        }
        (Scope::GitHub(x), Scope::GitHub(y)) => {
            let repositories = intersect(&x.repositories, &y.repositories);
            let permissions = intersect(&x.permissions, &y.permissions);
            if repositories.is_empty() || permissions.is_empty() {
                return Err(GITHUB_EMPTY_OVERLAP_REASON);
            }
            Ok(Scope::GitHub(GitHubScope { repositories, permissions }))
        }
        (Scope::Ssh(x), Scope::Ssh(y)) => {
            let principals = intersect(&x.principals, &y.principals);
            if principals.is_empty() {
                return Err(SSH_EMPTY_OVERLAP_REASON);
            }
            Ok(Scope::Ssh(SshScope { principals }))
        }
        _ => Err(PROVIDER_MISMATCH_REASON),
    }
}

/// The members `a` and `b` both hold, in `a`'s own order.
fn intersect(a: &[String], b: &[String]) -> Vec<String> {
    a.iter().filter(|x| b.contains(x)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag {
            kind,
            session: "1.1".into(),
            root_token: model::ProcessToken::default(),
            outer: None,
        }
    }

    fn aws(role: &str, session_policy: Option<&str>) -> Scope {
        Scope::Aws(AwsScope { role: role.into(), session_policy: session_policy.map(str::to_owned) })
    }

    fn github(repositories: &[&str], permissions: &[&str]) -> Scope {
        Scope::GitHub(GitHubScope {
            repositories: repositories.iter().map(|s| (*s).to_owned()).collect(),
            permissions: permissions.iter().map(|s| (*s).to_owned()).collect(),
        })
    }

    fn ssh(principals: &[&str]) -> Scope {
        Scope::Ssh(SshScope { principals: principals.iter().map(|s| (*s).to_owned()).collect() })
    }

    /// The grantee matching the default `tag()`'s session, "1.1".
    fn session_grantee() -> Grantee {
        Grantee::Session("1.1".into())
    }

    fn grant(scope: Scope) -> Grant {
        Grant::new(scope, at(0), Duration::from_secs(MAX_GRANT_SECS), "developer", session_grantee(), None).expect("a sane grant in a test must not overflow")
    }

    fn clean_move_in(provider: Provider) -> Scope {
        match provider {
            Provider::Aws => aws("role-clean", None),
            Provider::GitHub => github(&["acme/clean"], &["contents:read"]),
            Provider::Ssh => ssh(&["clean"]),
        }
    }

    /// A script session (an install or a build script) is refused
    /// whatever grant exists: with no grant, and with a matching one that
    /// would otherwise narrow cleanly.
    #[test]
    fn a_script_session_is_refused_whatever_grant_exists() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let asker = Asker::Session(&tag(kind));
            let requested = aws("role-a", None);
            let d = decide(asker, &requested, None, Some(&requested), at(10));
            assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None), "{kind:?}, no grant");
            let g = grant(aws("role-a", None));
            let d = decide(asker, &requested, Some(&g), Some(&requested), at(10));
            assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None), "{kind:?}, a matching grant");
        }
    }

    /// Every session whose own profile allows no scoped exception is
    /// refused outright, not only a script's: a CI step, a content
    /// handler's or a listener's child, a remote login, and an agent
    /// session held stricter because it is nested inside one of those
    /// (the same test `crate::grant` and `crate::net` already use for
    /// their own file and host exceptions), even though none of these is
    /// `AgentKind::is_script()`. Also pins the probe (`SelfTest`) as
    /// eligible (`exception` is `true` for it, unlike `exception_offered`,
    /// which is `false`), guarding against a check of the wrong field, and a
    /// session two deep below a remote login, guarding against a check of only
    /// one level of nesting.
    #[test]
    fn sessions_whose_profile_allows_no_exception_are_refused_even_when_not_a_script() {
        let requested = aws("role-a", None);
        let g = grant(aws("role-a", None));
        for kind in [AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            let t = tag(kind);
            assert!(!t.profile().exception, "{kind:?}");
            let d = decide(Asker::Session(&t), &requested, Some(&g), Some(&requested), at(10));
            assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None), "{kind:?}");
        }

        // An agent whose outer session is a remote login is held by the
        // stricter of both profiles, which refuses an exception, even
        // though the agent's own kind alone would allow one.
        let nested = AgentTag {
            outer: Some(Outer { kind: AgentKind::Remote, session: "2.2".into(), outside: None }),
            ..tag(AgentKind::ClaudeCode)
        };
        assert!(!nested.profile().exception);
        let d = decide(Asker::Session(&nested), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None), "an agent nested inside a remote login");

        // Two deep below a remote login (an agent inside an agent
        // inside a remote login) is held stricter too, not only one level
        // of nesting.
        let two_deep = AgentTag {
            outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "2.2".into(), outside: Some(AgentKind::Remote) }),
            ..tag(AgentKind::ClaudeCode)
        };
        assert!(!two_deep.profile().exception, "two deep below a remote login");
        let d = decide(Asker::Session(&two_deep), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None));

        // The probe is eligible (`exception`, not `exception_offered`,
        // which is false for it).
        let probe = tag(AgentKind::SelfTest);
        assert!(probe.profile().exception && !probe.profile().exception_offered);
        let d = decide(Asker::Session(&probe), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!(d.would, Verdict::Allow, "the probe meets the boundary as an agent does");

        // The same agent at the Mac, not nested inside anything, is
        // eligible and is given the grant's own overlap.
        let plain = tag(AgentKind::ClaudeCode);
        assert!(plain.profile().exception);
        let d = decide(Asker::Session(&plain), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!(d.would, Verdict::Allow, "the same agent, not nested, is eligible");
    }

    /// An agent session is refused with no grant; given the overlap once
    /// one exists; refused once that grant has expired, exactly as with
    /// none at all.
    #[test]
    fn an_agent_session_is_refused_with_no_grant_given_the_overlap_with_one_and_refused_once_it_expires() {
        let asker = Asker::Session(&tag(AgentKind::ClaudeCode));
        let requested = github(&["acme/widgets"], &["contents:read"]);
        let move_in = github(&["acme/widgets", "acme/other"], &["contents:read", "contents:write"]);

        let no_grant = decide(asker, &requested, None, Some(&move_in), at(10));
        assert_eq!((no_grant.would, no_grant.reason, no_grant.given), (Verdict::Deny, NO_GRANT_REASON, None));

        let g = Grant::new(move_in.clone(), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let granted = decide(asker, &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!(granted.would, Verdict::Allow);
        assert_eq!(granted.given, Some(github(&["acme/widgets"], &["contents:read"])));
        assert_eq!(granted.expires, Some(g.expires()), "the grant's own expiry rides along");

        // The grant's own window ends at `made` + 100 = 100.
        let expired = decide(asker, &requested, Some(&g), Some(&move_in), at(100));
        assert_eq!((expired.would, expired.reason, expired.given, expired.expires), (Verdict::Deny, EXPIRED_REASON, None, None), "a grant expired is no grant at all");
        let just_before = decide(asker, &requested, Some(&g), Some(&move_in), at(99));
        assert_eq!(just_before.would, Verdict::Allow, "still live one second before its own expiry");
    }

    /// A session's own given scope is narrowed by the grant, the
    /// request AND what was moved in together, never by the grant and the
    /// request alone: a grant can never hand out more than the developer
    /// themselves could have. An SSH principal the grant and the request
    /// agree on but move-in never covered; an AWS grant naming no
    /// document of its own where move-in had a narrower one, which must
    /// still apply; a grant for a provider nothing was ever moved in
    /// for; and a PARTIAL overlap with move-in for SSH and GitHub,
    /// which code that only checks some overlap exists, rather than
    /// computing the true intersection, would pass right through
    /// unnarrowed.
    #[test]
    fn a_sessions_given_scope_can_never_exceed_what_was_moved_in() {
        // SSH: the grant and the request agree on "root", but the
        // developer only ever moved in "deploy".
        let move_in = ssh(&["deploy"]);
        let g = Grant::new(ssh(&["deploy", "root"]), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let requested = ssh(&["root"]);
        let here = tag(AgentKind::ClaudeCode);
        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, EXCEEDS_MOVE_IN_REASON, None), "root was never moved in, whatever the grant and the request agree");

        // AWS: the grant names no session policy document of its own
        // (so, read alone, it would narrow to nothing beyond the role),
        // but move-in had its own narrower document, which must still
        // apply to the session's own given scope.
        let move_in = aws("role-a", Some("strict-policy"));
        let g = Grant::new(aws("role-a", None), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let requested = aws("role-a", None);
        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!((d.would, d.given), (Verdict::Allow, Some(aws("role-a", Some("strict-policy")))), "move-in's own narrower document still applies");

        // A grant for a provider nothing was ever moved in for: the
        // developer moved in SSH only, but somehow a grant and a request
        // exist for AWS.
        let move_in = ssh(&["deploy"]);
        let g = Grant::new(aws("role-a", None), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let requested = aws("role-a", None);
        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, EXCEEDS_MOVE_IN_REASON, None), "nothing was ever moved in for AWS");

        // A PARTIAL overlap with move-in, not a disjoint one, is
        // what actually proves this narrows to the true intersection
        // rather than merely checking that some overlap exists: the
        // grant and the request both agree on "deploy" and "root", but
        // move-in only ever covered "deploy", so the given scope must be
        // exactly "deploy", not the grant and request's own wider "deploy
        // and root".
        let move_in = ssh(&["deploy"]);
        let g = Grant::new(ssh(&["deploy", "root"]), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let requested = ssh(&["deploy", "root"]);
        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!((d.would, d.given), (Verdict::Allow, Some(ssh(&["deploy"]))), "the true intersection, not the grant and request's own wider overlap");

        // The same for GitHub: the grant and the request both agree
        // on two repositories, move-in only one of them.
        let move_in = github(&["acme/a"], &["contents:read"]);
        let g = Grant::new(github(&["acme/a", "acme/b"], &["contents:read"]), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let requested = github(&["acme/a", "acme/b"], &["contents:read"]);
        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!((d.would, d.given), (Verdict::Allow, Some(github(&["acme/a"], &["contents:read"]))), "the true intersection, not the grant and request's own wider overlap");
    }

    /// With no move-in scope at all for a provider, every asker is
    /// refused outright, developer included: there is nothing to give.
    #[test]
    fn no_move_in_at_all_refuses_every_asker_developer_included() {
        let requested = aws("role-a", None);
        let d = decide(Asker::Developer, &requested, None, None, at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NO_MOVE_IN_REASON, None));

        let g = grant(aws("role-a", None));
        let here = tag(AgentKind::ClaudeCode);
        let d = decide(Asker::Session(&here), &requested, Some(&g), None, at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NO_MOVE_IN_REASON, None), "even with a grant that would otherwise narrow cleanly");
    }

    /// An ineligible session, or one this module could not
    /// identify, is refused for that alone, before this module even
    /// checks whether anything was moved in for the provider it asks of.
    /// Checking "nothing moved in" first would let a refusal's own
    /// reason tell an ineligible session something real about a provider
    /// it has no standing to ask about at all, a narrow information leak
    /// since a refusal's reason reaches the agent's own hook.
    #[test]
    fn ineligibility_is_refused_before_a_missing_move_in_is_even_checked() {
        let requested = aws("role-a", None);
        for asker in [Asker::Session(&tag(AgentKind::InstallScript)), Asker::Unknown] {
            let d = decide(asker, &requested, None, None, at(10));
            assert_eq!((d.would, d.reason), (Verdict::Deny, NOT_ELIGIBLE_REASON), "{asker:?}: ineligibility, not the move-in reason, whatever move-in would have said");
        }
    }

    /// A grant made in the future has not begun yet, however long
    /// its own window is; once `now` reaches its own `made` time, it
    /// behaves as any other live grant does. `made` itself (not only
    /// after it) already counts as begun.
    #[test]
    fn a_grant_made_in_the_future_is_not_active_yet() {
        let requested = aws("role-a", None);
        let g = Grant::new(aws("role-a", None), at(1000), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let here = tag(AgentKind::ClaudeCode);
        let before = decide(Asker::Session(&here), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!((before.would, before.reason, before.given), (Verdict::Deny, NOT_YET_REASON, None));
        let at_made = decide(Asker::Session(&here), &requested, Some(&g), Some(&requested), at(1000));
        assert_eq!(at_made.would, Verdict::Allow, "made itself already counts as begun, not only after it");
        let during = decide(Asker::Session(&here), &requested, Some(&g), Some(&requested), at(1050));
        assert_eq!(during.would, Verdict::Allow);
    }

    /// A grant is for one grantee. A session grant covers only the
    /// session it names, never another, even one asking for the exact
    /// same provider and an otherwise-matching request. It covers
    /// only that session's own id, never an outer session a nested
    /// session happens to carry.
    #[test]
    fn a_grant_only_covers_the_session_it_names() {
        let requested = github(&["acme/widgets"], &["contents:read"]);
        let g = Grant::new(requested.clone(), at(0), Duration::from_secs(100), "developer", Grantee::Session("1.1".into()), None).unwrap();
        let here = tag(AgentKind::ClaudeCode);
        let elsewhere = AgentTag { session: "9.9".into(), ..tag(AgentKind::ClaudeCode) };

        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!(d.would, Verdict::Allow, "the session the grant names");

        let d = decide(Asker::Session(&elsewhere), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, WRONG_GRANTEE_REASON, None), "another session is not this grant's to use");

        // A grant naming session "9.9" is not covered by a session
        // "1.1" whose own OUTER session happens to be "9.9" (an agent
        // nested inside another agent; today's model only sets `outer`
        // this way for a remote login, which would itself refuse
        // eligibility first, but this pins `covers` itself against ever
        // reading the outer chain, regardless of what reaches it).
        let g_for_outer = Grant::new(requested.clone(), at(0), Duration::from_secs(100), "developer", Grantee::Session("9.9".into()), None).unwrap();
        let nested_under_9_9 = AgentTag {
            outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "9.9".into(), outside: None }),
            ..tag(AgentKind::ClaudeCode)
        };
        assert!(nested_under_9_9.profile().exception, "eligible: nested inside another agent, not a remote login");
        let d = decide(Asker::Session(&nested_under_9_9), &requested, Some(&g_for_outer), Some(&requested), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, WRONG_GRANTEE_REASON, None), "the grant names the outer session, not this session's own");

        // The record kept who actually asked, outer chain and all,
        // not only the bare refusal.
        assert_eq!(
            d.asked_by,
            AskerRecord::Session { kind: AgentKind::ClaudeCode, session: "1.1".into(), outer: nested_under_9_9.outer.clone() }
        );
    }

    /// A session handed a reference to a grant that was never its
    /// own (which should never happen, but this module is the last line
    /// of defence) is refused for not being the grantee, not told
    /// anything about that grant's own timing first: here the grant is
    /// both for a different session AND not active yet, and the
    /// grantee's own reason must still win.
    #[test]
    fn a_wrong_grantee_is_refused_before_its_own_timing_is_ever_told() {
        let requested = aws("role-a", None);
        let g = Grant::new(requested.clone(), at(1000), Duration::from_secs(100), "developer", Grantee::Session("9.9".into()), None).unwrap();
        let here = tag(AgentKind::ClaudeCode);
        let d = decide(Asker::Session(&here), &requested, Some(&g), Some(&requested), at(10));
        assert_eq!((d.would, d.reason), (Verdict::Deny, WRONG_GRANTEE_REASON), "not NOT_YET_REASON, even though the grant is also not active yet");
    }

    /// `Grant::new` refuses a tool-scoped grantee outright, since no
    /// code identity reaches this policy layer yet to ever confirm one
    /// so a grant that could never be honoured is never silently made in the
    /// first place.
    #[test]
    fn a_tool_scoped_grant_cannot_be_made_yet() {
        let err = Grant::new(aws("role-a", None), at(0), Duration::from_secs(100), "developer", Grantee::Tool(crate::Identity::CdHash([7; 20])), None);
        assert_eq!(err, Err("a tool-scoped grant cannot be made yet: no code identity reaches this policy layer to ever confirm one"));
    }

    /// An AWS grant whose own session policy document can never
    /// agree with what was moved in cannot be made either, for the same
    /// reason a tool-scoped one cannot: every request against it would
    /// be refused forever, the developer's own eventual retry included,
    /// so it is refused at the moment it would be made rather than left
    /// looking usable but dead. A grant naming no document of its own
    /// (which can only narrow further against move-in's, never conflict
    /// with it), the exact same document as move-in's, a document of its
    /// own against a move-in that named none, or made with no move-in
    /// given at construction time at all, each still construct fine:
    /// this check is only ever about two documents that disagree.
    #[test]
    fn an_aws_grant_whose_document_can_never_agree_with_move_in_cannot_be_made() {
        let move_in = aws("role-a", Some("strict-policy"));
        let err = Grant::new(aws("role-a", Some("a-different-policy")), at(0), Duration::from_secs(100), "developer", session_grantee(), Some(&move_in));
        assert_eq!(err, Err("a grant whose own AWS session policy document can never agree with what was moved in cannot be made: every request against it would be refused for that reason alone, the developer's own eventual retry included"));

        assert!(Grant::new(aws("role-a", None), at(0), Duration::from_secs(100), "developer", session_grantee(), Some(&move_in)).is_ok(), "no document of its own: can only narrow further");
        assert!(Grant::new(aws("role-a", Some("strict-policy")), at(0), Duration::from_secs(100), "developer", session_grantee(), Some(&move_in)).is_ok(), "the exact same document");
        assert!(Grant::new(aws("role-a", Some("a-different-policy")), at(0), Duration::from_secs(100), "developer", session_grantee(), None).is_ok(), "no move-in given at construction time: decide() itself refuses that case later, not Grant::new");

        // The commonest legitimate shape: the grant carries its own
        // document to narrow with, and move-in named none of its own, so
        // there is nothing for it to disagree with.
        let move_in_no_document = aws("role-a", None);
        assert!(Grant::new(aws("role-a", Some("some-policy")), at(0), Duration::from_secs(100), "developer", session_grantee(), Some(&move_in_no_document)).is_ok(), "the grant's own document is accepted because move-in sets no document of its own to conflict with");

        // A role mismatch, or a different provider entirely, is not this
        // check's own job: narrowing against move-in at decide() time
        // already catches both (EXCEEDS_MOVE_IN_REASON), so Grant::new
        // does not duplicate that here.
        let different_role = aws("role-b", Some("strict-policy"));
        assert!(Grant::new(different_role, at(0), Duration::from_secs(100), "developer", session_grantee(), Some(&move_in)).is_ok());
    }

    /// The developer gets back exactly the scope that was actually
    /// set when the credential was moved in, never whatever `requested`
    /// happens to name, and never narrowed to it; a request naming a
    /// different provider than what was moved in is refused, not blindly
    /// allowed. No grant ever changes any of this.
    #[test]
    fn the_developer_gets_the_move_in_scope_never_whatever_it_asks_for() {
        let move_in = aws("role-a", Some("grant-policy"));
        let requested = aws("role-a", Some("something-else-entirely"));
        let d = decide(Asker::Developer, &requested, None, Some(&move_in), at(10));
        assert_eq!((d.would, d.reason, d.given.as_ref(), d.expires), (Verdict::Allow, DEVELOPER_REASON, Some(&move_in), None), "the move-in scope, not what was asked, and no expiry at this layer");

        // A grant changes nothing: the developer is never narrowed to one.
        let g = grant(aws("role-b", None));
        let d = decide(Asker::Developer, &requested, Some(&g), Some(&move_in), at(10));
        assert_eq!(d.given.as_ref(), Some(&move_in));

        // A different provider than what was actually moved in is
        // refused, not blindly allowed.
        let different_provider = ssh(&["deploy"]);
        let d = decide(Asker::Developer, &different_provider, None, Some(&move_in), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, DEVELOPER_PROVIDER_MISMATCH_REASON, None));
    }

    /// A session this module could not identify is refused outright,
    /// exactly as a session whose own profile allows no scoped exception
    /// is, never folded into the ordinary "nothing without a grant,
    /// something with one" case a known session gets, and never given the
    /// developer's own unnarrowed scope.
    #[test]
    fn an_unknown_session_is_refused_outright_never_as_an_ordinary_session_or_the_developer() {
        let requested = ssh(&["deploy", "ci"]);
        let d = decide(Asker::Unknown, &requested, None, Some(&requested), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None));

        // Even with a grant that would otherwise narrow cleanly for a
        // known, eligible session, an unknown one still gets nothing.
        let g = grant(ssh(&["deploy"]));
        let d = decide(Asker::Unknown, &requested, Some(&g), Some(&requested), at(10));
        assert_eq!((d.would, d.reason, d.given), (Verdict::Deny, NOT_ELIGIBLE_REASON, None));
    }

    /// `narrow` on GitHub and SSH intersects the named sets; one side
    /// wider than the other narrows down to the overlap, not refused and
    /// not widened; an empty intersection is refused.
    #[test]
    fn narrow_intersects_sets_for_github_and_ssh() {
        let g = github(&["acme/a", "acme/b"], &["contents:read"]);
        let wider = github(&["acme/a", "acme/b", "acme/c"], &["contents:read", "contents:write"]);
        assert_eq!(narrow(&g, &wider), Ok(github(&["acme/a", "acme/b"], &["contents:read"])));

        let no_overlap = github(&["acme/z"], &["contents:read"]);
        assert_eq!(narrow(&g, &no_overlap), Err(GITHUB_EMPTY_OVERLAP_REASON));

        let gs = ssh(&["deploy", "ci"]);
        assert_eq!(narrow(&gs, &ssh(&["deploy", "other"])), Ok(ssh(&["deploy"])));
        assert_eq!(narrow(&gs, &ssh(&["other"])), Err(SSH_EMPTY_OVERLAP_REASON));
    }

    /// A GitHub request can overlap on repositories but not
    /// permissions, or the other way round; either way, with nothing
    /// that is in both, `narrow` refuses rather than hand back a scope
    /// with an empty list on one side.
    #[test]
    fn narrow_refuses_github_when_only_one_of_repositories_or_permissions_overlaps() {
        let g = github(&["acme/a"], &["contents:read"]);
        let repository_overlaps_only = github(&["acme/a"], &["contents:write"]);
        assert_eq!(narrow(&g, &repository_overlaps_only), Err(GITHUB_EMPTY_OVERLAP_REASON));
        let permission_overlaps_only = github(&["acme/z"], &["contents:read"]);
        assert_eq!(narrow(&g, &permission_overlaps_only), Err(GITHUB_EMPTY_OVERLAP_REASON));
    }

    /// `narrow` on AWS matches the role exactly. Where one side
    /// names no session policy document of its own, the other's is
    /// passed straight through, since it can only narrow the role
    /// further, never widen it; where both name one, they must be the
    /// exact same document, byte for byte, never a different one:
    /// letting a different document stand in for the other's would mean
    /// the restricting side's own narrowing document never reaches AWS's
    /// `AssumeRole` at all, leaving the role itself as the only remaining
    /// limit.
    #[test]
    fn narrow_aws_matches_the_role_and_only_ever_safely_passes_the_session_policy_through() {
        let open = aws("role-a", None);
        assert_eq!(narrow(&open, &aws("role-a", Some("other-policy"))), Ok(aws("role-a", Some("other-policy"))), "one side names no restriction: the other's can only narrow further");
        assert_eq!(narrow(&open, &aws("role-a", None)), Ok(aws("role-a", None)), "neither named one");

        let restricted = aws("role-a", Some("the-policy"));
        assert_eq!(narrow(&restricted, &aws("role-a", None)), Ok(aws("role-a", Some("the-policy"))), "the other side named none: the restricting side's alone");
        assert_eq!(narrow(&restricted, &aws("role-a", Some("the-policy"))), Ok(aws("role-a", Some("the-policy"))), "byte for byte the same document");
        assert_eq!(narrow(&restricted, &aws("role-a", Some("a-different-policy"))), Err(AWS_POLICY_MISMATCH_REASON), "a different document is refused, never merged or guessed at");

        assert_eq!(narrow(&restricted, &aws("role-b", Some("the-policy"))), Err(AWS_ROLE_MISMATCH_REASON));
    }

    /// A request for a different provider than its grant is refused
    /// outright, never guessed at.
    #[test]
    fn narrow_refuses_a_provider_mismatch() {
        let g = aws("role-a", None);
        assert_eq!(narrow(&g, &github(&["acme/a"], &["contents:read"])), Err(PROVIDER_MISMATCH_REASON));
        assert_eq!(narrow(&g, &ssh(&["deploy"])), Err(PROVIDER_MISMATCH_REASON));
    }

    /// A grant can never be made to outlast the cap, whatever lifetime is
    /// asked for it.
    #[test]
    fn a_grant_is_capped_at_max_grant_secs_however_long_it_is_asked_for() {
        let g = Grant::new(aws("role-a", None), at(0), Duration::from_secs(MAX_GRANT_SECS * 10), "developer", session_grantee(), None).unwrap();
        assert_eq!(g.expires(), at(MAX_GRANT_SECS));
        let short = Grant::new(aws("role-a", None), at(0), Duration::from_secs(60), "developer", session_grantee(), None).unwrap();
        assert_eq!(short.expires(), at(60), "a shorter lifetime is kept as asked");
    }

    /// A grant whose own `made` time already sits at this platform's
    /// representable limit cannot have even the shortest lifetime added
    /// to its expiry; `Grant::new` refuses this, rather than panicking as
    /// a plain `+` on `SystemTime` would.
    #[test]
    fn a_grant_refuses_rather_than_panics_on_a_timestamp_overflow() {
        let near_max = SystemTime::UNIX_EPOCH + Duration::from_secs(i64::MAX as u64);
        assert!(Grant::new(aws("role-a", None), near_max, Duration::from_secs(MAX_GRANT_SECS), "developer", session_grantee(), None).is_err());
        assert!(Grant::new(aws("role-a", None), near_max, Duration::from_secs(1), "developer", session_grantee(), None).is_err(), "even the shortest lifetime still overflows here");
    }

    fn refused_as(d: &Judgement, reason: &str, kind: Refusal) {
        assert_eq!((d.would, d.reason, d.refusal()), (Verdict::Deny, reason, Some(kind)));
    }

    #[test]
    fn an_allow_has_no_refusal_kind() {
        let move_in = aws("role-a", None);
        let d = decide(Asker::Developer, &move_in, None, Some(&move_in), at(10));
        assert_eq!((d.would, d.reason, d.refusal()), (Verdict::Allow, DEVELOPER_REASON, None));
        let g = grant(move_in.clone());
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &move_in, Some(&g), Some(&move_in), at(10));
        assert_eq!((d.would, d.reason, d.refusal()), (Verdict::Allow, NARROWED_REASON, None));
    }

    #[test]
    fn refusal_kind_developer_provider_mismatch() {
        let d = decide(Asker::Developer, &ssh(&["deploy"]), None, Some(&aws("role-a", None)), at(10));
        refused_as(&d, DEVELOPER_PROVIDER_MISMATCH_REASON, Refusal::DeveloperProviderMismatch);
    }

    #[test]
    fn refusal_kind_nothing_moved_in() {
        let d = decide(Asker::Developer, &aws("role-a", None), None, None, at(10));
        refused_as(&d, NO_MOVE_IN_REASON, Refusal::NothingMovedIn);
    }

    #[test]
    fn refusal_kind_not_eligible() {
        let requested = aws("role-a", None);
        let d = decide(Asker::Session(&tag(AgentKind::InstallScript)), &requested, None, Some(&requested), at(10));
        refused_as(&d, NOT_ELIGIBLE_REASON, Refusal::NotEligible);
    }

    #[test]
    fn refusal_kind_no_grant() {
        let requested = aws("role-a", None);
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, None, Some(&requested), at(10));
        refused_as(&d, NO_GRANT_REASON, Refusal::NoGrant);
    }

    #[test]
    fn refusal_kind_not_yet() {
        let requested = aws("role-a", None);
        let g = Grant::new(requested.clone(), at(1000), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(10));
        refused_as(&d, NOT_YET_REASON, Refusal::NotYet);
    }

    #[test]
    fn refusal_kind_expired() {
        let requested = aws("role-a", None);
        let g = Grant::new(requested.clone(), at(0), Duration::from_secs(100), "developer", session_grantee(), None).unwrap();
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(100));
        refused_as(&d, EXPIRED_REASON, Refusal::Expired);
    }

    #[test]
    fn refusal_kind_wrong_grantee() {
        let requested = aws("role-a", None);
        let g = Grant::new(requested.clone(), at(0), Duration::from_secs(100), "developer", Grantee::Session("9.9".into()), None).unwrap();
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(10));
        refused_as(&d, WRONG_GRANTEE_REASON, Refusal::WrongGrantee);
    }

    #[test]
    fn refusal_kind_exceeds_move_in() {
        let g = grant(ssh(&["deploy", "root"]));
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &ssh(&["root"]), Some(&g), Some(&ssh(&["deploy"])), at(10));
        refused_as(&d, EXCEEDS_MOVE_IN_REASON, Refusal::ExceedsMoveIn);
    }

    #[test]
    fn refusal_kind_aws_role_mismatch() {
        let requested = aws("role-b", None);
        let g = grant(aws("role-a", None));
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(10));
        refused_as(&d, AWS_ROLE_MISMATCH_REASON, Refusal::AwsRoleMismatch);
    }

    #[test]
    fn refusal_kind_aws_policy_mismatch() {
        let requested = aws("role-a", Some("another-policy"));
        let g = grant(aws("role-a", Some("the-policy")));
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&aws("role-a", None)), at(10));
        refused_as(&d, AWS_POLICY_MISMATCH_REASON, Refusal::AwsPolicyMismatch);
    }

    #[test]
    fn refusal_kind_github_empty_overlap() {
        let requested = github(&["acme/z"], &["contents:read"]);
        let g = grant(github(&["acme/a"], &["contents:read"]));
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(10));
        refused_as(&d, GITHUB_EMPTY_OVERLAP_REASON, Refusal::GitHubEmptyOverlap);
    }

    #[test]
    fn refusal_kind_ssh_empty_overlap() {
        let requested = ssh(&["other"]);
        let g = grant(ssh(&["deploy"]));
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(10));
        refused_as(&d, SSH_EMPTY_OVERLAP_REASON, Refusal::SshEmptyOverlap);
    }

    /// Each kind is written by its name, on a wire as in a record, and
    /// read back from it; GitHub's as `github`, as [`Scope`]'s is.
    #[test]
    fn each_refusal_kind_is_named_and_round_trips() {
        for r in Refusal::ALL {
            assert_eq!(Refusal::parse(r.name()), Some(r));
            assert_eq!(serde_json::to_string(&r).unwrap(), format!("\"{}\"", r.name()));
            assert_eq!(serde_json::from_str::<Refusal>(&format!("\"{}\"", r.name())).unwrap(), r);
        }
        assert_eq!(Refusal::GitHubEmptyOverlap.name(), "github_empty_overlap");
        assert_eq!(Refusal::parse("not_eligible "), None);
        assert!(serde_json::from_str::<Refusal>(r#""the helper's own words""#).is_err());
    }

    #[test]
    fn refusal_kind_provider_mismatch() {
        let requested = ssh(&["deploy"]);
        let g = grant(aws("role-a", None));
        let d = decide(Asker::Session(&tag(AgentKind::ClaudeCode)), &requested, Some(&g), Some(&requested), at(10));
        refused_as(&d, PROVIDER_MISMATCH_REASON, Refusal::ProviderMismatch);
    }

    /// A value fed through every input it can reach is never echoed back
    /// into a different field, and never into a reason: the AWS session
    /// policy's own pass-through is the one place it legitimately crosses
    /// from input to output unexamined.
    #[test]
    fn an_opaque_value_crosses_from_input_to_output_only_through_the_aws_session_policy() {
        const SECRET: &str = "opaque-placeholder-value-not-a-real-secret";
        let check_reason = |j: &Judgement| assert!(!j.reason.contains(SECRET), "{j:?}");

        let scopes = [
            aws(SECRET, None),
            github(&[SECRET], &["contents:read"]),
            github(&["acme/a"], &[SECRET]),
            ssh(&[SECRET]),
        ];
        for requested in &scopes {
            // Non-developer askers: the secret may sit in `asked` (the
            // record's own right to keep what was asked), but never in a
            // reason, and never in `given`, since each is refused here
            // (no grant exists for any of them).
            for asker in [Asker::Session(&tag(AgentKind::InstallScript)), Asker::Session(&tag(AgentKind::ClaudeCode)), Asker::Unknown] {
                let d = decide(asker, requested, None, Some(requested), at(10));
                check_reason(&d);
                assert_eq!(d.asked, *requested, "the record may keep what was asked");
                assert_eq!(d.given, None, "refused: nothing given back");
            }

            // The developer: even naming the secret in what it asks, it
            // gets back only the clean move-in scope, never an echo of
            // `requested`, so the secret named in `requested` alone never
            // reaches `given` at all.
            let move_in = clean_move_in(requested.provider());
            let d = decide(Asker::Developer, requested, None, Some(&move_in), at(10));
            check_reason(&d);
            assert_eq!(d.given, Some(move_in));
        }

        // As the AWS session policy document: the one place an opaque
        // value may legitimately cross from input to output. A grant and
        // a request naming the exact same secret document narrow to it,
        // and a move-in scope naming none of its own lets it through; a
        // request naming a different one than the grant's own is refused,
        // the secret appearing only in what was asked, never in the
        // reason.
        let g = grant(aws("role-a", Some(SECRET)));
        let asker = Asker::Session(&tag(AgentKind::ClaudeCode));

        let requested_none = aws("role-a", None);
        let d = decide(asker, &requested_none, Some(&g), Some(&requested_none), at(10));
        check_reason(&d);
        assert_eq!(d.given, Some(aws("role-a", Some(SECRET))), "the grant's own document, the sole pass-through field");

        let requested_same = aws("role-a", Some(SECRET));
        let d = decide(asker, &requested_same, Some(&g), Some(&requested_same), at(10));
        check_reason(&d);
        assert_eq!(d.given, Some(aws("role-a", Some(SECRET))), "the request's own document, byte for byte the grant's, passed through");

        let requested_different = aws("role-a", Some("a-different-document-entirely"));
        let d = decide(asker, &requested_different, Some(&g), Some(&requested_different), at(10));
        check_reason(&d);
        assert_eq!(d.given, None, "a document different from the grant's own is refused, not merged or guessed at");

        let mismatched_role = aws("role-b", Some(SECRET));
        let d = decide(asker, &mismatched_role, Some(&g), Some(&mismatched_role), at(10));
        check_reason(&d);
        assert_eq!(d.given, None);
    }
}
