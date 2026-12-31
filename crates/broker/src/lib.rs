//! `guard-broker`'s decision core: whether one `guard-cred` request is
//! issued a credential. It joins `guardd`'s answer about the helper's
//! audit token, the store, the grants file and `policy::broker`, each
//! reached through a narrow trait so the whole decision is host-tested.
//! The daemon around it is [`daemon`], its real surroundings [`deps`] and
//! its configuration [`config`].

pub mod config;
pub mod daemon;
pub mod deps;
pub mod lines;
pub mod places;
mod stand_in;
mod timed;
mod wipe;
#[cfg(test)]
mod tests;

pub use stand_in::{STAND_IN_PREFIX, StandIn};
pub use wipe::Opened;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use broker_wire::Expiry;
use broker_wire::socket::{Answer, Ask, Issued, Reason};
use control::broker::Membership;
use control::broker_store::Credential;
use model::{ProcessKey, ProcessToken, Verdict};
use policy::broker::{Asker, Provider, Refusal, Scope};
use serde::Deserialize;
use serde::de::IgnoredAny;

/// How long a GitHub credential is issued for, at most.
pub const GITHUB_LIFETIME: Duration = Duration::from_secs(3600);
/// How long an AWS credential is issued for, at most.
pub const AWS_LIFETIME: Duration = Duration::from_secs(900);

/// `guardd` could not be reached, or did not answer in its own shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreachable;

/// The store could not be read or trusted. Carries nothing, so no
/// secret can ride out on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreError;

/// The grants file is present but cannot be trusted: not root's,
/// writable by others, or a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Untrusted;

/// The provider issued nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotIssued;

/// `guardd`'s answer socket, `control::broker::SOCKET`.
pub trait Guardd {
    /// What `guardd` answers about `token`.
    fn identity(&self, token: [u32; 8]) -> Result<control::broker::Answer, Unreachable>;
    /// A refusal for `guardd` to record under R-031.
    fn report(&self, token: [u32; 8], reason: Refusal) -> Result<(), Unreachable>;
}

/// The store, read only.
pub trait StoreReader {
    /// The store's one credential for `provider`, if it holds one.
    fn credential_for(&self, provider: Provider) -> Result<Option<Opened>, StoreError>;
}

/// The grants file, read only.
pub trait GrantsReader {
    /// Its text, or `None` when there is no file.
    fn read(&self) -> Result<Option<String>, Untrusted>;
}

/// The user database, read only.
pub trait Accounts {
    /// The GeneratedUID the user database gives user ID `uid`; none where it
    /// gives none of its own or cannot be read.
    fn generated_uid(&self, uid: u32) -> Option<String>;
}

/// Mints a short-lived credential for a scope.
pub trait Issuer {
    fn mint(&self, scope: &Scope) -> Result<Issued, NotIssued>;
}

pub trait Clock {
    fn now(&self) -> SystemTime;
}

/// The asking peer, as the daemon read it from its own connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerFacts {
    pub token: ProcessToken,
    /// The peer's effective user, read live from the connection.
    pub euid: u32,
}

/// What one decision reads. `helper_cdhash` is the installed
/// `guard-cred`'s code directory hash; `None` when the configuration
/// that names it is absent or cannot be trusted.
pub struct Deps<'a> {
    pub helper_cdhash: Option<[u8; 20]>,
    pub guardd: &'a dyn Guardd,
    pub store: &'a dyn StoreReader,
    pub accounts: &'a dyn Accounts,
    pub grants: &'a dyn GrantsReader,
    pub issuer: &'a dyn Issuer,
    pub clock: &'a dyn Clock,
}

fn refused(reason: Reason) -> Answer {
    Answer::Refused { reason }
}

/// The audit user ID of a process started outside every login,
/// `AU_DEFAUDITID`.
pub const NO_AUDIT_USER: u32 = u32::MAX;

/// Whether `token` names a process with no audit user ID.
pub fn has_no_audit_user(token: &ProcessToken) -> bool {
    token.users.auid == NO_AUDIT_USER
}

/// The answer to one request from `peer`, decided in this order:
///
/// 1. An SSH scope is refused: nothing on this socket can carry one.
/// 2. With no trusted helper cdhash configured, or `guardd` unreachable
///    or not answering in kind, nothing can say who asks, so everyone,
///    the developer included, is refused as unavailable.
/// 3. A helper that is not Guard's own `guard-cred` (another cdhash, an
///    invalid signature, debugged or debuggable) is refused.
/// 4. Outside every session is the developer; in one, that session;
///    unknown, or a token `guardd` refused, is an unknown asker.
/// 5. Only the credential's own owner is ever served, as the asker's real,
///    effective and audit user alike, so another account's helper, a
///    set-user-ID copy included, is never taken for the developer, nor is
///    one `sudo -u` started from another login, nor a process with no audit
///    user, started outside every login; and,
///    where the credential records the owner's GeneratedUID, only while
///    the user database gives the asker's user ID that same one, so a
///    later account given that user ID is not the owner. An entry with no
///    owner or scope is served to nobody.
/// 6. A session reads the grants file: absent or empty is no grant;
///    anything else, untrusted or holding any entry, is unavailable.
/// 7. The policy decides. A session's refusal is reported to `guardd`.
/// 8. The issuer mints for the scope the policy gave.
pub fn decide_request(peer: PeerFacts, ask: &Ask, deps: &Deps<'_>) -> Answer {
    let Ask::Credential { requested, .. } = ask;
    if requested.provider() == Provider::Ssh {
        return refused(Reason::Unavailable);
    }

    let Some(helper) = deps.helper_cdhash.filter(|c| *c != [0; 20]) else {
        return refused(Reason::Unavailable);
    };
    let token = peer.token.fields();
    let session = match deps.guardd.identity(token) {
        Ok(control::broker::Answer::Identity { session, cdhash, valid_signature, debugged, debuggable, .. }) => {
            if cdhash != helper || !valid_signature || debugged || debuggable {
                return refused(Reason::NotEligible);
            }
            session
        }
        Ok(control::broker::Answer::Refused { .. }) => Membership::Unknown,
        Ok(_) | Err(Unreachable) => return refused(Reason::Unavailable),
    };

    let asker = match &session {
        Membership::Outside => Asker::Developer,
        Membership::In(tag) => Asker::Session(tag),
        Membership::Unknown => Asker::Unknown,
    };
    let refuse = |refusal: Refusal| {
        if let Asker::Session(_) = asker {
            let _ = deps.guardd.report(token, refusal);
        }
        refused(reason_for(refusal))
    };

    let Ok(credential) = deps.store.credential_for(requested.provider()) else {
        return refused(Reason::Unavailable);
    };
    let now = deps.clock.now();
    let one_user = peer.token.users.ruid == peer.euid && peer.token.users.auid == peer.euid;
    let same_account = |c: &Credential| c.owner_guid.is_none() || c.same_owner(deps.accounts.generated_uid(peer.euid).as_deref());
    let Some(move_in) = credential.as_ref().filter(|c| one_user && same_account(c)).and_then(|c| c.move_in_for(peer.euid)) else {
        // Refused whatever the policy would say. Its kind is the policy's
        // own for nothing moved in, so an ineligible or unknown asker is
        // told only that, and learns nothing of the store.
        let kind = policy::broker::decide(asker, requested, None, None, now).refusal();
        return refuse(kind.unwrap_or(Refusal::NothingMovedIn));
    };

    if let Asker::Session(_) = asker {
        match deps.grants.read() {
            Ok(None) => {}
            Ok(Some(text)) if holds_no_grant(&text) => {}
            Ok(Some(_)) | Err(Untrusted) => return refused(Reason::Unavailable),
        }
    }

    let judgement = policy::broker::decide(asker, requested, None, Some(move_in), now);
    let given = match (judgement.refusal(), judgement.given) {
        (Some(kind), _) => return refuse(kind),
        (None, Some(given)) if judgement.would == Verdict::Allow => given,
        (None, _) => return refused(Reason::Unavailable),
    };
    let Some(expires_unix) = expiry(given.provider(), now, judgement.expires) else {
        return refused(Reason::Unavailable);
    };
    match deps.issuer.mint(&given) {
        Ok(issued) => Answer::Granted { issued, expires_unix },
        Err(NotIssued) => refused(Reason::Unavailable),
    }
}

/// The wire's reason for a policy refusal. Matched in full, so a new
/// kind of refusal must be given a reason here before it builds.
pub fn reason_for(refusal: Refusal) -> Reason {
    match refusal {
        Refusal::NotEligible => Reason::NotEligible,
        Refusal::DeveloperProviderMismatch
        | Refusal::NothingMovedIn
        | Refusal::NoGrant
        | Refusal::NotYet
        | Refusal::Expired
        | Refusal::WrongGrantee
        | Refusal::ExceedsMoveIn
        | Refusal::AwsRoleMismatch
        | Refusal::AwsPolicyMismatch
        | Refusal::GitHubEmptyOverlap
        | Refusal::SshEmptyOverlap
        | Refusal::ProviderMismatch => Reason::NothingGranted,
    }
}

/// When a credential for `provider` minted at `now` stops being good:
/// its provider's lifetime, capped by `cap`, rounded down to a second.
pub fn expiry(provider: Provider, now: SystemTime, cap: Option<SystemTime>) -> Option<Expiry> {
    let lifetime = match provider {
        Provider::GitHub => GITHUB_LIFETIME,
        Provider::Aws => AWS_LIFETIME,
        Provider::Ssh => return None,
    };
    let mut at = now.checked_add(lifetime)?;
    if let Some(cap) = cap {
        at = at.min(cap);
    }
    Expiry::new(at.duration_since(UNIX_EPOCH).ok()?.as_secs())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantsFile {
    version: u32,
    grants: Vec<IgnoredAny>,
}

/// Whether a grants file's text holds no grant at all: version 1 with an
/// empty list. Any entry is refused until grant entries are defined.
pub fn holds_no_grant(text: &str) -> bool {
    serde_json::from_str::<GrantsFile>(text).is_ok_and(|f| f.version == 1 && f.grants.is_empty())
}

/// Whether the peer's three token reads, at accept, after the request
/// line and before the answer, all name the same process.
pub fn peer_consistent(keys: [ProcessKey; 3]) -> bool {
    keys[0] == keys[1] && keys[1] == keys[2]
}
