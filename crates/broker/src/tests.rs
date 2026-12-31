use std::cell::{Cell, RefCell};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use broker_wire::Expiry;
use broker_wire::socket::{Answer, Ask, Issued, Reason, answer_line};
use control::broker::{self as guardd, IdentityRefusal, Membership};
use control::broker_store::Credential;
use model::{AgentKind, AgentTag, ProcessKey, ProcessToken, Users};
use policy::broker::{AwsScope, GitHubScope, Provider, Refusal, Scope, SshScope};

use crate::*;

const HELPER: [u8; 20] = [7; 20];
const OWNER: u32 = 501;
const DECOY: &str = "DECOY-STORE-SECRET-not-a-real-one";

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn github(repositories: &[&str], permissions: &[&str]) -> Scope {
    Scope::GitHub(GitHubScope {
        repositories: repositories.iter().map(|s| (*s).to_owned()).collect(),
        permissions: permissions.iter().map(|s| (*s).to_owned()).collect(),
    })
}

fn aws(role: &str) -> Scope {
    Scope::Aws(AwsScope { role: role.into(), session_policy: None })
}

fn moved_in() -> Scope {
    github(&["acme/widgets"], &["contents:read", "contents:write"])
}

fn credential(owner_uid: Option<u32>, move_in: Option<Scope>) -> Credential {
    Credential { label: "decoy".into(), secret: DECOY.into(), owner_uid, owner_guid: None, move_in }
}

const GUID: &str = "0A1B2C3D-4E5F-4061-8728-394A5B6C7D8E";

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag {
        kind,
        session: "812.3".into(),
        root_token: ProcessToken { key: ProcessKey { pid: 812, generation: 3 }, users: Users { auid: OWNER, euid: OWNER, egid: 20, ruid: OWNER, rgid: 20, asid: 7 } },
        outer: None,
    }
}

fn identity(session: Membership) -> guardd::Answer {
    guardd::Answer::Identity {
        session,
        signing_id: Some("guard-cred".into()),
        team_id: None,
        platform: false,
        cdhash: HELPER,
        valid_signature: true,
        debugged: false,
        debuggable: false,
    }
}

fn peer(euid: u32) -> PeerFacts {
    peer_as(euid, euid)
}

fn peer_as(ruid: u32, euid: u32) -> PeerFacts {
    PeerFacts {
        token: ProcessToken { key: ProcessKey { pid: 4242, generation: 9 }, users: Users { auid: ruid, euid, egid: 20, ruid, rgid: 20, asid: 7 } },
        euid,
    }
}

fn ask(requested: Scope) -> Ask {
    Ask::Credential { target: None, requested }
}

struct FakeGuardd {
    answer: Result<guardd::Answer, Unreachable>,
    report_answer: Result<(), Unreachable>,
    asked: RefCell<Vec<[u32; 8]>>,
    reports: RefCell<Vec<([u32; 8], Refusal)>>,
}

impl Guardd for FakeGuardd {
    fn identity(&self, token: [u32; 8]) -> Result<guardd::Answer, Unreachable> {
        self.asked.borrow_mut().push(token);
        self.answer.clone()
    }

    fn report(&self, token: [u32; 8], reason: Refusal) -> Result<(), Unreachable> {
        self.reports.borrow_mut().push((token, reason));
        self.report_answer
    }
}

struct FakeStore(Result<Option<Credential>, StoreError>);

impl StoreReader for FakeStore {
    fn credential_for(&self, _provider: Provider) -> Result<Option<Opened>, StoreError> {
        self.0.clone().map(|c| c.map(Opened::from))
    }
}

struct FakeGrants {
    file: Result<Option<String>, Untrusted>,
    reads: Cell<usize>,
}

impl GrantsReader for FakeGrants {
    fn read(&self) -> Result<Option<String>, Untrusted> {
        self.reads.set(self.reads.get() + 1);
        self.file.clone()
    }
}

/// The real stand-in, recording each scope it was asked to mint for.
struct RecordingIssuer(RefCell<Vec<Scope>>);

impl Issuer for RecordingIssuer {
    fn mint(&self, scope: &Scope) -> Result<Issued, NotIssued> {
        self.0.borrow_mut().push(scope.clone());
        StandIn.mint(scope)
    }
}

/// The user database, giving every user ID the one GeneratedUID, or none.
struct FakeAccounts(Option<String>);

impl Accounts for FakeAccounts {
    fn generated_uid(&self, _uid: u32) -> Option<String> {
        self.0.clone()
    }
}

struct FixedClock(SystemTime);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// One broker's surroundings: by default the developer outside every
/// session, Guard's own helper, one GitHub credential owned by `OWNER`
/// and no grants file.
struct World {
    helper_cdhash: Option<[u8; 20]>,
    guardd: FakeGuardd,
    store: FakeStore,
    accounts: FakeAccounts,
    grants: FakeGrants,
    issuer: RecordingIssuer,
    clock: FixedClock,
}

impl World {
    fn new() -> World {
        World {
            helper_cdhash: Some(HELPER),
            guardd: FakeGuardd { answer: Ok(identity(Membership::Outside)), report_answer: Ok(()), asked: RefCell::default(), reports: RefCell::default() },
            store: FakeStore(Ok(Some(credential(Some(OWNER), Some(moved_in()))))),
            accounts: FakeAccounts(Some(GUID.into())),
            grants: FakeGrants { file: Ok(None), reads: Cell::new(0) },
            issuer: RecordingIssuer(RefCell::default()),
            clock: FixedClock(now()),
        }
    }

    fn answering(mut self, answer: Result<guardd::Answer, Unreachable>) -> World {
        self.guardd.answer = answer;
        self
    }

    fn in_session(self, kind: AgentKind) -> World {
        self.answering(Ok(identity(Membership::In(tag(kind)))))
    }

    fn with_store(mut self, store: Result<Option<Credential>, StoreError>) -> World {
        self.store = FakeStore(store);
        self
    }

    fn with_grants(mut self, file: Result<Option<String>, Untrusted>) -> World {
        self.grants.file = file;
        self
    }

    fn decide(&self, euid: u32, requested: Scope) -> Answer {
        self.decide_as(peer(euid), requested)
    }

    fn decide_as(&self, asker: PeerFacts, requested: Scope) -> Answer {
        let deps = Deps {
            helper_cdhash: self.helper_cdhash,
            guardd: &self.guardd,
            store: &self.store,
            accounts: &self.accounts,
            grants: &self.grants,
            issuer: &self.issuer,
            clock: &self.clock,
        };
        decide_request(asker, &ask(requested), &deps)
    }

    fn reports(&self) -> Vec<([u32; 8], Refusal)> {
        self.guardd.reports.borrow().clone()
    }

    fn minted(&self) -> Vec<Scope> {
        self.issuer.0.borrow().clone()
    }
}

fn refused(reason: Reason) -> Answer {
    Answer::Refused { reason }
}

fn granted_github(a: &Answer) -> (&str, u64) {
    match a {
        Answer::Granted { issued: Issued::GitHub { token }, expires_unix } => (token, expires_unix.get()),
        other => panic!("not a GitHub grant: {other:?}"),
    }
}

/// A fabricated secret: the prefix, then exactly 32 lowercase hex
/// characters.
fn assert_stand_in(s: &str) {
    let hex = s.strip_prefix(STAND_IN_PREFIX).unwrap_or_else(|| panic!("no stand-in prefix: {s}"));
    assert_eq!(hex.len(), 32, "{s}");
    assert!(hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{s}");
}

#[test]
fn the_developer_is_served_the_move_in_scope_without_reading_grants() {
    let w = World::new().with_grants(Err(Untrusted));
    let a = w.decide(OWNER, github(&["acme/other"], &["admin:write"]));
    let (token, expires) = granted_github(&a);
    assert_stand_in(token);
    assert_eq!(expires, unix(now()) + 3600);
    assert_eq!(w.minted(), [moved_in()], "the move-in scope, never what was asked");
    assert_eq!(w.grants.reads.get(), 0, "the developer never reads grants");
    assert_eq!(w.guardd.asked.borrow().as_slice(), [peer(OWNER).token.fields()]);
    assert!(w.reports().is_empty());

    let w = World::new().with_store(Ok(Some(credential(Some(OWNER), Some(aws("decoy-role")))))).with_grants(Ok(Some("not json".into())));
    match w.decide(OWNER, aws("decoy-role")) {
        Answer::Granted { issued: Issued::Aws { access_key_id, secret_access_key, session_token }, expires_unix } => {
            for s in [&access_key_id, &secret_access_key, &session_token] {
                assert_stand_in(s);
            }
            assert_eq!(expires_unix.get(), unix(now()) + 900);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(w.grants.reads.get(), 0);
}

#[test]
fn guardd_unreachable_or_not_answering_refuses_whoever_asks_as_unavailable() {
    for answer in [
        Err(Unreachable),
        Ok(guardd::Answer::NotAllowed { why: guardd::AskerRefusal::NotBroker }),
        Ok(guardd::Answer::Recorded {}),
        Ok(guardd::Answer::NotRemembered {}),
    ] {
        for euid in [OWNER, OWNER + 1] {
            let w = World::new().answering(answer.clone());
            assert_eq!(w.decide(euid, moved_in()), refused(Reason::Unavailable), "{answer:?}, euid {euid}");
            assert!(w.minted().is_empty() && w.reports().is_empty());
        }
    }
}

#[test]
fn an_untrusted_helper_configuration_refuses_developer_and_session_as_unavailable() {
    for cdhash in [None, Some([0; 20])] {
        for w in [World::new(), World::new().in_session(AgentKind::ClaudeCode)] {
            let w = World { helper_cdhash: cdhash, ..w };
            assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::Unavailable), "{cdhash:?}");
            assert!(w.guardd.asked.borrow().is_empty(), "nothing to check guardd's answer against");
            assert!(w.minted().is_empty() && w.reports().is_empty());
        }
    }
}

#[test]
fn a_helper_that_is_not_guards_own_is_refused() {
    let not_guards = |session: Membership| {
        let guardd::Answer::Identity { signing_id, team_id, platform, .. } = identity(Membership::Outside) else { unreachable!() };
        let fine = |cdhash, valid_signature, debugged, debuggable| guardd::Answer::Identity {
            session: session.clone(),
            signing_id: signing_id.clone(),
            team_id: team_id.clone(),
            platform,
            cdhash,
            valid_signature,
            debugged,
            debuggable,
        };
        [
            ("a different cdhash", fine([8; 20], true, false, false)),
            ("an invalid signature", fine(HELPER, false, false, false)),
            ("being debugged", fine(HELPER, true, true, false)),
            ("debuggable", fine(HELPER, true, false, true)),
        ]
    };
    for session in [Membership::Outside, Membership::In(tag(AgentKind::ClaudeCode))] {
        for (what, answer) in not_guards(session) {
            let w = World::new().answering(Ok(answer));
            assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NotEligible), "{what}");
            assert!(w.minted().is_empty() && w.reports().is_empty(), "{what}");
        }
    }
}

#[test]
fn an_unknown_asker_is_refused_and_never_reported() {
    let mut answers = vec![Ok(identity(Membership::Unknown))];
    answers.extend(IdentityRefusal::ALL.map(|why| Ok(guardd::Answer::Refused { why })));
    for answer in answers {
        let w = World::new().answering(answer.clone());
        assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NotEligible), "{answer:?}");
        assert!(w.minted().is_empty() && w.reports().is_empty(), "{answer:?}");
        assert_eq!(w.grants.reads.get(), 0);
    }
}

#[test]
fn another_accounts_helper_is_refused_even_when_guardd_answers_outside() {
    let w = World::new();
    assert_eq!(w.decide(OWNER + 1, moved_in()), refused(Reason::NothingGranted));
    assert!(w.minted().is_empty() && w.reports().is_empty());
}

/// A set-user-ID copy of the helper run by another account has the
/// owner's effective user but its own real one, and is refused as another
/// account's helper is; so is the reverse. Only both being the owner is
/// served.
#[test]
fn the_owner_must_be_both_the_real_and_the_effective_user() {
    for (ruid, euid) in [(OWNER + 1, OWNER), (OWNER, OWNER + 1)] {
        let w = World::new();
        assert_eq!(w.decide_as(peer_as(ruid, euid), moved_in()), refused(Reason::NothingGranted), "ruid {ruid}, euid {euid}");
        assert!(w.minted().is_empty() && w.reports().is_empty());
    }
    assert!(matches!(World::new().decide_as(peer_as(OWNER, OWNER), moved_in()), Answer::Granted { .. }));
}

/// The owner must be the asker's audit user
/// too, the one its login gave it, so the owner's own helper started with
/// `sudo -u` from another account's login is refused, and so is one with
/// no audit user, as a process started outside every login has.
#[test]
fn the_owner_must_be_the_askers_audit_user_too() {
    for auid in [OWNER + 1, 0, u32::MAX] {
        let mut asker = peer(OWNER);
        asker.token.users.auid = auid;
        let w = World::new();
        assert_eq!(w.decide_as(asker, moved_in()), refused(Reason::NothingGranted), "audit user {auid}");
        assert!(w.minted().is_empty() && w.reports().is_empty());
        assert_eq!(has_no_audit_user(&asker.token), auid == NO_AUDIT_USER, "audit user {auid}");
    }
    assert!(matches!(World::new().decide_as(peer(OWNER), moved_in()), Answer::Granted { .. }));
    assert!(!has_no_audit_user(&peer(OWNER).token));
}

/// A credential that records its owner's
/// GeneratedUID is served only while the user database gives the asker's
/// user ID that same one, so a later account given the owner's user ID is
/// refused, as is any asker where none can be read. One recorded before
/// GeneratedUIDs were is served by user ID alone.
#[test]
fn a_recorded_generated_uid_must_be_the_askers_own() {
    let recorded = Credential { owner_guid: Some(GUID.into()), ..credential(Some(OWNER), Some(moved_in())) };
    let w = World::new().with_store(Ok(Some(recorded.clone())));
    assert!(matches!(w.decide(OWNER, moved_in()), Answer::Granted { .. }));
    for now in [Some("0A1B2C3D-4E5F-4061-8728-394A5B6C7D8F".to_owned()), None] {
        let mut w = World::new().with_store(Ok(Some(recorded.clone())));
        w.accounts = FakeAccounts(now.clone());
        assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NothingGranted), "{now:?}");
        assert!(w.minted().is_empty() && w.reports().is_empty());
    }
    let mut w = World::new();
    w.accounts = FakeAccounts(None);
    assert!(matches!(w.decide(OWNER, moved_in()), Answer::Granted { .. }), "none recorded, so the user ID alone");
}

#[test]
fn a_missing_credential_or_an_old_entry_is_served_to_nobody() {
    for store in [
        Ok(None),
        Ok(Some(credential(None, None))),
        Ok(Some(credential(Some(OWNER), None))),
        Ok(Some(credential(None, Some(moved_in())))),
    ] {
        let w = World::new().with_store(store.clone());
        assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NothingGranted), "{store:?}");
        assert!(w.minted().is_empty() && w.reports().is_empty());
    }
    let w = World::new().with_store(Err(StoreError));
    assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::Unavailable));
}

#[test]
fn a_session_with_no_grant_is_refused_and_reported_exactly_once() {
    for file in [None, Some(r#"{"version":1,"grants":[]}"#), Some(" { \"grants\" : [ ], \"version\" : 1 }\n")] {
        let w = World::new().in_session(AgentKind::ClaudeCode).with_grants(Ok(file.map(str::to_owned)));
        assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NothingGranted), "{file:?}");
        assert_eq!(w.reports(), [(peer(OWNER).token.fields(), Refusal::NoGrant)], "{file:?}");
        assert!(w.minted().is_empty());
    }
}

#[test]
fn an_ineligible_session_is_refused_and_reported() {
    let w = World::new().in_session(AgentKind::InstallScript);
    assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NotEligible));
    assert_eq!(w.reports(), [(peer(OWNER).token.fields(), Refusal::NotEligible)]);

    // Refused for its own ineligibility, never for the store's contents.
    let w = World::new().in_session(AgentKind::InstallScript).with_store(Ok(None));
    assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NotEligible));
    assert_eq!(w.reports(), [(peer(OWNER).token.fields(), Refusal::NotEligible)]);
}

#[test]
fn a_grants_file_untrusted_unparsable_or_holding_any_entry_makes_sessions_unavailable() {
    for file in [
        Err(Untrusted),
        Ok(Some("not json".to_owned())),
        Ok(Some(r#"{"version":1}"#.to_owned())),
        Ok(Some(r#"{"version":2,"grants":[]}"#.to_owned())),
        Ok(Some(r#"{"version":1,"grants":[],"extra":true}"#.to_owned())),
        Ok(Some(r#"{"version":1,"grants":[{}]}"#.to_owned())),
        Ok(Some(r#"{"version":1,"grants":[null]}"#.to_owned())),
    ] {
        let w = World::new().in_session(AgentKind::ClaudeCode).with_grants(file.clone());
        assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::Unavailable), "{file:?}");
        assert!(w.minted().is_empty() && w.reports().is_empty(), "{file:?}");

        let developer = World::new().with_grants(file.clone());
        assert!(matches!(developer.decide(OWNER, moved_in()), Answer::Granted { .. }), "the developer is still served: {file:?}");
    }
}

#[test]
fn a_refusal_for_the_developer_is_never_reported() {
    for (w, requested) in [
        (World::new(), aws("decoy-role")),
        (World::new().with_store(Ok(None)), moved_in()),
        (World::new(), Scope::Ssh(SshScope { principals: vec!["deploy".into()] })),
    ] {
        assert!(matches!(w.decide(OWNER, requested.clone()), Answer::Refused { .. }), "{requested:?}");
        assert!(w.reports().is_empty(), "{requested:?}");
    }
}

#[test]
fn a_failed_report_never_changes_the_answer() {
    let mut w = World::new().in_session(AgentKind::ClaudeCode);
    w.guardd.report_answer = Err(Unreachable);
    assert_eq!(w.decide(OWNER, moved_in()), refused(Reason::NothingGranted));
    assert_eq!(w.reports().len(), 1);
}

#[test]
fn an_ssh_ask_is_refused_before_guardd_is_asked() {
    let w = World::new();
    assert_eq!(w.decide(OWNER, Scope::Ssh(SshScope { principals: vec!["deploy".into()] })), refused(Reason::Unavailable));
    assert!(w.guardd.asked.borrow().is_empty());
}

#[test]
fn the_store_secret_reaches_no_answer_or_report() {
    let aws_store = Ok(Some(credential(Some(OWNER), Some(aws("decoy-role")))));
    let cases = [
        (World::new(), moved_in()),
        (World::new().with_store(aws_store.clone()), aws("decoy-role")),
        (World::new(), aws("decoy-role")),
        (World::new().in_session(AgentKind::ClaudeCode), moved_in()),
        (World::new().in_session(AgentKind::InstallScript), moved_in()),
        (World::new().in_session(AgentKind::ClaudeCode).with_grants(Err(Untrusted)), moved_in()),
        (World::new().answering(Ok(identity(Membership::Unknown))), moved_in()),
    ];
    for (w, requested) in cases {
        for euid in [OWNER, OWNER + 1] {
            let a = w.decide(euid, requested.clone());
            let line = answer_line(&a).unwrap();
            for text in [line, format!("{a:?}"), format!("{:?}", w.reports())] {
                assert!(!text.contains(DECOY), "{text}");
            }
            if let Answer::Granted { issued, .. } = &a {
                let parts = match issued {
                    Issued::GitHub { token } => vec![token.clone()],
                    Issued::Aws { access_key_id, secret_access_key, session_token } => vec![access_key_id.clone(), secret_access_key.clone(), session_token.clone()],
                };
                assert!(parts.iter().all(|p| !p.contains(DECOY)));
            }
        }
    }
}

#[test]
fn stand_in_secrets_carry_the_prefix_and_32_hex_characters_and_differ_between_calls() {
    let token = |i: Issued| match i {
        Issued::GitHub { token } => token,
        other => panic!("{other:?}"),
    };
    let first = token(StandIn.mint(&moved_in()).unwrap());
    let second = token(StandIn.mint(&moved_in()).unwrap());
    assert_stand_in(&first);
    assert_stand_in(&second);
    assert_ne!(first, second);

    let Issued::Aws { access_key_id, secret_access_key, session_token } = StandIn.mint(&aws("decoy-role")).unwrap() else { panic!("not AWS") };
    for s in [&access_key_id, &secret_access_key, &session_token] {
        assert_stand_in(s);
    }
    assert!(access_key_id != secret_access_key && secret_access_key != session_token && access_key_id != session_token);

    assert_eq!(StandIn.mint(&Scope::Ssh(SshScope { principals: vec!["deploy".into()] })), Err(NotIssued));
}

#[test]
fn expiry_is_the_providers_lifetime_capped_by_the_judgements_own() {
    let at = |secs: u64| Expiry::new(unix(now()) + secs);
    assert_eq!(expiry(Provider::GitHub, now(), None), at(3600));
    assert_eq!(expiry(Provider::Aws, now(), None), at(900));
    assert_eq!(expiry(Provider::GitHub, now(), Some(now() + Duration::from_secs(60))), at(60), "an earlier cap wins");
    assert_eq!(expiry(Provider::Aws, now(), Some(now() + Duration::from_secs(60))), at(60));
    assert_eq!(expiry(Provider::GitHub, now(), Some(now() + Duration::from_secs(7200))), at(3600), "a later cap changes nothing");
    assert_eq!(expiry(Provider::Aws, now(), Some(now() + Duration::from_millis(60_900))), at(60), "a cap within a second rounds down");
    assert_eq!(expiry(Provider::Ssh, now(), None), None);
    assert_eq!(expiry(Provider::GitHub, UNIX_EPOCH, Some(UNIX_EPOCH)), None, "never the zero git reads as no expiry");
}

#[test]
fn every_policy_refusal_has_a_wire_reason() {
    for r in Refusal::ALL {
        let want = if r == Refusal::NotEligible { Reason::NotEligible } else { Reason::NothingGranted };
        assert_eq!(reason_for(r), want, "{r:?}");
    }
}

#[test]
fn only_an_empty_version_1_grants_file_holds_no_grant() {
    assert!(holds_no_grant(r#"{"version":1,"grants":[]}"#));
    assert!(holds_no_grant("{ \"grants\": [], \"version\": 1 }\n"));
    for text in ["", "{}", "[]", r#"{"version":1}"#, r#"{"grants":[]}"#, r#"{"version":2,"grants":[]}"#, r#"{"version":1,"grants":[1]}"#, r#"{"version":1,"grants":{}}"#] {
        assert!(!holds_no_grant(text), "{text}");
    }
}

#[test]
fn the_three_peer_reads_must_name_one_process() {
    let k = ProcessKey { pid: 4242, generation: 9 };
    assert!(peer_consistent([k; 3]));
    for i in 0..3 {
        for other in [ProcessKey { pid: 4243, ..k }, ProcessKey { generation: 10, ..k }] {
            let mut keys = [k; 3];
            keys[i] = other;
            assert!(!peer_consistent(keys), "position {i}: {other:?}");
        }
    }
}

/// Granted, refused by the policy and refused before it: whichever way a
/// decision goes, no freed memory still holds the store's secret.
#[test]
fn a_decision_leaves_none_of_the_stores_secret_in_freed_memory() {
    let worlds = [
        ("the developer", World::new(), OWNER),
        ("another account", World::new(), OWNER + 1),
        ("a session", World::new().in_session(AgentKind::ClaudeCode), OWNER),
        ("an unusable grants file", World::new().in_session(AgentKind::ClaudeCode).with_grants(Err(Untrusted)), OWNER),
    ];
    for (who, w, euid) in worlds {
        let seen = crate::wipe::freed::holding(DECOY, || drop(w.decide(euid, moved_in())));
        assert_eq!(seen, 0, "{who}");
    }
}
