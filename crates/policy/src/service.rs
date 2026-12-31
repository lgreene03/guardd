//! A session asked a system service to act, rule R-034 (not built into a
//! daemon). The system does some of what a session may not do
//! itself: it registers a login item or a launch item when asked, and its
//! services act for whoever connects. Endpoint Security reports these only
//! once they are made (`es_event_btm_launch_item_add_t`, `_remove_t` and
//! `es_event_xpc_connect_t` are notify only), and no event names who asked a
//! system service on the developer's behalf, so Guard cannot refuse them
//! without refusing what the developer asks of the same services. This
//! module's decisions therefore only tell, and only about a session: a
//! caller outside every session is never told of, and nothing here is ever a
//! refusal.
//!
//! What is told, once for a session and an item or a service while `guardd`
//! runs: a background task item added or removed with a session as the
//! instigator, whatever its type, a type Guard does not know as well; and a
//! session's connection to an XPC service on a short list, which holds only
//! names a probe has shown a session reaches the system's work by. The list
//! is empty until the probe has run (`deputy-probe.sh`, its step p52), and a
//! test holds it to the probe's recorded facts.

use std::collections::{HashSet, VecDeque};

use model::{AgentTag, Verdict};

use crate::Decision;

pub const RULE: &str = "R-034";

/// Why a session's item or connection is told, in one sentence.
pub const REASON: &str = "a session asked a system service to act, which Guard hears of only once it is done";

/// What every notice of the rule says, after what was asked for: Guard could
/// not refuse it, and what the developer can do.
pub const TOLD: &str = "Guard cannot refuse this one, since the system only reports it after it is made; if it was not meant, remove it in System Settings and tell the agent not to do it";

/// The types of a background task item as Endpoint Security's header names
/// them, and how each is said.
pub const ITEM_TYPES: [(&str, &str); 5] = [
    ("user_item", "a user item"),
    ("app", "an application"),
    ("login_item", "a login item"),
    ("agent", "a launch agent"),
    ("daemon", "a launch daemon"),
];

/// How a type of item is said, or none for a type not named above.
pub fn item_kind(item_type: &str) -> Option<&'static str> {
    ITEM_TYPES.iter().find(|(name, _)| *name == item_type).map(|(_, words)| *words)
}

/// How an item is said where its type may be one Guard does not know: the
/// type is never repeated, since it is no name of the session's choosing but
/// is not Guard's to vouch for either.
pub fn item_phrase(item_type: &str) -> &'static str {
    item_kind(item_type).unwrap_or("an item of a kind Guard does not know")
}

/// The XPC services whose connection by a session is told: only names a
/// probe saw a session reach the system's work by, none until it has run.
pub const LISTED: [&str; 0] = [];

/// A notice told: the rule, never a refusal.
fn told() -> Decision {
    Decision { would: Verdict::Log, rule: Some(RULE), reason: REASON }
}

/// The session a notice is kept for: the outermost, as a script inside an
/// agent is the agent's, so that a session cannot have one told twice by
/// starting scripts.
fn root_session(tag: &AgentTag) -> &str {
    tag.outer.as_ref().map_or(tag.session.as_str(), |o| o.session.as_str())
}

/// What a notice is about, for a session: added or removed, or a service.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Subject {
    Added(String),
    Removed(String),
    Service(String),
}

/// The notices already told, each for a session and a subject, the newest
/// `cap` of them, so that what is kept is bounded however many a session
/// makes. Past the cap the oldest is let go, and one told long ago may be told
/// again; nothing is hidden, since a notice is noted only when it is told.
pub struct Notices {
    cap: usize,
    seen: HashSet<(String, Subject)>,
    order: VecDeque<(String, Subject)>,
}

impl Notices {
    pub fn new(cap: usize) -> Notices {
        Notices { cap, seen: HashSet::new(), order: VecDeque::new() }
    }

    /// How many are kept.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Whether this is the first of its kind for `caller`'s session, which it
    /// is then noted for.
    fn first(&mut self, caller: &AgentTag, subject: Subject) -> bool {
        let key = (root_session(caller).to_owned(), subject);
        if !self.seen.insert(key.clone()) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// A background task item `item`, added or removed with `caller` as its
    /// instigator: told the first time for the session and the item, whatever
    /// its type, a type Guard does not know included, since the type decides
    /// only how it is said ([`item_phrase`]); never for a caller in no
    /// session, and never a refusal.
    pub fn item(&mut self, caller: Option<&AgentTag>, item: &str, added: bool) -> Decision {
        let Some(tag) = caller else { return Decision::ALLOW };
        let subject = if added { Subject::Added(item.to_owned()) } else { Subject::Removed(item.to_owned()) };
        if self.first(tag, subject) { told() } else { Decision::ALLOW }
    }

    /// A connection by `caller` to the XPC service `service`, which is on
    /// `listed`: told the first time for the session and the service; any
    /// other service, and a caller in no session, never.
    pub fn connect_in(&mut self, caller: Option<&AgentTag>, service: &str, listed: &[&str]) -> Decision {
        let Some(tag) = caller else { return Decision::ALLOW };
        if !listed.contains(&service) {
            return Decision::ALLOW;
        }
        if self.first(tag, Subject::Service(service.to_owned())) { told() } else { Decision::ALLOW }
    }

    /// [`Notices::connect_in`] with the rule's own list.
    pub fn connect(&mut self, caller: Option<&AgentTag>, service: &str) -> Decision {
        self.connect_in(caller, service, &LISTED)
    }
}

/// What a notice of an item says, plain and with no apostrophe, so that it
/// reads the same on every platform: an example for the words of `guard`.
pub fn item_words(item_type: &str, added: bool) -> String {
    let did = if added { "register" } else { "remove" };
    format!("a session asked the system to {did} {}, which can run a program later. {TOLD}", item_phrase(item_type))
}

/// What a notice of a connection says.
pub fn connect_words() -> String {
    format!("a session connected to a system service Guard watches, which acts for whoever asks it. {TOLD}")
}

#[cfg(test)]
mod tests {
    use model::{AgentKind, Outer, ProcessToken};

    use super::*;

    fn tag(kind: AgentKind, pid: u32, outer: Option<&AgentTag>) -> AgentTag {
        AgentTag { kind, session: format!("{pid}.1"), root_token: ProcessToken::for_test(pid, 1), outer: outer.map(|o| Outer { kind: o.kind, session: o.session.clone(), outside: None }) }
    }

    const LIST: [&str; 2] = ["com.example.one", "com.example.two"];

    /// Outside every session nothing is told, whatever the item or the
    /// service, and the asking notes nothing: a session's first is still told.
    #[test]
    fn outside_a_session_nothing_is_told_and_nothing_is_noted() {
        let mut n = Notices::new(16);
        for added in [true, false] {
            assert_eq!(n.item(None, "file:///x", added), Decision::ALLOW, "{added}");
        }
        assert_eq!(n.connect_in(None, LIST[0], &LIST), Decision::ALLOW);
        assert!(n.is_empty(), "no notice was noted");
        let agent = tag(AgentKind::ClaudeCode, 100, None);
        assert_eq!(n.item(Some(&agent), "file:///x", true).rule, Some(RULE));
        assert_eq!(n.connect_in(Some(&agent), LIST[0], &LIST).rule, Some(RULE));
    }

    /// An add or a remove is told once for a session and an item, and a
    /// repeat is not; another item, another session, and the other of add and
    /// remove each are told.
    #[test]
    fn an_item_is_told_once_for_a_session_and_an_item() {
        let mut n = Notices::new(16);
        let a = tag(AgentKind::ClaudeCode, 100, None);
        let b = tag(AgentKind::Codex, 200, None);
        let told = |d: Decision| d.would == Verdict::Log && d.rule == Some(RULE);
        assert!(told(n.item(Some(&a), "file:///one", true)));
        assert!(!told(n.item(Some(&a), "file:///one", true)), "a repeat, as the header says an add can be");
        assert!(told(n.item(Some(&a), "file:///one", false)), "its removal");
        assert!(!told(n.item(Some(&a), "file:///one", false)));
        assert!(told(n.item(Some(&a), "file:///two", true)), "another item");
        assert!(told(n.item(Some(&b), "file:///one", true)), "another session");
    }

    /// A script inside an agent shares the agent's notices, so starting
    /// scripts does not have an item told again.
    #[test]
    fn a_script_inside_an_agent_shares_the_agents_notices() {
        let mut n = Notices::new(16);
        let agent = tag(AgentKind::ClaudeCode, 100, None);
        let script = tag(AgentKind::InstallScript, 150, Some(&agent));
        let other_script = tag(AgentKind::InstallScript, 160, Some(&agent));
        assert_eq!(n.item(Some(&agent), "file:///x", true).rule, Some(RULE));
        assert_eq!(n.item(Some(&script), "file:///x", true), Decision::ALLOW);
        assert_eq!(n.item(Some(&other_script), "file:///x", true), Decision::ALLOW);
    }

    /// An item of a type outside the known set is told, not dropped, and
    /// said without repeating the type.
    #[test]
    fn an_item_of_an_unknown_type_is_told_not_dropped() {
        let mut n = Notices::new(16);
        let a = tag(AgentKind::ClaudeCode, 100, None);
        for (item_type, _) in ITEM_TYPES {
            assert!(item_kind(item_type).is_some());
        }
        let d = n.item(Some(&a), "file:///new", true);
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)));
        assert_eq!(item_kind("a type from a later macOS"), None);
        let words = item_words("a type from a later macOS <b>", true);
        assert!(words.contains("an item of a kind Guard does not know") && !words.contains("later macOS") && !words.contains('<'), "{words}");
    }

    /// Nothing in the rule is ever a refusal, for any caller, item, service
    /// or order of asking.
    #[test]
    fn nothing_is_ever_a_refusal() {
        let mut n = Notices::new(3);
        let agent = tag(AgentKind::ClaudeCode, 100, None);
        let login = tag(AgentKind::Remote, 300, None);
        let script = tag(AgentKind::InstallScript, 150, Some(&agent));
        for caller in [None, Some(&agent), Some(&login), Some(&script)] {
            for round in 0..3 {
                for added in [true, false] {
                    let d = n.item(caller, &format!("file:///item{round}"), added);
                    assert_ne!(d.would, Verdict::Deny);
                }
                let d = n.connect_in(caller, LIST[round % 2], &LIST);
                assert_ne!(d.would, Verdict::Deny);
            }
        }
    }

    /// Only a service on the list is told, and by default the list is the
    /// rule's own, which holds no name until a probe has shown some.
    #[test]
    fn only_a_listed_service_is_told() {
        let mut n = Notices::new(16);
        let a = tag(AgentKind::ClaudeCode, 100, None);
        assert_eq!(n.connect_in(Some(&a), "com.example.unlisted", &LIST), Decision::ALLOW);
        assert_eq!(n.connect_in(Some(&a), LIST[1], &LIST).rule, Some(RULE));
        assert_eq!(n.connect_in(Some(&a), LIST[1], &LIST), Decision::ALLOW, "once for the session and the service");
        assert_eq!(n.connect_in(Some(&a), LIST[0], &LIST).rule, Some(RULE), "another service");
        assert_eq!(n.connect(Some(&a), LIST[0]), Decision::ALLOW, "the rule's own list does not name it");
    }

    /// What is kept is bounded: a session making a notice for each of many
    /// items cannot grow it past its cap, and the oldest, let go, is told
    /// again.
    #[test]
    fn what_is_kept_is_bounded() {
        let mut n = Notices::new(4);
        let a = tag(AgentKind::ClaudeCode, 100, None);
        for i in 0..50 {
            assert_eq!(n.item(Some(&a), &format!("file:///item{i}"), true).rule, Some(RULE));
            assert!(n.len() <= 4, "{} kept after {i}", n.len());
        }
        assert_eq!(n.item(Some(&a), "file:///item0", true).rule, Some(RULE), "the oldest is told again");
        assert_eq!(n.item(Some(&a), "file:///item49", true), Decision::ALLOW, "the newest is not");
    }

    /// The rule's list holds only names a probe recorded. No probe's facts are
    /// recorded yet and the list is empty; a name added to it needs them, and
    /// without the file this fails.
    #[test]
    fn the_list_holds_only_names_the_probe_saw() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/recorded/deputy-probe/facts.txt");
        for name in LISTED {
            let facts = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{name} is on the list, and {path}: {e}"));
            assert!(facts.contains(name), "{name} is on the list, and no recorded fact of the probe holds it");
        }
    }

    /// The words are plain: ASCII, no doubled space, no apostrophe or quote,
    /// each naming the rule's advice.
    #[test]
    fn the_words_are_plain() {
        let mut all = vec![REASON.to_owned(), TOLD.to_owned(), connect_words()];
        for (item_type, _) in ITEM_TYPES {
            for added in [true, false] {
                all.push(item_words(item_type, added));
            }
        }
        all.push(item_words("something else", true));
        for w in &all {
            assert!(w.is_ascii() && !w.contains("  ") && !w.contains('\'') && !w.contains('"') && !w.contains('\n'), "{w}");
        }
        assert!(connect_words().ends_with(TOLD));
        assert!(item_words("agent", true).contains("a launch agent") && item_words("agent", false).contains("remove"));
    }

    /// The rule's number is its own.
    #[test]
    fn the_rule_has_its_own_number() {
        assert_eq!(RULE, "R-034");
        assert_ne!(RULE, crate::reach::RULE);
        assert_ne!(RULE, crate::outside::OTHER_APP_RULE);
    }
}
