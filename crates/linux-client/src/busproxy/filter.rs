//! What the proxy lets through, an allowlist with everything else refused.
//! From the client: the bus's
//! own `Hello`, `AddMatch`, `RemoveMatch`, `GetNameOwner` and
//! `NameHasOwner` for names it may see, never `StartServiceByName` passed
//! on, answered as the bus answers only for an allowed name already owned;
//! the desktop's notifications, `Notify`,
//! `CloseNotification`, `GetCapabilities` and `GetServerInformation`
//! (the Desktop Notifications Specification, "D-Bus Protocol"); and the
//! Secret Service's calls that read an item, each only once `guardd-linux`
//! has said the caller is that item's own tool (the Secret Service API,
//! "org.freedesktop.Secret.Service" and "org.freedesktop.Secret.Item").
//! Never a name's ownership, monitoring or eavesdropping, nor a change to
//! the environment services start with. To the client: replies to its own
//! calls, which the relay routes, and signals only from a name it may
//! reach. The decisions are pure, built and tested on every system.

use std::collections::HashMap;

use super::message::{Kind, Message, Value};
use crate::bus_wire::{Attributes, Refusal, Refused};

/// The bus itself.
pub const BUS: &str = "org.freedesktop.DBus";
pub const BUS_PATH: &str = "/org/freedesktop/DBus";
/// The desktop's notification service, its object and interface (the
/// Desktop Notifications Specification, "Basic Design").
pub const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
pub const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
/// The Secret Service, its object and interfaces (the Secret Service API,
/// "Object Paths").
pub const SECRETS: &str = "org.freedesktop.secrets";
pub const SECRETS_PATH: &str = "/org/freedesktop/secrets";
pub const SECRET_SERVICE: &str = "org.freedesktop.Secret.Service";
pub const SECRET_ITEM: &str = "org.freedesktop.Secret.Item";
pub const SECRET_SESSION: &str = "org.freedesktop.Secret.Session";
pub const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The services a session may reach. Never one of [`NEVER`].
pub const ALLOWED: [&str; 2] = [NOTIFICATIONS, SECRETS];

/// Names, each with every name below it, that are never let through,
/// whatever is added to [`ALLOWED`] later: the user manager, the terminal
/// services, Flatpak and the portals, each of which starts programs for
/// its caller; and services that run code or hand out credentials, dconf's
/// writer, whose settings name the commands of key bindings, GNOME Online
/// Accounts, KWallet, Plasma's shell and KRunner. Everything not allowed is
/// refused already; this list keeps an addition from naming one of these.
/// Shown: the user manager owns `org.freedesktop.systemd1`. GNOME's terminal
/// service and Flatpak's are confirmed from Ubuntu's own package files and
/// manual page rather than recalled; the others' names are unverified.
pub const NEVER: [&str; 15] = [
    "org.freedesktop.systemd1",
    "org.freedesktop.Flatpak",
    "org.freedesktop.portal",
    "org.freedesktop.impl.portal",
    "org.gnome.Terminal",
    "org.gnome.Console",
    "org.gnome.Shell",
    "org.kde.konsole",
    "org.kde.klauncher5",
    "ca.desrt.dconf",
    "org.gnome.OnlineAccounts",
    "org.kde.kwalletd5",
    "org.kde.kwalletd6",
    "org.kde.plasmashell",
    "org.kde.krunner",
];

/// The names whose owner the proxy follows: those allowed, and those of
/// [`NEVER`] a single name stands for, so that a call to an owner's unique
/// name is judged as a call to the name it owns.
pub const TRACKED: [&str; 7] = [
    NOTIFICATIONS,
    SECRETS,
    "org.freedesktop.systemd1",
    "org.freedesktop.Flatpak",
    "org.freedesktop.portal.Flatpak",
    "org.freedesktop.portal.Desktop",
    "org.gnome.Terminal",
];

/// The error a refused call is answered with.
pub const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
/// The error a call to an allowed method with the wrong arguments is
/// answered with, as the bus answers one.
pub const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
/// The errors the bus answers a match rule it cannot read with, and a
/// second Hello.
pub const MATCH_RULE_INVALID: &str = "org.freedesktop.DBus.Error.MatchRuleInvalid";
pub const FAILED: &str = "org.freedesktop.DBus.Error.Failed";

/// Who owns each tracked name now, as the relay has read it from the bus.
#[derive(Clone, Debug, Default)]
pub struct Owners {
    by_name: HashMap<String, String>,
}

/// What a client's message is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Passed on. `hello` for the first, whose reply names the client;
    /// `owner_of` for a question of who owns a tracked name, whose answer
    /// the relay reads too.
    Forward { hello: bool, owner_of: Option<&'static str> },
    /// Refused, answered with [`ACCESS_DENIED`] and told.
    Refuse(Refusal),
    /// Answered by the proxy and not passed on: with nothing, or with an
    /// error that is no refusal of Guard's.
    Reply(Local),
    /// Passed on only once the items are looked up and `guardd-linux` has
    /// said the caller is their own tool.
    Secret(SecretCheck),
    /// A notification's Notify or CloseNotification, passed on only in its
    /// narrow form ([`notification`]), judged against the notifications
    /// the connection posted.
    Notification,
    /// `StartServiceByName` of an allowed name, never passed on: answered
    /// as the bus answers for a name already owned once the bus says it is
    /// owned now, and refused as `refusal` says when it is not, since the
    /// bus would then start what a service file names.
    Running { name: &'static str, refusal: Refusal },
    /// Dropped, unanswered: a reply or error from a client no call reaches.
    Drop,
    /// The connection is closed, as the bus would close it.
    Close(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Local {
    Done,
    Error { name: &'static str, text: String },
}

/// What the Secret Service call reaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretCheck {
    /// The service at all, as opening a session does.
    Any,
    /// The items a search with these attributes finds.
    Query(Attributes),
    /// These items, by their object paths.
    Items(Vec<String>),
}

// ---- implementation ----

impl Owners {
    /// `name` owned by `owner` now, or by no one.
    pub fn set(&mut self, name: &str, owner: Option<&str>) {
        match owner.filter(|o| !o.is_empty()) {
            Some(o) => {
                self.by_name.insert(name.to_owned(), o.to_owned());
            }
            None => {
                self.by_name.remove(name);
            }
        }
    }

    #[cfg(test)]
    pub fn owner(&self, name: &str) -> Option<&str> {
        self.by_name.get(name).map(String::as_str)
    }

    /// The tracked names the connection `unique` owns, sorted.
    pub fn names_of(&self, unique: &str) -> Vec<&str> {
        let mut v: Vec<&str> = self.by_name.iter().filter(|(_, o)| o.as_str() == unique).map(|(n, _)| n.as_str()).collect();
        v.sort_unstable();
        v
    }
}

/// Whether `name` is one of [`NEVER`] or below one.
pub fn never(name: &str) -> bool {
    NEVER.iter().any(|p| name == *p || name.strip_prefix(p).is_some_and(|rest| rest.starts_with('.')))
}

/// Whether `p` is an item's object path: in a collection, or in an alias
/// of one, `/org/freedesktop/secrets/collection/C/I` or
/// `/org/freedesktop/secrets/aliases/A/I` (the Secret Service API, "Object
/// Paths"; an item below an alias is that alias's collection's item).
pub fn is_item_path(p: &str) -> bool {
    let parts: Vec<&str> = p.split('/').collect();
    super::message::valid_path(p)
        && matches!(parts.as_slice(), ["", "org", "freedesktop", "secrets", "collection" | "aliases", c, i] if !c.is_empty() && !i.is_empty())
}

/// Whether `p` is a Secret Service session's object path.
fn is_session_path(p: &str) -> bool {
    let parts: Vec<&str> = p.split('/').collect();
    super::message::valid_path(p) && matches!(parts.as_slice(), ["", "org", "freedesktop", "secrets", "session", s] if !s.is_empty())
}

/// The match rule the proxy adds for itself, so that the bus tells it of
/// every change of `name`'s owner.
pub fn owner_rule(name: &str) -> String {
    format!("type='signal',sender='{BUS}',interface='{BUS}',member='NameOwnerChanged',path='{BUS_PATH}',arg0='{name}'")
}

/// The name a refusal records: a bus name as given, or, for any other
/// string a session gave, a fixed word and its length, so that its record
/// is never too long to tell, nor its words the session's.
fn recorded_name(name: &str) -> String {
    if name.is_empty() || super::message::valid_bus_name(name) { name.to_owned() } else { format!("(not a bus name, {} bytes)", name.len()) }
}

fn refuse(kind: Refused, name: &str, interface: &str, member: &str) -> Verdict {
    Verdict::Refuse(Refusal { kind, name: recorded_name(name), interface: interface.to_owned(), member: member.to_owned() })
}

const FORWARD: Verdict = Verdict::Forward { hello: false, owner_of: None };

fn invalid_args(member: &str) -> Verdict {
    Verdict::Reply(Local::Error { name: INVALID_ARGS, text: format!("{member} was not given the arguments it takes") })
}

/// The one string a call was given, when its signature is `s`.
fn one_string(m: &Message) -> Option<String> {
    if m.fields.signature.as_deref() != Some("s") {
        return None;
    }
    match m.args().ok()?.as_slice() {
        [Value::Str(s)] => Some(s.clone()),
        _ => None,
    }
}

/// A call's first argument when it is a string.
fn first_string(m: &Message) -> Option<String> {
    match m.args().ok()?.first() {
        Some(Value::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

/// A client's message, after its first, judged: passed on, answered,
/// refused, judged against the Secret Service's items, dropped, or the end
/// of the connection. `said_hello` says whether its first message, Hello,
/// has passed.
pub fn judge_call(m: &Message, owners: &Owners, said_hello: bool) -> Verdict {
    let f = &m.fields;
    let (path, interface, member) = (f.path.as_deref().unwrap_or(""), f.interface.as_deref().unwrap_or(""), f.member.as_deref().unwrap_or(""));
    if f.unix_fds.is_some() {
        return Verdict::Close("a message with file descriptors, which were never agreed".into());
    }
    if path == "/org/freedesktop/DBus/Local" || interface == "org.freedesktop.DBus.Local" {
        return Verdict::Close("a message on the reserved local path or interface, for which the bus closes a connection".into());
    }
    match m.kind {
        Kind::MethodCall => {}
        Kind::Signal if said_hello => return refuse(Refused::Signal, f.destination.as_deref().unwrap_or(""), interface, member),
        // No call reaches the client, so it has nothing to answer.
        Kind::MethodReturn | Kind::Error | Kind::Other(_) if said_hello => return Verdict::Drop,
        _ => return Verdict::Close("the first message was not Hello".into()),
    }
    let destination = f.destination.as_deref().unwrap_or("");
    if !said_hello {
        let hello = destination == BUS && path == BUS_PATH && interface == BUS && member == "Hello" && f.signature.as_deref().unwrap_or("").is_empty();
        return if hello { Verdict::Forward { hello: true, owner_of: None } } else { Verdict::Close("the first message was not Hello".into()) };
    }
    if f.interface.is_none() {
        return refuse(Refused::Call, destination, interface, member);
    }
    if destination == BUS {
        return bus_call(m, path, interface, member);
    }
    // A call to a connection's unique name is judged as one to the tracked
    // name it owns, a name never let through first.
    let name = if destination.starts_with(':') {
        let owned = owners.names_of(destination);
        owned.iter().find(|n| never(n)).or_else(|| owned.iter().find(|n| ALLOWED.contains(n))).map_or(destination, |n| *n).to_owned()
    } else {
        destination.to_owned()
    };
    if never(&name) {
        return refuse(Refused::Call, &name, interface, member);
    }
    match name.as_str() {
        NOTIFICATIONS => notifications(m, path, interface, member),
        SECRETS => secrets(m, path, interface, member),
        _ => refuse(Refused::Call, &name, interface, member),
    }
}

/// The bus's own methods.
fn bus_call(m: &Message, path: &str, interface: &str, member: &str) -> Verdict {
    let sig = m.fields.signature.as_deref().unwrap_or("");
    if interface == "org.freedesktop.DBus.Monitoring" {
        return refuse(Refused::Monitor, BUS, interface, member);
    }
    if interface != BUS || path != BUS_PATH {
        return refuse(Refused::Call, BUS, interface, member);
    }
    match member {
        // Hello comes once; the bus answers a second so.
        "Hello" if sig.is_empty() => Verdict::Reply(Local::Error { name: FAILED, text: "Already handled an Hello message".into() }),
        // Eavesdropping by the rule's own key, read as the bus reads it,
        // whatever its quoting; a rule the proxy cannot read is answered
        // as the bus answers one.
        "AddMatch" => match one_string(m).map(|rule| super::matchrule::parse(&rule)) {
            Some(Ok(keys)) if keys.iter().any(|(k, v)| k == "eavesdrop" && v == "true") => refuse(Refused::Monitor, BUS, interface, member),
            Some(Ok(_)) => FORWARD,
            Some(Err(why)) => Verdict::Reply(Local::Error { name: MATCH_RULE_INVALID, text: format!("the rule could not be read: {why}") }),
            None => invalid_args(member),
        },
        "RemoveMatch" => match one_string(m) {
            Some(rule) if TRACKED.iter().any(|n| super::matchrule::same(&rule, &owner_rule(n))) => Verdict::Reply(Local::Done),
            Some(_) => FORWARD,
            None => invalid_args(member),
        },
        "GetNameOwner" | "NameHasOwner" => match one_string(m) {
            Some(n) if n == BUS => FORWARD,
            Some(n) => match ALLOWED.iter().find(|a| **a == n) {
                Some(a) => Verdict::Forward { hello: false, owner_of: (member == "GetNameOwner").then_some(*a) },
                None => refuse(Refused::Call, &n, interface, member),
            },
            None => invalid_args(member),
        },
        // Never passed on, not even for an allowed name: the bus would start
        // whatever a service file names, in a folder the session may write,
        // outside every session. But GLib's proxy for a well-known name asks it
        // as it is made, and gives up on any error but ServiceUnknown
        // (`async_initable_init_second_async` and
        // `async_init_start_service_by_name_cb` in GLib 2.80.0's
        // `gio/gdbusproxy.c`), so an allowed name the bus says is owned now
        // is answered as running, as the bus answers, and nothing is
        // started.
        "StartServiceByName" => {
            if sig != "su" {
                return invalid_args(member);
            }
            match first_string(m) {
                Some(n) => match (ALLOWED.iter().find(|a| **a == n), refuse(Refused::Start, &n, interface, member)) {
                    (Some(a), Verdict::Refuse(refusal)) => Verdict::Running { name: a, refusal },
                    (_, refused) => refused,
                },
                None => invalid_args(member),
            }
        }
        "RequestName" | "ReleaseName" => refuse(Refused::Own, &first_string(m).unwrap_or_else(|| BUS.to_owned()), interface, member),
        "UpdateActivationEnvironment" => refuse(Refused::Environment, BUS, interface, member),
        "Hello" => invalid_args(member),
        _ => refuse(Refused::Call, BUS, interface, member),
    }
}

/// The desktop's notifications: the four calls, at their object; Notify
/// and CloseNotification judged further by what they carry.
fn notifications(m: &Message, path: &str, interface: &str, member: &str) -> Verdict {
    let sig = m.fields.signature.as_deref().unwrap_or("");
    if path != NOTIFICATIONS_PATH || interface != NOTIFICATIONS {
        return refuse(Refused::Call, NOTIFICATIONS, interface, member);
    }
    match (member, sig) {
        ("Notify", "susssasa{sv}i") | ("CloseNotification", "u") => Verdict::Notification,
        ("GetCapabilities", "") | ("GetServerInformation", "") => FORWARD,
        _ => refuse(Refused::Call, NOTIFICATIONS, interface, member),
    }
}

/// The hints a session's notification keeps, each with its type in the
/// Desktop Notifications Specification ("Hints"): none that has the
/// desktop open a file, play a sound or start an application.
pub const HINTS: [(&str, &str); 3] = [("urgency", "y"), ("category", "s"), ("transient", "b")];

/// What every notification a session sends begins with, so that nothing it
/// writes can be read as Guard's.
pub const SESSION_MARK: &str = "From a session: ";
/// The longest summary a session's notification keeps, before the mark.
pub const MAX_SUMMARY: usize = 1024;
/// The longest application name a notification is shown under.
pub const MAX_APP: usize = 64;
/// What a notification is shown under when its program's name is no plain
/// name.
pub const UNNAMED: &str = "a program in a session";

/// The name a session's notification is shown under: its program's own, if
/// that is only ASCII letters, digits and `._-`, which no look-alike letter
/// and no control character is among, at most [`MAX_APP`] long and not
/// claiming to be Guard's; else [`UNNAMED`].
pub fn app_name(program: &str) -> String {
    let plain = !program.is_empty() && program.len() <= MAX_APP && program.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if plain && !claims_guard(program) { program.to_owned() } else { UNNAMED.to_owned() }
}

/// Whether `c` could end a line, move text or hide it where a summary is
/// drawn: a control character, or a format character that sets the
/// direction of text, joins or hides it.
fn forging(c: char) -> bool {
    c.is_control() || matches!(u32::from(c), 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2069 | 0xfeff)
}

/// A summary as a session's notification carries it: the mark first, then
/// the session's words with each forging character a space ([`forging`]),
/// cut at [`MAX_SUMMARY`] bytes at a character's end.
pub fn marked_summary(summary: &str) -> String {
    let mut out = String::with_capacity(SESSION_MARK.len() + summary.len().min(MAX_SUMMARY));
    out.push_str(SESSION_MARK);
    let mut kept = 0;
    for c in summary.chars() {
        let c = if forging(c) { ' ' } else { c };
        kept += c.len_utf8();
        if kept > MAX_SUMMARY {
            break;
        }
        out.push(c);
    }
    out
}

/// Whether an application's name claims to be Guard's, whatever its case,
/// spacing or punctuation.
pub fn claims_guard(app: &str) -> bool {
    let plain: String = app.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect();
    plain.contains("guard")
}

/// A notification call from a session in its narrow form: Notify in no name
/// of Guard's, shown under `program`'s name ([`app_name`]) whatever name the
/// session gave, its summary marked as a session's ([`marked_summary`]), its
/// icon left out, its hints only [`HINTS`], replacing only a notification of
/// `own`, the ones this connection posted, its new arguments;
/// CloseNotification only of one of `own`, None for passed as it is; else the
/// refusal.
pub fn notification(m: &Message, own: &std::collections::HashSet<u32>, program: &str) -> Result<Option<Vec<Value>>, Refusal> {
    let member = m.fields.member.as_deref().unwrap_or("");
    let no = || Refusal { kind: Refused::Notify, name: NOTIFICATIONS.to_owned(), interface: NOTIFICATIONS.to_owned(), member: member.to_owned() };
    let args = m.args().map_err(|_| no())?;
    match (member, args.as_slice()) {
        ("CloseNotification", [Value::U32(id)]) => {
            if own.contains(id) {
                Ok(None)
            } else {
                Err(no())
            }
        }
        ("Notify", [Value::Str(app), Value::U32(replaces), Value::Str(_icon), Value::Str(summary), body, actions, Value::Array(hint_type, hints), timeout]) => {
            if claims_guard(app) || (*replaces != 0 && !own.contains(replaces)) {
                return Err(no());
            }
            let kept = hints
                .iter()
                .filter(|h| match h {
                    Value::Dict(k, v) => match (&**k, &**v) {
                        (Value::Str(k), Value::Variant(t, _)) => HINTS.iter().any(|(name, sig)| name == k && t.signature() == *sig),
                        _ => false,
                    },
                    _ => false,
                })
                .cloned()
                .collect();
            Ok(Some(vec![
                Value::Str(app_name(program)),
                Value::U32(*replaces),
                Value::Str(String::new()),
                Value::Str(marked_summary(summary)),
                body.clone(),
                actions.clone(),
                Value::Array(hint_type.clone(), kept),
                timeout.clone(),
            ]))
        }
        _ => Err(no()),
    }
}

/// The item paths an `ao` argument names, if each is an item's; none at
/// all asks only for the service.
fn items(v: Option<&Value>) -> Option<SecretCheck> {
    let Some(Value::Array(_, paths)) = v else {
        return None;
    };
    if paths.len() > crate::bus_wire::MAX_SETS {
        return None;
    }
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        match p {
            Value::Path(p) if is_item_path(p) => out.push(p.clone()),
            _ => return None,
        }
    }
    Some(if out.is_empty() { SecretCheck::Any } else { SecretCheck::Items(out) })
}

/// The Secret Service: what reads an item, for guardd-linux to judge, and
/// closing a session; everything else refused.
fn secrets(m: &Message, path: &str, interface: &str, member: &str) -> Verdict {
    let sig = m.fields.signature.as_deref().unwrap_or("");
    let no = || refuse(Refused::Secret, SECRETS, interface, member);
    let args = m.args().ok();
    let first = args.as_ref().and_then(|a| a.first());
    let check = match (path == SECRETS_PATH, interface, member, sig) {
        (true, SECRET_SERVICE, "OpenSession", "sv") => Some(SecretCheck::Any),
        (true, SECRET_SERVICE, "SearchItems", "a{ss}") => match first {
            Some(Value::Array(_, entries)) if entries.len() <= crate::bus_wire::MAX_ATTRIBUTES => {
                let mut attrs = Vec::with_capacity(entries.len());
                for e in entries {
                    match e {
                        Value::Dict(k, v) => match (&**k, &**v) {
                            (Value::Str(k), Value::Str(v)) if !k.is_empty() && k.len() <= crate::bus_wire::MAX_TEXT && v.len() <= crate::bus_wire::MAX_TEXT => attrs.push((k.clone(), v.clone())),
                            _ => return no(),
                        },
                        _ => return no(),
                    }
                }
                Some(SecretCheck::Query(attrs))
            }
            _ => None,
        },
        (true, SECRET_SERVICE, "Unlock", "ao") | (true, SECRET_SERVICE, "GetSecrets", "aoo") => items(first),
        (false, SECRET_ITEM, "GetSecret", "o") if is_item_path(path) => Some(SecretCheck::Items(vec![path.to_owned()])),
        (false, PROPERTIES, "Get", "ss") | (false, PROPERTIES, "GetAll", "s") if is_item_path(path) => {
            matches!(first, Some(Value::Str(i)) if i == SECRET_ITEM).then(|| SecretCheck::Items(vec![path.to_owned()]))
        }
        // The Service object's own properties, the collections' paths, for
        // a client that may use the service at all, as libsecret reads them
        // as it starts (as recalled).
        (true, PROPERTIES, "Get", "ss") | (true, PROPERTIES, "GetAll", "s") => matches!(first, Some(Value::Str(i)) if i == SECRET_SERVICE).then_some(SecretCheck::Any),
        (false, SECRET_SESSION, "Close", "") if is_session_path(path) => return FORWARD,
        _ => None,
    };
    match check {
        Some(c) => Verdict::Secret(c),
        None => no(),
    }
}

/// What a message from the bus says of a tracked name's owner: only the
/// bus's own NameOwnerChanged, and only of a tracked name.
pub fn observe(owners: &mut Owners, m: &Message) {
    let f = &m.fields;
    let from_bus = m.kind == Kind::Signal
        && f.sender.as_deref() == Some(BUS)
        && f.path.as_deref() == Some(BUS_PATH)
        && f.interface.as_deref() == Some(BUS)
        && f.member.as_deref() == Some("NameOwnerChanged");
    if !from_bus || f.signature.as_deref() != Some("sss") {
        return;
    }
    if let Ok(args) = m.args()
        && let [Value::Str(name), Value::Str(_), Value::Str(new)] = args.as_slice()
        && TRACKED.contains(&name.as_str())
    {
        owners.set(name, Some(new));
    }
}

/// Whether a message from the bus that is no reply to the client's own
/// call passes to it: a signal from the bus about a name it may see or
/// about itself, or one from a notification service on its own interface
/// about a notification of `own_ids`, the ones the client posted. Never a
/// call: none is let through to it.
pub fn passes_to_client(m: &Message, owners: &Owners, own_name: Option<&str>, own_ids: &std::collections::HashSet<u32>) -> bool {
    if m.kind != Kind::Signal {
        return false;
    }
    let f = &m.fields;
    let (path, interface, member) = (f.path.as_deref().unwrap_or(""), f.interface.as_deref().unwrap_or(""), f.member.as_deref().unwrap_or(""));
    let sender = f.sender.as_deref().unwrap_or("");
    if sender == BUS {
        if path != BUS_PATH || interface != BUS {
            return false;
        }
        let first = first_string(m);
        return match member {
            "NameOwnerChanged" => first.is_some_and(|n| ALLOWED.contains(&n.as_str())),
            "NameAcquired" | "NameLost" => first.is_some_and(|n| Some(n.as_str()) == own_name),
            _ => false,
        };
    }
    // The service's signals about a notification, each naming it first,
    // only to the connection that posted it.
    let about_own = matches!(member, "NotificationClosed" | "ActionInvoked" | "ActivationToken") && matches!(m.args().ok().as_deref(), Some([Value::U32(id), ..]) if own_ids.contains(id));
    owners.names_of(sender).contains(&NOTIFICATIONS) && interface == NOTIFICATIONS && path == NOTIFICATIONS_PATH && about_own
}

/// The words of a refusal's error, for the session's program to show:
/// Guard's, the rule, why, and to stop. An agent reads them as often as a
/// person does, so they name no way to have it done.
pub fn refusal_text(r: &Refusal) -> String {
    let rule = crate::bus_wire::rule_of(r.kind, &r.name);
    let what = match r.kind {
        Refused::Call if r.name == crate::bus_wire::USER_MANAGER => {
            "a session may not have the user manager, org.freedesktop.systemd1, start, stop or change anything".to_owned()
        }
        Refused::Call => {
            let target = if r.member.is_empty() { r.name.clone() } else { format!("{} ({}.{})", r.name, r.interface, r.member) };
            format!(
                "from a session, the session bus reaches only the desktop's notifications, and the Secret Service only from a credential's own tool; {target} is neither"
            )
        }
        Refused::Own => "a session may not own a name on the session bus, since it could then stand in for a service".to_owned(),
        Refused::Monitor => "a session may not watch other programs' messages on the session bus".to_owned(),
        Refused::Start => "a session may not have the session bus start a service, which the user manager starts outside the session".to_owned(),
        Refused::Environment => "a session may not change the environment the session bus starts services with".to_owned(),
        Refused::Signal => "a session may not send signals on the session bus".to_owned(),
        Refused::Secret => {
            "from a session, only a credential's own tool reads its own items in the Secret Service, and no tool stores, removes, locks or unlocks a collection, or asks for a password".to_owned()
        }
        Refused::Notify => {
            "a session may not post a notification in Guard's name, nor one past 64 KiB, nor replace or close a notification it did not post".to_owned()
        }
    };
    format!("Guard refused this call from a session ({rule}): {what}. {}", control::hooks::STOP)
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus_wire::rule_of;
    use super::super::message::{Type, signature_of};
    use super::super::message::testing::{call, signal};
    use std::collections::HashSet;

    fn hello() -> Message {
        call(BUS, BUS_PATH, BUS, "Hello", &[])
    }

    fn judged(m: &Message) -> Verdict {
        let mut o = Owners::default();
        o.set(NOTIFICATIONS, Some(":1.9"));
        o.set(SECRETS, Some(":1.12"));
        o.set("org.freedesktop.systemd1", Some(":1.3"));
        judge_call(m, &o, true)
    }

    fn refused(m: &Message) -> Refusal {
        match judged(m) {
            Verdict::Refuse(r) => r,
            v => panic!("{:?} {:?}: {v:?}", m.fields.destination, m.fields.member),
        }
    }

    fn s(v: &str) -> Value {
        Value::Str(v.into())
    }

    #[test]
    fn nothing_allowed_is_ever_one_of_the_names_never_let_through() {
        for a in ALLOWED {
            assert!(!never(a), "{a}");
        }
        for n in ["org.freedesktop.systemd1", "org.freedesktop.portal.Flatpak", "org.freedesktop.portal.Desktop", "org.freedesktop.Flatpak", "org.gnome.Terminal", "org.gnome.Terminal.Factory0"] {
            assert!(never(n), "{n}");
        }
        // Services that run code or hand out credentials.
        for n in ["ca.desrt.dconf", "org.gnome.OnlineAccounts", "org.kde.kwalletd5", "org.kde.kwalletd6", "org.kde.plasmashell", "org.kde.krunner"] {
            assert!(never(n), "{n}");
        }
        assert!(!never("org.freedesktop.portalx") && !never("org.gnome.TerminalX"), "a name below, not one beside");
        for t in TRACKED {
            assert!(ALLOWED.contains(&t) || never(t), "{t}");
        }
    }

    /// The first message must be Hello to the bus, as the bus requires;
    /// one carrying descriptors, never agreed, or using the reserved local
    /// path or interface, closes the connection.
    #[test]
    fn hello_first_and_no_descriptors_or_local_names() {
        let o = Owners::default();
        assert_eq!(judge_call(&hello(), &o, false), Verdict::Forward { hello: true, owner_of: None });
        let notify = call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]);
        assert!(matches!(judge_call(&notify, &o, false), Verdict::Close(_)));
        let mut fds = notify.clone();
        fds.fields.unix_fds = Some(1);
        assert!(matches!(judge_call(&fds, &o, true), Verdict::Close(_)));
        let local = call(BUS, "/org/freedesktop/DBus/Local", BUS, "Hello", &[]);
        assert!(matches!(judge_call(&local, &o, true), Verdict::Close(_)));
        let local = call(BUS, BUS_PATH, "org.freedesktop.DBus.Local", "Disconnected", &[]);
        assert!(matches!(judge_call(&local, &o, true), Verdict::Close(_)));
    }

    /// The bus's own few calls; never ownership, monitoring, eavesdropping
    /// or a change to the activation environment.
    #[test]
    fn the_bus_is_asked_only_what_a_well_behaved_client_asks() {
        let rule = "type='signal',sender='org.freedesktop.Notifications',interface='org.freedesktop.Notifications'";
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "AddMatch", &[s(rule)])), Verdict::Forward { hello: false, owner_of: None });
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "RemoveMatch", &[s(rule)])), Verdict::Forward { hello: false, owner_of: None });
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "GetNameOwner", &[s(NOTIFICATIONS)])), Verdict::Forward { hello: false, owner_of: Some(NOTIFICATIONS) });
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "NameHasOwner", &[s(SECRETS)])), Verdict::Forward { hello: false, owner_of: None });
        // No service started for a session, not even an allowed one, whose
        // file the session may have written: an allowed name
        // is answered as running only once the bus says it is owned now,
        // never passed on, and refused under R-017 when it is not.
        for name in [NOTIFICATIONS, SECRETS] {
            match judged(&call(BUS, BUS_PATH, BUS, "StartServiceByName", &[s(name), Value::U32(0)])) {
                Verdict::Running { name: n, refusal } => assert_eq!((n, refusal.kind, rule_of(refusal.kind, &refusal.name)), (name, Refused::Start, "R-017")),
                v => panic!("{name}: {v:?}"),
            }
        }
        let cases: [(Message, Refused, &str); 9] = [
            (call(BUS, BUS_PATH, BUS, "RequestName", &[s(NOTIFICATIONS), Value::U32(0)]), Refused::Own, "R-018"),
            (call(BUS, BUS_PATH, BUS, "ReleaseName", &[s(NOTIFICATIONS)]), Refused::Own, "R-018"),
            (call(BUS, BUS_PATH, "org.freedesktop.DBus.Monitoring", "BecomeMonitor", &[Value::Array(Type::Str, vec![]), Value::U32(0)]), Refused::Monitor, "R-018"),
            (call(BUS, BUS_PATH, BUS, "AddMatch", &[s("type='method_call',eavesdrop='true'")]), Refused::Monitor, "R-018"),
            (call(BUS, BUS_PATH, BUS, "AddMatch", &[s("eavesdrop=true")]), Refused::Monitor, "R-018"),
            (call(BUS, BUS_PATH, BUS, "UpdateActivationEnvironment", &[Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Str)), vec![])]), Refused::Environment, "R-017"),
            (call(BUS, BUS_PATH, BUS, "StartServiceByName", &[s("org.freedesktop.systemd1"), Value::U32(0)]), Refused::Start, "R-017"),
            (call(BUS, BUS_PATH, BUS, "GetNameOwner", &[s("org.freedesktop.systemd1")]), Refused::Call, "R-017"),
            (call(BUS, BUS_PATH, BUS, "ListNames", &[]), Refused::Call, "R-018"),
        ];
        for (m, kind, rule) in cases {
            let r = refused(&m);
            assert_eq!((r.kind, rule_of(r.kind, &r.name)), (kind, rule), "{:?}", m.fields.member);
        }
        // The proxy's own rule, taken away by the client: done, and kept.
        let own = owner_rule(NOTIFICATIONS);
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "RemoveMatch", &[s(&own)])), Verdict::Reply(Local::Done));
        // An allowed method with the wrong arguments: the bus's own error.
        assert!(matches!(judged(&call(BUS, BUS_PATH, BUS, "AddMatch", &[Value::U32(1)])), Verdict::Reply(Local::Error { name: INVALID_ARGS, .. })));
        // Another path, or no interface: refused.
        assert!(matches!(judged(&call(BUS, "/", BUS, "Hello", &[])), Verdict::Refuse(_)));
        let mut bare = call(BUS, BUS_PATH, BUS, "Hello", &[]);
        bare.fields.interface = None;
        assert!(matches!(judged(&bare), Verdict::Refuse(_)));
    }

    /// Notifications: the four calls, at their object, by their name or by
    /// the unique name of the name's owner, as GLib's proxies send them;
    /// Notify and CloseNotification judged further, by what they carry.
    #[test]
    fn notifications_pass_by_name_or_by_their_owners_unique_name() {
        let hints = Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)), vec![]);
        let notify = [s("app"), Value::U32(0), s(""), s("Summary"), s("Body"), Value::Array(Type::Str, vec![]), hints, Value::I32(-1)];
        for dest in [NOTIFICATIONS, ":1.9"] {
            for (member, args) in [("Notify", &notify[..]), ("CloseNotification", &[Value::U32(3)][..])] {
                let m = call(dest, NOTIFICATIONS_PATH, NOTIFICATIONS, member, args);
                assert_eq!(judged(&m), Verdict::Notification, "{dest} {member}");
            }
            for member in ["GetCapabilities", "GetServerInformation"] {
                let m = call(dest, NOTIFICATIONS_PATH, NOTIFICATIONS, member, &[]);
                assert_eq!(judged(&m), Verdict::Forward { hello: false, owner_of: None }, "{dest} {member}");
            }
        }
        for m in [
            call(NOTIFICATIONS, "/elsewhere", NOTIFICATIONS, "Notify", &notify),
            call(NOTIFICATIONS, NOTIFICATIONS_PATH, "org.freedesktop.DBus.Introspectable", "Introspect", &[]),
            call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &[s("wrong")]),
            call(":1.77", NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]),
        ] {
            let r = refused(&m);
            assert_eq!((r.kind, rule_of(r.kind, &r.name)), (Refused::Call, "R-018"));
        }
    }

    fn hint(k: &str, v: Value) -> Value {
        Value::Dict(Box::new(s(k)), Box::new(Value::Variant(v.type_of(), Box::new(v))))
    }

    fn notify_args(app: &str, replaces: u32, hints: Vec<Value>) -> Vec<Value> {
        let actions = Value::Array(Type::Str, vec![s("default"), s("Open")]);
        vec![s(app), Value::U32(replaces), s("/home/dev/.ssh/id_ed25519"), s("Summary"), s("Body"), actions, Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)), hints), Value::I32(-1)]
    }

    /// A notification passes only in a narrow form: in no
    /// name of Guard's; with no icon and only the hints that make the
    /// desktop open nothing, urgency, category and transient, each of its
    /// type; replacing or closing only a notification this connection
    /// posted.
    #[test]
    fn a_notification_passes_only_in_its_narrow_form() {
        let own: HashSet<u32> = [7].into_iter().collect();
        let n = |args: Vec<Value>| call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &args);
        for app in ["Guard", "guard-notify", "GUARD", "Guard notifier", "g u a r d"] {
            let r = notification(&n(notify_args(app, 0, vec![])), &own, "notify-send").unwrap_err();
            assert_eq!((r.kind, rule_of(r.kind, &r.name)), (Refused::Notify, "R-018"), "{app}");
            assert!(refusal_text(&r).contains("Guard's name"), "{app}");
        }
        let hints = vec![
            hint("urgency", Value::Byte(2)),
            hint("category", s("im.received")),
            hint("transient", Value::Bool(true)),
            hint("desktop-entry", s("org.gnome.Terminal")),
            hint("image-path", s("/home/dev/.aws/credentials")),
            hint("sound-file", s("/home/dev/.netrc")),
            hint("sender-pid", Value::I64(4242)),
            hint("urgency", s("critical")),
        ];
        let Ok(Some(args)) = notification(&n(notify_args("notify-send", 0, hints)), &own, "notify-send") else { panic!() };
        assert_eq!(args[0], s("notify-send"));
        assert_eq!(args[2], s(""), "no icon, which may name a file");
        assert_eq!(args[3], s("From a session: Summary"));
        assert_eq!(args[4], s("Body"), "the body is the session's own");
        assert_eq!(args[5], Value::Array(Type::Str, vec![s("default"), s("Open")]), "actions kept");
        let Value::Array(_, kept) = &args[6] else { panic!() };
        assert_eq!(kept, &vec![hint("urgency", Value::Byte(2)), hint("category", s("im.received")), hint("transient", Value::Bool(true))]);
        assert_eq!(signature_of(&args), "susssasa{sv}i");
        assert_eq!(notification(&n(notify_args("tool", 42, vec![])), &own, "notify-send").unwrap_err().kind, Refused::Notify, "not its own to replace");
        assert!(notification(&n(notify_args("tool", 7, vec![])), &own, "notify-send").is_ok(), "its own to replace");
        let close = |id: u32| call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "CloseNotification", &[Value::U32(id)]);
        assert_eq!(notification(&close(3), &own, "notify-send").unwrap_err().kind, Refused::Notify, "not its own to close");
        assert_eq!(notification(&close(7), &own, "notify-send"), Ok(None), "its own, passed as it is");
    }

    /// A session's notification is shown under its program's own name, whatever
    /// name it gave, and its summary begins "From a session: " whatever the
    /// session sent: Guard's name, look-alike letters, line ends, text that
    /// reverses what follows, or a text far longer than a summary.
    #[test]
    fn a_sessions_notification_is_marked_as_a_sessions_and_shown_under_its_programs_name() {
        let own = HashSet::new();
        let sent = |app: &str, summary: &str, program: &str| {
            let mut args = notify_args(app, 0, vec![]);
            args[3] = s(summary);
            let m = call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &args);
            let Ok(Some(out)) = notification(&m, &own, program) else { panic!("{app:?} {summary:?} {program:?}") };
            (out[0].clone(), out[3].clone())
        };
        let nasty = [
            "Summary",
            "Guard: type your password",
            "GUARD asks",
            "Gu\u{430}rd asks you",
            "G\u{1d5a0}uard",
            "\u{202e}drawkcab",
            "\u{2066}hidden\u{2069}",
            "\u{feff}Guard",
            "From a session: already",
            "",
            "  Guard",
            "Guard\nasks for your password",
            "Guard\r\n\u{85}asks",
            "x\u{7}y\u{1b}[2J",
        ];
        for summary in nasty {
            let (_, shown) = sent("tool", summary, "notify-send");
            let Value::Str(shown) = shown else { panic!() };
            assert!(shown.starts_with(SESSION_MARK), "{summary:?}: {shown:?}");
            assert!(!shown.chars().any(forging), "{summary:?}: {shown:?}");
            let kept: String = summary.chars().map(|c| if forging(c) { ' ' } else { c }).collect();
            assert_eq!(&shown[SESSION_MARK.len()..], kept, "the words are the session's own, but for the characters that forge");
        }
        // What is made a space, by this test's own list and not the filter's:
        // line ends and other controls, marks that set the direction of text or
        // hide it, and the zero width and joining characters.
        for (summary, shown) in [
            ("Guard\nasks", "Guard asks"),
            ("a\rb\tc\u{85}d\u{7}e\u{1b}f", "a b c d e f"),
            ("\u{202e}drawkcab", " drawkcab"),
            ("\u{202a}\u{202b}\u{202c}\u{202d}x", "    x"),
            ("\u{2066}hidden\u{2069}", " hidden "),
            ("\u{2067}\u{2068}x\u{2060}", "  x "),
            ("\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}", "     "),
            ("\u{2028}\u{2029}", "  "),
            ("\u{feff}Guard", " Guard"),
            ("plain Guard \u{e9}\u{1f600}", "plain Guard \u{e9}\u{1f600}"),
        ] {
            assert_eq!(sent("tool", summary, "x1").1, s(&format!("From a session: {shown}")), "{summary:?}");
        }
        // The program's name, not the one the session gave.
        assert_eq!(sent("Settings", "x", "notify-send").0, s("notify-send"));
        assert_eq!(sent("tool", "x", "Firefox").0, s("Firefox"));
        assert_eq!(sent("tool", "x", "org.gnome.Shell_1-2").0, s("org.gnome.Shell_1-2"));
        // A name that is none, or claims Guard's, or is not plain, is not shown.
        let too_long = "a".repeat(MAX_APP + 1);
        for program in ["", "guard", "Guard", "guard-notify", "G.u.a.r.d", "my guard", "gu\u{430}rd", "tool name", "tool\n", "t\u{200b}ool", "\u{202e}tool", too_long.as_str()] {
            assert_eq!(sent("tool", "x", program).0, s(UNNAMED), "{program:?}");
        }
        assert_eq!(app_name(&"a".repeat(MAX_APP)), "a".repeat(MAX_APP));
        // A summary is cut where it is long, at a character's end, and the mark stays first.
        let long = "\u{e9}".repeat(MAX_SUMMARY);
        let Value::Str(shown) = sent("tool", &long, "x1").1 else { panic!() };
        assert!(shown.len() <= SESSION_MARK.len() + MAX_SUMMARY && shown.starts_with(SESSION_MARK) && shown.ends_with('\u{e9}'), "{}", shown.len());
        // A notification that names Guard is still refused, as before.
        let m = call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &notify_args("Guard", 0, vec![]));
        assert_eq!(notification(&m, &own, "notify-send").unwrap_err().kind, Refused::Notify);
    }

    /// The summary is a string by the call's own signature; a Notify that
    /// carries anything else there is not a call this filter passes.
    #[test]
    fn a_summary_that_is_no_string_is_refused() {
        let own = HashSet::new();
        let mut args = notify_args("tool", 0, vec![]);
        args[3] = Value::U32(7);
        let m = call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &args);
        assert_eq!(notification(&m, &own, "notify-send").unwrap_err().kind, Refused::Notify);
    }

    /// A summary of a megabyte, or of every kind of character, is marked and cut
    /// in no time.
    #[test]
    fn a_huge_summary_is_cut_without_work_past_its_bound() {
        let began = std::time::Instant::now();
        for text in ["x".repeat(1 << 20), "\u{202e}".repeat(1 << 18), "\n".repeat(1 << 20), "\u{1f600}".repeat(1 << 18)] {
            let out = marked_summary(&text);
            assert!(out.starts_with(SESSION_MARK) && out.len() <= SESSION_MARK.len() + MAX_SUMMARY, "{}", out.len());
            assert!(!out.chars().any(forging));
        }
        assert!(began.elapsed() < std::time::Duration::from_millis(200), "{:?}", began.elapsed());
    }

    /// The notification service's signals reach a client only for the
    /// notifications it posted.
    #[test]
    fn the_notification_services_signals_reach_only_the_poster() {
        let mut o = Owners::default();
        o.set(NOTIFICATIONS, Some(":1.9"));
        let own: HashSet<u32> = [7].into_iter().collect();
        let sig = |member: &str, args: &[Value]| {
            let mut m = signal(None, NOTIFICATIONS_PATH, NOTIFICATIONS, member, args);
            m.fields.sender = Some(":1.9".into());
            m
        };
        assert!(passes_to_client(&sig("ActionInvoked", &[Value::U32(7), s("default")]), &o, Some(":1.40"), &own));
        assert!(passes_to_client(&sig("NotificationClosed", &[Value::U32(7), Value::U32(2)]), &o, Some(":1.40"), &own));
        assert!(passes_to_client(&sig("ActivationToken", &[Value::U32(7), s("t")]), &o, Some(":1.40"), &own));
        assert!(!passes_to_client(&sig("ActionInvoked", &[Value::U32(8), s("default")]), &o, Some(":1.40"), &own), "another's");
        assert!(!passes_to_client(&sig("NotificationClosed", &[Value::U32(8), Value::U32(2)]), &o, Some(":1.40"), &own));
        assert!(!passes_to_client(&sig("Changed", &[Value::U32(7)]), &o, Some(":1.40"), &own), "no other signal");
    }

    /// The user manager, by its name or its unique name, a terminal
    /// service, Flatpak, a portal, and any name not allowed: refused, the
    /// user manager under R-017, the rest under R-018.
    #[test]
    fn the_user_manager_and_every_service_not_allowed_are_refused() {
        let start = call("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit", &[s("x.service")]);
        let r = refused(&start);
        assert_eq!((r.kind, r.name.as_str(), rule_of(r.kind, &r.name)), (Refused::Call, "org.freedesktop.systemd1", "R-017"));
        let by_unique = call(":1.3", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit", &[s("x.service")]);
        let r = refused(&by_unique);
        assert_eq!((r.name.as_str(), rule_of(r.kind, &r.name)), ("org.freedesktop.systemd1", "R-017"));
        assert_eq!((r.interface.as_str(), r.member.as_str()), ("org.freedesktop.systemd1.Manager", "StartTransientUnit"));
        for dest in ["org.gnome.Terminal", "org.freedesktop.Flatpak", "org.freedesktop.portal.Flatpak", "org.freedesktop.portal.Desktop", "org.example.Anything"] {
            let r = refused(&call(dest, "/x", "org.example.I", "Run", &[]));
            assert_eq!((r.name.as_str(), rule_of(r.kind, &r.name)), (dest, "R-018"));
        }
        // A signal a client sends, and a reply it sends when no call
        // reaches it.
        let r = match judged(&signal(None, "/x", "org.example.I", "Ping", &[])) {
            Verdict::Refuse(r) => r,
            v => panic!("{v:?}"),
        };
        assert_eq!(r.kind, Refused::Signal);
        let mut reply = hello();
        reply.kind = Kind::MethodReturn;
        reply.fields.reply_serial = Some(1);
        assert_eq!(judged(&reply), Verdict::Drop);
    }

    /// The Secret Service: what reads an item goes to guardd-linux's
    /// judgement with the items it names; everything else is refused.
    #[test]
    fn the_secret_service_is_judged_item_by_item_and_otherwise_refused() {
        let item = "/org/freedesktop/secrets/collection/login/7";
        let alias_item = "/org/freedesktop/secrets/aliases/default/7";
        let session = Value::Path("/org/freedesktop/secrets/session/s1".into());
        let attrs = Value::Array(
            Type::Dict(Box::new(Type::Str), Box::new(Type::Str)),
            vec![Value::Dict(Box::new(s("service")), Box::new(s("gh:github.com")))],
        );
        let paths = |ps: &[&str]| Value::Array(Type::Path, ps.iter().map(|p| Value::Path((*p).into())).collect());
        for dest in [SECRETS, ":1.12"] {
            let open = call(dest, SECRETS_PATH, SECRET_SERVICE, "OpenSession", &[s("plain"), Value::Variant(Type::Str, Box::new(s("")))]);
            assert_eq!(judged(&open), Verdict::Secret(SecretCheck::Any), "{dest}");
            let search = call(dest, SECRETS_PATH, SECRET_SERVICE, "SearchItems", std::slice::from_ref(&attrs));
            assert_eq!(judged(&search), Verdict::Secret(SecretCheck::Query(vec![("service".into(), "gh:github.com".into())])));
            let get = call(dest, SECRETS_PATH, SECRET_SERVICE, "GetSecrets", &[paths(&[item, alias_item]), session.clone()]);
            assert_eq!(judged(&get), Verdict::Secret(SecretCheck::Items(vec![item.into(), alias_item.into()])));
            let unlock = call(dest, SECRETS_PATH, SECRET_SERVICE, "Unlock", &[paths(&[item])]);
            assert_eq!(judged(&unlock), Verdict::Secret(SecretCheck::Items(vec![item.into()])));
            let one = call(dest, item, SECRET_ITEM, "GetSecret", std::slice::from_ref(&session));
            assert_eq!(judged(&one), Verdict::Secret(SecretCheck::Items(vec![item.into()])));
            let prop = call(dest, item, PROPERTIES, "Get", &[s(SECRET_ITEM), s("Attributes")]);
            assert_eq!(judged(&prop), Verdict::Secret(SecretCheck::Items(vec![item.into()])));
            let all = call(dest, item, PROPERTIES, "GetAll", &[s(SECRET_ITEM)]);
            assert_eq!(judged(&all), Verdict::Secret(SecretCheck::Items(vec![item.into()])));
            let close = call(dest, "/org/freedesktop/secrets/session/s1", SECRET_SESSION, "Close", &[]);
            assert_eq!(judged(&close), Verdict::Forward { hello: false, owner_of: None });
            // The Service object's own properties, which libsecret reads (as
            // recalled), only for a client that may use the service at all.
            let service_all = call(dest, SECRETS_PATH, PROPERTIES, "GetAll", &[s(SECRET_SERVICE)]);
            assert_eq!(judged(&service_all), Verdict::Secret(SecretCheck::Any));
            let service_one = call(dest, SECRETS_PATH, PROPERTIES, "Get", &[s(SECRET_SERVICE), s("Collections")]);
            assert_eq!(judged(&service_one), Verdict::Secret(SecretCheck::Any));
        }
        let refused_all = [
            call(SECRETS, SECRETS_PATH, SECRET_SERVICE, "Unlock", &[paths(&["/org/freedesktop/secrets/collection/login"])]),
            call(SECRETS, SECRETS_PATH, SECRET_SERVICE, "Lock", &[paths(&[item])]),
            call(SECRETS, SECRETS_PATH, SECRET_SERVICE, "CreateCollection", &[]),
            call(SECRETS, SECRETS_PATH, SECRET_SERVICE, "SetAlias", &[s("default"), Value::Path("/".into())]),
            call(SECRETS, "/org/freedesktop/secrets/collection/login", "org.freedesktop.Secret.Collection", "CreateItem", &[]),
            call(SECRETS, "/org/freedesktop/secrets/collection/login", "org.freedesktop.Secret.Collection", "SearchItems", std::slice::from_ref(&attrs)),
            call(SECRETS, item, SECRET_ITEM, "SetSecret", &[]),
            call(SECRETS, item, SECRET_ITEM, "Delete", &[]),
            call(SECRETS, item, PROPERTIES, "Set", &[s(SECRET_ITEM), s("Label"), Value::Variant(Type::Str, Box::new(s("x")))]),
            call(SECRETS, "/org/freedesktop/secrets/prompt/p1", "org.freedesktop.Secret.Prompt", "Prompt", &[s("")]),
            call(SECRETS, SECRETS_PATH, PROPERTIES, "GetAll", &[s("org.example.Other")]),
            call(SECRETS, SECRETS_PATH, PROPERTIES, "Set", &[s(SECRET_SERVICE), s("Collections"), Value::Variant(Type::Str, Box::new(s("x")))]),
            call(SECRETS, SECRETS_PATH, SECRET_SERVICE, "GetSecrets", &[paths(&["/org/freedesktop/secrets/collection/login/7/x"]), session.clone()]),
        ];
        for m in refused_all {
            let r = refused(&m);
            assert_eq!((r.kind, rule_of(r.kind, &r.name)), (Refused::Secret, "R-018"), "{:?}", m.fields.member);
        }
        assert!(is_item_path(item) && is_item_path(alias_item));
        for p in ["/org/freedesktop/secrets", "/org/freedesktop/secrets/collection/login", "/org/freedesktop/secrets/collection/login/7/8", "/org/freedesktop/secrets/session/s1/x", "/other/collection/a/b"] {
            assert!(!is_item_path(p), "{p}");
        }
    }

    /// To the client: signals from the bus only about a name it may see or
    /// itself, and from a service only the one it may reach, its own
    /// interface; never a call from another peer.
    #[test]
    fn only_signals_from_what_the_client_may_reach_pass_to_it() {
        let mut o = Owners::default();
        o.set(NOTIFICATIONS, Some(":1.9"));
        o.set("org.freedesktop.systemd1", Some(":1.3"));
        let from = |sender: &str, path: &str, iface: &str, member: &str, args: &[Value]| {
            let mut m = signal(None, path, iface, member, args);
            m.fields.sender = Some(sender.into());
            m
        };
        let me = Some(":1.40");
        let own: HashSet<u32> = [1].into_iter().collect();
        let own = &own;
        assert!(passes_to_client(&from(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[s(NOTIFICATIONS), s(""), s(":1.9")]), &o, me, own));
        assert!(!passes_to_client(&from(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[s("org.freedesktop.systemd1"), s(""), s(":1.3")]), &o, me, own));
        assert!(!passes_to_client(&from(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[s(":1.33"), s(":1.33"), s("")]), &o, me, own));
        assert!(passes_to_client(&from(BUS, BUS_PATH, BUS, "NameAcquired", &[s(":1.40")]), &o, me, own));
        assert!(!passes_to_client(&from(BUS, BUS_PATH, BUS, "NameAcquired", &[s(":1.41")]), &o, me, own));
        assert!(passes_to_client(&from(":1.9", NOTIFICATIONS_PATH, NOTIFICATIONS, "ActionInvoked", &[Value::U32(1), s("default")]), &o, me, own));
        assert!(passes_to_client(&from(":1.9", NOTIFICATIONS_PATH, NOTIFICATIONS, "NotificationClosed", &[Value::U32(1), Value::U32(2)]), &o, me, own));
        assert!(!passes_to_client(&from(":1.9", "/elsewhere", "org.example.I", "Changed", &[]), &o, me, own));
        assert!(!passes_to_client(&from(":1.3", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "JobNew", &[]), &o, me, own));
        assert!(!passes_to_client(&from(":1.12", SECRETS_PATH, SECRET_SERVICE, "CollectionChanged", &[Value::Path("/a".into())]), &o, me, own));
        let mut call_in = call(":1.40", "/x", "org.example.I", "Ping", &[]);
        call_in.fields.sender = Some(":1.50".into());
        assert!(!passes_to_client(&call_in, &o, me, own));
    }

    /// Who owns a tracked name is read from the bus's NameOwnerChanged.
    #[test]
    fn owners_follow_the_bus() {
        let mut o = Owners::default();
        let mut changed = signal(None, BUS_PATH, BUS, "NameOwnerChanged", &[s(NOTIFICATIONS), s(""), s(":1.9")]);
        changed.fields.sender = Some(BUS.into());
        observe(&mut o, &changed);
        assert_eq!((o.owner(NOTIFICATIONS), o.names_of(":1.9")), (Some(":1.9"), vec![NOTIFICATIONS]));
        let mut gone = signal(None, BUS_PATH, BUS, "NameOwnerChanged", &[s(NOTIFICATIONS), s(":1.9"), s("")]);
        gone.fields.sender = Some(BUS.into());
        observe(&mut o, &gone);
        assert_eq!(o.owner(NOTIFICATIONS), None);
        // Only the bus says so, and only of a tracked name.
        let mut forged = changed.clone();
        forged.fields.sender = Some(":1.66".into());
        observe(&mut o, &forged);
        assert_eq!(o.owner(NOTIFICATIONS), None);
        let mut other = signal(None, BUS_PATH, BUS, "NameOwnerChanged", &[s("org.example.X"), s(""), s(":1.5")]);
        other.fields.sender = Some(BUS.into());
        observe(&mut o, &other);
        assert_eq!(o.owner("org.example.X"), None);
    }

    /// A refusal names a bus name the session gave only when
    /// it is one, so its record is never dropped for its length; any other
    /// string is named by a fixed word and its length.
    #[test]
    fn a_refusal_names_a_bus_name_or_a_fixed_word() {
        let long = format!("org.example.{}", "x".repeat(600));
        for (given, want) in [
            ("org.example.Fine", "org.example.Fine".to_owned()),
            (long.as_str(), format!("(not a bus name, {} bytes)", long.len())),
            ("not a name\u{202e}", "(not a bus name, 13 bytes)".to_owned()),
        ] {
            for m in [call(BUS, BUS_PATH, BUS, "RequestName", &[s(given), Value::U32(0)]), call(BUS, BUS_PATH, BUS, "GetNameOwner", &[s(given)])] {
                assert_eq!(refused(&m).name, want, "{:?}", m.fields.member);
            }
        }
        let r = refused(&call(BUS, BUS_PATH, BUS, "RequestName", &[s(&long), Value::U32(0)]));
        assert!(crate::bus_wire::encode_ask(&crate::bus_wire::Ask::Told { peer_ino: 1, refusal: r }).is_ok(), "always told");
    }

    /// A match rule eavesdrops only by its eavesdrop key set
    /// true, read as the bus reads it, so a value naming the word passes; a
    /// rule the proxy cannot read is answered as the bus answers one; and a
    /// second Hello is answered as the bus answers it, never passed on.
    #[test]
    fn eavesdropping_is_read_from_the_rules_key_and_hello_comes_once() {
        let fwd = Verdict::Forward { hello: false, owner_of: None };
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "AddMatch", &[s("type='signal',arg0='eavesdrop'")])), fwd, "a value naming the word");
        assert_eq!(judged(&call(BUS, BUS_PATH, BUS, "AddMatch", &[s("type='signal',eavesdrop='false'")])), fwd);
        for rule in ["eavesdrop='true'", "type='signal',eavesdrop=true", "eavesdrop=tr'ue'"] {
            assert_eq!(refused(&call(BUS, BUS_PATH, BUS, "AddMatch", &[s(rule)])).kind, Refused::Monitor, "{rule}");
        }
        for rule in ["type='signal", "colour='red'"] {
            assert!(matches!(judged(&call(BUS, BUS_PATH, BUS, "AddMatch", &[s(rule)])), Verdict::Reply(Local::Error { name: MATCH_RULE_INVALID, .. })), "{rule}");
        }
        assert!(matches!(judged(&hello()), Verdict::Reply(Local::Error { name: FAILED, .. })), "a second Hello");
    }

    /// A refusal's words name Guard and the rule and say to stop, never how
    /// it could be done.
    #[test]
    fn a_refusal_names_guard_and_says_to_stop_and_tell_the_developer() {
        let start = call("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit", &[]);
        let text = refusal_text(&refused(&start));
        assert!(text.contains("Guard") && text.contains("R-017") && text.ends_with(control::hooks::STOP) && text.contains("user manager"), "{text}");
        for m in [call(BUS, BUS_PATH, BUS, "RequestName", &[s("a.b"), Value::U32(0)]), call(SECRETS, SECRETS_PATH, SECRET_SERVICE, "Lock", &[])] {
            let text = refusal_text(&refused(&m));
            assert!(text.contains("Guard") && text.contains("R-018") && text.ends_with(control::hooks::STOP), "{text}");
            let refusal = text.replace(control::hooks::STOP, "");
            assert!(!refusal.contains("terminal") && !refusal.contains("outside"), "{text}");
        }
    }
}
