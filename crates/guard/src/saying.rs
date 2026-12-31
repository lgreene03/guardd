//! The one pattern every alert follows, on macOS and Linux. The title says who
//! did what, and whether it was stopped. The body says what came of it, how it
//! was tried, how worried to be where Guard can know, and one thing to do, which
//! goes before how it was tried where a banner would cut it off. There are three
//! outcomes and no others: stopped, allowed, and would have been stopped. Rule
//! numbers, session numbers and the reasons for a rule are left to `guard log`,
//! and what a session or a package named is always in quotation marks.

use control::protocol::{Block, Outcome};
use model::OriginClass;
use policy::Platform;

use crate::words::{escape_quotes, one_line, program, reported_after, tilde};

/// How worried to be. Guard sees an act and not what it is for, so most acts
/// are left [`Worry::Unsaid`], and none is called harmless for being common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Worry {
    /// What Guard itself saw makes it so: see `ssh_refused_key`.
    Harmless,
    /// Rare in ordinary work, whoever does it.
    Unusual,
    Stop,
    /// A sentence naming what ordinary thing looks the same, said of an
    /// agent's act alone and only where taking the one for the other costs
    /// little: never of a credential, of root, or of what runs code later.
    Same(&'static str),
    Unsaid,
}

/// What a session did, in the words of an alert.
#[derive(Clone, Debug)]
pub struct Act {
    /// What follows "was stopped": "reading your SSH key".
    doing: String,
    /// What follows who did it: "read your SSH key".
    did: String,
    /// What came of it where it was stopped, as a sentence.
    kept: String,
    worry: Worry,
    /// How it was done, where "It tried to ..." would not say it well.
    how: Option<String>,
    /// One thing an agent's developer can do, where it was stopped and where
    /// it was not. Who else it was says what to do of its own.
    if_stopped: Option<String>,
    if_allowed: Option<String>,
}

impl Act {
    pub fn new(doing: impl Into<String>, did: impl Into<String>, kept: impl Into<String>) -> Act {
        Act { doing: doing.into(), did: did.into(), kept: kept.into(), worry: Worry::Unsaid, how: None, if_stopped: None, if_allowed: None }
    }

    pub fn worry(mut self, worry: Worry) -> Act {
        self.worry = worry;
        self
    }

    pub fn how(mut self, sentence: impl Into<String>) -> Act {
        self.how = Some(sentence.into());
        self
    }

    /// Every part, for the table that holds them.
    #[cfg(test)]
    pub(crate) fn row(&self) -> String {
        let step = |s: &Option<String>| s.clone().unwrap_or_else(|| "-".to_owned());
        format!("{} | {} | {} | {:?} | {} | {}", self.doing, self.did, self.kept, self.worry, step(&self.if_stopped), step(&self.if_allowed))
    }

    pub fn if_stopped(mut self, step: impl Into<String>) -> Act {
        self.if_stopped = Some(step.into());
        self
    }

    pub fn if_allowed(mut self, step: impl Into<String>) -> Act {
        self.if_allowed = Some(step.into());
        self
    }
}

/// Longest title and body of an alert, and of an agent's, the common ones,
/// which are kept to what a notification shows when it is opened out.
pub const TITLE_LEN: usize = 100;
pub const BODY_LEN: usize = 270;
pub const AGENTS_TITLE_LEN: usize = 80;
pub const AGENTS_BODY_LEN: usize = 245;

/// About how much of a body a banner shows before it cuts the rest.
pub(crate) const BANNER_LEN: usize = 180;

/// What to do about an agent's act that nothing more is known of.
pub const NOT_ASKED: &str = "If you did not ask for this, stop the agent.";

/// Whether the self-test made the block, in either of the kinds it runs as.
fn self_test(b: &Block) -> bool {
    b.kind.class() == OriginClass::Probe || (b.kind == model::AgentKind::InstallScript && b.process == control::paths::PROBE)
}

/// Who an alert says did it.
pub fn who(b: &Block) -> String {
    if self_test(b) {
        return "Guard's self-test".to_owned();
    }
    match b.kind.class() {
        OriginClass::Agent => b.kind.describe().to_owned(),
        OriginClass::Package => package(b).map_or_else(|| "A package".to_owned(), |name| format!("Package “{name}”")),
        OriginClass::Probe => "Guard's self-test".to_owned(),
        OriginClass::Pipeline => "A CI step".to_owned(),
        OriginClass::Remote => "An SSH login".to_owned(),
        OriginClass::Content => "Something you opened".to_owned(),
        OriginClass::Exposed => "A server others can reach".to_owned(),
    }
}

/// Longest package name an alert repeats.
const PACKAGE_LEN: usize = 32;

/// The package whose script ran, by the folder its program ran from, which a
/// block names only where the script is a program of the package's own: under
/// `node_modules`, or a crate's build script. The package chose the name, so
/// only one of the characters package names have is repeated.
fn package(b: &Block) -> Option<String> {
    let parts: Vec<&str> = b.process.split('/').collect();
    let name = if let Some(at) = parts.iter().rposition(|p| *p == "node_modules") {
        match (parts.get(at + 1)?, parts.get(at + 2)) {
            (scope, Some(name)) if scope.starts_with('@') => format!("{scope}/{name}"),
            (name, Some(_)) => (*name).to_owned(),
            _ => return None,
        }
    } else {
        let at = parts.windows(3).position(|w| w[0] == "build" && w[2].starts_with("build-script-"))?;
        parts[at + 1].rsplit_once('-')?.0.to_owned()
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '.' | '_' | '-');
    (!name.is_empty() && !name.starts_with('.') && name.len() <= PACKAGE_LEN && name.chars().all(plain)).then_some(name)
}

/// Longest path an alert shows; one longer keeps its end, which names the file.
const PLACE_LEN: usize = 48;

/// `path` as an alert shows it, in quotation marks.
pub fn place(path: &str, home: Option<&str>) -> String {
    // Its quotation marks written out first, so that they count in its length.
    let chars = one_line(&escape_quotes(&tilde(path, home)));
    if chars.len() <= PLACE_LEN {
        return marked(chars);
    }
    let tail = &chars[chars.len() - (PLACE_LEN - 1)..];
    let at = tail.iter().position(|c| *c == '/').filter(|at| tail.len() - at > PLACE_LEN / 2).unwrap_or(0);
    marked(std::iter::once('…').chain(tail[at..].iter().copied()))
}

/// A host as an alert shows it, in quotation marks. One too long keeps its
/// end, since whose it is is there and anyone can lengthen the start.
pub fn host(name: &str) -> String {
    let chars = one_line(&escape_quotes(name));
    match chars.len() <= PLACE_LEN {
        true => marked(chars),
        false => marked(std::iter::once('…').chain(chars[chars.len() - (PLACE_LEN - 1)..].iter().copied())),
    }
}

fn marked(chars: impl IntoIterator<Item = char>) -> String {
    format!("“{}”", chars.into_iter().collect::<String>())
}

/// The title and the body of an alert: `act` as `b`'s session tried it,
/// `tried` following "tried to".
pub fn alert(b: &Block, act: &Act, tried: &str, platform: Platform) -> (String, String) {
    let who = who(b);
    let title = match b.outcome {
        Outcome::Denied => format!("{who} was stopped {}", act.doing),
        Outcome::WouldDeny => format!("{who} would have been stopped {}", act.doing),
        Outcome::AllowedByException | Outcome::ObservedWhilePaused | Outcome::Told => format!("{who} {}", act.did),
    };
    let (came, how) = (came_of_it(b, act, platform), act.how.clone().unwrap_or_else(|| how(b, tried)));
    let mut step = after(b, act, platform);
    // What to do matters more than that it is unusual, where both do not fit.
    if act.worry == Worry::Unusual && sentences(&[&came, &how, &step]).chars().count() > BODY_LEN {
        step = next(b, act, platform);
    }
    let body = laid_out(&came, &how, &step);
    let harmless = act.worry == Worry::Harmless && !worry(b, act.worry).is_empty();
    (title, if harmless || self_test(b) { body } else { with_log(b, body, platform) })
}

#[cfg(test)]
thread_local! {
    /// What the last body laid out said to do, for the test of where it stands.
    pub(crate) static STEP: std::cell::Cell<String> = const { std::cell::Cell::new(String::new()) };
}

/// What came of it, how it was tried and what to do, in that order where a
/// banner shows what to do whole; else what to do goes before how, or first.
pub fn laid_out(came: &str, how: &str, step: &str) -> String {
    #[cfg(test)]
    STEP.set(step.to_owned());
    let long = |parts: &[&str]| sentences(parts).chars().count() > BANNER_LEN;
    match step {
        "" => sentences(&[came, how]),
        _ if !long(&[came, how, step]) => sentences(&[came, how, step]),
        _ if !long(&[came, step]) => sentences(&[came, step, how]),
        _ => sentences(&[step, came, how]),
    }
}

pub fn sentences(parts: &[&str]) -> String {
    parts.iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join(" ")
}

/// `body` with where the whole of it is, if it has room and has not said so.
pub fn with_log(b: &Block, body: String, platform: Platform) -> String {
    let guard = crate::notify::guard_command(platform);
    let more = format!("{body} {guard} log shows what it {}.", if b.outcome == Outcome::Denied { "tried" } else { "did" });
    if body.contains(&format!("{guard} log")) || more.chars().count() > AGENTS_BODY_LEN { body } else { more }
}

/// What came of it, as a sentence. The network rule is never said to observe,
/// since its own setting lets a connection through while every other rule is
/// enforced.
fn came_of_it(b: &Block, act: &Act, platform: Platform) -> String {
    match b.outcome {
        Outcome::Denied => act.kept.clone(),
        Outcome::WouldDeny if b.rule == policy::net::RULE => "Guard allowed it.".to_owned(),
        Outcome::WouldDeny => "Guard is only observing, so nothing was stopped.".to_owned(),
        Outcome::AllowedByException => "Your exception allowed it.".to_owned(),
        Outcome::ObservedWhilePaused => "Guard is paused, so it was allowed.".to_owned(),
        Outcome::Told if reported_after(b, platform) => "Guard could not stop this one.".to_owned(),
        Outcome::Told => "Guard allowed it.".to_owned(),
    }
}

/// How it was tried, or done where it was not stopped: by which script, with
/// which program, and inside what. `tried` may name the program itself at its
/// end, as "erase a disk, with diskutil" does.
fn how(b: &Block, tried: &str) -> String {
    let (tried, tool) = match tried.rsplit_once(", with ") {
        // A name in quotation marks is a session's, whatever it reads as.
        Some((act, tool)) if !tool.contains([',', '“', '”']) => (act, Some(tool)),
        _ => (tried, None),
    };
    let it = match (b.kind, &b.outer) {
        _ if self_test(b) => "It".to_owned(),
        (model::AgentKind::BuildScript, None) => "Its build script".to_owned(),
        (model::AgentKind::BuildScript, Some(o)) => format!("Its build script, run by {},", o.kind.describe()),
        (kind, None) if kind.is_script() => "Its install script".to_owned(),
        (kind, Some(o)) if kind.is_script() => format!("Its install script, run by {},", o.kind.describe()),
        _ => "It".to_owned(),
    };
    let inside = match &b.outer {
        Some(o) if !b.kind.is_script() => format!(", started from {}", o.kind.describe()),
        _ => String::new(),
    };
    let own = tool.is_none() && crate::grant::agent_program(b).is_some();
    let ended = tool.is_none() && b.process == "a program that has ended";
    let tool = tool.map_or_else(|| program(b), str::to_owned);
    match b.outcome {
        Outcome::Denied if own || ended => format!("{it} tried to {tried}{inside}."),
        Outcome::Denied => format!("{it} tried to {tried}, using {tool}{inside}."),
        _ if own => format!("{it} used its own tools to {tried}{inside}."),
        _ => format!("{it} used {tool} to {tried}{inside}."),
    }
}

/// The phrase for how worried to be, by whose act it was, or nothing. What a
/// package, a CI step, an opened file or a stranger does is never called
/// harmless.
fn worry(b: &Block, worry: Worry) -> &'static str {
    let class = b.kind.class();
    match (worry, class) {
        _ if self_test(b) => "This is part of the self-test.",
        (Worry::Harmless, OriginClass::Agent | OriginClass::Remote) => "This is usually harmless.",
        (Worry::Same(ordinary), OriginClass::Agent) => ordinary,
        (Worry::Harmless | Worry::Unsaid | Worry::Same(_), _) => "",
        (Worry::Unusual, _) => "This is unusual.",
        (Worry::Stop, OriginClass::Agent | OriginClass::Probe) => "Stop the agent now.",
        (Worry::Stop, OriginClass::Package) => "Stop the install now.",
        (Worry::Stop, OriginClass::Pipeline) => "Stop the job now.",
        (Worry::Stop, OriginClass::Remote) => "End that login now.",
        (Worry::Stop, OriginClass::Content) => "Close what you opened now.",
        (Worry::Stop, OriginClass::Exposed) => "Stop that server now.",
    }
}

/// All that the one who acted runs, for an alert that says Guard paused or ended it.
pub fn all_of(b: &Block) -> &'static str {
    match b.kind.class() {
        OriginClass::Agent => "everything the agent runs",
        OriginClass::Package => "everything the install runs",
        OriginClass::Probe => "everything the self-test runs",
        OriginClass::Pipeline => "everything the job runs",
        OriginClass::Remote => "everything that login runs",
        OriginClass::Content => "what you opened",
        OriginClass::Exposed => "everything that server runs",
    }
}

/// How worried to be and what to do next, for an alert whose first sentences
/// are its own.
pub fn advice(b: &Block, how_much: Worry, platform: Platform) -> String {
    after(b, &Act::new("", "", "").worry(how_much), platform)
}

fn after(b: &Block, act: &Act, platform: Platform) -> String {
    sentences(&[worry(b, act.worry), &next(b, act, platform)])
}

/// What ends a stranger's way in: a new password does not end a login by key.
const KEYS_TOO: &str = "change your password and check ~/.ssh/authorized_keys";

/// The one thing to do next, which the reader can do and Guard will allow.
fn next(b: &Block, act: &Act, platform: Platform) -> String {
    let then_look = || format!("Then run {} log to see what it did.", crate::notify::guard_command(platform));
    let stop = act.worry == Worry::Stop;
    match b.kind.class() {
        _ if self_test(b) => String::new(),
        OriginClass::Agent => {
            let own = if b.outcome == Outcome::Denied { &act.if_stopped } else { &act.if_allowed };
            own.clone().unwrap_or_else(|| if stop { then_look() } else { NOT_ASKED.to_owned() })
        }
        OriginClass::Package => "Check the package before you use it.".to_owned(),
        OriginClass::Probe => String::new(),
        OriginClass::Pipeline => "Check what that step of the job runs.".to_owned(),
        OriginClass::Remote if stop => format!("If it was not you, {KEYS_TOO}."),
        OriginClass::Remote => format!("If that login was not you, end it, {KEYS_TOO}."),
        OriginClass::Content | OriginClass::Exposed if stop => then_look(),
        OriginClass::Content => "If you did not expect this, close what you opened.".to_owned(),
        OriginClass::Exposed => "If you did not expect this, stop that server.".to_owned(),
    }
}

/// `what`, a phrase of the rules' own, with "a" or "an" where one belongs.
pub fn article(what: &str) -> String {
    let head = what.split([',', '(']).next().unwrap_or(what);
    let head = [" of ", " for ", " loaded ", " a version manager "].iter().filter_map(|w| head.find(w)).min().map_or(head, |at| &head[..at]);
    let last = head.rsplit(' ').next().unwrap_or(head);
    const NONE: [&str; 14] =
        ["settings", "code", "source", "configuration", "instructions", "choices", "keys", "preferences", "crontabs", "extensions", "files", "Node.js", "logins", "access"];
    let owned = head.split(' ').any(|w| w.ends_with("'s"));
    let named = ["a ", "an ", "the ", "your ", "Claude Code's "].iter().any(|w| what.starts_with(w));
    if named || (NONE.contains(&last) && !owned) {
        return what.to_owned();
    }
    let vowel = what.starts_with(['a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O']) || what.starts_with("SSH");
    format!("{} {what}", if vowel { "an" } else { "a" })
}

/// A title's ending as the rules write it, "Changing the Firewall", as the
/// words of a sentence, for one that was stopped and one that was not. Names
/// keep their capitals.
pub fn ending(title: &str) -> (String, String) {
    const NAMES: [&str; 6] = ["System Integrity Protection", "FileVault", "Mac's", "Mac", "SSH", "Gatekeeper"];
    let mut doing = title.split(' ').map(|w| if NAMES.contains(&w) { w.to_owned() } else { w.to_lowercase() }).collect::<Vec<_>>().join(" ");
    for name in NAMES.iter().filter(|n| n.contains(' ')) {
        doing = doing.replace(&name.to_lowercase(), name);
    }
    let did = match doing.split_once(' ') {
        Some((verb, rest)) => format!("{} {rest}", past(verb)),
        None => past(&doing),
    };
    (doing, did)
}

/// The past of a verb given as "changing".
fn past(gerund: &str) -> String {
    match gerund {
        "writing" => "wrote".to_owned(),
        "reading" => "read".to_owned(),
        "making" => "made".to_owned(),
        "putting" => "put".to_owned(),
        "taking" => "took".to_owned(),
        "running" => "ran".to_owned(),
        "resetting" => "reset".to_owned(),
        "stopping" => "stopped".to_owned(),
        _ => gerund.strip_suffix("ing").map_or_else(|| gerund.to_owned(), |stem| format!("{stem}ed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::AgentKind;

    fn block(kind: AgentKind, outcome: Outcome) -> Block {
        Block { kind, outcome, ..crate::words::tests::block() }
    }

    fn said(b: &Block) -> (String, String) {
        crate::words::notification_on(b, Some("/Users/e2"), Platform::MacOs)
    }

    #[test]
    fn each_outcome_has_one_wording_of_its_own() {
        for (outcome, title, body) in [
            (Outcome::Denied, "Claude Code was stopped reading your AWS credentials", "Nothing was read. It tried to read “~/.aws/credentials”, using “python3”. "),
            (
                Outcome::WouldDeny,
                "Claude Code would have been stopped reading your AWS credentials",
                "Guard is only observing, so nothing was stopped. It used “python3” to read “~/.aws/credentials”. ",
            ),
            (Outcome::AllowedByException, "Claude Code read your AWS credentials", "Your exception allowed it. It used “python3” to read “~/.aws/credentials”. "),
            (Outcome::ObservedWhilePaused, "Claude Code read your AWS credentials", "Guard is paused, so it was allowed. It used “python3” to read “~/.aws/credentials”. "),
            (Outcome::Told, "Claude Code read your AWS credentials", "Guard allowed it. It used “python3” to read “~/.aws/credentials”. "),
        ] {
            let said = said(&block(AgentKind::ClaudeCode, outcome));
            assert_eq!(said.0, title);
            assert!(said.1.starts_with(body), "{outcome:?}: {}", said.1);
        }
    }

    #[test]
    fn whoever_did_it_is_named_and_what_to_do_is_about_them() {
        for (kind, who, step) in [
            (AgentKind::Codex, "Codex", "If you did not ask for this, stop the agent. To allow it once you know why, see guard log."),
            (AgentKind::InstallScript, "A package", "This is unusual. Check the package before you use it. guard log shows what it tried."),
            (AgentKind::BuildScript, "A package", "This is unusual. Check the package before you use it. guard log shows what it tried."),
            (AgentKind::CiStep, "A CI step", "using “python3”. Check what that step of the job runs. guard log shows what it tried."),
            (AgentKind::Remote, "An SSH login", "If that login was not you, end it, change your password and check ~/.ssh/authorized_keys."),
            (AgentKind::Content, "Something you opened", "This is unusual. If you did not expect this, close what you opened. guard log shows what it tried."),
            (AgentKind::Exposed, "A server others can reach", "using “python3”. If you did not expect this, stop that server. guard log shows what it tried."),
            (AgentKind::SelfTest, "Guard's self-test", "This is part of the self-test."),
        ] {
            let (title, body) = said(&block(kind, Outcome::Denied));
            assert_eq!(title, format!("{who} was stopped reading your AWS credentials"), "{kind:?}");
            assert!(body.contains(step), "{kind:?}: {body}");
        }
    }

    #[test]
    fn what_a_stranger_does_is_never_called_harmless() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Exposed] {
            assert_eq!(worry(&block(kind, Outcome::Told), Worry::Harmless), "", "{kind:?}");
        }
        assert_eq!(worry(&block(AgentKind::ClaudeCode, Outcome::Told), Worry::Harmless), "This is usually harmless.");
    }

    /// The name is the package's to choose, so one that is not of the shape a
    /// registry allows is not repeated.
    #[test]
    fn a_package_is_named_only_where_the_block_shows_which() {
        let who_ran = |process: &str| who(&Block { process: process.into(), ..block(AgentKind::InstallScript, Outcome::Denied) });
        for (process, who) in [
            ("/w/node_modules/esbuild/bin/esbuild", "Package “esbuild”"),
            ("/w/node_modules/@scope/tool/run", "Package “@scope/tool”"),
            ("/w/node_modules/a/node_modules/b/x", "Package “b”"),
            ("/w/target/debug/build/ring-0123456789abcdef/build-script-build", "Package “ring”"),
            ("/w/target/debug/build/my-crate-0123456789abcdef/build-script-main", "Package “my-crate”"),
            ("/bin/sh", "A package"),
            ("/w/node_modules/esbuild", "A package"),
            ("/w/node_modules/.bin/esbuild", "A package"),
            ("/w/node_modules/npm was allowed by you/x", "A package"),
            ("/w/node_modules/caf\u{e9}/x", "A package"),
            ("/w/node_modules/new\nline/x", "A package"),
            ("/w/node_modules//x", "A package"),
            ("/w/build/x/build-script-build", "A package"),
        ] {
            assert_eq!(who_ran(process), who, "{process}");
        }
        assert_eq!(who_ran(&format!("/w/node_modules/{}/x", "a".repeat(PACKAGE_LEN))), format!("Package “{}”", "a".repeat(PACKAGE_LEN)));
        assert_eq!(who_ran(&format!("/w/node_modules/{}/x", "a".repeat(PACKAGE_LEN + 1))), "A package");
        assert_eq!(who(&Block { process: "/w/node_modules/esbuild/bin/esbuild".into(), ..block(AgentKind::ClaudeCode, Outcome::Denied) }), "Claude Code", "an agent's own act is not a package's");
    }

    #[test]
    fn a_long_host_keeps_its_end_which_says_whose_it_is() {
        assert_eq!(host("example.com"), "“example.com”");
        let long = format!("{}.login.example.com", "www-github-com-".repeat(12));
        let shown = host(&long);
        assert!(shown.starts_with("“…") && shown.ends_with(".login.example.com”") && shown.chars().count() == PLACE_LEN + 2, "{shown}");
        assert_eq!(host("a”b"), "“a\\u{201d}b”");
    }

    #[test]
    fn a_long_path_keeps_its_end() {
        assert_eq!(place("/Users/e2/.aws/credentials", Some("/Users/e2")), "“~/.aws/credentials”");
        let exact = format!("/{}", "a".repeat(PLACE_LEN - 1));
        assert_eq!(place(&exact, None), format!("“{exact}”"));
        let long = format!("/work/{}/deep/enough/to/need/cutting/short/id_ed25519", "x".repeat(80));
        assert_eq!(place(&long, None), "“\u{2026}/deep/enough/to/need/cutting/short/id_ed25519”");
        for n in 0..200 {
            let shown = place(&format!("/w/{}/{}", "d".repeat(n), "f".repeat(200 - n)), None);
            assert!(shown.chars().count() <= PLACE_LEN + 2 && shown.starts_with("“\u{2026}"), "{shown}");
        }
    }

    #[test]
    fn a_rules_title_reads_as_part_of_a_sentence() {
        for (title, doing, did) in [
            ("Changing the Firewall", "changing the firewall", "changed the firewall"),
            ("Changing System Integrity Protection", "changing System Integrity Protection", "changed System Integrity Protection"),
            ("Changing What the Mac Trusts", "changing what the Mac trusts", "changed what the Mac trusts"),
            ("Writing Over a Disk", "writing over a disk", "wrote over a disk"),
            ("Resetting the Logs", "resetting the logs", "reset the logs"),
        ] {
            assert_eq!(ending(title), (doing.to_owned(), did.to_owned()));
        }
        for (what, with) in [("CI workflow", "a CI workflow"), ("agent or editor settings", "agent or editor settings"), ("SSH private key", "an SSH private key"), ("the system's logs", "the system's logs")] {
            assert_eq!(article(what), with);
        }
    }
}
