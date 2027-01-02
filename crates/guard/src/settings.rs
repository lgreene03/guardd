//! `guard get`: the settings an ordinary developer may want to change, what
//! each is now and what that means. `settings.tsv` is the one list of them.

use std::io::ErrorKind;

use control::protocol::{self, Status, Traces};
use policy::Platform;
use serde::Serialize;

use crate::{linux, network, words};

/// The table, a line for each system, name and value; its head says what each
/// column holds.
pub const TABLE: &str = include_str!("settings.tsv");

const SSH_AGENT: &str = "ssh-agent";

/// One value a setting takes on one system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub name: &'static str,
    pub value: &'static str,
    usual: &'static str,
    pub(crate) key: &'static str,
    pub(crate) stored: &'static str,
    pub option: &'static str,
    pub says: &'static str,
}

/// Every value of every setting on `platform`, in the order they are shown.
pub fn choices(platform: Platform) -> Vec<Choice> {
    let system = if platform == Platform::Linux { "linux" } else { "macos" };
    TABLE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let [on, name, value, usual, key, stored, option, says] = l.split('\t').collect::<Vec<_>>().try_into().ok()?;
            (on == system).then_some(Choice { name, value, usual, key, stored, option, says })
        })
        .collect()
}

/// The settings `platform` has.
pub fn names(platform: Platform) -> Vec<&'static str> {
    let mut names: Vec<_> = choices(platform).iter().map(|c| c.name).collect();
    names.dedup();
    names
}

/// What the installer recorded, as far as this account can read it.
pub struct Record {
    path: &'static str,
    text: Result<String, ErrorKind>,
    /// Whether macOS's analyser has its configuration, where that is known.
    analyser: Option<bool>,
}

impl Record {
    pub fn read(platform: Platform) -> Record {
        let path = if platform == Platform::Linux { linux::SETUP_CONF } else { control::paths::CONFIG };
        let analyser = match std::fs::metadata(control::paths::ANALYSE_CONFIG) {
            Ok(_) => Some(true),
            Err(e) => (e.kind() == ErrorKind::NotFound).then_some(false),
        };
        Record { path, text: std::fs::read_to_string(path).map_err(|e| e.kind()), analyser }
    }

    pub(crate) fn line(&self, key: &str) -> Option<&str> {
        let text = self.text.as_ref().ok()?;
        text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(str::trim).filter(|v| !v.is_empty())
    }

    fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_str(self.text.as_ref().ok()?).ok()
    }

    /// What is recorded at `key`, in the table's `stored` words.
    fn stored(&self, key: &str) -> Option<String> {
        if key.ends_with('?') {
            self.text.as_ref().ok()?;
            return self.analyser.map(|there| if there { "there" } else { "missing" }.to_owned());
        }
        if key.starts_with('/') {
            return Some(self.json()?.pointer(key)?.as_str()?.to_owned());
        }
        self.line(key).map(str::to_owned)
    }

    /// Whose SSH agent the account `uid` uses, as the table stores it; what
    /// to say where that is not what was asked for; and whether Guard's is
    /// another account's.
    fn agent(&self, platform: Platform, uid: u32) -> Option<(String, Option<String>, bool)> {
        let off = if platform == Platform::Linux { "no" } else { "off" };
        let uids: Vec<u32> = if platform == Platform::Linux {
            match self.line("ssh_agent")? {
                "no" => return Some((off.to_owned(), None, false)),
                "unnamed" => vec![],
                v => match v.parse() {
                    Ok(u) => vec![u],
                    Err(_) => return Some((v.to_owned(), None, false)),
                },
            }
        } else {
            let v = self.json()?;
            if v.pointer("/ssh_agent/off").and_then(serde_json::Value::as_bool) == Some(true) {
                return Some((off.to_owned(), None, false));
            }
            let accounts = v.pointer("/ssh_agent/accounts").and_then(|a| a.as_array()).cloned().unwrap_or_default();
            accounts.iter().filter_map(|a| u32::try_from(a.get("uid")?.as_u64()?).ok()).collect()
        };
        Some(if uids.is_empty() {
            (off.to_owned(), Some("Guard is set to stand in front of it, but could not do so when it was installed.".to_owned()), false)
        } else if uid == 0 || uids.contains(&uid) {
            (if platform == Platform::Linux { "UID" } else { "accounts" }.to_owned(), None, false)
        } else {
            let named = |u: &u32| network::account_name(*u).map_or_else(|| format!("user ID {u}"), |n| words::clean(&n, words::NAME_LEN));
            let whose = uids.iter().map(named).collect::<Vec<_>>().join(" and ");
            (off.to_owned(), Some(format!("Guard's SSH agent here is for {whose}, not for this account.")), true)
        })
    }

    /// Why nothing is known from here, and how to see it.
    fn why_not_known(&self) -> String {
        match &self.text {
            Ok(_) => format!("Neither the running Guard nor {} says. Installing Guard again records it.", self.path),
            Err(ErrorKind::NotFound) => format!("The running Guard does not say, and {}, where it is recorded, is not there. Installing Guard again makes it.", self.path),
            Err(ErrorKind::PermissionDenied) => format!("The running Guard does not say, and this account cannot read {}, where it is recorded. sudo guard get shows it.", self.path),
            Err(_) => format!("The running Guard does not say, and {}, where it is recorded, could not be read.", self.path),
        }
    }
}

/// What the running daemon says of the setting `name`, in the table's
/// `stored` words; nothing for one it does not report, or an older daemon.
fn running(st: &Status, name: &str) -> Option<String> {
    let l = st.linux.as_ref();
    let o = l.and_then(|l| l.outside.as_deref());
    let said = match name {
        "connections" if l.is_some() => o?.network.as_str(),
        "connections" => st.network.as_ref()?.setting.as_str(),
        "docker" => o?.root_sockets.as_str(),
        "drives" => l?.volumes.as_ref()?.setting.as_str(),
        "records" if l.is_some() => match l?.traces? {
            Traces::Off => "off",
            Traces::Told => "told",
            Traces::Refused => "refused",
            Traces::Unknown => return None,
        },
        "records" => st.records.as_ref()?.setting.as_str(),
        "log-detail" if l.is_some() => l?.log_level.as_deref()?,
        "log-detail" => st.analyser.as_ref()?.log_level.as_str(),
        _ => return None,
    };
    (!said.is_empty()).then(|| said.to_owned())
}

/// Whether the setting is on and the part of Guard that carries it out is
/// known not to be.
fn idle(st: &Status, name: &str, stored: &str) -> bool {
    if stored == "off" {
        return false;
    }
    let Some(l) = &st.linux else {
        return name == "connections" && st.network.as_ref().is_some_and(|n| !n.watched && !n.answered);
    };
    let o = l.outside.as_deref();
    match name {
        "connections" => o.is_some_and(|o| !linux::network_loaded(o)),
        "docker" => o.is_some_and(|o| !o.loaded(protocol::OUTSIDE_CORE)),
        "drives" => l.volumes.as_ref().is_some_and(|v| !v.watched),
        _ => false,
    }
}

/// One setting as it is now.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Shown {
    pub name: &'static str,
    /// None where it is not known.
    pub value: Option<String>,
    pub usual: &'static str,
    pub says: Option<&'static str>,
    /// `daemon` or `installer`, by which of them says it.
    pub from: Option<&'static str>,
    /// What the installer recorded, where the daemon runs with something else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded: Option<String>,
    pub notes: Vec<String>,
    /// Whether it is another account's, so that its option changes nothing
    /// for this one.
    #[serde(skip)]
    pub(crate) others: bool,
}

/// What `guard get` shows.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct View {
    /// Why no setting is shown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<&'static str>,
    /// Whether Guard only observes, so that nothing it would refuse is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observing: Option<bool>,
    pub settings: Vec<Shown>,
    #[serde(skip)]
    platform: Platform,
}

/// The settings of `platform` as `st` and `record` have them for the account
/// `uid`, or the one called `only`; or why none can be given. A session is
/// shown none, and a name it gives is not held against them.
pub fn view(platform: Platform, st: &Status, record: &Record, uid: u32, only: Option<&str>) -> Result<View, String> {
    match st.caller.session.as_deref() {
        None => {}
        Some(protocol::UNPLACED) => return Err("Guard cannot tell yet whether this runs inside a session, so its settings are not shown. Run it again in a moment.".into()),
        Some(protocol::UNPROVEN) => return Err("Guard cannot show that this runs outside every session, so its settings are not shown. Run it from a new terminal.".into()),
        Some(_) => return Ok(View { hidden: Some("This runs inside a session, where Guard's settings are not shown."), observing: None, settings: vec![], platform }),
    }
    let names = names(platform);
    if let Some(n) = only.filter(|n| !names.contains(n)) {
        return Err(format!("no setting here is called {:?}. They are {}.", words::clean(n, words::NAME_LEN), names.join(", ")));
    }
    let all = choices(platform);
    let mut settings: Vec<Shown> = names.into_iter().map(|name| shown(platform, &all, st, record, uid, name)).collect();
    let now: Vec<(&str, Option<String>)> = settings.iter().map(|s| (s.name, s.value.clone())).collect();
    for s in &mut settings {
        let with = |c: &&Choice| c.usual.strip_prefix("with:").and_then(|w| w.split_once('=')).is_some_and(|(n, v)| now.iter().any(|(name, value)| *name == n && value.as_deref() == Some(v)));
        let of = || all.iter().filter(|c| c.name == s.name);
        s.usual = of().find(with).or_else(|| of().find(|c| c.usual == "usual")).map_or("", |c| c.value);
    }
    settings.retain(|s| only.is_none_or(|o| o == s.name));
    Ok(View { hidden: None, observing: Some(st.mode != "enforce"), settings, platform })
}

fn shown(platform: Platform, all: &[Choice], st: &Status, record: &Record, uid: u32, name: &'static str) -> Shown {
    let of: Vec<&Choice> = all.iter().filter(|c| c.name == name).collect();
    let known = |stored: &str| of.iter().copied().find(|c| c.stored == stored);
    let plain = |stored: &str| known(stored).map_or_else(|| words::clean(stored, words::NAME_LEN), |c| c.value.to_owned());
    let mut notes = Vec::new();
    let mut others = false;
    let recorded = if name == SSH_AGENT {
        record.agent(platform, uid).map(|(stored, note, another)| {
            notes.extend(note);
            others = another;
            stored
        })
    } else {
        of.first().and_then(|c| record.stored(c.key))
    };
    let runs = running(st, name);
    let differs = match (&runs, &recorded) {
        (Some(a), Some(b)) if a != b => Some(plain(b)),
        _ => None,
    };
    let from = if runs.is_some() { Some("daemon") } else { recorded.is_some().then_some("installer") };
    let Some(stored) = runs.or(recorded) else {
        return Shown { name, value: None, usual: "", says: None, from, recorded: None, notes: vec![record.why_not_known()], others };
    };
    let choice = known(&stored);
    if choice.is_none() {
        notes.push("This guard command does not know that value. It may be older than the Guard that is running.".to_owned());
    }
    if idle(st, name, &stored) {
        notes.push("It does nothing at the moment, since a part of Guard it needs is not running. guard coverage says more.".to_owned());
    }
    if name == "connections" && platform == Platform::Linux && stored == "on" && record.line("network_agents") == Some("refused") {
        notes.push("Here it is set to refuse a coding agent those too, not only to tell you.".to_owned());
    }
    if name == "git-login" && stored == "no" && record.line("bind_tools") == Some("yes") {
        notes.push("But --bind-tools is on, so Ubuntu's own git and gh can still use one.".to_owned());
    }
    if let Some(r) = &differs {
        // On Linux the unit holds the value, and the daemon reads no record.
        let when = if platform == Platform::Linux { "the next install puts in force" } else { "takes effect when Guard next starts" };
        notes.push(format!("Guard runs with this now, but {} says {r}, which {when}.", record.path));
    }
    Shown { name, value: Some(plain(&stored)), usual: "", says: choice.map(|c| c.says), from, recorded: differs, notes, others }
}

/// The view in words.
pub fn text(v: &View, only: Option<&str>) -> String {
    if let Some(why) = v.hidden {
        return format!("{why}\n");
    }
    let mut out = String::new();
    if v.observing == Some(true) {
        out.push_str("Guard only observes now: whatever is set here, it refuses nothing.\n\n");
    }
    for s in &v.settings {
        let value = s.value.as_deref().unwrap_or("not known");
        let usual = if s.value.as_deref() == Some(s.usual) { String::new() } else { format!("usual is {}", s.usual) };
        out.push_str(format!("{:<12} {value:<10} {usual}", s.name).trim_end());
        out.push('\n');
        for line in s.says.into_iter().chain(s.notes.iter().map(String::as_str)) {
            out.push_str(&format!("    {line}\n"));
        }
    }
    let Some(s) = v.settings.first().filter(|_| only.is_some()) else {
        let recorded: Vec<&str> = v.settings.iter().filter(|s| s.from == Some("installer")).map(|s| s.name).collect();
        out.push('\n');
        if !recorded.is_empty() {
            out.push_str(&format!("Shown as last installed, without checking that it works: {}.\n", recorded.join(", ")));
        }
        out.push_str("guard get NAME shows one of them, and how to change it.\n");
        return out;
    };
    if s.others {
        return out;
    }
    if v.platform == Platform::Linux {
        out.push_str("To change it:\n");
        for c in choices(v.platform).iter().filter(|c| c.name == s.name && Some(c.value) != s.value.as_deref()) {
            out.push_str(&format!("    sudo guard set {} {}\n", c.name, c.value));
        }
        return out;
    }
    let options: Vec<&str> = choices(v.platform).iter().filter(|c| c.name == s.name && Some(c.value) != s.value.as_deref()).map(|c| c.option).collect();
    let options = match options.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    };
    out.push_str(&format!("To change it, install Guard again with {options}.\n"));
    if s.name == "analyser" {
        let (turning, level) = if s.value.as_deref() == Some("on") { ("off", "decisions") } else { ("on", "all, which logs every program started on this Mac") };
        out.push_str(&format!("Turning it {turning} also sets log-detail to {level}, unless you give --log-level too.\n"));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use control::protocol::{AnalyserStatus, LinuxOutside, LinuxVolumes, NetworkStatus, RecordsStatus};
    use std::collections::BTreeSet;

    const BOTH: [Platform; 2] = [Platform::MacOs, Platform::Linux];
    pub(crate) const LINUX_CONF: &str = "bind_tools=no\nssh_agent=1000\ngit_helper=yes\nnetwork=told\nroot_sockets=told\nvolumes=told\ntraces=refused\ntripwire=told\nanalyse=on\nlog_level=sessions\n";
    const MAC_CONF: &str = r#"{"version": 1, "log_level": "decisions", "network": {"network": "told"}, "volumes": {"setting": "told", "own": []},
        "traces": "refused", "tripwire": {"setting": "told"}, "ssh_agent": {"accounts": [{"uid": 501}]}}"#;

    /// A daemon on `platform` that reports every setting it can, each usual.
    pub(crate) fn status(platform: Platform) -> Status {
        let mut st = linux::tests::status();
        if platform == Platform::Linux {
            let l = st.linux.as_mut().expect("linux");
            l.log_level = Some("sessions".into());
            l.volumes = Some(Box::new(LinuxVolumes { setting: "told".into(), watched: true, ..Default::default() }));
            let groups = [protocol::OUTSIDE_CORE, protocol::OUTSIDE_NET].map(str::to_owned).to_vec();
            l.outside = Some(Box::new(LinuxOutside { groups, network: "told".into(), root_sockets: "told".into(), ..Default::default() }));
        } else {
            st.linux = None;
            st.network = Some(Box::new(NetworkStatus { setting: "told".into(), watched: true, ..Default::default() }));
            st.records = Some(Box::new(RecordsStatus { setting: "refused".into() }));
            st.analyser = Some(Box::new(AnalyserStatus { log_level: "decisions".into(), ..Default::default() }));
        }
        st
    }

    pub(crate) fn record(platform: Platform) -> Record {
        let (path, text) = if platform == Platform::Linux { (linux::SETUP_CONF, LINUX_CONF) } else { (control::paths::CONFIG, MAC_CONF) };
        Record { path, text: Ok(text.into()), analyser: Some(false) }
    }

    /// One that the account that asks cannot read.
    pub(crate) fn unread(platform: Platform) -> Record {
        Record { text: Err(ErrorKind::PermissionDenied), ..record(platform) }
    }

    /// What `guard get` shows for the developer's account.
    fn seen(platform: Platform, st: &Status, record: &Record, only: Option<&str>) -> View {
        view(platform, st, record, uid(platform), only).expect("shown")
    }

    pub(crate) fn uid(platform: Platform) -> u32 {
        if platform == Platform::Linux { 1000 } else { 501 }
    }

    /// What `guard get NAME` prints, and the setting it prints it of.
    fn one(platform: Platform, st: &Status, record: &Record, name: &str) -> (String, Shown) {
        let mut v = seen(platform, st, record, Some(name));
        assert_eq!(v.settings.len(), 1, "{name}");
        (text(&v, Some(name)), v.settings.remove(0))
    }

    pub(crate) fn with(platform: Platform, from: &str, to: &str) -> Record {
        let r = record(platform);
        let text = r.text.expect("text");
        assert!(text.contains(from), "{from}");
        Record { text: Ok(text.replace(from, to)), ..r }
    }

    #[test]
    fn the_table_is_whole_and_in_plain_words() {
        let lines: Vec<&str> = TABLE.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(lines.len(), BOTH.iter().map(|p| choices(*p).len()).sum::<usize>(), "a line that cannot be read");
        assert_eq!(names(Platform::MacOs), ["ssh-agent", "connections", "drives", "records", "searching", "analyser", "log-detail"]);
        assert_eq!(names(Platform::Linux), ["ssh-agent", "git-login", "connections", "docker", "drives", "records", "searching", "analyser", "log-detail"]);
        for p in BOTH {
            let all = choices(p);
            for name in names(p) {
                let of: Vec<&Choice> = all.iter().filter(|c| c.name == name).collect();
                assert!(of.len() > 1 && of.iter().all(|c| c.key == of[0].key), "{name}");
                assert_eq!(of.iter().map(|c| c.usual == "usual").collect::<Vec<_>>(), (0..of.len()).map(|n| n == 0).collect::<Vec<_>>(), "{name}: the usual value first, and one");
                for column in [|c: &Choice| c.value, |c: &Choice| c.stored, |c: &Choice| c.option, |c: &Choice| c.says] {
                    assert_eq!(of.iter().map(|c| column(c)).collect::<BTreeSet<_>>().len(), of.len(), "{name}");
                }
            }
            for c in &all {
                if let Some((name, value)) = c.usual.strip_prefix("with:").and_then(|w| w.split_once('=')) {
                    assert!(all.iter().any(|o| (o.name, o.value) == (name, value)), "{}", c.usual);
                }
                let said = format!("{} {} {}", c.name, c.value, c.says).to_lowercase();
                for word in ["tripwire", "trace", "root socket", "r-0", "r-1", "bpf", "session root", "guardd", "foothold", "\u{2013}", "\u{2014}", " - "] {
                    assert!(!said.contains(word), "{word}: {said}");
                }
                assert!(c.says.ends_with('.') && c.option.starts_with("--") && c.value.len() <= 10 && c.name.len() <= 12, "{c:?}");
            }
        }
    }

    /// What a person has to know of a value, and what is so on one system only.
    #[test]
    fn a_sentence_says_what_is_so_on_its_system() {
        for p in BOTH {
            let (linux, mac) = (p == Platform::Linux, p == Platform::MacOs);
            for c in choices(p) {
                let has = |words: &str| c.says.contains(words);
                let id = format!("{p:?} {} {}: {}", c.name, c.value, c.says);
                match (c.name, c.value) {
                    ("ssh-agent", "guard") => assert_eq!((has("Guard runs an SSH agent for you"), has("Keys in any other SSH agent are not covered.")), (linux, linux), "{id}"),
                    ("git-login", "guard") => assert!(has("for the account it was set up for"), "{id}"),
                    ("drives", _) => assert_eq!(has("cloud"), mac, "{id}"),
                    ("records", "told" | "off") => assert!(!has("mail") && !has("audit log"), "{id}"),
                    ("searching", _) => assert!(has("a coding agent or an install script") || has("A coding agent or an install script"), "{id}"),
                    ("analyser", "on") => assert_eq!(has("can tell you of some"), linux, "{id}"),
                    ("log-detail", "all") if mac => assert!(has("every program started on this Mac, yours too"), "{id}"),
                    ("log-detail", value) => {
                        assert!(has("The log keeps uses of credential files, your own too, and "), "{id}");
                        assert_eq!(has("when each coding agent or install script started"), value == "decisions", "{id}");
                    }
                    _ => {}
                }
            }
        }
    }

    /// Each option's words in a script's own usage are the table's.
    #[test]
    fn the_installers_take_the_tables_words() {
        let mac = include_str!("../../../packaging/guard-setup.sh");
        let linux = include_str!("../../../packaging/linux/guard-setup.sh");
        for (p, script) in [(Platform::MacOs, mac), (Platform::Linux, linux)] {
            let usage: String = script.lines().filter(|l| if p == Platform::Linux { l.contains("usage: guard-setup.sh install ") } else { l.starts_with('#') }).collect::<Vec<_>>().join("\n");
            for name in names(p) {
                let of: Vec<Choice> = choices(p).into_iter().filter(|c| c.name == name).collect();
                let Some((flag, _)) = of[0].option.split_once(' ') else {
                    for c in &of {
                        assert!(usage.split(['[', ']', ' ', '\n', '|']).any(|w| w == c.option), "{}", c.option);
                    }
                    continue;
                };
                let (_, after) = usage.split_once(&format!("[{flag} ")).unwrap_or_else(|| panic!("{flag} is not in the usage"));
                let words: BTreeSet<&str> = after.split([']', ' ', '\n']).next().expect("words").split('|').collect();
                assert_eq!(of.iter().map(|c| c.option.strip_prefix(flag).expect("one flag").trim()).collect::<BTreeSet<_>>(), words, "{name}");
            }
        }
    }

    /// The words in backticks that `cell` gives for `system`: a part that
    /// starts with a system's name is that one's alone.
    fn for_system<'a>(cell: &'a str, system: &str) -> Vec<&'a str> {
        let parts = cell.split(';').map(str::trim).filter(|p| !p.starts_with("on ") || p.starts_with(&format!("on {system} ")));
        parts.flat_map(|p| p.split('`').skip(1).step_by(2)).collect()
    }

    #[test]
    fn the_guides_table_is_this_one() {
        let guide = include_str!("../../../docs/guide/commands.md");
        let section = guide.split_once("\n## Settings\n").and_then(|(_, s)| s.split_once("\n## ")).expect("the section").0;
        let rows: Vec<Vec<&str>> = section.lines().filter(|l| l.starts_with("| `")).map(|l| l.trim_matches('|').split('|').map(str::trim).collect()).collect();
        for (p, system) in [(Platform::MacOs, "macOS"), (Platform::Linux, "Linux")] {
            let here: Vec<&Vec<&str>> = rows.iter().filter(|r| !for_system(r[1], system).is_empty()).collect();
            assert_eq!(here.iter().map(|r| r[0].trim_matches('`')).collect::<Vec<_>>(), names(p));
            for (row, name) in here.iter().zip(names(p)) {
                let of: Vec<Choice> = choices(p).into_iter().filter(|c| c.name == name).collect();
                let values = for_system(row[1], system);
                assert_eq!(values[0], of[0].value, "{name}: the usual value first");
                assert_eq!(values.iter().copied().collect::<BTreeSet<_>>(), of.iter().map(|c| c.value).collect(), "{name}");
                let flags: BTreeSet<&str> = of.iter().map(|c| c.option.split(' ').next().expect("a flag")).collect();
                assert_eq!(for_system(row[2], system).into_iter().collect::<BTreeSet<_>>(), flags, "{name}");
                for c in &of {
                    if c.option.split_once(' ').is_some_and(|(_, word)| word != c.value) {
                        assert!(row[3].contains(&format!("`{}`, which is `{}`", c.value, c.option)), "{name}: {}", c.option);
                    }
                }
            }
        }
    }

    #[test]
    fn a_usual_install_is_shown_as_such_on_each_system() {
        for p in BOTH {
            let v = seen(p, &status(p), &record(p), None);
            let said = text(&v, None);
            assert!(!said.contains("usual is") && !said.contains("not known"), "{said}");
            let heads: Vec<&str> = said.lines().filter(|l| !l.starts_with(' ') && !l.is_empty()).collect();
            let want: &[&str] = if p == Platform::Linux {
                &["ssh-agent    guard", "git-login    guard", "connections  told", "docker       told", "drives       told", "records      refused", "searching    told", "analyser     on", "log-detail   sessions"]
            } else {
                &["ssh-agent    guard", "connections  told", "drives       told", "records      refused", "searching    told", "analyser     off", "log-detail   decisions"]
            };
            let (heads, end) = heads.split_at(want.len());
            let recorded = if p == Platform::Linux { "ssh-agent, git-login, searching, analyser" } else { "ssh-agent, drives, searching, analyser" };
            assert_eq!(heads, want, "{said}");
            assert_eq!(end, [&format!("Shown as last installed, without checking that it works: {recorded}."), "guard get NAME shows one of them, and how to change it."], "{said}");
            assert!(!one(p, &status(p), &record(p), "searching").0.contains("last installed"));
            for (s, c) in v.settings.iter().zip(choices(p).iter().filter(|c| c.usual == "usual")) {
                assert_eq!((s.says, &s.recorded, s.notes.len()), (Some(c.says), &None, 0), "{}", s.name);
                let reported = ["connections", "docker", "records", "log-detail"].contains(&s.name) || (s.name == "drives" && p == Platform::Linux);
                assert_eq!(s.from, Some(if reported { "daemon" } else { "installer" }), "{}", s.name);
            }
        }
    }

    /// Each value, recorded by the installer and, where the daemon reports the
    /// setting, run with: its own word, its sentence, the usual one where it
    /// differs, and the options of the others.
    #[test]
    fn each_value_is_shown_by_its_own_word_and_sentence() {
        for p in BOTH {
            let all = choices(p);
            for c in &all {
                let mut st = status(p);
                let r = match (p, c.stored) {
                    (_, "there" | "missing") => Record { analyser: Some(c.stored == "there"), ..record(p) },
                    (_, "UID" | "accounts") => record(p),
                    (_, "off") if c.name == SSH_AGENT => with(p, r#"{"accounts": [{"uid": 501}]}"#, r#"{"off": true}"#),
                    (Platform::Linux, v) => Record { text: Ok(record(p).text.expect("text").lines().map(|l| if l.starts_with(&format!("{}=", c.key)) { format!("{}={v}\n", c.key) } else { format!("{l}\n") }).collect()), ..record(p) },
                    (_, v) => {
                        let mut json: serde_json::Value = serde_json::from_str(MAC_CONF).expect("json");
                        *json.pointer_mut(c.key).expect(c.key) = v.into();
                        Record { text: Ok(json.to_string()), ..record(p) }
                    }
                };
                match (st.linux.as_mut(), c.name) {
                    (Some(l), "connections") => l.outside.as_mut().expect("outside").network = c.stored.into(),
                    (Some(l), "docker") => l.outside.as_mut().expect("outside").root_sockets = c.stored.into(),
                    (Some(l), "drives") => l.volumes.as_mut().expect("volumes").setting = c.stored.into(),
                    (Some(l), "records") => l.traces = serde_json::from_value(c.stored.into()).ok(),
                    (Some(l), "log-detail") => l.log_level = Some(c.stored.into()),
                    (None, "connections") => st.network.as_mut().expect("network").setting = c.stored.into(),
                    (None, "records") => st.records.as_mut().expect("records").setting = c.stored.into(),
                    (None, "log-detail") => st.analyser.as_mut().expect("analyser").log_level = c.stored.into(),
                    _ => {}
                }
                let (said, _) = one(p, &st, &r, c.name);
                let others: Vec<&str> = all.iter().filter(|o| o.name == c.name && o.value != c.value).map(|o| o.option).collect();
                let usual = all.iter().find(|o| o.name == c.name && o.usual == "usual").expect("usual");
                let head = if c.value == usual.value { format!("{:<12} {}", c.name, c.value) } else { format!("{:<12} {:<10} usual is {}", c.name, c.value, usual.value) };
                let options = if others.len() > 1 { format!("{} or {}", others[..others.len() - 1].join(", "), others[others.len() - 1]) } else { others[0].to_owned() };
                if p == Platform::Linux {
                    let ways: String = all.iter().filter(|o| o.name == c.name && o.value != c.value).map(|o| format!("    sudo guard set {} {}\n", o.name, o.value)).collect();
                    assert_eq!(said, format!("{head}\n    {}\nTo change it:\n{ways}", c.says));
                    continue;
                }
                let too = match (c.name, c.value) {
                    ("analyser", "on") => "Turning it off also sets log-detail to decisions, unless you give --log-level too.\n",
                    ("analyser", _) => "Turning it on also sets log-detail to all, which logs every program started on this Mac, unless you give --log-level too.\n",
                    _ => "",
                };
                assert_eq!(said, format!("{head}\n    {}\nTo change it, install Guard again with {options}.\n{too}", c.says));
            }
        }
    }

    #[test]
    fn what_runs_is_shown_where_the_record_differs_and_that_is_said() {
        let p = Platform::Linux;
        let (said, s) = one(p, &status(p), &with(p, "network=told", "network=on"), "connections");
        assert_eq!((s.value.as_deref(), s.recorded.as_deref(), s.from), (Some("told"), Some("scripts"), Some("daemon")));
        assert!(said.contains("    Guard runs with this now, but /etc/guard-linux/setup.conf says scripts, which the next install puts in force.\n"), "{said}");
        let p = Platform::MacOs;
        let (said, s) = one(p, &status(p), &with(p, r#""traces": "refused""#, r#""traces": "off""#), "records");
        assert_eq!((s.value.as_deref(), s.recorded.as_deref()), (Some("refused"), Some("off")));
        assert!(said.contains("guardd.json says off, which takes effect when Guard next starts.\n"), "{said}");
    }

    /// A daemon that does not report a setting, as an older one may not, leaves
    /// the record; with no record to read either, it is not known, and why and
    /// how to see it are said.
    #[test]
    fn what_cannot_be_read_is_said_not_to_be_known() {
        for p in BOTH {
            let mut old = status(p);
            (old.network, old.records, old.analyser) = (None, None, None);
            if let Some(l) = old.linux.as_mut() {
                (l.outside, l.volumes, l.traces, l.log_level) = (Some(Box::default()), None, Some(Traces::Unknown), None);
            }
            let r = Record { analyser: Some(p == Platform::Linux), ..record(p) };
            for s in seen(p, &old, &r, None).settings {
                assert!(s.from == Some("installer") && s.value.is_some(), "{s:?}");
            }
            for (kind, want) in [
                (ErrorKind::PermissionDenied, "sudo guard get shows it."),
                (ErrorKind::NotFound, "is not there. Installing Guard again makes it."),
                (ErrorKind::InvalidData, "could not be read."),
            ] {
                let blind = Record { text: Err(kind), ..record(p) };
                for s in seen(p, &old, &blind, None).settings {
                    let (said, _) = one(p, &old, &blind, s.name);
                    assert!(s.value.is_none() && s.from.is_none() && s.says.is_none(), "{s:?}");
                    assert!(said.starts_with(&format!("{:<12} not known  usual is {}\n    The running Guard does not say, and ", s.name, s.usual)) && said.contains(want), "{said}");
                }
                // What the daemon reports needs no record.
                assert_eq!(one(p, &status(p), &blind, "records").1.value.as_deref(), Some("refused"));
            }
            let empty = Record { text: Ok(if p == Platform::Linux { "traces=\n" } else { "{}" }.into()), ..record(p) };
            assert!(one(p, &old, &empty, "records").0.contains("says. Installing Guard again records it."));
        }
        let unseen = Record { analyser: None, ..record(Platform::MacOs) };
        assert_eq!(one(Platform::MacOs, &status(Platform::MacOs), &unseen, "analyser").1.value, None);
    }

    #[test]
    fn a_value_the_table_does_not_know_is_shown_as_it_is_and_said() {
        let p = Platform::Linux;
        let mut st = status(p);
        st.linux.as_mut().expect("linux").outside.as_mut().expect("outside").root_sockets = "some\u{1b}[2J".into();
        let (said, s) = one(p, &st, &record(p), "docker");
        assert!(said.starts_with("docker       some") && !said.contains('\u{1b}') && said.contains("usual is told"), "{said}");
        assert!(said.contains("    This guard command does not know that value.") && said.ends_with("To change it:\n    sudo guard set docker told\n    sudo guard set docker scripts\n    sudo guard set docker all\n"), "{said}");
        assert_eq!((s.says, s.recorded.as_deref()), (None, Some("told")));
        assert_eq!(one(p, &st, &with(p, "ssh_agent=1000", "ssh_agent=dev"), "ssh-agent").1.value.as_deref(), Some("dev"));
    }

    /// No setting is shown to a session or to what may be one, nor the name or
    /// the option of any, nor a command, whatever name it gives. What may be
    /// one gets no answer, which a script could take for there being none.
    #[test]
    fn a_session_is_shown_no_setting_and_no_way_to_change_one() {
        for p in BOTH {
            for session in ["812.3", protocol::UNPLACED, protocol::UNPROVEN] {
                let mut st = status(p);
                st.caller.session = Some(session.into());
                for only in [None, Some("records"), Some("x")] {
                    let v = view(p, &st, &record(p), uid(p), only);
                    assert_eq!(v.is_ok(), session == "812.3", "{session}");
                    let said = match &v {
                        Ok(v) => vec![text(v, only), serde_json::to_string(v).expect("json")],
                        Err(why) => vec![why.clone()],
                    };
                    for said in said {
                        assert!(said.contains("settings are not shown"), "{said}");
                        for word in names(p).into_iter().chain(["--", "guard get", "sudo", "install", "told", "refused", "observing"]) {
                            assert!(!said.contains(word), "{word}: {said}");
                        }
                    }
                }
            }
            let wrong = view(p, &status(p), &record(p), uid(p), Some("trace")).expect_err("no such setting");
            assert!(wrong.starts_with("no setting here is called \"trace\". They are ssh-agent, ") && wrong.ends_with("log-detail."), "{wrong}");
            assert_eq!(view(p, &status(p), &record(p), uid(p), Some("docker")).is_ok(), p == Platform::Linux);
        }
    }

    /// Whose SSH agent an account uses goes by that account. Where Guard's is
    /// another's, its option would change nothing here, and is not given.
    #[test]
    fn the_ssh_agent_is_shown_as_it_is_for_the_account_that_asks() {
        for (p, mine, none) in [(Platform::Linux, "ssh_agent=1000", "ssh_agent=unnamed"), (Platform::MacOs, r#", "ssh_agent": {"accounts": [{"uid": 501}]}"#, "")] {
            let show = |r: &Record, uid: u32| text(&view(p, &status(p), r, uid, Some(SSH_AGENT)).expect("shown"), Some(SSH_AGENT));
            for who in [uid(p), 0] {
                assert!(show(&record(p), who).starts_with("ssh-agent    guard\n"), "{who}");
            }
            let other = show(&record(p), 777);
            let whose = crate::network::account_name(uid(p)).unwrap_or_else(|| format!("user ID {}", uid(p)));
            assert!(other.starts_with("ssh-agent    own        usual is guard\n") && other.ends_with(&format!("    Guard's SSH agent here is for {whose}, not for this account.\n")), "{other}");
            let unmade = show(&with(p, mine, none), uid(p));
            assert!(unmade.starts_with("ssh-agent    own        usual is guard\n") && unmade.contains("could not do so when it was installed"), "{unmade}");
            let way = if p == Platform::Linux { "To change it:\n    sudo guard set ssh-agent guard\n" } else { "To change it, install Guard again with --ssh-agent.\n" };
            assert!(unmade.ends_with(way), "{unmade}");
        }
    }

    /// The usual level of the log goes with the analyser.
    #[test]
    fn the_usual_detail_of_the_log_goes_with_the_analyser() {
        for (p, on, off) in [(Platform::MacOs, "all", "decisions"), (Platform::Linux, "sessions", "decisions")] {
            for (analyser, want) in [(true, on), (false, off)] {
                let r = Record { analyser: Some(analyser), ..record(p) };
                let r = if p == Platform::Linux && !analyser { with(p, "analyse=on", "analyse=off") } else { r };
                assert_eq!(one(p, &status(p), &r, "log-detail").1.usual, want, "{p:?} {analyser}");
            }
        }
    }

    #[test]
    fn what_keeps_a_setting_from_doing_what_it_says_is_told() {
        let p = Platform::Linux;
        let mut st = status(p);
        st.mode = "observe".into();
        assert!(text(&seen(p, &st, &record(p), None), None).starts_with("Guard only observes now: whatever is set here, it refuses nothing.\n\n"));
        let mut st = status(p);
        let l = st.linux.as_mut().expect("linux");
        l.outside.as_mut().expect("outside").groups.clear();
        l.volumes.as_mut().expect("volumes").watched = false;
        for name in ["connections", "docker", "drives"] {
            assert!(one(p, &st, &record(p), name).0.contains("It does nothing at the moment"), "{name}");
        }
        st.linux.as_mut().expect("linux").outside.as_mut().expect("outside").network = "off".into();
        assert!(!one(p, &st, &record(p), "connections").0.contains("It does nothing"));
        let mut st = status(p);
        st.linux.as_mut().expect("linux").outside.as_mut().expect("outside").network = "on".into();
        let strict = with(p, "network=told", "network=on\nnetwork_agents=refused");
        assert!(one(p, &st, &strict, "connections").0.contains("    Here it is set to refuse a coding agent those too, not only to tell you.\n"));
        let tools = "    But --bind-tools is on, so Ubuntu's own git and gh can still use one.\n";
        for (git, bind, said) in [("no", "yes", true), ("no", "no", false), ("yes", "yes", false)] {
            let r = Record { text: Ok(LINUX_CONF.replace("git_helper=yes", &format!("git_helper={git}")).replace("bind_tools=no", &format!("bind_tools={bind}"))), ..record(p) };
            assert_eq!(one(p, &status(p), &r, "git-login").0.contains(tools), said, "{git} {bind}");
        }
        let p = Platform::MacOs;
        for (setting, watched, answered, idle) in [("told", false, false, true), ("on", false, false, true), ("told", false, true, false), ("told", true, false, false), ("off", false, false, false)] {
            let mut st = status(p);
            *st.network.as_deref_mut().expect("network") = NetworkStatus { setting: setting.into(), watched, answered, ..Default::default() };
            assert_eq!(one(p, &st, &record(p), "connections").0.contains("It does nothing at the moment"), idle, "{setting} {watched} {answered}");
        }
    }

    #[test]
    fn the_json_gives_each_setting_as_the_text_does() {
        let p = Platform::MacOs;
        let r = with(p, r#""traces": "refused""#, r#""traces": "told""#);
        let mut st = status(p);
        st.records = None;
        let v = serde_json::to_value(seen(p, &st, &r, Some("records"))).expect("json");
        let says = choices(p).iter().find(|c| c.name == "records" && c.value == "told").expect("told").says;
        assert_eq!(v, serde_json::json!({"observing": false, "settings": [{"name": "records", "value": "told", "usual": "refused", "says": says, "from": "installer", "notes": []}]}));
        // guard-setup changes a setting only where it starts so.
        let p = Platform::Linux;
        assert!(serde_json::to_string(&seen(p, &status(p), &record(p), None)).expect("json").starts_with("{\"observing\":"));
    }
}
