//! `guard set`: change one of the settings `guard get` shows, on Linux. It
//! says what will change, and then the installer's own program records it as an
//! install does and has Guard take it up (`guard-setup set`).

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use control::protocol::Status;
use policy::Platform;

use crate::settings::{self, Choice, Record};
use crate::{admin, words};

/// The installer as installed, whose `set` makes the change.
pub const SETUP: &str = "/opt/guard/bin/guard-setup";
/// What an install by the package leaves, whose folder keeps every program.
const PACKAGE: [&str; 2] = ["/var/lib/guard/package-install", "/usr/lib/guard/guard-setup.sh"];

/// The values of each setting, the one that protects least first.
const LEAST_FIRST: [(&str, &[&str]); 9] = [
    ("ssh-agent", &["own", "guard"]),
    ("git-login", &["guard", "own"]),
    ("connections", &["off", "told", "scripts"]),
    ("docker", &["told", "scripts", "all"]),
    ("drives", &["off", "told"]),
    ("records", &["off", "told", "refused"]),
    ("searching", &["off", "told", "paused", "stopped"]),
    ("analyser", &["off", "on"]),
    ("log-detail", &["decisions", "sessions", "all"]),
];

/// A change that can be made.
#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub name: &'static str,
    pub value: &'static str,
    /// What will change, in words.
    pub before: String,
    /// The value before, where it is known.
    from: Option<Choice>,
    /// Whether the log is made to keep more with it.
    log_raised: bool,
    /// Whether it is recorded so already.
    again: bool,
}

/// What a request to change a setting comes to.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// It is so already, in words.
    Same(String),
    Change(Change),
}

/// What setting `name` to `value` comes to for the account `uid`, or why it
/// is not done. Nothing in a session is told a setting's name or value.
pub fn plan(platform: Platform, st: &Status, record: &Record, uid: u32, name: &str, value: &str) -> Result<Plan, String> {
    admin::refuse_in_session(st)?;
    let view = settings::view(platform, st, record, uid, None)?;
    // An unknown name is answered as guard get answers it.
    let only = settings::view(platform, st, record, uid, Some(name))?;
    let now = &only.settings[0];
    let of: Vec<Choice> = settings::choices(platform).into_iter().filter(|c| c.name == name).collect();
    let Some(to) = of.iter().find(|c| c.value == value).copied() else {
        let values: Vec<&str> = of.iter().map(|c| c.value).collect();
        let (last, rest) = values.split_last().expect("every setting has values");
        return Err(format!("{name} takes {} or {last}, not \"{}\".", rest.join(", "), words::clean(value, words::NAME_LEN)));
    };
    if platform != Platform::Linux {
        return Err(format!("On macOS the installer changes this. For {name} to be {value}, install Guard again with {}.", to.option));
    }
    if now.others {
        return Err(format!("{} That is not changed from here, so nothing has changed.", now.notes.join(" ")));
    }
    let runs = now.value.as_deref() == Some(value);
    let unmade = name == "ssh-agent" && record.line("ssh_agent") == Some("unnamed");
    if runs && now.recorded.is_none() && now.from == Some("daemon") {
        return Ok(Plan::Same(format!("{name} is {value} already, so nothing has changed.")));
    }
    if runs && now.recorded.is_none() && !unmade {
        let before = format!("{name} is recorded as {value} already. This makes sure that Guard runs with it.\n");
        return Ok(Plan::Change(Change { name: to.name, value: to.value, before, from: None, log_raised: false, again: true }));
    }
    // Where the two differ, what was asked for may run and yet not be recorded.
    let was = now.value.as_deref().filter(|v| *v != value).or(now.recorded.as_deref());
    let from = of.iter().find(|c| Some(c.value) == was).copied();
    let log_raised = (name, value) == ("analyser", "on") && view.settings.iter().any(|s| s.name == "log-detail" && s.value.as_deref() == Some("decisions"));
    let forgets = (name, value) == ("analyser", "off") && (record.line("analyse_model").is_some() || record.line("analyse_detectors").is_some_and(|d| d != "discovery_burst=told"));
    let mut before = match from {
        Some(f) => format!("{name}: {} {}, {value} after this. {}\n", f.value, if runs { "recorded" } else { "now" }, to.says),
        None if unmade => format!("{name}: {value} from now on, at a later install too. {}\n", to.says),
        None => format!("{name}: {value} after this. {}\n", to.says),
    };
    let order = LEAST_FIRST.iter().find(|(n, _)| *n == name).map_or(&[][..], |(_, values)| values);
    let rank = |v: &str| order.iter().position(|o| *o == v);
    match from {
        Some(f) if rank(f.value) > rank(value) => before.push_str("This lowers your protection.\n"),
        None if order.last() != Some(&value) => before.push_str("This may lower your protection.\n"),
        _ => {}
    }
    if (name, value) == ("ssh-agent", "own") && from.is_some() {
        before.push_str("The keys you loaded into Guard's SSH agent go with it.\n");
    }
    if forgets {
        before.push_str("What you gave the installer with --analyse-model or --analyse-detector is forgotten, so give it again to have it back.\n");
    }
    if log_raised {
        before.push_str("It also sets log-detail to sessions, since the analyser needs more than decisions keeps.\n");
    }
    if !st.guards.exceptions.is_empty() {
        before.push_str("Guard may start again to read it, which ends every exception given with guard allow.\n");
    }
    Ok(Plan::Change(Change { name: to.name, value: to.value, before, from, log_raised, again: false }))
}

impl Change {
    /// What is left to do once it is made, and how to undo it. An install that
    /// is not `packaged` keeps no program of a part that is turned off.
    pub fn after(&self, packaged: bool) -> String {
        if self.again {
            return String::new();
        }
        let mut out = String::from(match (self.name, self.value) {
            ("ssh-agent", "guard") => "Log in again, then load your keys with ssh-add. ",
            ("ssh-agent", _) if self.from.is_some() => "Log in again for your own agent to be used. ",
            ("git-login", "guard") => "Start your coding agents again for it to reach them. ",
            _ => "",
        });
        let Some(from) = self.from else { return out.trim_end().to_owned() };
        if !packaged && matches!((self.name, self.value), ("git-login", "own") | ("connections" | "analyser", "off")) {
            out.push_str(&format!("To undo it, install Guard again with {}.", from.option));
        } else {
            out.push_str(&format!("To undo it: sudo guard set {} {}", self.name, from.value));
        }
        if self.log_raised {
            out.push_str(", then sudo guard set log-detail decisions");
        }
        out
    }
}

/// The installer's `set`, its program as `check` finds it and the account that
/// asked, by `var`, as sudo gives it.
pub fn command<'a>(check: impl Fn(&'static str) -> Result<&'a Path, String>, var: impl Fn(&str) -> Option<OsString>, name: &str, value: &str) -> Result<Command, String> {
    let mut run = Command::new(check(SETUP)?);
    run.args(["set", name, value]).env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    run.envs(["SUDO_UID", "SUDO_USER"].into_iter().filter_map(|k| var(k).map(|v| (k, v))));
    Ok(run)
}

/// Whether the package installed the Guard that is here.
pub fn packaged() -> bool {
    PACKAGE.iter().all(|p| Path::new(p).exists())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::tests::{LINUX_CONF, record, status, uid, unread, with};
    use crate::settings::{choices, names};
    use control::protocol;
    use model::AgentKind;

    const LINUX: Platform = Platform::Linux;

    fn change(st: &Status, record: &Record, name: &str, value: &str) -> Change {
        match plan(LINUX, st, record, uid(LINUX), name, value) {
            Ok(Plan::Change(c)) => c,
            other => panic!("{name} {value}: {other:?}"),
        }
    }

    /// A Guard that runs with `name` at `value`.
    fn at(name: &str, value: &str) -> (Status, Record) {
        let c = choices(LINUX).into_iter().find(|c| c.name == name && c.value == value).expect("in the table");
        let mut st = status(LINUX);
        let l = st.linux.as_mut().expect("linux");
        match name {
            "connections" => l.outside.as_mut().expect("outside").network = c.stored.into(),
            "docker" => l.outside.as_mut().expect("outside").root_sockets = c.stored.into(),
            "drives" => l.volumes.as_mut().expect("volumes").setting = c.stored.into(),
            "records" => l.traces = serde_json::from_value(c.stored.into()).ok(),
            "log-detail" => l.log_level = Some(c.stored.into()),
            _ => {}
        }
        let was = LINUX_CONF.lines().find(|l| l.starts_with(&format!("{}=", c.key))).expect("recorded");
        let stored = if c.stored == "UID" { "1000" } else { c.stored };
        (st, with(LINUX, was, &format!("{}={stored}", c.key)))
    }

    /// Each value, from each other value of its setting: one sentence of what
    /// changes, the table's of what it means, whether it protects less, and the
    /// way back.
    #[test]
    fn each_change_is_said_before_and_undone_after() {
        // Every change that leaves less protected.
        let lowers = [
            "ssh-agent guard own", "git-login own guard", "connections told off", "connections scripts told", "connections scripts off", "docker scripts told", "docker all told",
            "docker all scripts", "drives told off", "records refused told", "records refused off", "records told off", "searching told off", "searching paused told", "searching paused off",
            "searching stopped told", "searching stopped paused", "searching stopped off", "analyser on off", "log-detail sessions decisions", "log-detail all sessions", "log-detail all decisions",
        ];
        let all = choices(LINUX);
        let mut seen = Vec::new();
        for from in &all {
            for to in all.iter().filter(|c| c.name == from.name && c.value != from.value) {
                let (st, r) = at(from.name, from.value);
                let c = change(&st, &r, to.name, to.value);
                let way = format!("{} {} {}", to.name, from.value, to.value);
                let less = if lowers.contains(&way.as_str()) { "This lowers your protection.\n" } else { "" };
                let keys = if way == "ssh-agent guard own" { "The keys you loaded into Guard's SSH agent go with it.\n" } else { "" };
                assert_eq!(c.before, format!("{}: {} now, {} after this. {}\n{less}{keys}", to.name, from.value, to.value, to.says), "{way}");
                let after = c.after(true);
                assert!(after.ends_with(&format!("To undo it: sudo guard set {} {}", from.name, from.value)), "{after}");
                seen.push(way);
            }
        }
        assert!(lowers.iter().all(|l| seen.iter().any(|s| s == l)), "{seen:?}");
    }

    /// Each value has its place in the order, once.
    #[test]
    fn the_order_holds_every_value() {
        for (name, order) in LEAST_FIRST {
            let mut values: Vec<&str> = choices(LINUX).iter().filter(|c| c.name == name).map(|c| c.value).collect();
            let mut order = order.to_vec();
            values.sort_unstable();
            order.sort_unstable();
            assert_eq!(values, order, "{name}");
        }
        assert_eq!(LEAST_FIRST.map(|(n, _)| n).to_vec(), names(LINUX));
    }

    /// What a folder holds of a part turned off goes with it, so only an
    /// install brings it back; the package keeps every program.
    #[test]
    fn the_way_back_is_one_that_works() {
        for (name, from, to, option) in [("connections", "scripts", "off", "--network on"), ("analyser", "on", "off", "--analyse on"), ("git-login", "guard", "own", "--git-helper")] {
            let (st, r) = at(name, from);
            assert!(change(&st, &r, name, to).after(false).ends_with(&format!("To undo it, install Guard again with {option}.")), "{name}");
        }
        let (st, r) = at("records", "refused");
        assert_eq!(change(&st, &r, "records", "told").after(false), "To undo it: sudo guard set records refused");
        let (st, r) = at("ssh-agent", "own");
        assert!(change(&st, &r, "ssh-agent", "guard").after(true).contains("Log in again, then load your keys with ssh-add. "));
    }

    /// What the running Guard reports is so already; what is only recorded is
    /// put in place again, since a change cut short leaves it recorded alone.
    #[test]
    fn the_same_value_again_changes_nothing_and_says_so() {
        for c in choices(LINUX) {
            let (st, r) = at(c.name, c.value);
            let got = plan(LINUX, &st, &r, uid(LINUX), c.name, c.value);
            if ["connections", "docker", "drives", "records", "log-detail"].contains(&c.name) {
                assert_eq!(got, Ok(Plan::Same(format!("{} is {} already, so nothing has changed.", c.name, c.value))));
                continue;
            }
            let Ok(Plan::Change(got)) = got else { panic!("{}: {got:?}", c.name) };
            assert_eq!(got.before, format!("{} is recorded as {} already. This makes sure that Guard runs with it.\n", c.name, c.value));
            assert_eq!(got.after(true), "");
        }
        // One that runs now, but that the record would change at the next
        // install, is not so already.
        let c = change(&status(LINUX), &with(LINUX, "network=told", "network=on"), "connections", "told");
        assert!(c.before.starts_with("connections: scripts recorded, told after this. "), "{}", c.before);
    }

    /// An agent that is on by default and was never made is still to be made
    /// by a later install, unless it is turned off.
    #[test]
    fn an_ssh_agent_not_made_yet_can_be_turned_off() {
        let r = with(LINUX, "ssh_agent=1000", "ssh_agent=unnamed");
        let c = change(&status(LINUX), &r, "ssh-agent", "own");
        assert!(c.before.starts_with("ssh-agent: own from now on, at a later install too. "), "{}", c.before);
        assert!(change(&status(LINUX), &r, "ssh-agent", "guard").before.starts_with("ssh-agent: own now, guard after this. "));
    }

    #[test]
    fn what_the_analyser_forgets_is_said() {
        let forgets = "What you gave the installer with --analyse-model or --analyse-detector is forgotten, so give it again to have it back.\n";
        for given in ["analyse_model=m", "analyse_detectors=discovery_burst=told staging=told"] {
            let r = with(LINUX, "analyse=on", &format!("analyse=on\n{given}"));
            assert!(change(&status(LINUX), &r, "analyser", "off").before.ends_with(forgets), "{given}");
        }
        let r = with(LINUX, "analyse=on", "analyse=on\nanalyse_model=\nanalyse_detectors=discovery_burst=told");
        assert!(!change(&status(LINUX), &r, "analyser", "off").before.contains("forgotten"));
    }

    /// The installer is run only as checked, with nothing of the caller's but
    /// who asked.
    #[test]
    fn the_installer_is_checked_and_runs_with_a_clean_environment() {
        assert_eq!(command(|p| Err(format!("{p} is not root's")), |_| None, "records", "off").err(), Some(format!("{SETUP} is not root's")));
        let asked = std::cell::RefCell::new(Vec::new());
        let var = |k: &str| {
            asked.borrow_mut().push(k.to_owned());
            (k == "SUDO_UID").then(|| "1000".into())
        };
        let c = command(|p| Ok(Path::new(p)), var, "records", "off").expect("checked");
        assert_eq!(asked.into_inner(), ["SUDO_UID", "SUDO_USER"]);
        assert_eq!(format!("{c:?}"), format!("env -i PATH=\"/usr/sbin:/usr/bin:/sbin:/bin\" SUDO_UID=\"1000\" \"{SETUP}\" \"set\" \"records\" \"off\""));
    }

    /// No session changes a setting, run as its account or as root, nor what
    /// may be one; and none is told a name, a value or an option.
    #[test]
    fn nothing_is_changed_from_inside_a_session() {
        let sessions = [
            ("812.3", Some(AgentKind::ClaudeCode)),
            ("812.4", Some(AgentKind::InstallScript)),
            ("812.5", Some(AgentKind::Remote)),
            ("812.6", Some(AgentKind::Exposed)),
            ("812.7", Some(AgentKind::Content)),
            (protocol::UNPLACED, None),
            (protocol::UNPROVEN, None),
        ];
        for p in [Platform::MacOs, LINUX] {
            for (session, kind) in sessions {
                let mut st = status(p);
                (st.caller.session, st.caller.kind) = (Some(session.into()), kind);
                for uid in [uid(p), 0] {
                    for (name, value) in [("records", "off"), ("records", "refused"), ("records", "x"), ("x", "off")] {
                        let why = plan(p, &st, &record(p), uid, name, value).expect_err(session);
                        assert!(why.contains("does not change its guards") || why.contains("so it changes nothing"), "{why}");
                        assert!(!why.contains("records") && !why.contains("--") && !why.contains("sudo"), "{why}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_wrong_name_or_value_is_told_the_right_ones() {
        let ask = |name: &str, value: &str| plan(LINUX, &status(LINUX), &record(LINUX), uid(LINUX), name, value).expect_err("wrong");
        assert!(ask("trace", "off").starts_with("no setting here is called \"trace\". They are ssh-agent, "));
        assert_eq!(ask("records", "on\u{1b}"), "records takes refused, told or off, not \"on\".");
        assert_eq!(ask("ssh-agent", "yes"), "ssh-agent takes guard or own, not \"yes\".");
    }

    /// The analyser reads the log, so one turned on over a log that keeps too
    /// little has it keep more, which is said and undone with it.
    #[test]
    fn the_analyser_turned_on_says_what_it_does_to_the_log() {
        let r = with(LINUX, "analyse=on", "analyse=off");
        let mut st = status(LINUX);
        assert!(!change(&st, &r, "analyser", "on").before.contains("log-detail"));
        st.linux.as_mut().expect("linux").log_level = Some("decisions".into());
        let c = change(&st, &r, "analyser", "on");
        assert!(c.before.ends_with("It also sets log-detail to sessions, since the analyser needs more than decisions keeps.\n"), "{}", c.before);
        assert!(c.after(true).ends_with("To undo it: sudo guard set analyser off, then sudo guard set log-detail decisions"), "{}", c.after(true));
    }

    #[test]
    fn exceptions_that_may_end_are_said() {
        let mut st = status(LINUX);
        st.guards.exceptions = vec![protocol::ExceptionView { device: 1, inode: 2, path: None, grantee: "cat".into(), expires_unix: 7200, not_in_force: None }];
        assert!(change(&st, &record(LINUX), "docker", "all").before.ends_with("Guard may start again to read it, which ends every exception given with guard allow.\n"));
    }

    #[test]
    fn another_accounts_ssh_agent_is_left_alone() {
        let why = plan(LINUX, &status(LINUX), &record(LINUX), 777, "ssh-agent", "guard").expect_err("another's");
        assert!(why.contains("not for this account") && why.ends_with("so nothing has changed."), "{why}");
    }

    /// What is not known from the account that asks is root's to read.
    #[test]
    fn a_value_that_is_not_known_has_no_way_back() {
        let blind = unread(LINUX);
        let c = change(&status(LINUX), &blind, "searching", "paused");
        assert!(c.before.starts_with("searching: paused after this. "), "{}", c.before);
        assert!(c.before.ends_with("This may lower your protection.\n"), "{}", c.before);
        assert_eq!(c.after(true), "");
    }

    #[test]
    fn macos_says_which_option_changes_it() {
        let p = Platform::MacOs;
        for c in choices(p) {
            let said = plan(p, &status(p), &record(p), uid(p), c.name, c.value).expect_err("macOS");
            assert_eq!(said, format!("On macOS the installer changes this. For {} to be {}, install Guard again with {}.", c.name, c.value, c.option));
        }
        assert!(plan(p, &status(p), &record(p), uid(p), "docker", "all").expect_err("none").starts_with("no setting here"));
        assert_eq!(names(p).len(), 7);
    }
}
