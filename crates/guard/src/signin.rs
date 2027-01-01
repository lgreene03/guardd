//! The words of R-039, the SSH new-host tell: a session signed in over SSH,
//! through Guard's proxy, to a host key its account had no record of, or for the
//! first time to one it had. It is told alone, and every line says nothing was refused. A block of it names
//! its host key as its path and says in its detail what it is of: a new
//! host, a host Guard could not record, or the one line for a flood of new
//! hosts, then what `ssh` was asked to reach where that is known.

use control::protocol::{Block, Outcome};

use crate::saying::{Act, Worry};
use crate::words::clean;

/// Longest of what `ssh` was asked to reach, said as it is.
const HINT_LEN: usize = 64;

/// Longest host key, a fingerprint, said as it is.
const KEY_LEN: usize = 64;

/// Why the layer is there, for the one place that wants it said.
pub const WHY: &str = "Guard tells you the first time each session signs in to a host, code forges you already use apart, and refuses nothing";

/// Whether the block is R-039's.
pub fn is(b: &Block) -> bool {
    b.rule == policy::hosts::RULE
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Of {
    New,
    /// One the account has used, and the session had not.
    Known,
    Unrecorded,
    /// The host key could not be checked against the record, and why.
    Unchecked(String),
    Summary,
    AccountSummary,
}

/// What the block is of, and what `ssh` was given to reach, from its
/// detail; anything else is a new host, which tells, never silence.
fn of(b: &Block) -> (Of, Option<String>) {
    let detail = b.detail.as_deref().unwrap_or_default();
    let (word, rest) = detail.split_once(' ').map_or((detail, ""), |(w, h)| (w, h));
    let hint = |h: &str| (!h.is_empty()).then(|| h.to_owned());
    if word == policy::hosts::UNCHECKED {
        let (why, h) = rest.split_once(' ').map_or((rest, ""), |(w, h)| (w, h));
        return (Of::Unchecked(clean(why, HINT_LEN)), hint(h));
    }
    let of = if word == policy::hosts::SUMMARY && rest == policy::hosts::ACCOUNT {
        Of::AccountSummary
    } else if word == policy::hosts::SUMMARY {
        Of::Summary
    } else if word == policy::hosts::KNOWN {
        Of::Known
    } else if word == policy::hosts::UNRECORDED {
        Of::Unrecorded
    } else {
        Of::New
    };
    (of, hint(rest))
}

/// The host key as the block names it: a fingerprint, or why there is none.
fn key(b: &Block) -> Option<String> {
    b.file.starts_with("SHA256:").then(|| clean(&b.file, KEY_LEN))
}

/// What the session gave `ssh` to reach, said as that and no more.
fn reaching(hint: &Option<String>) -> String {
    hint.as_ref().map_or_else(String::new, |h| format!(", ssh was given {}", crate::words::named(&clean(h, HINT_LEN))))
}

/// What the session did, as a phrase that follows "tried to" or "Allowed ssh to".
pub fn tried(b: &Block) -> String {
    let (of, hint) = of(b);
    let with = key(b).map_or_else(|| "whose host key could not be read".to_owned(), |k| format!("with the host key {k}"));
    match of {
        Of::New => format!("sign in to a host Guard had not seen a session sign in to before, {with}{}", reaching(&hint)),
        Of::Known => format!("sign in to a host it had not signed in to in this session, {with}{}", reaching(&hint)),
        Of::Unrecorded => format!("sign in to a host Guard could not record, {with}{}", reaching(&hint)),
        Of::Unchecked(why) => format!("sign in to a host whose key Guard could not check against its record ({why}), {with}{}", reaching(&hint)),
        Of::Summary => format!(
            "sign in to more than {} new hosts within an hour, which Guard tells one by one for the first {} alone",
            policy::hosts::TOLD_PER_WINDOW,
            policy::hosts::TOLD_PER_WINDOW
        ),
        Of::AccountSummary => format!(
            "sign in to more than {} new hosts within an hour in all of an account's sessions, which Guard tells one by one for the first {} alone",
            policy::hosts::TOLD_PER_ACCOUNT_WINDOW,
            policy::hosts::TOLD_PER_ACCOUNT_WINDOW
        ),
    }
}

/// The sign-in as an alert says it, a phrase that follows "tried to".
pub fn alert_tried(b: &Block) -> String {
    match of(b) {
        (Of::Summary, _) => format!("sign in to more than {} new hosts within an hour", policy::hosts::TOLD_PER_WINDOW),
        (Of::AccountSummary, _) => format!("sign in to more than {} new hosts within an hour, all agents together", policy::hosts::TOLD_PER_ACCOUNT_WINDOW),
        (_, _) => "sign in to a host over SSH".to_owned(),
    }
}

/// The sign-in as an alert says it. What `ssh` was given is only that: its
/// settings may send it elsewhere, so the host key is for `guard log`.
pub fn act(b: &Block, platform: policy::Platform) -> Act {
    let (of, given) = of(b);
    let (doing, did) = match of {
        Of::New => ("signing in to a new host", "signed in to a new host"),
        Of::Known => ("signing in to another machine", "signed in to another machine"),
        Of::Unrecorded => ("signing in to a host Guard could not record", "signed in to a host Guard could not record"),
        Of::Unchecked(_) => ("signing in to a host Guard could not check", "signed in to a host Guard could not check"),
        Of::Summary | Of::AccountSummary => return Act::new("signing in to many new hosts", "signed in to many new hosts", "It was not signed in.").worry(Worry::Unusual),
    };
    let given_none = given.is_none();
    let how = match given {
        Some(host) if matches!(b.outcome, Outcome::Denied | Outcome::WouldDeny) => {
            format!("It tried to sign in over SSH to {}, though ssh's settings may send it elsewhere.", crate::saying::host(&host))
        }
        None if matches!(b.outcome, Outcome::Denied | Outcome::WouldDeny) => "It tried to sign in over SSH. Guard was not told to which host.".to_owned(),
        Some(host) => format!("It used SSH: ssh was given {}, which need not be where it went.", crate::saying::host(&host)),
        None => "It used SSH, and Guard was not told which host.".to_owned(),
    };
    let guard = crate::notify::guard_command(platform);
    let step = match given_none {
        true => format!("Look up its host key in {guard} log; if you do not know it, stop the agent."),
        false => format!("If you do not know that host, stop the agent. For its host key, see {guard} log."),
    };
    Act::new(doing, did, "It was not signed in.").how(how).if_allowed(step)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::words::tests::block;
    use control::protocol::Outcome;

    const KEY: &str = "SHA256:gP25D2XRn9dufnxg5clSA93vpX4mP5G3ujfNaRROIa8";

    fn told(detail: &str, file: &str) -> Block {
        Block {
            rule: policy::hosts::RULE.into(),
            event: "connect".into(),
            outcome: Outcome::Told,
            what: policy::hosts::SIGNIN.what.into(),
            credential: "ssh_key".into(),
            file: file.into(),
            detail: Some(detail.into()),
            process: "/usr/bin/ssh".into(),
            ..block()
        }
    }

    /// A new host, a host that could not be recorded and the line for a
    /// flood each say what happened, name the key where there is one and
    /// what `ssh` was asked to reach where that is known, and none says
    /// anything was refused.
    #[test]
    fn each_kind_of_record_is_worded_and_none_says_anything_was_refused() {
        let new = told("new git@github.com", KEY);
        assert!(is(&new));
        assert_eq!(
            tried(&new),
            format!("sign in to a host Guard had not seen a session sign in to before, with the host key {KEY}, ssh was given “git@github.com”")
        );
        assert_eq!(tried(&told("new", KEY)), format!("sign in to a host Guard had not seen a session sign in to before, with the host key {KEY}"));
        assert_eq!(
            tried(&told("known deploy@prod.example", KEY)),
            format!("sign in to a host it had not signed in to in this session, with the host key {KEY}, ssh was given “deploy@prod.example”")
        );
        assert_eq!(crate::words::notification(&told("known deploy@prod.example", KEY), None).0, "Claude Code signed in to another machine");
        assert_eq!(tried(&told("unrecorded", KEY)), format!("sign in to a host Guard could not record, with the host key {KEY}"));
        assert_eq!(
            tried(&told("unchecked evicted git@github.com", KEY)),
            format!("sign in to a host whose key Guard could not check against its record (evicted), with the host key {KEY}, ssh was given “git@github.com”")
        );
        assert_eq!(
            tried(&told("summary account", "new hosts beyond the limit")),
            "sign in to more than 16 new hosts within an hour in all of an account's sessions, which Guard tells one by one for the first 16 alone"
        );
        assert_eq!(tried(&told("new", "a host key that could not be read")), "sign in to a host Guard had not seen a session sign in to before, whose host key could not be read");
        assert_eq!(
            tried(&told("summary", "new hosts beyond the limit")),
            "sign in to more than 8 new hosts within an hour, which Guard tells one by one for the first 8 alone"
        );
        assert!(tried(&told("something else", KEY)).starts_with("sign in to a host Guard had not seen a session sign in to before"), "an unknown detail is a new host, never silence");
        assert!(tried(&Block { detail: None, ..told("new", KEY) }).starts_with("sign in to a host Guard had not seen"), "no detail at all too");
        for b in [&new, &told("known", KEY), &told("unrecorded", KEY), &told("summary", "x"), &told("unchecked table", KEY), &told("summary account", "x")] {
            let (title, body) = crate::words::notification(b, None);
            assert!(title.starts_with("Claude Code signed in to "), "{title}");
            assert!(body.starts_with("Guard allowed it. It used ") && body.contains(if b.detail.as_deref().is_some_and(|d| d.starts_with("summary")) { "If you did not ask for this, stop the agent." } else { if of(b).1.is_some() { "If you do not know that host, stop the agent. For its host key, see guard log." } else { "Look up its host key in guard log; if you do not know it, stop the agent." } }), "{body}");
            assert!(!body.contains('\n') && !body.contains('\u{2014}') && !body.contains('\u{2013}'), "{body}");
        }
        assert!(!WHY.contains("\u{2014}") && WHY.contains("refuses nothing"));
    }

    /// Nothing that would have been done is said to have been, and a missing
    /// host is owned to.
    #[test]
    fn a_sign_in_stopped_is_said_as_an_attempt() {
        for outcome in [Outcome::Denied, Outcome::WouldDeny] {
            let to = |hint: &str| crate::words::notification(&Block { outcome, ..told(hint, KEY) }, None).1;
            let named = to("new git@github.com");
            assert!(named.contains("It tried to sign in over SSH to “git@github.com”, though ssh's settings may send it elsewhere.") && !named.contains("It used SSH"), "{named}");
            let bare = to("new");
            assert!(bare.contains("It tried to sign in over SSH. Guard was not told to which host.") && !bare.contains("It used SSH"), "{bare}");
            assert_eq!(named.starts_with("It was not signed in."), outcome == Outcome::Denied, "{named}");
        }
    }

    /// The notifier, `guard log` and the agent's hook each say a sign-in
    /// as this module words it, and the notification is short and names the
    /// program and what Guard did not do; another rule's words are the
    /// ones they were.
    #[test]
    fn the_notifier_the_log_and_the_hook_say_it_in_these_words() {
        let b = told("new git@github.com", KEY);
        let (title, body) = crate::words::notification(&b, None);
        assert_eq!(title, "Claude Code signed in to a new host");
        assert!(body.starts_with("Guard allowed it. It used SSH: ssh was given “git@github.com”, which need not be where it went.") && !body.contains(KEY), "{body}");
        assert!(body.len() < 260, "short: {body}");
        let line = crate::words::log_line(&b, None);
        assert!(line.contains("Allowed “ssh” to sign in to a host Guard had not seen a session sign in to before") && line.contains(KEY) && line.contains("rule R-039") && line.contains("session 800.2"), "{line}");
        let hook = crate::words::agent_message(&b, None);
        assert!(hook.contains(&tried(&b)) && hook.contains("rule R-039") && hook.ends_with("Nothing was refused."), "{hook}");
        let summary = told("summary", "new hosts beyond the limit");
        assert_eq!(crate::words::notification(&summary, None).0, "Claude Code signed in to many new hosts");
        let other = Block { rule: "R-023".into(), ..told("new", KEY) };
        assert!(!is(&other) && crate::words::notification(&other, None).0 != title);
    }

    /// A hint or key the record carries is made plain and short: no line
    /// can be ended early or made long by what a session asked `ssh` for.
    #[test]
    fn what_a_record_carries_is_cleaned_and_bounded() {
        let long = format!("new {}", "x".repeat(500));
        let said = tried(&told(&long, KEY));
        assert!(said.len() < 300, "{said}");
        let forged = told("new a\nb\u{202e}c", &format!("SHA256:{}\nforged line", "A".repeat(500)));
        let said = tried(&forged);
        assert!(!said.contains('\n') && !said.contains('\u{202e}') && said.len() < 300, "{said:?}");
    }
}
