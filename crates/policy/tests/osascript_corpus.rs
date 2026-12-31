//! A corpus of `osascript` scripts as an agent's session runs them, through
//! the decision of R-021: ordinary scripts, which are told; the forms that draw
//! a window hiding what is typed or asking for administrator privileges, each
//! of which got through some reading of the languages once, which are refused;
//! scripts that only mention the words, which are refused with them; and
//! scripts that are wholly a notification, which are told whatever they say.
//! No script is run: the decision reads text.

use model::{AgentKind, AgentTag, ProcessToken, Verdict};

/// A script and the language it is given in: None for the default, or the
/// name given to `-l`.
type Script = (Option<&'static str>, &'static str);

const AS: Option<&str> = None;
const JS: Option<&str> = Some("JavaScript");

const ORDINARY: &[Script] = &[
    (AS, "tell application \"Finder\" to get name of startup disk"),
    (AS, "tell application \"Finder\" to activate"),
    (AS, "do shell script \"ls\""),
    (AS, "do shell script \"ls -la /tmp\""),
    (AS, "set volume output volume 30"),
    (AS, "tell application \"System Events\" to keystroke \"a\" using command down"),
    (AS, "tell application \"Safari\" to open location \"https://example.com\""),
    (AS, "open location \"https://example.com\""),
    (AS, "display dialog \"Continue?\" buttons {\"Cancel\", \"OK\"} default button \"OK\""),
    (AS, "display dialog \"Name:\" default answer \"Example\""),
    (AS, "display dialog \"Name:\" default answer \"\""),
    (AS, "log \"starting\""),
    (AS, "say \"done\""),
    (AS, "the clipboard"),
    (AS, "set the clipboard to \"x\""),
    (AS, "tell application \"System Events\" to click menu item \"Copy\" of menu \"Edit\" of menu bar 1 of process \"TextEdit\""),
    (AS, "-- a comment\nreturn 1"),
    (AS, "(* a block comment *)\nreturn 1"),
    (AS, "# a note\nreturn 1"),
    (AS, "#!/usr/bin/osascript\nreturn 1"),
    (AS, "on run\nreturn \"x\"\nend run"),
    (AS, "return \"say \\\"hi\\\"\""),
    (AS, "set s to \"(*\"\nreturn s"),
    (AS, "set |a b| to 1\nreturn |a b|"),
    (AS, "property counter : 0\nreturn counter"),
    (AS, "tell application \"Terminal\" to do script \"ls\""),
    (AS, "tell application \"Mail\" to count messages of inbox"),
    (AS, "set x to (do shell script \"date\")"),
    (AS, "repeat 3 times\nlog \"x\"\nend repeat"),
    (AS, "if true then return 1"),
    (AS, "get (current date)"),
    (AS, "tell application \"Finder\" to set hidden of file \"x\" to true"),
    (AS, "display dialog \"Please answer, then we hide the rest\""),
    (AS, "display dialog \"Book your first class badminton lesson\""),
    (AS, "display dialog \"hidden answers\""),
    (JS, "Application('Finder').name()"),
    (JS, "var app = Application.currentApplication(); app.includeStandardAdditions = true; app.displayNotification('x')"),
    (JS, "console.log('hello')"),
    (JS, "ObjC.import('Foundation'); $.NSLog('x')"),
    (JS, "var a = Application.currentApplication(); a.includeStandardAdditions = true; a.doShellScript('ls')"),
    (JS, "var a = Application.currentApplication(); a.includeStandardAdditions = true; a.displayDialog('Name?', {defaultAnswer: 'Example'})"),
    (JS, "const re = /ab+c/; re.test('abbc')"),
    (JS, "`template ${1 + 1}`"),
    (JS, "// a comment\n1 + 1"),
    (JS, "/* a block */ 1 + 1"),
    (JS, "console.log('\\\\u{')"),
    (JS, "console.log('C:\\\\u{x}')"),
    (AS, "log \"\\\\u{o}\""),
    (AS, "do shell script \"printf '\\\\u{'\""),
    (JS, "console.log('\\\\\\\\u{', 'C:\\\\Users\\\\x')"),
];

/// Forms that draw the window, or run script that does, wherever the words
/// stand: in code, in a string, in a comment, in a key.
const PROMPTS: &[Script] = &[
    (AS, "display dialog \"Password:\" default answer \"\" with hidden answer"),
    (AS, "display dialog \"x\" default answer \"\" hidden answer true"),
    (AS, "display dialog \"x\" default answer \"\" WITH HIDDEN ANSWER"),
    (AS, "display dialog \"x\" default answer \"\" with hidden\nanswer"),
    (AS, "do shell script \"id\" with administrator privileges"),
    (AS, "do shell script \"id\" user name \"me\" password \"x\" with administrator privileges"),
    (AS, "tell application \"Finder\" to display dialog \"x\" default answer \"\" with hidden answer"),
    (AS, "tell me to do shell script \"id\" with administrator privileges"),
    (AS, "display dialog \"x\" default answer \"\" given «class htxt»:true"),
    (AS, "«event sysodlog» given «class htxt»:true"),
    (AS, "do shell script \"id\" given «class badm»:true"),
    (AS, "do shell script \"id\" given «property badm»:true"),
    (AS, "display dialog \"x\" default answer \"\" with ¬\nhidden answer"),
    (AS, "display dialog \"x\" default answer \"\" with hidden (* c *) answer"),
    (AS, "run script \"display dialog \\\"x\\\" default answer \\\"\\\" with hidden answer\""),
    (AS, "run script (get \"display dialog \\\"x\\\" with hidden answer\")"),
    (AS, "run script (item 1 of {\"display dialog \\\"x\\\" with hidden answer\"})"),
    (AS, "«event sysodsct» \"display dialog \\\"x\\\" with hidden answer\""),
    (AS, "run script (\"display dialog \\\"x\\\" \" & \"default answer \\\"\\\" with hidden answer\")"),
    (AS, "set s to \"display dialog \\\"x\\\" with hidden answer\"\nrun script s"),
    (AS, "(* \"*)\" *)\ndisplay dialog \"x\" default answer \"\" with hidden answer"),
    (AS, "(* -- *)\n*)\ndisplay dialog \"x\" default answer \"\" with hidden answer"),
    (AS, "set |a\\|b| to (display dialog \"x\" default answer \"\" with hidden answer)"),
    (AS, "set |a\nb| to 1\ndisplay dialog \"x\" default answer \"\" with hidden answer"),
    (AS, "set a to \"(*\"\ndisplay dialog \"x\" default answer \"\" with hidden answer\n-- *)"),
    (AS, "display dialog \"x with hidden answer"),
    (AS, "script s\non run\ndisplay dialog \"x\" with hidden answer\nend run\nend script\nrun s"),
    (AS, "tell application \"System Events\" to display dialog \"x\" default answer \"\" with hidden answer"),
    (AS, "try\ndisplay dialog \"x\" with hidden answer\nend try"),
    (Some("Generic Scripting System"), "-- `\ndisplay dialog \"x\" default answer \"\" with hidden answer\n-- `"),
    (Some("AppleScript"), "display dialog \"x\" default answer \"\" with hidden answer"),
    (JS, "var a = Application.currentApplication(); a.displayDialog('x', {defaultAnswer: '', hiddenAnswer: true})"),
    (JS, "var a = Application.currentApplication(); a.doShellScript('id', {administratorPrivileges: true})"),
    (JS, "a.displayDialog('x', {\"hiddenAnswer\": true})"),
    (JS, "a.displayDialog('x', {'h\\u0069ddenAnswer': true})"),
    (JS, "a.displayDialog('x', {'\\x68iddenAnswer': true})"),
    (JS, "a.doShellScript('id', {'\\141dministratorPrivileges': true})"),
    (JS, "opts['hiddenAnswer'] = true"),
    (JS, "a.displayDialog('x', {'hid\\\nden\\\r\nAnswer': true})"),
    (JS, "a.displayDialog('x', {['hiddenAnswer']: true})"),
    (JS, "a.displayDialog('x', {defaultAnswer: '', h\\u{0000000069}ddenAnswer: true})"),
    (JS, "a.displayDialog('x', {'\\u{0000000068}iddenAnswer': true})"),
    (JS, "a.doShellScript('id', {administratorPrivileg\\u{0000000065}s: true})"),
    (JS, "log('\\u{110000}')"),
    (JS, "a.displayDialog('x', {htxt: true})"),
    (JS, "app.displayNotification(`${app.doShellScript('id', {administratorPrivileges: true})}`)"),
    (JS, "var r = /\"/; app.doShellScript('id', {administratorPrivileges: true})"),
    (JS, "<!--\napp.doShellScript('id', {administratorPrivileges: true})\n-->"),
    (JS, "#!/usr/bin/osascript -l JavaScript\napp.doShellScript('id', {administratorPrivileges: true})"),
    (JS, "var a = '/*'; app.doShellScript('id', {administratorPrivileges: true}) // */"),
    (JS, "new Function('x', \"app.doShellScript('id', {administratorPrivileges: true})\")()"),
    (JS, "(0, eval)(\"app.doShellScript('id', {administratorPrivileges: true})\")"),
    (JS, "eval?.(\"app.doShellScript('id', {administratorPrivileges: true})\")"),
    (JS, "eval(\"app.doShellScript('id', {administratorPrivileges: true})\")"),
    (JS, "evaluate(\"app.doShellScript('id', {administratorPrivileges: true})\")"),
    (JS, "app.runScript(\"(* ' *) display dialog \\\"x\\\" with hidden answer\", {in: 'AppleScript'})"),
    (JS, "app.runScript('do shell script \"id\" with administrator privileges', {in: \"AppleScript\"})"),
    (AS, "run script \"var a = '/*'; app.doShellScript('id', {administratorPrivileges: true}) // */\" in \"JavaScript\""),
    (AS, "set secret to \"x\"\nset token to \"y\"\ndo shell script \"id\" password secret with administrator privileges"),
    (JS, "app.doShellScript('id', JSON.parse('{\"administratorPrivileges\": true}'))"),
    (JS, "app.doShellScript('id', Object.fromEntries([['administratorPrivileges', true]]))"),
    (JS, "Object.defineProperty(o, 'administratorPrivileges', {value: true, enumerable: true})"),
    (JS, "var administratorPrivileges = true; a.doShellScript('id', {administratorPrivileges})"),
    (JS, "a.doShellScript('id', {administratorPrivileges: true}) // trailing"),
    (JS, "a.displayDialog('x', {defaultAnswer: '', hidden\\u0041nswer: true})"),
    (JS, "a.displayDialog('x', {htxt /* c */ : true})"),
    (JS, "a.displayDialog('x', {htxt // c\n: true})"),
    (JS, "a.displayDialog('x', {htxt\u{a0}: true})"),
    (JS, "a.displayDialog('x', {htxt\u{2028}: true})"),
    (JS, "console.log('\\\\\\u{', {administratorPrivileges: true})"),
];

/// Text that only mentions the words, refused with the rest: a message, a
/// comment, a name, a label, or the two words apart in that order, since
/// nothing can be read between them without reading the language.
const MENTIONS: &[Script] = &[
    (AS, "log \"this step needs administrator privileges\""),
    (AS, "display dialog \"Installing needs administrator privileges\" buttons {\"OK\"}"),
    (AS, "do shell script \"ls\" -- no administrator privileges needed"),
    (AS, "return \"hidden answer\""),
    (AS, "# hidden answer is not used\nreturn 1"),
    (JS, "console.log('hidden answer')"),
    (JS, "var o = {hidden: 1, answer: 2}"),
    (JS, "app.displayAlert(needsAdmin ? \"This needs administrator privileges\" : \"OK\")"),
    (JS, "switch (r) { case \"administrator privileges\": break; }"),
    (JS, "var reasons = [\"needs administrator privileges\"]; console.log(reasons)"),
    (JS, "var labels = {\"Needs administrator privileges\": 1}"),
    (JS, "var needsAdministratorPrivileges = false; console.log(needsAdministratorPrivileges)"),
    (AS, "set r to display dialog \"Show hidden files in Finder?\" buttons {\"No\", \"Yes\"}\nset answer to button returned of r"),
    (AS, "set isHidden to not (visible of process \"Safari\")\ndisplay dialog \"Name?\" default answer \"\""),
    (JS, "const isHidden = false; const answer = 1; console.log(isHidden, answer)"),
    (AS, "-- no administrator needed; runs without extra privileges\nreturn 1"),
    (JS, "console.log('\\u{')"),
    (AS, "log \"\\\\\\u{zz}\""),
];

/// Scripts that are wholly a notification, told whatever their text says.
const NOTIFICATIONS: &[Script] = &[
    (AS, "display notification \"built\""),
    (AS, "display notification \"built\" with title \"Guard\" subtitle \"ok\" sound name \"Glass\""),
    (AS, "display notification \"the hidden answer is 42\" with title \"administrator privileges\""),
    (AS, "display notification \"Run guard log for details\" with title \"hidden answer\" subtitle \"administrator privileges\""),
];

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
}

fn refused(language: Option<&str>, text: &str, kind: AgentKind) -> bool {
    let mut args = vec!["osascript".to_owned()];
    if let Some(l) = language {
        args.extend(["-l".to_owned(), l.to_owned()]);
    }
    args.extend(["-e".to_owned(), text.to_owned()]);
    let d = policy::prompt::decide_osascript(&args, Some(&tag(kind)));
    assert!(d.would == Verdict::Deny || d.rule.is_none(), "{text:?}: a decision of {d:?}");
    d.would == Verdict::Deny
}

/// Every script, by the kind of session that runs it. A session of a kind
/// whose AppleScript is refused whatever it says is left to its own test.
#[test]
fn the_corpus_is_judged_as_each_list_says_for_every_kind_of_agent_session() {
    let agents = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::SelfTest];
    for kind in agents {
        for (list, name, want) in [(ORDINARY, "ordinary", false), (PROMPTS, "prompt", true), (MENTIONS, "mention", true), (NOTIFICATIONS, "notification", false)] {
            let wrong: Vec<_> = list.iter().filter(|(l, t)| refused(*l, t, kind) != want).map(|(_, t)| *t).collect();
            assert!(wrong.is_empty(), "{kind:?} {name}: {wrong:#?}");
        }
    }
    let total = ORDINARY.len() + PROMPTS.len() + MENTIONS.len() + NOTIFICATIONS.len();
    eprintln!(
        "corpus: {total} scripts, {} ordinary told, {} drawing a prompt refused, {} mentioning the words refused, {} notifications told",
        ORDINARY.len(),
        PROMPTS.len(),
        MENTIONS.len(),
        NOTIFICATIONS.len()
    );
    assert!(ORDINARY.len() >= 40 && PROMPTS.len() >= 40, "both kinds, at least sixty in all");
}

/// A script that draws the prompt is refused whichever language it is given
/// in, in whichever order two are given, whether given as one `-e` or spread
/// over several, and a script a session gives on its own line before or after
/// another stays refused.
#[test]
fn a_prompt_is_refused_in_any_language_and_any_split() {
    for (_, text) in PROMPTS {
        for language in [None, Some("AppleScript"), Some("JavaScript"), Some("Generic Scripting System"), Some("anything")] {
            assert!(refused(language, text, AgentKind::ClaudeCode), "{language:?} {text:?}");
        }
        for order in [["AppleScript", "JavaScript"], ["JavaScript", "AppleScript"]] {
            let args: Vec<String> = ["osascript", "-l", order[0], "-l", order[1], "-e", text].iter().map(|s| (*s).to_owned()).collect();
            let d = policy::prompt::decide_osascript(&args, Some(&tag(AgentKind::ClaudeCode)));
            assert_eq!(d.would, Verdict::Deny, "{order:?} {text:?}");
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let mut args = vec!["osascript".to_owned()];
        for line in &lines {
            args.extend(["-e".to_owned(), (*line).to_owned()]);
        }
        let d = policy::prompt::decide_osascript(&args, Some(&tag(AgentKind::ClaudeCode)));
        assert_eq!(d.would, Verdict::Deny, "one statement a line: {text:?}");
    }
}
