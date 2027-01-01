//! Lineage for Windows: images read in the tracker's spelling, the programs a
//! rule names, the chain npm makes to a script, and who a process is held by
//! when the process that made it and the parent it names are two.

use lineage::win::{NOT_INSTALL_COMMANDS, PACKAGE_MANAGER_SCRIPTS, Proc, at_least_as_strict, chain_root, claude_code_rules, file_name_is, fork_parent, image, is_interpreter_win, profile_of, restraint, script_argument_win, session_of};
use lineage::{Exec, Tracker};
use model::{AgentKind, AgentTag, OriginClass, ProcessToken, Profile};
use policy::win::cmdline::Line;

fn exec(token: ProcessToken, parent: ProcessToken, path: &str) -> Exec<'_> {
    Exec {
        token,
        prior_token: None,
        parent_token: Some(parent),
        path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    }
}

fn tok(pid: u32) -> ProcessToken {
    ProcessToken::for_test(pid, 1)
}

fn args(raw: &str) -> Vec<String> {
    Line::parse(raw, true).args
}

#[test]
fn an_image_is_read_in_the_trackers_spelling() {
    for (path, want) in [
        (r"C:\Users\Dev\.local\bin\Claude.exe", "/c/users/dev/.local/bin/claude.exe"),
        (r"c:/users/dev/x.exe", "/c/users/dev/x.exe"),
        (r"\\?\C:\Windows\System32\cmd.exe", "/c/windows/system32/cmd.exe"),
        (r"\??\C:\Windows\a\..\cmd.exe", "/c/windows/cmd.exe"),
        (r"C:\a\.\b\\c.exe", "/c/a/b/c.exe"),
        (r"C:\a\b.exe ", "/c/a/b.exe"),
        (r"C:\a\b.exe...", "/c/a/b.exe"),
        (r"C:\a\...\b.exe", "/c/a/b.exe"),
        ("", "/"),
    ] {
        assert_eq!(image(path), want, "{path:?}");
    }
}

/// `node.exe` is an interpreter, in any case and in any folder, and so are the
/// others the Mac and Linux read; `cmd.exe` and a program that only looks like
/// one are not. Its script is found as it is where Node.js runs one.
#[test]
fn node_is_an_interpreter_and_its_script_is_found() {
    for yes in [r"C:\Program Files\nodejs\node.exe", r"c:\x\NODE.EXE", r"C:\x\node", r"C:\x\python.exe", r"C:\x\python3.12.exe", r"D:\bun.exe", r"C:\deno.exe"] {
        assert!(is_interpreter_win(yes), "{yes}");
    }
    for no in [r"C:\Windows\System32\cmd.exe", r"C:\x\nodex.exe", r"C:\x\node.exe.txt", r"C:\x\mynode.exe", r"C:\x\python3.x.exe", ""] {
        assert!(!is_interpreter_win(no), "{no}");
    }
    let node = r"C:\Program Files\nodejs\node.exe";
    let run = |raw: &str| script_argument_win(node, &args(raw)).map(str::to_owned);
    assert_eq!(run(r#""C:\Program Files\nodejs\node.exe" build.js a b"#).as_deref(), Some("build.js"));
    assert_eq!(run(r#"node.exe --require ./pre.js --no-warnings --max-old-space-size=4096 "C:\x y\a.js""#).as_deref(), Some(r"C:\x y\a.js"));
    assert_eq!(run("node.exe -e console.log(1)"), None, "code given on the line names no script");
    assert_eq!(run("node.exe"), None);
    assert_eq!(script_argument_win(r"C:\Windows\System32\cmd.exe", &args("cmd.exe /c x.js")), None);
}

/// `claude.exe` is a root of Claude Code, by its file name in any spelling, and by
/// its publisher and original name wherever it sits; `node.exe` and others are
/// not roots.
#[test]
fn claude_is_a_root_and_node_is_not() {
    let mut tr = Tracker::new(claude_code_rules());
    let (shell, a, b, c, n) = (tok(10), tok(11), tok(12), tok(13), tok(14));
    let path = image(r"C:\Users\Dev\.local\bin\Claude.EXE");
    let got = tr.on_exec(&exec(a, shell, &path)).expect("claude.exe starts a session");
    assert_eq!((got.kind, got.root_token), (AgentKind::ClaudeCode, a));
    let node = image(r"C:\Program Files\nodejs\node.exe");
    assert_eq!(tr.on_exec(&exec(n, shell, &node)), None, "node.exe starts no session by itself");
    let copy = image(r"C:\Temp\copy.exe");
    assert_eq!(tr.on_exec(&exec(c, shell, &copy)), None, "no rule for it");
    let signed = Exec { team_id: Some("Anthropic, PBC"), signing_id: Some("claude.exe"), ..exec(b, shell, &copy) };
    assert_eq!(tr.on_exec(&signed).map(|t| t.kind), Some(AgentKind::ClaudeCode), "by its publisher and original name, wherever it sits");
    let other = Exec { team_id: Some("Anthropic Labs"), signing_id: Some("claude.exe"), ..exec(tok(15), shell, &copy) };
    assert_eq!(tr.on_exec(&other), None, "another publisher");
    assert!(file_name_is(r"C:\X\CLAUDE.EXE", "claude.exe") && !file_name_is(r"C:\X\claude.exe.txt", "claude.exe") && !file_name_is(r"C:\X\claude", "claude.exe"));
    assert_eq!(claude_code_rules().len(), 2);
}

const NODE: &str = r"C:\Program Files\nodejs\node.exe";
const CMD: &str = r"C:\Windows\System32\cmd.exe";
const NPM: &str = r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npm-shim.js" npm install"#;
const SHELL: &str = r#"C:\Windows\System32\cmd.exe /d /s /c "node install.js""#;

/// npm's `cmd.exe /d /s /c` child, as Node.js runs a script, is the root of an
/// install script's session; what that starts is inside it, and npm's own
/// process is in none.
#[test]
fn npms_shell_child_is_a_script_root() {
    let (manager, script) = (args(NPM), args(SHELL));
    let parent = Proc { path: NODE, args: &manager };
    let child = Proc { path: CMD, args: &script };
    assert_eq!(chain_root(&parent, &child), Some(AgentKind::InstallScript));

    let mut tr = Tracker::new(claude_code_rules());
    assert!(tr.seed(&[]).added == 0);
    let (shell, npm, sh, grandchild) = (tok(20), tok(21), tok(22), tok(23));
    assert_eq!(tr.on_exec(&exec(npm, shell, &image(NODE))), None);
    assert_eq!(tr.on_exec(&exec(sh, npm, &image(CMD))), None, "no rule of the tracker's names it: the chain does");
    let kind = chain_root(&parent, &child).unwrap();
    let opened = tr.open(sh, kind, "22.1".into(), &[]).expect("a recorded image in no session is opened");
    assert_eq!((opened.kind, opened.root_token), (AgentKind::InstallScript, sh));
    let started = tr.on_fork(grandchild, sh).expect("what the shell starts is in the session");
    assert_eq!(started, opened);
    assert_eq!(tr.on_exec(&exec(grandchild, sh, &image(r"C:\Program Files\nodejs\node.exe"))), Some(opened.clone()));
    assert_eq!(tr.attribute(npm, None), None, "npm's own process is in no session");
}

/// What is not that chain is not a root: another parent, another child, another
/// shell form.
#[test]
fn only_that_chain_is_a_script_root() {
    let root = |parent: (&str, &str), child: (&str, &str)| {
        let (pa, ca) = (args(parent.1), args(child.1));
        chain_root(&Proc { path: parent.0, args: &pa }, &Proc { path: child.0, args: &ca })
    };
    let npm = (NODE, NPM);
    let shell = (CMD, SHELL);
    assert_eq!(root(npm, shell), Some(AgentKind::InstallScript));
    for (what, parent, child) in [
        ("a node program that is not npm", (NODE, r#"node.exe build.js"#), shell),
        ("node.exe with no script", (NODE, "node.exe -e x"), shell),
        ("npm's script run by another program", (r"C:\x\other.exe", NPM), shell),
        ("npm, a child that is no shell", npm, (r"C:\Windows\System32\powershell.exe", "powershell.exe -File x.ps1")),
        ("cmd.exe without the switches", npm, (CMD, "cmd.exe /c echo hi")),
        ("cmd.exe with /c and /d but no /s", npm, (CMD, r#"cmd.exe /c /d "x""#)),
        ("cmd.exe with no command", npm, (CMD, "cmd.exe")),
        ("a program named cmd.exe.txt", npm, (r"C:\x\cmd.exe.txt", SHELL)),
    ] {
        assert_eq!(root(parent, child), None, "{what}");
    }
    for ok in [
        ("npm-cli.js", r#"node.exe "C:\n\bin\npm-cli.js" install"#),
        ("npx-cli.js", r#"node.exe "C:\n\bin\npx-cli.js" pkg"#),
        ("in any case", r#"NODE.EXE "C:\N\BIN\NPM-SHIM.JS" npm ci"#),
        ("after node's options", r#"node.exe --no-warnings --import ./a.mjs --max-old-space-size=4096 "C:\n\bin\npm-shim.js" npm i"#),
    ] {
        assert_eq!(root((NODE, ok.1), shell), Some(AgentKind::InstallScript), "{}", ok.0);
    }
    assert_eq!(root(npm, (CMD, r#"cmd.exe /D /S /C "node install.js""#)), Some(AgentKind::InstallScript), "the switches in any case");
}

/// A session made by `kind`, whose root is `pid`'s process, in a fresh tracker.
fn session(tr: &mut Tracker, pid: u32, kind: AgentKind) -> (ProcessToken, AgentTag) {
    let (root, launcher) = (tok(pid), tok(1));
    assert_eq!(tr.on_exec(&exec(root, launcher, &image(&format!(r"C:\x\p{pid}.exe")))), None);
    let tag = tr.open(root, kind, format!("{pid}.1"), &[]).expect("opened");
    (root, tag)
}

fn untagged(tr: &mut Tracker, pid: u32) -> ProcessToken {
    let t = tok(pid);
    tr.on_exec(&exec(t, tok(1), &image(&format!(r"C:\x\u{pid}.exe"))));
    t
}

/// A process made by one in a session that names a parent outside it is held by
/// the session, the way out the attribute gives closed; one made outside that
/// names a process in a session is held by that session; and where both are in
/// one, by the two put together, never by one that is looser than the other in
/// any column.
#[test]
fn a_creator_and_a_named_parent_that_differ_are_held_by_both() {
    let mut tr = Tracker::new(vec![]);
    tr.seed(&[]);
    let (agent_root, agent) = session(&mut tr, 100, AgentKind::ClaudeCode);
    let (script_root, script) = session(&mut tr, 200, AgentKind::InstallScript);
    let (codex_root, codex) = session(&mut tr, 300, AgentKind::Codex);
    let (content_root, content) = session(&mut tr, 500, AgentKind::Content);
    let explorer = untagged(&mut tr, 400);
    let developer = untagged(&mut tr, 401);
    let held = |c, n| profile_of(&tr, c, n);

    // A fake named parent: the creator is in a session, the parent it names is not.
    assert_eq!(session_of(&tr, agent_root, Some(explorer)), Some(agent.clone()), "held by the creator");
    assert_eq!(fork_parent(&tr, agent_root, Some(explorer)), agent_root);
    assert_eq!(held(agent_root, Some(explorer)), Some(agent.profile()));
    // The other way: a process outside names one in a session.
    assert_eq!(session_of(&tr, developer, Some(agent_root)), Some(agent.clone()), "held by the named parent");
    assert_eq!(fork_parent(&tr, developer, Some(agent_root)), agent_root);
    assert_eq!(held(developer, Some(agent_root)), Some(agent.profile()));
    // A named parent in a session that is stricter in every column is the one held by.
    assert_eq!(session_of(&tr, agent_root, Some(content_root)), Some(content.clone()));
    assert_eq!(fork_parent(&tr, agent_root, Some(content_root)), content_root);
    assert_eq!(session_of(&tr, content_root, Some(agent_root)), Some(content.clone()), "the creator's, and the stricter");
    // Two sessions each stricter in a column (a script may build in its own project, an agent may not): the creator's
    // names it, and the profile held is the two put together, whichever is the creator.
    for (c, p, ctag, ptag) in [(agent_root, script_root, &agent, &script), (script_root, agent_root, &script, &agent)] {
        assert_eq!(session_of(&tr, c, Some(p)), Some(ctag.clone()));
        assert_eq!(fork_parent(&tr, c, Some(p)), c);
        let both = held(c, Some(p)).unwrap();
        assert_eq!(both, ctag.profile().stricter(ptag.profile()));
        assert!(at_least_as_strict(&both, &agent.profile()) && at_least_as_strict(&both, &script.profile()));
    }
    // Two of one profile: the creator's.
    assert_eq!(session_of(&tr, agent_root, Some(codex_root)), Some(agent.clone()));
    assert_eq!(session_of(&tr, codex_root, Some(agent_root)), Some(codex.clone()));
    assert_eq!(fork_parent(&tr, codex_root, Some(agent_root)), codex_root);
    // No named parent, the same one, outside both, or unknown to the tracker.
    assert_eq!(session_of(&tr, agent_root, None), Some(agent.clone()));
    assert_eq!(session_of(&tr, agent_root, Some(agent_root)), Some(agent.clone()));
    assert_eq!(held(agent_root, Some(agent_root)), Some(agent.profile()));
    assert_eq!(session_of(&tr, developer, Some(explorer)), None, "outside both");
    assert_eq!(held(developer, Some(explorer)), None);
    assert_eq!(session_of(&tr, developer, Some(tok(9999))), None);
    assert_eq!(held(tok(9998), Some(tok(9999))), None);
    assert_eq!(fork_parent(&tr, developer, Some(explorer)), developer);
}

/// A profile that is any other's put together column by column is never looser
/// in any column, for every pair of the 17 kinds, both ways, and whatever the
/// tools table then makes of it is never looser either: naming a parent loosens
/// nothing.
#[test]
fn naming_a_parent_never_loosens_any_column_for_any_pair_of_kinds() {
    use model::{Notified, StartsAgent};
    let kinds = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::InstallScript,
        AgentKind::SelfTest,
        AgentKind::BuildScript,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];
    // Each column, as a number that is higher the stricter it is.
    type Column = (&'static str, fn(&Profile) -> u8);
    let columns: [Column; 14] = [
        ("exception", |p| u8::from(!p.exception)),
        ("exception_offered", |p| u8::from(!p.exception_offered)),
        ("pause", |p| u8::from(!p.pause)),
        ("may_start_agent", |p| match p.may_start_agent {
            StartsAgent::Yes => 0,
            StartsAgent::IfAllowed => 1,
            StartsAgent::No => 2,
        }),
        ("secret_reads_refused", |p| u8::from(p.secret_reads_refused)),
        ("osascript_refused", |p| u8::from(p.osascript_refused)),
        ("mounts_refused", |p| u8::from(p.mounts_refused)),
        ("planting_refused", |p| u8::from(p.planting_refused)),
        ("builds_in_project", |p| u8::from(!p.builds_in_project)),
        ("notified", |p| match p.notified {
            Notified::Never => 0,
            Notified::Once => 1,
            Notified::Every => 2,
        }),
        ("analysed", |p| u8::from(p.analysed)),
        ("counted_without_project", |p| u8::from(p.counted_without_project)),
        ("asking_refused", |p| u8::from(p.asking_refused)),
        ("root_sockets_refused", |p| u8::from(p.root_sockets_refused)),
    ];
    let mut tr = Tracker::new(vec![]);
    tr.seed(&[]);
    let made: Vec<(ProcessToken, AgentTag)> = kinds.iter().enumerate().map(|(i, k)| session(&mut tr, 1000 + i as u32 * 10, *k)).collect();
    let lines = ["curl -O http://h/a", "mshta c:\\x\\a.hta", "msbuild x.proj", "regsvr32 /s c:\\x\\a.dll"];
    let (mut pairs, mut lower) = (0, 0);
    for (c, ctag) in &made {
        for (n, ntag) in &made {
            pairs += 1;
            let p = profile_of(&tr, *c, Some(*n)).expect("both are in sessions");
            for (name, col) in columns {
                assert!(col(&p) >= col(&ctag.profile()) && col(&p) >= col(&ntag.profile()), "{:?} naming {:?}: {name} is looser", ctag.kind, ntag.kind);
            }
            assert!(at_least_as_strict(&p, &ctag.profile()) && at_least_as_strict(&p, &ntag.profile()), "{:?} naming {:?}", ctag.kind, ntag.kind);
            // What the tools table makes of the class it is derived from.
            assert!(policy::win::tools::level(&p) >= policy::win::tools::level(&ctag.profile()).max(policy::win::tools::level(&ntag.profile())), "{:?} naming {:?}", ctag.kind, ntag.kind);
            for raw in lines {
                let line = policy::win::cmdline::Line::parse(raw, true);
                let tool = raw.split(' ').next().unwrap();
                let at = |q: &Profile| rank(&policy::win::tools::decide_with(q, tool, &line));
                assert!(at(&p) >= at(&ctag.profile()).max(at(&ntag.profile())), "{:?} naming {:?}: {raw}", ctag.kind, ntag.kind);
                lower += usize::from(at(&p) > at(&ctag.profile()));
            }
        }
    }
    assert_eq!(pairs, 289);
    assert!(lower > 0, "naming a parent makes some line stricter");
    // An SSH login naming a parent in an install script's session is still held as outside code.
    let (login, _) = &made[14];
    let (script, _) = &made[2];
    let p = profile_of(&tr, *login, Some(*script)).unwrap();
    assert!(p.asking_refused && p.counted_without_project);
    assert_eq!(policy::win::tools::level(&p), policy::win::tools::Level::Foothold);
}

fn rank(d: &policy::Decision) -> u8 {
    match d.would {
        model::Verdict::Allow => 0,
        model::Verdict::Log => 1,
        model::Verdict::Deny => 2,
    }
}

/// Each refusal column counts in how much a profile restrains: made stricter in
/// any one, it restrains more.
#[test]
fn every_column_counts_in_how_much_a_profile_restrains() {
    use model::{Notified, StartsAgent};
    let base = OriginClass::Agent.profile();
    let loose = Profile { exception: true, exception_offered: true, pause: true, builds_in_project: true, may_start_agent: StartsAgent::Yes, notified: Notified::Never, analysed: false, ..base };
    let stricter: [(&str, Profile); 14] = [
        ("exception", Profile { exception: false, ..loose }),
        ("exception_offered", Profile { exception_offered: false, ..loose }),
        ("pause", Profile { pause: false, ..loose }),
        ("may_start_agent", Profile { may_start_agent: StartsAgent::No, ..loose }),
        ("secret_reads_refused", Profile { secret_reads_refused: true, ..loose }),
        ("osascript_refused", Profile { osascript_refused: true, ..loose }),
        ("mounts_refused", Profile { mounts_refused: true, ..loose }),
        ("planting_refused", Profile { planting_refused: true, ..loose }),
        ("builds_in_project", Profile { builds_in_project: false, ..loose }),
        ("notified", Profile { notified: Notified::Every, ..loose }),
        ("analysed", Profile { analysed: true, ..loose }),
        ("counted_without_project", Profile { counted_without_project: true, ..loose }),
        ("asking_refused", Profile { asking_refused: true, ..loose }),
        ("root_sockets_refused", Profile { root_sockets_refused: true, ..loose }),
    ];
    for (name, p) in stricter {
        assert!(restraint(&p) > restraint(&loose), "{name} does not count");
        assert!(at_least_as_strict(&p, &loose) && !at_least_as_strict(&loose, &p), "{name}");
    }
    assert!(at_least_as_strict(&base, &base));
    let (agent, script) = (OriginClass::Agent.profile(), OriginClass::Package.profile());
    assert!(!at_least_as_strict(&agent, &script) && !at_least_as_strict(&script, &agent), "each is stricter in a column");
    assert!(at_least_as_strict(&OriginClass::Content.profile(), &agent) && !at_least_as_strict(&agent, &OriginClass::Content.profile()));
}

/// `cmd.exe` as Node runs a script takes `/d`, `/s` and `/c`, each once, in any
/// order and case; not fewer, not another switch.
#[test]
fn the_script_shell_takes_its_switches_in_any_order() {
    let parent_args = args(NPM);
    let parent = Proc { path: NODE, args: &parent_args };
    let root = |line: &str| {
        let a = args(line);
        chain_root(&parent, &Proc { path: CMD, args: &a })
    };
    for order in ["/d /s /c", "/s /d /c", "/c /d /s", "/D /S /C", "/s /c /d", "/c /s /d", "/d /c /s"] {
        assert_eq!(root(&format!(r#"cmd.exe {order} "node install.js""#)), Some(AgentKind::InstallScript), "{order}");
    }
    for no in ["/c", "/d /c", "/s /c", "/d /s /k", "/d /d /c", "/d /s", "/d /s x", "/k /d /s", "/d /s /r", "/c x y", ""] {
        assert_eq!(root(&format!(r#"cmd.exe {no} "node install.js""#)), None, "{no}");
    }
}

/// A profile made stricter never restrains less, so the stricter of two is
/// never chosen below either, for every pair of classes.
#[test]
fn a_stricter_profile_never_restrains_less() {
    let classes = [OriginClass::Agent, OriginClass::Package, OriginClass::Probe, OriginClass::Pipeline, OriginClass::Remote, OriginClass::Content, OriginClass::Exposed];
    for a in classes {
        for b in classes {
            let (pa, pb) = (a.profile(), b.profile());
            let both = pa.stricter(pb);
            assert!(restraint(&both) >= restraint(&pa), "{a:?} then {b:?}");
            assert!(restraint(&both) >= restraint(&pb), "{a:?} then {b:?}");
        }
    }
    assert!(restraint(&OriginClass::Package.profile()) > restraint(&OriginClass::Agent.profile()));
    assert!(restraint(&OriginClass::Content.profile()) > restraint(&OriginClass::Package.profile()));
    // Where kinds of one class are the same, the creator's wins whichever it is.
    assert_eq!(restraint(&AgentKind::ClaudeCode.profile()), restraint(&AgentKind::Codex.profile()));
    assert_eq!(PACKAGE_MANAGER_SCRIPTS, ["npm-shim.js", "npm-cli.js", "npx-cli.js"]);
}

/// The verb on npm's own command line decides whether the shell it starts is an
/// install script's: the developer's `run`, `test`, `start` and `exec` are their
/// own, an install and its aliases are not, and a verb that cannot be told is
/// read as an install.
#[test]
fn npms_verb_decides_whether_its_shell_is_an_install_script() {
    let script = args(SHELL);
    let child = Proc { path: CMD, args: &script };
    let kind = |line: &str| {
        let a = args(line);
        chain_root(&Proc { path: NODE, args: &a }, &child)
    };
    let shim = r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npm-shim.js" npm"#;
    let cli = r#"node.exe "C:\n\bin\npm-cli.js""#;
    for verb in ["install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "ci", "clean-install", "ic", "install-clean", "isntall-clean", "update", "u", "up", "upgrade", "udpate", "rebuild", "rb", "install-test", "it", "install-ci-test", "cit", "sit", "INSTALL"] {
        for head in [shim, cli] {
            assert_eq!(kind(&format!("{head} {verb} left-pad")), Some(AgentKind::InstallScript), "{verb}");
        }
    }
    for verb in NOT_INSTALL_COMMANDS {
        for head in [shim, cli] {
            assert_eq!(kind(&format!("{head} {verb} build")), None, "{verb}");
        }
    }
    for verb in ["run", "test", "start", "pack", "publish", "version"] {
        assert_eq!(kind(&format!("{shim} --prefix=C:\\x --silent {verb} a")), None, "options first: {verb}");
        assert_eq!(kind(&format!("{shim} -ws {verb}")), None, "{verb}");
    }
    // A verb that cannot be told: unknown, none at all, or npx's package.
    for line in [format!("{shim} frobnicate"), shim.to_string(), cli.to_string()] {
        assert_eq!(kind(&line), Some(AgentKind::InstallScript), "{line}");
    }
    let npx = r#"node.exe "C:\n\bin\npx-cli.js" prisma migrate deploy"#;
    assert_eq!(kind(npx), Some(AgentKind::InstallScript), "npx has no verb: the stricter reading");
    assert_eq!(NOT_INSTALL_COMMANDS.len(), 13);
    // `exec` and `x` fetch a package that is not installed and run it, as `npx` does.
    for verb in ["exec", "x", "EXEC"] {
        for head in [shim, cli] {
            assert_eq!(kind(&format!("{head} {verb} evil-pkg")), Some(AgentKind::InstallScript), "{verb}");
        }
    }
    assert!(!NOT_INSTALL_COMMANDS.contains(&"exec") && !NOT_INSTALL_COMMANDS.contains(&"x"));
}

/// An option's value is not the verb, and a line's own work is not an install: every option
/// of npm that takes a value takes it, in front of an install or a script of the project's own,
/// and one that is not known is read both ways.
#[test]
fn an_options_value_is_not_the_verb() {
    use lineage::win::{NPM_SWITCHES, NPM_VALUE_OPTIONS};
    let script = args(SHELL);
    let child = Proc { path: CMD, args: &script };
    let kind = |line: &str| {
        let a = args(line);
        chain_root(&Proc { path: NODE, args: &a }, &child)
    };
    let shim = r#"node.exe "C:\n\bin\npm-shim.js" npm"#;
    let cli = r#"node.exe "C:\n\bin\npm-cli.js""#;
    for head in [shim, cli] {
        // A value that is a not-install verb in front of an install.
        for opt in NPM_VALUE_OPTIONS {
            assert_eq!(kind(&format!("{head} {opt} test install evil-pkg")), Some(AgentKind::InstallScript), "{opt} takes `test`");
            assert_eq!(kind(&format!("{head} {opt} run run build")), None, "{opt} takes `run`, and the verb is the second");
        }
        // A value attached is no word.
        assert_eq!(kind(&format!("{head} --cache=test install evil-pkg")), Some(AgentKind::InstallScript));
        assert_eq!(kind(&format!("{head} --loglevel=silent run build")), None);
        // Switches take none.
        for opt in NPM_SWITCHES {
            assert_eq!(kind(&format!("{head} {opt} run build")), None, "{opt} takes no value");
            assert_eq!(kind(&format!("{head} {opt} install evil-pkg")), Some(AgentKind::InstallScript), "{opt}");
        }
        assert_eq!(kind(&format!("{head} --no-audit run build")), None);
        // A workspace's own script, a pack, a publish and a version.
        assert_eq!(kind(&format!("{head} -w packages/app run build")), None);
        assert_eq!(kind(&format!("{head} --workspace packages/app test")), None);
        assert_eq!(kind(&format!("{head} pack")), None);
        assert_eq!(kind(&format!("{head} publish --access public")), None);
        assert_eq!(kind(&format!("{head} version patch")), None);
        // An option that is not known might take a value, and so the word after it might be the verb.
        assert_eq!(kind(&format!("{head} --frobnicate test install evil-pkg")), Some(AgentKind::InstallScript));
        assert_eq!(kind(&format!("{head} --frobnicate run build")), Some(AgentKind::InstallScript), "read both ways: `build` could be the verb");
        // The two tables share no option.
        assert!(NPM_VALUE_OPTIONS.iter().all(|o| !NPM_SWITCHES.iter().any(|s| s.eq_ignore_ascii_case(o))));
    }
    // `npm` itself is no verb for the shim's own word, and a second one is a verb.
    assert_eq!(kind(&format!("{shim} install x")), Some(AgentKind::InstallScript));
    assert_eq!(kind(&format!("{shim} run build")), None);
    assert_eq!(kind(&format!("{cli} npm install x")), Some(AgentKind::InstallScript));
}

const EVERY_KIND: [AgentKind; 17] = [
    AgentKind::ClaudeCode,
    AgentKind::Codex,
    AgentKind::InstallScript,
    AgentKind::SelfTest,
    AgentKind::BuildScript,
    AgentKind::GeminiCli,
    AgentKind::CopilotCli,
    AgentKind::OpenCode,
    AgentKind::CursorAgent,
    AgentKind::Aider,
    AgentKind::KiroCli,
    AgentKind::Cline,
    AgentKind::OpenClaw,
    AgentKind::CiStep,
    AgentKind::Remote,
    AgentKind::Content,
    AgentKind::Exposed,
];

/// What lineage orders profiles by is what policy orders them by: the two are kept apart by the crates'
/// dependencies, and are one order and one measure.
#[test]
fn lineages_order_of_profiles_is_policys() {
    for a in EVERY_KIND {
        for b in EVERY_KIND {
            let (pa, pb) = (a.profile(), b.profile());
            assert_eq!(at_least_as_strict(&pa, &pb), policy::win::subject::at_least_as_strict(&pa, &pb), "{a:?} {b:?}");
            let both = pa.stricter(pb);
            assert_eq!(restraint(&both), policy::win::subject::restraint(&both));
        }
        assert_eq!(restraint(&a.profile()), policy::win::subject::restraint(&a.profile()));
    }
}

/// A process made by one session that names a parent in another is held by both, for every pair of kinds:
/// the child is recorded under the tag the fork gives it, the profile kept for it is no looser than either
/// session's in any column, and what the tools table makes of it is never looser; what the child starts is held
/// by the same, and when it ends nothing is kept.
#[test]
fn a_child_is_held_by_both_sessions_and_its_children_by_the_same() {
    use lineage::win::Holds;
    use policy::win::cmdline::Line;
    use policy::win::subject::Subject;
    use policy::win::tools::{decide_tool, level};
    let lines = [("mshta", "mshta c:\\x\\a.hta"), ("curl", "curl -O http://h/a"), ("msbuild", "msbuild x.proj")];
    let (mut kept, mut stricter) = (0, 0);
    for (i, c) in EVERY_KIND.iter().enumerate() {
        for (j, n) in EVERY_KIND.iter().enumerate() {
            let mut tr = Tracker::new(vec![]);
            tr.seed(&[]);
            let (cr, ctag) = session(&mut tr, 1000, *c);
            let (nr, ntag) = session(&mut tr, 2000, *n);
            let mut holds = Holds::default();
            let (child, grandchild) = (tok(3000 + (i * 14 + j) as u32), tok(4000 + (i * 14 + j) as u32));
            let (tag, profile) = holds.on_fork(&mut tr, child, cr, Some(nr)).expect("both are in sessions");
            assert_eq!(tr.attribute(child, None), Some(tag.clone()), "recorded under the tag the fork gives");
            assert!(at_least_as_strict(&profile, &ctag.profile()) && at_least_as_strict(&profile, &ntag.profile()), "{c:?} naming {n:?}");
            assert_eq!(holds.held(&tr, child), Some((tag.clone(), profile)));
            assert_eq!(holds.len(), usize::from(!at_least_as_strict(&tag.profile(), &profile)), "kept only where the tag is looser: {c:?} naming {n:?}");
            kept += holds.len();
            // What it is held by is read by the tools table and is never looser than either alone.
            let s = Subject::held(&tag, profile);
            for (tool, raw) in lines {
                let line = Line::parse(raw, true);
                let by = |who: &AgentTag| rank(&decide_tool(tool, &line, Some(&Subject::of(who))));
                let got = rank(&decide_tool(tool, &line, Some(&s)));
                assert!(got >= by(&ctag).max(by(&ntag)), "{c:?} naming {n:?}: {raw}");
                stricter += usize::from(got > by(&tag));
            }
            assert!(level(&s.profile) >= level(&ctag.profile()).max(level(&ntag.profile())));
            // What the child starts, naming none, is held as the child is.
            let (gtag, gprofile) = holds.on_fork(&mut tr, grandchild, child, None).unwrap();
            assert_eq!(gtag, tag);
            assert!(at_least_as_strict(&gprofile, &profile), "{c:?} naming {n:?}: a grandchild is held no looser");
            assert_eq!(holds.held(&tr, grandchild), Some((gtag, gprofile)));
            // An exec moves what is kept, and an exit ends it.
            let after = tok(5000 + (i * 14 + j) as u32);
            let before = holds.len();
            holds.on_exec(child.key, after.key);
            assert_eq!(holds.len(), before, "what was kept moves with the exec");
            holds.on_exit(after.key);
            holds.on_exit(grandchild.key);
            holds.on_exit(child.key);
            assert!(holds.is_empty(), "{c:?} naming {n:?}: nothing is kept for what has ended");
        }
    }
    assert!(kept > 50 && stricter > 20, "{kept} children are held by more than their tag, {stricter} lines come to more");
}

/// The options the tables name, written out here and not read from them: each of these takes its value
/// or none, whatever the tables hold now.
#[test]
fn the_named_options_take_what_npm_says() {
    use lineage::win::{NPM_SWITCHES, NPM_VALUE_OPTIONS};
    let script = args(SHELL);
    let child = Proc { path: CMD, args: &script };
    let kind = |line: &str| {
        let a = args(line);
        chain_root(&Proc { path: NODE, args: &a }, &child)
    };
    let shim = r#"node.exe "C:\n\bin\npm-shim.js" npm"#;
    for o in ["--cache", "--loglevel", "--prefix", "--registry", "--workspace", "-w", "-C", "--userconfig", "--globalconfig", "--scope", "--tag", "--otp", "--script-shell", "--omit", "--include", "--before", "--node-options"] {
        assert!(NPM_VALUE_OPTIONS.contains(&o), "{o} takes a value");
        assert_eq!(kind(&format!("{shim} {o} test install evil-pkg")), Some(AgentKind::InstallScript), "{o}");
        assert_eq!(kind(&format!("{shim} {o} run run build")), None, "{o}");
    }
    for o in ["-g", "--global", "--silent", "--json", "--dry-run", "--ignore-scripts", "-D", "--save-dev", "-ws", "--workspaces", "-f", "--force", "--legacy-peer-deps", "-s", "-q", "-d", "--production", "--foreground-scripts"] {
        assert!(NPM_SWITCHES.contains(&o), "{o} takes no value");
        assert_eq!(kind(&format!("{shim} {o} run build")), None, "{o}");
        assert_eq!(kind(&format!("{shim} {o} install evil-pkg")), Some(AgentKind::InstallScript), "{o}");
    }
    // An option's value in front of the verb, and a workspace's own script.
    assert_eq!(kind(&format!("{shim} --cache t install evil-pkg")), Some(AgentKind::InstallScript));
    assert_eq!(kind(&format!("{shim} --loglevel test install evil-pkg")), Some(AgentKind::InstallScript));
    assert_eq!(kind(&format!("{shim} -w packages/app run build")), None);
    assert_eq!(kind(&format!("{shim} --workspace packages/app test")), None);
}
